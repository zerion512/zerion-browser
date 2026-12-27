use crate::crypto::audit::{audit_credentials, VaultHealthReport};
use crate::crypto::backup::{export_encrypted_backup, import_encrypted_backup};
use crate::crypto::cipher::VAULT_VERSION_V8;
use crate::crypto::generator::{generate_secret, GeneratedSecret, GeneratorOptions};
use crate::crypto::kdf::generate_keyfile_bytes;
use crate::crypto::folder_store::save_persisted_settings;
use crate::crypto::totp::{generate_totp_now, TotpCode};
use crate::error::{ZerionError, ZerionResult};
use crate::extensions::ublock::{builtin_ublock_extension, UBLOCK_ID};
use crate::sec::clipboard::{copy_ephemeral, wipe_clipboard_now};
use crate::sec::ipc_guard::assert_shell_caller;
use crate::sec::anti_capture::apply_window_capture_protection;
use crate::sec::shredder::{is_reparse_or_symlink, shred_file};
use crate::sec::session_vault::{
    restore_session_to_fresh_dir, seal_session_directory, session_vault_exists, SessionVaultReport,
};
use crate::sec::usb_key::{create_usb_keyfile, detect_usb_key, read_usb_key_bytes, UsbKeyStatus};
use crate::state::{AppState, VaultSession};
use crate::vault::capture::{domain_matches, PendingCredentialMeta};
use crate::vault::csv_import::{extract_totp_secret, import_credentials_from_csv, normalize_host_from_input, CsvImportReport};
use crate::vault::notes::build_note;
use crate::vault::schema::{
    BookmarkEntry, CredentialEntry, CredentialView, PasswordHistoryEntry, PasswordHistoryView, SecureNoteEntry, VaultPayload, VaultStatus,
};
use crate::vault::store;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use sha2::{Digest, Sha512};
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager, State, Webview};
use uuid::Uuid;
use zeroize::Zeroizing;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn resolve_keyfile_material(
    keyfile_b64: Option<String>,
    use_usb_key: Option<bool>,
) -> ZerionResult<Option<Zeroizing<Vec<u8>>>> {
    let manual: Option<Zeroizing<Vec<u8>>> = match keyfile_b64 {
        Some(raw) => {
            let raw_z = Zeroizing::new(raw);
            let trimmed = raw_z.trim();
            if trimmed.is_empty() {
                None
            } else if let Ok(decoded) = B64.decode(trimmed) {
                Some(Zeroizing::new(decoded))
            } else {
                Some(Zeroizing::new(trimmed.as_bytes().to_vec()))
            }
        }
        None => None,
    };

    let usb: Option<Zeroizing<Vec<u8>>> = if use_usb_key.unwrap_or(false) {
        Some(read_usb_key_bytes()?)
    } else {
        None
    };

    match (manual, usb) {
        (Some(m), Some(u)) => {
            let mut hasher = Sha512::new();
            hasher.update(b"ZERION_V7_DUAL_KEYFILE:");
            hasher.update(&*m);
            hasher.update(b":USB:");
            hasher.update(&*u);
            Ok(Some(Zeroizing::new(hasher.finalize().to_vec())))
        }
        (Some(m), None) => Ok(Some(m)),
        (None, Some(u)) => Ok(Some(u)),
        (None, None) => Ok(None),
    }
}

fn status_from_session(state: &AppState, session: &VaultSession) -> VaultStatus {
    let has_sess = session_vault_exists()
        || state
            .active_session_dir
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false);
    VaultStatus {
        exists: store::vault_exists(),
        unlocked: true,
        credential_count: session.credential_count,
        bookmark_count: session.bookmark_count,
        note_count: session.note_count,
        ram_locked: session.seed.is_locked_in_ram(),
        ram_sealed: true,
        keyfile_bound: session.keyfile_bound,
        hardware_bound: session.hardware_bound,
        tpm_bound: session.tpm_bound,
        tpm_user_presence: session.tpm_user_presence,
        ram_only: session.ram_only,
        session_encrypted: has_sess && !session.ram_only,
        usb_key_present: detect_usb_key().found,
        cipher_version: VAULT_VERSION_V8,
    }
}

fn status_locked() -> VaultStatus {
    VaultStatus {
        exists: store::vault_exists(),
        unlocked: false,
        credential_count: 0,
        bookmark_count: 0,
        note_count: 0,
        ram_locked: false,
        ram_sealed: true,
        keyfile_bound: false,
        hardware_bound: false,
        tpm_bound: false,
        tpm_user_presence: false,
        ram_only: false,
        session_encrypted: session_vault_exists(),
        usb_key_present: detect_usb_key().found,
        cipher_version: VAULT_VERSION_V8,
    }
}

pub fn seal_active_session_snapshot(state: &AppState) -> Option<SessionVaultReport> {
    let encrypt_on = state
        .settings
        .read()
        .map(|s| s.encrypt_sessions)
        .unwrap_or(true);
    if !encrypt_on {
        return None;
    }
    let dir_opt = state.active_session_dir.read().ok().and_then(|g| g.clone());
    let dir = dir_opt?;

    let (seed_copy, kf, hw, tpm, up) = {
        let guard = state.vault.read().ok()?;
        let session = guard.as_ref()?;
        if session.ram_only {
            return None;
        }
        (
            session.seed.copy_out(),
            session.keyfile_bound,
            session.hardware_bound,
            session.tpm_bound,
            session.tpm_user_presence,
        )
    };

    let rep = seal_session_directory(&dir, &seed_copy, kf, hw, tpm, up).ok()?;
    if let Ok(mut p) = state.posture.write() {
        p.session_vault_active = session_vault_exists();
    }
    Some(rep)
}

pub fn rotate_ram_key_and_reseal(state: &AppState) -> bool {
    let Ok(mut guard) = state.vault.write() else {
        return false;
    };
    let Some(session) = guard.as_mut() else {
        let _ = state.ram_cipher.rotate_key();
        if let Ok(mut p) = state.posture.write() {
            p.ram_key_rotations = state.ram_cipher.rotation_count();
        }
        return true;
    };
    let Ok(plain) = state.ram_cipher.open_bytes(&session.sealed_payload) else {
        return false;
    };
    let Ok(rotations) = state.ram_cipher.rotate_key() else {
        return false;
    };
    if let Ok(resealed) = state.ram_cipher.seal_bytes(&plain) {
        session.sealed_payload = resealed;
        if let Ok(mut p) = state.posture.write() {
            p.ram_key_rotations = rotations;
            p.ram_key_locked = state.ram_cipher.is_ram_locked();
            p.kernel_mem_encrypted = state.ram_cipher.is_kernel_protected();
            p.ram_page_noaccess = state.ram_cipher.is_cloaked();
        }
        return true;
    }
    false
}

#[derive(Debug, Deserialize)]
pub struct CredentialInput {
    pub id: Option<String>,
    pub site: String,
    pub url: String,
    pub username: String,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    pub clear_totp: Option<bool>,
    pub notes: Option<String>,
    pub category: Option<String>,
    pub favorite: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct BookmarkInput {
    pub title: String,
    pub url: String,
    pub folder: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct NoteInput {
    pub id: Option<String>,
    pub title: String,
    pub body: String,
}

#[tauri::command]
pub fn vault_status(webview: Webview, state: State<'_, AppState>) -> ZerionResult<VaultStatus> {
    assert_shell_caller(&webview)?;
    let guard = state
        .vault
        .read()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    match guard.as_ref() {
        Some(session) => Ok(status_from_session(state.inner(), session)),
        None => Ok(status_locked()),
    }
}

#[tauri::command]
pub fn vault_usb_status(webview: Webview, state: State<'_, AppState>) -> ZerionResult<UsbKeyStatus> {
    assert_shell_caller(&webview)?;
    let st = detect_usb_key();
    if let Ok(mut p) = state.posture.write() {
        p.usb_key_detected = st.found;
    }
    Ok(st)
}

#[tauri::command]
pub fn vault_usb_create_keyfile(
    drive: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<UsbKeyStatus> {
    assert_shell_caller(&webview)?;
    let st = create_usb_keyfile(&drive)?;
    if let Ok(mut p) = state.posture.write() {
        p.usb_key_detected = st.found;
    }
    Ok(st)
}

#[tauri::command]
pub fn vault_generate_keyfile(webview: Webview) -> ZerionResult<String> {
    assert_shell_caller(&webview)?;
    let raw = Zeroizing::new(generate_keyfile_bytes());
    Ok(B64.encode(&*raw))
}

#[tauri::command]
pub async fn vault_init(
    passphrase: String,
    keyfile_b64: Option<String>,
    use_usb_key: Option<bool>,
    hardware_bound: Option<bool>,
    tpm_user_presence: Option<bool>,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<VaultStatus> {
    assert_shell_caller(&webview)?;
    let _op_guard = state.unlock_lock.lock().await;
    let pass_z = Zeroizing::new(passphrase);
    let kf_bytes = resolve_keyfile_material(keyfile_b64, use_usb_key)?;
    let hw_bind = hardware_bound.unwrap_or(true);
    let req_up = tpm_user_presence.unwrap_or(false);
    let current_settings = state
        .settings
        .read()
        .map_err(|_| ZerionError::System("settings lock poisoned".to_string()))?
        .clone();
    let encrypt_sess = current_settings.encrypt_sessions;
    let current_exts = state
        .extensions
        .read()
        .map_err(|_| ZerionError::System("extensions lock poisoned".to_string()))?
        .clone();
    let payload = VaultPayload {
        credentials: Vec::new(),
        bookmarks: Vec::new(),
        notes: Vec::new(),
        extensions: current_exts,
        settings: current_settings,
    };
    let parts = tokio::task::spawn_blocking(move || {
        store::create_new_vault_parts(
            pass_z.as_str(),
            kf_bytes.as_deref().map(|v| v.as_slice()),
            hw_bind,
            req_up,
            payload,
        )
    })
    .await
    .map_err(|e| ZerionError::System(e.to_string()))??;

    if encrypt_sess {
        let seed_copy = parts.seed.copy_out();
        if let Ok(sess_dir) = tokio::task::spawn_blocking(move || {
            restore_session_to_fresh_dir(&seed_copy)
        })
        .await
        .map_err(|e| ZerionError::System(e.to_string()))?
        {
            if let Ok(mut g) = state.active_session_dir.write() {
                if g.is_none() {
                    *g = Some(sess_dir);
                }
            }
        }
    }

    let (session, _) = store::build_session_from_parts(&state.ram_cipher, parts)?;
    let status = status_from_session(state.inner(), &session);
    if let Ok(mut posture) = state.posture.write() {
        posture.ram_key_locked = status.ram_locked || state.ram_cipher.is_ram_locked();
        posture.session_vault_active = status.session_encrypted;
        posture.usb_key_detected = status.usb_key_present;
        posture.vault_tpm_bound = status.tpm_bound;
        posture.vault_user_presence_bound = status.tpm_user_presence;
    }
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    *guard = Some(session);
    state.failed_unlocks.store(0, Ordering::Relaxed);
    Ok(status)
}

#[tauri::command]
pub async fn vault_unlock(
    passphrase: String,
    keyfile_b64: Option<String>,
    use_usb_key: Option<bool>,
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<VaultStatus> {
    assert_shell_caller(&webview)?;
    let _op_guard = state.unlock_lock.lock().await;
    let pass_z = Zeroizing::new(passphrase);
    let kf_bytes = resolve_keyfile_material(keyfile_b64, use_usb_key)?;
    let unlocked_res = tokio::task::spawn_blocking(move || {
        store::unlock_existing_vault_parts(
            pass_z.as_str(),
            kf_bytes.as_deref().map(|v| v.as_slice()),
        )
    })
    .await
    .map_err(|e| ZerionError::System(e.to_string()))?;

    let parts = match unlocked_res {
        Ok(p) => {
            state.failed_unlocks.store(0, Ordering::Relaxed);
            p
        }
        Err(err) => {
            let fails = state.failed_unlocks.fetch_add(1, Ordering::Relaxed) + 1;
            let delay_ms = (fails * 450).min(4500);
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            return Err(err);
        }
    };

    let encrypt_sess = parts.payload.settings.encrypt_sessions;
    if encrypt_sess {
        let already_restored = state
            .active_session_dir
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false);
        if !already_restored {
            let seed_copy = parts.seed.copy_out();
            if let Ok(Ok(sess_dir)) = tokio::task::spawn_blocking(move || {
                restore_session_to_fresh_dir(&seed_copy)
            })
            .await
            {
                if let Ok(mut g) = state.active_session_dir.write() {
                    *g = Some(sess_dir);
                }
            }
        }
    }

    let (session, loaded_payload) = store::build_session_from_parts(&state.ram_cipher, parts)?;
    let status = status_from_session(state.inner(), &session);
    let loaded_settings = loaded_payload.settings.clone();
    let mut loaded_exts = loaded_payload.extensions.clone();
    if !loaded_exts.iter().any(|e| e.id == UBLOCK_ID) {
        loaded_exts.insert(0, builtin_ublock_extension());
    }

    let mut merged_settings = loaded_settings;
    if let Ok(cur_s) = state.settings.read() {
        if cur_s.theme_customized {
            merged_settings.theme = cur_s.theme.clone();
            merged_settings.theme_customized = true;
        }
        merged_settings.anti_capture = cur_s.anti_capture;
    }
    let doh_on = merged_settings.doh_for_tabs;
    let killswitch_on = merged_settings.doh_killswitch;
    let port_fw_on = merged_settings.strict_port_firewall;
    let ssrf_on = merged_settings.block_lan_ssrf;
    let socks_on = !merged_settings.socks5_proxy.trim().is_empty();
    let ultra_fp_on = merged_settings.ultra_anti_fingerprint;
    let wasm_on = merged_settings.block_wasm;
    let want_capture = merged_settings.anti_capture;
    if let Ok(mut settings_guard) = state.settings.write() {
        *settings_guard = merged_settings;
    }
    crate::sec::local_proxy::invalidate_proxy_policy_cache();
    let app_cap = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(win) = app_cap.get_window("main") {
            if let Ok(active) = apply_window_capture_protection(&win, want_capture) {
                if let Some(st) = app_cap.try_state::<AppState>() {
                    if let Ok(mut posture) = st.posture.write() {
                        posture.capture_protection_active = active;
                    }
                }
            }
        }
    });
    if let Ok(mut dns) = state.dns_cache.write() {
        dns.clear();
    }
    if let Ok(mut ext_guard) = state.extensions.write() {
        *ext_guard = loaded_exts;
    }
    if let Ok(mut posture) = state.posture.write() {
        posture.ram_key_locked = status.ram_locked || state.ram_cipher.is_ram_locked();
        posture.session_vault_active = status.session_encrypted;
        posture.usb_key_detected = status.usb_key_present;
        posture.vault_tpm_bound = status.tpm_bound;
        posture.vault_user_presence_bound = status.tpm_user_presence;
        posture.doh_engine_active = doh_on;
        posture.doh_killswitch_active = killswitch_on;
        posture.port_firewall_active = port_fw_on;
        posture.ssrf_guard_active = ssrf_on;
        posture.socks5_tunnel_active = socks_on;
        posture.ultra_anti_fp_active = ultra_fp_on;
        posture.wasm_blocked = wasm_on;
    }
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    *guard = Some(session);
    Ok(status)
}

#[tauri::command]
pub async fn vault_lock(webview: Webview, state: State<'_, AppState>) -> ZerionResult<VaultStatus> {
    assert_shell_caller(&webview)?;
    let _ = seal_active_session_snapshot(state.inner());
    let _ = wipe_clipboard_now();
    state.clear_pending_credential();
    {
        let mut guard = state
            .vault
            .write()
            .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
        *guard = None;
    }
    let _ = state.ram_cipher.rotate_key();
    if let Ok(mut posture) = state.posture.write() {
        posture.ram_key_locked = state.ram_cipher.is_ram_locked();
        posture.ram_key_rotations = state.ram_cipher.rotation_count();
    }
    Ok(status_locked())
}

#[tauri::command]
pub async fn vault_seal_session_now(
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<SessionVaultReport> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    seal_active_session_snapshot(state.inner())
        .ok_or_else(|| ZerionError::System("No active session to seal.".to_string()))
}

#[tauri::command]
pub async fn vault_change_password(
    new_passphrase: String,
    keyfile_b64: Option<String>,
    use_usb_key: Option<bool>,
    hardware_bound: Option<bool>,
    tpm_user_presence: Option<bool>,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    let pass_z = Zeroizing::new(new_passphrase);
    let kf_bytes = resolve_keyfile_material(keyfile_b64, use_usb_key)?;
    let (tpm_now, up_now) = {
        let mut guard = state
            .vault
            .write()
            .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
        let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
        let hw = hardware_bound.unwrap_or(session.hardware_bound);
        let up = tpm_user_presence.unwrap_or(session.tpm_user_presence);
        store::rekey_session(
            &state.ram_cipher,
            session,
            pass_z.as_str(),
            kf_bytes.as_deref().map(|v| v.as_slice()),
            hw,
            up,
        )?;
        (session.tpm_bound, session.tpm_user_presence)
    };
    if let Ok(mut p) = state.posture.write() {
        p.vault_tpm_bound = tpm_now;
        p.vault_user_presence_bound = up_now;
    }
    let _ = seal_active_session_snapshot(state.inner());
    Ok(())
}

#[tauri::command]
pub fn vault_list_credentials(
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Vec<CredentialView>> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let guard = state
        .vault
        .read()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_ref().ok_or(ZerionError::VaultLocked)?;
    let payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    let mut freq: HashMap<&str, usize> = HashMap::new();
    for c in &payload.credentials {
        if !c.password.is_empty() { *freq.entry(c.password.as_str()).or_insert(0) += 1; }
    }
    Ok(payload.credentials.iter().map(|c| {
        let reused = freq.get(c.password.as_str()).copied().unwrap_or(0) > 1;
        CredentialView::from_entry(c, reused)
    }).collect())
}

#[tauri::command]
pub fn vault_save_credential(
    input: CredentialInput,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<CredentialView> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
    let mut payload = store::open_payload_from_ram(&state.ram_cipher, session)?;

    let (norm_site, norm_url) = normalize_host_from_input(&input.url, &input.site);
    let final_site = if norm_site.trim().is_empty() {
        return Err(ZerionError::System("Site name is required.".to_string()));
    } else {
        norm_site.trim().to_string()
    };
    let ts = now_unix();
    let requested_id = input.id.filter(|s| !s.trim().is_empty());

    let parsed_new_totp = match input.totp_secret {
        Some(raw) if !raw.trim().is_empty() => {
            let extracted = extract_totp_secret(&raw);
            generate_totp_now(&extracted)
                .map_err(|_| ZerionError::Crypto("Invalid 2FA Base32 secret or otpauth URI.".to_string()))?;
            Some(extracted)
        }
        _ => None,
    };

    let clear_totp = input.clear_totp.unwrap_or(false);
    let clean_category = input
        .category
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty());

    let entry_id = if let Some(ref eid) = requested_id {
        if let Some(existing) = payload.credentials.iter_mut().find(|c| &c.id == eid) {
            existing.site = final_site;
            existing.url = norm_url;
            existing.username = input.username.trim().to_string();
            if let Some(new_pw) = input.password.filter(|p| !p.is_empty()) {
                if !existing.password.is_empty() && existing.password != new_pw {
                    existing.password_history.insert(
                        0,
                        PasswordHistoryEntry {
                            password: existing.password.clone(),
                            updated_at: existing.updated_at,
                        },
                    );
                    existing.password_history.truncate(5);
                }
                existing.password = new_pw;
            }
            if clear_totp {
                existing.totp_secret.clear();
            } else if let Some(tsec) = parsed_new_totp {
                existing.totp_secret = tsec;
            }
            if let Some(n) = input.notes {
                existing.notes = n;
            }
            if let Some(cat) = clean_category {
                existing.category = cat;
            }
            if let Some(fav) = input.favorite {
                existing.favorite = fav;
            }
            if existing.created_at == 0 {
                existing.created_at = existing.updated_at.max(ts);
            }
            existing.updated_at = ts;
            existing.id.clone()
        } else {
            let pw = input
                .password
                .filter(|p| !p.is_empty())
                .ok_or_else(|| ZerionError::System("Password is required.".to_string()))?;
            let id = eid.clone();
            payload.credentials.push(CredentialEntry {
                id: id.clone(),
                site: final_site,
                url: norm_url,
                username: input.username.trim().to_string(),
                password: pw,
                totp_secret: parsed_new_totp.unwrap_or_default(),
                notes: input.notes.unwrap_or_default(),
                updated_at: ts,
                category: clean_category.unwrap_or_else(|| "General".to_string()),
                favorite: input.favorite.unwrap_or(false),
                created_at: ts,
                password_history: Vec::new(),
            });
            id
        }
    } else {
        let pw = input
            .password
            .filter(|p| !p.is_empty())
            .ok_or_else(|| ZerionError::System("Password is required.".to_string()))?;
        let id = Uuid::new_v4().to_string();
        payload.credentials.push(CredentialEntry {
            id: id.clone(),
            site: final_site,
            url: norm_url,
            username: input.username.trim().to_string(),
            password: pw,
            totp_secret: parsed_new_totp.unwrap_or_default(),
            notes: input.notes.unwrap_or_default(),
            updated_at: ts,
            category: clean_category.unwrap_or_else(|| "General".to_string()),
            favorite: input.favorite.unwrap_or(false),
            created_at: ts,
            password_history: Vec::new(),
        });
        id
    };

    let mut freq: HashMap<&str, usize> = HashMap::new();
    for c in &payload.credentials {
        if !c.password.is_empty() {
            *freq.entry(c.password.as_str()).or_insert(0) += 1;
        }
    }
    let view = payload
        .credentials
        .iter()
        .find(|c| c.id == entry_id)
        .map(|c| {
            let reused = !c.password.is_empty() && freq.get(c.password.as_str()).copied().unwrap_or(0) > 1;
            CredentialView::from_entry(c, reused)
        })
        .ok_or_else(|| ZerionError::System("Saved entry unavailable.".to_string()))?;

    store::update_session_payload(&state.ram_cipher, session, &payload)?;
    Ok(view)
}

#[tauri::command]
pub fn vault_delete_credential(
    id: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
    let mut payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    payload.credentials.retain(|c| c.id != id);
    store::update_session_payload(&state.ram_cipher, session, &payload)
}

#[tauri::command]
pub fn vault_peek_credential_password(
    id: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<String> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let guard = state
        .vault
        .read()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_ref().ok_or(ZerionError::VaultLocked)?;
    let payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    let item = payload
        .credentials
        .iter()
        .find(|c| c.id == id)
        .ok_or_else(|| ZerionError::System("Entry not found.".to_string()))?;
    Ok(item.password.clone())
}

#[tauri::command]
pub fn vault_copy_credential_password(
    id: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<u64> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let ttl = state
        .settings
        .read()
        .map(|s| s.clipboard_ttl_secs)
        .unwrap_or(15);
    let secret = {
        let guard = state
            .vault
            .read()
            .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
        let session = guard.as_ref().ok_or(ZerionError::VaultLocked)?;
        let payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
        let item = payload
            .credentials
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| ZerionError::System("Entry not found.".to_string()))?;
        Zeroizing::new(item.password.clone())
    };
    copy_ephemeral((*secret).clone(), ttl)?;
    Ok(ttl)
}

#[tauri::command]
pub async fn vault_extract_credentials(
    format: String,
    save_to_downloads: bool,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<String> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let guard = state
        .vault
        .read()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_ref().ok_or(ZerionError::VaultLocked)?;
    let payload = store::open_payload_from_ram(&state.ram_cipher, session)?;

    let (output, ext) = match format.to_ascii_lowercase().as_str() {
        "csv" => {
            let mut csv = String::from("name,url,username,password,totp,notes\n");
            for c in &payload.credentials {
                let row = [
                    escape_csv(&c.site),
                    escape_csv(&c.url),
                    escape_csv(&c.username),
                    escape_csv(&c.password),
                    escape_csv(&c.totp_secret),
                    escape_csv(&c.notes),
                ]
                .join(",");
                csv.push_str(&row);
                csv.push('\n');
            }
            (Zeroizing::new(csv), "csv")
        }
        _ => {
            let json = serde_json::to_string_pretty(&payload.credentials)?;
            (Zeroizing::new(json), "json")
        }
    };

    if save_to_downloads {
        let dl = dirs::download_dir().unwrap_or_else(std::env::temp_dir);
        let file_path = dl.join(format!("zerion-credentials-{}.{}", now_unix(), ext));
        std::fs::write(&file_path, output.as_bytes())?;
        return Ok(file_path.to_string_lossy().to_string());
    }

    Ok((*output).clone())
}

fn escape_csv(val: &str) -> String {
    if val.contains(',') || val.contains('"') || val.contains('\n') {
        format!("\"{}\"", val.replace('"', "\"\""))
    } else {
        val.to_string()
    }
}

#[tauri::command]
pub fn vault_totp_code(
    id: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<TotpCode> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let guard = state
        .vault
        .read()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_ref().ok_or(ZerionError::VaultLocked)?;
    let payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    let item = payload
        .credentials
        .iter()
        .find(|c| c.id == id)
        .ok_or_else(|| ZerionError::System("Entry not found.".to_string()))?;
    generate_totp_now(&item.totp_secret)
}

#[tauri::command]
pub fn vault_health_audit(
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<VaultHealthReport> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let guard = state
        .vault
        .read()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_ref().ok_or(ZerionError::VaultLocked)?;
    let payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    Ok(audit_credentials(&payload.credentials))
}

#[tauri::command]
pub fn vault_copy_secret(
    value: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<u64> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let ttl = state
        .settings
        .read()
        .map(|s| s.clipboard_ttl_secs)
        .unwrap_or(15);
    copy_ephemeral(value, ttl)?;
    Ok(ttl)
}

#[tauri::command]
pub fn vault_generate_secret(
    options: GeneratorOptions,
    webview: Webview,
) -> ZerionResult<GeneratedSecret> {
    assert_shell_caller(&webview)?;
    Ok(generate_secret(&options))
}

#[tauri::command]
pub fn vault_list_bookmarks(
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Vec<BookmarkEntry>> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let guard = state
        .vault
        .read()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_ref().ok_or(ZerionError::VaultLocked)?;
    let payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    Ok(payload.bookmarks.clone())
}

#[tauri::command]
pub fn vault_add_bookmark(
    input: BookmarkInput,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<BookmarkEntry> {
    assert_shell_caller(&webview)?;
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
    let mut payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    let entry = BookmarkEntry {
        id: Uuid::new_v4().to_string(),
        title: input.title.trim().to_string(),
        url: input.url.trim().to_string(),
        folder: input
            .folder
            .filter(|f| !f.trim().is_empty())
            .unwrap_or_else(|| "General".to_string()),
        created_at: now_unix(),
    };
    payload.bookmarks.push(entry.clone());
    store::update_session_payload(&state.ram_cipher, session, &payload)?;
    Ok(entry)
}

#[tauri::command]
pub fn vault_delete_bookmark(
    id: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
    let mut payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    payload.bookmarks.retain(|b| b.id != id);
    store::update_session_payload(&state.ram_cipher, session, &payload)
}

#[tauri::command]
pub fn vault_list_notes(
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Vec<SecureNoteEntry>> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let guard = state
        .vault
        .read()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_ref().ok_or(ZerionError::VaultLocked)?;
    let payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    Ok(payload.notes.clone())
}

#[tauri::command]
pub fn vault_save_note(
    input: NoteInput,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<SecureNoteEntry> {
    assert_shell_caller(&webview)?;
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
    let mut payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    let entry = build_note(input.id, input.title, input.body);
    if let Some(existing) = payload.notes.iter_mut().find(|n| n.id == entry.id) {
        *existing = entry.clone();
    } else {
        payload.notes.push(entry.clone());
    }
    store::update_session_payload(&state.ram_cipher, session, &payload)?;
    Ok(entry)
}

#[tauri::command]
pub fn vault_delete_note(
    id: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
    let mut payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    payload.notes.retain(|n| n.id != id);
    store::update_session_payload(&state.ram_cipher, session, &payload)
}

#[tauri::command]
pub fn vault_export_offline_backup(
    backup_passphrase: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<String> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let pass_z = Zeroizing::new(backup_passphrase);
    let guard = state
        .vault
        .read()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_ref().ok_or(ZerionError::VaultLocked)?;
    let payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    export_encrypted_backup(&payload, pass_z.as_str())
}

#[tauri::command]
pub fn vault_import_offline_backup(
    raw_json: String,
    backup_passphrase: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<VaultStatus> {
    assert_shell_caller(&webview)?;
    let pass_z = Zeroizing::new(backup_passphrase);
    let imported = import_encrypted_backup(&raw_json, pass_z.as_str())?;
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
    store::update_session_payload(&state.ram_cipher, session, &imported)?;
    Ok(status_from_session(state.inner(), session))
}

#[tauri::command]
pub async fn vault_shred_all(webview: Webview, state: State<'_, AppState>) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    state.clear_pending_credential();
    {
        let mut guard = state
            .vault
            .write()
            .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
        *guard = None;
    }
    if let Ok(mut posture) = state.posture.write() {
        posture.ram_key_locked = state.ram_cipher.is_ram_locked();
        posture.session_vault_active = false;
        posture.vault_tpm_bound = false;
        posture.vault_user_presence_bound = false;
    }
    store::destroy_vault_file()
}

fn init_ram_only_inner(state: &AppState) -> ZerionResult<VaultStatus> {
    let current_settings = state
        .settings
        .read()
        .map_err(|_| ZerionError::System("settings lock poisoned".to_string()))?
        .clone();
    let current_exts = state
        .extensions
        .read()
        .map_err(|_| ZerionError::System("extensions lock poisoned".to_string()))?
        .clone();
    let payload = VaultPayload {
        credentials: Vec::new(),
        bookmarks: Vec::new(),
        notes: Vec::new(),
        extensions: current_exts,
        settings: current_settings,
    };
    let session = store::create_ram_only_vault(&state.ram_cipher, &payload)?;
    let status = status_from_session(state, &session);
    if let Ok(mut posture) = state.posture.write() {
        posture.ram_key_locked = status.ram_locked || state.ram_cipher.is_ram_locked();
    }
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    *guard = Some(session);
    Ok(status)
}

#[tauri::command]
pub fn vault_init_ram_only(
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<VaultStatus> {
    assert_shell_caller(&webview)?;
    init_ram_only_inner(state.inner())
}


#[tauri::command]
pub fn vault_toggle_favorite(
    id: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<bool> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
    let mut payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    let item = payload
        .credentials
        .iter_mut()
        .find(|c| c.id == id)
        .ok_or_else(|| ZerionError::System("Entry not found.".to_string()))?;
    item.favorite = !item.favorite;
    let next = item.favorite;
    store::update_session_payload(&state.ram_cipher, session, &payload)?;
    Ok(next)
}

#[tauri::command]
pub fn vault_copy_totp_code(
    id: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<(TotpCode, u64)> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let ttl = state
        .settings
        .read()
        .map(|s| s.clipboard_ttl_secs)
        .unwrap_or(15);
    let totp = {
        let guard = state
            .vault
            .read()
            .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
        let session = guard.as_ref().ok_or(ZerionError::VaultLocked)?;
        let payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
        let item = payload
            .credentials
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| ZerionError::System("Entry not found.".to_string()))?;
        generate_totp_now(&item.totp_secret)?
    };
    copy_ephemeral(totp.code.clone(), ttl)?;
    Ok((totp, ttl))
}

#[tauri::command]
pub fn vault_get_password_history(
    id: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Vec<PasswordHistoryView>> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let guard = state
        .vault
        .read()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_ref().ok_or(ZerionError::VaultLocked)?;
    let payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    let item = payload
        .credentials
        .iter()
        .find(|c| c.id == id)
        .ok_or_else(|| ZerionError::System("Entry not found.".to_string()))?;
    Ok(item
        .password_history
        .iter()
        .enumerate()
        .map(|(index, h)| PasswordHistoryView {
            index,
            updated_at: h.updated_at,
            strength: crate::vault::schema::score_password_strength(&h.password),
            length: h.password.chars().count(),
        })
        .collect())
}

#[tauri::command]
pub fn vault_restore_password_history(
    id: String,
    index: usize,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<CredentialView> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
    let mut payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    let ts = now_unix();
    {
        let item = payload
            .credentials
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| ZerionError::System("Entry not found.".to_string()))?;
        if index >= item.password_history.len() {
            return Err(ZerionError::System("History entry not found.".to_string()));
        }
        let mut chosen = item.password_history.remove(index);
        let prev_pw = std::mem::replace(&mut item.password, std::mem::take(&mut chosen.password));
        let prev_ts = item.updated_at;
        if !prev_pw.is_empty() && prev_pw != item.password {
            item.password_history.insert(
                0,
                PasswordHistoryEntry {
                    password: prev_pw,
                    updated_at: prev_ts,
                },
            );
            item.password_history.truncate(5);
        }
        item.updated_at = ts;
    }
    let mut freq: HashMap<&str, usize> = HashMap::new();
    for c in &payload.credentials {
        if !c.password.is_empty() {
            *freq.entry(c.password.as_str()).or_insert(0) += 1;
        }
    }
    let view = payload
        .credentials
        .iter()
        .find(|c| c.id == id)
        .map(|c| {
            let reused = !c.password.is_empty() && freq.get(c.password.as_str()).copied().unwrap_or(0) > 1;
            CredentialView::from_entry(c, reused)
        })
        .ok_or_else(|| ZerionError::System("Entry not found.".to_string()))?;
    store::update_session_payload(&state.ram_cipher, session, &payload)?;
    Ok(view)
}

#[tauri::command]
pub async fn vault_export_backup_file(
    backup_passphrase: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<String> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let pass_z = Zeroizing::new(backup_passphrase);
    let encoded = {
        let guard = state
            .vault
            .read()
            .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
        let session = guard.as_ref().ok_or(ZerionError::VaultLocked)?;
        let payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
        export_encrypted_backup(&payload, pass_z.as_str())?
    };
    let dl = dirs::download_dir().unwrap_or_else(std::env::temp_dir);
    let _ = std::fs::create_dir_all(&dl);
    let file_path = dl.join(format!("zerion-vault-backup-{}.zrn", now_unix()));
    std::fs::write(&file_path, encoded.as_bytes())?;
    Ok(file_path.to_string_lossy().to_string())
}

#[tauri::command]
pub async fn vault_import_backup_file(
    path: String,
    backup_passphrase: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<VaultStatus> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let trimmed = path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err(ZerionError::Io("Missing backup file path.".to_string()));
    }
    let file_path = Path::new(trimmed);
    if is_reparse_or_symlink(file_path) {
        return Err(ZerionError::Io("Refusing symlink backup path.".to_string()));
    }
    let raw_json = std::fs::read_to_string(file_path)?;
    let pass_z = Zeroizing::new(backup_passphrase);
    let imported = import_encrypted_backup(&raw_json, pass_z.as_str())?;
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
    store::update_session_payload(&state.ram_cipher, session, &imported)?;
    Ok(status_from_session(state.inner(), session))
}

#[tauri::command]
pub fn vault_import_csv(
    csv_text: String,
    overwrite_existing: Option<bool>,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<CsvImportReport> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let raw_z = Zeroizing::new(csv_text);
    if raw_z.len() > 25 * 1024 * 1024 {
        return Err(ZerionError::Io("CSV payload exceeds 25 MB limit.".to_string()));
    }
    let mut guard = state
        .vault
        .write()
        .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
    let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
    let mut payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
    let report = import_credentials_from_csv(raw_z.as_str(), &mut payload.credentials, overwrite_existing.unwrap_or(true));
    if report.imported > 0 || report.updated > 0 {
        store::update_session_payload(&state.ram_cipher, session, &payload)?;
    }
    Ok(report)
}

#[tauri::command]
pub async fn vault_import_csv_file(
    path: String,
    overwrite_existing: Option<bool>,
    shred_after: Option<bool>,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<CsvImportReport> {
    assert_shell_caller(&webview)?;
    state.touch_vault();
    let trimmed = path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err(ZerionError::Io("Missing CSV file path.".to_string()));
    }
    let file_path = Path::new(trimmed);
    if is_reparse_or_symlink(file_path) {
        return Err(ZerionError::Io("Refusing symlink CSV path.".to_string()));
    }
    let meta = std::fs::metadata(file_path)?;
    if !meta.is_file() {
        return Err(ZerionError::Io("Path is not a regular file.".to_string()));
    }
    if meta.len() > 25 * 1024 * 1024 {
        return Err(ZerionError::Io("CSV file exceeds 25 MB limit.".to_string()));
    }
    let raw_z = Zeroizing::new(std::fs::read_to_string(file_path)?);
    let mut report = {
        let mut guard = state
            .vault
            .write()
            .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
        let session = guard.as_mut().ok_or(ZerionError::VaultLocked)?;
        let mut payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
        let rep = import_credentials_from_csv(raw_z.as_str(), &mut payload.credentials, overwrite_existing.unwrap_or(true));
        if rep.imported > 0 || rep.updated > 0 {
            store::update_session_payload(&state.ram_cipher, session, &payload)?;
        }
        rep
    };
    if shred_after.unwrap_or(false) && (report.imported > 0 || report.updated > 0) && shred_file(file_path).is_ok() {
        report.shredded_source = true;
    }
    Ok(report)
}

#[tauri::command]
pub fn vault_get_pending_credential(
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Option<PendingCredentialMeta>> {
    assert_shell_caller(&webview)?;
    let now = std::time::Instant::now();
    let mut guard = state
        .pending_credential
        .write()
        .map_err(|_| ZerionError::System("pending lock poisoned".to_string()))?;
    if let Some(ref item) = *guard {
        if now >= item.expires_at {
            *guard = None;
            return Ok(None);
        }
        let mut meta = item.meta.clone();
        meta.vault_unlocked = state.vault.read().map(|v| v.is_some()).unwrap_or(false);
        meta.vault_exists = store::vault_exists();
        return Ok(Some(meta));
    }
    Ok(None)
}

#[tauri::command]
pub fn vault_peek_pending_password(
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<String> {
    assert_shell_caller(&webview)?;
    let guard = state
        .pending_credential
        .read()
        .map_err(|_| ZerionError::System("pending lock poisoned".to_string()))?;
    let pending = guard
        .as_ref()
        .ok_or_else(|| ZerionError::System("No pending credential.".to_string()))?;
    if std::time::Instant::now() >= pending.expires_at {
        return Err(ZerionError::System("Pending credential expired.".to_string()));
    }
    let pt = state.ram_cipher.open_bytes(&pending.sealed_password)?;
    String::from_utf8(pt.to_vec())
        .map_err(|_| ZerionError::Crypto("Invalid UTF-8 in pending secret".to_string()))
}

#[tauri::command]
pub async fn vault_save_pending_credential(
    username: Option<String>,
    password: Option<String>,
    site: Option<String>,
    master_passphrase: Option<String>,
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<VaultStatus> {
    assert_shell_caller(&webview)?;
    let has_pending = state
        .pending_credential
        .read()
        .map(|g| g.as_ref().map(|p| std::time::Instant::now() < p.expires_at).unwrap_or(false))
        .unwrap_or(false);
    if !has_pending {
        return Err(ZerionError::System("No pending credential to save.".to_string()));
    }

    let vault_is_open = state.vault.read().map(|v| v.is_some()).unwrap_or(false);
    if !vault_is_open {
        let pass_raw = master_passphrase
            .map(Zeroizing::new)
            .filter(|p| !p.is_empty())
            .ok_or(ZerionError::VaultLocked)?;
        let _op_guard = state.unlock_lock.lock().await;
        let usb_found = detect_usb_key().found;
        let kf_bytes = resolve_keyfile_material(None, Some(usb_found))?;
        let parts = if store::vault_exists() {
            let res = tokio::task::spawn_blocking(move || {
                store::unlock_existing_vault_parts(
                    pass_raw.as_str(),
                    kf_bytes.as_deref().map(|v| v.as_slice()),
                )
            })
            .await
            .map_err(|e| ZerionError::System(e.to_string()))?;
            match res {
                Ok(p) => {
                    state.failed_unlocks.store(0, Ordering::Relaxed);
                    p
                }
                Err(err) => {
                    let fails = state.failed_unlocks.fetch_add(1, Ordering::Relaxed) + 1;
                    tokio::time::sleep(Duration::from_millis((fails * 450).min(4500))).await;
                    return Err(err);
                }
            }
        } else {
            if pass_raw.len() < 8 {
                return Err(ZerionError::System("Master password must be at least 8 characters.".to_string()));
            }
            let current_settings = state
                .settings
                .read()
                .map_err(|_| ZerionError::System("settings lock poisoned".to_string()))?
                .clone();
            let current_exts = state
                .extensions
                .read()
                .map_err(|_| ZerionError::System("extensions lock poisoned".to_string()))?
                .clone();
            let payload = VaultPayload {
                credentials: Vec::new(),
                bookmarks: Vec::new(),
                notes: Vec::new(),
                extensions: current_exts,
                settings: current_settings,
            };
            tokio::task::spawn_blocking(move || {
                store::create_new_vault_parts(
                    pass_raw.as_str(),
                    kf_bytes.as_deref().map(|v| v.as_slice()),
                    true,
                    false,
                    payload,
                )
            })
            .await
            .map_err(|e| ZerionError::System(e.to_string()))??
        };
        let (session, loaded_payload) = store::build_session_from_parts(&state.ram_cipher, parts)?;
        let mut merged_settings = loaded_payload.settings.clone();
        if let Ok(cur_s) = state.settings.read() {
            if cur_s.theme_customized {
                merged_settings.theme = cur_s.theme.clone();
                merged_settings.theme_customized = true;
            }
            merged_settings.anti_capture = cur_s.anti_capture;
        }
        if let Ok(mut sg) = state.settings.write() {
            *sg = merged_settings;
        }
        let mut vg = state
            .vault
            .write()
            .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
        *vg = Some(session);
    }

    let (meta_copy, final_password) = {
        let pg = state
            .pending_credential
            .read()
            .map_err(|_| ZerionError::System("pending lock poisoned".to_string()))?;
        let pending = pg
            .as_ref()
            .ok_or_else(|| ZerionError::System("No pending credential to save.".to_string()))?;
        let pw = match password {
            Some(p) if !p.is_empty() => Zeroizing::new(p),
            _ => {
                let pt = state.ram_cipher.open_bytes(&pending.sealed_password)?;
                Zeroizing::new(
                    String::from_utf8(pt.to_vec())
                        .map_err(|_| ZerionError::Crypto("Invalid UTF-8 in pending secret".to_string()))?,
                )
            }
        };
        (pending.meta.clone(), pw)
    };

    let final_user = username
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| meta_copy.username.clone());
    let final_site = site
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| meta_copy.site.clone());
    let ts = now_unix();

    let status = {
        let mut vg = state
            .vault
            .write()
            .map_err(|_| ZerionError::System("vault lock poisoned".to_string()))?;
        let session = vg.as_mut().ok_or(ZerionError::VaultLocked)?;
        let mut payload = store::open_payload_from_ram(&state.ram_cipher, session)?;
        let existing_idx = meta_copy
            .existing_id
            .as_ref()
            .and_then(|eid| payload.credentials.iter().position(|c| &c.id == eid))
            .or_else(|| {
                payload.credentials.iter().position(|c| {
                    domain_matches(&c.url, &c.site, &meta_copy.host)
                        && c.username.eq_ignore_ascii_case(&final_user)
                })
            });
        if let Some(idx) = existing_idx {
            let item = &mut payload.credentials[idx];
            if !item.password.is_empty() && item.password != *final_password {
                item.password_history.insert(
                    0,
                    PasswordHistoryEntry {
                        password: item.password.clone(),
                        updated_at: item.updated_at,
                    },
                );
                item.password_history.truncate(5);
            }
            item.password = (*final_password).clone();
            if !final_site.is_empty() {
                item.site = final_site;
            }
            if !meta_copy.url.is_empty() {
                item.url = meta_copy.url.clone();
            }
            item.updated_at = ts;
        } else {
            payload.credentials.push(CredentialEntry {
                id: Uuid::new_v4().to_string(),
                site: final_site,
                url: meta_copy.url.clone(),
                username: final_user,
                password: (*final_password).clone(),
                totp_secret: String::new(),
                notes: String::new(),
                updated_at: ts,
                category: "General".to_string(),
                favorite: false,
                created_at: ts,
                password_history: Vec::new(),
            });
        }
        store::update_session_payload(&state.ram_cipher, session, &payload)?;
        status_from_session(state.inner(), session)
    };

    state.clear_pending_credential();
    let _ = app.emit("zerion://credential-prompt-cleared", ());
    Ok(status)
}

#[tauri::command]
pub fn vault_dismiss_pending_credential(
    never_for_site: Option<bool>,
    app: AppHandle,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    let taken = state.pending_credential.write().ok().and_then(|mut g| g.take());
    if never_for_site.unwrap_or(false) {
        if let Some(item) = taken {
            let domain_key = item.meta.site.trim().to_ascii_lowercase();
            if !domain_key.is_empty() {
                let updated_settings = {
                    let mut sg = state
                        .settings
                        .write()
                        .map_err(|_| ZerionError::System("settings lock poisoned".to_string()))?;
                    if !sg.never_save_domains.iter().any(|d| d.eq_ignore_ascii_case(&domain_key)) {
                        sg.never_save_domains.push(domain_key);
                    }
                    sg.clone()
                };
                let _ = save_persisted_settings(&updated_settings);
                if let Ok(mut vg) = state.vault.write() {
                    if let Some(session) = vg.as_mut() {
                        if let Ok(mut payload) = store::open_payload_from_ram(&state.ram_cipher, session) {
                            payload.settings = updated_settings;
                            let _ = store::update_session_payload(&state.ram_cipher, session, &payload);
                        }
                    }
                }
            }
        }
    }
    let _ = app.emit("zerion://credential-prompt-cleared", ());
    Ok(())
}

#[tauri::command]
pub fn vault_remove_never_domain(
    host: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Vec<String>> {
    assert_shell_caller(&webview)?;
    let target = host.trim().to_ascii_lowercase();
    let updated_settings = {
        let mut sg = state
            .settings
            .write()
            .map_err(|_| ZerionError::System("settings lock poisoned".to_string()))?;
        sg.never_save_domains.retain(|d| !d.eq_ignore_ascii_case(&target));
        sg.clone()
    };
    let _ = save_persisted_settings(&updated_settings);
    if let Ok(mut vg) = state.vault.write() {
        if let Some(session) = vg.as_mut() {
            if let Ok(mut payload) = store::open_payload_from_ram(&state.ram_cipher, session) {
                payload.settings = updated_settings.clone();
                let _ = store::update_session_payload(&state.ram_cipher, session, &payload);
            }
        }
    }
    Ok(updated_settings.never_save_domains)
}
