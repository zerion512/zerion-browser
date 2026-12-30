#![allow(dead_code)]
mod config;
mod crypto;
mod error;
mod extensions;
mod sec;
mod state;
mod vault;

use crate::config::SecSettings;
use crate::crypto::audit::audit_credentials;
use crate::crypto::backup::{export_encrypted_backup, import_encrypted_backup};
use crate::crypto::cipher::VAULT_VERSION_V8;
use crate::crypto::file_locker::{decrypt_local_file, encrypt_local_file};
use crate::crypto::generator::{generate_secret, GeneratorOptions};
use crate::crypto::integrity::compute_self_integrity;
use crate::crypto::ram_vault::RamCipherEngine;
use crate::crypto::totp::generate_totp_now;
use crate::error::{ZerionError, ZerionResult};
use crate::sec::clipboard::{copy_ephemeral, wipe_clipboard_now};
use crate::sec::process_dacl::apply_process_dacl_hardening;
use crate::sec::usb_key::{create_usb_keyfile, detect_usb_key, read_usb_key_bytes, read_usb_key_from_drive};
use crate::sec::vpn_probe::probe_vpn_offline;
use crate::state::VaultSession;
use crate::vault::csv_import::{extract_totp_secret, import_credentials_from_csv, normalize_host_from_input};
use crate::vault::notes::build_note;
use crate::vault::schema::{
    BookmarkEntry, CredentialEntry, CredentialView, PasswordHistoryEntry, VaultPayload, VaultStatus,
};
use crate::vault::store::{
    build_session_from_parts, create_new_vault_parts, create_ram_only_vault, destroy_vault_file,
    open_payload_from_ram, rekey_session, unlock_existing_vault_parts, update_session_payload,
    vault_exists,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_NATIVE_MSG_BYTES: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct NativeRequest {
    id: Option<String>,
    cmd: String,
    #[serde(default)]
    payload: Value,
}

#[derive(Serialize)]
struct NativeResponse {
    id: Option<String>,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

struct HostRuntime {
    ram: RamCipherEngine,
    session: Option<VaultSession>,
    auto_lock_minutes: u64,
    clipboard_ttl_secs: u64,
}

impl HostRuntime {
    fn new() -> Self {
        Self {
            ram: RamCipherEngine::new(),
            session: None,
            auto_lock_minutes: 5,
            clipboard_ttl_secs: 15,
        }
    }

    fn enforce_auto_lock(&mut self) {
        if self.auto_lock_minutes == 0 {
            return;
        }
        if let Some(sess) = &self.session {
            if sess.last_activity.elapsed() > Duration::from_secs(self.auto_lock_minutes * 60) {
                self.session = None;
            }
        }
    }

    fn touch(&mut self) {
        if let Some(sess) = &mut self.session {
            sess.last_activity = Instant::now();
        }
    }

    fn require_payload(&mut self) -> ZerionResult<VaultPayload> {
        self.enforce_auto_lock();
        let sess = self.session.as_ref().ok_or(ZerionError::VaultLocked)?;
        let payload = open_payload_from_ram(&self.ram, sess)?;
        self.touch();
        Ok(payload)
    }

    fn save_payload(&mut self, payload: &VaultPayload) -> ZerionResult<()> {
        let sess = self.session.as_mut().ok_or(ZerionError::VaultLocked)?;
        self.auto_lock_minutes = payload.settings.auto_lock_minutes;
        self.clipboard_ttl_secs = payload.settings.clipboard_ttl_secs.clamp(5, 120);
        update_session_payload(&self.ram, sess, payload)
    }

    fn status(&mut self) -> VaultStatus {
        self.enforce_auto_lock();
        let usb = detect_usb_key();
        match &self.session {
            Some(s) => VaultStatus {
                exists: vault_exists(),
                unlocked: true,
                credential_count: s.credential_count,
                bookmark_count: s.bookmark_count,
                note_count: s.note_count,
                ram_locked: self.ram.is_ram_locked(),
                ram_sealed: true,
                keyfile_bound: s.keyfile_bound,
                hardware_bound: s.hardware_bound,
                tpm_bound: s.tpm_bound,
                tpm_user_presence: s.tpm_user_presence,
                ram_only: s.ram_only,
                session_encrypted: false,
                usb_key_present: usb.found,
                cipher_version: VAULT_VERSION_V8,
            },
            None => VaultStatus {
                exists: vault_exists(),
                unlocked: false,
                credential_count: 0,
                bookmark_count: 0,
                note_count: 0,
                ram_locked: self.ram.is_ram_locked(),
                ram_sealed: false,
                keyfile_bound: false,
                hardware_bound: false,
                tpm_bound: false,
                tpm_user_presence: false,
                ram_only: false,
                session_encrypted: false,
                usb_key_present: usb.found,
                cipher_version: VAULT_VERSION_V8,
            },
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_optional_keyfile(payload: &Value) -> ZerionResult<Option<Zeroizing<Vec<u8>>>> {
    let use_usb = payload.get("use_usb_key").and_then(Value::as_bool).unwrap_or(false);
    if use_usb {
        let bytes = read_usb_key_bytes()?;
        return Ok(Some(bytes));
    }
    if let Some(path) = payload.get("keyfile_path").and_then(Value::as_str) {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            let bytes = std::fs::read(trimmed)?;
            if bytes.is_empty() {
                return Err(ZerionError::Crypto("keyfile is empty".to_string()));
            }
            return Ok(Some(Zeroizing::new(bytes)));
        }
    }
    Ok(None)
}

fn build_credential_views(creds: &[CredentialEntry]) -> Vec<CredentialView> {
    let mut pw_counts: HashMap<&str, usize> = HashMap::new();
    for c in creds {
        if !c.password.is_empty() {
            *pw_counts.entry(c.password.as_str()).or_insert(0) += 1;
        }
    }
    creds
        .iter()
        .map(|c| {
            let reused = !c.password.is_empty() && pw_counts.get(c.password.as_str()).copied().unwrap_or(0) > 1;
            CredentialView::from_entry(c, reused)
        })
        .collect()
}

fn handle_request(rt: &mut HostRuntime, req: NativeRequest) -> ZerionResult<Value> {
    match req.cmd.as_str() {
        "ping" => Ok(json!({
            "pong": true,
            "version": env!("CARGO_PKG_VERSION"),
            "engine": "gecko-native-vault-host",
            "offline_only": true,
            "vault_path": crate::config::vault_file_path().to_string_lossy()
        })),
        "vpn_probe" => Ok(serde_json::to_value(probe_vpn_offline())?),
        "vault_status" => Ok(serde_json::to_value(rt.status())?),
        "vault_create" => {
            let overwrite = req.payload.get("overwrite").and_then(Value::as_bool).unwrap_or(false);
            if vault_exists() && !overwrite {
                return Err(ZerionError::System("A vault already exists. Unlock it instead.".to_string()));
            }
            let pass = Zeroizing::new(
                req.payload
                    .get("passphrase")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            if pass.len() < 8 {
                return Err(ZerionError::Crypto("master passphrase must be at least 8 characters".to_string()));
            }
            let hw = req.payload.get("hardware_bound").and_then(Value::as_bool).unwrap_or(true);
            let up = req.payload.get("user_presence").and_then(Value::as_bool).unwrap_or(false);
            let kf = read_optional_keyfile(&req.payload)?;
            let parts = create_new_vault_parts(&pass, kf.as_deref().map(|v| v.as_slice()), hw, up, VaultPayload::default())?;
            let (sess, vp) = build_session_from_parts(&rt.ram, parts)?;
            rt.auto_lock_minutes = vp.settings.auto_lock_minutes;
            rt.clipboard_ttl_secs = vp.settings.clipboard_ttl_secs.clamp(5, 120);
            rt.session = Some(sess);
            Ok(serde_json::to_value(rt.status())?)
        }
        "vault_unlock" => {
            let pass = Zeroizing::new(
                req.payload
                    .get("passphrase")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            let kf = read_optional_keyfile(&req.payload)?;
            let parts = unlock_existing_vault_parts(&pass, kf.as_deref().map(|v| v.as_slice()))?;
            let (sess, vp) = build_session_from_parts(&rt.ram, parts)?;
            rt.auto_lock_minutes = vp.settings.auto_lock_minutes;
            rt.clipboard_ttl_secs = vp.settings.clipboard_ttl_secs.clamp(5, 120);
            rt.session = Some(sess);
            Ok(serde_json::to_value(rt.status())?)
        }
        "vault_unlock_ram_only" => {
            let sess = create_ram_only_vault(&rt.ram, &VaultPayload::default())?;
            rt.session = Some(sess);
            Ok(serde_json::to_value(rt.status())?)
        }
        "vault_lock" => {
            rt.session = None;
            let _ = wipe_clipboard_now();
            Ok(serde_json::to_value(rt.status())?)
        }
        "vault_destroy" => {
            let confirm = req.payload.get("confirm").and_then(Value::as_str).unwrap_or("");
            if confirm != "DESTROY" {
                return Err(ZerionError::Crypto("confirmation string DESTROY required".to_string()));
            }
            rt.session = None;
            let _ = wipe_clipboard_now();
            destroy_vault_file()?;
            Ok(serde_json::to_value(rt.status())?)
        }
        "vault_rekey" => {
            rt.enforce_auto_lock();
            let sess = rt.session.as_mut().ok_or(ZerionError::VaultLocked)?;
            if sess.ram_only || !vault_exists() {
                return Err(ZerionError::System("Save a vault first before rekeying.".to_string()));
            }
            let new_pass = Zeroizing::new(
                req.payload
                    .get("new_passphrase")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            if new_pass.len() < 8 {
                return Err(ZerionError::Crypto("new passphrase must be at least 8 characters".to_string()));
            }
            let hw = req.payload.get("hardware_bound").and_then(Value::as_bool).unwrap_or(sess.hardware_bound);
            let up = req.payload.get("user_presence").and_then(Value::as_bool).unwrap_or(sess.tpm_user_presence);
            let kf = read_optional_keyfile(&req.payload)?;
            rekey_session(&rt.ram, sess, &new_pass, kf.as_deref().map(|v| v.as_slice()), hw, up)?;
            Ok(serde_json::to_value(rt.status())?)
        }
        "cred_list" => {
            let vp = rt.require_payload()?;
            Ok(serde_json::to_value(build_credential_views(&vp.credentials))?)
        }
        "cred_match_url" => {
            let vp = rt.require_payload()?;
            let target = req.payload.get("url").and_then(Value::as_str).unwrap_or("");
            let (host, _) = normalize_host_from_input(target, "");
            if host.is_empty() {
                return Ok(json!([]));
            }
            let matched: Vec<CredentialEntry> = vp
                .credentials
                .iter()
                .filter(|c| {
                    let (ch, _) = normalize_host_from_input(&c.url, &c.site);
                    !ch.is_empty()
                        && (ch == host
                            || host.ends_with(&format!(".{}", ch))
                            || ch.ends_with(&format!(".{}", host)))
                })
                .cloned()
                .collect();
            Ok(serde_json::to_value(build_credential_views(&matched))?)
        }
        "cred_reveal" => {
            let vp = rt.require_payload()?;
            let id = req.payload.get("id").and_then(Value::as_str).unwrap_or("");
            let cred = vp
                .credentials
                .iter()
                .find(|c| c.id == id)
                .ok_or_else(|| ZerionError::Crypto("credential not found".to_string()))?;
            Ok(json!({
                "id": cred.id,
                "username": cred.username,
                "password": cred.password,
                "totp_secret": cred.totp_secret
            }))
        }
        "cred_copy_secret" => {
            let vp = rt.require_payload()?;
            let id = req.payload.get("id").and_then(Value::as_str).unwrap_or("");
            let field = req.payload.get("field").and_then(Value::as_str).unwrap_or("password");
            let cred = vp
                .credentials
                .iter()
                .find(|c| c.id == id)
                .ok_or_else(|| ZerionError::Crypto("credential not found".to_string()))?;
            let val = match field {
                "username" => cred.username.clone(),
                "totp" => generate_totp_now(&cred.totp_secret)?.code,
                _ => cred.password.clone(),
            };
            copy_ephemeral(val, rt.clipboard_ttl_secs)?;
            Ok(json!({ "copied": true, "ttl_secs": rt.clipboard_ttl_secs }))
        }
        "cred_totp" => {
            let vp = rt.require_payload()?;
            let id = req.payload.get("id").and_then(Value::as_str).unwrap_or("");
            let cred = vp
                .credentials
                .iter()
                .find(|c| c.id == id)
                .ok_or_else(|| ZerionError::Crypto("credential not found".to_string()))?;
            let totp = generate_totp_now(&cred.totp_secret)?;
            Ok(serde_json::to_value(totp)?)
        }
        "cred_save" => {
            let mut vp = rt.require_payload()?;
            let id_opt = req.payload.get("id").and_then(Value::as_str).filter(|s| !s.trim().is_empty());
            let site_raw = req.payload.get("site").and_then(Value::as_str).unwrap_or("");
            let url_raw = req.payload.get("url").and_then(Value::as_str).unwrap_or("");
            let (norm_site, norm_url) = normalize_host_from_input(url_raw, site_raw);
            if norm_site.trim().is_empty() && norm_url.trim().is_empty() {
                return Err(ZerionError::Crypto("site or url is required".to_string()));
            }
            let username = req.payload.get("username").and_then(Value::as_str).unwrap_or("").trim().to_string();
            let password = req.payload.get("password").and_then(Value::as_str).unwrap_or("").to_string();
            let totp_secret = extract_totp_secret(req.payload.get("totp_secret").and_then(Value::as_str).unwrap_or(""));
            let notes = req.payload.get("notes").and_then(Value::as_str).unwrap_or("").to_string();
            let category = req.payload.get("category").and_then(Value::as_str).unwrap_or("General").trim().to_string();
            let favorite = req.payload.get("favorite").and_then(Value::as_bool).unwrap_or(false);
            let now = now_unix();

            if let Some(existing_id) = id_opt {
                if let Some(item) = vp.credentials.iter_mut().find(|c| c.id == existing_id) {
                    if !item.password.is_empty() && item.password != password {
                        item.password_history.push(PasswordHistoryEntry {
                            password: item.password.clone(),
                            updated_at: item.updated_at,
                        });
                        if item.password_history.len() > 10 {
                            item.password_history.remove(0);
                        }
                    }
                    item.site = if norm_site.is_empty() { site_raw.trim().to_string() } else { norm_site };
                    item.url = if norm_url.is_empty() { url_raw.trim().to_string() } else { norm_url };
                    item.username = username;
                    item.password = password;
                    item.totp_secret = totp_secret;
                    item.notes = notes;
                    item.category = if category.is_empty() { "General".to_string() } else { category };
                    item.favorite = favorite;
                    item.updated_at = now;
                } else {
                    return Err(ZerionError::Crypto("credential id not found".to_string()));
                }
            } else {
                vp.credentials.push(CredentialEntry {
                    id: Uuid::new_v4().to_string(),
                    site: if norm_site.is_empty() { site_raw.trim().to_string() } else { norm_site },
                    url: if norm_url.is_empty() { url_raw.trim().to_string() } else { norm_url },
                    username,
                    password,
                    totp_secret,
                    notes,
                    updated_at: now,
                    created_at: now,
                    category: if category.is_empty() { "General".to_string() } else { category },
                    favorite,
                    password_history: Vec::new(),
                });
            }
            rt.save_payload(&vp)?;
            Ok(serde_json::to_value(build_credential_views(&vp.credentials))?)
        }
        "cred_delete" => {
            let mut vp = rt.require_payload()?;
            let id = req.payload.get("id").and_then(Value::as_str).unwrap_or("");
            vp.credentials.retain(|c| c.id != id);
            rt.save_payload(&vp)?;
            Ok(serde_json::to_value(build_credential_views(&vp.credentials))?)
        }
        "cred_audit" => {
            let vp = rt.require_payload()?;
            Ok(serde_json::to_value(audit_credentials(&vp.credentials))?)
        }
        "cred_generate" => {
            let opts: GeneratorOptions = serde_json::from_value(req.payload.clone()).unwrap_or_else(|_| GeneratorOptions {
                length: 24,
                uppercase: true,
                lowercase: true,
                digits: true,
                symbols: true,
                passphrase_mode: false,
                word_count: 6,
            });
            Ok(serde_json::to_value(generate_secret(&opts))?)
        }
        "cred_import_csv" => {
            let mut vp = rt.require_payload()?;
            let csv_text = req.payload.get("csv_text").and_then(Value::as_str).unwrap_or("");
            let overwrite = req.payload.get("overwrite").and_then(Value::as_bool).unwrap_or(false);
            let report = import_credentials_from_csv(csv_text, &mut vp.credentials, overwrite);
            rt.save_payload(&vp)?;
            Ok(serde_json::to_value(report)?)
        }
        "note_list" => {
            let vp = rt.require_payload()?;
            Ok(serde_json::to_value(&vp.notes)?)
        }
        "note_save" => {
            let mut vp = rt.require_payload()?;
            let id_opt = req.payload.get("id").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string);
            let title = req.payload.get("title").and_then(Value::as_str).unwrap_or("").to_string();
            let body = req.payload.get("body").and_then(Value::as_str).unwrap_or("").to_string();
            let note = build_note(id_opt.clone(), title, body);
            if let Some(eid) = id_opt {
                if let Some(pos) = vp.notes.iter().position(|n| n.id == eid) {
                    vp.notes[pos] = note;
                } else {
                    vp.notes.push(note);
                }
            } else {
                vp.notes.push(note);
            }
            rt.save_payload(&vp)?;
            Ok(serde_json::to_value(&vp.notes)?)
        }
        "note_delete" => {
            let mut vp = rt.require_payload()?;
            let id = req.payload.get("id").and_then(Value::as_str).unwrap_or("");
            vp.notes.retain(|n| n.id != id);
            rt.save_payload(&vp)?;
            Ok(serde_json::to_value(&vp.notes)?)
        }
        "bookmark_list" => {
            let vp = rt.require_payload()?;
            Ok(serde_json::to_value(&vp.bookmarks)?)
        }
        "bookmark_save" => {
            let mut vp = rt.require_payload()?;
            let title = req.payload.get("title").and_then(Value::as_str).unwrap_or("").trim().to_string();
            let url = req.payload.get("url").and_then(Value::as_str).unwrap_or("").trim().to_string();
            let folder = req.payload.get("folder").and_then(Value::as_str).unwrap_or("General").trim().to_string();
            vp.bookmarks.push(BookmarkEntry {
                id: Uuid::new_v4().to_string(),
                title,
                url,
                folder,
                created_at: now_unix(),
            });
            rt.save_payload(&vp)?;
            Ok(serde_json::to_value(&vp.bookmarks)?)
        }
        "bookmark_delete" => {
            let mut vp = rt.require_payload()?;
            let id = req.payload.get("id").and_then(Value::as_str).unwrap_or("");
            vp.bookmarks.retain(|b| b.id != id);
            rt.save_payload(&vp)?;
            Ok(serde_json::to_value(&vp.bookmarks)?)
        }
        "backup_export" => {
            let vp = rt.require_payload()?;
            let pass = Zeroizing::new(req.payload.get("passphrase").and_then(Value::as_str).unwrap_or("").to_string());
            if pass.len() < 8 {
                return Err(ZerionError::Crypto("backup passphrase must be at least 8 characters".to_string()));
            }
            let blob = export_encrypted_backup(&vp, &pass)?;
            Ok(json!({ "backup_json": blob }))
        }
        "backup_import" => {
            let mut vp = rt.require_payload()?;
            let raw = req.payload.get("backup_json").and_then(Value::as_str).unwrap_or("");
            let pass = Zeroizing::new(req.payload.get("passphrase").and_then(Value::as_str).unwrap_or("").to_string());
            let mut imported = import_encrypted_backup(raw, &pass)?;
            let mut added = 0usize;
            for c in std::mem::take(&mut imported.credentials) {
                if !vp.credentials.iter().any(|e| e.id == c.id) {
                    vp.credentials.push(c);
                    added += 1;
                }
            }
            for n in std::mem::take(&mut imported.notes) {
                if !vp.notes.iter().any(|e| e.id == n.id) {
                    vp.notes.push(n);
                }
            }
            for b in std::mem::take(&mut imported.bookmarks) {
                if !vp.bookmarks.iter().any(|e| e.id == b.id) {
                    vp.bookmarks.push(b);
                }
            }
            rt.save_payload(&vp)?;
            Ok(json!({ "imported_credentials": added, "total_credentials": vp.credentials.len() }))
        }
        "file_encrypt" => {
            let path = req.payload.get("path").and_then(Value::as_str).unwrap_or("");
            let pass = Zeroizing::new(req.payload.get("passphrase").and_then(Value::as_str).unwrap_or("").to_string());
            let shred = req.payload.get("shred_source").and_then(Value::as_bool).unwrap_or(false);
            Ok(serde_json::to_value(encrypt_local_file(path, &pass, shred)?)?)
        }
        "file_decrypt" => {
            let path = req.payload.get("path").and_then(Value::as_str).unwrap_or("");
            let pass = Zeroizing::new(req.payload.get("passphrase").and_then(Value::as_str).unwrap_or("").to_string());
            Ok(serde_json::to_value(decrypt_local_file(path, &pass)?)?)
        }
        "usb_status" => Ok(serde_json::to_value(detect_usb_key())?),
        "usb_create" => {
            let drive = req.payload.get("drive").and_then(Value::as_str).unwrap_or("");
            let overwrite = req.payload.get("overwrite").and_then(Value::as_bool).unwrap_or(false);
            Ok(serde_json::to_value(create_usb_keyfile(drive, overwrite)?)?)
        }
        "vault_bind_usb" => {
            rt.enforce_auto_lock();
            let sess = rt.session.as_mut().ok_or(ZerionError::VaultLocked)?;
            if sess.ram_only || !vault_exists() {
                return Err(ZerionError::System("USB binding requires a saved vault (not RAM-only).".to_string()));
            }
            let pass = Zeroizing::new(
                req.payload
                    .get("passphrase")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            if pass.len() < 8 {
                return Err(ZerionError::Crypto("master passphrase must be at least 8 characters".to_string()));
            }
            let drive = req.payload.get("drive").and_then(Value::as_str).unwrap_or("");
            let create_if_missing = req.payload.get("create_if_missing").and_then(Value::as_bool).unwrap_or(true);
            let hw = req.payload.get("hardware_bound").and_then(Value::as_bool).unwrap_or(sess.hardware_bound);
            let up = req.payload.get("user_presence").and_then(Value::as_bool).unwrap_or(sess.tpm_user_presence);
            let key_bytes = match read_usb_key_from_drive(drive) {
                Ok((_, bytes)) => bytes,
                Err(_) if create_if_missing => {
                    let st = create_usb_keyfile(drive, false)?;
                    let (_, bytes) = read_usb_key_from_drive(&st.drive)?;
                    bytes
                }
                Err(e) => return Err(e),
            };
            rekey_session(&rt.ram, sess, &pass, Some(key_bytes.as_slice()), hw, up)?;
            Ok(json!({ "vault": rt.status(), "usb": detect_usb_key() }))
        }
        "vault_unbind_usb" => {
            rt.enforce_auto_lock();
            let sess = rt.session.as_mut().ok_or(ZerionError::VaultLocked)?;
            if sess.ram_only || !vault_exists() {
                return Err(ZerionError::System("USB binding requires a saved vault (not RAM-only).".to_string()));
            }
            let pass = Zeroizing::new(
                req.payload
                    .get("passphrase")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            );
            if pass.len() < 8 {
                return Err(ZerionError::Crypto("master passphrase must be at least 8 characters".to_string()));
            }
            let hw = req.payload.get("hardware_bound").and_then(Value::as_bool).unwrap_or(sess.hardware_bound);
            let up = req.payload.get("user_presence").and_then(Value::as_bool).unwrap_or(sess.tpm_user_presence);
            rekey_session(&rt.ram, sess, &pass, None, hw, up)?;
            Ok(json!({ "vault": rt.status(), "usb": detect_usb_key() }))
        }
        "clipboard_wipe" => {
            wipe_clipboard_now()?;
            Ok(json!({ "wiped": true }))
        }
        "settings_get" => {
            let vp = rt.require_payload()?;
            Ok(serde_json::to_value(&vp.settings)?)
        }
        "settings_save" => {
            let mut vp = rt.require_payload()?;
            let next: SecSettings = serde_json::from_value(req.payload.clone())?;
            vp.settings = next;
            rt.save_payload(&vp)?;
            Ok(serde_json::to_value(&vp.settings)?)
        }
        "self_integrity" => Ok(serde_json::to_value(compute_self_integrity())?),
        other => Err(ZerionError::System(format!("unknown native command: {}", other))),
    }
}

fn read_native_message<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MSG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid native message length: {}", len),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn write_native_message<W: Write>(writer: &mut W, resp: &NativeResponse) -> io::Result<()> {
    let bytes = serde_json::to_vec(resp)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let len = (bytes.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(&bytes)?;
    writer.flush()
}

fn main() {
    let _ = apply_process_dacl_hardening();
    let mut rt = HostRuntime::new();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    while let Ok(Some(raw)) = read_native_message(&mut reader) {
        let resp = match serde_json::from_slice::<NativeRequest>(&raw) {
            Ok(req) => {
                let id = req.id.clone();
                match handle_request(&mut rt, req) {
                    Ok(data) => NativeResponse { id, ok: true, data: Some(data), error: None },
                    Err(e) => NativeResponse { id, ok: false, data: None, error: Some(e.to_string()) },
                }
            }
            Err(e) => NativeResponse {
                id: None,
                ok: false,
                data: None,
                error: Some(format!("malformed request: {}", e)),
            },
        };
        if write_native_message(&mut writer, &resp).is_err() {
            break;
        }
    }
    rt.session = None;
    let _ = wipe_clipboard_now();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_framing_roundtrip() {
        let resp = NativeResponse {
            id: Some("1".to_string()),
            ok: true,
            data: Some(json!({"pong": true})),
            error: None,
        };
        let mut wire = Vec::new();
        write_native_message(&mut wire, &resp).unwrap();
        let mut cur = io::Cursor::new(wire);
        let raw = read_native_message(&mut cur).unwrap().unwrap();
        let parsed: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["data"]["pong"], true);
    }

    #[test]
    fn ping_and_ram_vault_flow() {
        let mut rt = HostRuntime::new();
        let p = handle_request(&mut rt, NativeRequest { id: None, cmd: "ping".into(), payload: json!({}) }).unwrap();
        assert_eq!(p["pong"], true);
        assert_eq!(p["offline_only"], true);
        let st = handle_request(&mut rt, NativeRequest { id: None, cmd: "vault_unlock_ram_only".into(), payload: json!({}) }).unwrap();
        assert_eq!(st["unlocked"], true);
        assert_eq!(st["ram_only"], true);
        let saved = handle_request(&mut rt, NativeRequest {
            id: None,
            cmd: "cred_save".into(),
            payload: json!({
                "site": "example.org",
                "url": "https://example.org/login",
                "username": "alice",
                "password": "S!9xK#2pQ8vL4mR7wZ",
                "totp_secret": "JBSWY3DPEHPK3PXP"
            }),
        }).unwrap();
        assert_eq!(saved.as_array().unwrap().len(), 1);
        let id = saved[0]["id"].as_str().unwrap().to_string();
        let totp = handle_request(&mut rt, NativeRequest { id: None, cmd: "cred_totp".into(), payload: json!({"id": id}) }).unwrap();
        assert_eq!(totp["code"].as_str().unwrap().len(), 6);
    }
}
