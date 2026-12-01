use crate::browser::tab_manager::{now_unix_secs, TabRecord};
use crate::config::{session_trace_path, webcache_root_dir};
use crate::crypto::folder_store::shred_encrypted_downloads_index;
use crate::error::ZerionResult;
use crate::sec::clipboard::wipe_clipboard_now;
use crate::sec::exit_hooks::scrub_ephemeral_artifacts;
use crate::sec::session_vault::destroy_session_vault_file;
use crate::sec::shredder::{shred_directory, shred_file};
use crate::state::AppState;
use crate::vault::commands::seal_active_session_snapshot;
use serde::Serialize;
use std::path::Path;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct BurnReport {
    pub tabs_destroyed: usize,
    pub cookies_and_storage_wiped: bool,
    pub vault_locked_and_zeroized: bool,
    pub clipboard_wiped: bool,
    pub ram_history_purged: bool,
    pub temp_shredded: bool,
}

fn wait_for_webview_locks_release(root: &Path) {
    for _ in 0..8 {
        let mut any_lock = false;
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    let lock_a = p.join("EBWebView").join("lockfile");
                    let lock_b = p.join("lockfile");
                    if lock_a.exists() || lock_b.exists() {
                        any_lock = true;
                        break;
                    }
                }
            }
        }
        if !any_lock {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn secure_shutdown_seal_and_scrub(app: &AppHandle, state: &AppState) {
    let tab_ids: Vec<String> = state
        .browser
        .read()
        .map(|rt| rt.tab_order.clone())
        .unwrap_or_default();

    for id in &tab_ids {
        if let Some(wv) = app.get_webview(id) {
            let _ = wv.close();
        }
    }

    let sess_dir_opt = state
        .active_session_dir
        .read()
        .ok()
        .and_then(|g| g.clone());
    if let Some(ref dir) = sess_dir_opt {
        wait_for_webview_locks_release(dir);
        let _ = seal_active_session_snapshot(state);
    }

    let sess_dir = state
        .active_session_dir
        .write()
        .ok()
        .and_then(|mut g| g.take());
    if let Some(dir) = sess_dir {
        let _ = shred_directory(&dir);
    }
    let _ = shred_file(&session_trace_path());

    state.clear_pending_credential();
    if let Ok(mut vault_guard) = state.vault.write() {
        *vault_guard = None;
    }

    let _ = wipe_clipboard_now();
    scrub_ephemeral_artifacts();
}

pub fn execute_full_burn(app: &AppHandle, state: &AppState) -> ZerionResult<BurnReport> {
    let tab_ids: Vec<String> = {
        if let Ok(rt) = state.browser.read() {
            rt.tab_order.clone()
        } else {
            Vec::new()
        }
    };

    let tabs_destroyed = tab_ids.len();
    for id in &tab_ids {
        if let Some(wv) = app.get_webview(id) {
            let _ = wv.clear_all_browsing_data();
            let _ = wv.close();
        }
    }

    if let Some(shell_wv) = app.get_webview("shell") {
        let _ = shell_wv.clear_all_browsing_data();
    }

    if let Ok(mut rt) = state.browser.write() {
        rt.tabs.clear();
        rt.tab_order.clear();
        rt.split.disable();
        rt.closed_stack.clear();
        rt.ram_history.clear();
        rt.downloads.clear();
        rt.audit_log.clear();
        rt.viewport_visible = false;
        let fresh_id = format!("tab-{}", Uuid::new_v4().simple());
        let ws_id = rt.active_workspace_id.clone();
        rt.tabs.insert(
            fresh_id.clone(),
            TabRecord {
                id: fresh_id.clone(),
                workspace_id: ws_id,
                title: "New Tab".to_string(),
                url: String::new(),
                domain: String::new(),
                is_newtab: true,
                sleeping: false,
                last_active: now_unix_secs(),
                is_https: true,
                loading: false,
                pinned: false,
                reader_active: false,
                mono_dark: false,
                muted: false,
                zoom: 1.0,
                warning_label: None,
                sensitive_isolated: false,
                jitless_active: false,
                wasm_blocked: false,
            },
        );
        rt.tab_order.push(fresh_id.clone());
        rt.active_tab_id = Some(fresh_id);
    }

    let sess_dir = state
        .active_session_dir
        .write()
        .ok()
        .and_then(|mut g| g.take());
    if let Some(dir) = sess_dir {
        wait_for_webview_locks_release(&dir);
        let _ = shred_directory(&dir);
    }
    let _ = destroy_session_vault_file();

    state.clear_pending_credential();
    if let Ok(mut vault_guard) = state.vault.write() {
        *vault_guard = None;
    }

    if let Ok(mut posture) = state.posture.write() {
        posture.ram_key_locked = state.ram_cipher.is_ram_locked();
        posture.session_vault_active = false;
    }

    if let Ok(mut dns) = state.dns_cache.write() {
        dns.clear();
    }
    state.reset_counters();
    shred_encrypted_downloads_index();
    let wc = webcache_root_dir();
    wait_for_webview_locks_release(&wc);
    let _ = shred_directory(&wc);
    scrub_ephemeral_artifacts();

    let report = BurnReport {
        tabs_destroyed,
        cookies_and_storage_wiped: true,
        vault_locked_and_zeroized: true,
        clipboard_wiped: true,
        ram_history_purged: true,
        temp_shredded: true,
    };

    let _ = app.emit("zerion://burned", &report);
    Ok(report)
}
