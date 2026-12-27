use crate::crypto::folder_store::save_persisted_extensions;
use crate::error::{ZerionError, ZerionResult};
use crate::extensions::schema::{ExtensionScriptRule, InstalledExtension};
use crate::extensions::ublock::UBLOCK_ID;
use crate::extensions::xpi_loader::{load_xpi_from_bytes, load_xpi_from_path};
use crate::sec::ipc_guard::assert_shell_caller;
use crate::state::AppState;
use crate::vault::store;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use tauri::{State, Webview};
use uuid::Uuid;

fn sync_extensions_to_vault(state: &AppState, list: &[InstalledExtension]) {
    crate::sec::local_proxy::invalidate_proxy_policy_cache();
    let _ = save_persisted_extensions(list);
    if let Ok(mut guard) = state.vault.write() {
        if let Some(session) = guard.as_mut() {
            if let Ok(mut payload) = store::open_payload_from_ram(&state.ram_cipher, session) {
                payload.extensions = list.to_vec();
                let _ = store::update_session_payload(&state.ram_cipher, session, &payload);
            }
        }
    }
}

#[tauri::command]
pub fn ext_list(
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Vec<InstalledExtension>> {
    assert_shell_caller(&webview)?;
    let guard = state
        .extensions
        .read()
        .map_err(|_| ZerionError::System("extensions lock poisoned".to_string()))?;
    Ok(guard.clone())
}

#[tauri::command]
pub fn ext_toggle(
    id: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Vec<InstalledExtension>> {
    assert_shell_caller(&webview)?;
    let updated = {
        let mut guard = state
            .extensions
            .write()
            .map_err(|_| ZerionError::System("extensions lock poisoned".to_string()))?;
        if let Some(ext) = guard.iter_mut().find(|e| e.id == id) {
            ext.enabled = !ext.enabled;
        }
        guard.clone()
    };
    sync_extensions_to_vault(&state, &updated);
    Ok(updated)
}

#[tauri::command]
pub fn ext_install_xpi_path(
    path: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Vec<InstalledExtension>> {
    assert_shell_caller(&webview)?;
    let ext = load_xpi_from_path(&path)?;
    let updated = {
        let mut guard = state
            .extensions
            .write()
            .map_err(|_| ZerionError::System("extensions lock poisoned".to_string()))?;
        guard.push(ext);
        guard.clone()
    };
    sync_extensions_to_vault(&state, &updated);
    Ok(updated)
}

#[tauri::command]
pub fn ext_install_xpi_base64(
    filename: String,
    data_b64: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Vec<InstalledExtension>> {
    assert_shell_caller(&webview)?;
    let raw = B64
        .decode(data_b64.trim())
        .map_err(|_| ZerionError::Io("invalid base64 archive".to_string()))?;
    let ext = load_xpi_from_bytes(raw, &filename)?;
    let updated = {
        let mut guard = state
            .extensions
            .write()
            .map_err(|_| ZerionError::System("extensions lock poisoned".to_string()))?;
        guard.push(ext);
        guard.clone()
    };
    sync_extensions_to_vault(&state, &updated);
    Ok(updated)
}

#[tauri::command]
pub fn ext_create_custom(
    name: String,
    matches_pattern: String,
    js_code: String,
    css_code: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Vec<InstalledExtension>> {
    assert_shell_caller(&webview)?;
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(ZerionError::System("extension name required".to_string()));
    }
    let pattern = if matches_pattern.trim().is_empty() {
        "<all_urls>".to_string()
    } else {
        matches_pattern.trim().to_string()
    };
    let ext = InstalledExtension {
        id: format!("ext-{}", Uuid::new_v4().simple()),
        name: clean_name.to_string(),
        version: "1.0.0".to_string(),
        description: "Custom user script & style extension".to_string(),
        source: "Custom".to_string(),
        enabled: true,
        rules: vec![ExtensionScriptRule {
            matches: vec![pattern],
            js_code,
            css_code,
        }],
    };
    let updated = {
        let mut guard = state
            .extensions
            .write()
            .map_err(|_| ZerionError::System("extensions lock poisoned".to_string()))?;
        guard.push(ext);
        guard.clone()
    };
    sync_extensions_to_vault(&state, &updated);
    Ok(updated)
}

#[tauri::command]
pub fn ext_remove(
    id: String,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Vec<InstalledExtension>> {
    assert_shell_caller(&webview)?;
    if id == UBLOCK_ID {
        return Err(ZerionError::System(
            "built-in uBlock Origin cannot be deleted (toggle it off instead)".to_string(),
        ));
    }
    let updated = {
        let mut guard = state
            .extensions
            .write()
            .map_err(|_| ZerionError::System("extensions lock poisoned".to_string()))?;
        guard.retain(|e| e.id != id);
        guard.clone()
    };
    sync_extensions_to_vault(&state, &updated);
    Ok(updated)
}
