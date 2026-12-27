use crate::browser::downloads::{download_and_hash_live, open_downloaded_file, reveal_downloaded_file, shred_downloaded_file, DownloadItem};
use crate::crypto::folder_store::{build_folder_audit, load_quick_tabs, save_persisted_downloads, save_persisted_settings, save_quick_tabs, FolderStorageReport, QuickTabItem};
use crate::browser::history::HistoryEntry;
use crate::browser::page_tools::{
    MONO_DARK_TOGGLE_JS, MUTE_TOGGLE_JS, PIP_TOGGLE_JS, SITE_STORAGE_WIPE_JS,
};
use crate::browser::panic::{execute_full_burn, BurnReport};
use crate::browser::reader::READER_TOGGLE_JS;
use crate::browser::tab_manager::{
    attach_webview_to_tab, build_snapshot, close_tab_webview, get_tab_webview, hide_all_tab_webviews, now_unix_secs,
    sleep_inactive_tabs, spawn_blank_tab, spawn_tab, sync_webview_layout, BrowserSnapshot,
};
use crate::browser::updater::{check_github_release, download_and_launch_update, open_release_page_external, UpdateStatus};
use crate::browser::workspace::Workspace;
use crate::config::{SecSettings, MAX_CLOSED_TABS};
use crate::crypto::file_locker::{decrypt_local_file, encrypt_local_file, FileLockReport};
use crate::crypto::integrity::{compute_self_integrity, BinaryIntegrity};
use crate::error::{ZerionError, ZerionResult};
use crate::extensions::ublock::UBLOCK_ID;
use crate::sec::anti_capture::apply_window_capture_protection;
use crate::sec::clipboard::copy_ephemeral;
use crate::sec::dns_privacy::{resolve_doh, DnsLookupResult};
use crate::sec::local_proxy::{verify_exit_connection, ExitCheckResult};
use crate::sec::ipc_guard::assert_shell_caller;
use crate::sec::locale::detect_system_locale;
use crate::sec::network_audit::{push_audit_event, NetworkEvent};
use crate::sec::news::{fetch_country_news, CountryNewsFeed};
use std::time::{Duration, Instant};
use crate::sec::process_guard::SecurityPosture;
use crate::sec::rat_hunter::{run_rat_scan, RatScanReport};
use crate::sec::threat_intel::{
    analyze_site_security, compute_readiness_score, SecurityReadinessReport, SiteSecurityReport,
};
use crate::sec::sensitive_domains::is_sensitive_domain;
use crate::sec::shredder::{is_reparse_or_symlink, shred_file};
use crate::sec::privacy_engine::{apply_privacy_mode_preset, build_privacy_engine_report, normalize_privacy_settings, PrivacyEngineReport};
use crate::sec::tracker_list::{invalidate_custom_blocklist_cache, is_host_blocked};
use crate::sec::url_sanitizer::sanitize_and_resolve;
use crate::state::AppState;
use crate::vault::store;
use tauri::{AppHandle, Emitter, Manager, State, Webview};
use zeroize::Zeroizing;

#[tauri::command]
pub fn system_locale(webview: Webview) -> ZerionResult<String> {
    assert_shell_caller(&webview)?;
    Ok(detect_system_locale())
}

#[tauri::command]
pub fn browser_snapshot(state: State<'_, AppState>, webview: Webview) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    build_snapshot(&state)
}

#[tauri::command]
pub async fn tab_create(
    url: String,
    workspace_id: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    if state.is_update_required() && !url.trim().is_empty() {
        hide_all_tab_webviews(&app, &state);
        return Err(ZerionError::UpdateRequired("A newer Zerion release is available on GitHub.".to_string()));
    }
    let _ = spawn_tab(&app, &state, &url, workspace_id)?;
    build_snapshot(&state)
}

#[tauri::command]
pub async fn tab_duplicate(
    tab_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    let (target_url, ws_id) = {
        let rt = state
            .browser
            .read()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        let tab = rt
            .tabs
            .get(&tab_id)
            .ok_or_else(|| ZerionError::TabNotFound(tab_id.clone()))?;
        (tab.url.clone(), tab.workspace_id.clone())
    };
    let _ = spawn_tab(&app, &state, &target_url, Some(ws_id))?;
    build_snapshot(&state)
}

#[tauri::command]
pub async fn tab_select(
    tab_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    let (needs_wake, wake_url, is_blank) = {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        let (ws_id, sleeping, url, blank) = {
            let tab = rt
                .tabs
                .get_mut(&tab_id)
                .ok_or_else(|| ZerionError::TabNotFound(tab_id.clone()))?;
            tab.last_active = now_unix_secs();
            (
                tab.workspace_id.clone(),
                tab.sleeping,
                tab.url.clone(),
                tab.is_newtab,
            )
        };
        rt.active_workspace_id = ws_id;
        rt.active_tab_id = Some(tab_id.clone());
        rt.viewport_visible = !blank;
        if rt.split.enabled {
            rt.split.disable();
        }
        (sleeping && !blank && !url.is_empty(), url, blank)
    };

    if needs_wake {
        attach_webview_to_tab(&app, &state, &tab_id, &wake_url)?;
    } else if is_blank {
        hide_all_tab_webviews(&app, &state);
    } else {
        sync_webview_layout(&app, &state)?;
    }

    build_snapshot(&state)
}

#[tauri::command]
pub fn tab_show_home(app: AppHandle, state: State<'_, AppState>, webview: Webview) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    let existing_blank = {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        let ws = rt.active_workspace_id.clone();
        let found = rt
            .tab_order
            .iter()
            .find(|id| {
                rt.tabs
                    .get(*id)
                    .map(|t| t.workspace_id == ws && t.is_newtab)
                    .unwrap_or(false)
            })
            .cloned();
        rt.split.disable();
        rt.viewport_visible = false;
        if let Some(ref bid) = found {
            rt.active_tab_id = Some(bid.clone());
        }
        found
    };
    if existing_blank.is_none() {
        let _ = spawn_blank_tab(&app, &state, None)?;
    } else {
        hide_all_tab_webviews(&app, &state);
    }
    build_snapshot(&state)
}

#[tauri::command]
pub fn tab_sleep_inactive(
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    let _ = sleep_inactive_tabs(&app, &state, 0);
    build_snapshot(&state)
}

#[tauri::command]
pub async fn tab_close(
    tab_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    let should_wipe_tab = {
        let rt = state.browser.read().ok();
        rt.and_then(|r| {
            let tab = r.tabs.get(&tab_id)?;
            let strict_ws = r
                .workspaces
                .iter()
                .find(|w| w.id == tab.workspace_id)
                .map(|w| w.strict_ghost)
                .unwrap_or(false);
            Some(strict_ws || tab.sensitive_isolated)
        })
        .unwrap_or(false)
    };

    close_tab_webview(&app, &state, &tab_id, should_wipe_tab);

    {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        if let Some(removed) = rt.tabs.remove(&tab_id) {
            if !removed.url.is_empty() {
                rt.closed_stack.push(removed.url);
                if rt.closed_stack.len() > MAX_CLOSED_TABS {
                    rt.closed_stack.remove(0);
                }
            }
        }
        rt.tab_order.retain(|id| id != &tab_id);
        rt.split.handle_tab_closed(&tab_id);

        if rt.active_tab_id.as_deref() == Some(tab_id.as_str()) {
            let ws = rt.active_workspace_id.clone();
            rt.active_tab_id = rt
                .tab_order
                .iter()
                .rev()
                .find(|id| {
                    rt.tabs
                        .get(*id)
                        .map(|t| t.workspace_id == ws)
                        .unwrap_or(false)
                })
                .cloned();
            let active_is_blank = rt
                .active_tab_id
                .as_ref()
                .and_then(|id| rt.tabs.get(id))
                .map(|t| t.is_newtab || t.sleeping)
                .unwrap_or(true);
            rt.viewport_visible = !active_is_blank;
        }
    }

    let ws_has_tabs = {
        let rt = state
            .browser
            .read()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        let ws = rt.active_workspace_id.clone();
        rt.tabs.values().any(|t| t.workspace_id == ws)
    };
    if !ws_has_tabs {
        let _ = spawn_blank_tab(&app, &state, None)?;
    }

    sync_webview_layout(&app, &state)?;
    build_snapshot(&state)
}

#[tauri::command]
pub async fn tab_close_others(
    keep_tab_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    let to_close: Vec<String> = {
        let rt = state
            .browser
            .read()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        let ws = rt.active_workspace_id.clone();
        rt.tab_order
            .iter()
            .filter(|id| *id != &keep_tab_id)
            .filter(|id| {
                rt.tabs
                    .get(*id)
                    .map(|t| t.workspace_id == ws && !t.pinned)
                    .unwrap_or(false)
            })
            .cloned()
            .collect()
    };

    for id in &to_close {
        close_tab_webview(&app, &state, id, false);
    }

    {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        for id in &to_close {
            if let Some(removed) = rt.tabs.remove(id) {
                if !removed.url.is_empty() {
                    rt.closed_stack.push(removed.url);
                    if rt.closed_stack.len() > MAX_CLOSED_TABS {
                        rt.closed_stack.remove(0);
                    }
                }
            }
            rt.tab_order.retain(|x| x != id);
            rt.split.handle_tab_closed(id);
        }
        rt.active_tab_id = Some(keep_tab_id.clone());
        let is_blank = rt
            .tabs
            .get(&keep_tab_id)
            .map(|t| t.is_newtab || t.sleeping)
            .unwrap_or(true);
        rt.viewport_visible = !is_blank;
    }

    sync_webview_layout(&app, &state)?;
    build_snapshot(&state)
}

#[tauri::command]
pub async fn tab_reopen_closed(
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    let last_url = {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        rt.closed_stack.pop()
    };
    if let Some(url) = last_url {
        let _ = spawn_tab(&app, &state, &url, None)?;
    }
    build_snapshot(&state)
}

#[tauri::command]
pub fn tab_toggle_pin(
    tab_id: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        let tab = rt
            .tabs
            .get_mut(&tab_id)
            .ok_or_else(|| ZerionError::TabNotFound(tab_id.clone()))?;
        tab.pinned = !tab.pinned;
    }
    build_snapshot(&state)
}

#[tauri::command]
pub async fn tab_navigate(
    tab_id: String,
    input: String,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    if state.is_update_required() {
        hide_all_tab_webviews(&app, &state);
        return Err(ZerionError::UpdateRequired("A newer Zerion release is available on GitHub.".to_string()));
    }
    let (needs_attach, prev_isolated, prev_jitless, prev_wasm, is_strict_ws) = {
        let rt = state
            .browser
            .read()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        let tab = rt
            .tabs
            .get(&tab_id)
            .ok_or_else(|| ZerionError::TabNotFound(tab_id.clone()))?;
        let strict = rt
            .workspaces
            .iter()
            .find(|w| w.id == tab.workspace_id)
            .map(|w| w.strict_ghost)
            .unwrap_or(false);
        (
            tab.is_newtab || tab.sleeping || get_tab_webview(&app, &state, &tab_id).is_none(),
            tab.sensitive_isolated,
            tab.jitless_active,
            tab.wasm_blocked,
            strict,
        )
    };

    if needs_attach {
        if let Ok(mut rt) = state.browser.write() {
            rt.viewport_visible = true;
        }
        attach_webview_to_tab(&app, &state, &tab_id, &input)?;
        return build_snapshot(&state);
    }

    let settings = state
        .settings
        .read()
        .map_err(|_| ZerionError::System("settings lock poisoned".to_string()))?
        .clone();

    let sanitized = sanitize_and_resolve(&input, &settings)?;
    let target_host = sanitized.url.host_str().unwrap_or("");
    let target_isolated = settings.isolate_sensitive_domains
        && is_sensitive_domain(target_host, &settings.sensitive_domains);
    let target_jitless = settings.jitless_mode || is_strict_ws;
    let target_wasm = settings.block_wasm || is_strict_ws;
    if target_isolated != prev_isolated
        || target_jitless != prev_jitless
        || target_wasm != prev_wasm
    {
        if let Ok(mut rt) = state.browser.write() {
            rt.viewport_visible = true;
        }
        attach_webview_to_tab(&app, &state, &tab_id, sanitized.url.as_str())?;
        return build_snapshot(&state);
    }
    if sanitized.stripped_count > 0 {
        state.inc_stripped(sanitized.stripped_count);
    }

    let ublock_on = state
        .extensions
        .read()
        .ok()
        .and_then(|exts| {
            exts.iter()
                .find(|e| e.id == UBLOCK_ID)
                .map(|e| e.enabled)
        })
        .unwrap_or(true);

    if settings.block_trackers && ublock_on {
        if let Some(host) = sanitized.url.host_str() {
            if is_host_blocked(host, &settings.custom_blocklist) {
                state.inc_blocked();
                if let Ok(mut rt) = state.browser.write() {
                    push_audit_event(
                        &mut rt.audit_log,
                        "BLOCKED",
                        host.to_string(),
                        "Blocked navigation".to_string(),
                    );
                }
                return Err(ZerionError::NavigationBlocked(format!(
                    "blocked host: {}",
                    host
                )));
            }
        }
    }

    if let Some(wv) = get_tab_webview(&app, &state, &tab_id) {
        wv.navigate(sanitized.url.clone())
            .map_err(|e| ZerionError::System(e.to_string()))?;
    } else {
        if let Ok(mut rt) = state.browser.write() {
            rt.viewport_visible = true;
        }
        attach_webview_to_tab(&app, &state, &tab_id, &input)?;
        return build_snapshot(&state);
    }

    {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        if let Some(tab) = rt.tabs.get_mut(&tab_id) {
            let domain = sanitized.url.host_str().unwrap_or("Page").to_string();
            tab.url = sanitized.url.to_string();
            tab.domain = domain.clone();
            tab.title = domain;
            tab.is_newtab = false;
            tab.sleeping = false;
            tab.last_active = now_unix_secs();
            tab.is_https = sanitized.url.scheme() == "https";
            tab.loading = true;
            tab.warning_label = sanitized.risk.warning_label;
            tab.sensitive_isolated = target_isolated;
        }
        rt.viewport_visible = true;
    }

    sync_webview_layout(&app, &state)?;
    build_snapshot(&state)
}

#[tauri::command]
pub async fn tab_eval_action(
    tab_id: String,
    action: String,
    payload: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    if action == "copy_clean_url" {
        let raw_url = state
            .browser
            .read()
            .ok()
            .and_then(|rt| rt.tabs.get(&tab_id).map(|t| t.url.clone()))
            .unwrap_or_default();
        if !raw_url.is_empty() {
            let settings = state.settings.read().map(|s| s.clone()).unwrap_or_default();
            let cleaned = sanitize_and_resolve(&raw_url, &settings)
                .map(|r| r.url.to_string())
                .unwrap_or(raw_url);
            let _ = copy_ephemeral(cleaned, 0);
        }
        return build_snapshot(&state);
    }

    let wv = get_tab_webview(&app, &state, &tab_id)
        .ok_or_else(|| ZerionError::TabNotFound(tab_id.clone()))?;

    match action.as_str() {
        "back" => {
            let _ = wv.eval("window.history.back();");
        }
        "forward" => {
            let _ = wv.eval("window.history.forward();");
        }
        "reload" => {
            if let Ok(mut rt) = state.browser.write() {
                if let Some(tab) = rt.tabs.get_mut(&tab_id) {
                    tab.loading = true;
                }
            }
            let _ = wv.eval("window.location.reload();");
        }
        "stop" => {
            if let Ok(mut rt) = state.browser.write() {
                if let Some(tab) = rt.tabs.get_mut(&tab_id) {
                    tab.loading = false;
                }
            }
            let _ = wv.eval("window.stop();");
        }
        "find" => {
            let term = payload.unwrap_or_default();
            let encoded = serde_json::to_string(&term)?;
            let _ = wv.eval(&format!("window.find({});", encoded));
        }
        "reader" => {
            let _ = wv.eval(READER_TOGGLE_JS);
            if let Ok(mut rt) = state.browser.write() {
                if let Some(tab) = rt.tabs.get_mut(&tab_id) {
                    tab.reader_active = !tab.reader_active;
                }
            }
        }
        "mono_dark" => {
            let _ = wv.eval(MONO_DARK_TOGGLE_JS);
            if let Ok(mut rt) = state.browser.write() {
                if let Some(tab) = rt.tabs.get_mut(&tab_id) {
                    tab.mono_dark = !tab.mono_dark;
                }
            }
        }
        "zoom_in" | "zoom_out" | "zoom_reset" => {
            let next_zoom = {
                let mut rt = state
                    .browser
                    .write()
                    .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
                let tab = rt
                    .tabs
                    .get_mut(&tab_id)
                    .ok_or_else(|| ZerionError::TabNotFound(tab_id.clone()))?;
                tab.zoom = match action.as_str() {
                    "zoom_in" => (tab.zoom + 0.1).min(2.5),
                    "zoom_out" => (tab.zoom - 0.1).max(0.5),
                    _ => 1.0,
                };
                tab.zoom
            };
            let _ = wv.set_zoom(next_zoom);
        }
        "clear_tab_data" => {
            let _ = wv.eval(SITE_STORAGE_WIPE_JS);
            let _ = wv.clear_all_browsing_data();
        }
        "mute_toggle" => {
            let _ = wv.eval(MUTE_TOGGLE_JS);
            if let Ok(mut rt) = state.browser.write() {
                if let Some(tab) = rt.tabs.get_mut(&tab_id) {
                    tab.muted = !tab.muted;
                }
            }
        }
        "pip" => {
            let _ = wv.eval(PIP_TOGGLE_JS);
        }
        _ => {}
    }

    build_snapshot(&state)
}

#[tauri::command]
pub async fn viewport_update(
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    visible: bool,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        rt.viewport_x = x;
        rt.viewport_y = y;
        rt.viewport_w = width;
        rt.viewport_h = height;
        rt.viewport_visible = visible;
    }

    if visible {
        sync_webview_layout(&app, &state)?;
    } else {
        hide_all_tab_webviews(&app, &state);
    }
    Ok(())
}

#[tauri::command]
pub async fn split_toggle(
    primary_id: String,
    secondary_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    let wake_list: Vec<(String, String)> = {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        if rt.split.enabled {
            rt.split.disable();
            Vec::new()
        } else {
            if !rt.tabs.contains_key(&primary_id) || !rt.tabs.contains_key(&secondary_id) {
                return Err(ZerionError::TabNotFound(secondary_id));
            }
            let mut wakes = Vec::new();
            for tid in [&primary_id, &secondary_id] {
                if let Some(t) = rt.tabs.get(tid) {
                    if t.sleeping && !t.url.is_empty() {
                        wakes.push((t.id.clone(), t.url.clone()));
                    }
                }
            }
            rt.split.activate(primary_id, secondary_id);
            rt.viewport_visible = true;
            wakes
        }
    };

    for (tid, url) in wake_list {
        let _ = attach_webview_to_tab(&app, &state, &tid, &url);
    }

    sync_webview_layout(&app, &state)?;
    build_snapshot(&state)
}

#[tauri::command]
pub async fn split_set_ratio(
    ratio: f64,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        rt.split.set_ratio(ratio);
    }
    sync_webview_layout(&app, &state)?;
    build_snapshot(&state)
}

#[tauri::command]
pub async fn workspace_select(
    workspace_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    let wake_target: Option<(String, String)> = {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        if !rt.workspaces.iter().any(|w| w.id == workspace_id) {
            return Err(ZerionError::WorkspaceNotFound(workspace_id));
        }
        rt.active_workspace_id = workspace_id.clone();
        rt.split.disable();
        rt.active_tab_id = rt
            .tab_order
            .iter()
            .find(|id| {
                rt.tabs
                    .get(*id)
                    .map(|t| t.workspace_id == workspace_id)
                    .unwrap_or(false)
            })
            .cloned();
        let active_info = rt
            .active_tab_id
            .as_ref()
            .and_then(|id| rt.tabs.get(id))
            .map(|t| (t.id.clone(), t.is_newtab, t.sleeping, t.url.clone()));
        match active_info {
            Some((id, false, true, url)) if !url.is_empty() => {
                rt.viewport_visible = true;
                Some((id, url))
            }
            Some((_, false, false, _)) => {
                rt.viewport_visible = true;
                None
            }
            _ => {
                rt.viewport_visible = false;
                None
            }
        }
    };

    if let Some((tid, url)) = wake_target {
        attach_webview_to_tab(&app, &state, &tid, &url)?;
    } else {
        let needs_blank = state
            .browser
            .read()
            .map(|rt| rt.active_tab_id.is_none())
            .unwrap_or(false);
        if needs_blank {
            let _ = spawn_blank_tab(&app, &state, Some(workspace_id))?;
        }
        sync_webview_layout(&app, &state)?;
    }
    build_snapshot(&state)
}

#[tauri::command]
pub fn workspace_create(
    name: String,
    strict_ghost: bool,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<BrowserSnapshot> {
    assert_shell_caller(&webview)?;
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ZerionError::System("workspace name required".to_string()));
    }
    let ws_id = {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        let ws = Workspace::create(trimmed.to_string(), strict_ghost, rt.workspaces.len());
        let id = ws.id.clone();
        rt.active_workspace_id = id.clone();
        rt.split.disable();
        rt.active_tab_id = None;
        rt.viewport_visible = false;
        rt.workspaces.push(ws);
        id
    };
    let _ = spawn_blank_tab(&app, &state, Some(ws_id))?;
    build_snapshot(&state)
}

#[tauri::command]
pub async fn sec_clear_all(webview: Webview, app: AppHandle, state: State<'_, AppState>) -> ZerionResult<BurnReport> {
    assert_shell_caller(&webview)?;
    execute_full_burn(&app, &state)
}

#[tauri::command]
pub fn settings_get(state: State<'_, AppState>, webview: Webview) -> ZerionResult<SecSettings> {
    assert_shell_caller(&webview)?;
    let s = state
        .settings
        .read()
        .map_err(|_| ZerionError::System("settings lock poisoned".to_string()))?;
    Ok(s.clone())
}

#[tauri::command]
pub async fn settings_update(
    next: SecSettings,
    webview: Webview,
    app: AppHandle,
    state: State<'_, AppState>,
) -> ZerionResult<SecSettings> {
    assert_shell_caller(&webview)?;

    let next = normalize_privacy_settings(&next);
    let (proxy_changed, rebuild_tabs, capture_changed) = {
        let mut guard = state
            .settings
            .write()
            .map_err(|_| ZerionError::System("settings lock poisoned".to_string()))?;
        let local_port = state
            .local_proxy_port
            .load(std::sync::atomic::Ordering::Relaxed);
        let prev_needs_proxy = crate::sec::privacy_engine::evaluate_privacy_policy(&guard, false, local_port).requires_local_proxy;
        let next_needs_proxy = crate::sec::privacy_engine::evaluate_privacy_policy(&next, false, local_port).requires_local_proxy;
        let p_chg = guard.socks5_proxy.trim() != next.socks5_proxy.trim()
            || guard.block_ipv6_leaks != next.block_ipv6_leaks;
        let m_chg = prev_needs_proxy != next_needs_proxy
            || guard.privacy_mode != next.privacy_mode
            || guard.doh_for_tabs != next.doh_for_tabs
            || guard.doh_provider != next.doh_provider
            || guard.jitless_mode != next.jitless_mode
            || guard.block_wasm != next.block_wasm
            || guard.ultra_anti_fingerprint != next.ultra_anti_fingerprint
            || guard.spoof_fingerprint != next.spoof_fingerprint
            || guard.custom_user_agent.trim() != next.custom_user_agent.trim();
        let c_chg = guard.anti_capture != next.anti_capture;
        *guard = next.clone();
        (p_chg, m_chg, c_chg)
    };

    if capture_changed {
        let cap_enabled = next.anti_capture;
        let app_cap = app.clone();
        let _ = app.run_on_main_thread(move || {
            if let Some(win) = app_cap.get_window("main") {
                if let Ok(active) = apply_window_capture_protection(&win, cap_enabled) {
                    if let Some(st) = app_cap.try_state::<AppState>() {
                        if let Ok(mut posture) = st.posture.write() {
                            posture.capture_protection_active = active;
                        }
                    }
                }
            }
        });
    }

    crate::sec::local_proxy::invalidate_proxy_policy_cache();
    invalidate_custom_blocklist_cache();
    if let Ok(mut dns) = state.dns_cache.write() {
        dns.clear();
    }

    if let Ok(mut posture) = state.posture.write() {
        posture.capture_protection_active = next.anti_capture;
        posture.doh_engine_active = next.doh_for_tabs;
        posture.doh_killswitch_active = next.doh_killswitch;
        posture.port_firewall_active = next.strict_port_firewall;
        posture.ssrf_guard_active = next.block_lan_ssrf;
        posture.socks5_tunnel_active = !next.socks5_proxy.trim().is_empty();
        posture.ultra_anti_fp_active = next.ultra_anti_fingerprint;
        posture.wasm_blocked = next.block_wasm;
    }

    let next_for_disk = next.clone();
    let _ = tokio::task::spawn_blocking(move || save_persisted_settings(&next_for_disk)).await;

    if let Ok(mut vault_guard) = state.vault.write() {
        if let Some(session) = vault_guard.as_mut() {
            if let Ok(mut payload) = store::open_payload_from_ram(&state.ram_cipher, session) {
                payload.settings = next.clone();
                let _ = store::update_session_payload(&state.ram_cipher, session, &payload);
            }
        }
    }

    if proxy_changed || rebuild_tabs {
        let next_ep = state.proxy_epoch.borrow().wrapping_add(1);
        let _ = state.proxy_epoch.send(next_ep);
        let app_bg = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            let Some(st) = app_bg.try_state::<AppState>() else {
                return;
            };
            let live_tabs: Vec<(String, String)> = st
                .browser
                .read()
                .map(|rt| {
                    rt.tabs
                        .iter()
                        .filter(|(_, t)| !t.is_newtab && !t.sleeping && !t.url.is_empty())
                        .map(|(id, t)| (id.clone(), t.url.clone()))
                        .collect()
                })
                .unwrap_or_default();
            for (tid, url) in live_tabs {
                if rebuild_tabs {
                    let _ = attach_webview_to_tab(&app_bg, &st, &tid, &url);
                } else if let Some(wv) = get_tab_webview(&app_bg, &st, &tid) {
                    let _ = wv.eval("location.reload()");
                }
            }
            let vis_now = st
                .browser
                .read()
                .map(|rt| rt.viewport_visible)
                .unwrap_or(false);
            if !vis_now {
                hide_all_tab_webviews(&app_bg, &st);
            }
        });
    }

    Ok(next)
}

#[tauri::command]
pub async fn apply_privacy_mode(
    mode: String,
    webview: Webview,
    app: AppHandle,
    state: State<'_, AppState>,
) -> ZerionResult<SecSettings> {
    assert_shell_caller(&webview)?;
    let current = state
        .settings
        .read()
        .map_err(|_| ZerionError::System("settings lock poisoned".to_string()))?
        .clone();
    let next = apply_privacy_mode_preset(&current, &mode);
    settings_update(next, webview, app, state).await
}

#[tauri::command]
pub fn privacy_engine_status(
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<PrivacyEngineReport> {
    assert_shell_caller(&webview)?;
    let s = state
        .settings
        .read()
        .map_err(|_| ZerionError::System("settings lock poisoned".to_string()))?
        .clone();
    let local_port = state
        .local_proxy_port
        .load(std::sync::atomic::Ordering::Relaxed);
    Ok(build_privacy_engine_report(&s, local_port))
}

#[tauri::command]
pub fn security_posture(state: State<'_, AppState>, webview: Webview) -> ZerionResult<SecurityPosture> {
    assert_shell_caller(&webview)?;
    let p = state
        .posture
        .read()
        .map_err(|_| ZerionError::System("posture lock poisoned".to_string()))?;
    Ok(p.clone())
}

#[tauri::command]
pub async fn binary_integrity(webview: Webview) -> ZerionResult<BinaryIntegrity> {
    assert_shell_caller(&webview)?;
    tokio::task::spawn_blocking(compute_self_integrity)
        .await
        .map_err(|e| ZerionError::System(e.to_string()))
}

#[tauri::command]
pub async fn rat_threat_scan(webview: Webview, state: State<'_, AppState>) -> ZerionResult<RatScanReport> {
    assert_shell_caller(&webview)?;
    let exe_sha = state
        .startup_exe_sha256
        .read()
        .ok()
        .map(|g| g.clone())
        .unwrap_or_default();
    let text_sha = state
        .startup_text_sha256
        .read()
        .ok()
        .and_then(|g| g.clone());
    let report = tokio::task::spawn_blocking(move || run_rat_scan(&exe_sha, text_sha.as_deref()))
        .await
        .map_err(|e| ZerionError::System(e.to_string()))?;
    if let Ok(mut p) = state.posture.write() {
        p.running_as_admin = report.elevated_admin;
        p.binary_tampered = report.binary_tampered;
        p.text_section_intact = !report.text_tampered;
        p.tpm_sealed_storage = report.tpm_active;
        p.rat_artifacts_found = report.suspicious_artifacts.len();
        p.foreign_dlls_detected = report.injected_dlls.len();
        p.secure_boot_enabled = report.os_security.secure_boot_enabled;
        p.hvci_enabled = report.os_security.hvci_enabled;
        p.lsa_ppl_enabled = report.os_security.lsa_ppl_enabled;
        p.credential_guard_enabled = report.os_security.credential_guard_enabled;
        p.test_signing_detected = report.os_security.test_signing_detected;
        p.kernel_debugger_detected = report.os_security.kernel_debugger_detected;
        p.uac_enabled = report.os_security.uac_enabled;
        p.uac_strict = report.os_security.uac_strict;
    }
    Ok(report)
}

#[tauri::command]
pub fn network_audit_list(webview: Webview, state: State<'_, AppState>) -> ZerionResult<Vec<NetworkEvent>> {
    assert_shell_caller(&webview)?;
    let rt = state
        .browser
        .read()
        .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
    Ok(rt.audit_log.clone())
}

#[tauri::command]
pub fn network_audit_clear(state: State<'_, AppState>, webview: Webview) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    let mut rt = state
        .browser
        .write()
        .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
    rt.audit_log.clear();
    Ok(())
}

#[tauri::command]
pub async fn proxy_exit_check(
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<ExitCheckResult> {
    assert_shell_caller(&webview)?;
    let proxy = state
        .settings
        .read()
        .map(|s| s.socks5_proxy.clone())
        .unwrap_or_default();
    let local_port = state
        .local_proxy_port
        .load(std::sync::atomic::Ordering::Relaxed);
    Ok(verify_exit_connection(local_port, &proxy).await)
}

#[tauri::command]
pub async fn dns_lookup(
    domain: String,
    record_type: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<DnsLookupResult> {
    assert_shell_caller(&webview)?;
    let (provider, proxy) = {
        let s = state
            .settings
            .read()
            .map_err(|_| ZerionError::System("settings lock poisoned".to_string()))?;
        (s.doh_provider.clone(), s.socks5_proxy.clone())
    };
    resolve_doh(&domain, &record_type, &provider, &proxy).await
}

#[tauri::command]
pub fn history_list(webview: Webview, state: State<'_, AppState>) -> ZerionResult<Vec<HistoryEntry>> {
    assert_shell_caller(&webview)?;
    let rt = state
        .browser
        .read()
        .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
    Ok(rt.ram_history.clone())
}

#[tauri::command]
pub fn history_clear(state: State<'_, AppState>, webview: Webview) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    let mut rt = state
        .browser
        .write()
        .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
    rt.ram_history.clear();
    Ok(())
}

#[tauri::command]
pub async fn download_start(
    url: String,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<DownloadItem> {
    assert_shell_caller(&webview)?;
    let (proxy, strict_https) = state
        .settings
        .read()
        .map(|s| (s.socks5_proxy.clone(), s.strict_https_only))
        .unwrap_or_else(|_| (String::new(), true));
    download_and_hash_live(app, &url, &proxy, strict_https).await
}

#[tauri::command]
pub fn download_list(webview: Webview, state: State<'_, AppState>) -> ZerionResult<Vec<DownloadItem>> {
    assert_shell_caller(&webview)?;
    let rt = state
        .browser
        .read()
        .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
    Ok(rt.downloads.clone())
}

#[tauri::command]
pub async fn download_shred(id: String, webview: Webview, state: State<'_, AppState>) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    let path_opt = {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        let idx = rt.downloads.iter().position(|d| d.id == id);
        idx.map(|i| rt.downloads.remove(i).path)
    };
    if let Ok(rt) = state.browser.read() {
        let _ = save_persisted_downloads(&rt.downloads);
    }
    if let Some(p) = path_opt {
        if std::path::Path::new(&p).exists() {
            shred_downloaded_file(&p)?;
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn file_encrypt(
    input_path: String,
    passphrase: String,
    shred_source: bool,
    webview: Webview,
) -> ZerionResult<FileLockReport> {
    assert_shell_caller(&webview)?;
    let pass_z = Zeroizing::new(passphrase);
    tokio::task::spawn_blocking(move || encrypt_local_file(&input_path, pass_z.as_str(), shred_source))
        .await
        .map_err(|e| ZerionError::System(e.to_string()))?
}

#[tauri::command]
pub async fn file_decrypt(
    input_path: String,
    passphrase: String,
    webview: Webview,
) -> ZerionResult<FileLockReport> {
    assert_shell_caller(&webview)?;
    let pass_z = Zeroizing::new(passphrase);
    tokio::task::spawn_blocking(move || decrypt_local_file(&input_path, pass_z.as_str()))
        .await
        .map_err(|e| ZerionError::System(e.to_string()))?
}

#[tauri::command]
pub async fn file_shred_path(path: String, webview: Webview) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    tokio::task::spawn_blocking(move || {
        let clean = path.trim().trim_matches('"');
        let target = std::path::Path::new(clean);
        if is_reparse_or_symlink(target) {
            return Err(ZerionError::NavigationBlocked("refusing symlink shred".to_string()));
        }
        let lower = clean.to_ascii_lowercase();
        if lower.contains("\\windows\\") || lower.contains("\\system32\\") || lower.contains("\\program files") {
            return Err(ZerionError::NavigationBlocked("system path protected".to_string()));
        }
        shred_file(target)
    })
    .await
    .map_err(|e| ZerionError::System(e.to_string()))?
}

#[tauri::command]
pub async fn news_fetch_country(
    country_code: String,
    country_name: Option<String>,
    force_refresh: Option<bool>,
    state: State<'_, AppState>,
    webview: Webview,
) -> ZerionResult<CountryNewsFeed> {
    assert_shell_caller(&webview)?;
    let key = country_code.trim().to_ascii_uppercase();
    let refresh = force_refresh.unwrap_or(false);
    if !refresh {
        if let Ok(cache) = state.news_cache.read() {
            if let Some((fetched_at, feed)) = cache.get(&key) {
                if Instant::now().duration_since(*fetched_at) < Duration::from_secs(300) {
                    return Ok(feed.clone());
                }
            }
        }
    }

    let proxy = state
        .settings
        .read()
        .map(|s| s.socks5_proxy.clone())
        .unwrap_or_default();

    let feed = fetch_country_news(&key, country_name.as_deref(), &proxy).await?;
    if let Ok(mut cache) = state.news_cache.write() {
        cache.insert(key, (Instant::now(), feed.clone()));
    }
    Ok(feed)
}

#[tauri::command]
pub fn quicktabs_list(webview: Webview) -> ZerionResult<Vec<QuickTabItem>> {
    assert_shell_caller(&webview)?;
    Ok(load_quick_tabs())
}

#[tauri::command]
pub fn quicktabs_save(items: Vec<QuickTabItem>, webview: Webview) -> ZerionResult<Vec<QuickTabItem>> {
    assert_shell_caller(&webview)?;
    save_quick_tabs(&items)?;
    Ok(items)
}

#[tauri::command]
pub fn folder_storage_audit(webview: Webview) -> ZerionResult<FolderStorageReport> {
    assert_shell_caller(&webview)?;
    Ok(build_folder_audit())
}

#[tauri::command]
pub fn download_open_file(path: String, webview: Webview) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    open_downloaded_file(&path)
}

#[tauri::command]
pub fn download_show_in_folder(path: String, webview: Webview) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    reveal_downloaded_file(&path)
}

#[tauri::command]
pub fn site_security_report(
    url: Option<String>,
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<SiteSecurityReport> {
    assert_shell_caller(&webview)?;
    let settings = state
        .settings
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let blocked = state
        .blocked_requests
        .load(std::sync::atomic::Ordering::Relaxed);
    let proxy_active = !settings.socks5_proxy.trim().is_empty();
    let target = match url {
        Some(u) if !u.trim().is_empty() => Some(u),
        _ => state
            .browser
            .read()
            .ok()
            .and_then(|rt| {
                rt.active_tab_id
                    .as_ref()
                    .and_then(|id| rt.tabs.get(id))
                    .map(|t| t.url.clone())
            }),
    };
    Ok(analyze_site_security(
        target.as_deref(),
        &settings,
        blocked,
        proxy_active,
    ))
}

#[tauri::command]
pub fn security_readiness_score(
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<SecurityReadinessReport> {
    assert_shell_caller(&webview)?;
    let settings = state
        .settings
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let vault_unlocked = state
        .vault
        .read()
        .map(|v| v.is_some())
        .unwrap_or(false);
    let (dump_det, bin_tamp) = state
        .posture
        .read()
        .map(|p| (p.memory_dump_detected, p.binary_tampered))
        .unwrap_or((false, false));
    Ok(compute_readiness_score(
        &settings,
        vault_unlocked,
        dump_det,
        bin_tamp,
    ))
}


#[tauri::command]
pub fn update_status(webview: Webview, state: State<'_, AppState>) -> ZerionResult<UpdateStatus> {
    assert_shell_caller(&webview)?;
    let st = state.update_status.read().map_err(|_| ZerionError::System("update lock poisoned".to_string()))?.clone();
    Ok(st)
}

#[tauri::command]
pub async fn update_check_now(app: AppHandle, webview: Webview, state: State<'_, AppState>) -> ZerionResult<UpdateStatus> {
    assert_shell_caller(&webview)?;
    let proxy = state.settings.read().map(|s| s.socks5_proxy.clone()).unwrap_or_default();
    let res = check_github_release(&proxy).await;
    if let Ok(mut g) = state.update_status.write() { *g = res.clone(); }
    if res.update_required {
        hide_all_tab_webviews(&app, state.inner());
        let _ = app.emit("zerion://update-required", &res);
    }
    Ok(res)
}

#[tauri::command]
pub async fn update_download_and_install(app: AppHandle, webview: Webview, state: State<'_, AppState>) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    download_and_launch_update(&app, state.inner()).await
}

#[tauri::command]
pub fn update_open_release_page(webview: Webview, state: State<'_, AppState>) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    let url = state.update_status.read().map(|u| u.release_url.clone()).unwrap_or_default();
    open_release_page_external(&url)
}
