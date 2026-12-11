use crate::browser::containers::effective_settings_for_workspace;
use crate::browser::downloads::{calc_percent, hash_file_sync, now_unix_ts, probe_content_length, unique_download_path, DownloadItem};
use crate::browser::history::push_ram_history;
use crate::crypto::folder_store::save_persisted_downloads;
use crate::config::{ephemeral_profile_dir, webcache_profile_dir, SecSettings};
use crate::error::{ZerionError, ZerionResult};
use crate::extensions::ublock::UBLOCK_ID;
use crate::sec::download_guard::{inspect_downloaded_file, DownloadRiskVerdict};
use crate::sec::ipc_guard::is_forbidden_content_navigation;
use crate::sec::network_audit::push_audit_event;
use crate::sec::sensitive_domains::is_sensitive_domain;
use crate::sec::session_vault::workspace_session_dir;
use crate::sec::phishing_guard::inspect_url_risk;
use crate::sec::process_dacl::harden_child_webview_processes_dacl;
use crate::sec::shield_script::build_preload_script;
use crate::sec::tracker_list::is_host_blocked;
use crate::sec::url_sanitizer::sanitize_and_resolve;
use crate::state::AppState;
use crate::vault::capture::{domain_matches, try_decode_title_capture, PendingCredentialMeta, SealedPendingCredential, PENDING_CREDENTIAL_TTL_SECS};
use crate::vault::store as vault_store;
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{
    webview::{DownloadEvent, PageLoadEvent, WebviewBuilder},
    AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, WebviewUrl,
};
use uuid::Uuid;

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
pub struct TabRecord {
    pub id: String,
    pub workspace_id: String,
    pub title: String,
    pub url: String,
    pub domain: String,
    pub is_newtab: bool,
    pub sleeping: bool,
    pub last_active: u64,
    pub is_https: bool,
    pub loading: bool,
    pub pinned: bool,
    pub reader_active: bool,
    pub mono_dark: bool,
    pub muted: bool,
    pub zoom: f64,
    pub warning_label: Option<String>,
    pub sensitive_isolated: bool,
    pub jitless_active: bool,
    pub wasm_blocked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserSnapshot {
    pub workspaces: Vec<crate::browser::workspace::Workspace>,
    pub active_workspace_id: String,
    pub tabs: Vec<TabRecord>,
    pub active_tab_id: Option<String>,
    pub split: crate::browser::split_view::SplitState,
    pub blocked_requests: u64,
    pub stripped_params: u64,
    pub sleeping_count: usize,
}

pub fn build_snapshot(state: &AppState) -> ZerionResult<BrowserSnapshot> {
    let runtime = state
        .browser
        .read()
        .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;

    let active_ws = runtime.active_workspace_id.clone();
    let mut ordered: Vec<TabRecord> = runtime
        .tab_order
        .iter()
        .filter_map(|id| runtime.tabs.get(id).cloned())
        .filter(|t| t.workspace_id == active_ws)
        .collect();

    ordered.sort_by(|a, b| b.pinned.cmp(&a.pinned));
    let sleeping_count = runtime.tabs.values().filter(|t| t.sleeping).count();

    Ok(BrowserSnapshot {
        workspaces: runtime.workspaces.clone(),
        active_workspace_id: active_ws,
        tabs: ordered,
        active_tab_id: runtime.active_tab_id.clone(),
        split: runtime.split.clone(),
        blocked_requests: state
            .blocked_requests
            .load(std::sync::atomic::Ordering::Relaxed),
        stripped_params: state
            .stripped_params
            .load(std::sync::atomic::Ordering::Relaxed),
        sleeping_count,
    })
}

pub fn get_tab_webview(app: &AppHandle, state: &AppState, tab_id: &str) -> Option<tauri::Webview> {
    let label = state
        .browser
        .read()
        .ok()
        .and_then(|rt| rt.webview_labels.get(tab_id).cloned())
        .unwrap_or_else(|| tab_id.to_string());
    app.get_webview(&label)
}

pub fn close_tab_webview(app: &AppHandle, state: &AppState, tab_id: &str, wipe_data: bool) {
    let label = state
        .browser
        .write()
        .ok()
        .and_then(|mut rt| {
            let lbl = rt.webview_labels.remove(tab_id);
            if let Some(ref l) = lbl {
                rt.webview_layout_cache.remove(l);
            }
            rt.webview_layout_cache.remove(tab_id);
            lbl
        })
        .unwrap_or_else(|| tab_id.to_string());
    if let Some(wv) = app.get_webview(&label) {
        let _ = wv.hide();
        if wipe_data {
            let _ = wv.clear_all_browsing_data();
        }
        let _ = wv.close();
    }
}

pub fn sync_webview_layout(app: &AppHandle, state: &AppState) -> ZerionResult<()> {
    let (x, y, w, h, visible, split_active, primary_id, secondary_id, ratio, active_id, order, labels, prev_cache, active_is_blank) = {
        let runtime = state
            .browser
            .read()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        let blank = runtime
            .active_tab_id
            .as_ref()
            .and_then(|id| runtime.tabs.get(id))
            .map(|t| t.is_newtab || t.sleeping)
            .unwrap_or(true);
        (
            runtime.viewport_x.max(0.0),
            runtime.viewport_y.max(0.0),
            runtime.viewport_w.max(240.0),
            runtime.viewport_h.max(200.0),
            runtime.viewport_visible,
            runtime.split.enabled
                && runtime.split.primary_tab_id.is_some()
                && runtime.split.secondary_tab_id.is_some(),
            runtime.split.primary_tab_id.clone(),
            runtime.split.secondary_tab_id.clone(),
            runtime.split.ratio,
            runtime.active_tab_id.clone(),
            runtime.tab_order.clone(),
            runtime.webview_labels.clone(),
            runtime.webview_layout_cache.clone(),
            blank,
        )
    };

    let mut cache_updates: Vec<(String, (bool, i32, i32, i32, i32))> = Vec::new();

    for tab_id in &order {
        let wv_label = labels.get(tab_id).map(|s| s.as_str()).unwrap_or(tab_id.as_str());
        if let Some(wv) = app.get_webview(wv_label) {
            let prev = prev_cache.get(wv_label).copied();
            let target_rect: Option<(f64, f64, f64, f64)> = if !visible {
                None
            } else if split_active {
                if primary_id.as_deref() == Some(tab_id.as_str()) {
                    let left_w = ((w * ratio).floor() - 1.0).max(140.0);
                    Some((x, y, left_w, h))
                } else if secondary_id.as_deref() == Some(tab_id.as_str()) {
                    let left_w = (w * ratio).floor();
                    let right_w = (w - left_w - 1.0).max(140.0);
                    Some((x + left_w + 1.0, y, right_w, h))
                } else {
                    None
                }
            } else if !active_is_blank && active_id.as_deref() == Some(tab_id.as_str()) {
                Some((x, y, w, h))
            } else {
                None
            };

            if let Some((tx, ty, tw, th)) = target_rect {
                let next_entry = (true, tx.round() as i32, ty.round() as i32, tw.round() as i32, th.round() as i32);
                if prev == Some(next_entry) {
                    continue;
                }
                if prev.map(|p| (p.1, p.2)) != Some((next_entry.1, next_entry.2)) {
                    let _ = wv.set_position(LogicalPosition::new(tx, ty));
                }
                if prev.map(|p| (p.3, p.4)) != Some((next_entry.3, next_entry.4)) {
                    let _ = wv.set_size(LogicalSize::new(tw, th));
                }
                if !prev.map(|p| p.0).unwrap_or(false) {
                    let _ = wv.show();
                }
                cache_updates.push((wv_label.to_string(), next_entry));
            } else if prev.map(|p| p.0).unwrap_or(true) {
                let _ = wv.hide();
                let next_entry = prev
                    .map(|p| (false, p.1, p.2, p.3, p.4))
                    .unwrap_or((false, 0, 0, 0, 0));
                cache_updates.push((wv_label.to_string(), next_entry));
            }
        }
    }

    if !cache_updates.is_empty() {
        if let Ok(mut rt) = state.browser.write() {
            for (k, v) in cache_updates {
                rt.webview_layout_cache.insert(k, v);
            }
        }
    }

    Ok(())
}

pub fn hide_all_tab_webviews(app: &AppHandle, state: &AppState) {
    let (labels, prev_cache): (Vec<String>, std::collections::HashMap<String, (bool, i32, i32, i32, i32)>) = state
        .browser
        .read()
        .map(|rt| {
            let ls = rt
                .tab_order
                .iter()
                .map(|id| rt.webview_labels.get(id).cloned().unwrap_or_else(|| id.clone()))
                .collect();
            (ls, rt.webview_layout_cache.clone())
        })
        .unwrap_or_default();
    let mut updates: Vec<(String, (bool, i32, i32, i32, i32))> = Vec::new();
    for wv_label in &labels {
        let prev = prev_cache.get(wv_label).copied();
        if prev.map(|p| p.0).unwrap_or(true) {
            if let Some(wv) = app.get_webview(wv_label) {
                let _ = wv.hide();
            }
            let next_entry = prev
                .map(|p| (false, p.1, p.2, p.3, p.4))
                .unwrap_or((false, 0, 0, 0, 0));
            updates.push((wv_label.clone(), next_entry));
        }
    }
    if !updates.is_empty() {
        if let Ok(mut rt) = state.browser.write() {
            for (k, v) in updates {
                rt.webview_layout_cache.insert(k, v);
            }
        }
    }
}

pub fn spawn_blank_tab(
    app: &AppHandle,
    state: &AppState,
    workspace_id_opt: Option<String>,
) -> ZerionResult<TabRecord> {
    let ws_id = {
        let rt = state
            .browser
            .read()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        workspace_id_opt.unwrap_or_else(|| rt.active_workspace_id.clone())
    };
    let tab_id = format!("tab-{}", Uuid::new_v4().simple());
    let record = TabRecord {
        id: tab_id.clone(),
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
    };

    {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        rt.tabs.insert(tab_id.clone(), record.clone());
        rt.tab_order.push(tab_id.clone());
        rt.active_tab_id = Some(tab_id);
        rt.split.disable();
        rt.viewport_visible = false;
    }

    hide_all_tab_webviews(app, state);
    Ok(record)
}

pub fn attach_webview_to_tab(
    app: &AppHandle,
    state: &AppState,
    tab_id: &str,
    raw_input: &str,
) -> ZerionResult<()> {
    if state.is_update_required() {
        hide_all_tab_webviews(app, state);
        return Err(ZerionError::UpdateRequired("A newer Zerion release is available on GitHub.".to_string()));
    }
    let (tab_ws_id, is_strict_ghost, vx, vy, vw, vh) = {
        let rt = state
            .browser
            .read()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        let ws_id = rt
            .tabs
            .get(tab_id)
            .map(|t| t.workspace_id.clone())
            .unwrap_or_else(|| rt.active_workspace_id.clone());
        let strict = rt
            .workspaces
            .iter()
            .find(|w| w.id == ws_id)
            .map(|w| w.strict_ghost)
            .unwrap_or(false);
        (
            ws_id,
            strict,
            rt.viewport_x.max(0.0),
            rt.viewport_y.max(0.0),
            rt.viewport_w.max(240.0),
            rt.viewport_h.max(200.0),
        )
    };

    let base_settings: SecSettings = state
        .settings
        .read()
        .map_err(|_| ZerionError::System("settings lock poisoned".to_string()))?
        .clone();
    let settings = effective_settings_for_workspace(&base_settings, is_strict_ghost);
    let extensions = state
        .extensions
        .read()
        .map(|e| e.clone())
        .unwrap_or_default();

    let sanitized = sanitize_and_resolve(raw_input, &settings)?;
    if sanitized.stripped_count > 0 {
        state.inc_stripped(sanitized.stripped_count);
        if let Ok(mut rt) = state.browser.write() {
            push_audit_event(
                &mut rt.audit_log,
                "CLEANED",
                sanitized.url.host_str().unwrap_or("url").to_string(),
                format!("Stripped {} tracking params", sanitized.stripped_count),
            );
        }
    }

    let ublock_active = extensions
        .iter()
        .find(|e| e.id == UBLOCK_ID)
        .map(|e| e.enabled)
        .unwrap_or(true);

    if settings.block_trackers && ublock_active {
        if let Some(host) = sanitized.url.host_str() {
            if is_host_blocked(host, &settings.custom_blocklist) {
                state.inc_blocked();
                if let Ok(mut rt) = state.browser.write() {
                    push_audit_event(
                        &mut rt.audit_log,
                        "BLOCKED",
                        host.to_string(),
                        "Blocked navigation to tracker host".to_string(),
                    );
                }
                return Err(ZerionError::NavigationBlocked(format!(
                    "tracker host blocked: {}",
                    host
                )));
            }
        }
    }

    close_tab_webview(app, state, tab_id, false);
    let wv_label = format!("wv-{}", Uuid::new_v4().simple());

    let domain = sanitized
        .url
        .host_str()
        .unwrap_or("Page")
        .to_string();
    let is_https = sanitized.url.scheme() == "https";
    let preload = build_preload_script(&settings, &extensions, &state.capture_channel);
    let custom_rules = settings.custom_blocklist.clone();
    let block_trackers = settings.block_trackers && ublock_active;
    let app_for_nav = app.clone();
    let tab_id_for_nav = tab_id.to_string();
    let app_for_load = app.clone();
    let app_for_dl = app.clone();
    let tab_id_for_load = tab_id.to_string();
    let app_for_title = app.clone();
    let tab_id_for_title = tab_id.to_string();

    let is_sensitive_now = base_settings.isolate_sensitive_domains
        && is_sensitive_domain(&domain, &base_settings.sensitive_domains);
    let force_incognito = is_strict_ghost || is_sensitive_now;
    let isolate_sensitive_enabled = base_settings.isolate_sensitive_domains;
    let sensitive_domains_cfg = base_settings.sensitive_domains.clone();

    if is_sensitive_now {
        if let Ok(mut rt) = state.browser.write() {
            push_audit_event(
                &mut rt.audit_log,
                "ISOLATED",
                domain.clone(),
                "Strict Incognito (no temp session storage)".to_string(),
            );
        }
    }

    let use_jitless = base_settings.jitless_mode || is_strict_ghost;
    let use_wasm_block = base_settings.block_wasm || is_strict_ghost;
    let proxy_port = state
        .local_proxy_port
        .load(std::sync::atomic::Ordering::Relaxed);
    let needs_local_proxy = proxy_port > 0
        && (!base_settings.socks5_proxy.trim().is_empty()
            || base_settings.doh_killswitch
            || base_settings.strict_https_only);

    let net_tag = if needs_local_proxy {
        "prx"
    } else if base_settings.doh_for_tabs {
        match base_settings.doh_provider.as_str() {
            "mullvad" => "mv",
            "mullvad_adblock" => "mva",
            "quad9" => "q9",
            "google" => "gg",
            _ => "cf",
        }
    } else {
        "dir"
    };

    let profile_tag = if use_jitless && use_wasm_block {
        format!("apex-{}", net_tag)
    } else if use_jitless {
        format!("jitless-{}", net_tag)
    } else {
        format!("std-{}", net_tag)
    };
    let ws_profile_key = format!("{}-{}", tab_ws_id, profile_tag);

    let session_dir_opt = if !force_incognito && base_settings.encrypt_sessions {
        state
            .active_session_dir
            .read()
            .ok()
            .and_then(|g| g.clone())
            .map(|root| workspace_session_dir(&root, &ws_profile_key))
    } else {
        None
    };
    let is_persistent_webview = !force_incognito;

    let mut browser_args = String::from(
        "--site-per-process --force-color-profile=srgb --force-webrtc-ip-handling-policy=disable_non_proxied_udp --no-pings --disable-sync --disable-component-update --disable-domain-reliability --disable-speech-api --disable-background-networking --disable-breakpad --enable-gpu-rasterization --enable-zero-copy --disable-save-password-bubble --disable-features=MediaRouter,InterestFeedContentSuggestions,OptimizationHints,AutofillServerCommunication,AutofillEnableAccountWalletStorage,AutofillAddressProfileSavePrompt,AutofillCreditCardUpload,PasswordManager,PasswordLeakDetection,WebBluetooth,WebUSB,WebHID,WebSerial,WebXR,WebGPU,SharedStorageAPI,PrivateAggregationAPI,Topics,Fledge,InterestGroupStorage,AttributionReporting,BrowsingTopics,PrivacySandboxSettings4,Translate --enable-features=ThirdPartyStoragePartitioning,PartitionedCookies,StrictOriginIsolation,AsyncDns,ParallelDownloading,BackForwardCache"
    );

    if base_settings.ultra_anti_fingerprint || base_settings.spoof_fingerprint {
        browser_args.push_str(" --lang=en-US");
    }

    if needs_local_proxy {
        browser_args.push_str(" --disable-quic");
    } else {
        if base_settings.ech_enabled {
            browser_args.push_str(",EncryptedClientHello");
        }
        if base_settings.doh_for_tabs {
            let doh_tpl = match base_settings.doh_provider.as_str() {
                "mullvad" => "https://dns.mullvad.net/dns-query",
                "mullvad_adblock" => "https://adblock.dns.mullvad.net/dns-query",
                "quad9" => "https://dns.quad9.net/dns-query",
                "google" => "https://dns.google/dns-query",
                _ => "https://cloudflare-dns.com/dns-query",
            };
            browser_args.push_str(if base_settings.doh_killswitch {
                " --dns-over-https-mode=secure --dns-over-https-templates="
            } else {
                " --dns-over-https-mode=automatic --dns-over-https-templates="
            });
            browser_args.push_str(doh_tpl);
        }
    }

    if use_jitless && use_wasm_block {
        browser_args.push_str(" --js-flags=--jitless,--no-expose-wasm");
    } else if use_jitless {
        browser_args.push_str(" --js-flags=--jitless");
    } else if use_wasm_block {
        browser_args.push_str(" --js-flags=--no-expose-wasm");
    }

    let mut builder = WebviewBuilder::new(
        wv_label.clone(),
        WebviewUrl::External(sanitized.url.clone()),
    )
    .additional_browser_args(&browser_args);

    if needs_local_proxy {
        if let Ok(proxy_u) = url::Url::parse(&format!("http://127.0.0.1:{}", proxy_port)) {
            builder = builder.proxy_url(proxy_u);
        }
    }

    if let Some(sess_dir) = session_dir_opt {
        builder = builder.data_directory(sess_dir);
    } else if force_incognito {
        let ephem_dir = ephemeral_profile_dir(&profile_tag);
        builder = builder.data_directory(ephem_dir).incognito(true);
    } else {
        let cache_dir = webcache_profile_dir(&ws_profile_key);
        builder = builder.data_directory(cache_dir);
    }

    builder = builder
    .initialization_script(&preload)
    .on_navigation(move |target| {
        if is_forbidden_content_navigation(target) {
            if let Some(st) = app_for_nav.try_state::<AppState>() {
                let total = st.inc_blocked();
                if let Ok(mut rt) = st.browser.write() {
                    push_audit_event(
                        &mut rt.audit_log,
                        "BLOCKED",
                        target.scheme().to_string(),
                        "Blocked unsafe scheme/origin redirect".to_string(),
                    );
                }
                let _ = app_for_nav.emit("zerion://shield-hit", total);
            }
            return false;
        }
        if block_trackers {
            if let Some(host) = target.host_str() {
                if is_host_blocked(host, &custom_rules) {
                    if let Some(st) = app_for_nav.try_state::<AppState>() {
                        let total = st.inc_blocked();
                        if let Ok(mut rt) = st.browser.write() {
                            push_audit_event(
                                &mut rt.audit_log,
                                "BLOCKED",
                                host.to_string(),
                                "Blocked tracker redirect".to_string(),
                            );
                        }
                        let _ = app_for_nav.emit("zerion://shield-hit", total);
                    }
                    return false;
                }
            }
        }
        if is_persistent_webview && isolate_sensitive_enabled {
            if let Some(host) = target.host_str() {
                if is_sensitive_domain(host, &sensitive_domains_cfg) {
                    let app_reattach = app_for_nav.clone();
                    let tab_reattach = tab_id_for_nav.clone();
                    let url_reattach = target.to_string();
                    tauri::async_runtime::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        let app_main = app_reattach.clone();
                        let _ = app_reattach.run_on_main_thread(move || {
                            if let Some(st) = app_main.try_state::<AppState>() {
                                let _ = attach_webview_to_tab(
                                    &app_main,
                                    &st,
                                    &tab_reattach,
                                    &url_reattach,
                                );
                                let _ = app_main.emit("zerion://tabs-changed", ());
                            }
                        });
                    });
                    return false;
                }
            }
        }
        if matches!(target.scheme(), "http" | "https") {
            if let Some(st) = app_for_nav.try_state::<AppState>() {
                let target_str = target.to_string();
                let host_title = target.host_str().unwrap_or("Page").to_string();
                let https_now = target.scheme() == "https";
                let risk = inspect_url_risk(target);
                let nav_sensitive = isolate_sensitive_enabled
                    && is_sensitive_domain(&host_title, &sensitive_domains_cfg);
                let record_history = st
                    .settings
                    .read()
                    .map(|s| s.ram_history_enabled)
                    .unwrap_or(false);
                if let Ok(mut rt) = st.browser.write() {
                    if let Some(tab) = rt.tabs.get_mut(&tab_id_for_nav) {
                        tab.url = target_str.clone();
                        tab.domain = host_title.clone();
                        tab.title = host_title.clone();
                        tab.is_newtab = false;
                        tab.sleeping = false;
                        tab.is_https = https_now;
                        tab.loading = true;
                        tab.warning_label = risk.warning_label;
                        tab.sensitive_isolated = is_sensitive_now || nav_sensitive;
                    }
                    if record_history && !force_incognito && !nav_sensitive {
                        push_ram_history(&mut rt.ram_history, target_str, host_title);
                    }
                }
                let _ = app_for_nav.emit("zerion://tabs-changed", ());
            }
        }
        true
    })
    .on_document_title_changed(move |_wv, raw_title| {
        let Some(st) = app_for_title.try_state::<AppState>() else { return; };
        if let Some(captured) = try_decode_title_capture(&st.capture_channel, &raw_title) {
            let (prompt_on, never_list) = st.settings.read().map(|s| (s.password_prompt_enabled, s.never_save_domains.clone())).unwrap_or((true, Vec::new()));
            if !prompt_on { return; }
            let host_lower = captured.host.to_ascii_lowercase();
            let site_lower = captured.site.to_ascii_lowercase();
            if never_list.iter().any(|d| {
                let dl = d.trim().to_ascii_lowercase();
                !dl.is_empty() && (dl == host_lower || dl == site_lower || domain_matches(d, d, &host_lower))
            }) { return; }

            let mut is_update = false;
            let mut existing_id: Option<String> = None;
            let mut vault_unlocked = false;
            if let Ok(vg) = st.vault.read() {
                if let Some(session) = vg.as_ref() {
                    vault_unlocked = true;
                    if let Ok(payload) = vault_store::open_payload_from_ram(&st.ram_cipher, session) {
                        for cred in &payload.credentials {
                            if domain_matches(&cred.url, &cred.site, &captured.host) && cred.username.eq_ignore_ascii_case(&captured.username) {
                                if cred.password == captured.password { return; }
                                is_update = true;
                                existing_id = Some(cred.id.clone());
                                break;
                            }
                        }
                    }
                }
            }
            if let Ok(sealed_pw) = st.ram_cipher.seal_bytes(captured.password.as_bytes()) {
                let meta = PendingCredentialMeta {
                    id: Uuid::new_v4().to_string(),
                    site: captured.site.clone(),
                    url: captured.url.clone(),
                    host: captured.host.clone(),
                    username: captured.username.clone(),
                    is_update,
                    existing_id,
                    vault_unlocked,
                    vault_exists: vault_store::vault_exists(),
                    created_at: now_unix_secs(),
                };
                let sealed = SealedPendingCredential {
                    meta: meta.clone(),
                    sealed_password: sealed_pw,
                    expires_at: std::time::Instant::now() + std::time::Duration::from_secs(PENDING_CREDENTIAL_TTL_SECS),
                };
                if let Ok(mut pg) = st.pending_credential.write() { *pg = Some(sealed); }
                let _ = app_for_title.emit("zerion://credential-prompt", &meta);
            }
            return;
        }
        if raw_title.starts_with(&st.capture_channel.marker) { return; }
        let clean_title: String = raw_title.trim().chars().take(90).collect();
        if clean_title.is_empty() { return; }
        let mut changed = false;
        if let Ok(mut rt) = st.browser.write() {
            if let Some(tab) = rt.tabs.get_mut(&tab_id_for_title) {
                if !tab.is_newtab && (tab.title != clean_title || tab.loading) {
                    tab.title = clean_title;
                    tab.loading = false;
                    changed = true;
                }
            }
        }
        if changed { let _ = app_for_title.emit("zerion://tabs-changed", ()); }
    })
    .on_page_load(move |_wv, payload| {
        if let Some(st) = app_for_load.try_state::<AppState>() {
            let is_loading = matches!(payload.event(), PageLoadEvent::Started);
            let is_web_scheme = matches!(payload.url().scheme(), "http" | "https");
            let loaded_url = payload.url().to_string();
            let loaded_host = payload.url().host_str().unwrap_or("Page").to_string();
            let mut changed = false;
            if let Ok(mut rt) = st.browser.write() {
                if let Some(tab) = rt.tabs.get_mut(&tab_id_for_load) {
                    if tab.loading != is_loading {
                        tab.loading = is_loading;
                        changed = true;
                    }
                    if is_web_scheme && !loaded_url.is_empty() && tab.url != loaded_url {
                        tab.url = loaded_url;
                        tab.domain = loaded_host.clone();
                        tab.title = loaded_host;
                        tab.is_newtab = false;
                        tab.sleeping = false;
                        tab.is_https = payload.url().scheme() == "https";
                        changed = true;
                    }
                }
            }
            if changed {
                let _ = app_for_load.emit("zerion://tabs-changed", ());
            }
        }
    })
    .on_download(move |_wv, event| {
        match event {
            DownloadEvent::Requested { url, destination } => {
                let suggested = destination
                    .file_name()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .or_else(|| {
                        url.path_segments()
                            .and_then(|s| s.last())
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                    })
                    .unwrap_or_else(|| "download.bin".to_string());

                let target_path = unique_download_path(&suggested);
                let final_name = target_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("download.bin")
                    .to_string();
                *destination = target_path.clone();

                let dl_id = Uuid::new_v4().to_string();
                let dl_url = url.to_string();
                let item = DownloadItem {
                    id: dl_id.clone(),
                    url: dl_url.clone(),
                    filename: final_name,
                    path: target_path.to_string_lossy().to_string(),
                    bytes: 0,
                    total_bytes: 0,
                    percent: 0,
                    speed_bps: 0,
                    sha256: String::new(),
                    sha512: String::new(),
                    status: "downloading".to_string(),
                    timestamp: now_unix_ts(),
                    risk: DownloadRiskVerdict::default(),
                };

                let proxy_str = app_for_dl
                    .try_state::<AppState>()
                    .and_then(|st| st.settings.read().ok().map(|s| s.socks5_proxy.clone()))
                    .unwrap_or_default();

                if let Some(st) = app_for_dl.try_state::<AppState>() {
                    if let Ok(mut rt) = st.browser.write() {
                        rt.downloads.insert(0, item);
                    }
                }
                let _ = app_for_dl.emit("zerion://downloads-changed", ());

                let mon_handle = app_for_dl.clone();
                let mon_path = target_path.clone();
                let mon_id = dl_id;
                tauri::async_runtime::spawn(async move {
                    let probed_total = probe_content_length(&dl_url, &proxy_str).await;
                    let cr_path = std::path::PathBuf::from(format!("{}.crdownload", mon_path.to_string_lossy()));
                    let tmp_path = std::path::PathBuf::from(format!("{}.tmp", mon_path.to_string_lossy()));
                    let started = std::time::Instant::now();
                    let mut tick = tokio::time::interval(std::time::Duration::from_millis(400));
                    let mut last_bytes: u64 = u64::MAX;
                    let mut last_total: u64 = u64::MAX;
                    for _ in 0..18000u32 {
                        tick.tick().await;
                        let still_active = mon_handle
                            .try_state::<AppState>()
                            .and_then(|st| {
                                st.browser.read().ok().and_then(|rt| {
                                    rt.downloads
                                        .iter()
                                        .find(|d| d.id == mon_id)
                                        .map(|d| d.status == "downloading")
                                })
                            })
                            .unwrap_or(false);
                        if !still_active {
                            break;
                        }
                        let cur_bytes = std::fs::metadata(&mon_path)
                            .or_else(|_| std::fs::metadata(&cr_path))
                            .or_else(|_| std::fs::metadata(&tmp_path))
                            .map(|m| m.len())
                            .unwrap_or(0);
                        let total_now = if probed_total >= cur_bytes { probed_total } else { 0 };
                        if cur_bytes == last_bytes && total_now == last_total {
                            continue;
                        }
                        last_bytes = cur_bytes;
                        last_total = total_now;
                        let secs = started.elapsed().as_secs_f64().max(0.1);
                        let speed = (cur_bytes as f64 / secs) as u64;
                        let pct = calc_percent(cur_bytes, total_now);
                        if let Some(st) = mon_handle.try_state::<AppState>() {
                            if let Ok(mut rt) = st.browser.write() {
                                if let Some(d) = rt.downloads.iter_mut().find(|x| x.id == mon_id) {
                                    if d.status == "downloading" {
                                        d.bytes = cur_bytes;
                                        d.total_bytes = total_now;
                                        d.percent = pct;
                                        d.speed_bps = speed;
                                    }
                                }
                            }
                        }
                        let _ = mon_handle.emit("zerion://downloads-progress", ());
                    }
                });
            }
            DownloadEvent::Finished { url, path, success } => {
                let url_str = url.to_string();
                let handle = app_for_dl.clone();
                tauri::async_runtime::spawn(async move {
                    let computed = if success {
                        if let Some(ref p) = path {
                            let p_clone = p.clone();
                            tokio::task::spawn_blocking(move || {
                                let hashes = hash_file_sync(&p_clone)?;
                                let fname = p_clone
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("download.bin");
                                let risk = inspect_downloaded_file(&p_clone, fname);
                                Ok::<_, crate::error::ZerionError>((hashes, risk))
                            })
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if let Some(st) = handle.try_state::<AppState>() {
                        if let Ok(mut rt) = st.browser.write() {
                            let found = rt.downloads.iter_mut().find(|d| {
                                (path
                                    .as_ref()
                                    .map(|p| d.path == p.to_string_lossy())
                                    .unwrap_or(false))
                                    || (d.url == url_str && d.status == "downloading")
                            });
                            if let Some(item) = found {
                                if let Some(ref p) = path {
                                    item.path = p.to_string_lossy().to_string();
                                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                                        item.filename = name.to_string();
                                    }
                                }
                                if success {
                                    if let Some(((bytes, h256, h512), risk)) = computed {
                                        item.bytes = bytes;
                                        item.total_bytes = bytes;
                                        item.sha256 = h256;
                                        item.sha512 = h512;
                                        item.status = if risk.risk_level == "high_risk" {
                                            "danger_exec".to_string()
                                        } else {
                                            "verified".to_string()
                                        };
                                        item.risk = risk;
                                    } else {
                                        item.status = "verified".to_string();
                                    }
                                    item.percent = 100;
                                    item.speed_bps = 0;
                                } else {
                                    item.speed_bps = 0;
                                    item.status = "failed".to_string();
                                }
                            } else if success {
                                if let Some(p) = path {
                                    let ((bytes, h256, h512), risk) = computed.unwrap_or((
                                        (0, String::new(), String::new()),
                                        DownloadRiskVerdict::default(),
                                    ));
                                    let status = if risk.risk_level == "high_risk" {
                                        "danger_exec".to_string()
                                    } else {
                                        "verified".to_string()
                                    };
                                    let fname = p
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or("download.bin")
                                        .to_string();
                                    rt.downloads.insert(
                                        0,
                                        DownloadItem {
                                            id: Uuid::new_v4().to_string(),
                                            url: url_str,
                                            filename: fname,
                                            path: p.to_string_lossy().to_string(),
                                            bytes,
                                            total_bytes: bytes,
                                            percent: 100,
                                            speed_bps: 0,
                                            sha256: h256,
                                            sha512: h512,
                                            status,
                                            timestamp: now_unix_ts(),
                                            risk,
                                        },
                                    );
                                }
                            }
                            let _ = save_persisted_downloads(&rt.downloads);
                        }
                    }
                    let _ = handle.emit("zerion://downloads-changed", ());
                });
            }
            _ => {}
        }
        true
    });

    if !settings.custom_user_agent.trim().is_empty() {
        builder = builder.user_agent(settings.custom_user_agent.trim());
    } else {
        builder = builder.user_agent(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 Zerion/2.4",
        );
    }

    let main_window = app
        .get_window("main")
        .ok_or_else(|| ZerionError::System("main window unavailable".to_string()))?;

    let created_wv = main_window
        .add_child(
            builder,
            LogicalPosition::new(vx, vy),
            LogicalSize::new(vw, vh),
        )
        .map_err(|e| ZerionError::System(e.to_string()))?;

    let should_show_now = state
        .browser
        .read()
        .map(|rt| {
            rt.viewport_visible
                && (rt.active_tab_id.as_deref() == Some(tab_id)
                    || (rt.split.enabled
                        && (rt.split.primary_tab_id.as_deref() == Some(tab_id)
                            || rt.split.secondary_tab_id.as_deref() == Some(tab_id))))
        })
        .unwrap_or(false);
    if should_show_now {
        let _ = created_wv.show();
    } else {
        let _ = created_wv.hide();
    }

    let app_harden = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(900)).await;
        let count = tokio::task::spawn_blocking(harden_child_webview_processes_dacl)
            .await
            .unwrap_or(0);
        if count > 0 {
            if let Some(st) = app_harden.try_state::<AppState>() {
                if let Ok(mut p) = st.posture.write() {
                    p.child_processes_hardened = count;
                }
            }
        }
    });

    {
        let mut rt = state
            .browser
            .write()
            .map_err(|_| ZerionError::System("browser lock poisoned".to_string()))?;
        rt.webview_layout_cache.insert(
            wv_label.clone(),
            (
                should_show_now,
                vx.round() as i32,
                vy.round() as i32,
                vw.round() as i32,
                vh.round() as i32,
            ),
        );
        rt.webview_labels.insert(tab_id.to_string(), wv_label);
        if let Some(tab) = rt.tabs.get_mut(tab_id) {
            tab.url = sanitized.url.to_string();
            tab.domain = domain.clone();
            tab.title = domain.clone();
            tab.is_newtab = false;
            tab.sleeping = false;
            tab.last_active = now_unix_secs();
            tab.is_https = is_https;
            tab.loading = true;
            tab.warning_label = sanitized.risk.warning_label;
            tab.sensitive_isolated = is_sensitive_now;
            tab.jitless_active = use_jitless;
            tab.wasm_blocked = use_wasm_block;
        }
        if settings.ram_history_enabled && !force_incognito {
            push_ram_history(&mut rt.ram_history, sanitized.url.to_string(), domain);
        }
    }

    sync_webview_layout(app, state)?;
    Ok(())
}

pub fn spawn_tab(
    app: &AppHandle,
    state: &AppState,
    raw_input: &str,
    workspace_id_opt: Option<String>,
) -> ZerionResult<TabRecord> {
    if raw_input.trim().is_empty() {
        return spawn_blank_tab(app, state, workspace_id_opt);
    }
    let blank = spawn_blank_tab(app, state, workspace_id_opt)?;
    if let Ok(mut rt) = state.browser.write() {
        rt.viewport_visible = true;
    }
    if let Err(err) = attach_webview_to_tab(app, state, &blank.id, raw_input) {
        if let Ok(mut rt) = state.browser.write() {
            rt.tabs.remove(&blank.id);
            rt.tab_order.retain(|id| id != &blank.id);
            if rt.active_tab_id.as_deref() == Some(blank.id.as_str()) {
                rt.active_tab_id = None;
            }
        }
        return Err(err);
    }
    let updated = state
        .browser
        .read()
        .ok()
        .and_then(|rt| rt.tabs.get(&blank.id).cloned())
        .unwrap_or(blank);
    Ok(updated)
}

pub fn sleep_tab_by_id(app: &AppHandle, state: &AppState, tab_id: &str) -> bool {
    let can_sleep = {
        let rt = match state.browser.read() {
            Ok(r) => r,
            Err(_) => return false,
        };
        let is_active = rt.active_tab_id.as_deref() == Some(tab_id)
            || rt.split.primary_tab_id.as_deref() == Some(tab_id)
            || rt.split.secondary_tab_id.as_deref() == Some(tab_id);
        if is_active {
            return false;
        }
        rt.tabs
            .get(tab_id)
            .map(|t| !t.is_newtab && !t.sleeping && !t.url.is_empty())
            .unwrap_or(false)
    };
    if !can_sleep {
        return false;
    }
    close_tab_webview(app, state, tab_id, false);
    if let Ok(mut rt) = state.browser.write() {
        if let Some(t) = rt.tabs.get_mut(tab_id) {
            t.sleeping = true;
            t.loading = false;
            return true;
        }
    }
    false
}

pub fn sleep_inactive_tabs(app: &AppHandle, state: &AppState, min_idle_secs: u64) -> usize {
    let now = now_unix_secs();
    let candidates: Vec<String> = {
        let rt = match state.browser.read() {
            Ok(r) => r,
            Err(_) => return 0,
        };
        rt.tabs
            .values()
            .filter(|t| {
                !t.is_newtab
                    && !t.sleeping
                    && !t.url.is_empty()
                    && rt.active_tab_id.as_deref() != Some(t.id.as_str())
                    && rt.split.primary_tab_id.as_deref() != Some(t.id.as_str())
                    && rt.split.secondary_tab_id.as_deref() != Some(t.id.as_str())
                    && now.saturating_sub(t.last_active) >= min_idle_secs
            })
            .map(|t| t.id.clone())
            .collect()
    };

    let mut count = 0usize;
    for id in candidates {
        if sleep_tab_by_id(app, state, &id) {
            count += 1;
        }
    }
    count
}
