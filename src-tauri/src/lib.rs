pub mod browser;
pub mod config;
pub mod crypto;
pub mod error;
pub mod extensions;
pub mod sec;
pub mod state;
pub mod vault;

use crate::browser::tab_manager::{hide_all_tab_webviews, sleep_inactive_tabs};
use crate::browser::install_counter::report_anonymous_install_ping;
use crate::browser::updater::check_github_release;
use crate::browser::window_cmds::{clamp_window_to_monitor, geometry_for_monitor};
use crate::sec::anti_capture::apply_window_capture_protection;
use crate::sec::clipboard::wipe_clipboard_now;
use crate::sec::ipc_guard::is_allowed_shell_url;
use crate::sec::local_proxy::spawn_local_security_proxy;
use crate::crypto::integrity::compute_self_integrity;
use crate::sec::os_hardening::{compute_in_memory_text_sha256, hide_current_thread_from_debugger};
use crate::sec::process_dacl::harden_child_webview_processes_dacl;
use crate::sec::process_guard::{
    initialize_process_hardening, run_deferred_posture_scan, runtime_threat_detected,
};
use crate::sec::rat_hunter::{
    detect_live_dumper_process, scan_loaded_dll_injections, verify_live_binary_unchanged,
    verify_live_text_section_unchanged,
};
use crate::sec::session_vault::purge_orphaned_temp_sessions;
use crate::state::AppState;
use crate::vault::commands::{rotate_ram_key_and_reseal, seal_active_session_snapshot};
use std::time::{Duration, Instant};
use tauri::{
    webview::WebviewBuilder, window::WindowBuilder, Emitter, LogicalPosition, LogicalSize, Manager,
    WebviewUrl, WindowEvent,
};

pub fn run() {
    std::panic::set_hook(Box::new(|_| {
        crate::sec::exit_hooks::scrub_ephemeral_artifacts();
    }));
    let posture = initialize_process_hardening();
    let app_state = AppState::new(posture);

    tauri::Builder::default()
        .manage(app_state)
        .setup(|app| {
            let primary = app.primary_monitor().ok().flatten();
            let geom = geometry_for_monitor(primary.as_ref());

            let main_win = WindowBuilder::new(app, "main")
                .title("Zerion")
                .inner_size(geom.width, geom.height)
                .min_inner_size(geom.min_width, geom.min_height)
                .position(geom.pos_x, geom.pos_y)
                .decorations(false)
                .resizable(true)
                .build()?;

            clamp_window_to_monitor(&main_win);
            let actual_scale = main_win.scale_factor().unwrap_or(1.0).max(0.5);
            let (shell_w, shell_h) = main_win
                .inner_size()
                .map(|s| ((s.width as f64) / actual_scale, (s.height as f64) / actual_scale))
                .unwrap_or((geom.width, geom.height));

            let shell_builder = WebviewBuilder::new("shell", WebviewUrl::App("index.html".into()))
                .auto_resize()
                .on_navigation(is_allowed_shell_url);

            let _ = spawn_local_security_proxy(app.handle().clone());

            let _shell = main_win.add_child(
                shell_builder,
                LogicalPosition::new(0.0, 0.0),
                LogicalSize::new(shell_w, shell_h),
            )?;

            let initial_anti_capture = app
                .try_state::<AppState>()
                .and_then(|st| st.settings.read().ok().map(|s| s.anti_capture))
                .unwrap_or(false);
            if let Ok(active) = apply_window_capture_protection(&main_win, initial_anti_capture) {
                if let Some(st) = app.try_state::<AppState>() {
                    if let Ok(mut p) = st.posture.write() {
                        p.capture_protection_active = active;
                    }
                }
            }

            let boot_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let res = tokio::task::spawn_blocking(|| {
                    purge_orphaned_temp_sessions();
                    let scan = run_deferred_posture_scan();
                    let integrity = compute_self_integrity();
                    let text_hash = compute_in_memory_text_sha256();
                    (scan, integrity.sha256, text_hash)
                })
                .await;
                if let Ok((scan, exe_sha, text_sha)) = res {
                    if let Some(st) = boot_handle.try_state::<AppState>() {
                        if let Ok(mut g) = st.startup_exe_sha256.write() {
                            *g = exe_sha;
                        }
                        if let Ok(mut g) = st.startup_text_sha256.write() {
                            *g = text_sha;
                        }
                        if let Ok(mut p) = st.posture.write() {
                            p.folder_dacl_hardened = scan.folder_dacl_ok;
                            p.usb_key_detected = scan.usb_found;
                            p.rat_artifacts_found = scan.rat_artifacts_found;
                            p.foreign_dlls_detected = scan.foreign_dlls_detected;
                            p.tpm_sealed_storage = scan.tpm_ok;
                            p.running_as_admin = scan.running_as_admin;
                            p.hardware_bound_storage = scan.hardware_bound;
                            p.secure_boot_enabled = scan.os_sec.secure_boot_enabled;
                            p.hvci_enabled = scan.os_sec.hvci_enabled;
                            p.lsa_ppl_enabled = scan.os_sec.lsa_ppl_enabled;
                            p.credential_guard_enabled = scan.os_sec.credential_guard_enabled;
                            p.test_signing_detected = scan.os_sec.test_signing_detected;
                            p.kernel_debugger_detected = scan.os_sec.kernel_debugger_detected;
                            p.uac_enabled = scan.os_sec.uac_enabled;
                            p.uac_strict = scan.os_sec.uac_strict;
                        }
                    }
                }
            });


            let upd_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                let proxy = upd_handle.try_state::<AppState>().and_then(|st| st.settings.read().ok().map(|s| s.socks5_proxy.clone())).unwrap_or_default();
                let res = check_github_release(&proxy).await;
                if let Some(st) = upd_handle.try_state::<AppState>() {
                    if let Ok(mut g) = st.update_status.write() { *g = res.clone(); }
                    if res.update_required {
                        hide_all_tab_webviews(&upd_handle, st.inner());
                        let _ = upd_handle.emit("zerion://update-required", &res);
                    }
                }
            });

            let ping_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let (enabled, proxy) = ping_handle
                    .try_state::<AppState>()
                    .and_then(|st| {
                        st.settings
                            .read()
                            .ok()
                            .map(|s| (s.anonymous_install_counter, s.socks5_proxy.clone()))
                    })
                    .unwrap_or((true, String::new()));
                if enabled {
                    let _ = report_anonymous_install_ping(&proxy).await;
                }
            });

            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let _ = hide_current_thread_from_debugger();

                let mut ticker = tokio::time::interval(Duration::from_secs(5));
                let mut tick_count: u64 = 0;
                loop {
                    ticker.tick().await;
                    tick_count = tick_count.wrapping_add(1);
                    if let Some(st) = handle.try_state::<AppState>() {
                        let expired_pending = st.pending_credential.write().ok().map(|mut pg| {
                            if pg.as_ref().map(|p| Instant::now() >= p.expires_at).unwrap_or(false) {
                                *pg = None;
                                true
                            } else {
                                false
                            }
                        }).unwrap_or(false);
                        if expired_pending {
                            let _ = handle.emit("zerion://credential-prompt-cleared", ());
                        }

                        if tick_count % 360 == 0 {
                            let uh = handle.clone();
                            tauri::async_runtime::spawn(async move {
                                let proxy = uh.try_state::<AppState>().and_then(|s| s.settings.read().ok().map(|cfg| cfg.socks5_proxy.clone())).unwrap_or_default();
                                let res = check_github_release(&proxy).await;
                                if let Some(s) = uh.try_state::<AppState>() {
                                    if let Ok(mut g) = s.update_status.write() { *g = res.clone(); }
                                    if res.update_required {
                                        hide_all_tab_webviews(&uh, s.inner());
                                        let _ = uh.emit("zerion://update-required", &res);
                                    }
                                }
                            });
                        }

                        let h_chk = handle.clone();
                        let (dump_tripped, threat_reason) = tokio::task::spawn_blocking(move || {
                            let tripped = h_chk
                                .try_state::<AppState>()
                                .map(|s| s.anti_dump.check_dump_tripwire())
                                .unwrap_or(false);
                            (tripped, runtime_threat_detected())
                        })
                        .await
                        .unwrap_or((false, None));

                        if dump_tripped {
                            let _ = wipe_clipboard_now();
                            st.clear_pending_credential();
                            let _ = st.vault.write().map(|mut v| v.take());
                            let _ = st.ram_cipher.rotate_key();
                            if let Ok(mut p) = st.posture.write() {
                                p.memory_dump_detected = true;
                                p.ram_key_rotations = st.ram_cipher.rotation_count();
                            }
                            let _ = handle.emit(
                                "zerion://threat-alert",
                                "threat_dump_heuristic",
                            );
                        }

                        if let Some(reason) = threat_reason {
                            let _ = wipe_clipboard_now();
                            let had_vault = st
                                .vault
                                .write()
                                .map(|mut v| v.take().is_some())
                                .unwrap_or(false);
                            let _ = st.ram_cipher.rotate_key();
                            if let Ok(mut p) = st.posture.write() {
                                p.debugger_detected = true;
                            }
                            if had_vault {
                                let _ = handle.emit("zerion://threat-alert", reason);
                            }
                        }

                        if tick_count % 6 == 0 {
                            let (hardened, dumper_hit) = tokio::task::spawn_blocking(|| {
                                (
                                    harden_child_webview_processes_dacl(),
                                    detect_live_dumper_process().is_some(),
                                )
                            })
                            .await
                            .unwrap_or((0, false));
                            if hardened > 0 {
                                if let Ok(mut p) = st.posture.write() {
                                    p.child_processes_hardened = hardened;
                                }
                            }
                            if dumper_hit {
                                let _ = wipe_clipboard_now();
                                let had_vault = st
                                    .vault
                                    .write()
                                    .map(|mut v| v.take().is_some())
                                    .unwrap_or(false);
                                let _ = st.ram_cipher.rotate_key();
                                if had_vault {
                                    let _ = handle.emit("zerion://threat-alert", "threat_dumper_process");
                                }
                            }
                        }

                        if tick_count % 18 == 0 {
                            let expected_text = st
                                .startup_text_sha256
                                .read()
                                .ok()
                                .and_then(|g| g.clone());
                            let text_ok = tokio::task::spawn_blocking(move || {
                                verify_live_text_section_unchanged(expected_text.as_deref())
                            })
                            .await
                            .unwrap_or(true);
                            if !text_ok {
                                let _ = wipe_clipboard_now();
                                st.clear_pending_credential();
                            let _ = st.vault.write().map(|mut v| v.take());
                                let _ = st.ram_cipher.rotate_key();
                                if let Ok(mut p) = st.posture.write() {
                                    p.text_section_intact = false;
                                }
                                let _ = handle.emit(
                                    "zerion://threat-alert",
                                    "threat_text_tampered",
                                );
                            }
                        }

                        if tick_count % 36 == 0 {
                            let expected_exe = st
                                .startup_exe_sha256
                                .read()
                                .ok()
                                .map(|g| g.clone())
                                .unwrap_or_default();
                            let (bin_ok, dll_hits) = tokio::task::spawn_blocking(move || {
                                (
                                    if expected_exe.is_empty() {
                                        true
                                    } else {
                                        verify_live_binary_unchanged(&expected_exe)
                                    },
                                    scan_loaded_dll_injections(),
                                )
                            })
                            .await
                            .unwrap_or((true, Vec::new()));

                            if !bin_ok {
                                let _ = wipe_clipboard_now();
                                st.clear_pending_credential();
                            let _ = st.vault.write().map(|mut v| v.take());
                                if let Ok(mut p) = st.posture.write() {
                                    p.binary_tampered = true;
                                }
                                let _ = handle.emit(
                                    "zerion://threat-alert",
                                    "threat_binary_tampered",
                                );
                            }

                            if !dll_hits.is_empty() {
                                let _ = wipe_clipboard_now();
                                let had_vault = st
                                    .vault
                                    .write()
                                    .map(|mut v| v.take().is_some())
                                    .unwrap_or(false);
                                if let Ok(mut p) = st.posture.write() {
                                    p.foreign_dlls_detected = dll_hits.len();
                                }
                                if had_vault {
                                    let _ = handle.emit(
                                        "zerion://threat-alert",
                                        "threat_dll_injection",
                                    );
                                }
                            }

                            let h_rot = handle.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Some(s) = h_rot.try_state::<AppState>() {
                                    let _ = rotate_ram_key_and_reseal(s.inner());
                                }
                            })
                            .await;
                        }

                        if tick_count % 60 == 0 {
                            let now_inst = Instant::now();
                            if let Ok(mut dns) = st.dns_cache.write() {
                                dns.retain(|_, (_, exp)| *exp > now_inst);
                            }
                            if let Ok(mut news) = st.news_cache.write() {
                                news.retain(|_, (ts, _)| now_inst.duration_since(*ts) < Duration::from_secs(300));
                            }
                            let h_snap = handle.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Some(s) = h_snap.try_state::<AppState>() {
                                    let _ = seal_active_session_snapshot(s.inner());
                                }
                            })
                            .await;
                        }

                        if tick_count % 4 == 0 {
                            let (timeout_mins, sleep_mins) = st
                                .settings
                                .read()
                                .map(|s| (s.auto_lock_minutes, s.tab_sleep_minutes))
                                .unwrap_or((5, 10));

                            if timeout_mins > 0 {
                                let should_lock = st
                                    .vault
                                    .read()
                                    .ok()
                                    .and_then(|v| {
                                        v.as_ref().map(|s| {
                                            Instant::now().duration_since(s.last_activity)
                                                >= Duration::from_secs(timeout_mins * 60)
                                        })
                                    })
                                    .unwrap_or(false);

                                if should_lock {
                                    let _ = seal_active_session_snapshot(st.inner());
                                    let _ = wipe_clipboard_now();
                                    st.clear_pending_credential();
                                    if let Ok(mut v) = st.vault.write() {
                                        *v = None;
                                    }
                                    let _ = st.ram_cipher.rotate_key();
                                    if let Ok(mut p) = st.posture.write() {
                                        p.ram_key_locked = st.ram_cipher.is_ram_locked();
                                        p.ram_key_rotations = st.ram_cipher.rotation_count();
                                    }
                                    let _ = handle.emit("zerion://vault-autolocked", ());
                                }
                            }

                            if sleep_mins > 0 {
                                let slept = sleep_inactive_tabs(&handle, &st, sleep_mins * 60);
                                if slept > 0 {
                                    let _ = handle.emit("zerion://tabs-changed", ());
                                }
                            }
                        }
                    }
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::Resized(_) => {
                let app = window.app_handle();
                if window.is_minimized().unwrap_or(false) {
                    let app_lock = app.clone();
                    tauri::async_runtime::spawn(async move {
                        let _ = tokio::task::spawn_blocking(move || {
                            if let Some(st) = app_lock.try_state::<AppState>() {
                                let lock_min = st
                                    .settings
                                    .read()
                                    .map(|s| s.lock_on_minimize)
                                    .unwrap_or(true);
                                if lock_min {
                                    let is_open = st
                                        .vault
                                        .read()
                                        .map(|v| v.is_some())
                                        .unwrap_or(false);
                                    if is_open {
                                        let _ = seal_active_session_snapshot(st.inner());
                                        let _ = wipe_clipboard_now();
                                        st.clear_pending_credential();
                                        if let Ok(mut v) = st.vault.write() {
                                            *v = None;
                                        }
                                        let _ = st.ram_cipher.rotate_key();
                                        let _ = app_lock.emit("zerion://vault-autolocked", ());
                                    }
                                }
                            }
                        })
                        .await;
                    });
                }
                let _ = app.emit("zerion://window-resized", ());
            }
            WindowEvent::ScaleFactorChanged { .. } => {
                let app = window.app_handle();
                if !window.is_minimized().unwrap_or(false) {
                    clamp_window_to_monitor(window);
                    if let Some(st) = app.try_state::<AppState>() {
                        if let Ok(mut rt) = st.browser.write() {
                            rt.webview_layout_cache.clear();
                        }
                    }
                    let _ = app.emit("zerion://window-resized", ());
                }
            }
            WindowEvent::CloseRequested { .. } => {
                let app = window.app_handle();
                if let Some(st) = app.try_state::<AppState>() {
                    browser::panic::secure_shutdown_seal_and_scrub(app, &st);
                }
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            browser::window_cmds::window_minimize,
            browser::window_cmds::window_toggle_maximize,
            browser::window_cmds::window_toggle_always_on_top,
            browser::window_cmds::window_close,
            browser::window_cmds::window_start_drag,
            browser::os_integration::os_integration_status,
            browser::os_integration::os_set_default_browser,
            browser::os_integration::os_toggle_desktop_shortcut,
            browser::os_integration::os_toggle_start_menu_shortcut,
            browser::os_integration::os_pin_to_taskbar,
            browser::os_integration::os_toggle_autostart,
            browser::os_integration::startup_url_take,
            browser::commands::system_locale,
            browser::commands::browser_snapshot,
            browser::commands::tab_create,
            browser::commands::tab_duplicate,
            browser::commands::tab_select,
            browser::commands::tab_show_home,
            browser::commands::tab_sleep_inactive,
            browser::commands::tab_close,
            browser::commands::tab_close_others,
            browser::commands::tab_reopen_closed,
            browser::commands::tab_toggle_pin,
            browser::commands::tab_navigate,
            browser::commands::tab_eval_action,
            browser::commands::viewport_update,
            browser::commands::split_toggle,
            browser::commands::split_set_ratio,
            browser::commands::workspace_select,
            browser::commands::workspace_create,
            browser::commands::sec_clear_all,
            browser::commands::settings_get,
            browser::commands::settings_update,
            browser::commands::apply_privacy_mode,
            browser::commands::privacy_engine_status,
            browser::commands::security_posture,
            browser::commands::site_security_report,
            browser::commands::security_readiness_score,
            browser::commands::binary_integrity,
            browser::commands::rat_threat_scan,
            browser::commands::network_audit_list,
            browser::commands::network_audit_clear,
            browser::commands::proxy_exit_check,
            browser::commands::dns_lookup,
            browser::commands::news_fetch_country,
            browser::commands::history_list,
            browser::commands::history_clear,
            browser::commands::download_start,
            browser::commands::download_list,
            browser::commands::download_shred,
            browser::commands::download_open_file,
            browser::commands::download_show_in_folder,
            browser::commands::quicktabs_list,
            browser::commands::quicktabs_save,
            browser::commands::folder_storage_audit,
            browser::commands::file_encrypt,
            browser::commands::file_decrypt,
            browser::commands::file_shred_path,
            extensions::commands::ext_list,
            extensions::commands::ext_toggle,
            extensions::commands::ext_install_xpi_path,
            extensions::commands::ext_install_xpi_base64,
            extensions::commands::ext_create_custom,
            extensions::commands::ext_remove,
            vault::commands::vault_status,
            vault::commands::vault_usb_status,
            vault::commands::vault_usb_create_keyfile,
            vault::commands::vault_generate_keyfile,
            vault::commands::vault_init,
            vault::commands::vault_init_ram_only,
            vault::commands::vault_unlock,
            vault::commands::vault_lock,
            vault::commands::vault_seal_session_now,
            vault::commands::vault_change_password,
            vault::commands::vault_list_credentials,
            vault::commands::vault_save_credential,
            vault::commands::vault_delete_credential,
            vault::commands::vault_peek_credential_password,
            vault::commands::vault_copy_credential_password,
            vault::commands::vault_extract_credentials,
            vault::commands::vault_totp_code,
            vault::commands::vault_health_audit,
            vault::commands::vault_copy_secret,
            vault::commands::vault_generate_secret,
            vault::commands::vault_list_bookmarks,
            vault::commands::vault_add_bookmark,
            vault::commands::vault_delete_bookmark,
            vault::commands::vault_list_notes,
            vault::commands::vault_save_note,
            vault::commands::vault_delete_note,
            vault::commands::vault_export_offline_backup,
            vault::commands::vault_import_offline_backup,
            vault::commands::vault_shred_all,
            vault::commands::vault_import_csv,
            vault::commands::vault_import_csv_file,
            vault::commands::vault_get_pending_credential,
            vault::commands::vault_peek_pending_password,
            vault::commands::vault_save_pending_credential,
            vault::commands::vault_dismiss_pending_credential,
            vault::commands::vault_remove_never_domain,
            vault::commands::vault_toggle_favorite,
            vault::commands::vault_copy_totp_code,
            vault::commands::vault_get_password_history,
            vault::commands::vault_restore_password_history,
            vault::commands::vault_export_backup_file,
            vault::commands::vault_import_backup_file,
            browser::commands::update_status,
            browser::commands::update_check_now,
            browser::commands::update_download_and_install,
            browser::commands::update_open_release_page,
        ])
        .run(tauri::generate_context!())
        .expect("failed to launch zerion");
}
