use crate::browser::containers::effective_settings_for_workspace;
use crate::browser::window_cmds::compute_clamped_window_geometry;
use crate::browser::downloads::{is_dangerous_executable_name, sanitize_filename};
use crate::browser::updater::{
    is_newer_version, is_trusted_github_asset_url, validate_external_release_url,
    verify_sha256_match,
};
use crate::config::SecSettings;
use crate::sec::cookie_guard::{append_privacy_headers_flags, harden_set_cookie_header, should_strip_request_header, should_strip_response_header};
use crate::sec::dns_privacy::validate_dns_domain;
use crate::sec::download_guard::inspect_downloaded_file;
use crate::sec::ipc_guard::{is_allowed_shell_url, is_forbidden_content_navigation};
use crate::sec::privacy_engine::{
    apply_privacy_mode_preset, build_hardened_chromium_args, build_privacy_engine_report,
    evaluate_privacy_policy, normalize_privacy_settings,
};
use crate::sec::shield_script::build_preload_script;
use crate::sec::tracker_list::{
    is_host_blocked, is_tracking_pixel_path, parse_filter_domain_rule,
};
use crate::sec::url_sanitizer::{is_dangerous_scheme, sanitize_and_resolve};
use crate::vault::capture::{CaptureChannel, CapturedForm};
use crate::vault::schema::{CredentialEntry, PasswordHistoryEntry};
use url::Url;

#[test]
fn test_privacy_by_default_and_policy_invariants() {
    let defaults = SecSettings::default();
    assert!(defaults.doh_for_tabs);
    assert!(defaults.doh_killswitch);
    assert!(defaults.strict_https_only);
    assert!(defaults.block_ipv6_leaks);
    assert!(defaults.block_webrtc);
    assert!(defaults.block_lan_ssrf);
    assert!(defaults.block_trackers);
    assert!(defaults.clamp_cookie_lifetime);

    let mut inconsistent = SecSettings::default();
    inconsistent.doh_for_tabs = false;
    inconsistent.doh_killswitch = true;
    inconsistent.force_https = false;
    inconsistent.strict_https_only = true;
    inconsistent.spoof_fingerprint = false;
    inconsistent.ultra_anti_fingerprint = true;

    let normalized = normalize_privacy_settings(&inconsistent);
    assert!(normalized.doh_for_tabs);
    assert!(normalized.force_https);
    assert!(normalized.spoof_fingerprint);
}

#[test]
fn test_renderer_isolation_and_chromium_sandbox_hardening() {
    let settings = SecSettings::default();
    let policy = evaluate_privacy_policy(&settings, false, 45678);
    let args = build_hardened_chromium_args(&policy, false, false);

    assert!(args.contains("--site-per-process"));
    assert!(args.contains("--isolate-origins=https://tauri.localhost"));
    assert!(args.contains("StrictOriginIsolation"));
    assert!(args.contains("ThirdPartyStoragePartitioning"));
    assert!(args.contains("PartitionedCookies"));
    assert!(args.contains("BlockInsecurePrivateNetworkRequests"));
    assert!(args.contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
    assert!(args.contains("--enforce-webrtc-ip-permission-check"));
    assert!(args.contains("--disable-quic"));
    assert!(!args.contains("--no-sandbox"));
    assert!(!args.contains("--disable-web-security"));
    assert!(!args.contains("--lang=en-US,EncryptedClientHello"));
}

#[test]
fn test_dns_leak_and_network_fallback_guards() {
    let settings = SecSettings::default();
    let policy = evaluate_privacy_policy(&settings, false, 40123);
    assert!(policy.requires_local_proxy);
    assert!(policy.doh_fail_closed);
    assert!(policy.ipv6_leak_guard);

    assert!(validate_dns_domain("example.com").is_ok());
    assert!(validate_dns_domain("-bad.example").is_err());
    assert!(validate_dns_domain("bad host.com").is_err());
}

#[test]
fn test_webrtc_and_fingerprinting_preload_protections() {
    let settings = SecSettings::default();
    let channel = CaptureChannel::generate();
    let script = build_preload_script(&settings, &[], &channel);

    assert!(script.contains("RTCPeerConnection"));
    assert!(script.contains("getImageData"));
    assert!(script.contains("getShaderPrecisionFormat"));
    assert!(script.contains("getChannelData"));
    assert!(script.contains("baseLatency"));
    assert!(script.contains("Intl.NumberFormat"));
    assert!(script.contains("getBoundingClientRect"));
    assert!(script.contains("getUserMedia"));
    assert!(script.contains("getDisplayMedia"));
    assert!(script.contains("brand: 'Zerion', version: '3.0'"));
    assert!(script.contains("no-preference"));
}

#[test]
fn test_cookie_isolation_and_privacy_headers() {
    assert!(should_strip_request_header("sec-ch-ua: \"Chromium\""));
    assert!(should_strip_request_header("x-client-data: test"));
    assert!(should_strip_request_header("accept-language: de-DE"));
    let mut out = String::new();
    append_privacy_headers_flags(&mut out, true, true);
    assert!(out.contains("Sec-GPC: 1"));
    assert!(out.contains("DNT: 1"));
    assert!(out.contains("Upgrade-Insecure-Requests: 1"));
}

#[test]
fn test_session_isolation_in_strict_ghost_workspace() {
    let mut relaxed = SecSettings::default();
    relaxed.ram_history_enabled = true;
    relaxed.jitless_mode = false;
    relaxed.block_wasm = false;
    relaxed.strict_https_only = false;
    relaxed.doh_killswitch = false;
    relaxed.block_ipv6_leaks = false;

    let ghost = effective_settings_for_workspace(&relaxed, true);
    assert!(!ghost.ram_history_enabled);
    assert!(ghost.jitless_mode);
    assert!(ghost.block_wasm);
    assert!(ghost.strict_https_only);
    assert!(ghost.doh_killswitch);
    assert!(ghost.block_ipv6_leaks);
}

#[test]
fn test_ipc_authorization_and_csp_bypass_defense() {
    assert!(is_allowed_shell_url(&Url::parse("https://tauri.localhost/index.html").unwrap()));
    assert!(!is_allowed_shell_url(&Url::parse("https://attacker.example/").unwrap()));
    assert!(!is_allowed_shell_url(&Url::parse("about:srcdoc").unwrap()));
    assert!(is_forbidden_content_navigation(&Url::parse("https://tauri.localhost/").unwrap()));
    assert!(is_forbidden_content_navigation(&Url::parse("https://ipc.localhost/cmd").unwrap()));
    assert!(is_forbidden_content_navigation(&Url::parse("https://asset.localhost/a").unwrap()));
    assert!(is_forbidden_content_navigation(&Url::parse("data:image/svg+xml,<svg/>").unwrap()));
    assert!(is_forbidden_content_navigation(&Url::parse("about:srcdoc").unwrap()));
    assert!(is_dangerous_scheme("javascript:alert(1)"));
    assert!(is_dangerous_scheme("data:image/svg+xml,<svg/>"));
    assert!(is_dangerous_scheme("tauri://localhost"));
}

#[test]
fn test_tracker_adblock_rules_pixels_and_url_param_stripping() {
    assert!(is_host_blocked("analytics.google.com", &[]));
    assert_eq!(parse_filter_domain_rule("||ads.example.org^$third-party").as_deref(), Some("ads.example.org"));
    assert_eq!(parse_filter_domain_rule("0.0.0.0 tracker.example.net").as_deref(), Some("tracker.example.net"));
    assert!(parse_filter_domain_rule("! comment").is_none());
    assert!(parse_filter_domain_rule("@@||allow.example.com^").is_none());

    let custom = vec![
        "||custom-tracker.example^".to_string(),
        "0.0.0.0 telemetry.vendor.test".to_string(),
    ];
    assert!(is_host_blocked("sub.custom-tracker.example", &custom));
    assert!(is_host_blocked("telemetry.vendor.test", &custom));
    assert!(!is_host_blocked("docs.rust-lang.org", &custom));
    assert!(is_tracking_pixel_path("/g/collect?v=2"));
    assert!(is_tracking_pixel_path("/img/pixel.gif"));
    assert!(!is_tracking_pixel_path("/articles/rust-security"));

    let settings = SecSettings::default();
    let res = sanitize_and_resolve(
        "http://example.com/page?id=42&utm_source=x&fbclid=abc&_ga=123&pf_rd_r=zzz",
        &settings,
    )
    .unwrap();
    assert_eq!(res.url.scheme(), "https");
    assert_eq!(res.stripped_count, 4);
    assert_eq!(res.url.query(), Some("id=42"));
}

#[test]
fn test_update_tampering_downgrade_and_url_safety() {
    assert!(is_newer_version("3.1.0", "3.0.0"));
    assert!(!is_newer_version("3.0.0", "3.0.0"));
    assert!(!is_newer_version("2.6.0", "3.0.0"));

    let valid_hash = "a".repeat(64);
    let wrong_hash = "b".repeat(64);
    assert!(verify_sha256_match(Some(&valid_hash), &valid_hash).is_ok());
    assert!(verify_sha256_match(Some(&valid_hash), &wrong_hash).is_err());
    assert!(verify_sha256_match(None, &valid_hash).is_err());

    assert!(is_trusted_github_asset_url(
        "https://github.com/zerion512/zerion-browser/releases/download/v2.6.0/Zerion_2.6.0_x64-setup.exe"
    ));
    assert!(!is_trusted_github_asset_url("http://github.com/zerion512/zerion-browser/releases/download/v2.6.0/a.exe"));
    assert!(!is_trusted_github_asset_url("https://evil.example/a.exe"));

    assert_eq!(
        validate_external_release_url("https://evil.example/zerion512/zerion-browser"),
        "https://github.com/zerion512/zerion-browser/releases/latest"
    );
}

#[test]
fn test_download_security_filename_and_masquerade_detection() {
    assert_eq!(sanitize_filename("../../evil.exe"), "evil.exe");
    assert_eq!(sanitize_filename("CON.txt"), "_CON.txt");
    assert_eq!(sanitize_filename("NUL"), "_NUL");
    assert!(is_dangerous_executable_name("invoice.pdf.exe"));
    assert!(!is_dangerous_executable_name("manual.pdf"));

    let tmp = std::env::temp_dir().join(format!("zerion_test_masq_{}.pdf", std::process::id()));
    std::fs::write(&tmp, b"MZ\x90\x00\x03\x00\x00\x00").unwrap();
    let verdict = inspect_downloaded_file(&tmp, "invoice.pdf");
    let _ = std::fs::remove_file(&tmp);
    assert!(verdict.masquerade_detected);
    assert_eq!(verdict.risk_level, "high_risk");
}

#[test]
fn test_secret_memory_debug_redaction() {
    let cred = CredentialEntry {
        id: "1".to_string(),
        site: "example.com".to_string(),
        url: "https://example.com".to_string(),
        username: "alice".to_string(),
        password: "SuperSecretPassword!99".to_string(),
        totp_secret: "JBSWY3DPEHPK3PXP".to_string(),
        notes: "Private recovery codes".to_string(),
        updated_at: 1,
        category: "General".to_string(),
        favorite: false,
        created_at: 1,
        password_history: vec![PasswordHistoryEntry {
            password: "OldSecretPassword!11".to_string(),
            updated_at: 1,
        }],
    };
    let dbg = format!("{:?}", cred);
    assert!(!dbg.contains("SuperSecretPassword!99"));
    assert!(!dbg.contains("JBSWY3DPEHPK3PXP"));
    assert!(!dbg.contains("Private recovery codes"));
    assert!(dbg.contains("[REDACTED]"));

    let ch = CaptureChannel::generate();
    let ch_dbg = format!("{:?}", ch);
    assert!(!ch_dbg.contains(&ch.auth_token));
    assert!(ch_dbg.contains("[REDACTED]"));

    let form = CapturedForm {
        url: "https://example.com/login".to_string(),
        host: "example.com".to_string(),
        site: "example.com".to_string(),
        username: "alice".to_string(),
        password: "FormSecret!42".to_string(),
    };
    let f_dbg = format!("{:?}", form);
    assert!(!f_dbg.contains("FormSecret!42"));
    assert!(f_dbg.contains("[REDACTED]"));
}

#[test]
fn test_v3_privacy_modes_standard_strict_maximum() {
    let base = SecSettings::default();
    assert_eq!(base.privacy_mode, "strict");

    let std_mode = apply_privacy_mode_preset(&base, "standard");
    assert_eq!(std_mode.privacy_mode, "standard");
    assert!(std_mode.block_trackers);
    assert!(std_mode.force_https);
    assert!(!std_mode.strict_https_only);
    assert!(!std_mode.doh_killswitch);
    assert!(!std_mode.jitless_mode);
    let std_pol = evaluate_privacy_policy(&std_mode, false, 45678);
    assert!(!std_pol.ephemeral_tabs);
    assert!(!std_pol.timing_coarsening);

    let strict_mode = apply_privacy_mode_preset(&base, "strict");
    assert_eq!(strict_mode.privacy_mode, "strict");
    assert!(strict_mode.strict_https_only);
    assert!(strict_mode.doh_killswitch);
    assert!(strict_mode.ultra_anti_fingerprint);
    assert!(!strict_mode.jitless_mode);

    let max_mode = apply_privacy_mode_preset(&base, "maximum");
    assert_eq!(max_mode.privacy_mode, "maximum");
    assert!(max_mode.jitless_mode);
    assert!(max_mode.block_wasm);
    assert!(max_mode.anti_capture);
    assert!(!max_mode.ram_history_enabled);
    let max_pol = evaluate_privacy_policy(&max_mode, false, 45678);
    assert!(max_pol.ephemeral_tabs);
    assert!(max_pol.timing_coarsening);
    assert!(max_pol.cookie_samesite_strict);
    let max_args = build_hardened_chromium_args(&max_pol, true, true);
    assert!(max_args.contains("SharedArrayBuffer"));
    assert!(max_args.contains("--js-flags=--jitless,--no-expose-wasm"));
}

#[test]
fn test_v3_maximum_mode_preload_timing_sensors_and_permissions() {
    let max_mode = apply_privacy_mode_preset(&SecSettings::default(), "maximum");
    let channel = CaptureChannel::generate();
    let script = build_preload_script(&max_mode, &[], &channel);
    assert!(script.contains("navigator.permissions.query"));
    assert!(script.contains("Math.floor(origPerfNow())"));
    assert!(script.contains("SharedArrayBuffer"));
    assert!(script.contains("DeviceOrientationEvent"));
    assert!(script.contains("ReportingObserver"));
    assert!(script.contains("document.fonts"));
    assert!(script.contains("brand: 'Zerion', version: '3.0'"));
}

#[test]
fn test_v3_cookie_samesite_and_telemetry_response_sanitization() {
    assert!(should_strip_response_header("nel: {\"report_to\":\"cf-nel\"}"));
    assert!(should_strip_response_header("report-to: {}"));
    assert!(should_strip_response_header("server-timing: total;dur=12"));
    let hardened = harden_set_cookie_header(
        "Set-Cookie: session=xyz; Path=/; Max-Age=9999999; SameSite=None",
        true,
        true,
    );
    assert!(hardened.contains("Max-Age=3600"));
    assert!(hardened.contains("SameSite=Strict"));
    assert!(!hardened.contains("SameSite=None"));
}

#[test]
fn test_v3_settings_backward_compat_from_v260_json() {
    let legacy_json = serde_json::to_value(SecSettings::default()).unwrap();
    let mut obj = legacy_json.as_object().unwrap().clone();
    obj.remove("privacy_mode");
    obj.remove("dock_position");
    obj.remove("glass_effects");
    let deserialized: SecSettings = serde_json::from_value(serde_json::Value::Object(obj)).unwrap();
    assert_eq!(deserialized.privacy_mode, "strict");
    assert_eq!(deserialized.dock_position, "bottom");
    assert!(deserialized.glass_effects);
}

#[test]
fn test_v3_expanded_tracker_list_and_report() {
    assert!(is_host_blocked("api.fpjs.io", &[]));
    assert!(is_host_blocked("browser-intake-datadoghq.com", &[]));
    assert!(is_host_blocked("cdn.permutive.com", &[]));
    assert!(!is_host_blocked("zerion.lol", &[]));

    let report = build_privacy_engine_report(&SecSettings::default(), 40123);
    assert_eq!(report.privacy_mode, "strict");
    assert!(report.sandbox_strict);
    assert!(report.zero_shell_telemetry);
    assert!(report.sensor_hardening);
}


#[test]
fn test_window_clamping_for_1366x768_and_scaled_displays() {
    let g_1366 = compute_clamped_window_geometry(1366.0, 768.0, 0.0, 0.0);
    assert!(g_1366.width < 1366.0);
    assert!(g_1366.height < 768.0);
    assert!(g_1366.pos_x >= 0.0);
    assert!(g_1366.pos_x + g_1366.width <= 1366.0);
    assert!(g_1366.pos_y + g_1366.height <= 768.0);
    assert!(g_1366.min_width <= g_1366.width);
    assert!(g_1366.min_height <= g_1366.height);

    let g_150 = compute_clamped_window_geometry(1280.0, 720.0, 0.0, 0.0);
    assert!(g_150.pos_x + g_150.width <= 1280.0);
    assert!(g_150.pos_y + g_150.height <= 720.0);

    let g_small = compute_clamped_window_geometry(1024.0, 600.0, 100.0, 50.0);
    assert!(g_small.pos_x >= 100.0);
    assert!(g_small.pos_x + g_small.width <= 1124.0);
    assert!(g_small.pos_y + g_small.height <= 650.0);

    let g_4k = compute_clamped_window_geometry(2560.0, 1440.0, 0.0, 0.0);
    assert_eq!(g_4k.width, 1380.0);
    assert_eq!(g_4k.height, 860.0);
}
