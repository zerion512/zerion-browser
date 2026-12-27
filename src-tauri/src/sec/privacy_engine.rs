use crate::config::SecSettings;
use serde::Serialize;

pub const ZERION_UNIFORM_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 Zerion/3.0";

pub fn canonical_privacy_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "standard" => "standard",
        "maximum" | "max" => "maximum",
        _ => "strict",
    }
}

pub fn canonical_dock_position(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "left" => "left",
        "hidden" | "off" => "hidden",
        _ => "bottom",
    }
}

pub fn apply_privacy_mode_preset(base: &SecSettings, mode: &str) -> SecSettings {
    let mut next = base.clone();
    let canonical = canonical_privacy_mode(mode);
    next.privacy_mode = canonical.to_string();
    match canonical {
        "standard" => {
            next.block_trackers = true;
            next.force_https = true;
            next.strict_https_only = false;
            next.strip_tracking_params = true;
            next.block_webrtc = true;
            next.block_permissions = true;
            next.spoof_fingerprint = true;
            next.ultra_anti_fingerprint = false;
            next.doh_for_tabs = true;
            next.doh_killswitch = false;
            next.block_ipv6_leaks = true;
            next.block_lan_ssrf = true;
            next.block_punycode_homographs = true;
            next.strict_port_firewall = true;
            next.strip_referer = true;
            next.block_popups = true;
            next.block_cryptominers = true;
            next.clamp_cookie_lifetime = true;
            next.clipboard_hijack_guard = true;
            next.ech_enabled = true;
            next.jitless_mode = false;
            next.block_wasm = false;
            next.anti_capture = false;
        }
        "maximum" => {
            next.block_trackers = true;
            next.force_https = true;
            next.strict_https_only = true;
            next.strip_tracking_params = true;
            next.block_webrtc = true;
            next.block_permissions = true;
            next.spoof_fingerprint = true;
            next.ultra_anti_fingerprint = true;
            next.doh_for_tabs = true;
            next.doh_killswitch = true;
            next.doh_provider = "mullvad_adblock".to_string();
            next.block_ipv6_leaks = true;
            next.block_lan_ssrf = true;
            next.block_punycode_homographs = true;
            next.strict_port_firewall = true;
            next.strip_referer = true;
            next.block_popups = true;
            next.block_cryptominers = true;
            next.clamp_cookie_lifetime = true;
            next.clipboard_hijack_guard = true;
            next.ech_enabled = true;
            next.isolate_sensitive_domains = true;
            next.ram_history_enabled = false;
            next.jitless_mode = true;
            next.block_wasm = true;
            next.anti_capture = true;
        }
        _ => {
            next.block_trackers = true;
            next.force_https = true;
            next.strict_https_only = true;
            next.strip_tracking_params = true;
            next.block_webrtc = true;
            next.block_permissions = true;
            next.spoof_fingerprint = true;
            next.ultra_anti_fingerprint = true;
            next.doh_for_tabs = true;
            next.doh_killswitch = true;
            next.doh_provider = "mullvad_adblock".to_string();
            next.block_ipv6_leaks = true;
            next.block_lan_ssrf = true;
            next.block_punycode_homographs = true;
            next.strict_port_firewall = true;
            next.strip_referer = true;
            next.block_popups = true;
            next.block_cryptominers = true;
            next.clamp_cookie_lifetime = true;
            next.clipboard_hijack_guard = true;
            next.ech_enabled = true;
            next.isolate_sensitive_domains = true;
            next.jitless_mode = false;
            next.block_wasm = false;
            next.anti_capture = false;
        }
    }
    normalize_privacy_settings(&next)
}

#[derive(Debug, Clone, Serialize)]
pub struct EffectivePrivacyPolicy {
    pub enforced_settings: SecSettings,
    pub privacy_mode: String,
    pub requires_local_proxy: bool,
    pub sandbox_strict: bool,
    pub site_isolation: bool,
    pub ipv6_leak_guard: bool,
    pub doh_fail_closed: bool,
    pub https_strict: bool,
    pub uniform_fingerprint: bool,
    pub zero_shell_telemetry: bool,
    pub ephemeral_tabs: bool,
    pub timing_coarsening: bool,
    pub sensor_hardening: bool,
    pub cookie_samesite_strict: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrivacyEngineReport {
    pub version: String,
    pub privacy_mode: String,
    pub sandbox_strict: bool,
    pub site_isolation: bool,
    pub doh_enforced: bool,
    pub doh_fail_closed: bool,
    pub https_first: bool,
    pub ipv6_leak_guard: bool,
    pub lan_ssrf_guard: bool,
    pub uniform_fingerprint: bool,
    pub tracker_blocker: bool,
    pub cookie_isolation: bool,
    pub cookie_samesite_strict: bool,
    pub ephemeral_tabs: bool,
    pub timing_coarsening: bool,
    pub sensor_hardening: bool,
    pub zero_shell_telemetry: bool,
    pub local_proxy_enforced: bool,
}

pub fn normalize_privacy_settings(base: &SecSettings) -> SecSettings {
    let mut eff = base.clone();
    eff.privacy_mode = canonical_privacy_mode(&eff.privacy_mode).to_string();
    eff.dock_position = canonical_dock_position(&eff.dock_position).to_string();
    if eff.privacy_mode == "maximum" {
        eff.doh_killswitch = true;
        eff.doh_for_tabs = true;
        eff.strict_https_only = true;
        eff.force_https = true;
        eff.ultra_anti_fingerprint = true;
        eff.spoof_fingerprint = true;
        eff.block_webrtc = true;
        eff.block_permissions = true;
        eff.block_ipv6_leaks = true;
        eff.block_lan_ssrf = true;
        eff.clamp_cookie_lifetime = true;
        eff.ram_history_enabled = false;
    }
    if eff.doh_killswitch {
        eff.doh_for_tabs = true;
    }
    if eff.strict_https_only {
        eff.force_https = true;
    }
    if eff.ultra_anti_fingerprint {
        eff.spoof_fingerprint = true;
    }
    if eff.clipboard_ttl_secs > 300 {
        eff.clipboard_ttl_secs = 300;
    }
    if eff.auto_lock_minutes > 240 {
        eff.auto_lock_minutes = 240;
    }
    eff
}

pub fn evaluate_privacy_policy(
    base: &SecSettings,
    strict_ghost: bool,
    local_proxy_port: u16,
) -> EffectivePrivacyPolicy {
    let scoped = crate::browser::containers::effective_settings_for_workspace(base, strict_ghost);
    let enforced = normalize_privacy_settings(&scoped);
    let is_maximum = strict_ghost || enforced.privacy_mode == "maximum";
    let is_strict_or_max = is_maximum || enforced.privacy_mode == "strict";
    let requires_local_proxy = local_proxy_port > 0
        && (is_maximum
            || !enforced.socks5_proxy.trim().is_empty()
            || enforced.doh_for_tabs
            || enforced.doh_killswitch
            || enforced.strict_https_only
            || enforced.block_lan_ssrf
            || enforced.block_ipv6_leaks
            || enforced.block_trackers
            || enforced.strict_port_firewall);
    EffectivePrivacyPolicy {
        privacy_mode: enforced.privacy_mode.clone(),
        requires_local_proxy,
        sandbox_strict: true,
        site_isolation: true,
        ipv6_leak_guard: enforced.block_ipv6_leaks,
        doh_fail_closed: enforced.doh_killswitch || is_maximum,
        https_strict: enforced.strict_https_only || enforced.force_https,
        uniform_fingerprint: enforced.spoof_fingerprint || enforced.ultra_anti_fingerprint,
        zero_shell_telemetry: true,
        ephemeral_tabs: is_maximum,
        timing_coarsening: is_maximum,
        sensor_hardening: is_strict_or_max || enforced.block_permissions,
        cookie_samesite_strict: is_maximum,
        enforced_settings: enforced,
    }
}

pub fn build_hardened_chromium_args(
    policy: &EffectivePrivacyPolicy,
    use_jitless: bool,
    use_wasm_block: bool,
) -> String {
    let s = &policy.enforced_settings;
    let mut disabled = String::from(
        "MediaRouter,InterestFeedContentSuggestions,OptimizationHints,AutofillServerCommunication,AutofillEnableAccountWalletStorage,AutofillAddressProfileSavePrompt,AutofillCreditCardUpload,PasswordManager,PasswordLeakDetection,WebBluetooth,WebUSB,WebHID,WebSerial,WebXR,WebGPU,SharedStorageAPI,PrivateAggregationAPI,Topics,Fledge,InterestGroupStorage,AttributionReporting,BrowsingTopics,PrivacySandboxSettings4,Translate,WebTransport,DirectSockets,ComputePressure,IdleDetection,WebNFC,WebOTP,MetricsReporting,SafeBrowsingEnhancedProtection,DownloadBubble,GenericSensorExtraClasses,SensorExtraClasses,NetworkQualityEstimator",
    );
    if s.block_webrtc {
        disabled.push_str(",WebRtcHideLocalIpsWithMdns");
    }
    if policy.timing_coarsening {
        disabled.push_str(",SharedArrayBuffer");
    }

    let mut enabled = String::from(
        "ThirdPartyStoragePartitioning,PartitionedCookies,StrictOriginIsolation,AsyncDns,ParallelDownloading,BackForwardCache,BlockInsecurePrivateNetworkRequests,PrivateNetworkAccessSendPreflights",
    );
    if !policy.requires_local_proxy && s.ech_enabled {
        enabled.push_str(",EncryptedClientHello");
    }

    let mut args = format!(
        "--site-per-process --isolate-origins=https://tauri.localhost --force-color-profile=srgb --force-webrtc-ip-handling-policy=disable_non_proxied_udp --enforce-webrtc-ip-permission-check --no-pings --disable-sync --disable-component-update --disable-domain-reliability --disable-speech-api --disable-background-networking --disable-breakpad --disable-client-side-phishing-detection --disable-default-apps --disable-extensions-file-access-check --disable-features={} --enable-features={} --enable-gpu-rasterization --enable-zero-copy --disable-save-password-bubble",
        disabled, enabled
    );

    if policy.uniform_fingerprint {
        args.push_str(" --lang=en-US");
    }

    if policy.requires_local_proxy {
        args.push_str(" --disable-quic");
    } else if s.doh_for_tabs {
        let doh_tpl = match s.doh_provider.as_str() {
            "mullvad" => "https://dns.mullvad.net/dns-query",
            "mullvad_adblock" => "https://adblock.dns.mullvad.net/dns-query",
            "quad9" => "https://dns.quad9.net/dns-query",
            "google" => "https://dns.google/dns-query",
            _ => "https://cloudflare-dns.com/dns-query",
        };
        args.push_str(if s.doh_killswitch {
            " --dns-over-https-mode=secure --dns-over-https-templates="
        } else {
            " --dns-over-https-mode=automatic --dns-over-https-templates="
        });
        args.push_str(doh_tpl);
    }

    if use_jitless && use_wasm_block {
        args.push_str(" --js-flags=--jitless,--no-expose-wasm");
    } else if use_jitless {
        args.push_str(" --js-flags=--jitless");
    } else if use_wasm_block {
        args.push_str(" --js-flags=--no-expose-wasm");
    }

    args
}

pub fn build_privacy_engine_report(
    base: &SecSettings,
    local_proxy_port: u16,
) -> PrivacyEngineReport {
    let policy = evaluate_privacy_policy(base, false, local_proxy_port);
    let s = &policy.enforced_settings;
    PrivacyEngineReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        privacy_mode: policy.privacy_mode.clone(),
        sandbox_strict: policy.sandbox_strict,
        site_isolation: policy.site_isolation,
        doh_enforced: s.doh_for_tabs,
        doh_fail_closed: policy.doh_fail_closed,
        https_first: policy.https_strict,
        ipv6_leak_guard: policy.ipv6_leak_guard,
        lan_ssrf_guard: s.block_lan_ssrf,
        uniform_fingerprint: policy.uniform_fingerprint,
        tracker_blocker: s.block_trackers,
        cookie_isolation: s.clamp_cookie_lifetime,
        cookie_samesite_strict: policy.cookie_samesite_strict,
        ephemeral_tabs: policy.ephemeral_tabs,
        timing_coarsening: policy.timing_coarsening,
        sensor_hardening: policy.sensor_hardening,
        zero_shell_telemetry: policy.zero_shell_telemetry,
        local_proxy_enforced: policy.requires_local_proxy,
    }
}
