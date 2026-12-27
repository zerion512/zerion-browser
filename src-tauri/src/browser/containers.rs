use crate::config::SecSettings;

pub fn effective_settings_for_workspace(base: &SecSettings, strict_ghost: bool) -> SecSettings {
    if !strict_ghost {
        return base.clone();
    }
    let mut strict = base.clone();
    strict.force_https = true;
    strict.strip_tracking_params = true;
    strict.block_trackers = true;
    strict.block_webrtc = true;
    strict.spoof_fingerprint = true;
    strict.block_permissions = true;
    strict.strip_referer = true;
    strict.block_popups = true;
    strict.ram_history_enabled = false;
    strict.jitless_mode = true;
    strict.doh_for_tabs = true;
    strict.block_lan_ssrf = true;
    strict.block_punycode_homographs = true;
    strict.ultra_anti_fingerprint = true;
    strict.strict_port_firewall = true;
    strict.block_wasm = true;
    strict.block_cryptominers = true;
    strict.clamp_cookie_lifetime = true;
    strict.clipboard_hijack_guard = true;
    strict.ech_enabled = true;
    strict.strict_https_only = true;
    strict.doh_killswitch = true;
    strict.block_ipv6_leaks = true;
    strict.privacy_mode = "maximum".to_string();
    strict
}
