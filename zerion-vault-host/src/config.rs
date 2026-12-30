use crate::sec::process_dacl::{harden_directory_dacl, harden_sandbox_dir_dacl};
use crate::sec::sensitive_domains::default_sensitive_domains;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

pub const APP_NAME: &str = "Zerion";
pub const VAULT_FILE_NAME: &str = "vault.zrn";
pub const SESSION_VAULT_FILE_NAME: &str = "session.zrn";
pub const DEFAULT_HOME_URL: &str = "https://duckduckgo.com";
pub const MAX_HISTORY_ITEMS: usize = 300;
pub const MAX_CLOSED_TABS: usize = 24;
pub const MAX_AUDIT_LOGS: usize = 400;

fn default_language() -> String {
    "auto".to_string()
}

fn default_tab_sleep() -> u64 {
    10
}

fn default_true() -> bool {
    true
}

fn default_false() -> bool {
    false
}

fn default_saved_proxies() -> Vec<SavedProxy> {
    Vec::new()
}

fn default_theme() -> String {
    "obsidian".to_string()
}

fn default_never_save_domains() -> Vec<String> {
    Vec::new()
}

fn default_privacy_mode() -> String {
    "strict".to_string()
}

fn default_dock_position() -> String {
    "bottom".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedProxy {
    pub id: String,
    pub label: String,
    pub url: String,
    #[serde(default)]
    pub country: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecSettings {
    pub search_engine: String,
    pub force_https: bool,
    pub strip_tracking_params: bool,
    pub block_trackers: bool,
    pub block_webrtc: bool,
    pub spoof_fingerprint: bool,
    pub block_permissions: bool,
    pub strip_referer: bool,
    pub block_popups: bool,
    pub anti_capture: bool,
    pub clipboard_ttl_secs: u64,
    pub auto_lock_minutes: u64,
    pub ram_history_enabled: bool,
    pub dual_layer_cipher: bool,
    pub doh_provider: String,
    pub custom_user_agent: String,
    pub socks5_proxy: String,
    pub custom_blocklist: Vec<String>,
    #[serde(default = "default_language")]
    pub language: String,
    #[serde(default = "default_tab_sleep")]
    pub tab_sleep_minutes: u64,
    #[serde(default = "default_true")]
    pub lock_on_minimize: bool,
    #[serde(default = "default_true")]
    pub encrypt_sessions: bool,
    #[serde(default = "default_true")]
    pub isolate_sensitive_domains: bool,
    #[serde(default = "default_sensitive_domains")]
    pub sensitive_domains: Vec<String>,
    #[serde(default = "default_false")]
    pub jitless_mode: bool,
    #[serde(default = "default_true")]
    pub doh_for_tabs: bool,
    #[serde(default = "default_true")]
    pub block_lan_ssrf: bool,
    #[serde(default = "default_true")]
    pub block_punycode_homographs: bool,
    #[serde(default = "default_false")]
    pub ultra_anti_fingerprint: bool,
    #[serde(default = "default_false")]
    pub doh_killswitch: bool,
    #[serde(default = "default_true")]
    pub strict_port_firewall: bool,
    #[serde(default = "default_false")]
    pub block_wasm: bool,
    #[serde(default = "default_false")]
    pub strict_https_only: bool,
    #[serde(default = "default_saved_proxies")]
    pub saved_proxies: Vec<SavedProxy>,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_false")]
    pub theme_customized: bool,
    #[serde(default = "default_true")]
    pub block_cryptominers: bool,
    #[serde(default = "default_true")]
    pub clamp_cookie_lifetime: bool,
    #[serde(default = "default_true")]
    pub clipboard_hijack_guard: bool,
    #[serde(default = "default_true")]
    pub ech_enabled: bool,
    #[serde(default = "default_true")]
    pub password_prompt_enabled: bool,
    #[serde(default = "default_never_save_domains")]
    pub never_save_domains: Vec<String>,
    #[serde(default = "default_true")]
    pub block_ipv6_leaks: bool,
    #[serde(default = "default_false")]
    pub require_authenticode_updates: bool,
    #[serde(default = "default_privacy_mode")]
    pub privacy_mode: String,
    #[serde(default = "default_dock_position")]
    pub dock_position: String,
    #[serde(default = "default_true")]
    pub glass_effects: bool,
}

impl Default for SecSettings {
    fn default() -> Self {
        Self {
            search_engine: "duckduckgo".to_string(),
            force_https: true,
            strip_tracking_params: true,
            block_trackers: true,
            block_webrtc: true,
            spoof_fingerprint: true,
            block_permissions: true,
            strip_referer: true,
            block_popups: true,
            anti_capture: false,
            clipboard_ttl_secs: 15,
            auto_lock_minutes: 5,
            ram_history_enabled: false,
            dual_layer_cipher: true,
            doh_provider: "quad9".to_string(),
            custom_user_agent: String::new(),
            socks5_proxy: String::new(),
            custom_blocklist: Vec::new(),
            language: default_language(),
            tab_sleep_minutes: default_tab_sleep(),
            lock_on_minimize: true,
            encrypt_sessions: true,
            isolate_sensitive_domains: true,
            sensitive_domains: default_sensitive_domains(),
            jitless_mode: false,
            doh_for_tabs: true,
            block_lan_ssrf: true,
            block_punycode_homographs: true,
            ultra_anti_fingerprint: true,
            doh_killswitch: true,
            strict_port_firewall: true,
            block_wasm: false,
            strict_https_only: true,
            saved_proxies: Vec::new(),
            theme: default_theme(),
            theme_customized: false,
            block_cryptominers: true,
            clamp_cookie_lifetime: true,
            clipboard_hijack_guard: true,
            ech_enabled: true,
            password_prompt_enabled: true,
            never_save_domains: Vec::new(),
            block_ipv6_leaks: true,
            require_authenticode_updates: false,
            privacy_mode: default_privacy_mode(),
            dock_position: default_dock_position(),
            glass_effects: true,
        }
    }
}

pub fn app_data_dir() -> PathBuf {
    if let Ok(override_dir) = std::env::var("ZERION_DATA_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            let dir = PathBuf::from(trimmed);
            let _ = std::fs::create_dir_all(&dir);
            let _ = harden_directory_dacl(&dir);
            return dir;
        }
    }
    let base = dirs::data_local_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("zerion");
    let _ = std::fs::create_dir_all(&dir);
    let _ = harden_directory_dacl(&dir);
    dir
}

pub fn subdir(name: &str) -> PathBuf {
    let dir = app_data_dir().join(name);
    let _ = std::fs::create_dir_all(&dir);
    let _ = harden_directory_dacl(&dir);
    dir
}

pub fn keys_dir() -> PathBuf {
    subdir("keys")
}

pub fn vault_dir() -> PathBuf {
    subdir("vault")
}

pub fn quicktabs_dir() -> PathBuf {
    subdir("quicktabs")
}

pub fn config_dir() -> PathBuf {
    subdir("config")
}

pub fn extensions_dir() -> PathBuf {
    subdir("extensions")
}

pub fn downloads_meta_dir() -> PathBuf {
    subdir("downloads")
}

pub fn webcache_root_dir() -> PathBuf {
    let dir = app_data_dir().join("webcache");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub fn webcache_profile_dir(profile_key: &str) -> PathBuf {
    let clean: String = profile_key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(36)
        .collect();
    let suffix = if clean.is_empty() {
        "default".to_string()
    } else {
        clean
    };
    let dir = webcache_root_dir().join(suffix);
    let _ = std::fs::create_dir_all(&dir);
    let _ = harden_sandbox_dir_dacl(&dir);
    dir
}

pub fn vault_file_path() -> PathBuf {
    let new_path = vault_dir().join(VAULT_FILE_NAME);
    if !new_path.exists() {
        let legacy = app_data_dir().join(VAULT_FILE_NAME);
        if legacy.exists() {
            let _ = std::fs::rename(&legacy, &new_path);
        }
    }
    new_path
}

pub fn session_vault_file_path() -> PathBuf {
    vault_dir().join(SESSION_VAULT_FILE_NAME)
}

pub fn quicktabs_file_path() -> PathBuf {
    quicktabs_dir().join("quicktabs.zrn")
}

pub fn settings_file_path() -> PathBuf {
    config_dir().join("settings.zrn")
}

pub fn session_trace_path() -> PathBuf {
    config_dir().join("trace.zrn")
}

pub fn extensions_file_path() -> PathBuf {
    extensions_dir().join("extensions.zrn")
}

pub fn downloads_index_path() -> PathBuf {
    downloads_meta_dir().join("index.zrn")
}

pub fn folder_key_path() -> PathBuf {
    keys_dir().join("store.key")
}

pub fn tpm_key_path() -> PathBuf {
    keys_dir().join("store.tpm")
}

pub fn vault_tpm_key_path() -> PathBuf {
    keys_dir().join("vault.tpm")
}

pub fn vault_up_key_path() -> PathBuf {
    keys_dir().join("vault_up.tpm")
}

pub fn ephemeral_session_dir() -> PathBuf {
    std::env::temp_dir().join(format!("zerion-ephemeral-{}", std::process::id()))
}

pub fn ephemeral_profile_dir(profile_tag: &str) -> PathBuf {
    let clean_tag: String = profile_tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let suffix = if clean_tag.is_empty() {
        "std".to_string()
    } else {
        clean_tag
    };
    let dir = std::env::temp_dir().join(format!(
        "zerion-ephemeral-{}-{}",
        std::process::id(),
        suffix
    ));
    let _ = std::fs::create_dir_all(&dir);
    let _ = harden_sandbox_dir_dacl(&dir);
    dir
}

pub fn new_random_session_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ms-dt-{}", Uuid::new_v4().simple()));
    let _ = std::fs::create_dir_all(&dir);
    let _ = harden_sandbox_dir_dacl(&dir);
    dir
}
