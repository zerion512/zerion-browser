use crate::browser::downloads::DownloadItem;
use crate::browser::history::HistoryEntry;
use crate::browser::split_view::SplitState;
use crate::browser::tab_manager::TabRecord;
use crate::browser::updater::UpdateStatus;
use crate::browser::workspace::Workspace;
use crate::config::SecSettings;
use crate::crypto::folder_store::{
    load_persisted_downloads, load_persisted_extensions, load_persisted_settings,
};
use crate::crypto::memlock::LockedSeed;
use crate::crypto::ram_vault::{RamCipherEngine, SealedRamBlob};
use crate::extensions::schema::InstalledExtension;
use crate::sec::anti_dump::AntiDumpCanary;
use crate::sec::network_audit::NetworkEvent;
use crate::sec::news::CountryNewsFeed;
use crate::sec::process_guard::SecurityPosture;
use crate::vault::capture::{CaptureChannel, SealedPendingCredential};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::Instant;

pub struct VaultSession {
    pub seed: LockedSeed,
    pub salt: [u8; 64],
    pub keyfile_bound: bool,
    pub hardware_bound: bool,
    pub tpm_bound: bool,
    pub tpm_user_presence: bool,
    pub ram_only: bool,
    pub sealed_payload: SealedRamBlob,
    pub credential_count: usize,
    pub bookmark_count: usize,
    pub note_count: usize,
    pub last_activity: Instant,
}

pub struct BrowserRuntime {
    pub workspaces: Vec<Workspace>,
    pub active_workspace_id: String,
    pub tabs: HashMap<String, TabRecord>,
    pub webview_labels: HashMap<String, String>,
    pub webview_layout_cache: HashMap<String, (bool, i32, i32, i32, i32)>,
    pub tab_order: Vec<String>,
    pub active_tab_id: Option<String>,
    pub split: SplitState,
    pub closed_stack: Vec<String>,
    pub ram_history: Vec<HistoryEntry>,
    pub downloads: Vec<DownloadItem>,
    pub audit_log: Vec<NetworkEvent>,
    pub viewport_x: f64,
    pub viewport_y: f64,
    pub viewport_w: f64,
    pub viewport_h: f64,
    pub viewport_visible: bool,
}

impl Default for BrowserRuntime {
    fn default() -> Self {
        let default_ws = Workspace::default_list();
        let active_ws = default_ws[0].id.clone();
        let init_tab_id = "tab-initial-home".to_string();
        let init_tab = TabRecord {
            id: init_tab_id.clone(),
            workspace_id: active_ws.clone(),
            title: "New Tab".to_string(),
            url: String::new(),
            domain: String::new(),
            is_newtab: true,
            sleeping: false,
            last_active: crate::browser::tab_manager::now_unix_secs(),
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
        let mut tabs = HashMap::new();
        tabs.insert(init_tab_id.clone(), init_tab);
        Self {
            workspaces: default_ws,
            active_workspace_id: active_ws,
            tabs,
            webview_labels: HashMap::new(),
            webview_layout_cache: HashMap::new(),
            tab_order: vec![init_tab_id.clone()],
            active_tab_id: Some(init_tab_id),
            split: SplitState::default(),
            closed_stack: Vec::new(),
            ram_history: Vec::new(),
            downloads: load_persisted_downloads(),
            audit_log: Vec::new(),
            viewport_x: 0.0,
            viewport_y: 114.0,
            viewport_w: 1440.0,
            viewport_h: 786.0,
            viewport_visible: false,
        }
    }
}

pub struct AppState {
    pub vault: RwLock<Option<VaultSession>>,
    pub unlock_lock: tokio::sync::Mutex<()>,
    pub active_session_dir: RwLock<Option<PathBuf>>,
    pub ram_cipher: RamCipherEngine,
    pub anti_dump: AntiDumpCanary,
    pub startup_exe_sha256: RwLock<String>,
    pub startup_text_sha256: RwLock<Option<String>>,
    pub settings: RwLock<SecSettings>,
    pub browser: RwLock<BrowserRuntime>,
    pub extensions: RwLock<Vec<InstalledExtension>>,
    pub blocked_requests: AtomicU64,
    pub stripped_params: AtomicU64,
    pub failed_unlocks: AtomicU64,
    pub always_on_top: AtomicBool,
    pub local_proxy_port: AtomicU16,
    pub proxy_epoch: tokio::sync::watch::Sender<u64>,
    pub dns_cache: RwLock<HashMap<String, (Vec<IpAddr>, Instant)>>,
    pub news_cache: RwLock<HashMap<String, (Instant, CountryNewsFeed)>>,
    pub posture: RwLock<SecurityPosture>,
    pub startup_url: RwLock<Option<String>>,
    pub capture_channel: CaptureChannel,
    pub pending_credential: RwLock<Option<SealedPendingCredential>>,
    pub update_status: RwLock<UpdateStatus>,
}

impl AppState {
    pub fn new(mut posture: SecurityPosture) -> Self {
        let ram_cipher = RamCipherEngine::new();
        let anti_dump = AntiDumpCanary::new();
        let (proxy_epoch, _) = tokio::sync::watch::channel(0u64);
        posture.ram_key_locked = ram_cipher.is_ram_locked();
        posture.kernel_mem_encrypted = ram_cipher.is_kernel_protected();
        posture.ram_page_noaccess = ram_cipher.is_cloaked();
        posture.anti_dump_trap_armed = anti_dump.is_armed();
        Self {
            vault: RwLock::new(None),
            unlock_lock: tokio::sync::Mutex::new(()),
            active_session_dir: RwLock::new(None),
            ram_cipher,
            anti_dump,
            startup_exe_sha256: RwLock::new(String::new()),
            startup_text_sha256: RwLock::new(None),
            settings: RwLock::new(load_persisted_settings()),
            browser: RwLock::new(BrowserRuntime::default()),
            extensions: RwLock::new(load_persisted_extensions()),
            blocked_requests: AtomicU64::new(0),
            stripped_params: AtomicU64::new(0),
            failed_unlocks: AtomicU64::new(0),
            always_on_top: AtomicBool::new(false),
            local_proxy_port: AtomicU16::new(0),
            proxy_epoch,
            dns_cache: RwLock::new(HashMap::new()),
            news_cache: RwLock::new(HashMap::new()),
            posture: RwLock::new(posture),
            startup_url: RwLock::new(crate::browser::os_integration::extract_startup_url()),
            capture_channel: CaptureChannel::generate(),
            pending_credential: RwLock::new(None),
            update_status: RwLock::new(UpdateStatus::default()),
        }
    }

    pub fn touch_vault(&self) {
        if let Ok(mut guard) = self.vault.write() {
            if let Some(session) = guard.as_mut() {
                session.last_activity = Instant::now();
            }
        }
    }

    pub fn inc_blocked(&self) -> u64 {
        self.blocked_requests.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn inc_stripped(&self, count: u64) -> u64 {
        self.stripped_params.fetch_add(count, Ordering::Relaxed) + count
    }

    pub fn reset_counters(&self) {
        self.blocked_requests.store(0, Ordering::Relaxed);
        self.stripped_params.store(0, Ordering::Relaxed);
    }

    pub fn is_update_required(&self) -> bool {
        self.update_status.read().map(|u| u.update_required).unwrap_or(false)
    }

    pub fn clear_pending_credential(&self) {
        if let Ok(mut g) = self.pending_credential.write() {
            *g = None;
        }
    }
}
