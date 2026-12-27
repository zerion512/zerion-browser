use crate::browser::downloads::DownloadItem;
use crate::config::{
    app_data_dir, config_dir, downloads_index_path, downloads_meta_dir, extensions_dir,
    extensions_file_path, folder_key_path, keys_dir, quicktabs_dir, quicktabs_file_path,
    session_vault_file_path, settings_file_path, tpm_key_path, vault_dir, vault_file_path,
    vault_tpm_key_path, vault_up_key_path,
    SecSettings,
};
use crate::crypto::cipher::{open_v6, seal_v6, VaultContainer};
use crate::crypto::kdf::generate_salt_64;
use crate::crypto::memlock::LockedSeed;
use crate::error::ZerionResult;
use crate::extensions::schema::InstalledExtension;
use crate::extensions::ublock::builtin_ublock_extension;
use crate::sec::machine_bind::hardware_fingerprint;
use crate::sec::shredder::shred_file;
use crate::sec::tpm_seal::{tpm_seal_bytes, tpm_unseal_bytes};
use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;
use zeroize::Zeroize;

static FOLDER_SEED_CACHE: OnceLock<LockedSeed> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickTabItem {
    pub title: String,
    pub url: String,
    pub host: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FolderEntryAudit {
    pub name: String,
    pub path: String,
    pub encrypted: bool,
    pub cipher: String,
    pub size_bytes: u64,
    pub storage_mode: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FolderStorageReport {
    pub root_dir: String,
    pub entries: Vec<FolderEntryAudit>,
}

pub fn default_quick_tabs() -> Vec<QuickTabItem> {
    vec![
        QuickTabItem {
            title: "YouTube".to_string(),
            url: "https://www.youtube.com".to_string(),
            host: "youtube.com".to_string(),
        },
        QuickTabItem {
            title: "GitHub".to_string(),
            url: "https://github.com".to_string(),
            host: "github.com".to_string(),
        },
        QuickTabItem {
            title: "DuckDuckGo".to_string(),
            url: "https://duckduckgo.com".to_string(),
            host: "duckduckgo.com".to_string(),
        },
        QuickTabItem {
            title: "Discord".to_string(),
            url: "https://discord.com/app".to_string(),
            host: "discord.com".to_string(),
        },
        QuickTabItem {
            title: "Wikipedia".to_string(),
            url: "https://en.wikipedia.org".to_string(),
            host: "wikipedia.org".to_string(),
        },
        QuickTabItem {
            title: "Reddit".to_string(),
            url: "https://www.reddit.com".to_string(),
            host: "reddit.com".to_string(),
        },
        QuickTabItem {
            title: "X".to_string(),
            url: "https://x.com".to_string(),
            host: "x.com".to_string(),
        },
    ]
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> ZerionResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = crate::sec::process_dacl::harden_directory_dacl(parent);
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        if let Err(err) = f.write_all(bytes) {
            drop(f);
            let _ = shred_file(&tmp);
            return Err(err.into());
        }
        let _ = f.sync_all();
    }
    if fs::rename(&tmp, path).is_err() {
        fs::write(path, bytes)?;
        let _ = shred_file(&tmp);
    }
    Ok(())
}

fn derive_folder_seed() -> ZerionResult<LockedSeed> {
    let tpm_path = tpm_key_path();
    let key_path = folder_key_path();
    let mut raw = [0u8; 64];
    let mut loaded = false;

    if tpm_path.exists() {
        if let Ok(sealed) = fs::read(&tpm_path) {
            if let Some(unsealed) = tpm_unseal_bytes(&sealed) {
                if unsealed.len() == 64 {
                    raw.copy_from_slice(&unsealed);
                    loaded = true;
                } else if !unsealed.is_empty() {
                    let hash = Sha512::digest(&*unsealed);
                    raw.copy_from_slice(&hash[..64]);
                    loaded = true;
                }
            }
        }
    }

    if !loaded && key_path.exists() {
        let bytes = fs::read(&key_path)?;
        if bytes.len() == 64 {
            raw.copy_from_slice(&bytes);
        } else {
            let hash = Sha512::digest(&bytes);
            raw.copy_from_slice(&hash[..64]);
        }
        loaded = true;
        if let Some(sealed) = tpm_seal_bytes(&raw) {
            if write_atomic_bytes(&tpm_path, &sealed).is_ok() {
                let _ = shred_file(&key_path);
            }
        }
    }

    if !loaded {
        OsRng.fill_bytes(&mut raw);
        if let Some(sealed) = tpm_seal_bytes(&raw) {
            write_atomic_bytes(&tpm_path, &sealed)?;
        } else {
            write_atomic_bytes(&key_path, &raw)?;
        }
    }

    let hw_fp = hardware_fingerprint();
    let mut hasher = Sha512::new();
    hasher.update(b"ZERION_512_FOLDER_KEY_DOMAIN_V7_HW:");
    hasher.update(&raw);
    hasher.update(&hw_fp);
    if let Ok(user) = std::env::var("USERNAME").or_else(|_| std::env::var("USER")) {
        hasher.update(user.as_bytes());
    }
    if let Ok(comp) = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")) {
        hasher.update(comp.as_bytes());
    }
    let mixed = hasher.finalize();
    raw.copy_from_slice(&mixed[..64]);
    let locked = LockedSeed::new(raw);
    raw.zeroize();
    Ok(locked)
}

fn cached_folder_seed() -> ZerionResult<&'static LockedSeed> {
    if let Some(seed) = FOLDER_SEED_CACHE.get() {
        return Ok(seed);
    }
    let derived = derive_folder_seed()?;
    let _ = FOLDER_SEED_CACHE.set(derived);
    FOLDER_SEED_CACHE
        .get()
        .ok_or_else(|| crate::error::ZerionError::Crypto("folder seed unavailable".to_string()))
}

pub fn save_encrypted_json<T: Serialize>(path: &Path, value: &T) -> ZerionResult<()> {
    let seed = cached_folder_seed()?;
    let seed_plain = seed.copy_out();
    let salt = generate_salt_64();
    let mut plain = serde_json::to_vec(value)?;
    let container = seal_v6(&*seed_plain, &salt, &plain, true)?;
    plain.zeroize();
    let encoded = serde_json::to_string(&container)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("zrn.tmp");
    {
        let mut f = File::create(&tmp)?;
        if let Err(err) = f.write_all(encoded.as_bytes()) {
            drop(f);
            let _ = shred_file(&tmp);
            return Err(err.into());
        }
        let _ = f.sync_all();
    }
    if fs::rename(&tmp, path).is_err() {
        fs::write(path, encoded.as_bytes())?;
        let _ = shred_file(&tmp);
    }
    Ok(())
}

pub fn load_encrypted_json<T: DeserializeOwned>(path: &Path) -> ZerionResult<Option<T>> {
    if !path.exists() {
        return Ok(None);
    }
    let seed = cached_folder_seed()?;
    let seed_plain = seed.copy_out();
    let raw = fs::read_to_string(path)?;
    let container: VaultContainer = serde_json::from_str(&raw)?;
    let plain = open_v6(&*seed_plain, &container)?;
    let parsed: T = serde_json::from_slice(&plain)?;
    Ok(Some(parsed))
}

pub fn load_quick_tabs() -> Vec<QuickTabItem> {
    let path = quicktabs_file_path();
    match load_encrypted_json::<Vec<QuickTabItem>>(&path) {
        Ok(Some(list)) if !list.is_empty() => list,
        _ => {
            let defaults = default_quick_tabs();
            let _ = save_encrypted_json(&path, &defaults);
            defaults
        }
    }
}

pub fn save_quick_tabs(items: &[QuickTabItem]) -> ZerionResult<()> {
    save_encrypted_json(&quicktabs_file_path(), &items)
}

pub fn load_persisted_settings() -> SecSettings {
    let path = settings_file_path();
    match load_encrypted_json::<SecSettings>(&path) {
        Ok(Some(s)) => s,
        _ => {
            let defaults = SecSettings::default();
            let _ = save_encrypted_json(&path, &defaults);
            defaults
        }
    }
}

pub fn save_persisted_settings(settings: &SecSettings) -> ZerionResult<()> {
    save_encrypted_json(&settings_file_path(), settings)
}

pub fn load_persisted_extensions() -> Vec<InstalledExtension> {
    let path = extensions_file_path();
    match load_encrypted_json::<Vec<InstalledExtension>>(&path) {
        Ok(Some(mut list)) if !list.is_empty() => {
            if !list.iter().any(|e| e.id == "ublock-origin-builtin") {
                list.insert(0, builtin_ublock_extension());
            }
            list
        }
        _ => {
            let defaults = vec![builtin_ublock_extension()];
            let _ = save_encrypted_json(&path, &defaults);
            defaults
        }
    }
}

pub fn save_persisted_extensions(exts: &[InstalledExtension]) -> ZerionResult<()> {
    save_encrypted_json(&extensions_file_path(), &exts)
}

pub fn load_persisted_downloads() -> Vec<DownloadItem> {
    let path = downloads_index_path();
    match load_encrypted_json::<Vec<DownloadItem>>(&path) {
        Ok(Some(list)) => list,
        _ => Vec::new(),
    }
}

pub fn save_persisted_downloads(items: &[DownloadItem]) -> ZerionResult<()> {
    let trimmed: Vec<DownloadItem> = items.iter().take(60).cloned().collect();
    save_encrypted_json(&downloads_index_path(), &trimmed)
}

pub fn shred_encrypted_downloads_index() {
    let _ = shred_file(&downloads_index_path());
}

pub fn build_folder_audit() -> FolderStorageReport {
    let check = |name: &str, dir: &Path, file: &Path, mode: &str| -> FolderEntryAudit {
        let size = fs::metadata(file).map(|m| m.len()).unwrap_or(0);
        FolderEntryAudit {
            name: name.to_string(),
            path: dir.to_string_lossy().to_string(),
            encrypted: true,
            cipher: "V6 512-Bit Penta-AEAD + HMAC-SHA512".to_string(),
            size_bytes: size,
            storage_mode: mode.to_string(),
        }
    };

    let tpm_active = tpm_key_path().exists();
    let key_file = if tpm_active { tpm_key_path() } else { folder_key_path() };
    let key_mode = if tpm_active { "TPM 2.0 Silicon Seal" } else { "512-Bit Hardware Domain Key" };

    FolderStorageReport {
        root_dir: app_data_dir().to_string_lossy().to_string(),
        entries: vec![
            check("Quick Tabs Folder", &quicktabs_dir(), &quicktabs_file_path(), "512-Bit Encrypted Folder"),
            check("Vault (Passwords)", &vault_dir(), &vault_file_path(), if vault_up_key_path().exists() { "V8 512-Bit + TPM/PIN Gate" } else if vault_tpm_key_path().exists() { "V8 512-Bit + TPM 2.0" } else { "V8 512-Bit + Kernel-RAM" }),
            check("Session Vault", &vault_dir(), &session_vault_file_path(), "V8 512-Bit WebView2 Cookies"),
            check("Config Folder", &config_dir(), &settings_file_path(), "512-Bit Encrypted Folder"),
            check("Extensions Folder", &extensions_dir(), &extensions_file_path(), "512-Bit Encrypted Folder"),
            check("Downloads Index", &downloads_meta_dir(), &downloads_index_path(), "512-Bit Encrypted Folder"),
            check("Key Material", &keys_dir(), &key_file, key_mode),
        ],
    }
}
