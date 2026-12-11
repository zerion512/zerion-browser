use crate::config::{new_random_session_dir, session_trace_path, session_vault_file_path};
use crate::crypto::cipher::{open_v6, open_v7, open_v8, seal_v8, VaultContainer, VAULT_VERSION_V6, VAULT_VERSION_V7};
use crate::crypto::folder_store::{load_encrypted_json, save_encrypted_json};
use crate::crypto::kdf::generate_salt_64;
use crate::error::{ZerionError, ZerionResult};
use crate::sec::process_dacl::harden_webview_session_dir_dacl;
use crate::sec::shredder::{is_reparse_or_symlink, shred_directory, shred_file};
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const MAX_SESSION_FILE_BYTES: u64 = 24 * 1024 * 1024;
const MAX_SESSION_ARCHIVE_BYTES: u64 = 96 * 1024 * 1024;
const MAX_SESSION_FILES: usize = 4096;

const SKIP_DIRS: &[&str] = &[
    "cache",
    "code cache",
    "gpucache",
    "grshadercache",
    "graphitedawncache",
    "dawngraphitecache",
    "dawnwebgpucache",
    "shadercache",
    "crashpad",
    "browsermetrics",
    "cachestorage",
    "safe browsing",
    "optimization_guide_hint_cache_store",
    "optimization_guide_model_metadata_store",
    "component_crx_cache",
    "extensions_crx_cache",
    "blob_storage",
    "scriptcache",
    "service worker",
];

const SKIP_FILES: &[&str] = &[
    "lockfile",
    "singletonlock",
    "singletoncookie",
    "singletonsocket",
    "parent.lock",
    "debug.log",
];

#[derive(Debug, Clone, Serialize)]
pub struct SessionVaultReport {
    pub files_sealed: usize,
    pub bytes_sealed: u64,
}

pub fn session_vault_exists() -> bool {
    let p = session_vault_file_path();
    fs::metadata(&p)
        .map(|m| m.is_file() && m.len() > 20)
        .unwrap_or(false)
}

pub fn destroy_session_vault_file() -> ZerionResult<()> {
    let p = session_vault_file_path();
    let tmp = p.with_extension("zrn.tmp");
    let _ = shred_file(&tmp);
    let _ = shred_file(&session_trace_path());
    shred_file(&p)
}

pub fn workspace_session_dir(root: &Path, workspace_id: &str) -> PathBuf {
    let clean: String = workspace_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(48)
        .collect();
    let name = if clean.is_empty() {
        "ws-main".to_string()
    } else {
        clean
    };
    let dir = root.join(name);
    let _ = fs::create_dir_all(&dir);
    let _ = harden_webview_session_dir_dacl(&dir);
    dir
}

fn should_skip_dir(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SKIP_DIRS.iter().any(|d| *d == lower) || lower.contains("cache")
}

fn should_skip_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SKIP_FILES.iter().any(|f| *f == lower)
        || lower.ends_with(".tmp")
        || lower.ends_with(".log")
        || lower.ends_with(".pma")
}

#[cfg(target_os = "windows")]
fn open_shared_read(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    OpenOptions::new().read(true).share_mode(0x7).open(path)
}

#[cfg(not(target_os = "windows"))]
fn open_shared_read(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().read(true).open(path)
}

fn collect_zip_entries(
    base: &Path,
    current: &Path,
    writer: &mut ZipWriter<Cursor<Vec<u8>>>,
    opts: SimpleFileOptions,
    files_count: &mut usize,
    total_bytes: &mut u64,
) {
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    for entry in entries.flatten() {
        if *total_bytes >= MAX_SESSION_ARCHIVE_BYTES || *files_count >= MAX_SESSION_FILES {
            return;
        }
        let path = entry.path();
        if is_reparse_or_symlink(&path) {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if should_skip_dir(name) {
                continue;
            }
            collect_zip_entries(base, &path, writer, opts, files_count, total_bytes);
        } else if path.is_file() {
            if should_skip_file(name) {
                continue;
            }
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            let len = meta.len();
            if len == 0 || len > MAX_SESSION_FILE_BYTES {
                continue;
            }
            if *total_bytes + len > MAX_SESSION_ARCHIVE_BYTES {
                continue;
            }
            let Ok(mut f) = open_shared_read(&path) else {
                continue;
            };
            let mut buf = Vec::with_capacity(len as usize);
            if f.read_to_end(&mut buf).is_err() {
                buf.zeroize();
                continue;
            }
            let Ok(rel) = path.strip_prefix(base) else {
                buf.zeroize();
                continue;
            };
            let zip_name = rel.to_string_lossy().replace('\\', "/");
            if writer.start_file(zip_name, opts).is_ok() && writer.write_all(&buf).is_ok() {
                *files_count += 1;
                *total_bytes += buf.len() as u64;
            }
            buf.zeroize();
        }
    }
}

pub fn seal_session_directory(
    session_dir: &Path,
    seed: &[u8; 64],
    keyfile_bound: bool,
    hardware_bound: bool,
    tpm_bound: bool,
    tpm_user_presence: bool,
) -> ZerionResult<SessionVaultReport> {
    if !session_dir.exists() {
        return Ok(SessionVaultReport {
            files_sealed: 0,
            bytes_sealed: 0,
        });
    }

    let mut files_sealed = 0usize;
    let mut bytes_sealed = 0u64;
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    collect_zip_entries(
        session_dir,
        session_dir,
        &mut writer,
        opts,
        &mut files_sealed,
        &mut bytes_sealed,
    );
    let cursor = writer
        .finish()
        .map_err(|e| ZerionError::Io(e.to_string()))?;

    if files_sealed == 0 {
        return Ok(SessionVaultReport {
            files_sealed: 0,
            bytes_sealed: 0,
        });
    }

    let plain_zip = Zeroizing::new(cursor.into_inner());
    let salt = generate_salt_64();
    let container = seal_v8(
        seed,
        &salt,
        &plain_zip,
        keyfile_bound,
        hardware_bound,
        tpm_bound,
        tpm_user_presence,
    )?;
    let encoded = serde_json::to_string(&container)?;

    let out_path = session_vault_file_path();
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = out_path.with_extension("zrn.tmp");
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(encoded.as_bytes())?;
        let _ = f.sync_all();
    }
    if fs::rename(&tmp_path, &out_path).is_err() {
        fs::write(&out_path, encoded.as_bytes())?;
        let _ = fs::remove_file(&tmp_path);
    }

    Ok(SessionVaultReport {
        files_sealed,
        bytes_sealed,
    })
}

fn is_safe_relative(rel: &Path) -> bool {
    !rel.is_absolute()
        && rel
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

pub fn restore_session_to_fresh_dir(seed: &[u8; 64]) -> ZerionResult<PathBuf> {
    let target_dir = new_random_session_dir();
    let dir_str = target_dir.to_string_lossy().to_string();
    let _ = save_encrypted_json(&session_trace_path(), &dir_str);

    let path = session_vault_file_path();
    if !session_vault_exists() {
        return Ok(target_dir);
    }

    let raw = fs::read_to_string(&path)?;
    let container: VaultContainer = serde_json::from_str(&raw)?;
    let plain_zip = if container.version == VAULT_VERSION_V6 {
        open_v6(seed, &container)?
    } else if container.version == VAULT_VERSION_V7 {
        open_v7(seed, &container)?
    } else {
        open_v8(seed, &container)?
    };
    let cursor = Cursor::new(plain_zip.as_slice());
    let mut archive = ZipArchive::new(cursor).map_err(|e| ZerionError::Io(e.to_string()))?;

    let mut total_written: u64 = 0;
    let limit = archive.len().min(MAX_SESSION_FILES);
    for idx in 0..limit {
        if total_written >= MAX_SESSION_ARCHIVE_BYTES {
            break;
        }
        let Ok(entry) = archive.by_index(idx) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let rel_path = PathBuf::from(entry.name());
        if !is_safe_relative(&rel_path) {
            continue;
        }
        let dest = target_dir.join(&rel_path);
        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let remaining = MAX_SESSION_ARCHIVE_BYTES.saturating_sub(total_written);
        let max_this = MAX_SESSION_FILE_BYTES.min(remaining);
        let mut limited = entry.take(max_this);
        if let Ok(mut out) = File::create(&dest) {
            if let Ok(written) = std::io::copy(&mut limited, &mut out) {
                total_written = total_written.saturating_add(written);
            }
        }
    }

    let legacy_eb = target_dir.join("EBWebView");
    let main_ws_dir = target_dir.join("ws-main");
    if legacy_eb.is_dir() && !main_ws_dir.exists() {
        let _ = fs::create_dir_all(&main_ws_dir);
        let _ = fs::rename(&legacy_eb, main_ws_dir.join("EBWebView"));
    }

    Ok(target_dir)
}

pub fn purge_orphaned_temp_sessions() {
    let trace_p = session_trace_path();
    if let Ok(Some(old_dir)) = load_encrypted_json::<String>(&trace_p) {
        let p = PathBuf::from(&old_dir);
        if p.exists() && p.is_dir() {
            let _ = shred_directory(&p);
        }
        let _ = shred_file(&trace_p);
    }

    let temp = std::env::temp_dir();
    let Ok(entries) = fs::read_dir(&temp) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("zerion-sess-")
            || name.starts_with("zerion-ephemeral-")
            || name.starts_with("ms-dt-")
        {
            let _ = shred_directory(&p);
        }
    }
}
