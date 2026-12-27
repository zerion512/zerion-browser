use crate::crypto::folder_store::save_persisted_downloads;
use crate::error::{ZerionError, ZerionResult};
use crate::sec::download_guard::{inspect_downloaded_file, DownloadRiskVerdict};
use crate::sec::shredder::{is_reparse_or_symlink, shred_file};
use crate::state::AppState;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::AsyncWriteExt;
use url::Url;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadItem {
    pub id: String,
    pub url: String,
    pub filename: String,
    pub path: String,
    pub bytes: u64,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub percent: u8,
    #[serde(default)]
    pub speed_bps: u64,
    pub sha256: String,
    pub sha512: String,
    pub status: String,
    #[serde(default)]
    pub timestamp: u64,
    #[serde(default)]
    pub risk: DownloadRiskVerdict,
}

pub fn now_unix_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn sanitize_filename(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| {
            !matches!(
                *c,
                '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | '\0'
                    | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            ) && !c.is_control()
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        return "download.bin".to_string();
    }
    let stem_upper = Path::new(trimmed)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_uppercase();
    let is_win_reserved = matches!(
        stem_upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_win_reserved {
        format!("_{}", trimmed)
    } else {
        trimmed.to_string()
    }
}

pub fn unique_download_path(suggested_name: &str) -> PathBuf {
    let dl_dir = dirs::download_dir().unwrap_or_else(std::env::temp_dir);
    let _ = std::fs::create_dir_all(&dl_dir);
    let clean = sanitize_filename(suggested_name);
    let first = dl_dir.join(&clean);
    if !first.exists() {
        return first;
    }
    let stem = Path::new(&clean)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("download");
    let ext = Path::new(&clean)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    for idx in 1..1000u32 {
        let candidate = if ext.is_empty() {
            dl_dir.join(format!("{} ({})", stem, idx))
        } else {
            dl_dir.join(format!("{} ({}).{}", stem, idx, ext))
        };
        if !candidate.exists() {
            return candidate;
        }
    }
    dl_dir.join(format!("{}-{}", Uuid::new_v4().simple(), clean))
}

pub fn resolve_safe_download_path(path_str: &str) -> ZerionResult<PathBuf> {
    let raw = Path::new(path_str);
    if is_reparse_or_symlink(raw) {
        return Err(ZerionError::Io("refusing symlink download path".to_string()));
    }
    if !raw.exists() || !raw.is_file() {
        return Err(ZerionError::Io("file not found".to_string()));
    }
    let canon = std::fs::canonicalize(raw)?;
    let dl_root = dirs::download_dir().unwrap_or_else(std::env::temp_dir);
    let dl_canon = std::fs::canonicalize(&dl_root).unwrap_or(dl_root);
    if !canon.starts_with(&dl_canon) {
        return Err(ZerionError::NavigationBlocked(
            "path outside Downloads directory denied".to_string(),
        ));
    }
    Ok(canon)
}

pub fn hash_file_sync(path: &Path) -> ZerionResult<(u64, String, String)> {
    let mut f = File::open(path)?;
    let mut h256 = Sha256::new();
    let mut h512 = Sha512::new();
    let mut buf = [0u8; 65536];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h256.update(&buf[..n]);
        h512.update(&buf[..n]);
        total += n as u64;
    }
    Ok((
        total,
        hex::encode(h256.finalize()),
        hex::encode(h512.finalize()),
    ))
}

pub async fn probe_content_length(url_str: &str, proxy: &str) -> u64 {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(6))
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .timeout(Duration::from_secs(3))
        .user_agent(crate::sec::privacy_engine::ZERION_UNIFORM_UA);
    if !proxy.trim().is_empty() {
        let norm = if proxy.trim().contains("://") {
            proxy.trim().to_string()
        } else {
            format!("socks5h://{}", proxy.trim())
        };
        if let Ok(p) = reqwest::Proxy::all(&norm) {
            builder = builder.proxy(p);
        }
    }
    let Ok(client) = builder.build() else {
        return 0;
    };
    let Ok(resp) = client.head(url_str).send().await else {
        return 0;
    };
    resp.content_length().unwrap_or(0)
}

pub fn calc_percent(bytes: u64, total: u64) -> u8 {
    if total == 0 {
        return 0;
    }
    ((bytes.saturating_mul(100)) / total).min(100) as u8
}

pub fn is_dangerous_executable_name(filename: &str) -> bool {
    let lower = filename.trim().to_ascii_lowercase();
    let dangerous_exts = [
        ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
        ".hta", ".scr", ".pif", ".com", ".cpl", ".msc", ".jar", ".lnk", ".iso", ".img", ".dll",
        ".sys", ".reg",
    ];
    dangerous_exts.iter().any(|ext| lower.ends_with(ext))
}

#[cfg(target_os = "windows")]
pub fn write_mark_of_the_web(path: &Path) {
    let mut ads_os = path.as_os_str().to_os_string();
    ads_os.push(":Zone.Identifier");
    let ads_path = PathBuf::from(ads_os);
    let content = b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=about:internet\r\nHostUrl=about:internet\r\n";
    let _ = std::fs::write(ads_path, content);
}

#[cfg(not(target_os = "windows"))]
pub fn write_mark_of_the_web(_path: &Path) {}

pub async fn download_and_hash_live(
    app: AppHandle,
    url_str: &str,
    proxy: &str,
    strict_https_only: bool,
) -> ZerionResult<DownloadItem> {
    let parsed = Url::parse(url_str).map_err(|e| ZerionError::InvalidUrl(e.to_string()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ZerionError::NavigationBlocked(
            "only http/https downloads allowed".to_string(),
        ));
    }
    if strict_https_only && parsed.scheme() != "https" {
        return Err(ZerionError::NavigationBlocked(
            "HTTPS-Only Mode blocked insecure HTTP download".to_string(),
        ));
    }
    let raw_name = parsed
        .path_segments()
        .and_then(|s| s.last())
        .filter(|s| !s.is_empty())
        .unwrap_or("download.bin")
        .to_string();

    let mut client_builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(8))
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .user_agent(crate::sec::privacy_engine::ZERION_UNIFORM_UA)
        .https_only(strict_https_only);

    if !proxy.trim().is_empty() {
        let norm = if proxy.trim().contains("://") {
            proxy.trim().to_string()
        } else {
            format!("socks5h://{}", proxy.trim())
        };
        let p = reqwest::Proxy::all(&norm)
            .map_err(|e| ZerionError::Network(e.to_string()))?;
        client_builder = client_builder.proxy(p);
    }

    let client = client_builder
        .build()
        .map_err(|e| ZerionError::Network(e.to_string()))?;

    let response = client
        .get(parsed.as_str())
        .send()
        .await
        .map_err(|e| ZerionError::Network(e.to_string()))?;

    if !response.status().is_success() {
        return Err(ZerionError::Network(format!(
            "HTTP {}",
            response.status()
        )));
    }

    let total_bytes = response.content_length().unwrap_or(0);
    let header_name = response
        .headers()
        .get("content-disposition")
        .and_then(|v| v.to_str().ok())
        .and_then(|cd| {
            cd.split(';')
                .find_map(|part| {
                    let t = part.trim();
                    let lower = t.to_ascii_lowercase();
                    if lower.starts_with("filename*=") {
                        let raw = t[10..].trim().trim_matches('"').trim_matches('\'');
                        let after_enc = raw.split("''").nth(1).unwrap_or(raw);
                        let decoded = url::form_urlencoded::parse(
                            format!("f={}", after_enc).as_bytes(),
                        )
                        .find_map(|(k, v)| if k == "f" { Some(v.into_owned()) } else { None })
                        .unwrap_or_else(|| after_enc.to_string());
                        if !decoded.is_empty() {
                            return Some(decoded);
                        }
                    }
                    None
                })
                .or_else(|| {
                    cd.split(';').find_map(|part| {
                        let t = part.trim();
                        if t.len() >= 9 && t[..9].eq_ignore_ascii_case("filename=") {
                            let val = t[9..].trim().trim_matches('"').trim_matches('\'').to_string();
                            if !val.is_empty() {
                                return Some(val);
                            }
                        }
                        None
                    })
                })
        });

    let chosen_name = header_name.unwrap_or(raw_name);
    let target_path = unique_download_path(&chosen_name);
    let filename = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("download.bin")
        .to_string();
    let dl_id = Uuid::new_v4().to_string();

    let initial = DownloadItem {
        id: dl_id.clone(),
        url: parsed.to_string(),
        filename: filename.clone(),
        path: target_path.to_string_lossy().to_string(),
        bytes: 0,
        total_bytes,
        percent: 0,
        speed_bps: 0,
        sha256: String::new(),
        sha512: String::new(),
        status: "downloading".to_string(),
        timestamp: now_unix_ts(),
        risk: DownloadRiskVerdict::default(),
    };

    if let Some(st) = app.try_state::<AppState>() {
        if let Ok(mut rt) = st.browser.write() {
            rt.downloads.insert(0, initial);
        }
    }
    let _ = app.emit("zerion://downloads-changed", ());

    let mut file = tokio::fs::File::create(&target_path).await?;
    let mut stream = response.bytes_stream();
    let mut hasher256 = Sha256::new();
    let mut hasher512 = Sha512::new();
    let mut downloaded: u64 = 0;
    let started = Instant::now();
    let mut last_emit = Instant::now();

    while let Some(chunk) = stream.next().await {
        let data = match chunk {
            Ok(d) => d,
            Err(e) => {
                drop(file);
                let _ = shred_file(&target_path);
                if let Some(st) = app.try_state::<AppState>() {
                    if let Ok(mut rt) = st.browser.write() {
                        if let Some(item) = rt.downloads.iter_mut().find(|d| d.id == dl_id) {
                            item.status = "failed".to_string();
                            item.speed_bps = 0;
                        }
                    }
                }
                let _ = app.emit("zerion://downloads-changed", ());
                return Err(ZerionError::Network(e.to_string()));
            }
        };
        hasher256.update(&data);
        hasher512.update(&data);
        if let Err(e) = file.write_all(&data).await {
            drop(file);
            let _ = shred_file(&target_path);
            if let Some(st) = app.try_state::<AppState>() {
                if let Ok(mut rt) = st.browser.write() {
                    if let Some(item) = rt.downloads.iter_mut().find(|d| d.id == dl_id) {
                        item.status = "failed".to_string();
                        item.speed_bps = 0;
                    }
                }
            }
            let _ = app.emit("zerion://downloads-changed", ());
            return Err(ZerionError::Io(e.to_string()));
        }
        downloaded += data.len() as u64;

        if last_emit.elapsed() >= Duration::from_millis(120) {
            let secs = started.elapsed().as_secs_f64().max(0.05);
            let speed = (downloaded as f64 / secs) as u64;
            let pct = calc_percent(downloaded, total_bytes);
            if let Some(st) = app.try_state::<AppState>() {
                if let Ok(mut rt) = st.browser.write() {
                    if let Some(item) = rt.downloads.iter_mut().find(|d| d.id == dl_id) {
                        item.bytes = downloaded;
                        item.total_bytes = total_bytes;
                        item.percent = pct;
                        item.speed_bps = speed;
                    }
                }
            }
            let _ = app.emit("zerion://downloads-progress", ());
            last_emit = Instant::now();
        }
    }
    file.flush().await?;
    drop(file);
    write_mark_of_the_web(&target_path);

    let risk_verdict = inspect_downloaded_file(&target_path, &filename);
    let final_status = if risk_verdict.risk_level == "high_risk"
        || is_dangerous_executable_name(&filename)
    {
        "danger_exec".to_string()
    } else {
        "verified".to_string()
    };

    let final_item = DownloadItem {
        id: dl_id.clone(),
        url: parsed.to_string(),
        filename,
        path: target_path.to_string_lossy().to_string(),
        bytes: downloaded,
        total_bytes: total_bytes.max(downloaded),
        percent: 100,
        speed_bps: 0,
        sha256: hex::encode(hasher256.finalize()),
        sha512: hex::encode(hasher512.finalize()),
        status: final_status,
        timestamp: now_unix_ts(),
        risk: risk_verdict,
    };

    if let Some(st) = app.try_state::<AppState>() {
        if let Ok(mut rt) = st.browser.write() {
            if let Some(slot) = rt.downloads.iter_mut().find(|d| d.id == dl_id) {
                *slot = final_item.clone();
            } else {
                rt.downloads.insert(0, final_item.clone());
            }
            let _ = save_persisted_downloads(&rt.downloads);
        }
    }
    let _ = app.emit("zerion://downloads-changed", ());
    Ok(final_item)
}

pub fn shred_downloaded_file(path_str: &str) -> ZerionResult<()> {
    let safe = resolve_safe_download_path(path_str)?;
    shred_file(&safe)
}

#[cfg(target_os = "windows")]
fn win_shell_open_no_cmd(canon_path: &Path) -> ZerionResult<()> {
    const SW_SHOWNORMAL: i32 = 1;
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: isize,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    let raw = canon_path.to_string_lossy();
    let display = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let verb_w: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
    let file_w: Vec<u16> = display.encode_utf16().chain(std::iter::once(0)).collect();
    let dir_w: Option<Vec<u16>> = Path::new(display)
        .parent()
        .map(|d| d.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect());

    let res = unsafe {
        ShellExecuteW(
            0,
            verb_w.as_ptr(),
            file_w.as_ptr(),
            core::ptr::null(),
            dir_w.as_ref().map(|v| v.as_ptr()).unwrap_or(core::ptr::null()),
            SW_SHOWNORMAL,
        )
    };
    if res <= 32 {
        return Err(ZerionError::Io("unable to open file via shell".to_string()));
    }
    Ok(())
}

pub fn open_downloaded_file(path_str: &str) -> ZerionResult<()> {
    let canon = resolve_safe_download_path(path_str)?;
    let fname = canon
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin");
    let verdict = inspect_downloaded_file(&canon, fname);
    if verdict.risk_level == "high_risk" {
        return Err(ZerionError::NavigationBlocked(
            "Direct launch blocked: high-risk masquerade or double-extension executable. Inspect in folder or shred.".to_string(),
        ));
    }
    #[cfg(target_os = "windows")]
    {
        win_shell_open_no_cmd(&canon)?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(&canon)
            .spawn()
            .map_err(|e| ZerionError::Io(e.to_string()))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(&canon)
            .spawn()
            .map_err(|e| ZerionError::Io(e.to_string()))?;
    }
    Ok(())
}

pub fn reveal_downloaded_file(path_str: &str) -> ZerionResult<()> {
    let dl_root = dirs::download_dir().unwrap_or_else(std::env::temp_dir);
    let dl_canon = std::fs::canonicalize(&dl_root).unwrap_or(dl_root);
    let safe_opt = resolve_safe_download_path(path_str).ok();

    #[cfg(target_os = "windows")]
    {
        if let Some(canon) = safe_opt {
            let raw = canon.to_string_lossy();
            let display = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
            let mut arg = std::ffi::OsString::from("/select,");
            arg.push(display);
            Command::new("explorer.exe")
                .arg(arg)
                .spawn()
                .map_err(|e| ZerionError::Io(e.to_string()))?;
        } else {
            let raw = dl_canon.to_string_lossy();
            let display = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
            Command::new("explorer.exe")
                .arg(display)
                .spawn()
                .map_err(|e| ZerionError::Io(e.to_string()))?;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(canon) = safe_opt {
            Command::new("open")
                .arg("-R")
                .arg(&canon)
                .spawn()
                .map_err(|e| ZerionError::Io(e.to_string()))?;
        } else {
            Command::new("open")
                .arg(&dl_canon)
                .spawn()
                .map_err(|e| ZerionError::Io(e.to_string()))?;
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let target = safe_opt
            .as_deref()
            .and_then(|p| p.parent())
            .unwrap_or(&dl_canon);
        Command::new("xdg-open")
            .arg(target)
            .spawn()
            .map_err(|e| ZerionError::Io(e.to_string()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_path_rejects_outside_downloads_and_metachars() {
        assert!(resolve_safe_download_path("C:\\Windows\\System32\\cmd.exe").is_err());
        assert!(resolve_safe_download_path("/etc/passwd").is_err());
        assert!(resolve_safe_download_path("test.txt & calc.exe").is_err());
    }
}
