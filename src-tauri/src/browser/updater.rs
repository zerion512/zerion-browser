use crate::browser::panic::secure_shutdown_seal_and_scrub;
use crate::error::{ZerionError, ZerionResult};
use crate::sec::shredder::shred_file;
use crate::state::AppState;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tokio::io::AsyncWriteExt;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GITHUB_LATEST_API: &str = "https://api.github.com/repos/zerion512/zerion-browser/releases/latest";
pub const GITHUB_RELEASES_LIST_API: &str = "https://api.github.com/repos/zerion512/zerion-browser/releases?per_page=10";
pub const GITHUB_RELEASES_PAGE: &str = "https://github.com/zerion512/zerion-browser/releases/latest";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub current_version: String,
    pub latest_version: String,
    pub update_required: bool,
    pub release_name: String,
    pub release_notes: String,
    pub release_url: String,
    pub published_at: String,
    pub download_url: String,
    pub asset_name: String,
    pub asset_size: u64,
    pub checksum_url: String,
    pub checked: bool,
    pub error: Option<String>,
}

impl Default for UpdateStatus {
    fn default() -> Self {
        Self {
            current_version: CURRENT_VERSION.to_string(),
            latest_version: CURRENT_VERSION.to_string(),
            update_required: false,
            release_name: String::new(),
            release_notes: String::new(),
            release_url: GITHUB_RELEASES_PAGE.to_string(),
            published_at: String::new(),
            download_url: String::new(),
            asset_name: String::new(),
            asset_size: 0,
            checksum_url: String::new(),
            checked: false,
            error: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateProgressEvent {
    pub stage: String,
    pub percent: u8,
    pub bytes: u64,
    pub total_bytes: u64,
    pub sha256: String,
}

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw.trim().trim_start_matches('v').trim_start_matches('V');
    let core = clean.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    match (parse_semver(latest), parse_semver(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

pub fn is_trusted_github_asset_url(url_str: &str) -> bool {
    let lower = url_str.trim().to_ascii_lowercase();
    lower.starts_with("https://github.com/zerion512/zerion-browser/releases/download/")
        || lower.starts_with("https://objects.githubusercontent.com/")
        || lower.starts_with("https://release-assets.githubusercontent.com/")
}

fn build_http_client(proxy_url: &str, timeout_secs: u64) -> ZerionResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(format!("Zerion-Browser/{}", CURRENT_VERSION))
        .https_only(true);
    let trimmed = proxy_url.trim();
    if !trimmed.is_empty() {
        let proxy = reqwest::Proxy::all(trimmed).map_err(|e| ZerionError::Network(e.to_string()))?;
        builder = builder.proxy(proxy);
    }
    builder.build().map_err(|e| ZerionError::Network(e.to_string()))
}

fn select_windows_installer(assets: &[GithubAsset]) -> Option<&GithubAsset> {
    assets
        .iter()
        .find(|a| {
            let n = a.name.to_ascii_lowercase();
            n.ends_with(".exe")
                && (n.contains("x64") || n.contains("setup") || n.contains("zerion"))
                && is_trusted_github_asset_url(&a.browser_download_url)
        })
        .or_else(|| {
            assets.iter().find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.ends_with(".exe") && is_trusted_github_asset_url(&a.browser_download_url)
            })
        })
        .or_else(|| {
            assets.iter().find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.ends_with(".msi") && is_trusted_github_asset_url(&a.browser_download_url)
            })
        })
}

fn build_status_from_release(rel: GithubRelease) -> UpdateStatus {
    let latest_clean = rel
        .tag_name
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .to_string();
    let chosen_asset = select_windows_installer(&rel.assets);
    let checksum_asset = rel.assets.iter().find(|a| {
        let n = a.name.to_ascii_lowercase();
        (n.contains("sha256") || n.ends_with(".sha256") || n.ends_with("sums.txt"))
            && is_trusted_github_asset_url(&a.browser_download_url)
    });
    let update_required = is_newer_version(&latest_clean, CURRENT_VERSION);
    let release_url = rel
        .html_url
        .filter(|u| u.starts_with("https://github.com/zerion512/zerion-browser/"))
        .unwrap_or_else(|| GITHUB_RELEASES_PAGE.to_string());

    UpdateStatus {
        current_version: CURRENT_VERSION.to_string(),
        latest_version: if latest_clean.is_empty() {
            CURRENT_VERSION.to_string()
        } else {
            latest_clean
        },
        update_required,
        release_name: rel.name.unwrap_or_else(|| rel.tag_name.clone()),
        release_notes: rel.body.unwrap_or_default(),
        release_url,
        published_at: rel.published_at.unwrap_or_default(),
        download_url: chosen_asset
            .map(|a| a.browser_download_url.clone())
            .unwrap_or_default(),
        asset_name: chosen_asset.map(|a| a.name.clone()).unwrap_or_default(),
        asset_size: chosen_asset.map(|a| a.size).unwrap_or(0),
        checksum_url: checksum_asset
            .map(|a| a.browser_download_url.clone())
            .unwrap_or_default(),
        checked: true,
        error: None,
    }
}

pub async fn check_github_release(proxy_url: &str) -> UpdateStatus {
    let mut base = UpdateStatus::default();
    let client = match build_http_client(proxy_url, 12) {
        Ok(c) => c,
        Err(e) => {
            base.error = Some(e.to_string());
            return base;
        }
    };

    if let Ok(resp) = client
        .get(GITHUB_LATEST_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(rel) = resp.json::<GithubRelease>().await {
                if !rel.draft && !rel.prerelease {
                    let st = build_status_from_release(rel);
                    if !st.update_required || !st.download_url.is_empty() {
                        return st;
                    }
                }
            }
        }
    }

    let list_resp = match client
        .get(GITHUB_RELEASES_LIST_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            base.error = Some(e.to_string());
            return base;
        }
    };
    if !list_resp.status().is_success() {
        base.error = Some(format!("GitHub API HTTP {}", list_resp.status().as_u16()));
        return base;
    }
    let releases: Vec<GithubRelease> = match list_resp.json().await {
        Ok(r) => r,
        Err(e) => {
            base.error = Some(e.to_string());
            return base;
        }
    };
    if let Some(best) = releases
        .into_iter()
        .filter(|r| !r.draft && !r.prerelease)
        .max_by_key(|r| parse_semver(&r.tag_name).unwrap_or((0, 0, 0)))
    {
        return build_status_from_release(best);
    }

    base.checked = true;
    base
}

async fn fetch_expected_sha256(client: &reqwest::Client, checksum_url: &str, asset_name: &str) -> Option<String> {
    if checksum_url.is_empty() || !is_trusted_github_asset_url(checksum_url) { return None; }
    let text = client.get(checksum_url).send().await.ok()?.text().await.ok()?;
    let target = asset_name.to_ascii_lowercase();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() { continue; }
        if trimmed.to_ascii_lowercase().contains(&target) {
            let hash = trimmed.split_whitespace().next()?;
            if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(hash.to_ascii_lowercase());
            }
        }
    }
    None
}

pub async fn download_and_launch_update(app: &AppHandle, state: &AppState) -> ZerionResult<()> {
    let (status, proxy_url) = {
        let st = state.update_status.read().map_err(|_| ZerionError::System("update lock poisoned".to_string()))?.clone();
        let px = state.settings.read().map(|s| s.socks5_proxy.clone()).unwrap_or_default();
        (st, px)
    };
    if status.download_url.is_empty() || !is_trusted_github_asset_url(&status.download_url) {
        return Err(ZerionError::Network("No trusted GitHub installer asset found for this release.".to_string()));
    }
    let client = build_http_client(&proxy_url, 300)?;
    let _ = app.emit("zerion://update-progress", UpdateProgressEvent {
        stage: "downloading".to_string(), percent: 0, bytes: 0, total_bytes: status.asset_size, sha256: String::new(),
    });
    let resp = client.get(&status.download_url).send().await.map_err(|e| ZerionError::Network(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(ZerionError::Network(format!("Installer download failed: HTTP {}", resp.status().as_u16())));
    }
    let total = resp.content_length().unwrap_or(status.asset_size);
    let dl_dir = dirs::download_dir().unwrap_or_else(std::env::temp_dir);
    let _ = std::fs::create_dir_all(&dl_dir);
    let safe_name = if status.asset_name.is_empty() {
        format!("Zerion-{}-setup.exe", status.latest_version)
    } else {
        status.asset_name.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '.' | '-' | '_')).collect()
    };
    let dest_path: PathBuf = dl_dir.join(&safe_name);
    let mut file = tokio::fs::File::create(&dest_path).await.map_err(|e| ZerionError::Io(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut stream = resp.bytes_stream();
    let mut downloaded: u64 = 0;
    let mut last_pct: u8 = 255;

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| ZerionError::Network(e.to_string()))?;
        file.write_all(&chunk).await.map_err(|e| ZerionError::Io(e.to_string()))?;
        hasher.update(&chunk);
        downloaded = downloaded.saturating_add(chunk.len() as u64);
        let pct = if total > 0 { ((downloaded.saturating_mul(100)) / total).min(100) as u8 } else { 0 };
        if pct != last_pct {
            last_pct = pct;
            let _ = app.emit("zerion://update-progress", UpdateProgressEvent {
                stage: "downloading".to_string(), percent: pct, bytes: downloaded, total_bytes: total, sha256: String::new(),
            });
        }
    }
    file.flush().await.map_err(|e| ZerionError::Io(e.to_string()))?;
    drop(file);

    let computed_sha = hex::encode(hasher.finalize());
    let _ = app.emit("zerion://update-progress", UpdateProgressEvent {
        stage: "verifying".to_string(), percent: 100, bytes: downloaded, total_bytes: total.max(downloaded), sha256: computed_sha.clone(),
    });
    if let Some(expected_sha) = fetch_expected_sha256(&client, &status.checksum_url, &status.asset_name).await {
        if expected_sha != computed_sha {
            let _ = shred_file(&dest_path);
            return Err(ZerionError::Crypto("Installer SHA-256 verification failed. File shredded.".to_string()));
        }
    }
    let _ = app.emit("zerion://update-progress", UpdateProgressEvent {
        stage: "launching".to_string(), percent: 100, bytes: downloaded, total_bytes: total.max(downloaded), sha256: computed_sha,
    });
    launch_installer_file(&dest_path)?;
    secure_shutdown_seal_and_scrub(app, state);
    app.exit(0);
    Ok(())
}

#[cfg(target_os = "windows")]
fn launch_installer_file(path: &PathBuf) -> ZerionResult<()> {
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
    let op: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
    let file_w: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let res = unsafe {
        ShellExecuteW(
            0,
            op.as_ptr(),
            file_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    if res <= 32 {
        let lower = path.to_string_lossy().to_ascii_lowercase();
        if lower.ends_with(".msi") {
            Command::new("msiexec")
                .arg("/i")
                .arg(path)
                .spawn()
                .map_err(|e| ZerionError::Io(e.to_string()))?;
        } else {
            Command::new(path)
                .spawn()
                .map_err(|e| ZerionError::Io(e.to_string()))?;
        }
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn launch_installer_file(_path: &PathBuf) -> ZerionResult<()> {
    Err(ZerionError::System("Automatic installer launch is only supported on Windows.".to_string()))
}

#[cfg(target_os = "windows")]
pub fn open_release_page_external(url: &str) -> ZerionResult<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let target = if url.starts_with("https://github.com/zerion512/zerion-browser") { url } else { GITHUB_RELEASES_PAGE };
    Command::new("cmd").args(["/C", "start", "", target]).creation_flags(CREATE_NO_WINDOW).spawn().map_err(|e| ZerionError::Io(e.to_string()))?;
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn open_release_page_external(url: &str) -> ZerionResult<()> {
    let target = if url.starts_with("https://github.com/zerion512/zerion-browser") { url } else { GITHUB_RELEASES_PAGE };
    let _ = Command::new("xdg-open").arg(target).spawn();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_works() {
        assert!(is_newer_version("1.2.0", "1.1.0"));
        assert!(is_newer_version("v2.0.0", "1.9.9"));
        assert!(!is_newer_version("1.1.0", "1.1.0"));
        assert!(!is_newer_version("1.0.9", "1.1.0"));
    }

    #[test]
    fn trusted_asset_url_filter_blocks_rogue_hosts() {
        assert!(is_trusted_github_asset_url("https://github.com/zerion512/zerion-browser/releases/download/v1.2.0/Zerion_1.2.0_x64-setup.exe"));
        assert!(is_trusted_github_asset_url("https://objects.githubusercontent.com/github-production-release-asset-2e65be/test.exe"));
        assert!(!is_trusted_github_asset_url("https://evil.com/Zerion_1.2.0_x64-setup.exe"));
    }
}
