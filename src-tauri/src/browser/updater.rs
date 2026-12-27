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

const MAX_UPDATE_BYTES: u64 = 256 * 1024 * 1024;

pub fn verify_sha256_match(expected_opt: Option<&str>, computed_sha: &str) -> ZerionResult<()> {
    let expected = expected_opt.ok_or_else(|| {
        ZerionError::Crypto(
            "Update aborted: release checksum asset (SHA256SUMS) missing or unreachable."
                .to_string(),
        )
    })?;
    let a = expected.trim().to_ascii_lowercase();
    let b = computed_sha.trim().to_ascii_lowercase();
    if a.len() != 64 || b.len() != 64 {
        return Err(ZerionError::Crypto(
            "Update aborted: malformed SHA-256 digest.".to_string(),
        ));
    }
    let mut diff = 0u8;
    for (x, y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= x ^ y;
    }
    if diff != 0 {
        return Err(ZerionError::Crypto(
            "Installer SHA-256 verification failed. File shredded.".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_external_release_url(raw: &str) -> String {
    if let Ok(parsed) = url::Url::parse(raw.trim()) {
        if parsed.scheme() == "https"
            && parsed.host_str().map(|h| h.eq_ignore_ascii_case("github.com")).unwrap_or(false)
            && parsed.path().starts_with("/zerion512/zerion-browser")
        {
            return parsed.to_string();
        }
    }
    GITHUB_RELEASES_PAGE.to_string()
}

#[cfg(target_os = "windows")]
fn verify_windows_authenticode(path: &PathBuf) -> ZerionResult<()> {
    use core::ffi::c_void;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct WintrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: isize,
        pg_known_subject: *const Guid,
    }

    #[repr(C)]
    struct WintrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut c_void,
        p_sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WintrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: isize,
        pwsz_url_reference: *const u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut c_void,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
        fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: isize) -> i32;
    }

    type WinVerifyTrustFn = unsafe extern "system" fn(isize, *mut Guid, *mut c_void) -> i32;

    let dll_w: Vec<u16> = "wintrust.dll".encode_utf16().chain(std::iter::once(0)).collect();
    let hmod = unsafe { LoadLibraryW(dll_w.as_ptr()) };
    if hmod == 0 {
        return Err(ZerionError::Crypto(
            "Authenticode verification unavailable (wintrust.dll).".to_string(),
        ));
    }
    let proc = unsafe { GetProcAddress(hmod, b"WinVerifyTrust\0".as_ptr()) };
    if proc.is_null() {
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        return Err(ZerionError::Crypto(
            "Authenticode entrypoint WinVerifyTrust unavailable.".to_string(),
        ));
    }
    let verify_fn: WinVerifyTrustFn = unsafe { core::mem::transmute(proc) };

    let path_w: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut file_info = WintrustFileInfo {
        cb_struct: core::mem::size_of::<WintrustFileInfo>() as u32,
        pcwsz_file_path: path_w.as_ptr(),
        h_file: 0,
        pg_known_subject: core::ptr::null(),
    };
    let mut trust_data = WintrustData {
        cb_struct: core::mem::size_of::<WintrustData>() as u32,
        p_policy_callback_data: core::ptr::null_mut(),
        p_sip_client_data: core::ptr::null_mut(),
        dw_ui_choice: 2,
        fdw_revocation_checks: 1,
        dw_union_choice: 1,
        p_file: &mut file_info,
        dw_state_action: 1,
        h_wvt_state_data: 0,
        pwsz_url_reference: core::ptr::null(),
        dw_prov_flags: 0x0000_0080,
        dw_ui_context: 0,
        p_signature_settings: core::ptr::null_mut(),
    };
    let mut action_guid = Guid {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    let status = unsafe {
        verify_fn(
            -1isize,
            &mut action_guid,
            &mut trust_data as *mut WintrustData as *mut c_void,
        )
    };
    trust_data.dw_state_action = 2;
    unsafe {
        let _ = verify_fn(
            -1isize,
            &mut action_guid,
            &mut trust_data as *mut WintrustData as *mut c_void,
        );
        let _ = FreeLibrary(hmod);
    }

    if status == 0 {
        Ok(())
    } else {
        Err(ZerionError::Crypto(format!(
            "Installer Authenticode signature check failed (0x{:08X}). File shredded.",
            status as u32
        )))
    }
}

#[cfg(not(target_os = "windows"))]
fn verify_windows_authenticode(_path: &PathBuf) -> ZerionResult<()> {
    Ok(())
}

fn build_http_client(proxy_url: &str, timeout_secs: u64) -> ZerionResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .user_agent(format!("Zerion/{}", CURRENT_VERSION))
        .https_only(true);
    let trimmed = proxy_url.trim();
    if !trimmed.is_empty() {
        let norm = if trimmed.contains("://") {
            trimmed.to_string()
        } else {
            format!("socks5h://{}", trimmed)
        };
        let proxy = reqwest::Proxy::all(&norm).map_err(|e| ZerionError::Network(e.to_string()))?;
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
    let (status, proxy_url, require_authenticode) = {
        let st = state.update_status.read().map_err(|_| ZerionError::System("update lock poisoned".to_string()))?.clone();
        let (px, req_sig) = state
            .settings
            .read()
            .map(|s| (s.socks5_proxy.clone(), s.require_authenticode_updates))
            .unwrap_or_else(|_| (String::new(), false));
        (st, px, req_sig)
    };
    if !is_newer_version(&status.latest_version, CURRENT_VERSION) {
        return Err(ZerionError::Crypto(
            "Downgrade or replay update blocked: release version is not newer than current build."
                .to_string(),
        ));
    }
    if status.download_url.is_empty() || !is_trusted_github_asset_url(&status.download_url) {
        return Err(ZerionError::Network("No trusted GitHub installer asset found for this release.".to_string()));
    }
    if status.checksum_url.is_empty() || !is_trusted_github_asset_url(&status.checksum_url) {
        return Err(ZerionError::Crypto(
            "Update aborted: release does not provide a trusted SHA-256 checksum manifest."
                .to_string(),
        ));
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
    let raw_safe: String = status
        .asset_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '.' | '-' | '_'))
        .collect::<String>()
        .replace("..", ".");
    let trimmed_safe = raw_safe.trim_matches('.');
    let safe_name = if trimmed_safe.is_empty() {
        format!("Zerion-{}-setup.exe", status.latest_version)
    } else {
        trimmed_safe.to_string()
    };
    let dest_path: PathBuf = dl_dir.join(&safe_name);
    let mut file = tokio::fs::File::create(&dest_path).await.map_err(|e| ZerionError::Io(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut stream = resp.bytes_stream();
    let mut downloaded: u64 = 0;
    let mut last_pct: u8 = 255;

    while let Some(chunk_res) = stream.next().await {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                drop(file);
                let _ = shred_file(&dest_path);
                return Err(ZerionError::Network(e.to_string()));
            }
        };
        downloaded = downloaded.saturating_add(chunk.len() as u64);
        if downloaded > MAX_UPDATE_BYTES {
            drop(file);
            let _ = shred_file(&dest_path);
            return Err(ZerionError::Network(
                "Update aborted: installer exceeded maximum safe size (256 MB).".to_string(),
            ));
        }
        if let Err(e) = file.write_all(&chunk).await {
            drop(file);
            let _ = shred_file(&dest_path);
            return Err(ZerionError::Io(e.to_string()));
        }
        hasher.update(&chunk);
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
    let expected_sha = fetch_expected_sha256(&client, &status.checksum_url, &status.asset_name).await;
    if let Err(err) = verify_sha256_match(expected_sha.as_deref(), &computed_sha) {
        let _ = shred_file(&dest_path);
        return Err(err);
    }
    if require_authenticode {
        let sig_path = dest_path.clone();
        let sig_res = tokio::task::spawn_blocking(move || verify_windows_authenticode(&sig_path))
            .await
            .map_err(|e| ZerionError::System(e.to_string()))?;
        if let Err(err) = sig_res {
            let _ = shred_file(&dest_path);
            return Err(err);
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
    let target = validate_external_release_url(url);
    let op: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
    let target_w: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    let res = unsafe {
        ShellExecuteW(
            0,
            op.as_ptr(),
            target_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    if res <= 32 {
        return Err(ZerionError::Io("failed to open GitHub release page".to_string()));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn open_release_page_external(url: &str) -> ZerionResult<()> {
    let target = validate_external_release_url(url);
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
