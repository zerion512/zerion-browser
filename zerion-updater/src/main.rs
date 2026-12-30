// SPDX-License-Identifier: MIT

mod apply;
mod extract;
mod https;
mod manifest;
mod trusted_keys;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroize;

use crate::apply::{
    apply_staged_update, execute_manual_rollback, register_native_hosts, unregister_native_hosts,
};
use crate::extract::{extract_verified_zip, validate_browser_payload};
use crate::https::{download_file, fetch_bytes, ProxyConfig};
use crate::manifest::{
    key_fingerprint, semver_to_code, verify_file_sha256_and_size, verify_manifest_bytes,
    ArtifactMeta, LocalUpdateState, StagedUpdate, UpdateManifest, MAX_ARTIFACT_BYTES,
    MAX_MANIFEST_BYTES,
};
use crate::trusted_keys::{
    CURRENT_VERSION, CURRENT_VERSION_CODE, GITHUB_OWNER, GITHUB_REPO, TRUSTED_KEYS,
};

const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
struct NativeRequest {
    id: String,
    cmd: String,
    #[serde(default)]
    payload: Value,
}

#[derive(Serialize)]
struct NativeResponse {
    id: String,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    assets: Vec<GitHubAsset>,
}

fn default_install_root() -> PathBuf {
    let base = env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| env::temp_dir());
    base.join("Zerion")
}

fn norm_path_key(p: &Path) -> String {
    p.to_string_lossy()
        .trim_end_matches(|c| c == '\\' || c == '/')
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn updates_root_dir() -> PathBuf {
    let base_updates = default_install_root().join("updates");
    if let Ok(inst) = current_install_dir() {
        let def_key = norm_path_key(&default_install_root());
        let inst_key = norm_path_key(&inst);
        if inst_key != def_key {
            let digest = hex::encode(Sha256::digest(inst_key.as_bytes()));
            return base_updates.join(format!("inst-{}", &digest[..12]));
        }
    }
    base_updates
}

fn state_file_path() -> PathBuf {
    updates_root_dir().join("state.json")
}

fn current_install_dir() -> Result<PathBuf, String> {
    let exe = env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    exe.parent()
        .map(|p| p.to_path_buf())
        .ok_or_else(|| "cannot resolve install dir".to_string())
}

fn parse_proxy(payload: &Value) -> Option<ProxyConfig> {
    let p = payload.get("proxy")?;
    let proxy_type = p.get("type")?.as_str()?.to_string();
    let host = p.get("host").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let port = p.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    Some(ProxyConfig {
        proxy_type,
        host,
        port,
    })
}

fn latest_release_url() -> String {
    format!("https://api.github.com/repos/{GITHUB_OWNER}/{GITHUB_REPO}/releases/latest")
}

fn releases_list_url() -> String {
    format!("https://api.github.com/repos/{GITHUB_OWNER}/{GITHUB_REPO}/releases?per_page=10")
}

fn pick_newest_manifest_release(releases: Vec<GitHubRelease>) -> Option<GitHubRelease> {
    releases
        .into_iter()
        .filter(|r| !r.draft && !r.prerelease)
        .filter(|r| {
            r.assets.iter().any(|a| a.name == "zerion-update-manifest.json")
                && r.assets.iter().any(|a| a.name == "zerion-update-manifest.json.sig")
        })
        .filter_map(|r| semver_to_code(&r.tag_name).ok().map(|code| (code, r)))
        .max_by_key(|(code, _)| *code)
        .map(|(_, r)| r)
}

fn verify_release_manifest(
    release: GitHubRelease,
    state: &LocalUpdateState,
    proxy: Option<&ProxyConfig>,
) -> Result<(GitHubRelease, Vec<u8>, String, UpdateManifest), String> {
    let m_asset = release
        .assets
        .iter()
        .find(|a| a.name == "zerion-update-manifest.json")
        .ok_or_else(|| "release missing signed manifest (zerion-update-manifest.json)".to_string())?;
    let s_asset = release
        .assets
        .iter()
        .find(|a| a.name == "zerion-update-manifest.json.sig")
        .ok_or_else(|| "release missing detached Ed25519 signature".to_string())?;

    let manifest_bytes = fetch_bytes(
        &m_asset.browser_download_url,
        "application/octet-stream",
        MAX_MANIFEST_BYTES as u64,
        proxy,
    )?;
    let sig_bytes = fetch_bytes(
        &s_asset.browser_download_url,
        "application/octet-stream",
        4096,
        proxy,
    )?;
    let sig_b64 = String::from_utf8(sig_bytes).map_err(|_| "signature not UTF-8".to_string())?;

    let verified = verify_manifest_bytes(
        &manifest_bytes,
        &sig_b64,
        &release.tag_name,
        &state.installed_version,
        state.installed_version_code,
        state.highest_seen_version_code,
        Utc::now(),
        TRUSTED_KEYS,
    )?;
    Ok((release, manifest_bytes, sig_b64, verified))
}

fn fetch_latest_verified_manifest(
    state: &LocalUpdateState,
    proxy: Option<&ProxyConfig>,
) -> Result<(GitHubRelease, Vec<u8>, String, UpdateManifest), String> {
    let primary_err = match fetch_bytes(
        &latest_release_url(),
        "application/vnd.github+json",
        MAX_MANIFEST_BYTES as u64,
        proxy,
    ) {
        Ok(rel_bytes) => match serde_json::from_slice::<GitHubRelease>(&rel_bytes) {
            Ok(release) => match verify_release_manifest(release, state, proxy) {
                Ok(ok) => return Ok(ok),
                Err(e) => e,
            },
            Err(e) => format!("GitHub release JSON invalid: {e}"),
        },
        Err(e) => e,
    };

    if let Ok(list_bytes) = fetch_bytes(
        &releases_list_url(),
        "application/vnd.github+json",
        (MAX_MANIFEST_BYTES * 2) as u64,
        proxy,
    ) {
        if let Ok(list) = serde_json::from_slice::<Vec<GitHubRelease>>(&list_bytes) {
            if let Some(newest) = pick_newest_manifest_release(list) {
                return verify_release_manifest(newest, state, proxy);
            }
        }
    }
    Err(primary_err)
}

fn handle_command(cmd: &str, payload: &Value) -> Result<Value, String> {
    let state_path = state_file_path();
    let mut state =
        LocalUpdateState::load_or_default(&state_path, CURRENT_VERSION, CURRENT_VERSION_CODE);

    match cmd {
        "updater_status" => {
            let keys: Vec<Value> = TRUSTED_KEYS
                .iter()
                .filter(|k| k.active)
                .map(|k| {
                    json!({
                        "id": k.id,
                        "fingerprint": key_fingerprint(k.public_key_hex)
                    })
                })
                .collect();
            Ok(json!({
                "current_version": state.installed_version,
                "current_version_code": state.installed_version_code,
                "highest_seen_version_code": state.highest_seen_version_code,
                "signing_keys_configured": !keys.is_empty(),
                "trusted_keys": keys,
                "last_checked_at": state.last_checked_at,
                "last_error": state.last_error,
                "staged": state.staged,
                "rollback_available": state.rollback.as_ref().map(|r| Path::new(&r.backup_dir).is_dir()).unwrap_or(false),
                "rollback_version": state.rollback.as_ref().map(|r| r.previous_version.clone()),
                "repo": format!("{GITHUB_OWNER}/{GITHUB_REPO}")
            }))
        }
        "updater_check" => {
            let proxy = parse_proxy(payload);
            state.last_checked_at = Some(Utc::now().to_rfc3339());
            match fetch_latest_verified_manifest(&state, proxy.as_ref()) {
                Ok((_rel, _raw, _sig, m)) => {
                    state.last_error = None;
                    let update_available = m.version_code > state.installed_version_code;
                    let _ = state.save_atomic(&state_path);
                    let portable = m.artifacts.get("win64_portable");
                    Ok(json!({
                        "update_available": update_available,
                        "current_version": state.installed_version,
                        "latest_version": m.version,
                        "version_code": m.version_code,
                        "release_tag": m.release_tag,
                        "published_at": m.published_at,
                        "expires_at": m.expires_at,
                        "key_id": m.key_id,
                        "signature_verified": true,
                        "notes": m.notes,
                        "artifact_size": portable.map(|a| a.size).unwrap_or(0),
                        "artifact_sha256": portable.map(|a| a.sha256.clone()).unwrap_or_default()
                    }))
                }
                Err(err) => {
                    state.last_error = Some(err.clone());
                    let _ = state.save_atomic(&state_path);
                    Err(err)
                }
            }
        }
        "updater_download" => {
            let proxy = parse_proxy(payload);
            let want_elevate = payload
                .get("elevate")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let root_dir = updates_root_dir();
            if want_elevate && !is_process_elevated() {
                run_elevated_download(&root_dir, &state_path, proxy.as_ref())
            } else {
                perform_download_staged(&state_path, &root_dir, proxy.as_ref())
            }
        }
        "updater_install" => {
            let staged = state
                .staged
                .clone()
                .ok_or_else(|| "no verified update downloaded yet".to_string())?;
            let install_dir = current_install_dir()?;
            let helper_copy = updates_root_dir().join("zerion-updater-helper.exe");
            fs::create_dir_all(updates_root_dir())
                .map_err(|e| format!("updates dir failed: {e}"))?;
            fs::copy(
                env::current_exe().map_err(|e| format!("self exe failed: {e}"))?,
                &helper_copy,
            )
            .map_err(|e| format!("copy helper failed: {e}"))?;

            Command::new(&helper_copy)
                .args([
                    "--apply-staged",
                    "--install-dir",
                    install_dir.to_string_lossy().as_ref(),
                    "--staging-dir",
                    &staged.staging_dir,
                    "--state-path",
                    state_path.to_string_lossy().as_ref(),
                ])
                .spawn()
                .map_err(|e| format!("spawn updater helper failed: {e}"))?;

            Ok(json!({
                "scheduled": true,
                "version": staged.version,
                "message": "Close Zerion to complete atomic update installation."
            }))
        }
        "updater_rollback" => {
            if state.rollback.is_none() {
                return Err("no rollback snapshot available".to_string());
            }
            let install_dir = current_install_dir()?;
            let helper_copy = updates_root_dir().join("zerion-updater-helper.exe");
            fs::create_dir_all(updates_root_dir())
                .map_err(|e| format!("updates dir failed: {e}"))?;
            fs::copy(
                env::current_exe().map_err(|e| format!("self exe failed: {e}"))?,
                &helper_copy,
            )
            .map_err(|e| format!("copy helper failed: {e}"))?;

            Command::new(&helper_copy)
                .args([
                    "--rollback",
                    "--install-dir",
                    install_dir.to_string_lossy().as_ref(),
                    "--state-path",
                    state_path.to_string_lossy().as_ref(),
                ])
                .spawn()
                .map_err(|e| format!("spawn rollback helper failed: {e}"))?;

            Ok(json!({
                "scheduled": true,
                "message": "Close Zerion to restore previous verified version."
            }))
        }
        _ => Err(format!("unknown updater command: {cmd}")),
    }
}

fn perform_download_staged(
    state_path: &Path,
    root_dir: &Path,
    proxy: Option<&ProxyConfig>,
) -> Result<Value, String> {
    let mut state =
        LocalUpdateState::load_or_default(state_path, CURRENT_VERSION, CURRENT_VERSION_CODE);
    let (release, raw_manifest, sig_b64, m) =
        fetch_latest_verified_manifest(&state, proxy)?;
    if m.version_code <= state.installed_version_code {
        return Err("already on latest verified version".to_string());
    }
    let portable = m
        .artifacts
        .get("win64_portable")
        .ok_or_else(|| "missing win64_portable artifact".to_string())?;
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == portable.filename)
        .ok_or_else(|| format!("release asset not found: {}", portable.filename))?;

    let staging_dir = root_dir.join("staging").join(&m.version);
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    fs::create_dir_all(&staging_dir).map_err(|e| format!("staging mkdir failed: {e}"))?;

    fs::write(staging_dir.join("zerion-update-manifest.json"), &raw_manifest)
        .map_err(|e| format!("write manifest failed: {e}"))?;
    fs::write(staging_dir.join("zerion-update-manifest.json.sig"), &sig_b64)
        .map_err(|e| format!("write sig failed: {e}"))?;

    let artifact_path = staging_dir.join(&portable.filename);
    download_file(
        &asset.browser_download_url,
        &artifact_path,
        portable.size.min(MAX_ARTIFACT_BYTES),
        proxy,
    )?;

    if let Err(e) = verify_file_sha256_and_size(&artifact_path, &portable.sha256, portable.size) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(e);
    }

    let unpacked_dir = staging_dir.join("unpacked");
    if let Err(e) = extract_verified_zip(&artifact_path, &unpacked_dir)
        .and_then(|_| validate_browser_payload(&unpacked_dir))
    {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(e);
    }

    let staged = StagedUpdate {
        version: m.version.clone(),
        version_code: m.version_code,
        release_tag: m.release_tag.clone(),
        staging_dir: staging_dir.to_string_lossy().to_string(),
        artifact_path: artifact_path.to_string_lossy().to_string(),
        unpacked_dir: unpacked_dir.to_string_lossy().to_string(),
        sha256: portable.sha256.clone(),
        notes: m.notes.clone(),
        verified_at: Utc::now().to_rfc3339(),
    };
    state.staged = Some(staged.clone());
    state.last_error = None;
    state.save_atomic(state_path)?;

    Ok(json!({
        "ready_to_install": true,
        "version": staged.version,
        "sha256": staged.sha256,
        "signature_verified": true,
        "hash_verified": true,
        "payload_verified": true
    }))
}

#[cfg(windows)]
fn is_process_elevated() -> bool {
    use core::ffi::c_void;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(h: isize) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(proc_handle: isize, access: u32, token: *mut isize) -> i32;
        fn GetTokenInformation(
            token: isize,
            info_class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
    }
    let mut tok: isize = 0;
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
        return false;
    }
    let mut elev = TokenElevation { token_is_elevated: 0 };
    let mut ret_len: u32 = 0;
    let ok = unsafe {
        GetTokenInformation(
            tok,
            TOKEN_ELEVATION,
            (&mut elev as *mut TokenElevation).cast::<c_void>(),
            core::mem::size_of::<TokenElevation>() as u32,
            &mut ret_len,
        )
    };
    unsafe {
        let _ = CloseHandle(tok);
    }
    ok != 0 && elev.token_is_elevated != 0
}

#[cfg(not(windows))]
fn is_process_elevated() -> bool {
    false
}

fn sanitize_proxy_host_arg(host: &str) -> String {
    host.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
        .collect()
}

#[cfg(windows)]
fn run_elevated_download(
    root_dir: &Path,
    state_path: &Path,
    proxy: Option<&ProxyConfig>,
) -> Result<Value, String> {
    use core::ffi::c_void;
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const ERROR_CANCELLED: u32 = 1223;
    const INFINITE: u32 = 300_000;

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: isize,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: isize,
        lp_id_list: *mut c_void,
        lp_class: *const u16,
        hkey_class: isize,
        dw_hot_key: u32,
        h_icon_or_monitor: isize,
        h_process: isize,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(info: *mut ShellExecuteInfoW) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
        fn WaitForSingleObject(handle: isize, ms: u32) -> u32;
        fn GetExitCodeProcess(handle: isize, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }

    fs::create_dir_all(root_dir).map_err(|e| format!("updates dir failed: {e}"))?;
    let result_file = root_dir.join(format!("download-result-{}.json", std::process::id()));
    let _ = fs::remove_file(&result_file);

    let exe = env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let mut params = format!(
        "--download-staged --root-dir \"{}\" --state-path \"{}\" --result-file \"{}\"",
        root_dir.to_string_lossy(),
        state_path.to_string_lossy(),
        result_file.to_string_lossy()
    );
    if let Some(p) = proxy {
        let ptype = match p.proxy_type.to_ascii_lowercase().as_str() {
            "socks5" => "socks5",
            "http" => "http",
            "lockout" => "lockout",
            _ => "none",
        };
        let phost = sanitize_proxy_host_arg(&p.host);
        params.push_str(&format!(
            " --proxy-type {ptype} --proxy-host {phost} --proxy-port {}",
            p.port
        ));
    }

    let to_w = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let verb_w = to_w("runas");
    let file_w = to_w(exe.to_string_lossy().as_ref());
    let params_w = to_w(&params);

    let mut sei = ShellExecuteInfoW {
        cb_size: core::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: 0,
        lp_verb: verb_w.as_ptr(),
        lp_file: file_w.as_ptr(),
        lp_parameters: params_w.as_ptr(),
        lp_directory: std::ptr::null(),
        n_show: 0,
        h_inst_app: 0,
        lp_id_list: std::ptr::null_mut(),
        lp_class: std::ptr::null(),
        hkey_class: 0,
        dw_hot_key: 0,
        h_icon_or_monitor: 0,
        h_process: 0,
    };

    let launched = unsafe { ShellExecuteExW(&mut sei) };
    if launched == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err("Administrator permission canceled.".to_string());
        }
        return Err(format!("Could not start elevated updater (code {err})."));
    }

    if sei.h_process != 0 {
        unsafe {
            let _ = WaitForSingleObject(sei.h_process, INFINITE);
            let mut exit_code: u32 = 1;
            let _ = GetExitCodeProcess(sei.h_process, &mut exit_code);
            let _ = CloseHandle(sei.h_process);
        }
    }

    let raw = fs::read_to_string(&result_file)
        .map_err(|_| "Elevated update download did not return a result.".to_string())?;
    let _ = fs::remove_file(&result_file);
    let parsed: Value =
        serde_json::from_str(&raw).map_err(|e| format!("Invalid updater result: {e}"))?;
    if parsed.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        Ok(parsed.get("data").cloned().unwrap_or(json!({})))
    } else {
        Err(parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Update download failed.")
            .to_string())
    }
}

#[cfg(not(windows))]
fn run_elevated_download(
    root_dir: &Path,
    state_path: &Path,
    proxy: Option<&ProxyConfig>,
) -> Result<Value, String> {
    perform_download_staged(state_path, root_dir, proxy)
}

fn read_native_frame<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid frame size"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok(Some(body))
}

fn write_native_frame<W: Write>(w: &mut W, resp: &NativeResponse) -> io::Result<()> {
    let body = serde_json::to_vec(resp).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let len = (body.len() as u32).to_le_bytes();
    w.write_all(&len)?;
    w.write_all(&body)?;
    w.flush()
}

fn run_native_host() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    while let Ok(Some(frame)) = read_native_frame(&mut reader) {
        let resp = match serde_json::from_slice::<NativeRequest>(&frame) {
            Ok(req) => match handle_command(&req.cmd, &req.payload) {
                Ok(data) => NativeResponse {
                    id: req.id,
                    ok: true,
                    data: Some(data),
                    error: None,
                },
                Err(err) => NativeResponse {
                    id: req.id,
                    ok: false,
                    data: None,
                    error: Some(err),
                },
            },
            Err(e) => NativeResponse {
                id: "0".to_string(),
                ok: false,
                data: None,
                error: Some(format!("malformed request: {e}")),
            },
        };
        if write_native_frame(&mut writer, &resp).is_err() {
            break;
        }
    }
}

fn cli_keygen(out_dir: &Path, pin_into: Option<&Path>) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("create key dir failed: {e}"))?;
    let signing = SigningKey::generate(&mut OsRng);
    let mut secret_bytes = signing.to_bytes();
    let pub_hex = hex::encode(signing.verifying_key().to_bytes());
    let key_id = format!("zerion-{}", &key_fingerprint(&pub_hex)[..8]);

    let key_file = out_dir.join("zerion-release-ed25519.key");
    let pub_file = out_dir.join("zerion-release-ed25519.pub.json");

    let key_record = json!({
        "key_id": key_id,
        "algorithm": "Ed25519",
        "private_key_hex": hex::encode(secret_bytes),
        "public_key_hex": pub_hex,
        "created_at": Utc::now().to_rfc3339()
    });
    secret_bytes.zeroize();

    fs::write(&key_file, serde_json::to_string_pretty(&key_record).unwrap() + "\n")
        .map_err(|e| format!("write private key failed: {e}"))?;

    #[cfg(windows)]
    {
        if let Ok(user) = env::var("USERNAME") {
            let key_arg = key_file.to_string_lossy().into_owned();
            let grant_arg = format!("{user}:(R,W)");
            let _ = Command::new("icacls")
                .args([
                    key_arg.as_str(),
                    "/inheritance:r",
                    "/grant:r",
                    grant_arg.as_str(),
                ])
                .status();
        }
    }

    let pub_record = json!({
        "key_id": key_id,
        "public_key_hex": pub_hex,
        "fingerprint": key_fingerprint(&pub_hex)
    });
    fs::write(&pub_file, serde_json::to_string_pretty(&pub_record).unwrap() + "\n")
        .map_err(|e| format!("write public key failed: {e}"))?;

    if let Some(pin_path) = pin_into {
        let rust_src = format!(
            "// SPDX-License-Identifier: MIT\n\n\
#[derive(Clone, Copy, Debug)]\n\
pub struct TrustedKey {{\n\
    pub id: &'static str,\n\
    pub public_key_hex: &'static str,\n\
    pub active: bool,\n\
}}\n\n\
pub const GITHUB_OWNER: &str = \"zerion512\";\n\
pub const GITHUB_REPO: &str = \"zerion-browser\";\n\
pub const CURRENT_VERSION: &str = env!(\"CARGO_PKG_VERSION\");\n\
pub const CURRENT_VERSION_CODE: u64 = 4_000_008;\n\n\
pub const TRUSTED_KEYS: &[TrustedKey] = &[\n\
    TrustedKey {{\n\
        id: \"{key_id}\",\n\
        public_key_hex: \"{pub_hex}\",\n\
        active: true,\n\
    }},\n\
];\n"
        );
        fs::write(pin_path, rust_src).map_err(|e| format!("write trusted_keys.rs failed: {e}"))?;
    }

    println!("KEYGEN OK | key_id={key_id} | fingerprint={}", key_fingerprint(&pub_hex));
    println!("PRIVATE KEY (KEEP OFFLINE, NEVER COMMIT): {}", key_file.display());
    Ok(())
}

fn sha256_file_hex(path: &Path) -> Result<(String, u64), String> {
    let meta = fs::metadata(path).map_err(|e| format!("stat failed: {e}"))?;
    let mut f = fs::File::open(path).map_err(|e| format!("open failed: {e}"))?;
    let mut hasher = Sha256::new();
    io::copy(&mut f, &mut hasher).map_err(|e| format!("hash read failed: {e}"))?;
    Ok((hex::encode(hasher.finalize()), meta.len()))
}

fn cli_sign(
    key_path: &Path,
    version: &str,
    tag: &str,
    release_dir: &Path,
    notes: &str,
    valid_days: i64,
) -> Result<(), String> {
    let raw_key = fs::read_to_string(key_path).map_err(|e| format!("read key failed: {e}"))?;
    let key_json: Value = serde_json::from_str(&raw_key).map_err(|e| format!("key JSON invalid: {e}"))?;
    let key_id = key_json["key_id"]
        .as_str()
        .ok_or_else(|| "key_id missing".to_string())?
        .to_string();
    let priv_hex = key_json["private_key_hex"]
        .as_str()
        .ok_or_else(|| "private_key_hex missing".to_string())?;
    let mut sk_vec = hex::decode(priv_hex).map_err(|_| "private_key_hex invalid".to_string())?;
    if sk_vec.len() != 32 {
        return Err("private key must be 32 bytes".to_string());
    }
    let mut sk_arr = [0u8; 32];
    sk_arr.copy_from_slice(&sk_vec);
    sk_vec.zeroize();
    let signing_key = SigningKey::from_bytes(&sk_arr);
    sk_arr.zeroize();

    let mut artifacts = BTreeMap::new();
    let mappings = [
        ("win64_portable", format!("Zerion-{version}-win64-portable.zip")),
        ("win64_setup", format!("Zerion-{version}-Setup.exe")),
        ("win64_msi", format!("Zerion-{version}-x64.msi")),
    ];
    for (kind, fname) in mappings {
        let fpath = release_dir.join(&fname);
        if fpath.is_file() {
            let (digest, size) = sha256_file_hex(&fpath)?;
            artifacts.insert(
                kind.to_string(),
                ArtifactMeta {
                    filename: fname,
                    sha256: digest,
                    size,
                },
            );
        }
    }
    if !artifacts.contains_key("win64_portable") {
        return Err(format!("missing Zerion-{version}-win64-portable.zip in {}", release_dir.display()));
    }

    let version_code = semver_to_code(version)?;
    let now = Utc::now();
    let manifest = UpdateManifest {
        schema_version: 1,
        product: "zerion".to_string(),
        channel: "stable".to_string(),
        version: version.to_string(),
        version_code,
        min_rollback_floor: version_code,
        release_tag: tag.to_string(),
        published_at: now.to_rfc3339(),
        expires_at: (now + Duration::days(valid_days.max(7))).to_rfc3339(),
        key_id: key_id.clone(),
        notes: notes.to_string(),
        artifacts,
    };

    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| format!("serialize manifest failed: {e}"))?;
    let sig = signing_key.sign(&manifest_bytes);
    let sig_b64 = B64.encode(sig.to_bytes());

    let out_manifest = release_dir.join("zerion-update-manifest.json");
    let out_sig = release_dir.join("zerion-update-manifest.json.sig");
    fs::write(&out_manifest, &manifest_bytes).map_err(|e| format!("write manifest failed: {e}"))?;
    fs::write(&out_sig, format!("{sig_b64}\n")).map_err(|e| format!("write sig failed: {e}"))?;

    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let check_key = [trusted_keys::TrustedKey {
        id: Box::leak(key_id.clone().into_boxed_str()),
        public_key_hex: Box::leak(pub_hex.into_boxed_str()),
        active: true,
    }];
    verify_manifest_bytes(&manifest_bytes, &sig_b64, tag, "0.0.0", 0, 0, now, &check_key)?;
    println!("SIGNED & VERIFIED: {} + {}", out_manifest.display(), out_sig.display());
    Ok(())
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--keygen") {
        let out_dir = flag_value(&args, "--out").expect("missing --out");
        let pin = flag_value(&args, "--pin-into");
        if let Err(e) = cli_keygen(Path::new(&out_dir), pin.as_deref().map(Path::new)) {
            eprintln!("ERROR: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--sign") {
        let key = flag_value(&args, "--key").expect("missing --key");
        let ver = flag_value(&args, "--version").expect("missing --version");
        let tag = flag_value(&args, "--tag").expect("missing --tag");
        let dir = flag_value(&args, "--dir").expect("missing --dir");
        let notes = flag_value(&args, "--notes").unwrap_or_else(|| format!("Zerion {ver} release."));
        let days = flag_value(&args, "--valid-days")
            .and_then(|d| d.parse::<i64>().ok())
            .unwrap_or(180);
        if let Err(e) = cli_sign(Path::new(&key), &ver, &tag, Path::new(&dir), &notes, days) {
            eprintln!("ERROR: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--register-hosts") {
        let dir = flag_value(&args, "--install-dir").expect("missing --install-dir");
        if let Err(e) = register_native_hosts(Path::new(&dir)) {
            eprintln!("ERROR: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--unregister-hosts") {
        let dir = flag_value(&args, "--install-dir").expect("missing --install-dir");
        if let Err(e) = unregister_native_hosts(Path::new(&dir)) {
            eprintln!("ERROR: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--download-staged") {
        let root_dir = flag_value(&args, "--root-dir")
            .map(PathBuf::from)
            .unwrap_or_else(updates_root_dir);
        let st_path = flag_value(&args, "--state-path")
            .map(PathBuf::from)
            .unwrap_or_else(state_file_path);
        let res_file = flag_value(&args, "--result-file").map(PathBuf::from);
        let proxy = flag_value(&args, "--proxy-type").map(|pt| ProxyConfig {
            proxy_type: pt,
            host: flag_value(&args, "--proxy-host").unwrap_or_default(),
            port: flag_value(&args, "--proxy-port")
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(0),
        });
        let outcome = perform_download_staged(&st_path, &root_dir, proxy.as_ref());
        let resp_val = match &outcome {
            Ok(data) => json!({ "ok": true, "data": data }),
            Err(err) => json!({ "ok": false, "error": err }),
        };
        if let Some(rf) = res_file {
            if let Ok(s) = serde_json::to_string(&resp_val) {
                let _ = fs::write(&rf, s);
            }
        }
        if let Err(e) = outcome {
            eprintln!("ERROR: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--apply-staged") {
        let install_dir = flag_value(&args, "--install-dir").expect("missing --install-dir");
        let staging_dir = flag_value(&args, "--staging-dir").expect("missing --staging-dir");
        let st_path = flag_value(&args, "--state-path")
            .map(PathBuf::from)
            .unwrap_or_else(state_file_path);
        if let Err(e) = apply_staged_update(
            Path::new(&install_dir),
            Path::new(&staging_dir),
            &st_path,
        ) {
            eprintln!("ERROR: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--rollback") {
        let install_dir = flag_value(&args, "--install-dir").expect("missing --install-dir");
        let st_path = flag_value(&args, "--state-path")
            .map(PathBuf::from)
            .unwrap_or_else(state_file_path);
        if let Err(e) = execute_manual_rollback(Path::new(&install_dir), &st_path) {
            eprintln!("ERROR: {e}");
            std::process::exit(1);
        }
        return;
    }

    run_native_host();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::{restore_from_backup, swap_directory_atomic};
    use crate::https::parse_and_validate_https_url;

    fn make_signed_fixture(version: &str, code: u64, tag: &str, expires_offset_days: i64) -> (Vec<u8>, String, String) {
        let sk = SigningKey::generate(&mut OsRng);
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());
        let mut arts = BTreeMap::new();
        arts.insert(
            "win64_portable".to_string(),
            ArtifactMeta {
                filename: format!("Zerion-{version}-win64-portable.zip"),
                sha256: "a".repeat(64),
                size: 4096,
            },
        );
        let now = Utc::now();
        let m = UpdateManifest {
            schema_version: 1,
            product: "zerion".to_string(),
            channel: "stable".to_string(),
            version: version.to_string(),
            version_code: code,
            min_rollback_floor: code,
            release_tag: tag.to_string(),
            published_at: (now - Duration::minutes(1)).to_rfc3339(),
            expires_at: (now + Duration::days(expires_offset_days)).to_rfc3339(),
            key_id: "test-key-1".to_string(),
            notes: "Security update".to_string(),
            artifacts: arts,
        };
        let raw = serde_json::to_vec(&m).unwrap();
        let sig = B64.encode(sk.sign(&raw).to_bytes());
        (raw, sig, pub_hex)
    }

    #[test]
    fn accepts_valid_signed_manifest() {
        let (raw, sig, pub_hex) = make_signed_fixture("4.0.1", 4_000_001, "v4.0.1", 90);
        let keys = [trusted_keys::TrustedKey {
            id: "test-key-1",
            public_key_hex: Box::leak(pub_hex.into_boxed_str()),
            active: true,
        }];
        let res = verify_manifest_bytes(&raw, &sig, "v4.0.1", "4.0.0", 4_000_000, 4_000_000, Utc::now(), &keys);
        assert!(res.is_ok());
    }

    #[test]
    fn rejects_tampered_manifest_and_expired_and_downgrade() {
        let (mut raw, sig, pub_hex) = make_signed_fixture("4.0.1", 4_000_001, "v4.0.1", 90);
        let keys = [trusted_keys::TrustedKey {
            id: "test-key-1",
            public_key_hex: Box::leak(pub_hex.into_boxed_str()),
            active: true,
        }];
        raw[0] = b' ';
        assert!(verify_manifest_bytes(&raw, &sig, "v4.0.1", "4.0.0", 4_000_000, 4_000_000, Utc::now(), &keys).is_err());

        let (raw_exp, sig_exp, pub_exp) = make_signed_fixture("4.0.1", 4_000_001, "v4.0.1", -1);
        let keys_exp = [trusted_keys::TrustedKey {
            id: "test-key-1",
            public_key_hex: Box::leak(pub_exp.into_boxed_str()),
            active: true,
        }];
        assert!(verify_manifest_bytes(&raw_exp, &sig_exp, "v4.0.1", "4.0.0", 4_000_000, 4_000_000, Utc::now(), &keys_exp).is_err());

        let (raw_old, sig_old, pub_old) = make_signed_fixture("3.9.9", 3_009_009, "v3.9.9", 90);
        let keys_old = [trusted_keys::TrustedKey {
            id: "test-key-1",
            public_key_hex: Box::leak(pub_old.into_boxed_str()),
            active: true,
        }];
        assert!(verify_manifest_bytes(&raw_old, &sig_old, "v3.9.9", "4.0.0", 4_000_000, 4_000_000, Utc::now(), &keys_old).is_err());
    }

    #[test]
    fn enforces_https_and_host_allowlist() {
        assert!(parse_and_validate_https_url("http://api.github.com/repos/a/b").is_err());
        assert!(parse_and_validate_https_url("https://evil.example.com/release.zip").is_err());
        assert!(parse_and_validate_https_url("https://api.github.com/repos/zerion512/zerion-browser/releases/latest").is_ok());
        assert!(parse_and_validate_https_url("https://objects.githubusercontent.com/pkg.zip").is_ok());
    }

    #[test]
    fn picks_newest_stable_release_with_manifest() {
        let mk = |tag: &str, draft: bool, pre: bool, signed: bool| GitHubRelease {
            tag_name: tag.to_string(),
            draft,
            prerelease: pre,
            assets: if signed {
                vec![
                    GitHubAsset { name: "zerion-update-manifest.json".to_string(), browser_download_url: String::new() },
                    GitHubAsset { name: "zerion-update-manifest.json.sig".to_string(), browser_download_url: String::new() },
                ]
            } else {
                vec![]
            },
        };
        let picked = pick_newest_manifest_release(vec![
            mk("v4.0.0", false, false, true),
            mk("v4.0.9", true, false, true),
            mk("v4.0.8", false, true, true),
            mk("v4.0.7", false, false, true),
            mk("v4.1.0", false, false, false),
        ]);
        assert_eq!(picked.unwrap().tag_name, "v4.0.7");
    }

    #[test]
    fn rejects_zip_slip_and_verifies_atomic_swap_rollback() {
        let tmp = env::temp_dir().join(format!("zerion_upd_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let bad_zip = tmp.join("evil.zip");
        {
            let f = fs::File::create(&bad_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("../escape.exe", zip::write::SimpleFileOptions::default()).unwrap();
            zw.write_all(b"bad").unwrap();
            zw.finish().unwrap();
        }
        assert!(extract_verified_zip(&bad_zip, &tmp.join("out")).is_err());

        let inst = tmp.join("install");
        let newp = tmp.join("payload");
        let bkp = inst.join(".rollback").join("prev-4.0.0");
        fs::create_dir_all(inst.join("vault")).unwrap();
        fs::create_dir_all(&newp).unwrap();
        fs::write(inst.join("zerion.exe"), b"v400").unwrap();
        fs::write(inst.join("vault").join("vault.zrn"), b"user-vault").unwrap();
        fs::write(newp.join("zerion.exe"), b"v401").unwrap();

        swap_directory_atomic(&inst, &newp, &bkp).unwrap();
        assert_eq!(fs::read(inst.join("zerion.exe")).unwrap(), b"v401");
        assert_eq!(fs::read(inst.join("vault").join("vault.zrn")).unwrap(), b"user-vault");

        restore_from_backup(&inst, &bkp).unwrap();
        assert_eq!(fs::read(inst.join("zerion.exe")).unwrap(), b"v400");
        assert_eq!(fs::read(inst.join("vault").join("vault.zrn")).unwrap(), b"user-vault");
        let _ = fs::remove_dir_all(&tmp);
    }
}
