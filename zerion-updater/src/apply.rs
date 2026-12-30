// SPDX-License-Identifier: MIT

use chrono::Utc;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use crate::manifest::{
    verify_file_sha256_and_size, verify_manifest_bytes, LocalUpdateState, RollbackRecord,
};
use crate::trusted_keys::{CURRENT_VERSION, CURRENT_VERSION_CODE, TRUSTED_KEYS};

const PRESERVED_DIRS: &[&str] = &[".rollback", "updates", "Profiles", "vault"];

fn is_preserved_name(name: &str) -> bool {
    PRESERVED_DIRS.iter().any(|p| p.eq_ignore_ascii_case(name))
}

#[cfg(windows)]
fn reg_add(args: &[&str]) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = Command::new("reg")
        .creation_flags(CREATE_NO_WINDOW)
        .args(args)
        .status();
}

#[cfg(windows)]
fn reg_delete(key: &str) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = Command::new("reg")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["delete", key, "/f"])
        .status();
}

#[cfg(windows)]
fn reg_delete_value(key: &str, name: &str) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = Command::new("reg")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["delete", key, "/v", name, "/f"])
        .status();
}

#[cfg(windows)]
fn register_default_browser(dir_path: &Path) {
    let exe_path = dir_path.join("zerion.exe");
    if !exe_path.is_file() {
        return;
    }
    let exe = exe_path.to_string_lossy().to_string();
    let icon = format!("{exe},0");
    let open_url = format!("\"{exe}\" -osint -url \"%1\"");
    let open_plain = format!("\"{exe}\"");

    for (prog_id, desc, is_url) in [
        ("ZerionURL", "Zerion URL", true),
        ("ZerionHTML", "Zerion HTML Document", false),
        ("ZerionPDF", "Zerion PDF Document", false),
    ] {
        let base = format!(r"HKCU\Software\Classes\{prog_id}");
        reg_add(&["add", &base, "/ve", "/t", "REG_SZ", "/d", desc, "/f"]);
        reg_add(&["add", &base, "/v", "FriendlyTypeName", "/t", "REG_SZ", "/d", desc, "/f"]);
        reg_add(&["add", &base, "/v", "EditFlags", "/t", "REG_DWORD", "/d", "2", "/f"]);
        if is_url {
            reg_add(&["add", &base, "/v", "URL Protocol", "/t", "REG_SZ", "/d", "", "/f"]);
        }
        reg_add(&["add", &format!(r"{base}\DefaultIcon"), "/ve", "/t", "REG_SZ", "/d", &icon, "/f"]);
        reg_add(&["add", &format!(r"{base}\shell\open\command"), "/ve", "/t", "REG_SZ", "/d", &open_url, "/f"]);
    }

    let app_key = r"HKCU\Software\Classes\Applications\zerion.exe";
    reg_add(&["add", app_key, "/v", "FriendlyAppName", "/t", "REG_SZ", "/d", "Zerion", "/f"]);
    reg_add(&["add", &format!(r"{app_key}\DefaultIcon"), "/ve", "/t", "REG_SZ", "/d", &icon, "/f"]);
    reg_add(&["add", &format!(r"{app_key}\shell\open\command"), "/ve", "/t", "REG_SZ", "/d", &open_url, "/f"]);
    for ext in [".htm", ".html", ".shtml", ".xht", ".xhtml", ".svg", ".webp", ".avif", ".pdf"] {
        reg_add(&["add", &format!(r"{app_key}\SupportedTypes"), "/v", ext, "/t", "REG_SZ", "/d", "", "/f"]);
    }

    let smi = r"HKCU\Software\Clients\StartMenuInternet\Zerion";
    reg_add(&["add", smi, "/ve", "/t", "REG_SZ", "/d", "Zerion", "/f"]);
    reg_add(&["add", &format!(r"{smi}\DefaultIcon"), "/ve", "/t", "REG_SZ", "/d", &icon, "/f"]);
    reg_add(&["add", &format!(r"{smi}\shell\open\command"), "/ve", "/t", "REG_SZ", "/d", &open_plain, "/f"]);

    let caps = format!(r"{smi}\Capabilities");
    reg_add(&["add", &caps, "/v", "ApplicationName", "/t", "REG_SZ", "/d", "Zerion", "/f"]);
    reg_add(&["add", &caps, "/v", "ApplicationDescription", "/t", "REG_SZ", "/d", "Zerion is a private, hardened desktop browser.", "/f"]);
    reg_add(&["add", &caps, "/v", "ApplicationIcon", "/t", "REG_SZ", "/d", &icon, "/f"]);
    reg_add(&["add", &format!(r"{caps}\StartMenu"), "/v", "StartMenuInternet", "/t", "REG_SZ", "/d", "Zerion", "/f"]);
    reg_add(&["add", &format!(r"{caps}\URLAssociations"), "/v", "http", "/t", "REG_SZ", "/d", "ZerionURL", "/f"]);
    reg_add(&["add", &format!(r"{caps}\URLAssociations"), "/v", "https", "/t", "REG_SZ", "/d", "ZerionURL", "/f"]);
    for (ext, prog_id) in [
        (".htm", "ZerionHTML"),
        (".html", "ZerionHTML"),
        (".shtml", "ZerionHTML"),
        (".xht", "ZerionHTML"),
        (".xhtml", "ZerionHTML"),
        (".svg", "ZerionHTML"),
        (".webp", "ZerionHTML"),
        (".avif", "ZerionHTML"),
        (".pdf", "ZerionPDF"),
    ] {
        reg_add(&["add", &format!(r"{caps}\FileAssociations"), "/v", ext, "/t", "REG_SZ", "/d", prog_id, "/f"]);
    }

    reg_add(&[
        "add",
        r"HKCU\Software\RegisteredApplications",
        "/v",
        "Zerion",
        "/t",
        "REG_SZ",
        "/d",
        r"Software\Clients\StartMenuInternet\Zerion\Capabilities",
        "/f",
    ]);
}

#[cfg(windows)]
fn unregister_default_browser() {
    reg_delete_value(r"HKCU\Software\RegisteredApplications", "Zerion");
    reg_delete(r"HKCU\Software\Clients\StartMenuInternet\Zerion");
    reg_delete(r"HKCU\Software\Classes\ZerionURL");
    reg_delete(r"HKCU\Software\Classes\ZerionHTML");
    reg_delete(r"HKCU\Software\Classes\ZerionPDF");
    reg_delete(r"HKCU\Software\Classes\Applications\zerion.exe");
}

pub fn register_native_hosts(install_dir: &Path) -> Result<(), String> {
    let canonical = fs::canonicalize(install_dir).unwrap_or_else(|_| install_dir.to_path_buf());
    let clean_dir = canonical
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string();
    let dir_path = PathBuf::from(&clean_dir);

    let hosts = [
        ("com.zerion.vault", "Zerion Vault Host", "zerion-vault-host.exe"),
        ("com.zerion.updater", "Zerion Verified Updater", "zerion-updater.exe"),
    ];

    for (host_name, desc, exe_name) in hosts {
        let exe_path = dir_path.join(exe_name);
        if !exe_path.is_file() {
            continue;
        }
        let manifest_path = dir_path.join(format!("{host_name}.json"));
        let manifest_json = serde_json::json!({
            "name": host_name,
            "description": desc,
            "path": exe_path.to_string_lossy(),
            "type": "stdio",
            "allowed_extensions": ["zerion-vault@zerion.local"]
        });
        let raw = serde_json::to_string_pretty(&manifest_json)
            .map_err(|e| format!("manifest json failed: {e}"))?;
        fs::write(&manifest_path, raw + "\n")
            .map_err(|e| format!("write {host_name}.json failed: {e}"))?;

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let reg_key = format!(r"HKCU\Software\Mozilla\NativeMessagingHosts\{host_name}");
            let status = Command::new("reg")
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "add",
                    &reg_key,
                    "/ve",
                    "/t",
                    "REG_SZ",
                    "/d",
                    manifest_path.to_string_lossy().as_ref(),
                    "/f",
                ])
                .status()
                .map_err(|e| format!("reg add failed: {e}"))?;
            if !status.success() {
                return Err(format!("registry write failed for {host_name}"));
            }
        }
    }
    #[cfg(windows)]
    register_default_browser(&dir_path);
    Ok(())
}

pub fn unregister_native_hosts(install_dir: &Path) -> Result<(), String> {
    for host_name in ["com.zerion.vault", "com.zerion.updater"] {
        let manifest_path = install_dir.join(format!("{host_name}.json"));
        let _ = fs::remove_file(manifest_path);
        #[cfg(windows)]
        {
            let reg_key = format!(r"HKCU\Software\Mozilla\NativeMessagingHosts\{host_name}");
            reg_delete(&reg_key);
        }
    }
    #[cfg(windows)]
    unregister_default_browser();
    Ok(())
}

fn copy_or_move_entry(src: &Path, dst: &Path) -> Result<(), String> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    if src.is_dir() {
        fs::create_dir_all(dst).map_err(|e| format!("mkdir {} failed: {e}", dst.display()))?;
        for entry in fs::read_dir(src).map_err(|e| format!("read_dir failed: {e}"))? {
            let entry = entry.map_err(|e| format!("dir entry failed: {e}"))?;
            copy_or_move_entry(&entry.path(), &dst.join(entry.file_name()))?;
        }
        fs::remove_dir_all(src).map_err(|e| format!("remove src dir failed: {e}"))?;
    } else {
        fs::copy(src, dst).map_err(|e| format!("copy failed: {e}"))?;
        let _ = fs::remove_file(src);
    }
    Ok(())
}

pub fn swap_directory_atomic(
    install_dir: &Path,
    new_payload_dir: &Path,
    backup_dir: &Path,
) -> Result<(), String> {
    if backup_dir.exists() {
        fs::remove_dir_all(backup_dir).map_err(|e| format!("clean backup dir failed: {e}"))?;
    }
    fs::create_dir_all(backup_dir).map_err(|e| format!("create backup dir failed: {e}"))?;

    let mut moved_to_backup: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(install_dir).map_err(|e| format!("read install dir failed: {e}"))? {
        let entry = entry.map_err(|e| format!("entry error: {e}"))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if is_preserved_name(&name) {
            continue;
        }
        let dst = backup_dir.join(&name);
        if let Err(err) = copy_or_move_entry(&entry.path(), &dst) {
            for prev in moved_to_backup.iter().rev() {
                if let Some(fname) = prev.file_name() {
                    let _ = copy_or_move_entry(prev, &install_dir.join(fname));
                }
            }
            return Err(format!("backup move failed for {name}: {err}"));
        }
        moved_to_backup.push(dst);
    }

    let mut moved_new: Vec<PathBuf> = Vec::new();
    for entry in
        fs::read_dir(new_payload_dir).map_err(|e| format!("read payload dir failed: {e}"))?
    {
        let entry = entry.map_err(|e| format!("payload entry error: {e}"))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if is_preserved_name(&name) {
            continue;
        }
        let dst = install_dir.join(&name);
        if let Err(err) = copy_or_move_entry(&entry.path(), &dst) {
            for installed in moved_new.iter().rev() {
                if installed.is_dir() {
                    let _ = fs::remove_dir_all(installed);
                } else {
                    let _ = fs::remove_file(installed);
                }
            }
            for prev in moved_to_backup.iter().rev() {
                if let Some(fname) = prev.file_name() {
                    let _ = copy_or_move_entry(prev, &install_dir.join(fname));
                }
            }
            return Err(format!("install move failed for {name}: {err}"));
        }
        moved_new.push(dst);
    }

    Ok(())
}

pub fn restore_from_backup(install_dir: &Path, backup_dir: &Path) -> Result<(), String> {
    if !backup_dir.is_dir() {
        return Err("rollback backup directory not found".to_string());
    }
    for entry in fs::read_dir(install_dir).map_err(|e| format!("read install dir failed: {e}"))? {
        let entry = entry.map_err(|e| format!("entry error: {e}"))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if is_preserved_name(&name) {
            continue;
        }
        if entry.path().is_dir() {
            let _ = fs::remove_dir_all(entry.path());
        } else {
            let _ = fs::remove_file(entry.path());
        }
    }
    for entry in fs::read_dir(backup_dir).map_err(|e| format!("read backup dir failed: {e}"))? {
        let entry = entry.map_err(|e| format!("backup entry error: {e}"))?;
        let dst = install_dir.join(entry.file_name());
        copy_or_move_entry(&entry.path(), &dst)?;
    }
    Ok(())
}

#[cfg(windows)]
fn wait_for_browser_exit() {
    for _ in 0..40 {
        let out = Command::new("tasklist")
            .args(["/FI", "IMAGENAME eq zerion.exe", "/NH"])
            .output();
        let still_running = out
            .map(|o| String::from_utf8_lossy(&o.stdout).to_ascii_lowercase().contains("zerion.exe"))
            .unwrap_or(false);
        if !still_running {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    thread::sleep(Duration::from_millis(400));
}

#[cfg(not(windows))]
fn wait_for_browser_exit() {}

pub fn apply_staged_update(
    install_dir: &Path,
    staging_dir: &Path,
    state_path: &Path,
) -> Result<(), String> {
    let mut state =
        LocalUpdateState::load_or_default(state_path, CURRENT_VERSION, CURRENT_VERSION_CODE);
    let staged = state
        .staged
        .clone()
        .ok_or_else(|| "no staged update recorded".to_string())?;

    let manifest_bytes = fs::read(staging_dir.join("zerion-update-manifest.json"))
        .map_err(|e| format!("staged manifest missing: {e}"))?;
    let sig_b64 = fs::read_to_string(staging_dir.join("zerion-update-manifest.json.sig"))
        .map_err(|e| format!("staged signature missing: {e}"))?;

    let manifest = verify_manifest_bytes(
        &manifest_bytes,
        &sig_b64,
        &staged.release_tag,
        &state.installed_version,
        state.installed_version_code,
        state.highest_seen_version_code,
        Utc::now(),
        TRUSTED_KEYS,
    )?;

    let portable = manifest
        .artifacts
        .get("win64_portable")
        .ok_or_else(|| "missing win64_portable".to_string())?;
    verify_file_sha256_and_size(Path::new(&staged.artifact_path), &portable.sha256, portable.size)?;

    wait_for_browser_exit();

    let backup_dir = install_dir
        .join(".rollback")
        .join(format!("prev-{}", state.installed_version));
    let unpacked_dir = PathBuf::from(&staged.unpacked_dir);

    swap_directory_atomic(install_dir, &unpacked_dir, &backup_dir)?;
    register_native_hosts(install_dir)?;

    let new_exe = install_dir.join("zerion.exe");
    let launch_ok = match Command::new(&new_exe).spawn() {
        Ok(mut child) => {
            thread::sleep(Duration::from_secs(3));
            match child.try_wait() {
                Ok(Some(status)) => status.success(),
                Ok(None) => true,
                Err(_) => false,
            }
        }
        Err(_) => false,
    };

    if !launch_ok {
        let _ = restore_from_backup(install_dir, &backup_dir);
        let _ = register_native_hosts(install_dir);
        state.last_error = Some("new binary failed startup check; rolled back automatically".to_string());
        state.staged = None;
        let _ = state.save_atomic(state_path);
        let _ = Command::new(&new_exe).spawn();
        return Err("update startup check failed; rolled back safely".to_string());
    }

    let prev_ver = state.installed_version.clone();
    let prev_code = state.installed_version_code;
    state.installed_version = manifest.version.clone();
    state.installed_version_code = manifest.version_code;
    if manifest.version_code > state.highest_seen_version_code {
        state.highest_seen_version_code = manifest.version_code;
    }
    state.staged = None;
    state.last_error = None;
    state.rollback = Some(RollbackRecord {
        previous_version: prev_ver,
        previous_version_code: prev_code,
        backup_dir: backup_dir.to_string_lossy().to_string(),
        created_at: Utc::now().to_rfc3339(),
    });
    state.save_atomic(state_path)?;
    let _ = fs::remove_dir_all(staging_dir);
    Ok(())
}

pub fn execute_manual_rollback(install_dir: &Path, state_path: &Path) -> Result<(), String> {
    let mut state =
        LocalUpdateState::load_or_default(state_path, CURRENT_VERSION, CURRENT_VERSION_CODE);
    let rb = state
        .rollback
        .clone()
        .ok_or_else(|| "no rollback snapshot available".to_string())?;
    wait_for_browser_exit();
    restore_from_backup(install_dir, Path::new(&rb.backup_dir))?;
    register_native_hosts(install_dir)?;
    state.installed_version = rb.previous_version;
    state.installed_version_code = rb.previous_version_code;
    state.staged = None;
    state.rollback = None;
    state.last_error = None;
    state.save_atomic(state_path)?;
    let _ = Command::new(install_dir.join("zerion.exe")).spawn();
    Ok(())
}
