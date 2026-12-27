use crate::error::{ZerionError, ZerionResult};
use crate::sec::ipc_guard::assert_shell_caller;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tauri::{State, Webview};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsIntegrationStatus {
    pub is_default_browser: bool,
    pub registered_as_browser: bool,
    pub desktop_shortcut: bool,
    pub start_menu_shortcut: bool,
    pub autostart_enabled: bool,
    pub exe_path: String,
    pub is_windows: bool,
}

pub fn extract_startup_url() -> Option<String> {
    for arg in std::env::args().skip(1) {
        let trimmed = arg.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn clean_exe_path() -> ZerionResult<PathBuf> {
    let exe = std::env::current_exe().map_err(|e| ZerionError::Io(e.to_string()))?;
    let raw = exe.to_string_lossy().to_string();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    Ok(PathBuf::from(stripped))
}

#[cfg(target_os = "windows")]
mod win_os {
    use super::OsIntegrationStatus;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    const CREATE_NO_WINDOW: u32 = 0x08000000;

    fn run_hidden(bin: &str, args: &[&str]) -> Result<Output, String> {
        Command::new(bin)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())
    }

    fn reg_set(key: &str, value_name: Option<&str>, data: &str) -> Result<(), String> {
        let out = match value_name {
            Some(name) => run_hidden(
                "reg.exe",
                &["add", key, "/v", name, "/t", "REG_SZ", "/d", data, "/f"],
            )?,
            None => run_hidden(
                "reg.exe",
                &["add", key, "/ve", "/t", "REG_SZ", "/d", data, "/f"],
            )?,
        };
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    fn reg_delete_value(key: &str, value_name: &str) {
        let _ = run_hidden("reg.exe", &["delete", key, "/v", value_name, "/f"]);
    }

    fn reg_query_contains(key: &str, value_name: &str, needle: &str) -> bool {
        if let Ok(out) = run_hidden("reg.exe", &["query", key, "/v", value_name]) {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
                return s.contains(&needle.to_ascii_lowercase());
            }
        }
        false
    }

    fn reg_value_exists(key: &str, value_name: &str) -> bool {
        run_hidden("reg.exe", &["query", key, "/v", value_name])
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn desktop_lnk_path() -> Option<PathBuf> {
        dirs::desktop_dir().map(|d| d.join("Zerion.lnk"))
    }

    fn start_menu_lnk_path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| {
            d.join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Zerion.lnk")
        })
    }

    fn create_lnk(lnk: &Path, exe: &Path) -> Result<(), String> {
        if let Some(parent) = lnk.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let lnk_s = lnk.to_string_lossy().replace('\'', "''");
        let exe_s = exe.to_string_lossy().replace('\'', "''");
        let wd_s = exe
            .parent()
            .map(|p| p.to_string_lossy().replace('\'', "''"))
            .unwrap_or_default();
        let ps = format!(
            "$w=New-Object -ComObject WScript.Shell;$s=$w.CreateShortcut('{}');$s.TargetPath='{}';$s.WorkingDirectory='{}';$s.IconLocation='{},0';$s.Description='Zerion Browser';$s.Save()",
            lnk_s, exe_s, wd_s, exe_s
        );
        let out = run_hidden(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &ps,
            ],
        )?;
        if out.status.success() && lnk.exists() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    pub fn collect_status(exe: &Path) -> OsIntegrationStatus {
        let is_default = reg_query_contains(
            r"HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
            "ProgId",
            "zerionhtml",
        );
        let registered = reg_value_exists(r"HKCU\Software\RegisteredApplications", "Zerion");
        let desktop = desktop_lnk_path().map(|p| p.exists()).unwrap_or(false);
        let start_menu = start_menu_lnk_path().map(|p| p.exists()).unwrap_or(false);
        let autostart = reg_value_exists(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "Zerion",
        );
        OsIntegrationStatus {
            is_default_browser: is_default,
            registered_as_browser: registered,
            desktop_shortcut: desktop,
            start_menu_shortcut: start_menu,
            autostart_enabled: autostart,
            exe_path: exe.to_string_lossy().to_string(),
            is_windows: true,
        }
    }

    pub fn register_default_browser(exe: &Path) -> Result<(), String> {
        let exe_str = exe.to_string_lossy().to_string();
        let open_cmd = format!("\"{}\" \"%1\"", exe_str);
        let launch_cmd = format!("\"{}\"", exe_str);
        let icon_val = format!("{},0", exe_str);

        reg_set(r"HKCU\Software\Classes\ZerionHTML", None, "Zerion HTML Document")?;
        reg_set(r"HKCU\Software\Classes\ZerionHTML\DefaultIcon", None, &icon_val)?;
        reg_set(r"HKCU\Software\Classes\ZerionHTML\shell\open\command", None, &open_cmd)?;

        reg_set(r"HKCU\Software\Clients\StartMenuInternet\Zerion", None, "Zerion")?;
        reg_set(
            r"HKCU\Software\Clients\StartMenuInternet\Zerion\DefaultIcon",
            None,
            &icon_val,
        )?;
        reg_set(
            r"HKCU\Software\Clients\StartMenuInternet\Zerion\shell\open\command",
            None,
            &launch_cmd,
        )?;
        reg_set(
            r"HKCU\Software\Clients\StartMenuInternet\Zerion\Capabilities",
            Some("ApplicationName"),
            "Zerion",
        )?;
        reg_set(
            r"HKCU\Software\Clients\StartMenuInternet\Zerion\Capabilities",
            Some("ApplicationDescription"),
            "Zerion Browser",
        )?;
        reg_set(
            r"HKCU\Software\Clients\StartMenuInternet\Zerion\Capabilities",
            Some("ApplicationIcon"),
            &icon_val,
        )?;
        reg_set(
            r"HKCU\Software\Clients\StartMenuInternet\Zerion\Capabilities\URLAssociations",
            Some("http"),
            "ZerionHTML",
        )?;
        reg_set(
            r"HKCU\Software\Clients\StartMenuInternet\Zerion\Capabilities\URLAssociations",
            Some("https"),
            "ZerionHTML",
        )?;
        reg_set(
            r"HKCU\Software\Clients\StartMenuInternet\Zerion\Capabilities\FileAssociations",
            Some(".htm"),
            "ZerionHTML",
        )?;
        reg_set(
            r"HKCU\Software\Clients\StartMenuInternet\Zerion\Capabilities\FileAssociations",
            Some(".html"),
            "ZerionHTML",
        )?;
        reg_set(
            r"HKCU\Software\RegisteredApplications",
            Some("Zerion"),
            r"Software\Clients\StartMenuInternet\Zerion\Capabilities",
        )?;

        let _ = Command::new("explorer.exe")
            .arg("ms-settings:defaultapps")
            .spawn();
        Ok(())
    }

    pub fn set_desktop_shortcut(exe: &Path, enable: bool) -> Result<(), String> {
        let lnk = desktop_lnk_path().ok_or_else(|| "Desktop folder unavailable".to_string())?;
        if enable {
            create_lnk(&lnk, exe)
        } else {
            if lnk.exists() {
                std::fs::remove_file(&lnk).map_err(|e| e.to_string())?;
            }
            Ok(())
        }
    }

    pub fn set_start_menu_shortcut(exe: &Path, enable: bool) -> Result<(), String> {
        let lnk = start_menu_lnk_path().ok_or_else(|| "Start Menu folder unavailable".to_string())?;
        if enable {
            create_lnk(&lnk, exe)
        } else {
            if lnk.exists() {
                std::fs::remove_file(&lnk).map_err(|e| e.to_string())?;
            }
            Ok(())
        }
    }

    pub fn pin_to_taskbar(exe: &Path) -> Result<(), String> {
        let target = if let Some(lnk) = start_menu_lnk_path() {
            if !lnk.exists() {
                let _ = create_lnk(&lnk, exe);
            }
            if lnk.exists() {
                lnk
            } else {
                exe.to_path_buf()
            }
        } else {
            exe.to_path_buf()
        };
        let target_s = target.to_string_lossy().to_string();
        Command::new("explorer.exe")
            .raw_arg(format!("/select,\"{}\"", target_s))
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn set_autostart(exe: &Path, enable: bool) -> Result<(), String> {
        if enable {
            let cmd = format!("\"{}\"", exe.to_string_lossy());
            reg_set(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                Some("Zerion"),
                &cmd,
            )
        } else {
            reg_delete_value(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "Zerion",
            );
            Ok(())
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod win_os {
    use super::OsIntegrationStatus;
    use std::path::Path;

    pub fn collect_status(exe: &Path) -> OsIntegrationStatus {
        OsIntegrationStatus {
            is_default_browser: false,
            registered_as_browser: false,
            desktop_shortcut: false,
            start_menu_shortcut: false,
            autostart_enabled: false,
            exe_path: exe.to_string_lossy().to_string(),
            is_windows: false,
        }
    }

    pub fn register_default_browser(_exe: &Path) -> Result<(), String> {
        Err("Windows only".to_string())
    }

    pub fn set_desktop_shortcut(_exe: &Path, _enable: bool) -> Result<(), String> {
        Err("Windows only".to_string())
    }

    pub fn set_start_menu_shortcut(_exe: &Path, _enable: bool) -> Result<(), String> {
        Err("Windows only".to_string())
    }

    pub fn pin_to_taskbar(_exe: &Path) -> Result<(), String> {
        Err("Windows only".to_string())
    }

    pub fn set_autostart(_exe: &Path, _enable: bool) -> Result<(), String> {
        Err("Windows only".to_string())
    }
}

#[tauri::command]
pub fn os_integration_status(webview: Webview) -> ZerionResult<OsIntegrationStatus> {
    assert_shell_caller(&webview)?;
    let exe = clean_exe_path()?;
    Ok(win_os::collect_status(&exe))
}

#[tauri::command]
pub fn os_set_default_browser(webview: Webview) -> ZerionResult<OsIntegrationStatus> {
    assert_shell_caller(&webview)?;
    let exe = clean_exe_path()?;
    win_os::register_default_browser(&exe).map_err(ZerionError::System)?;
    Ok(win_os::collect_status(&exe))
}

#[tauri::command]
pub fn os_toggle_desktop_shortcut(
    enable: bool,
    webview: Webview,
) -> ZerionResult<OsIntegrationStatus> {
    assert_shell_caller(&webview)?;
    let exe = clean_exe_path()?;
    win_os::set_desktop_shortcut(&exe, enable).map_err(ZerionError::System)?;
    Ok(win_os::collect_status(&exe))
}

#[tauri::command]
pub fn os_toggle_start_menu_shortcut(
    enable: bool,
    webview: Webview,
) -> ZerionResult<OsIntegrationStatus> {
    assert_shell_caller(&webview)?;
    let exe = clean_exe_path()?;
    win_os::set_start_menu_shortcut(&exe, enable).map_err(ZerionError::System)?;
    Ok(win_os::collect_status(&exe))
}

#[tauri::command]
pub fn os_pin_to_taskbar(webview: Webview) -> ZerionResult<OsIntegrationStatus> {
    assert_shell_caller(&webview)?;
    let exe = clean_exe_path()?;
    win_os::pin_to_taskbar(&exe).map_err(ZerionError::System)?;
    Ok(win_os::collect_status(&exe))
}

#[tauri::command]
pub fn os_toggle_autostart(enable: bool, webview: Webview) -> ZerionResult<OsIntegrationStatus> {
    assert_shell_caller(&webview)?;
    let exe = clean_exe_path()?;
    win_os::set_autostart(&exe, enable).map_err(ZerionError::System)?;
    Ok(win_os::collect_status(&exe))
}

#[tauri::command]
pub fn startup_url_take(
    webview: Webview,
    state: State<'_, AppState>,
) -> ZerionResult<Option<String>> {
    assert_shell_caller(&webview)?;
    let mut guard = state
        .startup_url
        .write()
        .map_err(|_| ZerionError::System("startup lock poisoned".to_string()))?;
    Ok(guard.take())
}
