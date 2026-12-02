use crate::crypto::kdf::generate_keyfile_bytes;
use crate::error::{ZerionError, ZerionResult};
use serde::Serialize;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use zeroize::Zeroizing;

pub const USB_KEY_FILENAME: &str = "zerion.key";

#[derive(Debug, Clone, Serialize)]
pub struct UsbKeyStatus {
    pub found: bool,
    pub drive: String,
    pub path: String,
    pub drives: Vec<String>,
}

#[cfg(target_os = "windows")]
mod os_usb {
    use std::path::PathBuf;

    const DRIVE_REMOVABLE: u32 = 2;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    }

    pub fn list_removable_drives() -> Vec<String> {
        let mut out = Vec::new();
        for letter in b'D'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
            let dt = unsafe { GetDriveTypeW(wide.as_ptr()) };
            if dt == DRIVE_REMOVABLE && PathBuf::from(&root).exists() {
                out.push(root);
            }
        }
        out
    }
}

#[cfg(not(target_os = "windows"))]
mod os_usb {
    use std::path::PathBuf;

    pub fn list_removable_drives() -> Vec<String> {
        let mut out = Vec::new();
        for base in ["/Volumes", "/media", "/run/media"] {
            if let Ok(entries) = std::fs::read_dir(base) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        out.push(p.to_string_lossy().to_string());
                    }
                }
            }
        }
        out
    }
}

pub fn detect_usb_key() -> UsbKeyStatus {
    let drives = os_usb::list_removable_drives();
    for drv in &drives {
        let candidate = PathBuf::from(drv).join(USB_KEY_FILENAME);
        if candidate.is_file() {
            if let Ok(meta) = fs::metadata(&candidate) {
                if meta.len() >= 32 {
                    return UsbKeyStatus {
                        found: true,
                        drive: drv.clone(),
                        path: candidate.to_string_lossy().to_string(),
                        drives,
                    };
                }
            }
        }
    }
    UsbKeyStatus {
        found: false,
        drive: String::new(),
        path: String::new(),
        drives,
    }
}

pub fn read_usb_key_bytes() -> ZerionResult<Zeroizing<Vec<u8>>> {
    let status = detect_usb_key();
    if !status.found {
        return Err(ZerionError::System(
            "USB drive with zerion.key not found.".to_string(),
        ));
    }
    let bytes = fs::read(&status.path)?;
    if bytes.len() < 32 {
        return Err(ZerionError::Crypto("invalid usb keyfile".to_string()));
    }
    Ok(Zeroizing::new(bytes))
}

pub fn create_usb_keyfile(drive: &str) -> ZerionResult<UsbKeyStatus> {
    let drives = os_usb::list_removable_drives();
    let clean = drive.trim().to_string();
    let chosen = if clean.is_empty() {
        drives
            .first()
            .cloned()
            .ok_or_else(|| ZerionError::System("No removable USB drive detected.".to_string()))?
    } else if drives.iter().any(|d| d.eq_ignore_ascii_case(&clean)) {
        clean
    } else {
        return Err(ZerionError::System("Invalid USB drive.".to_string()));
    };

    let target = PathBuf::from(&chosen).join(USB_KEY_FILENAME);
    let key_bytes = generate_keyfile_bytes();
    let mut f = File::create(&target)?;
    f.write_all(&key_bytes)?;
    let _ = f.sync_all();
    Ok(detect_usb_key())
}
