// SPDX-License-Identifier: MIT
use crate::crypto::kdf::generate_keyfile_bytes;
use crate::error::{ZerionError, ZerionResult};
use serde::Serialize;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use zeroize::Zeroizing;

pub const USB_KEY_FILENAME: &str = "zerion.key";

#[derive(Debug, Clone, Serialize)]
pub struct UsbDriveInfo {
    pub root: String,
    pub label: String,
    pub has_key: bool,
    pub is_removable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsbKeyStatus {
    pub found: bool,
    pub drive: String,
    pub path: String,
    pub drives: Vec<String>,
    pub drive_infos: Vec<UsbDriveInfo>,
}

fn normalize_drive_root(raw: &str) -> String {
    let trimmed = raw.trim().replace('/', "\\");
    if trimmed.len() == 1 && trimmed.as_bytes()[0].is_ascii_alphabetic() {
        return format!("{}:\\", trimmed.to_ascii_uppercase());
    }
    if trimmed.len() == 2 && trimmed.ends_with(':') && trimmed.as_bytes()[0].is_ascii_alphabetic() {
        return format!("{}\\", trimmed.to_ascii_uppercase());
    }
    if trimmed.len() == 3 && trimmed.as_bytes()[0].is_ascii_alphabetic() && &trimmed[1..] == ":\\" {
        return format!("{}:\\", (trimmed.as_bytes()[0] as char).to_ascii_uppercase());
    }
    trimmed
}

#[cfg(target_os = "windows")]
mod os_usb {
    use core::ffi::c_void;
    use std::path::PathBuf;

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: isize = -1;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const BUS_TYPE_USB: u32 = 7;

    #[repr(C)]
    struct StoragePropertyQuery {
        property_id: u32,
        query_type: u32,
        additional_parameters: [u8; 1],
    }

    #[repr(C)]
    struct StorageDeviceDescriptor {
        version: u32,
        size: u32,
        device_type: u8,
        device_type_modifier: u8,
        removable_media: u8,
        command_queueing: u8,
        vendor_id_offset: u32,
        product_id_offset: u32,
        product_revision_offset: u32,
        serial_number_offset: u32,
        bus_type: u32,
        raw_properties_length: u32,
        raw_device_properties: [u8; 1],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
        fn GetVolumeInformationW(
            lp_root_path_name: *const u16,
            lp_volume_name_buffer: *mut u16,
            n_volume_name_size: u32,
            lp_volume_serial_number: *mut u32,
            lp_maximum_component_length: *mut u32,
            lp_file_system_flags: *mut u32,
            lp_file_system_name_buffer: *mut u16,
            n_file_system_name_size: u32,
        ) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: isize,
        ) -> isize;
        fn DeviceIoControl(
            h_device: isize,
            dw_io_control_code: u32,
            lp_in_buffer: *const c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    fn is_usb_bus_drive(letter: char) -> bool {
        let dev_path = format!(r"\\.\{letter}:");
        let wide: Vec<u16> = dev_path.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            return false;
        }
        let query = StoragePropertyQuery {
            property_id: 0,
            query_type: 0,
            additional_parameters: [0],
        };
        let mut buf = [0u8; 512];
        let mut returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query as *const _ as *const c_void,
                core::mem::size_of::<StoragePropertyQuery>() as u32,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut returned,
                core::ptr::null_mut(),
            )
        };
        unsafe {
            let _ = CloseHandle(handle);
        }
        if ok == 0 || (returned as usize) < core::mem::size_of::<StorageDeviceDescriptor>() {
            return false;
        }
        let desc = unsafe { &*(buf.as_ptr() as *const StorageDeviceDescriptor) };
        desc.bus_type == BUS_TYPE_USB
    }

    fn read_volume_label(root: &str) -> String {
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        let mut label_buf = [0u16; 128];
        let mut fs_buf = [0u16; 32];
        let ok = unsafe {
            GetVolumeInformationW(
                wide.as_ptr(),
                label_buf.as_mut_ptr(),
                label_buf.len() as u32,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            )
        };
        if ok == 0 {
            return String::new();
        }
        let end = label_buf.iter().position(|&c| c == 0).unwrap_or(label_buf.len());
        String::from_utf16_lossy(&label_buf[..end]).trim().to_string()
    }

    pub fn list_usb_drives() -> Vec<(String, String, bool)> {
        let sys_drive = std::env::var("SystemDrive")
            .unwrap_or_else(|_| "C:".to_string())
            .chars()
            .next()
            .map(|c| c.to_ascii_uppercase())
            .unwrap_or('C');
        let mask = unsafe { GetLogicalDrives() };
        let mut out = Vec::new();
        for idx in 0..26u8 {
            if (mask & (1u32 << idx)) == 0 {
                continue;
            }
            let letter = (b'A' + idx) as char;
            if letter == 'A' || letter == 'B' || letter == sys_drive {
                continue;
            }
            let root = format!("{letter}:\\");
            let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
            let dt = unsafe { GetDriveTypeW(wide.as_ptr()) };
            let is_candidate = dt == DRIVE_REMOVABLE || (dt == DRIVE_FIXED && is_usb_bus_drive(letter));
            if !is_candidate || !PathBuf::from(&root).exists() {
                continue;
            }
            let label = read_volume_label(&root);
            out.push((root, label, dt == DRIVE_REMOVABLE));
        }
        out
    }
}

#[cfg(not(target_os = "windows"))]
mod os_usb {
    pub fn list_usb_drives() -> Vec<(String, String, bool)> {
        let mut out = Vec::new();
        for base in ["/Volumes", "/media", "/run/media"] {
            if let Ok(entries) = std::fs::read_dir(base) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        let label = entry.file_name().to_string_lossy().to_string();
                        out.push((p.to_string_lossy().to_string(), label, true));
                    }
                }
            }
        }
        out
    }
}

pub fn detect_usb_key() -> UsbKeyStatus {
    let raw_drives = os_usb::list_usb_drives();
    let mut drives = Vec::with_capacity(raw_drives.len());
    let mut drive_infos = Vec::with_capacity(raw_drives.len());
    let mut found = false;
    let mut found_drive = String::new();
    let mut found_path = String::new();

    for (root, label, is_removable) in raw_drives {
        let candidate = PathBuf::from(&root).join(USB_KEY_FILENAME);
        let has_key = candidate.is_file()
            && fs::metadata(&candidate)
                .map(|m| m.len() >= 32)
                .unwrap_or(false);
        if has_key && !found {
            found = true;
            found_drive = root.clone();
            found_path = candidate.to_string_lossy().to_string();
        }
        drives.push(root.clone());
        drive_infos.push(UsbDriveInfo {
            root,
            label,
            has_key,
            is_removable,
        });
    }

    UsbKeyStatus {
        found,
        drive: found_drive,
        path: found_path,
        drives,
        drive_infos,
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

pub fn read_usb_key_from_drive(drive: &str) -> ZerionResult<(String, Zeroizing<Vec<u8>>)> {
    let clean = normalize_drive_root(drive);
    if clean.is_empty() {
        let st = detect_usb_key();
        if !st.found {
            return Err(ZerionError::System("USB drive with zerion.key not found.".to_string()));
        }
        let bytes = fs::read(&st.path)?;
        return Ok((st.drive, Zeroizing::new(bytes)));
    }
    let status = detect_usb_key();
    if !status.drives.iter().any(|d| d.eq_ignore_ascii_case(&clean)) {
        return Err(ZerionError::System("Selected USB drive not found.".to_string()));
    }
    let key_path = PathBuf::from(&clean).join(USB_KEY_FILENAME);
    if !key_path.is_file() {
        return Err(ZerionError::System("zerion.key not found on selected USB drive.".to_string()));
    }
    let bytes = fs::read(&key_path)?;
    if bytes.len() < 32 {
        return Err(ZerionError::Crypto("invalid usb keyfile".to_string()));
    }
    Ok((clean, Zeroizing::new(bytes)))
}

pub fn create_usb_keyfile(drive: &str, overwrite: bool) -> ZerionResult<UsbKeyStatus> {
    let status = detect_usb_key();
    let clean = normalize_drive_root(drive);
    let chosen = if clean.is_empty() {
        status
            .drives
            .first()
            .cloned()
            .ok_or_else(|| ZerionError::System("No USB drive detected.".to_string()))?
    } else if status.drives.iter().any(|d| d.eq_ignore_ascii_case(&clean)) {
        clean
    } else {
        return Err(ZerionError::System("Selected USB drive not found.".to_string()));
    };

    let target = PathBuf::from(&chosen).join(USB_KEY_FILENAME);
    if target.is_file() && !overwrite {
        return Err(ZerionError::System(
            "zerion.key already exists on this USB drive.".to_string(),
        ));
    }

    let tmp_target = PathBuf::from(&chosen).join("zerion.key.tmp");
    let key_bytes = generate_keyfile_bytes();
    {
        let mut f = File::create(&tmp_target)?;
        f.write_all(&key_bytes)?;
        let _ = f.sync_all();
    }
    if fs::rename(&tmp_target, &target).is_err() {
        fs::write(&target, &key_bytes)?;
        let _ = fs::remove_file(&tmp_target);
    }
    Ok(detect_usb_key())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_drive_roots() {
        assert_eq!(normalize_drive_root("e"), "E:\\");
        assert_eq!(normalize_drive_root("e:"), "E:\\");
        assert_eq!(normalize_drive_root("E:/"), "E:\\");
        assert_eq!(normalize_drive_root(" f:\\ "), "F:\\");
    }

    #[test]
    fn usb_status_serializes_drive_infos() {
        let st = detect_usb_key();
        let val = serde_json::to_value(&st).unwrap();
        assert!(val.get("found").is_some());
        assert!(val.get("drives").is_some());
        assert!(val.get("drive_infos").is_some());
    }
}
