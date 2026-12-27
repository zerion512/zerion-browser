use sha2::{Digest, Sha512};

#[cfg(target_os = "windows")]
mod hw_os {
    use core::ffi::c_void;

    const HKEY_LOCAL_MACHINE: isize = -2147483646;
    const RRF_RT_REG_SZ: u32 = 0x00000002;
    const RRF_SUBKEY_WOW6464KEY: u32 = 0x00010000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER: u32 = 1;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(h_object: isize) -> i32;
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            hkey: isize,
            lp_sub_key: *const u16,
            lp_value: *const u16,
            dw_flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut u8,
            pcb_data: *mut u32,
        ) -> i32;
        fn OpenProcessToken(
            process_handle: isize,
            desired_access: u32,
            token_handle: *mut isize,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: isize,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_reg_string(subkey: &str, value_name: &str) -> Option<String> {
        let sk = to_wide(subkey);
        let vn = to_wide(value_name);
        let mut buf = [0u16; 256];
        let mut cb = (buf.len() * 2) as u32;
        let mut ty = 0u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                sk.as_ptr(),
                vn.as_ptr(),
                RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                &mut ty,
                buf.as_mut_ptr() as *mut u8,
                &mut cb,
            )
        };
        if status != 0 || cb < 2 {
            return None;
        }
        let u16_len = (cb as usize / 2).min(buf.len());
        let trimmed = &buf[..u16_len];
        let end = trimmed.iter().position(|&c| c == 0).unwrap_or(trimmed.len());
        String::from_utf16(&trimmed[..end])
            .ok()
            .filter(|s| !s.trim().is_empty())
    }

    pub fn read_machine_id() -> Option<String> {
        let guid = read_reg_string("SOFTWARE\\Microsoft\\Cryptography", "MachineGuid")?;
        let product = read_reg_string("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductId")
            .unwrap_or_default();
        Some(format!("{}|{}", guid.trim(), product.trim()))
    }

    pub fn read_bios_identity() -> String {
        let board = read_reg_string("HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardProduct")
            .unwrap_or_default();
        let vendor = read_reg_string("HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVendor")
            .unwrap_or_default();
        let model = read_reg_string("HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemProductName")
            .unwrap_or_default();
        format!("{}|{}|{}", board.trim(), vendor.trim(), model.trim())
    }

    pub fn read_user_sid() -> Option<String> {
        unsafe {
            let mut token: isize = 0;
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token == 0 {
                return None;
            }
            let mut needed: u32 = 0;
            let _ = GetTokenInformation(token, TOKEN_USER, core::ptr::null_mut(), 0, &mut needed);
            if needed == 0 || needed > 4096 {
                let _ = CloseHandle(token);
                return None;
            }
            let mut buf = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                TOKEN_USER,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            );
            let _ = CloseHandle(token);
            if ok == 0 {
                return None;
            }
            let user_info = &*(buf.as_ptr() as *const SidAndAttributes);
            let mut sid_ptr: *mut u16 = core::ptr::null_mut();
            if ConvertSidToStringSidW(user_info.sid, &mut sid_ptr) == 0 || sid_ptr.is_null() {
                return None;
            }
            let mut len = 0usize;
            while *sid_ptr.add(len) != 0 && len < 256 {
                len += 1;
            }
            let slice = core::slice::from_raw_parts(sid_ptr, len);
            let res = String::from_utf16(slice).ok();
            let _ = LocalFree(sid_ptr as *mut c_void);
            res
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod hw_os {
    pub fn read_machine_id() -> Option<String> {
        for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(raw) = std::fs::read_to_string(path) {
                let clean = raw.trim().to_string();
                if !clean.is_empty() {
                    return Some(clean);
                }
            }
        }
        None
    }

    pub fn read_bios_identity() -> String {
        String::new()
    }

    pub fn read_user_sid() -> Option<String> {
        std::env::var("USER").ok()
    }
}

pub fn hardware_binding_available() -> bool {
    hw_os::read_machine_id().is_some()
}

pub fn hardware_fingerprint() -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(b"ZERION_V7_HARDWARE_IDENTITY_512:");
    if let Some(mid) = hw_os::read_machine_id() {
        hasher.update(mid.as_bytes());
    }
    hasher.update(b"|");
    if let Ok(user) = std::env::var("USERNAME").or_else(|_| std::env::var("USER")) {
        hasher.update(user.as_bytes());
    }
    hasher.update(b"|");
    if let Ok(comp) = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")) {
        hasher.update(comp.as_bytes());
    }
    hasher.update(b"|");
    if let Ok(proc_id) = std::env::var("PROCESSOR_IDENTIFIER") {
        hasher.update(proc_id.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest[..64]);
    out
}

pub fn hardware_fingerprint_v7() -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(b"ZERION_V17_IMMUTABLE_HW_SID_512:");
    if let Some(mid) = hw_os::read_machine_id() {
        hasher.update(mid.as_bytes());
    }
    hasher.update(b"|BIOS:");
    let bios = hw_os::read_bios_identity();
    hasher.update(bios.as_bytes());
    hasher.update(b"|SID:");
    if let Some(sid) = hw_os::read_user_sid() {
        hasher.update(sid.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest[..64]);
    out
}
