use crate::crypto::integrity::compute_self_integrity;
use crate::sec::os_hardening::{
    compute_in_memory_text_sha256, query_os_security_features, OsSecurityFeatures,
};
use crate::sec::tpm_seal::tpm_is_available;
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
pub struct RatScanReport {
    pub elevated_admin: bool,
    pub binary_tampered: bool,
    pub text_tampered: bool,
    pub tpm_active: bool,
    pub suspicious_artifacts: Vec<String>,
    pub injected_dlls: Vec<String>,
    pub os_security: OsSecurityFeatures,
}

#[cfg(target_os = "windows")]
mod win_priv {
    use core::ffi::c_void;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    const TH32CS_SNAPPROCESS: u32 = 0x00000002;
    const TH32CS_SNAPMODULE: u32 = 0x00000008;
    const TH32CS_SNAPMODULE32: u32 = 0x00000010;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const INVALID_HANDLE_VALUE: isize = -1;
    const HKEY_CURRENT_USER: isize = -2147483647;
    const KEY_READ: u32 = 0x20019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;

    const DUMPER_TOOLS: &[&str] = &[
        "procdump",
        "mimikatz",
        "x64dbg",
        "x32dbg",
        "ollydbg",
        "cheatengine",
        "processhacker",
        "systeminformer",
        "redline",
        "lumma",
        "raccoon",
        "vidar",
        "asyncrat",
        "quasarrat",
        "dcrat",
        "remcos",
        "njrat",
        "keylogger",
    ];

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[repr(C)]
    struct ModuleEntry32W {
        dw_size: u32,
        th32_module_id: u32,
        th32_process_id: u32,
        glblcnt_usage: u32,
        proccnt_usage: u32,
        mod_base_addr: *mut u8,
        mod_base_size: u32,
        h_module: isize,
        sz_module: [u16; 256],
        sz_exe_path: [u16; 260],
    }

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn GetCurrentProcessId() -> u32;
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> isize;
        fn QueryFullProcessImageNameW(
            h_process: isize,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Module32FirstW(h_snapshot: isize, lpme: *mut ModuleEntry32W) -> i32;
        fn Module32NextW(h_snapshot: isize, lpme: *mut ModuleEntry32W) -> i32;
        fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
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
        fn RegOpenKeyExW(
            hkey: isize,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut isize,
        ) -> i32;
        fn RegEnumValueW(
            hkey: isize,
            dw_index: u32,
            lp_value_name: *mut u16,
            lpcch_value_name: *mut u32,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    fn utf16_z_to_string(slice: &[u16]) -> String {
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        String::from_utf16_lossy(&slice[..end])
    }

    pub fn is_elevated() -> bool {
        unsafe {
            let mut token: isize = 0;
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token == 0 {
                return false;
            }
            let mut elev = TokenElevation {
                token_is_elevated: 0,
            };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TOKEN_ELEVATION,
                &mut elev as *mut TokenElevation as *mut c_void,
                core::mem::size_of::<TokenElevation>() as u32,
                &mut ret_len,
            );
            let _ = CloseHandle(token);
            ok != 0 && elev.token_is_elevated != 0
        }
    }

    pub fn detect_live_dumper_or_stealer_process() -> Option<String> {
        let my_pid = unsafe { GetCurrentProcessId() };
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return None;
        }
        let mut pe: ProcessEntry32W = unsafe { core::mem::zeroed() };
        pe.dw_size = core::mem::size_of::<ProcessEntry32W>() as u32;
        let mut hit = None;
        let mut ok = unsafe { Process32FirstW(snap, &mut pe) };
        while ok != 0 {
            if pe.th32_process_id != my_pid {
                let exe = utf16_z_to_string(&pe.sz_exe_file);
                let low = exe.to_ascii_lowercase();
                if DUMPER_TOOLS.iter().any(|k| low.contains(k)) {
                    hit = Some(exe);
                    break;
                }
            }
            ok = unsafe { Process32NextW(snap, &mut pe) };
        }
        unsafe {
            let _ = CloseHandle(snap);
        }
        hit
    }

    pub fn scan_suspicious_running_processes() -> Vec<String> {
        let mut hits = Vec::new();
        let my_pid = unsafe { GetCurrentProcessId() };
        let self_path = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return hits;
        }

        let mut pe: ProcessEntry32W = unsafe { core::mem::zeroed() };
        pe.dw_size = core::mem::size_of::<ProcessEntry32W>() as u32;
        let mut ok = unsafe { Process32FirstW(snap, &mut pe) };
        while ok != 0 {
            let pid = pe.th32_process_id;
            if pid != 0 && pid != my_pid {
                let exe = utf16_z_to_string(&pe.sz_exe_file);
                let low_exe = exe.to_ascii_lowercase();
                if DUMPER_TOOLS.iter().any(|k| low_exe.contains(k)) {
                    hits.push(format!("Process alert: {} (PID {})", exe, pid));
                } else {
                    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                    if h != 0 {
                        let mut buf = [0u16; 512];
                        let mut sz = buf.len() as u32;
                        let qok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut sz) };
                        unsafe {
                            let _ = CloseHandle(h);
                        }
                        if qok != 0 && sz > 0 {
                            let path = String::from_utf16_lossy(&buf[..sz as usize]);
                            let low_path = path.to_ascii_lowercase();
                            if low_path != self_path
                                && (low_path.contains("\\users\\public\\")
                                    || low_path.contains("ntprofileindex")
                                    || low_path.contains("imanagementengine"))
                            {
                                hits.push(format!("Suspicious process path: {}", path));
                            }
                        }
                    }
                }
            }
            ok = unsafe { Process32NextW(snap, &mut pe) };
        }
        unsafe {
            let _ = CloseHandle(snap);
        }
        hits
    }

    pub fn scan_suspicious_loaded_dlls() -> Vec<String> {
        let mut hits = Vec::new();
        let pid = unsafe { GetCurrentProcessId() };
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return hits;
        }

        let self_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_string_lossy().to_ascii_lowercase()))
            .unwrap_or_default();

        let mut me: ModuleEntry32W = unsafe { core::mem::zeroed() };
        me.dw_size = core::mem::size_of::<ModuleEntry32W>() as u32;

        let mut ok = unsafe { Module32FirstW(snap, &mut me) };
        while ok != 0 {
            let path = utf16_z_to_string(&me.sz_exe_path);
            let name = utf16_z_to_string(&me.sz_module);
            let lower_path = path.to_ascii_lowercase();
            let lower_name = name.to_ascii_lowercase();

            let is_self_dir = !self_dir.is_empty() && lower_path.starts_with(&self_dir);
            let bad_path = !is_self_dir
                && (lower_path.contains("\\temp\\")
                    || lower_path.contains("\\tmp\\")
                    || lower_path.contains("\\downloads\\")
                    || lower_path.contains("\\users\\public\\")
                    || lower_path.contains("ntprofileindex")
                    || lower_path.contains("imanagementengine"));
            let bad_name = lower_name.contains("frida")
                || lower_name.contains("minhook")
                || lower_name.contains("detours")
                || lower_name.contains("keylog")
                || lower_name.contains("stealer")
                || lower_name.contains("inject");

            if bad_path || bad_name {
                hits.push(format!("Suspicious DLL ({}): {}", name, path));
            }
            ok = unsafe { Module32NextW(snap, &mut me) };
        }

        unsafe {
            let _ = CloseHandle(snap);
        }
        hits
    }

    fn scan_hkcu_key(subkey_str: &str) -> Vec<String> {
        let mut hits = Vec::new();
        let subkey: Vec<u16> = subkey_str.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey: isize = 0;
        let st = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if st != 0 || hkey == 0 {
            return hits;
        }

        let mut idx: u32 = 0;
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len: u32 = name_buf.len() as u32;
            let mut data_buf = [0u16; 512];
            let mut data_bytes: u32 = (data_buf.len() * 2) as u32;
            let mut ty: u32 = 0;
            let res = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    core::ptr::null_mut(),
                    &mut ty,
                    data_buf.as_mut_ptr() as *mut u8,
                    &mut data_bytes,
                )
            };
            if res != 0 {
                break;
            }
            if ty == REG_SZ || ty == REG_EXPAND_SZ {
                let vname = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let u16_cnt = (data_bytes as usize / 2).min(data_buf.len());
                let vdata = utf16_z_to_string(&data_buf[..u16_cnt]);
                let lower = vdata.to_ascii_lowercase();
                let suspicious = lower.contains("ntprofileindex")
                    || lower.contains("imanagementengine")
                    || lower.contains("mshta")
                    || lower.contains("wscript")
                    || lower.contains("cscript")
                    || lower.contains("\\users\\public\\")
                    || (lower.contains("powershell") && (lower.contains("-enc") || lower.contains("hidden")))
                    || (lower.contains("python") && lower.contains("\\appdata\\"))
                    || (lower.contains("javaw") && lower.contains("\\appdata\\"));
                if suspicious {
                    hits.push(format!("Autostart ({}): {}", vname, vdata));
                }
            }
            idx += 1;
            if idx > 256 {
                break;
            }
        }

        unsafe {
            let _ = RegCloseKey(hkey);
        }
        hits
    }

    pub fn scan_hkcu_run_persistence() -> Vec<String> {
        let mut hits = scan_hkcu_key("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
        hits.extend(scan_hkcu_key("Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"));
        hits
    }
}

#[cfg(not(target_os = "windows"))]
mod win_priv {
    pub fn is_elevated() -> bool {
        false
    }

    pub fn detect_live_dumper_or_stealer_process() -> Option<String> {
        None
    }

    pub fn scan_suspicious_running_processes() -> Vec<String> {
        Vec::new()
    }

    pub fn scan_suspicious_loaded_dlls() -> Vec<String> {
        Vec::new()
    }

    pub fn scan_hkcu_run_persistence() -> Vec<String> {
        Vec::new()
    }
}

pub fn is_process_elevated() -> bool {
    win_priv::is_elevated()
}

pub fn detect_live_dumper_process() -> Option<String> {
    win_priv::detect_live_dumper_or_stealer_process()
}

pub fn scan_loaded_dll_injections() -> Vec<String> {
    win_priv::scan_suspicious_loaded_dlls()
}

pub fn scan_rat_artifacts() -> Vec<String> {
    let mut hits = Vec::new();
    if let Some(local) = dirs::data_local_dir() {
        let win_dir = local.join("Microsoft").join("Windows");
        for (folder, label) in [
            ("NtProfileIndex", "RAT folder (NtProfileIndex)"),
            ("IManagementEngine", "RAT folder (IManagementEngine)"),
        ] {
            let target = win_dir.join(folder);
            if target.exists() {
                hits.push(format!("{}: {}", label, target.to_string_lossy()));
            }
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let startup_dir = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        if let Ok(entries) = std::fs::read_dir(&startup_dir) {
            let script_exts = [".vbs", ".vbe", ".ps1", ".bat", ".cmd", ".hta", ".js", ".jse", ".wsh"];
            for entry in entries.flatten() {
                let p = entry.path();
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    let low = name.to_ascii_lowercase();
                    if script_exts.iter().any(|ext| low.ends_with(ext)) {
                        hits.push(format!("Startup script: {}", name));
                    }
                }
            }
        }
    }
    hits.extend(win_priv::scan_hkcu_run_persistence());
    hits.extend(win_priv::scan_suspicious_running_processes());
    hits
}

pub fn verify_live_binary_unchanged(startup_sha256: &str) -> bool {
    if startup_sha256.is_empty()
        || startup_sha256 == "unavailable"
        || startup_sha256 == "unreadable"
    {
        return true;
    }
    let now = compute_self_integrity();
    now.sha256 == startup_sha256
}

pub fn verify_live_text_section_unchanged(startup_text_sha256: Option<&str>) -> bool {
    let Some(expected) = startup_text_sha256 else {
        return true;
    };
    match compute_in_memory_text_sha256() {
        Some(now) => now == expected,
        None => true,
    }
}

pub fn run_rat_scan(startup_sha256: &str, startup_text_sha256: Option<&str>) -> RatScanReport {
    let mut artifacts = scan_rat_artifacts();
    let dlls = scan_loaded_dll_injections();
    for d in &dlls {
        artifacts.push(d.clone());
    }
    let os_sec = query_os_security_features();
    if os_sec.kernel_debugger_detected {
        artifacts.push("Windows kernel debugger active".to_string());
    }
    if os_sec.test_signing_detected {
        artifacts.push("Windows Test Signing enabled".to_string());
    }
    RatScanReport {
        elevated_admin: is_process_elevated(),
        binary_tampered: !verify_live_binary_unchanged(startup_sha256),
        text_tampered: !verify_live_text_section_unchanged(startup_text_sha256),
        tpm_active: tpm_is_available(),
        suspicious_artifacts: artifacts,
        injected_dlls: dlls,
        os_security: os_sec,
    }
}
