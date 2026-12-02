use std::path::Path;

#[cfg(target_os = "windows")]
mod win_dacl {
    use core::ffi::c_void;
    use std::collections::{HashMap, HashSet};
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};

    static HARDENED_DIRS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    static HARDENED_PIDS: OnceLock<Mutex<HashSet<u32>>> = OnceLock::new();

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const SE_KERNEL_OBJECT: u32 = 6;
    const DACL_SECURITY_INFORMATION: u32 = 0x00000004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x80000000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER: u32 = 1;
    const TH32CS_SNAPPROCESS: u32 = 0x00000002;
    const INVALID_HANDLE_VALUE: isize = -1;
    const WRITE_DAC: u32 = 0x00040000;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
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
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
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
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: isize,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            pdacl: *mut c_void,
            psacl: *mut c_void,
        ) -> u32;
        fn SetNamedSecurityInfoW(
            p_object_name: *mut u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            pdacl: *mut c_void,
            psacl: *mut c_void,
        ) -> u32;
    }

    fn current_user_sid_string() -> Option<String> {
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

    fn apply_kernel_handle_sddl(handle: isize, sddl_str: &str) -> bool {
        let sddl: Vec<u16> = sddl_str.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: *mut c_void = core::ptr::null_mut();
        let mut sd_size: u32 = 0;

        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut sd_size,
            )
        };
        if ok == 0 || sd.is_null() {
            return false;
        }

        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut dacl: *mut c_void = core::ptr::null_mut();

        let got = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        let applied = if got != 0 && dacl_present != 0 && !dacl.is_null() {
            let status = unsafe {
                SetSecurityInfo(
                    handle,
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    dacl,
                    core::ptr::null_mut(),
                )
            };
            status == 0
        } else {
            false
        };

        unsafe {
            let _ = LocalFree(sd);
        }
        applied
    }

    fn apply_dir_sddl(path: &Path, sddl_str: &str) -> bool {
        if !path.exists() {
            return false;
        }
        let sddl: Vec<u16> = sddl_str.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: *mut c_void = core::ptr::null_mut();
        let mut sd_size: u32 = 0;
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut sd_size,
            )
        };
        if ok == 0 || sd.is_null() {
            return false;
        }

        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut dacl: *mut c_void = core::ptr::null_mut();
        let got = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };

        let applied = if got != 0 && dacl_present != 0 && !dacl.is_null() {
            let mut path_w: Vec<u16> = path
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let status = unsafe {
                SetNamedSecurityInfoW(
                    path_w.as_mut_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    dacl,
                    core::ptr::null_mut(),
                )
            };
            status == 0
        } else {
            false
        };

        unsafe {
            let _ = LocalFree(sd);
        }
        applied
    }

    pub fn harden_current_process_dacl() -> bool {
        apply_kernel_handle_sddl(
            unsafe { GetCurrentProcess() },
            "D:P(A;;GA;;;SY)(A;;0x101401;;;OW)",
        )
    }

    pub fn harden_descendant_processes_dacl() -> usize {
        let my_pid = unsafe { GetCurrentProcessId() };
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return 0;
        }

        let mut children_by_parent: HashMap<u32, Vec<(u32, bool)>> = HashMap::new();
        let mut pe: ProcessEntry32W = unsafe { core::mem::zeroed() };
        pe.dw_size = core::mem::size_of::<ProcessEntry32W>() as u32;

        let mut ok = unsafe { Process32FirstW(snap, &mut pe) };
        while ok != 0 {
            if pe.th32_process_id != 0 && pe.th32_process_id != my_pid {
                let nul = pe
                    .sz_exe_file
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.sz_exe_file.len());
                let exe = String::from_utf16_lossy(&pe.sz_exe_file[..nul]).to_ascii_lowercase();
                let is_wv2 = exe.contains("msedgewebview2") || exe.contains("webview2");
                children_by_parent
                    .entry(pe.th32_parent_process_id)
                    .or_default()
                    .push((pe.th32_process_id, is_wv2));
            }
            ok = unsafe { Process32NextW(snap, &mut pe) };
        }
        unsafe {
            let _ = CloseHandle(snap);
        }

        let mut queue = vec![my_pid];
        let mut visited: HashSet<u32> = HashSet::new();
        visited.insert(my_pid);
        let mut descendants: Vec<(u32, bool)> = Vec::new();

        while let Some(pid) = queue.pop() {
            if let Some(kids) = children_by_parent.get(&pid) {
                for &(k, is_wv2) in kids {
                    if visited.insert(k) {
                        descendants.push((k, is_wv2));
                        queue.push(k);
                    }
                }
            }
        }

        let pid_cache = HARDENED_PIDS.get_or_init(|| Mutex::new(HashSet::new()));
        let mut hardened = 0usize;
        for (pid, is_wv2) in descendants {
            if is_wv2 {
                hardened += 1;
                continue;
            }
            let already = pid_cache.lock().map(|g| g.contains(&pid)).unwrap_or(false);
            if already {
                hardened += 1;
                continue;
            }
            let h = unsafe { OpenProcess(WRITE_DAC, 0, pid) };
            if h != 0 {
                let applied = apply_kernel_handle_sddl(h, "D:P(A;;GA;;;SY)(A;;0x101741;;;OW)");
                unsafe {
                    let _ = CloseHandle(h);
                }
                if applied {
                    hardened += 1;
                    if let Ok(mut g) = pid_cache.lock() {
                        if g.len() > 256 {
                            g.clear();
                        }
                        g.insert(pid);
                    }
                }
            }
        }
        hardened
    }

    pub fn harden_dir_dacl(path: &Path, allow_appcontainer: bool) -> bool {
        let dir_cache = HARDENED_DIRS.get_or_init(|| Mutex::new(HashSet::new()));
        if dir_cache.lock().map(|g| g.contains(path)).unwrap_or(false) {
            return true;
        }
        let Some(user_sid) = current_user_sid_string() else {
            return false;
        };
        let sddl = if allow_appcontainer {
            format!(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{})(A;OICI;FA;;;AC)(A;OICI;FA;;;S-1-15-2-2)",
                user_sid
            )
        } else {
            format!(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{})",
                user_sid
            )
        };
        let applied = apply_dir_sddl(path, &sddl);
        if applied {
            if let Ok(mut g) = dir_cache.lock() {
                if g.len() > 128 {
                    g.clear();
                }
                g.insert(path.to_path_buf());
            }
        }
        applied
    }
}

#[cfg(not(target_os = "windows"))]
mod win_dacl {
    use std::path::Path;

    pub fn harden_current_process_dacl() -> bool {
        true
    }

    pub fn harden_descendant_processes_dacl() -> usize {
        0
    }

    pub fn harden_dir_dacl(path: &Path, _allow_appcontainer: bool) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
            true
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            true
        }
    }
}

pub fn apply_process_dacl_hardening() -> bool {
    win_dacl::harden_current_process_dacl()
}

pub fn harden_child_webview_processes_dacl() -> usize {
    win_dacl::harden_descendant_processes_dacl()
}

pub fn harden_directory_dacl(path: &Path) -> bool {
    win_dacl::harden_dir_dacl(path, false)
}

pub fn harden_webview_session_dir_dacl(path: &Path) -> bool {
    win_dacl::harden_dir_dacl(path, true)
}
