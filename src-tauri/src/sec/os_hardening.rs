use serde::Serialize;

#[derive(Debug, Clone, Serialize, Default)]
pub struct OsSecurityFeatures {
    pub secure_boot_enabled: bool,
    pub hvci_enabled: bool,
    pub lsa_ppl_enabled: bool,
    pub credential_guard_enabled: bool,
    pub code_integrity_enabled: bool,
    pub test_signing_detected: bool,
    pub kernel_debugger_detected: bool,
    pub uac_enabled: bool,
    pub uac_strict: bool,
}

#[cfg(target_os = "windows")]
mod win_os {
    use super::OsSecurityFeatures;
    use core::ffi::c_void;
    use sha2::{Digest, Sha256};

    const HKEY_LOCAL_MACHINE: isize = -2147483646;
    const RRF_RT_REG_DWORD: u32 = 0x00000010;
    const RRF_SUBKEY_WOW6464KEY: u32 = 0x00010000;

    const SYSTEM_KERNEL_DEBUGGER_INFORMATION: u32 = 35;
    const SYSTEM_CODEINTEGRITY_INFORMATION: u32 = 103;
    const PROCESS_DEBUG_PORT: u32 = 7;
    const PROCESS_DEBUG_FLAGS: u32 = 31;
    const THREAD_HIDE_FROM_DEBUGGER: u32 = 0x11;

    const CODEINTEGRITY_OPTION_ENABLED: u32 = 0x0001;
    const CODEINTEGRITY_OPTION_TESTSIGN: u32 = 0x0002;
    const CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED: u32 = 0x0400;

    #[repr(C)]
    struct SystemCodeIntegrityInfo {
        length: u32,
        code_integrity_options: u32,
    }

    #[repr(C)]
    struct SystemKernelDebuggerInfo {
        kernel_debugger_enabled: u8,
        kernel_debugger_not_present: u8,
    }

    const MEM_COMMIT: u32 = 0x1000;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    const PAGE_GUARD: u32 = 0x100;
    const PAGE_NOACCESS: u32 = 0x01;

    #[repr(C)]
    struct MemoryBasicInfo {
        base_address: *mut c_void,
        allocation_base: *mut c_void,
        allocation_protect: u32,
        #[cfg(target_pointer_width = "64")]
        partition_id: u16,
        region_size: usize,
        state: u32,
        protect: u32,
        mem_type: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn GetCurrentThread() -> isize;
        fn GetModuleHandleW(lp_module_name: *const u16) -> *const u8;
        fn VirtualQuery(
            lp_address: *const c_void,
            lp_buffer: *mut MemoryBasicInfo,
            dw_length: usize,
        ) -> usize;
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
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySystemInformation(
            system_information_class: u32,
            system_information: *mut c_void,
            system_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn NtQueryInformationProcess(
            process_handle: isize,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn NtSetInformationThread(
            thread_handle: isize,
            thread_information_class: u32,
            thread_information: *const c_void,
            thread_information_length: u32,
        ) -> i32;
    }

    fn read_hklm_dword(subkey: &str, value: &str) -> Option<u32> {
        let sk: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let vn: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
        let mut out: u32 = 0;
        let mut cb: u32 = core::mem::size_of::<u32>() as u32;
        let mut ty: u32 = 0;
        let st = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                sk.as_ptr(),
                vn.as_ptr(),
                RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
                &mut ty,
                &mut out as *mut u32 as *mut u8,
                &mut cb,
            )
        };
        if st == 0 {
            Some(out)
        } else {
            None
        }
    }

    pub fn query_os_security() -> OsSecurityFeatures {
        let mut out = OsSecurityFeatures::default();

        out.secure_boot_enabled = read_hklm_dword(
            "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
            "UEFISecureBootEnabled",
        )
        .map(|v| v == 1)
        .unwrap_or(false);

        out.lsa_ppl_enabled = read_hklm_dword(
            "SYSTEM\\CurrentControlSet\\Control\\Lsa",
            "RunAsPPL",
        )
        .map(|v| v == 1 || v == 2)
        .unwrap_or(false);

        out.credential_guard_enabled = read_hklm_dword(
            "SYSTEM\\CurrentControlSet\\Control\\Lsa",
            "LsaCfgFlags",
        )
        .map(|v| v == 1 || v == 2)
        .unwrap_or(false);

        let reg_hvci = read_hklm_dword(
            "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
            "Enabled",
        )
        .map(|v| v == 1)
        .unwrap_or(false);

        let mut ci = SystemCodeIntegrityInfo {
            length: core::mem::size_of::<SystemCodeIntegrityInfo>() as u32,
            code_integrity_options: 0,
        };
        let mut ret_len: u32 = 0;
        let ci_st = unsafe {
            NtQuerySystemInformation(
                SYSTEM_CODEINTEGRITY_INFORMATION,
                &mut ci as *mut SystemCodeIntegrityInfo as *mut c_void,
                core::mem::size_of::<SystemCodeIntegrityInfo>() as u32,
                &mut ret_len,
            )
        };
        if ci_st == 0 {
            out.code_integrity_enabled = (ci.code_integrity_options & CODEINTEGRITY_OPTION_ENABLED) != 0;
            out.test_signing_detected = (ci.code_integrity_options & CODEINTEGRITY_OPTION_TESTSIGN) != 0;
            out.hvci_enabled =
                reg_hvci || (ci.code_integrity_options & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) != 0;
        } else {
            out.hvci_enabled = reg_hvci;
        }

        out.kernel_debugger_detected = detect_kernel_debugger();

        let lua = read_hklm_dword(
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            "EnableLUA",
        )
        .unwrap_or(0);
        let consent = read_hklm_dword(
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            "ConsentPromptBehaviorAdmin",
        )
        .unwrap_or(0);
        out.uac_enabled = lua == 1;
        out.uac_strict = lua == 1 && consent == 2;
        out
    }

    pub fn detect_kernel_debugger() -> bool {
        let mut kd = SystemKernelDebuggerInfo {
            kernel_debugger_enabled: 0,
            kernel_debugger_not_present: 1,
        };
        let mut ret_len: u32 = 0;
        let st = unsafe {
            NtQuerySystemInformation(
                SYSTEM_KERNEL_DEBUGGER_INFORMATION,
                &mut kd as *mut SystemKernelDebuggerInfo as *mut c_void,
                core::mem::size_of::<SystemKernelDebuggerInfo>() as u32,
                &mut ret_len,
            )
        };
        st == 0 && kd.kernel_debugger_enabled != 0 && kd.kernel_debugger_not_present == 0
    }

    pub fn detect_nt_process_debugger() -> bool {
        let proc = unsafe { GetCurrentProcess() };
        let mut debug_port: usize = 0;
        let mut ret_len: u32 = 0;
        let st1 = unsafe {
            NtQueryInformationProcess(
                proc,
                PROCESS_DEBUG_PORT,
                &mut debug_port as *mut usize as *mut c_void,
                core::mem::size_of::<usize>() as u32,
                &mut ret_len,
            )
        };
        if st1 == 0 && debug_port != 0 {
            return true;
        }

        let mut debug_flags: u32 = 1;
        let st2 = unsafe {
            NtQueryInformationProcess(
                proc,
                PROCESS_DEBUG_FLAGS,
                &mut debug_flags as *mut u32 as *mut c_void,
                core::mem::size_of::<u32>() as u32,
                &mut ret_len,
            )
        };
        st2 == 0 && debug_flags == 0
    }

    pub fn hide_current_thread() -> bool {
        let st = unsafe {
            NtSetInformationThread(
                GetCurrentThread(),
                THREAD_HIDE_FROM_DEBUGGER,
                core::ptr::null(),
                0,
            )
        };
        st == 0
    }

    fn read_u16_le(base: *const u8, offset: usize) -> u16 {
        unsafe {
            let b0 = *base.add(offset);
            let b1 = *base.add(offset + 1);
            u16::from_le_bytes([b0, b1])
        }
    }

    fn read_u32_le(base: *const u8, offset: usize) -> u32 {
        unsafe {
            let b0 = *base.add(offset);
            let b1 = *base.add(offset + 1);
            let b2 = *base.add(offset + 2);
            let b3 = *base.add(offset + 3);
            u32::from_le_bytes([b0, b1, b2, b3])
        }
    }

    pub fn hash_in_memory_text_section() -> Option<String> {
        let base = unsafe { GetModuleHandleW(core::ptr::null()) };
        if base.is_null() {
            return None;
        }
        if read_u16_le(base, 0) != 0x5A4D {
            return None;
        }
        let e_lfanew = read_u32_le(base, 0x3C) as usize;
        if e_lfanew == 0 || e_lfanew > 0x10000 {
            return None;
        }
        if read_u32_le(base, e_lfanew) != 0x0000_4550 {
            return None;
        }
        let num_sections = read_u16_le(base, e_lfanew + 6) as usize;
        let opt_hdr_size = read_u16_le(base, e_lfanew + 20) as usize;
        if num_sections == 0 || num_sections > 64 {
            return None;
        }
        let sec_table = e_lfanew + 24 + opt_hdr_size;
        for idx in 0..num_sections {
            let sh = sec_table + idx * 40;
            let mut name = [0u8; 8];
            unsafe {
                core::ptr::copy_nonoverlapping(base.add(sh), name.as_mut_ptr(), 8);
            }
            if name == *b".text\0\0\0" {
                let vsize = read_u32_le(base, sh + 8) as usize;
                let vaddr = read_u32_le(base, sh + 12) as usize;
                if vsize == 0 || vsize > 128 * 1024 * 1024 || vaddr == 0 {
                    return None;
                }
                let start_ptr = unsafe { base.add(vaddr) };
                let mut mbi: MemoryBasicInfo = unsafe { core::mem::zeroed() };
                let q = unsafe {
                    VirtualQuery(
                        start_ptr as *const c_void,
                        &mut mbi,
                        core::mem::size_of::<MemoryBasicInfo>(),
                    )
                };
                if q == 0 || mbi.state != MEM_COMMIT {
                    return None;
                }
                let prot = mbi.protect;
                let readable = (prot & (PAGE_EXECUTE_READ | PAGE_READONLY | PAGE_EXECUTE_READWRITE | PAGE_READWRITE)) != 0
                    && (prot & (PAGE_GUARD | PAGE_NOACCESS)) == 0;
                if !readable || mbi.region_size == 0 {
                    return None;
                }
                let safe_len = vsize.min(mbi.region_size);
                let slice = unsafe { core::slice::from_raw_parts(start_ptr, safe_len) };
                let digest = Sha256::digest(slice);
                return Some(hex::encode(digest));
            }
        }
        None
    }
}

#[cfg(not(target_os = "windows"))]
mod win_os {
    use super::OsSecurityFeatures;

    pub fn query_os_security() -> OsSecurityFeatures {
        OsSecurityFeatures::default()
    }

    pub fn detect_kernel_debugger() -> bool {
        false
    }

    pub fn detect_nt_process_debugger() -> bool {
        false
    }

    pub fn hide_current_thread() -> bool {
        true
    }

    pub fn hash_in_memory_text_section() -> Option<String> {
        None
    }
}

pub fn query_os_security_features() -> OsSecurityFeatures {
    win_os::query_os_security()
}

pub fn is_kernel_debugger_active() -> bool {
    win_os::detect_kernel_debugger()
}

pub fn is_nt_debugger_attached() -> bool {
    win_os::detect_nt_process_debugger()
}

pub fn hide_current_thread_from_debugger() -> bool {
    win_os::hide_current_thread()
}

pub fn compute_in_memory_text_sha256() -> Option<String> {
    win_os::hash_in_memory_text_section()
}
