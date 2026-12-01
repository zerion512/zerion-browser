use crate::config::{app_data_dir, vault_tpm_key_path, vault_up_key_path};
use crate::sec::machine_bind::hardware_binding_available;
use crate::sec::os_hardening::{
    is_kernel_debugger_active, is_nt_debugger_attached, query_os_security_features,
};
use crate::sec::process_dacl::{apply_process_dacl_hardening, harden_directory_dacl};
use crate::sec::rat_hunter::{
    is_process_elevated, scan_loaded_dll_injections, scan_rat_artifacts,
};
use crate::sec::session_vault::session_vault_exists;
use crate::sec::tpm_seal::tpm_is_available;
use crate::sec::usb_key::detect_usb_key;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct SecurityPosture {
    pub os: String,
    pub crash_dumps_disabled: bool,
    pub heap_hardened: bool,
    pub debugger_detected: bool,
    pub remote_debugger_detected: bool,
    pub env_hooks_clean: bool,
    pub capture_protection_active: bool,
    pub ram_key_locked: bool,
    pub kernel_mem_encrypted: bool,
    pub ram_page_noaccess: bool,
    pub anti_dump_trap_armed: bool,
    pub memory_dump_detected: bool,
    pub tpm_sealed_storage: bool,
    pub vault_tpm_bound: bool,
    pub vault_user_presence_bound: bool,
    pub running_as_admin: bool,
    pub binary_tampered: bool,
    pub text_section_intact: bool,
    pub rat_artifacts_found: usize,
    pub foreign_dlls_detected: usize,
    pub ram_encryption_512: bool,
    pub ram_sealed_vault: bool,
    pub ram_key_rotations: u64,
    pub folder_encryption_512: bool,
    pub folder_dacl_hardened: bool,
    pub hardware_bound_storage: bool,
    pub extension_points_blocked: bool,
    pub low_integrity_dlls_blocked: bool,
    pub dll_search_hardened: bool,
    pub strict_handle_check: bool,
    pub process_dacl_hardened: bool,
    pub session_vault_active: bool,
    pub usb_key_detected: bool,
    pub autofill_disabled: bool,
    pub watchdog_active: bool,
    pub ephemeral_mode: bool,
    pub dpapi_bypassed: bool,
    pub shell_ipc_isolated: bool,
    pub dual_cipher_active: bool,
    pub secure_boot_enabled: bool,
    pub hvci_enabled: bool,
    pub lsa_ppl_enabled: bool,
    pub credential_guard_enabled: bool,
    pub test_signing_detected: bool,
    pub kernel_debugger_detected: bool,
    pub uac_enabled: bool,
    pub uac_strict: bool,
    pub local_proxy_active: bool,
    pub local_proxy_port: u16,
    pub doh_engine_active: bool,
    pub jitless_hardening_ready: bool,
    pub ssrf_guard_active: bool,
    pub socks5_tunnel_active: bool,
    pub aslr_high_entropy: bool,
    pub non_system_fonts_blocked: bool,
    pub doh_killswitch_active: bool,
    pub port_firewall_active: bool,
    pub ultra_anti_fp_active: bool,
    pub wasm_blocked: bool,
    pub dynamic_code_prohibited: bool,
    pub child_processes_hardened: usize,
}

#[cfg(target_os = "windows")]
mod win_guard {
    const SEM_FAILCRITICALERRORS: u32 = 0x0001;
    const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
    const SEM_NOOPENFILEERRORBOX: u32 = 0x8000;
    const HEAP_ENABLE_TERMINATION_ON_CORRUPTION: u32 = 1;
    const PROCESS_ASLR_POLICY: i32 = 1;
    const PROCESS_DYNAMIC_CODE_POLICY: i32 = 2;
    const PROCESS_STRICT_HANDLE_CHECK_POLICY: i32 = 3;
    const PROCESS_EXTENSION_POINT_DISABLE_POLICY: i32 = 6;
    const PROCESS_FONT_DISABLE_POLICY: i32 = 8;
    const PROCESS_IMAGE_LOAD_POLICY: i32 = 10;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetErrorMode(uMode: u32) -> u32;
        fn IsDebuggerPresent() -> i32;
        fn GetCurrentProcess() -> isize;
        fn CheckRemoteDebuggerPresent(hProcess: isize, pbDebuggerPresent: *mut i32) -> i32;
        fn SetDllDirectoryW(lpPathName: *const u16) -> i32;
        fn HeapSetInformation(
            heap_handle: isize,
            heap_information_class: u32,
            heap_information: *const core::ffi::c_void,
            heap_information_length: usize,
        ) -> i32;
        fn SetProcessMitigationPolicy(
            mitigation_policy: i32,
            lp_buffer: *const core::ffi::c_void,
            dw_length: usize,
        ) -> i32;
    }

    pub struct HardeningFlags {
        pub dumps_off: bool,
        pub heap_ok: bool,
        pub local_dbg: bool,
        pub remote_dbg: bool,
        pub ext_points_blocked: bool,
        pub image_load_hardened: bool,
        pub dll_dir_hardened: bool,
        pub strict_handles: bool,
        pub aslr_high_entropy: bool,
        pub non_system_fonts_blocked: bool,
        pub dynamic_code_prohibited: bool,
    }

    pub fn harden() -> HardeningFlags {
        unsafe {
            let _ = SetErrorMode(
                SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX,
            );
            let heap_ok = HeapSetInformation(
                0,
                HEAP_ENABLE_TERMINATION_ON_CORRUPTION,
                core::ptr::null(),
                0,
            ) != 0;

            let empty_w: [u16; 1] = [0];
            let dll_dir_hardened = SetDllDirectoryW(empty_w.as_ptr()) != 0;

            let handle_flags: u32 = 0x1 | 0x2;
            let strict_handles = SetProcessMitigationPolicy(
                PROCESS_STRICT_HANDLE_CHECK_POLICY,
                &handle_flags as *const u32 as *const core::ffi::c_void,
                core::mem::size_of::<u32>(),
            ) != 0;

            let ext_flags: u32 = 0x1;
            let ext_points_blocked = SetProcessMitigationPolicy(
                PROCESS_EXTENSION_POINT_DISABLE_POLICY,
                &ext_flags as *const u32 as *const core::ffi::c_void,
                core::mem::size_of::<u32>(),
            ) != 0;

            let img_flags: u32 = 0x1 | 0x2;
            let image_load_hardened = SetProcessMitigationPolicy(
                PROCESS_IMAGE_LOAD_POLICY,
                &img_flags as *const u32 as *const core::ffi::c_void,
                core::mem::size_of::<u32>(),
            ) != 0;

            let aslr_flags: u32 = 0x1 | 0x2 | 0x4;
            let aslr_high_entropy = SetProcessMitigationPolicy(
                PROCESS_ASLR_POLICY,
                &aslr_flags as *const u32 as *const core::ffi::c_void,
                core::mem::size_of::<u32>(),
            ) != 0;

            let font_flags: u32 = 0x1;
            let non_system_fonts_blocked = SetProcessMitigationPolicy(
                PROCESS_FONT_DISABLE_POLICY,
                &font_flags as *const u32 as *const core::ffi::c_void,
                core::mem::size_of::<u32>(),
            ) != 0;

            let dyn_flags: u32 = 0x1;
            let dynamic_code_prohibited = SetProcessMitigationPolicy(
                PROCESS_DYNAMIC_CODE_POLICY,
                &dyn_flags as *const u32 as *const core::ffi::c_void,
                core::mem::size_of::<u32>(),
            ) != 0;

            let local_dbg = IsDebuggerPresent() != 0;
            let mut remote_flag: i32 = 0;
            let _ = CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote_flag);

            HardeningFlags {
                dumps_off: true,
                heap_ok,
                local_dbg,
                remote_dbg: remote_flag != 0,
                ext_points_blocked,
                image_load_hardened,
                dll_dir_hardened,
                strict_handles,
                aslr_high_entropy,
                non_system_fonts_blocked,
                dynamic_code_prohibited,
            }
        }
    }

    pub fn detect_debugger_live() -> (bool, bool) {
        unsafe {
            let local_dbg = IsDebuggerPresent() != 0;
            let mut remote_flag: i32 = 0;
            let _ = CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote_flag);
            (local_dbg, remote_flag != 0)
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod win_guard {
    pub struct HardeningFlags {
        pub dumps_off: bool,
        pub heap_ok: bool,
        pub local_dbg: bool,
        pub remote_dbg: bool,
        pub ext_points_blocked: bool,
        pub image_load_hardened: bool,
        pub dll_dir_hardened: bool,
        pub strict_handles: bool,
        pub aslr_high_entropy: bool,
        pub non_system_fonts_blocked: bool,
        pub dynamic_code_prohibited: bool,
    }

    pub fn harden() -> HardeningFlags {
        HardeningFlags {
            dumps_off: true,
            heap_ok: true,
            local_dbg: false,
            remote_dbg: false,
            ext_points_blocked: true,
            image_load_hardened: true,
            dll_dir_hardened: true,
            strict_handles: true,
            aslr_high_entropy: true,
            non_system_fonts_blocked: true,
            dynamic_code_prohibited: true,
        }
    }

    pub fn detect_debugger_live() -> (bool, bool) {
        (false, false)
    }
}

fn check_env_hooks_clean() -> bool {
    let suspicious = [
        "COR_ENABLE_PROFILING",
        "CORECLR_ENABLE_PROFILING",
        "DOTNET_STARTUP_HOOKS",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "APPINIT_DLLS",
    ];
    for key in suspicious {
        if let Ok(val) = std::env::var(key) {
            if !val.trim().is_empty() && val.trim() != "0" {
                return false;
            }
        }
    }
    true
}

pub fn runtime_threat_detected() -> Option<&'static str> {
    let (local_dbg, remote_dbg) = win_guard::detect_debugger_live();
    if local_dbg || is_nt_debugger_attached() {
        return Some("threat_debugger");
    }
    if remote_dbg {
        return Some("threat_remote_debugger");
    }
    if is_kernel_debugger_active() {
        return Some("threat_kernel_debugger");
    }
    if !check_env_hooks_clean() {
        return Some("threat_hook_injection");
    }
    None
}

pub struct DeferredPostureScan {
    pub folder_dacl_ok: bool,
    pub usb_found: bool,
    pub rat_artifacts_found: usize,
    pub foreign_dlls_detected: usize,
    pub tpm_ok: bool,
    pub running_as_admin: bool,
    pub hardware_bound: bool,
    pub os_sec: crate::sec::os_hardening::OsSecurityFeatures,
}

pub fn run_deferred_posture_scan() -> DeferredPostureScan {
    let folder_dacl_ok = harden_directory_dacl(&app_data_dir());
    let usb = detect_usb_key();
    let rat_hits = scan_rat_artifacts();
    let dll_hits = scan_loaded_dll_injections();
    let tpm_ok = tpm_is_available();
    let os_sec = query_os_security_features();
    DeferredPostureScan {
        folder_dacl_ok,
        usb_found: usb.found,
        rat_artifacts_found: rat_hits.len() + dll_hits.len(),
        foreign_dlls_detected: dll_hits.len(),
        tpm_ok,
        running_as_admin: is_process_elevated(),
        hardware_bound: hardware_binding_available(),
        os_sec,
    }
}

pub fn initialize_process_hardening() -> SecurityPosture {
    let f = win_guard::harden();
    let dacl_ok = apply_process_dacl_hardening();
    SecurityPosture {
        os: std::env::consts::OS.to_string(),
        crash_dumps_disabled: f.dumps_off,
        heap_hardened: f.heap_ok,
        debugger_detected: f.local_dbg || is_nt_debugger_attached(),
        remote_debugger_detected: f.remote_dbg,
        env_hooks_clean: check_env_hooks_clean(),
        capture_protection_active: false,
        ram_key_locked: false,
        kernel_mem_encrypted: false,
        ram_page_noaccess: false,
        anti_dump_trap_armed: false,
        memory_dump_detected: false,
        tpm_sealed_storage: false,
        vault_tpm_bound: vault_tpm_key_path().exists(),
        vault_user_presence_bound: vault_up_key_path().exists(),
        running_as_admin: false,
        binary_tampered: false,
        text_section_intact: true,
        rat_artifacts_found: 0,
        foreign_dlls_detected: 0,
        ram_encryption_512: true,
        ram_sealed_vault: true,
        ram_key_rotations: 0,
        folder_encryption_512: true,
        folder_dacl_hardened: true,
        hardware_bound_storage: true,
        extension_points_blocked: f.ext_points_blocked,
        low_integrity_dlls_blocked: f.image_load_hardened,
        dll_search_hardened: f.dll_dir_hardened,
        strict_handle_check: f.strict_handles,
        process_dacl_hardened: dacl_ok,
        session_vault_active: session_vault_exists(),
        usb_key_detected: false,
        autofill_disabled: true,
        watchdog_active: true,
        ephemeral_mode: true,
        dpapi_bypassed: true,
        shell_ipc_isolated: true,
        dual_cipher_active: true,
        secure_boot_enabled: false,
        hvci_enabled: false,
        lsa_ppl_enabled: false,
        credential_guard_enabled: false,
        test_signing_detected: false,
        kernel_debugger_detected: false,
        uac_enabled: true,
        uac_strict: false,
        local_proxy_active: false,
        local_proxy_port: 0,
        doh_engine_active: true,
        jitless_hardening_ready: true,
        ssrf_guard_active: true,
        socks5_tunnel_active: false,
        aslr_high_entropy: f.aslr_high_entropy,
        non_system_fonts_blocked: f.non_system_fonts_blocked,
        doh_killswitch_active: false,
        port_firewall_active: true,
        ultra_anti_fp_active: false,
        wasm_blocked: false,
        dynamic_code_prohibited: f.dynamic_code_prohibited,
        child_processes_hardened: 0,
    }
}
