use crate::error::ZerionResult;
use tauri::Window;

#[cfg(target_os = "windows")]
mod win {
    const WDA_NONE: u32 = 0x00000000;
    const WDA_MONITOR: u32 = 0x00000001;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const RDW_INVALIDATE: u32 = 0x0001;
    const RDW_ALLCHILDREN: u32 = 0x0080;
    const RDW_UPDATENOW: u32 = 0x0100;

    #[link(name = "user32")]
    extern "system" {
        fn GetWindowDisplayAffinity(hwnd: isize, pdwAffinity: *mut u32) -> i32;
        fn SetWindowDisplayAffinity(hwnd: isize, dwAffinity: u32) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
        fn RedrawWindow(
            hwnd: isize,
            lprc_update: *const core::ffi::c_void,
            hrgn_update: isize,
            flags: u32,
        ) -> i32;
    }

    pub fn set_affinity(hwnd: isize, enabled: bool) -> bool {
        let target_mode = if enabled { WDA_MONITOR } else { WDA_NONE };
        let mut current_mode: u32 = WDA_NONE;
        let has_current = unsafe { GetWindowDisplayAffinity(hwnd, &mut current_mode) != 0 };
        if has_current && current_mode == target_mode {
            return enabled;
        }
        let ok = unsafe { SetWindowDisplayAffinity(hwnd, target_mode) != 0 };
        unsafe {
            let _ = SetWindowPos(
                hwnd,
                0,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
            let _ = RedrawWindow(
                hwnd,
                core::ptr::null(),
                0,
                RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN,
            );
        }
        if enabled { ok } else { false }
    }
}

pub fn apply_window_capture_protection(window: &Window, enabled: bool) -> ZerionResult<bool> {
    #[cfg(target_os = "windows")]
    {
        if let Ok(hwnd) = window.hwnd() {
            return Ok(win::set_affinity(hwnd.0 as isize, enabled));
        }
        Ok(false)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (window, enabled);
        Ok(false)
    }
}
