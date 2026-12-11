use crate::error::ZerionResult;
use tauri::Window;

#[cfg(target_os = "windows")]
mod win {
    const WDA_NONE: u32 = 0x00000000;
    const WDA_MONITOR: u32 = 0x00000001;
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x00000011;

    #[link(name = "user32")]
    extern "system" {
        fn GetWindowDisplayAffinity(hwnd: isize, pdwAffinity: *mut u32) -> i32;
        fn SetWindowDisplayAffinity(hwnd: isize, dwAffinity: u32) -> i32;
    }

    pub fn set_affinity(hwnd: isize, enabled: bool) -> bool {
        if hwnd == 0 {
            return false;
        }
        let mut current_mode: u32 = WDA_NONE;
        let has_current = unsafe { GetWindowDisplayAffinity(hwnd, &mut current_mode) != 0 };
        if enabled {
            if has_current && (current_mode == WDA_EXCLUDEFROMCAPTURE || current_mode == WDA_MONITOR) {
                return true;
            }
            if unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) != 0 } {
                return true;
            }
            return unsafe { SetWindowDisplayAffinity(hwnd, WDA_MONITOR) != 0 };
        }
        if has_current && current_mode == WDA_NONE {
            return false;
        }
        let _ = unsafe { SetWindowDisplayAffinity(hwnd, WDA_NONE) };
        false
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
