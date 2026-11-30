use crate::error::ZerionResult;
use tauri::Window;

#[cfg(target_os = "windows")]
mod win {
    const WDA_NONE: u32 = 0x00000000;
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x00000011;

    #[link(name = "user32")]
    extern "system" {
        fn SetWindowDisplayAffinity(hwnd: isize, dwAffinity: u32) -> i32;
    }

    pub fn set_affinity(hwnd: isize, enabled: bool) -> bool {
        let mode = if enabled {
            WDA_EXCLUDEFROMCAPTURE
        } else {
            WDA_NONE
        };
        unsafe { SetWindowDisplayAffinity(hwnd, mode) != 0 }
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
