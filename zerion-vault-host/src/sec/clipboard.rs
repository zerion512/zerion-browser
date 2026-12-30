use crate::error::ZerionResult;
use sha2::{Digest, Sha256};
use std::thread;
use std::time::Duration;
use zeroize::Zeroize;

fn hash_str(s: &str) -> [u8; 32] {
    let d = Sha256::digest(s.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..32]);
    out
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(target_os = "windows")]
mod win_cb {
    use crate::error::{ZerionError, ZerionResult};
    use core::ffi::c_void;
    use zeroize::Zeroizing;

    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;
    const GMEM_ZEROINIT: u32 = 0x0040;

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut c_void;
        fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(h_mem: *mut c_void) -> i32;
        fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hwnd_new_owner: isize) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(u_format: u32, h_mem: *mut c_void) -> *mut c_void;
        fn GetClipboardData(u_format: u32) -> *mut c_void;
        fn RegisterClipboardFormatW(lpsz_format: *const u16) -> u32;
    }

    fn alloc_and_copy(bytes: &[u8]) -> *mut c_void {
        unsafe {
            let h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes.len());
            if h.is_null() {
                return core::ptr::null_mut();
            }
            let ptr = GlobalLock(h) as *mut u8;
            if ptr.is_null() {
                let _ = GlobalFree(h);
                return core::ptr::null_mut();
            }
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            let _ = GlobalUnlock(h);
            h
        }
    }

    fn set_exclusion_format(name: &str, dword_val: Option<u32>) {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let fmt = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
        if fmt == 0 {
            return;
        }
        let bytes = match dword_val {
            Some(v) => v.to_le_bytes().to_vec(),
            None => 0u32.to_le_bytes().to_vec(),
        };
        let h = alloc_and_copy(&bytes);
        if !h.is_null() {
            let res = unsafe { SetClipboardData(fmt, h) };
            if res.is_null() {
                unsafe {
                    let _ = GlobalFree(h);
                }
            }
        }
    }

    fn open_cb_retry() -> bool {
        for _ in 0..8 {
            if unsafe { OpenClipboard(0) } != 0 {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(12));
        }
        false
    }

    pub fn set_private_text(text: &str) -> ZerionResult<()> {
        if !open_cb_retry() {
            return Err(ZerionError::Clipboard("unable to open clipboard".to_string()));
        }
        unsafe {
            let _ = EmptyClipboard();
        }
        let wide: Zeroizing<Vec<u16>> = Zeroizing::new(
            text.encode_utf16().chain(std::iter::once(0)).collect(),
        );
        let raw_bytes = unsafe {
            core::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2)
        };
        let h_text = alloc_and_copy(raw_bytes);
        let ok = if !h_text.is_null() {
            let set_res = unsafe { SetClipboardData(CF_UNICODETEXT, h_text) };
            if set_res.is_null() {
                unsafe {
                    let _ = GlobalFree(h_text);
                }
                false
            } else {
                set_exclusion_format("ExcludeClipboardContentFromMonitorProcessing", None);
                set_exclusion_format("CanIncludeInClipboardHistory", Some(0));
                set_exclusion_format("CanUploadToCloudClipboard", Some(0));
                set_exclusion_format("Clipboard Viewer Ignore", None);
                true
            }
        } else {
            false
        };
        unsafe {
            let _ = CloseClipboard();
        }
        if ok {
            Ok(())
        } else {
            Err(ZerionError::Clipboard("failed to set clipboard data".to_string()))
        }
    }

    pub fn get_text_zeroizing() -> Option<Zeroizing<String>> {
        if !open_cb_retry() {
            return None;
        }
        let res = unsafe {
            let h = GetClipboardData(CF_UNICODETEXT);
            if h.is_null() {
                None
            } else {
                let ptr = GlobalLock(h) as *const u16;
                if ptr.is_null() {
                    None
                } else {
                    let mut len = 0usize;
                    while *ptr.add(len) != 0 && len < 65536 {
                        len += 1;
                    }
                    let slice = core::slice::from_raw_parts(ptr, len);
                    let s = String::from_utf16(slice).ok().map(Zeroizing::new);
                    let _ = GlobalUnlock(h);
                    s
                }
            }
        };
        unsafe {
            let _ = CloseClipboard();
        }
        res
    }

    pub fn wipe_now() -> ZerionResult<()> {
        if !open_cb_retry() {
            return Err(ZerionError::Clipboard("unable to open clipboard".to_string()));
        }
        unsafe {
            let _ = EmptyClipboard();
            let _ = CloseClipboard();
        }
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
mod win_cb {
    use crate::error::{ZerionError, ZerionResult};
    use arboard::Clipboard;
    use zeroize::Zeroizing;

    pub fn set_private_text(text: &str) -> ZerionResult<()> {
        let mut cb = Clipboard::new().map_err(|e| ZerionError::Clipboard(e.to_string()))?;
        cb.set_text(text.to_string())
            .map_err(|e| ZerionError::Clipboard(e.to_string()))
    }

    pub fn get_text_zeroizing() -> Option<Zeroizing<String>> {
        let mut cb = Clipboard::new().ok()?;
        cb.get_text().ok().map(Zeroizing::new)
    }

    pub fn wipe_now() -> ZerionResult<()> {
        let mut cb = Clipboard::new().map_err(|e| ZerionError::Clipboard(e.to_string()))?;
        let _ = cb.set_text("0000000000000000".to_string());
        cb.set_text(String::new())
            .map_err(|e| ZerionError::Clipboard(e.to_string()))
    }
}

pub fn copy_ephemeral(mut secret: String, ttl_secs: u64) -> ZerionResult<()> {
    let expected_hash = hash_str(&secret);
    let set_res = win_cb::set_private_text(&secret);
    secret.zeroize();
    set_res?;

    if ttl_secs > 0 {
        let clamped = ttl_secs.clamp(3, 120);
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(clamped));
            if let Some(current) = win_cb::get_text_zeroizing() {
                let current_hash = hash_str(&current);
                if ct_eq_32(&current_hash, &expected_hash) {
                    let _ = win_cb::wipe_now();
                }
            }
        });
    }

    Ok(())
}

pub fn wipe_clipboard_now() -> ZerionResult<()> {
    win_cb::wipe_now()
}
