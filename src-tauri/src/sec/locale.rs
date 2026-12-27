#[cfg(target_os = "windows")]
mod os_locale {
    const MUI_LANGUAGE_NAME: u32 = 0x8;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetUserPreferredUILanguages(
            dw_flags: u32,
            pul_num_languages: *mut u32,
            pwsz_languages_buffer: *mut u16,
            pcch_languages_buffer: *mut u32,
        ) -> i32;
        fn GetUserDefaultLocaleName(lp_locale_name: *mut u16, cch_locale_name: i32) -> i32;
    }

    pub fn detect() -> String {
        let mut num_langs: u32 = 0;
        let mut buf_len: u32 = 0;
        let probe = unsafe {
            GetUserPreferredUILanguages(
                MUI_LANGUAGE_NAME,
                &mut num_langs,
                core::ptr::null_mut(),
                &mut buf_len,
            )
        };
        if probe != 0 && buf_len > 1 && buf_len < 4096 {
            let mut buf = vec![0u16; buf_len as usize];
            let ok = unsafe {
                GetUserPreferredUILanguages(
                    MUI_LANGUAGE_NAME,
                    &mut num_langs,
                    buf.as_mut_ptr(),
                    &mut buf_len,
                )
            };
            if ok != 0 {
                let first_end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                if first_end > 0 {
                    if let Ok(s) = String::from_utf16(&buf[..first_end]) {
                        let clean = s.trim();
                        if !clean.is_empty() {
                            return clean.to_string();
                        }
                    }
                }
            }
        }

        let mut loc_buf = [0u16; 85];
        let len = unsafe { GetUserDefaultLocaleName(loc_buf.as_mut_ptr(), loc_buf.len() as i32) };
        if len > 1 {
            let slice = &loc_buf[..(len as usize - 1)];
            if let Ok(s) = String::from_utf16(slice) {
                let clean = s.trim();
                if !clean.is_empty() {
                    return clean.to_string();
                }
            }
        }
        "en-US".to_string()
    }
}

#[cfg(not(target_os = "windows"))]
mod os_locale {
    pub fn detect() -> String {
        for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(key) {
                let clean = val.split('.').next().unwrap_or("").replace('_', "-");
                if !clean.is_empty() && clean != "C" && clean != "POSIX" {
                    return clean;
                }
            }
        }
        "en-US".to_string()
    }
}

pub fn detect_system_locale() -> String {
    os_locale::detect()
}
