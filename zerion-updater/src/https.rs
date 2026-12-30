// SPDX-License-Identifier: MIT

use std::path::Path;

pub const ALLOWED_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

#[derive(Debug, Clone, Default)]
pub struct ProxyConfig {
    pub proxy_type: String,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone)]
pub struct ParsedHttpsUrl {
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

pub fn parse_and_validate_https_url(url: &str) -> Result<ParsedHttpsUrl, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("non-HTTPS URL rejected: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains('@') || authority.is_empty() {
        return Err("userinfo or empty authority rejected".to_string());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.to_ascii_lowercase(),
            p.parse::<u16>().map_err(|_| "invalid port".to_string())?,
        ),
        None => (authority.to_ascii_lowercase(), 443),
    };
    if port != 443 {
        return Err(format!("non-443 HTTPS port rejected: {port}"));
    }
    if !ALLOWED_HOSTS.iter().any(|allowed| *allowed == host) {
        return Err(format!("untrusted download host rejected: {host}"));
    }
    Ok(ParsedHttpsUrl {
        host,
        port,
        path_and_query: path.to_string(),
    })
}

#[cfg(windows)]
mod winhttp_impl {
    use super::{parse_and_validate_https_url, ProxyConfig};
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::Write;
    use std::path::Path;

    type HINTERNET = *mut c_void;
    type DWORD = u32;
    type BOOL = i32;
    type LPCWSTR = *const u16;
    type LPVOID = *mut c_void;

    const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: DWORD = 0;
    const WINHTTP_ACCESS_TYPE_NAMED_PROXY: DWORD = 3;
    const WINHTTP_FLAG_REFRESH: DWORD = 0x0000_0100;
    const WINHTTP_FLAG_SECURE: DWORD = 0x0080_0000;
    const WINHTTP_OPTION_REDIRECT_POLICY: DWORD = 88;
    const WINHTTP_OPTION_REDIRECT_POLICY_NEVER: DWORD = 0;
    const WINHTTP_OPTION_SECURE_PROTOCOLS: DWORD = 84;
    const WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2: DWORD = 0x0000_0800;
    const WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3: DWORD = 0x0000_2000;
    const WINHTTP_OPTION_ENABLE_FEATURE: DWORD = 79;
    const WINHTTP_ENABLE_SSL_REVOCATION: DWORD = 0x0000_0001;
    const WINHTTP_QUERY_STATUS_CODE: DWORD = 19;
    const WINHTTP_QUERY_LOCATION: DWORD = 33;
    const WINHTTP_QUERY_FLAG_NUMBER: DWORD = 0x2000_0000;

    #[link(name = "winhttp")]
    extern "system" {
        fn WinHttpOpen(
            psz_agent: LPCWSTR,
            dw_access_type: DWORD,
            psz_proxy: LPCWSTR,
            psz_proxy_bypass: LPCWSTR,
            dw_flags: DWORD,
        ) -> HINTERNET;
        fn WinHttpConnect(
            h_session: HINTERNET,
            pswz_server_name: LPCWSTR,
            n_server_port: u16,
            dw_reserved: DWORD,
        ) -> HINTERNET;
        fn WinHttpOpenRequest(
            h_connect: HINTERNET,
            pwsz_verb: LPCWSTR,
            pwsz_object_name: LPCWSTR,
            pwsz_version: LPCWSTR,
            pwsz_referrer: LPCWSTR,
            ppwsz_accept_types: *const LPCWSTR,
            dw_flags: DWORD,
        ) -> HINTERNET;
        fn WinHttpSetOption(
            h_internet: HINTERNET,
            dw_option: DWORD,
            lp_buffer: LPVOID,
            dw_buffer_length: DWORD,
        ) -> BOOL;
        fn WinHttpSetTimeouts(
            h_internet: HINTERNET,
            n_resolve_timeout: i32,
            n_connect_timeout: i32,
            n_send_timeout: i32,
            n_receive_timeout: i32,
        ) -> BOOL;
        fn WinHttpAddRequestHeaders(
            h_request: HINTERNET,
            lpsz_headers: LPCWSTR,
            dw_headers_length: DWORD,
            dw_modifiers: DWORD,
        ) -> BOOL;
        fn WinHttpSendRequest(
            h_request: HINTERNET,
            lpsz_headers: LPCWSTR,
            dw_headers_length: DWORD,
            lp_optional: LPVOID,
            dw_optional_length: DWORD,
            dw_total_length: DWORD,
            dw_context: usize,
        ) -> BOOL;
        fn WinHttpReceiveResponse(h_request: HINTERNET, lp_reserved: LPVOID) -> BOOL;
        fn WinHttpQueryHeaders(
            h_request: HINTERNET,
            dw_info_level: DWORD,
            pwsz_name: LPCWSTR,
            lp_buffer: LPVOID,
            lpdw_buffer_length: *mut DWORD,
            lpdw_index: *mut DWORD,
        ) -> BOOL;
        fn WinHttpQueryDataAvailable(h_request: HINTERNET, lpdw_bytes: *mut DWORD) -> BOOL;
        fn WinHttpReadData(
            h_request: HINTERNET,
            lp_buffer: LPVOID,
            dw_number_of_bytes_to_read: DWORD,
            lpdw_number_of_bytes_read: *mut DWORD,
        ) -> BOOL;
        fn WinHttpCloseHandle(h_internet: HINTERNET) -> BOOL;
    }

    struct HandleGuard(HINTERNET);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_session(proxy: Option<&ProxyConfig>) -> Result<HandleGuard, String> {
        let agent = to_wide("ZerionUpdater/4.0");
        let (access_type, proxy_w) = match proxy {
            Some(p) if p.proxy_type == "http" && !p.host.is_empty() && p.port > 0 => (
                WINHTTP_ACCESS_TYPE_NAMED_PROXY,
                Some(to_wide(&format!("{}:{}", p.host, p.port))),
            ),
            Some(p) if p.proxy_type == "socks5" => {
                return Err(
                    "SOCKS5 proxy active: updater refuses direct bypass (disable SOCKS5 or use HTTP proxy to update)"
                        .to_string(),
                );
            }
            Some(p) if p.proxy_type == "lockout" => {
                return Err("network guard lockout active: update check blocked".to_string());
            }
            _ => (WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, None),
        };
        let proxy_ptr = proxy_w
            .as_ref()
            .map(|v| v.as_ptr())
            .unwrap_or(std::ptr::null());
        let h = unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                access_type,
                proxy_ptr,
                std::ptr::null(),
                0,
            )
        };
        if h.is_null() {
            return Err("WinHttpOpen failed".to_string());
        }
        let guard = HandleGuard(h);
        unsafe {
            WinHttpSetTimeouts(guard.0, 15_000, 15_000, 30_000, 60_000);
            let mut protocols: DWORD =
                WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
            WinHttpSetOption(
                guard.0,
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                (&mut protocols as *mut DWORD).cast::<c_void>(),
                std::mem::size_of::<DWORD>() as DWORD,
            );
        }
        Ok(guard)
    }

    pub fn fetch_to_writer<W: Write>(
        initial_url: &str,
        accept: &str,
        max_bytes: u64,
        proxy: Option<&ProxyConfig>,
        out: &mut W,
    ) -> Result<u64, String> {
        let session = open_session(proxy)?;
        let mut current_url = initial_url.to_string();

        for _hop in 0..6 {
            let parsed = parse_and_validate_https_url(&current_url)?;
            let host_w = to_wide(&parsed.host);
            let path_w = to_wide(&parsed.path_and_query);
            let verb_w = to_wide("GET");

            let conn = HandleGuard(unsafe {
                WinHttpConnect(session.0, host_w.as_ptr(), parsed.port, 0)
            });
            if conn.0.is_null() {
                return Err(format!("TLS connect failed: {}", parsed.host));
            }

            let req = HandleGuard(unsafe {
                WinHttpOpenRequest(
                    conn.0,
                    verb_w.as_ptr(),
                    path_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    WINHTTP_FLAG_SECURE | WINHTTP_FLAG_REFRESH,
                )
            });
            if req.0.is_null() {
                return Err("WinHttpOpenRequest failed".to_string());
            }

            unsafe {
                let mut policy: DWORD = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
                WinHttpSetOption(
                    req.0,
                    WINHTTP_OPTION_REDIRECT_POLICY,
                    (&mut policy as *mut DWORD).cast::<c_void>(),
                    std::mem::size_of::<DWORD>() as DWORD,
                );
                let mut rev: DWORD = WINHTTP_ENABLE_SSL_REVOCATION;
                WinHttpSetOption(
                    req.0,
                    WINHTTP_OPTION_ENABLE_FEATURE,
                    (&mut rev as *mut DWORD).cast::<c_void>(),
                    std::mem::size_of::<DWORD>() as DWORD,
                );
            }

            let headers = to_wide(&format!(
                "Accept: {accept}\r\nCache-Control: no-cache\r\nPragma: no-cache\r\nUser-Agent: Zerion-Updater/4.0.7\r\n"
            ));
            unsafe {
                WinHttpAddRequestHeaders(
                    req.0,
                    headers.as_ptr(),
                    (headers.len() - 1) as DWORD,
                    0x2000_0000,
                );
            }

            let sent = unsafe {
                WinHttpSendRequest(
                    req.0,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    0,
                    0,
                )
            };
            if sent == 0 {
                return Err(format!("HTTPS request failed for {}", parsed.host));
            }
            if unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) } == 0 {
                return Err(format!("HTTPS response failed for {}", parsed.host));
            }

            let mut status: DWORD = 0;
            let mut status_len: DWORD = std::mem::size_of::<DWORD>() as DWORD;
            let ok_code = unsafe {
                WinHttpQueryHeaders(
                    req.0,
                    WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                    std::ptr::null(),
                    (&mut status as *mut DWORD).cast::<c_void>(),
                    &mut status_len,
                    std::ptr::null_mut(),
                )
            };
            if ok_code == 0 {
                return Err("failed to read HTTP status code".to_string());
            }

            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let mut loc_len: DWORD = 0;
                unsafe {
                    WinHttpQueryHeaders(
                        req.0,
                        WINHTTP_QUERY_LOCATION,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        &mut loc_len,
                        std::ptr::null_mut(),
                    );
                }
                if loc_len == 0 || loc_len > 16384 {
                    return Err("redirect missing valid Location header".to_string());
                }
                let mut buf = vec![0u16; (loc_len as usize / 2) + 2];
                let ok_loc = unsafe {
                    WinHttpQueryHeaders(
                        req.0,
                        WINHTTP_QUERY_LOCATION,
                        std::ptr::null(),
                        buf.as_mut_ptr().cast::<c_void>(),
                        &mut loc_len,
                        std::ptr::null_mut(),
                    )
                };
                if ok_loc == 0 {
                    return Err("failed to read redirect Location".to_string());
                }
                let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                current_url = String::from_utf16_lossy(&buf[..nul]);
                continue;
            }

            if status != 200 {
                return Err(format!("HTTPS returned status {status}"));
            }

            let mut total: u64 = 0;
            let mut chunk = vec![0u8; 64 * 1024];
            loop {
                let mut avail: DWORD = 0;
                if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 {
                    return Err("WinHttpQueryDataAvailable failed".to_string());
                }
                if avail == 0 {
                    break;
                }
                let to_read = (avail as usize).min(chunk.len()) as DWORD;
                let mut read_now: DWORD = 0;
                if unsafe {
                    WinHttpReadData(
                        req.0,
                        chunk.as_mut_ptr().cast::<c_void>(),
                        to_read,
                        &mut read_now,
                    )
                } == 0
                {
                    return Err("WinHttpReadData failed".to_string());
                }
                if read_now == 0 {
                    break;
                }
                total = total.saturating_add(read_now as u64);
                if total > max_bytes {
                    return Err(format!("download exceeded max size cap ({max_bytes} bytes)"));
                }
                out.write_all(&chunk[..read_now as usize])
                    .map_err(|e| format!("write failed: {e}"))?;
            }
            out.flush().map_err(|e| format!("flush failed: {e}"))?;
            return Ok(total);
        }

        Err("too many redirects".to_string())
    }

    pub fn download_to_file(
        url: &str,
        dest: &Path,
        max_bytes: u64,
        proxy: Option<&ProxyConfig>,
    ) -> Result<u64, String> {
        let mut f = File::create(dest).map_err(|e| format!("create file failed: {e}"))?;
        let res = fetch_to_writer(url, "application/octet-stream", max_bytes, proxy, &mut f);
        if res.is_err() {
            let _ = std::fs::remove_file(dest);
        }
        res
    }
}

#[cfg(windows)]
pub fn fetch_bytes(url: &str, accept: &str, max_bytes: u64, proxy: Option<&ProxyConfig>) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    winhttp_impl::fetch_to_writer(url, accept, max_bytes, proxy, &mut buf)?;
    Ok(buf)
}

#[cfg(windows)]
pub fn download_file(url: &str, dest: &Path, max_bytes: u64, proxy: Option<&ProxyConfig>) -> Result<u64, String> {
    winhttp_impl::download_to_file(url, dest, max_bytes, proxy)
}

#[cfg(not(windows))]
pub fn fetch_bytes(_url: &str, _accept: &str, _max_bytes: u64, _proxy: Option<&ProxyConfig>) -> Result<Vec<u8>, String> {
    Err("WinHTTP client is Windows-only".to_string())
}

#[cfg(not(windows))]
pub fn download_file(_url: &str, _dest: &Path, _max_bytes: u64, _proxy: Option<&ProxyConfig>) -> Result<u64, String> {
    Err("WinHTTP client is Windows-only".to_string())
}
