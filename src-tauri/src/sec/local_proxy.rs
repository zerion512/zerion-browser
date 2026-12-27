use crate::config::SecSettings;
use crate::extensions::ublock::UBLOCK_ID;
use crate::sec::dns_privacy::resolve_doh;
use crate::sec::cookie_guard::{append_privacy_headers_flags, harden_set_cookie_header, should_strip_request_header, should_strip_response_header};
use crate::sec::network_audit::push_audit_event;
use crate::sec::threat_intel::{is_cryptominer_host, is_cryptominer_path};
use crate::sec::privacy_engine::ZERION_UNIFORM_UA;
use crate::sec::tracker_list::{is_host_blocked, is_tracking_pixel_path};
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify};
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const DNS_CACHE_TTL_SECS: u64 = 600;
const CONNECT_TIMEOUT_SECS: u64 = 5;
const RELAY_BUF_SIZE: usize = 262144;

static DNS_INFLIGHT: OnceLock<Mutex<HashMap<String, Arc<Notify>>>> = OnceLock::new();
static LAST_SHIELD_EMIT_MS: AtomicU64 = AtomicU64::new(0);
static POLICY_CACHE: OnceLock<std::sync::RwLock<Option<(Arc<ProxyPolicy>, bool)>>> =
    OnceLock::new();

pub fn invalidate_proxy_policy_cache() {
    if let Some(lock) = POLICY_CACHE.get() {
        if let Ok(mut g) = lock.write() {
            *g = None;
        }
    }
}

#[derive(Clone)]
struct ProxyPolicy {
    socks5_proxy: String,
    doh_provider: String,
    custom_blocklist: Vec<String>,
    strict_port_firewall: bool,
    block_cryptominers: bool,
    block_trackers: bool,
    block_punycode_homographs: bool,
    block_lan_ssrf: bool,
    doh_for_tabs: bool,
    doh_killswitch: bool,
    strict_https_only: bool,
    force_https: bool,
    strip_referer: bool,
    spoof_fingerprint: bool,
    block_ipv6_leaks: bool,
    clamp_cookie_lifetime: bool,
    privacy_mode: String,
}

impl From<&SecSettings> for ProxyPolicy {
    fn from(s: &SecSettings) -> Self {
        let enforced = crate::sec::privacy_engine::normalize_privacy_settings(s);
        Self {
            socks5_proxy: enforced.socks5_proxy,
            doh_provider: enforced.doh_provider,
            custom_blocklist: enforced.custom_blocklist,
            strict_port_firewall: enforced.strict_port_firewall,
            block_cryptominers: enforced.block_cryptominers,
            block_trackers: enforced.block_trackers,
            block_punycode_homographs: enforced.block_punycode_homographs,
            block_lan_ssrf: enforced.block_lan_ssrf,
            doh_for_tabs: enforced.doh_for_tabs,
            doh_killswitch: enforced.doh_killswitch,
            strict_https_only: enforced.strict_https_only,
            force_https: enforced.force_https,
            strip_referer: enforced.strip_referer,
            spoof_fingerprint: enforced.spoof_fingerprint,
            block_ipv6_leaks: enforced.block_ipv6_leaks,
            clamp_cookie_lifetime: enforced.clamp_cookie_lifetime,
            privacy_mode: enforced.privacy_mode,
        }
    }
}

fn inflight_dns_map() -> &'static Mutex<HashMap<String, Arc<Notify>>> {
    DNS_INFLIGHT.get_or_init(|| Mutex::new(HashMap::new()))
}

const HSTS_PRELOAD_HOSTS: &[&str] = &[
    "google.com",
    "youtube.com",
    "gmail.com",
    "github.com",
    "gitlab.com",
    "cloudflare.com",
    "proton.me",
    "protonmail.com",
    "paypal.com",
    "stripe.com",
    "discord.com",
    "signal.org",
    "duckduckgo.com",
    "wikipedia.org",
    "coinbase.com",
    "binance.com",
    "kraken.com",
    "wise.com",
    "n26.com",
    "revolut.com",
    "ing.de",
    "dkb.de",
    "comdirect.de",
    "sparkasse.de",
    "chase.com",
    "bankofamerica.com",
    "apple.com",
    "microsoft.com",
];

#[derive(Debug, Clone, Serialize)]
pub struct ExitCheckResult {
    pub ok: bool,
    pub ip: String,
    pub country: String,
    pub city: String,
    pub via_proxy: bool,
    pub error: String,
}

#[derive(Debug, Deserialize)]
struct IpWhoPayload {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    city: String,
}

#[derive(Debug, Deserialize)]
struct IpifyPayload {
    #[serde(default)]
    ip: String,
}

static HSTS_PRELOAD_SET: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();

fn is_hsts_preloaded(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    let set = HSTS_PRELOAD_SET.get_or_init(|| HSTS_PRELOAD_HOSTS.iter().copied().collect());
    let mut slice = h.as_str();
    loop {
        if set.contains(slice) {
            return true;
        }
        match slice.find('.') {
            Some(idx) => slice = &slice[idx + 1..],
            None => return false,
        }
    }
}

fn is_loopback_proxy(proxy_raw: &str) -> bool {
    let Ok(u) = parse_proxy_url(proxy_raw) else {
        return false;
    };
    let Some(h) = u.host_str() else {
        return false;
    };
    let low = h.to_ascii_lowercase();
    low == "127.0.0.1" || low == "localhost" || low == "::1"
}

pub async fn verify_exit_connection(local_proxy_port: u16, proxy_raw: &str) -> ExitCheckResult {
    let via_proxy = !proxy_raw.trim().is_empty();

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .https_only(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .user_agent(ZERION_UNIFORM_UA);

    if local_proxy_port > 0 {
        if let Ok(p) = reqwest::Proxy::all(format!("http://127.0.0.1:{}", local_proxy_port)) {
            builder = builder.proxy(p);
        }
    }

    let Ok(client) = builder.build() else {
        return ExitCheckResult {
            ok: false,
            ip: String::new(),
            country: String::new(),
            city: String::new(),
            via_proxy,
            error: "Client init failed".to_string(),
        };
    };

    if let Ok(resp) = client.get("https://ipwho.is/").send().await {
        if let Ok(data) = resp.json::<IpWhoPayload>().await {
            if !data.ip.is_empty() {
                return ExitCheckResult {
                    ok: true,
                    ip: data.ip,
                    country: data.country,
                    city: data.city,
                    via_proxy,
                    error: String::new(),
                };
            }
        }
    }

    match client.get("https://api.ipify.org?format=json").send().await {
        Ok(resp) => match resp.json::<IpifyPayload>().await {
            Ok(data) if !data.ip.is_empty() => ExitCheckResult {
                ok: true,
                ip: data.ip,
                country: String::new(),
                city: String::new(),
                via_proxy,
                error: String::new(),
            },
            _ => ExitCheckResult {
                ok: false,
                ip: String::new(),
                country: String::new(),
                city: String::new(),
                via_proxy,
                error: "Invalid IP response".to_string(),
            },
        },
        Err(e) => ExitCheckResult {
            ok: false,
            ip: String::new(),
            country: String::new(),
            city: String::new(),
            via_proxy,
            error: format!("Proxy unreachable: {}", e),
        },
    }
}

pub fn spawn_local_security_proxy(app: AppHandle) -> Result<u16, String> {
    let std_listener =
        StdTcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("proxy bind failed: {}", e))?;
    let port = std_listener
        .local_addr()
        .map_err(|e| format!("proxy addr failed: {}", e))?
        .port();
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("proxy nonblocking failed: {}", e))?;

    if let Some(st) = app.try_state::<AppState>() {
        st.local_proxy_port.store(port, Ordering::Relaxed);
        if let Ok(mut p) = st.posture.write() {
            p.local_proxy_active = true;
            p.local_proxy_port = port;
            if let Ok(s) = st.settings.read() {
                p.doh_engine_active = s.doh_for_tabs;
                p.doh_killswitch_active = s.doh_killswitch;
                p.port_firewall_active = s.strict_port_firewall;
                p.ssrf_guard_active = s.block_lan_ssrf;
                p.socks5_tunnel_active = !s.socks5_proxy.trim().is_empty();
                p.ultra_anti_fp_active = s.ultra_anti_fingerprint;
                p.wasm_blocked = s.block_wasm;
            }
        }
    }

    let warm_app = app.clone();
    tauri::async_runtime::spawn(async move {
        let warm_cfg = warm_app.try_state::<AppState>().and_then(|st| {
            st.settings.read().ok().map(|s| {
                (
                    s.doh_for_tabs,
                    s.socks5_proxy.trim().is_empty(),
                    s.doh_provider.clone(),
                    !s.block_ipv6_leaks,
                )
            })
        });
        if let Some((true, true, provider, allow_ipv6)) = warm_cfg {
            let _ = resolve_via_doh_cached(&warm_app, "duckduckgo.com", &provider, false, allow_ipv6).await;
        }
    });

    tauri::async_runtime::spawn(async move {
        let Ok(listener) = TcpListener::from_std(std_listener) else {
            return;
        };
        loop {
            match listener.accept().await {
                Ok((stream, _peer)) => {
                    let app_clone = app.clone();
                    tauri::async_runtime::spawn(async move {
                        let _ = handle_client(stream, app_clone).await;
                    });
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    });

    Ok(port)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn is_local_hostname(host: &str) -> bool {
    let h = host
        .trim()
        .trim_matches('[')
        .trim_matches(']')
        .to_ascii_lowercase();
    h == "localhost" || h.ends_with(".localhost") || h == "127.0.0.1" || h == "::1"
}

fn is_allowed_web_port(port: u16) -> bool {
    matches!(port, 80 | 443 | 8080 | 8443)
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            if segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
                let v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_private_v4(v4);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((segs[0] & 0xfe00) == 0xfc00)
                || ((segs[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4 == Ipv4Addr::new(169, 254, 169, 254),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            segs[0..5] == [0, 0, 0, 0, 0]
                && segs[5] == 0xffff
                && segs[6] == 0xa9fe
                && segs[7] == 0xa9fe
        }
    }
}

fn parse_connect_authority(target: &str) -> Option<(String, u16)> {
    let trimmed = target.trim();
    if trimmed.starts_with('[') {
        let close = trimmed.find(']')?;
        let host = trimmed[1..close].to_string();
        let port = trimmed[close + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(443);
        Some((host, port))
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        let port = p.parse::<u16>().ok()?;
        if h.is_empty() {
            return None;
        }
        Some((h.to_string(), port))
    } else if !trimmed.is_empty() {
        Some((trimmed.to_string(), 443))
    } else {
        None
    }
}

fn now_millis_monotonic() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

fn record_block(app: &AppHandle, kind: &str, host: &str, detail: &str) {
    if let Some(st) = app.try_state::<AppState>() {
        let total = st.inc_blocked();
        if let Ok(mut rt) = st.browser.try_write() {
            push_audit_event(&mut rt.audit_log, kind, host.to_string(), detail.to_string());
        }
        let now_ms = now_millis_monotonic();
        let prev = LAST_SHIELD_EMIT_MS.load(Ordering::Relaxed);
        if now_ms.saturating_sub(prev) >= 220
            && LAST_SHIELD_EMIT_MS
                .compare_exchange(prev, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let _ = app.emit("zerion://shield-hit", total);
        }
    }
}

fn record_event(app: &AppHandle, kind: &str, host: &str, detail: &str) {
    if let Some(st) = app.try_state::<AppState>() {
        if let Ok(mut rt) = st.browser.try_write() {
            push_audit_event(&mut rt.audit_log, kind, host.to_string(), detail.to_string());
        }
    }
}

fn load_runtime_policy(app: &AppHandle) -> (Arc<ProxyPolicy>, bool, Option<tokio::sync::watch::Receiver<u64>>) {
    let cache = POLICY_CACHE.get_or_init(|| std::sync::RwLock::new(None));
    let epoch_rx = app
        .try_state::<AppState>()
        .map(|st| st.proxy_epoch.subscribe());
    if let Ok(g) = cache.read() {
        if let Some((ref pol, ubo)) = *g {
            return (pol.clone(), ubo, epoch_rx);
        }
    }
    if let Some(st) = app.try_state::<AppState>() {
        let pol = Arc::new(
            st.settings
                .read()
                .map(|s| ProxyPolicy::from(&*s))
                .unwrap_or_else(|_| ProxyPolicy::from(&SecSettings::default())),
        );
        let ublock_on = st
            .extensions
            .read()
            .ok()
            .and_then(|exts| exts.iter().find(|e| e.id == UBLOCK_ID).map(|e| e.enabled))
            .unwrap_or(true);
        if let Ok(mut g) = cache.write() {
            *g = Some((pol.clone(), ublock_on));
        }
        (pol, ublock_on, epoch_rx)
    } else {
        (Arc::new(ProxyPolicy::from(&SecSettings::default())), true, None)
    }
}

fn check_host_and_port_policy(
    app: &AppHandle,
    host: &str,
    port: u16,
    settings: &ProxyPolicy,
    ublock_on: bool,
) -> Option<&'static str> {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return Some("Invalid host");
    }
    if settings.strict_port_firewall && !is_local_hostname(&clean) && !is_allowed_web_port(port) {
        record_block(
            app,
            "PORT_BLOCKED",
            &format!("{}:{}", clean, port),
            "Non-web port blocked",
        );
        return Some("Blocked non-web port");
    }
    if settings.block_cryptominers && is_cryptominer_host(&clean) {
        record_block(app, "MINER_BLOCKED", &clean, "Cryptominer blocked");
        return Some("Blocked cryptominer");
    }
    if settings.block_trackers && ublock_on && is_host_blocked(&clean, &settings.custom_blocklist) {
        record_block(app, "BLOCKED", &clean, "Tracker blocked");
        return Some("Blocked tracker");
    }
    if settings.block_punycode_homographs && clean.contains("xn--") {
        record_block(app, "PHISH_BLOCKED", &clean, "Punycode domain blocked");
        return Some("Blocked IDN homograph");
    }
    if let Ok(ip) = clean.trim_matches('[').trim_matches(']').parse::<IpAddr>() {
        if settings.block_lan_ssrf && is_cloud_metadata_ip(ip) {
            record_block(app, "SSRF_BLOCKED", &clean, "Metadata IP blocked");
            return Some("Blocked metadata endpoint");
        }
        if settings.block_ipv6_leaks && ip.is_ipv6() && !ip.is_loopback() {
            record_block(app, "IPV6_BLOCKED", &clean, "IPv6 literal blocked");
            return Some("Blocked IPv6 leak");
        }
        if settings.block_lan_ssrf && is_private_or_reserved_ip(ip) && !ip.is_loopback() {
            record_block(app, "SSRF_BLOCKED", &clean, "Private IP blocked");
            return Some("Blocked private IP");
        }
    }
    None
}

fn parse_proxy_url(proxy_raw: &str) -> Result<Url, String> {
    let normalized = if proxy_raw.contains("://") {
        proxy_raw.trim().to_string()
    } else {
        format!("socks5h://{}", proxy_raw.trim())
    };
    Url::parse(&normalized).map_err(|e| format!("bad proxy url: {}", e))
}

async fn http_connect_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    parsed: &Url,
    host: &str,
    port: u16,
) -> Result<(), String> {
    let mut req = format!("CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n", host, port, host, port);
    if !parsed.username().is_empty() || parsed.password().is_some() {
        use base64::Engine;
        let cred = format!("{}:{}", parsed.username(), parsed.password().unwrap_or(""));
        let enc = base64::engine::general_purpose::STANDARD.encode(cred.as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", enc));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut resp_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 256];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .map_err(|_| "http proxy timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("http proxy closed".to_string());
        }
        resp_buf.extend_from_slice(&tmp[..n]);
        if find_header_end(&resp_buf).is_some() {
            break;
        }
        if resp_buf.len() > 8192 {
            return Err("http proxy response too large".to_string());
        }
    }

    let first_line = String::from_utf8_lossy(&resp_buf);
    let status_ok = first_line
        .lines()
        .next()
        .map(|l| l.contains(" 200 "))
        .unwrap_or(false);
    if !status_ok {
        return Err("http proxy rejected CONNECT".to_string());
    }
    Ok(())
}

async fn socks5_handshake_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    parsed: &Url,
    host: &str,
    port: u16,
) -> Result<(), String> {
    let has_auth = !parsed.username().is_empty() || parsed.password().is_some();
    if has_auth {
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .await
            .map_err(|e| e.to_string())?;
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| e.to_string())?;
    }

    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .await
        .map_err(|e| e.to_string())?;
    if method_resp[0] != 0x05 {
        return Err("invalid socks5 version".to_string());
    }

    if method_resp[1] == 0x02 {
        let user = parsed.username().as_bytes();
        let pass = parsed.password().unwrap_or("").as_bytes();
        if user.len() > 255 || pass.len() > 255 {
            return Err("socks5 credentials too long".to_string());
        }
        let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
        auth.push(0x01);
        auth.push(user.len() as u8);
        auth.extend_from_slice(user);
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass);
        stream.write_all(&auth).await.map_err(|e| e.to_string())?;
        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .await
            .map_err(|e| e.to_string())?;
        if auth_resp[1] != 0x00 {
            return Err("socks5 auth rejected".to_string());
        }
    } else if method_resp[1] != 0x00 {
        return Err("socks5 no acceptable auth".to_string());
    }

    let mut req = Vec::with_capacity(7 + host.len());
    req.push(0x05);
    req.push(0x01);
    req.push(0x00);

    let stripped_ip = host.trim_matches('[').trim_matches(']');
    if let Ok(ip) = stripped_ip.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let hb = host.as_bytes();
        if hb.is_empty() || hb.len() > 255 {
            return Err("invalid target host length".to_string());
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await.map_err(|e| e.to_string())?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| e.to_string())?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!("socks5 connect rejected: {}", hdr[1]));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await.map_err(|e| e.to_string())?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await.map_err(|e| e.to_string())?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| e.to_string())?;
            let mut skip = vec![0u8; len_buf[0] as usize + 2];
            stream.read_exact(&mut skip).await.map_err(|e| e.to_string())?;
        }
        _ => return Err("socks5 unknown atyp".to_string()),
    }
    Ok(())
}

async fn connect_via_custom_proxy(
    proxy_raw: &str,
    host: &str,
    port: u16,
) -> Result<TcpStream, String> {
    let parsed = parse_proxy_url(proxy_raw)?;
    let p_host = parsed
        .host_str()
        .ok_or_else(|| "proxy missing host".to_string())?;
    let default_port = if matches!(parsed.scheme(), "http" | "https") {
        8080
    } else {
        1080
    };
    let p_port = parsed.port().unwrap_or(default_port);

    let mut stream = tokio::time::timeout(
        Duration::from_secs(CONNECT_TIMEOUT_SECS),
        TcpStream::connect((p_host, p_port)),
    )
    .await
    .map_err(|_| "proxy connect timeout".to_string())?
    .map_err(|e| format!("proxy connect err: {}", e))?;

    let _ = stream.set_nodelay(true);
    if matches!(parsed.scheme(), "http" | "https") {
        http_connect_on_stream(&mut stream, &parsed, host, port).await?;
    } else {
        tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            socks5_handshake_on_stream(&mut stream, &parsed, host, port),
        )
        .await
        .map_err(|_| "socks5 handshake timeout".to_string())??;
    }
    Ok(stream)
}

async fn query_doh_ips(
    host: &str,
    provider: &str,
    timeout_ms: u64,
    allow_ipv6: bool,
) -> (Vec<IpAddr>, u64) {
    let mut found: Vec<IpAddr> = Vec::new();
    let mut min_ttl: u64 = DNS_CACHE_TTL_SECS;
    let dur = Duration::from_millis(timeout_ms);

    let a_result = tokio::time::timeout(dur, resolve_doh(host, "A", provider, "")).await;
    if let Ok(Ok(res)) = a_result {
        for rec in res.records {
            if let Ok(ip) = rec.data.trim().parse::<IpAddr>() {
                if ip.is_ipv4() {
                    found.push(ip);
                    if rec.ttl > 0 {
                        min_ttl = min_ttl.min(rec.ttl as u64);
                    }
                }
            }
        }
        if !found.is_empty() || !allow_ipv6 {
            return (found, min_ttl);
        }
        if let Ok(Ok(res6)) = tokio::time::timeout(dur, resolve_doh(host, "AAAA", provider, "")).await {
            for rec in res6.records {
                if let Ok(ip) = rec.data.trim().parse::<IpAddr>() {
                    if ip.is_ipv6() {
                        found.push(ip);
                        if rec.ttl > 0 {
                            min_ttl = min_ttl.min(rec.ttl as u64);
                        }
                    }
                }
            }
        }
    }

    (found, min_ttl)
}

fn read_dns_cache(app: &AppHandle, key: &str) -> Option<Vec<IpAddr>> {
    let st = app.try_state::<AppState>()?;
    let cache = st.dns_cache.read().ok()?;
    let (ips, exp) = cache.get(key)?;
    if Instant::now() < *exp && !ips.is_empty() {
        Some(ips.clone())
    } else {
        None
    }
}

fn write_dns_cache(app: &AppHandle, key: String, ips: Vec<IpAddr>, ttl: u64) {
    if ips.is_empty() {
        return;
    }
    if let Some(st) = app.try_state::<AppState>() {
        if let Ok(mut cache) = st.dns_cache.write() {
            if cache.len() > 4096 {
                let now = Instant::now();
                cache.retain(|_, (_, exp)| *exp > now);
            }
            cache.insert(key, (ips, Instant::now() + Duration::from_secs(ttl.clamp(120, 1800))));
        }
    }
}

async fn resolve_via_doh_cached(
    app: &AppHandle,
    host: &str,
    provider: &str,
    strict_killswitch: bool,
    allow_ipv6: bool,
) -> Option<Vec<IpAddr>> {
    let key = format!("{}:{}:{}", provider, if allow_ipv6 { "6" } else { "4" }, host.to_ascii_lowercase());
    if let Some(cached) = read_dns_cache(app, &key) {
        return Some(cached);
    }

    let (waiter, is_leader) = {
        let mut map = inflight_dns_map().lock().await;
        if let Some(existing) = map.get(&key) {
            (existing.clone(), false)
        } else {
            let n = Arc::new(Notify::new());
            map.insert(key.clone(), n.clone());
            (n, true)
        }
    };

    struct InflightDnsGuard {
        key: String,
        waiter: Arc<Notify>,
        active: bool,
    }
    impl Drop for InflightDnsGuard {
        fn drop(&mut self) {
            if !self.active {
                return;
            }
            if let Ok(mut map) = inflight_dns_map().try_lock() {
                map.remove(&self.key);
                drop(map);
                self.waiter.notify_waiters();
            } else {
                let k = std::mem::take(&mut self.key);
                let w = self.waiter.clone();
                tauri::async_runtime::spawn(async move {
                    let mut map = inflight_dns_map().lock().await;
                    map.remove(&k);
                    drop(map);
                    w.notify_waiters();
                });
            }
        }
    }

    if !is_leader {
        let wait_ms = if strict_killswitch { 2000 } else { 550 };
        let _ = tokio::time::timeout(Duration::from_millis(wait_ms), waiter.notified()).await;
        if let Some(cached) = read_dns_cache(app, &key) {
            return Some(cached);
        }
        return None;
    }

    let mut guard = InflightDnsGuard {
        key: key.clone(),
        waiter: waiter.clone(),
        active: true,
    };

    let timeout_ms = if strict_killswitch { 2200 } else { 900 };
    let mut found: Vec<IpAddr> = Vec::new();
    let mut min_ttl: u64 = DNS_CACHE_TTL_SECS;

    let (ips, ttl) = query_doh_ips(host, provider, timeout_ms, allow_ipv6).await;
    if !ips.is_empty() {
        found = ips;
        min_ttl = ttl;
    } else {
        let fallbacks: [&str; 2] = if provider == "quad9" {
            ["cloudflare", "mullvad"]
        } else if provider == "cloudflare" {
            ["quad9", "mullvad"]
        } else {
            ["quad9", "cloudflare"]
        };
        let fb_timeout = if strict_killswitch { 2200 } else { 1400 };
        for fb in fallbacks {
            let (ips2, ttl2) = query_doh_ips(host, fb, fb_timeout, allow_ipv6).await;
            if !ips2.is_empty() {
                found = ips2;
                min_ttl = ttl2;
                break;
            }
        }
    }

    if !found.is_empty() {
        write_dns_cache(app, key.clone(), found.clone(), min_ttl);
    }

    {
        let mut map = inflight_dns_map().lock().await;
        map.remove(&key);
    }
    waiter.notify_waiters();
    guard.active = false;

    if found.is_empty() { None } else { Some(found) }
}

async fn lookup_sys_cached(app: &AppHandle, clean: &str, port: u16) -> Vec<IpAddr> {
    let sys_key = format!("sys:{}", clean.to_ascii_lowercase());
    if let Some(cached) = read_dns_cache(app, &sys_key) {
        return cached;
    }
    let mut out = Vec::new();
    if let Ok(Ok(addrs)) = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((clean, port)),
    )
    .await
    {
        for sa in addrs {
            out.push(sa.ip());
        }
        if !out.is_empty() {
            out.sort_by_key(|ip| if ip.is_ipv4() { 0u8 } else { 1u8 });
            write_dns_cache(app, sys_key, out.clone(), 300);
        }
    }
    out
}

async fn connect_upstream(
    app: &AppHandle,
    host: &str,
    port: u16,
    settings: &ProxyPolicy,
) -> Result<TcpStream, String> {
    if !settings.socks5_proxy.trim().is_empty() {
        match connect_via_custom_proxy(&settings.socks5_proxy, host, port).await {
            Ok(s) => return Ok(s),
            Err(e) => {
                record_block(app, "PROXY_BLOCKED", host, "Proxy offline (fail-closed)");
                return Err(e);
            }
        }
    }

    let clean = host.trim().trim_matches('[').trim_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        if settings.block_lan_ssrf && is_cloud_metadata_ip(ip) {
            record_block(app, "SSRF_BLOCKED", clean, "Metadata IP blocked");
            return Err("ssrf blocked".to_string());
        }
        let addr = SocketAddr::new(ip, port);
        let stream = tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            TcpStream::connect(addr),
        )
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    if is_local_hostname(clean) {
        let local_ip = if clean == "::1" {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let addr = SocketAddr::new(local_ip, port);
        let stream = tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            TcpStream::connect(addr),
        )
        .await
        .map_err(|_| "local connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let allow_ipv6 = !settings.block_ipv6_leaks;
    let mut candidate_ips: Vec<IpAddr> = if settings.doh_for_tabs {
        if let Some(ips) =
            resolve_via_doh_cached(app, clean, &settings.doh_provider, settings.doh_killswitch, allow_ipv6)
                .await
        {
            ips
        } else {
            record_block(app, "DNS_BLOCKED", clean, "DoH fail-closed");
            return Err("doh fail-closed".to_string());
        }
    } else {
        lookup_sys_cached(app, clean, port).await
    };

    if settings.block_ipv6_leaks {
        let had_any = !candidate_ips.is_empty();
        candidate_ips.retain(|ip| ip.is_ipv4());
        if had_any && candidate_ips.is_empty() {
            record_block(app, "IPV6_BLOCKED", clean, "IPv6-only target blocked");
            return Err("ipv6 leak blocked".to_string());
        }
    }

    if candidate_ips.is_empty() {
        return Err("dns resolution failed".to_string());
    }

    if settings.block_lan_ssrf {
        let had_any = !candidate_ips.is_empty();
        candidate_ips.retain(|ip| !is_private_or_reserved_ip(*ip));
        if had_any && candidate_ips.is_empty() {
            record_block(app, "SSRF_BLOCKED", clean, "DNS rebinding blocked");
            return Err("dns rebinding blocked".to_string());
        }
    }

    candidate_ips.sort_by_key(|ip| if ip.is_ipv4() { 0u8 } else { 1u8 });
    let targets: Vec<SocketAddr> = candidate_ips
        .into_iter()
        .take(3)
        .map(|ip| SocketAddr::new(ip, port))
        .collect();

    if targets.len() == 1 {
        let stream = tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            TcpStream::connect(targets[0]),
        )
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let first_addr = targets[0];
    let second_addr = targets[1];
    let first_fut = async move {
        tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            TcpStream::connect(first_addr),
        )
        .await
    };
    let second_fut = async move {
        tokio::time::sleep(Duration::from_millis(110)).await;
        tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            TcpStream::connect(second_addr),
        )
        .await
    };
    tokio::pin!(first_fut);
    tokio::pin!(second_fut);

    let mut last_err = "connect failed".to_string();
    tokio::select! {
        r1 = &mut first_fut => {
            if let Ok(Ok(stream)) = r1 {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            if let Ok(Err(e)) = r1 {
                last_err = e.to_string();
            }
            if let Ok(Ok(stream)) = second_fut.await {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
        }
        r2 = &mut second_fut => {
            if let Ok(Ok(stream)) = r2 {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            if let Ok(Ok(stream)) = first_fut.await {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
        }
    }

    if let Some(&third_addr) = targets.get(2) {
        if let Ok(Ok(stream)) = tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            TcpStream::connect(third_addr),
        )
        .await
        {
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
    }

    Err(last_err)
}

async fn write_error_response(client: &mut TcpStream, code: u16, reason: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        code,
        reason,
        body.len(),
        body
    );
    let _ = client.write_all(resp.as_bytes()).await;
    let _ = client.shutdown().await;
}

fn is_same_site_referer(referer_line: &str, target_host: &str) -> bool {
    let Some((_, val)) = referer_line.split_once(':') else {
        return false;
    };
    let Ok(ref_url) = Url::parse(val.trim()) else {
        return false;
    };
    let Some(ref_host) = ref_url.host_str() else {
        return false;
    };
    let rh = ref_host.to_ascii_lowercase();
    let th = target_host.to_ascii_lowercase();
    rh == th
        || (rh.len() > th.len() && rh.ends_with(&th) && rh.as_bytes()[rh.len() - th.len() - 1] == b'.')
        || (th.len() > rh.len() && th.ends_with(&rh) && th.as_bytes()[th.len() - rh.len() - 1] == b'.')
}

async fn relay_until_epoch(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    epoch_rx: Option<tokio::sync::watch::Receiver<u64>>,
) {
    if let Some(mut rx) = epoch_rx {
        let switched = tokio::select! {
            _ = tokio::io::copy_bidirectional_with_sizes(client, upstream, RELAY_BUF_SIZE, RELAY_BUF_SIZE) => false,
            _ = rx.changed() => true,
        };
        if switched {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
    } else {
        let _ = tokio::io::copy_bidirectional_with_sizes(client, upstream, RELAY_BUF_SIZE, RELAY_BUF_SIZE).await;
    }
}

async fn handle_client(mut client: TcpStream, app: AppHandle) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];

    let header_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(15), client.read(&mut tmp))
            .await
            .map_err(|_| "read timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            write_error_response(
                &mut client,
                431,
                "Request Header Fields Too Large",
                "Header limit",
            )
            .await;
            return Ok(());
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let trailing = &buf[header_end..];
    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    let (settings, ublock_on, epoch_rx) = load_runtime_policy(&app);

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_connect_authority(target) else {
            write_error_response(&mut client, 400, "Bad Request", "Bad CONNECT target").await;
            return Ok(());
        };

        if let Some(msg) = check_host_and_port_policy(&app, &host, port, &settings, ublock_on) {
            write_error_response(&mut client, 403, "Forbidden", msg).await;
            return Ok(());
        }

        let mut upstream = match connect_upstream(&app, &host, port, &settings).await {
            Ok(s) => s,
            Err(e) => {
                write_error_response(&mut client, 502, "Bad Gateway", &e).await;
                return Ok(());
            }
        };

        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Zerion\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;

        if !trailing.is_empty() {
            let _ = upstream.write_all(trailing).await;
        }

        relay_until_epoch(&mut client, &mut upstream, epoch_rx).await;
        return Ok(());
    }

    let Ok(parsed_url) = Url::parse(target) else {
        write_error_response(&mut client, 400, "Bad Request", "Expected absolute URL").await;
        return Ok(());
    };
    let Some(host) = parsed_url.host_str().map(|s| s.to_string()) else {
        write_error_response(&mut client, 400, "Bad Request", "Missing host").await;
        return Ok(());
    };
    let port = parsed_url.port_or_known_default().unwrap_or(80);

    if settings.block_cryptominers && is_cryptominer_path(parsed_url.path()) {
        record_block(&app, "MINER_BLOCKED", &host, "Cryptominer script blocked");
        write_error_response(&mut client, 403, "Forbidden", "Blocked cryptominer script").await;
        return Ok(());
    }
    let path_and_query_check = match parsed_url.query() {
        Some(q) => format!("{}?{}", parsed_url.path(), q),
        None => parsed_url.path().to_string(),
    };
    if settings.block_trackers && ublock_on && is_tracking_pixel_path(&path_and_query_check) {
        record_block(&app, "PIXEL_BLOCKED", &host, "Tracking pixel blocked");
        write_error_response(&mut client, 403, "Forbidden", "Blocked tracking pixel").await;
        return Ok(());
    }
    if let Some(msg) = check_host_and_port_policy(&app, &host, port, &settings, ublock_on) {
        write_error_response(&mut client, 403, "Forbidden", msg).await;
        return Ok(());
    }

    let is_onion = host.to_ascii_lowercase().ends_with(".onion");
    if parsed_url.scheme() == "http" && !is_local_hostname(&host) && !is_onion {
        let external_proxy =
            !settings.socks5_proxy.trim().is_empty() && !is_loopback_proxy(&settings.socks5_proxy);
        if settings.strict_https_only && !matches!(method, "GET" | "HEAD") {
            record_block(&app, "HTTP_BLOCKED", &host, "HTTPS-Only blocked cleartext submit");
            write_error_response(&mut client, 403, "Forbidden", "HTTPS-Only Mode").await;
            return Ok(());
        }
        if settings.strict_https_only || settings.force_https || is_hsts_preloaded(&host) || external_proxy {
            let mut upgraded = parsed_url.clone();
            let _ = upgraded.set_scheme("https");
            let _ = upgraded.set_port(None);
            record_event(&app, "UPGRADED", &host, "Upgraded HTTP to HTTPS");
            let resp = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                upgraded.as_str()
            );
            let _ = client.write_all(resp.as_bytes()).await;
            let _ = client.shutdown().await;
            return Ok(());
        }
    }

    let mut upstream = match connect_upstream(&app, &host, port, &settings).await {
        Ok(s) => s,
        Err(e) => {
            write_error_response(&mut client, 502, "Bad Gateway", &e).await;
            return Ok(());
        }
    };

    let path_and_query = match parsed_url.query() {
        Some(q) => format!("{}?{}", parsed_url.path(), q),
        None => parsed_url.path().to_string(),
    };

    let mut rebuilt = String::with_capacity(head_str.len() + 128);
    rebuilt.push_str(method);
    rebuilt.push(' ');
    rebuilt.push_str(if path_and_query.is_empty() {
        "/"
    } else {
        &path_and_query
    });
    rebuilt.push(' ');
    rebuilt.push_str(version);
    rebuilt.push_str("\r\n");

    let mut has_host = false;
    for header_line in lines {
        if header_line.is_empty() {
            continue;
        }
        let lower = header_line.to_ascii_lowercase();
        if should_strip_request_header(&lower) {
            continue;
        }
        if lower.starts_with("referer:")
            && (settings.strip_referer || !is_same_site_referer(header_line, &host))
        {
            continue;
        }
        if lower.starts_with("host:") {
            has_host = true;
        }
        rebuilt.push_str(header_line);
        rebuilt.push_str("\r\n");
    }

    if !has_host {
        rebuilt.push_str(&format!("Host: {}\r\n", host));
    }
    append_privacy_headers_flags(&mut rebuilt, settings.spoof_fingerprint, settings.force_https);
    rebuilt.push_str("Connection: close\r\n\r\n");

    upstream
        .write_all(rebuilt.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !trailing.is_empty() {
        upstream
            .write_all(trailing)
            .await
            .map_err(|e| e.to_string())?;
    }

    if matches!(method, "GET" | "HEAD" | "DELETE" | "OPTIONS") {
    let mut resp_buf = Vec::with_capacity(4096);
    let mut rtmp = [0u8; 2048];
    let resp_head_end = loop {
        match tokio::time::timeout(Duration::from_secs(15), upstream.read(&mut rtmp)).await {
            Ok(Ok(0)) => break None,
            Ok(Ok(n)) => {
                resp_buf.extend_from_slice(&rtmp[..n]);
                if let Some(end) = find_header_end(&resp_buf) {
                    break Some(end);
                }
                if resp_buf.len() > MAX_HEADER_BYTES {
                    break None;
                }
            }
            _ => break None,
        }
    };

    if let Some(end) = resp_head_end {
        let head_raw = String::from_utf8_lossy(&resp_buf[..end]).to_string();
        if head_raw.starts_with("HTTP/") {
            let strict_ss = settings.privacy_mode == "maximum";
            let mut sanitized = String::with_capacity(head_raw.len() + 64);
            let mut rlines = head_raw.split("\r\n");
            if let Some(status_line) = rlines.next() {
                sanitized.push_str(status_line);
                sanitized.push_str("\r\n");
            }
            for hline in rlines {
                if hline.is_empty() {
                    continue;
                }
                let lower = hline.to_ascii_lowercase();
                if should_strip_response_header(&lower) {
                    continue;
                }
                if lower.starts_with("set-cookie:") && (settings.clamp_cookie_lifetime || strict_ss) {
                    sanitized.push_str(&harden_set_cookie_header(
                        hline,
                        strict_ss,
                        settings.clamp_cookie_lifetime,
                    ));
                    sanitized.push_str("\r\n");
                    continue;
                }
                sanitized.push_str(hline);
                sanitized.push_str("\r\n");
            }
            sanitized.push_str("\r\n");
            let _ = client.write_all(sanitized.as_bytes()).await;
            if end < resp_buf.len() {
                let _ = client.write_all(&resp_buf[end..]).await;
            }
        } else {
            let _ = client.write_all(&resp_buf).await;
        }
    } else if !resp_buf.is_empty() {
        let _ = client.write_all(&resp_buf).await;
    }
    }

    relay_until_epoch(&mut client, &mut upstream, epoch_rx).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_hsts_and_port_policy() {
        assert!(is_private_or_reserved_ip("127.0.0.1".parse().unwrap()));
        assert!(is_private_or_reserved_ip("10.0.0.1".parse().unwrap()));
        assert!(is_private_or_reserved_ip("192.168.1.1".parse().unwrap()));
        assert!(is_private_or_reserved_ip("169.254.169.254".parse().unwrap()));
        assert!(is_hsts_preloaded("github.com"));
        assert!(is_hsts_preloaded("accounts.google.com"));
        assert!(!is_hsts_preloaded("example.invalid"));
        assert!(is_allowed_web_port(443));
        assert!(!is_allowed_web_port(445));
    }
}
