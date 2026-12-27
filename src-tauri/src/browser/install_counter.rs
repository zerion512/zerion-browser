use crate::config::counter_state_path;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_COUNTER_URL: &str = "https://api.zerion.lol/v1/ping";
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CounterState {
    install_id: String,
    registered: bool,
    last_active_day: String,
}

#[derive(Debug, Serialize)]
struct CounterPingPayload<'a> {
    install_id: &'a str,
    version: &'a str,
    platform: &'a str,
    arch: &'a str,
}

pub fn counter_endpoint_url() -> String {
    option_env!("ZERION_COUNTER_URL")
        .unwrap_or(DEFAULT_COUNTER_URL)
        .trim()
        .to_string()
}

pub fn is_valid_install_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn generate_anonymous_install_id() -> String {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let mut hasher = Sha256::new();
    hasher.update(b"zerion-anon-install-v1:");
    hasher.update(&raw);
    hex::encode(hasher.finalize())
}

pub fn utc_day_from_unix_secs(unix_secs: u64) -> String {
    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}", year, m, d)
}

fn today_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    utc_day_from_unix_secs(secs)
}

fn load_or_create_state() -> CounterState {
    let path = counter_state_path();
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<CounterState>(&raw) {
            if is_valid_install_id(&parsed.install_id) {
                return parsed;
            }
        }
    }
    let fresh = CounterState {
        install_id: generate_anonymous_install_id(),
        registered: false,
        last_active_day: String::new(),
    };
    save_state(&fresh);
    fresh
}

fn save_state(state: &CounterState) {
    let path = counter_state_path();
    if let Ok(raw) = serde_json::to_string(state) {
        let _ = std::fs::write(&path, raw);
    }
}

fn build_counter_client(proxy_url: &str) -> Option<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .user_agent(format!("Zerion/{}", APP_VERSION))
        .https_only(true);
    let trimmed = proxy_url.trim();
    if !trimmed.is_empty() {
        let norm = if trimmed.contains("://") {
            trimmed.to_string()
        } else {
            format!("socks5h://{}", trimmed)
        };
        if let Ok(proxy) = reqwest::Proxy::all(&norm) {
            builder = builder.proxy(proxy);
        }
    }
    builder.build().ok()
}

pub async fn report_anonymous_install_ping(proxy_url: &str) -> bool {
    let endpoint = counter_endpoint_url();
    if !endpoint.starts_with("https://") {
        return false;
    }

    let today = today_utc();
    let mut st = tokio::task::spawn_blocking(load_or_create_state)
        .await
        .unwrap_or_else(|_| CounterState {
            install_id: generate_anonymous_install_id(),
            registered: false,
            last_active_day: String::new(),
        });

    if st.registered && st.last_active_day == today {
        return true;
    }

    let Some(client) = build_counter_client(proxy_url) else {
        return false;
    };

    let payload = CounterPingPayload {
        install_id: &st.install_id,
        version: APP_VERSION,
        platform: std::env::consts::OS,
        arch: std::env::consts::ARCH,
    };

    match client.post(&endpoint).json(&payload).send().await {
        Ok(resp) if resp.status().is_success() => {
            st.registered = true;
            st.last_active_day = today;
            let st_save = st.clone();
            let _ = tokio::task::spawn_blocking(move || save_state(&st_save)).await;
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_random_install_id() {
        let a = generate_anonymous_install_id();
        let b = generate_anonymous_install_id();
        assert!(is_valid_install_id(&a));
        assert!(is_valid_install_id(&b));
        assert_ne!(a, b);
        assert!(!is_valid_install_id("short"));
    }

    #[test]
    fn converts_unix_timestamp_to_utc_day() {
        assert_eq!(utc_day_from_unix_secs(0), "1970-01-01");
        assert_eq!(utc_day_from_unix_secs(1_735_689_600), "2025-01-01");
        assert_eq!(utc_day_from_unix_secs(1_798_329_600), "2026-12-27");
    }
}
