use crate::error::{ZerionError, ZerionResult};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use std::time::Duration;

static SHARED_DOH_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn shared_direct_client() -> Result<&'static reqwest::Client, String> {
    if let Some(c) = SHARED_DOH_CLIENT.get() {
        return Ok(c);
    }
    let built = reqwest::Client::builder()
        .timeout(Duration::from_millis(1500))
        .connect_timeout(Duration::from_millis(800))
        .pool_max_idle_per_host(32)
        .pool_idle_timeout(Duration::from_secs(180))
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Some(Duration::from_secs(20)))
        .http2_keep_alive_while_idle(true)
        .tcp_nodelay(true)
        .build()
        .map_err(|e| e.to_string())?;
    let _ = SHARED_DOH_CLIENT.set(built);
    SHARED_DOH_CLIENT
        .get()
        .ok_or_else(|| "client init failed".to_string())
}

#[derive(Debug, Deserialize)]
struct DohRawResponse {
    #[serde(rename = "Status")]
    status: u32,
    #[serde(rename = "Answer")]
    answer: Option<Vec<DohRawAnswer>>,
}

#[derive(Debug, Deserialize)]
struct DohRawAnswer {
    name: String,
    #[serde(rename = "type")]
    record_type: u16,
    #[serde(rename = "TTL")]
    ttl: u32,
    data: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsLookupRecord {
    pub name: String,
    pub record_type: String,
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsLookupResult {
    pub provider: String,
    pub domain: String,
    pub status: u32,
    pub records: Vec<DnsLookupRecord>,
}

pub fn validate_dns_domain(raw: &str) -> ZerionResult<String> {
    let cleaned = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty() || cleaned.len() > 253 {
        return Err(ZerionError::InvalidUrl("invalid domain".to_string()));
    }
    for label in cleaned.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(ZerionError::InvalidUrl("invalid domain".to_string()));
        }
    }
    Ok(cleaned)
}

fn provider_endpoint(provider: &str) -> (&'static str, &'static str) {
    match provider {
        "mullvad" => ("Mullvad DoH", "https://dns.mullvad.net/dns-query"),
        "mullvad_adblock" => ("Mullvad Adblock DoH", "https://adblock.dns.mullvad.net/dns-query"),
        "quad9" => ("Quad9", "https://dns.quad9.net:5053/dns-query"),
        "google" => ("Google DoH", "https://dns.google/resolve"),
        _ => ("Cloudflare 1.1.1.1", "https://cloudflare-dns.com/dns-query"),
    }
}

pub async fn resolve_doh(
    domain: &str,
    record_type: &str,
    provider: &str,
    proxy: &str,
) -> ZerionResult<DnsLookupResult> {
    let cleaned = validate_dns_domain(domain)?;
    let (provider_name, endpoint) = provider_endpoint(provider);
    let rtype = match record_type.to_ascii_uppercase().as_str() {
        "AAAA" => "AAAA",
        "TXT" => "TXT",
        "MX" => "MX",
        "CNAME" => "CNAME",
        _ => "A",
    };

    let url = format!("{}?name={}&type={}", endpoint, cleaned, rtype);
    let p_trimmed = proxy.trim();

    let res = if p_trimmed.is_empty() {
        let client = shared_direct_client().map_err(ZerionError::Network)?;
        client
            .get(&url)
            .header("Accept", "application/dns-json")
            .send()
            .await
            .map_err(|e| ZerionError::Network(e.to_string()))?
    } else {
        let norm = if p_trimmed.contains("://") {
            p_trimmed.to_string()
        } else {
            format!("socks5h://{}", p_trimmed)
        };
        let p = reqwest::Proxy::all(&norm)
            .map_err(|e| ZerionError::Network(e.to_string()))?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .proxy(p)
            .build()
            .map_err(|e| ZerionError::Network(e.to_string()))?;
        client
            .get(&url)
            .header("Accept", "application/dns-json")
            .send()
            .await
            .map_err(|e| ZerionError::Network(e.to_string()))?
    };

    if !res.status().is_success() {
        return Err(ZerionError::Network(format!(
            "dns query returned {}",
            res.status()
        )));
    }

    let parsed: DohRawResponse = res
        .json()
        .await
        .map_err(|e| ZerionError::Network(e.to_string()))?;

    let records = parsed
        .answer
        .unwrap_or_default()
        .into_iter()
        .map(|a| DnsLookupRecord {
            name: a.name,
            record_type: match a.record_type {
                1 => "A".to_string(),
                28 => "AAAA".to_string(),
                5 => "CNAME".to_string(),
                15 => "MX".to_string(),
                16 => "TXT".to_string(),
                n => n.to_string(),
            },
            ttl: a.ttl,
            data: a.data,
        })
        .collect();

    Ok(DnsLookupResult {
        provider: provider_name.to_string(),
        domain: cleaned,
        status: parsed.status,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_domain_validator_blocks_query_injection() {
        assert_eq!(validate_dns_domain("Example.COM.").unwrap(), "example.com");
        assert!(validate_dns_domain("example.com&type=TXT").is_err());
        assert!(validate_dns_domain("evil.com#frag").is_err());
        assert!(validate_dns_domain("evil.com/path").is_err());
        assert!(validate_dns_domain("-bad.com").is_err());
    }
}
