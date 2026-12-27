use crate::error::{ZerionError, ZerionResult};
use serde::Serialize;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use std::time::Duration;

static SHARED_DOH_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn shared_direct_client() -> Result<&'static reqwest::Client, String> {
    if let Some(c) = SHARED_DOH_CLIENT.get() {
        return Ok(c);
    }
    let built = reqwest::Client::builder()
        .https_only(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .timeout(Duration::from_millis(3000))
        .connect_timeout(Duration::from_millis(1500))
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
        "quad9" => ("Quad9", "https://dns.quad9.net/dns-query"),
        "google" => ("Google DoH", "https://dns.google/dns-query"),
        _ => ("Cloudflare 1.1.1.1", "https://cloudflare-dns.com/dns-query"),
    }
}

fn encode_dns_query(domain: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        let bytes = label.as_bytes();
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt
}

fn read_dns_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut idx = start;
    let mut jumped = false;
    let mut next_offset = start;
    let mut hops = 0usize;

    while idx < buf.len() && hops < 64 {
        hops += 1;
        let len = buf[idx];
        if len == 0 {
            if !jumped {
                next_offset = idx + 1;
            }
            return Some((labels.join("."), next_offset));
        }
        if (len & 0xC0) == 0xC0 {
            if idx + 1 >= buf.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[idx + 1] as usize);
            if !jumped {
                next_offset = idx + 2;
                jumped = true;
            }
            idx = ptr;
            continue;
        }
        let llen = len as usize;
        idx += 1;
        if idx + llen > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[idx..idx + llen]).to_string());
        idx += llen;
    }
    None
}

fn parse_dns_response(buf: &[u8]) -> ZerionResult<(u32, Vec<DnsLookupRecord>)> {
    if buf.len() < 12 {
        return Err(ZerionError::Network("dns response too short".to_string()));
    }
    let rcode = (buf[3] & 0x0F) as u32;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = (u16::from_be_bytes([buf[6], buf[7]]) as usize).min(128);

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next_pos) = read_dns_name(buf, pos)
            .ok_or_else(|| ZerionError::Network("malformed dns question".to_string()))?;
        if next_pos + 4 > buf.len() {
            return Err(ZerionError::Network("truncated dns question".to_string()));
        }
        pos = next_pos + 4;
    }

    let mut records = Vec::with_capacity(ancount);
    for _ in 0..ancount {
        let Some((name, next_pos)) = read_dns_name(buf, pos) else {
            break;
        };
        if next_pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[next_pos], buf[next_pos + 1]]);
        let ttl = u32::from_be_bytes([
            buf[next_pos + 4],
            buf[next_pos + 5],
            buf[next_pos + 6],
            buf[next_pos + 7],
        ]);
        let rdlen = u16::from_be_bytes([buf[next_pos + 8], buf[next_pos + 9]]) as usize;
        let rdata_start = next_pos + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > buf.len() {
            break;
        }

        let (rtype_str, data_str) = match rtype {
            1 if rdlen == 4 => (
                "A".to_string(),
                Ipv4Addr::new(
                    buf[rdata_start],
                    buf[rdata_start + 1],
                    buf[rdata_start + 2],
                    buf[rdata_start + 3],
                )
                .to_string(),
            ),
            28 if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[rdata_start..rdata_end]);
                ("AAAA".to_string(), Ipv6Addr::from(octets).to_string())
            }
            5 => {
                let cname = read_dns_name(buf, rdata_start)
                    .map(|(n, _)| n)
                    .unwrap_or_default();
                ("CNAME".to_string(), cname)
            }
            15 if rdlen >= 3 => {
                let pref = u16::from_be_bytes([buf[rdata_start], buf[rdata_start + 1]]);
                let exch = read_dns_name(buf, rdata_start + 2)
                    .map(|(n, _)| n)
                    .unwrap_or_default();
                ("MX".to_string(), format!("{} {}", pref, exch))
            }
            16 => {
                let mut tpos = rdata_start;
                let mut chunks = Vec::new();
                while tpos < rdata_end {
                    let clen = buf[tpos] as usize;
                    tpos += 1;
                    if tpos + clen > rdata_end {
                        break;
                    }
                    chunks.push(String::from_utf8_lossy(&buf[tpos..tpos + clen]).to_string());
                    tpos += clen;
                }
                ("TXT".to_string(), chunks.join(""))
            }
            n => (n.to_string(), hex::encode(&buf[rdata_start..rdata_end])),
        };

        records.push(DnsLookupRecord {
            name,
            record_type: rtype_str,
            ttl,
            data: data_str,
        });
        pos = rdata_end;
    }

    Ok((rcode, records))
}

pub async fn resolve_doh(
    domain: &str,
    record_type: &str,
    provider: &str,
    proxy: &str,
) -> ZerionResult<DnsLookupResult> {
    let cleaned = validate_dns_domain(domain)?;
    let (provider_name, endpoint) = provider_endpoint(provider);
    let qtype: u16 = match record_type.to_ascii_uppercase().as_str() {
        "AAAA" => 28,
        "TXT" => 16,
        "MX" => 15,
        "CNAME" => 5,
        _ => 1,
    };

    let wire = encode_dns_query(&cleaned, qtype);
    let p_trimmed = proxy.trim();

    let res = if p_trimmed.is_empty() {
        let client = shared_direct_client().map_err(ZerionError::Network)?;
        client
            .post(endpoint)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(wire)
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
            .https_only(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .timeout(Duration::from_secs(8))
            .proxy(p)
            .build()
            .map_err(|e| ZerionError::Network(e.to_string()))?;
        client
            .post(endpoint)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(wire)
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

    let bytes = res
        .bytes()
        .await
        .map_err(|e| ZerionError::Network(e.to_string()))?;
    let (status, records) = parse_dns_response(&bytes)?;

    Ok(DnsLookupResult {
        provider: provider_name.to_string(),
        domain: cleaned,
        status,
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

    #[test]
    fn dns_wire_encode_and_parse_roundtrip() {
        let q = encode_dns_query("example.com", 1);
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1;
        resp.extend_from_slice(&[
            0xC0, 0x0C,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x01, 0x2C,
            0x00, 0x04,
            93, 184, 216, 34,
        ]);
        let (rcode, recs) = parse_dns_response(&resp).unwrap();
        assert_eq!(rcode, 0);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].name, "example.com");
        assert_eq!(recs[0].record_type, "A");
        assert_eq!(recs[0].data, "93.184.216.34");
        assert_eq!(recs[0].ttl, 300);
    }
}
