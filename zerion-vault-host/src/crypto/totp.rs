use crate::error::{ZerionError, ZerionResult};
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha1::Sha1;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, Serialize)]
pub struct TotpCode {
    pub code: String,
    pub remaining_secs: u64,
    pub period_secs: u64,
}

fn decode_base32(input: &str) -> ZerionResult<Zeroizing<Vec<u8>>> {
    let cleaned = Zeroizing::new(
        input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
            .map(|c| c.to_ascii_uppercase())
            .collect::<String>(),
    );

    if cleaned.is_empty() {
        return Err(ZerionError::Crypto("empty totp secret".to_string()));
    }

    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    let mut out = Zeroizing::new(Vec::with_capacity(cleaned.len() * 5 / 8));

    for ch in cleaned.chars() {
        let val = match ch {
            'A'..='Z' => (ch as u8 - b'A') as u32,
            '2'..='7' => (ch as u8 - b'2' + 26) as u32,
            _ => return Err(ZerionError::Crypto("invalid base32 character".to_string())),
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }

    Ok(out)
}

pub fn generate_totp_at(secret_b32: &str, unix_secs: u64, period: u64) -> ZerionResult<TotpCode> {
    let key = decode_base32(secret_b32)?;
    let counter = unix_secs / period;
    let mut mac =
        HmacSha1::new_from_slice(&key).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[19] & 0x0f) as usize;
    let binary = (((hash[offset] & 0x7f) as u32) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    let otp = binary % 1_000_000;
    Ok(TotpCode {
        code: format!("{:06}", otp),
        remaining_secs: period - (unix_secs % period),
        period_secs: period,
    })
}

pub fn generate_totp_now(secret_b32: &str) -> ZerionResult<TotpCode> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    generate_totp_at(secret_b32, now, 30)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vector_matches() {
        let code = generate_totp_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59, 30).unwrap();
        assert_eq!(code.code, "287082");
    }
}
