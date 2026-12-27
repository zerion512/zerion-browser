const STRIPPED_REQUEST_HEADERS: &[&str] = &[
    "proxy-connection:",
    "proxy-authorization:",
    "connection:",
    "x-client-data:",
    "x-chrome-connected:",
    "x-chrome-uma-enabled:",
    "x-goog-encode-response-if-executable:",
    "sec-ch-ua",
    "device-memory:",
    "dpr:",
    "viewport-width:",
    "downlink:",
    "ect:",
    "rtt:",
    "save-data:",
    "accept-language:",
];

const STRIPPED_RESPONSE_HEADERS: &[&str] = &[
    "nel:",
    "report-to:",
    "reporting-endpoints:",
    "expect-ct:",
    "server-timing:",
    "x-powered-by:",
    "x-aspnet-version:",
];

pub fn should_strip_request_header(lower_header_line: &str) -> bool {
    STRIPPED_REQUEST_HEADERS
        .iter()
        .any(|prefix| lower_header_line.starts_with(prefix))
}

pub fn should_strip_response_header(lower_header_line: &str) -> bool {
    STRIPPED_RESPONSE_HEADERS
        .iter()
        .any(|prefix| lower_header_line.starts_with(prefix))
}

pub fn append_privacy_headers_flags(out: &mut String, spoof_fingerprint: bool, force_https: bool) {
    if spoof_fingerprint {
        out.push_str("Accept-Language: en-US,en;q=0.9\r\nDNT: 1\r\nSec-GPC: 1\r\n");
    }
    if force_https {
        out.push_str("Upgrade-Insecure-Requests: 1\r\n");
    }
}

pub fn harden_set_cookie_header(
    header_line: &str,
    strict_samesite: bool,
    clamp_lifetime: bool,
) -> String {
    let Some((name, raw_val)) = header_line.split_once(':') else {
        return header_line.to_string();
    };
    let max_secs: u64 = if strict_samesite { 3600 } else { 86400 };
    let mut parts: Vec<String> = Vec::new();
    let mut has_samesite = false;

    for (idx, seg) in raw_val.split(';').enumerate() {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        if idx == 0 {
            parts.push(trimmed.to_string());
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("samesite=") {
            has_samesite = true;
            if strict_samesite {
                parts.push("SameSite=Strict".to_string());
            } else if lower == "samesite=none" {
                parts.push("SameSite=Lax".to_string());
            } else {
                parts.push(trimmed.to_string());
            }
            continue;
        }
        if clamp_lifetime && lower.starts_with("max-age=") {
            if let Some((_, num_s)) = trimmed.split_once('=') {
                if let Ok(v) = num_s.trim().parse::<i64>() {
                    if v > max_secs as i64 {
                        parts.push(format!("Max-Age={}", max_secs));
                        continue;
                    }
                }
            }
        }
        if clamp_lifetime && lower.starts_with("expires=") {
            continue;
        }
        parts.push(trimmed.to_string());
    }

    if !has_samesite {
        parts.push(if strict_samesite {
            "SameSite=Strict".to_string()
        } else {
            "SameSite=Lax".to_string()
        });
    }

    format!("{}: {}", name.trim(), parts.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_client_hints_and_keeps_cache_validators() {
        assert!(should_strip_request_header("sec-ch-ua-platform: \"Windows\""));
        assert!(should_strip_request_header("x-client-data: CIa2yQEI"));
        assert!(!should_strip_request_header("if-none-match: \"abc\""));
        assert!(!should_strip_request_header("accept: text/html"));
    }

    #[test]
    fn strips_covert_telemetry_response_headers() {
        assert!(should_strip_response_header("nel: {\"report_to\":\"default\"}"));
        assert!(should_strip_response_header("report-to: {\"group\":\"default\"}"));
        assert!(should_strip_response_header("reporting-endpoints: default=\"https://x\""));
        assert!(!should_strip_response_header("content-type: text/html"));
    }

    #[test]
    fn hardens_set_cookie_samesite_and_clamps_max_age() {
        let out = harden_set_cookie_header(
            "Set-Cookie: sid=abc; Path=/; Max-Age=31536000; SameSite=None",
            false,
            true,
        );
        assert!(out.contains("Max-Age=86400"));
        assert!(out.contains("SameSite=Lax"));
        assert!(!out.contains("SameSite=None"));

        let strict_out = harden_set_cookie_header(
            "Set-Cookie: sid=abc; Path=/; Max-Age=86400",
            true,
            true,
        );
        assert!(strict_out.contains("Max-Age=3600"));
        assert!(strict_out.contains("SameSite=Strict"));
    }
}
