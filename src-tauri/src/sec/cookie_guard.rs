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

pub fn should_strip_request_header(lower_header_line: &str) -> bool {
    STRIPPED_REQUEST_HEADERS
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
}
