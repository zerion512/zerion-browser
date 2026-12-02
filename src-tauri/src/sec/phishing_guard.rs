use serde::Serialize;
use std::net::IpAddr;
use url::Url;

#[derive(Debug, Clone, Serialize, Default)]
pub struct UrlRiskReport {
    pub punycode_homograph: bool,
    pub embedded_credentials: bool,
    pub ip_literal: bool,
    pub suspicious_subdomain_depth: bool,
    pub warning_label: Option<String>,
}

pub fn inspect_url_risk(url: &Url) -> UrlRiskReport {
    let mut report = UrlRiskReport::default();

    if !url.username().is_empty() || url.password().is_some() {
        report.embedded_credentials = true;
    }

    if let Some(host) = url.host_str() {
        if host.contains("xn--") {
            report.punycode_homograph = true;
        }
        let cleaned = host.trim_start_matches('[').trim_end_matches(']');
        if cleaned.parse::<IpAddr>().is_ok() && cleaned != "127.0.0.1" && cleaned != "::1" {
            report.ip_literal = true;
        }
        let parts: Vec<&str> = host.split('.').collect();
        if parts.len() >= 5 {
            report.suspicious_subdomain_depth = true;
        }
    }

    report.warning_label = if report.embedded_credentials {
        Some("AUTH SPOOF".to_string())
    } else if report.punycode_homograph {
        Some("IDN SPOOF".to_string())
    } else if report.ip_literal {
        Some("RAW IP".to_string())
    } else if report.suspicious_subdomain_depth {
        Some("DEEP HOST".to_string())
    } else {
        None
    };

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_punycode_and_credentials() {
        let u1 = Url::parse("https://xn--pple-43d.com/login").unwrap();
        assert!(inspect_url_risk(&u1).punycode_homograph);

        let u2 = Url::parse("https://paypal.com@evil.example/").unwrap();
        assert!(inspect_url_risk(&u2).embedded_credentials);
    }
}
