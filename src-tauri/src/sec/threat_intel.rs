use crate::config::SecSettings;
use crate::sec::phishing_guard::inspect_url_risk;
use serde::Serialize;
use url::Url;

const CRYPTOMINER_HOSTS: &[&str] = &[
    "coinhive.com",
    "coin-hive.com",
    "authedmine.com",
    "cryptoloot.pro",
    "crypto-loot.com",
    "jsecoin.com",
    "webminepool.com",
    "minero.cc",
    "coinimp.com",
    "coinnebula.com",
    "deepminer.org",
    "cryptonoter.com",
    "statdynamic.com",
    "monerominer.rocks",
    "ppoi.org",
    "projectpoi.com",
    "2giga.link",
    "afminer.com",
    "coinerra.com",
    "minr.pw",
    "webmine.cz",
    "cnhv.co",
    "load.jsecoin.com",
    "miner.pr0gramm.com",
    "reasedoper.pw",
    "mataharirama.xyz",
    "listat.biz",
    "lmodr.biz",
    "jyhfuqoh.info",
    "kdowqlpt.info",
    "xbasfbno.info",
];

const CRYPTOMINER_PATH_TOKENS: &[&str] = &[
    "coinhive.min.js",
    "cryptonight.wasm",
    "cryptonight-asmjs",
    "webminer.js",
    "deepminer.js",
    "coinimp.js",
    "minero-hidden.min.js",
    "cryptoloot.min.js",
];

const PROTECTED_BRANDS: &[&str] = &[
    "google",
    "paypal",
    "apple",
    "microsoft",
    "amazon",
    "github",
    "discord",
    "steam",
    "steamcommunity",
    "binance",
    "coinbase",
    "metamask",
    "netflix",
    "instagram",
    "facebook",
    "whatsapp",
    "cloudflare",
    "proton",
    "stripe",
    "bankofamerica",
    "sparkasse",
    "deutschebank",
    "commerzbank",
    "dhl",
];

const RISKY_TLDS: &[&str] = &[
    ".zip", ".mov", ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".loan",
    ".work", ".country", ".stream", ".download", ".racing", ".win", ".bid", ".date",
];

const DRIVEBY_EXTS: &[&str] = &[
    ".exe", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".hta", ".pif", ".com",
    ".cpl", ".jse", ".wsf", ".lnk", ".iso", ".img",
];

#[derive(Debug, Clone, Serialize)]
pub struct SiteSecuritySignal {
    pub id: String,
    pub label: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteSecurityReport {
    pub url: String,
    pub host: String,
    pub scheme: String,
    pub score: u8,
    pub grade: String,
    pub is_https: bool,
    pub is_internal: bool,
    pub cryptominer_blocked: bool,
    pub lookalike_brand: Option<String>,
    pub risky_tld: bool,
    pub driveby_download_url: bool,
    pub warning_label: Option<String>,
    pub signals: Vec<SiteSecuritySignal>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityReadinessReport {
    pub score: u8,
    pub grade: String,
    pub active_defenses: usize,
    pub total_defenses: usize,
    pub items: Vec<SiteSecuritySignal>,
}

pub fn is_cryptominer_host(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    CRYPTOMINER_HOSTS
        .iter()
        .any(|m| clean == *m || clean.ends_with(&format!(".{}", m)))
}

pub fn is_cryptominer_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    CRYPTOMINER_PATH_TOKENS.iter().any(|tok| lower.contains(tok))
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0usize; n + 1];
    for i in 1..=m {
        curr[0] = i;
        for j in 1..=n {
            let cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            curr[j] = (prev[j] + 1)
                .min(curr[j - 1] + 1)
                .min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

fn normalize_leetspeak(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' | '!' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            _ => c,
        })
        .collect()
}

pub fn detect_brand_lookalike(host: &str) -> Option<String> {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = clean.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let sld = labels[labels.len() - 2];
    let norm = normalize_leetspeak(sld);

    for brand in PROTECTED_BRANDS {
        if sld == *brand {
            return None;
        }
        if norm == *brand && sld != *brand {
            return Some((*brand).to_string());
        }
        if sld.len() >= 5 && brand.len() >= 5 {
            let d = edit_distance(sld, brand);
            if d == 1 {
                return Some((*brand).to_string());
            }
        }
        if sld.contains(brand)
            && (sld.contains("login")
                || sld.contains("verify")
                || sld.contains("secure")
                || sld.contains("support")
                || sld.contains("nitro")
                || sld.contains("wallet"))
        {
            return Some((*brand).to_string());
        }
    }
    None
}

pub fn score_to_grade(score: u8) -> String {
    match score {
        95..=100 => "A+".to_string(),
        85..=94 => "A".to_string(),
        72..=84 => "B".to_string(),
        55..=71 => "C".to_string(),
        35..=54 => "D".to_string(),
        _ => "F".to_string(),
    }
}

pub fn analyze_site_security(
    raw_url: Option<&str>,
    settings: &SecSettings,
    blocked_requests: u64,
    proxy_active: bool,
) -> SiteSecurityReport {
    let trimmed = raw_url.unwrap_or("").trim();
    if trimmed.is_empty() || trimmed.starts_with("zerion://") || trimmed == "about:blank" {
        let mut score: i32 = 88;
        if settings.block_trackers {
            score += 4;
        }
        if settings.doh_for_tabs {
            score += 4;
        }
        if settings.ech_enabled {
            score += 2;
        }
        if proxy_active {
            score += 2;
        }
        let s = score.clamp(0, 100) as u8;
        return SiteSecurityReport {
            url: "zerion://newtab".to_string(),
            host: "zerion".to_string(),
            scheme: "zerion".to_string(),
            score: s,
            grade: score_to_grade(s),
            is_https: true,
            is_internal: true,
            cryptominer_blocked: false,
            lookalike_brand: None,
            risky_tld: false,
            driveby_download_url: false,
            warning_label: None,
            signals: vec![
                SiteSecuritySignal {
                    id: "sandbox".to_string(),
                    label: "Shell Isolation".to_string(),
                    status: "ok".to_string(),
                    detail: "Local WebView · Prototype Frozen".to_string(),
                },
                SiteSecuritySignal {
                    id: "doh".to_string(),
                    label: "Encrypted DNS".to_string(),
                    status: if settings.doh_for_tabs { "ok" } else { "warn" }.to_string(),
                    detail: settings.doh_provider.clone(),
                },
                SiteSecuritySignal {
                    id: "shields".to_string(),
                    label: "Blocked Trackers".to_string(),
                    status: "ok".to_string(),
                    detail: blocked_requests.to_string(),
                },
            ],
        };
    }

    let parsed = match Url::parse(trimmed) {
        Ok(u) => u,
        Err(_) => {
            return SiteSecurityReport {
                url: trimmed.to_string(),
                host: String::new(),
                scheme: String::new(),
                score: 50,
                grade: "C".to_string(),
                is_https: false,
                is_internal: false,
                cryptominer_blocked: false,
                lookalike_brand: None,
                risky_tld: false,
                driveby_download_url: false,
                warning_label: Some("INVALID URL".to_string()),
                signals: Vec::new(),
            };
        }
    };

    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let path_lower = parsed.path().to_ascii_lowercase();
    let is_https = scheme == "https";
    let base_risk = inspect_url_risk(&parsed);
    let miner = is_cryptominer_host(&host) || is_cryptominer_path(&path_lower);
    let lookalike = detect_brand_lookalike(&host);
    let risky_tld = RISKY_TLDS.iter().any(|tld| host.ends_with(tld));
    let driveby = DRIVEBY_EXTS.iter().any(|ext| path_lower.ends_with(ext));

    let mut score: i32 = 100;
    let mut signals = Vec::new();

    if is_https {
        signals.push(SiteSecuritySignal {
            id: "tls".to_string(),
            label: "TLS / HTTPS".to_string(),
            status: "ok".to_string(),
            detail: if settings.ech_enabled {
                "HTTPS + ECH".to_string()
            } else {
                "HTTPS".to_string()
            },
        });
    } else {
        score -= 32;
        signals.push(SiteSecuritySignal {
            id: "tls".to_string(),
            label: "TLS / HTTPS".to_string(),
            status: "danger".to_string(),
            detail: "Unencrypted HTTP".to_string(),
        });
    }

    if base_risk.embedded_credentials {
        score -= 35;
        signals.push(SiteSecuritySignal {
            id: "auth".to_string(),
            label: "Credential Trap".to_string(),
            status: "danger".to_string(),
            detail: "Embedded user@host".to_string(),
        });
    }

    if base_risk.punycode_homograph {
        score -= 30;
        signals.push(SiteSecuritySignal {
            id: "idn".to_string(),
            label: "IDN Homograph".to_string(),
            status: "danger".to_string(),
            detail: "Punycode domain".to_string(),
        });
    }

    if let Some(ref brand) = lookalike {
        score -= 28;
        signals.push(SiteSecuritySignal {
            id: "lookalike".to_string(),
            label: "Brand Lookalike".to_string(),
            status: "danger".to_string(),
            detail: format!("Resembles {}", brand),
        });
    }

    if miner {
        score -= 40;
        signals.push(SiteSecuritySignal {
            id: "miner".to_string(),
            label: "Cryptominer".to_string(),
            status: "danger".to_string(),
            detail: "Blocked pattern".to_string(),
        });
    }

    if base_risk.ip_literal {
        score -= 18;
        signals.push(SiteSecuritySignal {
            id: "ip".to_string(),
            label: "Direct IP".to_string(),
            status: "warn".to_string(),
            detail: host.clone(),
        });
    }

    if base_risk.suspicious_subdomain_depth {
        score -= 12;
        signals.push(SiteSecuritySignal {
            id: "subdepth".to_string(),
            label: "Subdomain Depth".to_string(),
            status: "warn".to_string(),
            detail: "5+ levels".to_string(),
        });
    }

    if risky_tld {
        score -= 10;
        signals.push(SiteSecuritySignal {
            id: "tld".to_string(),
            label: "High-Risk TLD".to_string(),
            status: "warn".to_string(),
            detail: host.clone(),
        });
    }

    if driveby {
        score -= 22;
        signals.push(SiteSecuritySignal {
            id: "driveby".to_string(),
            label: "Executable URL".to_string(),
            status: "danger".to_string(),
            detail: "Direct binary link".to_string(),
        });
    }

    if !settings.block_trackers {
        score -= 8;
    }
    if !settings.doh_for_tabs {
        score -= 6;
    }
    if !settings.block_lan_ssrf {
        score -= 6;
    }

    signals.push(SiteSecuritySignal {
        id: "privacy".to_string(),
        label: "Privacy Shields".to_string(),
        status: if settings.block_trackers && settings.spoof_fingerprint {
            "ok"
        } else {
            "warn"
        }
        .to_string(),
        detail: if proxy_active {
            "DoH + Proxy + Partitioning".to_string()
        } else if settings.doh_for_tabs {
            "DoH + Partitioning".to_string()
        } else {
            "Standard".to_string()
        },
    });

    let clamped = score.clamp(0, 100) as u8;
    let warning = if miner {
        Some("MINER".to_string())
    } else if lookalike.is_some() {
        Some("PHISHING".to_string())
    } else if driveby {
        Some("EXEC LINK".to_string())
    } else {
        base_risk.warning_label
    };

    SiteSecurityReport {
        url: parsed.to_string(),
        host,
        scheme,
        score: clamped,
        grade: score_to_grade(clamped),
        is_https,
        is_internal: false,
        cryptominer_blocked: miner,
        lookalike_brand: lookalike,
        risky_tld,
        driveby_download_url: driveby,
        warning_label: warning,
        signals,
    }
}

pub fn compute_readiness_score(
    settings: &SecSettings,
    vault_unlocked: bool,
    memory_dump_detected: bool,
    binary_tampered: bool,
) -> SecurityReadinessReport {
    let checks: Vec<(&str, &str, bool, &str)> = vec![
        ("trackers", "Tracker & Ad Shield", settings.block_trackers, "Proxy + JS + uBlock"),
        ("https", "HTTPS Upgrade", settings.force_https, "HSTS + Upgrade Header"),
        ("doh", "Encrypted DNS (DoH)", settings.doh_for_tabs, &settings.doh_provider),
        ("ech", "Encrypted Client Hello", settings.ech_enabled, "TLS SNI Privacy"),
        ("ssrf", "LAN / SSRF Guard", settings.block_lan_ssrf, "Private & Metadata IPs"),
        ("miners", "Cryptominer Blocker", settings.block_cryptominers, "Proxy + WebWorker"),
        ("cookies", "Cookie Lifespan Clamp", settings.clamp_cookie_lifetime, "Max 7d + Partitioning"),
        ("clipguard", "Clipboard Hijack Guard", settings.clipboard_hijack_guard, "User-Gesture Gate"),
        ("webrtc", "WebRTC IP Shield", settings.block_webrtc, "No Local IP Leak"),
        ("ipv6", "IPv6 Leak Guard", settings.block_ipv6_leaks, "IPv4-Only Transport"),
        ("fp", "Uniform Fingerprint", settings.spoof_fingerprint || settings.ultra_anti_fingerprint, "Deterministic Crowd Profile"),
        ("punycode", "IDN & Lookalike Guard", settings.block_punycode_homographs, "Homograph Check"),
        ("capture", "Screen Capture Shield", settings.anti_capture, "Display Affinity"),
    ];

    let total = checks.len();
    let mut active = 0usize;
    let mut items = Vec::with_capacity(total + 2);

    for (id, label, on, detail) in checks {
        if on {
            active += 1;
        }
        items.push(SiteSecuritySignal {
            id: id.to_string(),
            label: label.to_string(),
            status: if on { "ok" } else { "warn" }.to_string(),
            detail: detail.to_string(),
        });
    }

    let mut score = ((active * 92) / total) as i32;
    if vault_unlocked {
        score += 8;
    } else {
        score += 5;
    }
    if memory_dump_detected {
        score -= 45;
    }
    if binary_tampered {
        score -= 50;
    }

    let final_score = score.clamp(0, 100) as u8;
    SecurityReadinessReport {
        score: final_score,
        grade: score_to_grade(final_score),
        active_defenses: active,
        total_defenses: total,
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_miners_and_lookalikes() {
        assert!(is_cryptominer_host("sub.coinhive.com"));
        assert!(is_cryptominer_path("/assets/cryptonight.wasm"));
        assert_eq!(detect_brand_lookalike("paypa1.com").as_deref(), Some("paypal"));
        assert_eq!(detect_brand_lookalike("g00gle.org").as_deref(), Some("google"));
        assert_eq!(detect_brand_lookalike("github.com"), None);
    }

    #[test]
    fn scores_https_vs_http() {
        let s = SecSettings::default();
        let good = analyze_site_security(Some("https://github.com/rust-lang"), &s, 12, false);
        assert!(good.score >= 95);
        assert_eq!(good.grade, "A+");
        let bad = analyze_site_security(Some("http://paypa1.zip/setup.exe"), &s, 0, false);
        assert!(bad.score < 40);
        assert_eq!(bad.grade, "F");
    }
}
