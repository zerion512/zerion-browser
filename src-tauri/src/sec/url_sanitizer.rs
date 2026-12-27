use crate::config::SecSettings;
use crate::error::{ZerionError, ZerionResult};
use crate::sec::phishing_guard::{inspect_url_risk, UrlRiskReport};
use std::net::Ipv4Addr;
use url::Url;

const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "utm_cid",
    "utm_reader",
    "utm_name",
    "utm_social",
    "fbclid",
    "fb_action_ids",
    "fb_action_types",
    "fb_source",
    "gclid",
    "gclsrc",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "yclid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "igsh",
    "s_cid",
    "spm",
    "mkt_tok",
    "_hsenc",
    "_hsmi",
    "hsCtaTracking",
    "vero_id",
    "vero_conv",
    "oly_anon_id",
    "oly_enc_id",
    "wickedid",
    "twclid",
    "ttclid",
    "li_fat_id",
    "scid",
    "rb_clickid",
    "irclickid",
    "epik",
    "srsltid",
    "_ga",
    "_gl",
    "_gac",
    "si",
    "ymclid",
    "zanpid",
    "ref_src",
    "ref_url",
    "trk",
    "trkid",
    "trackingid",
    "mtm_source",
    "mtm_medium",
    "mtm_campaign",
    "mtm_kwd",
    "mtm_content",
    "pk_source",
    "pk_medium",
    "pk_campaign",
    "pk_kwd",
    "pk_content",
    "hsa_acc",
    "hsa_cam",
    "hsa_grp",
    "hsa_ad",
    "hsa_src",
    "hsa_net",
    "hsa_kw",
    "hsa_mt",
    "hsa_tgt",
    "hsa_ver",
];

const NON_DOMAIN_EXTS: &[&str] = &[
    "js", "ts", "jsx", "tsx", "py", "rs", "cpp", "hpp", "exe", "dll", "bat", "cmd", "txt",
    "json", "yaml", "yml", "toml", "css", "scss", "png", "jpg", "jpeg", "gif", "webp", "svg",
    "mp3", "mp4", "mkv", "pdf", "zip", "rar", "7z", "tar", "gz", "msi", "apk", "iso",
];

pub struct SanitizedUrl {
    pub url: Url,
    pub stripped_count: u64,
    pub risk: UrlRiskReport,
}

pub fn is_dangerous_scheme(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:text/html")
        || lower.starts_with("data:application/xhtml")
        || lower.starts_with("data:image/svg+xml")
        || lower.starts_with("file:")
        || lower.starts_with("tauri:")
        || lower.starts_with("asset:")
        || lower.starts_with("ipc:")
        || lower.starts_with("ms-appx:")
        || lower.starts_with("ms-appx-web:")
        || lower.starts_with("about:srcdoc")
}

fn expand_search_bang(trimmed: &str) -> Option<String> {
    let (bang, rest) = trimmed.split_once(' ')?;
    let query: String = url::form_urlencoded::byte_serialize(rest.trim().as_bytes()).collect();
    if query.is_empty() {
        return None;
    }
    match bang.to_ascii_lowercase().as_str() {
        "!g" | "!google" => Some(format!("https://www.google.com/search?q={}", query)),
        "!ddg" => Some(format!("https://duckduckgo.com/?q={}", query)),
        "!b" | "!brave" => Some(format!("https://search.brave.com/search?q={}", query)),
        "!sp" => Some(format!("https://www.startpage.com/do/search?q={}", query)),
        "!w" | "!wiki" => Some(format!("https://en.wikipedia.org/w/index.php?search={}", query)),
        "!gh" => Some(format!("https://github.com/search?q={}", query)),
        "!yt" => Some(format!("https://www.youtube.com/results?search_query={}", query)),
        "!crates" => Some(format!("https://crates.io/search?q={}", query)),
        _ => None,
    }
}

fn looks_like_web_host(trimmed: &str) -> bool {
    if trimmed.contains(' ') || trimmed.starts_with('.') || trimmed.ends_with('.') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let host_port = lower.split('/').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("");
    if host.is_empty() {
        return false;
    }
    if host == "localhost" || host.ends_with(".localhost") || host_port.starts_with("[::1]") || host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    if !host.contains('.') {
        return false;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() < 2 || parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    let tld = *parts.last().unwrap_or(&"");
    let valid_tld = tld.len() >= 2
        && tld.len() <= 24
        && (tld.chars().all(|c| c.is_ascii_alphabetic()) || tld.starts_with("xn--"));
    if !valid_tld {
        return false;
    }
    let valid_labels = parts.iter().all(|label| {
        !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    });
    if !valid_labels {
        return false;
    }
    let has_path = trimmed.contains('/');
    if !has_path && parts.len() == 2 && NON_DOMAIN_EXTS.contains(&tld) {
        return false;
    }
    true
}

fn build_search_url(query: &str, engine: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(query.as_bytes()).collect();
    match engine {
        "google" => format!("https://www.google.com/search?q={}", encoded),
        "brave" => format!("https://search.brave.com/search?q={}", encoded),
        "startpage" => format!("https://www.startpage.com/do/search?q={}", encoded),
        "ecosia" => format!("https://www.ecosia.org/search?q={}", encoded),
        _ => format!("https://duckduckgo.com/?q={}", encoded),
    }
}

pub fn sanitize_and_resolve(input: &str, settings: &SecSettings) -> ZerionResult<SanitizedUrl> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        let home = Url::parse("https://duckduckgo.com")
            .map_err(|e| ZerionError::InvalidUrl(e.to_string()))?;
        return Ok(SanitizedUrl {
            url: home,
            stripped_count: 0,
            risk: UrlRiskReport::default(),
        });
    }

    if is_dangerous_scheme(trimmed) {
        return Err(ZerionError::NavigationBlocked(
            "unsafe url scheme blocked".to_string(),
        ));
    }

    let mut parsed = if let Some(banged) = expand_search_bang(trimmed) {
        Url::parse(&banged).map_err(|e| ZerionError::InvalidUrl(e.to_string()))?
    } else {
        let has_scheme = trimmed.starts_with("https://") || trimmed.starts_with("http://");
        if has_scheme {
            Url::parse(trimmed).map_err(|e| ZerionError::InvalidUrl(e.to_string()))?
        } else if looks_like_web_host(trimmed) {
            let lower = trimmed.to_ascii_lowercase();
            let candidate = if lower.starts_with("localhost") || lower.starts_with("127.0.0.1") || lower.starts_with("[::1]") {
                format!("http://{}", trimmed)
            } else {
                format!("https://{}", trimmed)
            };
            match Url::parse(&candidate) {
                Ok(u) => u,
                Err(_) => Url::parse(&build_search_url(trimmed, &settings.search_engine))
                    .map_err(|e| ZerionError::InvalidUrl(e.to_string()))?,
            }
        } else {
            let search = build_search_url(trimmed, &settings.search_engine);
            Url::parse(&search).map_err(|e| ZerionError::InvalidUrl(e.to_string()))?
        }
    };

    if settings.force_https && parsed.scheme() == "http" {
        let is_local = matches!(
            parsed.host_str(),
            Some("localhost") | Some("127.0.0.1") | Some("::1")
        );
        if !is_local {
            let _ = parsed.set_scheme("https");
        }
    }

    let mut stripped_count = 0u64;
    if settings.strip_tracking_params && parsed.query().is_some() {
        let kept: Vec<(String, String)> = parsed
            .query_pairs()
            .filter(|(k, _)| {
                let lower = k.to_ascii_lowercase();
                let should_strip = TRACKING_PARAMS.iter().any(|p| *p == lower)
                    || lower.starts_with("utm_")
                    || lower.starts_with("ga_")
                    || lower.starts_with("mtm_")
                    || lower.starts_with("pk_")
                    || lower.starts_with("hsa_")
                    || lower.starts_with("pf_rd_")
                    || lower.starts_with("pd_rd_");
                if should_strip {
                    stripped_count += 1;
                    false
                } else {
                    true
                }
            })
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        if stripped_count > 0 {
            if kept.is_empty() {
                parsed.set_query(None);
            } else {
                let mut pairs = parsed.query_pairs_mut();
                pairs.clear();
                for (k, v) in kept {
                    pairs.append_pair(&k, &v);
                }
            }
        }
    }

    let risk = inspect_url_risk(&parsed);

    Ok(SanitizedUrl {
        url: parsed,
        stripped_count,
        risk,
    })
}
