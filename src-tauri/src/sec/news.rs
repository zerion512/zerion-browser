use crate::error::{ZerionError, ZerionResult};
use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct NewsArticle {
    pub title: String,
    pub url: String,
    pub source: String,
    pub published: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryNewsFeed {
    pub country_code: String,
    pub country_name: String,
    pub articles: Vec<NewsArticle>,
}

fn build_feed_target(code: &str, name_opt: Option<&str>) -> (String, String, String) {
    let norm = code.trim().to_ascii_uppercase();
    match norm.as_str() {
        "WORLD" | "GLOBAL" => (
            "WORLD".to_string(),
            "Global".to_string(),
            "https://news.google.com/rss/headlines/section/topic/WORLD?hl=en-US&gl=US&ceid=US:en"
                .to_string(),
        ),
        "US" | "USA" => (
            "USA".to_string(),
            "United States".to_string(),
            "https://news.google.com/rss?hl=en-US&gl=US&ceid=US:en".to_string(),
        ),
        "GB" | "UK" | "GBR" => (
            "GBR".to_string(),
            "United Kingdom".to_string(),
            "https://news.google.com/rss?hl=en-GB&gl=GB&ceid=GB:en".to_string(),
        ),
        "AU" | "AUS" => (
            "AUS".to_string(),
            "Australia".to_string(),
            "https://news.google.com/rss?hl=en-AU&gl=AU&ceid=AU:en".to_string(),
        ),
        "CA" | "CAN" => (
            "CAN".to_string(),
            "Canada".to_string(),
            "https://news.google.com/rss?hl=en-CA&gl=CA&ceid=CA:en".to_string(),
        ),
        "IN" | "IND" => (
            "IND".to_string(),
            "India".to_string(),
            "https://news.google.com/rss?hl=en-IN&gl=IN&ceid=IN:en".to_string(),
        ),
        _ => {
            let fallback_name = match norm.as_str() {
                "DE" | "DEU" => "Germany",
                "FR" | "FRA" => "France",
                "JP" | "JPN" => "Japan",
                "TR" | "TUR" => "Turkey",
                "BR" | "BRA" => "Brazil",
                "IT" | "ITA" => "Italy",
                "ES" | "ESP" => "Spain",
                "PL" | "POL" => "Poland",
                "CH" | "CHE" => "Switzerland",
                "NL" | "NLD" => "Netherlands",
                "KR" | "KOR" => "South Korea",
                "AT" | "AUT" => "Austria",
                "UA" | "UKR" => "Ukraine",
                _ => "World",
            };
            let display_name = name_opt
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(fallback_name)
                .to_string();
            let encoded_q: String = url::form_urlencoded::byte_serialize(
                format!("{} news when:1d", display_name).as_bytes(),
            )
            .collect();
            let feed_url = format!(
                "https://news.google.com/rss/search?q={}&hl=en-US&gl=US&ceid=US:en",
                encoded_q
            );
            (norm, display_name, feed_url)
        }
    }
}

fn unescape_xml(raw: &str) -> String {
    let stripped = raw
        .trim()
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(raw.trim());
    stripped
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&#x27;", "'")
        .replace("&#8217;", "'")
        .replace("&#8220;", "\"")
        .replace("&#8221;", "\"")
        .replace("&#8211;", "-")
        .replace("&#8212;", "-")
}

fn extract_tag(block: &str, tag: &str) -> String {
    let open_prefix = format!("<{}", tag);
    let close_tag = format!("</{}>", tag);
    let mut cursor = block;
    while let Some(start) = cursor.find(&open_prefix) {
        let after_open = &cursor[start + open_prefix.len()..];
        let valid_boundary = after_open
            .chars()
            .next()
            .map(|c| c == '>' || c.is_ascii_whitespace())
            .unwrap_or(false);
        if !valid_boundary {
            cursor = after_open;
            continue;
        }
        let Some(gt) = after_open.find('>') else {
            return String::new();
        };
        let content_start = &after_open[gt + 1..];
        let Some(end) = content_start.find(&close_tag) else {
            return String::new();
        };
        return unescape_xml(&content_start[..end]);
    }
    String::new()
}

fn format_pub_date(raw: &str) -> String {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() >= 5 {
        let time_short = parts[4].get(..5).unwrap_or(parts[4]);
        return format!("{} {} · {} GMT", parts[1], parts[2], time_short);
    }
    raw.to_string()
}

fn parse_rss_items(xml: &str) -> Vec<NewsArticle> {
    let mut articles = Vec::new();
    let mut rest = xml;
    while let Some(item_start) = rest.find("<item>") {
        let after = &rest[item_start + 6..];
        let Some(item_end) = after.find("</item>") else {
            break;
        };
        let block = &after[..item_end];
        rest = &after[item_end + 7..];

        let raw_title = extract_tag(block, "title");
        let url = extract_tag(block, "link");
        let mut source = extract_tag(block, "source");
        let pub_raw = extract_tag(block, "pubDate");

        if raw_title.is_empty()
            || url.is_empty()
            || !(url.starts_with("https://") || url.starts_with("http://"))
        {
            continue;
        }

        let (title, inferred_source) = if let Some(idx) = raw_title.rfind(" - ") {
            (
                raw_title[..idx].trim().to_string(),
                raw_title[idx + 3..].trim().to_string(),
            )
        } else {
            (raw_title, String::new())
        };

        if source.is_empty() {
            source = if inferred_source.is_empty() {
                "News".to_string()
            } else {
                inferred_source
            };
        }

        articles.push(NewsArticle {
            title,
            url,
            source,
            published: format_pub_date(&pub_raw),
        });

        if articles.len() >= 15 {
            break;
        }
    }
    articles
}

pub async fn fetch_country_news(
    country_code: &str,
    country_name: Option<&str>,
    proxy: &str,
) -> ZerionResult<CountryNewsFeed> {
    let (norm_code, display_name, feed_url) = build_feed_target(country_code, country_name);
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .timeout(Duration::from_secs(10))
        .user_agent(crate::sec::privacy_engine::ZERION_UNIFORM_UA);

    if !proxy.trim().is_empty() {
        let norm = if proxy.trim().contains("://") {
            proxy.trim().to_string()
        } else {
            format!("socks5h://{}", proxy.trim())
        };
        let p = reqwest::Proxy::all(&norm)
            .map_err(|e| ZerionError::Network(e.to_string()))?;
        builder = builder.proxy(p);
    }

    let client = builder
        .build()
        .map_err(|e| ZerionError::Network(e.to_string()))?;

    let res = client
        .get(&feed_url)
        .header("Accept", "application/rss+xml, application/xml, text/xml")
        .send()
        .await
        .map_err(|e| ZerionError::Network(e.to_string()))?;

    if !res.status().is_success() {
        return Err(ZerionError::Network(format!(
            "news feed returned {}",
            res.status()
        )));
    }

    let xml = res
        .text()
        .await
        .map_err(|e| ZerionError::Network(e.to_string()))?;

    let articles = parse_rss_items(&xml);

    Ok(CountryNewsFeed {
        country_code: norm_code,
        country_name: display_name,
        articles,
    })
}
