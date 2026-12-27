use crate::vault::schema::{CredentialEntry, PasswordHistoryEntry};
use serde::Serialize;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct CsvImportReport {
    pub detected_format: String,
    pub total_rows: usize,
    pub imported: usize,
    pub updated: usize,
    pub skipped: usize,
    pub shredded_source: bool,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn normalize_host_from_input(url_raw: &str, site_raw: &str) -> (String, String) {
    let trimmed_url = url_raw.trim();
    let trimmed_site = site_raw.trim();
    let parsed = Url::parse(trimmed_url)
        .or_else(|_| {
            if !trimmed_url.is_empty() && !trimmed_url.contains("://") {
                Url::parse(&format!("https://{}", trimmed_url))
            } else {
                Err(url::ParseError::EmptyHost)
            }
        })
        .or_else(|_| {
            if !trimmed_site.is_empty() && trimmed_site.contains('.') && !trimmed_site.contains(' ') {
                Url::parse(&format!("https://{}", trimmed_site))
            } else {
                Err(url::ParseError::EmptyHost)
            }
        });
    match parsed {
        Ok(u) => {
            let host = u.host_str().unwrap_or("").trim_start_matches("www.").to_ascii_lowercase();
            let site = if !trimmed_site.is_empty() {
                trimmed_site.to_string()
            } else if !host.is_empty() {
                host.clone()
            } else {
                trimmed_url.to_string()
            };
            let clean_url = if !trimmed_url.is_empty() {
                u.to_string()
            } else if !host.is_empty() {
                format!("https://{}", host)
            } else {
                String::new()
            };
            (site, clean_url)
        }
        Err(_) => {
            let site = if !trimmed_site.is_empty() { trimmed_site.to_string() } else { trimmed_url.to_string() };
            (site, trimmed_url.to_string())
        }
    }
}

pub fn extract_totp_secret(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        if let Ok(u) = Url::parse(trimmed) {
            for (k, v) in u.query_pairs() {
                if k.eq_ignore_ascii_case("secret") {
                    return v.trim().to_ascii_uppercase();
                }
            }
        }
    }
    trimmed.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_ascii_uppercase()
}

pub fn parse_csv_rows(input: &str) -> Vec<Vec<String>> {
    let cleaned = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut in_quotes = false;
    let mut chars = cleaned.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cell.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cell.push(ch);
            }
        } else {
            match ch {
                '"' if cell.is_empty() => { in_quotes = true; }
                ',' => { row.push(std::mem::take(&mut cell)); }
                '\r' => {
                    if chars.peek() == Some(&'\n') { chars.next(); }
                    row.push(std::mem::take(&mut cell));
                    if row.iter().any(|s| !s.trim().is_empty()) { rows.push(std::mem::take(&mut row)); } else { row.clear(); }
                }
                '\n' => {
                    row.push(std::mem::take(&mut cell));
                    if row.iter().any(|s| !s.trim().is_empty()) { rows.push(std::mem::take(&mut row)); } else { row.clear(); }
                }
                _ => cell.push(ch),
            }
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        if row.iter().any(|s| !s.trim().is_empty()) { rows.push(row); }
    }
    rows
}

struct ColumnMap {
    format_name: String,
    site: Option<usize>,
    url: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    totp: Option<usize>,
    notes: Option<usize>,
    entry_type: Option<usize>,
}

fn detect_columns(headers: &[String]) -> ColumnMap {
    let norm: Vec<String> = headers.iter().map(|h| h.trim().to_ascii_lowercase().replace([' ', '-', '_'], "")).collect();
    let find_any = |keys: &[&str]| -> Option<usize> {
        for key in keys {
            if let Some(pos) = norm.iter().position(|h| h == key) { return Some(pos); }
        }
        None
    };
    let format_name = if norm.iter().any(|h| h == "loginuri" || h == "loginpassword") {
        "Bitwarden".to_string()
    } else if norm.iter().any(|h| h == "httprealm" || h == "formactionorigin") {
        "Firefox / Zen".to_string()
    } else if norm.iter().any(|h| h == "otpauth") && norm.iter().any(|h| h == "title") {
        "Apple / 1Password".to_string()
    } else if norm.iter().any(|h| h == "account") && norm.iter().any(|h| h == "loginname") {
        "KeePass".to_string()
    } else if norm.iter().any(|h| h == "totp") && norm.iter().any(|h| h == "name") {
        "Zerion / Proton".to_string()
    } else if norm.iter().any(|h| h == "name") && norm.iter().any(|h| h == "url") {
        "Chrome / Brave / Edge".to_string()
    } else {
        "Generic CSV".to_string()
    };
    ColumnMap {
        format_name,
        site: find_any(&["name", "title", "site", "account", "service", "hostname", "domain"]),
        url: find_any(&["url", "loginuri", "uri", "website", "origin", "originurl", "formactionorigin", "link"]),
        username: find_any(&["username", "loginusername", "loginname", "user", "email", "login", "accountname"]),
        password: find_any(&["password", "loginpassword", "pass", "passphrase", "secret"]),
        totp: find_any(&["totp", "logintotp", "otpauth", "otp", "2fa", "totpsecret"]),
        notes: find_any(&["note", "notes", "comments", "comment", "extra", "description"]),
        entry_type: find_any(&["type", "itemtype"]),
    }
}

fn dedupe_key(url: &str, site: &str, username: &str) -> (String, String) {
    let host = Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|s| s.trim_start_matches("www.").to_ascii_lowercase()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| site.trim().to_ascii_lowercase());
    (host, username.trim().to_ascii_lowercase())
}

pub fn import_credentials_from_csv(csv_text: &str, existing: &mut Vec<CredentialEntry>, overwrite_existing: bool) -> CsvImportReport {
    let rows = parse_csv_rows(csv_text);
    if rows.len() < 2 {
        return CsvImportReport { detected_format: "Empty".to_string(), total_rows: 0, imported: 0, updated: 0, skipped: 0, shredded_source: false };
    }
    let cmap = detect_columns(&rows[0]);
    if cmap.password.is_none() {
        return CsvImportReport { detected_format: cmap.format_name, total_rows: rows.len().saturating_sub(1), imported: 0, updated: 0, skipped: rows.len().saturating_sub(1), shredded_source: false };
    }
    let mut index_map: HashMap<(String, String), usize> = HashMap::new();
    for (idx, cred) in existing.iter().enumerate() {
        index_map.insert(dedupe_key(&cred.url, &cred.site, &cred.username), idx);
    }
    let mut imported = 0usize;
    let mut updated = 0usize;
    let mut skipped = 0usize;
    let total_rows = rows.len().saturating_sub(1);
    let ts = now_unix();

    for row in rows.iter().skip(1) {
        if let Some(ti) = cmap.entry_type {
            let ty = row.get(ti).map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
            if !ty.is_empty() && ty != "login" && ty != "password" { skipped += 1; continue; }
        }
        let password = cmap.password.and_then(|i| row.get(i)).map(|s| s.to_string()).unwrap_or_default();
        if password.is_empty() { skipped += 1; continue; }
        let raw_site = cmap.site.and_then(|i| row.get(i)).map(|s| s.as_str()).unwrap_or("");
        let raw_url = cmap.url.and_then(|i| row.get(i)).map(|s| s.as_str()).unwrap_or("");
        let username = cmap.username.and_then(|i| row.get(i)).map(|s| s.trim().to_string()).unwrap_or_default();
        let raw_totp = cmap.totp.and_then(|i| row.get(i)).map(|s| s.as_str()).unwrap_or("");
        let notes = cmap.notes.and_then(|i| row.get(i)).map(|s| s.trim().to_string()).unwrap_or_default();
        let (site, url) = normalize_host_from_input(raw_url, raw_site);
        if site.trim().is_empty() && url.trim().is_empty() { skipped += 1; continue; }
        let totp_secret = extract_totp_secret(raw_totp);
        let key = dedupe_key(&url, &site, &username);

        if let Some(&idx) = index_map.get(&key) {
            if let Some(cur) = existing.get_mut(idx) {
                if cur.password == password && (totp_secret.is_empty() || cur.totp_secret == totp_secret) {
                    skipped += 1;
                } else if overwrite_existing {
                    if !cur.password.is_empty() && cur.password != password {
                        cur.password_history.insert(0, PasswordHistoryEntry {
                            password: cur.password.clone(),
                            updated_at: cur.updated_at,
                        });
                        cur.password_history.truncate(5);
                    }
                    cur.password = password;
                    if !totp_secret.is_empty() { cur.totp_secret = totp_secret; }
                    if !notes.is_empty() && cur.notes.is_empty() { cur.notes = notes; }
                    if !url.is_empty() && cur.url.is_empty() { cur.url = url; }
                    cur.updated_at = ts;
                    updated += 1;
                } else {
                    skipped += 1;
                }
            }
        } else {
            let entry = CredentialEntry {
                id: Uuid::new_v4().to_string(),
                site,
                url,
                username,
                password,
                totp_secret,
                notes,
                updated_at: ts,
                category: "Imported".to_string(),
                favorite: false,
                created_at: ts,
                password_history: Vec::new(),
            };
            let new_idx = existing.len();
            existing.push(entry);
            index_map.insert(key, new_idx);
            imported += 1;
        }
    }
    CsvImportReport { detected_format: cmap.format_name, total_rows, imported, updated, skipped, shredded_source: false }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_chrome_brave_edge_csv_and_deduplicates() {
        let csv = "\u{feff}name,url,username,password,note\nGitHub,https://github.com/login,alice@example.com,\"Str0ng,Pass\"\"1!\",work\nDiscord,https://discord.com/login,alice,MyDiscordPw99!,chat\n";
        let mut creds = Vec::new();
        let rep = import_credentials_from_csv(csv, &mut creds, true);
        assert_eq!(rep.detected_format, "Chrome / Brave / Edge");
        assert_eq!(rep.imported, 2);
        assert_eq!(creds[0].password, "Str0ng,Pass\"1!");
        let rep2 = import_credentials_from_csv(csv, &mut creds, true);
        assert_eq!(rep2.imported, 0);
        assert_eq!(rep2.skipped, 2);
    }

    #[test]
    fn imports_firefox_zen_and_bitwarden_totp() {
        let ff = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\"\n\"https://accounts.reddit.com\",\"bob\",\"Sup3rS3cret!!\",\"\",\"https://reddit.com\"\n";
        let mut creds = Vec::new();
        let r1 = import_credentials_from_csv(ff, &mut creds, true);
        assert_eq!(r1.detected_format, "Firefox / Zen");
        assert_eq!(r1.imported, 1);

        let bw = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Proton,mail,,,https://account.proton.me,bob@pm.me,Pr0t0n!9922,otpauth://totp/Proton?secret=JBSWY3DPEHPK3PXP&issuer=Proton\n,,note,SecretNote,body,,,,,,\n";
        let r2 = import_credentials_from_csv(bw, &mut creds, true);
        assert_eq!(r2.detected_format, "Bitwarden");
        assert_eq!(r2.imported, 1);
        assert_eq!(creds[1].totp_secret, "JBSWY3DPEHPK3PXP");
    }
}
