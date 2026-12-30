pub const DEFAULT_SENSITIVE_DOMAINS: &[&str] = &[
    "paypal.com",
    "stripe.com",
    "wise.com",
    "revolut.com",
    "n26.com",
    "ing.de",
    "dkb.de",
    "sparkasse.de",
    "volksbank.de",
    "comdirect.de",
    "deutsche-bank.de",
    "postbank.de",
    "commerzbank.de",
    "binance.com",
    "coinbase.com",
    "kraken.com",
    "bitpanda.com",
    "blockchain.com",
    "proton.me",
    "protonmail.com",
    "tutanota.com",
    "tuta.com",
    "accounts.google.com",
    "mail.google.com",
    "login.microsoftonline.com",
    "login.live.com",
    "appleid.apple.com",
    "icloud.com",
    "bitwarden.com",
    "1password.com",
    "dashlane.com",
    "aws.amazon.com",
    "dash.cloudflare.com",
];

pub fn default_sensitive_domains() -> Vec<String> {
    DEFAULT_SENSITIVE_DOMAINS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

pub fn normalize_domain_entry(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim_matches('.')
        .to_ascii_lowercase()
}

pub fn is_sensitive_domain(host: &str, domains: &[String]) -> bool {
    let clean_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean_host.is_empty() {
        return false;
    }
    for raw in domains {
        let entry = normalize_domain_entry(raw);
        if entry.is_empty() {
            continue;
        }
        if clean_host == entry || clean_host.ends_with(&format!(".{}", entry)) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_domain_matches_exact_and_subdomains_only() {
        let list = default_sensitive_domains();
        assert!(is_sensitive_domain("paypal.com", &list));
        assert!(is_sensitive_domain("www.paypal.com", &list));
        assert!(is_sensitive_domain("banking.ing.de", &list));
        assert!(is_sensitive_domain("accounts.google.com", &list));
        assert!(!is_sensitive_domain("notpaypal.com", &list));
        assert!(!is_sensitive_domain("duckduckgo.com", &list));
        assert!(!is_sensitive_domain("youtube.com", &list));
    }
}
