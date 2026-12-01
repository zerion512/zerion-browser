use crate::vault::schema::CredentialEntry;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
pub struct VaultHealthReport {
    pub total: usize,
    pub weak_count: usize,
    pub reused_count: usize,
    pub without_2fa_count: usize,
    pub score: u8,
}

pub fn audit_credentials(items: &[CredentialEntry]) -> VaultHealthReport {
    let total = items.len();
    if total == 0 {
        return VaultHealthReport {
            total: 0,
            weak_count: 0,
            reused_count: 0,
            without_2fa_count: 0,
            score: 100,
        };
    }

    let mut freq: HashMap<&str, usize> = HashMap::new();
    let mut weak_count = 0usize;
    let mut without_2fa_count = 0usize;

    for item in items {
        *freq.entry(item.password.as_str()).or_insert(0) += 1;
        let has_upper = item.password.chars().any(|c| c.is_ascii_uppercase());
        let has_lower = item.password.chars().any(|c| c.is_ascii_lowercase());
        let has_digit = item.password.chars().any(|c| c.is_ascii_digit());
        if item.password.len() < 12 || !(has_upper && has_lower && has_digit) {
            weak_count += 1;
        }
        if item.totp_secret.trim().is_empty() {
            without_2fa_count += 1;
        }
    }

    let reused_count = items
        .iter()
        .filter(|i| freq.get(i.password.as_str()).copied().unwrap_or(0) > 1)
        .count();

    let penalty = ((weak_count * 25 + reused_count * 30 + without_2fa_count * 5) / total).min(100);
    let score = 100u8.saturating_sub(penalty as u8);

    VaultHealthReport {
        total,
        weak_count,
        reused_count,
        without_2fa_count,
        score,
    }
}
