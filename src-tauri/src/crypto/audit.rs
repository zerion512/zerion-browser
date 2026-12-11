use crate::vault::schema::{is_common_password, score_password_strength, CredentialEntry};
use serde::Serialize;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct VaultHealthReport {
    pub total: usize,
    pub weak_count: usize,
    pub reused_count: usize,
    pub without_2fa_count: usize,
    pub stale_count: usize,
    pub common_count: usize,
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
            stale_count: 0,
            common_count: 0,
            score: 100,
        };
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let stale_cutoff = now.saturating_sub(180 * 86400);

    let mut freq: HashMap<&str, usize> = HashMap::new();
    let mut weak_count = 0usize;
    let mut without_2fa_count = 0usize;
    let mut stale_count = 0usize;
    let mut common_count = 0usize;

    for item in items {
        if !item.password.is_empty() {
            *freq.entry(item.password.as_str()).or_insert(0) += 1;
        }
        let strength = score_password_strength(&item.password);
        if strength < 60 {
            weak_count += 1;
        }
        if is_common_password(&item.password) {
            common_count += 1;
        }
        if item.totp_secret.trim().is_empty() {
            without_2fa_count += 1;
        }
        if item.updated_at > 0 && item.updated_at < stale_cutoff {
            stale_count += 1;
        }
    }

    let reused_count = items
        .iter()
        .filter(|i| !i.password.is_empty() && freq.get(i.password.as_str()).copied().unwrap_or(0) > 1)
        .count();

    let penalty = ((weak_count * 26 + reused_count * 30 + common_count * 15 + without_2fa_count * 4 + stale_count * 4) / total).min(100);
    let score = 100u8.saturating_sub(penalty as u8);

    VaultHealthReport {
        total,
        weak_count,
        reused_count,
        without_2fa_count,
        stale_count,
        common_count,
        score,
    }
}
