use crate::config::MAX_AUDIT_LOGS;
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct NetworkEvent {
    pub kind: String,
    pub target: String,
    pub detail: String,
    pub timestamp: u64,
}

pub fn push_audit_event(log: &mut Vec<NetworkEvent>, kind: &str, target: String, detail: String) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    log.insert(
        0,
        NetworkEvent {
            kind: kind.to_string(),
            target,
            detail,
            timestamp: ts,
        },
    );
    if log.len() > MAX_AUDIT_LOGS {
        log.truncate(MAX_AUDIT_LOGS);
    }
}
