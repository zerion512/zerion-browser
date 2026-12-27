use crate::config::MAX_HISTORY_ITEMS;
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct HistoryEntry {
    pub url: String,
    pub title: String,
    pub timestamp: u64,
}

pub fn push_ram_history(list: &mut Vec<HistoryEntry>, url: String, title: String) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    list.insert(
        0,
        HistoryEntry {
            url,
            title,
            timestamp: ts,
        },
    );
    if list.len() > MAX_HISTORY_ITEMS {
        list.truncate(MAX_HISTORY_ITEMS);
    }
}
