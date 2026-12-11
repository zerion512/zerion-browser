use crate::vault::schema::SecureNoteEntry;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub fn build_note(id: Option<String>, title: String, body: String) -> SecureNoteEntry {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    SecureNoteEntry {
        id: id.unwrap_or_else(|| Uuid::new_v4().to_string()),
        title: title.trim().to_string(),
        body,
        updated_at: ts,
    }
}
