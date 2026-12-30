use crate::config::SecSettings;
use crate::extensions::schema::InstalledExtension;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn default_category() -> String {
    "General".to_string()
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub updated_at: u64,
}

impl std::fmt::Debug for PasswordHistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHistoryEntry")
            .field("password", &"[REDACTED]")
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CredentialEntry {
    pub id: String,
    pub site: String,
    pub url: String,
    pub username: String,
    pub password: String,
    pub totp_secret: String,
    pub notes: String,
    pub updated_at: u64,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,
}

impl std::fmt::Debug for CredentialEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialEntry")
            .field("id", &self.id)
            .field("site", &self.site)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("totp_secret", &"[REDACTED]")
            .field("notes", &"[REDACTED]")
            .finish()
    }
}

const COMMON_WEAK_PATTERNS: &[&str] = &[
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon",
    "football", "baseball", "sunshine", "master", "shadow", "passw0rd",
    "qwerty123", "111111", "000000", "zaq12wsx", "trustno1", "secret",
];

pub fn is_common_password(pw: &str) -> bool {
    let lower = pw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    if COMMON_WEAK_PATTERNS.iter().any(|p| lower == *p || (lower.len() <= 14 && lower.contains(p))) {
        return true;
    }
    let bytes = lower.as_bytes();
    if bytes.len() >= 6 && bytes.iter().all(|&b| b == bytes[0]) {
        return true;
    }
    false
}

pub fn score_password_strength(pw: &str) -> u8 {
    if pw.is_empty() {
        return 0;
    }
    let len = pw.chars().count();
    let mut classes = 0u8;
    if pw.chars().any(|c| c.is_ascii_uppercase()) {
        classes += 1;
    }
    if pw.chars().any(|c| c.is_ascii_lowercase()) {
        classes += 1;
    }
    if pw.chars().any(|c| c.is_ascii_digit()) {
        classes += 1;
    }
    if pw.chars().any(|c| !c.is_ascii_alphanumeric()) {
        classes += 1;
    }
    let unique_chars = {
        let mut seen: Vec<char> = pw.chars().collect();
        seen.sort_unstable();
        seen.dedup();
        seen.len()
    };
    let len_pts = match len {
        0..=5 => 8,
        6..=7 => 18,
        8..=10 => 34,
        11..=13 => 52,
        14..=17 => 68,
        18..=23 => 78,
        _ => 84,
    };
    let class_pts = match classes {
        0..=1 => 0,
        2 => 8,
        3 => 14,
        _ => 18,
    };
    let mut score = (len_pts + class_pts).min(100);
    if unique_chars <= 4 && len >= 6 {
        score = score.min(30);
    }
    if is_common_password(pw) {
        score = score.min(28);
    }
    score
}

#[derive(Debug, Clone, Serialize)]
pub struct CredentialView {
    pub id: String,
    pub site: String,
    pub url: String,
    pub username: String,
    pub has_totp: bool,
    pub notes: String,
    pub updated_at: u64,
    pub created_at: u64,
    pub category: String,
    pub favorite: bool,
    pub strength: u8,
    pub reused: bool,
    pub is_common: bool,
    pub history_count: usize,
}

impl CredentialView {
    pub fn from_entry(c: &CredentialEntry, reused: bool) -> Self {
        let cat = if c.category.trim().is_empty() {
            "General".to_string()
        } else {
            c.category.clone()
        };
        Self {
            id: c.id.clone(),
            site: c.site.clone(),
            url: c.url.clone(),
            username: c.username.clone(),
            has_totp: !c.totp_secret.trim().is_empty(),
            notes: c.notes.clone(),
            updated_at: c.updated_at,
            created_at: if c.created_at > 0 { c.created_at } else { c.updated_at },
            category: cat,
            favorite: c.favorite,
            strength: score_password_strength(&c.password),
            reused,
            is_common: is_common_password(&c.password),
            history_count: c.password_history.len(),
        }
    }
}

impl From<&CredentialEntry> for CredentialView {
    fn from(c: &CredentialEntry) -> Self {
        Self::from_entry(c, false)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PasswordHistoryView {
    pub index: usize,
    pub updated_at: u64,
    pub strength: u8,
    pub length: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BookmarkEntry {
    pub id: String,
    pub title: String,
    pub url: String,
    pub folder: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecureNoteEntry {
    pub id: String,
    pub title: String,
    pub body: String,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultPayload {
    pub credentials: Vec<CredentialEntry>,
    pub bookmarks: Vec<BookmarkEntry>,
    pub notes: Vec<SecureNoteEntry>,
    #[serde(default)]
    pub extensions: Vec<InstalledExtension>,
    pub settings: SecSettings,
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        self.credentials.clear();
        self.bookmarks.clear();
        self.notes.clear();
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultStatus {
    pub exists: bool,
    pub unlocked: bool,
    pub credential_count: usize,
    pub bookmark_count: usize,
    pub note_count: usize,
    pub ram_locked: bool,
    pub ram_sealed: bool,
    pub keyfile_bound: bool,
    pub hardware_bound: bool,
    pub tpm_bound: bool,
    pub tpm_user_presence: bool,
    pub ram_only: bool,
    pub session_encrypted: bool,
    pub usb_key_present: bool,
    pub cipher_version: u8,
}
