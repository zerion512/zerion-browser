use crate::config::SecSettings;
use crate::extensions::schema::InstalledExtension;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CredentialEntry {
    pub id: String,
    pub site: String,
    pub url: String,
    pub username: String,
    pub password: String,
    pub totp_secret: String,
    pub notes: String,
    pub updated_at: u64,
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
}

impl From<&CredentialEntry> for CredentialView {
    fn from(c: &CredentialEntry) -> Self {
        Self {
            id: c.id.clone(),
            site: c.site.clone(),
            url: c.url.clone(),
            username: c.username.clone(),
            has_totp: !c.totp_secret.trim().is_empty(),
            notes: c.notes.clone(),
            updated_at: c.updated_at,
        }
    }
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
