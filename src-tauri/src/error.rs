use serde::Serialize;
use std::fmt;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "code", content = "message")]
pub enum ZerionError {
    Crypto(String),
    VaultLocked,
    VaultNotFound,
    InvalidPassphrase,
    InvalidUrl(String),
    NavigationBlocked(String),
    TabNotFound(String),
    WorkspaceNotFound(String),
    Io(String),
    Network(String),
    Clipboard(String),
    UpdateRequired(String),
    System(String),
}

impl fmt::Display for ZerionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(m) => write!(f, "crypto error: {}", m),
            Self::VaultLocked => write!(f, "vault is locked"),
            Self::VaultNotFound => write!(f, "vault file does not exist"),
            Self::InvalidPassphrase => write!(f, "wrong master password"),
            Self::InvalidUrl(m) => write!(f, "invalid address: {}", m),
            Self::NavigationBlocked(m) => write!(f, "blocked: {}", m),
            Self::TabNotFound(id) => write!(f, "tab not found: {}", id),
            Self::WorkspaceNotFound(id) => write!(f, "workspace not found: {}", id),
            Self::Io(m) => write!(f, "file error: {}", m),
            Self::Network(m) => write!(f, "network error: {}", m),
            Self::Clipboard(m) => write!(f, "clipboard error: {}", m),
            Self::UpdateRequired(m) => write!(f, "update required: {}", m),
            Self::System(m) => write!(f, "system error: {}", m),
        }
    }
}

impl std::error::Error for ZerionError {}

impl From<std::io::Error> for ZerionError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

impl From<serde_json::Error> for ZerionError {
    fn from(err: serde_json::Error) -> Self {
        Self::Crypto(err.to_string())
    }
}

pub type ZerionResult<T> = Result<T, ZerionError>;
