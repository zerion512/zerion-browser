// SPDX-License-Identifier: MIT

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use subtle::ConstantTimeEq;

use crate::trusted_keys::TrustedKey;

pub const MAX_MANIFEST_BYTES: usize = 512 * 1024;
pub const MAX_ARTIFACT_BYTES: u64 = 350 * 1024 * 1024;
pub const MIN_ARTIFACT_BYTES: u64 = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactMeta {
    pub filename: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub schema_version: u32,
    pub product: String,
    pub channel: String,
    pub version: String,
    pub version_code: u64,
    pub min_rollback_floor: u64,
    pub release_tag: String,
    pub published_at: String,
    pub expires_at: String,
    pub key_id: String,
    pub notes: String,
    pub artifacts: BTreeMap<String, ArtifactMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RollbackRecord {
    pub previous_version: String,
    pub previous_version_code: u64,
    pub backup_dir: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StagedUpdate {
    pub version: String,
    pub version_code: u64,
    pub release_tag: String,
    pub staging_dir: String,
    pub artifact_path: String,
    pub unpacked_dir: String,
    pub sha256: String,
    pub notes: String,
    pub verified_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalUpdateState {
    pub installed_version: String,
    pub installed_version_code: u64,
    pub highest_seen_version_code: u64,
    pub last_checked_at: Option<String>,
    pub last_error: Option<String>,
    pub staged: Option<StagedUpdate>,
    pub rollback: Option<RollbackRecord>,
}

impl LocalUpdateState {
    pub fn new_default(version: &str, code: u64) -> Self {
        Self {
            installed_version: version.to_string(),
            installed_version_code: code,
            highest_seen_version_code: code,
            last_checked_at: None,
            last_error: None,
            staged: None,
            rollback: None,
        }
    }

    pub fn load_or_default(path: &Path, version: &str, code: u64) -> Self {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(mut st) = serde_json::from_str::<LocalUpdateState>(&raw) {
                if st.highest_seen_version_code < code {
                    st.highest_seen_version_code = code;
                }
                if st.installed_version_code < code {
                    st.installed_version = version.to_string();
                    st.installed_version_code = code;
                    st.last_error = None;
                    st.staged = None;
                }
                return st;
            }
        }
        Self::new_default(version, code)
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("state dir create failed: {e}"))?;
        }
        let tmp = path.with_extension("json.tmp");
        let body = serde_json::to_string_pretty(self).map_err(|e| format!("state serialize failed: {e}"))?;
        fs::write(&tmp, body).map_err(|e| format!("state write failed: {e}"))?;
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp, path).map_err(|e| format!("state rename failed: {e}"))
    }
}

pub fn parse_semver(s: &str) -> Result<(u64, u64, u64), String> {
    let trimmed = s.trim().trim_start_matches('v');
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("invalid semver: {s}"));
    }
    let maj = parts[0].parse::<u64>().map_err(|_| format!("invalid major: {s}"))?;
    let min = parts[1].parse::<u64>().map_err(|_| format!("invalid minor: {s}"))?;
    let pat = parts[2].parse::<u64>().map_err(|_| format!("invalid patch: {s}"))?;
    Ok((maj, min, pat))
}

pub fn semver_to_code(s: &str) -> Result<u64, String> {
    let (maj, min, pat) = parse_semver(s)?;
    if min >= 1000 || pat >= 1000 {
        return Err("semver component exceeds 999".to_string());
    }
    Ok(maj * 1_000_000 + min * 1_000 + pat)
}

pub fn validate_safe_filename(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 128 {
        return Err("invalid artifact filename length".to_string());
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.contains(':') {
        return Err(format!("unsafe artifact filename: {name}"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!("disallowed characters in filename: {name}"));
    }
    Ok(())
}

pub fn validate_sha256_hex(hex_str: &str) -> Result<[u8; 32], String> {
    if hex_str.len() != 64 || !hex_str.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid sha256 hex".to_string());
    }
    let bytes = hex::decode(hex_str).map_err(|_| "invalid sha256 decode".to_string())?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn verify_file_sha256_and_size(path: &Path, expected_hex: &str, expected_size: u64) -> Result<(), String> {
    let meta = fs::metadata(path).map_err(|e| format!("artifact stat failed: {e}"))?;
    if meta.len() != expected_size {
        return Err(format!(
            "artifact size mismatch: expected {expected_size}, got {}",
            meta.len()
        ));
    }
    let expected = validate_sha256_hex(expected_hex)?;
    let mut file = fs::File::open(path).map_err(|e| format!("artifact open failed: {e}"))?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).map_err(|e| format!("artifact read failed: {e}"))?;
    let actual: [u8; 32] = hasher.finalize().into();
    if actual.ct_eq(&expected).unwrap_u8() != 1 {
        return Err("artifact SHA-256 verification failed".to_string());
    }
    Ok(())
}

pub fn key_fingerprint(public_key_hex: &str) -> String {
    if let Ok(raw) = hex::decode(public_key_hex) {
        let digest = Sha256::digest(&raw);
        let h = hex::encode(digest);
        return h[..16].to_string();
    }
    "invalid".to_string()
}

pub fn verify_manifest_bytes(
    raw_bytes: &[u8],
    sig_b64: &str,
    expected_tag: &str,
    current_version: &str,
    current_code: u64,
    highest_seen_code: u64,
    now_utc: DateTime<Utc>,
    trusted_keys: &[TrustedKey],
) -> Result<UpdateManifest, String> {
    if trusted_keys.is_empty() {
        return Err("no trusted release signing keys configured".to_string());
    }
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_MANIFEST_BYTES {
        return Err("manifest size out of bounds".to_string());
    }
    let sig_bytes = B64
        .decode(sig_b64.trim())
        .map_err(|_| "invalid base64 signature".to_string())?;
    if sig_bytes.len() != 64 {
        return Err("signature must be 64 bytes".to_string());
    }
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature conversion failed".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);

    let manifest: UpdateManifest =
        serde_json::from_slice(raw_bytes).map_err(|e| format!("manifest JSON invalid: {e}"))?;

    if manifest.schema_version != 1 {
        return Err(format!("unsupported manifest schema_version: {}", manifest.schema_version));
    }
    if manifest.product != "zerion" {
        return Err(format!("unexpected manifest product: {}", manifest.product));
    }
    if manifest.channel != "stable" {
        return Err(format!("unexpected manifest channel: {}", manifest.channel));
    }

    let trusted = trusted_keys
        .iter()
        .find(|k| k.active && k.id == manifest.key_id)
        .ok_or_else(|| format!("untrusted or inactive signing key_id: {}", manifest.key_id))?;

    let pk_vec = hex::decode(trusted.public_key_hex)
        .map_err(|_| "pinned public key hex malformed".to_string())?;
    if pk_vec.len() != 32 {
        return Err("pinned public key length invalid".to_string());
    }
    let pk_arr: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| "pinned public key conversion failed".to_string())?;
    let verifying_key =
        VerifyingKey::from_bytes(&pk_arr).map_err(|_| "pinned public key invalid".to_string())?;

    verifying_key
        .verify_strict(raw_bytes, &signature)
        .map_err(|_| "Ed25519 manifest signature verification failed".to_string())?;

    if manifest.release_tag != expected_tag {
        return Err(format!(
            "release tag mismatch: manifest={} release={}",
            manifest.release_tag, expected_tag
        ));
    }

    let published: DateTime<Utc> = manifest
        .published_at
        .parse()
        .map_err(|_| "invalid published_at timestamp".to_string())?;
    let expires: DateTime<Utc> = manifest
        .expires_at
        .parse()
        .map_err(|_| "invalid expires_at timestamp".to_string())?;
    if expires <= now_utc {
        return Err("signed manifest has expired (freeze protection)".to_string());
    }
    if published > now_utc + chrono::Duration::minutes(10) {
        return Err("manifest published_at is in the future".to_string());
    }
    if expires <= published {
        return Err("manifest expires_at must be after published_at".to_string());
    }

    let cur_sem = parse_semver(current_version)?;
    let new_sem = parse_semver(&manifest.version)?;
    if manifest.version_code < highest_seen_code {
        return Err(format!(
            "rollback blocked: manifest code {} < high-water mark {}",
            manifest.version_code, highest_seen_code
        ));
    }
    if manifest.min_rollback_floor > manifest.version_code {
        return Err("invalid min_rollback_floor".to_string());
    }
    if manifest.version_code < current_code || new_sem < cur_sem {
        return Err(format!(
            "downgrade blocked: {} ({}) < current {} ({})",
            manifest.version, manifest.version_code, current_version, current_code
        ));
    }

    let portable = manifest
        .artifacts
        .get("win64_portable")
        .ok_or_else(|| "manifest missing win64_portable artifact".to_string())?;
    validate_safe_filename(&portable.filename)?;
    validate_sha256_hex(&portable.sha256)?;
    if portable.size < MIN_ARTIFACT_BYTES || portable.size > MAX_ARTIFACT_BYTES {
        return Err("artifact size out of allowed bounds".to_string());
    }

    for meta in manifest.artifacts.values() {
        validate_safe_filename(&meta.filename)?;
        validate_sha256_hex(&meta.sha256)?;
        if meta.size < MIN_ARTIFACT_BYTES || meta.size > MAX_ARTIFACT_BYTES {
            return Err("secondary artifact size out of allowed bounds".to_string());
        }
    }

    Ok(manifest)
}
