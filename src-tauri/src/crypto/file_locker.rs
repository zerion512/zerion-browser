use crate::crypto::cipher::{
    decode_salt_64, open_v5, open_v6, open_v7, open_v8, seal_v8, VaultContainer, VAULT_VERSION_V5,
    VAULT_VERSION_V6, VAULT_VERSION_V7,
};
use crate::crypto::kdf::{
    derive_master_seed, derive_master_seed_v5, generate_salt_64, validate_kdf_mem_kib,
    ARGON2_MEM_KIB_V5, ARGON2_MEM_KIB_V6,
};
use crate::error::{ZerionError, ZerionResult};
use crate::sec::shredder::{is_reparse_or_symlink, shred_file};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize)]
pub struct FileLockReport {
    pub output_path: String,
    pub original_bytes: u64,
    pub output_bytes: u64,
    pub sha256: String,
    pub action: String,
}

pub fn encrypt_local_file(
    input_path: &str,
    passphrase: &str,
    shred_source: bool,
) -> ZerionResult<FileLockReport> {
    let clean = input_path.trim().trim_matches('"');
    let src = Path::new(clean);
    if is_reparse_or_symlink(src) {
        return Err(ZerionError::Io("refusing symlink or reparse point".to_string()));
    }
    if !src.exists() || !src.is_file() {
        return Err(ZerionError::Io("source file not found".to_string()));
    }
    let mut raw = fs::read(src)?;
    let original_bytes = raw.len() as u64;

    let salt = generate_salt_64();
    let seed = derive_master_seed(passphrase, &salt, None, ARGON2_MEM_KIB_V6)?;
    let container = seal_v8(&*seed.copy_out(), &salt, &raw, false, false, false, false)?;
    raw.zeroize();

    let encoded = serde_json::to_vec(&container)?;
    let digest = hex::encode(Sha256::digest(&encoded));

    let out_path = PathBuf::from(format!("{}.zrn", clean));
    if is_reparse_or_symlink(&out_path) {
        return Err(ZerionError::Io("refusing symlink target".to_string()));
    }
    fs::write(&out_path, &encoded)?;
    let output_bytes = encoded.len() as u64;

    if shred_source {
        let _ = shred_file(src);
    }

    Ok(FileLockReport {
        output_path: out_path.to_string_lossy().to_string(),
        original_bytes,
        output_bytes,
        sha256: digest,
        action: "encrypted".to_string(),
    })
}

pub fn decrypt_local_file(
    input_path: &str,
    passphrase: &str,
) -> ZerionResult<FileLockReport> {
    let clean = input_path.trim().trim_matches('"');
    let src = Path::new(clean);
    if is_reparse_or_symlink(src) {
        return Err(ZerionError::Io("refusing symlink or reparse point".to_string()));
    }
    if !src.exists() || !src.is_file() {
        return Err(ZerionError::Io("encrypted file not found".to_string()));
    }
    let raw_text = fs::read_to_string(src)?;
    let original_bytes = raw_text.len() as u64;
    let container: VaultContainer = serde_json::from_str(&raw_text)?;
    let salt = decode_salt_64(&container.salt)?;

    let plaintext = if container.version == VAULT_VERSION_V5 {
        let raw_mem = if container.kdf_mem_kib > 0 { container.kdf_mem_kib } else if container.kdf.contains("256m") { 262144 } else { ARGON2_MEM_KIB_V5 };
        let mem = validate_kdf_mem_kib(raw_mem, ARGON2_MEM_KIB_V5)?;
        let seed = derive_master_seed_v5(passphrase, &salt, None, mem)?;
        open_v5(&*seed.copy_out(), &container)?
    } else if container.version == VAULT_VERSION_V6 {
        let mem = validate_kdf_mem_kib(container.kdf_mem_kib, ARGON2_MEM_KIB_V6)?;
        let seed = derive_master_seed(passphrase, &salt, None, mem)?;
        open_v6(&*seed.copy_out(), &container)?
    } else if container.version == VAULT_VERSION_V7 {
        let mem = validate_kdf_mem_kib(container.kdf_mem_kib, ARGON2_MEM_KIB_V6)?;
        let seed = derive_master_seed(passphrase, &salt, None, mem)?;
        open_v7(&*seed.copy_out(), &container)?
    } else {
        let mem = validate_kdf_mem_kib(container.kdf_mem_kib, ARGON2_MEM_KIB_V6)?;
        let seed = derive_master_seed(passphrase, &salt, None, mem)?;
        open_v8(&*seed.copy_out(), &container)?
    };

    let target_str = if let Some(stripped) = clean.strip_suffix(".zrn") {
        if Path::new(stripped).exists() {
            format!("{}.decrypted", stripped)
        } else {
            stripped.to_string()
        }
    } else {
        format!("{}.decrypted", clean)
    };
    let out_path = PathBuf::from(&target_str);
    if is_reparse_or_symlink(&out_path) {
        return Err(ZerionError::Io("refusing symlink target".to_string()));
    }
    fs::write(&out_path, plaintext.as_slice())?;
    let digest = hex::encode(Sha256::digest(plaintext.as_slice()));

    Ok(FileLockReport {
        output_path: out_path.to_string_lossy().to_string(),
        original_bytes,
        output_bytes: plaintext.len() as u64,
        sha256: digest,
        action: "decrypted".to_string(),
    })
}
