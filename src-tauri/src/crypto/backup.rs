use crate::crypto::cipher::{
    decode_salt_32, decode_salt_64, open_v3_compat, open_v4_compat, open_v5, open_v6, open_v7,
    open_v8, seal_v8, VaultContainer, VAULT_VERSION_V3, VAULT_VERSION_V4, VAULT_VERSION_V5,
    VAULT_VERSION_V6, VAULT_VERSION_V7,
};
use crate::crypto::kdf::{
    derive_master_key_legacy, derive_master_seed, derive_master_seed_v5, generate_salt_64,
    validate_kdf_mem_kib, ARGON2_ITERATIONS_V3, ARGON2_ITERATIONS_V4, ARGON2_MEM_KIB_V3,
    ARGON2_MEM_KIB_V4, ARGON2_MEM_KIB_V5, ARGON2_MEM_KIB_V6,
};
use crate::error::ZerionResult;
use crate::vault::schema::VaultPayload;
use zeroize::Zeroize;

pub fn export_encrypted_backup(
    payload: &VaultPayload,
    backup_passphrase: &str,
) -> ZerionResult<String> {
    let salt = generate_salt_64();
    let seed = derive_master_seed(backup_passphrase, &salt, None, ARGON2_MEM_KIB_V6)?;
    let mut json_bytes = serde_json::to_vec(payload)?;
    let container = seal_v8(&*seed.copy_out(), &salt, &json_bytes, false, false, false, false)?;
    json_bytes.zeroize();
    Ok(serde_json::to_string_pretty(&container)?)
}

pub fn import_encrypted_backup(
    raw_json: &str,
    backup_passphrase: &str,
) -> ZerionResult<VaultPayload> {
    let container: VaultContainer = serde_json::from_str(raw_json)?;
    let plaintext = if container.version == VAULT_VERSION_V3 {
        let salt = decode_salt_32(&container.salt)?;
        let key = derive_master_key_legacy(backup_passphrase, &salt, ARGON2_MEM_KIB_V3, ARGON2_ITERATIONS_V3)?;
        open_v3_compat(key.as_bytes(), &container)?
    } else if container.version == VAULT_VERSION_V4 {
        let salt = decode_salt_32(&container.salt)?;
        let key = derive_master_key_legacy(backup_passphrase, &salt, ARGON2_MEM_KIB_V4, ARGON2_ITERATIONS_V4)?;
        open_v4_compat(key.as_bytes(), &container)?
    } else if container.version == VAULT_VERSION_V5 {
        let salt = decode_salt_64(&container.salt)?;
        let raw_mem = if container.kdf_mem_kib > 0 { container.kdf_mem_kib } else if container.kdf.contains("256m") { 262144 } else { ARGON2_MEM_KIB_V5 };
        let mem = validate_kdf_mem_kib(raw_mem, ARGON2_MEM_KIB_V5)?;
        let seed = derive_master_seed_v5(backup_passphrase, &salt, None, mem)?;
        open_v5(&*seed.copy_out(), &container)?
    } else if container.version == VAULT_VERSION_V6 {
        let salt = decode_salt_64(&container.salt)?;
        let mem = validate_kdf_mem_kib(container.kdf_mem_kib, ARGON2_MEM_KIB_V6)?;
        let seed = derive_master_seed(backup_passphrase, &salt, None, mem)?;
        open_v6(&*seed.copy_out(), &container)?
    } else if container.version == VAULT_VERSION_V7 {
        let salt = decode_salt_64(&container.salt)?;
        let mem = validate_kdf_mem_kib(container.kdf_mem_kib, ARGON2_MEM_KIB_V6)?;
        let seed = derive_master_seed(backup_passphrase, &salt, None, mem)?;
        open_v7(&*seed.copy_out(), &container)?
    } else {
        let salt = decode_salt_64(&container.salt)?;
        let mem = validate_kdf_mem_kib(container.kdf_mem_kib, ARGON2_MEM_KIB_V6)?;
        let seed = derive_master_seed(backup_passphrase, &salt, None, mem)?;
        open_v8(&*seed.copy_out(), &container)?
    };
    let payload: VaultPayload = serde_json::from_slice(&plaintext)?;
    Ok(payload)
}
