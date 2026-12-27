use crate::crypto::memlock::{LockedKey, LockedSeed};
use crate::error::{ZerionError, ZerionResult};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha512;
use zeroize::Zeroize;

type HmacSha512 = Hmac<Sha512>;

pub const ARGON2_MIN_MEM_KIB: u32 = 65536;
pub const ARGON2_MAX_MEM_KIB: u32 = 524288;

pub const ARGON2_MEM_KIB_V6: u32 = 131072;
pub const ARGON2_ITERATIONS_V6: u32 = 4;
pub const ARGON2_LANES_V6: u32 = 4;

pub const ARGON2_MEM_KIB_V5: u32 = 65536;
pub const ARGON2_ITERATIONS_V5: u32 = 4;
pub const ARGON2_LANES_V5: u32 = 4;

pub const ARGON2_MEM_KIB_V4: u32 = 131072;
pub const ARGON2_ITERATIONS_V4: u32 = 4;
pub const ARGON2_LANES_V4: u32 = 4;

pub const ARGON2_MEM_KIB_V3: u32 = 65536;
pub const ARGON2_ITERATIONS_V3: u32 = 3;
pub const ARGON2_LANES_V3: u32 = 4;

pub fn validate_kdf_mem_kib(mem_kib: u32, default_kib: u32) -> ZerionResult<u32> {
    let effective = if mem_kib == 0 { default_kib } else { mem_kib };
    if !(ARGON2_MIN_MEM_KIB..=ARGON2_MAX_MEM_KIB).contains(&effective) {
        return Err(ZerionError::Crypto(
            "kdf memory parameter out of safe bounds".to_string(),
        ));
    }
    Ok(effective)
}

pub fn generate_salt_64() -> [u8; 64] {
    let mut salt = [0u8; 64];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn generate_keyfile_bytes() -> [u8; 64] {
    let mut raw = [0u8; 64];
    OsRng.fill_bytes(&mut raw);
    raw
}

pub fn derive_master_seed(
    passphrase: &str,
    salt: &[u8; 64],
    keyfile: Option<&[u8]>,
    mem_kib: u32,
) -> ZerionResult<LockedSeed> {
    if passphrase.len() < 8 {
        return Err(ZerionError::Crypto(
            "password must be at least 8 characters".to_string(),
        ));
    }
    let safe_mem = validate_kdf_mem_kib(mem_kib, ARGON2_MEM_KIB_V6)?;
    let params = Params::new(safe_mem, ARGON2_ITERATIONS_V6, ARGON2_LANES_V6, Some(64))
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut raw = [0u8; 64];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut raw)
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;

    if let Some(kf) = keyfile {
        if !kf.is_empty() {
            let mut mac = <HmacSha512 as Mac>::new_from_slice(kf)
                .map_err(|e| ZerionError::Crypto(e.to_string()))?;
            mac.update(b"ZERION_V6_KEYFILE_MIX:");
            mac.update(&raw);
            mac.update(salt);
            let digest = mac.finalize().into_bytes();
            raw.copy_from_slice(&digest[..64]);
        }
    }

    let locked = LockedSeed::new(raw);
    raw.zeroize();
    Ok(locked)
}

pub fn derive_master_seed_v5(
    passphrase: &str,
    salt: &[u8; 64],
    keyfile: Option<&[u8]>,
    mem_kib: u32,
) -> ZerionResult<LockedSeed> {
    if passphrase.len() < 8 {
        return Err(ZerionError::Crypto(
            "password must be at least 8 characters".to_string(),
        ));
    }
    let safe_mem = validate_kdf_mem_kib(mem_kib, ARGON2_MEM_KIB_V5)?;
    let params = Params::new(safe_mem, ARGON2_ITERATIONS_V5, ARGON2_LANES_V5, Some(64))
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut raw = [0u8; 64];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut raw)
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;

    if let Some(kf) = keyfile {
        if !kf.is_empty() {
            let mut mac = <HmacSha512 as Mac>::new_from_slice(kf)
                .map_err(|e| ZerionError::Crypto(e.to_string()))?;
            mac.update(b"ZERION_V5_KEYFILE_MIX:");
            mac.update(&raw);
            mac.update(salt);
            let digest = mac.finalize().into_bytes();
            raw.copy_from_slice(&digest[..64]);
        }
    }

    let locked = LockedSeed::new(raw);
    raw.zeroize();
    Ok(locked)
}

pub fn derive_master_key_legacy(
    passphrase: &str,
    salt: &[u8; 32],
    mem_kib: u32,
    iterations: u32,
) -> ZerionResult<LockedKey> {
    if passphrase.len() < 8 {
        return Err(ZerionError::Crypto(
            "password must be at least 8 characters".to_string(),
        ));
    }
    let safe_mem = validate_kdf_mem_kib(mem_kib, ARGON2_MEM_KIB_V3)?;
    let params = Params::new(safe_mem, iterations, 4, Some(32))
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut raw = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut raw)
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let locked = LockedKey::new(raw);
    raw.zeroize();
    Ok(locked)
}

pub fn derive_subkey(master_material: &[u8], salt: &[u8], info: &[u8]) -> ZerionResult<LockedKey> {
    let hk = Hkdf::<Sha512>::new(Some(salt), master_material);
    let mut raw = [0u8; 32];
    hk.expand(info, &mut raw)
        .map_err(|_| ZerionError::Crypto("subkey derivation failed".to_string()))?;
    let locked = LockedKey::new(raw);
    raw.zeroize();
    Ok(locked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_mem_bounds_reject_oom_and_downgrade() {
        assert!(validate_kdf_mem_kib(4_194_304, ARGON2_MEM_KIB_V6).is_err());
        assert!(validate_kdf_mem_kib(1024, ARGON2_MEM_KIB_V6).is_err());
        assert_eq!(validate_kdf_mem_kib(0, ARGON2_MEM_KIB_V6).unwrap(), ARGON2_MEM_KIB_V6);
        assert_eq!(validate_kdf_mem_kib(131072, ARGON2_MEM_KIB_V6).unwrap(), 131072);
    }
}
