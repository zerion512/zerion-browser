use crate::config::{vault_file_path, vault_tpm_key_path, vault_up_key_path};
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
use crate::crypto::memlock::LockedSeed;
use crate::crypto::ram_vault::{RamCipherEngine, SealedRamBlob};
use crate::error::{ZerionError, ZerionResult};
use crate::sec::machine_bind::{hardware_fingerprint, hardware_fingerprint_v7};
use crate::sec::session_vault::destroy_session_vault_file;
use crate::sec::shredder::shred_file;
use crate::sec::tpm_seal::{
    tpm_seal_user_presence_secret, tpm_seal_vault_secret, tpm_unseal_user_presence_secret,
    tpm_unseal_vault_secret,
};
use crate::state::VaultSession;
use crate::vault::schema::VaultPayload;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha512};
use std::fs::{self, File};
use std::io::Write;
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};

pub struct UnlockedVaultParts {
    pub seed: LockedSeed,
    pub salt: [u8; 64],
    pub keyfile_bound: bool,
    pub hardware_bound: bool,
    pub tpm_bound: bool,
    pub tpm_user_presence: bool,
    pub payload: VaultPayload,
}

pub fn vault_exists() -> bool {
    let path = vault_file_path();
    fs::metadata(&path)
        .map(|m| m.is_file() && m.len() > 20)
        .unwrap_or(false)
}

fn write_atomic_bytes(path: &std::path::Path, bytes: &[u8]) -> bool {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("tmp");
    if let Ok(mut f) = File::create(&tmp) {
        if f.write_all(bytes).is_ok() {
            let _ = f.sync_all();
            if fs::rename(&tmp, path).is_err() {
                if fs::write(path, bytes).is_err() {
                    let _ = fs::remove_file(&tmp);
                    return false;
                }
                let _ = fs::remove_file(&tmp);
            }
            return true;
        }
    }
    let _ = fs::remove_file(&tmp);
    false
}

fn load_or_create_vault_tpm_secret(allow_create: bool) -> Option<Zeroizing<[u8; 64]>> {
    let tpm_path = vault_tpm_key_path();
    if tpm_path.exists() {
        let sealed = fs::read(&tpm_path).ok()?;
        let unsealed = tpm_unseal_vault_secret(&sealed)?;
        let mut out = Zeroizing::new([0u8; 64]);
        if unsealed.len() == 64 {
            out.copy_from_slice(&unsealed);
            return Some(out);
        }
        if !unsealed.is_empty() {
            let h = Sha512::digest(&*unsealed);
            out.copy_from_slice(&h[..64]);
            return Some(out);
        }
        return None;
    }

    if !allow_create {
        return None;
    }

    let mut raw = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(&mut *raw);
    let sealed = tpm_seal_vault_secret(&*raw)?;
    if write_atomic_bytes(&tpm_path, &sealed) {
        Some(raw)
    } else {
        None
    }
}

fn load_or_create_user_presence_secret(allow_create: bool) -> Option<Zeroizing<[u8; 64]>> {
    let up_path = vault_up_key_path();
    if !allow_create {
        if !up_path.exists() {
            return None;
        }
        let sealed = fs::read(&up_path).ok()?;
        let unsealed = tpm_unseal_user_presence_secret(&sealed)?;
        let mut out = Zeroizing::new([0u8; 64]);
        if unsealed.len() == 64 {
            out.copy_from_slice(&unsealed);
            return Some(out);
        }
        if !unsealed.is_empty() {
            let h = Sha512::digest(&*unsealed);
            out.copy_from_slice(&h[..64]);
            return Some(out);
        }
        return None;
    }

    let mut raw = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(&mut *raw);
    let sealed = tpm_seal_user_presence_secret(&*raw)?;
    if write_atomic_bytes(&up_path, &sealed) {
        Some(raw)
    } else {
        None
    }
}

fn mix_keyfile_with_hardware_v6(
    keyfile: Option<&[u8]>,
    hardware_bound: bool,
) -> Option<Zeroizing<Vec<u8>>> {
    if !hardware_bound {
        return keyfile
            .filter(|k| !k.is_empty())
            .map(|k| Zeroizing::new(k.to_vec()));
    }
    let hw = hardware_fingerprint();
    let mut hasher = Sha512::new();
    hasher.update(b"ZERION_V7_VAULT_HW_BIND:");
    hasher.update(&hw);
    if let Some(kf) = keyfile {
        if !kf.is_empty() {
            hasher.update(b":KF:");
            hasher.update(kf);
        }
    }
    let out = hasher.finalize();
    Some(Zeroizing::new(out.to_vec()))
}

fn mix_keyfile_v7(
    keyfile: Option<&[u8]>,
    hardware_bound: bool,
    tpm_secret: Option<&[u8; 64]>,
) -> Option<Zeroizing<Vec<u8>>> {
    if !hardware_bound && tpm_secret.is_none() {
        return keyfile
            .filter(|k| !k.is_empty())
            .map(|k| Zeroizing::new(k.to_vec()));
    }
    let mut hasher = Sha512::new();
    hasher.update(b"ZERION_V17_VAULT_ROOT_BIND:");
    if hardware_bound {
        let hw = hardware_fingerprint_v7();
        hasher.update(b":HW7:");
        hasher.update(&hw);
    }
    if let Some(tpm) = tpm_secret {
        hasher.update(b":TPM2:");
        hasher.update(tpm);
    }
    if let Some(kf) = keyfile {
        if !kf.is_empty() {
            hasher.update(b":KF:");
            hasher.update(kf);
        }
    }
    let out = hasher.finalize();
    Some(Zeroizing::new(out.to_vec()))
}

fn mix_keyfile_v8(
    keyfile: Option<&[u8]>,
    hardware_bound: bool,
    tpm_secret: Option<&[u8; 64]>,
    up_secret: Option<&[u8; 64]>,
) -> Option<Zeroizing<Vec<u8>>> {
    if !hardware_bound && tpm_secret.is_none() && up_secret.is_none() {
        return keyfile
            .filter(|k| !k.is_empty())
            .map(|k| Zeroizing::new(k.to_vec()));
    }
    let mut hasher = Sha512::new();
    hasher.update(b"ZERION_V18_VAULT_ROOT_BIND:");
    if hardware_bound {
        let hw = hardware_fingerprint_v7();
        hasher.update(b":HW7:");
        hasher.update(&hw);
    }
    if let Some(tpm) = tpm_secret {
        hasher.update(b":TPM2:");
        hasher.update(tpm);
    }
    if let Some(up) = up_secret {
        hasher.update(b":UP18:");
        hasher.update(up);
    }
    if let Some(kf) = keyfile {
        if !kf.is_empty() {
            hasher.update(b":KF:");
            hasher.update(kf);
        }
    }
    let out = hasher.finalize();
    Some(Zeroizing::new(out.to_vec()))
}

fn write_vault_disk(
    seed: &[u8; 64],
    salt: &[u8; 64],
    keyfile_bound: bool,
    hardware_bound: bool,
    tpm_bound: bool,
    tpm_user_presence: bool,
    json_bytes: &[u8],
) -> ZerionResult<()> {
    let container = seal_v8(
        seed,
        salt,
        json_bytes,
        keyfile_bound,
        hardware_bound,
        tpm_bound,
        tpm_user_presence,
    )?;
    let encoded = serde_json::to_string_pretty(&container)?;
    let path = vault_file_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension("zrn.tmp");
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(encoded.as_bytes())?;
        let _ = f.sync_all();
    }
    if fs::rename(&tmp_path, &path).is_err() {
        fs::write(&path, encoded.as_bytes())?;
        let _ = fs::remove_file(&tmp_path);
    }
    Ok(())
}

pub fn seal_payload_in_ram(
    ram: &RamCipherEngine,
    payload: &VaultPayload,
) -> ZerionResult<SealedRamBlob> {
    let json = Zeroizing::new(serde_json::to_vec(payload)?);
    ram.seal_bytes(&json)
}

pub fn open_payload_from_ram(
    ram: &RamCipherEngine,
    session: &VaultSession,
) -> ZerionResult<VaultPayload> {
    let pt = ram.open_bytes(&session.sealed_payload)?;
    let payload: VaultPayload = serde_json::from_slice(&pt)?;
    Ok(payload)
}

pub fn build_session_from_parts(
    ram: &RamCipherEngine,
    parts: UnlockedVaultParts,
) -> ZerionResult<(VaultSession, VaultPayload)> {
    let sealed_payload = seal_payload_in_ram(ram, &parts.payload)?;
    let session = VaultSession {
        seed: parts.seed,
        salt: parts.salt,
        keyfile_bound: parts.keyfile_bound,
        hardware_bound: parts.hardware_bound,
        tpm_bound: parts.tpm_bound,
        tpm_user_presence: parts.tpm_user_presence,
        ram_only: false,
        sealed_payload,
        credential_count: parts.payload.credentials.len(),
        bookmark_count: parts.payload.bookmarks.len(),
        note_count: parts.payload.notes.len(),
        last_activity: Instant::now(),
    };
    Ok((session, parts.payload))
}

pub fn update_session_payload(
    ram: &RamCipherEngine,
    session: &mut VaultSession,
    payload: &VaultPayload,
) -> ZerionResult<()> {
    session.sealed_payload = seal_payload_in_ram(ram, payload)?;
    session.credential_count = payload.credentials.len();
    session.bookmark_count = payload.bookmarks.len();
    session.note_count = payload.notes.len();
    session.last_activity = Instant::now();
    persist_session(ram, session)
}

pub fn create_ram_only_vault(
    ram: &RamCipherEngine,
    payload: &VaultPayload,
) -> ZerionResult<VaultSession> {
    let salt = generate_salt_64();
    let mut raw = [0u8; 64];
    OsRng.fill_bytes(&mut raw);
    let seed = LockedSeed::new(raw);
    raw.zeroize();
    let sealed_payload = seal_payload_in_ram(ram, payload)?;
    Ok(VaultSession {
        seed,
        salt,
        keyfile_bound: false,
        hardware_bound: false,
        tpm_bound: false,
        tpm_user_presence: false,
        ram_only: true,
        sealed_payload,
        credential_count: payload.credentials.len(),
        bookmark_count: payload.bookmarks.len(),
        note_count: payload.notes.len(),
        last_activity: Instant::now(),
    })
}

pub fn create_new_vault_parts(
    passphrase: &str,
    keyfile: Option<&[u8]>,
    hardware_bound: bool,
    request_user_presence: bool,
    payload: VaultPayload,
) -> ZerionResult<UnlockedVaultParts> {
    let salt = generate_salt_64();
    let keyfile_bound = keyfile.map(|k| !k.is_empty()).unwrap_or(false);
    let tpm_secret = if hardware_bound {
        load_or_create_vault_tpm_secret(true)
    } else {
        None
    };
    let tpm_bound = tpm_secret.is_some();

    let up_secret = if request_user_presence {
        let created = load_or_create_user_presence_secret(true).ok_or_else(|| {
            ZerionError::Crypto(
                "Could not create Windows confirmation / PIN key (canceled or unsupported)."
                    .to_string(),
            )
        })?;
        Some(created)
    } else {
        let _ = shred_file(&vault_up_key_path());
        None
    };
    let tpm_user_presence = up_secret.is_some();

    let effective_kf = mix_keyfile_v8(
        keyfile,
        hardware_bound,
        tpm_secret.as_deref(),
        up_secret.as_deref(),
    );
    let seed = derive_master_seed(
        passphrase,
        &salt,
        effective_kf.as_deref().map(|v| v.as_slice()),
        ARGON2_MEM_KIB_V6,
    )?;
    let json = Zeroizing::new(serde_json::to_vec(&payload)?);
    write_vault_disk(
        &*seed.copy_out(),
        &salt,
        keyfile_bound,
        hardware_bound,
        tpm_bound,
        tpm_user_presence,
        &json,
    )?;
    Ok(UnlockedVaultParts {
        seed,
        salt,
        keyfile_bound,
        hardware_bound,
        tpm_bound,
        tpm_user_presence,
        payload,
    })
}

pub fn unlock_existing_vault_parts(
    passphrase: &str,
    keyfile: Option<&[u8]>,
) -> ZerionResult<UnlockedVaultParts> {
    let path = vault_file_path();
    if !vault_exists() {
        return Err(ZerionError::VaultNotFound);
    }
    let raw = fs::read_to_string(&path)?;
    let container: VaultContainer = serde_json::from_str(&raw)?;

    if container.version == VAULT_VERSION_V3 {
        let salt32 = decode_salt_32(&container.salt)?;
        let key = derive_master_key_legacy(
            passphrase,
            &salt32,
            ARGON2_MEM_KIB_V3,
            ARGON2_ITERATIONS_V3,
        )?;
        let plaintext = open_v3_compat(key.as_bytes(), &container)?;
        let payload: VaultPayload = serde_json::from_slice(&plaintext)?;
        return create_new_vault_parts(passphrase, keyfile, true, false, payload);
    }

    if container.version == VAULT_VERSION_V4 {
        let salt32 = decode_salt_32(&container.salt)?;
        let key = derive_master_key_legacy(
            passphrase,
            &salt32,
            ARGON2_MEM_KIB_V4,
            ARGON2_ITERATIONS_V4,
        )?;
        let plaintext = open_v4_compat(key.as_bytes(), &container)?;
        let payload: VaultPayload = serde_json::from_slice(&plaintext)?;
        return create_new_vault_parts(passphrase, keyfile, true, false, payload);
    }

    if container.version == VAULT_VERSION_V5 {
        let salt = decode_salt_64(&container.salt)?;
        let raw_mem = if container.kdf_mem_kib > 0 {
            container.kdf_mem_kib
        } else if container.kdf.contains("256m") {
            262144
        } else {
            ARGON2_MEM_KIB_V5
        };
        let mem = validate_kdf_mem_kib(raw_mem, ARGON2_MEM_KIB_V5)?;
        let seed = derive_master_seed_v5(passphrase, &salt, keyfile, mem)?;
        let plaintext = open_v5(&*seed.copy_out(), &container)?;
        let payload: VaultPayload = serde_json::from_slice(&plaintext)?;
        return create_new_vault_parts(passphrase, keyfile, true, false, payload);
    }

    if container.version == VAULT_VERSION_V6 {
        let salt = decode_salt_64(&container.salt)?;
        let mem = validate_kdf_mem_kib(container.kdf_mem_kib, ARGON2_MEM_KIB_V6)?;
        let effective_kf = mix_keyfile_with_hardware_v6(keyfile, container.hardware_bound);
        let seed = derive_master_seed(
            passphrase,
            &salt,
            effective_kf.as_deref().map(|v| v.as_slice()),
            mem,
        )?;
        let plaintext = open_v6(&*seed.copy_out(), &container)?;
        let payload: VaultPayload = serde_json::from_slice(&plaintext)?;
        return create_new_vault_parts(passphrase, keyfile, container.hardware_bound, false, payload);
    }

    if container.version == VAULT_VERSION_V7 {
        let salt = decode_salt_64(&container.salt)?;
        let mem = validate_kdf_mem_kib(container.kdf_mem_kib, ARGON2_MEM_KIB_V6)?;
        let tpm_secret = if container.tpm_bound {
            Some(
                load_or_create_vault_tpm_secret(false).ok_or_else(|| {
                    ZerionError::Crypto(
                        "TPM 2.0 hardware key (vault.tpm) unavailable".to_string(),
                    )
                })?,
            )
        } else {
            None
        };
        let effective_kf = mix_keyfile_v7(keyfile, container.hardware_bound, tpm_secret.as_deref());
        let seed = derive_master_seed(
            passphrase,
            &salt,
            effective_kf.as_deref().map(|v| v.as_slice()),
            mem,
        )?;
        let plaintext = open_v7(&*seed.copy_out(), &container)?;
        let payload: VaultPayload = serde_json::from_slice(&plaintext)?;
        return create_new_vault_parts(passphrase, keyfile, container.hardware_bound, false, payload);
    }

    let salt = decode_salt_64(&container.salt)?;
    let mem = validate_kdf_mem_kib(container.kdf_mem_kib, ARGON2_MEM_KIB_V6)?;
    let tpm_secret = if container.tpm_bound {
        Some(
            load_or_create_vault_tpm_secret(false).ok_or_else(|| {
                ZerionError::Crypto(
                    "TPM 2.0 hardware key (vault.tpm) unavailable".to_string(),
                )
            })?,
        )
    } else {
        None
    };
    let up_secret = if container.tpm_user_presence {
        Some(
            load_or_create_user_presence_secret(false).ok_or_else(|| {
                ZerionError::Crypto(
                    "Windows confirmation / PIN key (vault_up.tpm) canceled or unavailable"
                        .to_string(),
                )
            })?,
        )
    } else {
        None
    };
    let effective_kf = mix_keyfile_v8(
        keyfile,
        container.hardware_bound,
        tpm_secret.as_deref(),
        up_secret.as_deref(),
    );
    let seed = derive_master_seed(
        passphrase,
        &salt,
        effective_kf.as_deref().map(|v| v.as_slice()),
        mem,
    )?;
    let plaintext = open_v8(&*seed.copy_out(), &container)?;
    let payload: VaultPayload = serde_json::from_slice(&plaintext)?;
    Ok(UnlockedVaultParts {
        seed,
        salt,
        keyfile_bound: container.keyfile_bound,
        hardware_bound: container.hardware_bound,
        tpm_bound: container.tpm_bound,
        tpm_user_presence: container.tpm_user_presence,
        payload,
    })
}

pub fn rekey_session(
    ram: &RamCipherEngine,
    session: &mut VaultSession,
    new_passphrase: &str,
    keyfile: Option<&[u8]>,
    hardware_bound: bool,
    request_user_presence: bool,
) -> ZerionResult<()> {
    let new_salt = generate_salt_64();
    let keyfile_bound = keyfile.map(|k| !k.is_empty()).unwrap_or(false);
    let tpm_secret = if hardware_bound {
        load_or_create_vault_tpm_secret(true)
    } else {
        None
    };
    let tpm_bound = tpm_secret.is_some();

    let up_secret = if request_user_presence {
        let created = load_or_create_user_presence_secret(true).ok_or_else(|| {
            ZerionError::Crypto(
                "Could not create Windows confirmation / PIN key.".to_string(),
            )
        })?;
        Some(created)
    } else {
        let _ = shred_file(&vault_up_key_path());
        None
    };
    let tpm_user_presence = up_secret.is_some();

    let effective_kf = mix_keyfile_v8(
        keyfile,
        hardware_bound,
        tpm_secret.as_deref(),
        up_secret.as_deref(),
    );
    let new_seed = derive_master_seed(
        new_passphrase,
        &new_salt,
        effective_kf.as_deref().map(|v| v.as_slice()),
        ARGON2_MEM_KIB_V6,
    )?;
    session.salt = new_salt;
    session.seed = new_seed;
    session.keyfile_bound = keyfile_bound;
    session.hardware_bound = hardware_bound;
    session.tpm_bound = tpm_bound;
    session.tpm_user_presence = tpm_user_presence;
    session.ram_only = false;
    session.last_activity = Instant::now();
    persist_session(ram, session)
}

pub fn persist_session(ram: &RamCipherEngine, session: &VaultSession) -> ZerionResult<()> {
    if session.ram_only {
        return Ok(());
    }
    let json_bytes = ram.open_bytes(&session.sealed_payload)?;
    write_vault_disk(
        &*session.seed.copy_out(),
        &session.salt,
        session.keyfile_bound,
        session.hardware_bound,
        session.tpm_bound,
        session.tpm_user_presence,
        &json_bytes,
    )
}

pub fn destroy_vault_file() -> ZerionResult<()> {
    let path = vault_file_path();
    let tmp_path = path.with_extension("zrn.tmp");
    let _ = shred_file(&tmp_path);
    let _ = shred_file(&vault_tpm_key_path());
    let _ = shred_file(&vault_up_key_path());
    let _ = destroy_session_vault_file();
    shred_file(&path)
}
