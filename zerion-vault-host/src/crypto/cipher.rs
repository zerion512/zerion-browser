use crate::crypto::kdf::{derive_subkey, ARGON2_MEM_KIB_V6};
use crate::error::{ZerionError, ZerionResult};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload as AesPayload},
    Aes256Gcm, Nonce as AesNonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{aead::Payload, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

type HmacSha512 = Hmac<Sha512>;

pub const VAULT_VERSION_V8: u8 = 8;
pub const VAULT_VERSION_V7: u8 = 7;
pub const VAULT_VERSION_V6: u8 = 6;
pub const VAULT_VERSION_V5: u8 = 5;
pub const VAULT_VERSION_V4: u8 = 4;
pub const VAULT_VERSION_V3: u8 = 3;
const PAD_BLOCK_SIZE: usize = 4096;

const L1_AAD_V8: &[u8] = b"ZERION_V8_L1_AES256GCM";
const L2_AAD_V8: &[u8] = b"ZERION_V8_L2_XCHACHA20";
const L3_AAD_V8: &[u8] = b"ZERION_V8_L3_AES256GCM";
const L4_AAD_V8: &[u8] = b"ZERION_V8_L4_XCHACHA20";
const L5_AAD_V8: &[u8] = b"ZERION_V8_L5_AES256GCM";
const L1_INFO_V8: &[u8] = b"zerion/vault/v8/l1-aes256gcm";
const L2_INFO_V8: &[u8] = b"zerion/vault/v8/l2-xchacha20poly1305";
const L3_INFO_V8: &[u8] = b"zerion/vault/v8/l3-aes256gcm";
const L4_INFO_V8: &[u8] = b"zerion/vault/v8/l4-xchacha20poly1305";
const L5_INFO_V8: &[u8] = b"zerion/vault/v8/l5-aes256gcm";
const MAC_INFO_V8: &[u8] = b"zerion/vault/v8/envelope-hmac-sha512";

const L1_AAD_V7: &[u8] = b"ZERION_V7_L1_AES256GCM";
const L2_AAD_V7: &[u8] = b"ZERION_V7_L2_XCHACHA20";
const L3_AAD_V7: &[u8] = b"ZERION_V7_L3_AES256GCM";
const L4_AAD_V7: &[u8] = b"ZERION_V7_L4_XCHACHA20";
const L5_AAD_V7: &[u8] = b"ZERION_V7_L5_AES256GCM";
const L1_INFO_V7: &[u8] = b"zerion/vault/v7/l1-aes256gcm";
const L2_INFO_V7: &[u8] = b"zerion/vault/v7/l2-xchacha20poly1305";
const L3_INFO_V7: &[u8] = b"zerion/vault/v7/l3-aes256gcm";
const L4_INFO_V7: &[u8] = b"zerion/vault/v7/l4-xchacha20poly1305";
const L5_INFO_V7: &[u8] = b"zerion/vault/v7/l5-aes256gcm";
const MAC_INFO_V7: &[u8] = b"zerion/vault/v7/envelope-hmac-sha512";

const L1_AAD_V6: &[u8] = b"ZERION_V6_L1_AES256GCM";
const L2_AAD_V6: &[u8] = b"ZERION_V6_L2_XCHACHA20";
const L3_AAD_V6: &[u8] = b"ZERION_V6_L3_AES256GCM";
const L4_AAD_V6: &[u8] = b"ZERION_V6_L4_XCHACHA20";
const L5_AAD_V6: &[u8] = b"ZERION_V6_L5_AES256GCM";
const L1_INFO_V6: &[u8] = b"zerion/vault/v6/l1-aes256gcm";
const L2_INFO_V6: &[u8] = b"zerion/vault/v6/l2-xchacha20poly1305";
const L3_INFO_V6: &[u8] = b"zerion/vault/v6/l3-aes256gcm";
const L4_INFO_V6: &[u8] = b"zerion/vault/v6/l4-xchacha20poly1305";
const L5_INFO_V6: &[u8] = b"zerion/vault/v6/l5-aes256gcm";
const MAC_INFO_V6: &[u8] = b"zerion/vault/v6/envelope-hmac-sha512";

const L1_AAD_V5: &[u8] = b"ZERION_V5_L1_AES256GCM";
const L2_AAD_V5: &[u8] = b"ZERION_V5_L2_XCHACHA20";
const L3_AAD_V5: &[u8] = b"ZERION_V5_L3_AES256GCM";
const L4_AAD_V5: &[u8] = b"ZERION_V5_L4_XCHACHA20";
const L1_INFO_V5: &[u8] = b"zerion/vault/v5/l1-aes256gcm";
const L2_INFO_V5: &[u8] = b"zerion/vault/v5/l2-xchacha20poly1305";
const L3_INFO_V5: &[u8] = b"zerion/vault/v5/l3-aes256gcm";
const L4_INFO_V5: &[u8] = b"zerion/vault/v5/l4-xchacha20poly1305";
const MAC_INFO_V5: &[u8] = b"zerion/vault/v5/envelope-hmac-sha512";

const L1_AAD_V4: &[u8] = b"ZERION_V4_L1_AES256GCM";
const L2_AAD_V4: &[u8] = b"ZERION_V4_L2_XCHACHA20";
const L3_AAD_V4: &[u8] = b"ZERION_V4_L3_AES256GCM";
const L1_INFO_V4: &[u8] = b"zerion/vault/v4/l1-aes256gcm";
const L2_INFO_V4: &[u8] = b"zerion/vault/v4/l2-xchacha20poly1305";
const L3_INFO_V4: &[u8] = b"zerion/vault/v4/l3-aes256gcm";
const MAC_INFO_V4: &[u8] = b"zerion/vault/v4/envelope-hmac-sha512";

const L1_AAD_V3: &[u8] = b"ZERION_V3_LAYER1_AES256GCM";
const L2_AAD_V3: &[u8] = b"ZERION_V3_LAYER2_XCHACHA20";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultContainer {
    #[serde(default)]
    pub version: u8,
    #[serde(default)]
    pub kdf: String,
    #[serde(default)]
    pub kdf_mem_kib: u32,
    #[serde(default)]
    pub cipher: String,
    #[serde(default)]
    pub salt: String,
    #[serde(default)]
    pub nonce_l1: String,
    #[serde(default)]
    pub nonce_l2: String,
    #[serde(default)]
    pub nonce_l3: String,
    #[serde(default)]
    pub nonce_l4: String,
    #[serde(default)]
    pub nonce_l5: String,
    #[serde(default)]
    pub keyfile_bound: bool,
    #[serde(default)]
    pub hardware_bound: bool,
    #[serde(default)]
    pub tpm_bound: bool,
    #[serde(default)]
    pub tpm_user_presence: bool,
    #[serde(default)]
    pub ciphertext: String,
    #[serde(default)]
    pub mac: String,
}

fn pad_to_block(plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
    let raw_len = plaintext.len();
    let total_min = 4 + raw_len;
    let padded_len = ((total_min + PAD_BLOCK_SIZE - 1) / PAD_BLOCK_SIZE) * PAD_BLOCK_SIZE;
    let mut buf = vec![0u8; padded_len];
    buf[..4].copy_from_slice(&(raw_len as u32).to_be_bytes());
    buf[4..4 + raw_len].copy_from_slice(plaintext);
    if padded_len > total_min {
        OsRng.fill_bytes(&mut buf[total_min..]);
    }
    Zeroizing::new(buf)
}

fn unpad_block(padded: &[u8]) -> ZerionResult<Zeroizing<Vec<u8>>> {
    if padded.len() < 4 {
        return Err(ZerionError::Crypto("corrupt padded payload".to_string()));
    }
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&padded[..4]);
    let raw_len = u32::from_be_bytes(len_bytes) as usize;
    if 4 + raw_len > padded.len() {
        return Err(ZerionError::Crypto("invalid padded payload length".to_string()));
    }
    Ok(Zeroizing::new(padded[4..4 + raw_len].to_vec()))
}

fn feed_v8_mac(mac: &mut HmacSha512, c: &VaultContainer) {
    mac.update(&[c.version]);
    mac.update(b":");
    mac.update(c.kdf.as_bytes());
    mac.update(b":");
    mac.update(&c.kdf_mem_kib.to_be_bytes());
    mac.update(b":");
    mac.update(c.cipher.as_bytes());
    mac.update(b":");
    mac.update(c.salt.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l1.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l2.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l3.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l4.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l5.as_bytes());
    mac.update(b":");
    mac.update(&[u8::from(c.keyfile_bound)]);
    mac.update(b":");
    mac.update(&[u8::from(c.hardware_bound)]);
    mac.update(b":");
    mac.update(&[u8::from(c.tpm_bound)]);
    mac.update(b":");
    mac.update(&[u8::from(c.tpm_user_presence)]);
    mac.update(b":");
    mac.update(c.ciphertext.as_bytes());
}

fn feed_v7_mac(mac: &mut HmacSha512, c: &VaultContainer) {
    mac.update(&[c.version]);
    mac.update(b":");
    mac.update(c.kdf.as_bytes());
    mac.update(b":");
    mac.update(&c.kdf_mem_kib.to_be_bytes());
    mac.update(b":");
    mac.update(c.cipher.as_bytes());
    mac.update(b":");
    mac.update(c.salt.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l1.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l2.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l3.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l4.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l5.as_bytes());
    mac.update(b":");
    mac.update(&[u8::from(c.keyfile_bound)]);
    mac.update(b":");
    mac.update(&[u8::from(c.hardware_bound)]);
    mac.update(b":");
    mac.update(&[u8::from(c.tpm_bound)]);
    mac.update(b":");
    mac.update(c.ciphertext.as_bytes());
}

fn feed_v6_mac(mac: &mut HmacSha512, c: &VaultContainer) {
    mac.update(&[c.version]);
    mac.update(b":");
    mac.update(c.kdf.as_bytes());
    mac.update(b":");
    mac.update(&c.kdf_mem_kib.to_be_bytes());
    mac.update(b":");
    mac.update(c.cipher.as_bytes());
    mac.update(b":");
    mac.update(c.salt.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l1.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l2.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l3.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l4.as_bytes());
    mac.update(b":");
    mac.update(c.nonce_l5.as_bytes());
    mac.update(b":");
    mac.update(&[u8::from(c.keyfile_bound)]);
    mac.update(b":");
    mac.update(c.ciphertext.as_bytes());
}

pub fn seal_v8(
    master_seed: &[u8; 64],
    salt: &[u8; 64],
    plaintext: &[u8],
    keyfile_bound: bool,
    hardware_bound: bool,
    tpm_bound: bool,
    tpm_user_presence: bool,
) -> ZerionResult<VaultContainer> {
    let k1 = derive_subkey(master_seed, salt, L1_INFO_V8)?;
    let k2 = derive_subkey(master_seed, salt, L2_INFO_V8)?;
    let k3 = derive_subkey(master_seed, salt, L3_INFO_V8)?;
    let k4 = derive_subkey(master_seed, salt, L4_INFO_V8)?;
    let k5 = derive_subkey(master_seed, salt, L5_INFO_V8)?;
    let kmac = derive_subkey(master_seed, salt, MAC_INFO_V8)?;

    let padded = pad_to_block(plaintext);

    let aes1 = Aes256Gcm::new_from_slice(k1.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n1_raw = [0u8; 12];
    OsRng.fill_bytes(&mut n1_raw);
    let ct1 = Zeroizing::new(
        aes1.encrypt(
            AesNonce::from_slice(&n1_raw),
            AesPayload {
                msg: padded.as_slice(),
                aad: L1_AAD_V8,
            },
        )
        .map_err(|_| ZerionError::Crypto("layer 1 encryption failed".to_string()))?,
    );

    let xchacha2 = XChaCha20Poly1305::new_from_slice(k2.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n2_raw = [0u8; 24];
    OsRng.fill_bytes(&mut n2_raw);
    let ct2 = Zeroizing::new(
        xchacha2
            .encrypt(
                XNonce::from_slice(&n2_raw),
                Payload {
                    msg: ct1.as_slice(),
                    aad: L2_AAD_V8,
                },
            )
            .map_err(|_| ZerionError::Crypto("layer 2 encryption failed".to_string()))?,
    );

    let aes3 = Aes256Gcm::new_from_slice(k3.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n3_raw = [0u8; 12];
    OsRng.fill_bytes(&mut n3_raw);
    let ct3 = Zeroizing::new(
        aes3.encrypt(
            AesNonce::from_slice(&n3_raw),
            AesPayload {
                msg: ct2.as_slice(),
                aad: L3_AAD_V8,
            },
        )
        .map_err(|_| ZerionError::Crypto("layer 3 encryption failed".to_string()))?,
    );

    let xchacha4 = XChaCha20Poly1305::new_from_slice(k4.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n4_raw = [0u8; 24];
    OsRng.fill_bytes(&mut n4_raw);
    let ct4 = Zeroizing::new(
        xchacha4
            .encrypt(
                XNonce::from_slice(&n4_raw),
                Payload {
                    msg: ct3.as_slice(),
                    aad: L4_AAD_V8,
                },
            )
            .map_err(|_| ZerionError::Crypto("layer 4 encryption failed".to_string()))?,
    );

    let aes5 = Aes256Gcm::new_from_slice(k5.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n5_raw = [0u8; 12];
    OsRng.fill_bytes(&mut n5_raw);
    let ct5 = aes5
        .encrypt(
            AesNonce::from_slice(&n5_raw),
            AesPayload {
                msg: ct4.as_slice(),
                aad: L5_AAD_V8,
            },
        )
        .map_err(|_| ZerionError::Crypto("layer 5 encryption failed".to_string()))?;

    let mut container = VaultContainer {
        version: VAULT_VERSION_V8,
        kdf: "argon2id-128m-4t-4p-512b+hkdf-sha512+tpm2-up".to_string(),
        kdf_mem_kib: ARGON2_MEM_KIB_V6,
        cipher: "penta-aead-v8(aes256gcm+xchacha20+aes256gcm+xchacha20+aes256gcm)+pad4k+hmac-sha512"
            .to_string(),
        salt: B64.encode(salt),
        nonce_l1: B64.encode(n1_raw),
        nonce_l2: B64.encode(n2_raw),
        nonce_l3: B64.encode(n3_raw),
        nonce_l4: B64.encode(n4_raw),
        nonce_l5: B64.encode(n5_raw),
        keyfile_bound,
        hardware_bound,
        tpm_bound,
        tpm_user_presence,
        ciphertext: B64.encode(ct5),
        mac: String::new(),
    };

    let mut mac = <HmacSha512 as Mac>::new_from_slice(kmac.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    feed_v8_mac(&mut mac, &container);
    container.mac = B64.encode(mac.finalize().into_bytes());
    Ok(container)
}

pub fn open_v8(
    master_seed: &[u8; 64],
    container: &VaultContainer,
) -> ZerionResult<Zeroizing<Vec<u8>>> {
    if container.version != VAULT_VERSION_V8 {
        return Err(ZerionError::Crypto("unsupported vault version".to_string()));
    }
    let salt = decode_salt_64(&container.salt)?;
    let k1 = derive_subkey(master_seed, &salt, L1_INFO_V8)?;
    let k2 = derive_subkey(master_seed, &salt, L2_INFO_V8)?;
    let k3 = derive_subkey(master_seed, &salt, L3_INFO_V8)?;
    let k4 = derive_subkey(master_seed, &salt, L4_INFO_V8)?;
    let k5 = derive_subkey(master_seed, &salt, L5_INFO_V8)?;
    let kmac = derive_subkey(master_seed, &salt, MAC_INFO_V8)?;

    let provided_mac = B64
        .decode(&container.mac)
        .map_err(|_| ZerionError::Crypto("corrupt envelope mac".to_string()))?;
    let mut verifier = <HmacSha512 as Mac>::new_from_slice(kmac.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    feed_v8_mac(&mut verifier, container);
    verifier
        .verify_slice(&provided_mac)
        .map_err(|_| ZerionError::InvalidPassphrase)?;

    let n1_vec = B64.decode(&container.nonce_l1).map_err(|_| ZerionError::Crypto("corrupt nonce l1".to_string()))?;
    let n2_vec = B64.decode(&container.nonce_l2).map_err(|_| ZerionError::Crypto("corrupt nonce l2".to_string()))?;
    let n3_vec = B64.decode(&container.nonce_l3).map_err(|_| ZerionError::Crypto("corrupt nonce l3".to_string()))?;
    let n4_vec = B64.decode(&container.nonce_l4).map_err(|_| ZerionError::Crypto("corrupt nonce l4".to_string()))?;
    let n5_vec = B64.decode(&container.nonce_l5).map_err(|_| ZerionError::Crypto("corrupt nonce l5".to_string()))?;
    if n1_vec.len() != 12 || n2_vec.len() != 24 || n3_vec.len() != 12 || n4_vec.len() != 24 || n5_vec.len() != 12 {
        return Err(ZerionError::Crypto("invalid v8 nonce lengths".to_string()));
    }
    let ct5 = B64.decode(&container.ciphertext).map_err(|_| ZerionError::Crypto("corrupt ciphertext".to_string()))?;

    let aes5 = Aes256Gcm::new_from_slice(k5.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct4 = Zeroizing::new(
        aes5.decrypt(AesNonce::from_slice(&n5_vec), AesPayload { msg: ct5.as_slice(), aad: L5_AAD_V8 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    let xchacha4 = XChaCha20Poly1305::new_from_slice(k4.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct3 = Zeroizing::new(
        xchacha4
            .decrypt(XNonce::from_slice(&n4_vec), Payload { msg: ct4.as_slice(), aad: L4_AAD_V8 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    let aes3 = Aes256Gcm::new_from_slice(k3.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct2 = Zeroizing::new(
        aes3.decrypt(AesNonce::from_slice(&n3_vec), AesPayload { msg: ct3.as_slice(), aad: L3_AAD_V8 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    let xchacha2 = XChaCha20Poly1305::new_from_slice(k2.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct1 = Zeroizing::new(
        xchacha2
            .decrypt(XNonce::from_slice(&n2_vec), Payload { msg: ct2.as_slice(), aad: L2_AAD_V8 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    let aes1 = Aes256Gcm::new_from_slice(k1.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let padded = Zeroizing::new(
        aes1.decrypt(AesNonce::from_slice(&n1_vec), AesPayload { msg: ct1.as_slice(), aad: L1_AAD_V8 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    unpad_block(&padded)
}

pub fn seal_v7(
    master_seed: &[u8; 64],
    salt: &[u8; 64],
    plaintext: &[u8],
    keyfile_bound: bool,
    hardware_bound: bool,
    tpm_bound: bool,
) -> ZerionResult<VaultContainer> {
    let k1 = derive_subkey(master_seed, salt, L1_INFO_V7)?;
    let k2 = derive_subkey(master_seed, salt, L2_INFO_V7)?;
    let k3 = derive_subkey(master_seed, salt, L3_INFO_V7)?;
    let k4 = derive_subkey(master_seed, salt, L4_INFO_V7)?;
    let k5 = derive_subkey(master_seed, salt, L5_INFO_V7)?;
    let kmac = derive_subkey(master_seed, salt, MAC_INFO_V7)?;

    let padded = pad_to_block(plaintext);

    let aes1 = Aes256Gcm::new_from_slice(k1.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n1_raw = [0u8; 12];
    OsRng.fill_bytes(&mut n1_raw);
    let ct1 = Zeroizing::new(
        aes1.encrypt(
            AesNonce::from_slice(&n1_raw),
            AesPayload {
                msg: padded.as_slice(),
                aad: L1_AAD_V7,
            },
        )
        .map_err(|_| ZerionError::Crypto("layer 1 encryption failed".to_string()))?,
    );

    let xchacha2 = XChaCha20Poly1305::new_from_slice(k2.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n2_raw = [0u8; 24];
    OsRng.fill_bytes(&mut n2_raw);
    let ct2 = Zeroizing::new(
        xchacha2
            .encrypt(
                XNonce::from_slice(&n2_raw),
                Payload {
                    msg: ct1.as_slice(),
                    aad: L2_AAD_V7,
                },
            )
            .map_err(|_| ZerionError::Crypto("layer 2 encryption failed".to_string()))?,
    );

    let aes3 = Aes256Gcm::new_from_slice(k3.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n3_raw = [0u8; 12];
    OsRng.fill_bytes(&mut n3_raw);
    let ct3 = Zeroizing::new(
        aes3.encrypt(
            AesNonce::from_slice(&n3_raw),
            AesPayload {
                msg: ct2.as_slice(),
                aad: L3_AAD_V7,
            },
        )
        .map_err(|_| ZerionError::Crypto("layer 3 encryption failed".to_string()))?,
    );

    let xchacha4 = XChaCha20Poly1305::new_from_slice(k4.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n4_raw = [0u8; 24];
    OsRng.fill_bytes(&mut n4_raw);
    let ct4 = Zeroizing::new(
        xchacha4
            .encrypt(
                XNonce::from_slice(&n4_raw),
                Payload {
                    msg: ct3.as_slice(),
                    aad: L4_AAD_V7,
                },
            )
            .map_err(|_| ZerionError::Crypto("layer 4 encryption failed".to_string()))?,
    );

    let aes5 = Aes256Gcm::new_from_slice(k5.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n5_raw = [0u8; 12];
    OsRng.fill_bytes(&mut n5_raw);
    let ct5 = aes5
        .encrypt(
            AesNonce::from_slice(&n5_raw),
            AesPayload {
                msg: ct4.as_slice(),
                aad: L5_AAD_V7,
            },
        )
        .map_err(|_| ZerionError::Crypto("layer 5 encryption failed".to_string()))?;

    let mut container = VaultContainer {
        version: VAULT_VERSION_V7,
        kdf: "argon2id-128m-4t-4p-512b+hkdf-sha512+tpm2-oaep".to_string(),
        kdf_mem_kib: ARGON2_MEM_KIB_V6,
        cipher: "penta-aead-v7(aes256gcm+xchacha20+aes256gcm+xchacha20+aes256gcm)+pad4k+hmac-sha512"
            .to_string(),
        salt: B64.encode(salt),
        nonce_l1: B64.encode(n1_raw),
        nonce_l2: B64.encode(n2_raw),
        nonce_l3: B64.encode(n3_raw),
        nonce_l4: B64.encode(n4_raw),
        nonce_l5: B64.encode(n5_raw),
        keyfile_bound,
        hardware_bound,
        tpm_bound,
        tpm_user_presence: false,
        ciphertext: B64.encode(ct5),
        mac: String::new(),
    };

    let mut mac = <HmacSha512 as Mac>::new_from_slice(kmac.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    feed_v7_mac(&mut mac, &container);
    container.mac = B64.encode(mac.finalize().into_bytes());
    Ok(container)
}

pub fn open_v7(
    master_seed: &[u8; 64],
    container: &VaultContainer,
) -> ZerionResult<Zeroizing<Vec<u8>>> {
    if container.version != VAULT_VERSION_V7 {
        return Err(ZerionError::Crypto("unsupported vault version".to_string()));
    }
    let salt = decode_salt_64(&container.salt)?;
    let k1 = derive_subkey(master_seed, &salt, L1_INFO_V7)?;
    let k2 = derive_subkey(master_seed, &salt, L2_INFO_V7)?;
    let k3 = derive_subkey(master_seed, &salt, L3_INFO_V7)?;
    let k4 = derive_subkey(master_seed, &salt, L4_INFO_V7)?;
    let k5 = derive_subkey(master_seed, &salt, L5_INFO_V7)?;
    let kmac = derive_subkey(master_seed, &salt, MAC_INFO_V7)?;

    let provided_mac = B64
        .decode(&container.mac)
        .map_err(|_| ZerionError::Crypto("corrupt envelope mac".to_string()))?;
    let mut verifier = <HmacSha512 as Mac>::new_from_slice(kmac.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    feed_v7_mac(&mut verifier, container);
    verifier
        .verify_slice(&provided_mac)
        .map_err(|_| ZerionError::InvalidPassphrase)?;

    let n1_vec = B64.decode(&container.nonce_l1).map_err(|_| ZerionError::Crypto("corrupt nonce l1".to_string()))?;
    let n2_vec = B64.decode(&container.nonce_l2).map_err(|_| ZerionError::Crypto("corrupt nonce l2".to_string()))?;
    let n3_vec = B64.decode(&container.nonce_l3).map_err(|_| ZerionError::Crypto("corrupt nonce l3".to_string()))?;
    let n4_vec = B64.decode(&container.nonce_l4).map_err(|_| ZerionError::Crypto("corrupt nonce l4".to_string()))?;
    let n5_vec = B64.decode(&container.nonce_l5).map_err(|_| ZerionError::Crypto("corrupt nonce l5".to_string()))?;
    if n1_vec.len() != 12 || n2_vec.len() != 24 || n3_vec.len() != 12 || n4_vec.len() != 24 || n5_vec.len() != 12 {
        return Err(ZerionError::Crypto("invalid v7 nonce lengths".to_string()));
    }
    let ct5 = B64.decode(&container.ciphertext).map_err(|_| ZerionError::Crypto("corrupt ciphertext".to_string()))?;

    let aes5 = Aes256Gcm::new_from_slice(k5.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct4 = Zeroizing::new(
        aes5.decrypt(AesNonce::from_slice(&n5_vec), AesPayload { msg: ct5.as_slice(), aad: L5_AAD_V7 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    let xchacha4 = XChaCha20Poly1305::new_from_slice(k4.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct3 = Zeroizing::new(
        xchacha4
            .decrypt(XNonce::from_slice(&n4_vec), Payload { msg: ct4.as_slice(), aad: L4_AAD_V7 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    let aes3 = Aes256Gcm::new_from_slice(k3.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct2 = Zeroizing::new(
        aes3.decrypt(AesNonce::from_slice(&n3_vec), AesPayload { msg: ct3.as_slice(), aad: L3_AAD_V7 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    let xchacha2 = XChaCha20Poly1305::new_from_slice(k2.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct1 = Zeroizing::new(
        xchacha2
            .decrypt(XNonce::from_slice(&n2_vec), Payload { msg: ct2.as_slice(), aad: L2_AAD_V7 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    let aes1 = Aes256Gcm::new_from_slice(k1.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let padded = Zeroizing::new(
        aes1.decrypt(AesNonce::from_slice(&n1_vec), AesPayload { msg: ct1.as_slice(), aad: L1_AAD_V7 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    unpad_block(&padded)
}

pub fn seal_v6(
    master_seed: &[u8; 64],
    salt: &[u8; 64],
    plaintext: &[u8],
    keyfile_bound: bool,
) -> ZerionResult<VaultContainer> {
    let k1 = derive_subkey(master_seed, salt, L1_INFO_V6)?;
    let k2 = derive_subkey(master_seed, salt, L2_INFO_V6)?;
    let k3 = derive_subkey(master_seed, salt, L3_INFO_V6)?;
    let k4 = derive_subkey(master_seed, salt, L4_INFO_V6)?;
    let k5 = derive_subkey(master_seed, salt, L5_INFO_V6)?;
    let kmac = derive_subkey(master_seed, salt, MAC_INFO_V6)?;

    let padded = pad_to_block(plaintext);

    let aes1 = Aes256Gcm::new_from_slice(k1.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n1_raw = [0u8; 12];
    OsRng.fill_bytes(&mut n1_raw);
    let ct1 = Zeroizing::new(
        aes1.encrypt(
            AesNonce::from_slice(&n1_raw),
            AesPayload {
                msg: padded.as_slice(),
                aad: L1_AAD_V6,
            },
        )
        .map_err(|_| ZerionError::Crypto("layer 1 encryption failed".to_string()))?,
    );

    let xchacha2 = XChaCha20Poly1305::new_from_slice(k2.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n2_raw = [0u8; 24];
    OsRng.fill_bytes(&mut n2_raw);
    let ct2 = Zeroizing::new(
        xchacha2
            .encrypt(
                XNonce::from_slice(&n2_raw),
                Payload {
                    msg: ct1.as_slice(),
                    aad: L2_AAD_V6,
                },
            )
            .map_err(|_| ZerionError::Crypto("layer 2 encryption failed".to_string()))?,
    );

    let aes3 = Aes256Gcm::new_from_slice(k3.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n3_raw = [0u8; 12];
    OsRng.fill_bytes(&mut n3_raw);
    let ct3 = Zeroizing::new(
        aes3.encrypt(
            AesNonce::from_slice(&n3_raw),
            AesPayload {
                msg: ct2.as_slice(),
                aad: L3_AAD_V6,
            },
        )
        .map_err(|_| ZerionError::Crypto("layer 3 encryption failed".to_string()))?,
    );

    let xchacha4 = XChaCha20Poly1305::new_from_slice(k4.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n4_raw = [0u8; 24];
    OsRng.fill_bytes(&mut n4_raw);
    let ct4 = Zeroizing::new(
        xchacha4
            .encrypt(
                XNonce::from_slice(&n4_raw),
                Payload {
                    msg: ct3.as_slice(),
                    aad: L4_AAD_V6,
                },
            )
            .map_err(|_| ZerionError::Crypto("layer 4 encryption failed".to_string()))?,
    );

    let aes5 = Aes256Gcm::new_from_slice(k5.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let mut n5_raw = [0u8; 12];
    OsRng.fill_bytes(&mut n5_raw);
    let ct5 = aes5
        .encrypt(
            AesNonce::from_slice(&n5_raw),
            AesPayload {
                msg: ct4.as_slice(),
                aad: L5_AAD_V6,
            },
        )
        .map_err(|_| ZerionError::Crypto("layer 5 encryption failed".to_string()))?;

    let mut container = VaultContainer {
        version: VAULT_VERSION_V6,
        kdf: "argon2id-128m-4t-4p-512b+hkdf-sha512".to_string(),
        kdf_mem_kib: ARGON2_MEM_KIB_V6,
        cipher: "penta-aead(aes256gcm+xchacha20+aes256gcm+xchacha20+aes256gcm)+pad4k+hmac-sha512"
            .to_string(),
        salt: B64.encode(salt),
        nonce_l1: B64.encode(n1_raw),
        nonce_l2: B64.encode(n2_raw),
        nonce_l3: B64.encode(n3_raw),
        nonce_l4: B64.encode(n4_raw),
        nonce_l5: B64.encode(n5_raw),
        keyfile_bound,
        hardware_bound: false,
        tpm_bound: false,
        tpm_user_presence: false,
        ciphertext: B64.encode(ct5),
        mac: String::new(),
    };

    let mut mac = <HmacSha512 as Mac>::new_from_slice(kmac.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    feed_v6_mac(&mut mac, &container);
    container.mac = B64.encode(mac.finalize().into_bytes());
    Ok(container)
}

pub fn open_v6(
    master_seed: &[u8; 64],
    container: &VaultContainer,
) -> ZerionResult<Zeroizing<Vec<u8>>> {
    if container.version != VAULT_VERSION_V6 {
        return Err(ZerionError::Crypto("unsupported vault version".to_string()));
    }
    let salt = decode_salt_64(&container.salt)?;
    let k1 = derive_subkey(master_seed, &salt, L1_INFO_V6)?;
    let k2 = derive_subkey(master_seed, &salt, L2_INFO_V6)?;
    let k3 = derive_subkey(master_seed, &salt, L3_INFO_V6)?;
    let k4 = derive_subkey(master_seed, &salt, L4_INFO_V6)?;
    let k5 = derive_subkey(master_seed, &salt, L5_INFO_V6)?;
    let kmac = derive_subkey(master_seed, &salt, MAC_INFO_V6)?;

    let provided_mac = B64
        .decode(&container.mac)
        .map_err(|_| ZerionError::Crypto("corrupt envelope mac".to_string()))?;
    let mut verifier = <HmacSha512 as Mac>::new_from_slice(kmac.as_bytes())
        .map_err(|e| ZerionError::Crypto(e.to_string()))?;
    feed_v6_mac(&mut verifier, container);
    verifier
        .verify_slice(&provided_mac)
        .map_err(|_| ZerionError::InvalidPassphrase)?;

    let n1_vec = B64.decode(&container.nonce_l1).map_err(|_| ZerionError::Crypto("corrupt nonce l1".to_string()))?;
    let n2_vec = B64.decode(&container.nonce_l2).map_err(|_| ZerionError::Crypto("corrupt nonce l2".to_string()))?;
    let n3_vec = B64.decode(&container.nonce_l3).map_err(|_| ZerionError::Crypto("corrupt nonce l3".to_string()))?;
    let n4_vec = B64.decode(&container.nonce_l4).map_err(|_| ZerionError::Crypto("corrupt nonce l4".to_string()))?;
    let n5_vec = B64.decode(&container.nonce_l5).map_err(|_| ZerionError::Crypto("corrupt nonce l5".to_string()))?;
    if n1_vec.len() != 12 || n2_vec.len() != 24 || n3_vec.len() != 12 || n4_vec.len() != 24 || n5_vec.len() != 12 {
        return Err(ZerionError::Crypto("invalid v6 nonce lengths".to_string()));
    }
    let ct5 = B64.decode(&container.ciphertext).map_err(|_| ZerionError::Crypto("corrupt ciphertext".to_string()))?;

    let aes5 = Aes256Gcm::new_from_slice(k5.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct4 = Zeroizing::new(
        aes5.decrypt(AesNonce::from_slice(&n5_vec), AesPayload { msg: ct5.as_slice(), aad: L5_AAD_V6 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    let xchacha4 = XChaCha20Poly1305::new_from_slice(k4.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct3 = Zeroizing::new(
        xchacha4
            .decrypt(XNonce::from_slice(&n4_vec), Payload { msg: ct4.as_slice(), aad: L4_AAD_V6 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    let aes3 = Aes256Gcm::new_from_slice(k3.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct2 = Zeroizing::new(
        aes3.decrypt(AesNonce::from_slice(&n3_vec), AesPayload { msg: ct3.as_slice(), aad: L3_AAD_V6 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    let xchacha2 = XChaCha20Poly1305::new_from_slice(k2.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct1 = Zeroizing::new(
        xchacha2
            .decrypt(XNonce::from_slice(&n2_vec), Payload { msg: ct2.as_slice(), aad: L2_AAD_V6 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    let aes1 = Aes256Gcm::new_from_slice(k1.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let padded = Zeroizing::new(
        aes1.decrypt(AesNonce::from_slice(&n1_vec), AesPayload { msg: ct1.as_slice(), aad: L1_AAD_V6 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );

    unpad_block(&padded)
}

pub fn open_v5(
    master_seed: &[u8; 64],
    container: &VaultContainer,
) -> ZerionResult<Zeroizing<Vec<u8>>> {
    let salt = decode_salt_64(&container.salt)?;
    let k1 = derive_subkey(master_seed, &salt, L1_INFO_V5)?;
    let k2 = derive_subkey(master_seed, &salt, L2_INFO_V5)?;
    let k3 = derive_subkey(master_seed, &salt, L3_INFO_V5)?;
    let k4 = derive_subkey(master_seed, &salt, L4_INFO_V5)?;
    let kmac = derive_subkey(master_seed, &salt, MAC_INFO_V5)?;

    let provided_mac = B64.decode(&container.mac).map_err(|_| ZerionError::Crypto("corrupt envelope mac".to_string()))?;
    let mut verifier = <HmacSha512 as Mac>::new_from_slice(kmac.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    verifier.update(&[container.version]);
    verifier.update(b":");
    verifier.update(container.kdf.as_bytes());
    verifier.update(b":");
    verifier.update(container.cipher.as_bytes());
    verifier.update(b":");
    verifier.update(container.salt.as_bytes());
    verifier.update(b":");
    verifier.update(container.nonce_l1.as_bytes());
    verifier.update(b":");
    verifier.update(container.nonce_l2.as_bytes());
    verifier.update(b":");
    verifier.update(container.nonce_l3.as_bytes());
    verifier.update(b":");
    verifier.update(container.nonce_l4.as_bytes());
    verifier.update(b":");
    verifier.update(&[u8::from(container.keyfile_bound)]);
    verifier.update(b":");
    verifier.update(container.ciphertext.as_bytes());
    verifier.verify_slice(&provided_mac).map_err(|_| ZerionError::InvalidPassphrase)?;

    let n1_vec = B64.decode(&container.nonce_l1).map_err(|_| ZerionError::Crypto("corrupt nonce l1".to_string()))?;
    let n2_vec = B64.decode(&container.nonce_l2).map_err(|_| ZerionError::Crypto("corrupt nonce l2".to_string()))?;
    let n3_vec = B64.decode(&container.nonce_l3).map_err(|_| ZerionError::Crypto("corrupt nonce l3".to_string()))?;
    let n4_vec = B64.decode(&container.nonce_l4).map_err(|_| ZerionError::Crypto("corrupt nonce l4".to_string()))?;
    if n1_vec.len() != 12 || n2_vec.len() != 24 || n3_vec.len() != 12 || n4_vec.len() != 24 {
        return Err(ZerionError::Crypto("invalid v5 nonce lengths".to_string()));
    }
    let ct4 = B64.decode(&container.ciphertext).map_err(|_| ZerionError::Crypto("corrupt ciphertext".to_string()))?;

    let xchacha4 = XChaCha20Poly1305::new_from_slice(k4.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct3 = Zeroizing::new(
        xchacha4.decrypt(XNonce::from_slice(&n4_vec), Payload { msg: ct4.as_slice(), aad: L4_AAD_V5 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );
    let aes3 = Aes256Gcm::new_from_slice(k3.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct2 = Zeroizing::new(
        aes3.decrypt(AesNonce::from_slice(&n3_vec), AesPayload { msg: ct3.as_slice(), aad: L3_AAD_V5 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );
    let xchacha2 = XChaCha20Poly1305::new_from_slice(k2.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct1 = Zeroizing::new(
        xchacha2.decrypt(XNonce::from_slice(&n2_vec), Payload { msg: ct2.as_slice(), aad: L2_AAD_V5 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );
    let aes1 = Aes256Gcm::new_from_slice(k1.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let padded = Zeroizing::new(
        aes1.decrypt(AesNonce::from_slice(&n1_vec), AesPayload { msg: ct1.as_slice(), aad: L1_AAD_V5 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );
    unpad_block(&padded)
}

pub fn open_v4_compat(
    master_key: &[u8; 32],
    container: &VaultContainer,
) -> ZerionResult<Zeroizing<Vec<u8>>> {
    let salt = decode_salt_32(&container.salt)?;
    let k1 = derive_subkey(master_key, &salt, L1_INFO_V4)?;
    let k2 = derive_subkey(master_key, &salt, L2_INFO_V4)?;
    let k3 = derive_subkey(master_key, &salt, L3_INFO_V4)?;
    let kmac = derive_subkey(master_key, &salt, MAC_INFO_V4)?;

    let provided_mac = B64.decode(&container.mac).map_err(|_| ZerionError::Crypto("corrupt envelope mac".to_string()))?;
    let mut verifier = <HmacSha512 as Mac>::new_from_slice(kmac.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    verifier.update(&[container.version]);
    verifier.update(b":");
    verifier.update(container.salt.as_bytes());
    verifier.update(b":");
    verifier.update(container.nonce_l1.as_bytes());
    verifier.update(b":");
    verifier.update(container.nonce_l2.as_bytes());
    verifier.update(b":");
    verifier.update(container.nonce_l3.as_bytes());
    verifier.update(b":");
    verifier.update(container.ciphertext.as_bytes());
    verifier.verify_slice(&provided_mac).map_err(|_| ZerionError::InvalidPassphrase)?;

    let n1_vec = B64.decode(&container.nonce_l1).map_err(|_| ZerionError::Crypto("corrupt nonce l1".to_string()))?;
    let n2_vec = B64.decode(&container.nonce_l2).map_err(|_| ZerionError::Crypto("corrupt nonce l2".to_string()))?;
    let n3_vec = B64.decode(&container.nonce_l3).map_err(|_| ZerionError::Crypto("corrupt nonce l3".to_string()))?;
    if n1_vec.len() != 12 || n2_vec.len() != 24 || n3_vec.len() != 12 {
        return Err(ZerionError::Crypto("invalid v4 nonce lengths".to_string()));
    }
    let ct3 = B64.decode(&container.ciphertext).map_err(|_| ZerionError::Crypto("corrupt ciphertext".to_string()))?;

    let aes3 = Aes256Gcm::new_from_slice(k3.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct2 = Zeroizing::new(
        aes3.decrypt(AesNonce::from_slice(&n3_vec), AesPayload { msg: ct3.as_slice(), aad: L3_AAD_V4 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );
    let xchacha = XChaCha20Poly1305::new_from_slice(k2.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct1 = Zeroizing::new(
        xchacha.decrypt(XNonce::from_slice(&n2_vec), Payload { msg: ct2.as_slice(), aad: L2_AAD_V4 })
            .map_err(|_| ZerionError::InvalidPassphrase)?,
    );
    let aes1 = Aes256Gcm::new_from_slice(k1.as_bytes()).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let plaintext = aes1
        .decrypt(AesNonce::from_slice(&n1_vec), AesPayload { msg: ct1.as_slice(), aad: L1_AAD_V4 })
        .map_err(|_| ZerionError::InvalidPassphrase)?;
    Ok(Zeroizing::new(plaintext))
}

pub fn open_v3_compat(
    master_key: &[u8; 32],
    container: &VaultContainer,
) -> ZerionResult<Zeroizing<Vec<u8>>> {
    let salt = decode_salt_32(&container.salt)?;
    let hk = Hkdf::<Sha256>::new(Some(&salt), master_key);
    let mut k1 = [0u8; 32];
    let mut k2 = [0u8; 32];
    hk.expand(b"zerion/vault/v3/aes256gcm", &mut k1).map_err(|_| ZerionError::Crypto("v3 k1 failed".to_string()))?;
    hk.expand(b"zerion/vault/v3/xchacha20poly1305", &mut k2).map_err(|_| ZerionError::Crypto("v3 k2 failed".to_string()))?;

    let n1_vec = B64.decode(&container.nonce_l1).map_err(|_| ZerionError::Crypto("corrupt v3 nonce l1".to_string()))?;
    let n2_vec = B64.decode(&container.nonce_l2).map_err(|_| ZerionError::Crypto("corrupt v3 nonce l2".to_string()))?;
    if n1_vec.len() != 12 || n2_vec.len() != 24 {
        k1.zeroize();
        k2.zeroize();
        return Err(ZerionError::Crypto("invalid v3 nonce lengths".to_string()));
    }
    let ct2 = B64.decode(&container.ciphertext).map_err(|_| ZerionError::Crypto("corrupt v3 ciphertext".to_string()))?;

    let xchacha = XChaCha20Poly1305::new_from_slice(&k2).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let ct1_res = xchacha.decrypt(XNonce::from_slice(&n2_vec), Payload { msg: ct2.as_slice(), aad: L2_AAD_V3 });
    k2.zeroize();
    let ct1 = Zeroizing::new(ct1_res.map_err(|_| ZerionError::InvalidPassphrase)?);

    let aes1 = Aes256Gcm::new_from_slice(&k1).map_err(|e| ZerionError::Crypto(e.to_string()))?;
    let pt_res = aes1.decrypt(AesNonce::from_slice(&n1_vec), AesPayload { msg: ct1.as_slice(), aad: L1_AAD_V3 });
    k1.zeroize();
    let pt = pt_res.map_err(|_| ZerionError::InvalidPassphrase)?;
    Ok(Zeroizing::new(pt))
}

pub fn decode_salt_64(encoded: &str) -> ZerionResult<[u8; 64]> {
    let raw = B64.decode(encoded).map_err(|_| ZerionError::Crypto("corrupt salt".to_string()))?;
    if raw.len() != 64 {
        return Err(ZerionError::Crypto("invalid 64-byte salt length".to_string()));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn decode_salt_32(encoded: &str) -> ZerionResult<[u8; 32]> {
    let raw = B64.decode(encoded).map_err(|_| ZerionError::Crypto("corrupt salt".to_string()))?;
    if raw.len() != 32 {
        return Err(ZerionError::Crypto("invalid 32-byte salt length".to_string()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kdf::{derive_master_seed, generate_salt_64, ARGON2_MEM_KIB_V6};

    #[test]
    fn v8_penta_cascade_roundtrip_and_user_presence_flag_auth() {
        let salt = generate_salt_64();
        let seed = derive_master_seed("zerion-v8-penta-passphrase", &salt, Some(b"keyfile-bytes"), ARGON2_MEM_KIB_V6).unwrap();
        let sealed = seal_v8(&*seed.copy_out(), &salt, b"top-secret-v8", true, true, true, true).unwrap();
        let opened = open_v8(&*seed.copy_out(), &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"top-secret-v8");

        let mut tamper_up = sealed.clone();
        tamper_up.tpm_user_presence = false;
        assert!(open_v8(&*seed.copy_out(), &tamper_up).is_err());

        let mut tamper_hw = sealed.clone();
        tamper_hw.hardware_bound = false;
        assert!(open_v8(&*seed.copy_out(), &tamper_hw).is_err());
    }

    #[test]
    fn v7_and_v6_compat_roundtrip_preserved() {
        let salt = generate_salt_64();
        let seed = derive_master_seed("zerion-compat-check-123", &salt, None, ARGON2_MEM_KIB_V6).unwrap();
        let s7 = seal_v7(&*seed.copy_out(), &salt, b"legacy-v7", false, true, true).unwrap();
        assert_eq!(open_v7(&*seed.copy_out(), &s7).unwrap().as_slice(), b"legacy-v7");
        let s6 = seal_v6(&*seed.copy_out(), &salt, b"legacy-v6", false).unwrap();
        assert_eq!(open_v6(&*seed.copy_out(), &s6).unwrap().as_slice(), b"legacy-v6");
    }
}
