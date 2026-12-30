use crate::crypto::kdf::derive_subkey;
use crate::crypto::memlock::LockedSeed;
use crate::error::{ZerionError, ZerionResult};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use zeroize::{Zeroize, Zeroizing};

const RAM_AAD: &[u8] = b"ZERION_512_RAM_GUARD_XCHACHA20_V7";
const RAM_INFO: &[u8] = b"zerion/ram/512/xchacha20poly1305/v7";

#[derive(Debug, Clone)]
pub struct SealedRamBlob {
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

impl Drop for SealedRamBlob {
    fn drop(&mut self) {
        self.nonce.zeroize();
        self.ciphertext.zeroize();
    }
}

struct RamKeyMaterial {
    seed: LockedSeed,
    salt: [u8; 64],
}

impl RamKeyMaterial {
    fn generate() -> Self {
        let mut raw_seed = [0u8; 64];
        let mut salt = [0u8; 64];
        OsRng.fill_bytes(&mut raw_seed);
        OsRng.fill_bytes(&mut salt);
        let seed = LockedSeed::new(raw_seed);
        raw_seed.zeroize();
        Self { seed, salt }
    }
}

impl Drop for RamKeyMaterial {
    fn drop(&mut self) {
        self.salt.zeroize();
    }
}

pub struct RamCipherEngine {
    material: RwLock<RamKeyMaterial>,
    rotations: AtomicU64,
}

impl RamCipherEngine {
    pub fn new() -> Self {
        Self {
            material: RwLock::new(RamKeyMaterial::generate()),
            rotations: AtomicU64::new(0),
        }
    }

    pub fn rotate_key(&self) -> ZerionResult<u64> {
        let mut guard = self
            .material
            .write()
            .map_err(|_| ZerionError::System("ram cipher lock poisoned".to_string()))?;
        *guard = RamKeyMaterial::generate();
        Ok(self.rotations.fetch_add(1, Ordering::Relaxed) + 1)
    }

    pub fn rotation_count(&self) -> u64 {
        self.rotations.load(Ordering::Relaxed)
    }

    pub fn is_ram_locked(&self) -> bool {
        self.material
            .read()
            .map(|m| m.seed.is_locked_in_ram())
            .unwrap_or(false)
    }

    pub fn is_kernel_protected(&self) -> bool {
        self.material
            .read()
            .map(|m| m.seed.is_kernel_protected())
            .unwrap_or(false)
    }

    pub fn is_cloaked(&self) -> bool {
        self.material
            .read()
            .map(|m| m.seed.is_cloaked())
            .unwrap_or(false)
    }

    pub fn seal_bytes(&self, plaintext: &[u8]) -> ZerionResult<SealedRamBlob> {
        let guard = self
            .material
            .read()
            .map_err(|_| ZerionError::System("ram cipher lock poisoned".to_string()))?;
        let seed_plain = guard.seed.copy_out();
        let key = derive_subkey(&*seed_plain, &guard.salt, RAM_INFO)?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
            .map_err(|e| ZerionError::Crypto(e.to_string()))?;
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: RAM_AAD,
                },
            )
            .map_err(|_| ZerionError::Crypto("ram secret seal failed".to_string()))?;
        Ok(SealedRamBlob {
            nonce,
            ciphertext: ct,
        })
    }

    pub fn open_bytes(&self, blob: &SealedRamBlob) -> ZerionResult<Zeroizing<Vec<u8>>> {
        let guard = self
            .material
            .read()
            .map_err(|_| ZerionError::System("ram cipher lock poisoned".to_string()))?;
        let seed_plain = guard.seed.copy_out();
        let key = derive_subkey(&*seed_plain, &guard.salt, RAM_INFO)?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
            .map_err(|e| ZerionError::Crypto(e.to_string()))?;
        let pt = cipher
            .decrypt(
                XNonce::from_slice(&blob.nonce),
                Payload {
                    msg: blob.ciphertext.as_slice(),
                    aad: RAM_AAD,
                },
            )
            .map_err(|_| ZerionError::Crypto("ram secret decrypt failed".to_string()))?;
        Ok(Zeroizing::new(pt))
    }

    pub fn seal_str(&self, plaintext: &str) -> ZerionResult<SealedRamBlob> {
        self.seal_bytes(plaintext.as_bytes())
    }

    pub fn open_str(&self, blob: &SealedRamBlob) -> ZerionResult<Zeroizing<String>> {
        let pt = self.open_bytes(blob)?;
        let s = String::from_utf8(pt.to_vec())
            .map_err(|_| ZerionError::Crypto("corrupt utf8 ram secret".to_string()))?;
        Ok(Zeroizing::new(s))
    }
}

impl Default for RamCipherEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ram_cipher_roundtrip_and_key_rotation() {
        let eng = RamCipherEngine::new();
        let blob = eng.seal_bytes(b"vault-plaintext").unwrap();
        assert_eq!(eng.open_bytes(&blob).unwrap().as_slice(), b"vault-plaintext");

        let count = eng.rotate_key().unwrap();
        assert_eq!(count, 1);
        assert!(eng.open_bytes(&blob).is_err());

        let blob2 = eng.seal_bytes(b"rotated-secret").unwrap();
        assert_eq!(eng.open_bytes(&blob2).unwrap().as_slice(), b"rotated-secret");
    }
}
