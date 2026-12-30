use crate::crypto::memlock::LockedSeed;
use crate::crypto::ram_vault::SealedRamBlob;
use std::time::Instant;

pub struct VaultSession {
    pub seed: LockedSeed,
    pub salt: [u8; 64],
    pub keyfile_bound: bool,
    pub hardware_bound: bool,
    pub tpm_bound: bool,
    pub tpm_user_presence: bool,
    pub ram_only: bool,
    pub sealed_payload: SealedRamBlob,
    pub credential_count: usize,
    pub bookmark_count: usize,
    pub note_count: usize,
    pub last_activity: Instant,
}
