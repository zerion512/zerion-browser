use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;

#[derive(Debug, Clone, Serialize)]
pub struct BinaryIntegrity {
    pub executable_path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

pub fn compute_self_integrity() -> BinaryIntegrity {
    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => {
            return BinaryIntegrity {
                executable_path: "unavailable".to_string(),
                sha256: "unavailable".to_string(),
                size_bytes: 0,
            }
        }
    };

    let size_bytes = std::fs::metadata(&exe_path).map(|m| m.len()).unwrap_or(0);
    let mut hasher = Sha256::new();
    let hash_hex = if let Ok(mut file) = File::open(&exe_path) {
        let mut buf = [0u8; 32768];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => hasher.update(&buf[..n]),
                Err(_) => break,
            }
        }
        hex::encode(hasher.finalize())
    } else {
        "unreadable".to_string()
    };

    BinaryIntegrity {
        executable_path: exe_path.to_string_lossy().to_string(),
        sha256: hash_hex,
        size_bytes,
    }
}
