use zeroize::Zeroizing;

pub const TPM_KEY_FOLDER: &str = "ZerionTpmRootSealV16";
pub const TPM_KEY_VAULT: &str = "ZerionTpmVaultRootV17";
pub const TPM_KEY_VAULT_UP: &str = "ZerionTpmVaultUserPresenceV18";
pub const KSP_KEY_VAULT_UP: &str = "ZerionKspUserPresenceV18";

#[cfg(target_os = "windows")]
const UP_TAG_TPM_PCP: u8 = 0x01;
#[cfg(target_os = "windows")]
const UP_TAG_WIN_KSP: u8 = 0x02;

#[cfg(target_os = "windows")]
mod win_tpm {
    use super::{KSP_KEY_VAULT_UP, TPM_KEY_VAULT_UP, UP_TAG_TPM_PCP, UP_TAG_WIN_KSP};
    use core::ffi::c_void;
    use zeroize::Zeroizing;

    const ERROR_SUCCESS: i32 = 0;
    const NCRYPT_PAD_PKCS1_FLAG: u32 = 0x00000002;
    const NCRYPT_PAD_OAEP_FLAG: u32 = 0x00000004;
    const NCRYPT_SILENT_FLAG: u32 = 0x00000040;
    const NCRYPT_OVERWRITE_KEY_FLAG: u32 = 0x00000080;
    const NCRYPT_UI_PROTECT_KEY_FLAG: u32 = 0x00000001;
    const NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG: u32 = 0x00000002;

    #[repr(C)]
    struct BcryptOaepPaddingInfo {
        psz_alg_id: *const u16,
        pb_label: *mut u8,
        cb_label: u32,
    }

    #[repr(C)]
    struct NCryptUiPolicy {
        dw_version: u32,
        dw_flags: u32,
        psz_creation_title: *const u16,
        psz_friendly_name: *const u16,
        psz_description: *const u16,
    }

    #[link(name = "ncrypt")]
    extern "system" {
        fn NCryptOpenStorageProvider(
            ph_provider: *mut usize,
            psz_provider_name: *const u16,
            dw_flags: u32,
        ) -> i32;
        fn NCryptOpenKey(
            h_provider: usize,
            ph_key: *mut usize,
            psz_key_name: *const u16,
            dw_legacy_key_spec: u32,
            dw_flags: u32,
        ) -> i32;
        fn NCryptCreatePersistedKey(
            h_provider: usize,
            ph_key: *mut usize,
            psz_alg_id: *const u16,
            psz_key_name: *const u16,
            dw_legacy_key_spec: u32,
            dw_flags: u32,
        ) -> i32;
        fn NCryptSetProperty(
            h_object: usize,
            psz_property: *const u16,
            pb_input: *const u8,
            cb_input: u32,
            dw_flags: u32,
        ) -> i32;
        fn NCryptFinalizeKey(h_key: usize, dw_flags: u32) -> i32;
        fn NCryptEncrypt(
            h_key: usize,
            pb_input: *const u8,
            cb_input: u32,
            p_padding_info: *const c_void,
            pb_output: *mut u8,
            cb_output: u32,
            pcb_result: *mut u32,
            dw_flags: u32,
        ) -> i32;
        fn NCryptDecrypt(
            h_key: usize,
            pb_input: *const u8,
            cb_input: u32,
            p_padding_info: *const c_void,
            pb_output: *mut u8,
            cb_output: u32,
            pcb_result: *mut u32,
            dw_flags: u32,
        ) -> i32;
        fn NCryptFreeObject(h_object: usize) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_or_create_tpm_key(key_name: &str) -> Option<(usize, usize)> {
        let prov_w = to_wide("Microsoft Platform Crypto Provider");
        let key_w = to_wide(key_name);
        let alg_w = to_wide("RSA");

        let mut prov: usize = 0;
        let st = unsafe { NCryptOpenStorageProvider(&mut prov, prov_w.as_ptr(), 0) };
        if st != ERROR_SUCCESS || prov == 0 {
            return None;
        }

        let mut key: usize = 0;
        let open_st =
            unsafe { NCryptOpenKey(prov, &mut key, key_w.as_ptr(), 0, NCRYPT_SILENT_FLAG) };
        if open_st == ERROR_SUCCESS && key != 0 {
            return Some((prov, key));
        }

        let create_st = unsafe {
            NCryptCreatePersistedKey(prov, &mut key, alg_w.as_ptr(), key_w.as_ptr(), 0, 0)
        };
        if create_st != ERROR_SUCCESS || key == 0 {
            unsafe {
                let _ = NCryptFreeObject(prov);
            }
            return None;
        }

        let fin_st = unsafe { NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG) };
        if fin_st != ERROR_SUCCESS {
            unsafe {
                let _ = NCryptFreeObject(key);
                let _ = NCryptFreeObject(prov);
            }
            return None;
        }

        Some((prov, key))
    }

    fn create_ui_protected_key(
        provider_name: &str,
        key_name: &str,
        ui_flags: u32,
    ) -> Option<(usize, usize)> {
        let prov_w = to_wide(provider_name);
        let key_w = to_wide(key_name);
        let alg_w = to_wide("RSA");
        let prop_w = to_wide("UI Policy");
        let title_w = to_wide("Zerion Vault");
        let friendly_w = to_wide("Zerion Vault Hardware Key");
        let desc_w = to_wide("Interactive Windows confirmation to unseal the Zerion Vault");

        let mut prov: usize = 0;
        let st = unsafe { NCryptOpenStorageProvider(&mut prov, prov_w.as_ptr(), 0) };
        if st != ERROR_SUCCESS || prov == 0 {
            return None;
        }

        let mut key: usize = 0;
        let create_st = unsafe {
            NCryptCreatePersistedKey(
                prov,
                &mut key,
                alg_w.as_ptr(),
                key_w.as_ptr(),
                0,
                NCRYPT_OVERWRITE_KEY_FLAG,
            )
        };
        if create_st != ERROR_SUCCESS || key == 0 {
            unsafe {
                let _ = NCryptFreeObject(prov);
            }
            return None;
        }

        let policy = NCryptUiPolicy {
            dw_version: 1,
            dw_flags: ui_flags,
            psz_creation_title: title_w.as_ptr(),
            psz_friendly_name: friendly_w.as_ptr(),
            psz_description: desc_w.as_ptr(),
        };

        let prop_st = unsafe {
            NCryptSetProperty(
                key,
                prop_w.as_ptr(),
                &policy as *const NCryptUiPolicy as *const u8,
                core::mem::size_of::<NCryptUiPolicy>() as u32,
                0,
            )
        };
        if prop_st != ERROR_SUCCESS {
            unsafe {
                let _ = NCryptFreeObject(key);
                let _ = NCryptFreeObject(prov);
            }
            return None;
        }

        let fin_st = unsafe { NCryptFinalizeKey(key, 0) };
        if fin_st != ERROR_SUCCESS {
            unsafe {
                let _ = NCryptFreeObject(key);
                let _ = NCryptFreeObject(prov);
            }
            return None;
        }

        Some((prov, key))
    }

    fn open_interactive_key(provider_name: &str, key_name: &str) -> Option<(usize, usize)> {
        let prov_w = to_wide(provider_name);
        let key_w = to_wide(key_name);

        let mut prov: usize = 0;
        let st = unsafe { NCryptOpenStorageProvider(&mut prov, prov_w.as_ptr(), 0) };
        if st != ERROR_SUCCESS || prov == 0 {
            return None;
        }

        let mut key: usize = 0;
        let open_st = unsafe { NCryptOpenKey(prov, &mut key, key_w.as_ptr(), 0, 0) };
        if open_st == ERROR_SUCCESS && key != 0 {
            Some((prov, key))
        } else {
            unsafe {
                let _ = NCryptFreeObject(prov);
            }
            None
        }
    }

    pub fn probe_available(key_name: &str) -> bool {
        if let Some((prov, key)) = open_or_create_tpm_key(key_name) {
            unsafe {
                let _ = NCryptFreeObject(key);
                let _ = NCryptFreeObject(prov);
            }
            true
        } else {
            false
        }
    }

    fn encrypt_with_flags(
        key: usize,
        plain: &[u8],
        pad_info: *const c_void,
        flags: u32,
    ) -> Option<Vec<u8>> {
        let mut needed: u32 = 0;
        let st1 = unsafe {
            NCryptEncrypt(
                key,
                plain.as_ptr(),
                plain.len() as u32,
                pad_info,
                core::ptr::null_mut(),
                0,
                &mut needed,
                flags,
            )
        };
        if st1 != ERROR_SUCCESS || needed == 0 {
            return None;
        }
        let mut out = vec![0u8; needed as usize];
        let mut written: u32 = 0;
        let st2 = unsafe {
            NCryptEncrypt(
                key,
                plain.as_ptr(),
                plain.len() as u32,
                pad_info,
                out.as_mut_ptr(),
                needed,
                &mut written,
                flags,
            )
        };
        if st2 == ERROR_SUCCESS && written > 0 {
            out.truncate(written as usize);
            Some(out)
        } else {
            None
        }
    }

    fn decrypt_with_flags(
        key: usize,
        cipher: &[u8],
        pad_info: *const c_void,
        flags: u32,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let mut needed: u32 = 0;
        let st1 = unsafe {
            NCryptDecrypt(
                key,
                cipher.as_ptr(),
                cipher.len() as u32,
                pad_info,
                core::ptr::null_mut(),
                0,
                &mut needed,
                flags,
            )
        };
        if st1 != ERROR_SUCCESS || needed == 0 {
            return None;
        }
        let mut out = Zeroizing::new(vec![0u8; needed as usize]);
        let mut written: u32 = 0;
        let st2 = unsafe {
            NCryptDecrypt(
                key,
                cipher.as_ptr(),
                cipher.len() as u32,
                pad_info,
                out.as_mut_ptr(),
                needed,
                &mut written,
                flags,
            )
        };
        if st2 == ERROR_SUCCESS && written > 0 {
            out.truncate(written as usize);
            Some(out)
        } else {
            None
        }
    }

    pub fn seal(key_name: &str, plain: &[u8]) -> Option<Vec<u8>> {
        if plain.is_empty() || plain.len() > 190 {
            return None;
        }
        let (prov, key) = open_or_create_tpm_key(key_name)?;
        let alg_sha256 = to_wide("SHA256");
        let oaep = BcryptOaepPaddingInfo {
            psz_alg_id: alg_sha256.as_ptr(),
            pb_label: core::ptr::null_mut(),
            cb_label: 0,
        };
        let res = encrypt_with_flags(
            key,
            plain,
            &oaep as *const BcryptOaepPaddingInfo as *const c_void,
            NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
        )
        .or_else(|| {
            encrypt_with_flags(
                key,
                plain,
                core::ptr::null(),
                NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
            )
        });
        unsafe {
            let _ = NCryptFreeObject(key);
            let _ = NCryptFreeObject(prov);
        }
        res
    }

    pub fn unseal(key_name: &str, cipher: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if cipher.is_empty() {
            return None;
        }
        let (prov, key) = open_or_create_tpm_key(key_name)?;
        let alg_sha256 = to_wide("SHA256");
        let oaep = BcryptOaepPaddingInfo {
            psz_alg_id: alg_sha256.as_ptr(),
            pb_label: core::ptr::null_mut(),
            cb_label: 0,
        };
        let res = decrypt_with_flags(
            key,
            cipher,
            &oaep as *const BcryptOaepPaddingInfo as *const c_void,
            NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
        )
        .or_else(|| {
            decrypt_with_flags(
                key,
                cipher,
                core::ptr::null(),
                NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
            )
        });
        unsafe {
            let _ = NCryptFreeObject(key);
            let _ = NCryptFreeObject(prov);
        }
        res
    }

    pub fn seal_user_presence(plain: &[u8]) -> Option<Vec<u8>> {
        if plain.is_empty() || plain.len() > 190 {
            return None;
        }
        let (tag, prov, key) = if let Some((p, k)) = create_ui_protected_key(
            "Microsoft Platform Crypto Provider",
            TPM_KEY_VAULT_UP,
            NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG,
        ) {
            (UP_TAG_TPM_PCP, p, k)
        } else if let Some((p, k)) = create_ui_protected_key(
            "Microsoft Platform Crypto Provider",
            TPM_KEY_VAULT_UP,
            NCRYPT_UI_PROTECT_KEY_FLAG,
        ) {
            (UP_TAG_TPM_PCP, p, k)
        } else if let Some((p, k)) = create_ui_protected_key(
            "Microsoft Software Key Storage Provider",
            KSP_KEY_VAULT_UP,
            NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG,
        ) {
            (UP_TAG_WIN_KSP, p, k)
        } else {
            return None;
        };

        let alg_sha256 = to_wide("SHA256");
        let oaep = BcryptOaepPaddingInfo {
            psz_alg_id: alg_sha256.as_ptr(),
            pb_label: core::ptr::null_mut(),
            cb_label: 0,
        };
        let cipher = encrypt_with_flags(
            key,
            plain,
            &oaep as *const BcryptOaepPaddingInfo as *const c_void,
            NCRYPT_PAD_OAEP_FLAG,
        )
        .or_else(|| encrypt_with_flags(key, plain, core::ptr::null(), NCRYPT_PAD_PKCS1_FLAG));

        unsafe {
            let _ = NCryptFreeObject(key);
            let _ = NCryptFreeObject(prov);
        }

        let bytes = cipher?;
        let mut tagged = Vec::with_capacity(1 + bytes.len());
        tagged.push(tag);
        tagged.extend_from_slice(&bytes);
        Some(tagged)
    }

    pub fn unseal_user_presence(blob: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if blob.len() < 2 {
            return None;
        }
        let tag = blob[0];
        let cipher = &blob[1..];
        let (prov_name, key_name) = match tag {
            UP_TAG_TPM_PCP => ("Microsoft Platform Crypto Provider", TPM_KEY_VAULT_UP),
            UP_TAG_WIN_KSP => ("Microsoft Software Key Storage Provider", KSP_KEY_VAULT_UP),
            _ => return None,
        };
        let (prov, key) = open_interactive_key(prov_name, key_name)?;
        let alg_sha256 = to_wide("SHA256");
        let oaep = BcryptOaepPaddingInfo {
            psz_alg_id: alg_sha256.as_ptr(),
            pb_label: core::ptr::null_mut(),
            cb_label: 0,
        };
        let res = decrypt_with_flags(
            key,
            cipher,
            &oaep as *const BcryptOaepPaddingInfo as *const c_void,
            NCRYPT_PAD_OAEP_FLAG,
        )
        .or_else(|| decrypt_with_flags(key, cipher, core::ptr::null(), NCRYPT_PAD_PKCS1_FLAG));

        unsafe {
            let _ = NCryptFreeObject(key);
            let _ = NCryptFreeObject(prov);
        }
        res
    }
}

#[cfg(not(target_os = "windows"))]
mod win_tpm {
    use zeroize::Zeroizing;

    pub fn probe_available(_key_name: &str) -> bool {
        false
    }

    pub fn seal(_key_name: &str, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }

    pub fn unseal(_key_name: &str, _cipher: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        None
    }

    pub fn seal_user_presence(_plain: &[u8]) -> Option<Vec<u8>> {
        None
    }

    pub fn unseal_user_presence(_blob: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        None
    }
}

pub fn tpm_is_available() -> bool {
    win_tpm::probe_available(TPM_KEY_FOLDER)
}

pub fn tpm_seal_bytes(plain: &[u8]) -> Option<Vec<u8>> {
    win_tpm::seal(TPM_KEY_FOLDER, plain)
}

pub fn tpm_unseal_bytes(cipher: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    win_tpm::unseal(TPM_KEY_FOLDER, cipher)
}

pub fn tpm_seal_vault_secret(plain: &[u8]) -> Option<Vec<u8>> {
    win_tpm::seal(TPM_KEY_VAULT, plain)
}

pub fn tpm_unseal_vault_secret(cipher: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    win_tpm::unseal(TPM_KEY_VAULT, cipher)
}

pub fn tpm_seal_user_presence_secret(plain: &[u8]) -> Option<Vec<u8>> {
    win_tpm::seal_user_presence(plain)
}

pub fn tpm_unseal_user_presence_secret(blob: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    win_tpm::unseal_user_presence(blob)
}
