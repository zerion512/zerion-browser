use crate::error::ZerionResult;
use rand::{rngs::OsRng, RngCore};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use uuid::Uuid;

#[cfg(target_os = "windows")]
pub fn is_reparse_or_symlink(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        }
        Err(_) => false,
    }
}

#[cfg(not(target_os = "windows"))]
pub fn is_reparse_or_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn schedule_delete_on_reboot(path: &Path) {
    const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x00000004;
    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }
    let wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let _ = MoveFileExW(wide.as_ptr(), core::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
    }
}

#[cfg(not(target_os = "windows"))]
fn schedule_delete_on_reboot(_path: &Path) {}

pub fn shred_file(path: &Path) -> ZerionResult<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    if is_reparse_or_symlink(path) {
        let _ = fs::remove_file(path);
        return Ok(());
    }
    if !meta.is_file() {
        return Ok(());
    }
    let len = meta.len() as usize;
    if len > 0 {
        if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
            let mut buf = vec![0u8; len.min(65536)];

            let mut remaining = len;
            let _ = file.seek(SeekFrom::Start(0));
            while remaining > 0 {
                let chunk = remaining.min(buf.len());
                OsRng.fill_bytes(&mut buf[..chunk]);
                if file.write_all(&buf[..chunk]).is_err() {
                    break;
                }
                remaining -= chunk;
            }
            let _ = file.sync_all();

            buf.fill(0xff);
            let mut remaining_ff = len;
            let _ = file.seek(SeekFrom::Start(0));
            while remaining_ff > 0 {
                let chunk = remaining_ff.min(buf.len());
                if file.write_all(&buf[..chunk]).is_err() {
                    break;
                }
                remaining_ff -= chunk;
            }
            let _ = file.sync_all();

            buf.fill(0u8);
            let mut remaining_zero = len;
            let _ = file.seek(SeekFrom::Start(0));
            while remaining_zero > 0 {
                let chunk = remaining_zero.min(buf.len());
                if file.write_all(&buf[..chunk]).is_err() {
                    break;
                }
                remaining_zero -= chunk;
            }
            let _ = file.sync_all();
        }
    }

    let scrambled = path.with_file_name(format!("{}.tmp", Uuid::new_v4().simple()));
    if fs::rename(path, &scrambled).is_ok() {
        if fs::remove_file(&scrambled).is_err() {
            schedule_delete_on_reboot(&scrambled);
        }
    } else if fs::remove_file(path).is_err() {
        schedule_delete_on_reboot(path);
    }
    Ok(())
}

pub fn shred_directory(dir: &Path) -> ZerionResult<()> {
    if !dir.exists() {
        return Ok(());
    }
    if is_reparse_or_symlink(dir) {
        let _ = fs::remove_dir(dir);
        return Ok(());
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if is_reparse_or_symlink(&p) {
                let _ = fs::remove_file(&p).or_else(|_| fs::remove_dir(&p));
                continue;
            }
            if p.is_dir() {
                let _ = shred_directory(&p);
            } else {
                let _ = shred_file(&p);
            }
        }
    }
    if fs::remove_dir_all(dir).is_err() {
        schedule_delete_on_reboot(dir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shred_file_removes_regular_file() {
        let dir = std::env::temp_dir().join(format!("ztest-shred-{}", Uuid::new_v4().simple()));
        let _ = fs::create_dir_all(&dir);
        let f = dir.join("secret.bin");
        fs::write(&f, b"top-secret-bytes").unwrap();
        shred_file(&f).unwrap();
        assert!(!f.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn shred_file_does_not_follow_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("ztest-sym-{}", Uuid::new_v4().simple()));
        let _ = fs::create_dir_all(&dir);
        let victim = dir.join("victim.txt");
        let link = dir.join("link.txt");
        fs::write(&victim, b"precious").unwrap();
        symlink(&victim, &link).unwrap();
        shred_file(&link).unwrap();
        assert!(!link.exists());
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
        let _ = fs::remove_dir_all(&dir);
    }
}
