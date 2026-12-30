// SPDX-License-Identifier: MIT

use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};
use zip::ZipArchive;

const MAX_EXTRACTED_BYTES: u64 = 650 * 1024 * 1024;
const MAX_EXTRACTED_FILES: usize = 10_000;

fn sanitize_entry_path(raw: &str) -> Result<Option<PathBuf>, String> {
    if raw.contains('\\') || raw.contains(':') {
        return Err(format!("unsafe archive path: {raw}"));
    }
    let p = Path::new(raw);
    let mut clean = PathBuf::new();
    let mut comps = p.components().peekable();
    if let Some(Component::Normal(first)) = comps.peek() {
        let lower = first.to_string_lossy().to_ascii_lowercase();
        if lower == "zerion" || lower.starts_with("zerion-") {
            comps.next();
        }
    }
    for c in comps {
        match c {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("zip-slip path rejected: {raw}"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Ok(None);
    }
    Ok(Some(clean))
}

pub fn extract_verified_zip(zip_path: &Path, dest_dir: &Path) -> Result<usize, String> {
    if dest_dir.exists() {
        fs::remove_dir_all(dest_dir).map_err(|e| format!("clean unpack dir failed: {e}"))?;
    }
    fs::create_dir_all(dest_dir).map_err(|e| format!("create unpack dir failed: {e}"))?;

    let file = File::open(zip_path).map_err(|e| format!("open zip failed: {e}"))?;
    let mut archive = ZipArchive::new(file).map_err(|e| format!("invalid zip archive: {e}"))?;
    if archive.len() > MAX_EXTRACTED_FILES {
        return Err("archive file count exceeds limit".to_string());
    }

    let mut total_bytes: u64 = 0;
    let mut extracted_files: usize = 0;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("zip entry read failed: {e}"))?;
        if let Some(mode) = entry.unix_mode() {
            if (mode & 0o170000) == 0o120000 {
                return Err(format!("symlink entry rejected: {}", entry.name()));
            }
        }
        let Some(rel) = sanitize_entry_path(entry.name())? else {
            continue;
        };
        let out_path = dest_dir.join(&rel);
        if !out_path.starts_with(dest_dir) {
            return Err("resolved path escaped target directory".to_string());
        }
        if entry.is_dir() {
            fs::create_dir_all(&out_path).map_err(|e| format!("mkdir failed: {e}"))?;
            continue;
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir parent failed: {e}"))?;
        }
        let mut out_file = File::create(&out_path).map_err(|e| format!("create file failed: {e}"))?;
        let copied = io::copy(&mut entry, &mut out_file)
            .map_err(|e| format!("extract write failed: {e}"))?;
        total_bytes = total_bytes.saturating_add(copied);
        if total_bytes > MAX_EXTRACTED_BYTES {
            let _ = fs::remove_dir_all(dest_dir);
            return Err("extracted archive exceeded size limit".to_string());
        }
        extracted_files += 1;
    }

    Ok(extracted_files)
}

pub fn validate_browser_payload(unpacked_dir: &Path) -> Result<(), String> {
    for req in ["zerion.exe", "zerion-vault-host.exe", "xul.dll"] {
        if !unpacked_dir.join(req).is_file() {
            return Err(format!("unpacked update missing required file: {req}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn strips_versioned_zerion_portable_root_folder() {
        let tmp = std::env::temp_dir().join(format!("zerion_ext_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let zpath = tmp.join("pkg.zip");
        {
            let f = File::create(&zpath).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            for name in [
                "Zerion-4.0.8-win64-portable/zerion.exe",
                "Zerion-4.0.8-win64-portable/zerion-vault-host.exe",
                "Zerion-4.0.8-win64-portable/xul.dll",
            ] {
                zw.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
                zw.write_all(b"bin").unwrap();
            }
            zw.finish().unwrap();
        }
        let out = tmp.join("unpacked");
        let n = extract_verified_zip(&zpath, &out).unwrap();
        assert_eq!(n, 3);
        assert!(validate_browser_payload(&out).is_ok());
        let _ = fs::remove_dir_all(&tmp);
    }
}
