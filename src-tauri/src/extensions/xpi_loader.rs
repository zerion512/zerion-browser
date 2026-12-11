use crate::error::{ZerionError, ZerionResult};
use crate::extensions::schema::{ExtensionScriptRule, InstalledExtension};
use crate::sec::shredder::is_reparse_or_symlink;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::{Component, Path};
use uuid::Uuid;
use zip::ZipArchive;

const MAX_XPI_ENTRIES: usize = 256;
const MAX_XPI_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_XPI_TOTAL_BYTES: u64 = 12 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct WebExtManifest {
    name: Option<String>,
    version: Option<String>,
    description: Option<String>,
    content_scripts: Option<Vec<ManifestContentScript>>,
}

#[derive(Debug, Deserialize)]
struct ManifestContentScript {
    matches: Option<Vec<String>>,
    js: Option<Vec<String>>,
    css: Option<Vec<String>>,
}

fn is_safe_entry_name(name: &str) -> bool {
    let p = Path::new(name);
    !p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::Normal(_)))
}

pub fn parse_extension_archive<R: Read + std::io::Seek>(
    reader: R,
    source_label: &str,
) -> ZerionResult<InstalledExtension> {
    let mut archive =
        ZipArchive::new(reader).map_err(|e| ZerionError::Io(format!("invalid xpi/zip: {}", e)))?;

    if archive.len() > MAX_XPI_ENTRIES {
        return Err(ZerionError::Io(
            "extension archive exceeds maximum entry limit".to_string(),
        ));
    }

    let mut files: HashMap<String, String> = HashMap::new();
    let mut total_read: u64 = 0;

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| ZerionError::Io(e.to_string()))?;
        if entry.is_dir() {
            continue;
        }
        let clean_name = entry.name().trim_start_matches('/').to_string();
        if !is_safe_entry_name(&clean_name) {
            return Err(ZerionError::Io(
                "unsafe path traversal entry in extension archive".to_string(),
            ));
        }
        if clean_name.ends_with(".json")
            || clean_name.ends_with(".js")
            || clean_name.ends_with(".css")
        {
            if entry.size() > MAX_XPI_FILE_BYTES {
                return Err(ZerionError::Io(
                    "extension file exceeds size limit".to_string(),
                ));
            }
            let remaining = MAX_XPI_TOTAL_BYTES.saturating_sub(total_read);
            let cap = MAX_XPI_FILE_BYTES.min(remaining);
            let mut limited = entry.take(cap + 1);
            let mut text = String::new();
            if limited.read_to_string(&mut text).is_ok() {
                if text.len() as u64 > cap {
                    return Err(ZerionError::Io(
                        "extension archive decompressed size limit exceeded".to_string(),
                    ));
                }
                total_read = total_read.saturating_add(text.len() as u64);
                files.insert(clean_name, text);
            }
        }
    }

    let manifest_raw = files
        .get("manifest.json")
        .ok_or_else(|| ZerionError::Io("manifest.json not found in archive".to_string()))?;

    let manifest: WebExtManifest = serde_json::from_str(manifest_raw)
        .map_err(|e| ZerionError::Io(format!("invalid manifest.json: {}", e)))?;

    let mut rules = Vec::new();
    if let Some(scripts) = manifest.content_scripts {
        for cs in scripts {
            let matches = cs.matches.unwrap_or_else(|| vec!["<all_urls>".to_string()]);
            let mut combined_js = String::new();
            if let Some(js_list) = cs.js {
                for rel in js_list {
                    let key = rel.trim_start_matches("./").trim_start_matches('/');
                    if !is_safe_entry_name(key) {
                        continue;
                    }
                    if let Some(code) = files.get(key) {
                        combined_js.push_str(code);
                        combined_js.push('\n');
                    }
                }
            }
            let mut combined_css = String::new();
            if let Some(css_list) = cs.css {
                for rel in css_list {
                    let key = rel.trim_start_matches("./").trim_start_matches('/');
                    if !is_safe_entry_name(key) {
                        continue;
                    }
                    if let Some(code) = files.get(key) {
                        combined_css.push_str(code);
                        combined_css.push('\n');
                    }
                }
            }
            if !combined_js.is_empty() || !combined_css.is_empty() {
                rules.push(ExtensionScriptRule {
                    matches,
                    js_code: combined_js,
                    css_code: combined_css,
                });
            }
        }
    }

    if rules.is_empty() {
        return Err(ZerionError::Io(
            "manifest.json declares no content_scripts".to_string(),
        ));
    }

    let raw_name = manifest
        .name
        .unwrap_or_else(|| "Firefox Extension".to_string());
    let display_name = if raw_name.starts_with("__MSG_") {
        source_label.to_string()
    } else {
        raw_name
    };

    Ok(InstalledExtension {
        id: format!("ext-{}", Uuid::new_v4().simple()),
        name: display_name,
        version: manifest.version.unwrap_or_else(|| "1.0.0".to_string()),
        description: manifest
            .description
            .filter(|d| !d.starts_with("__MSG_"))
            .unwrap_or_else(|| "Installed WebExtension".to_string()),
        source: source_label.to_string(),
        enabled: true,
        rules,
    })
}

pub fn load_xpi_from_path(path_str: &str) -> ZerionResult<InstalledExtension> {
    let trimmed = path_str.trim().trim_matches('"');
    let path = Path::new(trimmed);
    if is_reparse_or_symlink(path) {
        return Err(ZerionError::Io("refusing symlink extension archive".to_string()));
    }
    if !path.exists() {
        return Err(ZerionError::Io("extension file not found".to_string()));
    }
    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("extension.xpi");
    let file = File::open(path)?;
    parse_extension_archive(file, label)
}

pub fn load_xpi_from_bytes(bytes: Vec<u8>, filename: &str) -> ZerionResult<InstalledExtension> {
    let cursor = Cursor::new(bytes);
    parse_extension_archive(cursor, filename)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn make_zip(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default();
        for (name, body) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(body.as_bytes()).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn xpi_loader_rejects_traversal_and_undeclared_scripts() {
        let bad_trav = make_zip(&[
            ("manifest.json", r#"{"name":"Bad","content_scripts":[{"matches":["<all_urls>"],"js":["../evil.js"]}]}"#),
            ("../evil.js", "alert(1)"),
        ]);
        assert!(load_xpi_from_bytes(bad_trav, "bad.xpi").is_err());

        let no_cs = make_zip(&[
            ("manifest.json", r#"{"name":"NoScripts"}"#),
            ("bg.js", "console.log(1)"),
        ]);
        assert!(load_xpi_from_bytes(no_cs, "nocs.xpi").is_err());
    }
}
