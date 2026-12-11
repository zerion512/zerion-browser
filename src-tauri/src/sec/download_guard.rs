use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const DANGEROUS_EXTS: &[&str] = &[
    "exe", "dll", "scr", "msi", "msp", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf",
    "wsh", "hta", "cpl", "com", "pif", "lnk", "reg", "inf", "iso", "img", "vhd", "vhdx", "jar",
    "appx", "msix",
];

const BENIGN_MEDIA_OR_DOC_EXTS: &[&str] = &[
    "pdf", "png", "jpg", "jpeg", "gif", "webp", "svg", "txt", "md", "csv", "json", "mp3", "mp4",
    "wav", "flac", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DownloadRiskVerdict {
    pub risk_level: String,
    pub detected_kind: String,
    pub entropy: f32,
    pub masquerade_detected: bool,
    pub double_extension: bool,
    pub reasons: Vec<String>,
}

fn sniff_magic(buf: &[u8]) -> &'static str {
    if buf.len() >= 2 && &buf[0..2] == b"MZ" {
        return "pe_executable";
    }
    if buf.len() >= 4 && &buf[0..4] == b"\x7fELF" {
        return "elf_executable";
    }
    if buf.len() >= 4
        && (buf[0..4] == [0xFE, 0xED, 0xFA, 0xCE]
            || buf[0..4] == [0xFE, 0xED, 0xFA, 0xCF]
            || buf[0..4] == [0xCE, 0xFA, 0xED, 0xFE]
            || buf[0..4] == [0xCF, 0xFA, 0xED, 0xFE])
    {
        return "macho_executable";
    }
    if buf.len() >= 8 && buf[0..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
        return "ole_msi";
    }
    if buf.len() >= 4 && &buf[0..4] == b"PK\x03\x04" {
        return "zip_archive";
    }
    if buf.len() >= 5 && &buf[0..5] == b"%PDF-" {
        return "pdf_document";
    }
    if buf.len() >= 8 && buf[0..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return "png_image";
    }
    if buf.len() >= 3 && buf[0..3] == [0xFF, 0xD8, 0xFF] {
        return "jpeg_image";
    }
    if buf.len() >= 4 && &buf[0..4] == b"GIF8" {
        return "gif_image";
    }
    if buf.len() >= 2 && &buf[0..2] == b"#!" {
        return "shell_script";
    }
    if let Ok(head_text) = std::str::from_utf8(&buf[..buf.len().min(256)]) {
        let lower = head_text.to_ascii_lowercase();
        if lower.contains("<hta:application")
            || lower.contains("wscript.shell")
            || lower.contains("powershell")
        {
            return "active_script";
        }
    }
    "binary_or_text"
}

fn shannon_entropy(buf: &[u8]) -> f32 {
    if buf.is_empty() {
        return 0.0;
    }
    let mut freq = [0u32; 256];
    for &b in buf {
        freq[b as usize] += 1;
    }
    let len = buf.len() as f64;
    let mut ent = 0.0f64;
    for &c in &freq {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    (ent * 100.0).round() as f32 / 100.0
}

pub fn inspect_downloaded_file(path: &Path, filename: &str) -> DownloadRiskVerdict {
    let mut sample = vec![0u8; 65536];
    let read_len = File::open(path)
        .and_then(|mut f| f.read(&mut sample))
        .unwrap_or(0);
    sample.truncate(read_len);

    let detected_kind = sniff_magic(&sample).to_string();
    let entropy = shannon_entropy(&sample);

    let lower_name = filename.to_ascii_lowercase();
    let parts: Vec<&str> = lower_name.split('.').collect();
    let final_ext = parts.last().copied().unwrap_or("");
    let prev_ext = if parts.len() >= 3 {
        parts[parts.len() - 2]
    } else {
        ""
    };

    let is_danger_ext = DANGEROUS_EXTS.contains(&final_ext);
    let is_benign_ext = BENIGN_MEDIA_OR_DOC_EXTS.contains(&final_ext);
    let double_extension = is_danger_ext && BENIGN_MEDIA_OR_DOC_EXTS.contains(&prev_ext);

    let is_exec_magic = matches!(
        detected_kind.as_str(),
        "pe_executable" | "elf_executable" | "macho_executable" | "shell_script" | "active_script"
    );
    let masquerade_detected = is_exec_magic && is_benign_ext;

    let mut reasons = Vec::new();
    if masquerade_detected {
        reasons.push("Executable signature disguised as document/media".to_string());
    }
    if double_extension {
        reasons.push("Double-extension spoofing pattern".to_string());
    }
    if is_danger_ext {
        reasons.push(format!("Executable file type (.{})", final_ext));
    }
    if is_exec_magic && entropy >= 7.55 {
        reasons.push(format!("High entropy packed binary ({:.2})", entropy));
    }

    let risk_level = if masquerade_detected || double_extension {
        "high_risk"
    } else if is_danger_ext || is_exec_magic {
        "caution"
    } else {
        "safe"
    }
    .to_string();

    DownloadRiskVerdict {
        risk_level,
        detected_kind,
        entropy,
        masquerade_detected,
        double_extension,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_pe_and_pdf_magic() {
        assert_eq!(sniff_magic(b"MZ\x90\x00\x03\x00"), "pe_executable");
        assert_eq!(sniff_magic(b"%PDF-1.7\n"), "pdf_document");
        assert!(shannon_entropy(b"aaaaaaaaaaaa") < 0.01);
    }
}
