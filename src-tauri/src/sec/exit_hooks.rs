use crate::config::ephemeral_session_dir;
use crate::sec::clipboard::wipe_clipboard_now;
use crate::sec::session_vault::purge_orphaned_temp_sessions;
use crate::sec::shredder::shred_directory;

pub fn scrub_ephemeral_artifacts() {
    let _ = wipe_clipboard_now();
    let _ = shred_directory(&ephemeral_session_dir());
    let pid_prefix = format!("zerion-ephemeral-{}-", std::process::id());
    if let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name.starts_with(&pid_prefix) {
                let _ = shred_directory(&path);
            }
        }
    }
    purge_orphaned_temp_sessions();
}
