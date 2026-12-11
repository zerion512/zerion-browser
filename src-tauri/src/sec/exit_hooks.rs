use crate::config::{ephemeral_profile_dir, ephemeral_session_dir};
use crate::sec::clipboard::wipe_clipboard_now;
use crate::sec::session_vault::purge_orphaned_temp_sessions;
use crate::sec::shredder::shred_directory;

pub fn scrub_ephemeral_artifacts() {
    let _ = wipe_clipboard_now();
    let _ = shred_directory(&ephemeral_session_dir());
    let _ = shred_directory(&ephemeral_profile_dir("std"));
    let _ = shred_directory(&ephemeral_profile_dir("jitless"));
    let _ = shred_directory(&ephemeral_profile_dir("apex"));
    purge_orphaned_temp_sessions();
}
