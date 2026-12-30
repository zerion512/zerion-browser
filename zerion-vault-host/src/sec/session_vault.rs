use crate::config::{session_trace_path, session_vault_file_path};
use crate::error::ZerionResult;
use crate::sec::shredder::shred_file;

pub fn destroy_session_vault_file() -> ZerionResult<()> {
    let p = session_vault_file_path();
    let tmp = p.with_extension("zrn.tmp");
    let _ = shred_file(&tmp);
    let _ = shred_file(&session_trace_path());
    shred_file(&p)
}
