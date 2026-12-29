//! One module per operation. Modules are added as their operation migrates.
//!
//! A handler answers only what its operation found. Naming the operation,
//! echoing the request digest and carrying the diagnostics are the router's,
//! because they are the same for every one of them.

use crate::diagnostics::Diagnostic;
use crate::protocol::Status;
use crate::response::OperationResult;

pub(crate) mod address_references;
pub(crate) mod address_resolve;
pub(crate) mod adf_list;
pub(crate) mod audio_raw;
pub(crate) mod audio_sample;
pub(crate) mod audio_scan;
pub(crate) mod bitmap_compare;
pub(crate) mod bitmap_decode;
pub(crate) mod bitmap_export;
pub(crate) mod carve;
pub(crate) mod code;
pub(crate) mod code_callgraph;
pub(crate) mod code_disassemble;
pub(crate) mod code_facts;
pub(crate) mod code_fixed_point;
pub(crate) mod code_globals;
pub(crate) mod compress;
pub(crate) mod container_extract;
pub(crate) mod copper_references;
pub(crate) mod export;
pub(crate) mod frame;
pub(crate) mod graphics_detect;
pub(crate) mod graphics_scan;
pub(crate) mod hardware_registers;
pub(crate) mod hunk_diff;
pub(crate) mod hunk_list;
pub(crate) mod lha_list;
pub(crate) mod palette;
pub(crate) mod pointers_scan;
pub(crate) mod project;
pub(crate) mod project_edit;
pub(crate) mod project_extract;
pub(crate) mod project_init;
pub(crate) mod project_resource_export;
pub(crate) mod provenance;
pub(crate) mod register_references;
pub(crate) mod sandbox;
pub(crate) mod sandbox_compare;
pub(crate) mod slice;
pub(crate) mod source_read;
pub(crate) mod source_survey;
pub(crate) mod state;
pub(crate) mod strings_scan;
pub(crate) mod table_decode;
pub(crate) mod table_summarize;

/// What a handler answers: a status and its result, or the one diagnostic that
/// says why the request failed.
///
/// An outcome that is not a success but still has something to say — a stale
/// plan, a contradicted project — is an `Ok` whose diagnostics the handler has
/// already recorded.
pub(crate) type Answer = Result<(Status, Option<OperationResult>), Diagnostic>;

/// Lowercase hex, the encoding every byte string in a response uses.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a String cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}
