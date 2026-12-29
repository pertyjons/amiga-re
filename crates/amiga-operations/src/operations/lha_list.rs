//! `container.lha.list` — what an LHA archive says it holds.
//!
//! This existed as an asymmetry rather than a gap: `container.lha.extract` has
//! been in the catalog since the operation API landed, so the archive one
//! command could extract was one the other could only describe outside the
//! vocabulary. A caller could ask for the write and not for the question that
//! decides whether to make it.
//!
//! The method id is reported verbatim rather than mapped to
//! supported/unsupported. A caller deciding whether an extraction will work
//! needs to know *which* method, and `-lh2-` staying an honest name is what
//! keeps the extractor's refusal precise rather than a shrug.

use super::Answer;
use crate::context::ExecutionContext;
use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::events::{BoundedSink, EventSink, OperationEvent};
use crate::normalize::NormalizedLhaList;
use crate::protocol::Status;
use crate::response::{LhaListResult, LhaMember, OperationResult, SourcePin};

pub(crate) fn run(
    request: &NormalizedLhaList,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;

    let archive = amiga_lha::Archive::parse(source.bytes()).map_err(|error| {
        Diagnostic::error(DiagnosticCode::ContainerUnreadable, error.to_string())
    })?;
    let entries = archive.entries();
    events.emit(OperationEvent::Progress {
        phase: "parse_members",
        completed: entries.len() as u64,
        total: Some(entries.len() as u64),
    });

    let total = entries.len();
    let truncated = total > request.maximum_members;
    if truncated {
        diagnostics.push(Diagnostic::warning(
            DiagnosticCode::ResultEntriesTruncated,
            format!(
                "the archive holds {total} members; {} are reported",
                request.maximum_members
            ),
        ));
    }

    let result = LhaListResult {
        source: SourcePin::of(&source),
        members: entries
            .iter()
            .take(request.maximum_members)
            .map(|entry| LhaMember {
                name: entry.name().to_owned(),
                method: entry.method_str(),
                compressed_size: u64::from(entry.compressed_size()),
                original_size: u64::from(entry.original_size()),
                crc16: entry.crc16(),
                header_level: entry.header_level(),
                directory: entry.is_directory(),
            })
            .collect(),
        member_total: total as u64,
        members_truncated: truncated,
    };
    Ok((
        Status::Success,
        Some(OperationResult::ContainerLhaList(result)),
    ))
}
