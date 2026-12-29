//! `analysis.hunk.list` — what a LoadSeg image's hunks are, and what relocates
//! into what.
//!
//! The response includes relocation sites as well as counts, so consumers can identify
//! which hunk each pointer targets without parsing the image again.
//!
//! A relocation site whose stored pointer cannot be read is reported with no
//! offset rather than dropped. An unreadable site is a fact about the image, and
//! a list that silently held one fewer entry than the file declares would be the
//! kind of quiet loss this toolkit exists to avoid.

use super::Answer;
use crate::context::ExecutionContext;
use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::events::{BoundedSink, EventSink, OperationEvent};
use crate::normalize::NormalizedHunkList;
use crate::protocol::Status;
use crate::response::{HunkListResult, HunkRelocation, HunkSegment, OperationResult, SourcePin};

pub(crate) fn run(
    request: &NormalizedHunkList,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;

    let executable = amiga_hunk::Executable::parse(source.bytes()).map_err(|error| {
        Diagnostic::error(DiagnosticCode::AnalysisHunkUnreadable, error.to_string())
    })?;
    events.emit(OperationEvent::Progress {
        phase: "parse_hunks",
        completed: executable.segments.len() as u64,
        total: Some(executable.segments.len() as u64),
    });

    let mut truncated_any = false;
    let segments = executable
        .segments
        .iter()
        .map(|segment| {
            let sites: Vec<&amiga_hunk::Relocation> = executable
                .relocations
                .iter()
                .filter(|relocation| relocation.source_hunk == segment.index)
                .collect();
            let total = sites.len();
            let truncated = total > request.maximum_relocations;
            truncated_any |= truncated;
            HunkSegment {
                index: segment.index,
                kind: segment.kind.to_string(),
                allocation_bytes: segment.allocation_size as u64,
                file_offset: segment.file_offset as u64,
                file_bytes: segment.bytes.len() as u64,
                relocations: sites
                    .into_iter()
                    .take(request.maximum_relocations)
                    .map(|relocation| HunkRelocation {
                        source_hunk: relocation.source_hunk,
                        source_offset: relocation.source_offset,
                        target_hunk: relocation.target_hunk,
                        stored_offset: executable.stored_pointer(relocation),
                    })
                    .collect(),
                // The true total, always: a capped list that read as a complete
                // one would make a heavily relocated hunk look simple.
                relocation_total: total as u64,
                relocations_truncated: truncated,
            }
        })
        .collect();

    if truncated_any {
        diagnostics.push(Diagnostic::warning(
            DiagnosticCode::ResultEntriesTruncated,
            format!(
                "at least one hunk has more than {} relocations; each reports its true total",
                request.maximum_relocations
            ),
        ));
    }

    let result = HunkListResult {
        source: SourcePin::of(&source),
        first_hunk: executable.first_hunk,
        last_hunk: executable.last_hunk,
        segments,
    };
    Ok((
        Status::Success,
        Some(OperationResult::AnalysisHunkList(result)),
    ))
}
