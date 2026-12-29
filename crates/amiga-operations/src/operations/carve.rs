//! `source.carve` — write one byte range of a source as its own file.
//!
//! The simplest `prepared_output` operation, and the one that most needed a
//! home: carving a selected range out of a source is what a person does dozens
//! of times while identifying an unknown format, and it was the last write path
//! a frontend still implemented for itself.
//!
//! It stops at bytes deliberately. What the range *is* — a bitmap, a sample, a
//! table — is a separate decision with its own operation; a carve that guessed
//! would be a decode nobody asked for.

use super::Answer;
use super::export::{Reviewed, ReviewedExport, file_digests};
use crate::context::ExecutionContext;
use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::events::{BoundedSink, EventSink, OperationEvent};
use crate::normalize::{NormalizedCarve, NormalizedMode};
use crate::output::DestinationKind;
use crate::request::OperationName;
use crate::response::{CarveResult, OperationResult, SourcePin};

pub(crate) fn run(
    request: &NormalizedCarve,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let destination = context.destinations().resolve(&request.destination)?;

    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;

    // The range is checked against the bytes that were actually resolved, not
    // against the size the caller believed: a carve past the end must refuse
    // rather than write a short file that looks like the range it names.
    let end = request.offset.checked_add(request.length).ok_or_else(|| {
        Diagnostic::error(
            DiagnosticCode::RequestArgumentOutOfRange,
            "offset + length overflows",
        )
        .at("$.request.arguments.length")
    })?;
    let Some(bytes) = source.bytes().get(request.offset..end) else {
        return Err(Diagnostic::error(
            DiagnosticCode::SourceRangeOutsideSource,
            format!(
                "range {}..{end} lies outside the {}-byte source",
                request.offset,
                source.size()
            ),
        )
        .at("$.request.arguments.offset"));
    };
    let length = bytes.len() as u64;
    events.emit(OperationEvent::Progress {
        phase: "carve_range",
        completed: length,
        total: Some(length),
    });

    let pin = SourcePin::of(&source);
    // The range is in the manifest as well as the digest: a carved file whose
    // provenance does not say where it came from cannot be re-derived.
    let Reviewed {
        status,
        plan,
        committed,
    } = ReviewedExport {
        mode,
        subject: "carve",
        destination: &request.destination,
        directory: &destination,
        file_name: &request.file_name,
        kind: DestinationKind::File,
        policy: request.policy,
        files: vec![(request.file_name.clone(), bytes.to_vec())],
    }
    .write(diagnostics, |plan| serde_json::json!({
        "format_version": 1,
        "operation": OperationName::SourceCarve.as_str(),
        "source": { "name": request.source.display_name(), "size": pin.size, "sha256": pin.sha256 },
        "offset": request.offset,
        "length": length,
        "files": file_digests(plan),
    }))?;
    Ok((
        status,
        Some(OperationResult::SourceCarve(CarveResult {
            source: pin,
            offset: request.offset as u64,
            length,
            plan,
            committed,
        })),
    ))
}
