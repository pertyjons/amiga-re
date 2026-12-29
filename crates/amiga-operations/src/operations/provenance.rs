//! `analysis.hunk.normalize.*` and `provenance.manifest.*` — the two writes
//! whose subject is a *derived* file rather than a decoded one.
//!
//! Normalizing rewrites a one-file loader's compact relocation records as
//! standard ones. It refuses an image that already parses rather than rewriting
//! it: the compact and the ordinary layouts differ by where a count sits, so
//! reading an ordinary image as compact shifts every record after the first and
//! produces a file that looks finished and is not. The rewrite's own re-parse is
//! what turns that into a refusal, and the hunk and relocation counts reported
//! here exist only because that re-parse succeeded.
//!
//! A provenance manifest is thinner still — a name, a size, and a digest — but
//! it is a file this toolkit writes, so it goes through the same reviewed plan
//! as every other. The read half is what `manifest` with no destination prints.

use super::Answer;
use super::export::{Reviewed, ReviewedExport, encode_document, file_digests};
use crate::context::ExecutionContext;
use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::events::{BoundedSink, EventSink, OperationEvent};
use crate::normalize::{
    NormalizedHunkNormalize, NormalizedHunkNormalizeExport, NormalizedManifest,
    NormalizedManifestExport, NormalizedMode,
};
use crate::output::DestinationKind;
use crate::protocol::Status;
use crate::request::OperationName;
use crate::response::{
    HunkNormalizeExportResult, HunkNormalizeResult, ManifestExportResult, ManifestResult,
    OperationResult, SourcePin,
};

pub(crate) fn hunk_normalize(
    request: &NormalizedHunkNormalize,
    context: &ExecutionContext<'_>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let (summary, _) = normalize(request, context, events)?;
    Ok((
        Status::Success,
        Some(OperationResult::AnalysisHunkNormalize(summary)),
    ))
}

pub(crate) fn manifest(
    request: &NormalizedManifest,
    context: &ExecutionContext<'_>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let summary = describe(request, context, events)?;
    Ok((
        Status::Success,
        Some(OperationResult::ProvenanceManifest(summary)),
    ))
}

pub(crate) fn hunk_normalize_export(
    request: &NormalizedHunkNormalizeExport,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let destination = context.destinations().resolve(&request.destination)?;

    let (summary, bytes) = normalize(&request.normalize, context, events)?;

    let Reviewed {
        status,
        plan,
        committed,
    } = ReviewedExport {
        mode,
        subject: "output",
        destination: &request.destination,
        directory: &destination,
        file_name: &request.file_name,
        kind: DestinationKind::File,
        policy: request.policy,
        files: vec![(request.file_name.clone(), bytes)],
    }
    .write(diagnostics, |plan| {
        serde_json::json!({
            "format_version": 1,
            "operation": OperationName::AnalysisHunkNormalizeExport.as_str(),
            "source": { "size": summary.source.size, "sha256": summary.source.sha256 },
            "segments": summary.segments,
            "relocations": summary.relocations,
            "files": file_digests(plan),
        })
    })?;
    Ok((
        status,
        Some(OperationResult::AnalysisHunkNormalizeExport(
            HunkNormalizeExportResult {
                normalized: summary,
                plan,
                committed,
            },
        )),
    ))
}

pub(crate) fn manifest_export(
    request: &NormalizedManifestExport,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let destination = context.destinations().resolve(&request.destination)?;

    let summary = describe(&request.manifest, context, events)?;

    // The manifest *is* the file, so it is serialized once and both the plan's
    // digest and the bytes written come from that one value. Serializing twice
    // is how a plan ends up describing something other than what lands.
    let document = serde_json::json!({
        "format_version": 1,
        "path": summary.name,
        "size": summary.source.size,
        "sha256": summary.source.sha256,
    });
    let bytes = encode_document(&document)?;

    let Reviewed {
        status,
        plan,
        committed,
    } = ReviewedExport {
        mode,
        subject: "output",
        destination: &request.destination,
        directory: &destination,
        file_name: &request.file_name,
        kind: DestinationKind::File,
        policy: request.policy,
        files: vec![(request.file_name.clone(), bytes)],
    }
    .write(diagnostics, |_| document)?;
    Ok((
        status,
        Some(OperationResult::ProvenanceManifestExport(
            ManifestExportResult {
                manifest: summary,
                plan,
                committed,
            },
        )),
    ))
}

fn normalize(
    request: &NormalizedHunkNormalize,
    context: &ExecutionContext<'_>,
    events: &mut BoundedSink<'_>,
) -> Result<(HunkNormalizeResult, Vec<u8>), Diagnostic> {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;

    // An image that already parses is refused rather than rewritten: there is
    // nothing to normalize, and "rewriting" it would mean reading ordinary
    // records as compact ones and shifting every record after the first.
    if amiga_hunk::Executable::parse(source.bytes()).is_ok() {
        return Err(Diagnostic::error(
            DiagnosticCode::AnalysisHunkAlreadyNormal,
            "the source already parses as an ordinary HUNK executable; nothing to normalize",
        ));
    }

    let bytes = amiga_hunk::normalize(source.bytes()).map_err(|error| {
        Diagnostic::error(DiagnosticCode::AnalysisHunkUnreadable, error.to_string())
    })?;
    // `amiga_hunk::normalize` already re-parses its own output — that re-parse
    // is what makes a bad rewrite a refusal — so this cannot fail. It is done
    // again only to read the counts out of it.
    let Ok(executable) = amiga_hunk::Executable::parse(&bytes) else {
        return Err(Diagnostic::error(
            DiagnosticCode::AnalysisHunkUnreadable,
            "the normalized image did not parse",
        ));
    };
    events.emit(OperationEvent::Progress {
        phase: "rewrite_relocations",
        completed: bytes.len() as u64,
        total: Some(bytes.len() as u64),
    });

    let summary = HunkNormalizeResult {
        source: SourcePin::of(&source),
        normalized_bytes: bytes.len() as u64,
        normalized_sha256: amiga_core::sha256(&bytes),
        segments: executable.segments.len() as u64,
        relocations: executable.relocations.len() as u64,
    };
    Ok((summary, bytes))
}

fn describe(
    request: &NormalizedManifest,
    context: &ExecutionContext<'_>,
    events: &mut BoundedSink<'_>,
) -> Result<ManifestResult, Diagnostic> {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;
    events.emit(OperationEvent::Progress {
        phase: "pin_source",
        completed: source.size(),
        total: Some(source.size()),
    });

    Ok(ManifestResult {
        source: SourcePin::of(&source),
        name: request.source.display_name(),
    })
}
