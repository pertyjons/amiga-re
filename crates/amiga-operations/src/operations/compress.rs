//! `compress.powerpacker.*` and `compress.rle-xor.*` — decompress a packed
//! stream, and write what it decoded to.
//!
//! Split into a decode and an export for the same reason the sample and bitmap
//! pairs are: asking what a stream holds is a read, and writing a copy of it is
//! a separate authorization. Two codecs share one result shape because the
//! answer has the same shape either way — how many bytes came out, and what
//! their digest is — and the outcome's `operation` already names which was run.
//!
//! ## Why the recipe is never guessed
//!
//! Neither format is self-describing. A headerless PowerPacker stream stores its
//! four offset widths *outside* the data, and a position-XOR RLE stream may or
//! may not carry its marker and its size field inline. A wrong recipe does not
//! fail — it produces plausible bytes that are not the original. Both operations
//! therefore require the layout in the request, refuse a size field width the
//! format does not use, and report a declared size that disagrees with what came
//! out as a warning rather than swallowing it.
//!
//! ## Why the decode does not return the bytes
//!
//! A decoded level or bitmap is routinely megabytes. A frontend deciding whether
//! a recipe is right needs the shape and a digest, not the payload; the export
//! is what puts bytes anywhere. Returning them through a response envelope would
//! make the cheap question as expensive as the write.

use super::Answer;
use super::export::{Reviewed, ReviewedExport, file_digests};
use crate::context::ExecutionContext;
use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::events::{BoundedSink, EventSink, OperationEvent};
use crate::normalize::{
    NormalizedMode, NormalizedPowerpacker, NormalizedPowerpackerExport, NormalizedRleXor,
    NormalizedRleXorExport,
};
use crate::output::DestinationKind;
use crate::protocol::Status;
use crate::request::OperationName;
use crate::response::{CompressDecodeResult, CompressExportResult, OperationResult, SourcePin};

/// What one decode produced: the summary that is reported, and the bytes an
/// export writes.
struct Decoded {
    summary: CompressDecodeResult,
    bytes: Vec<u8>,
}

pub(crate) fn powerpacker(
    request: &NormalizedPowerpacker,
    context: &ExecutionContext<'_>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let decoded = decode_powerpacker(request, context, events)?;
    Ok((
        Status::Success,
        Some(OperationResult::CompressDecode(decoded.summary)),
    ))
}

pub(crate) fn rle_xor(
    request: &NormalizedRleXor,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let decoded = decode_rle_xor(request, context, diagnostics, events)?;
    Ok((
        Status::Success,
        Some(OperationResult::CompressDecode(decoded.summary)),
    ))
}

pub(crate) fn powerpacker_export(
    request: &NormalizedPowerpackerExport,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let destination = context.destinations().resolve(&request.destination)?;
    let Decoded { summary, bytes } = decode_powerpacker(&request.decode, context, events)?;
    let export = ReviewedExport {
        mode,
        subject: "stream",
        destination: &request.destination,
        directory: &destination,
        file_name: &request.file_name,
        kind: DestinationKind::File,
        policy: request.policy,
        files: vec![(request.file_name.clone(), bytes)],
    };
    write_decoded(
        OperationName::CompressPowerpackerExport,
        summary,
        export,
        diagnostics,
    )
}

pub(crate) fn rle_xor_export(
    request: &NormalizedRleXorExport,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let destination = context.destinations().resolve(&request.destination)?;
    let Decoded { summary, bytes } = decode_rle_xor(&request.decode, context, diagnostics, events)?;
    let export = ReviewedExport {
        mode,
        subject: "stream",
        destination: &request.destination,
        directory: &destination,
        file_name: &request.file_name,
        kind: DestinationKind::File,
        policy: request.policy,
        files: vec![(request.file_name.clone(), bytes)],
    };
    write_decoded(
        OperationName::CompressRleXorExport,
        summary,
        export,
        diagnostics,
    )
}

/// Read the packed region both codecs start from.
///
/// Returns the bytes from `offset` onward, or the diagnostic that explains why
/// there are none: an offset past the end is a fact about the request, not a
/// failure of the codec, so it is refused before the codec is asked.
fn packed_region(
    source: &crate::source::ResolvedSource,
    offset: usize,
) -> Result<&[u8], Diagnostic> {
    let bytes = source.bytes();
    bytes.get(offset..).ok_or_else(|| {
        Diagnostic::error(
            DiagnosticCode::SourceRangeOutsideSource,
            format!(
                "the packed stream starts at {offset} in a {}-byte source",
                bytes.len()
            ),
        )
        .at("$.request.arguments.offset")
    })
}

fn decode_powerpacker(
    request: &NormalizedPowerpacker,
    context: &ExecutionContext<'_>,
    events: &mut BoundedSink<'_>,
) -> Result<Decoded, Diagnostic> {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;
    let region = packed_region(&source, request.offset)?;

    let maximum_output_bytes = usize::try_from(request.maximum_output_bytes).unwrap_or(usize::MAX);
    let bytes = amiga_compress::decode_embedded_powerpacker_bounded(
        region,
        request.modes,
        maximum_output_bytes,
    )
    .map_err(|error| {
        let code = if matches!(
            error,
            amiga_compress::PowerPackerError::OutputLimitExceeded { .. }
        ) {
            DiagnosticCode::LimitExceeded
        } else {
            DiagnosticCode::CompressStreamUnreadable
        };
        Diagnostic::error(code, error.to_string())
    })?;
    events.emit(OperationEvent::Progress {
        phase: "decode_stream",
        completed: bytes.len() as u64,
        total: Some(bytes.len() as u64),
    });

    let summary = CompressDecodeResult {
        source: SourcePin::of(&source),
        offset: request.offset as u64,
        packed_bytes: region.len() as u64,
        decoded_bytes: bytes.len() as u64,
        decoded_sha256: amiga_core::sha256(&bytes),
        declared_size: None,
    };
    Ok(Decoded { summary, bytes })
}

fn decode_rle_xor(
    request: &NormalizedRleXor,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Result<Decoded, Diagnostic> {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;
    let region = packed_region(&source, request.offset)?;

    let maximum_output_bytes = usize::try_from(request.maximum_output_bytes).unwrap_or(usize::MAX);
    let decoded =
        amiga_compress::decode_rle_xor_bounded(region, request.layout, maximum_output_bytes)
            .map_err(|error| {
                let code = if matches!(error, amiga_compress::RleXorError::OutputTooLarge { .. }) {
                    DiagnosticCode::LimitExceeded
                } else {
                    DiagnosticCode::CompressStreamUnreadable
                };
                Diagnostic::error(code, error.to_string())
            })?;
    events.emit(OperationEvent::Progress {
        phase: "decode_stream",
        completed: decoded.data.len() as u64,
        total: Some(decoded.data.len() as u64),
    });

    // A size field that disagrees with what came out is a fact about the stream
    // worth surfacing, and the decoded bytes are still the decoded bytes: the
    // field is a claim about them, not their definition.
    if let Some(declared) = decoded.declared_size
        && declared as usize != decoded.data.len()
    {
        let diagnostic = Diagnostic::warning(
            DiagnosticCode::CompressDeclaredSizeMismatch,
            format!(
                "the leading size field declares {declared} bytes and the stream decoded to {}",
                decoded.data.len()
            ),
        );
        events.emit(OperationEvent::Diagnostic {
            diagnostic: diagnostic.clone(),
        });
        diagnostics.push(diagnostic);
    }

    let summary = CompressDecodeResult {
        source: SourcePin::of(&source),
        offset: request.offset as u64,
        packed_bytes: region.len() as u64,
        decoded_bytes: decoded.data.len() as u64,
        decoded_sha256: amiga_core::sha256(&decoded.data),
        declared_size: decoded.declared_size.map(u64::from),
    };
    Ok(Decoded {
        summary,
        bytes: decoded.data,
    })
}

/// Write what a codec produced, under the provenance both exports record.
fn write_decoded(
    operation: OperationName,
    decoded: CompressDecodeResult,
    export: ReviewedExport<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Answer {
    let Reviewed {
        status,
        plan,
        committed,
    } = export.write(diagnostics, |plan| {
        serde_json::json!({
            "format_version": 1,
            "operation": operation.as_str(),
            "source": {
                "size": decoded.source.size,
                "sha256": decoded.source.sha256,
            },
            "offset": decoded.offset,
            "packed_bytes": decoded.packed_bytes,
            "decoded_bytes": decoded.decoded_bytes,
            "declared_size": decoded.declared_size,
            "files": file_digests(plan),
        })
    })?;
    Ok((
        status,
        Some(OperationResult::CompressExport(CompressExportResult {
            decoded,
            plan,
            committed,
        })),
    ))
}
