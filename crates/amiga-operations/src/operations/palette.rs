//! `graphics.palette.decode` and `graphics.palette.export` — read a run of
//! Amiga `$0RGB` colour words, and draw them as a swatch sheet.
//!
//! Nothing marks where a palette starts or how long it is, so both are the
//! caller's claim. A word whose high nibble is not zero is **counted, not
//! refused**: a table with one stray entry is still the table, and the count is
//! what tells a caller guessing at an offset whether the guess was good. Refusing
//! would throw away the answer along with the evidence.
//!
//! The result carries both encodings of every colour — the stored word and the
//! 8-bit triple it expands to — because deriving one from the other separately
//! in each frontend is how two of them end up showing different colours.

use super::Answer;
use super::export::{Reviewed, ReviewedExport, file_digests};
use crate::context::ExecutionContext;
use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::events::{BoundedSink, EventSink, OperationEvent};
use crate::normalize::{NormalizedMode, NormalizedPalette, NormalizedPaletteExport};
use crate::output::DestinationKind;
use crate::protocol::Status;
use crate::request::OperationName;
use crate::response::{OperationResult, PaletteExportResult, PaletteResult, SourcePin};

pub(crate) fn run(
    request: &NormalizedPalette,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let palette = decode(request, context, diagnostics, events)?;
    Ok((
        Status::Success,
        Some(OperationResult::GraphicsPaletteDecode(palette)),
    ))
}

pub(crate) fn export(
    request: &NormalizedPaletteExport,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let destination = context.destinations().resolve(&request.destination)?;

    let summary = decode(&request.decode, context, diagnostics, events)?;

    let Some(image) =
        amiga_hw::palette::swatches(summary.colors_rgb4.len(), request.block, request.columns)
    else {
        return Err(Diagnostic::error(
            DiagnosticCode::GraphicsOutputTooLarge,
            "the swatch geometry does not describe a drawable sheet",
        )
        .at("$.request.arguments.block"));
    };
    let palette: Vec<u8> = summary
        .colors_rgb8
        .iter()
        .flat_map(|color| color.iter().copied())
        .collect();
    let png = amiga_hw::encode_indexed_png(&image, &palette, None).map_err(|error| {
        Diagnostic::error(DiagnosticCode::GraphicsEncodeFailed, error.to_string())
    })?;

    let Reviewed {
        status,
        plan,
        committed,
    } = ReviewedExport {
        mode,
        subject: "palette",
        destination: &request.destination,
        directory: &destination,
        file_name: &request.file_name,
        kind: DestinationKind::File,
        policy: request.policy,
        files: vec![(request.file_name.clone(), png)],
    }
    .write(diagnostics, |plan| {
        serde_json::json!({
            "format_version": 1,
            "operation": OperationName::GraphicsPaletteExport.as_str(),
            "source": { "size": summary.source.size, "sha256": summary.source.sha256 },
            "offset": summary.offset,
            "count": summary.colors_rgb4.len(),
            "invalid_words": summary.invalid_words,
            "colors_rgb4": summary
                .colors_rgb4
                .iter()
                .map(|word| format!("{word:#05x}"))
                .collect::<Vec<_>>(),
            "files": file_digests(plan),
        })
    })?;
    Ok((
        status,
        Some(OperationResult::GraphicsPaletteExport(
            PaletteExportResult {
                palette: summary,
                plan,
                committed,
            },
        )),
    ))
}

fn decode(
    request: &NormalizedPalette,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Result<PaletteResult, Diagnostic> {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;

    let bytes = source.bytes();
    // Two bytes per colour. The multiply is checked because `count` is the
    // caller's and the sum decides a slice bound.
    let Some(needed) = request.count.checked_mul(2) else {
        return Err(Diagnostic::error(
            DiagnosticCode::RequestArgumentOutOfRange,
            "the palette length overflows",
        )
        .at("$.request.arguments.count"));
    };
    let end = request.offset.checked_add(needed).ok_or_else(|| {
        Diagnostic::error(
            DiagnosticCode::SourceRangeOutsideSource,
            "the palette's offset plus its length overflows",
        )
        .at("$.request.arguments.offset")
    })?;
    let Some(region) = bytes.get(request.offset..end) else {
        return Err(Diagnostic::error(
            DiagnosticCode::SourceRangeOutsideSource,
            format!(
                "the palette [{}..{end}) lies outside the {}-byte source",
                request.offset,
                bytes.len()
            ),
        )
        .at("$.request.arguments.offset"));
    };

    let colors_rgb4: Vec<u16> = region
        .as_chunks::<2>()
        .0
        .iter()
        .map(|word| u16::from_be_bytes(*word))
        .collect();
    let invalid = colors_rgb4
        .iter()
        .filter(|word| !amiga_hw::palette::is_rgb4(**word))
        .count();
    if invalid > 0 {
        // A count, not a refusal: the caller guessing at an offset needs it to
        // judge the guess, and a table with one stray entry is still the table.
        let diagnostic = Diagnostic::warning(
            DiagnosticCode::GraphicsPaletteWordInvalid,
            format!(
                "{invalid} of {} words are not $0RGB colours",
                colors_rgb4.len()
            ),
        );
        events.emit(OperationEvent::Diagnostic {
            diagnostic: diagnostic.clone(),
        });
        diagnostics.push(diagnostic);
    }
    events.emit(OperationEvent::Progress {
        phase: "read_palette",
        completed: colors_rgb4.len() as u64,
        total: Some(colors_rgb4.len() as u64),
    });

    let result = PaletteResult {
        source: SourcePin::of(&source),
        offset: request.offset as u64,
        colors_rgb8: colors_rgb4
            .iter()
            .map(|word| amiga_hw::rgb4_to_rgb8(*word))
            .collect(),
        colors_rgb4,
        invalid_words: invalid as u64,
    };
    Ok(result)
}
