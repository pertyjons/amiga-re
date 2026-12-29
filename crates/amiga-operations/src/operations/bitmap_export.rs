//! `graphics.bitmap.export` — write a decoded planar region as an indexed PNG.
//!
//! The second `prepared_output` operation, and deliberately built as a
//! composition rather than a copy: it normalizes to the same
//! [`NormalizedBitmapDecode`] the decode operation uses, runs the same handler
//! logic through [`super::bitmap_decode`], and only then adds a palette and an
//! encoder. Two ways to decode the same planar bytes would eventually disagree.
//!
//! The palette is what this operation adds over the decode. A decode stops at
//! indices because colors are separate knowledge; an *export* has to commit to
//! some, so it takes them explicitly or falls back to a documented grayscale
//! ramp — and records which it used in the plan, since a different palette is a
//! different PNG and must therefore be a different plan digest.

use super::Answer;
use super::export::{Reviewed, ReviewedExport, file_digests};
use crate::context::ExecutionContext;
use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::events::{BoundedSink, EventSink, OperationEvent};
use crate::normalize::{NormalizedBitmapExport, NormalizedMode};
use crate::output::DestinationKind;
use crate::protocol::Status;
use crate::response::{BitmapExportResult, OperationResult};

pub(crate) fn run(
    request: &NormalizedBitmapExport,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let destination = context.destinations().resolve(&request.destination)?;

    // The decode is the decode operation's rather than a second one: every way
    // it can fail is already a decided status with decided diagnostics.
    let Some(image) = super::bitmap_decode::decode(&request.decode, context, events)? else {
        return Ok((Status::Cancelled, None));
    };

    let color_count = 1_usize << u32::from(image.planes);
    let palette = match &request.palette {
        Some(colors) if colors.len() < color_count => {
            return Err(Diagnostic::error(
                DiagnosticCode::RequestArgumentOutOfRange,
                format!(
                    "the palette has {} colors but {} planes address {color_count}",
                    colors.len(),
                    image.planes
                ),
            )
            .at("$.request.arguments.palette"));
        }
        Some(colors) => colors[..color_count].to_vec(),
        // A documented ramp rather than an arbitrary one: an export with no
        // palette is still legible, and the plan records that this is what it
        // used.
        None => grayscale(color_count),
    };

    let rgb: Vec<u8> = palette
        .iter()
        .flat_map(|color| amiga_hw::rgb4_to_rgb8(*color))
        .collect();
    let indexed = amiga_hw::IndexedImage {
        width: image.width,
        height: image.height,
        planes: image.planes,
        pixels: image.indices,
    };
    let png = amiga_hw::encode_indexed_png(&indexed, &rgb, None).map_err(|error| {
        Diagnostic::error(DiagnosticCode::GraphicsEncodeFailed, error.to_string())
    })?;
    events.emit(OperationEvent::Progress {
        phase: "encode_png",
        completed: png.len() as u64,
        total: Some(png.len() as u64),
    });

    let Reviewed {
        status,
        plan,
        committed,
    } = ReviewedExport {
        mode,
        subject: "export",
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
            "source": { "size": image.source.size, "sha256": image.source.sha256 },
            "width": image.width,
            "height": image.height,
            "planes": image.planes,
            "palette": palette,
            "files": file_digests(plan),
        })
    })?;
    // Unlike the other single-file exports, a refused write is reported as a
    // conflict and without the plan.
    if status == Status::Error {
        return Ok((Status::Conflict, None));
    }
    Ok((
        status,
        Some(OperationResult::GraphicsBitmapExport(BitmapExportResult {
            source: image.source,
            width: image.width,
            height: image.height,
            palette,
            plan,
            committed,
        })),
    ))
}

/// An evenly spaced gray ramp over `count` entries, as RGB4.
///
/// The fallback when a request supplies no palette. Documented rather than
/// arbitrary so that an export with no colors is reproducible: the same request
/// always produces the same PNG, which is what makes the plan digest mean
/// anything.
fn grayscale(count: usize) -> Vec<u16> {
    (0..count)
        .map(|index| {
            let level = if count <= 1 {
                0
            } else {
                (index * 15 / (count - 1)) as u16
            };
            (level << 8) | (level << 4) | level
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_grayscale_ramp_spans_black_to_white() {
        let ramp = grayscale(4);
        assert_eq!(ramp.len(), 4);
        assert_eq!(ramp[0], 0x000, "the first entry is black");
        assert_eq!(ramp[3], 0xfff, "the last entry is white");
        // Monotonic, so a higher index is never darker.
        assert!(ramp.windows(2).all(|pair| pair[0] <= pair[1]));
    }

    #[test]
    fn a_single_entry_ramp_does_not_divide_by_zero() {
        assert_eq!(grayscale(1), vec![0]);
    }
}
