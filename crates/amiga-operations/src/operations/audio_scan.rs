//! `audio.pcm.scan` and `audio.module.scan` — finding audio in bytes that
//! declare nothing.
//!
//! Raw Paula PCM has no header at all, so a "region" is not something a file
//! says is there. It is what a set of thresholds accepted, which makes every
//! region a *candidate* — and the thresholds travel back in the result for the
//! same reason the pointer scan's origin does: a candidate whose criteria are
//! invisible can be neither judged nor reproduced. The per-region amplitude and
//! smoothness travel for the other half of that: they are the evidence.
//!
//! A tracker module *does* declare itself, by signature, so its scan needs no
//! thresholds. Both live here because they answer the same shape of question
//! about the same file, and a caller sweeping an unknown disk asks both.

use super::Answer;
use crate::context::ExecutionContext;
use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::events::{BoundedSink, EventSink, OperationEvent};
use crate::normalize::{NormalizedModuleScan, NormalizedPcmScan};
use crate::protocol::Status;
use crate::response::{
    FoundModule, ModuleScanResult, OperationResult, PcmRegion, PcmScanResult, SourcePin,
};

pub(crate) fn pcm(
    request: &NormalizedPcmScan,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;

    let found = amiga_iff::scan_pcm(
        source.bytes(),
        amiga_iff::ScanParams {
            block: request.block,
            min_len: request.minimum_length,
            ..amiga_iff::ScanParams::default()
        },
    );
    events.emit(OperationEvent::Progress {
        phase: "scan_pcm",
        completed: source.size(),
        total: Some(source.size()),
    });

    let total = found.len();
    let truncated = total > request.maximum_regions;
    if truncated {
        diagnostics.push(Diagnostic::warning(
            DiagnosticCode::ResultRegionsTruncated,
            format!(
                "{total} candidate regions were found; {} are reported",
                request.maximum_regions
            ),
        ));
    }

    let result = PcmScanResult {
        source: SourcePin::of(&source),
        block: request.block as u64,
        minimum_length: request.minimum_length as u64,
        regions: found
            .iter()
            .take(request.maximum_regions)
            .map(|region| PcmRegion {
                offset: region.offset as u64,
                length: region.len as u64,
                mean_amplitude: region.mean_amplitude,
                smoothness: region.smoothness,
            })
            .collect(),
        region_total: total as u64,
        regions_truncated: truncated,
    };
    Ok((Status::Success, Some(OperationResult::AudioPcmScan(result))))
}

pub(crate) fn module(
    request: &NormalizedModuleScan,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;

    let found = amiga_iff::tracker::scan(source.bytes());
    events.emit(OperationEvent::Progress {
        phase: "scan_modules",
        completed: source.size(),
        total: Some(source.size()),
    });

    let total = found.len();
    let truncated = total > request.maximum_modules;
    if truncated {
        diagnostics.push(Diagnostic::warning(
            DiagnosticCode::ResultEntriesTruncated,
            format!(
                "{total} modules were found; {} are reported",
                request.maximum_modules
            ),
        ));
    }

    let result = ModuleScanResult {
        source: SourcePin::of(&source),
        modules: found
            .iter()
            .take(request.maximum_modules)
            .map(|module| FoundModule {
                offset: module.offset,
                title: module.title.clone(),
                signature: module.signature.clone(),
                channels: module.channels,
                song_length: module.song_length,
                pattern_count: module.pattern_count as u64,
                // A count, not a slot list: the slots themselves are
                // `audio.module.decode`'s answer, which reports all 31 because
                // a tracker addresses samples by slot number.
                used_samples: module.used_samples() as u64,
                total_length: module.total_len as u64,
            })
            .collect(),
        module_total: total as u64,
        modules_truncated: truncated,
    };
    Ok((
        Status::Success,
        Some(OperationResult::AudioModuleScan(result)),
    ))
}
