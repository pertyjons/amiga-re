//! `audio.pcm.*` and `audio.module.*` — the two audio formats that are not IFF.
//!
//! Raw Paula PCM has no header at all: the region bounds and the playback rate
//! are the caller's claim about bytes that look the same either way. A tracker
//! module has one, but it is found by pattern rather than declared, so its
//! offset is the caller's claim too. Both decodes therefore echo the request
//! back beside a digest of exactly the bytes it selected — which is what makes a
//! guess checkable instead of merely plausible.
//!
//! The PCM decode reports the same bounded min/max envelope as `audio.sample.decode`,
//! giving identical waveform measurements whether samples arrive as 8SVX or raw bytes.

use super::Answer;
use super::export::{Reviewed, ReviewedExport, file_digests};
use crate::context::ExecutionContext;
use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::events::{BoundedSink, EventSink, OperationEvent};
use crate::normalize::{
    NormalizedMode, NormalizedModule, NormalizedModuleExport, NormalizedPcm, NormalizedPcmExport,
};
use crate::output::DestinationKind;
use crate::protocol::Status;
use crate::request::OperationName;
use crate::response::{
    ModuleExportResult, ModuleResult, ModuleSample, OperationResult, PcmDecodeResult,
    PcmExportResult, SourcePin,
};

pub(crate) fn pcm(
    request: &NormalizedPcm,
    context: &ExecutionContext<'_>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let (summary, _) = decode_pcm(request, context, events)?;
    Ok((
        Status::Success,
        Some(OperationResult::AudioPcmDecode(summary)),
    ))
}

pub(crate) fn module(
    request: &NormalizedModule,
    context: &ExecutionContext<'_>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let (summary, _) = decode_module(request, context, events)?;
    Ok((
        Status::Success,
        Some(OperationResult::AudioModuleDecode(summary)),
    ))
}

pub(crate) fn pcm_export(
    request: &NormalizedPcmExport,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let destination = context.destinations().resolve(&request.destination)?;

    let (summary, region) = decode_pcm(&request.decode, context, events)?;

    // The WAV header states the rate the request stated. Nothing in raw PCM
    // could contradict it, which is exactly why the request has to carry it.
    let pcm: Vec<i8> = region
        .iter()
        .map(|byte| i8::from_ne_bytes([*byte]))
        .collect();
    let wav = amiga_iff::encode_pcm(&pcm, request.decode.sample_rate)
        .map_err(|error| Diagnostic::error(DiagnosticCode::AudioEncodeFailed, error.to_string()))?;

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
        files: vec![(request.file_name.clone(), wav)],
    }
    .write(diagnostics, |plan| {
        serde_json::json!({
            "format_version": 1,
            "operation": OperationName::AudioPcmExport.as_str(),
            "source": { "size": summary.source.size, "sha256": summary.source.sha256 },
            "offset": summary.offset,
            "frames": summary.frames,
            "sample_rate": summary.sample_rate,
            "region_sha256": summary.region_sha256,
            "files": file_digests(plan),
        })
    })?;
    Ok((
        status,
        Some(OperationResult::AudioPcmExport(PcmExportResult {
            pcm: summary,
            plan,
            committed,
        })),
    ))
}

pub(crate) fn module_export(
    request: &NormalizedModuleExport,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let destination = context.destinations().resolve(&request.destination)?;

    let (summary, region) = decode_module(&request.decode, context, events)?;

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
        files: vec![(request.file_name.clone(), region)],
    }
    .write(diagnostics, |plan| {
        serde_json::json!({
            "format_version": 1,
            "operation": OperationName::AudioModuleExport.as_str(),
            "source": { "size": summary.source.size, "sha256": summary.source.sha256 },
            "offset": summary.offset,
            "length": summary.total_bytes,
            "title": summary.title,
            "signature": summary.signature,
            "channels": summary.channels,
            "files": file_digests(plan),
        })
    })?;
    Ok((
        status,
        Some(OperationResult::AudioModuleExport(ModuleExportResult {
            module: summary,
            plan,
            committed,
        })),
    ))
}

fn decode_pcm(
    request: &NormalizedPcm,
    context: &ExecutionContext<'_>,
    events: &mut BoundedSink<'_>,
) -> Result<(PcmDecodeResult, Vec<u8>), Diagnostic> {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;

    let bytes = source.bytes();
    let end = request.offset.checked_add(request.length).ok_or_else(|| {
        Diagnostic::error(
            DiagnosticCode::SourceRangeOutsideSource,
            "the region's offset plus its length overflows",
        )
        .at("$.request.arguments.length")
    })?;
    let Some(region) = bytes.get(request.offset..end) else {
        return Err(Diagnostic::error(
            DiagnosticCode::SourceRangeOutsideSource,
            format!(
                "the region [{}..{end}) lies outside the {}-byte source",
                request.offset,
                bytes.len()
            ),
        )
        .at("$.request.arguments.offset"));
    };
    events.emit(OperationEvent::Progress {
        phase: "read_region",
        completed: region.len() as u64,
        total: Some(region.len() as u64),
    });

    let pcm: Vec<i8> = region
        .iter()
        .map(|byte| i8::from_ne_bytes([*byte]))
        .collect();
    let envelope = super::audio_sample::envelope(&pcm, request.maximum_buckets);

    let summary = PcmDecodeResult {
        source: SourcePin::of(&source),
        offset: request.offset as u64,
        frames: pcm.len() as u64,
        sample_rate: u32::from(request.sample_rate),
        region_sha256: amiga_core::sha256(region),
        bucket_frames: super::audio_sample::bucket_frames(&pcm, &envelope),
        envelope,
    };
    Ok((summary, region.to_vec()))
}

fn decode_module(
    request: &NormalizedModule,
    context: &ExecutionContext<'_>,
    events: &mut BoundedSink<'_>,
) -> Result<(ModuleResult, Vec<u8>), Diagnostic> {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;

    let bytes = source.bytes();
    let Some(parsed) = amiga_iff::tracker::parse_at(bytes, request.offset) else {
        return Err(Diagnostic::error(
            DiagnosticCode::AudioModuleUnreadable,
            format!("no valid tracker module at offset {}", request.offset),
        )
        .at("$.request.arguments.offset"));
    };
    // `parse_at` guarantees the whole module lies within the source, so this
    // range cannot be out of bounds — but it is taken through `get` anyway,
    // because a guarantee restated as an index is a guarantee that can rot.
    let Some(region) = bytes.get(request.offset..request.offset + parsed.total_len) else {
        return Err(Diagnostic::error(
            DiagnosticCode::AudioModuleUnreadable,
            "the module the parser accepted runs past the end of the source",
        ));
    };
    events.emit(OperationEvent::Progress {
        phase: "parse_module",
        completed: region.len() as u64,
        total: Some(region.len() as u64),
    });

    let summary = ModuleResult {
        source: SourcePin::of(&source),
        offset: request.offset as u64,
        title: parsed.title.clone(),
        signature: parsed.signature.clone(),
        channels: u32::from(parsed.channels),
        song_length: u32::from(parsed.song_length),
        pattern_count: parsed.pattern_count as u64,
        total_bytes: parsed.total_len as u64,
        module_sha256: amiga_core::sha256(region),
        // Every slot, including the empty ones: a tracker addresses samples by
        // slot number, so dropping the unused ones would renumber the rest.
        samples: parsed
            .samples
            .iter()
            .enumerate()
            .map(|(index, sample)| ModuleSample {
                slot: index as u32 + 1,
                name: sample.name.clone(),
                length: sample.length,
                volume: u32::from(sample.volume),
                finetune: u32::from(sample.finetune),
                repeat_start: sample.repeat_start,
                repeat_length: sample.repeat_length,
            })
            .collect(),
    };
    Ok((summary, region.to_vec()))
}
