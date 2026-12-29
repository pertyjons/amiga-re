//! `audio.sample.decode` and `audio.sample.export` — read an IFF 8SVX sample,
//! and write it out as WAV.
//!
//! Split for the same reason the bitmap and comparison pairs are: reading a
//! sample is a read, and writing a converted copy of it is a separate
//! authorization. The export composes the decode rather than parsing the sample
//! a second time.
//!
//! ## Why the result is an envelope
//!
//! A waveform column represents a range of sample frames. The decode reports a bounded
//! min/max envelope so consumers can inspect the shape without holding or transferring
//! the complete sample body. Export still writes every frame; the envelope never
//! replaces the sample.
//!
//! Nothing here plays anything. Decoding and WAV conversion are
//! device-independent by design; a playback device belongs to whatever frontend
//! chooses to have one.

use super::Answer;
use super::export::{Reviewed, ReviewedExport, file_digests};
use crate::context::ExecutionContext;
use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::events::{BoundedSink, EventSink, OperationEvent};
use crate::normalize::{NormalizedAudioSample, NormalizedAudioSampleExport, NormalizedMode};
use crate::output::DestinationKind;
use crate::protocol::Status;
use crate::request::OperationName;
use crate::response::{
    AudioSampleExportResult, AudioSampleResult, OperationResult, SourcePin, WaveformBucket,
};

pub(crate) fn run(
    request: &NormalizedAudioSample,
    context: &ExecutionContext<'_>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let (sample, _) = decode(request, context, events)?;
    Ok((
        Status::Success,
        Some(OperationResult::AudioSampleDecode(sample)),
    ))
}

/// Parse the sample and summarize it, returning the PCM beside the summary so
/// the export does not have to parse it again.
fn decode(
    request: &NormalizedAudioSample,
    context: &ExecutionContext<'_>,
    events: &mut BoundedSink<'_>,
) -> Result<(AudioSampleResult, Vec<i8>), Diagnostic> {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;

    let bytes = source.bytes();
    let Some(region) = bytes.get(request.offset..) else {
        return Err(Diagnostic::error(
            DiagnosticCode::SourceRangeOutsideSource,
            format!(
                "the sample starts at {} in a {}-byte source",
                request.offset,
                bytes.len()
            ),
        )
        .at("$.request.arguments.offset"));
    };

    let sample = amiga_iff::parse_8svx(region).map_err(|error| {
        Diagnostic::error(DiagnosticCode::AudioSampleUnreadable, error.to_string())
    })?;
    let pcm = sample.pcm().to_vec();
    events.emit(OperationEvent::Progress {
        phase: "parse_sample",
        completed: pcm.len() as u64,
        total: Some(pcm.len() as u64),
    });

    // The rate is whatever the VHDR declared; `parse_8svx` already refuses the
    // zero that a malformed header produces, so nothing here has to guess one.
    let sample_rate = sample.sample_rate().get();

    let envelope = envelope(&pcm, request.maximum_buckets);
    let result = AudioSampleResult {
        source: SourcePin::of(&source),
        name: sample.name().to_owned(),
        sample_rate: u32::from(sample_rate),
        frames: pcm.len() as u64,
        one_shot_frames: u64::from(sample.one_shot().get()),
        loop_frames: u64::from(sample.loop_length().get()),
        volume: sample.volume().get(),
        bucket_frames: bucket_frames(&pcm, &envelope),
        envelope,
        form_bytes: sample.form_bytes() as u64,
    };
    Ok((result, pcm))
}

/// Reduce `pcm` to at most `buckets` min/max pairs.
///
/// Min *and* max, not an average: averaging a waveform toward zero is how a
/// loud sample ends up looking like silence, and the whole point of the
/// envelope is recognizing the shape. Shared with `audio.pcm.decode`, so the
/// same data is drawn the same way however it arrived.
pub(crate) fn envelope(pcm: &[i8], buckets: usize) -> Vec<WaveformBucket> {
    if pcm.is_empty() || buckets == 0 {
        return Vec::new();
    }
    let per_bucket = pcm.len().div_ceil(buckets.min(pcm.len()));
    pcm.chunks(per_bucket)
        .map(|chunk| WaveformBucket {
            minimum: chunk.iter().copied().min().unwrap_or(0),
            maximum: chunk.iter().copied().max().unwrap_or(0),
        })
        .collect()
}

/// How many frames each bucket of `envelope` covers; zero when it has none.
pub(crate) fn bucket_frames(pcm: &[i8], envelope: &[WaveformBucket]) -> u64 {
    if envelope.is_empty() {
        0
    } else {
        pcm.len().div_ceil(envelope.len()) as u64
    }
}

pub(crate) fn export(
    request: &NormalizedAudioSampleExport,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let destination = context.destinations().resolve(&request.destination)?;

    let (summary, pcm) = decode(&request.decode, context, events)?;

    // A WAV header states a rate, and the only rate available is the one the
    // sample declared: inventing one would put a number in the file that the
    // source never gave. The parse already refused zero, so this only guards
    // the width.
    let Ok(sample_rate) = u16::try_from(summary.sample_rate) else {
        return Err(Diagnostic::error(
            DiagnosticCode::AudioEncodeFailed,
            format!(
                "a rate of {} does not fit a WAV header",
                summary.sample_rate
            ),
        ));
    };
    let wav = amiga_iff::encode_pcm(&pcm, sample_rate)
        .map_err(|error| Diagnostic::error(DiagnosticCode::AudioEncodeFailed, error.to_string()))?;

    let Reviewed {
        status,
        plan,
        committed,
    } = ReviewedExport {
        mode,
        subject: "sample",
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
            "operation": OperationName::AudioSampleExport.as_str(),
            "source": {
                "name": request.decode.source.display_name(),
                "size": summary.source.size,
                "sha256": summary.source.sha256,
            },
            "offset": request.decode.offset,
            "sample": {
                "name": summary.name,
                "sample_rate": summary.sample_rate,
                "frames": summary.frames,
                "loop_frames": summary.loop_frames,
            },
            "files": file_digests(plan),
        })
    })?;
    Ok((
        status,
        Some(OperationResult::AudioSampleExport(
            AudioSampleExportResult {
                sample: summary,
                plan,
                committed,
            },
        )),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_envelope_keeps_both_extremes_of_every_bucket() {
        // Averaging would turn this into silence, which is exactly the failure
        // the min/max pair exists to prevent.
        let pcm: Vec<i8> = (0..100)
            .map(|index| if index % 2 == 0 { 100 } else { -100 })
            .collect();
        let buckets = envelope(&pcm, 10);
        assert_eq!(buckets.len(), 10);
        assert!(buckets.iter().all(|bucket| bucket.minimum == -100));
        assert!(buckets.iter().all(|bucket| bucket.maximum == 100));
    }

    #[test]
    fn an_envelope_never_invents_buckets_for_a_short_sample() {
        let buckets = envelope(&[1, 2, 3], 64);
        assert_eq!(buckets.len(), 3);
        assert_eq!(buckets[0].minimum, 1);
        assert!(envelope(&[], 64).is_empty());
    }
}
