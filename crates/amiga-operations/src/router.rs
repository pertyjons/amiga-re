//! Exhaustive dispatch from a request to the handler that serves it.

use crate::context::ExecutionContext;
use crate::diagnostics::Diagnostic;
use crate::events::{BoundedSink, EventSink, NoEvents, OperationEvent};
use crate::normalize::{NormalizedOperation, NormalizedRequest, normalize};
use crate::operations::{
    Answer, address_references, address_resolve, adf_list, audio_raw, audio_sample, audio_scan,
    bitmap_compare, bitmap_decode, bitmap_export, carve, code_callgraph, code_disassemble,
    code_facts, code_fixed_point, code_globals, compress, container_extract, copper_references,
    frame, graphics_detect, graphics_scan, hardware_registers, hunk_diff, hunk_list, lha_list,
    palette, pointers_scan, project, project_edit, project_extract, project_init,
    project_resource_export, provenance, register_references, sandbox, sandbox_compare, slice,
    source_read, source_survey, state, strings_scan, table_decode, table_summarize,
};
use crate::protocol::{RequestEnvelope, Status};
use crate::response::OperationOutcome;

/// Executes requests. Stateless: everything an operation needs arrives through
/// its request and its [`ExecutionContext`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Router;

impl Router {
    /// Validate, normalize, and execute `envelope`.
    ///
    /// A refused request never reaches a handler, so no source is opened and no
    /// work is scheduled for a request that cannot run.
    #[must_use]
    pub fn execute(envelope: &RequestEnvelope, context: &ExecutionContext<'_>) -> OperationOutcome {
        Self::execute_with_events(envelope, context, &mut NoEvents)
    }

    /// Validate, normalize, and execute `envelope`, reporting progress to
    /// `events` as the operation reaches its own phase boundaries.
    ///
    /// The sink is passed here rather than held on the context because a
    /// context is immutable for the duration of an execution and a sink is not.
    /// Every event is delivered before the returned outcome, so a consumer may
    /// treat the response as the end of the exchange.
    #[must_use]
    pub fn execute_with_events(
        envelope: &RequestEnvelope,
        context: &ExecutionContext<'_>,
        events: &mut dyn EventSink,
    ) -> OperationOutcome {
        // Bounded here, once, so no handler can forget the budget and the
        // truncation notice is emitted in exactly one place.
        let mut events = BoundedSink::new(events);
        match normalize(envelope, context.limits()) {
            Ok(normalized) => Self::execute_normalized_with(
                &normalized.request,
                context,
                normalized.diagnostics,
                &mut events,
            ),
            // A refused request never started, so it reports no events either:
            // the response's diagnostics are the whole story.
            Err(diagnostics) => {
                OperationOutcome::refused(envelope.request.operation_name(), diagnostics)
            }
        }
    }

    /// Execute an already-normalized request.
    ///
    /// The in-process entry point for callers that built a request in Rust and
    /// have nothing to validate.
    #[must_use]
    pub fn execute_normalized(
        request: &NormalizedRequest,
        context: &ExecutionContext<'_>,
    ) -> OperationOutcome {
        Self::execute_normalized_with(
            request,
            context,
            Vec::new(),
            &mut BoundedSink::new(&mut NoEvents),
        )
    }

    pub(crate) fn execute_normalized_with(
        request: &NormalizedRequest,
        context: &ExecutionContext<'_>,
        diagnostics: Vec<Diagnostic>,
        events: &mut BoundedSink<'_>,
    ) -> OperationOutcome {
        // Emitted here rather than at each entry point, so every path that
        // executes an operation announces it and the two framings cannot
        // disagree about where a run begins.
        events.emit(OperationEvent::Started {
            operation: request.operation().name(),
        });
        let digest = request.digest();
        let mut diagnostics = diagnostics;
        let (status, result) = if context.cancel().is_cancelled() {
            (Status::Cancelled, None)
        } else {
            Self::dispatch(request, context, &mut diagnostics, &digest, events).unwrap_or_else(
                |diagnostic| {
                    diagnostics.push(diagnostic);
                    (Status::Error, None)
                },
            )
        };
        OperationOutcome {
            operation: request.operation().name(),
            status,
            diagnostics,
            normalized_request_sha256: Some(digest),
            result,
        }
    }

    /// Hand the request to the one handler that answers it.
    fn dispatch(
        request: &NormalizedRequest,
        context: &ExecutionContext<'_>,
        diagnostics: &mut Vec<Diagnostic>,
        digest: &str,
        events: &mut BoundedSink<'_>,
    ) -> Answer {
        match request.operation() {
            NormalizedOperation::SourceSurvey(survey) => {
                source_survey::run(survey, context, diagnostics, events)
            }
            NormalizedOperation::ContainerAdfList(listing) => {
                adf_list::run(listing, context, diagnostics, events)
            }
            NormalizedOperation::GraphicsBitmapDecode(decode) => {
                bitmap_decode::run(decode, context, events)
            }
            NormalizedOperation::ProjectCheck(project_request) => {
                project::check(project_request, context, diagnostics, events)
            }
            NormalizedOperation::ProjectInit(init) => {
                project_init::run(init, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::ProjectExtract(extract) => {
                project_extract::run(extract, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::ProjectResourceExport(export) => {
                project_resource_export::run(export, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::ProjectVerify(project_request) => {
                project::verify(project_request, context, diagnostics, events)
            }
            NormalizedOperation::GraphicsBitmapExport(export) => {
                bitmap_export::run(export, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::GraphicsBitmapCompare(compare) => {
                bitmap_compare::run(compare, context, diagnostics, events)
            }
            NormalizedOperation::GraphicsBitmapCompareExport(export) => {
                bitmap_compare::export(export, request.mode(), context, diagnostics, digest, events)
            }
            NormalizedOperation::AnalysisHunkDiff(diff) => {
                hunk_diff::run(diff, context, diagnostics, events)
            }
            NormalizedOperation::AnalysisHunkDiffExport(export) => {
                hunk_diff::export(export, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::AudioSampleDecode(sample) => {
                audio_sample::run(sample, context, events)
            }
            NormalizedOperation::AudioSampleExport(export) => {
                audio_sample::export(export, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::AnalysisTableDecode(table) => {
                table_decode::run(table, context, diagnostics, events)
            }
            NormalizedOperation::AnalysisTableSummarize(table) => {
                table_summarize::run(table, context, diagnostics, events)
            }
            NormalizedOperation::SourceCarve(request_carve) => {
                carve::run(request_carve, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::ContainerExtract(extract) => {
                container_extract::run(extract, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::CompressPowerpackerDecode(decode) => {
                compress::powerpacker(decode, context, events)
            }
            NormalizedOperation::CompressPowerpackerExport(export) => {
                compress::powerpacker_export(export, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::CompressRleXorDecode(decode) => {
                compress::rle_xor(decode, context, diagnostics, events)
            }
            NormalizedOperation::CompressRleXorExport(export) => {
                compress::rle_xor_export(export, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::AudioPcmDecode(decode) => audio_raw::pcm(decode, context, events),
            NormalizedOperation::AudioPcmExport(export) => {
                audio_raw::pcm_export(export, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::AudioModuleDecode(decode) => {
                audio_raw::module(decode, context, events)
            }
            NormalizedOperation::AudioModuleExport(export) => {
                audio_raw::module_export(export, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::AnalysisHunkNormalize(normalize) => {
                provenance::hunk_normalize(normalize, context, events)
            }
            NormalizedOperation::AnalysisHunkNormalizeExport(export) => {
                provenance::hunk_normalize_export(
                    export,
                    request.mode(),
                    context,
                    diagnostics,
                    events,
                )
            }
            NormalizedOperation::ProvenanceManifest(manifest) => {
                provenance::manifest(manifest, context, events)
            }
            NormalizedOperation::ProvenanceManifestExport(export) => {
                provenance::manifest_export(export, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::GraphicsPaletteDecode(decode) => {
                palette::run(decode, context, diagnostics, events)
            }
            NormalizedOperation::GraphicsPaletteExport(export) => {
                palette::export(export, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::EnvSandboxRun(run) => {
                sandbox::run(run, context, diagnostics, events)
            }
            NormalizedOperation::EnvBootInfo(info) => {
                sandbox::boot_info(info, context, diagnostics, events)
            }
            NormalizedOperation::AnalysisStringsScan(scan) => {
                strings_scan::run(scan, context, diagnostics, events)
            }
            NormalizedOperation::AnalysisAddressResolve(resolve) => {
                address_resolve::run(resolve, context)
            }
            NormalizedOperation::AnalysisPointersScan(scan) => {
                pointers_scan::run(scan, context, diagnostics, events)
            }
            NormalizedOperation::AnalysisCodeDisassemble(disassemble) => {
                code_disassemble::run(disassemble, context, diagnostics, events)
            }
            NormalizedOperation::AnalysisAddressReferences(references) => {
                address_references::run(references, context, diagnostics, events)
            }
            NormalizedOperation::AnalysisCodeCallgraph(graph) => {
                code_callgraph::run(graph, context, diagnostics, events)
            }
            NormalizedOperation::SourceRead(read) => {
                source_read::run(read, context, diagnostics, events)
            }
            NormalizedOperation::AnalysisCodeFacts(facts) => {
                code_facts::run(facts, context, diagnostics, events)
            }
            NormalizedOperation::AnalysisCodeGlobals(globals) => {
                code_globals::run(globals, context, diagnostics, events)
            }
            NormalizedOperation::AnalysisStateSnapshot(snapshot) => {
                state::snapshot(snapshot, context, diagnostics, events)
            }
            NormalizedOperation::AnalysisStateCompare(compare) => {
                state::compare(compare, context, diagnostics, events)
            }
            NormalizedOperation::AnalysisCodeFixedPoint(fixed) => {
                code_fixed_point::run(fixed, context, diagnostics, events)
            }
            NormalizedOperation::ContainerLhaList(list) => {
                lha_list::run(list, context, diagnostics, events)
            }
            NormalizedOperation::HardwareRegisterList => hardware_registers::run(diagnostics),
            NormalizedOperation::AudioPcmScan(scan) => {
                audio_scan::pcm(scan, context, diagnostics, events)
            }
            NormalizedOperation::AudioModuleScan(scan) => {
                audio_scan::module(scan, context, diagnostics, events)
            }
            NormalizedOperation::GraphicsPaletteScan(scan) => {
                graphics_scan::palette(scan, context, diagnostics, events)
            }
            NormalizedOperation::HardwareCopperScan(scan) => {
                graphics_scan::copper_scan(scan, context, diagnostics, events)
            }
            NormalizedOperation::HardwareCopperDecode(decode) => {
                graphics_scan::copper_decode(decode, context, diagnostics, events)
            }
            NormalizedOperation::GraphicsIlbmDecode(decode) => {
                graphics_detect::ilbm(decode, context, diagnostics, events)
            }
            NormalizedOperation::GraphicsBitmapDetect(detect) => {
                graphics_detect::detect(detect, context, diagnostics, events)
            }
            NormalizedOperation::HardwareRegisterReferences(references) => {
                register_references::run(references, context, diagnostics, events)
            }
            NormalizedOperation::HardwareCopperReferences(references) => {
                copper_references::run(references, context, diagnostics, events)
            }
            NormalizedOperation::ProjectDescribe(project) => {
                project::describe(project, context, diagnostics, events)
            }
            NormalizedOperation::ProjectAnnotations(annotations) => {
                project::annotations(annotations, context, diagnostics, digest, events)
            }
            NormalizedOperation::ProjectInventory(inventory) => {
                project::inventory(inventory, context, diagnostics, events)
            }
            NormalizedOperation::ProjectEdit(edit) => {
                project_edit::run(edit, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::ProjectMigrate(migrate) => {
                project_edit::migrate(migrate, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::ProjectFormat(project_request) => project_edit::format(
                project_request,
                request.mode(),
                context,
                diagnostics,
                events,
            ),
            NormalizedOperation::AnalysisHunkList(list) => {
                hunk_list::run(list, context, diagnostics, events)
            }
            NormalizedOperation::EnvBootTrace(trace) => {
                sandbox::boot_trace(trace, context, diagnostics, events)
            }
            NormalizedOperation::EnvBootTraceExport(export) => {
                sandbox::boot_trace_export(export, request.mode(), context, diagnostics, events)
            }
            NormalizedOperation::EnvSandboxCall(call) => {
                sandbox::call_run(call, context, diagnostics, events)
            }
            NormalizedOperation::EnvSandboxCallExport(export) => {
                sandbox::call_export(export, request.mode(), context, diagnostics, digest, events)
            }
            NormalizedOperation::EnvSandboxMatrix(matrix) => {
                sandbox::matrix(matrix, context, diagnostics, events)
            }
            NormalizedOperation::EnvSandboxTimeline(timeline) => {
                sandbox::timeline(timeline, context, diagnostics, events)
            }
            NormalizedOperation::EnvSandboxTimelineExport(export) => sandbox::timeline_export(
                export,
                request.mode(),
                context,
                diagnostics,
                digest,
                events,
            ),
            NormalizedOperation::EnvSandboxSlice(slice) => {
                slice::run(slice, context, diagnostics, events)
            }
            NormalizedOperation::EnvFrameCapture(capture) => {
                frame::capture(capture, context, diagnostics, events)
            }
            NormalizedOperation::EnvFrameCaptureExport(export) => {
                frame::capture_export(export, request.mode(), context, diagnostics, digest, events)
            }
            NormalizedOperation::EnvSandboxCompare(compare) => {
                sandbox_compare::run(compare, context, diagnostics, events)
            }
            NormalizedOperation::EnvSandboxMatrixExport(export) => {
                sandbox::matrix_export(export, request.mode(), context, diagnostics, digest, events)
            }
        }
    }
}
