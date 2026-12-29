//! `source.survey` — classify a source into ordered typed regions.

use super::Answer;
use crate::context::ExecutionContext;
use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::events::{BoundedSink, EventSink, OperationEvent};
use crate::normalize::NormalizedSourceSurvey;
use crate::protocol::Status;
use crate::response::{OperationResult, SourcePin, SourceSurveyResult};

pub(crate) fn run(
    request: &NormalizedSourceSurvey,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let source = context.resolve_source(&request.source, request.maximum_input_bytes)?;

    // Phase boundaries the operation itself controls, so the order is
    // deterministic without the locators having to report anything.
    events.emit(OperationEvent::Progress {
        phase: "resolve_source",
        completed: source.size(),
        total: Some(source.size()),
    });

    // The survey is the most expensive read-only operation in the toolkit, so
    // it is the one that must stop promptly. A cancelled survey reports no
    // result at all: a partial region map is indistinguishable from a complete
    // map of a featureless file.
    let survey = match amiga_analysis::survey_detailed_cancellable(
        source.bytes(),
        request.minimum_string_length,
        &context.cancel(),
    ) {
        Ok(survey) => survey,
        Err(amiga_core::Cancelled) => {
            return Ok((Status::Cancelled, None));
        }
    };
    events.emit(OperationEvent::Progress {
        phase: "locate_regions",
        completed: survey.regions.len() as u64,
        total: None,
    });
    let region_total = survey.regions.len();
    let regions_truncated = region_total > request.maximum_regions;
    let mut regions = survey.regions;
    if regions_truncated {
        regions.truncate(request.maximum_regions);
        let diagnostic = Diagnostic::warning(
            DiagnosticCode::ResultRegionsTruncated,
            format!(
                "reporting the first {} of {region_total} regions",
                request.maximum_regions
            ),
        );
        // Reported as an event as well as on the response: a caller watching a
        // long survey should learn its list was capped before it ends.
        events.emit(OperationEvent::Diagnostic {
            diagnostic: diagnostic.clone(),
        });
        diagnostics.push(diagnostic);
    }

    Ok((
        Status::Success,
        Some(OperationResult::SourceSurvey(SourceSurveyResult {
            source: SourcePin::of(&source),
            regions,
            region_total,
            regions_truncated,
            copper_lists: survey.copper_lists,
        })),
    ))
}
