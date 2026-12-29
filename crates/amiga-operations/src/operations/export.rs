//! What every handler that ends in a reviewed write has in common.
//!
//! One implementation of prepare, compare and commit, because two copies of that
//! dance is how two operations end up disagreeing about when a plan is stale.
//! What differs between exports — which bytes, under which names, described by
//! which manifest — stays with the operation that knows it.

use std::path::{Path, PathBuf};

use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::normalize::NormalizedMode;
use crate::output::{DestinationKind, DestinationName, OutputPolicy, PlannedOutput, WritePlan};
use crate::protocol::Status;

/// Every planned file's path and digest, as a manifest lists them.
pub(crate) fn file_digests(plan: &WritePlan) -> Vec<serde_json::Value> {
    plan.files
        .iter()
        .map(|file| serde_json::json!({ "path": file.path, "sha256": file.sha256 }))
        .collect()
}

/// Serialize a document this toolkit is about to write.
pub(crate) fn encode_document(document: &impl serde::Serialize) -> Result<Vec<u8>, Diagnostic> {
    serde_json::to_vec_pretty(document).map_err(|error| {
        Diagnostic::error(DiagnosticCode::OutputDestinationUnusable, error.to_string())
    })
}

/// Decide whether `mode` authorizes writing `plan`.
///
/// `None` means it does. Otherwise the returned status is the whole answer and
/// nothing may be written: `prepare` stops here, and an approval of some other
/// plan is a conflict. `subject` names what the plan describes.
pub(crate) fn withheld(
    plan: &WritePlan,
    mode: &NormalizedMode,
    subject: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Option<Status>, Diagnostic> {
    review(&plan.plan_sha256, mode, diagnostics, |approved| {
        format!(
            "the approved plan {approved} no longer describes this {subject}, \
             which now has digest {}; review it again",
            plan.plan_sha256
        )
    })
}

/// [`withheld`] for the project writers, whose plan is derived from the request
/// and the project's documents rather than from decoded media.
pub(crate) fn withheld_edit(
    plan_sha256: &str,
    mode: &NormalizedMode,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Option<Status>, Diagnostic> {
    review(plan_sha256, mode, diagnostics, |approved| {
        format!(
            "the approved plan {approved} is not the plan this request produces ({plan_sha256})"
        )
    })
}

fn review(
    plan_sha256: &str,
    mode: &NormalizedMode,
    diagnostics: &mut Vec<Diagnostic>,
    stale: impl FnOnce(&str) -> String,
) -> Result<Option<Status>, Diagnostic> {
    match mode {
        NormalizedMode::Prepare => Ok(Some(Status::Prepared)),
        NormalizedMode::CommitReviewed {
            approved_plan_sha256,
        } if approved_plan_sha256 == plan_sha256 => Ok(None),
        // Not an error: the request was well-formed and the operation ran. What
        // it found is that the world no longer matches what the caller
        // approved, which is exactly what `conflict` means.
        NormalizedMode::CommitReviewed {
            approved_plan_sha256,
        } => {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::OutputPlanChanged,
                stale(approved_plan_sha256),
            ));
            Ok(Some(Status::Conflict))
        }
        // Refused in `normalize` against the access class, so this cannot
        // happen; failing loudly beats writing under an unexamined mode.
        NormalizedMode::Read => Err(Diagnostic::error(
            DiagnosticCode::RequestExecutionModeUnsupported,
            "a reviewed write reached the handler in `read` mode",
        )),
    }
}

/// Named files to write into a directory this toolkit does not own.
pub(crate) struct ReviewedExport<'a> {
    pub(crate) mode: &'a NormalizedMode,
    /// What the plan describes, for the caller whose approval went stale.
    pub(crate) subject: &'static str,
    pub(crate) destination: &'a DestinationName,
    /// Where `destination` resolved to.
    pub(crate) directory: &'a Path,
    /// The file the export is named after, and its manifest with it.
    pub(crate) file_name: &'a str,
    pub(crate) kind: DestinationKind,
    pub(crate) policy: OutputPolicy,
    /// Every file by its path under the directory. Serialized or encoded once:
    /// the plan's digests and the bytes written come from these values, so a
    /// reviewer cannot be shown one thing and given another.
    pub(crate) files: Vec<(String, Vec<u8>)>,
}

/// How a reviewed write ended, in the terms an export's result reports it.
pub(crate) struct Reviewed {
    pub(crate) status: Status,
    pub(crate) plan: WritePlan,
    pub(crate) committed: bool,
}

impl ReviewedExport<'_> {
    /// Plan the write, and carry it out if the caller approved that plan.
    ///
    /// The policy governs these files and their manifest, and nothing else in
    /// the directory is read, written, or removed. Owning the directory — which
    /// is what `ExtractionPlan::commit` does — would refuse an ordinary output
    /// path for existing, and make `create_only` mean "only into an empty
    /// folder".
    ///
    /// `manifest` describes the approved plan, and runs only once there is one.
    pub(crate) fn write(
        self,
        diagnostics: &mut Vec<Diagnostic>,
        manifest: impl FnOnce(&WritePlan) -> serde_json::Value,
    ) -> Result<Reviewed, Diagnostic> {
        let outputs = self
            .files
            .iter()
            .map(|(path, bytes)| PlannedOutput::new(path.clone(), bytes))
            .collect();
        let plan = WritePlan::new(
            self.destination,
            self.kind,
            self.policy,
            outputs,
            Vec::new(),
        );
        if let Some(status) = withheld(&plan, self.mode, self.subject, diagnostics)? {
            return Ok(Reviewed {
                status,
                plan,
                committed: false,
            });
        }

        let manifest = encode_document(&manifest(&plan))?;
        let staged = stage(self.files)?;
        let replace = self.policy.permits_replacement();
        let written = if self.kind == DestinationKind::File {
            staged.commit_file(&self.directory.join(self.file_name), replace, &manifest)
        } else {
            // The manifest is named after the export here as it is beside a
            // single file: a bare `manifest.json` would be this toolkit claiming
            // a directory it was only asked to write files into.
            staged.commit_into(
                self.directory,
                replace,
                &format!("{}.manifest.json", self.file_name),
                &manifest,
            )
        };
        let (status, committed) = match written {
            Ok(_) => (Status::Success, true),
            Err(error) => {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::OutputDestinationRefused,
                    error.to_string(),
                ));
                (Status::Error, false)
            }
        };
        Ok(Reviewed {
            status,
            plan,
            committed,
        })
    }
}

/// Validate every path and hold the bytes ready to install.
pub(crate) fn stage(
    files: Vec<(String, Vec<u8>)>,
) -> Result<amiga_core::ExtractionPlan, Diagnostic> {
    let files = files
        .into_iter()
        .map(|(name, bytes)| amiga_core::PlannedFile {
            path: PathBuf::from(name),
            bytes,
        })
        .collect();
    amiga_core::ExtractionPlan::new(files, Vec::new()).map_err(|error| {
        Diagnostic::error(DiagnosticCode::OutputDestinationUnusable, error.to_string())
    })
}
