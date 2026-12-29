//! `project.edit` — reviewed changes to a project's annotations.
//!
//! The project format already refused to overwrite a document that changed
//! since it was read. That was the right rule reached by a second mechanism;
//! it is the operation API's `prepare` / `commit_reviewed` now, so an edit is
//! authorized exactly the way every other write in this toolkit is.
//!
//! Two checks, not one, and they answer different questions. The plan digest
//! asks "is this the plan you reviewed?"; the per-document digests ask "are the
//! documents still what the plan was built from?". An edit made while a review
//! was open fails the second even when the first passes, which is the case the
//! whole mechanism exists for.
//!
//! A rebase names only the annotation. *Which* object it rebases onto, and at
//! what digest, is a fact about the project and is derived here — letting a
//! caller supply it would let two callers rebase one annotation onto two
//! different digests and both be accepted.
//!
//! The same holds for a target a new annotation names. A request says "object
//! X, offset, length"; the digest that target is established against is looked
//! up here, so a caller cannot pin an annotation to bytes this project does not
//! describe.

use super::Answer;
use super::export::withheld_edit;
use super::project::open_project;
use crate::context::ExecutionContext;
use crate::diagnostics::{Diagnostic, DiagnosticCode};
use crate::events::{BoundedSink, EventSink, OperationEvent};
use crate::normalize::{NormalizedMode, NormalizedProjectEdit};
use crate::output::{DestinationKind, PlannedOutput, WritePlan};
use crate::protocol::Status;
use crate::request::{ProjectEdit, ProjectEditTarget};
use crate::response::{
    EditedDocument, FormattedDocument, ImportAmbiguity, OperationResult, ProjectEditResult,
    ProjectFormatResult, ProjectMigrateResult, ResolvedRebase, SourcePin,
};

pub(crate) fn run(
    request: &NormalizedProjectEdit,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let (root, loaded) = open_project(context, &request.project)?;
    events.emit(OperationEvent::Progress {
        phase: "load_project",
        completed: 1,
        total: Some(1),
    });

    let mut rebases = Vec::new();
    let edits = request
        .edits
        .iter()
        .map(|edit| resolve_edit(edit, &root, &loaded, &mut rebases))
        .collect::<Result<Vec<_>, _>>()?;

    let documents = loaded.project.root.documents.clone();
    let plan = amiga_project::EditPlan::prepare(&root, &documents, edits).map_err(|error| {
        Diagnostic::error(DiagnosticCode::ProjectContradicted, error.to_string())
            .at("$.request.arguments.edits")
    })?;
    let preview = plan.preview().map_err(|error| {
        Diagnostic::error(DiagnosticCode::ProjectContradicted, error.to_string())
    })?;

    let mut described: Vec<EditedDocument> = preview
        .iter()
        .map(|(path, text)| {
            let current = std::fs::read_to_string(root.join(path)).unwrap_or_default();
            EditedDocument {
                path: path.clone(),
                expected_sha256: plan.expects().get(path).cloned().unwrap_or_default(),
                size: text.len() as u64,
                // A plan may touch a document without changing it — a rename to
                // the name it already has. Reported as unchanged rather than
                // counted as a change.
                changed: *text != current,
            }
        })
        .collect();
    described.sort_by(|left, right| left.path.cmp(&right.path));

    // The digest covers what the caller reviewed: the edits, what a rebase
    // resolved to, the documents, and the digests those documents are expected
    // to be at.
    let canonical = serde_json::json!({
        "edits": request.edits,
        "rebases": rebases
            .iter()
            .map(|rebase| serde_json::json!({
                "id": rebase.id,
                "object_id": rebase.object_id,
                "object_sha256": rebase.object_sha256,
            }))
            .collect::<Vec<_>>(),
        "documents": described
            .iter()
            .map(|document| serde_json::json!({
                "path": document.path,
                "expected_sha256": document.expected_sha256,
                "size": document.size,
                "changed": document.changed,
            }))
            .collect::<Vec<_>>(),
    });
    let plan_sha256 = amiga_core::sha256(canonical.to_string().as_bytes());

    let result = |committed, written| {
        Some(OperationResult::ProjectEdit(ProjectEditResult {
            rebases,
            documents: described,
            plan_sha256: plan_sha256.clone(),
            committed,
            written,
        }))
    };
    if let Some(status) = withheld_edit(&plan_sha256, mode, diagnostics)? {
        return Ok((status, result(false, Vec::new())));
    }

    match plan.apply() {
        Ok(changed) => Ok((Status::Success, result(true, changed))),
        // The documents moved on between the review and the write, which is the
        // same finding as a changed plan and reports the same way.
        Err(error @ amiga_project::EditError::Conflict { .. }) => {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::OutputPlanChanged,
                error.to_string(),
            ));
            Ok((Status::Conflict, None))
        }
        Err(error) => Err(Diagnostic::error(
            DiagnosticCode::OutputDestinationRefused,
            error.to_string(),
        )),
    }
}

/// One requested edit as the project crate applies it, with everything the
/// caller left to be looked up — an object's digest, a rebase's target — read
/// from the loaded project.
///
/// A rebase also lands in `rebases`, because what it resolved to is part of
/// what the caller reviews.
fn resolve_edit(
    edit: &ProjectEdit,
    root: &std::path::Path,
    loaded: &amiga_project::Loaded,
    rebases: &mut Vec<ResolvedRebase>,
) -> Result<amiga_project::Edit, Diagnostic> {
    use amiga_project::Edit;

    let refused = |code: DiagnosticCode, reason: String| {
        Diagnostic::error(code, reason).at("$.request.arguments.edits")
    };
    let malformed = |reason| refused(DiagnosticCode::RequestMalformed, reason);
    let contradicted = |reason| refused(DiagnosticCode::ProjectContradicted, reason);

    Ok(match edit {
        ProjectEdit::Rename { id, name } => Edit::Rename {
            id: id.clone(),
            name: name.clone(),
        },
        ProjectEdit::Annotate {
            id,
            kind,
            target,
            name,
            classification,
        } => {
            // An annotation *about an annotation* is a comment, and the
            // format has a variant for it. Refused here rather than written
            // as a `region` with no bytes behind it.
            if let ProjectEditTarget::Entity { entity_id } = target {
                return Err(malformed(format!(
                    "an annotation is about bytes, not about {entity_id}; comment on it instead"
                )));
            }
            Edit::Annotate {
                id: id.clone(),
                kind: kind.clone(),
                target: resolve_target(loaded, target).map_err(contradicted)?,
                name: name.clone(),
                classification: classification.clone(),
            }
        }
        ProjectEdit::Comment {
            id,
            target,
            placement,
            text,
        } => {
            let on = match target {
                ProjectEditTarget::Entity { entity_id } => {
                    amiga_project::edit::CommentSubject::Entity {
                        entity_id: entity_id.clone(),
                    }
                }
                bytes => amiga_project::edit::CommentSubject::Bytes(Box::new(
                    resolve_target(loaded, bytes).map_err(contradicted)?,
                )),
            };
            Edit::Comment {
                id: id.clone(),
                on,
                placement: placement.clone(),
                text: text.clone(),
            }
        }
        ProjectEdit::Remove { id } => Edit::Remove { id: id.clone() },
        ProjectEdit::DefineResource {
            id,
            kind,
            name,
            target,
            parameters,
            export_media_type,
            notes,
        }
        | ProjectEdit::UpdateResource {
            id,
            kind,
            name,
            target,
            parameters,
            export_media_type,
            notes,
        } => {
            let target = resolve_target(loaded, target).map_err(contradicted)?;
            let resource = build_resource(
                id,
                kind,
                name,
                &target,
                parameters,
                export_media_type.as_deref(),
                notes.as_deref(),
            )
            .map_err(malformed)?;
            if matches!(edit, ProjectEdit::DefineResource { .. }) {
                Edit::DefineResource { resource }
            } else {
                Edit::UpdateResource { resource }
            }
        }
        ProjectEdit::RemoveResource { id } => Edit::RemoveResource { id: id.clone() },
        ProjectEdit::DefineType { definition } | ProjectEdit::UpdateType { definition } => {
            let definition = serde_json::from_value(serde_json::Value::Object(definition.clone()))
                .map(Box::new)
                .map_err(|error| {
                    malformed(format!(
                        "a type definition this format does not define: {error}"
                    ))
                })?;
            if matches!(edit, ProjectEdit::DefineType { .. }) {
                Edit::DefineType { definition }
            } else {
                Edit::UpdateType { definition }
            }
        }
        ProjectEdit::RemoveType { id } => Edit::RemoveType { id: id.clone() },
        ProjectEdit::RemoveArtifact { id } => Edit::RemoveArtifact { id: id.clone() },
        ProjectEdit::RegisterCapture {
            id,
            name,
            size,
            sha256,
            notes,
            path,
        } => Edit::RegisterSource {
            source: Box::new(
                capture_source(root, id, name, *size, sha256, notes, path.as_deref())
                    .map_err(contradicted)?,
            ),
        },
        ProjectEdit::Rebase { id } => {
            let (object_id, object_sha256) = rebase_target(loaded, id).map_err(contradicted)?;
            rebases.push(ResolvedRebase {
                id: id.clone(),
                object_id,
                object_sha256: object_sha256.clone(),
            });
            Edit::Rebase {
                id: id.clone(),
                object_sha256,
            }
        }
    })
}

/// The source a `register_capture` records, with the bytes checked against the
/// pin before anything is written.
///
/// **The check is here rather than left to `project.verify`.** Registering a
/// capture whose file is absent, the wrong length, or a different digest would
/// write a document that contradicts itself the moment it is read, and the
/// recover-then-modify rule this toolkit follows everywhere else says to find
/// that out first. A registration with no path claims nothing about a file and
/// so has nothing to check.
fn capture_source(
    root: &std::path::Path,
    id: &str,
    name: &str,
    size: u64,
    sha256: &str,
    notes: &str,
    path: Option<&str>,
) -> Result<amiga_project::document::Source, String> {
    let mut locations = Vec::new();
    if let Some(path) = path {
        // The same rule the format applies to a location it reads: a project
        // path is relative, has ordinary components, and never escapes the root.
        if !amiga_project::validate::is_safe_relative(path) {
            return Err(format!(
                "{path} is not a project-relative path with ordinary components"
            ));
        }
        let full = root.join(path);
        amiga_core::safepath::reject_symlink(&full).map_err(|error| error.to_string())?;
        let bytes = std::fs::read(&full)
            .map_err(|error| format!("the capture at {path} could not be read: {error}"))?;
        if bytes.len() as u64 != size {
            return Err(format!(
                "the capture at {path} is {} bytes where the registration says {size}",
                bytes.len()
            ));
        }
        let actual = amiga_core::sha256(&bytes);
        if actual != sha256 {
            return Err(format!(
                "the capture at {path} hashes to {actual}, not the registered {sha256}"
            ));
        }
        locations.push(amiga_project::document::Location::ProjectRelative {
            path: path.to_owned(),
        });
    }
    Ok(amiga_project::document::Source {
        id: id.to_owned(),
        kind: amiga_project::document::SourceKind::File,
        media_type: None,
        display_name: name.to_owned(),
        size: Some(size),
        sha256: Some(sha256.to_owned()),
        inventory: None,
        tree_sha256: None,
        locations,
        // Not the caller's to choose: these bytes are on no disk, and the whole
        // point of the variant is that they are recorded as what they are.
        provenance: amiga_project::document::Provenance::Captured,
        notes: Some(notes.to_owned()),
    })
}

/// The object a rebase pins to, and its digest: the object behind the image the
/// annotation targets.
fn rebase_target(loaded: &amiga_project::Loaded, id: &str) -> Result<(String, String), String> {
    let mut image_id = None;
    for document in &loaded.project.annotations {
        for annotation in &document.annotations {
            if annotation.id() != id {
                continue;
            }
            if let Some(target) = annotation.target()
                && let Some(image) = target.image_id()
            {
                image_id = Some(image.clone());
            }
        }
    }
    let image_id =
        image_id.ok_or_else(|| format!("{id} does not target an image this project describes"))?;
    let object_id = image_object(loaded, &image_id)?;
    let sha256 = object_digest(loaded, &object_id)?;
    Ok((object_id, sha256))
}

/// Fill in the digest a request left out, so the annotation it creates is
/// established against bytes this project actually describes.
fn resolve_target(
    loaded: &amiga_project::Loaded,
    target: &ProjectEditTarget,
) -> Result<amiga_project::document::Target, String> {
    use amiga_project::document::Target;
    Ok(match target {
        ProjectEditTarget::Object {
            object_id,
            offset,
            length,
        } => Target::Object {
            object_sha256: object_digest(loaded, object_id)?,
            object_id: object_id.clone(),
            offset: *offset,
            length: *length,
        },
        ProjectEditTarget::Hunk {
            image_id,
            hunk,
            offset,
            length,
        } => Target::Hunk {
            object_sha256: object_digest(loaded, &image_object(loaded, image_id)?)?,
            image_id: image_id.clone(),
            hunk: *hunk,
            offset: *offset,
            length: *length,
        },
        ProjectEditTarget::Runtime {
            image_id,
            load_map_id,
            address,
            length,
        } => Target::Runtime {
            object_sha256: object_digest(loaded, &image_object(loaded, image_id)?)?,
            image_id: image_id.clone(),
            load_map_id: load_map_id.clone(),
            address: address.clone(),
            length: *length,
        },
        ProjectEditTarget::BaseRegister {
            image_id,
            base_register,
            displacement,
            width,
        } => Target::BaseRegister {
            object_sha256: object_digest(loaded, &image_object(loaded, image_id)?)?,
            image_id: image_id.clone(),
            base_register: base_register.clone(),
            displacement: *displacement,
            width: *width,
        },
        // Handled by every caller before it gets here: an entity target has no
        // object, so there is no digest to derive.
        ProjectEditTarget::Entity { entity_id } => {
            return Err(format!("{entity_id} names an annotation, not bytes"));
        }
    })
}

/// Assemble one typed resource from the request's kind, target and parameters.
///
/// The parameters are handed to the same deserializer that reads a resources
/// document, so a missing `width` or an unknown field is refused here rather
/// than written into a document nothing can load. That is also why the request
/// does not restate the nine resource shapes: the schema is the definition, and
/// a second copy would be a second thing to keep in step.
fn build_resource(
    id: &str,
    kind: &str,
    name: &str,
    target: &amiga_project::document::Target,
    parameters: &serde_json::Map<String, serde_json::Value>,
    export_media_type: Option<&str>,
    notes: Option<&str>,
) -> Result<amiga_project::document::Resource, String> {
    let mut value = serde_json::Map::new();
    for (key, parameter) in parameters {
        // The fields this operation decides are not the caller's to smuggle in
        // through the parameter bag.
        if matches!(
            key.as_str(),
            "id" | "kind" | "name" | "target" | "export" | "notes"
        ) {
            return Err(format!(
                "{key} is named by the edit itself, not by its parameters"
            ));
        }
        value.insert(key.clone(), parameter.clone());
    }
    value.insert("id".to_owned(), serde_json::Value::String(id.to_owned()));
    value.insert(
        "kind".to_owned(),
        serde_json::Value::String(kind.to_owned()),
    );
    value.insert(
        "name".to_owned(),
        serde_json::Value::String(name.to_owned()),
    );
    value.insert(
        "target".to_owned(),
        serde_json::to_value(target).map_err(|error| error.to_string())?,
    );
    if let Some(media_type) = export_media_type {
        value.insert(
            "export".to_owned(),
            serde_json::json!({ "media_type": media_type }),
        );
    }
    if let Some(notes) = notes {
        value.insert(
            "notes".to_owned(),
            serde_json::Value::String(notes.to_owned()),
        );
    }
    serde_json::from_value(serde_json::Value::Object(value))
        .map_err(|error| format!("this is not a usable {kind} resource: {error}"))
}

/// The object whose bytes an image is.
fn image_object(loaded: &amiga_project::Loaded, image_id: &str) -> Result<String, String> {
    loaded
        .project
        .programs
        .iter()
        .flat_map(|program| &program.images)
        .find(|candidate| candidate.id == image_id)
        .map(|candidate| candidate.object_id.clone())
        .ok_or_else(|| format!("no image {image_id} in this project"))
}

/// What an object's bytes are pinned at.
fn object_digest(loaded: &amiga_project::Loaded, object_id: &str) -> Result<String, String> {
    loaded
        .project
        .sources
        .objects
        .iter()
        .find(|object| object.id == object_id)
        .map(|object| object.sha256.clone())
        .ok_or_else(|| format!("no object {object_id} in this project"))
}

/// `project.format` — canonical form for every document a project names.
///
/// A write like any other: `prepare` reports which documents differ from
/// canonical form and writes nothing, `commit_reviewed` re-derives the same
/// plan and rewrites only what the plan named. `project format --check` is
/// simply the prepared half, which is what makes "check" and "fix" provably the
/// same computation rather than two that agree by habit.
///
/// Every document reports the digest of its canonical bytes, formatted or not.
/// That is what says two runs of the formatter produced the same answer — the
/// property a canonicalizer exists to have.
pub(crate) fn format(
    request: &crate::normalize::NormalizedProject,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let (root, loaded) = open_project(context, request)?;
    events.emit(OperationEvent::Progress {
        phase: "load_project",
        completed: 1,
        total: Some(1),
    });

    let index = &loaded.project.root.documents;
    let mut paths = vec![index.sources.clone()];
    for list in [
        &index.programs,
        &index.annotations,
        &index.resources,
        &index.types,
    ] {
        paths.extend(list.iter().cloned());
    }

    let mut documents = Vec::with_capacity(paths.len());
    let mut canonical_text = Vec::with_capacity(paths.len());
    for relative in paths {
        let path = root.join(&relative);
        let text = std::fs::read_to_string(&path).map_err(|error| {
            Diagnostic::error(
                DiagnosticCode::ProjectUnreadable,
                format!("failed to read {relative}: {error}"),
            )
        })?;
        let value: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
            Diagnostic::error(
                DiagnosticCode::ProjectUnreadable,
                format!("{relative} is not valid JSON: {error}"),
            )
        })?;
        let formatted = amiga_project::format_document(&value);
        documents.push(FormattedDocument {
            path: relative.clone(),
            size: formatted.len() as u64,
            sha256: amiga_core::sha256(formatted.as_bytes()),
            canonical: formatted == text,
        });
        canonical_text.push((relative, formatted));
    }

    let unformatted = documents.iter().filter(|entry| !entry.canonical).count() as u64;
    let canonical = serde_json::json!({
        "documents": documents
            .iter()
            .map(|entry| serde_json::json!({
                "path": entry.path,
                "sha256": entry.sha256,
                "canonical": entry.canonical,
            }))
            .collect::<Vec<_>>(),
    });
    let plan_sha256 = amiga_core::sha256(canonical.to_string().as_bytes());

    let result = |committed, documents, written| {
        Some(OperationResult::ProjectFormat(ProjectFormatResult {
            documents,
            unformatted,
            plan_sha256: plan_sha256.clone(),
            committed,
            written,
        }))
    };
    if let Some(status) = withheld_edit(&plan_sha256, mode, diagnostics)? {
        return Ok((status, result(false, documents, Vec::new())));
    }

    let mut written = Vec::new();
    for ((relative, formatted), entry) in canonical_text.iter().zip(&documents) {
        if entry.canonical {
            continue;
        }
        std::fs::write(root.join(relative), formatted.as_bytes()).map_err(|error| {
            Diagnostic::error(
                DiagnosticCode::OutputDestinationRefused,
                format!("failed to write {relative}: {error}"),
            )
        })?;
        written.push(relative.clone());
    }
    Ok((Status::Success, result(true, documents, written)))
}

/// `project.migrate` — a legacy `amiga-re.toml` converted into project
/// documents.
///
/// The config is named as a **source**, never read from a host path. It is a
/// legacy document being converted — bytes with a digest — which is what
/// separates this from `config show`, whose subject is the same file *as this
/// frontend's settings*. One is a question about bytes; the other is not.
///
/// Two destination shapes, because an import lands in two different kinds of
/// place. A fresh project is a directory this toolkit owns, and the ordinary
/// whole-tree plan applies. An import beside the config it came from lands in a
/// repository — where staging a replacement of the whole directory would ask a
/// user to authorize replacing all their work — so it writes the named files
/// and touches nothing else.
///
/// The ambiguities are first-class in the result, not diagnostics only. A
/// legacy config says things the project format has no single place for, and a
/// caller deciding whether to commit an import is deciding about exactly those.
pub(crate) fn migrate(
    request: &crate::normalize::NormalizedProjectMigrate,
    mode: &NormalizedMode,
    context: &ExecutionContext<'_>,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut BoundedSink<'_>,
) -> Answer {
    let source = context.resolve_source(&request.config, request.maximum_input_bytes)?;
    let text = std::str::from_utf8(source.bytes()).map_err(|error| {
        Diagnostic::error(
            DiagnosticCode::SourceUnreadable,
            format!("the config is not UTF-8: {error}"),
        )
    })?;
    let config = amiga_core::Config::from_toml(text)
        .map_err(|error| Diagnostic::error(DiagnosticCode::SourceUnreadable, error.to_string()))?;
    let destination = context.destinations().resolve(&request.destination)?;

    let image = request
        .image
        .as_ref()
        .map(|(id, media)| amiga_project::migrate::ImportedImage {
            id: id.as_str(),
            media: media.as_str(),
        });
    // The importer resolves config-relative paths against the config's own
    // directory, which is where it sits — not where the import will land.
    let config_directory = destination.clone();
    let imported = amiga_project::migrate::import(&config, &request.name, image, &config_directory);
    events.emit(OperationEvent::Progress {
        phase: "import_config",
        completed: imported.documents.len() as u64,
        total: Some(imported.documents.len() as u64),
    });

    let ambiguities: Vec<ImportAmbiguity> = imported
        .ambiguities
        .iter()
        .map(|ambiguity| ImportAmbiguity {
            field: ambiguity.field.to_string(),
            message: ambiguity.message.to_string(),
        })
        .collect();
    for ambiguity in &ambiguities {
        diagnostics.push(Diagnostic::warning(
            DiagnosticCode::ProjectHasProblems,
            format!("ambiguous: {}: {}", ambiguity.field, ambiguity.message),
        ));
    }

    // Canonical form from the start, so the first commit is already the form
    // every later edit produces.
    let files: Vec<amiga_core::PlannedFile> = imported
        .documents
        .iter()
        .map(|(path, document)| amiga_core::PlannedFile {
            path: std::path::PathBuf::from(path),
            bytes: amiga_project::format_document(document).into_bytes(),
        })
        .collect();
    // Built either way: it is what validates every relative path, rejects a
    // duplicate, and refuses a file that is also a directory.
    let staged = amiga_core::ExtractionPlan::new(files, Vec::new()).map_err(|error| {
        Diagnostic::error(DiagnosticCode::OutputDestinationUnusable, error.to_string())
    })?;

    let kind = if request.in_place {
        DestinationKind::DirectoryContents
    } else {
        DestinationKind::Directory
    };
    let plan = WritePlan::new(
        &request.destination,
        kind,
        request.policy,
        staged
            .files()
            .iter()
            .map(|file| {
                PlannedOutput::new(file.path.to_string_lossy().replace('\\', "/"), &file.bytes)
            })
            .collect(),
        Vec::new(),
    );

    let manifest = import_manifest(&request.config, &ambiguities, &plan);
    let result = |committed| {
        Some(OperationResult::ProjectMigrate(ProjectMigrateResult {
            source: SourcePin::of(&source),
            ambiguities,
            plan: plan.clone(),
            committed,
        }))
    };
    if let Some(status) = withheld_edit(&plan.plan_sha256, mode, diagnostics)? {
        return Ok((status, result(false)));
    }

    let replace = request.policy.permits_replacement();
    let written = if request.in_place {
        staged.commit_into(&destination, replace, IMPORT_MANIFEST_NAME, &manifest)
    } else {
        staged.commit(&destination, replace, IMPORT_MANIFEST_NAME, &manifest)
    };
    written.map_err(|error| {
        Diagnostic::error(DiagnosticCode::OutputDestinationRefused, error.to_string())
    })?;
    Ok((Status::Success, result(true)))
}

/// The provenance document an owned-directory import writes beside its files.
const IMPORT_MANIFEST_NAME: &str = "import-manifest.json";

fn import_manifest(
    config: &crate::normalize::NormalizedSource,
    ambiguities: &[ImportAmbiguity],
    plan: &WritePlan,
) -> Vec<u8> {
    // Serialized once, so the bytes written are the bytes the plan describes.
    serde_json::to_vec_pretty(&serde_json::json!({
        "format_version": 1,
        "imported_from": config.display_name(),
        "ambiguities": ambiguities,
        "files": plan.files,
    }))
    .unwrap_or_default()
}
