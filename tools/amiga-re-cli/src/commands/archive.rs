use super::*;

// --- lha -------------------------------------------------------------------

/// List an archive's members, from `container.lha.list`.
///
/// The asymmetry this closes: `lha extract` has routed since the operation API
/// landed, so the archive one command could extract was one the other could
/// only describe outside the vocabulary.
pub(crate) fn lha_list(path: &Path) -> Result<()> {
    let mut out = Document::new();
    let source = HostSource::resolve(path)?;
    let outcome = execute(
        amiga_operations::OperationRequestDocument::ContainerLhaList(
            amiga_operations::LhaListArguments::new(source.name()),
        ),
        &source.context(),
    )
    .with_context(|| format!("failed to list {}", source.path.display()))?;
    let list = outcome
        .container_lha_list()
        .context("the archive listing returned no result")?;

    row!(out, "{} member(s) in {}", list.member_total, path.display());
    for member in &list.members {
        row!(
            out,
            "{}  {:>9} -> {:<9}  crc {:#06x}  {}",
            member.method,
            member.compressed_size,
            member.original_size,
            member.crc16,
            member.name
        );
    }
    if list.members_truncated {
        row!(
            out,
            "... {} of {} member(s) shown",
            list.members.len(),
            list.member_total
        );
    }
    out.print()?;
    print_warnings(&outcome);
    Ok(())
}

/// Run `container.lha.extract` through the shared router.
///
/// The operation owns extraction planning, provenance, and replacement checks; this
/// adapter renders the plan and submits the reviewed write.
///
/// The convenience wrapper reviews on the user's behalf, exactly as `adf
/// extract` does: it prepares, then commits the plan it just built. Automation
/// drives the same two halves separately with `operations run`.
pub(crate) fn lha_extract(source: &Path, output: &Path, force: bool) -> Result<()> {
    let mut out = Document::new();
    let source = HostSource::resolve(source)?;
    let (output_base, output_name) = split_output_path(output)?;

    let arguments =
        amiga_operations::ContainerExtractArguments::new(source.name(), output_name.as_str())
            .with_policy(output_policy(force));

    let destinations = amiga_operations::FilesystemDestinationResolver::new(output_base);
    let context = source.context().with_destinations(&destinations);

    let document = amiga_operations::OperationRequestDocument::ContainerLhaExtract(arguments);
    let prepared = execute_as(
        amiga_operations::ExecutionMode::Prepare,
        document.clone(),
        &context,
    )
    .with_context(|| format!("failed to extract {}", source.path.display()))?;
    let plan = prepared
        .container_extract()
        .context("the extraction operation produced no plan")?
        .plan
        .clone();

    execute_as(approve(&plan.plan_sha256), document, &context)
        .with_context(|| format!("failed to extract {}", source.path.display()))?;

    row!(
        out,
        "Extracted {} member(s) from {} to {}",
        plan.files.len(),
        source.path.display(),
        output.display(),
    );
    row!(out, "Plan SHA-256: {}", plan.plan_sha256);
    out.print()?;
    print_warnings(&prepared);
    Ok(())
}
