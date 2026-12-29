//! `state snapshot` and `state compare` — a machine's state in the project's
//! own vocabulary.
//!
//! Both are adapters over `analysis.state.*`: what stays here is the spelling of
//! a memory range on a command line, and the rendering.

use super::*;

/// Decode a machine's memory into named, typed values.
///
/// The project is discovered from the working directory, and every memory file
/// has to live under the directory that serves it. That is not a limitation of
/// this command so much as of what a snapshot *is*: the operation names its
/// sources by identity against one root, and a snapshot half of whose bytes came
/// from somewhere the request could not name would describe a machine nobody can
/// reconstruct.
pub(crate) fn state_snapshot(
    memory: &[String],
    image: Option<&str>,
    registers: &[String],
    hunk_bases: &[String],
    maximum_fields: Option<usize>,
) -> Result<()> {
    let mut out = Document::new();
    let project = HostProject::locate(None)?;

    let mut regions = Vec::with_capacity(memory.len());
    for spec in memory {
        regions.push(parse_region(spec, &project.base)?);
    }
    let mut arguments = amiga_operations::StateSnapshotArguments::new(regions);
    arguments.image = image.map(ToOwned::to_owned);
    arguments.maximum_fields = maximum_fields;
    for spec in hunk_bases {
        let (hunk, address) = parse_hunk_base(spec)?;
        arguments
            .hunk_bases
            .push(amiga_operations::HunkBase { hunk, address });
    }
    // Always sent, and always complete. A register file with only the registers
    // a caller mentioned would make an unmentioned base register read as zero,
    // which is a plausible address and the wrong one.
    if !registers.is_empty() {
        let (data, address) = register_seeds(registers)?;
        arguments.registers = Some(amiga_operations::SandboxRegisters {
            d: data,
            a: address,
            usp: 0,
            ssp: 0,
            pc: 0,
            sr: 0x2700,
        });
    }

    let outcome = project
        .execute(
            amiga_operations::ExecutionMode::Read,
            amiga_operations::OperationRequestDocument::AnalysisStateSnapshot(arguments),
        )
        .with_context(|| format!("failed to snapshot the state of {}", project.root.display()))?;
    let snapshot = outcome
        .analysis_state_snapshot()
        .context("the snapshot operation returned no result")?;

    // JSON on stdout, because this document is an input: `state compare` reads
    // it, and so does whatever a clean-room port writes to be checked against.
    row!(out, "{}", serde_json::to_string_pretty(snapshot)?);
    out.print()?;
    print_warnings(&outcome);
    eprintln!(
        "{} field(s) from {} region(s) of {}",
        snapshot.fields_total,
        snapshot.regions.len(),
        snapshot.image_id,
    );
    Ok(())
}

/// Compare state snapshots field by field.
pub(crate) fn state_compare(
    snapshots: &[PathBuf],
    maximum_differences: Option<usize>,
    json: bool,
) -> Result<()> {
    let mut out = Document::new();
    let (base, names) = split_compared_sources(snapshots, "snapshot")?;

    let mut arguments = amiga_operations::StateCompareArguments::of(names);
    arguments.maximum_differences = maximum_differences;
    let sources = amiga_operations::FilesystemSourceResolver::new(base);
    let outcome = execute(
        amiga_operations::OperationRequestDocument::AnalysisStateCompare(arguments),
        &amiga_operations::ExecutionContext::new(&sources),
    )
    .context("failed to compare the snapshots")?;
    let result = outcome
        .analysis_state_compare()
        .context("the comparison returned no result")?;

    if json {
        row!(out, "{}", serde_json::to_string_pretty(result)?);
        out.print()?;
        print_warnings(&outcome);
        return Ok(());
    }

    for (index, snapshot) in result.snapshots.iter().enumerate() {
        row!(
            out,
            "[{index}] {} ({}) — {} field(s) of {}",
            snapshot.name,
            short_digest(&snapshot.sha256),
            snapshot.fields_total,
            snapshot.image_id,
        );
    }
    if result.identical {
        row!(
            out,
            "identical: {} field(s) agree in every snapshot",
            result.paths_total
        );
    } else {
        row!(
            out,
            "{} of {} field(s) differ",
            result.differences_total,
            result.paths_total
        );
        for difference in &result.differences {
            let rendered: Vec<String> = difference.values.iter().map(render).collect();
            row!(out, "  {}: {}", difference.path, rendered.join("  |  "));
        }
        if result.differences_truncated {
            row!(
                out,
                "  … {} of {} difference(s) shown",
                result.differences.len(),
                result.differences_total
            );
        }
    }
    out.print()?;
    print_warnings(&outcome);
    Ok(())
}

/// One value as a person reads it.
///
/// Absent renders as `—` rather than as a value, because a field the snapshot
/// does not have and a field holding zero are different findings.
fn render(value: &Option<amiga_operations::StateValue>) -> String {
    match value {
        None => "—".to_owned(),
        Some(amiga_operations::StateValue::Integer { value, .. }) => value.to_string(),
        Some(amiga_operations::StateValue::Pointer {
            address,
            address_space,
        }) => format!("{address:#010x} ({address_space})"),
        Some(amiga_operations::StateValue::Enum { value, member }) => match member {
            Some(member) => format!("{member} ({value})"),
            None => format!("{value} (unnamed)"),
        },
        Some(amiga_operations::StateValue::Bytes { hex }) => format!("0x{hex}"),
    }
}

/// Parse one `ADDR=FILE[@SHA256]` memory range.
fn parse_region(spec: &str, base: &Path) -> Result<amiga_operations::StateRegion> {
    let (address, rest) = spec
        .split_once('=')
        .with_context(|| format!("--memory expects ADDR=FILE[@SHA256], got {spec:?}"))?;
    let address = parse_number(address.trim(), "--memory address")?;
    let (path, sha256) = match rest.split_once('@') {
        Some((path, digest)) => (path, Some(digest.trim().to_ascii_lowercase())),
        None => (rest, None),
    };
    let resolved = resolve_media_path(Path::new(path.trim()))?;
    // Canonicalized before the roots are compared, or `../mem.bin` names the
    // directory `..` and is refused for sitting somewhere it is not. The
    // project root arrives canonical for the same reason.
    let resolved = resolved
        .canonicalize()
        .with_context(|| format!("{} does not name a readable file", resolved.display()))?;
    let (root, name) = split_source(&resolved)?;
    // Named against the root that serves the project, so one request can name
    // both. A file elsewhere is refused rather than resolved against a root it
    // is not under.
    if root != base {
        bail!(
            "{} is in {}, and this snapshot names its sources against {}; put the memory \
             beside the project",
            resolved.display(),
            root.display(),
            base.display()
        );
    }
    let mut region = amiga_operations::StateRegion::new(address, name.as_str());
    region.sha256 = sha256;
    Ok(region)
}
