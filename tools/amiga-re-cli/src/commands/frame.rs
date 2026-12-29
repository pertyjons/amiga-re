//! `frame capture` — the picture the display would have shown, not a byte range.
//!
//! An adapter over `env.frame.capture` and its export: what stays here is the
//! spelling of a memory map on a command line, and the rendering of the bands
//! the reconstruction found.

use super::*;

/// Run a custom-chip sandbox and reconstruct the frame it left.
pub(crate) fn frame_capture(
    config_override: Option<&Path>,
    target: &ExecArgs,
    watch: &WatchArgs,
    options: &FrameArgs,
) -> Result<()> {
    let mut out = Document::new();
    let source = HostSource::resolve(&target.executable)?;

    let config = optional_config(config_override)?.map(|(_, config)| config);
    let base = target.base.resolve(config.as_ref());
    let (load_origin, entry_offset) = sandbox_entry(target, base)?;

    let watched = parse_watchpoints(&watch.watch)?;
    let mut run = sandbox_run_arguments(source.name(), target, load_origin, entry_offset)?;
    run.stop_on_watch = watch.watch_stop;
    run.watch = watched;

    let mut call = amiga_operations::SandboxCallArguments::new(run)
        // Always: a frame is reconstructed from the chip page's registers, and
        // a capture without one has nothing to reconstruct from. That is why
        // there is no flag to turn it off here as there is on `call`.
        .with_custom_chips(amiga_operations::CustomChips::default());
    for spec in &options.map {
        let (address, size) = parse_map_spec(spec)?;
        call.mapped_regions.push(amiga_operations::MappedRegion {
            address,
            size: u32::try_from(size).context("--map size does not fit an address")?,
        });
    }
    for spec in &options.poke {
        let (address, bytes) = parse_poke_spec(spec)?;
        call.memory_seeds.push(amiga_operations::MemorySeed::hex(
            address,
            hex::encode(bytes),
        ));
    }

    let mut capture = amiga_operations::FrameCaptureArguments::new(call);
    capture.until_raster_line = options.until_line;

    let frame = match options.output.as_deref() {
        None => {
            let context = source.context().with_limits(sandbox_limits());
            let outcome = execute(
                amiga_operations::OperationRequestDocument::EnvFrameCapture(capture),
                &context,
            )
            .with_context(|| format!("failed to capture a frame of {}", source.path.display()))?;
            let frame = outcome
                .env_frame_capture()
                .context("the capture returned no result")?
                .clone();
            row!(out, "{}", serde_json::to_string_pretty(&frame)?);
            out.print()?;
            print_warnings(&outcome);
            frame
        }
        Some(path) => {
            let (output_base, destination) = split_destination_dir(path)?;
            let destinations = amiga_operations::FilesystemDestinationResolver::new(output_base);
            let context = source
                .context()
                .with_destinations(&destinations)
                .with_limits(sandbox_limits());
            let committed = commit_reviewed(
                amiga_operations::OperationRequestDocument::EnvFrameCaptureExport(
                    amiga_operations::FrameCaptureExportArguments::new(
                        capture,
                        destination.as_str(),
                    )
                    .with_policy(output_policy(options.force)),
                ),
                &context,
                "frame",
                |outcome| Some(&outcome.env_frame_capture_export()?.plan),
            )?;
            let export = committed
                .env_frame_capture_export()
                .context("the frame export returned no result")?;
            report_written(&export.plan, path);
            print_warnings(&committed);
            export.frame.clone()
        }
    };

    // On stderr, so the JSON on stdout stays pipeable. The bands are what a
    // reader of a *frame* needs and a picture cannot show: which buffer each
    // came from is the whole answer to "which of the two was on screen".
    eprintln!(
        "{}x{} at {} bitplane(s), {} band(s)",
        frame.width,
        frame.height,
        frame.planes,
        frame.intervals.len()
    );
    for interval in &frame.intervals {
        let pointers: Vec<String> = interval
            .bitplanes
            .iter()
            .map(|address| format!("{address:#010x}"))
            .collect();
        eprintln!(
            "  lines {}..={} (raster {}): {}",
            interval.first_line,
            interval.last_line,
            interval.first_raster_line,
            pointers.join(" ")
        );
    }
    Ok(())
}
