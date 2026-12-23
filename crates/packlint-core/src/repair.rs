//! Safe, atomic repair: strip junk, drop duplicate content, never touch the input.

use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use zip::CompressionMethod;

use crate::inspect::{
    directory_scan, is_junk_path, open_regular_archive, stream_hash, unsafe_path_reason,
};
use crate::model::{DeduplicatedEntry, RemovedEntry, RepairPlan};

/// Options for [`repair`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RepairOptions {
    /// Remove operating-system junk files such as `.DS_Store`.
    pub strip_junk: bool,
    /// Keep only the first copy of entries with identical content.
    pub dedupe: bool,
    /// Build the plan and manifest, but write nothing.
    pub dry_run: bool,
}

/// Plan and (unless `dry_run`) write a repaired copy of `input` to `output`.
///
/// The input archive is never modified. The output is written to a temporary
/// file in the output folder and then renamed into place.
pub fn repair(input: &Path, output: &Path, options: &RepairOptions) -> Result<RepairPlan> {
    let input_abs = fs::canonicalize(input)
        .with_context(|| format!("cannot open archive `{}`", input.display()))?;
    let output_abs = resolve_output_path(output)?;
    let existing_output = fs::canonicalize(output).ok();
    if input_abs == output_abs || existing_output.as_deref() == Some(input_abs.as_path()) {
        bail!(
            "output path `{}` is the input archive; packlint never modifies the input",
            output.display()
        );
    }

    let file = open_regular_archive(&input_abs)
        .map_err(|err| err.context(format!("cannot open archive `{}`", input.display())))?;
    let mut archive = zip::ZipArchive::new(file)
        .with_context(|| format!("cannot read ZIP archive `{}`", input.display()))?;

    // Refuse archives that the `zip` crate cannot represent completely: exact
    // duplicate names are collapsed by its index, so copying them would lose data.
    let mut raw_file = open_regular_archive(&input_abs)
        .map_err(|err| err.context(format!("cannot open archive `{}`", input.display())))?;
    if let Ok(Some(scan)) = directory_scan(&mut raw_file) {
        if let Some(name) = scan.duplicates.first() {
            bail!(
                "archive has duplicate entry name `{name}`; run `packlint check` and fix the archive first"
            );
        }
    }

    let mut entries = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let entry = archive
            .by_index_raw(index)
            .with_context(|| format!("cannot read central directory entry #{index}"))?;
        entries.push(PlanEntry {
            index,
            name: entry.name().to_string(),
            is_dir: entry.is_dir(),
            size: entry.size(),
            method: entry.compression(),
            unix_mode: entry.unix_mode(),
        });
    }
    // Refuse to copy unsafe paths into a new archive. Repair never writes them.
    for entry in &entries {
        if let Some(reason) = unsafe_path_reason(&entry.name) {
            bail!(
                "archive entry `{}` has an unsafe path ({reason}); packlint repair will not copy unsafe paths",
                entry.name
            );
        }
    }

    let mut plan = RepairPlan {
        input: input.display().to_string(),
        output: output.display().to_string(),
        dry_run: options.dry_run,
        kept: Vec::new(),
        removed: Vec::new(),
        deduplicated: Vec::new(),
        kept_bytes: 0,
        removed_bytes: 0,
        deduplicated_bytes: 0,
    };
    let mut kept_positions: Vec<usize> = Vec::new();
    let mut first_copy: HashMap<String, String> = HashMap::new();

    for (position, entry) in entries.iter().enumerate() {
        if options.strip_junk && is_junk_path(&entry.name) {
            plan.removed.push(RemovedEntry {
                path: entry.name.clone(),
                reason: "junk".to_string(),
                bytes: entry.size,
            });
            plan.removed_bytes += entry.size;
            continue;
        }

        if options.dedupe && !entry.is_dir {
            let mut reader = archive
                .by_index(entry.index)
                .with_context(|| format!("cannot read entry `{}`", entry.name))?;
            let hashed = stream_hash(&mut reader, None, false);
            if let Some(err) = hashed.error {
                bail!("cannot read entry `{}`: {err}", entry.name);
            }
            if hashed.bytes != entry.size {
                bail!(
                    "entry `{}` declares {} bytes but {} bytes were read",
                    entry.name,
                    entry.size,
                    hashed.bytes
                );
            }
            if let Some(kept_path) = first_copy.get(&hashed.blake3) {
                plan.deduplicated.push(DeduplicatedEntry {
                    path: entry.name.clone(),
                    kept_path: kept_path.clone(),
                    blake3: hashed.blake3,
                    bytes: entry.size,
                });
                plan.deduplicated_bytes += entry.size;
                continue;
            }
            first_copy.insert(hashed.blake3, entry.name.clone());
        }

        plan.kept.push(entry.name.clone());
        plan.kept_bytes += entry.size;
        kept_positions.push(position);
    }

    if !options.dry_run {
        write_repaired_archive(&input_abs, &output_abs, &entries, &kept_positions)?;
    }

    Ok(plan)
}

struct PlanEntry {
    index: usize,
    name: String,
    is_dir: bool,
    size: u64,
    method: CompressionMethod,
    unix_mode: Option<u32>,
}

/// Turn `output` into an absolute path without requiring the file to exist yet.
fn resolve_output_path(output: &Path) -> Result<PathBuf> {
    let file_name = output.file_name().ok_or_else(|| {
        anyhow!(
            "output path `{}` has no file name; pass a file path with --out",
            output.display()
        )
    })?;
    let parent = match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(parent).with_context(|| {
        format!(
            "output directory `{}` does not exist or cannot be read",
            parent.display()
        )
    })?;
    Ok(parent.join(file_name))
}

/// Write the kept entries to a temporary file next to `output`, then rename it into place.
fn write_repaired_archive(
    input: &Path,
    output: &Path,
    entries: &[PlanEntry],
    kept_positions: &[usize],
) -> Result<()> {
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    let mut temp = tempfile::Builder::new()
        .prefix(".packlint-repair-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .with_context(|| {
            format!(
                "cannot create a temporary file in `{}`",
                parent.display()
            )
        })?;

    // On error `temp` is dropped here, which removes the temporary file.
    write_into_temp(input, entries, kept_positions, &mut temp)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))
            .context("cannot set permissions on the output archive")?;
    }
    temp.as_file()
        .sync_all()
        .context("cannot flush the output archive to disk")?;
    temp.persist(output).map_err(|err| {
        anyhow!(
            "cannot move the output archive into place at `{}`: {}",
            output.display(),
            err.error
        )
    })?;
    Ok(())
}

fn write_into_temp(
    input: &Path,
    entries: &[PlanEntry],
    kept_positions: &[usize],
    temp: &mut tempfile::NamedTempFile,
) -> Result<()> {
    let file = File::open(input)
        .with_context(|| format!("cannot open archive `{}`", input.display()))?;
    let mut source = zip::ZipArchive::new(file)
        .with_context(|| format!("cannot read ZIP archive `{}`", input.display()))?;

    {
        let mut writer = zip::ZipWriter::new(temp.as_file_mut());
        for &position in kept_positions {
            let entry = &entries[position];
            let method = match entry.method {
                CompressionMethod::Stored => CompressionMethod::Stored,
                _ => CompressionMethod::Deflated,
            };
            let mut options = zip::write::SimpleFileOptions::default().compression_method(method);
            if let Some(mode) = entry.unix_mode {
                options = options.unix_permissions(mode & 0o777);
            }
            if entry.is_dir {
                writer
                    .add_directory(entry.name.as_str(), options)
                    .with_context(|| format!("cannot write directory `{}`", entry.name))?;
            } else {
                writer
                    .start_file(entry.name.as_str(), options)
                    .with_context(|| format!("cannot write entry `{}`", entry.name))?;
                let mut reader = source
                    .by_index(entry.index)
                    .with_context(|| format!("cannot read entry `{}`", entry.name))?;
                std::io::copy(&mut reader, &mut writer)
                    .with_context(|| format!("cannot copy entry `{}`", entry.name))?;
            }
        }
        writer.finish().context("cannot finish the output archive")?;
    }
    Ok(())
}
