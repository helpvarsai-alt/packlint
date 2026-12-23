//! Archive statistics: sizes, largest entries, extensions, and duplicate bloat.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::inspect::{file_extension, is_junk_path, stream_hash};

/// One entry in the "largest entries" list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatEntry {
    pub path: String,
    pub uncompressed_bytes: u64,
    pub compressed_bytes: u64,
}

/// Totals for one file extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionStat {
    /// Lowercase extension without the dot, or `(none)`.
    pub extension: String,
    pub count: usize,
    pub uncompressed_bytes: u64,
}

/// The full result of `packlint stats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchiveStats {
    pub archive: String,
    pub archive_bytes: u64,
    pub entry_count: usize,
    pub file_count: usize,
    pub directory_count: usize,
    pub total_uncompressed_bytes: u64,
    pub total_compressed_bytes: u64,
    pub expansion_ratio: f64,
    pub duplicate_groups: usize,
    /// Extra copies beyond the first copy in each duplicate group.
    pub duplicate_files: usize,
    pub wasted_bytes: u64,
    pub empty_files: usize,
    pub junk_files: usize,
    /// Largest file entries, at most `top` items.
    pub top_entries: Vec<StatEntry>,
    /// Extension totals, sorted by uncompressed bytes (largest first).
    pub extensions: Vec<ExtensionStat>,
}

/// Stream every entry of `path` and collect statistics. The archive is never extracted.
pub fn archive_stats(path: &Path, top: usize) -> Result<ArchiveStats> {
    let file =
        File::open(path).with_context(|| format!("cannot open archive `{}`", path.display()))?;
    let archive_bytes = file
        .metadata()
        .with_context(|| format!("cannot read metadata for `{}`", path.display()))?
        .len();
    let mut archive = ZipArchive::new(file)
        .with_context(|| format!("cannot read ZIP archive `{}`", path.display()))?;

    let mut entry_count = 0;
    let mut file_count = 0;
    let mut directory_count = 0;
    let mut total_uncompressed_bytes: u64 = 0;
    let mut total_compressed_bytes: u64 = 0;
    let mut empty_files = 0;
    let mut junk_files = 0;
    let mut entries_by_size: Vec<StatEntry> = Vec::new();
    let mut extension_totals: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    // BLAKE3 -> (size, count)
    let mut hashes: HashMap<String, (u64, usize)> = HashMap::new();

    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .with_context(|| format!("cannot read entry #{index}"))?;
        let name = entry.name().to_string();
        let uncompressed = entry.size();
        let compressed = entry.compressed_size();

        entry_count += 1;
        total_uncompressed_bytes += uncompressed;
        total_compressed_bytes += compressed;

        if entry.is_dir() {
            directory_count += 1;
            continue;
        }
        file_count += 1;
        if uncompressed == 0 {
            empty_files += 1;
        }
        if is_junk_path(&name) {
            junk_files += 1;
        }

        let extension = file_extension(&name).unwrap_or_else(|| "(none)".to_string());
        let ext_totals = extension_totals.entry(extension).or_insert((0, 0));
        ext_totals.0 += 1;
        ext_totals.1 += uncompressed;

        entries_by_size.push(StatEntry {
            path: name.clone(),
            uncompressed_bytes: uncompressed,
            compressed_bytes: compressed,
        });

        let hashed = stream_hash(&mut entry, None, false);
        if let Some(err) = hashed.error {
            bail!("cannot read entry `{name}`: {err}");
        }
        if hashed.bytes != uncompressed {
            bail!(
                "entry `{name}` declares {uncompressed} bytes but {} bytes were read",
                hashed.bytes
            );
        }
        let hash_totals = hashes.entry(hashed.blake3).or_insert((uncompressed, 0));
        hash_totals.1 += 1;
    }

    let mut duplicate_groups = 0;
    let mut duplicate_files = 0;
    let mut wasted_bytes: u64 = 0;
    for (size, count) in hashes.values() {
        if *count > 1 {
            duplicate_groups += 1;
            duplicate_files += count - 1;
            wasted_bytes += size * (*count as u64 - 1);
        }
    }

    entries_by_size.sort_by(|a, b| {
        b.uncompressed_bytes
            .cmp(&a.uncompressed_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    entries_by_size.truncate(top);

    let mut extensions: Vec<ExtensionStat> = extension_totals
        .into_iter()
        .map(
            |(extension, (count, uncompressed_bytes))| ExtensionStat {
                extension,
                count,
                uncompressed_bytes,
            },
        )
        .collect();
    extensions.sort_by(|a, b| {
        b.uncompressed_bytes
            .cmp(&a.uncompressed_bytes)
            .then_with(|| a.extension.cmp(&b.extension))
    });

    let expansion_ratio = if archive_bytes == 0 {
        0.0
    } else {
        total_uncompressed_bytes as f64 / archive_bytes as f64
    };

    Ok(ArchiveStats {
        archive: path.display().to_string(),
        archive_bytes,
        entry_count,
        file_count,
        directory_count,
        total_uncompressed_bytes,
        total_compressed_bytes,
        expansion_ratio,
        duplicate_groups,
        duplicate_files,
        wasted_bytes,
        empty_files,
        junk_files,
        top_entries: entries_by_size,
        extensions,
    })
}
