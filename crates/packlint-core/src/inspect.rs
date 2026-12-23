//! Streaming archive inspection with safety and rule checks.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::model::{ArchiveReport, DuplicateGroup, Finding, FindingKind};
use crate::rules::CompiledRuleSet;

/// Size of the chunks used to stream entry data.
pub const CHUNK_SIZE: usize = 64 * 1024;

/// Options for [`inspect_archive_with`].
#[derive(Debug, Clone, Default)]
pub struct InspectOptions {
    /// Also compute SHA-256 for duplicate groups. BLAKE3 is always computed.
    pub sha256: bool,
}

/// Open an archive path after confirming it is a regular file.
///
/// FIFOs, sockets, and device files are rejected before opening, so a check
/// cannot block waiting for data that never comes.
pub(crate) fn open_regular_archive(path: &Path) -> Result<File> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("cannot open archive `{}`", path.display()))?;
    if !metadata.is_file() {
        bail!("archive `{}` is not a regular file", path.display());
    }
    File::open(path).with_context(|| format!("cannot open archive `{}`", path.display()))
}

/// Inspect `path` with the given rules and default options.
pub fn inspect_archive(path: &Path, rules: &CompiledRuleSet) -> Result<ArchiveReport> {
    inspect_archive_with(path, rules, &InspectOptions::default())
}

/// Inspect `path`, checking entries against `rules` without extracting the archive.
///
/// I/O errors and archives whose central directory cannot be read return `Err`.
/// Entry-level problems (unsafe paths, CRC mismatches, size limits, ...) become findings.
pub fn inspect_archive_with(
    path: &Path,
    rules: &CompiledRuleSet,
    options: &InspectOptions,
) -> Result<ArchiveReport> {
    let file = open_regular_archive(path)?;
    let archive_bytes = file
        .metadata()
        .with_context(|| format!("cannot read metadata for `{}`", path.display()))?
        .len();
    let mut archive = ZipArchive::new(file)
        .with_context(|| format!("cannot read ZIP archive `{}`", path.display()))?;
    let config = rules.config();

    // Pass 1: read the central directory only. No entry data is decompressed.
    let mut entries = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let entry = archive
            .by_index_raw(index)
            .with_context(|| format!("cannot read central directory entry #{index}"))?;
        entries.push(EntryMeta {
            name: entry.name().to_string(),
            raw_name: entry.name_raw().to_vec(),
            compressed_size: entry.compressed_size(),
            uncompressed_size: entry.size(),
            crc32: entry.crc32(),
            is_dir: entry.is_dir(),
            unix_mode: entry.unix_mode(),
            method: entry.compression(),
            header_start: entry.header_start(),
            encrypted: entry.encrypted(),
        });
    }

    let mut findings = Vec::new();
    let mut raw_file = open_regular_archive(path)?;

    // The `zip` crate indexes entries by name, so exact duplicate names need a raw
    // scan of the central directory.
    let directory = directory_scan(&mut raw_file).ok().flatten();
    if let Some(scan) = &directory {
        for name in &scan.duplicates {
            findings.push(Finding::new(
                FindingKind::DuplicateEntryName,
                Some(name),
                "duplicate entry name (seen more than once in the central directory)",
            ));
        }
    }

    let mut seen_exact: HashSet<String> = HashSet::new();
    let mut seen_keys: HashMap<String, String> = HashMap::new();
    let mut file_names: Vec<&str> = Vec::new();
    let mut total_uncompressed_bytes: u64 = 0;
    let mut total_compressed_bytes: u64 = 0;
    let mut file_count: usize = 0;
    let mut directory_count: usize = 0;

    for meta in &entries {
        let name = &meta.name;
        total_uncompressed_bytes += meta.uncompressed_size;
        total_compressed_bytes += meta.compressed_size;
        if meta.is_dir {
            directory_count += 1;
        } else {
            file_count += 1;
            file_names.push(name);
        }

        if meta.encrypted {
            findings.push(Finding::new(
                FindingKind::EncryptedEntry,
                Some(name),
                "entry is encrypted; its contents cannot be inspected",
            ));
        }

        // Local header must agree with the central directory.
        match local_header_problem(&mut raw_file, meta) {
            Ok(None) => {}
            Ok(Some(reason)) => findings.push(Finding::new(
                FindingKind::LocalHeaderMismatch,
                Some(name),
                reason,
            )),
            Err(err) => findings.push(Finding::new(
                FindingKind::LocalHeaderMismatch,
                Some(name),
                format!("cannot read local header: {err}"),
            )),
        }

        // Path safety: direct traversal, percent-encoded traversal, and ambiguous names.
        let traversal_problems = traversal_problems(name);
        let suspicious_problems = if traversal_problems.is_empty() {
            suspicious_path_reasons(name, meta.is_dir)
        } else {
            Vec::new()
        };
        let has_traversal = !traversal_problems.is_empty();
        for reason in &traversal_problems {
            findings.push(Finding::new(
                FindingKind::PathTraversal,
                Some(name),
                format!("unsafe path: {reason}"),
            ));
        }
        for reason in &suspicious_problems {
            findings.push(Finding::new(
                FindingKind::SuspiciousPath,
                Some(name),
                reason.clone(),
            ));
        }

        // Case and normalization collisions between paths in the archive index.
        let exact_duplicate = !seen_exact.insert(name.clone());
        if !has_traversal && !exact_duplicate {
            let key = collision_key(name, config.case_sensitive_paths);
            if !key.is_empty() {
                if let Some(first) = seen_keys.get(&key) {
                    if first != name {
                        if first.to_lowercase() == name.to_lowercase() {
                            findings.push(Finding::new(
                                FindingKind::CaseCollision,
                                Some(name),
                                format!(
                                    "collides with `{first}` on case-insensitive file systems"
                                ),
                            ));
                        } else {
                            findings.push(Finding::new(
                                FindingKind::PathCollision,
                                Some(name),
                                format!(
                                    "collides with `{first}` after path normalization (separators, `.` segments, trailing dots or spaces, or Unicode confusables)"
                                ),
                            ));
                        }
                    }
                } else {
                    seen_keys.insert(key, name.clone());
                }
            }
        }

        // External attributes: symlinks and other special files.
        if let Some(mode) = meta.unix_mode {
            let file_type = mode & 0o170000;
            if file_type == 0o120000 {
                findings.push(Finding::new(
                    FindingKind::SymlinkEntry,
                    Some(name),
                    format!("entry is a symbolic link (mode 0o{mode:o})"),
                ));
            } else if !matches!(file_type, 0 | 0o100000 | 0o040000) {
                findings.push(Finding::new(
                    FindingKind::SpecialFileEntry,
                    Some(name),
                    format!("entry is a special file (mode 0o{mode:o})"),
                ));
            }
        }

        if is_junk_path(name) {
            findings.push(Finding::new(
                FindingKind::JunkFile,
                Some(name),
                "hidden operating-system junk file",
            ));
        }

        if let Some(pattern) = rules.forbidden_pattern(name.trim_end_matches('/')) {
            findings.push(Finding::new(
                FindingKind::ForbiddenPath,
                Some(name),
                format!("path matches forbidden pattern `{pattern}`"),
            ));
        }

        if meta.is_dir {
            continue;
        }

        if meta.uncompressed_size == 0 {
            findings.push(Finding::new(
                FindingKind::EmptyFile,
                Some(name),
                "entry is an empty file",
            ));
        }
        if meta.uncompressed_size > config.max_entry_bytes {
            findings.push(Finding::new(
                FindingKind::EntryTooLarge,
                Some(name),
                format!(
                    "entry declares {} bytes, limit is {} bytes",
                    meta.uncompressed_size, config.max_entry_bytes
                ),
            ));
        }

        if let Some(ext) = file_extension(name) {
            if let Some(limit) = config.media_limits.get(&ext) {
                if meta.uncompressed_size > *limit {
                    findings.push(Finding::new(
                        FindingKind::MediaLimitExceeded,
                        Some(name),
                        format!(
                            "`.{ext}` entry is {} bytes, media limit is {} bytes",
                            meta.uncompressed_size, limit
                        ),
                    ));
                }
            }
            if rules.is_disallowed_extension(&ext) {
                findings.push(Finding::new(
                    FindingKind::DisallowedExtension,
                    Some(name),
                    format!("extension `.{ext}` is not allowed"),
                ));
            }
        }
    }

    // Archive-level totals.
    let expansion_ratio = if archive_bytes == 0 {
        0.0
    } else {
        total_uncompressed_bytes as f64 / archive_bytes as f64
    };
    if total_uncompressed_bytes > config.max_total_uncompressed_bytes {
        findings.push(Finding::new(
            FindingKind::TotalUncompressedTooLarge,
            None,
            format!(
                "total declared uncompressed size {} bytes exceeds the limit of {} bytes",
                total_uncompressed_bytes, config.max_total_uncompressed_bytes
            ),
        ));
    }
    if total_uncompressed_bytes > 0 && expansion_ratio > config.max_expansion_ratio {
        findings.push(Finding::new(
            FindingKind::ExpansionRatioExceeded,
            None,
            format!(
                "expansion ratio {:.1}x exceeds the limit of {:.1}x",
                expansion_ratio, config.max_expansion_ratio
            ),
        ));
    }

    // Required files.
    for (pattern, matcher) in rules.required_patterns() {
        if !file_names.iter().any(|name| matcher.is_match(name)) {
            findings.push(Finding::new(
                FindingKind::MissingRequiredFile,
                Some(pattern),
                format!("required file `{pattern}` is missing"),
            ));
        }
    }

    // Pass 2: stream entry data in chunks to verify sizes and checksums and to hash.
    let mut contents: Vec<Option<EntryContent>> = vec![None; entries.len()];
    for (index, meta) in entries.iter().enumerate() {
        if meta.is_dir || meta.encrypted {
            continue;
        }
        let mut reader = match archive.by_index(index) {
            Ok(reader) => reader,
            Err(err) => {
                findings.push(Finding::new(
                    FindingKind::EntryReadError,
                    Some(&meta.name),
                    format!("cannot read entry: {err}"),
                ));
                continue;
            }
        };
        let hashed = stream_hash(&mut reader, Some(config.max_entry_bytes), options.sha256);
        if hashed.overflowed {
            // The declared-size check already reported this entry when the header was too big.
            if meta.uncompressed_size <= config.max_entry_bytes {
                findings.push(Finding::new(
                    FindingKind::EntryTooLarge,
                    Some(&meta.name),
                    format!(
                        "entry expands beyond the limit of {} bytes",
                        config.max_entry_bytes
                    ),
                ));
            }
            continue;
        }
        if let Some(err) = hashed.error {
            let kind = if is_checksum_error(&err) {
                FindingKind::ChecksumMismatch
            } else {
                FindingKind::EntryReadError
            };
            findings.push(Finding::new(
                kind,
                Some(&meta.name),
                format!("cannot read entry data: {err}"),
            ));
            continue;
        }
        let mut content_ok = true;
        if hashed.bytes != meta.uncompressed_size {
            findings.push(Finding::new(
                FindingKind::SizeMismatch,
                Some(&meta.name),
                format!(
                    "header declares {} bytes, but {} bytes were read",
                    meta.uncompressed_size, hashed.bytes
                ),
            ));
            content_ok = false;
        }
        if hashed.crc32 != meta.crc32 {
            findings.push(Finding::new(
                FindingKind::ChecksumMismatch,
                Some(&meta.name),
                format!(
                    "data CRC32 0x{:08x} does not match header CRC32 0x{:08x}",
                    hashed.crc32, meta.crc32
                ),
            ));
            content_ok = false;
        }
        if content_ok {
            contents[index] = Some(EntryContent {
                blake3: hashed.blake3,
                sha256: hashed.sha256,
                size: hashed.bytes,
            });
        }
    }

    // Group exact duplicate content by BLAKE3.
    let mut by_hash: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, content) in contents.iter().enumerate() {
        if let Some(content) = content {
            by_hash
                .entry(content.blake3.as_str())
                .or_default()
                .push(index);
        }
    }
    let mut duplicate_groups = Vec::new();
    for indices in by_hash.into_values() {
        if indices.len() < 2 {
            continue;
        }
        let first = indices[0];
        let first_content = contents[first].as_ref().expect("grouped entries have content");
        let size = first_content.size;
        let paths: Vec<String> = indices.iter().map(|&i| entries[i].name.clone()).collect();
        let wasted_bytes = size * (indices.len() as u64 - 1);
        for &duplicate_index in &indices[1..] {
            findings.push(Finding::new(
                FindingKind::DuplicateBlob,
                Some(&entries[duplicate_index].name),
                format!(
                    "same content as `{}`; {} bytes wasted (blake3 {})",
                    entries[first].name, size, first_content.blake3
                ),
            ));
        }
        duplicate_groups.push(DuplicateGroup {
            blake3: first_content.blake3.clone(),
            sha256: first_content.sha256.clone(),
            size,
            paths,
            wasted_bytes,
        });
    }
    duplicate_groups.sort_by(|a, b| {
        b.wasted_bytes
            .cmp(&a.wasted_bytes)
            .then_with(|| a.blake3.cmp(&b.blake3))
    });
    let wasted_bytes = duplicate_groups.iter().map(|g| g.wasted_bytes).sum();

    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.kind.as_str().cmp(b.kind.as_str()))
            .then_with(|| a.message.cmp(&b.message))
    });
    findings.dedup();

    let error_count = findings
        .iter()
        .filter(|f| f.severity == crate::model::Severity::Error)
        .count();
    let warning_count = findings.len() - error_count;

    let entry_count = directory
        .as_ref()
        .map(|scan| scan.entry_count)
        .unwrap_or(entries.len());

    Ok(ArchiveReport {
        archive: path.display().to_string(),
        archive_bytes,
        entry_count,
        file_count,
        directory_count,
        total_uncompressed_bytes,
        total_compressed_bytes,
        expansion_ratio,
        duplicate_groups,
        wasted_bytes,
        findings,
        error_count,
        warning_count,
        passed: error_count == 0,
    })
}

struct EntryMeta {
    name: String,
    raw_name: Vec<u8>,
    compressed_size: u64,
    uncompressed_size: u64,
    crc32: u32,
    is_dir: bool,
    unix_mode: Option<u32>,
    method: zip::CompressionMethod,
    header_start: u64,
    encrypted: bool,
}

#[derive(Clone)]
struct EntryContent {
    blake3: String,
    sha256: Option<String>,
    size: u64,
}

/// Result of streaming one entry through the hashers.
pub(crate) struct StreamHash {
    pub bytes: u64,
    pub blake3: String,
    pub sha256: Option<String>,
    pub crc32: u32,
    pub overflowed: bool,
    pub error: Option<std::io::Error>,
}

/// Read `reader` in chunks and hash the bytes. With `cap`, stop one byte past the cap.
pub(crate) fn stream_hash<R: Read>(
    reader: &mut R,
    cap: Option<u64>,
    with_sha256: bool,
) -> StreamHash {
    let limit = match cap {
        Some(limit) => limit.saturating_add(1),
        None => u64::MAX,
    };
    let mut limited = reader.take(limit);
    let mut blake = blake3::Hasher::new();
    let mut sha = with_sha256.then(Sha256::new);
    let mut crc = crc32fast::Hasher::new();
    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut bytes: u64 = 0;
    let mut overflowed = false;
    let mut error = None;

    loop {
        match limited.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                bytes += read as u64;
                if let Some(limit) = cap {
                    if bytes > limit {
                        overflowed = true;
                        break;
                    }
                }
                let chunk = &buffer[..read];
                blake.update(chunk);
                if let Some(hasher) = sha.as_mut() {
                    hasher.update(chunk);
                }
                crc.update(chunk);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                error = Some(err);
                break;
            }
        }
    }

    StreamHash {
        bytes,
        blake3: blake.finalize().to_hex().to_string(),
        sha256: sha.map(|hasher| to_hex(&hasher.finalize())),
        crc32: crc.finalize(),
        overflowed,
        error,
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn is_checksum_error(err: &std::io::Error) -> bool {
    err.to_string().to_ascii_lowercase().contains("checksum")
}

/// Return why `name` is an unsafe archive path, or `None` when it is safe.
pub fn unsafe_path_reason(name: &str) -> Option<&'static str> {
    if name.contains('\\') {
        return Some("contains a backslash");
    }
    if name.starts_with('/') {
        return Some("starts with `/`");
    }
    if has_drive_prefix(name) {
        return Some("starts with a Windows drive prefix");
    }
    if name.split(['/', '\\']).any(|component| component == "..") {
        return Some("contains a `..` component");
    }
    if name
        .split(['/', '\\'])
        .any(|component| component.starts_with("..") && component[2..].chars().all(|ch| ch == ' '))
    {
        return Some("contains a component that becomes `..` on Windows (trailing spaces)");
    }
    None
}

/// Unicode characters that extractors or normalizers may treat as `/`, `\\`, or `.`.
fn is_confusable_path_char(ch: char) -> bool {
    matches!(ch, '／' | '∕' | '⁄' | '⧸' | '＼' | '⧵' | '．' | '﹒')
}

/// Invisible format characters: zero-width, bidi controls, and byte order marks.
fn is_invisible_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                out.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn traversal_problems(name: &str) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(reason) = unsafe_path_reason(name) {
        problems.push(reason.to_string());
    }
    // Decode up to two rounds so double-encoded traversal is caught as well.
    let mut current = name.to_string();
    for _ in 0..2 {
        if !current.contains('%') {
            break;
        }
        let decoded = percent_decode(&current);
        if decoded == current {
            break;
        }
        if let Some(reason) = unsafe_path_reason(&decoded) {
            problems.push(format!(
                "percent-encoded name decodes to an unsafe path ({reason})"
            ));
            break;
        }
        current = decoded;
    }
    problems
}

fn suspicious_path_reasons(name: &str, is_dir: bool) -> Vec<String> {
    let mut reasons = Vec::new();
    if name.is_empty() {
        reasons.push("entry name is empty".to_string());
        return reasons;
    }
    if name.len() > 4096 {
        reasons.push(format!(
            "path is {} bytes long, more than 4096",
            name.len()
        ));
    }
    if let Some(component) = name.split('/').find(|component| component.len() > 255) {
        reasons.push(format!(
            "path component is {} bytes long, more than 255",
            component.len()
        ));
    }

    let mut flagged_chars: Vec<char> = Vec::new();
    for ch in name.chars() {
        let suspicious = ch.is_control()
            || is_confusable_path_char(ch)
            || is_invisible_format_char(ch);
        if suspicious && !flagged_chars.contains(&ch) {
            flagged_chars.push(ch);
        }
    }
    for ch in flagged_chars {
        if ch.is_control() {
            reasons.push(format!("contains control character U+{:04X}", ch as u32));
        } else if is_confusable_path_char(ch) {
            reasons.push(format!(
                "contains a Unicode confusable for a path separator or dot (U+{:04X})",
                ch as u32
            ));
        } else {
            reasons.push(format!(
                "contains an invisible formatting character (U+{:04X})",
                ch as u32
            ));
        }
    }

    let components: Vec<&str> = name.split('/').collect();
    let last = components.len() - 1;
    for (index, component) in components.iter().enumerate() {
        if component.is_empty() {
            if index == 0 || (index == last && (is_dir || name.ends_with('/'))) {
                continue;
            }
            reasons.push("contains an empty path segment".to_string());
            continue;
        }
        if *component == "." {
            reasons.push("contains a `.` segment".to_string());
            continue;
        }
        if *component != ".." && (component.ends_with('.') || component.ends_with(' ')) {
            reasons.push(format!(
                "path component `{component}` ends with a dot or space"
            ));
        }
    }
    reasons
}

/// Key used to detect paths that map to the same file on common file systems.
///
/// Normalizes separators, drops empty and `.` segments, strips trailing dots
/// and spaces from components, maps Unicode confusables, and optionally folds case.
fn collision_key(name: &str, fold_case: bool) -> String {
    let mut mapped = String::with_capacity(name.len());
    for ch in name.chars() {
        let mapped_char = match ch {
            '／' | '∕' | '⁄' | '⧸' | '＼' | '⧵' => '/',
            '．' | '﹒' => '.',
            other => other,
        };
        mapped.push(mapped_char);
    }
    let components: Vec<String> = mapped
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .map(|component| {
            if component == ".." {
                "..".to_string()
            } else {
                let trimmed = component.trim_end_matches(['.', ' ']);
                if fold_case {
                    trimmed.to_lowercase()
                } else {
                    trimmed.to_string()
                }
            }
        })
        .filter(|component| !component.is_empty())
        .collect();
    components.join("/")
}

fn has_drive_prefix(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// True when `name` is operating-system junk: `.DS_Store`, `Thumbs.db`,
/// `desktop.ini`, or anything under `__MACOSX/`, `.Spotlight-V100/`, or `.Trashes/`.
pub fn is_junk_path(name: &str) -> bool {
    let normalized = name.replace('\\', "/");
    let trimmed = normalized.trim_start_matches("./");
    let lower = trimmed.to_ascii_lowercase();
    if lower == "__macosx" || lower.starts_with("__macosx/") {
        return true;
    }
    if lower.starts_with(".spotlight-v100/") || lower.starts_with(".trashes/") {
        return true;
    }
    let base = lower.rsplit('/').next().unwrap_or(lower.as_str());
    matches!(base, ".ds_store" | "thumbs.db" | "desktop.ini")
}

/// Lowercase file extension without the dot, or `None` for folders and dotfiles.
pub(crate) fn file_extension(name: &str) -> Option<String> {
    let base = name.rsplit(['/', '\\']).next()?;
    let (stem, ext) = base.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// Compare the local file header of an entry with its central directory record.
fn local_header_problem(raw: &mut File, meta: &EntryMeta) -> std::io::Result<Option<String>> {
    raw.seek(SeekFrom::Start(meta.header_start))?;
    let mut header = [0u8; 30];
    if raw.read_exact(&mut header).is_err() {
        return Ok(Some(
            "local file header is missing or truncated".to_string(),
        ));
    }
    let signature = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if signature != 0x0403_4b50 {
        return Ok(Some(format!(
            "local file header signature is 0x{signature:08x}, expected 0x04034b50"
        )));
    }
    let flags = u16::from_le_bytes([header[6], header[7]]);
    let method = u16::from_le_bytes([header[8], header[9]]);
    let local_crc = u32::from_le_bytes([header[14], header[15], header[16], header[17]]);
    let name_len = u16::from_le_bytes([header[26], header[27]]) as usize;
    let mut local_name = vec![0u8; name_len];
    if raw.read_exact(&mut local_name).is_err() {
        return Ok(Some("local file header name is truncated".to_string()));
    }
    if local_name != meta.raw_name {
        return Ok(Some(format!(
            "local file name `{}` does not match central directory name `{}`",
            String::from_utf8_lossy(&local_name),
            meta.name
        )));
    }
    let expected_method = match meta.method {
        zip::CompressionMethod::Stored => Some(0u16),
        zip::CompressionMethod::Deflated => Some(8u16),
        _ => None,
    };
    if let Some(expected) = expected_method {
        if method != expected {
            return Ok(Some(format!(
                "local compression method {method} does not match central directory method {expected}"
            )));
        }
    }
    let uses_data_descriptor = flags & 0x0008 != 0;
    if !uses_data_descriptor && local_crc != meta.crc32 {
        return Ok(Some(format!(
            "local CRC32 0x{local_crc:08x} does not match central directory CRC32 0x{:08x}",
            meta.crc32
        )));
    }
    Ok(None)
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

/// Result of reading the central directory directly.
pub(crate) struct DirectoryScan {
    /// Number of central directory records, including hidden duplicates.
    pub entry_count: usize,
    /// Names that appear more than once in the central directory.
    pub duplicates: Vec<String>,
}

/// Scan the central directory for entry count and duplicate names.
///
/// The `zip` crate indexes entries by name and hides exact duplicates, so this
/// scan reads the records directly. Returns `None` when the directory cannot
/// be parsed; the caller then relies on the `zip` crate alone.
pub(crate) fn directory_scan(file: &mut File) -> std::io::Result<Option<DirectoryScan>> {
    const EOCD_SIG: u32 = 0x0605_4b50;
    const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
    const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
    const CENTRAL_SIG: u32 = 0x0201_4b50;
    const CENTRAL_HEADER_LEN: u64 = 46;

    let file_len = file.metadata()?.len();
    if file_len < 22 {
        return Ok(None);
    }
    let tail_len = file_len.min(22 + u16::MAX as u64);
    let tail_start = file_len - tail_len;
    let mut tail = vec![0u8; tail_len as usize];
    file.seek(SeekFrom::Start(tail_start))?;
    file.read_exact(&mut tail)?;

    let mut eocd_pos = None;
    for pos in (0..=tail.len() - 22).rev() {
        if read_u32(&tail, pos) == EOCD_SIG {
            let comment_len = read_u16(&tail, pos + 20) as usize;
            if pos + 22 + comment_len == tail.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
    }
    let Some(eocd_pos) = eocd_pos else {
        return Ok(None);
    };
    let eocd_abs = tail_start + eocd_pos as u64;

    let mut entry_count = read_u16(&tail, eocd_pos + 10) as u64;
    let mut cd_size = read_u32(&tail, eocd_pos + 12) as u64;
    let mut cd_offset = read_u32(&tail, eocd_pos + 16) as u64;

    // The central directory ends where the EOCD (or ZIP64 EOCD) begins. Using
    // that end position works for prefixed archives (self-extracting stubs) and
    // for concatenated archives, where the stored offsets are not file offsets.
    let mut cd_end = eocd_abs;
    if entry_count == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        if eocd_abs < 20 + 56 {
            return Ok(None);
        }
        let mut locator = [0u8; 20];
        file.seek(SeekFrom::Start(eocd_abs - 20))?;
        file.read_exact(&mut locator)?;
        if read_u32(&locator, 0) != ZIP64_LOCATOR_SIG {
            return Ok(None);
        }
        let declared_offset = read_u64(&locator, 8);
        // The ZIP64 EOCD record sits directly before its locator; the declared
        // offset is relative to the archive start and can be shifted by a stub.
        let mut zip64 = [0u8; 56];
        let mut zip64_abs = eocd_abs - 20 - 56;
        file.seek(SeekFrom::Start(zip64_abs))?;
        file.read_exact(&mut zip64)?;
        if read_u32(&zip64, 0) != ZIP64_EOCD_SIG {
            if declared_offset > file_len.saturating_sub(56) {
                return Ok(None);
            }
            zip64_abs = declared_offset;
            file.seek(SeekFrom::Start(zip64_abs))?;
            file.read_exact(&mut zip64)?;
            if read_u32(&zip64, 0) != ZIP64_EOCD_SIG {
                return Ok(None);
            }
        }
        entry_count = read_u64(&zip64, 32);
        cd_size = read_u64(&zip64, 40);
        cd_offset = read_u64(&zip64, 48);
        cd_end = zip64_abs;
    }

    if entry_count == 0 {
        return Ok(Some(DirectoryScan {
            entry_count: 0,
            duplicates: Vec::new(),
        }));
    }
    // Every central directory record is at least 46 bytes, so the declared
    // count and size must agree. This bounds work for hostile headers.
    if cd_size < CENTRAL_HEADER_LEN
        || entry_count > cd_size / CENTRAL_HEADER_LEN
        || cd_size > cd_end
    {
        return Ok(None);
    }
    let cd_start = cd_end - cd_size;
    // A stored offset that disagrees with the measured directory start is fine
    // for prefixed archives, but reject absurd values outright.
    if cd_offset > file_len {
        return Ok(None);
    }

    let mut seen: HashSet<String> = HashSet::with_capacity((entry_count as usize).min(4096));
    let mut duplicates = Vec::new();
    let mut header = [0u8; 46];
    let mut pos = cd_start;
    for _ in 0..entry_count {
        if pos.saturating_add(CENTRAL_HEADER_LEN) > cd_end {
            return Ok(None);
        }
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut header)?;
        if read_u32(&header, 0) != CENTRAL_SIG {
            return Ok(None);
        }
        let name_len = read_u16(&header, 28) as u64;
        let extra_len = read_u16(&header, 30) as u64;
        let comment_len = read_u16(&header, 32) as u64;
        let record_len = CENTRAL_HEADER_LEN + name_len + extra_len + comment_len;
        if pos.saturating_add(record_len) > cd_end {
            return Ok(None);
        }
        let mut name = vec![0u8; name_len as usize];
        file.read_exact(&mut name)?;
        let name = String::from_utf8_lossy(&name).into_owned();
        if !seen.insert(name.clone()) {
            duplicates.push(name);
        }
        pos += record_len;
    }
    Ok(Some(DirectoryScan {
        entry_count: entry_count as usize,
        duplicates,
    }))
}
