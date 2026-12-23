//! Data models shared by the library, the CLI, and the reports.

use std::fmt;

use serde::{Deserialize, Serialize};

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
}

impl Severity {
    /// Lowercase name used in text and JSON reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
        }
    }

    /// Level name required by SARIF 2.1.0.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The kind of problem or observation a finding describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    PathTraversal,
    SuspiciousPath,
    PathCollision,
    DuplicateEntryName,
    CaseCollision,
    SymlinkEntry,
    SpecialFileEntry,
    EntryTooLarge,
    MediaLimitExceeded,
    TotalUncompressedTooLarge,
    ExpansionRatioExceeded,
    MissingRequiredFile,
    ForbiddenPath,
    DisallowedExtension,
    JunkFile,
    EmptyFile,
    DuplicateBlob,
    SizeMismatch,
    ChecksumMismatch,
    LocalHeaderMismatch,
    EntryReadError,
    EncryptedEntry,
}

impl FindingKind {
    /// Every kind, in the order used for deterministic sorting.
    pub const ALL: &'static [FindingKind] = &[
        FindingKind::PathTraversal,
        FindingKind::SuspiciousPath,
        FindingKind::PathCollision,
        FindingKind::DuplicateEntryName,
        FindingKind::CaseCollision,
        FindingKind::SymlinkEntry,
        FindingKind::SpecialFileEntry,
        FindingKind::EntryTooLarge,
        FindingKind::MediaLimitExceeded,
        FindingKind::TotalUncompressedTooLarge,
        FindingKind::ExpansionRatioExceeded,
        FindingKind::MissingRequiredFile,
        FindingKind::ForbiddenPath,
        FindingKind::DisallowedExtension,
        FindingKind::JunkFile,
        FindingKind::EmptyFile,
        FindingKind::DuplicateBlob,
        FindingKind::SizeMismatch,
        FindingKind::ChecksumMismatch,
        FindingKind::LocalHeaderMismatch,
        FindingKind::EntryReadError,
        FindingKind::EncryptedEntry,
    ];

    /// Stable identifier used in JSON, text, and SARIF reports.
    pub fn as_str(self) -> &'static str {
        match self {
            FindingKind::PathTraversal => "path_traversal",
            FindingKind::SuspiciousPath => "suspicious_path",
            FindingKind::PathCollision => "path_collision",
            FindingKind::DuplicateEntryName => "duplicate_entry_name",
            FindingKind::CaseCollision => "case_collision",
            FindingKind::SymlinkEntry => "symlink_entry",
            FindingKind::SpecialFileEntry => "special_file_entry",
            FindingKind::EntryTooLarge => "entry_too_large",
            FindingKind::MediaLimitExceeded => "media_limit_exceeded",
            FindingKind::TotalUncompressedTooLarge => "total_uncompressed_too_large",
            FindingKind::ExpansionRatioExceeded => "expansion_ratio_exceeded",
            FindingKind::MissingRequiredFile => "missing_required_file",
            FindingKind::ForbiddenPath => "forbidden_path",
            FindingKind::DisallowedExtension => "disallowed_extension",
            FindingKind::JunkFile => "junk_file",
            FindingKind::EmptyFile => "empty_file",
            FindingKind::DuplicateBlob => "duplicate_blob",
            FindingKind::SizeMismatch => "size_mismatch",
            FindingKind::ChecksumMismatch => "checksum_mismatch",
            FindingKind::LocalHeaderMismatch => "local_header_mismatch",
            FindingKind::EntryReadError => "entry_read_error",
            FindingKind::EncryptedEntry => "encrypted_entry",
        }
    }

    /// Severity a finding of this kind gets by default.
    pub fn default_severity(self) -> Severity {
        match self {
            FindingKind::SpecialFileEntry
            | FindingKind::JunkFile
            | FindingKind::EmptyFile
            | FindingKind::DuplicateBlob => Severity::Warning,
            _ => Severity::Error,
        }
    }

    /// One-line description used in SARIF rule metadata.
    pub fn description(self) -> &'static str {
        match self {
            FindingKind::PathTraversal => "Entry path can escape the extraction directory.",
            FindingKind::SuspiciousPath => {
                "Entry path uses characters or segments that extractors treat ambiguously."
            }
            FindingKind::PathCollision => {
                "Two entry paths map to the same file after path normalization."
            }
            FindingKind::DuplicateEntryName => "Archive contains the same entry path more than once.",
            FindingKind::CaseCollision => "Two entry paths differ only by letter case.",
            FindingKind::SymlinkEntry => "Archive entry is a symbolic link.",
            FindingKind::SpecialFileEntry => {
                "Archive entry is not a regular file, directory, or symbolic link."
            }
            FindingKind::EntryTooLarge => "Entry is larger than the configured per-entry limit.",
            FindingKind::MediaLimitExceeded => {
                "Media entry is larger than the configured limit for its extension."
            }
            FindingKind::TotalUncompressedTooLarge => {
                "Total declared uncompressed size is larger than the configured limit."
            }
            FindingKind::ExpansionRatioExceeded => {
                "Expansion ratio is larger than the configured limit."
            }
            FindingKind::MissingRequiredFile => "A required file or path pattern is missing.",
            FindingKind::ForbiddenPath => "Entry path matches a forbidden glob pattern.",
            FindingKind::DisallowedExtension => "Entry has a disallowed file extension.",
            FindingKind::JunkFile => "Entry is hidden operating-system junk.",
            FindingKind::EmptyFile => "Entry is an empty file.",
            FindingKind::DuplicateBlob => "Entry has the same content as an earlier entry.",
            FindingKind::SizeMismatch => {
                "Entry data size differs from the size declared in the header."
            }
            FindingKind::ChecksumMismatch => {
                "Entry data CRC32 differs from the CRC32 declared in the header."
            }
            FindingKind::LocalHeaderMismatch => {
                "Entry local file header does not match the central directory."
            }
            FindingKind::EntryReadError => "Entry data could not be read.",
            FindingKind::EncryptedEntry => "Entry is encrypted and cannot be inspected.",
        }
    }
}

/// One result from a check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub kind: FindingKind,
    pub severity: Severity,
    /// Entry path, pattern, or archive-level value. `None` means the whole archive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub message: String,
}

impl Finding {
    /// Build a finding and use the default severity for its kind.
    pub fn new(kind: FindingKind, path: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            kind,
            severity: kind.default_severity(),
            path: path.map(str::to_string),
            message: message.into(),
        }
    }
}

/// A group of entries that have identical content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub blake3: String,
    /// Present only when inspection was asked to compute SHA-256.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Size of one copy of the content, in bytes.
    pub size: u64,
    /// Paths in archive order. The first path is the copy that repair keeps.
    pub paths: Vec<String>,
    /// Bytes that would be saved by keeping one copy.
    pub wasted_bytes: u64,
}

/// The full result of `packlint check`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveReport {
    pub archive: String,
    pub archive_bytes: u64,
    pub entry_count: usize,
    pub file_count: usize,
    pub directory_count: usize,
    pub total_uncompressed_bytes: u64,
    pub total_compressed_bytes: u64,
    pub expansion_ratio: f64,
    pub duplicate_groups: Vec<DuplicateGroup>,
    pub wasted_bytes: u64,
    pub findings: Vec<Finding>,
    pub error_count: usize,
    pub warning_count: usize,
    /// True when there are no error findings. The CLI also applies `--strict`.
    pub passed: bool,
}

/// One entry that `repair` removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovedEntry {
    pub path: String,
    pub reason: String,
    pub bytes: u64,
}

/// One entry that `repair` dropped because an earlier entry has the same content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeduplicatedEntry {
    pub path: String,
    pub kept_path: String,
    pub blake3: String,
    pub bytes: u64,
}

/// The change manifest produced by `packlint repair`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairPlan {
    pub input: String,
    pub output: String,
    pub dry_run: bool,
    /// Entry paths written to the output, in archive order.
    pub kept: Vec<String>,
    pub removed: Vec<RemovedEntry>,
    pub deduplicated: Vec<DeduplicatedEntry>,
    pub kept_bytes: u64,
    pub removed_bytes: u64,
    pub deduplicated_bytes: u64,
}
