//! Core library for packlint.
//!
//! `packlint-core` inspects ZIP packs with streaming reads. It validates entry
//! paths, headers, sizes, and rule sets; finds duplicate content with BLAKE3;
//! collects statistics; and writes repaired copies atomically without changing
//! the input archive.

pub mod inspect;
pub mod model;
pub mod repair;
pub mod report;
pub mod rules;
pub mod stats;

#[cfg(any(test, feature = "test-fixtures"))]
pub mod test_zip;

#[cfg(test)]
mod tests;

pub use inspect::{
    inspect_archive, inspect_archive_with, is_junk_path, unsafe_path_reason, InspectOptions,
};
pub use model::{
    ArchiveReport, DeduplicatedEntry, DuplicateGroup, Finding, FindingKind, RemovedEntry,
    RepairPlan, Severity,
};
pub use repair::{repair, RepairOptions};
pub use report::{escape_text, human_bytes, render_sarif, render_stats_text, render_text, uri_reference};
pub use rules::{
    load_rules, parse_rule_overrides, preset, resolve_rules, CompiledRuleSet, RuleOverrides,
    RuleSet, DEFAULT_PRESET, PRESET_NAMES, TEMPLATE_TOML,
};
pub use stats::{archive_stats, ArchiveStats, ExtensionStat, StatEntry};
