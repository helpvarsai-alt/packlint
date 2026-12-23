//! Text and SARIF rendering for reports and statistics.

use serde_json::{json, Value};

use crate::model::{ArchiveReport, FindingKind};
use crate::stats::ArchiveStats;

/// Format a byte count with binary units, for example `1.5 MiB`.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Escape control characters, backslashes, and invisible format characters for
/// single-line terminal output. Printable non-ASCII text stays readable.
pub fn escape_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            other if other.is_control() || is_invisible_format_char(other) => {
                out.push_str(&format!("\\u{{{:x}}}", other as u32))
            }
            other => out.push(other),
        }
    }
    out
}

fn is_invisible_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

/// Percent-encode a path into a relative URI reference for SARIF.
///
/// Keeps unreserved ASCII characters and `/`; encodes everything else as UTF-8
/// bytes, so spaces, `#`, `%`, backslashes, control characters, and non-ASCII
/// characters produce a valid RFC 3986 URI reference.
pub fn uri_reference(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/');
        if allowed {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn count_label(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("{count} {singular}")
    } else {
        format!("{count} {plural}")
    }
}

/// Render a check report for the terminal. `strict` marks a warning-only result as FAIL.
pub fn render_text(report: &ArchiveReport, strict: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Archive: {} ({}, {}, {})\n",
        escape_text(&report.archive),
        human_bytes(report.archive_bytes),
        count_label(report.entry_count, "entry", "entries"),
        count_label(report.file_count, "file", "files"),
    ));
    out.push_str(&format!(
        "Sizes: {} uncompressed / {} compressed (ratio {:.1}x)\n",
        human_bytes(report.total_uncompressed_bytes),
        human_bytes(report.total_compressed_bytes),
        report.expansion_ratio,
    ));
    if !report.duplicate_groups.is_empty() {
        out.push_str(&format!(
            "Duplicates: {}, {} wasted\n",
            count_label(report.duplicate_groups.len(), "group", "groups"),
            human_bytes(report.wasted_bytes),
        ));
    }
    out.push_str(&format!(
        "Result: {} ({}, {})",
        if report.passed { "PASS" } else { "FAIL" },
        count_label(report.error_count, "error", "errors"),
        count_label(report.warning_count, "warning", "warnings"),
    ));
    if strict && report.error_count == 0 && report.warning_count > 0 {
        out.push_str("; strict mode treats warnings as errors");
    }
    out.push('\n');

    if report.findings.is_empty() {
        out.push_str("Findings: none\n");
    } else {
        out.push_str("Findings:\n");
        for finding in &report.findings {
            out.push_str(&format!(
                "  {:<7} [{}] {}: {}\n",
                finding.severity.as_str(),
                finding.kind.as_str(),
                escape_text(finding.path.as_deref().unwrap_or("<archive>")),
                escape_text(&finding.message),
            ));
        }
    }
    out
}

/// Build a SARIF 2.1.0 document for a check report.
pub fn render_sarif(report: &ArchiveReport) -> Value {
    let mut kinds: Vec<FindingKind> = report.findings.iter().map(|f| f.kind).collect();
    kinds.sort();
    kinds.dedup();

    let rules: Vec<Value> = kinds
        .iter()
        .map(|kind| {
            json!({
                "id": kind.as_str(),
                "shortDescription": {"text": kind.description()},
                "defaultConfiguration": {"level": kind.default_severity().sarif_level()},
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|finding| {
            let mut location = json!({
                "physicalLocation": {
                    "artifactLocation": {"uri": uri_reference(&report.archive)}
                }
            });
            if let Some(path) = &finding.path {
                location["logicalLocations"] = json!([{"fullyQualifiedName": path}]);
            }
            json!({
                "ruleId": finding.kind.as_str(),
                "level": finding.severity.sarif_level(),
                "message": {"text": finding.message},
                "locations": [location],
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "packlint",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules,
                }
            },
            "results": results,
        }]
    })
}

/// Render archive statistics for the terminal.
pub fn render_stats_text(stats: &ArchiveStats) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Archive: {} ({}, {}, {})\n",
        escape_text(&stats.archive),
        human_bytes(stats.archive_bytes),
        count_label(stats.entry_count, "entry", "entries"),
        count_label(stats.directory_count, "directory", "directories"),
    ));
    out.push_str(&format!(
        "Sizes: {} uncompressed / {} compressed (ratio {:.1}x)\n",
        human_bytes(stats.total_uncompressed_bytes),
        human_bytes(stats.total_compressed_bytes),
        stats.expansion_ratio,
    ));
    out.push_str(&format!(
        "Files: {} ({} empty, {} junk)\n",
        stats.file_count, stats.empty_files, stats.junk_files,
    ));
    out.push_str(&format!(
        "Duplicates: {}, {}, {} wasted\n",
        count_label(stats.duplicate_groups, "group", "groups"),
        count_label(stats.duplicate_files, "extra file", "extra files"),
        human_bytes(stats.wasted_bytes),
    ));

    out.push_str(&format!(
        "Largest entries (top {}):\n",
        stats.top_entries.len()
    ));
    if stats.top_entries.is_empty() {
        out.push_str("  none\n");
    }
    for (index, entry) in stats.top_entries.iter().enumerate() {
        out.push_str(&format!(
            "  {:>3}. {:>10}  {}\n",
            index + 1,
            human_bytes(entry.uncompressed_bytes),
            escape_text(&entry.path),
        ));
    }

    out.push_str("Extensions:\n");
    if stats.extensions.is_empty() {
        out.push_str("  none\n");
    }
    for ext in &stats.extensions {
        let label = if ext.extension == "(none)" {
            ext.extension.clone()
        } else {
            format!(".{}", escape_text(&ext.extension))
        };
        out.push_str(&format!(
            "  {:<11} {:>6}  {:>10}\n",
            label,
            count_label(ext.count, "file", "files"),
            human_bytes(ext.uncompressed_bytes),
        ));
    }
    out
}
