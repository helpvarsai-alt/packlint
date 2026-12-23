//! Declarative rule sets: presets, TOML/JSON loading, and compiled matchers.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use globset::{Glob, GlobMatcher};
use serde::{Deserialize, Serialize};

/// Built-in preset names.
pub const PRESET_NAMES: &[&str] = &["generic", "addon-pack", "dataset"];

/// Preset used when neither the CLI nor the rules file selects one.
pub const DEFAULT_PRESET: &str = "generic";

/// Starter rules file written by `packlint init-rules`.
pub const TEMPLATE_TOML: &str = r#"# packlint ruleset. Use it with: packlint check pack.zip --rules packlint.toml
#
# Base preset: generic | addon-pack | dataset. A --preset flag on the command
# line takes priority over this value. Every field below overrides the preset.

# preset = "generic"

# Paths or glob patterns that must exist in the archive (files only).
required_files = ["manifest.json"]

# Paths or glob patterns that are rejected when present.
forbidden_globs = ["*.tmp", "*.bak", "__MACOSX/**"]

# Size limits in bytes.
max_entry_bytes = 33554432
max_total_uncompressed_bytes = 1073741824

# Maximum ratio of total declared uncompressed bytes to archive file size.
max_expansion_ratio = 100.0

# When true, paths that differ only by letter case are errors.
case_sensitive_paths = true

# File extensions that are rejected (lowercase, without the dot).
disallowed_extensions = []

# Per-extension size caps in bytes (lowercase keys, without the dot).
[media_limits]
png = 8388608
jpg = 4194304
"#;

/// A complete, resolved rule set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleSet {
    pub required_files: Vec<String>,
    pub forbidden_globs: Vec<String>,
    pub max_entry_bytes: u64,
    pub max_total_uncompressed_bytes: u64,
    pub max_expansion_ratio: f64,
    pub case_sensitive_paths: bool,
    pub disallowed_extensions: Vec<String>,
    pub media_limits: BTreeMap<String, u64>,
}

/// Fields a rules file may set. Missing fields keep the preset value.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleOverrides {
    pub preset: Option<String>,
    pub required_files: Option<Vec<String>>,
    pub forbidden_globs: Option<Vec<String>>,
    pub max_entry_bytes: Option<u64>,
    pub max_total_uncompressed_bytes: Option<u64>,
    pub max_expansion_ratio: Option<f64>,
    pub case_sensitive_paths: Option<bool>,
    pub disallowed_extensions: Option<Vec<String>>,
    pub media_limits: Option<BTreeMap<String, u64>>,
}

/// Return the built-in rule set for `name`.
pub fn preset(name: &str) -> Result<RuleSet> {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    let rules = match name {
        "generic" => RuleSet {
            required_files: Vec::new(),
            forbidden_globs: Vec::new(),
            max_entry_bytes: 100 * MIB,
            max_total_uncompressed_bytes: 2 * GIB,
            max_expansion_ratio: 100.0,
            case_sensitive_paths: true,
            disallowed_extensions: Vec::new(),
            media_limits: BTreeMap::new(),
        },
        "addon-pack" => RuleSet {
            required_files: vec!["manifest.json".to_string()],
            forbidden_globs: vec![
                "*.tmp".to_string(),
                "*.bak".to_string(),
                "*.log".to_string(),
            ],
            max_entry_bytes: 32 * MIB,
            max_total_uncompressed_bytes: GIB,
            max_expansion_ratio: 100.0,
            case_sensitive_paths: true,
            disallowed_extensions: ["exe", "dll", "bat", "cmd", "sh", "lnk"]
                .iter()
                .map(|ext| ext.to_string())
                .collect(),
            media_limits: BTreeMap::from([
                ("png".to_string(), 8 * MIB),
                ("jpg".to_string(), 4 * MIB),
                ("jpeg".to_string(), 4 * MIB),
                ("mp3".to_string(), 16 * MIB),
                ("ogg".to_string(), 16 * MIB),
                ("wav".to_string(), 16 * MIB),
            ]),
        },
        "dataset" => RuleSet {
            required_files: Vec::new(),
            forbidden_globs: vec!["*.tmp".to_string()],
            max_entry_bytes: 256 * MIB,
            max_total_uncompressed_bytes: 4 * GIB,
            max_expansion_ratio: 100.0,
            case_sensitive_paths: true,
            disallowed_extensions: Vec::new(),
            media_limits: BTreeMap::from([
                ("png".to_string(), 32 * MIB),
                ("jpg".to_string(), 32 * MIB),
                ("jpeg".to_string(), 32 * MIB),
            ]),
        },
        other => bail!(
            "unknown preset `{other}` (available: {})",
            PRESET_NAMES.join(", ")
        ),
    };
    Ok(rules)
}

/// Overlay `overrides` onto a preset and validate the result.
pub fn resolve_rules(cli_preset: Option<&str>, overrides: Option<RuleOverrides>) -> Result<RuleSet> {
    let base_name = cli_preset
        .or_else(|| overrides.as_ref().and_then(|o| o.preset.as_deref()))
        .unwrap_or(DEFAULT_PRESET);
    let mut rules = preset(base_name)?;

    if let Some(o) = overrides {
        if let Some(v) = o.required_files {
            rules.required_files = v;
        }
        if let Some(v) = o.forbidden_globs {
            rules.forbidden_globs = v;
        }
        if let Some(v) = o.max_entry_bytes {
            rules.max_entry_bytes = v;
        }
        if let Some(v) = o.max_total_uncompressed_bytes {
            rules.max_total_uncompressed_bytes = v;
        }
        if let Some(v) = o.max_expansion_ratio {
            rules.max_expansion_ratio = v;
        }
        if let Some(v) = o.case_sensitive_paths {
            rules.case_sensitive_paths = v;
        }
        if let Some(v) = o.disallowed_extensions {
            rules.disallowed_extensions = v;
        }
        if let Some(v) = o.media_limits {
            // Normalize keys before merging so `.PNG` overrides the preset's `png`.
            rules.media_limits.extend(
                v.into_iter()
                    .map(|(key, value)| (normalize_extension(&key), value)),
            );
        }
    }

    normalize(&mut rules);
    validate(&rules)?;
    Ok(rules)
}

/// Parse rules text as TOML, or as JSON when `is_json` is true.
pub fn parse_rule_overrides(text: &str, is_json: bool) -> Result<RuleOverrides> {
    if is_json {
        serde_json::from_str(text).context("invalid JSON ruleset")
    } else {
        toml::from_str(text).context("invalid TOML ruleset")
    }
}

/// Read a rules file. Files ending in `.json` are parsed as JSON; all others as TOML.
pub fn load_rule_overrides(path: &Path) -> Result<RuleOverrides> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("cannot read rules file `{}`", path.display()))?;
    let is_json = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    parse_rule_overrides(&text, is_json)
        .with_context(|| format!("cannot parse rules file `{}`", path.display()))
}

/// Resolve rules from an optional rules file and an optional CLI preset, then compile them.
pub fn load_rules(path: Option<&Path>, cli_preset: Option<&str>) -> Result<CompiledRuleSet> {
    let overrides = match path {
        Some(path) => Some(load_rule_overrides(path)?),
        None => None,
    };
    let rules = resolve_rules(cli_preset, overrides)?;
    CompiledRuleSet::compile(rules)
}

fn normalize_extension(raw: &str) -> String {
    raw.trim().trim_start_matches('.').to_ascii_lowercase()
}

fn normalize(rules: &mut RuleSet) {
    rules.media_limits = rules
        .media_limits
        .iter()
        .map(|(key, value)| (normalize_extension(key), *value))
        .filter(|(key, _)| !key.is_empty())
        .collect();
    rules.disallowed_extensions = rules
        .disallowed_extensions
        .iter()
        .map(|ext| normalize_extension(ext))
        .filter(|ext| !ext.is_empty())
        .collect();
    rules.disallowed_extensions.sort();
    rules.disallowed_extensions.dedup();
}

fn validate(rules: &RuleSet) -> Result<()> {
    if !rules.max_expansion_ratio.is_finite() || rules.max_expansion_ratio <= 0.0 {
        bail!("max_expansion_ratio must be a positive number");
    }
    Ok(())
}

fn compile_globs(field: &str, patterns: &[String]) -> Result<Vec<(String, GlobMatcher)>> {
    patterns
        .iter()
        .map(|pattern| {
            let glob = Glob::new(pattern)
                .map_err(|err| anyhow::anyhow!("invalid glob in {field}: `{pattern}`: {err}"))?;
            Ok((pattern.clone(), glob.compile_matcher()))
        })
        .collect()
}

/// A rule set with precompiled glob matchers, ready for inspection.
#[derive(Debug, Clone)]
pub struct CompiledRuleSet {
    rules: RuleSet,
    required: Vec<(String, GlobMatcher)>,
    forbidden: Vec<(String, GlobMatcher)>,
    disallowed_extensions: HashSet<String>,
}

impl CompiledRuleSet {
    /// Normalize, validate, and compile `rules`.
    pub fn compile(mut rules: RuleSet) -> Result<Self> {
        normalize(&mut rules);
        validate(&rules)?;
        let required = compile_globs("required_files", &rules.required_files)?;
        let forbidden = compile_globs("forbidden_globs", &rules.forbidden_globs)?;
        let disallowed_extensions = rules.disallowed_extensions.iter().cloned().collect();
        Ok(Self {
            rules,
            required,
            forbidden,
            disallowed_extensions,
        })
    }

    /// The resolved rule values.
    pub fn config(&self) -> &RuleSet {
        &self.rules
    }

    /// Required patterns paired with their matchers.
    pub fn required_patterns(&self) -> &[(String, GlobMatcher)] {
        &self.required
    }

    /// Return the first forbidden pattern that matches `path`.
    pub fn forbidden_pattern(&self, path: &str) -> Option<&str> {
        self.forbidden
            .iter()
            .find(|(_, matcher)| matcher.is_match(path))
            .map(|(pattern, _)| pattern.as_str())
    }

    /// True when `extension` (lowercase, no dot) is disallowed.
    pub fn is_disallowed_extension(&self, extension: &str) -> bool {
        self.disallowed_extensions.contains(extension)
    }
}
