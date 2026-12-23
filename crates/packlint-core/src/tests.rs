use std::fs;
use std::io::Read;
use std::path::PathBuf;

use tempfile::TempDir;
use zip::ZipArchive;

use crate::inspect::{inspect_archive, inspect_archive_with, InspectOptions};
use crate::model::{
    ArchiveReport, DeduplicatedEntry, Finding, FindingKind, RemovedEntry, Severity,
};
use crate::repair::{repair, RepairOptions};
use crate::report::{human_bytes, render_sarif, render_stats_text, render_text};
use crate::rules::{
    load_rules, parse_rule_overrides, preset, resolve_rules, CompiledRuleSet, RuleSet,
    TEMPLATE_TOML,
};
use crate::stats::archive_stats;
use crate::test_zip::{build_raw_zip, write_zip_file, RawEntry};

fn rules_with(edit: impl FnOnce(&mut RuleSet)) -> CompiledRuleSet {
    let mut rules = resolve_rules(Some("generic"), None).unwrap();
    edit(&mut rules);
    CompiledRuleSet::compile(rules).unwrap()
}

fn compile(rules: RuleSet) -> CompiledRuleSet {
    CompiledRuleSet::compile(rules).unwrap()
}

fn write_raw(dir: &TempDir, file_name: &str, entries: &[RawEntry]) -> PathBuf {
    let path = dir.path().join(file_name);
    fs::write(&path, build_raw_zip(entries)).unwrap();
    path
}

fn inspect_raw(dir: &TempDir, entries: &[RawEntry]) -> ArchiveReport {
    let path = write_raw(dir, "test.zip", entries);
    inspect_archive(&path, &compile(resolve_rules(Some("generic"), None).unwrap())).unwrap()
}

fn findings_of(report: &ArchiveReport, kind: FindingKind) -> Vec<&Finding> {
    report
        .findings
        .iter()
        .filter(|finding| finding.kind == kind)
        .collect()
}

fn has_kind(report: &ArchiveReport, kind: FindingKind) -> bool {
    report.findings.iter().any(|finding| finding.kind == kind)
}

fn data_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn valid_pack_passes() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("valid.zip");
    write_zip_file(
        &archive,
        &[
            ("manifest.json", br#"{"id":"demo","version":"1.0.0"}"#),
            ("textures/a.png", b"png-data-one"),
            ("textures/b.png", b"png-data-two"),
            ("README.md", b"# Demo pack"),
        ],
    )
    .unwrap();

    let rules = compile(resolve_rules(Some("addon-pack"), None).unwrap());
    let report = inspect_archive(&archive, &rules).unwrap();

    assert_eq!(report.entry_count, 4);
    assert_eq!(report.file_count, 4);
    assert_eq!(report.directory_count, 0);
    assert_eq!(report.error_count, 0);
    assert_eq!(report.warning_count, 0, "{:?}", report.findings);
    assert!(report.passed);
    assert!(report.findings.is_empty());
    assert!(report.duplicate_groups.is_empty());
    assert!(report.archive_bytes > 0);
}

#[test]
fn zip_slip_variants_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    let report = inspect_raw(
        &dir,
        &[
            RawEntry::file("../evil.txt", b"a"),
            RawEntry::file("/abs.txt", b"b"),
            RawEntry::file("C:/drive.txt", b"c"),
            RawEntry::file("dir\\..\\evil.txt", b"d"),
            RawEntry::file("a/../b.txt", b"e"),
            RawEntry::file("\\\\server\\share.txt", b"f"),
            RawEntry::file("safe/ok.txt", b"g"),
        ],
    );

    let unsafe_findings = findings_of(&report, FindingKind::PathTraversal);
    assert_eq!(unsafe_findings.len(), 6);
    assert_eq!(report.error_count, 6);
    assert!(!report.passed);
    assert!(!unsafe_findings
        .iter()
        .any(|finding| finding.path.as_deref() == Some("safe/ok.txt")));

    let messages: Vec<&str> = unsafe_findings
        .iter()
        .map(|finding| finding.message.as_str())
        .collect();
    assert!(messages.iter().any(|m| m.contains("`..` component")));
    assert!(messages.iter().any(|m| m.contains("starts with `/`")));
    assert!(messages.iter().any(|m| m.contains("drive prefix")));
    assert!(messages.iter().any(|m| m.contains("backslash")));
}

#[test]
fn case_collision_is_error_unless_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let entries = [
        RawEntry::file("Textures/A.png", b"one"),
        RawEntry::file("textures/a.png", b"two"),
    ];

    let report = inspect_raw(&dir, &entries);
    let collisions = findings_of(&report, FindingKind::CaseCollision);
    assert_eq!(collisions.len(), 1);
    assert_eq!(collisions[0].path.as_deref(), Some("textures/a.png"));
    assert_eq!(collisions[0].severity, Severity::Error);
    assert!(collisions[0].message.contains("Textures/A.png"));
    assert_eq!(report.error_count, 1);

    let rules = rules_with(|rules| rules.case_sensitive_paths = false);
    let path = write_raw(&dir, "case.zip", &entries);
    let report = inspect_archive(&path, &rules).unwrap();
    assert!(!has_kind(&report, FindingKind::CaseCollision));
    assert_eq!(report.error_count, 0);
    assert!(report.passed);
}

#[test]
fn duplicate_entry_name_and_duplicate_blob() {
    let dir = tempfile::tempdir().unwrap();
    let report = inspect_raw(
        &dir,
        &[
            RawEntry::file("a.txt", b"same"),
            RawEntry::file("a.txt", b"same"),
        ],
    );

    let duplicate_names = findings_of(&report, FindingKind::DuplicateEntryName);
    assert_eq!(duplicate_names.len(), 1);
    assert_eq!(duplicate_names[0].path.as_deref(), Some("a.txt"));
    assert_eq!(duplicate_names[0].severity, Severity::Error);
    assert_eq!(report.entry_count, 2);
    assert_eq!(report.error_count, 1);
    assert!(!report.passed);
}

#[test]
fn identical_content_with_different_names_is_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    let report = inspect_raw(
        &dir,
        &[
            RawEntry::file("one.bin", b"1234567890"),
            RawEntry::file("two.bin", b"1234567890"),
            RawEntry::file("three.bin", b"1234567890"),
            RawEntry::file("other.bin", b"different"),
        ],
    );

    assert_eq!(report.error_count, 0);
    assert_eq!(report.warning_count, 2);
    assert!(report.passed);
    assert_eq!(report.duplicate_groups.len(), 1);
    let group = &report.duplicate_groups[0];
    assert_eq!(group.size, 10);
    assert_eq!(group.wasted_bytes, 20);
    assert_eq!(
        group.paths,
        vec![
            "one.bin".to_string(),
            "two.bin".to_string(),
            "three.bin".to_string()
        ]
    );
    assert!(group.sha256.is_none());
    let duplicate = findings_of(&report, FindingKind::DuplicateBlob);
    assert!(duplicate
        .iter()
        .all(|finding| finding.severity == Severity::Warning));
}

#[test]
fn sha256_is_optional() {
    let dir = tempfile::tempdir().unwrap();
    let entries = [
        RawEntry::file("a.txt", b"hello"),
        RawEntry::file("b.txt", b"hello"),
    ];
    let path = write_raw(&dir, "hash.zip", &entries);
    let rules = compile(resolve_rules(Some("generic"), None).unwrap());

    let report =
        inspect_archive_with(&path, &rules, &InspectOptions { sha256: true }).unwrap();
    let group = &report.duplicate_groups[0];
    assert_eq!(
        group.blake3,
        blake3::hash(b"hello").to_hex().to_string()
    );
    assert_eq!(group.sha256.as_deref(), Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"));
}

#[test]
fn symlink_and_special_files() {
    let dir = tempfile::tempdir().unwrap();
    let report = inspect_raw(
        &dir,
        &[
            RawEntry::symlink("link", "target"),
            RawEntry::file("device", b"x").with_external_attrs(0o010644 << 16),
            RawEntry::file("normal.txt", b"ok").with_external_attrs(0o100644 << 16),
        ],
    );

    let symlinks = findings_of(&report, FindingKind::SymlinkEntry);
    assert_eq!(symlinks.len(), 1);
    assert_eq!(symlinks[0].path.as_deref(), Some("link"));
    assert_eq!(symlinks[0].severity, Severity::Error);

    let special = findings_of(&report, FindingKind::SpecialFileEntry);
    assert_eq!(special.len(), 1);
    assert_eq!(special[0].path.as_deref(), Some("device"));
    assert_eq!(special[0].severity, Severity::Warning);
    assert_eq!(report.error_count, 1);
    assert_eq!(report.warning_count, 1);
}

#[test]
fn junk_and_empty_files_warn() {
    let dir = tempfile::tempdir().unwrap();
    let report = inspect_raw(
        &dir,
        &[
            RawEntry::file(".DS_Store", b"one"),
            RawEntry::file("sub/Thumbs.db", b"two"),
            RawEntry::file("__MACOSX/meta.txt", b"three"),
            RawEntry::file("empty.txt", b""),
            RawEntry::file("ok.txt", b"hello"),
        ],
    );

    assert_eq!(report.error_count, 0);
    assert_eq!(findings_of(&report, FindingKind::JunkFile).len(), 3);
    assert_eq!(findings_of(&report, FindingKind::EmptyFile).len(), 1);
    assert_eq!(report.warning_count, 4);
    assert!(report.passed);
}

#[test]
fn junk_path_detection() {
    for junk in [
        ".DS_Store",
        "textures/.DS_Store",
        "Thumbs.db",
        "a/b/Thumbs.db",
        "desktop.ini",
        "__MACOSX/",
        "__MACOSX/meta.txt",
        ".Spotlight-V100/index",
    ] {
        assert!(crate::is_junk_path(junk), "{junk} should be junk");
    }
    for fine in ["photo.png", "thumbs.db.bak", "notes.txt", "a/desktop.ini.txt"] {
        assert!(!crate::is_junk_path(fine), "{fine} should not be junk");
    }
}

#[test]
fn size_media_and_total_limits() {
    let dir = tempfile::tempdir().unwrap();
    let entries = [
        RawEntry::file("big.bin", &[7u8; 20]),
        RawEntry::file("big.png", &[7u8; 8]),
        RawEntry::file("ok.png", &[7u8; 3]),
    ];
    let path = write_raw(&dir, "limits.zip", &entries);
    let rules = rules_with(|rules| {
        rules.max_entry_bytes = 10;
        rules.max_total_uncompressed_bytes = 25;
        rules.media_limits.insert("png".to_string(), 4);
    });
    let report = inspect_archive(&path, &rules).unwrap();

    let too_large = findings_of(&report, FindingKind::EntryTooLarge);
    assert_eq!(too_large.len(), 1);
    assert_eq!(too_large[0].path.as_deref(), Some("big.bin"));

    let media = findings_of(&report, FindingKind::MediaLimitExceeded);
    assert_eq!(media.len(), 1);
    assert_eq!(media[0].path.as_deref(), Some("big.png"));

    let total = findings_of(&report, FindingKind::TotalUncompressedTooLarge);
    assert_eq!(total.len(), 1);
    assert_eq!(total[0].path, None);

    assert_eq!(report.error_count, 3);
    assert!(!report.passed);
}

#[test]
fn expansion_ratio_limit() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("bomb.zip");
    let zeros = vec![0u8; 200_000];
    write_zip_file(&archive, &[("zeros.bin", zeros.as_slice())]).unwrap();

    let rules = compile(resolve_rules(Some("generic"), None).unwrap());
    let report = inspect_archive(&archive, &rules).unwrap();
    assert!(report.expansion_ratio > 100.0);
    let ratio = findings_of(&report, FindingKind::ExpansionRatioExceeded);
    assert_eq!(ratio.len(), 1);
    assert_eq!(ratio[0].path, None);

    let relaxed = rules_with(|rules| rules.max_expansion_ratio = 100_000.0);
    let report = inspect_archive(&archive, &relaxed).unwrap();
    assert!(!has_kind(&report, FindingKind::ExpansionRatioExceeded));
    assert_eq!(report.error_count, 0);
}

#[test]
fn missing_required_and_forbidden_and_disallowed() {
    let dir = tempfile::tempdir().unwrap();
    let entries = [
        RawEntry::file("assets/a.txt", b"a"),
        RawEntry::file("cache/x.tmp", b"b"),
        RawEntry::file("secret/key.txt", b"c"),
        RawEntry::file("run.exe", b"d"),
        RawEntry::file("fine.txt", b"e"),
    ];
    let path = write_raw(&dir, "rules.zip", &entries);
    let rules = rules_with(|rules| {
        rules.required_files = vec!["manifest.json".into(), "assets/**".into()];
        rules.forbidden_globs = vec!["*.tmp".into(), "secret/*".into()];
        rules.disallowed_extensions = vec!["EXE".into()];
    });
    let report = inspect_archive(&path, &rules).unwrap();

    let missing = findings_of(&report, FindingKind::MissingRequiredFile);
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].path.as_deref(), Some("manifest.json"));

    let forbidden = findings_of(&report, FindingKind::ForbiddenPath);
    assert_eq!(forbidden.len(), 2);
    assert!(forbidden
        .iter()
        .any(|finding| finding.path.as_deref() == Some("cache/x.tmp")
            && finding.message.contains("*.tmp")));
    assert!(forbidden
        .iter()
        .any(|finding| finding.path.as_deref() == Some("secret/key.txt")
            && finding.message.contains("secret/*")));

    let disallowed = findings_of(&report, FindingKind::DisallowedExtension);
    assert_eq!(disallowed.len(), 1);
    assert_eq!(disallowed[0].path.as_deref(), Some("run.exe"));
    assert_eq!(report.error_count, 4);
}

#[test]
fn checksum_mismatch_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let report = inspect_raw(
        &dir,
        &[
            RawEntry::file("bad.txt", b"hello").with_crc(0xdead_beef),
            RawEntry::file("good.txt", b"hello world"),
        ],
    );

    let checksum = findings_of(&report, FindingKind::ChecksumMismatch);
    assert_eq!(checksum.len(), 1, "{:?}", report.findings);
    assert_eq!(checksum[0].path.as_deref(), Some("bad.txt"));
    assert_eq!(checksum[0].severity, Severity::Error);
    assert!(!report.passed);
    // The bad entry is not grouped as a duplicate even though its bytes match nothing.
    assert!(report.duplicate_groups.is_empty());
}

#[test]
fn local_header_mismatch_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let report = inspect_raw(
        &dir,
        &[
            RawEntry::file("good.txt", b"hi").with_local_name("other.txt"),
            RawEntry::file("fine.txt", b"ok"),
        ],
    );

    let mismatch = findings_of(&report, FindingKind::LocalHeaderMismatch);
    assert_eq!(mismatch.len(), 1, "{:?}", report.findings);
    assert_eq!(mismatch[0].path.as_deref(), Some("good.txt"));
    assert!(mismatch[0].message.contains("other.txt"));
    assert_eq!(report.error_count, 1);
}

#[test]
fn size_mismatch_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let report = inspect_raw(
        &dir,
        &[RawEntry::file("short.txt", b"abc").with_declared_size(10)],
    );

    assert!(
        has_kind(&report, FindingKind::SizeMismatch),
        "expected a size mismatch, got {:?}",
        report.findings
    );
    assert_eq!(report.error_count, 1, "{:?}", report.findings);
}

#[test]
fn unreadable_archive_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("broken.zip");
    fs::write(&archive, b"this is not a zip archive").unwrap();
    let rules = compile(resolve_rules(Some("generic"), None).unwrap());

    assert!(inspect_archive(&archive, &rules).is_err());
    assert!(archive_stats(&archive, 5).is_err());
    assert!(inspect_archive(&dir.path().join("missing.zip"), &rules).is_err());
}

#[test]
fn presets_have_expected_values() {
    let generic = preset("generic").unwrap();
    assert!(generic.required_files.is_empty());
    assert_eq!(generic.max_expansion_ratio, 100.0);
    assert!(generic.case_sensitive_paths);

    let addon = preset("addon-pack").unwrap();
    assert_eq!(addon.required_files, vec!["manifest.json".to_string()]);
    assert!(addon.disallowed_extensions.contains(&"exe".to_string()));
    assert_eq!(addon.media_limits.get("png"), Some(&(8 * 1024 * 1024)));
    assert!(addon.forbidden_globs.contains(&"*.tmp".to_string()));

    let dataset = preset("dataset").unwrap();
    assert!(dataset.required_files.is_empty());
    assert_eq!(dataset.max_entry_bytes, 256 * 1024 * 1024);
    assert_eq!(dataset.media_limits.get("jpg"), Some(&(32 * 1024 * 1024)));

    let err = preset("nope").unwrap_err().to_string();
    assert!(err.contains("unknown preset `nope`"));
    assert!(err.contains("generic, addon-pack, dataset"));
}

#[test]
fn rules_overlay_preset_and_merge_media_limits() {
    let overrides = parse_rule_overrides(
        "preset = \"dataset\"\nmax_entry_bytes = 5\n[media_limits]\n\".PNG\" = 7\n",
        false,
    )
    .unwrap();
    // The CLI preset wins over the preset named in the file.
    let rules = resolve_rules(Some("addon-pack"), Some(overrides)).unwrap();

    assert_eq!(rules.max_entry_bytes, 5);
    assert_eq!(rules.required_files, vec!["manifest.json".to_string()]);
    assert_eq!(rules.media_limits.get("png"), Some(&7));
    assert_eq!(rules.media_limits.get("jpg"), Some(&(4 * 1024 * 1024)));
    assert!(rules.disallowed_extensions.contains(&"exe".to_string()));

    let overrides = parse_rule_overrides("preset = \"dataset\"\n", false).unwrap();
    let rules = resolve_rules(None, Some(overrides)).unwrap();
    assert_eq!(rules.max_entry_bytes, 256 * 1024 * 1024);
    assert!(rules.required_files.is_empty());

    let rules = resolve_rules(None, None).unwrap();
    assert_eq!(rules, preset("generic").unwrap());
}

#[test]
fn rules_files_toml_and_json() {
    let dir = tempfile::tempdir().unwrap();

    let toml_path = dir.path().join("packlint.toml");
    fs::write(&toml_path, "required_files = [\"data.csv\"]\ncase_sensitive_paths = false\n")
        .unwrap();
    let compiled = load_rules(Some(&toml_path), None).unwrap();
    assert_eq!(compiled.config().required_files, vec!["data.csv".to_string()]);
    assert!(!compiled.config().case_sensitive_paths);

    let json_path = dir.path().join("rules.json");
    fs::write(&json_path, r#"{"required_files":["x.txt"],"max_entry_bytes":42}"#).unwrap();
    let compiled = load_rules(Some(&json_path), Some("dataset")).unwrap();
    assert_eq!(compiled.config().required_files, vec!["x.txt".to_string()]);
    assert_eq!(compiled.config().max_entry_bytes, 42);
    assert_eq!(
        compiled.config().max_total_uncompressed_bytes,
        4 * 1024 * 1024 * 1024
    );
}

#[test]
fn invalid_rules_are_rejected() {
    assert!(parse_rule_overrides("bogus_field = 1\n", false).is_err());
    assert!(load_rules(Some(std::path::Path::new("/no/such/rules.toml")), None).is_err());

    let mut rules = resolve_rules(Some("generic"), None).unwrap();
    rules.forbidden_globs = vec!["[".into()];
    let err = CompiledRuleSet::compile(rules).unwrap_err().to_string();
    assert!(err.contains("invalid glob"));

    let overrides = parse_rule_overrides("max_expansion_ratio = nan\n", false).unwrap();
    assert!(resolve_rules(None, Some(overrides)).is_err());
}

#[test]
fn template_rules_parse_and_resolve() {
    let overrides = parse_rule_overrides(TEMPLATE_TOML, false).unwrap();
    let rules = resolve_rules(None, Some(overrides)).unwrap();
    assert_eq!(rules.required_files, vec!["manifest.json".to_string()]);
    assert_eq!(rules.max_entry_bytes, 33_554_432);
    assert_eq!(rules.media_limits.get("png"), Some(&8_388_608));
    assert_eq!(rules.media_limits.get("jpg"), Some(&4_194_304));
    assert!(rules.media_limits.get("jpeg").is_none());
    CompiledRuleSet::compile(rules).unwrap();
}

#[test]
fn stats_aggregate_sizes_extensions_and_duplicates() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_raw(
        &dir,
        "stats.zip",
        &[
            RawEntry::file("a.txt", b"hello"),
            RawEntry::file("dir/b.txt", b"hello"),
            RawEntry::file("empty.txt", b""),
            RawEntry::file(".DS_Store", b"junkdata"),
            RawEntry::dir("dir"),
            RawEntry::file("pic.png", b"abc"),
        ],
    );
    let stats = archive_stats(&path, 2).unwrap();

    assert_eq!(stats.entry_count, 6);
    assert_eq!(stats.file_count, 5);
    assert_eq!(stats.directory_count, 1);
    assert_eq!(stats.total_uncompressed_bytes, 21);
    assert_eq!(stats.duplicate_groups, 1);
    assert_eq!(stats.duplicate_files, 1);
    assert_eq!(stats.wasted_bytes, 5);
    assert_eq!(stats.empty_files, 1);
    assert_eq!(stats.junk_files, 1);

    let top: Vec<&str> = stats
        .top_entries
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(top, vec![".DS_Store", "a.txt"]);
    assert_eq!(stats.top_entries[0].uncompressed_bytes, 8);

    let extensions: Vec<(&str, usize, u64)> = stats
        .extensions
        .iter()
        .map(|ext| (ext.extension.as_str(), ext.count, ext.uncompressed_bytes))
        .collect();
    assert_eq!(
        extensions,
        vec![("txt", 3, 10), ("(none)", 1, 8), ("png", 1, 3)]
    );

    let text = render_stats_text(&stats);
    assert!(text.contains("Duplicates: 1 group, 1 extra file, 5 B wasted"));
    assert!(text.contains("Largest entries (top 2):"));
    assert!(text.contains(".DS_Store"));
}

#[test]
fn report_text_and_sarif() {
    let dir = tempfile::tempdir().unwrap();
    let report = inspect_raw(
        &dir,
        &[
            RawEntry::file("../evil.txt", b"same"),
            RawEntry::file("copy1.txt", b"dup"),
            RawEntry::file("copy2.txt", b"dup"),
        ],
    );

    let text = render_text(&report, false);
    assert!(text.contains("Result: FAIL (1 error, 1 warning)"));
    assert!(text.contains("[path_traversal] ../evil.txt: unsafe path"));
    assert!(text.contains("[duplicate_blob] copy2.txt"));

    let mut strict_report = report.clone();
    strict_report.findings.retain(|f| f.kind != FindingKind::PathTraversal);
    strict_report.error_count = 0;
    strict_report.passed = false;
    let text = render_text(&strict_report, true);
    assert!(text.contains("strict mode treats warnings as errors"));

    let sarif = render_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "packlint");
    assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 2);
    assert_eq!(run["tool"]["driver"]["rules"][0]["id"], "path_traversal");
    assert_eq!(run["results"].as_array().unwrap().len(), 2);
    assert_eq!(run["results"][0]["ruleId"], "path_traversal");
    assert_eq!(run["results"][0]["level"], "error");
    assert_eq!(
        run["results"][0]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
        "../evil.txt"
    );
    assert_eq!(run["results"][1]["ruleId"], "duplicate_blob");
    assert_eq!(run["results"][1]["level"], "warning");
}

#[test]
fn human_bytes_formatting() {
    assert_eq!(human_bytes(0), "0 B");
    assert_eq!(human_bytes(1023), "1023 B");
    assert_eq!(human_bytes(1024), "1.0 KiB");
    assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
    assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
}

fn read_zip_entries(path: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let file = fs::File::open(path).unwrap();
    let mut archive = ZipArchive::new(file).unwrap();
    let mut entries = Vec::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).unwrap();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        entries.push((entry.name().to_string(), data));
    }
    entries
}

fn repair_fixture(dir: &TempDir) -> PathBuf {
    write_raw(
        dir,
        "in.zip",
        &[
            RawEntry::dir("textures"),
            RawEntry::file(".DS_Store", b"junk-bytes"),
            RawEntry::file("textures/a.bin", b"same-content"),
            RawEntry::file("textures/copy.bin", b"same-content"),
            RawEntry::file("readme.txt", b"hello"),
        ],
    )
}

#[test]
fn repair_strips_junk_and_dedupes_without_touching_input() {
    let dir = tempfile::tempdir().unwrap();
    let input = repair_fixture(&dir);
    let input_bytes = fs::read(&input).unwrap();
    let output = dir.path().join("out.zip");

    let plan = repair(
        &input,
        &output,
        &RepairOptions {
            strip_junk: true,
            dedupe: true,
            dry_run: false,
        },
    )
    .unwrap();

    assert_eq!(
        plan.kept,
        vec![
            "textures/".to_string(),
            "textures/a.bin".to_string(),
            "readme.txt".to_string()
        ]
    );
    assert_eq!(
        plan.removed,
        vec![RemovedEntry {
            path: ".DS_Store".to_string(),
            reason: "junk".to_string(),
            bytes: 10,
        }]
    );
    assert_eq!(
        plan.deduplicated,
        vec![DeduplicatedEntry {
            path: "textures/copy.bin".to_string(),
            kept_path: "textures/a.bin".to_string(),
            blake3: blake3::hash(b"same-content").to_hex().to_string(),
            bytes: 12,
        }]
    );
    assert_eq!(plan.kept_bytes, 17);
    assert_eq!(plan.removed_bytes, 10);
    assert_eq!(plan.deduplicated_bytes, 12);
    assert!(!plan.dry_run);

    // The input archive is unchanged.
    assert_eq!(fs::read(&input).unwrap(), input_bytes);

    // No temporary files stay behind.
    let mut names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["in.zip".to_string(), "out.zip".to_string()]);

    // The output holds exactly the kept entries with their original data.
    let entries = read_zip_entries(&output);
    let names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, vec!["textures/", "textures/a.bin", "readme.txt"]);
    assert_eq!(entries[1].1, b"same-content");
    assert_eq!(entries[2].1, b"hello");
}

#[test]
fn repair_dry_run_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let input = repair_fixture(&dir);
    let input_bytes = fs::read(&input).unwrap();
    let output = dir.path().join("never.zip");

    let plan = repair(
        &input,
        &output,
        &RepairOptions {
            strip_junk: true,
            dedupe: true,
            dry_run: true,
        },
    )
    .unwrap();

    assert!(plan.dry_run);
    assert!(!output.exists());
    assert_eq!(plan.kept.len(), 3);
    assert_eq!(plan.removed.len(), 1);
    assert_eq!(plan.deduplicated.len(), 1);
    assert_eq!(fs::read(&input).unwrap(), input_bytes);
}

#[test]
fn repair_refuses_to_overwrite_input() {
    let dir = tempfile::tempdir().unwrap();
    let input = repair_fixture(&dir);
    let input_bytes = fs::read(&input).unwrap();

    let err = repair(
        &input,
        &input,
        &RepairOptions {
            strip_junk: true,
            dedupe: true,
            dry_run: false,
        },
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("never modifies the input"));
    assert_eq!(fs::read(&input).unwrap(), input_bytes);
}

#[test]
fn repair_replaces_existing_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = repair_fixture(&dir);
    let output = dir.path().join("out.zip");
    fs::write(&output, b"old content").unwrap();

    let plan = repair(
        &input,
        &output,
        &RepairOptions {
            strip_junk: false,
            dedupe: false,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(plan.kept.len(), 5);
    assert!(plan.removed.is_empty());
    assert!(plan.deduplicated.is_empty());

    let entries = read_zip_entries(&output);
    let names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "textures/",
            ".DS_Store",
            "textures/a.bin",
            "textures/copy.bin",
            "readme.txt"
        ]
    );
}

#[test]
fn repair_removes_temp_file_when_copy_fails() {
    let dir = tempfile::tempdir().unwrap();
    let input = write_raw(
        &dir,
        "in.zip",
        &[
            RawEntry::file(".DS_Store", b"x"),
            RawEntry::file("broken.bin", b"data").with_crc(0),
        ],
    );
    let output = dir.path().join("out.zip");

    let result = repair(
        &input,
        &output,
        &RepairOptions {
            strip_junk: true,
            dedupe: false,
            dry_run: false,
        },
    );
    assert!(result.is_err());
    assert!(!output.exists());

    let names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["in.zip".to_string()]);
}

#[test]
fn repair_reports_data_mismatch_when_deduping() {
    let dir = tempfile::tempdir().unwrap();
    let input = write_raw(
        &dir,
        "in.zip",
        &[RawEntry::file("short.txt", b"abc").with_declared_size(10)],
    );
    let output = dir.path().join("out.zip");
    let result = repair(
        &input,
        &output,
        &RepairOptions {
            strip_junk: false,
            dedupe: true,
            dry_run: false,
        },
    );
    assert!(result.is_err());
    assert!(!output.exists());
}

#[test]
fn repair_rejects_output_in_missing_directory() {
    let dir = tempfile::tempdir().unwrap();
    let input = repair_fixture(&dir);
    let output = dir.path().join("missing").join("out.zip");
    let err = repair(
        &input,
        &output,
        &RepairOptions {
            strip_junk: true,
            dedupe: true,
            dry_run: false,
        },
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("does not exist"));
}

#[test]
fn data_hex_helper_is_stable() {
    // Guards the test helper used to compare binary data when debugging.
    assert_eq!(data_hex(&[0x0a, 0xff]), "0aff");
}
