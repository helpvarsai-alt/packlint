//! End-to-end tests for the packlint binary.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use packlint_core::test_zip::{build_raw_zip, write_zip_file, RawEntry};
use tempfile::TempDir;

fn packlint() -> Command {
    Command::new(env!("CARGO_BIN_EXE_packlint"))
}

fn run(mut command: Command) -> Output {
    command.output().expect("packlint should start")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).expect("stdout should be valid JSON")
}

fn write_raw(dir: &TempDir, name: &str, entries: &[RawEntry]) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, build_raw_zip(entries)).unwrap();
    path
}

fn dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn read_zip_entries(path: &Path) -> Vec<(String, Vec<u8>)> {
    let file = fs::File::open(path).unwrap();
    let mut archive = zip::ZipArchive::new(file).unwrap();
    let mut entries = Vec::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).unwrap();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        entries.push((entry.name().to_string(), data));
    }
    entries
}

fn check_json(archive: &Path, extra: &[&str]) -> (Output, serde_json::Value) {
    let mut command = packlint();
    command.arg("check").arg(archive).arg("--format").arg("json");
    command.args(extra);
    let output = run(command);
    let value = json(&output);
    (output, value)
}

#[test]
fn valid_pack_passes_check() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("valid.zip");
    write_zip_file(
        &archive,
        &[
            ("manifest.json", br#"{"id":"demo","version":"1.0.0"}"#),
            ("textures/a.png", b"png-data-one"),
            ("textures/b.png", b"png-data-two"),
            ("README.md", b"# Demo"),
        ],
    )
    .unwrap();

    let mut command = packlint();
    command
        .arg("check")
        .arg(&archive)
        .args(["--preset", "addon-pack"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("Result: PASS (0 errors, 0 warnings)"), "{text}");
    assert!(text.contains("Findings: none"), "{text}");

    let (output, report) = check_json(&archive, &["--preset", "addon-pack"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(report["passed"], true);
    assert_eq!(report["error_count"], 0);
    assert_eq!(report["warning_count"], 0);
    assert_eq!(report["entry_count"], 4);
    assert!(report["findings"].as_array().unwrap().is_empty());
    assert_eq!(report["archive"], archive.display().to_string());
}

#[test]
fn zip_slip_attack_fails_check() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(
        &dir,
        "slip.zip",
        &[
            RawEntry::file("../evil.txt", b"payload"),
            RawEntry::file("ok.txt", b"fine"),
        ],
    );

    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(report["passed"], false);
    assert_eq!(report["error_count"], 1);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["kind"], "path_traversal");
    assert_eq!(findings[0]["path"], "../evil.txt");
    assert_eq!(findings[0]["severity"], "error");

    let mut command = packlint();
    command.arg("check").arg(&archive);
    let output = run(command);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert!(text.contains("Result: FAIL (1 error, 0 warnings)"), "{text}");
    assert!(text.contains("[path_traversal] ../evil.txt"), "{text}");
}

#[test]
fn case_collision_fails_until_rules_disable_case_check() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(
        &dir,
        "case.zip",
        &[
            RawEntry::file("Textures/A.png", b"one"),
            RawEntry::file("textures/a.png", b"two"),
        ],
    );

    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(report["findings"][0]["kind"], "case_collision");
    assert_eq!(report["findings"][0]["path"], "textures/a.png");

    let rules = dir.path().join("rules.toml");
    fs::write(&rules, "case_sensitive_paths = false\n").unwrap();
    let mut command = packlint();
    command
        .arg("check")
        .arg(&archive)
        .arg("--rules")
        .arg(&rules);
    let output = run(command);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    assert!(stdout(&output).contains("Result: PASS (0 errors, 0 warnings)"));
}

#[test]
fn duplicate_blobs_warn_and_strict_fails() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("dupes.zip");
    write_zip_file(
        &archive,
        &[
            ("one.bin", b"identical-content"),
            ("two.bin", b"identical-content"),
        ],
    )
    .unwrap();

    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(report["passed"], true);
    assert_eq!(report["error_count"], 0);
    assert_eq!(report["warning_count"], 1);
    assert_eq!(report["wasted_bytes"], 17);
    assert_eq!(report["duplicate_groups"][0]["size"], 17);
    assert_eq!(report["duplicate_groups"][0]["paths"][0], "one.bin");
    assert_eq!(report["duplicate_groups"][0]["paths"][1], "two.bin");
    assert!(report["duplicate_groups"][0]["blake3"].is_string());
    assert_eq!(report["findings"][0]["kind"], "duplicate_blob");
    assert_eq!(report["findings"][0]["severity"], "warning");

    let (output, report) = check_json(&archive, &["--strict"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(report["passed"], false);
    assert_eq!(report["error_count"], 0);
    assert_eq!(report["warning_count"], 1);

    let mut command = packlint();
    command
        .arg("check")
        .arg(&archive)
        .args(["--format", "sarif"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(0));
    let sarif = json(&output);
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "packlint");
    assert_eq!(run["tool"]["driver"]["rules"][0]["id"], "duplicate_blob");
    assert_eq!(run["results"][0]["ruleId"], "duplicate_blob");
    assert_eq!(run["results"][0]["level"], "warning");
    assert_eq!(
        run["results"][0]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
        "two.bin"
    );
}

#[test]
fn missing_required_manifest_fails_addon_pack_preset() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("no-manifest.zip");
    write_zip_file(&archive, &[("readme.txt", b"hello")]).unwrap();

    let (output, report) = check_json(&archive, &["--preset", "addon-pack"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(report["passed"], false);
    assert_eq!(report["error_count"], 1);
    assert_eq!(report["findings"][0]["kind"], "missing_required_file");
    assert_eq!(report["findings"][0]["path"], "manifest.json");

    let (output, _) = check_json(&archive, &["--preset", "generic"]);
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn oversized_entry_fails_rule_limit() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("big.zip");
    let data = vec![7u8; 2048];
    write_zip_file(&archive, &[("big.bin", data.as_slice())]).unwrap();
    let rules = dir.path().join("rules.toml");
    fs::write(&rules, "max_entry_bytes = 1024\n").unwrap();

    let (output, report) = check_json(&archive, &["--rules", rules.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(report["error_count"], 1);
    assert_eq!(report["findings"][0]["kind"], "entry_too_large");
    assert_eq!(report["findings"][0]["path"], "big.bin");
}

#[test]
fn atomic_repair_keeps_input_and_writes_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let input = write_raw(
        &dir,
        "in.zip",
        &[
            RawEntry::file(".DS_Store", b"junk"),
            RawEntry::file("manifest.json", br#"{"id":"demo"}"#),
            RawEntry::file("textures/a.bin", b"payload"),
            RawEntry::file("textures/b.bin", b"payload"),
        ],
    );
    let input_bytes = fs::read(&input).unwrap();
    let output_path = dir.path().join("out.zip");

    let mut command = packlint();
    command
        .arg("repair")
        .arg(&input)
        .arg("--out")
        .arg(&output_path)
        .args(["--strip-junk", "--dedupe"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let manifest = json(&output);
    assert_eq!(manifest["dry_run"], false);
    assert_eq!(
        manifest["kept"],
        serde_json::json!(["manifest.json", "textures/a.bin"])
    );
    assert_eq!(manifest["removed"][0]["path"], ".DS_Store");
    assert_eq!(manifest["removed"][0]["reason"], "junk");
    assert_eq!(manifest["removed"][0]["bytes"], 4);
    assert_eq!(manifest["deduplicated"][0]["path"], "textures/b.bin");
    assert_eq!(manifest["deduplicated"][0]["kept_path"], "textures/a.bin");
    assert_eq!(manifest["kept_bytes"], 20);
    assert_eq!(manifest["removed_bytes"], 4);
    assert_eq!(manifest["deduplicated_bytes"], 7);

    // The input file is byte-for-byte unchanged and no temp files remain.
    assert_eq!(fs::read(&input).unwrap(), input_bytes);
    assert_eq!(dir_names(dir.path()), vec!["in.zip", "out.zip"]);

    let entries = read_zip_entries(&output_path);
    let names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, vec!["manifest.json", "textures/a.bin"]);
    assert_eq!(entries[1].1, b"payload");

    // The repaired archive passes the addon-pack preset.
    let mut command = packlint();
    command
        .arg("check")
        .arg(&output_path)
        .args(["--preset", "addon-pack"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
}

#[test]
fn repair_dry_run_and_same_path_guard() {
    let dir = tempfile::tempdir().unwrap();
    let input = write_raw(
        &dir,
        "in.zip",
        &[
            RawEntry::file(".DS_Store", b"junk"),
            RawEntry::file("keep.txt", b"data"),
        ],
    );
    let input_bytes = fs::read(&input).unwrap();
    let dry_output = dir.path().join("dry.zip");

    let mut command = packlint();
    command
        .arg("repair")
        .arg(&input)
        .arg("--out")
        .arg(&dry_output)
        .args(["--strip-junk", "--dedupe", "--dry-run"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let manifest = json(&output);
    assert_eq!(manifest["dry_run"], true);
    assert_eq!(manifest["kept"], serde_json::json!(["keep.txt"]));
    assert_eq!(manifest["removed"][0]["path"], ".DS_Store");
    assert!(!dry_output.exists());
    assert_eq!(fs::read(&input).unwrap(), input_bytes);

    // Using the input path as the output is refused with exit code 2.
    let mut command = packlint();
    command
        .arg("repair")
        .arg(&input)
        .arg("--out")
        .arg(&input)
        .args(["--strip-junk", "--dedupe"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("never modifies the input"));
    assert_eq!(fs::read(&input).unwrap(), input_bytes);
    assert_eq!(dir_names(dir.path()), vec!["in.zip"]);
}

#[test]
fn repair_failure_leaves_no_partial_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = write_raw(
        &dir,
        "in.zip",
        &[
            RawEntry::file(".DS_Store", b"x"),
            RawEntry::file("broken.bin", b"data").with_crc(0),
        ],
    );
    let output_path = dir.path().join("out.zip");

    let mut command = packlint();
    command
        .arg("repair")
        .arg(&input)
        .arg("--out")
        .arg(&output_path)
        .arg("--strip-junk");
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).starts_with("error:"));
    assert!(!output_path.exists());
    assert_eq!(dir_names(dir.path()), vec!["in.zip"]);
}

#[test]
fn stats_json_and_text() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(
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

    let mut command = packlint();
    command
        .arg("stats")
        .arg(&archive)
        .args(["--top", "2", "--json"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let stats = json(&output);
    assert_eq!(stats["entry_count"], 6);
    assert_eq!(stats["file_count"], 5);
    assert_eq!(stats["directory_count"], 1);
    assert_eq!(stats["total_uncompressed_bytes"], 21);
    assert_eq!(stats["duplicate_groups"], 1);
    assert_eq!(stats["duplicate_files"], 1);
    assert_eq!(stats["wasted_bytes"], 5);
    assert_eq!(stats["empty_files"], 1);
    assert_eq!(stats["junk_files"], 1);
    assert_eq!(stats["top_entries"].as_array().unwrap().len(), 2);
    assert_eq!(stats["top_entries"][0]["path"], ".DS_Store");
    assert_eq!(stats["top_entries"][0]["uncompressed_bytes"], 8);
    assert_eq!(stats["top_entries"][1]["path"], "a.txt");
    assert_eq!(stats["extensions"][0]["extension"], "txt");
    assert_eq!(stats["extensions"][0]["count"], 3);
    assert_eq!(stats["extensions"][0]["uncompressed_bytes"], 10);

    let mut command = packlint();
    command.arg("stats").arg(&archive).args(["--top", "2"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains("Duplicates: 1 group, 1 extra file, 5 B wasted"), "{text}");
    assert!(text.contains("Largest entries (top 2):"), "{text}");
    assert!(text.contains(".DS_Store"), "{text}");
}

#[test]
fn init_rules_writes_usable_template() {
    let dir = tempfile::tempdir().unwrap();
    let rules_path = dir.path().join("rules.toml");

    let mut command = packlint();
    command.arg("init-rules").arg("--out").arg(&rules_path);
    let output = run(command);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains("Wrote"));
    let text = fs::read_to_string(&rules_path).unwrap();
    assert!(text.contains("required_files = [\"manifest.json\"]"));

    // A second run must not overwrite the file.
    let mut command = packlint();
    command.arg("init-rules").arg("--out").arg(&rules_path);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("already exists"));

    // The generated rules file works with check.
    let archive = dir.path().join("pack.zip");
    write_zip_file(
        &archive,
        &[("manifest.json", b"{}"), ("textures/a.bin", b"payload")],
    )
    .unwrap();
    let mut command = packlint();
    command
        .arg("check")
        .arg(&archive)
        .arg("--rules")
        .arg(&rules_path);
    let output = run(command);
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
}

#[test]
fn errors_exit_with_code_two() {
    let dir = tempfile::tempdir().unwrap();

    let garbage = dir.path().join("garbage.zip");
    fs::write(&garbage, b"not a zip archive").unwrap();

    let mut command = packlint();
    command.arg("check").arg(&garbage);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).starts_with("error:"));

    let mut command = packlint();
    command.arg("stats").arg(&garbage);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));

    let missing = dir.path().join("missing.zip");
    let mut command = packlint();
    command
        .arg("check")
        .arg(&missing)
        .args(["--format", "json"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout(&output).is_empty());

    let valid = dir.path().join("valid.zip");
    write_zip_file(&valid, &[("a.txt", b"hello")]).unwrap();

    let mut command = packlint();
    command
        .arg("check")
        .arg(&valid)
        .args(["--preset", "unknown-preset"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("unknown preset"));

    let bad_rules = dir.path().join("bad.toml");
    fs::write(&bad_rules, "max_entry_bytes = \"huge\"\n").unwrap();
    let mut command = packlint();
    command
        .arg("check")
        .arg(&valid)
        .arg("--rules")
        .arg(&bad_rules);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("cannot parse rules file"));

    // Missing required --out is a usage error.
    let mut command = packlint();
    command.arg("repair").arg(&valid);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));

    // No arguments prints help and exits with code 2.
    let output = run(packlint());
    assert_eq!(output.status.code(), Some(2));
}
