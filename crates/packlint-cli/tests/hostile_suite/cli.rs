use crate::support::*;

#[test]
fn exit_codes_and_reports_on_errors() {
    let dir = tempfile::tempdir().unwrap();
    let clean = write_raw(&dir, "clean.zip", &[RawEntry::text("ok.txt", b"ok")]);
    let warned = write_raw(
        &dir,
        "warned.zip",
        &[
            RawEntry::text(".DS_Store", b"junk"),
            RawEntry::text("ok.txt", b"ok"),
        ],
    );
    let failed = write_raw(
        &dir,
        "failed.zip",
        &[
            RawEntry::text("../evil.txt", b"a"),
            RawEntry::text("ok.txt", b"ok"),
        ],
    );
    let garbage = write_bytes(&dir, "garbage.zip", b"not a zip");

    for format in ["text", "json", "sarif"] {
        let mut command = packlint();
        command
            .arg("check")
            .arg(&clean)
            .args(["--format", format]);
        let output = run(command);
        assert_eq!(output.status.code(), Some(0), "clean {format}");
        assert!(!output.stdout.is_empty(), "clean {format} printed no report");

        let mut command = packlint();
        command
            .arg("check")
            .arg(&failed)
            .args(["--format", format]);
        let output = run(command);
        assert_eq!(output.status.code(), Some(1), "failed {format}");
        assert!(
            !output.stdout.is_empty(),
            "failed {format} printed no report on exit 1"
        );
        if format == "json" {
            let report = json(&output);
            assert_eq!(report["passed"], false);
            assert_eq!(report["error_count"], 1);
        } else if format == "sarif" {
            let sarif = json(&output);
            assert_valid_sarif(&sarif);
            assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 1);
        } else {
            assert!(stdout(&output).contains("Result: FAIL (1 error, 0 warnings)"));
        }

        let mut command = packlint();
        command
            .arg("check")
            .arg(&warned)
            .args(["--format", format]);
        let output = run(command);
        assert_eq!(output.status.code(), Some(0), "warned {format}");

        let mut command = packlint();
        command
            .arg("check")
            .arg(&warned)
            .args(["--format", format, "--strict"]);
        let output = run(command);
        assert_eq!(output.status.code(), Some(1), "strict {format}");
        assert!(!output.stdout.is_empty(), "strict {format} printed no report");

        let mut command = packlint();
        command
            .arg("check")
            .arg(&garbage)
            .args(["--format", format]);
        let output = run(command);
        assert_eq!(output.status.code(), Some(2), "garbage {format}");
        assert!(output.stdout.is_empty(), "garbage {format} printed to stdout");
        assert!(stderr(&output).starts_with("error:"));
    }
}

#[test]
fn bad_arguments_exit_two() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(&dir, "ok.zip", &[RawEntry::text("ok.txt", b"ok")]);

    let cases: Vec<Vec<String>> = vec![
        vec!["check".into(), archive.display().to_string(), "extra.zip".into()],
        vec!["check".into(), archive.display().to_string(), "--format".into(), "yaml".into()],
        vec!["check".into(), archive.display().to_string(), "--format".into()],
        vec!["check".into(), archive.display().to_string(), "--nope".into()],
        vec!["check".into(), archive.display().to_string(), "--preset".into(), String::new()],
        vec!["check".into()],
        vec!["stats".into(), archive.display().to_string(), "extra".into()],
        vec!["stats".into(), archive.display().to_string(), "--top".into(), "-1".into()],
        vec!["stats".into(), archive.display().to_string(), "--top".into(), "many".into()],
        vec!["repair".into(), archive.display().to_string(), "--out".into()],
        vec!["repair".into(), archive.display().to_string()],
        vec!["repair".into(), archive.display().to_string(), "--out".into(), archive.display().to_string(), "--bogus".into()],
        vec!["init-rules".into(), "--out".into()],
        vec!["frobnicate".into()],
    ];
    for args in cases {
        let mut command = packlint();
        command.args(&args);
        let output = run(command);
        assert_eq!(
            output.status.code(),
            Some(2),
            "args {args:?} should exit 2; stderr={}",
            stderr(&output)
        );
        assert!(
            !stderr(&output).contains("panicked"),
            "args {args:?} panicked: {}",
            stderr(&output)
        );
    }

    // Help and version are not errors.
    let help_cases: [&[&str]; 3] = [&["--help"], &["--version"], &["check", "--help"]];
    for args in help_cases {
        let mut command = packlint();
        command.args(args);
        let output = run(command);
        assert_eq!(output.status.code(), Some(0), "args {args:?}");
    }
}

#[test]
fn broken_rule_configs_exit_two() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(&dir, "ok.zip", &[RawEntry::text("manifest.json", b"{}")]);

    let cases: Vec<(&str, &str)> = vec![
        ("unknown-key.toml", "bogus_key = 1\n"),
        ("wrong-type.toml", "max_entry_bytes = \"huge\"\n"),
        ("bad-glob.toml", "forbidden_globs = [\"[\"]\n"),
        ("empty-preset.toml", "preset = \"\"\n"),
        ("unknown-preset.toml", "preset = \"does-not-exist\"\n"),
        ("zero-ratio.toml", "max_expansion_ratio = 0.0\n"),
        ("negative-ratio.toml", "max_expansion_ratio = -5.0\n"),
        ("nan-ratio.toml", "max_expansion_ratio = nan\n"),
        ("bad-glob-type.toml", "required_files = \"manifest.json\"\n"),
        ("broken.json", "{\"required_files\": [\"x\"\n"),
        ("wrong-json-type.json", "{\"max_entry_bytes\": true}\n"),
    ];
    for (name, text) in cases {
        let rules = dir.path().join(name);
        fs::write(&rules, text).unwrap();
        let mut command = packlint();
        command
            .arg("check")
            .arg(&archive)
            .arg("--rules")
            .arg(&rules);
        let output = run(command);
        assert_eq!(
            output.status.code(),
            Some(2),
            "rules {name} should exit 2; stdout={} stderr={}",
            stdout(&output),
            stderr(&output)
        );
        assert!(stderr(&output).starts_with("error:"));
        assert!(!stderr(&output).contains("panicked"));
    }

    // Rules path is a directory.
    let rules_dir = dir.path().join("rules-dir");
    fs::create_dir(&rules_dir).unwrap();
    let mut command = packlint();
    command
        .arg("check")
        .arg(&archive)
        .arg("--rules")
        .arg(&rules_dir);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));

    // Missing rules file.
    let mut command = packlint();
    command
        .arg("check")
        .arg(&archive)
        .arg("--rules")
        .arg(dir.path().join("nope.toml"));
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));

    // Unknown preset on the command line.
    let mut command = packlint();
    command
        .arg("check")
        .arg(&archive)
        .args(["--preset", "does-not-exist"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));

    // Unreadable rules file (only meaningful when not running as root).
    let unreadable = dir.path().join("unreadable.toml");
    fs::write(&unreadable, "max_entry_bytes = 10\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    let readable_again = unsafe { libc::geteuid() } == 0;
    if !readable_again {
        let mut command = packlint();
        command
            .arg("check")
            .arg(&archive)
            .arg("--rules")
            .arg(&unreadable);
        let output = run(command);
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(stderr(&output).starts_with("error:"));
    }
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644)).unwrap();
}

// ---------------------------------------------------------------------------
// Repair safety
// ---------------------------------------------------------------------------
