use crate::support::*;

#[test]
fn json_and_sarif_are_valid_and_paths_are_escaped() {
    let dir = tempfile::tempdir().unwrap();
    let subdir = dir.path().join("pack dir");
    fs::create_dir(&subdir).unwrap();
    let archive_name = "my pack #1 é.zip";
    let archive = subdir.join(archive_name);
    write_fixture(
        &archive,
        &[
            RawEntry::text("evil\"quote.txt.", b"a"),
            RawEntry::text("line\nbreak.txt", b"b"),
            RawEntry::text("tab\tname.txt", b"c"),
            RawEntry::text("esc\u{001B}[31m.txt", b"d"),
            RawEntry::text("unicodé-画像.txt.", b"e"),
            RawEntry::text("../slip.txt", b"f"),
            RawEntry::text("back\\slash.txt", b"g"),
        ],
    )
    .unwrap();
    let relative = Path::new("pack dir").join(archive_name);

    // JSON: valid, escaped, and no absolute host path.
    let mut command = packlint();
    command
        .current_dir(dir.path())
        .arg("check")
        .arg(&relative)
        .args(["--format", "json"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = stdout(&output);
    let report = json(&output);
    assert_eq!(report["archive"], relative.to_string_lossy().as_ref());
    assert!(
        !text.contains(dir.path().to_string_lossy().as_ref()),
        "absolute host path leaked into JSON report"
    );
    let paths: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| finding["path"].as_str())
        .collect();
    for expected in [
        "evil\"quote.txt.",
        "line\nbreak.txt",
        "tab\tname.txt",
        "esc\u{001B}[31m.txt",
        "back\\slash.txt",
        "../slip.txt",
    ] {
        assert!(
            paths.contains(&expected),
            "JSON lost or changed path {expected:?}: {paths:?}"
        );
    }

    // SARIF: valid 2.1.0 fields, percent-encoded URI, relative path, no host path.
    let mut command = packlint();
    command
        .current_dir(dir.path())
        .arg("check")
        .arg(&relative)
        .args(["--format", "sarif"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        !text.contains(dir.path().to_string_lossy().as_ref()),
        "absolute host path leaked into SARIF report"
    );
    let sarif = json(&output);
    assert_valid_sarif(&sarif);

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(
        results.len(),
        report["findings"].as_array().unwrap().len()
    );
    let expected_uri = "pack%20dir/my%20pack%20%231%20%C3%A9.zip";
    for result in results {
        let uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert_eq!(uri, expected_uri);
    }
    // Entry paths with quotes and newlines are preserved in logicalLocations.
    let logical: Vec<&str> = results
        .iter()
        .filter_map(|result| {
            result["locations"][0]
                .get("logicalLocations")
                .and_then(|locations| locations[0]["fullyQualifiedName"].as_str())
        })
        .collect();
    assert!(logical.contains(&"line\nbreak.txt"));
    assert!(logical.contains(&"evil\"quote.txt."));
}

#[test]
fn text_report_escapes_control_characters() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(
        &dir,
        "escape.zip",
        &[
            RawEntry::text("bad\nFAKE LINE.txt", b"a"),
            RawEntry::text("ansi\u{001B}[31mred.txt", b"b"),
            RawEntry::text("bidi\u{202E}name.txt", b"c"),
        ],
    );
    let mut command = packlint();
    command.arg("check").arg(&archive);
    let output = run(command);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = stdout(&output);

    // Raw control characters must never reach the terminal.
    assert!(!text.contains('\u{001B}'), "raw ESC byte in text report");
    assert!(!text.contains('\u{202E}'), "raw bidi override in text report");
    assert!(
        text.contains("bad\\nFAKE LINE.txt"),
        "newline in entry name was not escaped:\n{text}"
    );
    assert!(
        text.contains("\\u{1b}[31mred.txt"),
        "ESC in entry name was not escaped:\n{text}"
    );
    // The injected text stays on the finding line and does not become its own line.
    let fake_lines = text
        .lines()
        .filter(|line| line.contains("FAKE LINE"))
        .count();
    assert_eq!(fake_lines, 1, "entry name injected an extra line:\n{text}");
}

// ---------------------------------------------------------------------------
// Exit codes, bad arguments, and broken config
// ---------------------------------------------------------------------------
