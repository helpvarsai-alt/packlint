use crate::support::*;

#[test]
fn zip_slip_classic_and_encoded_names_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(&dir, "slip.zip", &zip_slip_entries());
    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(report["error_count"], 10, "{:?}", kinds(&report));

    let traversal = finding_paths(&report, "path_traversal");
    for expected in [
        "../evil.txt",
        "/abs.txt",
        "C:/drive.txt",
        "C:\\win.txt",
        "dir\\..\\evil.txt",
        "\\\\server\\share.txt",
        "a/../b.txt",
        "%2e%2e%2fencoded.txt",
        "..%2fencoded.txt",
        "%252e%252e/double.txt",
    ] {
        assert!(
            traversal.contains(&expected.to_string()),
            "missing path_traversal for {expected:?}; got {traversal:?}"
        );
    }
}

#[test]
fn safe_percent_names_are_not_flagged() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(
        &dir,
        "percent-ok.zip",
        &[
            RawEntry::text("ok%20file.txt", b"a"),
            RawEntry::text("%2e%2e.txt", b"b"),
        ],
    );
    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(0), "{}", output.status.code().map(|_| stdout(&output)).unwrap_or_default());
    assert_eq!(report["error_count"], 0, "{:?}", report["findings"]);
}

#[test]
fn unicode_homoglyphs_and_invisible_characters_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(&dir, "unicode.zip", &unicode_path_entries());
    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));

    let suspicious = finding_paths(&report, "suspicious_path");
    for expected in [
        "．．/fullwidth-dots.txt",
        "／etc/fullwidth-slash",
        "a／b.txt",
        "a＼b.txt",
        "a∕b.txt",
        "a⁄b.txt",
        "a．b.txt",
        "bidi\u{202E}txt.exe",
        "zero\u{200B}width.txt",
        "bom\u{FEFF}.txt",
        "bell\u{0007}.txt",
        "nul\u{0000}.txt",
        "esc\u{001B}[31m.txt",
        "line\nbreak.txt",
    ] {
        assert!(
            suspicious.iter().any(|path| path == expected),
            "missing suspicious_path for {expected:?}; got {suspicious:?}"
        );
    }
    assert_eq!(suspicious.len(), 14, "{:?}", kinds(&report));
    assert!(
        kinds(&report)
            .iter()
            .all(|kind| kind == "suspicious_path" || kind == "path_collision"),
        "unexpected kinds: {:?}",
        kinds(&report)
    );
}

#[test]
fn dot_empty_and_trailing_segments_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(&dir, "segments.zip", &segment_path_entries());
    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let suspicious = findings_of(&report, "suspicious_path");
    assert!(
        suspicious.len() >= 7,
        "expected at least 7 suspicious_path findings, got {:?}",
        kinds(&report)
    );
    for expected in [
        "./dot-prefix.txt",
        "a/./dot-middle.txt",
        "a//empty-segment.txt",
        "trailing-dot.",
        "trailing-space ",
        "dir /file.txt",
        "dir./file.txt",
    ] {
        assert!(
            finding_paths(&report, "suspicious_path").contains(&expected.to_string()),
            "missing suspicious_path for {expected:?}"
        );
    }
}

#[test]
fn empty_entry_name_is_flagged_or_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(&dir, "empty-name.zip", &[RawEntry::stored(b"", b"data")]);
    let (output, report) = check_json(&archive, &[]);
    let code = output.status.code();
    assert!(
        code == Some(1) || code == Some(2),
        "unexpected exit code {code:?}: {} {}",
        stdout(&output),
        stderr(&output)
    );
    if code == Some(1) {
        assert!(
            finding_paths(&report, "suspicious_path").iter().any(|path| path.is_empty()),
            "expected suspicious_path for the empty name, got {:?}",
            kinds(&report)
        );
    }
}

#[test]
fn path_normalization_collisions_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(&dir, "collisions.zip", &normalized_collision_entries());
    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));

    let collisions = finding_paths(&report, "path_collision");
    for expected in ["foo.", "a／b.txt", "./c.txt"] {
        assert!(
            collisions.contains(&expected.to_string()),
            "missing path_collision for {expected:?}; got {collisions:?}"
        );
    }
    let case = finding_paths(&report, "case_collision");
    assert!(
        case.contains(&"dir/x.txt".to_string()),
        "missing case_collision for dir/x.txt; got {case:?}"
    );
}

#[test]
fn very_long_names_are_flagged_and_do_not_crash() {
    let dir = tempfile::tempdir().unwrap();
    let long_component = format!("{}.txt", "a".repeat(300));
    let deep_path = (0..45)
        .map(|index| format!("{:0>100}", format!("segment{index}")))
        .collect::<Vec<_>>()
        .join("/");
    let huge_name = format!("{}.txt", "h".repeat(59_990));
    let archive = write_raw(
        &dir,
        "long.zip",
        &[
            RawEntry::text(&long_component, b"a"),
            RawEntry::text(&deep_path, b"b"),
            RawEntry::text(&huge_name, b"c"),
        ],
    );

    let started = Instant::now();
    let (output, report) = check_json(&archive, &[]);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "long names took too long"
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let suspicious = findings_of(&report, "suspicious_path");
    assert!(
        suspicious.len() >= 3,
        "expected long-name findings, got {:?}",
        kinds(&report)
    );
}

#[test]
fn ordinary_dotfiles_and_unicode_names_pass() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(
        &dir,
        "normal.zip",
        &[
            RawEntry::text(".gitignore", b"a"),
            RawEntry::text("assets/画像.png", b"b"),
            RawEntry::text("docs/v1.2.3/notes.txt", b"c"),
            RawEntry::text("a.b.c", b"d"),
            RawEntry::text("normal.tar.gz", b"e"),
        ],
    );
    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(0), "{:?}", report["findings"]);
    assert_eq!(report["warning_count"], 0, "{:?}", report["findings"]);
}

// ---------------------------------------------------------------------------
// Attributes, encryption, duplicate names
// ---------------------------------------------------------------------------
