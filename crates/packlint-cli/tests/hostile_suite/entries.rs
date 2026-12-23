use crate::support::*;

#[test]
fn special_and_encrypted_entries_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(&dir, "special.zip", &special_entries());
    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));

    assert_eq!(finding_paths(&report, "symlink_entry"), vec!["link"]);
    assert_eq!(findings_of(&report, "special_file_entry").len(), 4);
    let encrypted = finding_paths(&report, "encrypted_entry");
    assert_eq!(encrypted, vec!["encrypted.txt"]);

    // The zip crate refuses unknown compression methods when it opens the
    // archive, so packlint reports an unreadable archive (exit 2), not a crash.
    let unsupported = write_raw(
        &dir,
        "unsupported-method.zip",
        &[
            RawEntry::text("good.txt", b"ok"),
            RawEntry::with_method(RawEntry::text("weird-method.txt", b"data"), 99),
        ],
    );
    let (output, _) = check_json(&unsupported, &[]);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
    assert!(stderr(&output).starts_with("error:"));
}

#[test]
fn duplicate_names_with_different_content_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(&dir, "dup-names.zip", &duplicate_name_entries());
    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(report["entry_count"], 2);
    let names = finding_paths(&report, "duplicate_entry_name");
    assert_eq!(names, vec!["same-name.txt"]);
    // The two copies have different content, so they are not a duplicate blob.
    assert!(findings_of(&report, "duplicate_blob").is_empty());
}

// ---------------------------------------------------------------------------
// Corrupt and truncated archives
// ---------------------------------------------------------------------------
