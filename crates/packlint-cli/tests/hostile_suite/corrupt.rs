use crate::support::*;

#[test]
fn unparseable_archives_exit_two() {
    let dir = tempfile::tempdir().unwrap();
    let valid = build_zip(&[RawEntry::text("a.txt", b"hello")]);

    let empty = write_bytes(&dir, "empty.zip", b"");
    let random = write_bytes(&dir, "random.zip", b"\x00\x01\x02not a zip at all\xff\xfe");
    let text = write_bytes(&dir, "renamed.zip", b"this was a text file\n");
    let truncated = write_bytes(&dir, "truncated.zip", &valid[..valid.len() / 2]);
    let local_only = write_bytes(&dir, "local-only.zip", &valid[..30 + 5 + 5]);
    let tiny = write_bytes(&dir, "tiny.zip", b"PK\x03\x04");

    for archive in [empty, random, text, truncated, local_only, tiny] {
        let (output, report) = check_json(&archive, &[]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{} should exit 2; stdout={} stderr={}",
            archive.display(),
            stdout(&output),
            stderr(&output)
        );
        assert!(report.is_null());
        assert!(stderr(&output).starts_with("error:"));
    }
}

#[test]
fn bad_central_directory_and_local_offsets_are_handled() {
    let dir = tempfile::tempdir().unwrap();

    // Central directory offset points into the central directory itself.
    let mut into_cd = build_zip(&[
        RawEntry::text("first.txt", b"hello"),
        RawEntry::pointing_at(RawEntry::text("second.txt", b"world"), 0),
    ]);
    // Corrupt the second entry's offset so it points at the central directory.
    let eocd = into_cd.len() - 22;
    let cd_offset = u32::from_le_bytes(into_cd[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let second_central = cd_offset + 46 + "first.txt".len();
    into_cd[second_central + 42..second_central + 46]
        .copy_from_slice(&(cd_offset as u32).to_le_bytes());
    let bad_offset = write_bytes(&dir, "bad-offset.zip", &into_cd);
    let (output, _) = check_json(&bad_offset, &[]);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));

    // Local header offset beyond the end of the file.
    let past_end = write_raw(
        &dir,
        "past-end.zip",
        &[RawEntry::pointing_at(
            RawEntry::text("ghost.txt", b"ghost"),
            0x00ff_ffff,
        )],
    );
    let (output, _) = check_json(&past_end, &[]);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));

    // Overlapping range: the second entry reuses the first entry's local header.
    let overlap = write_raw(
        &dir,
        "overlap.zip",
        &[
            RawEntry::text("a.txt", b"AAAA"),
            RawEntry::pointing_at(RawEntry::text("b.txt", b"AAAA"), 0),
        ],
    );
    let (output, report) = check_json(&overlap, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        finding_paths(&report, "local_header_mismatch").contains(&"b.txt".to_string()),
        "got {:?}",
        kinds(&report)
    );
}

#[test]
fn wrong_magic_and_bad_local_header_signature_are_handled() {
    let dir = tempfile::tempdir().unwrap();

    // Bad magic bytes at the start of the file: no ZIP local or central record.
    let bad_magic = write_bytes(&dir, "bad-magic.zip", b"XX\x03\x04rest of a fake header");
    let (output, _) = check_json(&bad_magic, &[]);
    assert_eq!(output.status.code(), Some(2));

    // Valid central directory, but the local header has a wrong signature.
    let bad_local = write_raw(
        &dir,
        "bad-local-signature.zip",
        &[
            RawEntry::text("good.txt", b"hello"),
            RawEntry::text("bad.txt", b"world").with_local_signature(0xdead_beef),
        ],
    );
    let (output, report) = check_json(&bad_local, &[]);
    let code = output.status.code();
    assert!(
        code == Some(1) || code == Some(2),
        "unexpected code {code:?}: {}",
        stderr(&output)
    );
    if code == Some(1) {
        assert!(
            finding_paths(&report, "local_header_mismatch").contains(&"bad.txt".to_string()),
            "got {:?}",
            kinds(&report)
        );
    }
}

#[test]
fn wrong_crc32_is_a_finding_with_report_printed() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(
        &dir,
        "bad-crc.zip",
        &[
            RawEntry::text("good.txt", b"fine"),
            RawEntry::text("bad.txt", b"hello").with_crc(0xdead_beef),
        ],
    );
    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(finding_paths(&report, "checksum_mismatch"), vec!["bad.txt"]);
}

#[test]
fn concatenated_archives_use_the_last_central_directory() {
    let dir = tempfile::tempdir().unwrap();
    let first = build_zip(&[RawEntry::text("clean.txt", b"clean")]);
    let second = build_zip(&[RawEntry::text("../evil.txt", b"evil")]);
    let mut both = first.clone();
    both.extend_from_slice(&second);
    let archive = write_bytes(&dir, "two-cds.zip", &both);

    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(report["entry_count"], 1);
    assert_eq!(
        finding_paths(&report, "path_traversal"),
        vec!["../evil.txt".to_string()]
    );
}

#[test]
fn prefixed_archive_still_detects_duplicate_names() {
    let dir = tempfile::tempdir().unwrap();
    // A launcher stub before the ZIP, like a self-extracting archive.
    let mut prefixed = b"MZ this is a fake launcher stub".to_vec();
    prefixed.extend_from_slice(&build_zip(&duplicate_name_entries()));
    let archive = write_bytes(&dir, "prefixed.zip", &prefixed);

    let (output, report) = check_json(&archive, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(report["entry_count"], 2);
    assert_eq!(
        finding_paths(&report, "duplicate_entry_name"),
        vec!["same-name.txt".to_string()]
    );
}

// ---------------------------------------------------------------------------
// Zip bombs and lying sizes
// ---------------------------------------------------------------------------
