use crate::support::*;

#[test]
fn lying_declared_sizes_are_findings() {
    let dir = tempfile::tempdir().unwrap();

    let stored_declared_larger = write_raw(
        &dir,
        "declared-larger.zip",
        &[RawEntry::text("small.txt", b"abc").with_declared_size(100)],
    );
    let (output, report) = check_json(&stored_declared_larger, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(finding_paths(&report, "size_mismatch").contains(&"small.txt".to_string()));

    let stored_declared_smaller = write_raw(
        &dir,
        "declared-smaller.zip",
        &[RawEntry::text("large.txt", b"0123456789").with_declared_size(3)],
    );
    let (output, report) = check_json(&stored_declared_smaller, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(finding_paths(&report, "size_mismatch").contains(&"large.txt".to_string()));

    let huge_declared = write_raw(
        &dir,
        "huge-declared.zip",
        &[RawEntry::text("tiny.txt", b"tiny").with_declared_size(u32::MAX as u64)],
    );
    let started = Instant::now();
    let (output, report) = check_json(&huge_declared, &[]);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(finding_paths(&report, "entry_too_large").contains(&"tiny.txt".to_string()));
    assert!(finding_paths(&report, "size_mismatch").contains(&"tiny.txt".to_string()));

    // A deflated entry that claims to be smaller than it really is.
    let mut liar = RawEntry::deflate_zeros("liar.bin", 100_000);
    liar.uncompressed_size = 10;
    let deflated_liar = write_raw(&dir, "deflated-liar.zip", &[liar]);
    let (output, report) = check_json(&deflated_liar, &[]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "deflated size liar must not pass: {}",
        stdout(&output)
    );
    assert!(
        !findings_of(&report, "size_mismatch").is_empty()
            || !findings_of(&report, "checksum_mismatch").is_empty()
            || !findings_of(&report, "entry_read_error").is_empty(),
        "got {:?}",
        kinds(&report)
    );
}

#[cfg(unix)]
#[test]
fn one_gigabyte_bomb_stays_flat_and_finishes() {
    let dir = tempfile::tempdir().unwrap();
    let bomb = RawEntry::deflate_zeros("bomb.bin", 1024 * 1024 * 1024);
    let archive = write_raw(&dir, "bomb.zip", &[bomb]);
    let compressed = fs::metadata(&archive).unwrap().len();
    assert!(
        compressed < 16 * 1024 * 1024,
        "fixture should be tiny, got {compressed} bytes"
    );

    let mut command = packlint();
    command
        .arg("check")
        .arg(&archive)
        .args(["--preset", "generic", "--format", "json"]);
    let (code, peak_rss_mib, elapsed) = run_measured(command);
    assert_eq!(code, Some(1), "1 GiB bomb should fail the size and ratio limits");
    assert!(
        peak_rss_mib < 128.0,
        "peak RSS {peak_rss_mib:.1} MiB is not flat for a {compressed}-byte bomb"
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "1 GiB bomb check took {elapsed:?}"
    );

    // The same archive with a tiny entry limit must stop almost at once.
    let rules = dir.path().join("tiny.toml");
    fs::write(&rules, "max_entry_bytes = 1024\n").unwrap();
    let mut command = packlint();
    command
        .arg("check")
        .arg(&archive)
        .arg("--rules")
        .arg(&rules)
        .arg("--format")
        .arg("json");
    let (code, peak_rss_mib, elapsed) = run_measured(command);
    assert_eq!(code, Some(1));
    assert!(peak_rss_mib < 128.0, "peak RSS {peak_rss_mib:.1} MiB");
    assert!(
        elapsed < Duration::from_secs(10),
        "limited check took {elapsed:?}"
    );
}

#[cfg(unix)]
#[test]
fn many_tiny_entries_stay_flat_and_finish() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(&dir, "many.zip", &many_tiny_entries(20_000));

    let mut command = packlint();
    command
        .arg("check")
        .arg(&archive)
        .args(["--format", "json"]);
    let (code, peak_rss_mib, elapsed) = run_measured(command);
    assert_eq!(code, Some(0), "archive of unique tiny files should pass");
    assert!(
        peak_rss_mib < 128.0,
        "peak RSS {peak_rss_mib:.1} MiB for 20,000 entries"
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "20,000 entries took {elapsed:?}"
    );
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------
