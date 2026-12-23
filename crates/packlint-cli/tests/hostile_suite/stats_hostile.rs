use crate::support::*;

#[test]
fn stats_handles_hostile_archives() {
    let dir = tempfile::tempdir().unwrap();

    // Duplicate names: stats must not crash even though the index hides one copy.
    let dup = write_raw(&dir, "dup.zip", &duplicate_name_entries());
    let mut command = packlint();
    command.arg("stats").arg(&dup).arg("--json");
    let output = run(command);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let stats = json(&output);
    assert_eq!(stats["entry_count"], 1);

    // Declared size lie: stats must fail cleanly, not report wrong totals.
    let liar = write_raw(
        &dir,
        "liar.zip",
        &[RawEntry::text("liar.txt", b"abc").with_declared_size(100)],
    );
    let mut command = packlint();
    command.arg("stats").arg(&liar).arg("--json");
    let output = run(command);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
    assert!(stderr(&output).starts_with("error:"));

    // Unparseable archive.
    let garbage = write_bytes(&dir, "garbage.zip", b"nope");
    let mut command = packlint();
    command.arg("stats").arg(&garbage);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));
}
