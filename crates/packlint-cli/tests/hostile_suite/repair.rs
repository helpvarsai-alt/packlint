use crate::support::*;

#[test]
fn repair_refuses_duplicate_names_and_unsafe_paths() {
    let dir = tempfile::tempdir().unwrap();

    let dup_input = write_raw(&dir, "dup.zip", &duplicate_name_entries());
    let dup_bytes = fs::read(&dup_input).unwrap();
    let mut command = packlint();
    command
        .arg("repair")
        .arg(&dup_input)
        .arg("--out")
        .arg(dir.path().join("dup-out.zip"))
        .args(["--dedupe", "--strip-junk"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("duplicate entry name"),
        "{}",
        stderr(&output)
    );
    assert_eq!(fs::read(&dup_input).unwrap(), dup_bytes);
    assert!(!dir.path().join("dup-out.zip").exists());
    assert_eq!(dir_names(dir.path()), vec!["dup.zip"]);

    let slip_input = write_raw(
        &dir,
        "slip.zip",
        &[
            RawEntry::text("ok.txt", b"ok"),
            RawEntry::text("../evil.txt", b"evil"),
        ],
    );
    let slip_bytes = fs::read(&slip_input).unwrap();
    let mut command = packlint();
    command
        .arg("repair")
        .arg(&slip_input)
        .arg("--out")
        .arg(dir.path().join("slip-out.zip"))
        .arg("--strip-junk");
    let output = run(command);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
    assert!(
        stderr(&output).contains("unsafe path"),
        "{}",
        stderr(&output)
    );
    assert_eq!(fs::read(&slip_input).unwrap(), slip_bytes);
    assert!(!dir.path().join("slip-out.zip").exists());
    assert_eq!(dir_names(dir.path()), vec!["dup.zip", "slip.zip"]);
}

#[test]
fn repair_failed_copy_keeps_input_and_cleans_up() {
    let dir = tempfile::tempdir().unwrap();
    let input = write_raw(
        &dir,
        "broken-entry.zip",
        &[
            RawEntry::text(".DS_Store", b"x"),
            RawEntry::text("broken.bin", b"data").with_crc(0),
        ],
    );
    let bytes = fs::read(&input).unwrap();
    let out = dir.path().join("out.zip");

    let mut command = packlint();
    command
        .arg("repair")
        .arg(&input)
        .arg("--out")
        .arg(&out)
        .arg("--strip-junk");
    let output = run(command);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
    assert_eq!(fs::read(&input).unwrap(), bytes);
    assert!(!out.exists());
    assert_eq!(dir_names(dir.path()), vec!["broken-entry.zip"]);
}

#[test]
fn repair_same_path_forms_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let input = write_raw(&dir, "in.zip", &[RawEntry::text("a.txt", b"a")]);
    let bytes = fs::read(&input).unwrap();

    let symlink_path = dir.path().join("link-to-input.zip");
    std::os::unix::fs::symlink(&input, &symlink_path).unwrap();

    let outputs: Vec<PathBuf> = vec![
        input.clone(),
        dir.path().join(".").join("in.zip"),
        sub.join("..").join("in.zip"),
        symlink_path.clone(),
    ];
    for out in outputs {
        let mut command = packlint();
        command
            .arg("repair")
            .arg(&input)
            .arg("--out")
            .arg(&out)
            .args(["--strip-junk", "--dedupe"]);
        let output = run(command);
        assert_eq!(
            output.status.code(),
            Some(2),
            "out {:?} should be refused; stdout={} stderr={}",
            out,
            stdout(&output),
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("never modifies the input"),
            "{}",
            stderr(&output)
        );
        assert_eq!(fs::read(&input).unwrap(), bytes);
    }
    // The symlink is still a symlink and nothing else was left behind.
    assert!(fs::symlink_metadata(&symlink_path)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        dir_names(dir.path()),
        vec!["in.zip", "link-to-input.zip", "sub"]
    );
}

#[test]
fn repair_output_problems_keep_input_and_clean_up() {
    let dir = tempfile::tempdir().unwrap();
    let input = write_raw(
        &dir,
        "in.zip",
        &[
            RawEntry::text(".DS_Store", b"junk"),
            RawEntry::text("keep.txt", b"data"),
        ],
    );
    let bytes = fs::read(&input).unwrap();

    // Output directory does not exist.
    let missing_dir_out = dir.path().join("missing").join("out.zip");
    let mut command = packlint();
    command
        .arg("repair")
        .arg(&input)
        .arg("--out")
        .arg(&missing_dir_out)
        .args(["--strip-junk", "--dedupe"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("does not exist"));
    assert_eq!(fs::read(&input).unwrap(), bytes);
    assert!(!missing_dir_out.exists());

    // Failure between temp write and rename: --out is an existing non-empty directory.
    let out_dir = dir.path().join("output-dir");
    fs::create_dir(&out_dir).unwrap();
    fs::write(out_dir.join("marker.txt"), b"keep me").unwrap();
    let mut command = packlint();
    command
        .arg("repair")
        .arg(&input)
        .arg("--out")
        .arg(&out_dir)
        .args(["--strip-junk", "--dedupe"]);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
    assert!(stderr(&output).starts_with("error:"));
    assert_eq!(fs::read(&input).unwrap(), bytes);
    assert_eq!(fs::read(out_dir.join("marker.txt")).unwrap(), b"keep me");
    // No temporary files stay in the parent directory.
    assert_eq!(dir_names(dir.path()), vec!["in.zip", "output-dir"]);
    assert_eq!(dir_names(&out_dir), vec!["marker.txt"]);

    // Archive that fails to parse.
    let garbage = write_bytes(&dir, "garbage.zip", b"not a zip archive");
    let garbage_bytes = fs::read(&garbage).unwrap();
    let garbage_out = dir.path().join("garbage-out.zip");
    let mut command = packlint();
    command
        .arg("repair")
        .arg(&garbage)
        .arg("--out")
        .arg(&garbage_out);
    let output = run(command);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(fs::read(&garbage).unwrap(), garbage_bytes);
    assert!(!garbage_out.exists());
    assert_eq!(
        dir_names(dir.path()),
        vec!["garbage.zip", "in.zip", "output-dir"]
    );
}

#[test]
fn repair_read_only_output_directory_fails_cleanly() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let input = write_raw(
        &dir,
        "in.zip",
        &[
            RawEntry::text(".DS_Store", b"junk"),
            RawEntry::text("keep.txt", b"data"),
        ],
    );
    let bytes = fs::read(&input).unwrap();
    let locked = dir.path().join("locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();

    let out = locked.join("out.zip");
    let mut command = packlint();
    command
        .arg("repair")
        .arg(&input)
        .arg("--out")
        .arg(&out)
        .args(["--strip-junk", "--dedupe"]);
    let output = run(command);
    // Root ignores directory permissions, so only assert when the create would fail.
    let can_write = fs::write(locked.join("probe"), b"x").is_ok();
    if can_write {
        fs::remove_file(locked.join("probe")).unwrap();
        fs::remove_file(&out).ok();
    } else {
        assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
        assert!(stderr(&output).starts_with("error:"));
        assert!(!out.exists());
        assert_eq!(dir_names(&locked), Vec::<String>::new());
    }
    assert_eq!(fs::read(&input).unwrap(), bytes);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
}
