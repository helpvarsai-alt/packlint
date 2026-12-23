use crate::support::*;

#[cfg(unix)]
#[test]
fn non_regular_archive_paths_are_rejected_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("pipe.zip");
    let c_path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: CString is NUL-terminated and valid for the call.
    let result = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(result, 0, "mkfifo failed");

    let timeout = Duration::from_secs(5);
    for args in [
        vec!["check"],
        vec!["stats"],
        vec!["repair", "--out", "unused-out.zip"],
    ] {
        let mut command = packlint();
        command.arg(args[0]).arg(&fifo);
        command.args(&args[1..]);
        let output = run_with_timeout(command, timeout)
            .unwrap_or_else(|_| panic!("packlint {:?} hung on a FIFO archive path", args[0]));
        assert_eq!(
            output.status.code(),
            Some(2),
            "{} on FIFO: stdout={} stderr={}",
            args[0],
            stdout(&output),
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("not a regular file"),
            "{}",
            stderr(&output)
        );
    }

    // /dev/null is a character device, not a regular file.
    let mut command = packlint();
    command.arg("check").arg("/dev/null");
    let output = run_with_timeout(command, timeout).expect("check on /dev/null hung");
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("not a regular file"));
    assert_eq!(dir_names(dir.path()), vec!["pipe.zip"]);
}

// ---------------------------------------------------------------------------
// Broken pipe: a broken tool closing our stdout must not panic
// ---------------------------------------------------------------------------
