use crate::support::*;

#[test]
fn closed_stdout_does_not_panic() {
    use std::io::Read;
    let dir = tempfile::tempdir().unwrap();
    let archive = write_raw(&dir, "junk-heavy.zip", &junk_entries(3000));

    let mut command = packlint();
    command
        .arg("check")
        .arg(&archive)
        .arg("--format")
        .arg("text")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn packlint");
    // Close the read end of stdout before packlint writes the large report.
    drop(child.stdout.take());
    let Some(status) = wait_with_timeout(&mut child, Duration::from_secs(20)) else {
        panic!("packlint hung while stdout was closed");
    };
    let mut stderr_text = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr_text)
        .unwrap();
    let code = status.code();
    assert!(
        code == Some(0) || code == Some(1),
        "closed stdout should keep the normal exit code, got {code:?}; stderr={stderr_text}"
    );
    assert!(
        !stderr_text.contains("panicked"),
        "packlint panicked on broken pipe: {stderr_text}"
    );
}

// ---------------------------------------------------------------------------
// Stats on hostile archives
// ---------------------------------------------------------------------------
