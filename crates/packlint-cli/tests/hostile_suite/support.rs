//! Shared helpers for the red-team test suite.
#![allow(dead_code, unused_imports, mismatched_lifetime_syntaxes)]

//! Red-team tests: hostile archives, broken configs, and repair safety.
//!
//! Fixtures come from `tests/hostile/mod.rs` and are generated in code.


pub use std::ffi::CString;
pub use std::fs;
pub use std::os::unix::ffi::OsStrExt;
pub use std::path::{Path, PathBuf};
pub use std::process::{Child, Command, Output, Stdio};
pub use std::time::{Duration, Instant};

pub use crate::hostile::{
    build_zip, duplicate_name_entries, junk_entries, many_tiny_entries,
    normalized_collision_entries, segment_path_entries, special_entries, unicode_path_entries,
    write_fixture, zip_slip_entries, RawEntry,
};
pub use serde_json::Value;
pub use tempfile::TempDir;

pub fn packlint() -> Command {
    Command::new(env!("CARGO_BIN_EXE_packlint"))
}

pub fn run(mut command: Command) -> Output {
    command.output().expect("packlint should start")
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("stdout should be valid JSON")
}

pub fn write_raw(dir: &TempDir, name: &str, entries: &[RawEntry]) -> PathBuf {
    let path = dir.path().join(name);
    write_fixture(&path, entries).unwrap();
    path
}

pub fn write_bytes(dir: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, bytes).unwrap();
    path
}

pub fn dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

pub fn check_json(archive: &Path, extra: &[&str]) -> (Output, Value) {
    let mut command = packlint();
    command.arg("check").arg(archive).arg("--format").arg("json");
    command.args(extra);
    let output = run(command);
    let value = if output.stdout.is_empty() {
        Value::Null
    } else {
        json(&output)
    };
    (output, value)
}

pub fn findings_of<'a>(report: &'a Value, kind: &str) -> Vec<&'a Value> {
    report["findings"]
        .as_array()
        .map(|findings| {
            findings
                .iter()
                .filter(|finding| finding["kind"] == kind)
                .collect()
        })
        .unwrap_or_default()
}

pub fn finding_paths(report: &Value, kind: &str) -> Vec<String> {
    findings_of(report, kind)
        .iter()
        .filter_map(|finding| finding["path"].as_str().map(str::to_string))
        .collect()
}

/// Every finding kind present in a report, sorted and deduplicated.
pub fn kinds(report: &Value) -> Vec<String> {
    let mut kinds: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["kind"].as_str().unwrap().to_string())
        .collect();
    kinds.sort();
    kinds.dedup();
    kinds
}

/// Kill a child that takes longer than `timeout` and return `None`.
pub fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return Some(status);
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub fn run_with_timeout(mut command: Command, timeout: Duration) -> Result<Output, &'static str> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn packlint");
    if wait_with_timeout(&mut child, timeout).is_none() {
        return Err("packlint hung");
    }
    Ok(child.wait_with_output().expect("collect output"))
}

/// Run a command and return exit code, peak RSS in MiB, and wall time.
#[cfg(unix)]
pub fn run_measured(mut command: Command) -> (Option<i32>, f64, Duration) {
    command.stdout(Stdio::null()).stderr(Stdio::null());
    let start = Instant::now();
    let child = command.spawn().expect("spawn packlint");
    let pid = child.id() as i32;
    let mut status: libc::c_int = 0;
    // SAFETY: wait4 writes into valid pointers and pid is our child.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let waited = unsafe { libc::wait4(pid, &mut status, 0, &mut usage) };
    let elapsed = start.elapsed();
    assert_eq!(waited, pid, "wait4 failed");
    let code = if libc::WIFEXITED(status) {
        Some(libc::WEXITSTATUS(status))
    } else {
        None
    };
    // On Linux ru_maxrss is in KiB.
    let rss_mib = usage.ru_maxrss as f64 / 1024.0;
    std::mem::forget(child);
    (code, rss_mib, elapsed)
}

pub fn is_valid_uri_reference(uri: &str) -> bool {
    let bytes = uri.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
            continue;
        }
        let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/');
        if !allowed {
            return false;
        }
        index += 1;
    }
    true
}

/// Check the SARIF 2.1.0 fields packlint must emit and the URI rules for paths.
pub fn assert_valid_sarif(sarif: &Value) -> Vec<String> {
    assert_eq!(sarif["version"], "2.1.0");
    let schema = sarif["$schema"].as_str().expect("$schema");
    assert!(schema.contains("sarif"), "unexpected schema {schema}");
    let runs = sarif["runs"].as_array().expect("runs array");
    assert!(!runs.is_empty(), "runs must not be empty");
    let mut rule_ids: Vec<String> = Vec::new();

    for run in runs {
        let driver = &run["tool"]["driver"];
        let name = driver["name"].as_str().expect("tool.driver.name");
        assert!(!name.is_empty(), "tool.driver.name must not be empty");
        assert!(
            driver["rules"].is_array(),
            "tool.driver.rules must be an array"
        );
        for rule in driver["rules"].as_array().unwrap() {
            let id = rule["id"].as_str().expect("rule.id");
            assert!(!id.is_empty());
            assert!(!rule_ids.contains(&id.to_string()), "duplicate rule {id}");
            assert!(
                rule["shortDescription"]["text"]
                    .as_str()
                    .is_some_and(|text| !text.is_empty()),
                "rule {id} needs shortDescription.text"
            );
            let level = rule["defaultConfiguration"]["level"]
                .as_str()
                .expect("rule level");
            assert!(matches!(level, "error" | "warning" | "note" | "none"));
            rule_ids.push(id.to_string());
        }
        let results = run["results"].as_array().expect("results array");
        for result in results {
            let rule_id = result["ruleId"].as_str().expect("result.ruleId");
            assert!(
                rule_ids.contains(&rule_id.to_string()),
                "result ruleId {rule_id} is not in driver.rules"
            );
            let level = result["level"].as_str().expect("result.level");
            assert!(matches!(level, "error" | "warning" | "note" | "none"));
            assert!(
                result["message"]["text"]
                    .as_str()
                    .is_some_and(|text| !text.is_empty()),
                "result needs message.text"
            );
            let locations = result["locations"].as_array().expect("locations array");
            assert!(!locations.is_empty(), "result needs at least one location");
            let uri = locations[0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .expect("artifactLocation.uri");
            assert!(
                is_valid_uri_reference(uri),
                "artifactLocation.uri is not a valid URI reference: {uri:?}"
            );
            if let Some(entry) = locations[0].get("logicalLocations") {
                let entries = entry.as_array().expect("logicalLocations array");
                for logical in entries {
                    assert!(logical["fullyQualifiedName"].is_string());
                }
            }
        }
    }
    rule_ids
}

// ---------------------------------------------------------------------------
// Path attacks
// ---------------------------------------------------------------------------

