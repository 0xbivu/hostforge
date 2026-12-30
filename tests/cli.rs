use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};

fn hostforge(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hostforge"))
        .args(args)
        .output()
        .unwrap()
}

fn success(args: &[&str]) -> Output {
    let output = hostforge(args);
    assert!(
        output.status.success(),
        "{args:?} exited {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
    );
    output
}

fn write_scope(path: &Path, profile: &str, checks: &[&str], permissions: &[&str]) {
    let config = json!({
        "schema_version": 1,
        "profile": profile,
        "asset_id": "cli-fixture",
        "checks": checks,
        "permissions": permissions,
        "budget": { "max_checks": 2, "max_input_bytes": 64, "max_duration_ms": 30000 }
    });
    fs::write(path, serde_json::to_vec(&config).unwrap()).unwrap();
}

#[test]
fn cli_serves_and_verifies_a_complete_bundle() {
    let directory = tempfile::tempdir().unwrap();
    let scope = directory.path().join("scope.json");
    let base = directory.path().join("baseline");
    let retest = directory.path().join("retest");
    let copy = directory.path().join("copy");
    let config = scope.to_str().unwrap();
    let baseline = base.to_str().unwrap();
    let retest_target = retest.to_str().unwrap();
    let copy_target = copy.to_str().unwrap();
    write_scope(
        &scope,
        "quick",
        &["platform.runtime"],
        &["runtime_metadata"],
    );

    for args in [
        ["--help"].as_slice(),
        &["--version"],
        &["version"],
        &["doctor"],
        &["capabilities"],
        &["findings", "--help"],
        &["retest", "--help"],
        &["completions", "bash"],
    ] {
        assert!(!success(args).stdout.is_empty());
    }
    let doctor: Value = serde_json::from_slice(&success(&["doctor", "--json"]).stdout).unwrap();
    assert_eq!(doctor["network_required"], false);
    let capabilities: Value =
        serde_json::from_slice(&success(&["capabilities", "--json"]).stdout).unwrap();
    assert!(
        capabilities["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value["check"]["id"] == "platform.runtime")
    );

    success(&["assess", "--scope", config, "--output", baseline]);
    assert_eq!(
        success(&["validate", baseline]).stdout,
        b"Bundle valid. 0 findings and 1 evidence record.\n"
    );
    assert!(base.join("evidence/observations.json").is_file());
    assert_eq!(success(&["findings", baseline, "--json"]).stdout, b"[]\n");
    assert_eq!(success(&["findings", baseline]).stdout, b"0 findings\n");
    assert!(
        String::from_utf8(success(&["graph", baseline, "--format", "graphml"]).stdout)
            .unwrap()
            .contains("<graphml ")
    );
    let graph: Value = serde_json::from_slice(&success(&["graph", baseline]).stdout).unwrap();
    assert_eq!(graph["nodes"].as_array().unwrap().len(), 2);
    for format in [
        "json",
        "jsonl",
        "csv",
        "sarif",
        "graphml",
        "markdown",
        "ai-context",
    ] {
        success(&["export", baseline, "--format", format]);
    }
    success(&["export", baseline, "--output", copy_target]);
    success(&["validate", copy_target]);

    write_scope(
        &scope,
        "retest",
        &["platform.runtime"],
        &["runtime_metadata"],
    );
    assert_eq!(
        success(&[
            "retest",
            baseline,
            "--scope",
            config,
            "--output",
            retest_target
        ])
        .stdout,
        b"[]\n"
    );
    assert_eq!(
        success(&["compare", baseline, retest_target]).stdout,
        b"[]\n"
    );

    write_scope(
        &scope,
        "retest",
        &["platform.runtime", "linux.kernel.aslr"],
        &["runtime_metadata"],
    );
    assert_eq!(
        hostforge(&[
            "retest",
            baseline,
            "--scope",
            config,
            "--output",
            retest_target
        ])
        .status
        .code(),
        Some(1)
    );
    assert_eq!(hostforge(&["export", baseline]).status.code(), Some(2));
}

#[test]
fn cli_reports_blocked_checks_without_collecting_and_rejects_invalid_scope() {
    let directory = tempfile::tempdir().unwrap();
    let scope = directory.path().join("scope.json");
    let export = directory.path().join("blocked");
    let config = scope.to_str().unwrap();
    let bundle = export.to_str().unwrap();
    write_scope(&scope, "quick", &["platform.runtime"], &[]);
    assert_eq!(
        hostforge(&["assess", "--scope", config, "--output", bundle])
            .status
            .code(),
        Some(4)
    );
    assert_eq!(
        fs::read(export.join("evidence/observations.json")).unwrap(),
        b"[]\n"
    );
    let coverage: Vec<Value> =
        serde_json::from_slice(&fs::read(export.join("coverage.json")).unwrap()).unwrap();
    assert_eq!(
        coverage
            .iter()
            .find(|row| row["check_id"] == "platform.runtime")
            .unwrap()["status"],
        "blocked"
    );
    success(&["validate", bundle]);

    let bogus_export = directory.path().join("bogus");
    write_scope(
        &scope,
        "quick",
        &["unknown.permission.check"],
        &["runtime_metadata"],
    );
    assert_eq!(
        hostforge(&[
            "assess",
            "--scope",
            config,
            "--output",
            bogus_export.to_str().unwrap()
        ])
        .status
        .code(),
        Some(1)
    );
    assert!(!bogus_export.exists());
}
