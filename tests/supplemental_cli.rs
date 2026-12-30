use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use hostforge::export::{load_bundle, render};
use hostforge::model::{
    Classification, Confidence, Finding, Observation, Severity, Status, digest,
};
use serde_json::{Value, json};

const BINARY: &str = "binary.static";
const LAB: &str = "lab.parser_regression";

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hostforge"))
        .args(args)
        .output()
        .unwrap()
}

fn successful(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn scope(path: &Path, permissions: &[&str]) {
    fs::write(
        path,
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "profile": "custom",
            "asset_id": "supplemental-fixture",
            "checks": [BINARY, LAB],
            "permissions": permissions,
            "budget": {
                "max_checks": 2,
                "max_input_bytes": 33 * 1024 * 1024,
                "max_duration_ms": 30000
            }
        }))
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn scoped_artifact_and_pinned_lab_round_trip_without_conflating_their_subjects() {
    let dir = tempfile::tempdir().unwrap();
    let scope_file = dir.path().join("scope.json");
    let artifact = dir.path().join("private-fixture-path.elf");
    let bytes = include_bytes!("../crates/hostforge-binary/src/lab/fixtures/fixture.elf");
    fs::write(&artifact, bytes).unwrap();
    let raw_lab = successful(cli(&["lab", "test", "--cases", "8", "--json"]));
    let lab = dir.path().join("private-lab-path.json");
    fs::write(&lab, &raw_lab).unwrap();
    let bundle = dir.path().join("bundle");
    scope(&scope_file, &["artifact_read", "lab_result_read"]);

    successful(cli(&[
        "assess",
        "--scope",
        scope_file.to_str().unwrap(),
        "--artifact",
        artifact.to_str().unwrap(),
        "--lab-report",
        lab.to_str().unwrap(),
        "--lab-report-sha256",
        &digest(&raw_lab),
        "--output",
        bundle.to_str().unwrap(),
    ]));
    successful(cli(&["validate", bundle.to_str().unwrap()]));
    let mut report = load_bundle(&bundle).unwrap();
    let binary = report
        .evidence
        .iter()
        .find(|entry| entry.check_id == BINARY)
        .unwrap();
    assert!(
        matches!(&binary.observation, Observation::BinaryInspection { sha256, .. } if sha256 == &digest(bytes))
    );
    let baseline_lab = report
        .evidence
        .iter()
        .find(|entry| entry.check_id == LAB)
        .unwrap();
    assert_eq!(report.validation_results.len(), 1);
    assert_eq!(report.validation_results[0].evidence_ref, baseline_lab.id);
    assert!(
        matches!(&baseline_lab.observation, Observation::SyntheticParserLab { sha256, report }
        if sha256 == &digest(&raw_lab) && report.accepted_mutations + report.rejected_mutations == 8)
    );

    let bundle_path = bundle.to_str().unwrap();
    let exported = successful(cli(&[
        "export",
        bundle_path,
        "--format",
        "validation-results",
    ]));
    assert_eq!(
        exported,
        fs::read(bundle.join("validation-results.json")).unwrap()
    );
    let graph: Value = serde_json::from_slice(&successful(cli(&["graph", bundle_path]))).unwrap();
    let nodes = graph["nodes"].as_array().unwrap();
    let kind = |target: &Value| &nodes.iter().find(|node| node["id"] == *target).unwrap()["kind"];
    let edges = graph["edges"].as_array().unwrap();
    assert!(
        edges
            .iter()
            .any(|edge| kind(&edge["target"]) == "binary_artifact")
    );
    assert!(
        edges
            .iter()
            .any(|edge| kind(&edge["source"]) == "validation"
                && kind(&edge["target"]) == "evidence"
                && edge["evidence_refs"][0] == baseline_lab.id)
    );
    assert!(
        !edges
            .iter()
            .any(|edge| kind(&edge["source"]) == "validation"
                && kind(&edge["target"]) == "binary_artifact")
    );
    let graphml = fs::read_to_string(bundle.join("exposure-graph.graphml")).unwrap();
    assert!(graphml.contains("binary_artifact") && graphml.contains("synthetic_parser_regression"));
    for name in [
        "evidence/observations.json",
        "exposure-graph.json",
        "ai-context.json",
    ] {
        let content = fs::read_to_string(bundle.join(name)).unwrap();
        assert!(!content.contains("private-fixture-path") && !content.contains("private-lab-path"));
    }
    let ai = fs::read_to_string(bundle.join("ai-context.json")).unwrap();
    assert!(!ai.contains(&digest(bytes)) && !ai.contains(&digest(&raw_lab)));

    // A synthetic metadata record exercises finding linkage without changing or running an executable.
    let binary = report
        .evidence
        .iter_mut()
        .find(|entry| entry.check_id == BINARY)
        .unwrap();
    let Observation::BinaryInspection { images, sha256, .. } = &mut binary.observation else {
        panic!("expected binary observation");
    };
    images[0].mitigations.insert(
        "non_executable_stack".into(),
        hostforge_binary::Observation::Absent,
    );
    let component = format!(
        "sha256:{sha256}:{}:non_executable_stack",
        images[0].file_offset
    );
    let binary_evidence_id = binary.id.clone();
    report
        .coverage
        .iter_mut()
        .find(|row| row.check_id == BINARY)
        .unwrap()
        .status = Status::Findings;
    assert!(report.validate().is_err());
    report.findings.push(Finding {
        id: Finding::identifier(BINARY, &component, None),
        check_id: BINARY.into(),
        check_version: 1,
        affected_component: component,
        classification: Classification::ConfirmedConfigurationWeakness,
        validation_status: Classification::ConfirmedConfigurationWeakness.into(),
        confidence: Confidence::High,
        severity: Severity::Low,
        observation: "Synthetic hardening metadata.".into(),
        evidence_refs: vec![binary_evidence_id],
        assessed_at: report.system.assessed_at,
        platform: report.system.platform.clone(),
        advisory_id: None,
        cwe: vec![],
        mitigations: vec![],
        potential_impact: "Synthetic example.".into(),
        remediation: "Review static hardening settings.".into(),
        limitations: "Synthetic example.".into(),
    });
    let files = render(&report).unwrap();
    let graph: Value = serde_json::from_slice(&files["exposure-graph.json"]).unwrap();
    let binary_id = graph["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["kind"] == "binary_artifact")
        .unwrap()["id"]
        .clone();
    assert!(
        graph["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|edge| edge["relationship"] == "concerns" && edge["target"] == binary_id)
    );
    report.validation_results[0].evidence_ref = report.findings[0].evidence_refs[0].clone();
    assert!(report.validate().is_err());
}

#[test]
fn scope_blocks_reads_and_pinned_invalid_reports_remain_inconclusive() {
    let dir = tempfile::tempdir().unwrap();
    let scope_file = dir.path().join("scope.json");
    let missing = dir.path().join("missing");
    let blocked = dir.path().join("blocked");
    scope(&scope_file, &[]);
    let result = cli(&[
        "assess",
        "--scope",
        scope_file.to_str().unwrap(),
        "--artifact",
        missing.to_str().unwrap(),
        "--lab-report",
        missing.to_str().unwrap(),
        "--lab-report-sha256",
        &"0".repeat(64),
        "--output",
        blocked.to_str().unwrap(),
    ]);
    assert_eq!(result.status.code(), Some(4));
    let report = load_bundle(&blocked).unwrap();
    assert!(report.evidence.is_empty() && report.validation_results.is_empty());
    for id in [BINARY, LAB] {
        assert_eq!(
            report
                .coverage
                .iter()
                .find(|row| row.check_id == id)
                .unwrap()
                .status,
            Status::Blocked
        );
    }

    scope(&scope_file, &["lab_result_read"]);
    let invalid = dir.path().join("invalid.json");
    let bytes = br#"{"schema_version":1,"status":"completed","passed_baselines":0,"accepted_mutations":4294967295,"rejected_mutations":1}"#;
    fs::write(&invalid, bytes).unwrap();
    for (name, pin) in [
        ("untrusted", "0".repeat(64)),
        ("inconsistent", digest(bytes)),
    ] {
        let bundle = dir.path().join(name);
        let output = cli(&[
            "assess",
            "--scope",
            scope_file.to_str().unwrap(),
            "--lab-report",
            invalid.to_str().unwrap(),
            "--lab-report-sha256",
            &pin,
            "--output",
            bundle.to_str().unwrap(),
        ]);
        assert_eq!(output.status.code(), Some(4));
        let report = load_bundle(&bundle).unwrap();
        assert!(report.validation_results.is_empty() && report.evidence.is_empty());
        assert_eq!(
            report
                .coverage
                .iter()
                .find(|row| row.check_id == LAB)
                .unwrap()
                .status,
            Status::Inconclusive
        );
    }
}
