use std::io::ErrorKind;
use std::path::Path;

use hostforge_binary::{MAX_FILE_BYTES, inspect_bytes, lab};

use crate::assessment::{Check, CheckSpec, DraftFinding, Outcome, RunContext, read_regular};
use crate::model::*;

pub(crate) const BINARY_CHECK: &str = "binary.static";
pub(crate) const LAB_CHECK: &str = "lab.parser_regression";
pub(crate) const BINARY_SOURCE: &str = "explicit-local-artifact";
pub(crate) const LAB_SOURCE: &str = "pinned-synthetic-parser-report";
const LAB_MAX_BYTES: u64 = 4096;

pub(crate) struct BinaryCheck;
pub(crate) static BINARY: BinaryCheck = BinaryCheck;

impl Check for BinaryCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: BINARY_CHECK,
            version: 1,
            description: "Inspect one explicitly selected binary for static hardening metadata.",
            operating_systems: &[],
            architectures: &[],
            permission: Permission::ArtifactRead,
            profiles: &[Profile::Deep],
            max_input_bytes: MAX_FILE_BYTES as u64,
            expected_evidence: "Artifact digest, format and per-image mitigation observations",
            interpretation: "Hardening findings apply to the inspected bytes.",
            limitations: "Static metadata does not establish runtime behavior, signature trust, or exploitability.",
        };
        &SPEC
    }

    fn run(&self, context: &RunContext<'_>) -> Outcome {
        let Some(path) = &context.inputs.artifact else {
            return Outcome::new(Status::Inconclusive, "Supply an explicit --artifact path.");
        };
        let bytes = match read_input(path, self.spec().max_input_bytes) {
            Ok(bytes) => bytes,
            Err(outcome) => return outcome,
        };
        if let Some(status) = context.interruption() {
            return Outcome::new(status, "Artifact check interrupted before inspection.");
        }
        let Ok(report) = inspect_bytes(&bytes, 0) else {
            return Outcome::new(
                Status::Inconclusive,
                "Artifact could not be parsed as a supported executable format.",
            );
        };

        let mut outcome =
            Outcome::new(Status::Passed, "Recorded static binary hardening metadata.");
        for image in &report.images {
            for finding in &image.findings {
                outcome.findings.push(DraftFinding {
                    affected_component: binary_component(
                        &report.sha256,
                        image.file_offset,
                        finding.id,
                    ),
                    classification: Classification::ConfirmedConfigurationWeakness,
                    severity: Severity::Low,
                    confidence: Confidence::High,
                    observation: format!("{} was reported by {}.", finding.id, finding.evidence),
                    evidence_indexes: vec![0],
                    advisory_id: None,
                    cwe: Vec::new(),
                    mitigations: Vec::new(),
                    potential_impact:
                        "The observed metadata can weaken a memory-protection barrier.".into(),
                    remediation: finding.remediation.into(),
                    limitations: self.spec().limitations.into(),
                });
            }
        }
        if !outcome.findings.is_empty() {
            outcome.status = Status::Findings;
        }
        outcome.evidence.push((
            BINARY_SOURCE,
            Observation::BinaryInspection {
                sha256: report.sha256,
                format: report.format,
                size: report.size as u64,
                images: report
                    .images
                    .into_iter()
                    .map(|image| BinaryImageEvidence {
                        architecture: image.architecture,
                        bits: image.bits,
                        file_offset: image.file_offset,
                        mitigations: image
                            .mitigations
                            .into_iter()
                            .map(|item| (item.id.into(), item.status))
                            .collect(),
                    })
                    .collect(),
            },
        ));
        outcome
    }
}

pub(crate) struct LabResultCheck;
pub(crate) static LAB_RESULT: LabResultCheck = LabResultCheck;

impl Check for LabResultCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: LAB_CHECK,
            version: 1,
            description: "Read a pinned result from a separately run synthetic parser lab.",
            operating_systems: &[],
            architectures: &[],
            permission: Permission::LabResultRead,
            profiles: &[Profile::ResearchLaboratory],
            max_input_bytes: LAB_MAX_BYTES,
            expected_evidence: "Result digest, parser regression status and bounded fixture counters",
            interpretation: "The imported report describes the bundled synthetic parser fixtures.",
            limitations: "The pin verifies exact report bytes. It does not establish authorship or validate a defect in an assessed artifact.",
        };
        &SPEC
    }

    fn run(&self, context: &RunContext<'_>) -> Outcome {
        let (Some(path), Some(pin)) = (
            &context.inputs.lab_report,
            &context.inputs.lab_report_sha256,
        ) else {
            return Outcome::new(
                Status::Inconclusive,
                "Supply a lab report and its trusted SHA-256 pin.",
            );
        };
        let bytes = match read_input(path, self.spec().max_input_bytes) {
            Ok(bytes) => bytes,
            Err(outcome) => return outcome,
        };
        let sha256 = digest(&bytes);
        if !sha256.eq_ignore_ascii_case(pin) {
            return Outcome::new(
                Status::Inconclusive,
                "The lab report digest differs from the trusted pin.",
            );
        }
        let Ok(report) = serde_json::from_slice::<lab::Report>(&bytes) else {
            return Outcome::new(
                Status::Inconclusive,
                "The lab report has an invalid schema.",
            );
        };
        if !report.is_consistent() {
            return Outcome::new(
                Status::Inconclusive,
                "The lab report has an unsupported version or inconsistent counts.",
            );
        }
        let mut outcome = if report.status == lab::Status::Completed {
            Outcome::new(
                Status::Passed,
                "Recorded a completed synthetic parser regression.",
            )
        } else {
            Outcome::new(
                Status::Inconclusive,
                "The imported synthetic parser regression was incomplete.",
            )
        };
        outcome.evidence.push((
            LAB_SOURCE,
            Observation::SyntheticParserLab { sha256, report },
        ));
        outcome
    }
}

fn read_input(path: &Path, limit: u64) -> Result<Vec<u8>, Outcome> {
    read_regular(path, limit).map_err(|error| {
        let status = if error.kind() == ErrorKind::PermissionDenied {
            Status::Blocked
        } else {
            Status::Inconclusive
        };
        Outcome::new(
            status,
            "The selected input could not be read as a bounded regular file.",
        )
    })
}
