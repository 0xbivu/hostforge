use crate::assessment::{Check, CheckSpec, DraftFinding, Outcome, RunContext};
use crate::model::{
    Classification, Confidence, Observation, Permission, Profile, Severity, Status,
    account_file_policy_violated,
};

pub(crate) struct AccountFilesCheck;
pub(crate) static ACCOUNT_FILES: AccountFilesCheck = AccountFilesCheck;

pub(super) const FILES: [&str; 2] = ["/etc/passwd", "/etc/group"];

impl Check for AccountFilesCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "unix.permissions.account_files",
            version: 1,
            description: "Check ownership and group or other write bits on local account and group metadata files.",
            operating_systems: &["linux", "macos"],
            architectures: &[],
            permission: Permission::PermissionMetadata,
            profiles: &[Profile::Standard, Profile::Deep],
            max_input_bytes: 0,
            expected_evidence: "Mode bits and a root-ownership flag from metadata for each account file",
            interpretation: "Non-root ownership or group or other write permission receives a finding.",
            limitations: "Covers two local files and traditional Unix mode bits. It does not evaluate ACLs, parent directories, identity providers, or effective privileges.",
        };
        &SPEC
    }

    fn run(&self, _: &RunContext<'_>) -> Outcome {
        let mut outcome = Outcome::new(
            Status::Passed,
            "Observed modes and ownership meet the check policy.",
        );
        for path in FILES {
            match account_file_metadata(path) {
                Ok((mode, root_owned)) => record(&mut outcome, self.spec(), path, mode, root_owned),
                Err(error) => record_failure(&mut outcome, path, error),
            }
        }
        outcome
    }
}

fn record_failure(outcome: &mut Outcome, path: &'static str, error: std::io::Error) {
    let failure = super::os_io_outcome(error);
    let detail = format!("Could not inspect {path}. {}", failure.detail);
    if matches!(outcome.status, Status::Passed | Status::Findings) {
        outcome.detail = detail;
    } else {
        outcome.detail.push(' ');
        outcome.detail.push_str(&detail);
    }
    outcome.status = match (outcome.status, failure.status) {
        _ if !outcome.evidence.is_empty() => Status::Inconclusive,
        (Status::Blocked, _) | (_, Status::Blocked) => Status::Blocked,
        (Status::Inconclusive, _) => Status::Inconclusive,
        (_, status) => status,
    };
}

#[cfg(unix)]
fn account_file_metadata(path: &str) -> std::io::Result<(u32, bool)> {
    use std::os::unix::fs::MetadataExt;

    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
    }
    Ok((metadata.mode() & 0o7777, metadata.uid() == 0))
}

#[cfg(not(unix))]
fn account_file_metadata(_: &str) -> std::io::Result<(u32, bool)> {
    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
}

fn record(
    outcome: &mut Outcome,
    spec: &CheckSpec,
    path: &'static str,
    mode: u32,
    root_owned: bool,
) {
    if matches!(
        outcome.status,
        Status::Unsupported | Status::Blocked | Status::Inconclusive
    ) {
        outcome.status = Status::Inconclusive;
    }
    let index = outcome.evidence.len();
    outcome
        .evidence
        .push((path, Observation::FilePermissions { mode, root_owned }));
    if !account_file_policy_violated(mode, root_owned) {
        return;
    }
    if outcome.status == Status::Passed {
        outcome.status = Status::Findings;
        outcome.detail =
            "Observed ownership or write bits differ from the account file policy.".into();
    }
    let owner = if root_owned { "root" } else { "non-root" };
    outcome.findings.push(DraftFinding {
        affected_component: path.into(),
        classification: Classification::ConfirmedConfigurationWeakness,
        severity: Severity::Medium,
        confidence: Confidence::High,
        observation: format!("Observed mode {mode:04o} and {owner} ownership."),
        evidence_indexes: vec![index],
        advisory_id: None,
        cwe: vec!["CWE-732".into()],
        mitigations: Vec::new(),
        potential_impact: "Writable account metadata could undermine local identity integrity."
            .into(),
        remediation:
            "Verify the expected account file owner and write permissions against your OS baseline."
                .into(),
        limitations: spec.limitations.into(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_file_failures_keep_both_reasons_in_either_order() {
        use std::io::ErrorKind::{InvalidData, NotFound, PermissionDenied};
        for (a, b, status) in [
            (PermissionDenied, NotFound, Status::Blocked),
            (InvalidData, NotFound, Status::Inconclusive),
            (PermissionDenied, InvalidData, Status::Blocked),
            (NotFound, NotFound, Status::Unsupported),
        ] {
            for errors in [[a, b], [b, a]] {
                let mut outcome = Outcome::new(Status::Passed, "");
                for (path, error) in FILES.into_iter().zip(errors) {
                    record_failure(&mut outcome, path, std::io::Error::new(error, "private"));
                }
                assert_eq!(outcome.status, status);
                assert!(FILES.iter().all(|path| outcome.detail.contains(path)));
                assert!(!outcome.detail.contains("private"));
                assert!(outcome.evidence.is_empty() && outcome.findings.is_empty());
            }
        }
    }

    #[test]
    fn separates_mode_and_ownership_findings_and_preserves_prior_incompleteness() {
        for (mode, root_owned, expected) in [
            (0o644, true, Status::Passed),
            (0o664, true, Status::Findings),
            (0o646, true, Status::Findings),
            (0o644, false, Status::Findings),
        ] {
            let mut outcome = Outcome::new(Status::Passed, "");
            record(
                &mut outcome,
                ACCOUNT_FILES.spec(),
                FILES[0],
                mode,
                root_owned,
            );
            assert_eq!(outcome.status, expected);
            assert_eq!(
                outcome.findings.len(),
                usize::from(expected == Status::Findings)
            );
            assert_eq!(outcome.evidence.len(), 1);
        }
        for denied in [0, 1] {
            let mut outcome = Outcome::new(Status::Passed, "");
            for (index, path) in FILES.into_iter().enumerate() {
                if index == denied {
                    record_failure(
                        &mut outcome,
                        path,
                        std::io::ErrorKind::PermissionDenied.into(),
                    );
                } else {
                    record(&mut outcome, ACCOUNT_FILES.spec(), path, 0o666, true);
                }
            }
            assert_eq!(outcome.status, Status::Inconclusive);
            assert!(outcome.detail.contains(FILES[denied]));
            assert_eq!(outcome.evidence[0].0, FILES[1 - denied]);
            assert_eq!(outcome.findings[0].evidence_indexes, [0]);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn configuration_findings_require_weak_permissions_on_the_referenced_path() {
        use crate::assessment::{Inputs, assess};
        use crate::model::{Budget, SCHEMA_VERSION, Scope};
        use std::sync::atomic::AtomicBool;

        struct Fixture;
        impl Check for Fixture {
            fn spec(&self) -> &'static CheckSpec {
                ACCOUNT_FILES.spec()
            }

            fn run(&self, _: &RunContext<'_>) -> Outcome {
                let mut outcome = Outcome::new(Status::Passed, "");
                record(&mut outcome, self.spec(), FILES[0], 0o666, true);
                record(&mut outcome, self.spec(), FILES[1], 0o644, true);
                outcome
            }
        }

        let mut report = assess(
            &[&Fixture],
            Scope {
                schema_version: SCHEMA_VERSION,
                asset_id: "synthetic-mode-test".into(),
                profile: Profile::Standard,
                checks: [Fixture.spec().id.into()].into_iter().collect(),
                permissions: [Permission::PermissionMetadata].into_iter().collect(),
                budget: Budget {
                    max_checks: 1,
                    max_input_bytes: 0,
                    max_duration_ms: 1000,
                },
            },
            &Inputs::default(),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(report.findings.len(), 1);
        let mut partial = report.clone();
        partial.evidence.pop();
        assert!(partial.validate().is_err());
        partial.coverage[0].status = Status::Inconclusive;
        partial.validate().unwrap();
        partial.findings.clear();
        assert!(partial.validate().is_err());

        let mut missing_finding = report.clone();
        missing_finding.evidence[1].observation = Observation::FilePermissions {
            mode: 0o666,
            root_owned: true,
        };
        assert!(missing_finding.validate().is_err());
        report.evidence[0].source = FILES[1].into();
        assert!(report.validate().is_err());
        report.evidence[0].source = FILES[0].into();
        report.evidence[0].observation = Observation::FilePermissions {
            mode: 0o644,
            root_owned: true,
        };
        assert!(report.validate().is_err());
    }
}
