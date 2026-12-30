use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use hostforge::assessment::{
    Check, CheckSpec, Inputs, Outcome, RunContext, assess, read_regular, registry,
};
use hostforge::compare::{Change, compare};
use hostforge::export::{Manifest, json_bytes, load_bundle, render, write_bundle};
use hostforge::model::*;
use proptest::prelude::*;
use serde_json::{Value, json};
use tempfile::TempDir;

const ADVISORIES: &str = "packages.vendor-advisories";

fn scope(checks: &[&str], permissions: &[Permission]) -> Scope {
    Scope {
        schema_version: SCHEMA_VERSION,
        profile: Profile::Custom,
        asset_id: "private-fixture-asset".into(),
        checks: checks.iter().map(|id| id.to_string()).collect(),
        permissions: permissions.iter().copied().collect(),
        budget: Budget {
            max_checks: 16,
            max_input_bytes: 4 * 1024 * 1024,
            max_duration_ms: 30_000,
        },
    }
}

fn status(report: &Report, id: &str) -> Status {
    report
        .coverage
        .iter()
        .find(|row| row.check_id == id)
        .unwrap()
        .status
}

struct CountedCheck {
    spec: &'static CheckSpec,
    calls: AtomicUsize,
    cancel: Option<&'static AtomicBool>,
}

impl Check for CountedCheck {
    fn spec(&self) -> &'static CheckSpec {
        self.spec
    }

    fn run(&self, context: &RunContext<'_>) -> Outcome {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if let Some(cancelled) = self.cancel {
            cancelled.store(true, Ordering::Relaxed);
        }
        let mut outcome = Outcome::new(Status::Passed, "synthetic result");
        outcome.evidence.push((
            "fixture:runtime",
            Observation::Runtime {
                platform: context.platform.clone(),
            },
        ));
        outcome
    }
}

static FIRST: CheckSpec = CheckSpec {
    id: "test.a",
    version: 1,
    description: "test",
    operating_systems: &[],
    architectures: &[],
    permission: Permission::RuntimeMetadata,
    profiles: &[Profile::Quick],
    max_input_bytes: 32,
    expected_evidence: "none",
    interpretation: "test",
    limitations: "synthetic",
};
static SECOND: CheckSpec = CheckSpec {
    id: "test.b",
    ..FIRST
};
static UNSUPPORTED: CheckSpec = CheckSpec {
    id: "test.c",
    architectures: &["unsupported-fixture"],
    ..FIRST
};

#[test]
fn selection_never_dispatches_outside_scope_or_budget() {
    let a = CountedCheck {
        spec: &FIRST,
        calls: AtomicUsize::new(0),
        cancel: None,
    };
    let b = CountedCheck {
        spec: &SECOND,
        calls: AtomicUsize::new(0),
        cancel: None,
    };
    let c = CountedCheck {
        spec: &UNSUPPORTED,
        calls: AtomicUsize::new(0),
        cancel: None,
    };
    let registry: &[&dyn Check] = &[&b, &c, &a];
    let options = Inputs::default();
    let cancelled = AtomicBool::new(false);

    let report = assess(
        registry,
        scope(&["test.a", "test.c"], &[]),
        &options,
        &cancelled,
    )
    .unwrap();
    assert_eq!(status(&report, "test.a"), Status::Blocked);
    assert_eq!(status(&report, "test.b"), Status::OutOfScope);
    assert_eq!(status(&report, "test.c"), Status::Unsupported);

    let mut research = scope(&["test.a"], &[Permission::RuntimeMetadata]);
    research.profile = Profile::ResearchLaboratory;
    let report = assess(registry, research, &options, &cancelled).unwrap();
    assert_eq!(status(&report, "test.a"), Status::ProfileSkipped);

    let mut limit = scope(&["test.a", "test.b"], &[Permission::RuntimeMetadata]);
    limit.budget.max_input_bytes = 32;
    let limited = assess(registry, limit, &options, &cancelled).unwrap();
    assert_eq!(status(&limited, "test.a"), Status::Passed);
    assert_eq!(status(&limited, "test.b"), Status::BudgetSkipped);
    assert_eq!(limited.evidence.len(), 1);
    assert_eq!(limited.evidence[0].check_id, "test.a");
    let directory = tempfile::tempdir().unwrap();
    let bundle = directory.path().join("private-registry");
    write_bundle(&limited, &bundle).unwrap();
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_hostforge"))
        .arg("validate")
        .arg(bundle)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("unknown check test.a"));
    assert_eq!(a.calls.load(Ordering::Relaxed), 1);
    assert_eq!(b.calls.load(Ordering::Relaxed), 0);
    assert_eq!(c.calls.load(Ordering::Relaxed), 0);

    let mut count_limit = scope(&["test.a", "test.b"], &[Permission::RuntimeMetadata]);
    count_limit.budget.max_checks = 1;
    let count_limited = assess(registry, count_limit, &options, &cancelled).unwrap();
    assert_eq!(status(&count_limited, "test.a"), Status::Passed);
    assert_eq!(status(&count_limited, "test.b"), Status::BudgetSkipped);
    assert_eq!(a.calls.load(Ordering::Relaxed), 2);
    assert_eq!(b.calls.load(Ordering::Relaxed), 0);

    cancelled.store(true, Ordering::Relaxed);
    let report = assess(
        registry,
        scope(&["test.a", "test.b"], &[Permission::RuntimeMetadata]),
        &options,
        &cancelled,
    )
    .unwrap();
    assert_eq!(status(&report, "test.a"), Status::Cancelled);
    assert_eq!(status(&report, "test.b"), Status::Cancelled);
    assert_eq!(a.calls.load(Ordering::Relaxed), 2);

    assert!(
        assess(
            registry,
            scope(&["test.*"], &[Permission::RuntimeMetadata]),
            &options,
            &cancelled
        )
        .is_err()
    );
    assert!(
        assess(
            &[&a, &a],
            scope(&["test.a"], &[Permission::RuntimeMetadata]),
            &options,
            &cancelled
        )
        .is_err()
    );
}

#[test]
fn cancellation_discards_results_from_running_checks() {
    static CANCELLED: AtomicBool = AtomicBool::new(false);
    let active = CountedCheck {
        spec: &FIRST,
        calls: AtomicUsize::new(0),
        cancel: Some(&CANCELLED),
    };
    let report = assess(
        &[&active],
        scope(&["test.a"], &[Permission::RuntimeMetadata]),
        &Inputs::default(),
        &CANCELLED,
    )
    .unwrap();
    assert_eq!(active.calls.load(Ordering::Relaxed), 1);
    assert_eq!(status(&report, "test.a"), Status::Cancelled);
    assert!(report.evidence.is_empty());
}

fn fixture(dir: &TempDir, version: &str, release: &str, lifetime: i64) -> Inputs {
    let timestamp = now().unwrap();
    let advisory_identity = json!({
        "distribution": "fixture-debian", "release": "12", "architecture": "amd64", "package": "private-fixture-package"
    });
    let mut inventory_identity = advisory_identity.clone();
    inventory_identity["release"] = json!(release);
    let inventory = json!({
        "schema_version": 1,
        "collected_at": timestamp - 60,
        "source": "private-fixture-inventory",
        "packages": [{ "identity": inventory_identity, "version": version }]
    });
    let snapshot = json!({
        "schema_version": 1,
        "publisher": "private-fixture-vendor",
        "source": "https://private-fixture.invalid/advisories",
        "license": "CC0-1.0",
        "issued_at": timestamp - 60,
        "expires_at": timestamp.checked_add_signed(lifetime).unwrap(),
        "advisories": [{
            "id": "HF-DEMO-001",
            "cwe": ["CWE-20"],
            "identity": advisory_identity,
            "vendor_reference": "https://private-fixture.invalid/HF-DEMO-001",
            "severity": "high",
            "policy": { "kind": "dpkg_fixed", "fixed": "1:1.2-1+deb12u2", "introduced": "1:1.2-1" }
        }]
    });
    let inv = dir.path().join("inventory.json");
    let adv = dir.path().join("advisories.json");
    let bytes = json_bytes(&snapshot).unwrap();
    fs::write(&inv, json_bytes(&inventory).unwrap()).unwrap();
    fs::write(&adv, &bytes).unwrap();
    Inputs {
        inventory: Some(inv),
        advisories: Some(adv),
        advisory_sha256: Some(digest(&bytes)),
        ..Inputs::default()
    }
}

fn advisory_report(inputs: &Inputs) -> Report {
    let scope = scope(&[ADVISORIES], &[Permission::AdvisoryInputs]);
    assess(&registry(), scope, inputs, &AtomicBool::new(false)).unwrap()
}

#[test]
fn advisory_outcomes_and_retests_preserve_uncertainty() {
    let dir = tempfile::tempdir().unwrap();
    let affected = advisory_report(&fixture(&dir, "1:1.2-1+deb12u1", "12", 3600));
    assert_eq!(status(&affected, ADVISORIES), Status::Findings);
    assert_eq!(
        affected.findings[0].classification,
        Classification::PotentialKnownVulnerability
    );
    assert_eq!(affected.findings[0].severity, Severity::High);
    assert_eq!(affected.findings[0].confidence, Confidence::Medium);
    assert_eq!(
        compare(&affected, &affected).unwrap()[0].change,
        Change::StillObserved
    );

    let fixed = advisory_report(&fixture(&dir, "1:1.2-1+deb12u2", "12", 3600));
    assert_eq!(status(&fixed, ADVISORIES), Status::Passed);
    assert_eq!(
        compare(&affected, &fixed).unwrap()[0].change,
        Change::NoLongerObserved
    );

    let different_release = advisory_report(&fixture(&dir, "1:1.2-1+deb12u1", "13", 3600));
    assert_eq!(
        status(&different_release, ADVISORIES),
        Status::NotApplicable
    );
    assert_eq!(
        compare(&affected, &different_release).unwrap()[0].change,
        Change::Unverified
    );

    let stale = advisory_report(&fixture(&dir, "1:1.2-1+deb12u2", "12", -1));
    assert_eq!(status(&stale, ADVISORIES), Status::Inconclusive);
    assert!(stale.findings.is_empty());

    let mut pin_mismatch = fixture(&dir, "1:1.2-1+deb12u1", "12", 3600);
    pin_mismatch.advisory_sha256 = Some("0".repeat(64));
    let bad = advisory_report(&pin_mismatch);
    assert_eq!(status(&bad, ADVISORIES), Status::Inconclusive);
    assert!(bad.evidence.is_empty());

    let mut forged = affected.clone();
    forged.findings[0]
        .evidence_refs
        .retain(|reference| reference == "ev-000001");
    assert!(forged.validate().is_err());
    forged = affected.clone();
    forged.system.scope.asset_id = "other-asset".into();
    assert!(compare(&affected, &forged).is_err());
}

#[test]
fn retest_requires_consistent_patch_evidence_and_current_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let mut affected = advisory_report(&fixture(&dir, "1:1.2-1+deb12u1", "12", 3600));
    let fixed = advisory_report(&fixture(&dir, "1:1.2-1+deb12u2", "12", 3600));
    let mut older = fixed.clone();
    let Observation::PackageAssessment {
        inventory_collected_at,
        ..
    } = &mut older.evidence[1].observation
    else {
        panic!("missing package assessment");
    };
    *inventory_collected_at = affected.system.assessed_at - 120;
    older.validate().unwrap();
    assert_eq!(
        compare(&affected, &older).unwrap()[0].change,
        Change::Unverified
    );

    let mut older_snapshot = fixed.clone();
    let Observation::AdvisorySnapshot { issued_at, .. } =
        &mut older_snapshot.evidence[0].observation
    else {
        panic!("missing advisory snapshot");
    };
    *issued_at = affected.system.assessed_at - 120;
    assert_eq!(
        compare(&affected, &older_snapshot).unwrap()[0].change,
        Change::Unverified
    );

    let mut conflicting = fixed.clone();
    let Observation::PackageAssessment {
        installed_version, ..
    } = &mut conflicting.evidence[1].observation
    else {
        panic!("missing package assessment");
    };
    *installed_version = "1:1.2-1+deb12u1".into();
    assert!(conflicting.validate().is_err());
    assert!(compare(&affected, &conflicting).is_err());

    let mut duplicate = fixed.clone();
    let mut entry = duplicate.evidence[1].clone();
    entry.id = evidence_id(2);
    duplicate.evidence.push(entry);
    assert!(duplicate.validate().is_err());

    let mut expired = fixed;
    let Observation::AdvisorySnapshot { expires_at, .. } = &mut expired.evidence[0].observation
    else {
        panic!("missing advisory snapshot");
    };
    *expires_at = expired.system.assessed_at;
    assert!(expired.validate().is_err());

    let mut unrelated = affected.clone();
    unrelated.findings[0].cwe.clear();
    assert!(unrelated.validate().is_err());

    affected.findings.clear();
    affected
        .coverage
        .iter_mut()
        .find(|row| row.check_id == ADVISORIES)
        .unwrap()
        .status = Status::Passed;
    assert!(affected.validate().is_err());
}

#[test]
fn builtin_results_must_fit_the_recorded_authorization_and_budget() {
    let dir = tempfile::tempdir().unwrap();
    let report = advisory_report(&fixture(&dir, "1:1.2-1+deb12u2", "12", 3600));
    let mut changed = report.clone();
    changed.system.scope.permissions.clear();
    assert!(changed.validate().is_err());

    changed = report.clone();
    changed.system.scope.profile = Profile::Quick;
    assert!(changed.validate().is_err());

    changed = report.clone();
    changed.system.scope.budget.max_input_bytes = 0;
    assert!(changed.validate().is_err());

    changed = report.clone();
    changed.evidence.clear();
    assert!(changed.validate().is_err());

    changed = report;
    changed.evidence[0].observation = Observation::JournaldPolicy {
        configured_storage: Some(JournalStorage::Volatile),
        configured_forward_to_syslog: None,
    };
    assert!(changed.validate().is_err());
}

#[test]
fn platform_evidence_is_bound_to_its_check_and_recorded_target() {
    let mut report = assess(
        &registry(),
        scope(&["platform.runtime"], &[Permission::RuntimeMetadata]),
        &Inputs::default(),
        &AtomicBool::new(false),
    )
    .unwrap();
    let check = "linux.accounts.shadow_aging_defaults";
    let scope = &mut report.system.scope;
    scope.checks.insert(check.into());
    scope.permissions.insert(Permission::AccountPolicy);
    let row = report
        .coverage
        .iter_mut()
        .find(|row| row.check_id == check)
        .unwrap();
    row.status = Status::Passed;
    report.system.platform.os = "linux".into();
    report.evidence[0].observation = Observation::Runtime {
        platform: report.system.platform.clone(),
    };
    report.evidence.push(Evidence {
        id: evidence_id(1),
        check_id: check.into(),
        source: "/etc/login.defs".into(),
        observed_at: report.system.assessed_at,
        observation: Observation::ShadowPasswordAging {
            defaults: PasswordAgingDefaults {
                maximum_days: Some(100),
                ..Default::default()
            },
        },
    });
    report.validate().unwrap();
    report.system.scope.budget.max_checks = 1;
    assert!(report.validate().is_err());
    report.system.scope.budget.max_checks = 2;
    report
        .system
        .scope
        .permissions
        .remove(&Permission::AccountPolicy);
    assert!(report.validate().is_err());
    report
        .system
        .scope
        .permissions
        .insert(Permission::AccountPolicy);
    report.system.platform.os = "windows".into();
    report.evidence[0].observation = Observation::Runtime {
        platform: report.system.platform.clone(),
    };
    assert!(report.validate().is_err());
}

#[test]
fn rehashing_a_bundle_cannot_remove_the_permission_for_its_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let mut report = assess(
        &registry(),
        scope(&["platform.runtime"], &[Permission::RuntimeMetadata]),
        &Inputs::default(),
        &AtomicBool::new(false),
    )
    .unwrap();
    let bundle = dir.path().join("bundle");
    write_bundle(&report, &bundle).unwrap();
    report.system.scope.permissions.clear();
    let bytes = json_bytes(&report.system).unwrap();
    fs::write(bundle.join("system.json"), &bytes).unwrap();
    let path = bundle.join("manifest.json");
    let mut manifest: Manifest = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let system = manifest.files.get_mut("system.json").unwrap();
    system.sha256 = digest(&bytes);
    system.bytes = bytes.len() as u64;
    fs::write(path, json_bytes(&manifest).unwrap()).unwrap();
    assert!(load_bundle(&bundle).is_err());
}

#[test]
fn bundle_verifies_hashes_and_derived_files_and_redacts_assessment_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let mut report = advisory_report(&fixture(&dir, "1:1.2-1+deb12u1", "12", 3600));
    report.findings[0].remediation = "private-fixture-instruction <script>&".into();
    let bundle = dir.path().join("new-bundle");
    write_bundle(&report, &bundle).unwrap();
    assert!(write_bundle(&report, &bundle).is_err());
    assert_eq!(load_bundle(&bundle).unwrap().findings.len(), 1);
    let files = render(&report).unwrap();
    let ai = String::from_utf8_lossy(&files["ai-context.json"]);
    assert!(ai.contains("ev-000001") && ai.contains("potential_known_vulnerability"));
    for secret in ["private-fixture", "HF-DEMO-001", "deb12u1", "script"] {
        assert!(!ai.contains(secret));
    }
    let graph: Value = serde_json::from_slice(&files["exposure-graph.json"]).unwrap();
    assert!(
        graph["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|edge| edge["basis"] == "potential_impact")
    );
    let graphml = String::from_utf8_lossy(&files["exposure-graph.graphml"]);
    assert!(graphml.contains("&lt;script&gt;&amp;"));
    let findings = String::from_utf8_lossy(&files["findings.jsonl"]);
    assert_eq!(
        serde_json::from_str::<Finding>(findings.trim()).unwrap().id,
        report.findings[0].id
    );

    let manifest = bundle.join("manifest.json");
    let artifact = bundle.join("ai-context.json");
    let altered = b"{\"replacement\":true}";
    fs::write(artifact, altered).unwrap();
    assert!(
        load_bundle(&bundle)
            .unwrap_err()
            .to_string()
            .contains("integrity")
    );
    let mut pinned: Manifest = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    pinned.files.get_mut("ai-context.json").unwrap().sha256 = digest(altered);
    pinned.files.get_mut("ai-context.json").unwrap().bytes = altered.len() as u64;
    fs::write(&manifest, json_bytes(&pinned).unwrap()).unwrap();
    assert!(
        load_bundle(&bundle)
            .unwrap_err()
            .to_string()
            .contains("inconsistent")
    );
}

#[test]
fn file_limits_reject_non_regular_and_oversized_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let regular = dir.path().join("file");
    fs::write(&regular, b"abcd").unwrap();
    assert_eq!(read_regular(&regular, 4).unwrap(), b"abcd");
    assert!(read_regular(&regular, 3).is_err());
    assert!(read_regular(dir.path(), 4).is_err());
    #[cfg(unix)]
    {
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert!(read_regular(&link, 10).is_err());
    }
}

proptest! {
    #[test]
    fn finding_ids_bind_the_component_advisory_and_check(
        check in "[a-z0-9.]{1,20}", component in "[a-z0-9.]{1,20}", advisory in "[A-Z0-9-]{1,20}"
    ) {
        let first = Finding::identifier(&check, &component, Some(&advisory));
        prop_assert_eq!(&first, &Finding::identifier(&check, &component, Some(&advisory)));
        prop_assert_ne!(&first, &Finding::identifier(&check, &component, None));
        prop_assert_ne!(&first, &Finding::identifier(&check, &format!("{component}.changed"), Some(&advisory)));
    }
}

#[test]
fn retest_uses_observations_for_each_component_in_a_multi_file_check() {
    use hostforge::assessment::DraftFinding;

    struct AccountPolicy([u32; 2]);

    impl Check for AccountPolicy {
        fn spec(&self) -> &'static CheckSpec {
            &FIRST
        }

        fn run(&self, _: &RunContext<'_>) -> Outcome {
            let mut outcome = Outcome::new(Status::Passed, "synthetic file policy");
            for (source, mode) in ["/etc/passwd", "/etc/group"].into_iter().zip(self.0) {
                let index = outcome.evidence.len();
                outcome.evidence.push((
                    source,
                    Observation::FilePermissions {
                        mode,
                        root_owned: true,
                    },
                ));
                if mode & 0o022 != 0 {
                    outcome.status = Status::Findings;
                    outcome.findings.push(DraftFinding {
                        affected_component: source.into(),
                        classification: Classification::ConfirmedConfigurationWeakness,
                        severity: Severity::Medium,
                        confidence: Confidence::High,
                        observation: "Synthetic writable metadata.".into(),
                        evidence_indexes: vec![index],
                        advisory_id: None,
                        cwe: Vec::new(),
                        mitigations: Vec::new(),
                        potential_impact: "Synthetic example.".into(),
                        remediation: "Apply the configured ownership and mode policy.".into(),
                        limitations: "Test fixture.".into(),
                    });
                }
            }
            outcome
        }
    }

    let capture = |modes| {
        assess(
            &[&AccountPolicy(modes)],
            scope(&["test.a"], &[Permission::RuntimeMetadata]),
            &Inputs::default(),
            &AtomicBool::new(false),
        )
        .unwrap()
    };
    let before = capture([0o666, 0o666]);
    let after = capture([0o644, 0o666]);
    assert_eq!(status(&after, "test.a"), Status::Findings);
    let changes = compare(&before, &after).unwrap();
    for (component, expected) in [
        ("/etc/passwd", Change::NoLongerObserved),
        ("/etc/group", Change::StillObserved),
    ] {
        let id = Finding::identifier("test.a", component, None);
        assert_eq!(
            changes
                .iter()
                .find(|change| change.finding_id == id)
                .unwrap()
                .change,
            expected
        );
    }
}
