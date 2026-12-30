use hostforge::assessment::registry;
use hostforge::model::Platform;

const DESKTOP_CHECKS: [&str; 12] = [
    "linux.kernel.aslr",
    "linux.kernel.dmesg",
    "linux.os_release",
    "linux.inventory.dpkg",
    "linux.inventory.kernel_modules",
    "linux.inventory.builtin_kernel_modules",
    "linux.inventory.systemd_service_files",
    "linux.inventory.systemd_service_states",
    "unix.permissions.account_files",
    "linux.accounts.shadow_aging_defaults",
    "linux.logging.journald_policy",
    "windows.boot.secure_boot",
];

#[test]
fn mobile_targets_accept_kernel_metadata_and_reject_desktop_collectors() {
    let checks = registry();
    for os in ["android", "ios"] {
        let platform = Platform {
            os: os.into(),
            architecture: "aarch64".into(),
        };
        for id in DESKTOP_CHECKS {
            let check = checks.iter().find(|check| check.spec().id == id).unwrap();
            assert!(!check.spec().supports(&platform), "{id} on {os}");
        }
        assert!(checks.iter().any(|check| {
            check.spec().id == "platform.runtime" && check.spec().supports(&platform)
        }));
        assert!(checks.iter().any(|check| {
            check.spec().id == "platform.kernel_release" && check.spec().supports(&platform)
        }));
    }
}

#[test]
fn cli_reports_native_check_specs() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_hostforge"))
        .args(["capabilities", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let checks = response["checks"].as_array().unwrap();
    for (id, permission, max_bytes) in [
        (
            "linux.inventory.dpkg",
            "package_inventory",
            16 * 1024 * 1024,
        ),
        (
            "linux.inventory.kernel_modules",
            "kernel_module_inventory",
            1024 * 1024,
        ),
        (
            "linux.inventory.builtin_kernel_modules",
            "kernel_module_inventory",
            1024 * 1024 + 2048,
        ),
        (
            "linux.inventory.systemd_service_files",
            "service_inventory",
            4 * 1024 * 1024,
        ),
        (
            "linux.inventory.systemd_service_states",
            "service_inventory",
            4 * 1024 * 1024,
        ),
        (
            "linux.accounts.shadow_aging_defaults",
            "account_policy",
            64 * 1024,
        ),
        (
            "linux.logging.journald_policy",
            "logging_policy",
            256 * 1024,
        ),
    ] {
        let entry = checks
            .iter()
            .find(|entry| entry["check"]["id"] == id)
            .unwrap();
        assert_eq!(entry["check"]["permission"], permission);
        assert_eq!(entry["check"]["max_input_bytes"], max_bytes);
        assert_eq!(entry["platform_supported"], cfg!(target_os = "linux"));
    }
}

#[test]
fn native_checks_require_scope_permission_profile_and_reserved_budget() {
    use hostforge::assessment::{Check, CheckSpec, Inputs, Outcome, RunContext, assess};
    use hostforge::model::{Budget, Profile, SCHEMA_VERSION, Scope, Status};
    use std::sync::atomic::AtomicBool;

    struct MustSkip(&'static CheckSpec);
    impl Check for MustSkip {
        fn spec(&self) -> &'static CheckSpec {
            self.0
        }

        fn run(&self, _: &RunContext<'_>) -> Outcome {
            panic!("unexpected execution of {}", self.0.id);
        }
    }

    let guards = registry().map(|check| MustSkip(check.spec()));
    let checks = guards.each_ref().map(|guard| guard as &dyn Check);
    for id in DESKTOP_CHECKS
        .into_iter()
        .chain(["platform.runtime", "platform.kernel_release"])
    {
        let spec = checks
            .iter()
            .find(|check| check.spec().id == id)
            .unwrap()
            .spec();
        let allowed = Scope {
            schema_version: SCHEMA_VERSION,
            asset_id: "synthetic-platform-test".into(),
            profile: Profile::Standard,
            checks: [id.into()].into(),
            permissions: [spec.permission].into(),
            budget: Budget {
                max_checks: 1,
                max_input_bytes: spec.max_input_bytes,
                max_duration_ms: 1000,
            },
        };
        let verify = |scope: Scope, case: Status| {
            let expected = match case {
                Status::OutOfScope | Status::ProfileSkipped => case,
                _ if !spec.supports(&Platform::local()) => Status::Unsupported,
                _ => case,
            };
            let report = assess(
                &checks,
                scope,
                &Inputs::default(),
                &AtomicBool::new(case == Status::Cancelled),
            )
            .unwrap();
            let coverage = report
                .coverage
                .iter()
                .find(|entry| entry.check_id == id)
                .unwrap();
            assert_eq!(coverage.status, expected, "{id} {case:?}");
            assert!(report.evidence.is_empty());
        };

        let mut excluded = allowed.clone();
        let other = if id == "platform.runtime" {
            "platform.kernel_release"
        } else {
            "platform.runtime"
        };
        excluded.checks = [other.into()].into();
        excluded.permissions.clear();
        verify(excluded, Status::OutOfScope);

        let mut wrong_profile = allowed.clone();
        wrong_profile.profile = match id {
            "platform.runtime"
            | "platform.kernel_release"
            | "linux.os_release"
            | "linux.kernel.aslr" => Profile::ResearchLaboratory,
            _ => Profile::Quick,
        };
        verify(wrong_profile, Status::ProfileSkipped);

        let mut denied = allowed.clone();
        denied.permissions.clear();
        verify(denied, Status::Blocked);

        if spec.max_input_bytes > 0 {
            let mut short = allowed.clone();
            short.budget.max_input_bytes -= 1;
            verify(short, Status::BudgetSkipped);
        }
        verify(allowed, Status::Cancelled);
    }
}

fn package_report(with_release: bool) -> hostforge::model::Report {
    use hostforge::model::{
        Budget, Coverage, Evidence, InstalledPackage, Observation, Permission, Profile, Report,
        SCHEMA_VERSION, Scope, Status, SystemReport, evidence_id,
    };

    let check_id = "linux.inventory.dpkg";
    let mut report = Report {
        system: SystemReport {
            schema_version: SCHEMA_VERSION,
            assessed_at: 1,
            platform: Platform {
                os: "linux".into(),
                architecture: "x86_64".into(),
            },
            scope: Scope {
                schema_version: SCHEMA_VERSION,
                asset_id: "synthetic-platform-test".into(),
                profile: Profile::Standard,
                checks: [check_id.into()].into_iter().collect(),
                permissions: [Permission::PackageInventory].into_iter().collect(),
                budget: Budget {
                    max_checks: 1,
                    max_input_bytes: 16 * 1024 * 1024,
                    max_duration_ms: 1000,
                },
            },
        },
        coverage: vec![Coverage {
            check_id: check_id.into(),
            check_version: 1,
            status: Status::Passed,
            detail: "Recorded one installed package.".into(),
        }],
        evidence: vec![Evidence {
            id: evidence_id(0),
            check_id: check_id.into(),
            source: "/var/lib/dpkg/status".into(),
            observed_at: 1,
            observation: Observation::PackageInventory {
                package_manager: "dpkg".into(),
                packages: vec![InstalledPackage {
                    name: "synthetic-private-package".into(),
                    architecture: "all".into(),
                    version: "2:1.0+vendor1".into(),
                }],
            },
        }],
        findings: Vec::new(),
        validation_results: Vec::new(),
    };

    if !with_release {
        return report;
    }
    let release_check = "linux.os_release";
    report.system.scope.checks.insert(release_check.into());
    report
        .system
        .scope
        .permissions
        .insert(Permission::RuntimeMetadata);
    report.system.scope.budget.max_checks += 1;
    report.system.scope.budget.max_input_bytes += 16 * 1024;
    report.coverage.push(Coverage {
        check_id: release_check.into(),
        check_version: 1,
        status: Status::Passed,
        detail: "Recorded distribution identity.".into(),
    });
    report.evidence.push(Evidence {
        id: evidence_id(1),
        check_id: release_check.into(),
        source: "/usr/lib/os-release".into(),
        observed_at: 2,
        observation: Observation::DistributionRelease {
            distribution: "debian".into(),
            release: Some("13".into()),
        },
    });

    report
}

#[test]
fn package_metadata_is_redacted_from_ai_and_available_as_explicit_inventory() {
    use hostforge::advisory::{Inventory, export_dpkg_inventory};
    use hostforge::export::{render, write_bundle};

    let packages_only = package_report(false);
    let artifacts = render(&packages_only).unwrap();
    let observations = std::str::from_utf8(&artifacts["evidence/observations.json"]).unwrap();
    let ai_context = std::str::from_utf8(&artifacts["ai-context.json"]).unwrap();
    assert!(observations.contains("synthetic-private-package"));
    assert!(!ai_context.contains("synthetic-private-package"));
    assert!(export_dpkg_inventory(&packages_only).is_err());

    let report = package_report(true);
    let directory = tempfile::tempdir().unwrap();
    let bundle = directory.path().join("bundle");
    write_bundle(&report, &bundle).unwrap();
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_hostforge"))
        .arg("export")
        .arg(&bundle)
        .args(["--format", "inventory"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let inventory: Inventory = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(inventory.collected_at, 1);
    assert_eq!(inventory.packages.len(), 1);
    let package = &inventory.packages[0];
    assert_eq!(package.identity.distribution, "debian");
    assert_eq!(package.identity.release, "13");
    assert_eq!(package.identity.architecture, "all");
    assert_eq!(package.identity.package, "synthetic-private-package");
    assert_eq!(package.version, "2:1.0+vendor1");
}

#[test]
fn inventory_rejects_missing_permission_and_rehashed_source_without_disclosing_values() {
    use hostforge::advisory::export_dpkg_inventory;
    use hostforge::export::{Manifest, json_bytes, write_bundle};
    use hostforge::model::{Permission, digest};
    use std::fs;

    let mut report = package_report(true);
    let mut unauthorized = report.clone();
    unauthorized
        .system
        .scope
        .permissions
        .remove(&Permission::PackageInventory);
    assert!(export_dpkg_inventory(&unauthorized).is_err());

    let directory = tempfile::tempdir().unwrap();
    let bundle = directory.path().join("bundle");
    write_bundle(&report, &bundle).unwrap();
    report.evidence[0].source = "/private/synthetic-source".into();
    let bytes = json_bytes(&report.evidence).unwrap();
    let file = "evidence/observations.json";
    fs::write(bundle.join(file), &bytes).unwrap();
    let path = bundle.join("manifest.json");
    let mut manifest: Manifest = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let entry = manifest.files.get_mut(file).unwrap();
    entry.sha256 = digest(&bytes);
    entry.bytes = bytes.len() as u64;
    fs::write(path, json_bytes(&manifest).unwrap()).unwrap();
    for command in ["validate", "export"] {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_hostforge"));
        cmd.arg(command).arg(&bundle);
        if command == "export" {
            cmd.args(["--format", "inventory"]);
        }
        let result = cmd.output().unwrap();
        assert!(!result.status.success(), "{command}");
        assert!(result.stdout.is_empty());
        let detail = String::from_utf8_lossy(&result.stderr);
        assert!(detail.contains("inconsistent platform evidence for check linux.inventory.dpkg"));
        assert!(!detail.contains("synthetic-source"));
        assert!(!detail.contains("synthetic-private-package"));
    }
    assert!(export_dpkg_inventory(&report).is_err());
}
