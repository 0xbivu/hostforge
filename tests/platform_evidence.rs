use hostforge::assessment::registry;
use hostforge::model::{Report, Status, evidence_id};
use serde_json::{Value, json};

fn fixture(os: &str, check: &str, source: &str, observation: Value) -> Report {
    let spec = registry()
        .into_iter()
        .find(|c| c.spec().id == check)
        .unwrap()
        .spec();
    serde_json::from_value(json!({
        "system": {
            "schema_version": 1, "assessed_at": 1,
            "platform": {"os": os, "architecture": "aarch64"},
            "scope": {
                "schema_version": 1, "profile": "standard", "asset_id": "fixture",
                "checks": [check], "permissions": [spec.permission],
                "budget": {"max_checks": 1, "max_input_bytes": spec.max_input_bytes, "max_duration_ms": 1000}
            }
        },
        "coverage": [{"check_id": check, "check_version": spec.version, "status": "passed", "detail": "synthetic"}],
        "evidence": [{"id": evidence_id(0), "check_id": check, "source": source, "observed_at": 1, "observation": observation}],
        "findings": [], "validation_results": []
    })).unwrap()
}

#[test]
fn kernel_provenance_uses_recorded_target_and_allows_only_one_release() {
    for (os, source, release) in [
        ("linux", "/proc/sys/kernel/osrelease", "6.8.1-fixture"),
        ("macos", "posix:uname.release", "24.1.0"),
        ("android", "posix:uname.release", "6.1.1-fixture"),
        ("ios", "posix:uname.release", "24.1.0"),
        ("windows", "win32:RtlGetVersion", "10.0.10000"),
    ] {
        let mut report = fixture(
            os,
            "platform.kernel_release",
            source,
            json!({"kind":"kernel_release","release":release}),
        );
        report.validate().unwrap();
        let mut duplicate = report.evidence[0].clone();
        duplicate.id = evidence_id(1);
        report.evidence.push(duplicate);
        assert!(report.validate().is_err(), "{os}");
        report.evidence.pop();
        report.evidence[0].source = if os == "linux" {
            "posix:uname.release"
        } else {
            "/proc/sys/kernel/osrelease"
        }
        .into();
        assert!(report.validate().is_err(), "{os}");
    }
    for release in [
        "10.0",
        "10.0.0",
        "10.0.x",
        "0.0.1",
        "10.0.1.2",
        "10.0.4294967296",
    ] {
        assert!(
            fixture(
                "windows",
                "platform.kernel_release",
                "win32:RtlGetVersion",
                json!({"kind":"kernel_release","release":release})
            )
            .validate()
            .is_err()
        );
    }
}

#[test]
fn policy_pass_requires_the_collectors_own_value_range_and_recommendation() {
    for (os, check, source, control, expected) in [
        (
            "linux",
            "linux.kernel.aslr",
            "/proc/sys/kernel/randomize_va_space",
            "kernel.randomize_va_space",
            2,
        ),
        (
            "linux",
            "linux.kernel.dmesg",
            "/proc/sys/kernel/dmesg_restrict",
            "kernel.dmesg_restrict",
            1,
        ),
        (
            "windows",
            "windows.boot.secure_boot",
            r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled",
            "uefi.secure_boot",
            1,
        ),
    ] {
        for (value, recommended, valid) in [
            (expected, expected, true),
            (0, 0, false),
            (0, expected, false),
            (9, 9, false),
        ] {
            let report = fixture(
                os,
                check,
                source,
                json!({"kind":"kernel_policy","control":control,"value":value,"recommended":recommended}),
            );
            assert_eq!(
                report.validate().is_ok(),
                valid,
                "{check} {value} {recommended}"
            );
        }
    }
}

#[test]
fn absent_policy_values_require_not_applicable_coverage() {
    for (check, source, observation) in [
        (
            "linux.logging.journald_policy",
            "/bin/systemd-analyze",
            json!({"kind":"journald_policy"}),
        ),
        (
            "linux.accounts.shadow_aging_defaults",
            "/etc/login.defs",
            json!({"kind":"shadow_password_aging","defaults":{}}),
        ),
    ] {
        let mut report = fixture("linux", check, source, observation);
        assert!(report.validate().is_err());
        report.coverage[0].status = Status::NotApplicable;
        report.validate().unwrap();
    }
}

#[test]
fn service_entries_require_distinct_sources_and_a_single_vendor_directory() {
    let mut report = fixture(
        "linux",
        "linux.inventory.systemd_service_files",
        "/usr/lib/systemd/system",
        json!({"kind":"systemd_service_files","services":[{"name":"a.service","entry_type":"regular"}]}),
    );
    let mut second = report.evidence[0].clone();
    second.id = evidence_id(1);
    report.evidence.push(second);
    for (source, valid) in [
        ("/etc/systemd/system", true),
        ("/usr/lib/systemd/system", false),
        ("/lib/systemd/system", false),
        ("/tmp", false),
    ] {
        report.evidence[1].source = source.into();
        assert_eq!(report.validate().is_ok(), valid, "{source}");
    }
}

#[test]
fn native_inventories_reject_data_their_collectors_cannot_emit() {
    for (check, source, observation) in [
        (
            "linux.os_release",
            "/etc/os-release",
            json!({"kind":"distribution_release","distribution":"invalid value"}),
        ),
        (
            "linux.inventory.kernel_modules",
            "/proc/modules",
            json!({"kind":"kernel_modules","modules":[{"name":"a","size_bytes":1},{"name":"a","size_bytes":2}]}),
        ),
        (
            "linux.inventory.builtin_kernel_modules",
            "/lib/modules/{kernel_release}/modules.builtin",
            json!({"kind":"builtin_kernel_modules","kernel_release":"fixture","build_paths":["../a.ko"]}),
        ),
        (
            "linux.inventory.systemd_service_states",
            "/bin/systemctl",
            json!({"kind":"systemd_service_states","services":[{"name":"a.service","load_state":"loaded","active_state":"invalid state","sub_state":"running"}]}),
        ),
        (
            "linux.inventory.dpkg",
            "/var/lib/dpkg/status",
            json!({"kind":"package_inventory","package_manager":"dpkg","packages":[{"name":"bad name","architecture":"all","version":"1"}]}),
        ),
    ] {
        assert!(
            fixture("linux", check, source, observation)
                .validate()
                .is_err(),
            "{check}"
        );
    }
}

#[test]
fn runtime_only_bundle_survives_relocation_without_widening_scope() {
    use hostforge::assessment::{Inputs, assess};
    use hostforge::export::{load_bundle, write_bundle};
    use hostforge::model::{Observation, Platform, Scope};
    use std::sync::atomic::AtomicBool;

    let scope: Scope = serde_json::from_str(include_str!("../docs/examples/scope.json")).unwrap();
    assert_eq!(scope.checks, ["platform.runtime".to_owned()].into());
    let report = assess(
        &registry(),
        scope,
        &Inputs::default(),
        &AtomicBool::new(false),
    )
    .unwrap();

    let root = tempfile::tempdir().unwrap();
    let original = root.path().join("original");
    let moved = root.path().join("portable folder Ω");
    write_bundle(&report, &original).unwrap();
    std::fs::rename(&original, &moved).unwrap();
    assert!(write_bundle(&report, &moved).is_err());
    let loaded = load_bundle(&moved).unwrap();
    assert_eq!(loaded.system.platform, Platform::local());
    assert!(loaded.findings.is_empty());
    assert_eq!(loaded.evidence.len(), 1);
    assert!(
        matches!(&loaded.evidence[0].observation, Observation::Runtime { platform } if *platform == Platform::local())
    );
    for row in loaded.coverage {
        let expected = if row.check_id == "platform.runtime" {
            Status::Passed
        } else {
            Status::OutOfScope
        };
        assert_eq!(row.status, expected, "{}", row.check_id);
    }
}
