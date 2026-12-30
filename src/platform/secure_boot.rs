use crate::assessment::{Check, CheckSpec, DraftFinding, Outcome, RunContext};
use crate::model::{
    Classification, Confidence, Observation, Permission, Profile, Severity, Status,
};

pub(crate) struct SecureBootCheck;
pub(crate) static SECURE_BOOT: SecureBootCheck = SecureBootCheck;

pub(super) const CONTROL: &str = "uefi.secure_boot";
pub(super) const SOURCE: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled";

impl Check for SecureBootCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "windows.boot.secure_boot",
            version: 1,
            description: "Read the Windows-reported UEFI Secure Boot state.",
            operating_systems: &["windows"],
            architectures: &["x86_64", "aarch64"],
            permission: Permission::KernelPolicy,
            profiles: &[Profile::Standard, Profile::Deep],
            max_input_bytes: 8,
            expected_evidence: "The local machine's UEFISecureBootEnabled value",
            interpretation: "Value 1 indicates Secure Boot is enabled. Value 0 receives a finding. An absent value is unsupported.",
            limitations: "Windows-reported state is not a firmware attestation. This check does not validate the signing database or actual boot chain.",
        };
        &SPEC
    }

    fn run(&self, _: &RunContext<'_>) -> Outcome {
        match secure_boot_value() {
            Ok(value) => evaluate(self.spec(), value),
            Err(outcome) => outcome,
        }
    }
}

#[cfg(target_os = "windows")]
fn secure_boot_value() -> Result<u32, Outcome> {
    const KEY: &str = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
    const VALUE: &str = "UEFISecureBootEnabled";
    const KEY_QUERY_VALUE: u32 = 0x0001;
    windows_registry::LOCAL_MACHINE
        .options()
        .access(KEY_QUERY_VALUE)
        .open(KEY)
        .and_then(|key| key.get_u32(VALUE))
        .map_err(|error| registry_failure(error.code().0 as u32))
}

#[cfg(any(windows, test))]
fn registry_failure(code: u32) -> Outcome {
    match code {
        0x8007_0002 | 0x8007_0003 => Outcome::new(
            Status::Unsupported,
            "Windows did not expose Secure Boot state.",
        ),
        0x8007_0005 => Outcome::new(
            Status::Blocked,
            "Access to Windows Secure Boot state was denied.",
        ),
        _ => Outcome::new(
            Status::Inconclusive,
            "Windows Secure Boot state could not be read as a bounded integer.",
        ),
    }
}

#[cfg(not(target_os = "windows"))]
fn secure_boot_value() -> Result<u32, Outcome> {
    Err(Outcome::new(
        Status::Unsupported,
        "Windows Secure Boot state is unavailable on this OS.",
    ))
}

fn evaluate(spec: &CheckSpec, value: u32) -> Outcome {
    let mut outcome = match value {
        0 => Outcome::new(
            Status::Findings,
            "Windows reports UEFI Secure Boot as disabled.",
        ),
        1 => Outcome::new(
            Status::Passed,
            "Windows reports UEFI Secure Boot as enabled.",
        ),
        _ => {
            return Outcome::new(
                Status::Inconclusive,
                "Windows did not report a recognized Secure Boot value.",
            );
        }
    };
    outcome.evidence.push((
        SOURCE,
        Observation::KernelPolicy {
            control: CONTROL.into(),
            value: value as u8,
            recommended: 1,
        },
    ));
    if value == 0 {
        outcome.findings.push(DraftFinding {
            affected_component: CONTROL.into(),
            classification: Classification::ConfirmedConfigurationWeakness,
            severity: Severity::Low,
            confidence: Confidence::High,
            observation: "Windows reports UEFI Secure Boot as disabled.".into(),
            evidence_indexes: vec![0],
            advisory_id: None,
            cwe: Vec::new(),
            mitigations: Vec::new(),
            potential_impact: "The UEFI Secure Boot control is unavailable to enforce boot-time signature checks.".into(),
            remediation: "Review firmware capabilities and enable Secure Boot using your device vendor's supported configuration process.".into(),
            limitations: spec.limitations.into(),
        });
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_denied_and_invalid_registry_values_produce_no_boot_evidence() {
        for (code, status) in [
            (0x8007_0002, Status::Unsupported),
            (0x8007_0003, Status::Unsupported),
            (0x8007_0005, Status::Blocked),
            (0x8007_000d, Status::Inconclusive),
            (0x8007_00ea, Status::Inconclusive),
        ] {
            let outcome = registry_failure(code);
            assert_eq!(outcome.status, status);
            assert!(outcome.evidence.is_empty() && outcome.findings.is_empty());
        }
    }

    #[test]
    fn classifies_secure_boot_values_without_inference_from_unknown_state() {
        for (value, status) in [
            (0, Status::Findings),
            (1, Status::Passed),
            (2, Status::Inconclusive),
        ] {
            let outcome = evaluate(SECURE_BOOT.spec(), value);
            assert_eq!(outcome.status, status);
            assert_eq!(outcome.evidence.len(), usize::from(value <= 1));
            assert_eq!(outcome.findings.len(), usize::from(value == 0));
        }
    }
}
