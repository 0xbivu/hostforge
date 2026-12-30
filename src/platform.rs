use std::io::ErrorKind;
use std::path::Path;

use crate::assessment::{Check, CheckSpec, DraftFinding, Outcome, RunContext, read_regular};
use crate::model::*;

mod account_policy;
mod dpkg;
mod evidence;
mod inventory;
mod journal_policy;
mod modules;
mod os_release;
mod permissions;
mod secure_boot;
mod services;
#[cfg(target_os = "linux")]
mod systemd_query;
mod systemd_runtime;

pub(crate) use account_policy::SHADOW_PASSWORD_AGING;
pub(crate) use evidence::NativeEvidence;
pub(crate) use inventory::{DISTRO_RELEASE, DPKG, KERNEL_RELEASE};
pub(crate) use journal_policy::JOURNAL_POLICY;
pub(crate) use modules::{BUILTIN_KERNEL_MODULES, KERNEL_MODULES};
pub(crate) use permissions::ACCOUNT_FILES;
pub(crate) use secure_boot::SECURE_BOOT;
pub(crate) use services::SYSTEMD_SERVICE_FILES;
pub(crate) use systemd_runtime::SYSTEMD_SERVICE_STATES;

fn os_io_outcome(error: std::io::Error) -> Outcome {
    match error.kind() {
        ErrorKind::NotFound => {
            Outcome::new(Status::Unsupported, "The native source is unavailable.")
        }
        ErrorKind::PermissionDenied => Outcome::new(
            Status::Blocked,
            "Current permissions cannot read the native source.",
        ),
        _ => Outcome::new(
            Status::Inconclusive,
            "The native source could not be read as bounded data.",
        ),
    }
}

fn read_os_text(path: &str, limit: u64) -> Result<String, Outcome> {
    let bytes = read_regular(Path::new(path), limit).map_err(os_io_outcome)?;
    String::from_utf8(bytes).map_err(|_| {
        Outcome::new(
            Status::Inconclusive,
            "The native source did not contain UTF-8 data.",
        )
    })
}

const RUNTIME_SOURCE: &str = "rust:std::env::consts";

pub struct RuntimeCheck;
pub static RUNTIME: RuntimeCheck = RuntimeCheck;

impl Check for RuntimeCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "platform.runtime",
            version: 1,
            description: "Record the runtime OS and target CPU architecture.",
            operating_systems: &[],
            architectures: &[],
            permission: Permission::RuntimeMetadata,
            profiles: &[Profile::Quick, Profile::Standard, Profile::Deep],
            max_input_bytes: 0,
            expected_evidence: "Rust target OS and architecture",
            interpretation: "Successful observation identifies the running HostForge target.",
            limitations: "Does not identify kernel version, distribution, host architecture under emulation, or device identity.",
        };
        &SPEC
    }

    fn run(&self, context: &RunContext<'_>) -> Outcome {
        let mut outcome = Outcome::new(Status::Passed, "Recorded runtime target metadata.");
        outcome.evidence.push((
            RUNTIME_SOURCE,
            Observation::Runtime {
                platform: context.platform.clone(),
            },
        ));
        outcome
    }
}

pub struct KernelCheck {
    spec: &'static CheckSpec,
    path: &'static str,
    control: &'static str,
    maximum: u8,
    recommended: u8,
    severity: Severity,
    impact: &'static str,
    remediation: &'static str,
}

pub static ASLR: KernelCheck = KernelCheck {
    spec: &CheckSpec {
        id: "linux.kernel.aslr",
        version: 1,
        description: "Read Linux address space randomization policy.",
        operating_systems: &["linux"],
        architectures: &[],
        permission: Permission::KernelPolicy,
        profiles: &[Profile::Quick, Profile::Standard, Profile::Deep],
        max_input_bytes: 16,
        expected_evidence: "The current randomize_va_space value",
        interpretation: "Value 2 is the full Linux ASLR policy. Values 0 and 1 receive a finding.",
        limitations: "This is the visible kernel setting. Per-process behavior and persistence are outside this check.",
    },
    path: "/proc/sys/kernel/randomize_va_space",
    control: "kernel.randomize_va_space",
    maximum: 2,
    recommended: 2,
    severity: Severity::Medium,
    impact: "Reduced address randomization weakens a memory-safety mitigation.",
    remediation: "Review compatibility, then enable full ASLR through supported operating system configuration.",
};

pub static DMESG: KernelCheck = KernelCheck {
    spec: &CheckSpec {
        id: "linux.kernel.dmesg",
        version: 1,
        description: "Read Linux kernel log access policy.",
        operating_systems: &["linux"],
        architectures: &[],
        permission: Permission::KernelPolicy,
        profiles: &[Profile::Standard, Profile::Deep],
        max_input_bytes: 16,
        expected_evidence: "The current dmesg_restrict value",
        interpretation: "Value 0 receives a finding. Value 1 enables the policy restriction.",
        limitations: "This is the visible kernel setting. Effective access may also be constrained by other controls.",
    },
    path: "/proc/sys/kernel/dmesg_restrict",
    control: "kernel.dmesg_restrict",
    maximum: 1,
    recommended: 1,
    severity: Severity::Low,
    impact: "The kernel setting allows broader access to potentially sensitive diagnostic metadata.",
    remediation: "Restrict kernel log access through supported operating system configuration.",
};

impl Check for KernelCheck {
    fn spec(&self) -> &'static CheckSpec {
        self.spec
    }

    fn run(&self, _: &RunContext<'_>) -> Outcome {
        match read_regular(Path::new(self.path), self.spec.max_input_bytes) {
            Ok(bytes) => self.evaluate(&bytes),
            Err(error) => match error.kind() {
                ErrorKind::NotFound => Outcome::new(
                    Status::Unsupported,
                    "Kernel policy is absent from the visible procfs.",
                ),
                ErrorKind::PermissionDenied => Outcome::new(
                    Status::Blocked,
                    "Kernel policy cannot be read with current access.",
                ),
                _ => Outcome::new(
                    Status::Inconclusive,
                    "Kernel policy could not be read as bounded data.",
                ),
            },
        }
    }
}

impl KernelCheck {
    fn evaluate(&self, bytes: &[u8]) -> Outcome {
        let value = std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| text.trim().parse::<u8>().ok());
        let Some(value) = value.filter(|value| *value <= self.maximum) else {
            return Outcome::new(
                Status::Inconclusive,
                "Kernel policy did not contain a recognized value.",
            );
        };
        let meets_policy = value == self.recommended;
        let mut outcome = if meets_policy {
            Outcome::new(Status::Passed, "Observed value meets the check policy.")
        } else {
            Outcome::new(
                Status::Findings,
                "Observed value differs from the check policy.",
            )
        };
        outcome.evidence.push((
            self.path,
            Observation::KernelPolicy {
                control: self.control.into(),
                value,
                recommended: self.recommended,
            },
        ));
        if !meets_policy {
            outcome.findings.push(DraftFinding {
                affected_component: self.control.into(),
                classification: Classification::ConfirmedConfigurationWeakness,
                severity: self.severity,
                confidence: Confidence::High,
                observation: format!(
                    "{} is {}; the assessed policy expects {}.",
                    self.control, value, self.recommended
                ),
                evidence_indexes: vec![0],
                advisory_id: None,
                cwe: Vec::new(),
                mitigations: vec![
                    "Other host and process controls were not evaluated by this check.".into(),
                ],
                potential_impact: self.impact.into(),
                remediation: self.remediation.into(),
                limitations: self.spec.limitations.into(),
            });
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_values_are_classified_with_evidence() {
        for (input, status) in [
            (b"2\n".as_slice(), Status::Passed),
            (b"1\n", Status::Findings),
            (b"0\n", Status::Findings),
            (b"3\n", Status::Inconclusive),
            (b"malformed", Status::Inconclusive),
        ] {
            let outcome = ASLR.evaluate(input);
            assert_eq!(outcome.status, status);
            assert_eq!(
                outcome.findings.len(),
                usize::from(status == Status::Findings)
            );
            assert_eq!(
                outcome.evidence.len(),
                usize::from(status != Status::Inconclusive)
            );
        }
        assert_eq!(DMESG.evaluate(b"1").status, Status::Passed);
        assert_eq!(DMESG.evaluate(b"0").status, Status::Findings);
    }
}
