use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use schemars::JsonSchema;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::model::*;

#[derive(Debug, JsonSchema, Serialize)]
pub struct CheckSpec {
    pub id: &'static str,
    pub version: u32,
    pub description: &'static str,
    pub operating_systems: &'static [&'static str],
    pub architectures: &'static [&'static str],
    pub permission: Permission,
    pub profiles: &'static [Profile],
    pub max_input_bytes: u64,
    pub expected_evidence: &'static str,
    pub interpretation: &'static str,
    pub limitations: &'static str,
}

impl CheckSpec {
    pub fn supports(&self, platform: &Platform) -> bool {
        (self.operating_systems.is_empty()
            || self.operating_systems.contains(&platform.os.as_str()))
            && (self.architectures.is_empty()
                || self.architectures.contains(&platform.architecture.as_str()))
    }

    pub(crate) fn skip_reason(&self, scope: &Scope, platform: &Platform) -> Option<Outcome> {
        let (status, detail) = if !scope.checks.contains(self.id) {
            (
                Status::OutOfScope,
                "Check is outside the explicit allowlist.",
            )
        } else if !matches!(scope.profile, Profile::Custom | Profile::Retest)
            && !self.profiles.contains(&scope.profile)
        {
            (
                Status::ProfileSkipped,
                "Selected profile does not run this check.",
            )
        } else if !self.supports(platform) {
            (
                Status::Unsupported,
                "Check is unsupported on this platform or architecture.",
            )
        } else if !scope.permissions.contains(&self.permission) {
            (
                Status::Blocked,
                "Scope does not authorize the required permission.",
            )
        } else {
            return None;
        };
        Some(Outcome::new(status, detail))
    }
}

#[derive(Default)]
pub struct Inputs {
    pub inventory: Option<PathBuf>,
    pub advisories: Option<PathBuf>,
    pub advisory_sha256: Option<String>,
    pub artifact: Option<PathBuf>,
    pub lab_report: Option<PathBuf>,
    pub lab_report_sha256: Option<String>,
}

pub struct RunContext<'a> {
    pub platform: &'a Platform,
    pub inputs: &'a Inputs,
    pub started_at: u64,
    start: Instant,
    deadline: Duration,
    cancelled: &'a AtomicBool,
}

impl RunContext<'_> {
    pub fn interruption(&self) -> Option<Status> {
        if self.cancelled.load(Ordering::Relaxed) {
            Some(Status::Cancelled)
        } else if self.start.elapsed() >= self.deadline {
            Some(Status::BudgetSkipped)
        } else {
            None
        }
    }
}

pub trait Check {
    fn spec(&self) -> &'static CheckSpec;
    fn run(&self, context: &RunContext<'_>) -> Outcome;
}

pub struct Outcome {
    pub status: Status,
    pub detail: String,
    pub evidence: Vec<(&'static str, Observation)>,
    pub findings: Vec<DraftFinding>,
}

impl Outcome {
    pub fn new(status: Status, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: detail.into(),
            evidence: Vec::new(),
            findings: Vec::new(),
        }
    }
}

pub struct DraftFinding {
    pub affected_component: String,
    pub classification: Classification,
    pub severity: Severity,
    pub confidence: Confidence,
    pub observation: String,
    pub evidence_indexes: Vec<usize>,
    pub advisory_id: Option<String>,
    pub cwe: Vec<String>,
    pub mitigations: Vec<String>,
    pub potential_impact: String,
    pub remediation: String,
    pub limitations: String,
}

pub fn validate_scope(registry: &[&dyn Check], scope: &Scope) -> Result<()> {
    scope.validate()?;
    let mut known = BTreeSet::new();
    for check in registry {
        let spec = check.spec();
        ensure!(
            token(spec.id) && spec.version > 0 && known.insert(spec.id),
            "invalid or duplicate registry check"
        );
    }
    for id in &scope.checks {
        ensure!(known.contains(id.as_str()), "unknown check {id}");
    }
    Ok(())
}

pub fn assess(
    registry: &[&dyn Check],
    scope: Scope,
    inputs: &Inputs,
    cancelled: &AtomicBool,
) -> Result<Report> {
    validate_scope(registry, &scope)?;
    let platform = Platform::local();
    let started_at = now()?;
    let context = RunContext {
        platform: &platform,
        inputs,
        started_at,
        start: Instant::now(),
        deadline: Duration::from_millis(scope.budget.max_duration_ms),
        cancelled,
    };
    let mut checks_left = scope.budget.max_checks;
    let mut bytes_left = scope.budget.max_input_bytes;
    let mut report = Report {
        system: SystemReport {
            schema_version: SCHEMA_VERSION,
            assessed_at: started_at,
            platform: platform.clone(),
            scope,
        },
        coverage: Vec::new(),
        findings: Vec::new(),
        evidence: Vec::new(),
        validation_results: Vec::new(),
    };

    let mut checks = registry.to_vec();
    checks.sort_unstable_by_key(|check| check.spec().id);
    for check in checks {
        let spec = check.spec();
        let scope = &report.system.scope;
        let outcome = if let Some(reason) = spec.skip_reason(scope, &platform) {
            reason
        } else if let Some(status) = context.interruption() {
            Outcome::new(status, "Assessment interrupted before check started.")
        } else if checks_left == 0 || bytes_left < spec.max_input_bytes {
            Outcome::new(
                Status::BudgetSkipped,
                "Assessment budget cannot reserve this check.",
            )
        } else {
            checks_left -= 1;
            bytes_left -= spec.max_input_bytes;
            let completed = check.run(&context);
            match context.interruption() {
                Some(status) => Outcome::new(
                    status,
                    "Check interrupted before observations were committed.",
                ),
                None => completed,
            }
        };

        report.coverage.push(Coverage {
            check_id: spec.id.into(),
            check_version: spec.version,
            status: outcome.status,
            detail: outcome.detail,
        });
        let first = report.evidence.len();
        let evidence_count = outcome.evidence.len();
        let observed_at = now()?.max(started_at);
        for (source, observation) in outcome.evidence {
            report.evidence.push(Evidence {
                id: evidence_id(report.evidence.len()),
                check_id: spec.id.into(),
                source: source.into(),
                observed_at,
                observation,
            });
        }
        for draft in outcome.findings {
            ensure!(
                draft
                    .evidence_indexes
                    .iter()
                    .all(|index| *index < evidence_count),
                "check returned an invalid evidence index"
            );
            report.findings.push(Finding {
                id: Finding::identifier(
                    spec.id,
                    &draft.affected_component,
                    draft.advisory_id.as_deref(),
                ),
                check_id: spec.id.into(),
                check_version: spec.version,
                affected_component: draft.affected_component,
                classification: draft.classification,
                validation_status: draft.classification.into(),
                severity: draft.severity,
                confidence: draft.confidence,
                observation: draft.observation,
                evidence_refs: draft
                    .evidence_indexes
                    .into_iter()
                    .map(|index| evidence_id(first + index))
                    .collect(),
                assessed_at: started_at,
                platform: platform.clone(),
                advisory_id: draft.advisory_id,
                cwe: draft.cwe,
                mitigations: draft.mitigations,
                potential_impact: draft.potential_impact,
                remediation: draft.remediation,
                limitations: draft.limitations,
            });
        }
    }
    report.validation_results = report
        .evidence
        .iter()
        .filter_map(ValidationResult::from_evidence)
        .collect();
    report.findings.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    report.validate()?;
    Ok(report)
}

pub fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    fn invalid() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a bounded regular file",
        )
    }

    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(invalid());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(invalid());
        }
    }
    if !metadata.is_file() || metadata.len() > limit {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid());
    }
    Ok(bytes)
}

pub fn read_json<T: DeserializeOwned>(path: &Path, limit: u64) -> Result<T> {
    let bytes = read_regular(path, limit).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))
}

pub fn registry() -> [&'static dyn Check; 17] {
    [
        &crate::platform::RUNTIME,
        &crate::platform::ASLR,
        &crate::platform::DMESG,
        &crate::platform::KERNEL_RELEASE,
        &crate::platform::DISTRO_RELEASE,
        &crate::platform::DPKG,
        &crate::platform::KERNEL_MODULES,
        &crate::platform::BUILTIN_KERNEL_MODULES,
        &crate::platform::SYSTEMD_SERVICE_FILES,
        &crate::platform::SYSTEMD_SERVICE_STATES,
        &crate::platform::ACCOUNT_FILES,
        &crate::platform::SHADOW_PASSWORD_AGING,
        &crate::platform::JOURNAL_POLICY,
        &crate::platform::SECURE_BOOT,
        &crate::advisory::CORRELATION,
        &crate::supplemental::BINARY,
        &crate::supplemental::LAB_RESULT,
    ]
}
