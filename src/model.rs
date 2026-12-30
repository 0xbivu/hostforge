use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::assessment::{Check, registry};
use crate::platform;
use crate::supplemental::{BINARY_CHECK, BINARY_SOURCE, LAB_CHECK, LAB_SOURCE};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Quick,
    Standard,
    Deep,
    ResearchLaboratory,
    Custom,
    Retest,
}

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    RuntimeMetadata,
    KernelPolicy,
    AdvisoryInputs,
    PackageInventory,
    PermissionMetadata,
    KernelModuleInventory,
    ArtifactRead,
    LabResultRead,
    ServiceInventory,
    AccountPolicy,
    LoggingPolicy,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub schema_version: u32,
    pub profile: Profile,
    pub asset_id: String,
    #[schemars(length(min = 1, max = 1024))]
    pub checks: BTreeSet<String>,
    pub permissions: BTreeSet<Permission>,
    pub budget: Budget,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    #[schemars(range(min = 1, max = 1024))]
    pub max_checks: u32,
    #[schemars(range(max = 67108864))]
    pub max_input_bytes: u64,
    #[schemars(range(min = 1, max = 600000))]
    pub max_duration_ms: u64,
}

impl Scope {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == SCHEMA_VERSION,
            "unsupported scope schema"
        );
        ensure!(
            token(&self.asset_id),
            "asset_id must be an operator-assigned token"
        );
        ensure!(
            (1..=1024).contains(&self.checks.len()),
            "scope must name 1–1024 checks"
        );
        ensure!(
            (1..=1024).contains(&self.budget.max_checks),
            "max_checks must be 1–1024"
        );
        ensure!(
            self.budget.max_input_bytes <= 64 * 1024 * 1024,
            "max_input_bytes exceeds 64 MiB"
        );
        ensure!(
            (1..=600_000).contains(&self.budget.max_duration_ms),
            "max_duration_ms must be 1–600000"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
}

impl Platform {
    pub fn local() -> Self {
        Self {
            os: std::env::consts::OS.into(),
            architecture: std::env::consts::ARCH.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Passed,
    Findings,
    NotApplicable,
    Unsupported,
    OutOfScope,
    ProfileSkipped,
    Blocked,
    BudgetSkipped,
    Cancelled,
    Inconclusive,
}

impl Status {
    fn allows_evidence(self) -> bool {
        matches!(
            self,
            Self::Passed | Self::Findings | Self::NotApplicable | Self::Inconclusive
        )
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub check_id: String,
    pub check_version: u32,
    pub status: Status,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    ConfirmedConfigurationWeakness,
    PotentialKnownVulnerability,
    IndependentlyValidatedDefect,
    InsufficientEvidence,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationStatus {
    ConfigurationObserved,
    AdvisoryCorrelated,
    IndependentlyValidated,
    Inconclusive,
}

impl From<Classification> for ValidationStatus {
    fn from(classification: Classification) -> Self {
        match classification {
            Classification::ConfirmedConfigurationWeakness => Self::ConfigurationObserved,
            Classification::PotentialKnownVulnerability => Self::AdvisoryCorrelated,
            Classification::IndependentlyValidatedDefect => Self::IndependentlyValidated,
            Classification::InsufficientEvidence => Self::Inconclusive,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchState {
    Affected,
    Fixed,
    NotAffected,
    InsufficientEvidence,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Observation {
    Runtime {
        platform: Platform,
    },
    KernelPolicy {
        control: String,
        value: u8,
        recommended: u8,
    },
    KernelRelease {
        release: String,
    },
    DistributionRelease {
        distribution: String,
        release: Option<String>,
    },
    PackageInventory {
        package_manager: String,
        packages: Vec<InstalledPackage>,
    },
    KernelModules {
        modules: Vec<LoadedKernelModule>,
    },
    BuiltinKernelModules {
        kernel_release: String,
        build_paths: Vec<String>,
    },
    SystemdServiceFiles {
        services: Vec<SystemdServiceFile>,
    },
    SystemdServiceStates {
        services: Vec<SystemdServiceState>,
    },
    ShadowPasswordAging {
        defaults: PasswordAgingDefaults,
    },
    JournaldPolicy {
        configured_storage: Option<JournalStorage>,
        configured_forward_to_syslog: Option<bool>,
    },
    FilePermissions {
        mode: u32,
        root_owned: bool,
    },
    AdvisorySnapshot {
        publisher: String,
        source: String,
        license: String,
        sha256: String,
        issued_at: u64,
        expires_at: u64,
    },
    PackageAssessment {
        component: String,
        installed_version: String,
        inventory_source: String,
        inventory_collected_at: u64,
        advisory_id: String,
        vendor_reference: String,
        cwe: Vec<String>,
        fixed_version: Option<String>,
        patch_state: PatchState,
    },
    BinaryInspection {
        sha256: String,
        format: hostforge_binary::Format,
        size: u64,
        images: Vec<BinaryImageEvidence>,
    },
    SyntheticParserLab {
        sha256: String,
        report: hostforge_binary::lab::Report,
    },
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledPackage {
    pub name: String,
    pub architecture: String,
    pub version: String,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoadedKernelModule {
    pub name: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SystemdServiceFile {
    pub name: String,
    pub entry_type: ServiceFileType,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SystemdServiceState {
    pub name: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordAgingDefaults {
    pub maximum_days: Option<i32>,
    pub minimum_days: Option<i32>,
    pub warning_days: Option<i32>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalStorage {
    Auto,
    Volatile,
    Persistent,
    None,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceFileType {
    Regular,
    Symlink,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryImageEvidence {
    pub architecture: String,
    pub bits: u8,
    pub file_offset: u64,
    pub mitigations: BTreeMap<String, hostforge_binary::Observation>,
}

pub(crate) fn binary_component(sha256: &str, offset: u64, mitigation: &str) -> String {
    format!("sha256:{sha256}:{offset}:{mitigation}")
}

pub(crate) fn account_file_policy_violated(mode: u32, root_owned: bool) -> bool {
    !root_owned || mode & 0o022 != 0
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub id: String,
    pub check_id: String,
    pub source: String,
    pub observed_at: u64,
    pub observation: Observation,
}

impl Evidence {
    fn matches_builtin(&self, system: &SystemReport) -> bool {
        let expected = match &self.observation {
            Observation::Runtime { platform } if platform == &system.platform => {
                platform::RUNTIME.spec().id
            }
            Observation::Runtime { .. } => return false,
            Observation::KernelPolicy { control, .. } => match control.as_str() {
                "kernel.randomize_va_space" => platform::ASLR.spec().id,
                "kernel.dmesg_restrict" => platform::DMESG.spec().id,
                "uefi.secure_boot" => platform::SECURE_BOOT.spec().id,
                _ => return false,
            },
            Observation::KernelRelease { .. } => platform::KERNEL_RELEASE.spec().id,
            Observation::DistributionRelease { .. } => platform::DISTRO_RELEASE.spec().id,
            Observation::PackageInventory { .. } => platform::DPKG.spec().id,
            Observation::KernelModules { .. } => platform::KERNEL_MODULES.spec().id,
            Observation::BuiltinKernelModules { .. } => platform::BUILTIN_KERNEL_MODULES.spec().id,
            Observation::SystemdServiceFiles { .. } => platform::SYSTEMD_SERVICE_FILES.spec().id,
            Observation::SystemdServiceStates { .. } => platform::SYSTEMD_SERVICE_STATES.spec().id,
            Observation::ShadowPasswordAging { .. } => platform::SHADOW_PASSWORD_AGING.spec().id,
            Observation::JournaldPolicy { .. } => platform::JOURNAL_POLICY.spec().id,
            Observation::FilePermissions { .. } => platform::ACCOUNT_FILES.spec().id,
            Observation::AdvisorySnapshot { .. } | Observation::PackageAssessment { .. } => {
                crate::advisory::CORRELATION.spec().id
            }
            Observation::BinaryInspection { .. } => BINARY_CHECK,
            Observation::SyntheticParserLab { .. } => LAB_CHECK,
        };
        self.check_id == expected
    }

    pub(crate) fn configuration_violation(&self, component: &str) -> Option<bool> {
        match &self.observation {
            Observation::KernelPolicy {
                control,
                value,
                recommended,
            } if control == component => Some(value != recommended),
            Observation::FilePermissions { mode, root_owned } if self.source == component => {
                Some(account_file_policy_violated(*mode, *root_owned))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub id: String,
    pub check_id: String,
    pub check_version: u32,
    pub affected_component: String,
    pub classification: Classification,
    pub validation_status: ValidationStatus,
    pub severity: Severity,
    pub confidence: Confidence,
    pub observation: String,
    pub evidence_refs: Vec<String>,
    pub assessed_at: u64,
    pub platform: Platform,
    pub advisory_id: Option<String>,
    pub cwe: Vec<String>,
    pub mitigations: Vec<String>,
    pub potential_impact: String,
    pub remediation: String,
    pub limitations: String,
}

impl Finding {
    pub fn identifier(check: &str, component: &str, advisory: Option<&str>) -> String {
        let identity = format!("{check}\0{component}\0{}", advisory.unwrap_or_default());
        format!("finding-{}", digest(identity.as_bytes()))
    }

    pub fn evidence_refs_valid(&self, evidence: &BTreeMap<&str, &Evidence>) -> bool {
        !self.evidence_refs.is_empty()
            && self.evidence_refs.iter().collect::<BTreeSet<_>>().len() == self.evidence_refs.len()
            && self.evidence_refs.iter().all(|id| {
                evidence
                    .get(id.as_str())
                    .is_some_and(|entry| entry.check_id == self.check_id)
            })
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SystemReport {
    pub schema_version: u32,
    pub assessed_at: u64,
    pub platform: Platform,
    pub scope: Scope,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationMethod {
    SyntheticParserRegression,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationResult {
    pub evidence_ref: String,
    pub observed_at: u64,
    pub method: ValidationMethod,
    pub status: hostforge_binary::lab::Status,
}

impl ValidationResult {
    pub(crate) fn from_evidence(entry: &Evidence) -> Option<Self> {
        let Observation::SyntheticParserLab { report, .. } = &entry.observation else {
            return None;
        };
        Some(Self {
            evidence_ref: entry.id.clone(),
            observed_at: entry.observed_at,
            method: ValidationMethod::SyntheticParserRegression,
            status: report.status.clone(),
        })
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub system: SystemReport,
    pub coverage: Vec<Coverage>,
    pub findings: Vec<Finding>,
    pub evidence: Vec<Evidence>,
    pub validation_results: Vec<ValidationResult>,
}

impl Report {
    pub fn validate(&self) -> Result<()> {
        self.system.scope.validate()?;
        ensure!(
            self.system.schema_version == SCHEMA_VERSION,
            "unsupported report schema"
        );
        let coverage: BTreeMap<_, _> = self
            .coverage
            .iter()
            .map(|c| (c.check_id.as_str(), c))
            .collect();
        ensure!(
            coverage.len() == self.coverage.len(),
            "duplicate check coverage"
        );
        ensure!(
            self.system
                .scope
                .checks
                .iter()
                .all(|id| coverage.contains_key(id.as_str())),
            "missing scope coverage"
        );
        let builtins: BTreeMap<_, _> = registry()
            .into_iter()
            .map(|check| (check.spec().id, check.spec()))
            .collect();
        let scope = &self.system.scope;
        let mut reserved_bytes = 0;
        let mut reserved_checks = 0;
        for check in &self.coverage {
            ensure!(
                check.check_version > 0 && token(&check.check_id),
                "invalid check identity"
            );
            ensure!(
                scope.checks.contains(&check.check_id) == (check.status != Status::OutOfScope),
                "check coverage contradicts scope"
            );
            if check.status.allows_evidence() {
                reserved_checks += 1;
                if let Some(spec) = builtins.get(check.check_id.as_str()) {
                    ensure!(
                        check.check_version == spec.version
                            && spec.skip_reason(scope, &self.system.platform).is_none(),
                        "check {} contradicts its version, scope or platform",
                        check.check_id
                    );
                    reserved_bytes += spec.max_input_bytes;
                }
            }
        }
        ensure!(
            reserved_checks <= scope.budget.max_checks
                && reserved_bytes <= scope.budget.max_input_bytes,
            "reported checks exceed the scope budget"
        );
        let mut evidence = BTreeMap::new();
        let mut observed_checks = BTreeSet::new();
        let mut native = platform::NativeEvidence::default();
        let mut expected_binary_findings = BTreeMap::new();
        for (index, entry) in self.evidence.iter().enumerate() {
            ensure!(
                entry.id == evidence_id(index),
                "invalid or duplicate evidence ID"
            );
            ensure!(
                entry.observed_at >= self.system.assessed_at,
                "invalid evidence timestamp"
            );
            ensure!(!entry.source.is_empty(), "missing evidence provenance");
            let id = entry.check_id.as_str();
            ensure!(
                coverage
                    .get(id)
                    .is_some_and(|check| check.status.allows_evidence()),
                "evidence references a check that did not collect observations"
            );
            let first_observation = observed_checks.insert(id);
            let status = coverage[id].status;
            if builtins.contains_key(id) {
                ensure!(
                    entry.matches_builtin(&self.system),
                    "unexpected observation for check {id}"
                );
                ensure!(
                    native.accepts(entry, &self.system.platform, status, first_observation),
                    "inconsistent platform evidence for check {id}"
                );
            }
            match &entry.observation {
                Observation::BinaryInspection {
                    sha256,
                    format,
                    size,
                    images,
                } => {
                    ensure!(
                        entry.check_id == BINARY_CHECK
                            && entry.source == BINARY_SOURCE
                            && first_observation
                            && matches!(status, Status::Passed | Status::Findings),
                        "binary evidence contradicts scope or coverage"
                    );
                    let mut offsets = BTreeSet::new();
                    ensure!(
                        valid_sha256(sha256)
                            && (1..=hostforge_binary::MAX_FILE_BYTES as u64).contains(size)
                            && (1..=hostforge_binary::MAX_SLICES).contains(&images.len())
                            && (*format == hostforge_binary::Format::UniversalMachO
                                || images.len() == 1)
                            && images.iter().all(|image| offsets.insert(image.file_offset)
                                && image.file_offset < *size
                                && token(&image.architecture)
                                && matches!(image.bits, 32 | 64)
                                && image.mitigations.len() <= 32
                                && image.mitigations.keys().all(|id| token(id))),
                        "invalid binary inspection evidence"
                    );
                    for image in images {
                        for (id, status) in &image.mitigations {
                            if hostforge_binary::hardening_remediation(id, *status).is_some() {
                                expected_binary_findings.insert(
                                    binary_component(sha256, image.file_offset, id),
                                    &entry.id,
                                );
                            }
                        }
                    }
                }
                Observation::SyntheticParserLab { sha256, report } => {
                    let expected_status =
                        if report.status == hostforge_binary::lab::Status::Completed {
                            Status::Passed
                        } else {
                            Status::Inconclusive
                        };
                    ensure!(
                        entry.check_id == LAB_CHECK
                            && entry.source == LAB_SOURCE
                            && first_observation
                            && status == expected_status
                            && valid_sha256(sha256)
                            && report.is_consistent(),
                        "invalid synthetic parser evidence"
                    );
                }
                _ => {}
            }
            evidence.insert(entry.id.as_str(), entry);
        }
        for (&id, row) in &coverage {
            if builtins.contains_key(id)
                && matches!(
                    row.status,
                    Status::Passed | Status::Findings | Status::NotApplicable
                )
            {
                ensure!(
                    observed_checks.contains(id) && native.complete(id),
                    "check {id} completed without the required evidence"
                );
            }
        }
        let advisory_id = crate::advisory::CORRELATION.spec().id;
        if observed_checks.contains(advisory_id) {
            crate::advisory::validate_evidence(self, coverage[advisory_id].status)?;
        }
        let mut ids = BTreeSet::new();
        let mut checks_with_findings = BTreeSet::new();
        for finding in &self.findings {
            ensure!(
                finding.id
                    == Finding::identifier(
                        &finding.check_id,
                        &finding.affected_component,
                        finding.advisory_id.as_deref()
                    )
                    && ids.insert(finding.id.as_str()),
                "invalid or duplicate finding ID"
            );
            ensure!(
                finding.validation_status == finding.classification.into(),
                "finding validation status conflicts with classification"
            );
            ensure!(
                finding.platform == self.system.platform
                    && finding.assessed_at == self.system.assessed_at,
                "finding platform or timestamp conflicts with report"
            );
            ensure!(
                coverage
                    .get(finding.check_id.as_str())
                    .is_some_and(|check| {
                        check.check_version == finding.check_version
                            && matches!(check.status, Status::Findings | Status::Inconclusive)
                    }),
                "finding references incompatible check coverage"
            );
            ensure!(
                finding.evidence_refs_valid(&evidence),
                "finding references missing or unrelated evidence"
            );
            let referenced_evidence = finding.evidence_refs.iter().map(|id| evidence[id.as_str()]);
            let observations = referenced_evidence.clone().map(|entry| &entry.observation);
            match finding.classification {
                Classification::ConfirmedConfigurationWeakness if finding.check_id == BINARY_CHECK => ensure!(
                    finding.advisory_id.is_none()
                        && expected_binary_findings.remove(&finding.affected_component)
                            .is_some_and(|id| finding.evidence_refs.as_slice() == std::slice::from_ref(id)),
                    "binary finding lacks matching hardening evidence"
                ),
                Classification::ConfirmedConfigurationWeakness => ensure!(
                    finding.advisory_id.is_none()
                        && referenced_evidence.clone().any(|entry|
                            entry.configuration_violation(&finding.affected_component) == Some(true)),
                    "configuration finding lacks a matching observation"
                ),
                Classification::PotentialKnownVulnerability => ensure!(
                    observations.clone().any(|item| matches!(item, Observation::AdvisorySnapshot { .. }))
                        && observations.clone().any(|item| matches!(item,
                            Observation::PackageAssessment { component, advisory_id, cwe, patch_state: PatchState::Affected, .. }
                            if component == &finding.affected_component && Some(advisory_id) == finding.advisory_id.as_ref()
                                && cwe == &finding.cwe)),
                    "advisory finding lacks a matching affected observation"
                ),
                _ => {}
            }
            checks_with_findings.insert(finding.check_id.as_str());
        }
        ensure!(
            native.matches_findings(&self.findings),
            "platform policy findings do not match the observations"
        );
        ensure!(
            expected_binary_findings.is_empty(),
            "binary evidence is missing hardening findings"
        );
        ensure!(
            self.coverage
                .iter()
                .all(|check| check.status != Status::Findings
                    || checks_with_findings.contains(check.check_id.as_str())),
            "check reports findings without a corresponding finding"
        );
        ensure!(
            self.findings
                .iter()
                .all(|f| f.classification != Classification::IndependentlyValidatedDefect),
            "version 1 assessment does not support independent lab attestations"
        );
        ensure!(
            self.validation_results.iter().cloned().eq(self
                .evidence
                .iter()
                .filter_map(ValidationResult::from_evidence)),
            "validation results do not match synthetic parser evidence"
        );
        Ok(())
    }
}

pub(crate) fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn evidence_id(index: usize) -> String {
    format!("ev-{:06}", index + 1)
}

pub fn digest(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

pub fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-_+:".contains(&c))
}

pub fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
