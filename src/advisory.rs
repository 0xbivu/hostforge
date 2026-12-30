use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;

use anyhow::{Result, ensure};
use debversion::Version;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::assessment::{Check, CheckSpec, DraftFinding, Outcome, RunContext, read_regular};
use crate::model::*;

const MAX_FILE: u64 = 1024 * 1024;
const MAX_RECORDS: usize = 4096;
const MAX_FRESHNESS: u64 = 90 * 24 * 3600;
const SNAPSHOT_SOURCE: &str = "pinned-advisory-snapshot";
const INVENTORY_SOURCE: &str = "offline-package-inventory";

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageIdentity {
    pub distribution: String,
    pub release: String,
    pub architecture: String,
    pub package: String,
}

impl PackageIdentity {
    fn valid(&self) -> bool {
        [
            &self.distribution,
            &self.release,
            &self.architecture,
            &self.package,
        ]
        .into_iter()
        .all(|part| token(part) && !part.contains(':'))
    }

    fn component(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.distribution, self.release, self.architecture, self.package
        )
    }
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub identity: PackageIdentity,
    pub version: String,
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub schema_version: u32,
    pub collected_at: u64,
    pub source: String,
    pub packages: Vec<Package>,
}

pub fn export_dpkg_inventory(report: &Report) -> Result<Vec<u8>> {
    report.validate()?;
    ensure!(
        report.system.platform.os == "linux",
        "dpkg inventory requires a Linux bundle."
    );
    let evidence = |check_id: &str| {
        let mut entries = report
            .evidence
            .iter()
            .filter(|entry| entry.check_id == check_id);
        let first = entries.next()?;
        entries.next().is_none().then_some(first)
    };
    let Some(Evidence {
        observed_at: distribution_observed_at,
        observation:
            Observation::DistributionRelease {
                distribution,
                release: Some(release),
            },
        ..
    }) = evidence(crate::platform::DISTRO_RELEASE.spec().id)
    else {
        anyhow::bail!("A single distribution observation with VERSION_ID is required.");
    };
    let Some(Evidence {
        observed_at: packages_observed_at,
        observation:
            Observation::PackageInventory {
                package_manager,
                packages,
            },
        ..
    }) = evidence(crate::platform::DPKG.spec().id)
    else {
        anyhow::bail!("A single dpkg inventory observation is required.");
    };
    ensure!(package_manager == "dpkg", "Unrecognized package manager.");
    ensure!(
        packages.len() <= MAX_RECORDS,
        "Inventory exceeds the advisory record budget."
    );
    let inventory = Inventory {
        schema_version: SCHEMA_VERSION,
        collected_at: *distribution_observed_at.min(packages_observed_at),
        source: "hostforge-dpkg".into(),
        packages: packages
            .iter()
            .map(|package| Package {
                identity: PackageIdentity {
                    distribution: distribution.clone(),
                    release: release.clone(),
                    architecture: package.architecture.clone(),
                    package: package.name.clone(),
                },
                version: package.version.clone(),
            })
            .collect(),
    };
    indexed_packages(&inventory.packages)?;
    let mut bytes = serde_json::to_vec(&inventory)?;
    bytes.push(b'\n');
    ensure!(
        bytes.len() as u64 <= MAX_FILE,
        "Inventory exceeds the advisory input byte limit."
    );
    Ok(bytes)
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum VendorPolicy {
    DpkgFixed {
        introduced: Option<String>,
        fixed: String,
    },
    ExactAffected {
        versions: Vec<String>,
    },
    NotAffected,
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Advisory {
    pub id: String,
    pub cwe: Vec<String>,
    pub vendor_reference: String,
    pub identity: PackageIdentity,
    pub severity: Severity,
    pub policy: VendorPolicy,
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema_version: u32,
    pub publisher: String,
    pub source: String,
    pub license: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub advisories: Vec<Advisory>,
}

pub struct CorrelationCheck;
pub static CORRELATION: CorrelationCheck = CorrelationCheck;

impl Check for CorrelationCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "packages.vendor-advisories",
            version: 1,
            description: "Correlate explicit local inventory with a pinned vendor advisory snapshot.",
            operating_systems: &[],
            architectures: &[],
            permission: Permission::AdvisoryInputs,
            profiles: &[Profile::Deep],
            max_input_bytes: 2 * MAX_FILE,
            expected_evidence: "Snapshot provenance, matching package identity and vendor patch evaluation",
            interpretation: "A current in-scope affected match supports potential exposure.",
            limitations: "Inventory and advisory authenticity depend on operator provenance. Runtime exposure and mitigations are unverified.",
        };
        &SPEC
    }

    fn run(&self, context: &RunContext<'_>) -> Outcome {
        let (Some(inventory), Some(advisories), Some(pin)) = (
            &context.inputs.inventory,
            &context.inputs.advisories,
            &context.inputs.advisory_sha256,
        ) else {
            return Outcome::new(
                Status::Inconclusive,
                "Supply local inventory, advisory snapshot and its trusted SHA-256 pin.",
            );
        };
        if pin.len() != 64 || !pin.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Outcome::new(
                Status::Inconclusive,
                "Advisory pin must contain 64 hexadecimal digits.",
            );
        }
        let input = match read_regular(inventory, MAX_FILE).and_then(|inventory| {
            read_regular(advisories, MAX_FILE).map(|advisories| (inventory, advisories))
        }) {
            Ok(input) => input,
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                return Outcome::new(
                    Status::Blocked,
                    "An advisory input was inaccessible with current permissions.",
                );
            }
            Err(_) => {
                return Outcome::new(
                    Status::Inconclusive,
                    "An advisory input was missing or was not a bounded regular file.",
                );
            }
        };
        let sha256 = digest(&input.1);
        if !sha256.eq_ignore_ascii_case(pin) {
            return Outcome::new(
                Status::Inconclusive,
                "Advisory snapshot digest differs from the trusted pin.",
            );
        }
        let inventory: Inventory = match serde_json::from_slice(&input.0) {
            Ok(inventory) => inventory,
            Err(_) => return Outcome::new(Status::Inconclusive, "Inventory schema was invalid."),
        };
        let snapshot: Snapshot = match serde_json::from_slice(&input.1) {
            Ok(snapshot) => snapshot,
            Err(_) => {
                return Outcome::new(
                    Status::Inconclusive,
                    "Advisory snapshot schema was invalid.",
                );
            }
        };
        match correlate(context, inventory, snapshot, sha256) {
            Ok(outcome) => outcome,
            Err(error) => Outcome::new(Status::Inconclusive, error.to_string()),
        }
    }
}

fn reference(value: &str) -> bool {
    value.len() <= 512
        && value.strip_prefix("https://").is_some_and(|rest| {
            let host = rest.split('/').next().unwrap_or_default();
            host.contains('.')
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))
                && rest
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"./_%-+:~".contains(&c))
        })
}

fn valid_cwe(cwe: &str) -> bool {
    cwe.strip_prefix("CWE-").is_some_and(|suffix| {
        !suffix.is_empty() && suffix.len() <= 6 && suffix.bytes().all(|c| c.is_ascii_digit())
    })
}

fn indexed_packages(packages: &[Package]) -> Result<BTreeMap<&PackageIdentity, &str>> {
    let mut index = BTreeMap::new();
    for package in packages {
        ensure!(
            package.identity.valid()
                && (token(&package.version) || dpkg_version(&package.version).is_some()),
            "Invalid package identity or version."
        );
        ensure!(
            index
                .insert(&package.identity, package.version.as_str())
                .is_none(),
            "Duplicate package identity in inventory."
        );
    }
    Ok(index)
}

fn current_snapshot(issued: u64, expires: u64, assessed: u64) -> bool {
    issued <= assessed && assessed < expires && expires - issued <= MAX_FRESHNESS
}

fn current_inventory(collected: u64, assessed: u64) -> bool {
    collected <= assessed && assessed - collected <= MAX_FRESHNESS
}

fn correlation_status(evaluated: usize, uncertain: usize, affected: usize) -> Status {
    if evaluated == 0 {
        Status::NotApplicable
    } else if uncertain > 0 {
        Status::Inconclusive
    } else if affected > 0 {
        Status::Findings
    } else {
        Status::Passed
    }
}

fn correlate(
    context: &RunContext<'_>,
    inventory: Inventory,
    snapshot: Snapshot,
    sha256: String,
) -> Result<Outcome> {
    ensure!(
        inventory.schema_version == SCHEMA_VERSION && snapshot.schema_version == SCHEMA_VERSION,
        "Unsupported inventory or advisory schema."
    );
    ensure!(
        token(&inventory.source)
            && token(&snapshot.publisher)
            && token(&snapshot.license)
            && reference(&snapshot.source),
        "Invalid inventory or advisory provenance."
    );
    ensure!(
        inventory.packages.len() <= MAX_RECORDS && snapshot.advisories.len() <= MAX_RECORDS,
        "Snapshot exceeds the record budget."
    );
    ensure!(
        current_snapshot(snapshot.issued_at, snapshot.expires_at, context.started_at),
        "Advisory snapshot is stale or has invalid freshness bounds."
    );
    ensure!(
        current_inventory(inventory.collected_at, context.started_at),
        "Inventory timestamp is future-dated or stale."
    );

    let packages = indexed_packages(&inventory.packages)?;

    let mut outcome = Outcome::new(
        Status::NotApplicable,
        "No advisory has an exact package identity match in this inventory.",
    );
    outcome.evidence.push((
        SNAPSHOT_SOURCE,
        Observation::AdvisorySnapshot {
            publisher: snapshot.publisher,
            source: snapshot.source,
            license: snapshot.license,
            sha256,
            issued_at: snapshot.issued_at,
            expires_at: snapshot.expires_at,
        },
    ));
    let mut seen = BTreeSet::new();
    let mut advisories = snapshot.advisories;
    advisories.sort_unstable_by(|a, b| (&a.identity, &a.id).cmp(&(&b.identity, &b.id)));
    let mut evaluated = 0;
    let mut uncertain = 0;
    for advisory in advisories {
        if let Some(status) = context.interruption() {
            return Ok(Outcome::new(status, "Advisory correlation interrupted."));
        }
        ensure!(
            advisory.identity.valid()
                && token(&advisory.id)
                && reference(&advisory.vendor_reference)
                && advisory.cwe.len() <= 16
                && advisory.cwe.iter().all(|cwe| valid_cwe(cwe)),
            "Invalid advisory identity or provenance."
        );
        ensure!(
            seen.insert((advisory.identity.clone(), advisory.id.clone())),
            "Duplicate advisory for a package identity."
        );
        validate_policy(&advisory.policy)?;
        let Some(version) = packages.get(&advisory.identity) else {
            continue;
        };
        let state = patch_state(version, &advisory.policy);
        let component = advisory.identity.component();
        let index = outcome.evidence.len();
        let fixed_version = match &advisory.policy {
            VendorPolicy::DpkgFixed { fixed, .. } => Some(fixed.clone()),
            _ => None,
        };
        evaluated += 1;
        outcome.evidence.push((
            INVENTORY_SOURCE,
            Observation::PackageAssessment {
                component: component.clone(),
                installed_version: (*version).into(),
                inventory_source: inventory.source.clone(),
                inventory_collected_at: inventory.collected_at,
                advisory_id: advisory.id.clone(),
                vendor_reference: advisory.vendor_reference,
                cwe: advisory.cwe.clone(),
                fixed_version,
                patch_state: state,
            },
        ));
        if state == PatchState::InsufficientEvidence {
            uncertain += 1;
        }
        if state == PatchState::Affected {
            outcome.findings.push(DraftFinding {
                affected_component: component,
                classification: Classification::PotentialKnownVulnerability,
                severity: advisory.severity,
                confidence: Confidence::Medium,
                observation: "The installed package matches the supplied vendor affected-version policy.".into(),
                evidence_indexes: vec![0, index],
                advisory_id: Some(advisory.id),
                cwe: advisory.cwe,
                mitigations: vec!["Runtime reachability and compensating controls were not evaluated.".into()],
                potential_impact: "The installed package may be exposed to the issue described in the advisory.".into(),
                remediation: "Verify inventory against the vendor advisory and apply the vendor-supported update or mitigation.".into(),
                limitations: CORRELATION.spec().limitations.into(),
            });
        }
    }
    outcome.status = correlation_status(evaluated, uncertain, outcome.findings.len());
    if evaluated > 0 {
        outcome.detail = format!(
            "Evaluated {evaluated} matched advisory records from inventory source {}. {uncertain} had insufficient version evidence.",
            inventory.source
        );
    }
    Ok(outcome)
}

pub(crate) fn validate_evidence(report: &Report, status: Status) -> Result<()> {
    let id = CORRELATION.spec().id;
    let assessed = report.system.assessed_at;
    let mut entries = report.evidence.iter().filter(|entry| entry.check_id == id);
    let Some(Evidence {
        source: origin,
        observation:
            Observation::AdvisorySnapshot {
                publisher,
                source,
                license,
                sha256,
                issued_at,
                expires_at,
            },
        ..
    }) = entries.next()
    else {
        anyhow::bail!("missing advisory snapshot");
    };
    ensure!(
        origin == SNAPSHOT_SOURCE
            && token(publisher)
            && token(license)
            && reference(source)
            && valid_sha256(sha256)
            && current_snapshot(*issued_at, *expires_at, assessed),
        "invalid advisory snapshot provenance or validity interval"
    );
    let mut inventory = None;
    let mut seen = BTreeSet::new();
    let mut versions = BTreeMap::new();
    let mut affected = 0;
    let mut uncertain = 0;
    for entry in entries {
        let Observation::PackageAssessment {
            component,
            installed_version,
            inventory_source,
            inventory_collected_at,
            advisory_id,
            vendor_reference,
            cwe,
            fixed_version,
            patch_state,
        } = &entry.observation
        else {
            anyhow::bail!("expected one advisory snapshot followed by package assessments");
        };
        let identity = (inventory_source, inventory_collected_at);
        ensure!(
            entry.source == INVENTORY_SOURCE
                && token(inventory_source)
                && inventory.get_or_insert(identity) == &identity
                && current_inventory(*inventory_collected_at, assessed),
            "inconsistent package inventory provenance or collection time"
        );
        ensure!(
            component.split(':').count() == 4
                && component.split(':').all(token)
                && token(advisory_id)
                && reference(vendor_reference)
                && cwe.len() <= 16
                && cwe.iter().all(|value| valid_cwe(value))
                && seen.len() < MAX_RECORDS
                && seen.insert((component, advisory_id))
                && versions.entry(component).or_insert(installed_version) == &installed_version,
            "invalid or duplicate package assessment"
        );
        ensure!(
            consistent_patch_state(installed_version, fixed_version.as_deref(), *patch_state),
            "package patch state contradicts version evidence"
        );
        affected += usize::from(*patch_state == PatchState::Affected);
        uncertain += usize::from(*patch_state == PatchState::InsufficientEvidence);
    }
    let mut findings = report
        .findings
        .iter()
        .filter(|finding| finding.check_id == id);
    ensure!(
        status == correlation_status(seen.len(), uncertain, affected)
            && findings.clone().count() == affected
            && findings.all(
                |f| f.classification == Classification::PotentialKnownVulnerability
                    && f.confidence == Confidence::Medium
                    && f.evidence_refs.len() == 2
            ),
        "advisory coverage or findings contradict package evidence"
    );
    Ok(())
}

fn consistent_patch_state(installed: &str, fixed: Option<&str>, state: PatchState) -> bool {
    let version = dpkg_version(installed);
    if version.is_none() && !token(installed) {
        return false;
    }
    // Version 1 records the fixed bound but omits the introduced bound and exact-version list.
    let Some(fixed) = fixed else {
        return state != PatchState::Fixed;
    };
    let Some(fixed) = dpkg_version(fixed) else {
        return false;
    };
    match version {
        None => state == PatchState::InsufficientEvidence,
        Some(version) => (version >= fixed) == (state == PatchState::Fixed),
    }
}

fn dpkg_version(value: &str) -> Option<Version> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-+:~".contains(&c))
    {
        return None;
    }
    let upstream = match value.split_once(':') {
        Some((epoch, rest))
            if !epoch.is_empty()
                && epoch.bytes().all(|c| c.is_ascii_digit())
                && epoch.parse::<i32>().is_ok() =>
        {
            rest
        }
        Some(_) => return None,
        None => value,
    };
    if value.ends_with('-') || !upstream.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn validate_policy(policy: &VendorPolicy) -> Result<()> {
    match policy {
        VendorPolicy::DpkgFixed { introduced, fixed } => {
            let fixed = dpkg_version(fixed);
            ensure!(fixed.is_some(), "Invalid vendor dpkg fixed version.");
            if let Some(introduced) = introduced {
                let introduced = dpkg_version(introduced);
                ensure!(
                    introduced.is_some() && introduced < fixed,
                    "Invalid vendor dpkg introduced version."
                );
            }
        }
        VendorPolicy::ExactAffected { versions } => {
            ensure!(
                !versions.is_empty()
                    && versions.len() <= 256
                    && versions
                        .iter()
                        .all(|version| token(version) || dpkg_version(version).is_some()),
                "Invalid vendor affected version list."
            );
        }
        VendorPolicy::NotAffected => {}
    }
    Ok(())
}

fn patch_state(installed: &str, policy: &VendorPolicy) -> PatchState {
    match policy {
        VendorPolicy::DpkgFixed { introduced, fixed } => {
            let (Some(installed), Some(fixed)) = (dpkg_version(installed), dpkg_version(fixed))
            else {
                return PatchState::InsufficientEvidence;
            };
            if installed >= fixed {
                PatchState::Fixed
            } else if let Some(introduced) = introduced.as_deref().and_then(dpkg_version) {
                if installed < introduced {
                    PatchState::NotAffected
                } else {
                    PatchState::Affected
                }
            } else {
                PatchState::InsufficientEvidence
            }
        }
        VendorPolicy::ExactAffected { versions }
            if versions.iter().any(|version| version == installed) =>
        {
            PatchState::Affected
        }
        VendorPolicy::ExactAffected { .. } => PatchState::InsufficientEvidence,
        VendorPolicy::NotAffected => PatchState::NotAffected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn dpkg_parser_handles_bounded_external_text(text in ".{0,140}") {
            let result = dpkg_version(&text);
            if result.is_some() {
                prop_assert_eq!(patch_state(&text, &VendorPolicy::DpkgFixed {
                    introduced: None, fixed: text.clone(),
                }), PatchState::Fixed);
            }
        }
    }

    #[test]
    fn dpkg_epochs_tildes_and_backports() {
        let policy = VendorPolicy::DpkgFixed {
            introduced: Some("1:1.2-1~rc1".into()),
            fixed: "1:1.2-1+deb12u2".into(),
        };
        assert_eq!(patch_state("0:9.9-1", &policy), PatchState::NotAffected);
        assert_eq!(patch_state("1:1.2-1~rc1", &policy), PatchState::Affected);
        assert_eq!(
            patch_state("1:1.2-1+deb12u1", &policy),
            PatchState::Affected
        );
        assert_eq!(patch_state("1:1.2-1+deb12u2", &policy), PatchState::Fixed);
        assert_eq!(patch_state("2:1.1-1", &policy), PatchState::Fixed);
        assert_eq!(
            patch_state("custom", &policy),
            PatchState::InsufficientEvidence
        );
        let unknown_start = VendorPolicy::DpkgFixed {
            introduced: None,
            fixed: "2".into(),
        };
        assert_eq!(
            patch_state("1", &unknown_start),
            PatchState::InsufficientEvidence
        );
    }
}
