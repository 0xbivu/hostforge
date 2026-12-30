use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use serde::Serialize;

use crate::advisory::CORRELATION;
use crate::assessment::Check;
use crate::model::{Classification, Observation, PatchState, Report, Status};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    New,
    StillObserved,
    NoLongerObserved,
    Unverified,
}

#[derive(Debug, Serialize)]
pub struct Difference {
    pub finding_id: String,
    pub change: Change,
}

fn advisory_dates(report: &Report) -> Option<(u64, u64)> {
    let mut entries = report
        .evidence
        .iter()
        .filter(|item| item.check_id == CORRELATION.spec().id);
    let Observation::AdvisorySnapshot { issued_at, .. } = &entries.next()?.observation else {
        return None;
    };
    let Observation::PackageAssessment {
        inventory_collected_at,
        ..
    } = &entries.next()?.observation
    else {
        return None;
    };
    Some((*issued_at, *inventory_collected_at))
}

pub fn compare(before: &Report, after: &Report) -> Result<Vec<Difference>> {
    before.validate()?;
    after.validate()?;
    ensure!(
        before.system.scope.asset_id == after.system.scope.asset_id
            && before.system.platform == after.system.platform,
        "comparison requires the same operator-assigned asset and runtime platform"
    );
    ensure!(
        before.system.assessed_at <= after.system.assessed_at,
        "comparison inputs are in reverse chronological order"
    );
    let next_findings: BTreeMap<_, _> = after
        .findings
        .iter()
        .map(|finding| (&finding.id, finding))
        .collect();
    let prior_findings: BTreeMap<_, _> = before
        .findings
        .iter()
        .map(|finding| (&finding.id, finding))
        .collect();
    let coverage: BTreeMap<_, _> = after
        .coverage
        .iter()
        .map(|entry| (&entry.check_id, entry))
        .collect();
    let mut patch_states = BTreeMap::new();
    for item in &after.evidence {
        if let Observation::PackageAssessment {
            component,
            advisory_id,
            patch_state,
            ..
        } = &item.observation
        {
            patch_states.insert((&item.check_id, component, advisory_id), *patch_state);
        }
    }
    let older_inputs = advisory_dates(before)
        .zip(advisory_dates(after))
        .is_some_and(|((old_issue, old_inventory), (issue, inventory))| {
            issue < old_issue || inventory < old_inventory
        });
    let mut differences = Vec::new();
    for (id, finding) in &prior_findings {
        let reviewed = coverage
            .get(&finding.check_id)
            .filter(|c| c.check_version == finding.check_version);
        let change = if reviewed.is_none()
            || (finding.check_id == CORRELATION.spec().id && older_inputs)
        {
            Change::Unverified
        } else if next_findings.contains_key(id) {
            Change::StillObserved
        } else if finding.classification == Classification::PotentialKnownVulnerability {
            let patched = finding.advisory_id.as_ref().is_some_and(|advisory| {
                matches!(
                    patch_states.get(&(&finding.check_id, &finding.affected_component, advisory)),
                    Some(PatchState::Fixed | PatchState::NotAffected)
                )
            });
            if patched {
                Change::NoLongerObserved
            } else {
                Change::Unverified
            }
        } else if finding.classification == Classification::ConfirmedConfigurationWeakness
            && reviewed.is_some_and(|coverage| {
                matches!(
                    coverage.status,
                    Status::Passed | Status::Findings | Status::Inconclusive
                )
            })
            && after.evidence.iter().any(|entry| {
                entry.check_id == finding.check_id
                    && entry.configuration_violation(&finding.affected_component) == Some(false)
            })
        {
            Change::NoLongerObserved
        } else {
            Change::Unverified
        };
        differences.push(Difference {
            finding_id: (*id).clone(),
            change,
        });
    }
    differences.extend(
        next_findings
            .keys()
            .filter(|id| !prior_findings.contains_key(*id))
            .map(|id| Difference {
                finding_id: (*id).clone(),
                change: Change::New,
            }),
    );
    differences.sort_unstable_by(|a, b| a.finding_id.cmp(&b.finding_id));
    Ok(differences)
}
