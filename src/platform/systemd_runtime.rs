use crate::assessment::{Check, CheckSpec, Outcome, RunContext};
use crate::model::{Permission, Profile, Status};

#[cfg(target_os = "linux")]
use crate::model::{Observation, SystemdServiceState};
#[cfg(target_os = "linux")]
use serde::Deserialize;

pub(super) const PROGRAMS: [&str; 2] = ["/usr/bin/systemctl", "/bin/systemctl"];

pub(crate) struct SystemdServiceStatesCheck;
pub(crate) static SYSTEMD_SERVICE_STATES: SystemdServiceStatesCheck = SystemdServiceStatesCheck;

impl Check for SystemdServiceStatesCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "linux.inventory.systemd_service_states",
            version: 1,
            description: "Inventory service states reported by the local systemd manager.",
            operating_systems: &["linux"],
            architectures: &[],
            permission: Permission::ServiceInventory,
            profiles: &[Profile::Standard, Profile::Deep],
            max_input_bytes: 4 * 1024 * 1024,
            expected_evidence: "Service names and load, active, and sub-state labels",
            interpretation: "Reports the system manager's view of service units in memory at collection time.",
            limitations: "Requires systemctl with JSON list-units output. Covers up to 4,096 units. Enablement, unit contents, and user managers require other sources.",
        };
        &SPEC
    }

    #[cfg(target_os = "linux")]
    fn run(&self, context: &RunContext<'_>) -> Outcome {
        let manager = match std::fs::metadata("/run/systemd/system") {
            Ok(manager) => manager,
            Err(error) => return super::os_io_outcome(error),
        };
        if !manager.is_dir() {
            return Outcome::new(
                Status::Unsupported,
                "No local systemd manager marker is visible.",
            );
        }
        let (path, bytes) = match super::systemd_query::run(
            &PROGRAMS,
            &[
                "--system",
                "--no-pager",
                "--no-ask-password",
                "--plain",
                "--full",
                "--all",
                "--type=service",
                "--output=json",
                "list-units",
            ],
            self.spec().max_input_bytes as usize,
            context,
        ) {
            Ok(result) => result,
            Err(outcome) => return outcome,
        };
        let services = match parse(&bytes) {
            Ok(services) => services,
            Err(detail) => return Outcome::new(Status::Inconclusive, detail),
        };
        let mut outcome = Outcome::new(
            Status::Passed,
            format!("Recorded {} system service states.", services.len()),
        );
        outcome
            .evidence
            .push((path, Observation::SystemdServiceStates { services }));
        outcome
    }

    #[cfg(not(target_os = "linux"))]
    fn run(&self, _: &RunContext<'_>) -> Outcome {
        Outcome::new(
            Status::Unsupported,
            "Systemd runtime service state is unsupported on this OS.",
        )
    }
}

pub(super) const MAX_UNITS: usize = 4096;

pub(super) fn valid_states(load: &str, active: &str, sub: &str) -> bool {
    [load, active, sub].iter().all(|state| {
        !state.is_empty()
            && state.len() <= 32
            && state
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
    })
}

#[cfg(target_os = "linux")]
fn parse(bytes: &[u8]) -> Result<Vec<SystemdServiceState>, &'static str> {
    #[derive(Deserialize)]
    struct UnitRow {
        unit: String,
        load: String,
        active: String,
        sub: String,
    }

    let rows: Vec<UnitRow> =
        serde_json::from_slice(bytes).map_err(|_| "Invalid systemctl service-state JSON.")?;
    if rows.len() > MAX_UNITS {
        return Err("Systemd service count exceeds the inventory limit.");
    }
    let mut services = Vec::with_capacity(rows.len());
    for row in rows {
        if !super::services::is_service_name(&row.unit)
            || !valid_states(&row.load, &row.active, &row.sub)
        {
            return Err("Systemctl returned an invalid service name or state.");
        }
        services.push(SystemdServiceState {
            name: row.unit,
            load_state: row.load,
            active_state: row.active,
            sub_state: row.sub,
        });
    }
    services.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if services.windows(2).any(|pair| pair[0].name == pair[1].name) {
        return Err("Systemctl returned duplicate service names.");
    }
    Ok(services)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn runtime_rows_keep_only_allowlisted_fields_in_name_order() {
        let rows = br#"[
            {"unit":"z.service","load":"loaded","active":"inactive","sub":"dead","description":"private"},
            {"unit":"a@fixture.service","load":"loaded","active":"activating","sub":"start-pre"}
        ]"#;
        assert_eq!(
            serde_json::to_value(parse(rows).unwrap()).unwrap(),
            serde_json::json!([
                {"name": "a@fixture.service", "load_state":"loaded", "active_state":"activating", "sub_state":"start-pre"},
                {"name": "z.service", "load_state":"loaded", "active_state":"inactive", "sub_state":"dead"}
            ])
        );
        assert!(
            parse(br#"[{"unit":"x.socket","load":"loaded","active":"active","sub":"running"}]"#)
                .is_err()
        );
        assert!(parse(br#"[{"unit":"x.service","load":"loaded","active":"active","sub":"contains space"}]"#).is_err());
        assert!(parse(b"non-JSON systemctl output").is_err());
    }
}
