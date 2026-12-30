use crate::assessment::{Check, CheckSpec, Outcome, RunContext};
use crate::model::{Permission, Profile, Status};

#[cfg(target_os = "linux")]
use crate::model::{JournalStorage, Observation};

pub(super) const PROGRAMS: [&str; 2] = ["/usr/bin/systemd-analyze", "/bin/systemd-analyze"];

pub(crate) struct JournalPolicyCheck;
pub(crate) static JOURNAL_POLICY: JournalPolicyCheck = JournalPolicyCheck;

impl Check for JournalPolicyCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "linux.logging.journald_policy",
            version: 1,
            description: "Read declared journald storage and syslog forwarding settings.",
            operating_systems: &["linux"],
            architectures: &[],
            permission: Permission::LoggingPolicy,
            profiles: &[Profile::Standard, Profile::Deep],
            max_input_bytes: 256 * 1024,
            expected_evidence: "The last explicit Storage and ForwardToSyslog settings in the default namespace configuration",
            interpretation: "The configuration files describe desired journal behavior. Active storage and forwarding require separate evidence.",
            limitations: "Requires systemd-analyze cat-config with --tldr. Compiled defaults, credentials, runtime overrides, and other journal namespaces require separate evidence.",
        };
        &SPEC
    }

    #[cfg(target_os = "linux")]
    fn run(&self, context: &RunContext<'_>) -> Outcome {
        let (source, bytes) = match super::systemd_query::run(
            &PROGRAMS,
            &[
                "--no-pager",
                "--tldr",
                "cat-config",
                "systemd/journald.conf",
            ],
            self.spec().max_input_bytes as usize,
            context,
        ) {
            Ok(result) => result,
            Err(outcome) => return outcome,
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return Outcome::new(
                Status::Inconclusive,
                "Journald configuration was not UTF-8.",
            );
        };
        let (configured_storage, configured_forward_to_syslog) = match parse(text) {
            Ok(policy) => policy,
            Err(detail) => return Outcome::new(Status::Inconclusive, detail),
        };
        let mut outcome = if configured_storage.is_some() || configured_forward_to_syslog.is_some()
        {
            Outcome::new(
                Status::Passed,
                "Recorded declared journal storage and forwarding policy.",
            )
        } else {
            Outcome::new(
                Status::NotApplicable,
                "No journal storage or syslog forwarding settings were declared.",
            )
        };
        outcome.evidence.push((
            source,
            Observation::JournaldPolicy {
                configured_storage,
                configured_forward_to_syslog,
            },
        ));
        outcome
    }

    #[cfg(not(target_os = "linux"))]
    fn run(&self, _: &RunContext<'_>) -> Outcome {
        Outcome::new(
            Status::Unsupported,
            "Journald policy is unsupported on this OS.",
        )
    }
}

#[cfg(target_os = "linux")]
fn parse(text: &str) -> Result<(Option<JournalStorage>, Option<bool>), &'static str> {
    let mut storage = None;
    let mut forward = None;
    let mut journal_section = false;
    let mut continued = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("# /") {
            // The utility strips file comments and adds its own source headers.
            if !continued.is_empty() {
                return Err("A journald continuation crosses a configuration file boundary.");
            }
            journal_section = false;
            continue;
        }
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(part) = line.strip_suffix('\\') {
            continued.push_str(part);
            continued.push(' ');
            continue;
        }
        let line = if continued.is_empty() {
            line
        } else {
            continued.push_str(line);
            &continued
        };
        if line.starts_with('[') {
            journal_section = line == "[Journal]";
        } else if journal_section && let Some((key, value)) = line.split_once('=') {
            match key.trim() {
                "Storage" => {
                    storage = match value.trim() {
                        "auto" => Some(JournalStorage::Auto),
                        "volatile" => Some(JournalStorage::Volatile),
                        "persistent" => Some(JournalStorage::Persistent),
                        "none" => Some(JournalStorage::None),
                        _ => {
                            return Err(
                                "Journald configuration contains an invalid Storage setting.",
                            );
                        }
                    };
                }
                "ForwardToSyslog" => {
                    forward = match value.trim().to_ascii_lowercase().as_str() {
                        "1" | "yes" | "true" | "on" => Some(true),
                        "0" | "no" | "false" | "off" => Some(false),
                        _ => {
                            return Err(
                                "Journald configuration contains an invalid ForwardToSyslog setting.",
                            );
                        }
                    };
                }
                _ => {}
            }
        }
        continued.clear();
    }
    if !continued.is_empty() {
        return Err("Journald configuration ends in an unfinished continuation.");
    }
    Ok((storage, forward))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn retains_ordered_policy_assignments_in_journal_sections() {
        let text = concat!(
            "# /etc/systemd/journald.conf\n[Journal]\nStorage=volatile\nForwardToSyslog=yes\n",
            "# /etc/systemd/journald.conf.d/20-skip.conf\nStorage=none\n",
            "# /etc/systemd/journald.conf.d/50-policy.conf\n[Journal]\n",
            "Storage=persistent\nForwardToSyslog=\\\n",
            "# comment\nOFF\n[Other]\nStorage=auto\n",
        );
        assert_eq!(
            parse(text).unwrap(),
            (Some(JournalStorage::Persistent), Some(false))
        );
        assert_eq!(
            parse("# /etc/systemd/journald.conf\n").unwrap(),
            (None, None)
        );
    }

    #[test]
    fn malformed_values_and_cross_file_continuations_are_inconclusive() {
        for text in [
            "[Journal]\nStorage=unexpected\n",
            "[Journal]\nForwardToSyslog=maybe\n",
            "[Journal]\nStorage=\\\n# /etc/systemd/journald.conf.d/example.conf\n[Journal]\nStorage=auto",
        ] {
            assert!(parse(text).is_err());
        }
    }
}
