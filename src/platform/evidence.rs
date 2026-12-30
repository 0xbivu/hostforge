use super::*;
use std::collections::BTreeSet;

// Check the collector's contract against the recorded OS, without opening any sources.
#[derive(Default)]
pub(crate) struct NativeEvidence<'a> {
    service_dirs: BTreeSet<&'a str>,
    service_count: usize,
    account_files: BTreeSet<&'a str>,
    violations: BTreeSet<&'a str>,
}

impl<'a> NativeEvidence<'a> {
    pub(crate) fn accepts(
        &mut self,
        entry: &'a Evidence,
        platform: &Platform,
        status: Status,
        first: bool,
    ) -> bool {
        let source = entry.source.as_str();
        let passed = first && status == Status::Passed;
        match &entry.observation {
            Observation::Runtime { .. } => {
                passed
                    && source == RUNTIME_SOURCE
                    && token(&platform.os)
                    && token(&platform.architecture)
            }
            Observation::KernelRelease { release } => {
                passed
                    && token(release)
                    && match platform.os.as_str() {
                        "linux" => source == inventory::LINUX_RELEASE,
                        "windows" => source == inventory::WINDOWS_BUILD && windows_build(release),
                        "macos" | "ios" | "android" => source == inventory::POSIX_RELEASE,
                        _ => false,
                    }
            }
            Observation::DistributionRelease {
                distribution,
                release,
            } => {
                passed
                    && matches!(source, inventory::ETC | inventory::VENDOR)
                    && os_release::valid_value(distribution)
                    && release.as_deref().is_none_or(os_release::valid_value)
            }
            Observation::PackageInventory {
                package_manager,
                packages,
            } => {
                passed
                    && source == inventory::DPKG_SOURCE
                    && package_manager == "dpkg"
                    && packages.len() <= dpkg::MAX_PACKAGES
                    && packages
                        .iter()
                        .all(|p| dpkg::valid_metadata(&p.name, &p.architecture, &p.version))
                    && packages.is_sorted_by(|a, b| {
                        (&a.name, &a.architecture) < (&b.name, &b.architecture)
                    })
            }
            Observation::KernelModules { modules } => {
                passed
                    && source == modules::SOURCE
                    && modules.len() <= modules::MAX_MODULES
                    && modules.iter().all(|m| modules::valid_name(&m.name))
                    && modules.is_sorted_by(|a, b| a.name < b.name)
            }
            Observation::BuiltinKernelModules {
                kernel_release,
                build_paths,
            } => {
                passed
                    && modules::MANIFESTS.iter().any(|(_, path)| *path == source)
                    && modules::safe_release(kernel_release)
                    && build_paths.len() <= modules::MAX_BUILTINS
                    && build_paths
                        .iter()
                        .all(|path| modules::valid_build_path(path))
                    && build_paths.is_sorted_by(|a, b| a < b)
            }
            Observation::SystemdServiceFiles { services } => {
                self.service_count += services.len();
                status == Status::Passed
                    && services::DIRECTORIES.contains(&source)
                    && self.service_dirs.insert(source)
                    && !(self.service_dirs.contains(services::VENDOR)
                        && self.service_dirs.contains(services::LEGACY_VENDOR))
                    && self.service_count <= services::MAX_ENTRIES
                    && services.iter().all(|s| services::is_service_name(&s.name))
                    && services.is_sorted_by(|a, b| a.name < b.name)
            }
            Observation::SystemdServiceStates { services } => {
                passed
                    && systemd_runtime::PROGRAMS.contains(&source)
                    && services.len() <= systemd_runtime::MAX_UNITS
                    && services.iter().all(|s| {
                        services::is_service_name(&s.name)
                            && systemd_runtime::valid_states(
                                &s.load_state,
                                &s.active_state,
                                &s.sub_state,
                            )
                    })
                    && services.is_sorted_by(|a, b| a.name < b.name)
            }
            Observation::ShadowPasswordAging { defaults } => {
                first
                    && source == account_policy::SOURCE
                    && status == declared(*defaults != PasswordAgingDefaults::default())
            }
            Observation::JournaldPolicy {
                configured_storage,
                configured_forward_to_syslog,
            } => {
                first
                    && journal_policy::PROGRAMS.contains(&source)
                    && status
                        == declared(
                            configured_storage.is_some() || configured_forward_to_syslog.is_some(),
                        )
            }
            Observation::KernelPolicy {
                control,
                value,
                recommended,
            } => {
                let (path, maximum, expected) = if control == secure_boot::CONTROL {
                    (secure_boot::SOURCE, 1, 1)
                } else {
                    let Some(check) = [&ASLR, &DMESG].into_iter().find(|c| c.control == control)
                    else {
                        return false;
                    };
                    (check.path, check.maximum, check.recommended)
                };
                if !first || source != path || *value > maximum || *recommended != expected {
                    return false;
                }
                if *value == expected {
                    status == Status::Passed
                } else {
                    self.violations.insert(&entry.id);
                    status == Status::Findings
                }
            }
            Observation::FilePermissions { mode, root_owned } => {
                if !permissions::FILES.contains(&source)
                    || !self.account_files.insert(source)
                    || *mode > 0o7777
                {
                    return false;
                }
                let violated = account_file_policy_violated(*mode, *root_owned);
                if violated {
                    self.violations.insert(&entry.id);
                }
                match status {
                    Status::Passed => !violated,
                    Status::Findings => true,
                    Status::Inconclusive => first,
                    _ => false,
                }
            }
            Observation::AdvisorySnapshot { .. }
            | Observation::PackageAssessment { .. }
            | Observation::BinaryInspection { .. }
            | Observation::SyntheticParserLab { .. } => true,
        }
    }

    pub(crate) fn matches_findings(mut self, findings: &[Finding]) -> bool {
        let policies = [
            ASLR.spec().id,
            DMESG.spec().id,
            SECURE_BOOT.spec().id,
            ACCOUNT_FILES.spec().id,
        ];
        for finding in findings
            .iter()
            .filter(|f| policies.contains(&f.check_id.as_str()))
        {
            let [id] = finding.evidence_refs.as_slice() else {
                return false;
            };
            if finding.classification != Classification::ConfirmedConfigurationWeakness
                || !self.violations.remove(id.as_str())
            {
                return false;
            }
        }
        self.violations.is_empty()
    }

    pub(crate) fn complete(&self, id: &str) -> bool {
        id != ACCOUNT_FILES.spec().id || self.account_files.len() == permissions::FILES.len()
    }
}

fn declared(present: bool) -> Status {
    if present {
        Status::Passed
    } else {
        Status::NotApplicable
    }
}

fn windows_build(release: &str) -> bool {
    let mut parts = release.split('.');
    let mut number = || {
        parts
            .next()
            .and_then(|part| part.parse::<u32>().ok().filter(|n| n.to_string() == part))
    };
    matches!(
        (number(), number(), number()),
        (Some(1..), Some(_), Some(1..))
    ) && parts.next().is_none()
}
