use crate::assessment::{Check, CheckSpec, Outcome, RunContext};
use crate::model::{Permission, Profile, Status};

#[cfg(target_os = "linux")]
use crate::model::{Observation, ServiceFileType, SystemdServiceFile};
#[cfg(target_os = "linux")]
use std::path::Path;

pub(crate) struct SystemdServiceFilesCheck;
pub(crate) static SYSTEMD_SERVICE_FILES: SystemdServiceFilesCheck = SystemdServiceFilesCheck;

impl Check for SystemdServiceFilesCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "linux.inventory.systemd_service_files",
            version: 1,
            description: "Inventory visible systemd system service files and links.",
            operating_systems: &["linux"],
            architectures: &[],
            permission: Permission::ServiceInventory,
            profiles: &[Profile::Standard, Profile::Deep],
            max_input_bytes: 4 * 1024 * 1024,
            expected_evidence: "Service filenames and entry types by system unit directory",
            interpretation: "Each record describes a directory entry. Effective configuration and runtime state require separate evidence.",
            limitations: "Covers selected system unit directories and at most 8,192 directory entries. User units, generators, and drop-ins are outside this check.",
        };
        &SPEC
    }

    fn run(&self, context: &RunContext<'_>) -> Outcome {
        #[cfg(target_os = "linux")]
        {
            collect(context)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = context;
            Outcome::new(
                Status::Unsupported,
                "Systemd service files are unsupported on this OS.",
            )
        }
    }
}

pub(super) const VENDOR: &str = "/usr/lib/systemd/system";
pub(super) const LEGACY_VENDOR: &str = "/lib/systemd/system";
pub(super) const DIRECTORIES: [&str; 5] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    VENDOR,
    LEGACY_VENDOR,
];
pub(super) const MAX_ENTRIES: usize = 8192;

#[cfg(target_os = "linux")]
fn collect(context: &RunContext<'_>) -> Outcome {
    let mut remaining = MAX_ENTRIES;
    let mut total = 0;
    let mut outcome = Outcome::new(Status::Passed, "");

    for directory in DIRECTORIES {
        if directory == LEGACY_VENDOR
            && outcome.evidence.iter().any(|(source, _)| *source == VENDOR)
        {
            continue;
        }
        match read_directory(Path::new(directory), &mut remaining, || {
            context.interruption()
        }) {
            Ok(None) => {}
            Ok(Some(services)) => {
                total += services.len();
                outcome
                    .evidence
                    .push((directory, Observation::SystemdServiceFiles { services }));
            }
            Err(mut error) => {
                error.detail = format!("{directory}: {}", error.detail);
                return error;
            }
        }
    }

    if outcome.evidence.is_empty() {
        return Outcome::new(
            Status::Unsupported,
            "No supported systemd unit directory is visible.",
        );
    }
    outcome.detail = format!("Recorded {total} systemd service file entries.");
    outcome
}

#[cfg(target_os = "linux")]
fn read_directory(
    path: &Path,
    remaining: &mut usize,
    interruption: impl Fn() -> Option<Status>,
) -> Result<Option<Vec<SystemdServiceFile>>, Outcome> {
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, open, statat};
    use rustix::io::Errno;

    if let Some(status) = interruption() {
        return Err(Outcome::new(status, "Service inventory interrupted."));
    }
    let fd = match open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(directory_error(error)),
    };
    let mut directory = Dir::new(fd).map_err(directory_error)?;
    let mut services = Vec::new();
    while let Some(entry) = directory.read() {
        if let Some(status) = interruption() {
            return Err(Outcome::new(status, "Service inventory interrupted."));
        }
        *remaining = remaining.checked_sub(1).ok_or_else(|| {
            Outcome::new(
                Status::Inconclusive,
                "Service inventory exceeded its directory entry limit.",
            )
        })?;
        let entry = entry.map_err(directory_error)?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if !is_service_name(name) {
            continue;
        }
        let mut file_type = entry.file_type();
        if file_type == FileType::Unknown {
            let stat = statat(
                directory.fd().map_err(directory_error)?,
                entry.file_name(),
                AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(directory_error)?;
            file_type = FileType::from_raw_mode(stat.st_mode);
        }
        let entry_type = match file_type {
            FileType::RegularFile => ServiceFileType::Regular,
            FileType::Symlink => ServiceFileType::Symlink,
            _ => continue,
        };
        services.push(SystemdServiceFile {
            name: name.into(),
            entry_type,
        });
    }
    services.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if services.windows(2).any(|pair| pair[0].name == pair[1].name) {
        return Err(Outcome::new(
            Status::Inconclusive,
            "Service directory changed during collection.",
        ));
    }
    Ok(Some(services))
}

pub(super) fn is_service_name(name: &str) -> bool {
    name.len() <= 255
        && name.strip_suffix(".service").is_some_and(|stem| {
            !stem.is_empty()
                && stem
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b":_.-@\\".contains(&byte))
        })
}

#[cfg(target_os = "linux")]
fn directory_error(error: rustix::io::Errno) -> Outcome {
    let mut outcome = super::os_io_outcome(error.into());
    if outcome.status == Status::Unsupported {
        outcome.status = Status::Inconclusive;
        outcome.detail = "Service directory changed during collection.".into();
    }
    outcome
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn lists_sorted_service_entries_without_following_links_or_reading_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        fs::write(path.join("z.service"), "private fixture contents").unwrap();
        fs::write(path.join("other.socket"), "").unwrap();
        fs::write(path.join("bad\nname.service"), "").unwrap();
        fs::create_dir(path.join("nested.service")).unwrap();
        fs::write(path.join("nested.service/inner.service"), "").unwrap();
        symlink(path.join("private-target"), path.join("a@.service")).unwrap();

        let services = read_directory(path, &mut 16, || None)
            .ok()
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::to_value(services).unwrap(),
            serde_json::json!([
                {"name": "a@.service", "entry_type": "symlink"},
                {"name": "z.service", "entry_type": "regular"}
            ])
        );
    }

    #[test]
    fn distinguishes_absence_interruption_and_inventory_limits() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        assert!(
            read_directory(&path.join("missing"), &mut 16, || None)
                .ok()
                .unwrap()
                .is_none()
        );
        symlink(path, path.join("source-link")).unwrap();
        assert_eq!(
            read_directory(&path.join("source-link"), &mut 16, || None)
                .err()
                .unwrap()
                .status,
            Status::Inconclusive
        );
        assert_eq!(
            read_directory(path, &mut 16, || Some(Status::Cancelled))
                .err()
                .unwrap()
                .status,
            Status::Cancelled
        );
        assert_eq!(
            read_directory(path, &mut 0, || None).err().unwrap().status,
            Status::Inconclusive
        );
    }
}
