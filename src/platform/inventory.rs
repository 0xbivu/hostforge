use crate::assessment::{Check, CheckSpec, Outcome, RunContext};
use crate::model::{Observation, Permission, Profile, Status};

pub(super) const LINUX_RELEASE: &str = "/proc/sys/kernel/osrelease";
pub(super) const POSIX_RELEASE: &str = "posix:uname.release";
pub(super) const WINDOWS_BUILD: &str = "win32:RtlGetVersion";
pub(super) const ETC: &str = "/etc/os-release";
pub(super) const VENDOR: &str = "/usr/lib/os-release";
pub(super) const DPKG_SOURCE: &str = "/var/lib/dpkg/status";

pub(crate) struct KernelReleaseCheck;
pub(crate) static KERNEL_RELEASE: KernelReleaseCheck = KernelReleaseCheck;

impl Check for KernelReleaseCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "platform.kernel_release",
            version: 1,
            description: "Record the locally visible kernel release or Windows OS build.",
            operating_systems: &["linux", "macos", "windows", "android", "ios"],
            architectures: &["x86_64", "aarch64"],
            permission: Permission::RuntimeMetadata,
            profiles: &[Profile::Quick, Profile::Standard, Profile::Deep],
            max_input_bytes: 2048,
            expected_evidence: "A kernel release or major.minor.build value from the native OS",
            interpretation: "The value identifies the running kernel release or Windows build.",
            limitations: "Patch state, mobile product version, host identity, and hardware architecture require separate evidence.",
        };
        &SPEC
    }

    fn run(&self, _: &RunContext<'_>) -> Outcome {
        let (source, release) = match kernel_release(self.spec().max_input_bytes) {
            Ok(value) => value,
            Err(outcome) => return outcome,
        };
        if !crate::model::token(&release) {
            return Outcome::new(Status::Inconclusive, "Unrecognized kernel release value.");
        }
        let mut outcome = Outcome::new(Status::Passed, "Recorded native kernel release metadata.");
        outcome
            .evidence
            .push((source, Observation::KernelRelease { release }));
        outcome
    }
}

#[cfg(target_os = "linux")]
fn kernel_release(limit: u64) -> Result<(&'static str, String), Outcome> {
    let release = super::read_os_text(LINUX_RELEASE, limit)?;
    Ok((LINUX_RELEASE, release.trim().to_owned()))
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "android"))]
fn kernel_release(_: u64) -> Result<(&'static str, String), Outcome> {
    let kernel = rustix::system::uname();
    let release = kernel
        .release()
        .to_str()
        .map_err(|_| Outcome::new(Status::Inconclusive, "Invalid kernel release encoding."))?;
    Ok((POSIX_RELEASE, release.to_owned()))
}

#[cfg(target_os = "windows")]
fn kernel_release(_: u64) -> Result<(&'static str, String), Outcome> {
    let version = windows_version::OsVersion::current();
    if version.major == 0 || version.build == 0 {
        return Err(Outcome::new(
            Status::Inconclusive,
            "Windows did not return an OS build.",
        ));
    }
    Ok((
        WINDOWS_BUILD,
        format!("{}.{}.{}", version.major, version.minor, version.build),
    ))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "windows",
    target_os = "android",
    target_os = "ios"
)))]
fn kernel_release(_: u64) -> Result<(&'static str, String), Outcome> {
    Err(Outcome::new(
        Status::Unsupported,
        "Native OS release collection is unavailable.",
    ))
}

pub(crate) struct DistroReleaseCheck;
pub(crate) static DISTRO_RELEASE: DistroReleaseCheck = DistroReleaseCheck;

impl Check for DistroReleaseCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "linux.os_release",
            version: 1,
            description: "Read the distribution ID and optional release version from os-release.",
            operating_systems: &["linux"],
            architectures: &[],
            permission: Permission::RuntimeMetadata,
            profiles: &[Profile::Quick, Profile::Standard, Profile::Deep],
            max_input_bytes: 16 * 1024,
            expected_evidence: "os-release ID and optional VERSION_ID with file provenance",
            interpretation: "The distribution supplies its own release identity.",
            limitations: "The visible filesystem can belong to a container. Rolling distributions can omit VERSION_ID.",
        };
        &SPEC
    }

    fn run(&self, _: &RunContext<'_>) -> Outcome {
        let source = match os_release_source() {
            Ok(source) => source,
            Err(outcome) => return outcome,
        };
        let text = match super::read_os_text(source, self.spec().max_input_bytes) {
            Ok(text) => text,
            Err(outcome) => return outcome,
        };
        let Some(release) = super::os_release::parse(&text) else {
            return Outcome::new(
                Status::Inconclusive,
                "os-release did not contain a recognized distribution ID.",
            );
        };
        let mut outcome = Outcome::new(Status::Passed, "Recorded distribution identity.");
        outcome.evidence.push((
            source,
            Observation::DistributionRelease {
                distribution: release.id.to_owned(),
                release: release.version_id.map(str::to_owned),
            },
        ));
        outcome
    }
}

fn os_release_source() -> Result<&'static str, Outcome> {
    use std::{fs, io::ErrorKind, path::Path};

    match fs::symlink_metadata(ETC) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let link = fs::read_link(ETC).map_err(super::os_io_outcome)?;
            if link == Path::new("../usr/lib/os-release") || link == Path::new(VENDOR) {
                Ok(VENDOR)
            } else {
                Err(Outcome::new(
                    Status::Inconclusive,
                    "os-release uses an unsupported symlink target.",
                ))
            }
        }
        Ok(_) => Ok(ETC),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(VENDOR),
        Err(error) => Err(super::os_io_outcome(error)),
    }
}

pub(crate) struct DpkgInventoryCheck;
pub(crate) static DPKG: DpkgInventoryCheck = DpkgInventoryCheck;

impl Check for DpkgInventoryCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "linux.inventory.dpkg",
            version: 1,
            description: "Inventory installed package names, native versions, and architectures from dpkg.",
            operating_systems: &["linux"],
            architectures: &[],
            permission: Permission::PackageInventory,
            profiles: &[Profile::Standard, Profile::Deep],
            max_input_bytes: 16 * 1024 * 1024,
            expected_evidence: "Installed dpkg package identities and full versions",
            interpretation: "A package entry records installed state from the visible dpkg database.",
            limitations: "Covers the default dpkg database and up to 16,384 installed entries. The database does not attest which files are patched.",
        };
        &SPEC
    }

    fn run(&self, context: &RunContext<'_>) -> Outcome {
        let text = match super::read_os_text(DPKG_SOURCE, self.spec().max_input_bytes) {
            Ok(text) => text,
            Err(outcome) => return outcome,
        };
        if let Some(status) = context.interruption() {
            return Outcome::new(status, "Inventory collection interrupted before parsing.");
        }
        let packages = match super::dpkg::installed_packages(&text) {
            Ok(packages) => packages,
            Err(detail) => return Outcome::new(Status::Inconclusive, detail),
        };
        let mut outcome = Outcome::new(
            Status::Passed,
            format!("Recorded {} installed packages.", packages.len()),
        );
        outcome.evidence.push((
            DPKG_SOURCE,
            Observation::PackageInventory {
                package_manager: "dpkg".into(),
                packages: packages
                    .into_iter()
                    .map(|package| crate::model::InstalledPackage {
                        name: package.name.to_owned(),
                        architecture: package.architecture.to_owned(),
                        version: package.version.to_owned(),
                    })
                    .collect(),
            },
        ));
        outcome
    }
}
