use crate::assessment::{Check, CheckSpec, Outcome, RunContext};
use crate::model::{LoadedKernelModule, Observation, Permission, Profile, Status};

pub(crate) struct KernelModulesCheck;
pub(crate) static KERNEL_MODULES: KernelModulesCheck = KernelModulesCheck;

pub(crate) struct BuiltinKernelModulesCheck;
pub(crate) static BUILTIN_KERNEL_MODULES: BuiltinKernelModulesCheck = BuiltinKernelModulesCheck;

pub(super) const SOURCE: &str = "/proc/modules";
pub(super) const MANIFESTS: [(&str, &str); 2] = [
    (
        "/usr/lib/modules",
        "/usr/lib/modules/{kernel_release}/modules.builtin",
    ),
    (
        "/lib/modules",
        "/lib/modules/{kernel_release}/modules.builtin",
    ),
];
pub(super) const MAX_MODULES: usize = 4096;
pub(super) const MAX_BUILTINS: usize = 8192;
const MAX_BUILTIN_BYTES: u64 = 1024 * 1024;
const MAX_RELEASE_BYTES: u64 = 2048;

impl Check for KernelModulesCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "linux.inventory.kernel_modules",
            version: 1,
            description: "Inventory the names and reported sizes of Linux kernel modules.",
            operating_systems: &["linux"],
            architectures: &[],
            permission: Permission::KernelModuleInventory,
            profiles: &[Profile::Standard, Profile::Deep],
            max_input_bytes: 1024 * 1024,
            expected_evidence: "Module names and sizes from the visible /proc/modules list",
            interpretation: "The list identifies dynamically loaded kernel modules visible to this process.",
            limitations: "Covers up to 4,096 entries. Built-in drivers, module versions, and on-disk artifacts require other sources.",
        };
        &SPEC
    }

    fn run(&self, _: &RunContext<'_>) -> Outcome {
        let text = match super::read_os_text(SOURCE, self.spec().max_input_bytes) {
            Ok(text) => text,
            Err(outcome) => return outcome,
        };
        let modules = match parse(&text) {
            Ok(modules) => modules,
            Err(detail) => return Outcome::new(Status::Inconclusive, detail),
        };
        let mut outcome = Outcome::new(
            Status::Passed,
            format!("Recorded {} visible kernel module entries.", modules.len()),
        );
        outcome
            .evidence
            .push((SOURCE, Observation::KernelModules { modules }));
        outcome
    }
}

impl Check for BuiltinKernelModulesCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "linux.inventory.builtin_kernel_modules",
            version: 1,
            description: "Inventory built-in driver and module entries from the running Linux release's installed manifest.",
            operating_systems: &["linux"],
            architectures: &[],
            permission: Permission::KernelModuleInventory,
            profiles: &[Profile::Standard, Profile::Deep],
            max_input_bytes: MAX_BUILTIN_BYTES + MAX_RELEASE_BYTES,
            expected_evidence: "Kernel release and relative build paths from modules.builtin",
            interpretation: "The matching installed build manifest declares which modules are built into that kernel.",
            limitations: "Covers up to 8,192 entries. Manifest provenance and actual hardware binding require separate evidence.",
        };
        &SPEC
    }

    fn run(&self, context: &RunContext<'_>) -> Outcome {
        let text = match super::read_os_text(super::inventory::LINUX_RELEASE, MAX_RELEASE_BYTES) {
            Ok(text) => text,
            Err(outcome) => return outcome,
        };
        let kernel_release = text.trim();
        if !safe_release(kernel_release) {
            return Outcome::new(
                Status::Inconclusive,
                "Unrecognized kernel release for module manifest lookup.",
            );
        }

        for (base, source) in MANIFESTS {
            if let Some(status) = context.interruption() {
                return Outcome::new(status, "Built-in module inventory interrupted.");
            }
            let manifest = match super::read_os_text(
                &format!("{base}/{kernel_release}/modules.builtin"),
                MAX_BUILTIN_BYTES,
            ) {
                Ok(text) => text,
                Err(outcome) if outcome.status == Status::Unsupported => continue,
                Err(outcome) => return outcome,
            };
            let build_paths = match parse_builtin_paths(&manifest) {
                Ok(paths) => paths,
                Err(detail) => return Outcome::new(Status::Inconclusive, detail),
            };
            let mut outcome = Outcome::new(
                Status::Passed,
                format!("Recorded {} built-in module entries.", build_paths.len()),
            );
            outcome.evidence.push((
                source,
                Observation::BuiltinKernelModules {
                    kernel_release: kernel_release.into(),
                    build_paths,
                },
            ));
            return outcome;
        }
        Outcome::new(
            Status::Unsupported,
            "The visible filesystem has no module manifest for the running kernel release.",
        )
    }
}

pub(super) fn safe_release(release: &str) -> bool {
    let mut bytes = release.bytes();
    release.len() <= 128
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"_.+-".contains(&byte))
}

pub(super) fn valid_build_path(line: &str) -> bool {
    line.len() <= 512
        && line.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.+-".contains(&byte))
        })
        && line
            .strip_suffix(".ko")
            .is_some_and(|stem| !stem.is_empty() && !stem.ends_with('/'))
}

fn parse_builtin_paths(text: &str) -> Result<Vec<String>, &'static str> {
    let mut paths = Vec::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        if paths.len() == MAX_BUILTINS {
            return Err("Built-in module count exceeds the inventory limit.");
        }
        if !valid_build_path(line) {
            return Err("Built-in module manifest contained an invalid build path.");
        }
        paths.push(line.to_owned());
    }
    paths.sort_unstable();
    if paths.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("Built-in module manifest contained duplicate build paths.");
    }
    Ok(paths)
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn parse(text: &str) -> Result<Vec<LoadedKernelModule>, &'static str> {
    let mut modules = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        if modules.len() == MAX_MODULES {
            return Err("Kernel module count exceeds the inventory limit.");
        }
        let mut fields = line.split_ascii_whitespace();
        let (Some(name), Some(size)) = (fields.next(), fields.next()) else {
            return Err("Kernel module data did not contain a name and size.");
        };
        if !valid_name(name) {
            return Err("Kernel module data contained an invalid name.");
        }
        let size_bytes = size
            .parse()
            .map_err(|_| "Kernel module data contained an invalid size.")?;
        modules.push(LoadedKernelModule {
            name: name.into(),
            size_bytes,
        });
    }
    modules.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if modules.windows(2).any(|pair| pair[0].name == pair[1].name) {
        return Err("Kernel module data contained duplicate names.");
    }
    Ok(modules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_only_module_names_and_sizes() {
        let modules =
            parse("z_driver 2048 - - Live 0x00000000\nalpha 4096 1 z_driver, Live 0x12345678\n")
                .unwrap();
        assert_eq!(
            serde_json::to_value(modules).unwrap(),
            serde_json::json!([
                {"name": "alpha", "size_bytes": 4096},
                {"name": "z_driver", "size_bytes": 2048}
            ])
        );
        assert!(parse("").unwrap().is_empty());
    }

    #[test]
    fn rejects_invalid_duplicate_and_excess_module_entries() {
        for input in ["alpha", "alpha unknown", "path/alpha 1", "alpha 1\nalpha 2"] {
            assert!(parse(input).is_err());
        }
        assert_eq!(
            parse(&"x 1\n".repeat(MAX_MODULES + 1)).unwrap_err(),
            "Kernel module count exceeds the inventory limit."
        );
    }

    #[test]
    fn builtins_accept_relative_build_paths_for_a_single_release() {
        assert!(safe_release("7.2.15+example-amd64"));
        for release in ["", ".", "..", "6.1/other", "6.1\\other", "linux\nsecret"] {
            assert!(!safe_release(release));
        }
        assert_eq!(
            parse_builtin_paths("kernel/drivers/z.ko\nkernel/drivers/a.ko\n").unwrap(),
            ["kernel/drivers/a.ko", "kernel/drivers/z.ko"]
        );
        for path in [
            "/a.ko",
            "kernel/../a.ko",
            "kernel//a.ko",
            "kernel/.ko",
            "driver.txt",
            "a.ko\na.ko",
        ] {
            assert!(parse_builtin_paths(path).is_err());
        }
        assert!(parse_builtin_paths(&"a.ko\n".repeat(MAX_BUILTINS + 1)).is_err());
    }
}
