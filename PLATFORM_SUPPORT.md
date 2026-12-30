# Platform support

| Platform | Adapter coverage | Verification |
| --- | --- | --- |
| Linux x86-64 | Runtime target and releases, dpkg inventory, loaded and built-in kernel modules, systemd service files and states, account file modes and aging defaults, ASLR, kernel log access, and journald configuration | Native scoped CLI assessment, bundle validation, and static portable startup |
| Linux ARM64 | Linux adapter | GNU compile check and static musl CLI under QEMU user mode. Native hardware pending |
| Windows x86-64 | Runtime target, Windows build, and OS-reported UEFI Secure Boot state | GNU PE build and CLI under Wine. Native Windows and firmware verification pending |
| Windows ARM64 | Same Windows adapter | MSVC target compile check only |
| macOS x86-64 and ARM64 | Runtime target, Darwin kernel release, and account file modes | Rust cross-check |
| Android and iOS ARM64 | Runtime target metadata and kernel release through `uname` | Rust cross-check. Native app packaging and device tests are pending |
| iPadOS and other targets | Uses the iOS target on iPadOS. Runtime target metadata is available wherever the CLI can run | Native verification pending |

`hostforge capabilities --json` reports registry applicability to the current Rust target. Runtime availability is assessed during scoped execution. Reported architecture is the architecture of the running HostForge binary. Offline vendor advisory correlation is available through explicitly supplied inventory and advisory snapshots.

The QEMU and Wine runs used isolated filesystems. Each CLI validated the other's runtime and release bundle. The Linux kernel release came from a fixture. Windows version information came from Wine, whose test registry lacked the Secure Boot value. These runs verify compatibility with those environments only.

| Check | Scope permission | Evidence |
| --- | --- | --- |
| `platform.runtime` | `runtime_metadata` | Target OS and CPU architecture |
| `platform.kernel_release` | `runtime_metadata` | Visible Linux, Android, or Darwin kernel release, or Windows major, minor, and build numbers |
| `linux.os_release` | `runtime_metadata` | Distribution ID and optional release version |
| `linux.inventory.dpkg` | `package_inventory` | Installed package name, architecture, and full dpkg version |
| `linux.inventory.kernel_modules` | `kernel_module_inventory` | Dynamically loaded module names and reported sizes |
| `linux.inventory.builtin_kernel_modules` | `kernel_module_inventory` | Kernel release and build paths from the matching installed `modules.builtin` |
| `linux.inventory.systemd_service_files` | `service_inventory` | System service filenames and entry types by unit directory |
| `linux.inventory.systemd_service_states` | `service_inventory` | Service names and load, active, and sub-state labels |
| `unix.permissions.account_files` | `permission_metadata` | Root ownership and mode bits for `/etc/passwd` and `/etc/group` |
| `linux.accounts.shadow_aging_defaults` | `account_policy` | Declared password aging defaults for new shadow-utils accounts |
| `linux.kernel.aslr` | `kernel_policy` | Visible process address randomization setting |
| `linux.kernel.dmesg` | `kernel_policy` | Visible kernel log access setting |
| `linux.logging.journald_policy` | `logging_policy` | Configured storage mode and syslog forwarding in the default namespace |
| `windows.boot.secure_boot` | `kernel_policy` | Windows-reported UEFI Secure Boot state |

The Linux distribution check uses `/etc/os-release` or the standard vendor copy at `/usr/lib/os-release`. The inventory check reads the default dpkg database, with a 16 MiB input limit and a 16,384 installed-package limit. Native package evidence is recorded in `evidence/observations.json` from the current process's filesystem view, which may belong to a container. [os-release specification](https://www.freedesktop.org/software/systemd/man/latest/os-release.html) · [Debian package database](https://manpages.debian.org/bookworm/dpkg/dpkg.1.en.html)

The kernel module check reads up to 1 MiB from `/proc/modules` and retains the names and reported sizes of up to 4,096 dynamically loaded modules. The built-in check uses the visible kernel release and the same-release installed manifest under `/usr/lib/modules` or `/lib/modules`. The build paths identify manifest entries. Hardware binding, on-disk module versions, and manifest authenticity require separate evidence. [Linux proc_modules(5)](https://man7.org/linux/man-pages/man5/proc_modules.5.html) · [Kernel build artifacts](https://docs.kernel.org/kbuild/kbuild.html)

The service file check scans top-level entries in `/etc/systemd/system`, `/run/systemd/system`, `/usr/local/lib/systemd/system`, and `/usr/lib/systemd/system`. If the last directory is absent, it checks `/lib/systemd/system`. The scan allows 8,192 directory entries in total and records regular files and symlinks as separate entry types. The service state check uses a fixed local `systemctl --system list-units` query with JSON output. Unit file enablement and service state are different properties. [systemd unit file load paths](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html) · [systemctl list-units](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)

The two systemd queries check the path to each utility from the filesystem root down. The utility must be a regular file without set-user-ID or set-group-ID bits. It and each directory in its path must be root-owned, with no group or other write bits. The adapter rejects links and skips a redundant `/bin` alias to `/usr/bin`. Failed path checks produce inconclusive coverage without starting the utility. [Linux path resolution](https://man7.org/linux/man-pages/man7/path_resolution.7.html) · [Rust symlink metadata](https://doc.rust-lang.org/std/fs/fn.symlink_metadata.html)

The launcher sets [Linux `no_new_privs`](https://docs.kernel.org/userspace-api/no_new_privs.html) on a short-lived thread before it starts a utility. If that fails, the query stops. This prevents additional privileges from file capabilities during execution. Existing permissions still apply. The adapter trusts the local operating system, including its administrators, mount namespace and installed programs.

Unix account-file checks use metadata only. If only one file is readable, coverage is inconclusive and keeps any finding for that file. If neither is readable, the check retains both reasons. A permission denial makes the result blocked. With no denial, two absent files are unsupported and an invalid file makes the result inconclusive.

The Linux aging check reads the declared defaults in `/etc/login.defs`. Existing account settings and effective authentication policy require separate evidence. [shadow login.defs(5)](https://man7.org/linux/man-pages/man5/login.defs.5.html)

The journal check uses a fixed local `systemd-analyze --tldr cat-config systemd/journald.conf` query. It keeps the declared storage and forwarding settings. Running daemon state, journal entries, and compiled defaults require separate evidence. [systemd-analyze cat-config](https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html) · [journald.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html)

Linux kernel policy results reflect the visible procfs environment. Windows Secure Boot evidence reflects a registry value and has the assurance of OS-reported state. [Linux kernel sysctl documentation](https://docs.kernel.org/admin-guide/sysctl/kernel.html) · [Microsoft Secure Boot test documentation](https://learn.microsoft.com/en-us/windows-hardware/test/hlk/testref/b0ea1e01-f036-4a87-9b8d-bae338e56086)

The Windows reader requests only [`KEY_QUERY_VALUE`](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) for the [value query](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryvalueexw). Missing keys or values are unsupported. Denied access is blocked. Malformed, oversized or unknown values are inconclusive. None of these outcomes records a boot state.

For a local Linux assessment, review the example scope, set an operator-assigned asset ID, and select a new output directory under a trusted parent.

```sh
hostforge capabilities --json
hostforge assess --scope docs/examples/platform-linux.scope.json --output ./hostforge-results-platform
hostforge validate ./hostforge-results-platform
```

Export an advisory input from that verified bundle with `hostforge export ./hostforge-results-platform --format inventory`. The export requires both a distribution observation with `VERSION_ID` and a dpkg package observation. The inventory uses the observed distribution, release, and package architecture verbatim. It is subject to the advisory input limits of 4,096 records and 1 MiB. Pass the saved JSON as `--inventory` during a separately authorized advisory assessment.

## Reviewing platform evidence offline

`hostforge validate` checks recorded sources and field values using the rules for the target in the bundle. It never opens the recorded paths or reruns a platform query. Both the CLI and the Rust inventory export reject inconsistent reports, including a dpkg observation without the corresponding permission. Recomputing the manifest after editing an observation does not override these rules.

Source labels and hashes cannot prove which machine produced a bundle. Verify its origin separately. See the [v1 evidence requirements](docs/contracts/assessment-v1.md).

## Portable builds

Build on a supported Rust toolchain with `cargo build --release --locked`. Copy `target/release/hostforge` or `target/release/hostforge.exe` and `LICENSE` to a local directory or removable storage. Run the binary's `doctor` and `capabilities` commands on the destination system before running a scoped assessment. Cargo's `--offline` flag uses dependencies already cached locally.

For a static Linux build, install the Rust target and use a compatible linker. Run `cargo build --release --locked --target x86_64-unknown-linux-musl` for x86-64 or substitute `aarch64-unknown-linux-musl` for ARM64. The executable is under `target/<target>/release/`.

Builds outside the verified runtime matrix are development artifacts. RPM and other package managers, non-systemd service managers, driver-to-device binding, effective PAM and account policy, live journal verification, and mobile app deployment remain pending.
