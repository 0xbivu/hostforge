# Install HostForge

Choose [Linux](#linux), [Windows](#windows), or [macOS](#macos) for the build prerequisites. Then [install from source](#install-from-source) or [run a portable copy](#portable-and-offline). See [mobile support](#mobile-support) for Android, iOS, and iPadOS.

The source instructions work without a prebuilt download. GitHub’s **Code → Download ZIP** contains source files. A portable package contains a compiled executable, a starter scope, and a checksum supplied alongside the archive.

## Linux

Linux x86-64 is the natively tested platform. The ARM64 build has run under QEMU.

Install Git and your distribution's [C compiler and linker](https://doc.rust-lang.org/book/ch01-01-installation.html). On Debian or Ubuntu, use the commands below. On other distributions, install Git and the native GCC or Clang development tools.

```sh
sudo apt-get update
sudo apt-get install git build-essential
```

Install [Rust with rustup](https://rust-lang.org/tools/install/), reopen your terminal, and [install from source](#install-from-source) as your normal user.

The optional isolated parser lab requires Bubblewrap and unprivileged user namespaces. These are separate from the basic CLI. See the [lab requirements](docs/contracts/binary-v1.md#parser-laboratory).

## Windows

Windows x64 has been exercised under Wine. Windows ARM64 has compile checks only. Native Windows verification is pending.

1. Install [Git for Windows](https://git-scm.com/download/win) or use the source ZIP.
2. Run the [Rust installer](https://rust-lang.org/tools/install/) for your CPU. For the default MSVC toolchain, follow the [Visual Studio Build Tools instructions](https://rust-lang.github.io/rustup/installation/windows-msvc.html). Select **Desktop development with C++** and the Windows SDK.
3. Open a new PowerShell window and follow [install from source](#install-from-source). Run a Windows build from PowerShell to use the Windows adapter. A build made inside WSL targets Linux by default.

## macOS

The Intel and Apple silicon targets have compile checks only. Native macOS execution is unverified.

In Terminal, run the following command if the [developer tools](https://doc.rust-lang.org/book/ch01-01-installation.html) are missing, then finish the installer.

```sh
xcode-select --install
```

Install [Rust with rustup](https://rust-lang.org/tools/install/), reopen Terminal, and continue to [install from source](#install-from-source).

## Install from source

Use Rust and Cargo 1.88 or newer. Run the following in Terminal or PowerShell. If the repository is private, use a GitHub account with access. If you have a checkout or extracted source ZIP, skip the clone commands and open the folder containing the top-level `Cargo.toml`.

```sh
git clone https://github.com/0xbivu/hostforge.git
cd hostforge
```

Check your toolchain and [install the CLI with Cargo](https://doc.rust-lang.org/cargo/commands/cargo-install.html). Run these commands without administrator privileges.

```sh
rustc --version
cargo --version
cargo install --path . --locked
hostforge version
hostforge doctor
```

Cargo installs the executable for your user. The example scopes stay in the source directory. To run from elsewhere, pass the full path to your scope file.

### Verify the installation

From the source directory, run the [starter scope](docs/examples/scope.json). It reads only OS and CPU architecture metadata. Use a fresh, private output directory for every run.

```sh
hostforge capabilities
hostforge assess --scope docs/examples/scope.json --output hostforge-results
hostforge validate hostforge-results
```

For the starter scope, expect `Bundle valid. 0 findings and 1 evidence record.` Open `hostforge-results/summary.md` to review coverage. Use the [platform matrix](PLATFORM_SUPPORT.md) to choose additional checks you are authorized to run.

## Portable and offline

**Build without installing.** From the source root, run `cargo build --release --locked`. The first build needs access to dependencies. To prepare for an offline build, run `cargo fetch --locked` on the build machine while connected, then use `cargo build --release --locked --offline` with the same toolchain and Cargo cache.

| Platform | Run from the source directory |
| --- | --- |
| Linux or macOS | `./target/release/hostforge doctor` |
| Windows PowerShell | `.\target\release\hostforge.exe doctor` |

**Use a portable package.** If you have a trusted archive for your OS and CPU, follow the [checksum and extraction steps](docs/native-release.md) first. For a personal portable build, copy the executable and `docs/examples/scope.json` into the same private directory, keeping the name `scope.json`. Run from that directory. No Rust installation is needed on the destination machine. The OS, architecture, and runtime libraries must match the build.

Linux or macOS

```sh
./hostforge doctor
./hostforge assess --scope scope.json --output hostforge-results
./hostforge validate hostforge-results
```

Windows PowerShell

```powershell
.\hostforge.exe doctor
.\hostforge.exe assess --scope .\scope.json --output .\hostforge-results
.\hostforge.exe validate .\hostforge-results
```

## Mobile support

Android and iOS ARM64 have compile checks for limited metadata. HostForge 0.1.0 has no installable Android, iOS, or iPadOS app. Device installation and runtime testing are pending. Other Unix-like systems have no verified installation procedure.

## Troubleshooting and removal

- **Command not found.** Reopen your terminal. Check that [Cargo’s binary directory](https://rust-lang.org/tools/install/) is on `PATH`. The usual location is `$HOME/.cargo/bin` on Linux and macOS or `%USERPROFILE%\.cargo\bin` on Windows. Check with `command -v hostforge` or PowerShell's `Get-Command hostforge`.
- **Missing linker.** Revisit the prerequisites for your OS. On Windows, check the C++ workload and SDK.
- **Missing scope.** Run from the source directory or point `--scope` at an existing file. Extracted portable packages put `scope.json` beside the executable.
- **Output directory exists.** Choose a new name. HostForge will preserve existing results.
- **Remove a Cargo install.** Run [`cargo uninstall hostforge`](https://doc.rust-lang.org/cargo/commands/cargo-uninstall.html) as the user who installed it. For a portable copy, remove its executable and accompanying files. Retain or dispose of assessment bundles separately according to your data policy.
