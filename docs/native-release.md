# HostForge native packages

To install from source on Linux, Windows, or macOS, follow the [installation guide](../INSTALL.md). The steps below cover a portable archive you already have or build yourself.

Download or copy the package for your operating system and architecture. Compare the archive’s SHA-256 with the accompanying checksum from your release source. On Linux, run `sha256sum -c <archive>.sha256` in the directory containing both files. On macOS, use `shasum -a 256 -c <archive>.sha256`. On Windows, compare the result of `Get-FileHash <archive> -Algorithm SHA256` with the hex digest in the checksum file.

Extract the archive to a local directory or removable storage. Open a terminal and run the extracted `./hostforge --help` on Linux or macOS, or `.\hostforge.exe --help` on Windows. Unix filesystems must permit execution. Use `doctor` to report the runtime target and `capabilities` to list available checks. Assessments take an explicit scope file and a fresh output directory.

Each package contains a dependency license inventory derived from Cargo package declarations, a CycloneDX SBOM, and `archive-metadata.json` with the source commit, version, target, and executable hash. Consult the [platform matrix](../PLATFORM_SUPPORT.md) for verified targets.

## Build a package locally

Use a clean source checkout, the Rust toolchain and cached crates, and Python 3.11 or newer. Use a Rust target that matches the destination OS and architecture. The following commands use the static Linux x86-64 musl target.

Use a checkout path without spaces for the example below. The Rust flags replace local source and home paths in compiler output. If your crate cache is outside your home directory, remap it separately. Inspect the package for local paths before sharing it.

```sh
rustup target add x86_64-unknown-linux-musl
cargo fetch --locked
mkdir -p target
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/hostforge"
cargo build --release --locked --offline --target x86_64-unknown-linux-musl --bin hostforge --message-format=json-render-diagnostics > target/hostforge-build.jsonl
python3 scripts/package-core.py x86_64-unknown-linux-musl target/x86_64-unknown-linux-musl/release/hostforge target/native-release
python3 scripts/verify-release.py target/native-release/hostforge-0.1.0-x86_64-unknown-linux-musl.zip x86_64-unknown-linux-musl --build-log target/hostforge-build.jsonl
```

Keep the local Cargo log private because it contains paths to build files. For release QA, supply `--build-log` from a successful build and leave the executable in its build location. Use the same clean source revision, locked dependency cache and target for all three commands. The verifier compares the archive’s recorded commit with the checkout, the executable bytes with the logged output and the SBOM with Cargo compiler artifacts. It checks that every external package has the expected name, version, package URL, license declaration and [notice files](licenses/README.md). Unknown package versions without notices stop packaging.

Omitting `--build-log` skips checks against the build record. A local build log cannot independently attest that a binary came from a particular source revision.

Use the verifier only on trusted local builds. It checks archive paths and integrity, the embedded executable hash, commit ID format, and the names, versions and license declarations in the CycloneDX SBOM and inventory. It compares the packaged scope with the runtime-only example in this checkout before launching anything.

By default the verifier runs portable startup checks, then executes `assess` and `validate` in a temporary directory. It requires exactly one runtime observation with the OS and architecture named by the target. This check cannot establish ABI compatibility or authenticate the build source. Review the dependency declarations against Cargo and run native QA before recording coverage for a target.

## Cross-built archives

Supply `--static-only` with the path to a separately trusted HostForge CLI that runs on the build machine. For example, check a Windows archive from Linux with the Windows build log and a native Linux inspector.

```sh
python3 -B scripts/verify-release.py target/native-release/hostforge-0.1.0-x86_64-pc-windows-gnu.zip \
    x86_64-pc-windows-gnu --build-log target/windows-build.jsonl \
    --static-only target/x86_64-unknown-linux-musl/release/hostforge
```

This mode keeps the archive, scope, inventory and optional build checks. It reads the packaged binary with `inspect` and never launches it. The report must identify the same SHA-256 and one little-endian, 64-bit executable with an entry point, the requested CPU and the expected ELF, PE or thin Mach-O format. The check covers x86-64 and ARM64 Linux, Windows and macOS targets. It cannot distinguish musl from glibc or establish whether the package runs on a device. Repeat the default verifier on that platform for native acceptance.
