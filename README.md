# HostForge

HostForge is a portable Rust CLI for offline security assessments. Give it a scope file, run the authorized checks, and get a bundle you can validate, compare, or import into other tools. It runs without a service, database, telemetry, or API key.

**Linux x86-64** has been tested natively. Linux ARM64 and Windows x86-64 have emulation coverage. See the [platform matrix](PLATFORM_SUPPORT.md) for individual checks, permissions, and other build targets.

## Installation

[Linux](INSTALL.md#linux) · [Windows](INSTALL.md#windows) · [macOS](INSTALL.md#macos) · [Portable and offline](INSTALL.md#portable-and-offline) · [Mobile support](INSTALL.md#mobile-support)

Install from source with Git, Rust and Cargo 1.88 or newer, and a native linker. See the [installation guide](INSTALL.md) for prerequisites, troubleshooting, and removal. If you already have the source, open its root directory and start at the Cargo command.

```sh
git clone https://github.com/0xbivu/hostforge.git
cd hostforge
cargo install --path . --locked
hostforge version
hostforge doctor
```

## First assessment

Run from the source directory so the example scope is available. These commands also work in PowerShell.

```sh
hostforge capabilities
hostforge assess --scope docs/examples/scope.json --output hostforge-results
hostforge validate hostforge-results
```

The [starter scope](docs/examples/scope.json) authorizes one observation of the runtime OS and CPU architecture. Expect `Bundle valid. 0 findings and 1 evidence record.` from validation. Open `hostforge-results/summary.md` for the human-readable report and `coverage.json` to see which checks ran. A skipped check gives no assurance about the system.

Use a fresh output directory under a private parent for each run. Review the [Linux scope](docs/examples/platform-linux.scope.json) before enabling inventory and policy checks. Set an opaque asset ID and keep it stable across retests. Each check needs explicit scope, its permission category, a compatible profile, and sufficient budget. The CLI uses your existing OS privileges.

For a removable drive, copy the executable and scope to a trusted directory. See [portable packages](docs/native-release.md) for checksums, dependency notices, and the CycloneDX SBOM.

## Review and retest

The commands below use `hostforge` on your path. For a local build without installation, substitute `./target/release/hostforge` or `.\target\release\hostforge.exe`.

```sh
hostforge findings hostforge-results --json
hostforge graph hostforge-results --format graphml
hostforge export hostforge-results --format ai-context
hostforge compare hostforge-results hostforge-results-after
hostforge retest hostforge-results --scope retest.json --output hostforge-results-retest
```

Use two bundles for the same asset and platform with `compare`. For `retest.json`, copy the original scope, set `profile` to `retest`, and keep or narrow the checks and permission categories. Supply any required input files again. The [assessment contract](docs/contracts/assessment-v1.md) explains evidence freshness and how a previous finding can remain unverified.

Bundles include JSON, JSON Lines, CSV, SARIF, GraphML, Markdown, and a redacted AI context. The manifest supports integrity checks. Establish the origin of a bundle independently. Treat exported text as untrusted and review all data before sharing it.

## Offline advisories

The `packages.vendor-advisories` check uses `--inventory`, `--advisories`, and a trusted `--advisory-sha256` value. Supply current, reviewed snapshots. No feed is downloaded automatically. The [example inventory](docs/examples/inventory.json) and [advisory](docs/examples/advisories.json) contain synthetic, historical data for tests.

Match distribution, release, architecture, and package identity to the vendor's records. Debian comparisons use distribution-specific versions, including backports. Matches describe potential exposure. Severity and confidence are recorded separately.

## Static inspection and parser tests

Inspect an authorized regular file without launching it. This example uses the bundled ELF fixture and its synthetic detached signature.

```sh
hostforge inspect crates/hostforge-binary/src/lab/fixtures/fixture.elf --instructions 2 --json
hostforge inspect crates/hostforge-binary/src/lab/fixtures/fixture.elf \
  --signature crates/hostforge-binary/tests/elf-test.sig \
  --trusted-ed25519-key crates/hostforge-binary/tests/elf-test.pub --json
hostforge lab test --cases 256 --json
```

The inspector reads ELF, PE, and Mach-O. Use `--against` to compare artifacts. The parser lab only uses bundled synthetic inputs. On Linux, add `--isolated` to require Bubblewrap and user namespaces. Results describe the parser tests, with no claim of host exploitability.

To include both observations in a bundle, use the [artifact and lab scope](docs/examples/artifact-lab.scope.json) with `--artifact`, `--lab-report`, and a separately trusted `--lab-report-sha256`. See the [binary inspection contract](docs/contracts/binary-v1.md) for limits and signature interpretation.

## Automation

Use `hostforge --help` for commands, `hostforge assess --help` for inputs, and `hostforge completions zsh` for shell completions.

| Exit | Meaning |
| --- | --- |
| 0 | Command completed. An assessment can still have findings. |
| 1 | Operational or validation error |
| 2 | Invalid CLI syntax |
| 3 | Cancellation |
| 4 | Incomplete coverage. Check the bundle for blocked, unsupported, inconclusive or budget-limited checks. |

## Documentation

[Architecture](ARCHITECTURE.md) · [Schemas](docs/schemas/README.md) · [Security model](SECURITY_MODEL.md) · [Limitations](KNOWN_LIMITATIONS.md) · [Verification](docs/testing.md) · [Security reports](SECURITY.md) · [Changelog](CHANGELOG.md)

[MIT license](LICENSE) · 0xbivu
