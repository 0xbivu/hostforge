# Verifying HostForge

Use synthetic data for tests. Run commands from a clean source checkout and keep generated bundles out of version control. Test an actual native build on each platform for which you intend to claim support. See the [platform matrix](../PLATFORM_SUPPORT.md) for the current evidence.

## Workspace

The Rust tests cover check selection, cancellation, platform policy, package versions, evidence, redaction, retests, static inspection, and the CLI. The packaging tests build small synthetic executables with `rustc` and need Python 3.11 or newer.

```sh
cargo fetch --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo run --example schemas --locked --offline
git diff --exit-code -- docs/schemas
python3 -B scripts/test_verify_portable.py
```

For a dependency review, run `cargo audit` with an up-to-date RustSec database. Record the snapshot used for an offline check. See the [notice inventory](licenses/README.md) for licenses that require a separate file.

## Linux integration

Build the [static Linux package](native-release.md) first. Use a machine with Clang, AddressSanitizer, UndefinedBehaviorSanitizer, Python's `jsonschema`, Bubblewrap, and unprivileged user namespaces. The inventory fixture runs against synthetic account, package, and service data in an isolated filesystem. The lab checks cover sandbox setup, cancellation, namespace separation, file access restrictions, and bounded parser inputs.

```sh
binary=target/x86_64-unknown-linux-musl/release/hostforge
sh crates/hostforge-binary/src/lab/fixtures/test-sanitizers.sh
python3 -B tests/verify_linux_inventory.py "$binary"
python3 -B tests/verify_binary_schemas.py "$binary"
python3 -B tests/verify_isolated_lab.py "$binary"
python3 -B scripts/verify-lab-isolation.py "$binary" --json
"$binary" lab test --isolated --cases 4096 --json
```

## Bundle compatibility and timing

Set `SARIF_SCHEMA` to a local copy of the [OASIS SARIF 2.1.0 schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json). The script generates a temporary advisory snapshot, measures assessment and validation with local file I/O, and checks the manifest, JSON schemas, redaction, Markdown, CSV, JSON Lines, SARIF, and graph relationships.

```sh
python3 -B tests/verify_exports.py "$binary" "$SARIF_SCHEMA" --records 128 --runs 5
python3 -B tests/verify_exports.py "$binary" "$SARIF_SCHEMA" --records 1000 --runs 3
```

Pass `--reader /path/to/second/hostforge` to verify that a second trusted executable can read the generated bundle. Repeat with the two executables exchanged. A retest must use the same asset and platform. The script also checks that all six readers reject contradictory scope declarations after the manifest is recomputed.

## 0.1.0 verification

On Linux x86-64, 81 Rust tests and 19 release-tool tests passed. Formatting, Clippy, schema regeneration, sanitizer checks, and the isolated inventory and parser tests passed. The parser accepted 2,464 of 4,096 mutations and rejected 1,632. The six baseline fixtures passed.

The Linux x86-64 executable, Linux ARM64 under QEMU, and Windows x86-64 under Wine each produced a runtime-only bundle. Each executable validated all three bundles. All three produced identical JSON for the 4,096-case parser test. Only Linux x86-64 ran natively.

The following timings used the optimized Linux x86-64 musl build and synthetic matches. They include process startup and local file I/O. Times are medians with the observed range in parentheses.

| Findings | Runs | Bundle bytes | Assessment and export | Validation |
| ---: | ---: | ---: | ---: | ---: |
| 128 | 5 | 1,156,901 | 17.28 ms (17.11–17.39) | 16.65 ms (15.84–17.33) |
| 1,000 | 3 | 9,016,874 | 124.36 ms (123.77–134.72) | 110.75 ms (109.97–114.15) |
