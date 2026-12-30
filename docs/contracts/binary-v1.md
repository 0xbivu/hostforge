# Binary inspection contract

`hostforge-binary` accepts one explicitly selected artifact at a time. Pass a bounded byte snapshot to `inspect_bytes`, or pass an already-open authorized regular file to `inspect_file`. The caller controls path authorization and the total assessment budget. The file-handle API checks regular-file type and detects changes visible in size or modification time. Use immutable source artifacts when acquisition integrity matters.

The version 1 report identifies the artifact by byte size and SHA-256. It records ELF, PE, Mach-O or universal Mach-O format and returns an image report per slice. Each image includes architecture, entry address, build identifiers, bounded section and segment tables, linkage metadata, mitigation observations, static findings and optional disassembly. Image file offsets are relative to the artifact, while section and segment ranges are relative to each image. PE version metadata comes from the optional-header image version. An optional entry point with a zero RVA is reported as absent. Mach-O dylib version metadata comes from the library ID command. ELF's build ID and Mach-O's UUID identify builds. These fields carry no application-version ordering. [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#optional-header-standard-fields-image-only)

Each table includes `rows`, `truncated` and `incomplete`. The table limit is 2,048 rows. An interrupted table has `incomplete` set and can contain a successfully read prefix. Printable symbol and section names are bounded and escaped for safe display. Names can still contain sensitive artifact metadata. Omit them from AI context. Treat all artifact-derived strings as untrusted data.

Mitigation status applies to the named metadata observation. For example, `present` for `writable_executable_mapping` describes a potential hardening weakness, while `present` for `nx_compat` describes a PE header flag. ELF stack and RELRO observations come from program headers. PE ASLR and control-flow guard observations describe opt-in flags. Additional signing observations report whether PE certificate entries form a readable table, whether the Mach-O primary code directory is readable, and its ad hoc flag. These checks cover metadata structure. Signature authenticity and trust, runtime protection, and exploitability require independent evidence. Stripped stack-canary symbols and ambiguous ELF metadata return inconclusive where appropriate.

For PE32 and PE32+, `authenticode_image_digest_matches` compares the [Authenticode PE image hash](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#authenticode-pe-image-hash) with the SHA-256 digest reported by the [primary Authenticode record](https://docs.rs/authenticode/0.7.0/authenticode/struct.AuthenticodeSignature.html). A match is `present` and a mismatch is `absent`. An absent certificate table yields `not_applicable`. The check requires a single terminal certificate entry of at most 64 KiB and at most 2,048 sections, with nonempty raw sections contiguous in file order after the headers. Unsupported algorithms, other layouts and unreadable records yield `inconclusive`.

Use the whole-artifact SHA-256 field to compare exact file bytes. The Authenticode image digest excludes certain fields, including the certificate table. Even a matching image digest leaves the signature, signer, certificate chain, revocation and timestamp unverified. Inspection makes no certificate lookups and never executes the image.

For each linked Mach-O slice, `code_signature_page_hashes_match` compares the bytes before the signature with the primary CodeDirectory's full SHA-256 code slots. Supported layouts use contiguous 4 KiB or 16 KiB pages or a single unpaged range. The final page may be short. A match is `present`, a digest mismatch is `absent`, an unsupported layout or unreadable table is `inconclusive`, and a missing signature command is `not_applicable`. Relocatable objects omit mitigation observations. This check excludes special slots, alternate directories and certificate validation. A matching ad hoc signature gives no publisher identity. See [Apple's CodeDirectory layout](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h).

The input cap is 32 MiB per artifact and the universal Mach-O cap is 16 non-overlapping slices. Disassembly uses at most 128 instructions per image. It starts in the text section containing the entry point or at the first available text section of a relocatable image. The decoder supports little-endian x86, x86-64 and ARM64. Unsupported architectures still receive available metadata. Linear decoding can reach padding or inlined data. Separate debug data, archives, standalone COFF objects, and arbitrary code paths are outside this contract. All reads and parsing are synchronous.

`compare` reports whole-file identity, both sets of image versions and build identifiers, and changes in the bounded image metadata. Pass reports produced with the same HostForge version for consistent interpretation. A hash change with no reported metadata changes can reflect data outside the exported tables. The comparison does not establish which application release is newer or whether a vulnerability was fixed.

The `--json` outputs carry `schema_version` and use the versioned contracts for [inspection](../schemas/v1/binary-report.schema.json), [comparison](../schemas/v1/binary-comparison.schema.json) and [laboratory results](../schemas/v1/lab-report.schema.json). Read addresses and file ranges as whole 64-bit integers.

## Detached Ed25519 verification

To require a signature for a single inspection, provide a raw 64-byte Ed25519 signature over the complete artifact and a raw 32-byte public key obtained through a trusted channel. Use only a public verification key. HostForge reads bounded regular files and calls [ed25519-dalek's strict verifier](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict) on the same byte snapshot it then parses. The library entry point is `inspect_signed_bytes`.

Run this example from the checkout to verify the bundled synthetic ELF.

```sh
hostforge inspect crates/hostforge-binary/src/lab/fixtures/fixture.elf \
    --signature crates/hostforge-binary/tests/elf-test.sig \
    --trusted-ed25519-key crates/hostforge-binary/tests/elf-test.pub --json
```

Successful verification adds `verified_ed25519_key_sha256` to the report. Ordinary inspections omit the field. An invalid key, signature or artifact returns exit 1 without a report. Incomplete flag pairs and use with `--against` return exit 2. Verify each file separately before comparing. Comparison and scoped assessments do not inherit signature verification from previous runs.

The operator must establish who owns the public key and obtain it separately from untrusted artifacts. Offline detached verification excludes operating system trust stores, embedded certificate chains, revocation, timestamps and authorization policy. The example key and signature are synthetic test data. Their signing key was discarded.

## Verification matrix

| Artifact format | Fixture coverage | Disassembly fixture |
| --- | --- | --- |
| ELF | x86 executable, x86-64 and ARM64 static PIE, hardening flags and x86-64 build ID | x86, x86-64 and ARM64 |
| PE | x86 DLL without an entry point, x86-64 and ARM64 executables, linkage, image version and SHA-256 Authenticode test records for x86 and x86-64 | x86-64 and ARM64 |
| Mach-O | x86 relocatable object, x86-64 and ARM64 thin images and a universal container | x86, x86-64 and ARM64 |

The ARM64 ELF and PE fixtures use the same assembly as the ARM64 Mach-O slice. They exercise the inspector and JSON schemas separately from the six version 1 lab baselines. The automated fixtures ran on Linux x86-64. The crate and its test sources passed compile checks for Windows x86-64, macOS ARM64, Linux ARM64, Android ARM64 and iOS ARM64.

## Parser laboratory

`lab::test` runs the parser on six bundled format fixtures and a deterministic mutation schedule of up to 4,096 cases. Cancellation is checked between cases. Results distinguish baseline failure, cancellation and completion. A successful parse of a mutation means only that the parser accepted the object. The runner accepts only the bundled fixtures and operates separately from host assessment. The default runs in the CLI process.

The lab checks the expected format, slice count, CPU architecture, bit width and two-instruction preview on each baseline. The PE32 DLL must have no entry point or preview. Both slices of the universal fixture must also match their recorded SHA-256 page hashes. On a baseline failure, the lab stops before mutations and the text output names the first failed fixture. In version 1 JSON with `status` set to `baseline_failed`, `passed_baselines` is the zero-based index of the failed fixture in this order.

| Index | Fixture |
| --- | --- |
| 0 | `fixture.elf` |
| 1 | `fixture.pe` |
| 2 | `fixture.universal` |
| 3 | `fixture32.elf` |
| 4 | `fixture32.pe` |
| 5 | `fixture32.macho` |

On Linux, `hostforge lab test --isolated --json` uses Bubblewrap at `/usr/bin/bwrap` or `/bin/bwrap`. It requires user namespaces and a Bubblewrap release with `--disable-userns`. The subprocess gets a read-only filesystem with the HostForge executable and standard runtime library directories, a separate network namespace, and a cleared caller environment. The parent enforces a 30-second deadline, limits each output stream to 4 KiB, and terminates the sandbox on cancellation. A cancelled subprocess reports zero cases because its partial results are unavailable. If sandbox setup fails, this command exits with an error. [Bubblewrap manual](https://manpages.debian.org/unstable/bubblewrap/bwrap.1.en.html)

The assembly fixtures return a constant, and their images are supplied as inert bytes. The C fixture exercises bounds checks. Run its development regression with Clang's AddressSanitizer and UndefinedBehaviorSanitizer separately from the assessment CLI.

```sh
sh crates/hostforge-binary/src/lab/fixtures/test-sanitizers.sh
```

The laboratory results cover parser robustness under the executed cases.
