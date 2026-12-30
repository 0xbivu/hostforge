# Changelog

## 0.1.0

Initial source release.

- Run read-only checks under explicit scope, permission, platform, and resource limits. Record coverage for skipped and incomplete checks.
- Collect Linux inventory, kernel policy, account metadata, systemd service states, and journald settings. See [platform support](PLATFORM_SUPPORT.md) for the smaller Windows, macOS, and mobile adapters.
- Correlate local package inventory with pinned advisory snapshots and track changes across retests.
- Inspect ELF, PE, and Mach-O files, compare metadata and mitigations, and verify detached Ed25519 signatures. Exercise the parser against bounded synthetic fixtures in a separate lab.
- Export findings, evidence references, remediation, and a typed exposure graph. Validate bundle contents against the manifest and recorded scope.
- Build portable packages with SHA-256 checksums, CycloneDX inventory, dependency notices, and source revision metadata.
