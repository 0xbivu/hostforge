# HostForge v1 schemas

The versioned JSON Schema documents in v1 describe input and output structure. Use the [example scope and synthetic inputs](../examples). Regenerate schemas from the Rust domain types with this command from the repository root.

    cargo run --locked --offline --example schemas

The bundle manifest lists the byte length and SHA-256 of every expected artifact. HostForge writes the manifest last. The validate command verifies every listed file and regenerates each derived artifact from the canonical report fields. It also checks evidence links and core report invariants. A consumer can use the manifest to detect tampering or corruption in transit when it trusts the manifest. Manifest verification alone does not establish origin.

| File | Contract |
| --- | --- |
| manifest.json | manifest |
| system.json | system |
| findings.json | findings |
| findings.jsonl | one finding per line |
| findings.csv | header and rows with spreadsheet formula prefixes on affected text cells |
| coverage.json | coverage |
| evidence/observations.json | observations |
| validation-results.json | validation-results; synthetic parser status and linked observation |
| exposure-graph.json | exposure-graph |
| exposure-graph.graphml | directed GraphML with typed data keys |
| results.sarif | OASIS SARIF 2.1.0 with HostForge classification and evidence references |
| summary.md | Markdown coverage and finding synopsis |
| ai-context.json | ai-context |

All timestamp fields are seconds since the Unix epoch. Evidence IDs are local to a bundle. Finding IDs are derived from the check, component and advisory. AI context keeps bundle-local evidence references and uses reviewed text. Treat the entire export as untrusted when importing it into another tool. Data about an underlying asset and advisory is in the full report and should follow the operator's handling policy.

Scope, inventory and advisory files require version 1. Resource limits, exact identity matching, output byte limits, freshness and reference checks also apply at runtime. Where a vendor provides a fixed dpkg version without an introduced version, versions below the fix are treated as insufficient evidence. An exact affected-version policy only asserts exposure for the supplied exact versions. For background see [Debian version policy](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version) and the [normative SARIF schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json).

The separate binary commands emit versioned JSON without creating an assessment bundle.

| Command | Contract |
| --- | --- |
| `inspect --json` | [binary report](v1/binary-report.schema.json) |
| `inspect --against OTHER --json` | [binary comparison](v1/binary-comparison.schema.json) |
| `lab test --json` | [laboratory report](v1/lab-report.schema.json) |
