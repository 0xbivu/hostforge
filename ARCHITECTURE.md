# Architecture

HostForge uses a Rust library and a native CLI. The assessment coordinator applies the profile, explicit check allowlist, platform capabilities, authorized permission categories, cancellation, and resource budgets before dispatch. An adapter returns bounded observations with provenance. The coordinator attaches evidence and findings and records a coverage outcome for every registered check.

Offline advisory correlation consumes explicit snapshots of package inventory and advisory metadata. Match native distribution, release, package identity and architecture before applying the vendor's comparison rules. Evidence carries the evaluation outcome and source metadata. A version comparison supports potential exposure. Independent validation requires separate, attributable evidence.

The report is the shared boundary between assessment and exports. Derive the graph and bundle from typed findings and evidence. Graph relationships express observed facts, inferred associations, and possible impacts. Export through a new directory and publish the manifest last. The AI view has an allowlist of typed fields and generated text. Version all external formats.

Platform and binary adapters belong at the collection boundary. The synthetic parser lab runs in a separate command path. A dedicated assessment check imports a digest-pinned result as validation evidence. See [shared contracts](docs/contracts/assessment-v1.md).
