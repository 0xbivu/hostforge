# Security model

The operator supplies an exact local assessment scope, inputs, and an output location under a trusted parent directory. HostForge does not infer consent from a profile, escalate permissions, discover remote hosts, execute inspected artifacts, or send assessment data over the network. Registered Rust modules are trusted application code. Do not load third-party code as checks.

Treat scope files, snapshots, and bundles as untrusted data. Parse bounded regular files, reject unsupported format versions, and keep findings tied to evidence and coverage. A SHA-256 pin supplied through a separate trusted channel identifies advisory snapshot bytes. A separate pin identifies a trusted synthetic parser report. Imported parser counts describe bundled fixtures, while binary hardening findings describe the selected artifact. A bundle manifest detects corruption and inconsistency. Bundle hashes do not authenticate the producer.

Export raw data only to a fresh directory controlled by the operator. The AI context uses allowlisted metadata and reviewed text, and remains untrusted input for downstream AI systems. Never put real assessment data in Git.

CLI bundle imports require registered check IDs in the saved scope. Built-in observations must agree with their check type and its authorization on the recorded target. Verification checks the declared budget against the minimum reservations implied by the reported results. Establishing who approved the scope requires an independent trusted record.

Cancellation and deadline enforcement are cooperative at check boundaries and bounded work checkpoints. The OS or filesystem can still delay synchronous local reads. A trusted output parent is required to protect path resolution through its ancestors.

The systemd service-state and journal configuration checks use fixed read-only queries of protected local system programs. Their arguments and environment are controlled by HostForge. The collector bounds stdout and stops and reaps the utility when the check is interrupted. Evidence keeps the allowlisted service state or configuration fields.

For a security-product false positive, use the vendor's official submission portal. Submit a release checksum, version, reproduction notes, and the distributable binary only when authorized. Keep source, build instructions, and release checksums available to reviewers. Do not upload assessment evidence.
