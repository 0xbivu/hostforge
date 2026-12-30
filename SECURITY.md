# Reporting a security issue

For a suspected defect in HostForge, use **Security → Report a vulnerability** on the GitHub repository when available. If private reporting is unavailable, open an issue asking the maintainer for a private channel. Leave technical details out of that public request.

Include the HostForge version or source revision, OS, architecture, affected command, expected behavior, and a minimal reproduction with synthetic inputs. Keep real assessment bundles, private binaries, credentials, and identifying paths out of reports.

For a finding about another product, follow that vendor's disclosure process. For a security product flagging HostForge itself, follow the [false-positive guidance](SECURITY_MODEL.md).

## Handling reports

Use a fresh output directory under a trusted, private parent. Treat report text as untrusted. Keep the complete bundle local unless the recipient is authorized to see its contents. Verify the sender and obtain expected hashes through a trusted channel before relying on an imported report.

See the [security model](SECURITY_MODEL.md) and [known limitations](KNOWN_LIMITATIONS.md) for trust boundaries and coverage.
