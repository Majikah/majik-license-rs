# Security policy

MajikLicense Rust processes attacker-controlled license documents and integrates with cryptographic key providers. Hardening controls and tests are necessary, but they do not certify the SDK or a host deployment.

## Reporting a vulnerability

Do not publish an unpatched vulnerability in a public issue. Use GitHub private vulnerability reporting or a private security advisory when available. Include the affected commit, impact, and a minimal reproduction. Never include real private keys, recovery phrases, customer records, or production license documents.

## Scope

Reports are relevant to strict JSON/CBOR parsing, MJKLIC canonicalization and wire mapping, signer/trust policy, secret handling, issuer/recipient lifecycle, activation/session/device proofs, revocation freshness, replay prevention, CLI file I/O, and provider subprocess execution.

## Security boundaries

- Embedded issuer names, public keys, fingerprints, or metadata never establish issuer trust.
- Parsing, inspection, and finalization do not independently establish validity, activation, or runtime usability.
- Metadata is unsigned display information and cannot influence authorization.
- Private keys, seeds, mnemonics, passphrases, recovery phrases, and derived secrets must remain outside license files, logs, and CLI arguments.
- The crate forbids unsafe Rust and uses bounded parsers, aggregate JSON clone limits, zeroizing secret wrappers, exclusive CLI outputs, and bounded provider framing/execution.
- A provider executable is trusted host code. The SDK does not sandbox it or impose a portable OS CPU/memory quota.

## Host requirements

Use independently configured issuer trust; bind subject IDs to authenticated accounts; protect private-key custody and recovery delivery; use atomic shared storage for challenges/replay/seats; supply trusted time and independent activation/revocation/device/extension evidence; reverify before entitlements; and enforce high-value actions on a trusted backend.

## Assurance

The deterministic mutation corpus is repeatable regression coverage, not a sustained coverage-guided fuzz campaign. Unit tests do not replace independent cryptographic review, an independent parser/verifier, production-host penetration testing, or multi-process state-provider testing.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/SECURITY_HARDENING.md](docs/SECURITY_HARDENING.md).
