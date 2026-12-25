# Majik License for Rust

Native Rust port of the [MajikLicense TypeScript SDK](https://github.com/Majikah/majik-license).

The purpose of this crate is to preserve the TypeScript SDK's public behavior, MJKLIC V1 protocol semantics, wire representations, lifecycle rules, and security guarantees while using idiomatic Rust ownership, traits, and memory-management patterns.

> **Development status:** phased implementation is in progress. The repository foundation, serialization/container, protocol/factory, first-party cryptographic adapters, and Phase 6 issuer/recipient lifecycle are merged on `main`; the Phase 7 subject/device proof and activation implementation is under review. The SDK is not production-ready: local Cargo gates, cross-language interoperability, and full TypeScript case-by-case parity remain pending.

## Compatibility source of truth

- TypeScript SDK: https://github.com/Majikah/majik-license
- Normative document and wire specification: MJKLIC_SPEC.md in the TypeScript repository
- Architecture and provider boundaries: docs/ARCHITECTURE.md, docs/CRYPTO_ADAPTERS.md, docs/ISSUER_RECIPIENT_LIFECYCLE.md, and docs/PROOF_AND_ACTIVATION.md
- Threat model: docs/THREAT_MODEL.md
- Test parity inventory: tests/TEST_PARITY.md

The Rust port is a behavioral and wire-compatible implementation, not a line-by-line translation. Existing published documents and signatures must remain interoperable across TypeScript and Rust.

## Rust ecosystem

The implementation will reuse the native Rust ecosystem libraries:

- majik-key for local key handles, public-key descriptors, and signing capabilities.
- majik-signature for signature records, algorithm policy, detached proofs, envelope sealing, and verification.
- serde for typed data models, with custom strict deserialization where ordinary serde defaults are too permissive.
- ciborium plus a strict scanner and canonical encoder for the MJKLIC RFC 8949 core-deterministic CBOR profile.
- zeroize for owned secret buffers and sensitive temporary values.

The command-line interface will be optional behind the cli feature. The core library will not require an async runtime.

## Development commands

The following checks are required for implementation work and before merge:

~~~bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
~~~

Run cargo fmt --all to apply formatting before committing. No CI workflow is included in the initialization PR; these checks are currently manual requirements.

## Project documents

- MASTERPLAN.md — scope, compatibility contract, architecture, security rules, and full port strategy.
- CHECKLIST.md — implementation, security, and test-parity tracking.
- ROADMAP.md — phased delivery sequence and completion gates.
- docs/superpowers/specs/ — approved design.
- docs/superpowers/plans/ — implementation plan.
- tests/TEST_PARITY.md — one-to-one mapping of all TypeScript Vitest suites to Rust tests.

## License

Apache-2.0. The crate's release and publication status will be declared only after implementation, compatibility testing, and release review are complete.
