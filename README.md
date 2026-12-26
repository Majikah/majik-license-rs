# Majik License for Rust

Native Rust port of the [MajikLicense TypeScript SDK](https://github.com/Majikah/majik-license).

The purpose of this crate is to preserve the TypeScript SDK's public behavior, MJKLIC V1 protocol semantics, wire representations, lifecycle rules, and security guarantees while using idiomatic Rust ownership, traits, and memory-management patterns.

> **Development status:** Phases 8 and 9 are implemented and merged on `main`; consolidated security hardening is under review in PR #17. The SDK is not production-ready: local Cargo gates, cross-language interoperability, security review, and complete TypeScript case-by-case parity remain pending.

## Compatibility source of truth

- TypeScript SDK: https://github.com/Majikah/majik-license
- Normative document and wire specification: MJKLIC_SPEC.md in the TypeScript repository
- Architecture and provider boundaries: docs/ARCHITECTURE.md, docs/CRYPTO_ADAPTERS.md, docs/ISSUER_RECIPIENT_LIFECYCLE.md, docs/PROOF_AND_ACTIVATION.md, and docs/VERIFICATION_AND_RUNTIME.md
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

The command-line interface is optional behind the `cli` Cargo feature; default library users do not compile Clap or the CLI binary. The core library does not require an async runtime. See [`docs/CLI.md`](docs/CLI.md) for usage and [`docs/CLI_PROVIDER_PROTOCOL.md`](docs/CLI_PROVIDER_PROTOCOL.md) for host-provider integration.

## Optional CLI

Build and run the optional command-line tool:

```powershell
cargo run --locked --features cli --bin mjklic -- --help
cargo run --locked --features cli --bin mjklic -- draft validate .\license-draft.json
cargo run --locked --features cli --bin mjklic -- inspect .\license.mjklic
```

The CLI provides draft validation, issue, accept, collect, finalize, structural inspection, full verification, and verified entitlement listing. Lifecycle and verification operations that need key custody or independent trust require a host provider. The CLI never accepts passphrases or private-key bytes as command-line arguments, and it never overwrites an existing license output.

The Rust provider integration uses a versioned subprocess protocol rather than loading Rust trait objects from a dynamic library. The environment variable `MJKLIC_CLI_PROVIDER_MODULE` names the trusted provider executable. This preserves the TypeScript CLI setting name while using a Rust-native boundary. See the provider protocol guide before connecting a host application.

The `cli` feature is opt-in:

```bash
cargo check --locked --no-default-features
cargo check --locked --no-default-features --features cli --all-targets
```

## Security hardening

The Rust implementation includes bounded strict JSON/CBOR parsers, aggregate limits for in-memory JSON cloning, zeroizing secret wrappers, exclusive CLI output creation, and a bounded provider subprocess protocol. The deterministic adversarial corpus in `tests/fuzz.rs` is repeatable regression coverage, not sustained coverage-guided fuzzing. Passing tests are not an independent security audit or certification.

See [SECURITY.md](SECURITY.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), and [docs/SECURITY_HARDENING.md](docs/SECURITY_HARDENING.md) for controls and residual risks.

## TypeScript/Rust compatibility testing

The Rust repository includes an opt-in integration target that executes the built TypeScript CLI as the behavioral reference and the Rust CLI against the same inputs. It also checks deterministic MJKLIC document interoperability in both directions. The test requires a separate built TypeScript checkout and is intentionally excluded from ordinary Cargo test runs.

See [tests/compat/README.md](tests/compat/README.md) for setup and the manual command. Node.js and the TypeScript SDK are test-only prerequisites; they are not Rust runtime dependencies. No CI workflow is introduced.

## Development commands

The following checks are required for implementation work and before merge:

~~~bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
~~~

Run cargo fmt --all to apply formatting before committing. No CI workflow is included in the initialization PR; these checks are currently manual requirements.

## Project documents

- MASTERPLAN.md — scope, compatibility contract, architecture, security rules, and full port strategy.
- CHECKLIST.md — implementation, security, and test-parity tracking.
- ROADMAP.md — phased delivery sequence and completion gates.
- docs/superpowers/specs/ — approved design.
- docs/superpowers/plans/ — implementation plan.
- docs/CLI.md — optional CLI installation, commands, and security behavior.
- docs/CLI_PROVIDER_PROTOCOL.md — versioned host-provider integration.
- SECURITY.md — vulnerability reporting and security boundaries.
- docs/THREAT_MODEL.md — Rust-specific trust boundaries and residual risks.
- docs/SECURITY_HARDENING.md — hardening controls and adversarial tests.
- tests/TEST_PARITY.md — one-to-one mapping of all TypeScript Vitest suites to Rust tests.

## License

Apache-2.0. The crate's release and publication status will be declared only after implementation, compatibility testing, and release review are complete.
