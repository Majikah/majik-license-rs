# MajikLicense Rust — Roadmap

The roadmap tracks delivery of a native Rust port that preserves the TypeScript SDK's observable behavior and MJKLIC V1 wire contract. It is not a protocol redesign.

## Phase 0 — Repository and design foundation
**Status: Initialized in PR #1**

Deliverables: Cargo crate metadata, Rust module skeleton, architecture specification, Masterplan, Checklist, Roadmap, PR template, implementation plan, and test-parity inventory.

Exit gate: repository structure and implementation sequence are reviewable; no CI or incomplete protocol implementation is represented as production-ready.

## Phase 1 — Compatibility audit and shared test foundation
**Status: In progress — initial audit and vector-test foundation merged in PR #2**

Inventory all exported classes, interfaces, methods, options, errors, data types, hard limits, canonicalization domains, fixture dependencies, and Vitest scenarios. Establish a Rust test organization and reusable fixture helpers. Extract portable vectors and verify their provenance.

Exit gate: each TypeScript suite and test scenario has a Rust destination and a clear expected behavior.

## Phase 2 — Core domain and security primitives
**Status: Implementation consolidated in PR #7 — typed errors/limits (PR #3), identity and policy types (PR #4), V1 document/proof records (PR #5), shared guards/schema contracts (PR #6), and payload/document/metadata validators, immutable draft/document models, lifecycle inspection, and zeroizing secret wrappers (PR #7). Local Cargo verification and the final case-by-case TypeScript parity audit remain pending.**

Implement errors, common types, limits, draft/document models, lifecycle state, shared guards, metadata, and zeroizing secret abstractions.

Exit gate: every Phase 2 TypeScript validation/model scenario has an equivalent Rust assertion, the full format/Clippy/test gates pass, and no cryptographic authenticity or wire-codec behavior is implied by structural validation.

## Phase 3 — Strict serialization and MJKLIC container
**Status: Consolidated and merged in PR #8 — duplicate-aware JSON, bounded deterministic CBOR, strict preflight scanning, Majik Signature V2 byte mapping, and the one-item .mjklic container are implemented with focused Rust tests. Full TypeScript case-by-case parity and bidirectional document byte verification remain part of the later cross-language assurance gate.**

Implement duplicate-aware strict JSON, bounded parsing, deterministic CBOR, strict CBOR scanning, V1 wire conversion, and the one-item .mjklic format.

Exit gate: all codec/container tests pass and cross-language canonical bytes match.

## Phase 4 — Protocol V1 and factory
**Status: Implementation consolidated on `feat/phase-4-protocol-v1-factory` — version descriptors, version-neutral handlers, exact no-fallback dispatch, V1 purpose-separated canonical bytes, immutable model routing, draft profiles, and factory/root parsing APIs are implemented with focused Rust tests. Cargo formatting, Clippy, full tests, and source-case parity review remain pending.**

Implement protocol descriptors, the version-neutral handler contract, exact dispatcher, V1 payload validation, canonical purpose-separated bytes, immutable models, and factory APIs.

Exit gate: version tuple dispatch, validation, factory, and published conformance tests pass without fallback behavior.

## Phase 5 — First-party cryptographic adapters
**Status: Consolidated and merged in PR #10 — local Cargo verification and final source-case parity review remain pending.**

Integrate Majik Key and Majik Signature Rust libraries. Preserve full signer descriptors, registered algorithm sets, exact role/domain separation, detached signatures, envelope seal integrity, and finalization attestations.

Exit gate: adapter tests and signature interoperability vectors pass; verifier does not require issuer private keys.

## Phase 6 — Issuer and recipient lifecycle
**Status: Implementation added on `feat/phase-6-issuer-recipient-lifecycle` — local Cargo verification and full source-case parity review pending.**

Port issue, pending recipient acceptance, collection, finalization, issuer-only finalization, provisioning capability, and the separation of recovery material from license serialization. The current Rust slice provides concrete V1 issuer and recipient services, independent issuer-trust resolution, issuer-bound acceptance signer policies, exact one-recipient-response collection, detached finalization attestation, and a separate one-time generated-recipient recovery handle. Issuance-time subject-key enrollment is included only as the proof-of-possession boundary needed when a license carries subject keys; broader subject-session, device, and activation proof orchestration remains Phase 7.

Exit gate: all issuer/recipient lifecycle tests and full E2E issuance tests pass.

## Phase 7 — Enrollment, device, and activation proofs
**Status: Merged in PR #12. Local Cargo verification and complete source-case parity remain outstanding.**

Adds subject-session proof, independently registered-device proof, combined proof orchestration, activation-time first-key enrollment, strict detached activation receipt parsing/verification, independent authority trust, and durable challenge/seat-state provider contracts. The implementation verifies detached proof/receipt signatures before consuming their corresponding challenge state. Detailed boundaries and provider invariants are documented in `docs/PROOF_AND_ACTIVATION.md`. Full license trust verification, revocation, critical extensions, and runtime entitlement gating remain Phase 8.

Exit gate: proof and activation tests pass; every challenge is context-bound and durable state is delegated to explicit host providers.

## Phase 8 — Verifier, revocation, and runtime policy
**Status: Consolidated implementation on `feat/phase-8-verifier-revocation-runtime` — review and local verification pending.**

Adds a full V1 verifier that parses supported document inputs, resolves issuer trust independently of license content, verifies issuer and recipient signatures against exact trusted signer descriptors, enforces the signed algorithm/allowlist policy, validates the V2 envelope seal and detached finalization attestation, and evaluates the signed validity, audience, subject, and usage constraints.

Adds fail-closed revocation evidence checks (identity binding, canonical timestamps, bounded freshness, expiry, and good/revoked/unknown status), critical-extension capability/evaluation contracts, integration with Phase 7 subject-session and registered-device proofs, and detached activation receipt verification. The runtime layer re-verifies before entitlement checks and protected callbacks, distinguishing cryptographic validity from current usability and activation.

Host applications remain responsible for independent issuer trust, trusted revocation retrieval, critical-extension semantics, activation verification, registered-device lookup, and durable proof/challenge state. The SDK does not ship a trust store, revocation server, activation database, or device registry. Critical custom constraints are rejected by the generic verifier until an application-specific evaluator contract is explicitly added.

Focused Phase 8 coverage is in `tests/unit/verifier_runtime_phase8.rs`. This is not yet complete parity with all TypeScript verifier/runtime/activation integration scenarios (suites 34–36). Local Cargo formatting, strict Clippy, all-feature tests, and case-by-case source parity review remain required.

Exit gate: all verifier/runtime source scenarios are represented and pass; issuer trust is never inferred from embedded document keys; stale/unknown/revoked evidence fails closed; activation and proof gates are independently enforced; and protected callbacks cannot run without a currently usable entitlement.

## Phase 9 — CLI and developer experience
**Status: Consolidated implementation on `feat/phase-9-cli-developer-experience` — PR review and local Cargo verification pending.**

Adds the optional `mjklic` binary and a provider-neutral handler API behind the existing `cli` Cargo feature. The command tree covers draft validation, issue, accept, collect, finalize, structural inspection, full verification, and verified entitlement listing. Draft parsing reuses the strict JSON codec; document inspection reads the deterministic-CBOR `.mjklic` container and explicitly reports that cryptographic verification has not been performed.

Lifecycle operations use the existing issuer and recipient ports and delegate local key custody, issuer identity enforcement, and independent trust resolution to host-supplied dependencies. Verification resolves a host-configured verifier and parses detached activation receipts before invoking it. Entitlements are returned only when verification says the finalized license is currently usable.

The provider contract is Rust-native: because Rust trait objects do not define a stable cross-version dynamic-library ABI, an external host executable can expose the versioned `MJKLIC-CLI-PROVIDER` JSON standard-I/O protocol. The `MJKLIC_CLI_PROVIDER_MODULE` environment setting names that executable; the compatibility name is retained from the TypeScript CLI. An in-process handler API is also available. Both paths keep secret key bytes and passphrases out of command-line arguments. The CLI uses bounded input/provider frames and exclusive output creation.

Focused parity coverage is grouped under `tests/cli.rs` and `tests/cli/` for program parsing, lifecycle delegation, provider negotiation, verification, activation gating, and output safety. This is an initial grouped port of TypeScript CLI suites 1–4; execution, case-by-case parity review, and package checks remain pending. Usage and host integration are documented in `docs/CLI.md` and `docs/CLI_PROVIDER_PROTOCOL.md`.

No new dependencies, Cargo.lock changes, or CI workflows are introduced. Clap was already an optional dependency.

Exit gate: all four CLI source suites are represented and reviewed; `cargo check --locked --no-default-features`, CLI-feature build, strict Clippy, formatting, and all-feature tests pass; the base library remains independent of CLI dependencies; and provider/trust boundaries have been security-reviewed.

## Phase 10 — Cross-language assurance and release readiness
**Status: Compatibility harness introduced in PR #15 — manual execution and full parity verification pending.**

Adds an opt-in Rust integration target that invokes the built TypeScript CLI as the behavioral reference and the Rust CLI as the implementation under test. The harness compares machine-readable draft-validation and structural-inspection results, stable provider/verifier error codes, process exit behavior, and required-argument rejection. It compares semantic help/version exit behavior rather than framework-specific help text or package-version strings.

A shared V1 pending-document fixture is serialized independently by the TypeScript and Rust SDKs. The resulting MJKLIC files are compared byte-for-byte, then both CLIs inspect both language-produced files. The TypeScript fixture generator imports the built TypeScript SDK entrypoint and uses its deterministic-CBOR codec; it does not use a mock codec or a hand-written CBOR encoder.

The compatibility target is opt-in and ignored by default because it requires a separately checked-out, installed, and built TypeScript repository. Configure MJKLIC_TYPESCRIPT_REPO (and optionally MJKLIC_TYPESCRIPT_CLI / MJKLIC_NODE_BINARY) and run the command documented in tests/compat/README.md. This does not add Node.js or the TypeScript package as a Rust runtime dependency. No CI workflow is introduced.

This harness is an executable CLI/wire-compatibility foundation, not proof of complete SDK parity. The existing 36-suite source inventory, every source assertion, real cryptographic signing interoperability, provider-backed lifecycle operations, verifier/activation/revocation parity, parser mutation, and security review remain release gates.

Exit gate: every TypeScript source test is represented and passes; bidirectional document interoperability and canonical bytes match; observable CLI differences are resolved or explicitly documented; and locked Cargo checks, strict Clippy, tests, dependency/license, threat-model, and release reviews are complete.

## Phase 11 — Rust architecture consolidation
**Status: Implemented in PR #16; local Cargo and TypeScript compatibility verification pending.**

Performs a source-wide DRY pass without changing public exports or protocol semantics. Shared internal helpers own the JavaScript safe-integer ceiling, stricter-limit intersection, JSON-to-CBOR adaptation, SHA-256 digest construction, collection comparison, stable subject-key binding comparison, canonical timestamp parsing/generation, and model-snapshot validation. The CLI reuses one strict JSON loading path while preserving command-specific error codes.

Security-specific JSON and CBOR scanners, resource budgets, protocol error mappings, and lifecycle policy checks remain separate where their invariants differ. No dependencies, Cargo features, CI workflows, or public API contracts are changed.

Exit gate: formatting, strict Clippy, the complete locked all-feature Rust suite, and the opt-in TypeScript/Rust CLI and byte-compatibility target pass; observable behavior and deterministic MJKLIC bytes remain unchanged.

## Phase 12 — Consolidated Rust security hardening
**Status: Implemented in PR #17; local Rust, cross-language, and independent security verification pending.**

Combines the security baseline, parser/serialization, CLI/process, cryptographic/secret, and lifecycle/replay work into one reviewable phase. Adds a Rust-specific threat model; deterministic hostile JSON/CBOR mutation tests; pre-decode JSON string bounds; aggregate budgets for in-memory JSON clone and JSON-to-CBOR adapter conversion; fallible bounded copies; and provider frame/string/depth/node limits, absolute executable resolution, concurrent bounded I/O, and a 30-second process deadline. Existing signature-policy, secret, issuer/recipient, activation, session/device proof, revocation, and runtime regressions remain part of the security baseline.

No MJKLIC V1 signed bytes, domain separators, public lifecycle contracts, Cargo dependencies, or CI workflows are intentionally changed. Local Rust gates and TypeScript/Rust compatibility are required. Independent cryptographic review, sustained coverage-guided fuzzing, process-tree/OS sandboxing, and production host-state concurrency tests remain external assurance gates.

## Release policy

No phase is considered complete from documentation or code presence alone. Do not publish a crate, claim production readiness, or change MJKLIC protocol semantics until the relevant gates have passed. CI is intentionally not part of the initialization PR.
