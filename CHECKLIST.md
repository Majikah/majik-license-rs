# MajikLicense Rust Port — Checklist

This file is the live acceptance ledger for the Rust port. Do not mark an item complete based only on code presence; attach test or review evidence.

## Cross-language CLI compatibility (PR #15)

- [x] Add an opt-in typescript_compat Cargo integration target behind the cli feature.
- [x] Invoke the built TypeScript CLI as a real child process; do not mock command execution.
- [x] Compare complete draft-validation JSON results.
- [x] Compare complete structural-inspection JSON results.
- [x] Compare stable provider/verifier error codes and process exit behavior.
- [x] Generate the same pending document independently with the TypeScript and Rust SDKs.
- [x] Compare the two deterministic MJKLIC byte streams.
- [x] Inspect TypeScript-produced bytes with both CLIs and Rust-produced bytes with both CLIs.
- [x] Keep the reference TypeScript checkout and Node.js as opt-in test-only prerequisites.
- [x] Do not add a CI workflow or Rust runtime dependency for Node.js.
- [ ] Run the compatibility target locally against a freshly built TypeScript CLI and record the result.
- [ ] Resolve any field, byte, error-code, or exit-code divergence found during execution.

## Architecture consolidation (PR #16)

- [x] Centralize the JavaScript safe-integer ceiling across validation, protocol, codec, and adapter boundaries.
- [x] Replace duplicate CBOR/JSON configured-limit intersection functions with one immutable limit operation.
- [x] Consolidate JSON-to-external-CBOR conversion while preserving caller-specific validation messages.
- [x] Reuse the shared SHA-256 digest, algorithm-set, subject-key-binding, and canonical timestamp helpers.
- [x] Extract shared model snapshot descriptor validation while preserving the separate snapshots in get_model_protocol_descriptor and from_model.
- [x] Reuse the strict CLI JSON reader for draft and activation-receipt inputs while preserving error codes.
- [x] Preserve security-specific JSON/CBOR scanners and resource budgets where their invariants differ.
- [x] Avoid public API, dependency, feature, and CI changes.
- [ ] Run cargo fmt --all -- --check.
- [ ] Run cargo clippy --locked --workspace --all-targets --all-features -- -D warnings.
- [ ] Run cargo test --locked --workspace --all-features.
- [ ] Rerun the TypeScript/Rust compatibility target after the refactor.
- [ ] Review observable JSON errors, CLI results, and deterministic MJKLIC bytes.

## Consolidated security hardening (PR #17)

- [x] Add Rust-specific threat model and map attack surfaces to implementation modules.
- [x] Document assets, adversary capabilities, security invariants, implemented controls, and residual risks.
- [x] Replace the parser-mutation placeholder with deterministic malformed/truncated/bit-mutated JSON and CBOR regression corpora.
- [x] Check parser panic freedom, canonical CBOR re-encoding, and JSON round trips.
- [x] Test protocol hard-ceiling rejection for oversized JSON and CBOR.
- [x] Bound aggregate nodes and UTF-8 bytes when cloning already-materialized JSON, including property names.
- [x] Bound JSON-to-CBOR conversion depth, nodes, per-string and aggregate bytes before building the intermediate tree.
- [x] Bound external CBOR collection sizes before reserving output buffers; use fallible reservations for byte/string/collection copies.
- [x] Preserve caller input-versus-limit error categories through lifecycle error conversion.
- [x] Bound provider JSON to 1 MiB, 4 KiB strings/keys, depth 12, and 16,384 nodes.
- [x] Require canonical absolute regular executable paths and Unix execute permission.
- [x] Bound concurrent provider stdin/stdout and enforce a 30-second execution deadline.
- [x] Test provider timeout, oversized input/output, oversized strings, excess handlers, and excessive nesting.
- [x] Retain existing crypto, secret, lifecycle, challenge, activation, proof, revocation, and runtime regressions.
- [x] Document that deterministic mutations are not sustained fuzzing and provider timeout is not an OS sandbox.
- [x] Avoid MJKLIC V1 wire changes, new dependencies, and CI workflows.
- [ ] Run cargo fmt --all -- --check.
- [ ] Run cargo clippy --locked --workspace --all-targets --all-features -- -D warnings.
- [ ] Run cargo test --locked --workspace --all-features.
- [ ] Rerun TypeScript/Rust CLI and deterministic-byte compatibility.
- [ ] Record passing output against the exact commit and resolve every failure.
- [ ] Obtain independent cryptographic review and sustained coverage-guided fuzzing before production-readiness claims.

## Repository initialization

- [x] Create the Rust repository bootstrap commit.
- [x] Establish a feature branch for initialization.
- [x] Add Cargo package manifest and Rust module skeleton.
- [x] Add Masterplan, README, Roadmap, Checklist, and PR template.
- [x] Add approved Superpowers design and implementation plan.
- [x] Add a complete TypeScript Vitest suite-to-Rust parity inventory.
- [x] Keep CI workflows out of the initialization PR.
- [ ] Run cargo fmt, Clippy, and Cargo tests once a Rust toolchain is available.

## Compatibility and source audit

- [ ] Inventory every exported TypeScript symbol and method signature.
- [x] Inventory every TypeScript test case and expected assertion.
- [ ] Extract shared TypeScript fixtures and conformance vectors.
- [x] Record all MJKLIC V1 domain-separation byte strings (including domains not yet represented in the published vector set).
- [ ] Record all schema fields, wire mappings, and protocol hard ceilings.
- [ ] Record all TypeScript dependency-to-Rust dependency mappings.
- [ ] Review the Rust public API against API_REFERENCE.md.

## Core types and models

- [ ] Port all shared types and discriminated unions (identity/policy primitives in PR #4; V1 document/proof/activation/device/revocation/extension/metadata records in PR #5; codec/options and host-provider interfaces remain).
- [ ] Port stable typed error codes, categories, context, and causes (typed errors in PR #3; Phase 2 validation error aggregation and focused assertions in PR #7; local test verification pending).
- [ ] Port immutable draft/document model behavior (added in PR #7; local test verification pending).
- [ ] Port protocol and schema descriptors (version tuple and generic validation contract added in PR #6; V1 schema registry/dispatch remains in a later protocol phase).
- [ ] Port validation guards, metadata, limits, and relationship checks (limits in PR #3, shared guards in PR #6, and payload/document/metadata validators in PR #7; local test verification pending).
- [ ] Implement non-cloneable secret wrappers and zeroization policy (added in PR #7; local test verification pending).
- [ ] Ensure secret types cannot be accidentally formatted or serialized (redacted Debug and omitted Clone/Serialize/Display implementations added in PR #7; compile/API verification pending).

## Serialization and protocol

- [ ] Implement strict JSON duplicate-key detection.
- [ ] Implement bounded JSON parsing and normalized serialization.
- [ ] Implement RFC 8949 core-deterministic CBOR encoding.
- [ ] Implement strict CBOR preflight scanning.
- [ ] Implement V1 CBOR wire mapping and public-key byte-field conversion.
- [ ] Implement exact .mjklic one-item container behavior.
- [ ] Implement canonical V1 payload bytes and every purpose domain.
- [ ] Implement exact version tuple dispatch with no fallback.
- [ ] Verify all published TypeScript vectors byte-for-byte.

## Cryptographic adapters and lifecycle

- [ ] Implement Majik Key provider adapter using local key handles.
- [ ] Implement Majik Signature V2 adapter using native Rust SDK APIs.
- [ ] Preserve signer identity, full public descriptor, algorithm order, and algorithm allowlists.
- [ ] Preserve exact hybrid signature completeness requirements.
- [ ] Implement detached proof, seal, and finalization adapter boundaries.
- [ ] Implement validated factory APIs.
- [ ] Implement issuer issue, collect, finalize, and generated-key flow.
- [ ] Implement recipient acceptance and independent issuer trust resolution.
- [ ] Keep recovery material separate from license data and ordinary provider outputs.

## Proofs, activation, and verification

- [x] Implement issuer-time subject enrollment proof and one-time challenge consumption (Phase 6).
- [x] Implement subject-session proof statement, challenge, detached verification, and replay-state contracts (Phase 7 implementation; source-suite parity pending).
- [x] Implement registered-device proof, independent registry, detached verification, and replay-state contracts (Phase 7 implementation; source-suite parity pending).
- [x] Implement first-time activation recipient-key proof and deterministic key-set digest (Phase 7 implementation; source-suite parity pending).
- [x] Implement strict detached activation receipt parsing, independent authority trust, and signature verification (Phase 7 implementation; source-suite parity pending).
- [x] Implement atomic activation challenge consumption and seat-reservation provider contract (host provider implementation required).
- [ ] Complete all source-suite parity cases and local Cargo verification for Phase 7.
- [x] Implement structured full-license verifier and independent issuer trust (Phase 8 implementation added; Cargo and complete source-case verification pending).
- [x] Implement validity, audience/subject checks, and expiry-boundary enforcement (exact-boundary regression case still required).
- [x] Implement revocation identity binding, freshness, expiry, and fail-closed good/revoked/unknown handling.
- [x] Implement critical extension support/evaluation and fail-closed provider-error handling.
- [x] Implement runtime usability, activation separation, verified entitlement checks, and protected callbacks.
- [ ] Complete TypeScript verifier/runtime/activation integration parity (source suites 34–36).
- [ ] Run locked Cargo formatting, strict Clippy, and all-feature tests before merge.

## CLI and packaging

- [x] Add the optional `mjklic` binary and keep Clap/CLI modules behind the `cli` Cargo feature.
- [x] Add typed command inputs/results and injectable in-process operation handlers.
- [x] Add draft validation and explicitly unverified structural inspection defaults.
- [x] Add issuer/recipient lifecycle delegation and independent verifier resolution boundaries.
- [x] Add versioned host-provider process protocol, strict bounded JSON frames, and handshake validation.
- [x] Add bounded input reads and exclusive license output creation; reject overwriting existing files.
- [x] Add usage, security, and provider integration documentation.
- [x] Add grouped Rust CLI counterparts for source suites 1–4.
- [ ] Verify the base library builds with `--no-default-features`.
- [ ] Verify the CLI binary and integration target build with `--features cli`.
- [ ] Run CLI suite, strict Clippy, formatting, and all-feature Cargo tests.
- [ ] Review package metadata and release readiness after the verification gates pass.

Phase 9 implementation is consolidated on `feat/phase-9-cli-developer-experience`. The provider API deliberately adapts the TypeScript ESM loader to a versioned Rust subprocess protocol; see `docs/CLI_PROVIDER_PROTOCOL.md`. Local Cargo verification and complete case-by-case suite parity remain pending.

## Test parity register

All 36 source test files must have Rust counterparts. Track suite-level completion in tests/TEST_PARITY.md.

- [ ] 4 CLI suites
- [ ] 1 E2E lifecycle suite
- [ ] 1 fuzz/mutation suite
- [ ] 1 public API type-contract suite
- [ ] 29 unit suites
- [ ] Fixture and helper parity
- [ ] Shared conformance-vector parity
- [ ] TypeScript-to-Rust document interoperability
- [ ] Rust-to-TypeScript document interoperability

## Mandatory verification

- [ ] cargo fmt --all
- [ ] cargo fmt --all -- --check
- [ ] cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
- [ ] cargo test --locked --workspace --all-features
- [ ] Targeted tests run before every implementation commit.
- [ ] Full suite rerun after any test or implementation change.
- [ ] No CI workflow added without a separate explicit request.

## Release gate

- [ ] No known critical or important security findings.
- [ ] No missing source test scenarios.
- [ ] No byte-level interoperability differences.
- [ ] No secret-bearing serialization path.
- [ ] No parser downgrade or protocol fallback.
- [ ] Threat model and residual risks reviewed.
- [ ] README and API reference reflect implemented behavior, not roadmap promises.
- [ ] Release readiness approved.


## Phase 8 implementation added — verification pending

- `src/verifier/service.rs` adds full V1 document verification for model, document, JSON, and CBOR inputs. The verifier checks independent issuer trust, issuer key status and issuance-time validity, V2 issuer/recipient signatures, exact signer allowlists and algorithm policies, envelope seal integrity, and the detached finalization attestation.
- Verification evaluates license time boundaries, optional authenticated audience and subject context, signed max-device/version/region constraints, critical extension policy, and revocation evidence bound to the exact revocation ID, license, and issuer. Revocation status must be canonical, fresh, unexpired, and `good`; revoked, unknown, stale, mismatched, malformed, or unavailable evidence fails closed.
- The verifier composes the Phase 7 subject-session/device-proof flows and detached activation receipt verification. Activation-required licenses may be cryptographically valid while remaining unusable until a trusted activation receipt is accepted.
- `src/runtime/mod.rs` adds repeated verification for entitlement lookup/assertion and protected callbacks. Subject-scoped entitlements require a matching authenticated host subject; callback code is invoked only after all verification/usability gates and the requested grant pass.
- Host-provider contracts are explicit for issuer trust, revocation status, critical extensions, activation receipt validation, device registry, and durable proof state. This crate does not ship production trust/revocation/activation/device storage.
- Focused tests are in `tests/unit/verifier_runtime_phase8.rs`. They cover real signed issuer/finalization verification, revoked issuer, fresh/stale revocation, critical extension allow/fail paths, activation-required usability, and callback suppression.
- These tests are an initial implementation slice, not full parity for TypeScript suites 34–36. Exact expiry-boundary, complete tampering/trust matrix, every revocation/provider failure variant, activation integration matrix, and runtime dynamic-options parity remain outstanding.
- No dependencies, lockfile, or CI workflows are added.

## Phase 3 implementation merged in PR #8 — final verification status unrecorded

- Strict JSON parser and normalized serializer are implemented in `src/serialization/json/strict_json.rs` with duplicate-key, prototype-key, safe-integer, UTF-8 byte, nesting, and aggregate-node checks.
- RFC 8949 core-deterministic CBOR encoder/decoder and preflight scanner are implemented in `src/core/cbor/codec.rs`. Maps are text-key-only and bytewise ordered; tags, floats, indefinite lengths, duplicates, non-preferred encodings, and trailing items are rejected.
- MJKLIC V1 schema-specific byte mapping is implemented in `src/protocol/v1/wire.rs`. Subject public keys, Majik Signature V2 records/envelopes, and finalization digests use first-party Majik Signature 2.3.0 conversion APIs.
- The one-item `.mjklic` container and binary format constants are implemented in `src/format/mjklic/container.rs`.
- Focused suites were added for strict JSON, deterministic CBOR, shared CBOR conformance vectors, and MJKLIC container round trips. These implementation notes do not mark the phase complete; all verification items above remain unchecked until Cargo has run successfully on the branch.


## Phase 4 implementation added — local verification pending

- Version tuple extraction reads only the declared MJKLIC format/protocol/payload-schema/container fields from normalized JSON or decoded CBOR.
- The version-neutral protocol handler and dispatcher snapshot supported version declarations, reject invalid/duplicate registrations, and resolve the exact tuple without protocol fallback.
- The V1 handler delegates to the existing payload/document validators, schema-specific wire mapper, deterministic-CBOR canonicalizer, and immutable document model.
- All eight V1 signature-purpose domains are explicit constants and purpose values. The shared language-neutral fixture remains aligned with TypeScript's seven published domain vectors; activation-enrollment has a dedicated Rust assertion until the source fixture publishes that vector.
- The factory exposes validated draft creation (generic, single-user, multi-user, perpetual), JSON/CBOR parsing and serialization, and explicit byte-format selection.
- The root facade supports V1 plus additional future-version handlers, checks model/document version descriptor agreement, and dispatches decoded JSON/CBOR without fallback.
- Focused Rust tests cover exact dispatch, registration validation/snapshots, factory profiles and round trips, root routing, the seven published signing-purpose vectors, and the separate activation-enrollment domain assertion.
- Signing, issuer lifecycle, recipient acceptance, and verification remain out of scope for Phase 4. No dependencies, lockfile, or CI workflows are added.
- These tests are initial Phase 4 parity coverage only. All mandatory Cargo and source-case verification gates remain unchecked until run successfully.


## Phase 5 implementation added — local verification pending

- `MajikKeyProviderAdapter` resolves host-owned local Majik Key handles, publishes complete public-key bindings, and signs exact caller-supplied message bytes without exposing private or recovery material.
- `MajikSignatureV2Adapter` supports signing and verification-only configurations, exact registered algorithm sets, stable/experimental algorithm policy, full signer descriptors, V2 issuer policy commitments, role-specific record verification, envelope seals, detached records, and V1 finalization attestations.
- Finalization statement wire conversion maps only the three schema-declared digest fields into the Majik Signature V2 CBOR hash representation before deterministic MJKLIC V1 CBOR encoding.
- Focused crypto-adapter tests use actual Majik Key accounts and cover public-key-only output, local signatures, fingerprint substitution, V2 policy/append/verify/seal, hybrid component completeness, single-algorithm profiles, experimental opt-in, detached finalization, and cross-purpose/protocol domain separation.
- No Cargo dependencies, lockfile changes, or CI workflows are introduced. These tests are implementation coverage only; all mandatory Cargo verification and remaining TypeScript case-by-case parity checks remain pending.


## Phase 6 issuer and recipient lifecycle — implementation added, local verification pending

- Concrete V1 issuer service issues canonical payload signatures and immediately seals/attests issuer-only licenses.
- Acceptance-enabled issuance remains pending and fixes the complete issuer/recipient signer allowlist in the V2 envelope policy.
- Recipient acceptance resolves issuer trust independently, validates active trust and validity windows, matches the local key to the designated subject binding, and appends one verified acceptance record.
- Issuer collection validates both pending documents, requires an exact same signed payload, preserves existing records, and accepts exactly one new eligible recipient record.
- Finalization checks the signed none/all/threshold policy, seals with the issuer key, and adds a detached finalization attestation over the finalization statement.
- Generated-recipient-key issuance uses an explicit provisioner and issuance-time proof of possession; recovery material is kept outside the license and exposed through a non-cloneable one-time handle.
- Host-owned enrollment-state providers are responsible for durable challenge storage and atomic, proof-digest-bound consumption.
- Initial Rust coverage is in `tests/unit/issuer_recipient_lifecycle.rs`: issuer-only finalization, an enrollment-to-acceptance-to-finalization path, and generated-key one-time recovery.
- [ ] Run local formatting, Clippy, and all-feature Cargo tests.
- [ ] Complete case-by-case parity against TypeScript suites 19, 20, and 28, including threshold merges, tampered/altered response cases, independent trust failures, provisioning disposal/error paths, and timestamp boundary cases.
- [ ] Add/verify the full cross-language lifecycle E2E and finalized-document verification gate.
