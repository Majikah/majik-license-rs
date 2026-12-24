# MajikLicense Rust Port Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Implement a native Rust SDK behaviorally and wire-compatible with the MajikLicense TypeScript SDK, including every existing Vitest scenario.

**Architecture:** One Cargo library crate with source-mirroring modules. Protocol semantics remain in protocol/v1; shared validation and codecs remain in core; native crypto stays in Majik Key and Majik Signature dependencies; publisher infrastructure remains behind provider traits.

**Tech Stack:** Rust 2021, minimum Rust 1.89, majik-key 1.4.x, majik-signature 2.3.x, serde, serde_json, ciborium, base64, sha2, jiff, uuid, zeroize, thiserror, optional clap.

**Spec:** docs/superpowers/specs/2026-12-24-majik-license-rust-port-design.md

## Global Constraints

- Preserve the TypeScript MJKLIC V1 protocol/schema/container tuple and all signed bytes.
- Keep JSON strict and secondary; deterministic CBOR is the normative binary representation.
- Reject duplicate map keys and non-canonical encodings before general data materialization.
- Never downgrade or retry another protocol handler after a selected handler fails.
- All owned sensitive material uses zeroizing storage where applicable.
- Unsafe code is forbidden.
- Do not reimplement cryptographic primitives.
- Do not add database, network, runtime, or CI dependencies without a separately approved need.
- Every source Vitest scenario must have a Rust counterpart.
- Run cargo fmt, Clippy with warnings denied, and Cargo tests during implementation.

## Review Focus

- Duplicate JSON keys at nested levels and escaped-equivalent key spellings must be rejected before map construction.
- CBOR map ordering and byte-string mapping must be identical across languages, including duplicate keys, truncation, and trailing data.
- Exact expiry, notBefore, challenge expiry, retirement, and revocation freshness boundaries must match TypeScript.
- A partial hybrid signature or changed purpose/context must fail before replay-state consumption.
- Secret-bearing values must not leak through serialization, Debug output, errors, or cloneable provider results.

---

### Task 1: Source inventory, vectors, and parity test harness

**Files:**
- Create: tests/TEST_PARITY.md
- Create: tests/fixtures/license.rs
- Create: tests/helpers/subject_enrollment.rs
- Create: tests/vectors/phase6-v1-conformance-vectors.json
- Create: tests/unit.rs
- Create: tests/cli.rs
- Create: tests/e2e.rs
- Create: tests/fuzz.rs
- Modify: Cargo.toml

**Interfaces:**
- Shared fixture helpers return source-equivalent public test documents and deterministic test keys.
- Vector fixtures are language-neutral JSON and are loaded by Rust integration tests.

- [ ] Inventory all exported TypeScript symbols and each test case.
- [ ] Copy or transform source fixtures/vectors without changing expected byte strings.
- [ ] Add Rust test aggregators and a deterministic fixture helper.
- [ ] Run the fixture/parity tests and confirm they fail only for intentionally unimplemented targets.

Verification: cargo test --all-features. Expected: the harness compiles and reports only explicitly pending tests or passes fixture validation; do not mark protocol behavior complete.

### Task 2: Core error, limits, secret, and shared type contracts

**Files:**
- Create: src/core/errors/base.rs
- Create: src/core/errors/mod.rs
- Create: src/core/limits.rs
- Create: src/core/types/*.rs
- Create: src/core/utils/*.rs
- Create: tests/unit/errors.rs
- Create: tests/unit/limits.rs
- Create: tests/unit/core_utils.rs
- Create: tests/unit/lifecycle_type_safety.rs

**Interfaces:**
- MajikLicenseResult<T> is the crate result alias.
- MajikLicenseError preserves stable error code/category and safe context without secret payloads.
- LicenseLimits resolves protocol hard ceilings and permits only stricter application limits.
- SecretBytes and SecretString own zeroizing material and do not implement Clone or Debug.

- [ ] Port the error hierarchy and exact public codes.
- [ ] Port every hard ceiling and strict override validation.
- [ ] Port common protocol, issuer, subject, signature, activation, device, entitlement, and result types.
- [ ] Implement zeroizing secret wrappers and safe formatting behavior.
- [ ] Add tests for limits, errors, and secret wrapper invariants.

Verification: targeted errors, limits, core-utils, and type-safety suites, followed by cargo test --all-features. Expected: all Task 2 tests pass.

### Task 3: Models, metadata, guards, and document validation

**Files:**
- Create: src/core/model/*.rs
- Create: src/core/schema/*.rs
- Create: src/core/validation/*.rs
- Create: tests/unit/license_metadata.rs
- Create: tests/unit/payload_validator.rs
- Create: tests/unit/document_validator.rs
- Create: tests/unit/document_serialization.rs

**Interfaces:**
- MajikLicenseDraft is validated and unsigned.
- MajikLicenseDocumentV1 is immutable after construction and structurally valid only; it is not implicitly trusted.
- Validation functions accept untrusted input and return typed errors or owned normalized domain data.

- [ ] Port exact field allowlists, semantic guards, relationships, metadata, and secret-bearing-name rejection.
- [ ] Port immutable draft construction and safe metadata replacement/removal.
- [ ] Port document model serialization contracts and lifecycle state inspection.
- [ ] Port all validation boundary and resource-limit cases.
- [ ] Add regression tests for nested secret fields and malformed collection/object structures.

Verification: targeted model and validation suites, then cargo test --all-features. Expected: all Task 3 tests pass.

### Task 4: Strict JSON, deterministic CBOR, wire mapping, and container

**Files:**
- Create: src/serialization/json/strict_json_codec.rs
- Create: src/core/cbor/*.rs
- Create: src/format/mjklic/*.rs
- Create: tests/unit/strict_json_codec.rs
- Create: tests/unit/cbor_x_codec.rs
- Create: tests/unit/cbor_container.rs
- Create: tests/unit/v1_wire.rs
- Create: tests/unit/phase6_conformance_vectors.rs
- Create: tests/unit/phase6_parser_hardening.rs
- Create: tests/fuzz/parser_mutation.rs

**Interfaces:**
- StrictJsonCodecV1 parses bounded input while rejecting duplicate keys before map materialization.
- DeterministicCborCodec encodes normalized values using RFC 8949 core-deterministic ordering.
- assert_deterministic_cbor scans canonicality, duplicate map keys, size, depth, node count, and complete-item boundaries.
- MjklicContainerCodec maps one complete V1 document to exactly one deterministic-CBOR item.

- [ ] Implement a custom serde Visitor path that detects duplicate JSON keys recursively.
- [ ] Implement canonical CBOR map ordering by deterministic encoded-key byte order.
- [ ] Implement a bounded CBOR preflight scanner before ciborium decoding.
- [ ] Implement V1 wire mappings for schema-defined public key/signature byte fields only.
- [ ] Enforce input limits before allocation and reject trailing data.
- [ ] Port independent RFC 8949 vectors and deterministic parser mutation tests.

Verification: run all codec, wire, conformance, hardening, and fuzz tests. Expected: Rust output bytes match the TypeScript vectors exactly.

### Task 5: Protocol V1, canonicalization, dispatch, and factory

**Files:**
- Create: src/protocol/protocol_handler.rs
- Create: src/protocol/dispatch.rs
- Create: src/protocol/v1/*.rs
- Create: src/factory/*.rs
- Create: tests/unit/protocol_dispatch.rs
- Create: tests/unit/factory.rs
- Create: tests/unit/root_orchestrator.rs

**Interfaces:**
- ProtocolHandler exposes associated document, payload, error, and wire types.
- ProtocolVersionDescriptor contains protocol_version, payload_schema_version, and container_version.
- MajikLicenseProtocolDispatcher resolves exactly one handler for a declared tuple.
- MajikLicenseFactory is the only validated construction and parsing boundary for V1.
- V1 canonicalization produces the exact existing domain-separated deterministic-CBOR byte inputs.

- [ ] Port the handler contract and immutable version registration.
- [ ] Port exact tuple validation and no-fallback dispatch.
- [ ] Port V1 payload canonicalization, acceptance/finalization/proof statements, and wire mapping.
- [ ] Port all root orchestration and type-contract scenarios.
- [ ] Add tests that invalid handler output and unknown version tuples fail closed.

Verification: targeted protocol, factory, root, and type-contract suites. Expected: all source dispatch/factory cases pass without alternate parser attempts.

### Task 6: Majik Key and Majik Signature adapters

**Files:**
- Create: src/adapters/majik-key/*.rs
- Create: src/adapters/majik-signature/*.rs
- Create: tests/unit/crypto_adapters.rs

**Interfaces:**
- MajikKeyProvider exposes public descriptors and local signing without exporting private-key bytes.
- MajikSignatureV2Adapter maps typed MJKLIC messages to native Majik Signature V2 detached/envelope operations.
- Signer descriptors contain complete public key sets and exact issuer-selected algorithm IDs.

- [ ] Inspect and pin the Rust dependency APIs used by majik-key 1.4.x and majik-signature 2.3.x.
- [ ] Port fingerprint checks and local handle-bound signing.
- [ ] Port algorithm policy, envelope signatures, detached signatures, seal checks, and finalization attestation.
- [ ] Enforce purpose domains, timestamp/expiry agreement, exact signer roles, and full hybrid signatures.
- [ ] Ensure no adapter returns private key bytes or recovery material.

Verification: crypto adapter suite plus shared signature vectors. Expected: every TypeScript adapter scenario has a passing Rust counterpart.

### Task 7: Issuer, recipient, provisioning, enrollment, device, and activation

**Files:**
- Create: src/issuer/*.rs
- Create: src/recipient/*.rs
- Create: src/provisioning/*.rs
- Create: src/subject-enrollment/*.rs
- Create: src/subject-proof/*.rs
- Create: src/device/*.rs
- Create: src/activation/*.rs
- Create: tests/unit/issuer_lifecycle_v1.rs
- Create: tests/unit/issuer_recipient.rs
- Create: tests/unit/recipient_lifecycle_v1.rs
- Create: tests/unit/subject_enrollment.rs
- Create: tests/unit/subject_session_proof.rs
- Create: tests/unit/device_proof.rs
- Create: tests/unit/activation_enrollment.rs
- Create: tests/unit/activation_receipt_verifier_v1.rs
- Create: tests/unit/verifier_activation_integration.rs
- Create: tests/e2e/lifecycle.rs

**Interfaces:**
- Issuer performs issue, collect, and finalize as separate typed lifecycle operations.
- Recipient accepts only an eligible pending license against independently resolved issuer trust.
- Provisioning returns a dedicated sensitive result; recovery material is never part of license data.
- Enrollment, session, device, and activation providers expose challenge creation/consumption contracts with exact protocol context.

- [ ] Port issue-only and recipient-acceptance-enabled workflows.
- [ ] Port collection, threshold/all policy, finalization, and stale-base rejection.
- [ ] Port generated-key provisioning with non-cloneable zeroizing recovery ownership.
- [ ] Port enrollment, session, and device statements with exact purpose separation.
- [ ] Port activation receipt trust, binding, validity, replay, and atomic seat-provider contracts.
- [ ] Port the complete lifecycle E2E cases.

Verification: each targeted lifecycle/proof suite, then the complete E2E suite. Expected: all replay, trust, threshold, and finalization cases pass.

### Task 8: Verifier, revocation, and critical extensions

**Files:**
- Create: src/verifier/*.rs
- Create: src/revocation/*.rs
- Create: tests/unit/verifier_v1.rs
- Create: tests/unit/verifier_runtime.rs

**Interfaces:**
- VerificationResult separates document validity, finalized status, activation status, and usability.
- IssuerTrustProvider returns independently provisioned expected signer descriptors.
- RevocationProvider returns a status bound to the exact license, issuer, reference, and freshness window.
- CriticalExtensionEvaluator evaluates exact signed extension values in trusted context.

- [ ] Port all structural, signature, trust, seal, finalization, expiry, audience, subject, and device checks.
- [ ] Port activation and detached receipt gates without conflating document validity and usability.
- [ ] Port revocation freshness, provider failure, and issuer-key lifecycle cases.
- [ ] Port critical-extension evaluation and fail-closed behavior.
- [ ] Preserve typed invalidity results and unexpected provider/runtime errors.

Verification: all verifier and activation integration tests pass, including exact time boundaries and missing-provider cases.

### Task 9: Runtime and CLI

**Files:**
- Create: src/runtime/*.rs
- Create: src/cli.rs
- Create: src/cli-core/*.rs
- Create: tests/cli/*.rs
- Create: tests/unit/verifier_runtime.rs

**Interfaces:**
- MajikLicenseRuntime gates entitlement access on a currently verified usable document.
- protect accepts a closure and preserves its argument and return types.
- CLI handlers are injected through an explicit provider contract and are compiled only with the cli feature.

- [ ] Port runtime verification, entitlement, and callback behavior.
- [ ] Port CLI command parsing, provider loading, output, and lifecycle orchestration.
- [ ] Match all CLI errors, required context, and no-overwrite behavior.
- [ ] Verify base library build without default features and CLI build with cli.

Verification: all runtime and CLI suites pass. Expected: provider errors and activation-pending states remain distinct.

### Task 10: Cross-language assurance and release readiness

**Files:**
- Modify: README.md, API_REFERENCE.md, CLI_README.md, SECURITY.md, MASTERPLAN.md, CHECKLIST.md, ROADMAP.md
- Modify: tests/TEST_PARITY.md and tests/vectors/*
- Create: RELEASE_READINESS.md

**Interfaces:**
- Every suite maps to a completed Rust test target.
- Shared fixture inputs and canonical bytes are identical across implementations.
- Public docs describe implemented functionality only.

- [ ] Run TypeScript-to-Rust parse and verification fixtures.
- [ ] Run Rust-to-TypeScript parse and verification fixtures.
- [ ] Compare canonical CBOR and every domain-separated statement byte-for-byte.
- [ ] Review secrets, errors, parser boundaries, trust-provider failure, and dependency choices.
- [ ] Run cargo fmt --all, cargo fmt --all -- --check, cargo clippy --all-targets --all-features -- -D warnings, and cargo test --all-features.
- [ ] Complete security, parity, and release-readiness reviews.

Verification: no missing suite scenarios, no cross-language byte differences, all mandatory Cargo checks pass, and release checklist is approved.

---

## Plan self-review

- Every source test family is represented in Task 1 through Task 9 and indexed in tests/TEST_PARITY.md.
- Wire-sensitive work is separated from lifecycle and verifier work so byte-level failures can be isolated.
- Native crypto is delegated to the existing first-party Rust SDKs.
- The most security-sensitive replay, trust, secret, and boundary cases have explicit tests and review focus.
- The initialization PR contains only architecture documents and non-behavioral crate scaffolding; this plan describes the later implementation work.
