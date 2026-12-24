# MajikLicense Rust Port — Masterplan

**Repository:** Majikah/majik-license-rs  
**Compatibility source:** Majikah/majik-license  
**Initial target:** MJKLIC protocol V1 and the currently implemented TypeScript SDK behavior  
**Status:** Architecture approved; implementation not started

## 1. Mission

Deliver a native Rust implementation of the MajikLicense TypeScript SDK that is behaviorally and wire compatible with the TypeScript implementation. Rust is not a second protocol and must not create a new license format. Existing TypeScript-issued MJKLIC documents must parse and verify in Rust, and Rust-issued documents must parse and verify in TypeScript with byte-identical authenticated representations.

The goal is a 1:1 SDK port at the public API and behavioral-contract level, adapted to Rust idioms. It is not a syntax translation.

## 2. Binding source of truth

The TypeScript repository is authoritative for existing behavior:

- MJKLIC_SPEC.md defines the document schema, version tuple, signed representation, container, verification, validity, activation, proof, and parser requirements.
- docs/ARCHITECTURE.md defines layers, public class responsibilities, and provider boundaries.
- docs/CRYPTO_ADAPTERS.md defines Majik Key and Majik Signature integration.
- docs/THREAT_MODEL.md defines assets, trust boundaries, adversaries, and security review gates.
- docs/ACTIVATION_AND_KEY_PROVISIONING.md and docs/ACTIVATION_STATE_AND_SEATS.md define activation and recovery-material ownership.
- API_REFERENCE.md defines public API entry points.
- tests/TEST_PARITY.md inventories every TypeScript Vitest suite and scenario to port.

A TypeScript behavior change is not assumed to be a Rust design improvement. Any intentional divergence must be documented, justified, tested, and reviewed against protocol compatibility.

## 3. Goals

1. Preserve the TypeScript SDK's public capability surface: root orchestration, factory, draft and document models, issuance, recipient acceptance, collection, finalization, verification, runtime entitlements, proofs, activation, revocation, codecs, adapters, and CLI.
2. Preserve MJKLIC V1 schema, canonical bytes, domain-separation strings, signature-policy meaning, version dispatch, and container representation exactly.
3. Reproduce all existing Vitest test scenarios in Rust, with shared cross-language fixtures and conformance vectors wherever the behavior is wire-sensitive.
4. Use Rust-native ownership, lifetimes, traits, error handling, parsing, I/O, and testing patterns.
5. Ensure every owned sensitive value is held in zeroizing storage where the type can contain secret material.
6. Reuse Majikah's native Rust Majik Key and Majik Signature implementations instead of reimplementing cryptographic primitives.
7. Make the library safe to consume without enabling the CLI or choosing an async runtime.
8. Keep publisher-specific persistence, trust stores, device registries, account authentication, and delivery systems behind explicit provider traits.

## 4. Non-goals

- Designing MJKLIC V2 or changing MJKLIC V1 semantics.
- Changing the TypeScript SDK or using the Rust port to silently redefine the TypeScript contract.
- Implementing publisher databases, account authentication, cloud activation, revocation transport, device registration, or trusted clock services inside the portable SDK.
- Exporting issuer, recipient, or device private keys as a normal SDK operation.
- Claiming that local runtime checks make a client application unpatchable.
- Adding CI workflows in this initialization PR.
- Adding FFI, WASM, Node bindings, or a JavaScript bridge as a substitute for native Rust APIs.
- Adding speculative protocol directories or fallback parsers for versions not specified by the source SDK.

## 5. Compatibility contract

### 5.1 Wire compatibility

- The current implementation target is protocol version 1, payload schema version 1, and container version 1 as declared by the TypeScript SDK.
- A versioned document must be dispatched from its explicit protocol, payload-schema, and container version tuple.
- Unknown or unsupported tuples fail closed. A failed selected handler must never trigger a retry with an older or weaker handler.
- The MJKLIC V1 binary document is one top-level RFC 8949 core-deterministic CBOR data item. Do not add ZIP framing, magic prefixes, or compression.
- JSON is strict interchange/inspection input. It is not the canonical signed representation.
- JSON and CBOR representations of the same normalized payload must produce exactly the same canonical signed payload bytes.
- Preserve exact protocol domain-separation byte strings, map ordering, byte-string field mapping, and signature statement construction.
- Keep public display metadata outside the authenticated payload exactly as the source SDK specifies.
- Preserve unknown-field rejection, secret-bearing field rejection, duplicate handling, canonical Base64url rules, and every hard resource ceiling.

### 5.2 Behavioral compatibility

- Parsing and structural inspection never imply cryptographic authenticity.
- A pending document is not finalized, verified, activated, or usable.
- Verification distinguishes document authenticity from activation and entitlement usability.
- Ordinary invalidity is represented by structured verification output; unexpected runtime/provider failures remain typed errors.
- Entitlement helpers and protected callbacks require a valid, usable result.
- Issuance, recipient acceptance, collection, finalization, and replay rules remain distinct lifecycle transitions.
- All, threshold, none, and subject proof policies retain the same semantics and boundary checks.

### 5.3 API compatibility

The TypeScript classes become Rust structs with inherent impl blocks. TypeScript interfaces become traits when they represent provider or behavioral contracts; data-only interfaces become structs or enums. Function overloads become explicit named methods or typed input structs. Rust's type system should make illegal states harder to express without changing serialized values or observable protocol outcomes.

## 6. Rust project structure

Preserve the logical TypeScript directory map and use Rust-specific file naming. Hyphenated TypeScript directories remain recognizable on disk where useful; Rust identifiers use snake_case module names and explicit path attributes where required.

~~~text
src/
├── activation/
├── adapters/
│   ├── majik-key/
│   └── majik-signature/
├── cli-core/
├── core/
│   ├── cbor/
│   ├── errors/
│   ├── model/
│   ├── schema/
│   ├── types/
│   ├── utils/
│   └── validation/
├── device/
├── factory/
├── format/
│   └── mjklic/
├── issuer/
├── protocol/
│   └── v1/
├── provisioning/
├── recipient/
├── revocation/
├── runtime/
├── serialization/
│   └── json/
├── subject-enrollment/
├── subject-proof/
├── verifier/
├── cli.rs
└── lib.rs

tests/
├── cli/
├── e2e/
├── fixtures/
├── fuzz/
├── helpers/
├── unit/
└── vectors/
~~~

Every TypeScript index.ts maps to the corresponding Rust mod.rs. Rust leaf files use snake_case names. The module tree should remain easy to compare with the TypeScript tree.

### 6.1 Layer ownership

| Rust area | Responsibility |
|---|---|
| core/types | Shared data contracts and protocol-neutral value types |
| core/model | Draft, immutable document model, and lifecycle state inspection |
| core/schema | Schema/version descriptors and schema-owned contracts |
| core/validation | Shared guards, payload validation, document validation, and metadata validation |
| core/cbor | Bounded RFC 8949 core-deterministic CBOR codec and strict preflight scanner |
| serialization/json | Duplicate-aware strict JSON parsing and canonical-safe serialization |
| core/utils | Pure, deterministic builders, comparisons, encoding, digest, parsing, and inspection helpers |
| protocol | Version-neutral handler contract and exact version dispatcher |
| protocol/v1 | MJKLIC V1 payload validation, canonicalization, proof statements, and wire mapping |
| format/mjklic | Complete .mjklic binary boundary |
| adapters/majik-key | Key fingerprint/public descriptor lookup and local key-handle signing |
| adapters/majik-signature | V2 records, algorithm policy, detached operations, seal, and finalization adapter |
| factory | One validated construction and parsing boundary |
| issuer | Issue, collect, and finalize orchestration |
| recipient | Independent issuer-trust resolution and acceptance lifecycle |
| subject-enrollment / subject-proof / device | Purpose-separated proof statement and provider contracts |
| activation | Detached receipt verification and activation state-provider contract |
| revocation | Trusted revocation-status contract and freshness policy |
| verifier | Full structural, cryptographic, issuer-trust, proof, policy, and validity evaluation |
| runtime | Usability and entitlement gate; protected callback wrapper |
| provisioning | Explicit generated-recipient-key capability and sensitive result ownership |
| cli-core / cli.rs | Provider-loaded, feature-gated CLI |

## 7. Rust translation rules

| TypeScript construct | Rust implementation |
|---|---|
| class | struct plus impl |
| interface used as behavior | trait |
| interface used as data | struct |
| discriminated union | enum |
| readonly field | private field or immutable borrowed access |
| Uint8Array | Vec<u8> for owned bytes, &[u8] for borrowed bytes |
| Promise-based local crypto | synchronous Rust API unless an external host operation truly requires async |
| injected object dependency | generic parameter, trait object, or borrowed provider |
| private class field | private Rust field |
| typed error subclasses | thiserror enum/struct hierarchy with stable code/category |
| index.ts | mod.rs |
| package subpath export | explicitly documented public Rust module or root re-export |

Prefer borrowed input for read-only operations. Avoid broad generic abstractions where a small trait or concrete type is sufficient. Named input structs should be used for complex methods whose positional parameters would be ambiguous.

## 8. Security and memory-safety requirements

### 8.1 Unsafe code

- Crate-level unsafe code is forbidden.
- No custom unsafe memory management, raw-pointer shortcuts, or unchecked indexing.
- Use checked arithmetic, fallible conversions, bounded readers, and explicit validation before allocation.
- Do not rely on debug assertions for untrusted-input validation.

### 8.2 Zeroization

All owned sensitive buffers must use zeroizing storage, normally zeroize::Zeroizing<T> or a dedicated SecretBytes wrapper. Sensitive structures must not derive Clone, Copy, Debug, Serialize, or Deserialize by default. Any explicitly required secret transport must use a dedicated type with a deliberately narrow API and safe custom formatting behavior.

Zeroize, as applicable:

- temporary private-key byte copies and derived secret buffers;
- passphrases, mnemonic/recovery strings, seeds, shared secrets, and activation recovery material;
- decrypted provisioning data and temporary symmetric keys;
- secret-bearing deserialization intermediates;
- error-path buffers and temporary copies owned by the crate.

Never convert borrowed key handles into exported private-key bytes unless a specific native dependency API requires a short-lived copy. If it does, scope the copy tightly and hold it in zeroizing memory.

Do not place secret content in errors, Display/Debug output, logs, tracing fields, CLI arguments, filenames, JSON documents, or telemetry. Do not use a generic Serialize implementation for a secret-bearing struct. Avoid Clone for secret values; document any unavoidable dependency-level copies.

Zeroization is best-effort memory hygiene, not a guarantee that compiler, allocator, operating-system, register, swap, crash-dump, or hardware copies are all erased. State this limitation accurately.

### 8.3 Cryptographic boundaries

- Depend on majik-key 1.4.x and majik-signature 2.3.x as the first-party Rust implementations.
- Do not implement Ed25519, ML-DSA, SLH-DSA, Falcon, ML-KEM, HKDF, or other primitives inside MajikLicense.
- Preserve issuer-selected algorithm sets and full signer descriptors. Never accept a partial hybrid proof.
- Public keys supplied by a license are not trusted merely because they are embedded in the document.
- Verification must use independently configured issuer/authority trust.
- Signature domains are purpose-separated and must be exact.
- Envelope seal integrity is not a signature and must remain separate from issuer-signed finalization attestation.
- Challenge consumption and seat reservation must be atomic at the provider boundary.

### 8.4 Parsing and resource boundaries

Retain the source hard ceilings unless the TypeScript source is deliberately updated first. The known defaults include: complete document 16 MiB; canonical payload 8 MiB; 1,024 subjects; 1,024 signature records; 4,096 entitlement entries per collection; 16 KiB metadata strings; nesting depth 16; 100,000 aggregate nodes; and 64 extension namespace entries. Application limits may tighten but never raise protocol ceilings.

Strict JSON must detect duplicate keys before map construction can collapse them. The CBOR scanner must reject malformed/non-canonical encodings, duplicate map keys, invalid map ordering, unsupported values, trailing data, excessive nesting, and resource overruns before the general decoder materializes the complete structure.

## 9. Dependencies and feature policy

Use the versions represented in the existing Rust ecosystem as the initial compatibility baseline:

- majik-key 1.4.0
- majik-signature 2.3.0
- serde / serde_json
- ciborium with a custom deterministic encoder and strict scanner
- base64
- sha2
- uuid
- jiff
- getrandom
- thiserror
- zeroize
- clap as an optional CLI dependency

Avoid adding an async runtime, database client, HTTP client, platform secure-storage dependency, or cloud SDK to the core crate. Add dependencies only when a defined source-SDK behavior requires them and document the decision.

## 10. Test parity contract

Every TypeScript Vitest test file has a Rust counterpart under tests/. Test names may be snake_case to satisfy Rust style, but every source scenario and assertion must be represented. Parameterized TypeScript tests must be expanded or parameterized so every input variant is exercised. Do not replace a group of concrete tests with one broad smoke test.

Use the TypeScript tests as the behavior oracle, the shared vector files as the wire oracle, and cross-language round trips as the interoperability oracle. See tests/TEST_PARITY.md for the complete suite mapping.

The port is not considered behaviorally complete merely because Cargo tests pass. It must have scenario parity, byte-level parity, and source-vs-port review.

## 11. Mandatory manual quality gates

Before each implementation commit and before the final PR review:

~~~bash
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
~~~

Run targeted tests during TDD, then the full applicable suite. No CI workflow is authorized by this masterplan or by the initialization PR. Any future CI addition is a separate decision.

## 12. Delivery phases

0. Repository initialization, specification, plan, checklist, and native crate skeleton.
1. Source audit, API inventory, shared fixture extraction, and parity harness.
2. Core errors, limits, common types, secret wrappers, and lifecycle models.
3. Strict JSON, deterministic CBOR, document wire mapping, and MJKLIC container.
4. Protocol descriptors, handler trait, dispatcher, V1 payload validation, canonicalization, and factory.
5. Majik Key and Majik Signature adapters, signer policy, records, envelope sealing, and detached signatures.
6. Issuer, recipient, collection, finalization, and generated-key provisioning.
7. Enrollment, subject session, device proof, activation receipts, replay state, and seat boundaries.
8. Full verifier, independent trust, validity, revocation, critical extensions, and structured verification.
9. Runtime entitlements and protected callbacks; CLI parity behind an optional feature.
10. Cross-language conformance, fuzz/mutation parity, release docs, package audit, and release readiness.

Each phase must leave the crate in a coherent, testable state. A phase is complete only when its checklist and parity items are verified.

## 13. Definition of done

- All 36 TypeScript Vitest suites have mapped Rust test suites.
- Every source test scenario is represented and reviewed.
- All MJKLIC V1 vectors match exactly, including canonical bytes and signature transcript inputs.
- TypeScript-issued fixtures verify in Rust and Rust-issued fixtures parse/verify in TypeScript.
- All lifecycle, trust, activation, replay, validity, revocation, and entitlement gates match the source behavior.
- All owned sensitive material uses zeroizing storage where applicable, and no secrets enter license serialization or logs.
- All parser and resource limits are enforced.
- Cargo fmt, Clippy with warnings denied, and the complete Rust test suite pass.
- Public documentation and API reference accurately describe the shipped behavior and host responsibilities.
- No unreviewed CI, publication, protocol, or security-scope changes are bundled into the release.
