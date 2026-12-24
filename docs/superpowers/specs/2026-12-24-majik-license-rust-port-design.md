# MajikLicense Rust Port — Design Specification

**Date:** 2026-12-24  
**Status:** Approved design; implementation pending  
**Source:** https://github.com/Majikah/majik-license  
**Target:** https://github.com/Majikah/majik-license-rs

## Intent

Build a native Rust SDK that is a 1:1 behavioral and wire-compatible port of the existing TypeScript MajikLicense SDK. Publishers should be able to use Rust without a JavaScript runtime while exchanging the same MJKLIC V1 documents, signatures, proofs, and lifecycle results with TypeScript applications.

## Goals

- Retain the current public feature set and protocol behavior.
- Preserve the exact TypeScript source directory responsibilities, adjusted to Rust module conventions.
- Map classes to structs/impls, behavioral interfaces to traits, data-only types to structs/enums, and index.ts barrels to mod.rs.
- Use Rust-specific patterns for parsing, ownership, local cryptography, I/O, and error handling.
- Zeroize all owned secret material where applicable.
- Mirror every Vitest test suite and scenario in Rust.
- Reuse first-party Rust Majik Key and Majik Signature crates.

## Non-goals

No MJKLIC V2, no wire-format changes, no TypeScript modifications, no host database or cloud service implementation, no JS bridge, and no CI workflow in the initialization PR.

## Approaches considered

### A. Single native Rust crate — selected

One majik-license Cargo library crate, with the logical TypeScript module layout preserved. It directly depends on majik-key and majik-signature. CLI support is optional.

Trade-off: one crate has fewer packaging boundaries than a workspace, but it keeps cross-module protocol behavior coherent and closely mirrors the TypeScript SDK.

### B. Multi-crate Cargo workspace — not selected

Separate crates for core, protocol, adapters, and CLI. This can enforce stronger dependency boundaries but is excessive for the initial direct port, makes shared protocol types harder to coordinate, and diverges from the source package's one-SDK distribution model.

### C. JavaScript compatibility wrapper — rejected

A Rust wrapper around the TypeScript SDK would not be a native Rust port, would retain a JavaScript runtime boundary, and would not satisfy native memory-safety and zeroization goals.

## Architecture

Use one Rust library crate with modules for activation, adapters, CLI core, core models/types/validation/utilities, device, factory, format, issuer, protocol, provisioning, recipient, revocation, runtime, serialization, subject proofs, and verifier.

Keep the logical source tree recognizable. Rust module identifiers use snake_case. Files corresponding to TypeScript index.ts use mod.rs. Hyphenated directory paths such as subject-enrollment may be exposed using Rust path attributes while the public module identifier remains subject_enrollment.

Root exports should be curated after concrete types exist. Do not expose empty placeholder modules as stable public API prematurely.

## Cryptographic and security design

Use majik-key 1.4.x and majik-signature 2.3.x. MajikLicense owns licensing policy, canonical document bytes, protocol dispatch, validation, lifecycle orchestration, and provider contracts. It does not own algorithm implementations.

Owned secret bytes and secret strings use zeroizing storage, preferably through a dedicated non-cloneable SecretBytes or SecretString wrapper. Keep private key handles borrowed and local. Do not serialize secret types or expose them through Debug, Display, error context, or ordinary provider results. Generated-recipient-key provisioning remains a narrow, explicitly sensitive capability whose recovery result is detached from the license document and can be consumed/disposed only through a restricted API.

The crate forbids unsafe code. Security claims must acknowledge that zeroization cannot guarantee removal of every copy made by compiler, allocator, operating system, crash dump, register, or hardware.

## Protocol and wire design

MJKLIC V1 remains the only target. Protocol dispatch uses the explicit protocolVersion + payload schemaVersion + containerVersion tuple. Unknown versions fail closed; a selected handler failure never retries another protocol.

The binary document remains one RFC 8949 core-deterministic CBOR item. JSON remains strict interchange/inspection input and never the signed representation. Duplicate keys, non-canonical encodings, malformed Unicode, prototype-sensitive names, secret-bearing fields, resource limit overruns, trailing CBOR data, and unknown fields are rejected under the same source conditions.

Use a strict preflight scanner before general-purpose CBOR decoding and custom duplicate-aware JSON deserialization before map materialization. Preserve exact byte mappings, key order, domain strings, payload canonicalization, timestamps, signer roles, and signature algorithm sets.

## Testing design

All 36 TypeScript Vitest test files receive corresponding Rust test suites. Every test case and assertion is ported, not merely the test file name. Shared JSON/CBOR vectors and fixtures should be language-neutral where practical. Add cross-language round trips and byte equality tests for signed/canonical representations.

Test parity is tracked in tests/TEST_PARITY.md.

## Build and quality

Use Rust 2021 with a 1.89 minimum toolchain to match the first-party Majik Key Rust crate. Default features remain minimal; CLI is optional. Required manual checks are cargo fmt, cargo clippy with warnings denied, and cargo test. CI is explicitly excluded from this PR.

## Builder decisions

- The Rust crate is a single distributable Cargo package.
- Public API names should remain recognizable but idiomatic Rust.
- Local cryptography is synchronous unless an external host integration truly requires async.
- Provider contracts remain host-neutral and do not bring database/network dependencies into the core crate.
- The implementation plan is staged by independently testable subsystem boundaries.
