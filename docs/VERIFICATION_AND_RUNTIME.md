# Full Verification, Revocation, and Runtime

This document describes the Phase 8 Rust implementation and its trust boundaries. The implementation follows the behavior and MJKLIC V1 contracts of the [TypeScript SDK](https://github.com/Majikah/majik-license); it is not a protocol redesign.

## Public API

The full verifier lives in `src/verifier/service.rs`:

- `MajikLicenseVerifierV1Service` performs detailed or boolean verification.
- `MajikLicenseVerifier` is a small facade with detailed, boolean, and `verify_or_throw` operations.
- `LicenseVerificationInput` accepts an already validated `MajikLicense`, a `MjklicDocumentV1`, a JSON value, or CBOR bytes.
- `MajikLicenseVerifierV1ServiceOptions` wires the factory, deterministic CBOR codec, Majik Signature adapter, and host-owned trust/policy providers.
- `VerificationOptions` supplies the current trusted evaluation context and detached Phase 7 evidence.

A typical host creates the verifier once with its provider implementations, then supplies authenticated context per request. The service borrows its providers; their lifecycle, concurrency, storage, and operational availability belong to the host.

## Verification order and gates

The verifier parses through the configured factory and relies on the MJKLIC V1 model/schema validators before evaluating the document. Pending/unfinalized documents are never usable.

For finalized documents, it:
1. evaluates canonical trusted time and the signed issuance, not-before, and expiry window;
2. checks requested audience and subject membership when those contexts are supplied;
3. resolves the issuer key independently by issuer ID and key ID, verifies identity/signer binding and issuer key status, and enforces the trusted key's issuance-time validity;
4. enforces the V2 signer/algorithm policy and exact allowlist of the independently trusted issuer plus issuer-bound recipient acceptance keys;
5. verifies the issuer payload signature and all required recipient acceptance signatures over canonical purpose-separated MJKLIC V1 CBOR bytes;
6. verifies the envelope seal and detached issuer finalization attestation against the exact canonical payload, sealed envelope digest, seal hash/timestamp/signer, and algorithm set;
7. evaluates the signed runtime constraints, critical extensions, revocation evidence, Phase 7 subject/device proofs, and activation receipt.

Issuer public keys embedded in the license are never accepted as a trust source. An independently resolved trusted key marked revoked is rejected. Retired keys may still authenticate documents issued while the key's trusted validity window allowed them; the Rust trust record currently models not-before, expiry, and status, matching the TypeScript type.

## Revocation

A signed `RevocationReference` requires a configured `RevocationProvider`. The provider returns a `RevocationStatus`; the verifier independently checks the returned revocation ID, license ID, and issuer ID, along with canonical `checkedAt` and `expiresAt` timestamps.

The default maximum status age is five minutes. Hosts may choose a different positive age up to 24 hours per verification call. Status must not be future-dated, stale, expired, or have an invalid interval. Only `good` passes. `revoked`, `unknown`, provider errors, malformed values, context mismatches, and missing required references fail closed.

The provider must source status from an independently authenticated revocation service or trusted store. The SDK validates the returned record but does not itself authenticate a remote transport or define a revocation publication service.

## Critical extensions and constraints

Non-critical extensions do not establish authorization policy and may be ignored by the generic verifier. Every critical extension requires a configured `CriticalExtensionEvaluator`. The evaluator must report namespace support and evaluate the exact signed extension against the verifier-derived license/issuer/audience/subject/time context. Unsupported namespaces, lookup/evaluation errors, malformed result codes, and failed evaluations reject the license.

The generic verifier supports max-device count, minimum/maximum numeric dotted application version, and region allowlist constraints. It requires those values from trusted host context. A `custom` constraint is rejected; hosts must not silently treat unknown custom semantics as allowed.

## Proof and activation integration

Phase 7 subject-session and registered-device proofs remain independent proof classes. The full verifier requires each proof class demanded by signed policy and never lets one class substitute for the other. Device identity, audience, subject, registered keys, and challenge state must be resolved by trusted host providers.

Activation remains a separate gate from cryptographic validity. A finalized license with `activationPolicy: required` and no acceptable receipt can be valid/finalized but is not usable. When a receipt is supplied, the verifier requires authenticated subject context, binds the receipt to the exact finalized license digest and subject, validates pre-enrolled or permitted first-time recipient binding, and delegates detached authority trust/signature and durable seat-state verification to the configured `ActivationReceiptVerifier`.

## Runtime authorization

`MajikLicenseRuntime` re-runs full verification for each entitlement query, assertion, and protected callback. It distinguishes:
- cryptographic/document validity (`valid`);
- lifecycle finalization (`finalized`);
- current authorization usability (`usable`);
- activation state (`activationStatus`).

An entitlement is exposed only when the current result is valid, finalized, and usable and the requested grant exists in the signed license for the authenticated subject. Subject-scoped requirements must agree with the host's verified `subjectId`. Quantity requirements are checked as finite, non-negative safe integers. `protect` invokes its callback only after verification and entitlement assertion succeed.

Do not cache a prior `VerificationResult` as permanent authorization. Re-run the check with a current host time and refreshed evidence when access is requested.

## Host responsibilities and current limitations

The SDK defines contracts; it does not provide production implementations for issuer trust, revocation, critical-extension policy, activation receipts/seat state, device registration, or durable challenge storage. Host context such as `now`, audience, subject, device fingerprint/count, app version, and region must be independently authenticated. These fields must not be trusted merely because a client supplies them.

The focused Rust suite is `tests/unit/verifier_runtime_phase8.rs`. It is initial grouped coverage, not complete TypeScript suite parity. The complete signature/tampering matrix, exact expiry-boundary matrix, all provider failure paths, revocation state matrix, activation combinations, runtime dynamic-options parity, and bidirectional TypeScript/Rust conformance remain part of verification and release-readiness work. Local formatting, strict Clippy, all-feature tests, and security review must pass before this phase can be considered complete or production-ready.
