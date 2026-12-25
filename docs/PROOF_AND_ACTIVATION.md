# MJKLIC V1 Proofs and Activation

This document describes the Phase 7 Rust implementation for subject-session proof,
registered-device proof, activation-time recipient-key enrollment, and detached
activation receipts.

Phase 7 builds proof and activation primitives around a license that has already
been parsed, finalized, and independently verified by its host application. It does
not replace the complete Phase 8 license verifier, issuer trust evaluation,
revocation evaluation, critical-extension policy, or entitlement/runtime gating.

## Design boundaries

The Rust SDK defines the protocol statements, canonical wire encoders, validation
rules, cryptographic adapter calls, and host-provider contracts. The host owns
durable state, concurrency control, secure random generation, device registration,
activation authority trust, and seat inventory. No service treats a key or authority
embedded in an untrusted document or receipt as trusted by itself.

Challenge providers must use cryptographically secure random 32-byte nonces, persist
the exact license/subject/audience/key/algorithm context, and atomically consume a
challenge. Implementations must make repeated consumption idempotent only for the
same proof or activation identity and reject a different proof using a consumed
challenge. Activation providers must reserve seats and commit/release reservations
transactionally using durable storage and uniqueness constraints. Process-local
mutexes are not sufficient for multi-instance deployments.

The services are synchronous and do not require an async runtime. Host adapters may
wrap synchronous or asynchronous infrastructure outside the SDK.

## Subject-session proof

The public contracts live in `core::types::subject_proof`; proof orchestration is
in `subject_proof`.

A session challenge is issued only for a finalized license whose signed
`subjectProofPolicy` requires `session`. The challenge request binds the exact
finalized license digest, canonical payload digest, issuer identity, subject,
audience, issuer-enrolled subject-key fingerprint, the exact issuer-required
algorithm set, and the signed maximum proof age.

The signed statement uses purpose `prove-license-session` and the
`MJKLIC_V1_SUBJECT_SESSION_DOMAIN` domain. The nonce is encoded as a CBOR byte
string. The statement binds the protocol tuple, exact license and payload digests,
issuer and key IDs, subject, audience, enrolled key, required algorithms, challenge
ID/nonce/timestamps, and proof timestamp.

Proof creation uses a `SubjectSessionSigningProvider` so private material stays in
the host's local key boundary. Verification re-resolves the exact enrolled public
binding from the license, resolves the exact algorithm set, checks the challenge
and proof age, verifies the detached Majik Signature V2 record, and only then calls
`SubjectSessionProofStateProvider::consume_challenge`. State-provider outcomes
distinguish first consumption, exact idempotent retry, missing/expired challenge,
binding mismatch, and replay.

## Registered-device proof

The registered-device contracts and service live in `core::types::device` and
`device`.

A device proof is required only when the signed `deviceBindingPolicy` selects
`registered-key` with `required: true`. The requested fingerprint must satisfy
the issuer-signed optional allowlist and must resolve through an independent
`DeviceKeyRegistryProvider`. The registry record supplies the active device ID,
signer identity, complete public descriptors, and exact required algorithm set.
A fingerprint alone is never accepted as proof.

The detached statement uses purpose `prove-license-device-session` and
`MJKLIC_V1_DEVICE_SESSION_DOMAIN`. It binds the exact finalized document and
payload digests, issuer, subject, audience, registry device ID and signer, public
key-set digest, fingerprint, algorithm set, challenge ID/nonce/timestamps, and
proof timestamp. Challenge lifetimes are limited to five minutes.

Verification re-resolves the registry entry, verifies the full required detached
signature against that independent descriptor, and consumes state only after
cryptographic success. A retired or revoked device record is not accepted.
The host registry and state provider must reject changed-proof replay and permit
exact-proof idempotency only when they can prove the consumed request is identical.

## Combined proof requirements

`verifier::create_required_proof_challenges_v1` prepares every challenge required
by a finalized license. When both session and registered-device policies apply, it
returns both challenges. The single-purpose challenge functions deliberately reject
use when the other proof class is also required.

`verifier::verify_required_proofs_v1` requires every proof class selected by the
signed license. A subject-session proof cannot satisfy device policy, and a device
proof cannot satisfy subject-session policy. Supplying an unneeded proof is also
rejected rather than silently ignored.

The composition helpers assume the caller has already independently verified the
license. Full trust and license verification integration remains in Phase 8.

## Activation-time first-key enrollment

Activation challenge and proof contracts live in `core::types::activation`;
first-time enrollment lives in `activation::enrollment`.

The host selects `pre-enrolled` or `first-time` enrollment from trusted state,
never from receipt-controlled input. First-time enrollment is limited to a finalized
license with activation required, acceptance mode `none`, no ongoing subject proof
policy, and a subject with no previously bound recipient keys.

The candidate public-key descriptor set is validated, sorted, and hashed as
canonical deterministic CBOR. The activation challenge provider persists the
license digest, issuer, subject, candidate fingerprint, candidate key-set digest,
algorithm set, activation authority, optional device context/scope, nonce, expiry,
and seat reservation. First-time challenges require a 32-byte nonce and are capped
at five minutes.

The candidate key signs a transient statement using
`MJKLIC_V1_ACTIVATION_ENROLLMENT_DOMAIN`. The statement binds the exact finalized
license digest, issuer, activation authority, subject, candidate fingerprint,
public-key-set digest, algorithm set, challenge ID/nonce/timestamps, and proof
timestamp. The proof is checked against the exact challenge retrieved from durable
activation state. This proof is transient and is not added to the license or
activation receipt; the activation authority issues a receipt only after the host
has accepted the proof.

## Detached activation receipts

The receipt model, independent trust provider, state provider, parser, and verifier
live in `core::types::activation` and `activation::receipt`.

The V1 receipt format is `MJKLIC-ACTIVATION-RECEIPT`. Its signed statement uses
purpose `activate-license` and `MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN`. It binds the
exact finalized license-byte digest, issuer, independently identified activation
authority, subject, recipient public-key binding and fingerprint, activation
authority algorithm set, challenge and activation IDs, activation time, and
optional receipt expiry, seat reference, scope, and device-key fingerprint.

The strict parser rejects unknown or missing statement fields, unsupported versions
and purposes, malformed timestamps, duplicate algorithms, malformed key descriptors,
non-canonical Base64url public keys, and malformed signature objects. The CBOR wire
mapper converts only the schema-defined recipient public-key `publicKey` fields to
byte strings; it does not heuristically convert other strings.

`MajikLicenseActivationReceiptVerifierV1` resolves authority keys through
`ActivationAuthorityTrustProvider`. It does not trust keys supplied by the receipt.
It enforces authority identity and status, optional issuer allowlists, not-before,
expiry, retirement, and revocation. A retired key may validate only a receipt
created before its retirement instant. The authority's algorithm set is resolved
independently from the recipient binding's algorithm set; the trusted authority may
publish additional keys not used by a particular receipt.

The verifier checks exact license, issuer, subject, recipient-key, and device-key
context, verifies the detached authority signature, and only then calls
`ActivationStateProvider::consume_challenge`. That provider atomically validates
the persisted challenge and seat reservation and commits activation. Exact active
receipt retries may be reported as `AlreadyActive`; mismatched, replayed, expired,
conflicting, or over-limit activations fail closed.

## Public API modules

- `core::types::subject_proof` — session challenge, proof, statement, and state-provider contracts.
- `subject_proof` — canonical session statement encoding, challenge issue, proof creation, and proof verification.
- `core::types::device` / `device` — independent registry, device challenge, local signing, and detached verification.
- `core::types::activation` / `activation` — activation authority trust, challenge/seat state, first-time enrollment, receipt parsing, and verification.
- `protocol::v1::activation_receipt` — deterministic CBOR wire conversion and encoding for activation receipt/enrollment statements.
- `verifier` — composition of multiple required subject/device proof classes.

## Verification status

Phase 7 implementation and focused Rust tests are added in the current branch.
Local `cargo fmt`, Clippy, and all-feature test results have not yet been recorded.
The focused tests are not a claim that every TypeScript Vitest case has been ported;
the remaining parity work is tracked in `tests/TEST_PARITY.md`.
