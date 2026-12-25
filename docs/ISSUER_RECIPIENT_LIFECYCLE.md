# MJKLIC V1 issuer and recipient lifecycle

This document describes the Rust Phase 6 implementation boundary. It is an implementation guide, not a replacement for the TypeScript SDK or the normative MJKLIC specification.

**Status:** implementation added on \`feat/phase-6-issuer-recipient-lifecycle\`; local formatting, Clippy, all-feature Cargo tests, and complete source-suite parity are still pending. Do not treat this phase as release-ready.

## Lifecycle model

The issuer signs the canonical MJKLIC V1 payload using the \`MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN\` purpose. The resulting V2 envelope contains an issuer-authenticated policy commitment and an explicit signer allowlist.

- With \`acceptancePolicy: none\`, issuance proceeds directly to issuer sealing and a detached finalization attestation.
- With \`acceptancePolicy: all\` or \`threshold\`, issuance returns an unsealed pending license. Each designated subject may produce a response containing one additional acceptance signature.
- The issuer collects one new, previously absent recipient signature at a time. The response must preserve the exact issuer-signed payload and every previously collected signature record.
- The issuer finalizes only after the signed acceptance policy is satisfied. Finalization seals the envelope and signs the detached V1 finalization statement under \`MJKLIC_V1_FINALIZATION_DOMAIN\`.

The caller must retain the latest collected pending license as the collection base. Independent recipient responses can be collected against that base only when each response adds exactly one distinct, eligible acceptance record.

## Issuer API

The primary entry points are:

- \`MajikLicenseIssuerV1Service\` — concrete synchronous V1 implementation.
- \`MajikLicenseIssuerPort\` — replaceable issuer boundary.
- \`MajikLicenseIssuer\` — small facade over a configured port.
- \`IssueOptions\` — optional signature policy and subject-enrollment proof inputs.
- \`CreateSubjectEnrollmentChallengeOptions\` — creates a context-bound challenge for one draft subject/key binding.
- \`IssueWithGeneratedRecipientKeyOptions\` — explicit generated-key path with an injected provisioning provider.

\`MajikLicenseIssuerV1ServiceOptions\` requires the issuer ID, issuer key ID, host-resolved signing key, factory, deterministic-CBOR codec, Majik Signature adapter, experimental-algorithm policy, and an optional enrollment-state provider.

Before signing, the service verifies that the draft issuer ID, key ID, and signer fingerprint match the configured issuer identity. The algorithm set is resolved through the Majik Signature adapter and must be non-empty and unique. The issuer key must contain every selected signing keypair.

### Subject key binding at issuance

When a draft contains subject key bindings, issuance requires one fresh proof of possession for every binding. Caller-supplied \`enrolledAt\` or \`enrollmentProofId\` values cannot substitute for a proof.

The state provider is host-owned:

- \`issue_challenge\` stores and returns a unique challenge with a 32-byte nonce.
- \`consume_challenge\` must atomically bind the challenge to the complete issuer/license/audience/subject/key-set/algorithm context and proof digest.
- Re-consuming the exact same proof may return the original consumption result; a different proof for the same challenge must be rejected.

The SDK reconstructs the enrollment statement, maps the nonce to a CBOR byte string, verifies the detached signature under \`MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN\`, and only then consumes the state and adds issuer-generated enrollment provenance. The reusable statement and proof helpers live in \`subject_enrollment\`.

This is the narrow issuance-time proof-of-possession boundary needed by Phase 6. Broader subject-session, device, activation, and seat-reservation flows remain Phase 7 work.

## Recipient API and trust boundary

The recipient side exposes:

- \`MajikLicenseRecipientV1Service\` — concrete V1 acceptance implementation.
- \`MajikLicenseRecipientPort\` — replaceable recipient boundary.
- \`MajikLicenseRecipient\` — facade.
- \`RecipientAcceptOptions\` — subject ID, requested audience, and optional accepted-at timestamp.
- \`IssuerTrustProvider\` — host-owned lookup for the issuer key identified by the signed payload.

The recipient never takes issuer trust from the document itself. It resolves the issuer ID and key ID through \`IssuerTrustProvider\`, checks the returned signer identity and active status, checks trust validity dates, and builds the expected issuer signer descriptor from the independently trusted public keys. A trusted issuer record can contain additional algorithms; the recipient selects exactly one key for each algorithm used by the pending envelope.

Before appending an acceptance, the recipient verifies:

1. The license is pending, the requested audience is present, and the license is currently acceptable.
2. The V2 policy commitment is intact, the issuer signature is present exactly once, and the allowlist matches the independently trusted issuer plus the designated subject keys.
3. The issuer signature and every existing recipient acceptance signature verify against the canonical payload or acceptance statement and the appropriate purpose domain.
4. The local key provider resolves exactly one binding matching the designated subject fingerprint, and that descriptor is identical to the issuer-signed binding.

The recipient adapter output must preserve all prior signatures and add exactly one record for the selected subject. The service checks signer identity, algorithm set, timestamp, expiry, and the returned signature before constructing the response document.

## Collection and finalization

\`collect_acceptance(current_pending, recipient_response)\` rejects finalized documents, changed payloads, removed or altered prior signatures, unexpected signer identities, duplicate subject acceptance, and responses containing anything other than exactly one new signature.

\`finalize(pending)\` re-verifies the issuer and recipient records instead of trusting their presence or the document's pending/finalized marker. It checks:

- \`none\`: no recipient signature is present;
- \`all\`: every subject has a verified acceptance;
- \`threshold\`: the verified acceptance count reaches the signed threshold.

Finalization then seals the V2 envelope with the issuer key, computes the finalization statement digests from canonical payload and sealed-envelope bytes, and adds a detached issuer attestation. The issuer private key is required for issuer-side finalization; recipient verification uses the independently trusted public issuer key.

## Generated recipient keys and recovery material

Generated-key issuance is an explicit opt-in path and requires a \`RecipientKeyProvisioningProvider\`. The current API restricts it to one matching subject, acceptance mode \`none\`, and subject-proof policy omitted or \`none\`.

The provisioner returns a public key binding, a non-exporting enrollment signing capability, and a separate \`RecipientRecoveryMaterial\` handle. The issuer creates and consumes the same context-bound enrollment challenge used by ordinary key-bound drafts, so the generated key must prove possession before it is included in the signed payload.

The resulting \`GeneratedRecipientKeyIssueResult\` separates:

- the finalized license, which contains the public key binding and issuer-generated enrollment provenance;
- the public binding for host-side reference; and
- \`OneTimeRecipientProvisioningMaterial\`, a non-cloneable, non-serializable handle for recovery material.

Call \`take_recovery_material()\` at most once. Store the returned \`SecretString\` through an appropriate host secret-management workflow; do not log it, serialize it, or place it in a license document. The wrapper disposes the provider-owned handle on drop or failure. Provider error strings are not reflected in public lifecycle error messages.

## Security and scope notes

- Protocol-purpose domains are exact UTF-8 strings including their terminal NUL byte.
- Signer descriptors are derived from independently trusted or issuer-designated public key bindings; a signer fingerprint alone is not a trust decision.
- Subject acceptance bindings must contain exactly the selected issuer algorithm set and canonical unpadded Base64url public keys.
- Provider implementations are security boundaries. The SDK cannot make an in-memory challenge store durable or make a non-atomic provider consume operation atomic.
- The issuer and recipient services are synchronous and do not introduce an async runtime.
- This phase does not implement independent verification, revocation policy, subject sessions, device sessions, activation receipts, activation state, or seat reservations. Those remain later phases.

## Current Rust coverage

\`tests/unit/issuer_recipient_lifecycle.rs\` currently covers issuer-only immediate finalization, an enrollment-to-recipient-acceptance-to-collection-to-finalization round trip, and generated-key issuance with one-time recovery retrieval/disposal.

These tests are an initial integration slice, not complete parity for TypeScript suites 19, 20, and 28. Threshold/multi-subject response merging, additional tampering and trust matrices, provider failure/disposal paths, concurrency/stale-response cases, and full E2E verification remain to be ported. Run the formatting, Clippy, and all-feature Cargo gates locally before relying on this implementation.
