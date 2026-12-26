# Rust API reference

This page describes the Rust-facing API. Exact definitions and signatures in the compiled crate are authoritative.

## Crate entry points

The package is named majik-license and the library crate is imported as majik_license.

~~~rust
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use majik_license::issuer::{IssueOptions, MajikLicenseIssuer, MajikLicenseIssuerV1Service};
use majik_license::runtime::MajikLicenseRuntime;
use majik_license::verifier::MajikLicenseVerifierV1Service;
~~~

| Module | Purpose |
|---|---|
| activation | Activation challenges, detached receipts, authority trust, key enrollment, and seat-state provider contracts. |
| adapters | First-party Majik Key and Majik Signature adapters and provider interfaces. |
| cli | Optional CLI handlers and provider server; available with the cli feature. |
| cli_core | CLI command model, file I/O, lifecycle dispatch, and provider boundaries. |
| core | Validated models, data types, limits, errors, secrets, codecs, and validation. |
| device | Trusted device registry and device-session proof workflows. |
| factory | MJKLIC V1 draft creation, parsing, and serialization. |
| format | MJKLIC document container encoding and decoding. |
| issuer | License issuance, recipient-response collection, and finalization. |
| majik_license | Version-aware SDK facade for protocol dispatch, model creation, and parsing. |
| protocol | Version descriptors, protocol handler contracts, dispatch, and V1 wire rules. |
| provisioning | Optional recipient-key provisioning and one-time recovery result. |
| recipient | Recipient-side pending-license acceptance. |
| revocation | Revocation status provider and signed relationship types. |
| runtime | Verified entitlement checks and protected callbacks. |
| serialization | Strict JSON serialization and codec contracts. |
| subject_enrollment | Issuance-time subject-key enrollment challenges and proofs. |
| subject_proof | Ongoing subject-session proof statements and state-provider contracts. |
| verifier | Full V1 verification and required-proof orchestration. |

## Models and factory

### MajikLicenseFactory

The factory validates drafts and documents before creating a model.

~~~rust
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory, SerializationFormat};

let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default())?;
let draft = factory.create_single_user_license_draft(&input_json)?;
let parsed_json = factory.parse_json(&json_text)?;
let parsed_cbor = factory.parse_cbor(&license_bytes)?;
let parsed_container = factory.parse(&license_bytes, SerializationFormat::Mjklic)?;
let bytes = factory.to_cbor(&parsed_cbor)?;
let text = factory.stringify_json(&parsed_json)?;
# Ok::<(), Box<dyn std::error::Error>>(())
~~~

| Method | Purpose |
|---|---|
| new(codecs) | Create a factory with selected JSON and CBOR codecs and default limits. |
| with_options(codecs, options) | Create a factory with application limits. Overrides may only make limits stricter than protocol ceilings. |
| create_draft(input) | Validate general V1 payload input and create an unsigned draft. |
| create_single_user_license_draft(input) | Accept a subject object and normalize it to a one-element subjects array. |
| create_multi_user_license_draft(input) | Require at least two entries in a subjects array. |
| create_perpetual_license_draft(input) | Require a validity object without expiresAt. |
| from_json(input) | Validate an already-decoded document object. |
| parse_json(text) | Strictly decode and validate JSON text. |
| parse_cbor(bytes) | Strictly decode and validate deterministic CBOR. |
| parse(bytes, format) | Parse bytes using an explicit representation. |
| to_cbor(license) | Encode a validated model as deterministic MJKLIC V1 CBOR. |
| stringify_json(license) | Encode a validated model as strict JSON text. |

The model type in core::model is also named MajikLicense. It exposes read-only accessors such as payload(), document(), is_finalized(), lifecycle_state(), has_entitlement(), entitlements(), and to_json(). MajikLicenseDraft is an immutable validated input; it is not signed and grants no rights.

### Version-aware root facade

The root re-export majik_license::MajikLicense is a different type: a protocol-aware SDK facade. Use MajikLicense::with_default_codecs() or MajikLicense::new(MajikLicenseOptions) when an integration needs version dispatch and handler registration. Its v1 field exposes explicit V1 draft construction and parsing.

The root facade does not issue signatures. Use the issuer service for signing and lifecycle operations.

## Issuer lifecycle

### MajikLicenseIssuerV1Service

The concrete synchronous V1 issuer receives:

- issuer_id and issuer_key_id, which must match the draft's issuer descriptor;
- signing_key, a shared local MajikKey handle;
- a factory and deterministic CBOR codec;
- a Majik Signature adapter for algorithm selection, signing, sealing, and attestation;
- allow_experimental, an explicit opt-in for experimental signature algorithms;
- an optional subject_enrollment_state_provider for issuance-time subject-key challenges.

Wrap the service in the small facade:

~~~rust
use std::sync::Arc;
use majik_license::issuer::{MajikLicenseIssuer, MajikLicenseIssuerV1Service, MajikLicenseIssuerPort};

let service = MajikLicenseIssuerV1Service::new(options)?;
let port: Arc<dyn MajikLicenseIssuerPort> = Arc::new(service);
let issuer = MajikLicenseIssuer::new(port);
# Ok::<(), Box<dyn std::error::Error>>(())
~~~

| Method | Purpose |
|---|---|
| issue(draft, options) | Sign a validated draft. Acceptance mode none finalizes immediately; other modes return a pending license. |
| create_subject_enrollment_challenge(draft, options) | Create a short-lived challenge for a subject key binding that must prove possession before issuance. |
| issue_with_generated_recipient_key(draft, options) | Run the host provisioning flow and return the license separately from a guarded one-time recovery handle. |
| collect_acceptance(current_pending, recipient_response) | Validate and add exactly one new eligible recipient acceptance to the current pending document. |
| finalize(pending) | Recheck the acceptance policy, seal the envelope, and create the detached finalization attestation. |

IssueOptions carries an optional SignatureAlgorithmPolicy and the subject-enrollment proof inputs required by the draft's key bindings.

### Recipient acceptance

MajikLicenseRecipientV1Service receives a factory, deterministic CBOR codec, Majik Signature adapter, and independent IssuerTrustProvider. Its accept(pending, options, key_provider) method verifies issuer trust and previous signatures before asking the recipient's local key provider to append one acceptance signature.

RecipientAcceptOptions binds subject_id, exact audience, and optional accepted_at time. The subject must exist in the signed license and the key provider's local binding must match the issuer-designated key.

## Cryptographic and host-provider interfaces

| Trait or adapter | Responsibility |
|---|---|
| MajikKeyProvider | Returns public subject-key bindings and signs through local key handles; it does not export private keys. |
| MajikKeyProviderAdapter | First-party adapter that resolves an authenticated subject to a shared MajikKey handle. |
| MajikSignatureAdapter | Resolves algorithm policy, signs and verifies envelopes and detached proofs, and seals/finalizes. |
| MajikSignatureV2Adapter | First-party Majik Signature V2 implementation; can be configured for signing or verification-only use. |
| IssuerTrustProvider | Resolves trusted issuer keys independently of document contents. |
| SubjectEnrollmentStateProvider | Issues and atomically consumes issuance-time subject enrollment challenges. |
| SubjectSessionProofStateProvider | Issues and consumes subject-session proof challenges. |
| DeviceKeyRegistryProvider | Resolves registered device keys and their exact required algorithms. |
| DeviceProofStateProvider | Issues and atomically consumes device-proof challenges. |
| ActivationReceiptVerifier | Verifies detached activation receipts and durable activation/seat state. |
| RevocationProvider | Resolves independently sourced, time-bounded revocation status. |
| CriticalExtensionEvaluator | Evaluates signed critical extensions in trusted verification context. |

Production challenge, replay, activation, and seat providers must use durable shared state and atomic transactions. Test-only in-memory providers are not production replay protection.

## Full verification

### MajikLicenseVerifierV1Service

The full verifier borrows its dependencies for its lifetime. Its options include a factory, deterministic CBOR codec, Majik Signature adapter, required independent IssuerTrustProvider, and optional activation, revocation, critical-extension, subject-session, and device providers.

LicenseVerificationInput accepts a validated license model, a V1 document, a JSON value, or CBOR bytes.

VerificationOptions supplies the request context: audience, authenticated subject, trusted current time, product version, region, device count/fingerprint, activation receipt, subject-session proof, and device proof. These values must come from trusted host state, not untrusted document metadata or client input alone.

verify_detailed(input, options) returns VerificationResult with separate valid, finalized, activation_status, and usable values, a structured check map, and issues. verify() is a convenience validity boolean. The MajikLicenseVerifier facade also offers verify_or_throw().

Do not confuse valid with usable. A valid, finalized document may still require activation or other runtime evidence.

## Runtime entitlement checks

MajikLicenseRuntime holds a validated license, a full verifier, and the host verification context. Its synchronous methods re-run verification before exposing a grant:

- has_entitlement(requirement) returns false unless the license is valid, finalized, usable, and grants the requested right.
- assert_entitlement(requirement) returns an error if verification, usability, subject, or entitlement checks fail.
- protect(requirement, operation) invokes the FnOnce callback only after the entitlement check succeeds.
- verify_detailed() and verify_or_throw() expose full verification outcomes.

This helper is defense in depth for application code. It cannot prevent a user from modifying a local client; valuable operations should also be authorized on a trusted server.

## Common models and data types

| Type | Meaning |
|---|---|
| LicensePayloadV1 | Issuer-signed claims, audience, subjects, entitlements, validity, and signed policy. |
| IssuerDescriptor / TrustedIssuerKey | Issuer identity in the document and an independent trusted public-key record. |
| LicenseSubject / SubjectContext | Recipient claims and authenticated host subject context. |
| EntitlementGrant / EntitlementRequirement | Rights included in a license and rights requested by an operation. |
| LicenseValidity | issuedAt, optional notBefore, and optional expiresAt. |
| RecipientAcceptancePolicy | none, all, or threshold acceptance rule. |
| LicenseActivationPolicyV1 | none or required; activation is separate from document finalization. |
| DeviceBindingPolicy | No device binding or a required registered-device key policy. |
| VerificationOptions | Trusted request context and detached evidence. |
| VerificationResult | Validity, finalization, activation, usability, checks, and issues. |
| LicenseLimits / LicenseLimitsOverrides | Parser and model bounds. Overrides cannot raise protocol hard ceilings. |
| SecretBytes / SecretString | Non-cloneable secret containers with redacted debug output and zeroization. |

## Errors

Public operations return typed errors or structured verification results. Common error types live under core::errors. Lifecycle operations expose LifecycleResult<T> and MajikLicenseLifecycleError. Invalid license input should be handled as an ordinary failure. Infrastructure/provider errors must not be silently treated as successful verification.

## Related documentation

- [Installation guide](INSTALLATION_GUIDE.md) — publisher and application walkthroughs.
- [CLI guide](CLI_README.md) — CLI usage and output rules.
- [CLI provider protocol](docs/CLI_PROVIDER_PROTOCOL.md) — external host-provider framing and operations.
- [Threat model](docs/THREAT_MODEL.md) — security assumptions and residual risks.
