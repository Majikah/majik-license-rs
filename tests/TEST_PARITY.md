# TypeScript Vitest → Rust Test Parity

This is the authoritative one-to-one suite migration register. Source suites are under test/ in Majikah/majik-license. Rust counterparts use tests/ and snake_case filenames. The Rust implementation must port every scenario and assertion, not just preserve suite names.

A suite is complete only when every source case is represented, the Rust assertion matches the source behavior, and the relevant test command passes. Test helper fixtures do not count as replacements for behavior tests.

## Suite mapping

| # | TypeScript source suite | Rust target |
|---:|---|---|
| 1 | test/cli/lifecycle.test.ts | tests/cli/lifecycle.rs |
| 2 | test/cli/program.test.ts | tests/cli/program.rs |
| 3 | test/cli/provider.test.ts | tests/cli/provider.rs |
| 4 | test/cli/verification.test.ts | tests/cli/verification.rs |
| 5 | test/e2e/lifecycle.test.ts | tests/e2e/lifecycle.rs |
| 6 | test/fuzz/parser-mutation.test.ts | tests/fuzz/parser_mutation.rs |
| 7 | test/type-contracts.test.ts | tests/type_contracts.rs |
| 8 | test/unit/activation-enrollment.test.ts | tests/unit/activation_enrollment.rs |
| 9 | test/unit/activation-receipt-verifier-v1.test.ts | tests/unit/activation_receipt_verifier_v1.rs |
| 10 | test/unit/cbor-container.test.ts | tests/unit/cbor_container.rs |
| 11 | test/unit/cbor-x-codec.test.ts | tests/unit/cbor_x_codec.rs |
| 12 | test/unit/core-utils.test.ts | tests/unit/core_utils.rs |
| 13 | test/unit/crypto-adapters.test.ts | tests/unit/crypto_adapters.rs |
| 14 | test/unit/device-proof.test.ts | tests/unit/device_proof.rs |
| 15 | test/unit/document-serialization.test.ts | tests/unit/document_serialization.rs |
| 16 | test/unit/document-validator.test.ts | tests/unit/document_validator.rs |
| 17 | test/unit/errors.test.ts | tests/unit/errors.rs |
| 18 | test/unit/factory.test.ts | tests/unit/factory.rs |
| 19 | test/unit/issuer-lifecycle-v1.test.ts | tests/unit/issuer_recipient_lifecycle.rs |
| 20 | test/unit/issuer-recipient.test.ts | tests/unit/issuer_recipient_lifecycle.rs |
| 21 | test/unit/license-metadata.test.ts | tests/unit/license_metadata.rs |
| 22 | test/unit/lifecycle-type-safety.test.ts | tests/unit/lifecycle_type_safety.rs |
| 23 | test/unit/limits.test.ts | tests/unit/limits.rs |
| 24 | test/unit/payload-validator.test.ts | tests/unit/payload_validator.rs |
| 25 | test/unit/phase6-conformance-vectors.test.ts | tests/unit/phase6_conformance_vectors.rs |
| 26 | test/unit/phase6-parser-hardening.test.ts | tests/unit/phase6_parser_hardening.rs |
| 27 | test/unit/protocol-dispatch.test.ts | tests/unit/protocol_dispatch.rs |
| 28 | test/unit/recipient-lifecycle-v1.test.ts | tests/unit/issuer_recipient_lifecycle.rs |
| 29 | test/unit/root-orchestrator.test.ts | tests/unit/root_orchestrator.rs |
| 30 | test/unit/strict-json-codec.test.ts | tests/unit/strict_json_codec.rs |
| 31 | test/unit/subject-enrollment.test.ts | tests/unit/subject_enrollment.rs |
| 32 | test/unit/subject-session-proof.test.ts | tests/unit/subject_session_proof.rs |
| 33 | test/unit/v1-wire.test.ts | tests/unit/v1_wire.rs |
| 34 | test/unit/verifier-activation.integration.test.ts | tests/unit/verifier_activation_integration.rs |
| 35 | test/unit/verifier-runtime.test.ts | tests/unit/verifier_runtime.rs |
| 36 | test/unit/verifier-v1.test.ts | tests/unit/verifier_v1.rs |

## Source case inventory

The names below are the source Vitest case descriptions observed in the TypeScript repository. The Rust port may use idiomatic snake_case test functions, but each case must remain independently identifiable in review.

### CLI lifecycle — suite 1
- delegates issue, accept, collect, and finalize to the SDK facades and persists CBOR output
- rejects incomplete issuer and recipient resolver facades
- does not overwrite an existing license output

### CLI program — suite 2
- dispatches draft validation through an injectable operation
- exposes the full issuer/recipient lifecycle command surface
- requires audience and independent trust for acceptance, and issuer context for collection
- dispatches inspect, verify and entitlement commands
- inspects a real .mjklic file without implying cryptographic verification
- rejects missing input files and malformed license containers
- distinguishes unconfigured lifecycle providers from unconfigured verifier providers
- exposes help and version without executing a license operation

### CLI provider — suite 3
- loads a host module that creates the full CLI handler set
- rejects a provider module that omits required command handlers
- rejects provider exports whose command properties are not functions
- uses safe defaults when no provider module is configured

### CLI verification — suite 4
- verifies a parsed license with an independently resolved verifier
- lists entitlements only after the runtime reports a usable verified license
- does not expose entitlements while activation is required
- rejects malformed detached activation receipt JSON before verification
- fails closed when the host has not configured a verifier resolver

### Rust Phase 9 CLI implementation — review and execution pending

Rust integration target: `tests/cli.rs`, enabled only by the `cli` Cargo feature.

- `tests/cli/program.rs`: exercises the command tree and handler dispatch, required audience/trust/issuer options, help/version behavior, default draft validation and structural inspection, unverified inspection status, and separate lifecycle-provider/verifier configuration errors.
- `tests/cli/lifecycle.rs`: exercises issuer/recipient delegation, CBOR output persistence, host resolver failure propagation, and exclusive output creation.
- `tests/cli/provider.rs`: exercises versioned provider handshake validation, missing/duplicate handler rejection, safe defaults, executable startup, and one provider operation.
- `tests/cli/verification.rs`: exercises independent verifier resolution, activation receipt parsing before verifier invocation, usable-entitlement gating, and failure when no verifier is configured.

The Rust provider boundary is intentionally adapted from the TypeScript ESM loader. The Rust CLI cannot safely cast arbitrary dynamic-library exports into Rust trait objects, so it uses a versioned `MJKLIC-CLI-PROVIDER` subprocess protocol. The in-process `MajikLicenseCliHandlers` and dependency traits remain available for embedded hosts. Suite 3's JavaScript-specific invalid-export-shape scenario is represented by Rust handshake validation for a complete, duplicate-free set of named operations; it is not claimed to be a byte-for-byte ESM module-loader test.

These are grouped initial counterparts, not proof of complete suite parity. The CLI target has not yet been run locally; every source scenario and Cargo gate must be reviewed before marking suites 1–4 complete.

### End-to-end lifecycle — suite 5
- runs draft → issue → recipient acceptance → collection → finalization → CBOR/JSON round-trips → verification → runtime
- enforces only the feature entitlements explicitly granted by the publisher
- enforces publisher-signed application-version and device-count constraints
- automatically finalizes an issuer-only license and keeps its JSON/CBOR identity
- keeps pending licenses unusable and never executes a protected callback
- rejects an untrusted issuer, mismatched audience/subject, and payload tampering
- enforces the expiration boundary at not-expired and exactly-expired times
- rejects wrong-recipient acceptance and prevents changed or replayed responses from being collected

### Parser mutation — suite 6
- rejects malformed CBOR safely and only accepts byte-identical canonical mutations
- rejects malformed JSON safely and requires every accepted mutation to normalize and round-trip

**Rust adversarial regression baseline (PR #17):** `tests/fuzz.rs` covers truncated CBOR prefixes, single-bit mutations, trailing items, deterministic pseudo-random CBOR, malformed/escaped/duplicate/prototype-sensitive JSON, JSON mutations, and over-limit documents. Each case is checked for parser panics; accepted CBOR must re-encode identically and accepted JSON must round-trip. This is deterministic regression coverage, not a sustained coverage-guided fuzz campaign or completion of all TypeScript suite-6 assertions.

### Public API type contracts — suite 7
- exports the concrete Phase 2 codecs from the package root
- exposes MajikLicense as the protocol-aware package root orchestrator
- keeps draft construction and issuer/recipient/verifier operations accurately typed
- exposes activation as a separate required V1 policy
- keeps generated-recipient-key provisioning separate from ordinary key providers
- includes the required activation choice in CLI draft validation summaries
- exposes detached activation receipt and lifecycle result contracts
- exposes a parser that narrows untrusted activation receipt input
- publishes deliberate CLI handler, provider-module, and result contracts
- exposes the V1 subject-key enrollment API and provider contracts
- keeps callback wrappers asynchronous and type preserving
- uses a discriminated acceptance policy union

### Activation enrollment — suite 8
- computes a stable digest for the complete sorted public-key descriptor set
- changes the digest when any public descriptor changes
- rejects empty, duplicate-algorithm, and non-canonical key sets

### Activation receipt verifier — suite 9
- parses, detaches, and freezes untrusted activation receipt JSON
- maps only schema-defined recipient public-key fields to CBOR byte strings
- verifies a receipt using independently trusted authority keys and canonical statement bytes
- consumes the matching challenge only after the authority signature verifies
- treats verification of the exact same active receipt as idempotent
- rejects activation when durable state reports each rejected state outcome
- rejects malformed results from the activation state provider
- fails closed when durable activation state is unavailable
- rejects an authority that is not in the independent trust provider
- rejects a statement modified after the authority signed it
- binds the receipt to the exact license digest, issuer, subject, and pre-enrolled recipient key
- rejects receipts that self-assert a device fingerprint without a trusted local device context
- accepts a device-bound receipt only when the host supplies the matching local key fingerprint
- rejects activation when the finalized license itself is outside its validity window
- enforces license and receipt time windows
- allows a retired authority only for receipts signed before its retirement time
- keeps the activation authority algorithm set independent from the recipient binding algorithm set
- rejects revoked activation authorities
- restricts directly trusted authority entries to explicitly allowed issuer IDs
- rejects activation signature data with inherited properties before cryptographic verification

### CBOR container — suite 10
- routes encoding and decoding through the deterministic-CBOR port
- rejects empty and oversized input before CBOR decoding
- rejects every truncated prefix and concatenated documents at the container boundary

### Deterministic CBOR codec — suite 11
- round-trips the MJKLIC CBOR data model, including public byte strings
- produces byte-identical output independent of JavaScript object insertion order
- uses text-only map keys and preferred bytewise key ordering
- matches independent RFC 8949 core-deterministic encoding vectors
- rejects duplicate keys before decoder map collapse
- accepts safe-integer endpoints and rejects out-of-range negative CBOR integers
- rejects floats, unsupported values, prototype keys and malformed Unicode on encode
- applies configured byte, depth and node limits before accepting data

### Core utilities — suite 12
- validates and returns canonical string values
- rejects explicit undefined record properties
- encodes and decodes canonical unpadded Base64url
- rejects non-canonical and malformed Base64url
- sorts and compares string sets with explicit duplicate handling
- rejects circular values during stable serialization
- rejects non-JSON values and unsafe object or array structures
- serializes nested JSON objects with stable key ordering
- builds trusted signer descriptors and preserves caller key-length limits
- builds subject signer descriptors using the exact issuer algorithm set
- normalizes signer descriptors and compares signer sets independent of order
- maps and compares normalized license digests
- compares dotted numeric versions without precision loss
- builds and parses validated V1 payloads
- creates an immutable draft through the existing validator
- creates and parses an immutable V1 document model
- inspects pending and finalized documents without asserting verification

### Crypto adapters — suite 13
- validates, detaches, and freezes Majik Signature JSON values
- converts external SDK data to bounded CBOR values without retaining mutable byte arrays
- publishes only the configured public keys and signs local proof bytes without exporting secrets
- rejects key fingerprint substitution and incomplete local key availability
- creates a V2 issuer policy, appends a purpose-specific recipient record, and verifies each record separately
- rejects hybrid issuer or recipient records after any required signature component is stripped
- supports an issuer-selected non-default signature profile
- signs the detached finalization statement with the exact selected algorithm set
- rejects cross-purpose reuse across issuer, acceptance, finalization, and activation domains
- rejects a foreign-protocol signature when the same bytes are verified as an MJKLIC payload
- requires explicit experimental-algorithm opt-in and refuses an unlisted signer

### Device proof — suite 14
- prepares a device challenge and verifies a full-algorithm device signature
- fails closed when only a device fingerprint is supplied
- rejects a detached proof signed by a key other than the trusted registration
- rejects a partial hybrid signature before consuming the challenge
- rejects fingerprints outside the issuer-signed allowlist
- rejects state-provider challenges longer than the five-minute V1 ceiling
- rejects stale device proofs before challenge consumption
- rejects malformed nonces before consulting replay state
- rejects a changed proof that reuses an already consumed device challenge
- allows exact-proof idempotency only through the state provider
- prepares both independent challenges when session and device proof are required
- does not allow subject-session proof alone to satisfy registered-device policy
- does not allow device proof alone to satisfy subject-session policy
- does not allow a single-purpose challenge helper to bypass the other required proof
- fails closed when durable device challenge state is unavailable
- fails closed when the trusted device registry is unavailable

### Document serialization — suite 15
- round-trips the byte-oriented V1 wire document through root, factory and container APIs
- keeps strict JSON interchange normalized while CBOR uses schema-defined byte strings
- rejects an envelope algorithm list that does not match its signature records
- rejects secret-bearing documents before model serialization

### Document validator — suite 16
- validates the MJKLIC V1 outer document and V2 envelope version separately
- accepts optional outer display metadata and snapshots it separately from the payload
- rejects invalid outer display metadata without weakening the document boundary
- requires the mandatory issuer signature record even while a license is pending
- rejects unsupported protocol, container and signature-envelope versions
- bounds total signature records, including the mandatory issuer record, before cryptographic verification
- rejects secret-bearing fields even when nested in proof data
- bounds recursive scans by node count and nesting depth
- rejects mismatched finalization license context
- clones and freezes nested signature-envelope data

### Errors — suite 17
- preserves stable code/category and subclass identity
- preserves causes without exposing them in public context
- verification errors retain the detailed verification result

### Factory — suite 18
- creates validated unsigned drafts through the shared static factory boundary
- parses a normalized document into an immutable MajikLicense
- resolves effective subject entitlements as the additive common-plus-subject union
- enforces strict JSON codec options and parses JSON text
- enforces strict deterministic-CBOR options during parsing
- requires an explicit supported binary format
- rejects empty and oversized byte input before decoding
- serializes and parses the V1 wire representation through the factory
- rejects missing codec implementations as configuration errors
- never creates a license from an unvalidated document bypass
- preserves typed validation errors when parsing JSON

### Issuer lifecycle V1 — suite 19
- issues and immediately finalizes an issuer-only license
- carries draft display metadata into finalization without changing authenticated data
- issues a pending acceptance-enabled license, merges one verified recipient response, and finalizes
- refuses premature finalization and duplicate collection
- keeps provider-defined recovery material outside the license and finalizes the generated binding
- rejects a draft whose issuer identity does not match the configured signing identity
- rejects a recipient response that changes the issuer-signed payload
- rejects recipient responses with mismatched subject, purpose, license, or payload context
- rejects a conflicting acceptance from the same stale pending base
- rejects a recipient response whose acceptance signer is not in the issuer allowlist

### Issuer and recipient facades — suite 20
- accepts only a validated MajikLicenseDraft
- requires subject proof policy to be none or omitted for generated-key provisioning
- only provisions a single subject when recipient acceptance is disabled
- returns a finalized license and a separate one-time recovery handle
- disposes provisioning material if the issuer port returns an unfinalized license
- rejects a final license that does not bind the provisioned public key
- rejects a recovery handle that exposes generic serialization
- disposes an empty recovery-material result and does not permit a retry
- disposes the handle when the provider fails while revealing provider recovery material
- rejects additional enumerable provider data on the recovery handle
- rejects collection into finalized licenses or finalized recipient responses
- rejects recipient responses for another license ID
- refuses acceptance when the signed policy is none
- requires the subject to have an issuer-designated acceptance binding
- delegates an eligible acceptance to the local key provider port
- refuses to append acceptance to a finalized license

### License metadata — suite 21
- supports required and optional application-defined generic fields
- requires core display objects and names while keeping platform optional
- validates bounded HTTP(S) URLs without credentials or other schemes
- rejects unsafe JSON values, malformed Unicode, and secret-bearing custom keys
- rejects accessors, explicit undefined, and sparse custom arrays where representable by the Rust input contract
- enforces aggregate metadata depth, node, extension, and byte limits
- deeply clones and freezes caller-owned metadata by ownership rather than shared mutable references
- keeps draft metadata outside the payload and supports immutable replacement/removal
- round-trips outer metadata through JSON and deterministic CBOR only
- replaces or removes document metadata without changing payload, proofs, or canonical payload bytes
- continues accepting legacy documents that omit metadata

### Lifecycle type safety — suite 22
- maps configured registry identifiers to Majik Key IDs without changing their order
- rejects empty, duplicate, and unregistered signature algorithm identifiers

### Limits — suite 23
- uses protocol hard ceilings by default
- allows applications to configure stricter values
- does not allow applications to raise a protocol hard ceiling
- rejects zero, negative and non-integer limits
- rejects unknown limit names
- returns an immutable resolved limit object

### Payload validator — suite 24
- accepts a minimal provider-neutral single-subject license payload
- rejects duplicate subjects and audiences
- rejects unsupported schema identifiers, schema versions and unknown fields
- requires an explicit, supported activation policy
- keeps subject proof policy separate from activation policy
- enforces additive entitlement scopes and rejects name collisions
- requires exactly one embedded public key binding for enrollment and session proof policies
- rejects invalid and non-increasing validity timestamps
- enforces threshold bounds
- requires unique, issuer-enrolled acceptance bindings for all/threshold
- does not confuse a subject ID equal to license with the license scope
- rejects overlapping license-scoped and subject-scoped entitlement names
- rejects non-safe-integer numeric extension values
- rejects accessor, non-enumerable, inherited and custom-array properties where representable by the Rust input contract
- enforces caller-configured string byte bounds for metadata
- rejects self-referential license relationships and duplicate targets
- returns a detached, deeply owned domain graph

### Phase 6 conformance vectors — suite 25
- matches every versioned RFC 8949 core-deterministic CBOR byte vector
- matches every purpose domain and exact domain-plus-payload byte vector

### Phase 6 parser hardening — suite 26
- differentially round-trips a seeded JSON/CBOR value corpus
- mutates deterministic CBOR samples and accepts only canonical, re-encodable results
- mutates strict JSON samples and requires accepted values to survive normalized re-encoding
- accepts exact resource ceilings and rejects the first byte, string, depth, or node overrun
- bounds parser fuzz inputs to a deterministic small corpus

### Protocol dispatcher — suite 27
- dispatches only to the handler for the declared version tuple
- fails closed for unknown protocol versions
- rejects unsupported schema/container versions without fallback
- snapshots supported-version declarations so caller mutation cannot change dispatch
- rejects duplicate handler registrations

### Recipient lifecycle V1 — suite 28
- verifies the trusted issuer and returns a recipient acceptance response
- preserves issuer display metadata through recipient acceptance, collection, and finalization
- rejects an issuer that is not independently trusted
- rejects a trust record with a different issuer signer identity
- rejects retired or revoked issuer keys for a new acceptance operation
- verifies a previously accepted recipient before appending a second subject response
- merges independent recipient responses from the same pending base and finalizes at threshold
- rejects a license issued for a different application audience
- rejects a mutated issuer-signed payload before signing
- requires the local provider binding to match the issuer-designated subject key
- refuses to accept the same pending license twice for one subject
- does not allow an adapter for one subject to sign as another requested subject
- rejects an acceptance timestamp before license issuance
- rejects a recipient acceptance timestamp outside license validity

### Root orchestrator — suite 29
- declares V1 as the current default and registers the explicit V1 facade
- detects the explicit protocol, payload-schema and container version tuple
- does not accept a document extra protocolDescriptor field as trusted model metadata
- accepts an already materialized V1 model for version inspection
- routes parsed JSON documents through their registered model factory
- parses JSON text and auto-dispatches after strict decoding
- decodes CBOR once, then dispatches using the decoded version tuple
- auto-selects the representation in deserialize without guessing from document contents
- fails closed for unknown protocols and unsupported schema/container versions
- does not invoke another protocol when a declared tuple is invalid
- supports registering a future protocol without changing V1 dispatch
- rejects a handler that returns a model with a different version tuple
- rejects missing, unsafe and accessor-backed version declarations before dispatch
- creates a validated single-user draft from explicit claims
- creates a multi-user draft for two or more distinct subjects
- creates perpetual drafts without an expiry timestamp
- rejects an expiry timestamp on a perpetual profile
- creates and issues a single-user license through the configured issuer facade
- rejects accessor-backed profile options without executing their getters
- fails closed when an issue shortcut is used without an issuer facade

### Strict JSON codec — suite 30
- round-trips JSON-compatible values with safe integer numbers
- rejects duplicate keys at every nesting depth, including escaped key spellings
- rejects prototype-sensitive keys before creating ordinary object properties
- normalizes negative zero to the single canonical integer zero
- rejects non-safe-integer numeric values and malformed number syntax
- rejects unpaired UTF-16 surrogates, including escaped surrogates
- rejects trailing data and invalid JSON strings
- enforces document, string, nesting and aggregate node limits
- rejects unsupported JavaScript values during JSON serialization

### Subject enrollment — suite 31
- issues only after verifying a complete fresh proof and records issuer-generated provenance
- fails closed when a key-bound draft is issued without an enrollment provider
- fails closed when the trusted challenge-state provider throws during consumption
- fails closed when enrollment state exists but a key-bound draft has no proof
- rejects a detached proof signed by a key other than the proposed binding
- rejects a partial hybrid enrollment signature before consuming the challenge
- rejects a state-provider challenge longer than the five-minute V1 ceiling
- rejects a valid proof when the draft license context changes
- rejects malformed nonces before consuming enrollment state
- does not allow caller-supplied enrollment provenance to bypass key proof
- rejects changed-proof replay while allowing the exact same proof retry
- requires proof for every key binding in a multi-subject draft
- allows issuer-only issuance without enrollment state when the draft has no subject keys

### Subject session proof — suite 32
- issues a context-bound challenge and verifies a full-algorithm detached proof
- fails closed when the session proof is missing
- rejects a partial hybrid signature before consuming the challenge
- rejects a different proof that attempts to reuse a consumed challenge
- enforces the V1 hard ceiling for signed session proof age
- rejects a detached proof made by a key other than the issuer-bound subject key
- rejects a challenge with a malformed nonce
- rejects proof replayed under a different requested audience
- rejects expired challenges before consulting replay state
- requires a configured durable challenge-state provider before challenge issuance

### V1 wire — suite 33
- constructs detached CBOR values without trusting broad domain assertions
- maps only subject public-key fields to byte strings and leaves metadata text intact
- round-trips complete V1 document, V2 envelope, finalization signature and digest byte fields
- round-trips Base64url characters that require URL-safe substitutions
- rejects non-canonical Base64url public-key values
- maps equivalent JSON and object payloads to identical canonical signed bytes
- rejects secret-bearing document data before producing a binary representation
- canonicalizes signed V1 payload bytes using CBOR byte strings for public keys

### Verifier activation integration — suite 34
- serializes concurrent challenge reservations and idempotent activation commits in the provider contract
- keeps activation receipts isolated between subjects on the same multi-subject license
- supports activation-time first-key enrollment for a keyless subject with authority-verified proof
- makes a finalized activation-required license usable only after trusted receipt verification

### Verifier runtime — suite 35
- exposes detailed, boolean, and throwing verification consistently
- rejects structurally pending licenses without delegating to a verifier port
- reports required activation separately for a pending license
- throws a typed error only when the detailed result is invalid
- verifies before reporting license or subject entitlements
- distinguishes verified-but-not-activated licenses and blocks entitlement use
- fails closed when license verification fails
- rejects malformed entitlement quantities and missing runtime dependencies
- preserves callback arguments/results through the protect wrapper
- refreshes short-lived verification evidence on every entitlement and protected-call check
- rejects a malformed dynamic verification-options provider result
- throws policy error for missing entitlements

### Verifier V1 — suite 36
- verifies the issuer signature, V2 seal, and detached finalization attestation
- keeps verifier and authorization results unchanged when display metadata is edited or removed
- rejects changes to each major issuer-signed payload claim
- rejects subject identity and subject-proof policy changes after issuance
- never trusts issuer key material supplied only by the license
- rejects a trust record whose signer identity differs from the signed issuer descriptor
- rejects issuer identity, key-ID, signer-ID, and trusted public-key substitution
- rejects a publisher license used under another publisher trust and cross-publisher payload injection
- rejects a revoked issuer signing key
- rejects an issuer key whose notBefore is later than the license issuance time
- rejects an issuer key that expired before the license issuance time
- continues to verify historical licenses signed while a now-retired issuer key was valid
- fails closed when the issuer trust provider is unavailable
- rejects a finalization attestation whose payload digest was changed
- supports licenses without an expiry and omits validUntil from issuer and finalization signatures
- rejects the license at the exact expiry boundary after accepting it immediately before
- rejects not-yet-valid and future-issued licenses using the supplied verification time
- does not treat device metadata or a fingerprint alone as registered-device proof
- rejects a payload expiry change when the signed signature validUntil remains unchanged
- rejects an issuer signature whose validUntil differs from the signed payload expiry
- rejects a recipient acceptance signature whose validUntil differs from the license expiry
- rejects a recomputed envelope seal without a matching issuer finalization attestation
- rejects missing, modified, or misattributed envelope seals
- rejects tampering with each security-relevant finalization statement field
- rejects detached finalization signatures with changed timestamps or validUntil
- treats a finalized envelope without its finalization attestation as pending and unusable
- rejects removed, duplicated, altered, and role-confused issuer signature records
- rejects a post-issuance acceptance-policy and threshold substitution
- rejects raw signature corruption, stripped acceptance, duplicate signers, and unexpected recipients
- verifies every recipient acceptance statement before honoring the signed all policy
- accepts a fresh revocation status bound to the exact reference, license, and issuer
- rejects revocation status older than the configured maximum age
- allows an explicitly configured but protocol-bounded revocation age
- rejects revoked, unknown, mismatched, future-dated, and expired revocation evidence
- rejects revocation-required verification when no signed revocation reference exists
- fails closed when a signed revocation reference has no configured provider
- fails closed when the revocation provider throws
- rejects invalid revocation age configuration and caps it at 24 hours
- rejects an unknown critical extension when no trusted evaluator is configured
- accepts a critical extension only after the trusted evaluator processes it
- rejects a critical extension when the configured evaluator does not support its namespace
- fails closed when critical extension support resolution throws
- rejects a critical extension when its evaluator reports a policy failure
- fails closed when critical extension support resolution or evaluation throws
- rejects malformed critical extension evaluator results
- ignores unknown non-critical extensions without treating them as authorization policy
- reports cryptographic validity separately from required activation

## Supporting source assets

| TypeScript source | Rust destination |
|---|---|
| test/fixtures/license.ts | tests/fixtures/license.rs |
| test/helpers/subject-enrollment.ts | tests/helpers/subject_enrollment.rs |
| test/vectors/phase6-v1-conformance-vectors.json | tests/vectors/phase6-v1-conformance-vectors.json |

## Current status

- [x] Source tree and all 36 Vitest suite files inventoried.
- [x] Suite mapping and scenario inventory recorded.
- [x] Initial Rust source-compatibility and conformance-vector harness created.
- [ ] Rust counterparts implemented for all 36 source suites.
- [ ] Every source assertion ported.
- [ ] Cross-language conformance tests pass.
- [x] Initial CLI suite counterparts added under `tests/cli/` behind the optional `cli` feature; test execution and case-by-case source review remain pending.


## Implemented Rust suites awaiting local verification

- errors.test.ts → tests/unit/errors.rs: base/category identity, cause/context isolation, verification-result retention, and stable typed error codes.
- limits.test.ts → tests/unit/limits.rs: protocol defaults, stricter overrides, hard-ceiling rejection, malformed/unknown dynamic configuration, and immutable resolved limits.

These suites are implemented in the current core-foundation PR. They remain unchecked until cargo fmt, Clippy, and cargo test have been run on the branch.


## Foundational shared domain types — implementation added, local verification pending

The Rust equivalents for common identifiers/JSON values, signature policy, acceptance policy, subject proof policy, audience context, entitlement scope/grants, license constraints, public-key descriptors/bindings, issuer identity/trust records, subject identity, and validity/time context are in `src/core/types/`. The focused assertions are in `tests/unit/core_types.rs`.

This is a foundational type slice, not completion of the public API type-contract suite or the corresponding source behavior suites. Provider traits, document/proof aggregates, metadata generics, and validation behavior remain open. Serde derives are convenience representations only; they are not the normative strict JSON or deterministic-CBOR implementation.


## MJKLIC V1 document and detached-proof contracts — implementation added, local verification pending

The Rust type layer now includes V1 payload and outer-document records, signature-envelope/finalization/recipient-acceptance records, activation policy/status/receipt records, device policy and challenge/proof records, subject-enrollment and subject-session challenge/proof records, revocation references/status/relationships, critical extensions, and the unsigned display-metadata container.

Focused serialization-shape assertions are in `tests/unit/protocol_types.rs`. These are data-contract tests only: no proof is issued or verified, no challenge state is persisted or consumed, and no validation or wire encoding is implemented here. Provider traits, codec contracts, parser/validator behavior, immutable document models, and cross-language wire tests remain separate work.


## Foundation tests added (not source-suite completion)

- tests/unit/schema.rs covers the protocol/schema version descriptor and generic schema contract introduced in PR #6.
- tests/unit/validation_guards.rs covers shared JSON object, exact-key, string, array, timestamp, and bounded-clone guards introduced in PR #6.
- These foundation tests do not mark the TypeScript payload-validator, document-validator, metadata, or lifecycle suites complete. Their complete source-case parity remains pending.


## Phase 2 core-domain validation/model coverage added in PR #7

- `tests/unit/payload_validator.rs` covers V1 payload identity/schema, issuer/audience/subject uniqueness, entitlement scope, key binding, recipient acceptance, activation/session policies, validity boundaries, constraints, relationships, device binding, revocation, extension values, and configurable limits.
- `tests/unit/document_validator.rs` covers the outer V1 document, Signature V2 envelope version, mandatory signature records, finalization statement shape/context, secret-field scanning, aggregate limits, and detached envelope snapshots.
- `tests/unit/license_metadata.rs` covers required display sections, flattened custom fields, URL restrictions, secret/reserved key names, safe JSON values, configured limits, and detached metadata snapshots.
- `tests/unit/models.rs` covers immutable draft/document snapshots, metadata replacement/removal, lifecycle state, protocol descriptor exposure, and entitlement presence helpers.
- `tests/unit/secrets.rs` covers redacted debug output and explicit clearing for the non-cloneable secret wrappers.
- These Rust integration tests group related source scenarios; suite completion remains unchecked until the source-case inventory has been reviewed case by case and all local Cargo gates pass.
- `serde_json::Value` cannot represent JavaScript getters/setters, inherited prototypes, symbol keys, sparse arrays, explicit `undefined`, or cyclic object graphs. Rust tests cover the representable JSON boundary; those JavaScript-only object states are not claimed as directly ported.
- TypeScript generic required/optional custom metadata keys remain compile-time constraints; the Rust runtime metadata type retains flattened custom JSON fields and validates the values but cannot encode the same generic requirement in one concrete runtime type.
- Metadata JSON/CBOR round trips and canonical payload byte invariance remain part of the later serialization/canonicalization phase, not this Phase 2 PR.


## Phase 3 strict serialization and container — merged in PR #8; final gate evidence pending

- `StrictJsonCodecV1` now has Rust tests for JSON round trips, duplicate keys (including escaped-equivalent spellings), prototype-sensitive names, safe integers, malformed strings, trailing data, and byte/depth/node limits.
- `CborV1Codec` now has Rust tests for byte strings, RFC 8949 deterministic scalar vectors, key-order independence, canonical map ordering, safe-integer boundaries, duplicate keys, malformed and non-canonical items, trailing data, and configured limits.
- `tests/unit/phase6_conformance_vectors.rs` exercises the existing language-neutral CBOR vectors from `tests/vectors/phase6-v1-conformance-vectors.json` against the Rust encoder.
- `MjklicContainerCodec` now has Rust tests for V1 document round trips, schema-declared public-key and Majik Signature byte-string mapping, preservation of ordinary metadata strings, truncation, and concatenated-item rejection.
- These Rust suites are an initial Phase 3 implementation slice, not a claim that every TypeScript serialization assertion has been ported. Cargo fmt, Clippy, test execution, and byte-for-byte cross-language fixture comparison remain pending.


## Protocol V1 and factory — implementation added, local verification pending

### Protocol dispatch — suite 27
- resolves only the handler registered for the exact protocol/payload-schema/container tuple
- fails closed for unsupported protocol, payload schema, and container versions
- rejects duplicate protocol registrations, invalid versions, empty declarations, and duplicate schema/container declarations
- snapshots version declarations at registration so later handler mutation cannot change dispatch

Rust coverage: `tests/unit/protocol_dispatch.rs`.

### Factory — suite 18
- creates validated generic unsigned drafts
- creates single-user, multi-user, and perpetual profiles with their source constraints
- parses strict JSON and deterministic-CBOR MJKLIC documents
- serializes validated documents to JSON interchange and one-item MJKLIC CBOR
- requires explicit binary format selection
- enforces duplicate-key, version-tuple, and application-size boundaries

Rust coverage: `tests/unit/factory.rs`.

### Root orchestrator — suite 29
- declares V1 as the current default and exposes the explicit V1 facade
- extracts the declared version tuple without trusting extra descriptor metadata
- dispatches JSON objects, strict JSON text, and decoded CBOR through the exact registered handler
- supports additional protocol handlers without changing V1 dispatch
- rejects unsupported tuples and handler models whose descriptor differs from the document

Rust coverage: `tests/unit/root_orchestrator.rs`.

### V1 canonical purpose bytes
- exposes all eight V1 purpose constants, including activation-enrollment
- verifies the seven domain vectors currently published by the TypeScript shared fixture, including exact UTF-8 bytes and domain-plus-payload transcripts
- separately asserts the activation-enrollment domain constant and its terminal NUL; it is not added to the shared vector set until the TypeScript fixture publishes it

Rust coverage: `tests/unit/canonical_purpose.rs`; shared source vectors remain in `tests/vectors/phase6-v1-conformance-vectors.json`.

These are focused Phase 4 implementation tests, not a claim that every TypeScript assertion has been ported. Cargo fmt, Clippy, all-feature tests, and remaining source-case parity review are pending.


## Crypto adapters — implementation added in Phase 5; local verification pending

The Rust target for TypeScript suite 13 is `tests/unit/crypto_adapters.rs`. Current focused coverage includes:

- bounded, detached Majik Signature JSON value and external CBOR value handling
- public-only Majik Key subject bindings and local purpose-proof signing
- missing subject resolver and local-key fingerprint-substitution rejection
- V2 issuer policy creation, recipient append authorization, independent role-specific record verification, and envelope sealing
- exact signer-allowlist matching, post-seal append rejection, and incomplete hybrid signature-component rejection
- explicit single-algorithm profile support and experimental algorithm opt-in
- detached finalization signing over exact V1 finalization-statement CBOR bytes and the V1 finalization domain
- cross-purpose and foreign-protocol domain separation

These are grouped initial Rust assertions, not a claim that every TypeScript crypto-adapter case has been ported or passed. The adapter uses the locked `majik-key` and `majik-signature` crate versions already in Cargo.toml; no dependencies, lockfile, or CI workflows are added. Run cargo fmt, Clippy, and the all-feature suite locally before treating this phase as verified.


## Phase 6 issuer and recipient lifecycle — initial implementation coverage, local verification pending

The Rust implementation is concentrated in `src/issuer/`, `src/recipient/`, `src/provisioning/mod.rs`, and `src/subject-enrollment/mod.rs`. Initial integration coverage is in `tests/unit/issuer_recipient_lifecycle.rs`:

- Issuer-only issuance immediately seals the V2 envelope and attaches a detached finalization attestation.
- An acceptance-enabled draft with a subject key binding goes through issuer-created challenge, detached subject proof, atomic host-state consumption, pending issuance, independent recipient issuer-trust resolution, recipient acceptance, issuer collection, and finalization.
- Generated-recipient-key issuance uses a separate provisioning provider and signing capability, stores the generated key binding/provenance in the finalized license, and keeps recovery material behind a one-time non-serializable handle.

This is an initial lifecycle integration slice, not completion of TypeScript suites 19, 20, and 28. Remaining parity work includes threshold and multi-subject response merging, concurrent/stale-response handling, trust and key substitution matrices, tampering/role-confusion cases, provider failure and disposal paths, and exact validity-boundary assertions. Cargo formatting, Clippy, and all-feature tests have not yet been run for this implementation.


## Phase 7 proofs and activation — implementation added, local verification and full source-case parity pending

The Phase 7 implementation is concentrated in `src/subject-proof/`, `src/device/`,
`src/activation/`, `src/protocol/v1/activation_receipt.rs`, the proof/activation
contracts in `src/core/types/`, and the composition helpers in `src/verifier/mod.rs`.

Focused Rust tests added by this phase:

- `tests/unit/subject_session_proof.rs`: deterministic statement bytes, nonce as a CBOR byte string, and rejection of invalid purpose/nonce.
- `tests/unit/device_proof.rs`: device statement byte-string nonce and invalid protocol/nonce checks, plus a signed registered-device challenge/proof/verification round trip with exact-proof idempotent state consumption.
- `tests/unit/activation_enrollment.rs`: canonical key-set digest stability under descriptor reordering, digest sensitivity to descriptor changes, byte-string nonce encoding, and duplicate descriptor rejection.
- `tests/unit/activation_receipt_verifier_v1.rs`: strict parser behavior, schema-defined public-key byte-string mapping, and a first-time key enrollment → signed activation receipt → independently trusted authority verification → seat-state consumption round trip, including an exact receipt retry.

The public API also includes combined challenge and verification orchestration for licenses that require both subject-session and registered-device proof. Single-purpose challenge helpers reject attempts to use them when the other proof class is also required.

These are meaningful focused integration and serialization tests, but they do **not** yet replace every source Vitest assertion in suites 8, 9, 14, and 32, nor do they complete every suite 31 subject-enrollment case. Outstanding parity cases include the complete negative-case matrix for malformed/expired/replayed challenges, partial hybrid signatures, alternate audiences and key substitution, all activation state-provider outcomes, retired/revoked/issuer-restricted authority combinations, first-time proof mismatch cases, and failure-path/transaction behavior. The provider traits define the durable and atomic host boundary; production hosts must implement those invariants with shared durable storage and secure randomness.

Phase 7 does not mark the full verifier/runtime suites (34–36) complete. Those remain Phase 8, including independent license trust, full document verification, revocation, critical extensions, and entitlement gating. Cargo formatting, Clippy, and all-feature tests remain pending until run locally.


## Phase 8 verifier, revocation, and runtime — initial implementation coverage, full parity pending

The Phase 8 implementation is concentrated in `src/verifier/service.rs`, the existing proof composition helpers in `src/verifier/mod.rs`, `src/revocation/mod.rs`, `src/runtime/mod.rs`, and the host-provider contracts in `src/core/types/`.

Initial Rust coverage: `tests/unit/verifier_runtime_phase8.rs`:
- verifies an issuer-signed/finalized license using an independently resolved issuer key, including issuer signature, V2 envelope seal, and detached finalization attestation;
- rejects an independently trusted issuer key marked revoked;
- accepts fresh identity-bound `good` revocation evidence and rejects stale evidence;
- fails closed when critical extension evaluation is unavailable and accepts only after the trusted evaluator supports and evaluates the signed extension;
- rejects critical-extension capability lookup failures;
- keeps activation separate from document validity and prevents entitlement use/protected callback execution while activation remains required.

The public verifier supports validated model, V1 document, JSON value, and CBOR byte inputs. `VerificationOptions` carries trusted host context (time, audience, subject, application version, region, device count/fingerprint) and detached Phase 7 evidence. The runtime repeats verification on entitlement-sensitive calls rather than caching a prior successful result.

These tests do **not** complete all TypeScript assertions in verifier suite 34, runtime suite 35, or activation integration suite 36. Remaining parity includes the full signature/envelope/finalization tampering matrix, all trust-provider outcomes and historical retired-key cases, exact expiry boundary and full validity matrix, all constraint branches and malformed contexts, revocation unknown/revoked/mismatch/provider-error and invalid-age matrices, critical evaluator unsupported/invalid/malformed-result cases, activation receipt error-code/first-time/pre-enrolled combinations, combined proof provider failures, and runtime dynamic-options/subject scoping/callback argument/error parity. Exact cross-language behavior and all locked Cargo gates still need local verification.

Production host boundaries remain explicit: the application must provide independent issuer trust, revocation status retrieval, critical-extension semantics, activation receipt verification, device registry data, durable challenge state, and authenticated request context. The generic verifier rejects custom constraints rather than treating an unknown rule as allowed.


## Cross-language CLI compatibility harness

The typescript_compat integration target supplements, but does not replace, the 36-suite source-case migration inventory above. It is enabled by the Rust cli feature and ignored during ordinary test runs because it requires a separate TypeScript checkout with dependencies installed and dist/ built.

The harness executes the actual TypeScript CLI through Node.js and the actual Rust mjklic binary. It does not mock either CLI and does not load either SDK into the other's runtime.

Initial coverage:

- compares complete JSON result envelopes for successful draft validation;
- compares complete JSON result envelopes for structural inspection;
- compares stable operation name, success state, error code, and exit status for unconfigured lifecycle/verifier operations;
- verifies required CLI arguments fail with matching process exit codes;
- confirms help and version commands exit successfully without comparing framework-specific help rendering or package-version strings;
- serializes a shared V1 pending-document fixture independently through the TypeScript and Rust SDKs and requires byte-identical deterministic-CBOR output;
- inspects TypeScript-produced bytes with both CLIs and Rust-produced bytes with both CLIs.

Manual setup and execution instructions: tests/compat/README.md.

Required environment:

- MJKLIC_TYPESCRIPT_REPO: absolute path to the TypeScript repository after npm ci and npm run build;
- MJKLIC_TYPESCRIPT_CLI: optional absolute path to the compiled CLI entrypoint; defaults to <repo>/dist/cli.js;
- MJKLIC_NODE_BINARY: optional Node.js executable; defaults to node.

Run:

    cargo test --locked --features cli --test typescript_compat -- --ignored --nocapture

Do not mark cross-language compatibility complete until this command has passed on the current TypeScript and Rust source revisions. Cryptographic signing, lifecycle operations with real host providers, verifier trust configuration, activation/revocation, and remaining source-suite assertions continue to require their own conformance tests.


## Architecture consolidation review (PR #16)

The refactor centralizes implementation primitives only where their semantics are identical. Caller-specific error messages and error categories remain at their original boundaries. Strict JSON and deterministic-CBOR parsing retain separate scanners, budgets, and format-specific rejection rules. The compatibility harness remains the behavioral guard for CLI output, process status, and deterministic cross-language MJKLIC bytes; local post-refactor execution is a merge requirement.


## Security hardening test baseline (PR #17)

- `tests/fuzz.rs`: deterministic malformed/truncated/mutated JSON and CBOR, no-panic, canonical re-encoding, JSON round-trip, and hard document-size ceiling tests.
- `tests/unit/validation_guards.rs`: aggregate node and UTF-8 byte limits for in-memory JSON clones, including property names.
- Internal `src/adapters/majik-signature/sdk_data.rs` tests: JSON-to-CBOR depth, node, string, aggregate byte, and unsafe-key bounds; adapter output collection prechecks and fallible copies.
- `tests/cli/provider.rs`: provider string, nesting, and handler-count bounds.
- `src/cli-core/provider.rs` unit tests: relative executable path rejection, bounded request/output, and child execution deadline.
- Existing crypto-adapter, secret, issuer/recipient, activation, session/device-proof, and verifier/runtime suites remain the regression baseline for their trust boundaries. They still require execution against the exact PR commit. In-memory providers do not establish production multi-process atomicity.
