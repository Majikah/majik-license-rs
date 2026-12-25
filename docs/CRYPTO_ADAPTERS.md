# First-party cryptographic adapters

This document describes the Rust integration boundary for Majik Key and Majik Signature V2. The adapters compose the existing first-party SDKs; they do not reimplement cryptographic primitives.

## Majik Key provider

`MajikKeyProviderAdapter` accepts a host-provided resolver from a license subject identifier to an already authenticated local `MajikKey` handle. The resolver is intentionally supplied by the host: the adapter does not manage passphrases, account persistence, enrollment state, or recovery material.

The provider exposes a complete public `SubjectKeyBinding` descriptor for its configured signature algorithm set. Public keys are represented as canonical unpadded Base64url. A local lookup does not create or imply enrollment provenance; the returned binding leaves enrollment fields unset.

Signing requests bind the subject identifier, expected local key fingerprint, exact message bytes, and complete required algorithm set. The adapter rejects a missing or locked account, fingerprint substitution, missing algorithms, and algorithms not advertised by the provider. It uses local Majik Key handles and the Majik Signature primitive registry. Temporary private-key copies are held in the SDK's zeroizing keypair buffer and are not returned or serialized by this adapter.

## Majik Signature V2 adapter

`MajikSignatureV2Adapter` may be constructed with a local signing key or in verification-only mode. Verification requires an independently supplied `SignerDescriptor`; a public key embedded in the signature record is not treated as a trust anchor.

Algorithm requests are resolved against both the Majik Signature primitive registry and Majik Key algorithm metadata. Only signature-purpose algorithms are accepted. Stable algorithms are enabled by default; experimental algorithms require an explicit per-request opt-in. Reserved and unsupported algorithms are rejected. The selected set is normalized and is never silently augmented.

The adapter creates V2 envelopes with an issuer-authenticated policy containing the full signer allowlist and the issuer's exact algorithm rule. Recipient append operations require the same allowlist, the exact selected algorithm set, and an unsealed envelope with a valid policy commitment. The local signer must match an authorized full public-key descriptor. A sealed envelope is immutable.

Verification is verification-only capable: it consumes the expected signer descriptor supplied by the caller and does not require an issuer private key. It verifies a role-specific record over the supplied purpose domain followed by the exact payload bytes, validates the envelope policy commitment, and rejects missing required signature components or mismatched signer identity/key sets. Callers remain responsible for obtaining and validating trusted signer descriptors from an independent trust source.

## Domain separation and finalization

Signing domains must be bounded and terminate in a NUL separator. MJKLIC V1 callers should use the constants in `protocol::v1::canonical`; the adapter does not infer a purpose from payload contents.

Finalization attestation signing accepts a typed `MajikLicenseFinalizationStatementV1`. The statement is mapped through `MajikLicenseV1WireMapper::finalization_statement_to_wire`, including the schema-defined digest byte fields, and encoded with the injected deterministic-CBOR codec using the MJKLIC V1 profile. The exact V1 finalization domain is prepended before signing. The resulting record is detached from the envelope and can be checked with `verify_detached` using an independently trusted signer descriptor.

## External SDK data boundary

The `ExternalCborValue` conversion helper makes a bounded owned copy of text, byte strings, arrays, and text-keyed maps. It rejects non-text map keys, duplicate keys, unsafe/non-integral numbers, and configured depth/node/byte-limit violations. JSON envelope and record helpers validate and detach JSON-backed values before passing them into the first-party SDK types.

Rust values do not have JavaScript accessor properties, prototype chains, sparse arrays, symbol keys, or object cycles. This API documents the representable Rust/JSON data boundary; it does not claim to emulate JavaScript object semantics that Rust's owned value model cannot express.

## Phase boundary

This phase supplies crypto adapters and the wire/signature boundaries only. Issuer issue/collect/finalize orchestration, recipient acceptance workflow orchestration, enrollment/challenge persistence, activation, independent issuer trust resolution, revocation policy, and runtime entitlement gating remain in later phases.
