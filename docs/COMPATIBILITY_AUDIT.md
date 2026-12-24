# MajikLicense Rust Port — Compatibility Audit

**Audit type:** Initial source/API and test-foundation audit  
**Compatibility source:** `Majikah/majik-license`  
**Target:** `Majikah/majik-license-rs`  
**Scope:** MJKLIC V1 source declarations, published Phase 6 vectors, existing parity inventory, and the current Rust crate manifest.

## Findings and status

This is an initial evidence register, not a completed public-API inventory or a claim of behavioral parity. The TypeScript implementation remains authoritative. No production Rust protocol behavior is implemented by this audit.

- The existing parity inventory maps all **36** TypeScript Vitest suites to Rust destinations and lists their source scenarios.
- The source Phase 6 vector file is copied verbatim to `tests/vectors/phase6-v1-conformance-vectors.json`.
- The initial Rust integration test checks vector metadata, unique IDs, hex validity, purpose-domain transcripts, and continuity of the 36-suite inventory.
- The source fixture factory and subject-enrollment provider helper have not yet been ported as Rust fixtures. They remain explicit follow-up work.
- Exported-symbol and method-signature inventory is not complete. The dependency-to-call-site audit is not complete.

## Source files pinned for this audit

| Source file | Observed blob SHA |
|---|---|
| `src/protocol/v1/canonical.ts` | `5d586aaba89295f53375947027c7fe76e000d70213fb94b82b39d13d2623d0ff` |
| `test/vectors/phase6-v1-conformance-vectors.json` | `622a132a5747b6d5eb03dbe39adc3861d46b1e16a8be756e9b7c17422943e068` |

## V1 purpose-separated domains

The canonical TypeScript source declares these exact UTF-8 domain separators. The trailing NUL byte is part of each value and must be preserved.

| Source constant | Exact domain |
|---|---|
| `MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN` | `MJKLIC:LICENSE-PAYLOAD:V1\0` |
| `MJKLIC_V1_ACCEPTANCE_DOMAIN` | `MJKLIC:RECIPIENT-ACCEPTANCE:V1\0` |
| `MJKLIC_V1_FINALIZATION_DOMAIN` | `MJKLIC:FINALIZATION:V1\0` |
| `MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN` | `MJKLIC:ACTIVATION-RECEIPT:V1\0` |
| `MJKLIC_V1_SUBJECT_SESSION_DOMAIN` | `MJKLIC:SUBJECT-SESSION:V1\0` |
| `MJKLIC_V1_DEVICE_SESSION_DOMAIN` | `MJKLIC:DEVICE-SESSION:V1\0` |
| `MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN` | `MJKLIC:SUBJECT-ENROLLMENT:V1\0` |
| `MJKLIC_V1_ACTIVATION_ENROLLMENT_DOMAIN` | `MJKLIC:ACTIVATION-ENROLLMENT:V1\0` |

### Published-vector gap

The published `MJKLIC-V1-CONFORMANCE` vector file currently contains seven domain vectors: license payload, recipient acceptance, finalization, activation receipt, subject session, device session, and subject enrollment. It does **not** contain an activation-enrollment domain vector, despite the corresponding constant being declared in `canonical.ts`.

This PR records that source discrepancy; it does not invent or append a vector to the copied source file. Add an upstream TypeScript vector and corresponding Rust assertion in a separately reviewed compatibility change.

## Existing source test map

`tests/TEST_PARITY.md` is the authoritative suite-to-suite migration register. It lists 36 source suites across CLI, E2E, fuzz/mutation, type contracts, and unit tests. The new integration test checks that the suite IDs remain contiguous and complete; this does not replace the individual scenario ports.

## Rust manifest baseline

The target manifest already declares first-party `majik-key` and `majik-signature` dependencies and the serialization, encoding, hashing, UUID, randomness, time, error, and zeroization libraries selected by the crate plan. This PR adds no production dependency and does not change the crate's runtime API.

A full TypeScript dependency-to-call-site mapping remains open. In particular, dependencies must be traced to concrete source call sites before deciding whether each requires a Rust counterpart.

## Security and test boundaries

- The deterministic nonce helper under `tests/helpers` is test-only and must never be reused for production challenge generation.
- No private-key material, recovery material, or production signing operation is included in the fixture foundation.
- Parsing or validating a fixture is not cryptographic verification.
- The shared vector file is copied as source data; the Rust test currently checks its structure and transcript bytes, not a Rust CBOR encoder implementation.
- The Rust source-compatibility tests are an initial foundation, not completion of the 36-suite parity plan.

## Remaining Phase 1 work

1. Inventory every exported TypeScript symbol, method, overload, option, error, and data contract.
2. Trace every source dependency to its actual use sites and choose Rust mappings deliberately.
3. Port the source fixture factory and subject-enrollment test provider into safe Rust test helpers.
4. Expand vector coverage when the TypeScript source publishes the missing activation-enrollment vector.
5. Build out every one of the 36 Rust suite counterparts, then review scenario/assertion parity.
6. Run Cargo formatting, Clippy, and tests after the Rust test foundation is applied to the working checkout.

