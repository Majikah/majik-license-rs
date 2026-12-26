# MajikLicense Rust Threat Model

**Scope:** Native Rust SDK and optional `mjklic` CLI.  
**Target:** MJKLIC V1 and current TypeScript SDK behavior.  
**Status:** Engineering threat model, not an independent cryptographic audit or security certification.

The TypeScript implementation remains the behavioral and wire-compatibility reference. Rust-specific controls must not silently change MJKLIC V1 signed bytes, domain separators, envelope semantics, or trust policy.

## Assets

Issuer, recipient, and device signing keys; one-time recovery material; license integrity and entitlement claims; issuer/subject bindings; canonical serialized bytes and detached proofs; trust configuration; activation, revocation, seat, challenge, and replay state; authenticated subject context; trusted verification time; CLI filesystem and subprocess boundaries; and availability under hostile input.

## Adversaries

Assume arbitrary JSON, CBOR, MJKLIC files, receipts, proof bundles, provider requests, CLI arguments, and filesystem paths. Attackers may truncate, mutate, replay, reorder, duplicate, or re-encode input; supply deep/wide trees, invalid UTF-8, unsafe numbers, duplicate keys, noncanonical CBOR, trailing data, huge strings, or oversized files; and attempt to exhaust memory, stack, CPU, file descriptors, or subprocess time. A caller may also construct large `serde_json::Value` trees directly, bypassing byte parsers. A configured provider is trusted host code but can fail, hang, or be compromised.

## Security invariants

1. Embedded issuer names, keys, fingerprints, and metadata never create an issuer trust anchor.
2. Parsing and structural inspection do not imply authenticity; finalization, validity, activation, and runtime usability remain distinct.
3. Required signer roles and algorithm components are exact and fail closed; no algorithm or protocol fallback is permitted.
4. MJKLIC V1 canonical bytes, domains, map-key rules, byte-field mapping, and version dispatch remain exact.
5. Private keys, seeds, mnemonics, passphrases, recovery phrases, and derived secrets never enter license serialization.
6. Parser-controlled allocation, recursion, strings, collections, and document bytes are bounded before materialization.
7. Invalid input returns typed errors/results and does not panic, abort, or expose secret provider context.
8. Replay challenges are context-bound and consumed only after proof verification. Exact-proof idempotency remains a narrow host-provider contract.
9. Required activation and revocation evidence is independently resolved, fresh, correctly bound, and fail closed.
10. Provider subprocess frames and execution time are bounded.

## Attack-surface map

| Boundary | Rust implementation | Required handling |
|---|---|---|
| JSON ingress | `serialization/json/strict_json.rs`, `core/validation/guards.rs` | Duplicate-aware parsing, safe numbers, bounded strings/depth/nodes/document |
| CBOR ingress | `core/cbor/codec.rs`, `format/mjklic/container.rs` | Deterministic preflight, text-only keys, duplicate/trailing rejection, bounded recursion/bytes |
| In-memory model input | `core/validation/guards.rs`, model/factory | Aggregate node and UTF-8 byte limits before cloning |
| Protocol/wire mapping | `protocol/descriptor.rs`, `protocol/v1/wire.rs` | Exact tuple dispatch, strict schema, no fallback |
| Signature adapter | `adapters/majik-signature` | Bounded snapshots, exact signer/algorithm policy, native SDK validation |
| Key/secrets | `adapters/majik-key`, `core/secret.rs`, `provisioning` | Local handles, redacted debug, non-cloneable zeroizing wrappers |
| Lifecycle/proofs | `issuer`, `recipient`, `activation`, `device`, `subject_proof` | Context-bound statements, trusted keys, freshness, verify-before-consume |
| Verification/runtime | `verifier`, `revocation`, `runtime` | Independent trust, fresh evidence, fail-closed critical policies, reverify |
| CLI files | `cli-core/io.rs` | Bounded reads, exclusive outputs, no overwrite, Unix mode 0600 |
| Provider process | `cli-core/provider.rs` | Absolute canonical executable, no shell, strict bounded JSON, concurrent pipes, timeout |

## Rust-specific defensive controls

- Crate root forbids unsafe Rust.
- JSON and CBOR keep independent bounded scanners and materialization budgets. The JSON scanner bounds encoded string length before decoding, using the maximum six-to-one expansion ratio of Unicode escapes.
- `clone_bounded_json` now counts aggregate nodes and UTF-8 bytes, including object keys, even for caller-built in-memory JSON.
- JSON-to-CBOR adapter conversion applies depth, node, per-string, and aggregate byte limits before constructing its second owned tree. The external CBOR adapter checks collection sizes before reserving output buffers.
- Large string/byte and collection copies use `try_reserve`-based fallible allocation paths where the Rust standard containers expose them; allocation failure becomes a typed limit error.
- CLI file input is bounded; outputs use exclusive creation and request Unix mode `0600`.
- Provider paths must be absolute, canonical, regular files and executable on Unix. No shell is invoked.
- Provider JSON is limited to 1 MiB, 4 KiB per string/key, depth 12, and 16,384 nodes.
- Provider stdin/stdout are serviced concurrently and each handshake/operation has a 30-second deadline.
- `SecretBytes` and `SecretString` are non-cloneable/non-serializable, redact `Debug`, and zeroize on drop/explicit clear.
- Cryptographic operations use the first-party Majik Key and Majik Signature Rust adapters.

These controls limit SDK-owned processing. They do not impose a global host-process allocator limit, OS sandbox, CPU quota, or memory quota on arbitrary in-process host code.

## Lifecycle and host responsibilities

The SDK validates challenge and receipt context and delegates durable state. Production providers must use authenticated, shared persistence, atomic challenge consumption, uniqueness constraints, and transactional seat reservation/release. Process-local mutexes in tests do not establish distributed replay or seat correctness.

Issuer trust, revocation, activation authority, device registry, trusted time, and authenticated account-to-subject mapping are host responsibilities. Embedded keys and CLI subject strings are claims, not trust.

## Residual risks

- A device owner can patch local Rust code, alter memory, or bypass runtime checks. Valuable authorization belongs on a trusted backend.
- Child termination targets the directly launched provider; it does not guarantee descendant process-tree termination if descendants inherit pipes.
- The provider is trusted host code. Its environment is inherited; the SDK does not sandbox it or impose portable CPU/memory quotas.
- Deterministic parser mutations are regression coverage, not sustained coverage-guided fuzzing.
- In-memory test providers do not prove production multi-process atomicity.
- No unit suite replaces an independent cryptographic audit, independent parser implementation, platform penetration test, or security certification.

## Release gates

Run formatting, strict Clippy, all locked all-feature tests, and the opt-in TypeScript/Rust CLI and byte-compatibility target against the exact candidate commit. Before production use, also require independent cryptographic/protocol review, sustained fuzzing, differential CBOR tests, production multi-process state tests, and a documented trusted-time/offline policy.
