# Rust security hardening and adversarial tests

This records the consolidated hardening work in PR #17. Code presence is not evidence that local gates have passed.

## Implemented controls

### Parsers and in-memory values
- Strict JSON keeps duplicate-key detection, prototype-sensitive key rejection, safe-integer policy, bounded strings/depth/nodes, and strict trailing-data handling. Its scanner also bounds encoded string length before allocating a decoded string, using the maximum six-to-one expansion of JSON Unicode escapes.
- Deterministic CBOR retains preflight checks for deterministic encodings, tags/indefinite items, map keys, duplicates, trailing bytes, and resource bounds.
- Caller-built `serde_json::Value` trees are cloned under aggregate node and UTF-8 byte budgets, including key strings.
- JSON-to-CBOR conversion now enforces depth, aggregate nodes, per-string and aggregate byte bounds before allocating the external tree. External CBOR collection sizes are checked before output-buffer reservations.
- Large string/byte and collection copies use fallible reservations and return typed limit errors when reservations fail.
- `tests/fuzz.rs` exercises truncated and bit-mutated CBOR, trailing items, deterministic random bytes/text, malformed JSON, duplicate/prototype keys, round trips, and protocol-size overflow.

### CLI and OS boundary
- Provider executable paths must be absolute, canonical, regular files, and executable on Unix. Launch uses a fixed argument with no shell.
- Provider JSON is capped at 1 MiB, 4 KiB per string/key, depth 12, and 16,384 nodes.
- Stdin/stdout run concurrently; response reading is bounded; handshake and operations have a 30-second deadline.
- CLI file reads remain bounded and outputs are created exclusively; Unix outputs request mode 0600.

### Crypto, secrets, lifecycle
Existing regression suites cover exact signer/algorithm policies, envelope seal/finalization, domain separation, independent issuer trust, tampering, secret redaction/clear, one-time recovery, issuer/recipient lifecycle, activation receipt/seat handling, session/device proofs, revocation, and runtime gates. PR #17 strengthens the shared parser and process boundaries without intentionally changing MJKLIC V1 signed representations or lifecycle public contracts.

## Regression targets

| Area | Tests |
|---|---|
| JSON/CBOR parser attacks | `tests/fuzz.rs`, `tests/unit/strict_json_codec.rs`, `tests/unit/cbor_codec.rs` |
| In-memory JSON and JSON-to-CBOR adapter bounds | `tests/unit/validation_guards.rs`, internal `sdk_data.rs` security tests |
| Provider input bounds | `tests/cli/provider.rs` |
| Provider timeout/output/path | Unit tests in `src/cli-core/provider.rs` |
| Secret wrappers | `tests/unit/secrets.rs` |
| Crypto and domains | `tests/unit/crypto_adapters.rs`, `tests/unit/canonical_purpose.rs` |
| Issuance/acceptance/finalization | `tests/unit/issuer_recipient_lifecycle.rs` |
| Activation, session, device | `tests/unit/activation_receipt_verifier_v1.rs`, `tests/unit/subject_session_proof.rs`, `tests/unit/device_proof.rs` |
| Revocation/runtime | `tests/unit/verifier_runtime_phase8.rs` |

## Residual limitations

- Deterministic mutations are not sustained coverage-guided fuzzing.
- Standard process termination targets the directly launched provider, not arbitrary descendants that may inherit its pipes.
- No portable OS sandbox, process memory/CPU quota, or filesystem sandbox is applied. Provider code is trusted and inherits the host environment.
- In-memory state-provider tests do not prove multi-process atomicity, durable replay protection, or production seat accounting.
- Windows file permissions follow inherited ACLs; explicit mode 0600 applies on Unix.
- No independent cryptographic audit, penetration test, or security certification is claimed.

## Required local verification

```powershell
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features

$env:MJKLIC_TYPESCRIPT_REPO = "C:\PROJECT FILES\Majikah\Development\Github\MajikLicense\majik-license"
cargo test --locked --features cli --test typescript_compat -- --ignored --nocapture
```
