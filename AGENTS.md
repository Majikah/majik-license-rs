# Repository guidance for coding agents

This file describes the rules that must be followed when changing the MajikLicense Rust repository.

## Project source of truth

- This repository is the native Rust implementation of [Majikah/majik-license](https://github.com/Majikah/majik-license).
- Preserve MJKLIC V1 document bytes, canonicalization, purpose domains, wire mappings, version dispatch, trust rules, and lifecycle behavior.
- The TypeScript SDK and its MJKLIC specification are the compatibility references. Do not silently redefine protocol behavior in the Rust port.
- Read the relevant public docs before changing code: [API reference](API_REFERENCE.md), [installation guide](INSTALLATION_GUIDE.md), [security policy](SECURITY.md), and [threat model](docs/THREAT_MODEL.md).

## Rust and API conventions

- Use Rust 2021 and respect the declared minimum Rust version of 1.89.
- Keep `unsafe` forbidden. Do not introduce unsafe blocks or unsafe dependencies without an explicit security review.
- Prefer explicit, typed errors and validated inputs. Do not panic or silently convert infrastructure failures into ordinary invalid-license results.
- Keep secret material out of document models, serialization, logs, command-line arguments, provider messages, and `Debug` output.
- Use the existing provider traits for host-owned key custody, issuer trust, time, activation, revocation, device registration, challenge state, and extension evaluation. Do not introduce hidden global state or assume the SDK owns those services.
- Bound every attacker-controlled byte buffer, string, collection, and recursive structure before expensive allocation or cryptographic work.
- Add Rustdoc comments to public modules, traits, structs, enums, type aliases, constants, fields, functions, and methods. Explain purpose, inputs, outputs, failure behavior, and security implications where relevant. Add comments to non-obvious implementation blocks, not comments that merely repeat the code.
- Keep examples aligned with the actual Rust API. Do not copy TypeScript method names, async signatures, or JavaScript provider patterns into Rust documentation.

## Compatibility and security changes

- Any change to signed fields, canonical bytes, CBOR/JSON mapping, domain separation, signature policy, signer roles, proof transcripts, version selection, or verification semantics requires a compatibility review.
- Never add an algorithm, parser, protocol, or schema fallback that weakens a failed or unsupported selection.
- Never trust issuer keys, device keys, activation authorities, timestamps, or authenticated subject claims merely because they appear in an untrusted license or receipt.
- Challenge and seat providers must document atomicity, replay behavior, and shared-storage assumptions. In-memory test providers are not production implementations.
- Keep private-key and recovery-material operations behind the existing key-provider/provisioning abstractions.

## Validation before merge

Run from the repository root:

```bash
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
```

The TypeScript/Rust compatibility test is opt-in and requires a separate TypeScript checkout:

```bash
MJKLIC_TYPESCRIPT_REPO=/path/to/majik-license cargo test --locked --features cli --test typescript_compat -- --ignored --nocapture
```

On Windows PowerShell, set the environment variable with `$env:MJKLIC_TYPESCRIPT_REPO = "C:\path\to\majik-license"`.

Do not claim a check passed unless it was run against the changed commit. Do not add CI workflows unless the repository owner explicitly requests them.

## Documentation and release discipline

- Keep the root documentation focused on integrator and contributor tasks.
- Put detailed protocol and provider wire contracts in `docs/` and link them from the root guides.
- Keep one authoritative explanation of each workflow; update backlinks when files are moved or removed.
- Do not publish development plans, internal checklists, dated implementation plans, test-parity tracking, or unfinished audit notes as product documentation.
- Do not describe the crate as audited, certified, production-ready, or fully interoperable without evidence.
- Keep the `cli` feature optional and preserve the default library build boundary.
