# Contributing

Thank you for helping improve MajikLicense for Rust. This repository is the Rust implementation of the [MajikLicense TypeScript SDK](https://github.com/Majikah/majik-license); compatibility and security behavior matter as much as idiomatic Rust.

## Before making a change

Read the [API reference](API_REFERENCE.md), [installation guide](INSTALLATION_GUIDE.md), [security policy](SECURITY.md), and [threat model](docs/THREAT_MODEL.md). For CLI provider changes, also read the [provider protocol](docs/CLI_PROVIDER_PROTOCOL.md).

For changes to a protocol field, signed bytes, canonicalization, cryptographic domain, version tuple, signer policy, or verification outcome, compare the corresponding TypeScript implementation and specification before editing the Rust port.

## Development environment

- Rust 1.89 or newer.
- Cargo with access to the crate dependencies.
- Node.js and a local checkout of the TypeScript SDK only when running the optional cross-language compatibility test.

## Run the checks

Format the project and run the standard validation gates:

```bash
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
```

The default feature set does not compile the CLI. The all-feature commands above include its code and tests.

The TypeScript interoperability test is intentionally ignored in ordinary runs. To execute it, set `MJKLIC_TYPESCRIPT_REPO` to a built TypeScript SDK checkout and run:

```bash
cargo test --locked --features cli --test typescript_compat -- --ignored --nocapture
```

A test mapping or existing test name is not proof of parity. Add assertions for the behavior being changed and test failure paths, invalid inputs, configured bounds, and hostile-input cases.

## Code and documentation expectations

- Keep public APIs typed, synchronous unless the existing boundary requires otherwise, and explicit about ownership.
- Add Rustdoc comments to every public item and public struct/enum field. Comments should explain what callers need to know, including invariants and failure behavior.
- Keep secrets out of `Debug`, serialization, errors, logs, process arguments, and protocol messages.
- Validate and bound user-controlled inputs before allocation, parsing, or cryptographic operations.
- Prefer the existing error types, provider traits, codecs, validation helpers, and limit configuration over duplicate implementations.
- Add or update copy-ready Rust examples whenever a public workflow changes.
- Do not add production dependencies without explaining why the existing Rust ecosystem cannot meet the requirement.

## Pull requests

A pull request should explain the user-visible behavior, compatibility impact, security implications, tests executed, and any provider or deployment requirements. Keep unrelated formatting, refactoring, and protocol changes separate unless they are necessary for one coherent change.

Do not include real private keys, customer license files, recovery phrases, credentials, or production trust-store data in commits or test fixtures.
