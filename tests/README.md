# Rust test organization

The compatibility source is `Majikah/majik-license`; the suite and scenario inventory is maintained in `TEST_PARITY.md`.

- `source_compatibility.rs` validates the published source vector file and suite inventory.
- `vectors/` contains verbatim, versioned interoperability inputs copied from the TypeScript source.
- `helpers/` contains deterministic test-only fixture material. It is not suitable for production challenge issuance.
- `fixtures/`, `unit/`, `cli/`, `e2e/`, `fuzz/`, and `type_contracts.rs` are organization roots for subsequent scenario ports.

A mapping in `TEST_PARITY.md` is not evidence that the corresponding Rust behavior has already been implemented. Each suite remains incomplete until its source scenarios and assertions are ported and run.
