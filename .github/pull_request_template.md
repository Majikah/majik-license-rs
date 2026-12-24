## Summary

<!-- Describe the purpose of this change and the behavior it introduces. -->

## Scope

- [ ] TypeScript behavior parity reviewed
- [ ] Rust-native implementation used where appropriate
- [ ] Module layout and public API compatibility considered
- [ ] No unrelated scope included

## Compatibility and protocol

- [ ] MJKLIC schema and version tuple unchanged
- [ ] Canonical bytes and purpose domains unchanged
- [ ] JSON/CBOR wire mapping unchanged
- [ ] No parser downgrade or fallback introduced
- [ ] Cross-language vectors added or updated where applicable

## Security and memory handling

- [ ] Sensitive owned values use zeroizing storage where applicable
- [ ] Secret material is not serialized, logged, or exposed through Debug
- [ ] No unsafe code introduced
- [ ] Trust and provider boundaries remain explicit
- [ ] Parser limits and malformed-input behavior are covered

## Tests

- [ ] Corresponding Vitest scenarios have Rust counterparts
- [ ] Targeted Rust tests pass
- [ ] cargo fmt --all -- --check
- [ ] cargo clippy --all-targets --all-features -- -D warnings
- [ ] cargo test --all-features

## Documentation

- [ ] README / API reference updated
- [ ] MASTERPLAN.md and ROADMAP.md status updated where appropriate
- [ ] CHECKLIST.md and tests/TEST_PARITY.md updated

## CI

- [ ] No CI workflow changes

## Risks and review notes

<!-- Record compatibility risks, security-sensitive decisions, and any deferred work. -->
