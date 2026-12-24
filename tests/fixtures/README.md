# Test fixtures

Only sanitized, deterministic, non-secret test inputs belong here. Do not commit real private keys, recovery material, customer licenses, or production credentials.

The TypeScript fixture factory in `test/fixtures/license.ts` is not yet ported. Its Rust equivalent should use explicit test key material and must not imply that a placeholder signature is valid.
