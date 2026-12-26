# TypeScript/Rust CLI compatibility harness

This integration target runs the built TypeScript CLI and the Rust CLI as separate child processes. It is opt-in and ignored by default so ordinary Rust library tests do not require Node.js or a second checkout.

## Prerequisites

1. Check out the Majikah/majik-license repository locally.
2. In that checkout, run:

   ~~~powershell
   npm ci
   npm run build
   ~~~

3. Ensure Node.js 22.12.0 or newer is available on PATH.

## Run (PowerShell)

From the Rust repository root:

   ~~~powershell
   $env:MJKLIC_TYPESCRIPT_REPO = "C:\PROJECT FILES\Majikah\Development\Github\majik-license"
   cargo test --locked --features cli --test typescript_compat -- --ignored --nocapture
   ~~~

The Rust CLI binary is built by Cargo for the integration target. The test invokes the TypeScript CLI at the configured repository's dist/cli.js by default.

Optional environment overrides:

- MJKLIC_TYPESCRIPT_CLI: absolute path to a different compiled TypeScript CLI entrypoint.
- MJKLIC_NODE_BINARY: Node.js executable name or absolute path; defaults to node.

## What is compared

- Complete machine-readable JSON results for draft validation and structural inspection.
- Stable operation names, success flags, error codes, and exit codes for operations without configured host providers.
- Exit status for missing required CLI arguments and successful help/version invocation.
- Independently generated TypeScript and Rust pending-document MJKLIC files. Their bytes must match exactly.
- Both CLIs inspecting both TypeScript-produced and Rust-produced files.

Framework-specific help text and package version strings are intentionally not compared. TypeScript uses Commander and Rust uses Clap; those are implementation details, not protocol behavior. Provider-loader failure messages are also not required to be byte-identical because TypeScript uses an ESM module while Rust uses a versioned subprocess protocol. Stable error codes and operation results are compared.

## Scope boundary

A passing harness proves the covered CLI behavior and the tested pending-document wire representation only. It does not prove full SDK parity, real cryptographic signing interoperability, provider-backed issue/accept/collect/finalize, verifier trust, activation, revocation, or the remaining 36 source-suite assertions. Those require their own fixtures and conformance cases before release readiness can be claimed.
