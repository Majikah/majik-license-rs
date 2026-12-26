# MajikLicense CLI

The Rust CLI is optional. It is compiled only with the Cargo `cli` feature and is not part of the default library build.

## Build and run

From the repository root:

```powershell
cargo run --locked --features cli --bin mjklic -- --help
cargo run --locked --features cli --bin mjklic -- draft validate .\license-draft.json
cargo run --locked --features cli --bin mjklic -- inspect .\license.mjklic
```

Build the executable without running it:

```bash
cargo build --locked --no-default-features --features cli --bin mjklic
```

The binary is named `mjklic` and also accepts the root command alias `majik-license`.

## Commands

### Validate an unsigned draft

```bash
mjklic draft validate ./license-draft.json
```

The input is strict JSON containing MJKLIC V1 payload claims. This command performs structural validation only. It does not sign, issue, trust, or activate a license.

### Issue a license

```bash
mjklic issue ./license-draft.json \
  --issuer-key ./keys/publisher-key-reference \
  --output ./license-pending.mjklic
```

The host provider resolves the local issuer key reference and returns the issuer port. The issuer identity is checked against the draft; private-key bytes and passphrases are not command-line values.

### Accept a pending license

```bash
mjklic accept ./license-pending.mjklic \
  --subject subject-001 \
  --audience com.publisher.desktop \
  --key ./keys/recipient-key-reference \
  --trust-store ./trust/publishers.json \
  --output ./license-response.mjklic
```

The host resolver must bind the requested subject to an authenticated local account, load the recipient's key provider, and independently configure issuer trust. The requested audience must match the signed license audience.

### Collect and finalize

```bash
mjklic collect ./license-pending.mjklic ./license-response.mjklic \
  --issuer-key ./keys/publisher-key-reference \
  --output ./license-collected.mjklic

mjklic finalize ./license-collected.mjklic \
  --issuer-key ./keys/publisher-key-reference \
  --output ./license-final.mjklic
```

Collection applies a recipient response to the current pending document. Finalization rechecks the issuer lifecycle rules, seals the V2 envelope, and creates the detached finalization attestation.

### Inspect a document

```bash
mjklic inspect ./license.mjklic
```

Inspection parses the deterministic-CBOR MJKLIC container and reports document claims and lifecycle state. It explicitly reports `verificationStatus: unverified`. Inspection does not establish issuer authenticity or authorization.

### Verify and list entitlements

```bash
mjklic verify ./license.mjklic \
  --trust-store ./trust/publishers.json \
  --audience com.publisher.desktop \
  --subject subject-001 \
  --activation-receipt ./activation-receipt.json

mjklic entitlements ./license.mjklic \
  --trust-store ./trust/publishers.json \
  --audience com.publisher.desktop \
  --subject subject-001 \
  --activation-receipt ./activation-receipt.json
```

The host must provide a verifier whose issuer trust source is independent of the license document. The detached activation receipt, when supplied, is parsed before the verifier is invoked. Entitlements are returned only when verification reports a valid, finalized, currently usable license. A license that is cryptographically valid but still requires activation does not expose entitlements.

### Machine-readable output and exit codes

Every command accepts `--json`. The result envelope contains:

- `ok`: whether the operation succeeded;
- `command`: normalized operation name;
- `data`: operation result when successful;
- `code` and `message`: stable failure information when unsuccessful.

Exit codes are `0` for success/help/version, `1` for an operation failure, and `2` for argument parsing or provider setup failures.

## Host provider configuration

The CLI includes local implementations for draft validation and structural inspection. Issuance, acceptance, collection, finalization, verification, and entitlement operations require host-owned key and trust integrations.

Set `MJKLIC_CLI_PROVIDER_MODULE` to the path of a trusted provider executable. The environment variable name is retained for continuity with the TypeScript CLI; in the Rust port it identifies an executable that implements the versioned `MJKLIC-CLI-PROVIDER` standard-I/O protocol, not an ESM module.

PowerShell:

```powershell
$env:MJKLIC_CLI_PROVIDER_MODULE = "C:\Program Files\Publisher\mjklic-provider.exe"
mjklic issue .\license-draft.json --issuer-key publisher-key --output .\license.mjklic
```

POSIX shell:

```bash
export MJKLIC_CLI_PROVIDER_MODULE=/usr/local/bin/mjklic-provider
mjklic issue ./license-draft.json --issuer-key publisher-key --output ./license.mjklic
```

Providers must implement all eight operations and respond to the protocol handshake. See [CLI provider protocol](CLI_PROVIDER_PROTOCOL.md) for the wire contract and an in-process integration example.

## File and secret handling

- Input files are read with the MJKLIC document-size bound.
- Output files are created exclusively. Existing files are never replaced; choose a new output path rather than relying on overwrite behavior.
- On Unix, newly-created license outputs use owner-only file permissions (mode `0600`).
- Provider frames are bounded to 1 MiB and use strict JSON decoding.
- The CLI does not invoke a shell to start providers.
- Do not put passphrases, private-key bytes, recovery phrases, or other secrets in command-line arguments, provider references, or logs.
- Key references are host-defined identifiers. The host provider is responsible for securely resolving them and for authenticating caller context such as the subject, audience, and current device.
- A successful structural inspection is not a successful cryptographic verification.

The CLI is developer tooling, not a replacement for secure host authentication, key custody, or independent trust infrastructure. The Rust port is not production-ready until its documented Cargo checks, source-suite parity review, cross-language verification, and security review have passed.
