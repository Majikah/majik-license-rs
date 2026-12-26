# MajikLicense CLI

The Rust command-line application is named `mjklic`. It is optional and is compiled only when the Cargo `cli` feature is enabled. The default library build does not include Clap or the CLI binary.

The CLI supports draft validation and document inspection directly. Issuance, recipient acceptance, collection, finalization, cryptographic verification, and entitlement listing use a host provider because they require secure key custody and independent trust configuration.

## Build

From a checkout of this repository:

```bash
cargo run --locked --features cli --bin mjklic -- --help
cargo build --release --locked --no-default-features --features cli --bin mjklic
```

The binary is called `mjklic` and also accepts `majik-license` as the root command alias.

After the crate is published, install the executable with Cargo:

```bash
cargo install majik-license --features cli
mjklic --help
```

## Generate the publisher signing key

Publisher key creation is handled by the companion [Majik Key Rust CLI](https://github.com/Majikah/majik-key-rs), not by `mjklic`.

```bash
cargo install majik-key --features cli
majik-key generate
```

The interactive flow creates a 24-word recovery phrase, prompts for a passphrase, asks you to confirm selected recovery words, and saves a passphrase-encrypted key file in the current directory. Record the file path and public fingerprint. Store the recovery phrase offline; never put it in source code, shell history, license documents, or provider arguments.

Configure your trusted provider to open that encrypted key file using a non-secret key reference and unlock it through your deployment's secret-management policy.

## Validate an unsigned draft

Create a JSON file containing MJKLIC V1 payload claims, then run:

```bash
mjklic draft validate ./license-draft.json
```

Validation checks structure and input rules. It does not sign the draft, prove issuer trust, activate the license, or authorize a user.

## Issue a license

```bash
mjklic issue ./license-draft.json \
  --issuer-key publisher-key-reference \
  --output ./license.mjklic
```

The provider resolves the issuer key reference to a publisher-controlled local key. The issuer identity and key fingerprint must match the draft. If the acceptance policy is `none`, the issuer can finalize the license immediately. Otherwise, issuance produces a pending license.

## Accept a pending license

```bash
mjklic accept ./license-pending.mjklic \
  --subject customer-123 \
  --audience com.publisher.desktop \
  --key recipient-key-reference \
  --trust-store ./trust/publishers.json \
  --output ./license-response.mjklic
```

The host provider must resolve the subject from authenticated account context and use the corresponding local key. The issuer must be trusted independently; the public key embedded in the license is not sufficient.

## Collect responses and finalize

The issuer collects a response against the latest pending document:

```bash
mjklic collect ./license-pending.mjklic ./license-response.mjklic \
  --issuer-key publisher-key-reference \
  --output ./license-collected.mjklic

mjklic finalize ./license-collected.mjklic \
  --issuer-key publisher-key-reference \
  --output ./license-final.mjklic
```

Collection rejects a changed payload, modified existing signature, an ineligible signer, or a response that adds anything other than one new recipient acceptance. The issuer finalizes only when the signed acceptance policy is satisfied.

## Inspect, verify, and list entitlements

```bash
mjklic inspect ./license.mjklic

mjklic verify ./license.mjklic \
  --trust-store ./trust/publishers.json \
  --audience com.publisher.desktop \
  --subject customer-123

mjklic entitlements ./license.mjklic \
  --trust-store ./trust/publishers.json \
  --audience com.publisher.desktop \
  --subject customer-123
```

Inspection reports document structure and lifecycle state; it explicitly does not prove cryptographic validity. Verification needs an independently configured issuer trust source. Entitlements are returned only when the verifier reports a valid, finalized, currently usable license. A license waiting for required activation is not usable.

When your policy requires activation, subject-session proof, device proof, or other external evidence, configure the corresponding host provider and pass the supported evidence through the command options.

## Configure a host provider

Set `MJKLIC_CLI_PROVIDER_MODULE` to an absolute path to a trusted provider executable. The variable name is retained for configuration compatibility; in the Rust CLI it refers to a process executable, not a JavaScript module.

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

The provider implements the versioned `MJKLIC-CLI-PROVIDER` standard-input/standard-output contract and must advertise all eight operations. See the [provider protocol specification](docs/CLI_PROVIDER_PROTOCOL.md) for framing, request/response examples, implementation hooks, and security requirements.

## Output, exit codes, and safety

Every command accepts `--json` for a machine-readable response. The response envelope contains `ok`, `command`, and `data` on success; failures include a stable `code` and human-readable `message`.

Exit codes are:

| Code | Meaning |
|---:|---|
| `0` | Success, help, or version output. |
| `1` | Operation failed. |
| `2` | Argument parsing or provider setup failed. |

Output paths are created exclusively. The CLI does not overwrite an existing file. Choose a new output path for each result. Do not put passphrases, private-key bytes, seeds, or recovery phrases in command-line arguments, key references, logs, or provider responses.

**Key generation:** the `mjklic` CLI does not create cryptographic keys. Generate and protect the publisher's signing key using Majik Key or your own approved key-management system, then let the trusted CLI provider resolve a non-secret key reference to that local key handle. The CLI only performs license operations with configured host integrations.
