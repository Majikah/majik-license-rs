# MJKLIC CLI provider protocol

The Rust CLI supports host-owned key custody, issuer trust, and verification through a versioned subprocess protocol. Rust trait objects are not a stable cross-version dynamic-library ABI, so the CLI does not attempt to load an arbitrary Rust library and cast exported pointers into SDK traits.

The same operations are also available through an in-process handler API when a host embeds the CLI functionality directly.

## Provider registration

Set `MJKLIC_CLI_PROVIDER_MODULE` to a trusted executable path. The variable name is retained from the TypeScript CLI for configuration continuity; the Rust implementation expects a process executable, not an ESM module path.

The CLI starts the executable directly with the single argument:

```text
--mjklic-cli-provider
```

It does not invoke a shell. Standard input and output are reserved for protocol messages. Provider diagnostics belong on standard error.

## Framing and limits

Each invocation is one process and one JSON request:

1. The CLI starts the configured executable.
2. The CLI writes one UTF-8 JSON object followed by a newline to standard input.
3. The provider reads the request to end-of-file.
4. The provider writes one UTF-8 JSON response followed by a newline to standard output and exits.
5. The CLI checks the process exit status and validates the response shape.

The maximum encoded request or response frame is 1 MiB. JSON is parsed using the SDK's strict duplicate-aware JSON codec. The provider should not emit logs, banners, or progress text on standard output.

## Protocol version 1

Every request includes:

```json
{
  "protocol": "MJKLIC-CLI-PROVIDER",
  "version": 1,
  "operation": "handshake",
  "options": null
}
```

The handshake response identifies the supported operations:

```json
{
  "protocol": "MJKLIC-CLI-PROVIDER",
  "version": 1,
  "handlers": [
    "validateDraft",
    "issue",
    "accept",
    "collect",
    "finalize",
    "inspect",
    "verify",
    "entitlements"
  ]
}
```

All eight handler names are required. Duplicate names, missing operations, an unsupported protocol identifier, or an unsupported version reject provider setup.

Operation requests use the same envelope, with the corresponding operation name and its typed options. Option object field names use camelCase to match the TypeScript command contracts; the Rust public structs retain snake_case field names.

Example issue request:

```json
{
  "protocol": "MJKLIC-CLI-PROVIDER",
  "version": 1,
  "operation": "issue",
  "options": {
    "draftPath": "./license-draft.json",
    "issuerKeyPath": "publisher-key-reference",
    "outputPath": "./license.mjklic"
  }
}
```

Supported operation names:

- `validateDraft`
- `issue`
- `accept`
- `collect`
- `finalize`
- `inspect`
- `verify`
- `entitlements`

Path values and configured key/trust references are serialized as options. The CLI does not send private-key bytes or passphrases. The provider's host environment remains responsible for deciding whether a reference is authorized and resolving it to local resources.

Successful and failed operation responses use:

```json
{
  "protocol": "MJKLIC-CLI-PROVIDER",
  "version": 1,
  "result": {
    "ok": true,
    "command": "issue",
    "data": {
      "format": "MJKLIC",
      "licenseId": "license-example",
      "lifecycleState": "finalized",
      "outputPath": "./license.mjklic"
    },
    "message": "issue completed"
  }
}
```

Failure responses set `ok` to `false` and include stable `code` and human-readable `message` fields. Do not put secrets, raw provider exception details, or key material in results.

## Implementing a provider

A host can implement `MajikLicenseCliHandlers` and serve it over standard I/O. A minimal provider executable can use the public SDK entrypoint:

```rust,ignore
use majik_license::cli::{
    serve_cli_provider_stdio,
    LifecycleCliDependencies,
    LifecycleCliHandlers,
    create_lifecycle_cli_handlers,
};
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use std::sync::Arc;

fn run_provider() -> Result<(), Box<dyn std::error::Error>> {
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default())?;
    let dependencies: Arc<dyn LifecycleCliDependencies> =
        Arc::new(MySecureHostDependencies::new()?);
    let handlers = create_lifecycle_cli_handlers(factory, dependencies);
    serve_cli_provider_stdio(&handlers)?;
    Ok(())
}

fn main() {
    if let Err(error) = run_provider() {
        eprintln!("Provider failed: {error}");
        std::process::exit(2);
    }
}
```

The example intentionally leaves `MySecureHostDependencies` to the application. It must resolve issuer and recipient keys through the host's secure key-management system, enforce issuer identity, independently resolve trusted issuer keys, and construct a verifier using trusted time and authenticated request context. It must not accept private key bytes or passphrases through CLI options.

The SDK also exports `LifecycleCliDependencies`, `CliVerifier`, `create_lifecycle_cli_handlers`, and `run_program` for hosts that prefer in-process integration rather than a child process.

## Security requirements for host implementations

- Resolve issuer keys by configured issuer identity and key ID; do not infer trust from keys embedded in the license document.
- Resolve recipient subject identity from authenticated local host state; do not treat a command-line `--subject` value as proof of identity.
- Keep private keys and recovery material inside the host key-management boundary.
- Use a trusted issuer store and trusted verification time.
- Supply revocation, activation, critical-extension, device, and challenge-state providers when signed policy requires them.
- Return entitlements only after the full verifier reports a valid, finalized, currently usable license.
- Treat malformed requests, unknown operations, oversized frames, and unsupported versions as protocol errors.
- Keep protocol stdout free of logging and never include secret values in result messages.
