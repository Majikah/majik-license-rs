# Security policy

MajikLicense processes untrusted license documents and coordinates cryptographic providers. This project takes parser safety, key custody, trust configuration, and authorization boundaries seriously. Security controls in the SDK do not certify the SDK or a host application.

## Reporting a vulnerability

Please do not publish an unpatched vulnerability in a public issue. Use GitHub's private vulnerability reporting or a private security advisory for this repository when available.

Include the affected version or commit, the impact, relevant configuration, and a minimal reproduction. Do not include real private keys, seeds, mnemonics, passphrases, recovery phrases, customer records, or production license documents.

## Scope

Reports are relevant to JSON/CBOR parsing and resource limits; MJKLIC canonicalization and wire mapping; signature, signer, and algorithm policy; issuer trust; subject enrollment and acceptance; activation, device/session proofs, replay and seat handling; revocation freshness; runtime entitlement checks; secret handling; and CLI file I/O or provider subprocess execution.

## Security boundaries

- A license-embedded issuer name, public key, fingerprint, or metadata field does not establish trust. Configure issuer keys independently.
- A structurally valid document is not necessarily authentic, finalized, activated, or usable.
- The host application must bind the license subject to an authenticated account and provide the requested audience and trusted current time.
- The SDK does not manage publisher account authentication, production key recovery, activation or revocation servers, device registration, platform attestation, or durable shared state.
- Keep private keys, seeds, mnemonics, passphrases, recovery material, and derived secrets outside license documents, logs, errors, CLI arguments, and provider frames.
- Use atomic shared persistence for challenges, replay prevention, and seat inventory. Process-local memory is not sufficient for a multi-instance deployment.
- Enforce valuable operations on a trusted backend. A local client can be patched, debugged, or modified; `protect()` is a convenience authorization guard, not DRM.

## Implemented defensive controls

The Rust crate forbids unsafe Rust. Its JSON and CBOR paths apply protocol limits and reject malformed or non-deterministic input, duplicate keys, unsupported encodings, and trailing data. In-memory JSON processing is also bounded. Secret wrappers are non-cloneable, non-serializable, redact debug output, and zeroize on drop or explicit clearing.

The optional CLI bounds file input and provider messages, creates outputs exclusively, launches a configured provider without a shell, and applies a 30-second provider operation deadline. On Unix, newly created license output files request owner-only permissions (0600). Provider programs remain trusted host code; they are not sandboxed by the SDK.

See the [threat model](docs/THREAT_MODEL.md) for the detailed attack-surface map and residual risks, and the [CLI provider protocol](docs/CLI_PROVIDER_PROTOCOL.md) for subprocess requirements.

## Assurance and deployment

The repository's tests are regression coverage, not an independent cryptographic audit, security certification, sustained coverage-guided fuzz campaign, or proof of production multi-process correctness.

Before a production deployment, perform an independent protocol and cryptographic review, run sustained fuzzing and differential interoperability tests, test the actual host providers under concurrency and failure, and document trusted-time and offline-use policy. Review the exact crate release and deployment configuration rather than relying only on a passing local test suite.
