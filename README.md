# MajikLicense for Rust

**A native Rust SDK for issuing and verifying cryptographically authenticated software licenses.**

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

[![Crates.io](https://img.shields.io/crates/v/majik-license?logo=rust)](https://crates.io/crates/majik-license) ![crates downloads](https://img.shields.io/crates/d/majik-license?logo=rust&color=D34516&label=Downloads) [![Socket Badge](https://badge.socket.dev/cargo/package/majik-license)](https://badge.socket.dev/cargo/package/majik-license) [![Documentation](https://docs.rs/majik-license/badge.svg)](https://docs.rs/majik-license) [![License](https://img.shields.io/badge/License-Apache_2.0-D34516.svg)](./LICENSE) ![Rust](https://img.shields.io/badge/Rust-1.88%2B-D34516)

[![IANA MJKLIC](https://img.shields.io/badge/IANA-vnd.majikah.mjklic-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjklic)


MajikLicense helps software publishers create signed license documents, collect optional recipient acceptance, finalize grants, and verify whether a license may be used by a particular application and account.

The Rust crate is the native Rust implementation of the [MajikLicense TypeScript SDK](https://github.com/Majikah/majik-license). Both implementations follow the MJKLIC V1 document and lifecycle rules. The Rust implementation uses Rust-native types, traits, ownership, and synchronous provider interfaces.

[![API reference](https://img.shields.io/badge/API_reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)


> **Important:** MajikLicense is a licensing SDK, not a DRM system or a complete licensing service. It does not authenticate your customers, host your trust store, create your activation/revocation servers, or make a client application impossible to modify. Your application must supply trusted identity, key custody, issuer trust, durable state, and server-side enforcement for valuable operations.

## Start here

- [Installation and implementation guide](INSTALLATION_GUIDE.md) — install the crate, initialize publisher services, issue licenses, authorize users, use `protect()`, and follow complete product examples.
- [API reference](API_REFERENCE.md) — Rust modules, public services, provider traits, models, and important methods.
- [CLI guide](CLI_README.md) — build and use `mjklic` for validation, issue, acceptance, collection, finalization, inspection, and verification.
- [Contributing](CONTRIBUTING.md) — local setup, checks, and contribution expectations.
- [Security policy](SECURITY.md) — vulnerability reporting and deployment responsibilities.
- [Threat model](docs/THREAT_MODEL.md) — assets, trust boundaries, attack surfaces, controls, and residual risks.
- [CLI provider protocol](docs/CLI_PROVIDER_PROTOCOL.md) — the versioned subprocess contract for host integrations.

## Install

The crate requires Rust **1.89 or newer** and uses the Rust 2021 edition.

After the crate is published, add the library to an application:

```bash
cargo add majik-license
```

To build the optional command-line tool into a local checkout, enable the `cli` feature:

```bash
cargo run --locked --features cli --bin mjklic -- --help
```

[![Full CLI guide](https://img.shields.io/badge/Read_the_Full_CLI_Guide-EA7F05?style=for-the-badge)](./CLI_README.md)


The default feature set is empty. Library consumers do not compile the optional Clap dependency unless they enable `cli`.

For a source checkout:

```bash
git clone https://github.com/Majikah/majik-license-rs.git
cd majik-license-rs
cargo check --locked
```

## Quick start: create and encode a draft

A draft contains claims but is not signed and does not grant access. The issuer service signs it later.

```rust
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default())?;

    let draft = factory.create_single_user_license_draft(&json!({
        "licenseId": "license-example-001",
        "issuer": {
            "issuerId": "publisher.example",
            "keyId": "publisher-signing-key",
            "signerId": "publisher-key-fingerprint"
        },
        "audience": ["com.publisher.desktop"],
        "subject": { "subjectId": "customer-123" },
        "entitlements": [
            { "name": "editor.export", "scope": { "kind": "license" } }
        ],
        "validity": {
            "issuedAt": "2026-01-01T00:00:00.000Z"
        },
        "acceptancePolicy": { "mode": "none" },
        "activationPolicy": { "mode": "none" }
    }))?;

    println!("Validated draft for {}", draft.payload().license_id);
    Ok(())
}
```

Replace the example identifiers and timestamp with values from your application. In production, use a unique license ID, an authenticated subject ID, the publisher's actual issuer identity, and an issuance time from your chosen time source.

Continue to the [installation guide](INSTALLATION_GUIDE.md) for signing, saving the `.mjklic` file, configuring verification, and authorizing an end-user.

## How the lifecycle works

1. **Create a draft.** The publisher defines the issuer, product audience, recipients, entitlements, validity, and policies.
2. **Issue.** The issuer service signs the exact claims using a publisher-controlled key.
3. **Accept, when required.** Each designated recipient may add an acceptance signature to the pending license.
4. **Collect and finalize.** The issuer collects valid recipient responses and finalizes the license when the signed acceptance policy is satisfied.
5. **Verify.** The application verifies issuer trust and signatures against independently configured trust and authenticated request context.
6. **Authorize.** Runtime helpers expose entitlements only when the license is valid, finalized, and currently usable.

A license with no recipient acceptance requirement can be finalized during issuance. A license that requires acceptance remains pending until its required signatures are collected and the issuer finalizes it.

## Key concepts

| Term         | Meaning                                                                                    |
| ------------ | ------------------------------------------------------------------------------------------ |
| Issuer       | The publisher or authority that signs the license.                                         |
| Subject      | A person, account, or organization receiving rights.                                       |
| Audience     | The exact application or product identifier allowed to use the license.                    |
| Entitlement  | A named right, such as image export, audio rendering, or document conversion.              |
| Acceptance   | An optional recipient signature accepting the issuer-signed grant.                         |
| Activation   | A separate, optional gate that requires a detached activation receipt.                     |
| Verification | Checks structure, trust, signatures, validity, audience, subject, and configured policies. |
| Usable       | The final authorization outcome after all required runtime gates pass.                     |

## Design and security boundaries

- Issuer trust must come from an independently configured trust source. A key embedded in a license is not a trust anchor.
- Bind each license subject to the identity authenticated by your own application.
- Keep private keys, seeds, passphrases, and recovery material inside your key-management boundary.
- Use durable, shared state for challenge consumption, replay prevention, activation, and seat accounting.
- Treat license metadata as display-only information; it is not signed authorization data.
- Reverify before entitlement-sensitive operations. Enforce valuable server-side operations on a trusted backend.
- Parsing and inspecting a document do not prove that it is authentic, finalized, activated, or usable.

The Rust crate forbids unsafe Rust and applies bounded JSON/CBOR processing and bounded CLI provider framing. These controls reduce SDK-owned attack surfaces; they do not replace independent security review or host-side isolation.

## Protocol and compatibility

The TypeScript repository remains the behavioral reference for cross-language compatibility. Rust and TypeScript licenses are intended to interoperate under MJKLIC V1. The protocol specification is still subject to independent interoperability and security review; passing the repository tests is not a protocol certification or security audit.

---

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

**Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)

**GitHub**: [https://github.com/Majikah](https://github.com/Majikah)

**Project Repository**: [https://github.com/Majikah/majik-license-rs](https://github.com/Majikah/majik-license-rs)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)

