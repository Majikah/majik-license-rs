# Installation and implementation guide

This guide covers both sides of a software license:

- **Publisher:** creates and signs license files, distributes them, and operates any trust, activation, or revocation services required by its product.
- **Application:** receives a license, verifies it against trusted publisher information, and decides whether the signed grant allows the requested feature.

The examples use the Rust API. They do not use TypeScript constructors or asynchronous TypeScript methods.

> **Security boundary:** the SDK does not authenticate customers or operate your backend. Your application must bind each subject to an authenticated account, configure issuer trust independently, and enforce important operations on a trusted server. A client-side check can be modified by the device owner.

## 1. Install

MajikLicense requires Rust 1.89 or newer.

After the crate is published, add the SDK:

~~~bash
cargo add majik-license
~~~

Or add it manually:

~~~toml
[dependencies]
majik-license = "0.1"
majik-key = "1.4.0"
jiff = "1.1"
serde_json = "1"
uuid = { version = "1", features = ["v4"] }
~~~

The package is named majik-license and the library is imported as majik_license. The default build is library-only. The optional cli feature adds the mjklic command-line binary and its dependencies.

## 2. Understand the license inputs

A license describes a signed grant. The publisher chooses the product and account it applies to, the features it allows, and any usage rules.

| Input | What it controls | Example / available choices |
|---|---|---|
| licenseId | Unique ID for the grant. Generate a new ID for every newly issued license. | UUID from your application. |
| issuer.issuerId | Stable publisher identity. | publisher.example. |
| issuer.keyId | Publisher's key identifier. | publisher-signing-key-2026. |
| issuer.signerId | Fingerprint/identity of the actual signing-key set. Must match the key used by the issuer service. | Fingerprint returned by the publisher's Majik Key handle. |
| audience | Exact application/product identifiers allowed to use the license. | com.publisher.image-editor, com.publisher.audio-editor. |
| subject / subjects | End-user or organization accounts receiving rights. | One subject for a single-user grant; subjects array for multiple users. |
| entitlements | Features or capabilities granted. | image.export, audio.master, document.batch-export. |
| scope | Whether a right applies to the entire license or one recipient. | license, or subject with a subjectId. |
| quantity / unit | Optional numeric allowance on a grant. | 500 exports. |
| validity.issuedAt | Issuance time in canonical UTC ISO-8601 format. | 2026-12-27T00:00:00.000Z. |
| validity.notBefore | Optional earliest allowed time. | Omit for immediate use after issuance. |
| validity.expiresAt | Optional expiry. Omit for no date-based expiry. | A publisher-selected UTC timestamp. |
| acceptancePolicy | Whether recipients must sign acceptance before finalization. | none, all, or threshold with a positive threshold. |
| activationPolicy | Whether a separate activation receipt is required after finalization. | none or required. |
| subjectProofPolicy | Whether a subject key must be enrolled at issuance or prove current control later. | none, enrollment, or session with maxAgeSeconds. |
| deviceBindingPolicy | Whether a registered-device key proof is required. | none, or registered-key with required true and optional fingerprint allowlist. |
| constraints | Additional signed usage conditions. | Maximum device count, app-version range, region allowlist. |
| revocation | Reference to separately maintained revocation status. | Publisher-generated revocation ID and trusted status source. |
| extensions | Namespaced extra data or critical rules. | Public metadata only; critical extensions need a trusted evaluator. |

Discriminator values use lower-case kebab-case. For example, acceptance is {"mode":"none"}, activation is {"mode":"required"}, and a subject-scoped entitlement is {"kind":"subject","subjectId":"customer-123"}.

### Select a policy your host can support

| Product requirement | Signed policy |
|---|---|
| Issue directly to an authenticated account without a recipient signature step. | acceptancePolicy: none |
| Require every listed recipient to accept a shared grant. | acceptancePolicy: all; enroll and prove each recipient key. |
| Require a minimum number of recipients to accept. | acceptancePolicy: threshold with threshold: N; enroll and prove recipient keys. |
| No separate first-run activation. | activationPolicy: none |
| Require a trusted activation service before use. | activationPolicy: required plus an activation verifier and durable seat state. |
| Require ongoing proof that a user controls an enrolled subject key. | subjectProofPolicy: session plus a production challenge-state provider. |
| Restrict use to registered devices. | deviceBindingPolicy: registered-key plus device registry/proof providers. |

Do not enable a policy unless you have implemented its required host provider and support process.

## 3. Initialize the factory and publisher issuer

The factory validates drafts and serializes documents. The issuer service signs drafts using a publisher-controlled Majik Key handle.

The SDK does not create or unlock the publisher's key. Load the already provisioned key from your secure key-management boundary. Do not hard-code key bytes, a password, or recovery material.

~~~rust
use std::sync::{Arc, Mutex};

use majik_key::MajikKey;
use majik_license::adapters::majik_key::SharedMajikKey;
use majik_license::adapters::majik_signature::{
    MajikSignatureAdapter, MajikSignatureV2Adapter,
};
use majik_license::core::cbor::{CborV1Codec, DeterministicCborCodec};
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use majik_license::issuer::{
    MajikLicenseIssuer, MajikLicenseIssuerV1Service,
    MajikLicenseIssuerV1ServiceOptions,
};

// Connect this function to the publisher's secure Majik Key integration.
// It must return an unlocked key handle without exporting private key bytes.
fn load_publisher_key() -> Result<MajikKey, Box<dyn std::error::Error>> {
    unimplemented!("connect this function to the publisher's Majik Key integration")
}

fn create_issuer() -> Result<
    (MajikLicenseFactory, MajikLicenseIssuer, SharedMajikKey),
    Box<dyn std::error::Error>,
> {
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default())?;

    let signing_key: SharedMajikKey = Arc::new(Mutex::new(load_publisher_key()?));
    let cbor: Arc<dyn DeterministicCborCodec> = Arc::new(CborV1Codec::new());
    let signature_adapter: Arc<dyn MajikSignatureAdapter> =
        Arc::new(MajikSignatureV2Adapter::signing(signing_key.clone()));

    let service = MajikLicenseIssuerV1Service::new(MajikLicenseIssuerV1ServiceOptions {
        issuer_id: "publisher.example".to_owned(),
        issuer_key_id: "publisher-signing-key".to_owned(),
        signing_key: signing_key.clone(),
        factory: factory.clone(),
        cbor,
        signature_adapter,
        allow_experimental: false,
        subject_enrollment_state_provider: None,
    })?;

    let issuer = MajikLicenseIssuer::new(Arc::new(service));
    Ok((factory, issuer, signing_key))
}
~~~

Call create_issuer once during publisher-service initialization and keep the key handle inside the trusted publisher process. The example leaves load_publisher_key for your key-management integration because key creation, unlocking, authorization, storage, and recovery are product-specific security decisions.

The configured issuer ID and key ID must match the issuer descriptor in every draft. The draft's signerId must match the fingerprint of the actual signing key.

## 4. Issue a license to one end-user

A single-user draft uses the subject property. Its subjectId should be the stable ID of the account your service has authenticated.

~~~rust
use serde_json::json;
use uuid::Uuid;
use jiff::Timestamp;
use majik_license::issuer::IssueOptions;

// Obtain these from the authenticated publisher setup.
let (factory, issuer, signing_key) = create_issuer()?;
let issuer_fingerprint = signing_key
    .lock()
    .map_err(|_| "publisher key handle is unavailable")?
    .fingerprint()
    .to_owned();

let draft = factory.create_single_user_license_draft(&json!({
    "licenseId": Uuid::new_v4().to_string(),
    "issuer": {
        "issuerId": "publisher.example",
        "keyId": "publisher-signing-key",
        "signerId": issuer_fingerprint
    },
    "audience": ["com.publisher.image-editor"],
    "subject": { "subjectId": "account-123" },
    "entitlements": [
        { "name": "image.export", "scope": { "kind": "license" } },
        { "name": "image.layers.unlimited", "scope": { "kind": "license" } }
    ],
    "validity": { "issuedAt": Timestamp::now().to_string() },
    "acceptancePolicy": { "mode": "none" },
    "activationPolicy": { "mode": "none" }
}))?;

let license = issuer.issue(&draft, &IssueOptions::default())?;
let license_bytes = factory.to_cbor(&license)?;
std::fs::write("account-123.mjklic", license_bytes)?;
~~~

This example is perpetual because it omits expiresAt. To time-limit a license, include a canonical UTC expiresAt timestamp produced by your date/time code. Do not use a user-provided clock value as trusted verification time.

With acceptance mode none, the issuer finalizes during issuance. With all or threshold, issuance returns a pending license.

## 5. Issue one license for multiple end-users

A multi-user license has a subjects array with at least two recipients. Each subject must have a stable ID from the publisher's account system.

~~~rust
let draft = factory.create_multi_user_license_draft(&json!({
    "licenseId": Uuid::new_v4().to_string(),
    "issuer": {
        "issuerId": "publisher.example",
        "keyId": "publisher-signing-key",
        "signerId": issuer_fingerprint
    },
    "audience": ["com.publisher.audio-editor"],
    "subjects": [
        { "subjectId": "studio-user-001" },
        { "subjectId": "studio-user-002" },
        { "subjectId": "studio-user-003" }
    ],
    "entitlements": [
        { "name": "audio.render", "scope": { "kind": "license" } },
        {
            "name": "audio.collaboration",
            "scope": { "kind": "subject", "subjectId": "studio-user-001" }
        }
    ],
    "validity": { "issuedAt": Timestamp::now().to_string() },
    "acceptancePolicy": { "mode": "none" },
    "activationPolicy": { "mode": "none" }
}))?;

let license = issuer.issue(&draft, &IssueOptions::default())?;
std::fs::write("studio-license.mjklic", factory.to_cbor(&license)?)?;
~~~

This creates one shared license for three named accounts. License-scoped entitlements apply to the whole license; subject-scoped entitlements apply only to the named subject. During verification, the application must still supply the currently authenticated subject ID.

### Require recipients to sign acceptance

To require every recipient to accept, change the policy to {"mode":"all"}. Each accepting subject needs a public key binding in the draft and must prove possession through the issuance-time enrollment flow. The publisher then:

1. Creates an enrollment challenge for the exact subject and key fingerprint.
2. Sends the challenge to the recipient application.
3. Has the recipient sign the challenge using its local key handle.
4. Supplies each resulting SubjectEnrollmentProofInputV1 in IssueOptions.subject_enrollment_proofs.
5. Issues the pending license, collects one acceptance response per required subject, and finalizes when the policy is satisfied.

A multi-user acceptance workflow needs host-managed challenge storage and authenticated subject-to-key binding. Do not mark a key as enrolled merely because a fingerprint was supplied.

## 6. Accept a license in the end-user application

Recipient acceptance is needed only when the signed acceptance policy requires it. The recipient application must independently trust the publisher and use the local key belonging to the authenticated account.

The API provides MajikLicenseRecipientV1Service and MajikKeyProvider. The recipient service verifies the issuer signature and existing acceptance records before adding one new signature. The key provider must resolve the subject from authenticated local account state; a text field or CLI --subject value is not proof of identity.

See the [API reference](API_REFERENCE.md) for recipient service options and the [CLI provider protocol](docs/CLI_PROVIDER_PROTOCOL.md) for host integration. Production acceptance also requires the publisher's independent issuer-trust record to be distributed securely to the end-user application.

After each acceptance, send the response to the publisher. The publisher collects it against the latest pending version and finalizes once the signed policy is satisfied.

## 7. Verify and authorize an end-user

Verify the license when performing a sensitive feature check, using trusted values from your authentication and configuration systems.

The full verifier needs an independent issuer-trust provider. A minimal static provider is useful for a test or small deployment:

~~~rust
use std::error::Error;
use majik_license::core::types::issuer::{IssuerTrustProvider, TrustedIssuerKey};

struct OneIssuerTrust {
    trusted_key: TrustedIssuerKey,
}

impl IssuerTrustProvider for OneIssuerTrust {
    fn resolve(
        &self,
        issuer_id: &str,
        key_id: &str,
    ) -> Result<Option<TrustedIssuerKey>, Box<dyn Error + Send + Sync>> {
        let matches = self.trusted_key.issuer_id == issuer_id
            && self.trusted_key.key_id == key_id;
        Ok(matches.then(|| self.trusted_key.clone()))
    }
}
~~~

Populate TrustedIssuerKey from a publisher trust record delivered through an authenticated channel. It includes issuer ID, key ID, signer ID, public key descriptors, status, and optional trust validity dates. Do not build it by blindly copying a key from the license being checked.

Create a verifier using your own provider implementations:

~~~rust
use majik_license::adapters::majik_signature::MajikSignatureV2Adapter;
use majik_license::core::cbor::CborV1Codec;
use majik_license::core::types::options::VerificationOptions;
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use majik_license::verifier::{
    LicenseVerificationInput, MajikLicenseVerifierV1Service,
    MajikLicenseVerifierV1ServiceOptions,
};
use jiff::Timestamp;

let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default())?;
let cbor = CborV1Codec::new();
let signature = MajikSignatureV2Adapter::verification_only();
let issuer_trust = OneIssuerTrust { trusted_key: load_trusted_issuer_key()? };

let verifier = MajikLicenseVerifierV1Service::new(MajikLicenseVerifierV1ServiceOptions {
    factory: &factory,
    cbor: &cbor,
    signature: &signature,
    issuer_trust: &issuer_trust,
    activation_receipt_verifier: None,
    revocation_provider: None,
    critical_extension_evaluator: None,
    subject_session_state: None,
    device_key_registry: None,
    device_proof_state: None,
    allow_experimental: false,
});

let license = factory.parse_cbor(&std::fs::read("account-123.mjklic")?)?;
let context = VerificationOptions {
    audience: Some("com.publisher.image-editor".to_owned()),
    subject_id: Some(authenticated_account_id.clone()),
    now: Some(Timestamp::now().to_string()),
    ..VerificationOptions::default()
};

let result = verifier.verify_detailed(
    LicenseVerificationInput::License(&license),
    &context,
);

if !result.valid || !result.finalized || !result.usable {
    return Err("license is not currently usable".into());
}
~~~

The example assumes load_trusted_issuer_key reads a pre-provisioned trust record and authenticated_account_id comes from your application's login/session system. Implement those functions with your own secure services. When using activation, revocation, critical extensions, or required subject/device proofs, configure the relevant provider instead of leaving it as None.

### Understand the verification result

| Field | Meaning |
|---|---|
| valid | Document passes structure, trust, signature, and configured verification checks. |
| finalized | Issuer finalized the lifecycle; pending documents are not usable. |
| activation_status | not-required, required, activated, or invalid. |
| usable | All required verification and runtime gates have passed. |
| checks | Individual results for structure, trust, signatures, validity, audience, subject, activation, revocation, device, and extensions. |
| issues | Stable issue codes and human-readable descriptions. |

A license may be cryptographically valid and finalized but not usable because activation or another required proof is missing. Do not authorize an entitlement based on valid alone.

## 8. Use protect() for gated features

MajikLicenseRuntime connects one validated license with the full verifier and host verification context. It verifies again before testing an entitlement or calling the protected closure.

~~~rust
use majik_license::core::types::entitlement::EntitlementRequirement;
use majik_license::runtime::MajikLicenseRuntime;

// Reuse the license, verifier, and trusted context from the previous section.
let runtime = MajikLicenseRuntime::new(&license, &verifier, context);

let requirement = EntitlementRequirement {
    name: "image.export".to_owned(),
    subject_id: Some(authenticated_account_id.clone()),
    minimum_quantity: None,
};

runtime.protect(&requirement, || {
    export_current_image();
})?;
~~~

Use protect() around local feature actions that should not run without the grant. Use assert_entitlement() when you need an explicit check before doing more work.

This is not local tamper protection. A modified client can bypass its own checks. Check cloud rendering, paid API calls, storage access, shared collaboration, and other valuable operations on the publisher's backend too.

## 9. Full product examples

The same lifecycle works for different applications. Choose a distinct audience string for each product and separate entitlement names for each paid feature. These examples assume the publisher setup above.

### Image editing application

Grant an account image editing and export rights:

~~~rust
let draft = factory.create_single_user_license_draft(&json!({
    "licenseId": Uuid::new_v4().to_string(),
    "issuer": {
        "issuerId": "publisher.example",
        "keyId": "publisher-signing-key",
        "signerId": issuer_fingerprint
    },
    "audience": ["com.publisher.image-editor"],
    "subject": { "subjectId": customer_account_id },
    "entitlements": [
        { "name": "image.layers", "scope": { "kind": "license" } },
        { "name": "image.export", "scope": { "kind": "license" } },
        { "name": "image.batch-export", "scope": { "kind": "license" }, "quantity": 100, "unit": "exports-per-month" }
    ],
    "validity": { "issuedAt": Timestamp::now().to_string() },
    "acceptancePolicy": { "mode": "none" },
    "activationPolicy": { "mode": "none" }
}))?;
let license = issuer.issue(&draft, &IssueOptions::default())?;
std::fs::write("image-editor.mjklic", factory.to_cbor(&license)?)?;
~~~

When the user exports an image, verify with audience com.publisher.image-editor, the authenticated account ID, and trusted current time. Call protect() with image.export before running the export. Enforce cloud-backed export on your server too.

### Audio editing application

Grant a studio and named users multitrack editing and high-quality rendering:

~~~rust
let draft = factory.create_multi_user_license_draft(&json!({
    "licenseId": Uuid::new_v4().to_string(),
    "issuer": {
        "issuerId": "publisher.example",
        "keyId": "publisher-signing-key",
        "signerId": issuer_fingerprint
    },
    "audience": ["com.publisher.audio-editor"],
    "subjects": [
        { "subjectId": "studio-user-001" },
        { "subjectId": "studio-user-002" }
    ],
    "entitlements": [
        { "name": "audio.multitrack", "scope": { "kind": "license" } },
        { "name": "audio.high-quality-render", "scope": { "kind": "license" } },
        { "name": "audio.collaboration", "scope": { "kind": "subject", "subjectId": "studio-user-001" } }
    ],
    "validity": { "issuedAt": Timestamp::now().to_string() },
    "acceptancePolicy": { "mode": "none" },
    "activationPolicy": { "mode": "none" }
}))?;
let license = issuer.issue(&draft, &IssueOptions::default())?;
std::fs::write("studio-audio.mjklic", factory.to_cbor(&license)?)?;
~~~

On sign-in, pass the current studio member's authenticated subject ID and audience com.publisher.audio-editor. The license-scoped render grant applies to both listed users; the collaboration grant applies only to studio-user-001. For concurrent-seat enforcement, implement shared activation/seat state rather than relying only on the subjects array.

### Document editing application

Grant a team editing rights and a batch-export allowance:

~~~rust
let draft = factory.create_multi_user_license_draft(&json!({
    "licenseId": Uuid::new_v4().to_string(),
    "issuer": {
        "issuerId": "publisher.example",
        "keyId": "publisher-signing-key",
        "signerId": issuer_fingerprint
    },
    "audience": ["com.publisher.document-editor"],
    "subjects": [
        { "subjectId": "team-member-001" },
        { "subjectId": "team-member-002" },
        { "subjectId": "team-member-003" }
    ],
    "entitlements": [
        { "name": "document.edit", "scope": { "kind": "license" } },
        { "name": "document.batch-export", "scope": { "kind": "license" }, "quantity": 250, "unit": "exports" }
    ],
    "validity": { "issuedAt": Timestamp::now().to_string() },
    "acceptancePolicy": { "mode": "none" },
    "activationPolicy": { "mode": "none" }
}))?;
let license = issuer.issue(&draft, &IssueOptions::default())?;
std::fs::write("team-documents.mjklic", factory.to_cbor(&license)?)?;
~~~

Verify each user's identity separately. Store and update the batch-export counter in publisher-controlled storage if the allowance must be shared across devices or reset monthly. The signed quantity is a grant value; it is not a distributed counter or payment system.

## 10. Use the CLI for quick issuance

The CLI is optional. Build it from the repository checkout:

~~~bash
cargo install majik-key --features cli
majik-key generate
~~~

The interactive flow creates a recovery phrase and a passphrase-encrypted key file. Record the file path and public fingerprint; store the recovery phrase offline. Then build the optional license CLI from this repository checkout:

~~~bash
cargo run --locked --features cli --bin mjklic -- --help
~~~

Create a JSON draft with the fields shown above and validate it:

~~~bash
mjklic draft validate ./license-draft.json
~~~

Set MJKLIC_CLI_PROVIDER_MODULE to the trusted provider executable. The provider resolves a non-secret key reference to the publisher's local key handle and supplies lifecycle handlers:

~~~powershell
$env:MJKLIC_CLI_PROVIDER_MODULE = "C:\Program Files\Publisher\mjklic-provider.exe"
mjklic issue .\license-draft.json --issuer-key publisher-key --output .\customer-license.mjklic
~~~

The license CLI does not generate a publisher key; the separate Majik Key CLI does. Never pass private-key bytes, passwords, seeds, or recovery phrases as command-line arguments.

For multi-party acceptance, use accept, collect, and finalize. For all command arguments and output rules, see [CLI_README.md](CLI_README.md). For external provider framing, see [docs/CLI_PROVIDER_PROTOCOL.md](docs/CLI_PROVIDER_PROTOCOL.md).

## 11. Production checklist

Before using the SDK with customers:

- Keep issuer signing keys in secure local or hardware-backed storage and maintain a recovery and rotation process.
- Deliver trusted issuer public-key records through an authenticated channel.
- Bind subject IDs to authenticated application accounts.
- Configure trusted time and define offline-use policy.
- Use durable shared providers for activation, challenge/replay state, devices, seats, and revocation.
- Evaluate critical extensions and fail closed when their meaning is unknown.
- Test tampering, replay, expired challenges, stale revocation results, missing proof, provider failures, and oversized files.
- Enforce valuable server operations independently of local protect() checks.
- Review [SECURITY.md](SECURITY.md) and the [threat model](docs/THREAT_MODEL.md).
