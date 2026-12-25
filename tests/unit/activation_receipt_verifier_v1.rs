use ciborium::value::Value as CborValue;
use majik_license::activation::{
    activation_receipt_statement_to_wire, parse_activation_receipt_v1,
};
use majik_license::core::limits::DEFAULT_LICENSE_LIMITS;
use majik_license::core::types::activation::{
    ActivationAuthorityDescriptor, ActivationReceiptStatementV1,
};
use majik_license::core::types::key::{PublicKeyDescriptor, PublicKeyEncoding, SubjectKeyBinding};
use majik_license::core::types::proofs::LicenseDigest;
use serde_json::json;

fn statement() -> ActivationReceiptStatementV1 {
    ActivationReceiptStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        purpose: "activate-license".to_owned(),
        license_id: "license-001".to_owned(),
        finalized_license_digest: LicenseDigest {
            algorithm: "sha-256".to_owned(),
            value: "01".repeat(32),
        },
        issuer_id: "publisher.example".to_owned(),
        activation_authority: ActivationAuthorityDescriptor {
            authority_id: "activation.example".to_owned(),
            key_id: "activation-key".to_owned(),
        },
        subject_id: "subject-001".to_owned(),
        recipient_key_binding: SubjectKeyBinding {
            fingerprint: "recipient-fingerprint".to_owned(),
            keys: vec![PublicKeyDescriptor {
                key_id: "classic:ed25519".to_owned(),
                algorithm_id: "classic:ed25519".to_owned(),
                encoding: PublicKeyEncoding::Base64Url,
                public_key: "YWJj".to_owned(),
            }],
            enrolled_at: None,
            enrollment_proof_id: None,
        },
        recipient_key_fingerprint: "recipient-fingerprint".to_owned(),
        required_algorithms: vec!["classic:ed25519".to_owned()],
        device_key_fingerprint: None,
        activation_id: "activation-001".to_owned(),
        challenge_id: "challenge-001".to_owned(),
        activated_at: "2026-12-25T00:01:00.000Z".to_owned(),
        expires_at: Some("2027-12-25T00:01:00.000Z".to_owned()),
        seat_reference: Some("seat-001".to_owned()),
        activation_scope: Some("desktop".to_owned()),
    }
}

fn map_value<'a>(value: &'a CborValue, key: &str) -> &'a CborValue {
    let CborValue::Map(entries) = value else {
        panic!("expected CBOR map")
    };
    entries
        .iter()
        .find_map(|(candidate, value)| match candidate {
            CborValue::Text(candidate) if candidate == key => Some(value),
            _ => None,
        })
        .expect("map key must be present")
}

#[test]
fn activation_receipt_wire_maps_only_public_key_fields_to_byte_strings() {
    let wire = activation_receipt_statement_to_wire(&statement(), DEFAULT_LICENSE_LIMITS).unwrap();
    let binding = map_value(&wire, "recipientKeyBinding");
    let keys = map_value(binding, "keys");
    let CborValue::Array(keys) = keys else {
        panic!("expected key array")
    };
    let public_key = map_value(&keys[0], "publicKey");
    assert_eq!(public_key, &CborValue::Bytes(b"abc".to_vec()));
    assert_eq!(
        map_value(&wire, "activatedAt"),
        &CborValue::Text("2026-12-25T00:01:00.000Z".to_owned())
    );
}

fn receipt_json() -> serde_json::Value {
    let statement = statement();
    json!({
        "format":"MJKLIC-ACTIVATION-RECEIPT",
        "version":1,
        "statement": statement,
        "authoritySignature":{"version":2,"signerId":"trusted-authority"},
    })
}

#[test]
fn activation_receipt_wire_preserves_public_key_descriptor_array_order() {
    let mut value = statement();
    value.recipient_key_binding.keys.push(PublicKeyDescriptor {
        key_id: "pq:ml-dsa-87".to_owned(),
        algorithm_id: "pq:ml-dsa-87".to_owned(),
        encoding: PublicKeyEncoding::Base64Url,
        public_key: "ZGVm".to_owned(),
    });
    let wire = activation_receipt_statement_to_wire(&value, DEFAULT_LICENSE_LIMITS).unwrap();
    let keys = map_value(map_value(&wire, "recipientKeyBinding"), "keys");
    let CborValue::Array(keys) = keys else {
        panic!("expected key array")
    };
    assert_eq!(
        map_value(&keys[0], "publicKey"),
        &CborValue::Bytes(b"abc".to_vec())
    );
    assert_eq!(
        map_value(&keys[1], "publicKey"),
        &CborValue::Bytes(b"def".to_vec())
    );
    assert_eq!(
        map_value(&keys[0], "algorithmId"),
        &CborValue::Text("classic:ed25519".to_owned()),
    );
    assert_eq!(
        map_value(&keys[1], "algorithmId"),
        &CborValue::Text("pq:ml-dsa-87".to_owned()),
    );
}

#[test]
fn activation_receipt_parser_detaches_valid_receipts() {
    let parsed = parse_activation_receipt_v1(&receipt_json()).unwrap();
    assert_eq!(parsed.statement.license_id, "license-001");
    assert_eq!(
        parsed.statement.recipient_key_binding.keys[0].public_key,
        "YWJj"
    );
}

#[test]
fn activation_receipt_parser_rejects_unknown_fields() {
    let mut invalid = receipt_json();
    invalid["unexpected"] = json!(true);
    assert!(parse_activation_receipt_v1(&invalid).is_err());
    let mut invalid_statement = receipt_json();
    invalid_statement["statement"]["untrustedKey"] = json!("attacker-controlled");
    assert!(parse_activation_receipt_v1(&invalid_statement).is_err());
}

use jiff::Timestamp;
use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_license::activation::{
    create_activation_recipient_key_proof_v1, issue_activation_challenge_v1,
    verify_activation_recipient_key_proof_v1, ActivationAuthorityTrustProvider,
    ActivationChallengePreparationResult, ActivationChallengeRequest,
    ActivationEnrollmentSigningProvider, ActivationEnrollmentSigningRequest,
    ActivationReceiptVerifier, ActivationRecipientKeyEnrollment, ActivationStateConsumptionRequest,
    ActivationStateConsumptionResult, ActivationStateProvider,
    BuildActivationRecipientKeyProofStatementV1Options, CreateActivationRecipientKeyProofV1Options,
    MajikLicenseActivationReceiptVerifierV1, TrustedActivationAuthority,
    TrustedActivationAuthorityStatus, VerifyActivationRecipientKeyProofV1Options,
};
use majik_license::adapters::majik_key::{
    MajikKeyProvider, MajikKeyProviderAdapter, MajikKeyProviderAdapterOptions, SharedMajikKey,
};
use majik_license::adapters::majik_signature::{
    MajikSignatureAdapter, MajikSignatureDetachedSignRequest, MajikSignatureV2Adapter,
};
use majik_license::core::cbor::{CborV1Codec, DeterministicCborCodec};
use majik_license::core::utils::digests::sha256_digest;
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use majik_license::issuer::{
    IssueOptions, MajikLicenseIssuerPort, MajikLicenseIssuerV1Service,
    MajikLicenseIssuerV1ServiceOptions,
};
use majik_license::protocol::v1::canonical::MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN;
use serde_json::Value;
use std::error::Error;
use std::sync::{Arc, Mutex};

fn lifecycle_algorithms() -> Vec<String> {
    majik_signature::DEFAULT_SIGNATURE_ALGORITHMS
        .iter()
        .map(|algorithm| (*algorithm).to_owned())
        .collect()
}

fn create_key(label: &str) -> SharedMajikKey {
    let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default()).unwrap();
    Arc::new(Mutex::new(
        MajikKey::create(
            &mnemonic,
            "majik-license-phase-7-activation-test",
            Some(label),
            &MajikKeyCreateOptions::default(),
        )
        .unwrap(),
    ))
}

fn key_binding(key: SharedMajikKey, subject_id: &'static str) -> SubjectKeyBinding {
    MajikKeyProviderAdapter::new(
        move |_| Some(key.clone()),
        MajikKeyProviderAdapterOptions {
            algorithms: Some(lifecycle_algorithms()),
            allow_experimental: false,
        },
    )
    .unwrap()
    .get_subject_key_bindings(subject_id)
    .unwrap()
    .remove(0)
}

fn test_codec() -> Arc<dyn DeterministicCborCodec> {
    Arc::new(CborV1Codec::new())
}

fn timestamp_after(value: &str, seconds: i64) -> String {
    let parsed = value.parse::<Timestamp>().unwrap();
    format!(
        "{:.3}",
        Timestamp::from_second(parsed.as_second() + seconds).unwrap()
    )
}

fn activation_license(
    factory: &MajikLicenseFactory,
    issuer_key: &SharedMajikKey,
    now: &str,
) -> majik_license::core::model::MajikLicense {
    let claims = json!({
        "schema":"MJKLIC-PAYLOAD",
        "schemaVersion":1,
        "licenseId":"license-phase7-activation",
        "issuer":{
            "issuerId":"publisher.example",
            "keyId":"issuer-key",
            "signerId":issuer_key.lock().unwrap().fingerprint()
        },
        "audience":["com.example.application"],
        "subjects":[{"subjectId":"subject-001"}],
        "entitlements":[{"name":"feature.premium","scope":{"kind":"license"}}],
        "validity":{
            "issuedAt":now,
            "expiresAt":timestamp_after(now,600)
        },
        "acceptancePolicy":{"mode":"none"},
        "activationPolicy":{"mode":"required"}
    });
    let draft = factory.create_draft(&claims).unwrap();
    let cbor = test_codec();
    let signature = Arc::new(MajikSignatureV2Adapter::with_signing_key(
        issuer_key.clone(),
        cbor.clone(),
    ));
    let issuer = MajikLicenseIssuerV1Service::new(MajikLicenseIssuerV1ServiceOptions {
        issuer_id: "publisher.example".to_owned(),
        issuer_key_id: "issuer-key".to_owned(),
        signing_key: issuer_key.clone(),
        factory: factory.clone(),
        cbor,
        signature_adapter: signature,
        allow_experimental: false,
        subject_enrollment_state_provider: None,
    })
    .unwrap();
    issuer.issue(&draft, &IssueOptions::default()).unwrap()
}

fn provider_error(message: &str) -> Box<dyn Error + Send + Sync> {
    Box::new(std::io::Error::other(message.to_owned()))
}

#[derive(Default)]
struct MemoryActivationState {
    issued: Mutex<
        Option<(
            ActivationChallengeRequest,
            majik_license::core::types::activation::ActivationChallengeV1,
        )>,
    >,
    consumed: Mutex<Option<ActivationStateConsumptionRequest>>,
}

impl ActivationStateProvider for MemoryActivationState {
    fn issue_challenge(
        &self,
        request: &ActivationChallengeRequest,
    ) -> Result<
        majik_license::core::types::activation::ActivationChallengeIssueResult,
        Box<dyn Error + Send + Sync>,
    > {
        let expires = timestamp_after(&request.now, 120);
        let challenge = majik_license::core::types::activation::ActivationChallengeV1 {
            challenge_id: "activation-challenge-001".to_owned(),
            issued_at: request.now.clone(),
            expires_at: expires,
            seat_reference: Some("seat-001".to_owned()),
            activation_scope: request.activation_scope.clone(),
            recipient_key_enrollment: request.recipient_key_enrollment,
            nonce: match request.recipient_key_enrollment {
                ActivationRecipientKeyEnrollment::FirstTime => Some(vec![19; 32]),
                ActivationRecipientKeyEnrollment::PreEnrolled => None,
            },
            recipient_key_fingerprint: match request.recipient_key_enrollment {
                ActivationRecipientKeyEnrollment::FirstTime => {
                    Some(request.recipient_key_fingerprint.clone())
                }
                ActivationRecipientKeyEnrollment::PreEnrolled => None,
            },
            recipient_key_binding_digest: request.recipient_key_binding_digest.clone(),
            recipient_key_algorithms: request.recipient_key_algorithms.clone(),
        };
        *self
            .issued
            .lock()
            .map_err(|_| provider_error("activation state lock poisoned"))? =
            Some((request.clone(), challenge.clone()));
        Ok(
            majik_license::core::types::activation::ActivationChallengeIssueResult::Issued(
                Box::new(challenge),
            ),
        )
    }

    fn consume_challenge(
        &self,
        request: &ActivationStateConsumptionRequest,
    ) -> Result<ActivationStateConsumptionResult, Box<dyn Error + Send + Sync>> {
        let issued = self
            .issued
            .lock()
            .map_err(|_| provider_error("activation state lock poisoned"))?;
        let Some((expected, challenge)) = issued.as_ref() else {
            return Ok(ActivationStateConsumptionResult::ChallengeNotFound);
        };
        if request.activation_authority != expected.activation_authority
            || request.challenge_id != challenge.challenge_id
            || request.license_id != expected.license_id
            || request.finalized_license_digest != expected.finalized_license_digest
            || request.issuer_id != expected.issuer_id
            || request.subject_id != expected.subject_id
            || request.recipient_key_fingerprint != expected.recipient_key_fingerprint
            || request.device_key_fingerprint != expected.device_key_fingerprint
            || request.seat_reference != challenge.seat_reference
            || request.activation_scope != challenge.activation_scope
            || request.recipient_key_enrollment != expected.recipient_key_enrollment
            || request.recipient_key_binding_digest != expected.recipient_key_binding_digest
            || request.recipient_key_algorithms != expected.recipient_key_algorithms
        {
            return Ok(ActivationStateConsumptionResult::ChallengeBindingMismatch);
        }
        drop(issued);
        let mut consumed = self
            .consumed
            .lock()
            .map_err(|_| provider_error("activation state lock poisoned"))?;
        if let Some(previous) = consumed.as_ref() {
            if previous == request {
                return Ok(ActivationStateConsumptionResult::AlreadyActive);
            }
            return Ok(ActivationStateConsumptionResult::ActivationIdConflict);
        }
        *consumed = Some(request.clone());
        Ok(ActivationStateConsumptionResult::Consumed)
    }
}

struct StaticActivationTrust(TrustedActivationAuthority);

impl ActivationAuthorityTrustProvider for StaticActivationTrust {
    fn resolve(
        &self,
        authority_id: &str,
        key_id: &str,
    ) -> Result<Option<TrustedActivationAuthority>, Box<dyn Error + Send + Sync>> {
        if self.0.authority_id == authority_id && self.0.key_id == key_id {
            Ok(Some(self.0.clone()))
        } else {
            Ok(None)
        }
    }
}

struct TestActivationEnrollmentSigner {
    adapter: MajikSignatureV2Adapter,
}

impl ActivationEnrollmentSigningProvider for TestActivationEnrollmentSigner {
    fn sign_detached(
        &self,
        request: &ActivationEnrollmentSigningRequest,
    ) -> Result<serde_json::Map<String, Value>, Box<dyn Error + Send + Sync>> {
        self.adapter
            .sign_detached(&MajikSignatureDetachedSignRequest {
                payload: request.payload.clone(),
                domain: request.domain.to_owned(),
                required_algorithms: request.required_algorithms.clone(),
                timestamp: request.timestamp.clone(),
                valid_until: Some(request.valid_until.clone()),
                allow_experimental: request.allow_experimental,
            })
            .map_err(|error| {
                Box::new(std::io::Error::other(error.to_string())) as Box<dyn Error + Send + Sync>
            })
    }
}

#[test]
fn activation_enrollment_and_detached_receipt_round_trip_consumes_seat_once() {
    let now = format!("{:.3}", Timestamp::now());
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let issuer_key = create_key("phase7 activation issuer");
    let license = activation_license(&factory, &issuer_key, &now);
    assert!(license.is_finalized());

    let recipient_key = create_key("phase7 first-time recipient");
    let recipient_binding = key_binding(recipient_key.clone(), "subject-001");
    let cbor = test_codec();
    let recipient_digest =
        majik_license::activation::compute_activation_recipient_key_binding_digest_v1(
            &recipient_binding,
            cbor.as_ref(),
            factory.limits(),
        )
        .unwrap();
    let mut recipient_algorithms = recipient_binding
        .keys
        .iter()
        .map(|key| key.algorithm_id.clone())
        .collect::<Vec<_>>();
    recipient_algorithms.sort();

    let authority_descriptor = ActivationAuthorityDescriptor {
        authority_id: "activation.example".to_owned(),
        key_id: "activation-key".to_owned(),
    };
    let license_bytes = factory.to_cbor(&license).unwrap();
    let challenge_request = ActivationChallengeRequest {
        activation_authority: authority_descriptor.clone(),
        license_id: license.payload().license_id.clone(),
        finalized_license_digest: sha256_digest(&license_bytes),
        issuer_id: license.payload().issuer.issuer_id.clone(),
        license_issued_at: license.payload().validity.issued_at.clone(),
        license_not_before: license.payload().validity.not_before.clone(),
        license_expires_at: license.payload().validity.expires_at.clone(),
        subject_id: "subject-001".to_owned(),
        recipient_key_fingerprint: recipient_binding.fingerprint.clone(),
        device_key_fingerprint: None,
        activation_scope: Some("desktop".to_owned()),
        recipient_key_enrollment: ActivationRecipientKeyEnrollment::FirstTime,
        recipient_key_binding_digest: Some(recipient_digest),
        recipient_key_algorithms: Some(recipient_algorithms),
        now: now.clone(),
    };
    let state = Arc::new(MemoryActivationState::default());
    let challenge =
        match issue_activation_challenge_v1(&license, &factory, state.as_ref(), &challenge_request)
            .unwrap()
        {
            ActivationChallengePreparationResult::Issued(challenge) => challenge,
            ActivationChallengePreparationResult::SeatLimitExceeded => {
                panic!("unexpected seat limit")
            }
        };

    let recipient_signature = Arc::new(MajikSignatureV2Adapter::with_signing_key(
        recipient_key.clone(),
        cbor.clone(),
    ));
    let local_signer = TestActivationEnrollmentSigner {
        adapter: MajikSignatureV2Adapter::with_signing_key(recipient_key.clone(), cbor.clone()),
    };
    let enrollment_statement = BuildActivationRecipientKeyProofStatementV1Options {
        license: &license,
        factory: &factory,
        cbor: cbor.as_ref(),
        subject_id: "subject-001",
        authority: &authority_descriptor,
        binding: &recipient_binding,
        challenge: &challenge,
        proved_at: &now,
    };
    let proof =
        create_activation_recipient_key_proof_v1(&CreateActivationRecipientKeyProofV1Options {
            statement: enrollment_statement,
            signer: &local_signer,
            allow_experimental: false,
        })
        .unwrap();
    assert!(verify_activation_recipient_key_proof_v1(
        &VerifyActivationRecipientKeyProofV1Options {
            statement: BuildActivationRecipientKeyProofStatementV1Options {
                license: &license,
                factory: &factory,
                cbor: cbor.as_ref(),
                subject_id: "subject-001",
                authority: &authority_descriptor,
                binding: &recipient_binding,
                challenge: &challenge,
                proved_at: &now,
            },
            expected_challenge: &challenge,
            proof: &proof,
            signature: recipient_signature.as_ref(),
            now: &now,
            allow_experimental: false,
        },
    )
    .unwrap());

    let authority_key = create_key("phase7 activation authority");
    let authority_binding = key_binding(authority_key.clone(), "activation-authority");
    // The trusted authority publishes a broader key set than this receipt uses.
    let authority_algorithms = vec![authority_binding.keys[0].algorithm_id.clone()];
    let activated_at = now.clone();
    let receipt_statement = ActivationReceiptStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        purpose: "activate-license".to_owned(),
        license_id: license.payload().license_id.clone(),
        finalized_license_digest: sha256_digest(&license_bytes),
        issuer_id: license.payload().issuer.issuer_id.clone(),
        activation_authority: authority_descriptor.clone(),
        subject_id: "subject-001".to_owned(),
        recipient_key_binding: recipient_binding.clone(),
        recipient_key_fingerprint: recipient_binding.fingerprint.clone(),
        required_algorithms: authority_algorithms.clone(),
        device_key_fingerprint: None,
        activation_id: "activation-001".to_owned(),
        challenge_id: challenge.challenge_id.clone(),
        activated_at: activated_at.clone(),
        expires_at: None,
        seat_reference: challenge.seat_reference.clone(),
        activation_scope: challenge.activation_scope.clone(),
    };
    let receipt_bytes = majik_license::activation::encode_activation_receipt_statement_v1(
        &receipt_statement,
        cbor.as_ref(),
        factory.limits(),
    )
    .unwrap();
    let authority_signer =
        MajikSignatureV2Adapter::with_signing_key(authority_key.clone(), cbor.clone());
    let authority_signature = authority_signer
        .sign_detached(&MajikSignatureDetachedSignRequest {
            payload: receipt_bytes,
            domain: MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN.to_owned(),
            required_algorithms: authority_algorithms.clone(),
            timestamp: activated_at.clone(),
            valid_until: None,
            allow_experimental: false,
        })
        .unwrap();
    let receipt = majik_license::core::types::activation::ActivationReceiptV1 {
        format: "MJKLIC-ACTIVATION-RECEIPT".to_owned(),
        version: 1,
        statement: receipt_statement,
        authority_signature,
    };

    let trust = StaticActivationTrust(TrustedActivationAuthority {
        authority_id: authority_descriptor.authority_id.clone(),
        key_id: authority_descriptor.key_id.clone(),
        signer_id: authority_binding.fingerprint,
        keys: authority_binding.keys,
        status: TrustedActivationAuthorityStatus::Active,
        not_before: None,
        expires_at: None,
        retired_at: None,
        allowed_issuer_ids: Some(vec!["publisher.example".to_owned()]),
    });
    let verifier = MajikLicenseActivationReceiptVerifierV1::new(
        cbor.clone(),
        Arc::new(MajikSignatureV2Adapter::with_signing_key(
            authority_key,
            cbor.clone(),
        )),
        Arc::new(trust),
        state.clone(),
        false,
    )
    .unwrap();
    let context = majik_license::core::types::activation::ActivationReceiptVerificationContext {
        license_id: license.payload().license_id.clone(),
        finalized_license_digest: sha256_digest(&license_bytes),
        issuer_id: license.payload().issuer.issuer_id.clone(),
        license_issued_at: license.payload().validity.issued_at.clone(),
        license_not_before: license.payload().validity.not_before.clone(),
        license_expires_at: license.payload().validity.expires_at.clone(),
        subject_id: "subject-001".to_owned(),
        recipient_key_fingerprint: recipient_binding.fingerprint.clone(),
        expected_subject_key_binding: None,
        recipient_key_enrollment: ActivationRecipientKeyEnrollment::FirstTime,
        device_key_fingerprint: None,
        now: now.clone(),
    };
    let first = verifier.verify(&receipt, &context);
    assert!(
        first.valid,
        "unexpected activation result: {:?}",
        first.reason_code
    );
    assert!(state.consumed.lock().unwrap().is_some());
    let second = verifier.verify(&receipt, &context);
    assert!(
        second.valid,
        "exact receipt retry must be idempotent: {:?}",
        second.reason_code
    );
}
