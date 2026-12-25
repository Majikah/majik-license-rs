use jiff::Timestamp;
use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_license::adapters::majik_key::{
    MajikKeyProvider, MajikKeyProviderAdapter, MajikKeyProviderAdapterOptions, SharedMajikKey,
};
use majik_license::adapters::majik_signature::{
    to_cbor_value, ExternalCborValue, MajikSignatureAdapter, MajikSignatureDetachedSignRequest,
    MajikSignatureV2Adapter,
};
use majik_license::core::cbor::{CborV1Codec, DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS};
use majik_license::core::model::MajikLicenseDraft;

use majik_license::core::secret::SecretString;
use majik_license::core::types::common::JsonObject;
use majik_license::provisioning::{
    RecipientKeyProvisioningOutput, RecipientKeyProvisioningProvider,
    RecipientKeyProvisioningRequest, RecipientRecoveryMaterial,
};
use majik_license::subject_enrollment::{
    EnrollmentProviderError, SubjectEnrollmentSigningProvider, SubjectEnrollmentSigningRequest,
};
use std::sync::atomic::{AtomicUsize, Ordering};

use majik_license::core::types::issuer::{
    IssuerTrustProvider, TrustedIssuerKey, TrustedIssuerKeyStatus,
};
use majik_license::core::types::proofs::LicenseDigest;
use majik_license::core::types::subject_enrollment::{
    SubjectEnrollmentChallengeConsumptionRequest, SubjectEnrollmentChallengeConsumptionResult,
    SubjectEnrollmentChallengeIssueRequest, SubjectEnrollmentChallengeV1,
    SubjectEnrollmentProofInputV1, SubjectEnrollmentProofV1, SubjectEnrollmentStatementV1,
};
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use majik_license::issuer::{
    CreateSubjectEnrollmentChallengeOptions, IssueOptions, MajikLicenseIssuerPort,
    MajikLicenseIssuerV1Service, MajikLicenseIssuerV1ServiceOptions,
};
use majik_license::protocol::v1::canonical::MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN;
use majik_license::recipient::{
    MajikLicenseRecipientPort, MajikLicenseRecipientV1Service,
    MajikLicenseRecipientV1ServiceOptions, RecipientAcceptOptions,
};
use majik_license::subject_enrollment::SubjectEnrollmentStateProvider;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::error::Error;
use std::sync::{Arc, Mutex};

fn algorithms() -> Vec<String> {
    majik_signature::DEFAULT_SIGNATURE_ALGORITHMS
        .iter()
        .map(|algorithm| (*algorithm).to_owned())
        .collect()
}

fn codec() -> Arc<dyn DeterministicCborCodec> {
    Arc::new(CborV1Codec::new())
}

fn create_key(label: &str) -> SharedMajikKey {
    let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default()).unwrap();
    Arc::new(Mutex::new(
        MajikKey::create(
            &mnemonic,
            "majik-license-lifecycle-test",
            Some(label),
            &MajikKeyCreateOptions::default(),
        )
        .unwrap(),
    ))
}

fn key_provider(
    key: SharedMajikKey,
    subject_id: &'static str,
) -> MajikKeyProviderAdapter<impl Fn(&str) -> Option<SharedMajikKey>> {
    MajikKeyProviderAdapter::new(
        move |candidate| (candidate == subject_id).then(|| key.clone()),
        MajikKeyProviderAdapterOptions {
            algorithms: Some(algorithms()),
            allow_experimental: false,
        },
    )
    .unwrap()
}

fn timestamp_after(value: &str, seconds: i64) -> String {
    let parsed = value.parse::<Timestamp>().unwrap();
    format!(
        "{:.3}",
        Timestamp::from_second(parsed.as_second() + seconds).unwrap()
    )
}

fn draft_for(
    factory: &MajikLicenseFactory,
    license_id: &str,
    issuer_fingerprint: &str,
    issued_at: &str,
    acceptance: Value,
    subjects: Value,
) -> MajikLicenseDraft {
    let claims = json!({
        "schema": "MJKLIC-PAYLOAD",
        "schemaVersion": 1,
        "licenseId": license_id,
        "issuer": {
            "issuerId": "publisher.example",
            "keyId": "issuer-key",
            "signerId": issuer_fingerprint
        },
        "audience": ["com.example.application"],
        "subjects": subjects,
        "entitlements": [{"name":"feature.premium","scope":{"kind":"license"}}],
        "validity": {
            "issuedAt": issued_at,
            "expiresAt": timestamp_after(issued_at, 600)
        },
        "acceptancePolicy": acceptance,
        "activationPolicy": {"mode":"none"}
    });
    factory.create_draft(&claims).unwrap()
}

fn json_to_external(value: &Value) -> ExternalCborValue {
    match value {
        Value::Null => ExternalCborValue::Null,
        Value::Bool(value) => ExternalCborValue::Bool(*value),
        Value::String(value) => ExternalCborValue::Text(value.clone()),
        Value::Number(number) => ExternalCborValue::Integer(
            number
                .as_i64()
                .or_else(|| number.as_u64().map(|v| v as i64))
                .unwrap(),
        ),
        Value::Array(values) => {
            ExternalCborValue::Array(values.iter().map(json_to_external).collect())
        }
        Value::Object(values) => ExternalCborValue::Map(
            values
                .iter()
                .map(|(key, value)| {
                    (
                        ExternalCborValue::Text(key.clone()),
                        json_to_external(value),
                    )
                })
                .collect(),
        ),
    }
}

fn encode_json_cbor(value: &Value, nonce: Option<&[u8]>) -> Vec<u8> {
    let mut external = json_to_external(value);
    if let Some(nonce) = nonce {
        let ExternalCborValue::Map(entries) = &mut external else {
            unreachable!()
        };
        let value = entries
            .iter_mut()
            .find_map(|(key, value)| match key {
                ExternalCborValue::Text(name) if name == "nonce" => Some(value),
                _ => None,
            })
            .unwrap();
        *value = ExternalCborValue::Bytes(nonce.to_vec());
    }
    let cbor = to_cbor_value(
        &external,
        majik_license::core::limits::DEFAULT_LICENSE_LIMITS,
    )
    .unwrap();
    CborV1Codec::new()
        .encode(&cbor, MJKLIC_V1_CBOR_OPTIONS)
        .unwrap()
}

fn digest(bytes: &[u8]) -> LicenseDigest {
    let hash = majik_signature::core::hash::MajikHash::digest(
        bytes,
        majik_signature::core::hash::HashAlgorithmId::Sha256,
    )
    .to_json();
    LicenseDigest {
        algorithm: hash
            .alg
            .strip_prefix("hash:")
            .unwrap_or(&hash.alg)
            .to_owned(),
        value: hash.hash,
    }
}

#[derive(Default)]
struct MemoryEnrollmentState {
    entries: Mutex<HashMap<String, EnrollmentEntry>>,
}

struct EnrollmentEntry {
    request: SubjectEnrollmentChallengeIssueRequest,
    challenge: SubjectEnrollmentChallengeV1,
    consumed: Option<(LicenseDigest, String)>,
}

fn provider_error(message: &str) -> Box<dyn Error + Send + Sync> {
    Box::new(std::io::Error::other(message.to_owned()))
}

impl SubjectEnrollmentStateProvider for MemoryEnrollmentState {
    fn issue_challenge(
        &self,
        request: &SubjectEnrollmentChallengeIssueRequest,
    ) -> Result<SubjectEnrollmentChallengeV1, Box<dyn Error + Send + Sync>> {
        let issued = request
            .now
            .parse::<Timestamp>()
            .map_err(|_| provider_error("invalid challenge timestamp"))?;
        let expires = Timestamp::from_second(issued.as_second() + 180)
            .map_err(|_| provider_error("invalid challenge expiry"))?;
        let mut nonce = vec![0_u8; 32];
        getrandom::fill(&mut nonce)
            .map_err(|_| provider_error("secure random generation failed"))?;
        let challenge = SubjectEnrollmentChallengeV1 {
            challenge_id: uuid::Uuid::new_v4().to_string(),
            nonce,
            issued_at: request.now.clone(),
            expires_at: format!("{:.3}", expires),
        };
        self.entries
            .lock()
            .map_err(|_| provider_error("enrollment state lock is poisoned"))?
            .insert(
                challenge.challenge_id.clone(),
                EnrollmentEntry {
                    request: request.clone(),
                    challenge: challenge.clone(),
                    consumed: None,
                },
            );
        Ok(challenge)
    }

    fn consume_challenge(
        &self,
        request: &SubjectEnrollmentChallengeConsumptionRequest,
    ) -> Result<SubjectEnrollmentChallengeConsumptionResult, Box<dyn Error + Send + Sync>> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| provider_error("enrollment state lock is poisoned"))?;
        let Some(entry) = entries.get_mut(&request.challenge.challenge_id) else {
            return Ok(SubjectEnrollmentChallengeConsumptionResult::ChallengeNotFound);
        };
        let issue_request = SubjectEnrollmentChallengeIssueRequest {
            issuer_id: request.issuer_id.clone(),
            issuer_key_id: request.issuer_key_id.clone(),
            license_id: request.license_id.clone(),
            audiences: request.audiences.clone(),
            subject_id: request.subject_id.clone(),
            subject_key_fingerprint: request.subject_key_fingerprint.clone(),
            subject_key_set_digest: request.subject_key_set_digest.clone(),
            required_algorithms: request.required_algorithms.clone(),
            now: request.challenge.issued_at.clone(),
        };
        if entry.challenge != request.challenge || entry.request != issue_request {
            return Ok(SubjectEnrollmentChallengeConsumptionResult::ChallengeBindingMismatch);
        }
        if let Some((proof_digest, consumed_at)) = &entry.consumed {
            if proof_digest == &request.proof_digest {
                return Ok(
                    SubjectEnrollmentChallengeConsumptionResult::AlreadyConsumed {
                        consumed_at: consumed_at.clone(),
                    },
                );
            }
            return Ok(SubjectEnrollmentChallengeConsumptionResult::ReplayDetected);
        }
        entry.consumed = Some((request.proof_digest.clone(), request.consumed_at.clone()));
        Ok(SubjectEnrollmentChallengeConsumptionResult::Consumed {
            consumed_at: request.consumed_at.clone(),
        })
    }
}

struct StaticIssuerTrust(TrustedIssuerKey);

impl IssuerTrustProvider for StaticIssuerTrust {
    fn resolve(
        &self,
        issuer_id: &str,
        key_id: &str,
    ) -> Result<Option<TrustedIssuerKey>, Box<dyn Error + Send + Sync>> {
        if self.0.issuer_id == issuer_id && self.0.key_id == key_id {
            Ok(Some(self.0.clone()))
        } else {
            Ok(None)
        }
    }
}

fn build_enrollment_proof(
    draft: &MajikLicenseDraft,
    binding: &majik_license::core::types::key::SubjectKeyBinding,
    challenge: SubjectEnrollmentChallengeV1,
    recipient_key: SharedMajikKey,
    cbor: Arc<dyn DeterministicCborCodec>,
) -> SubjectEnrollmentProofInputV1 {
    let algorithms = algorithms();
    let mut keys = binding.keys.clone();
    keys.sort_by(|left, right| left.algorithm_id.cmp(&right.algorithm_id));
    let key_set_bytes = encode_json_cbor(&serde_json::to_value(keys).unwrap(), None);
    let payload = draft.payload();
    let mut audiences = payload.audience.clone();
    audiences.sort();
    let mut required_algorithms = algorithms.clone();
    required_algorithms.sort();
    let proved_at = format!("{:.3}", Timestamp::now());
    let statement = SubjectEnrollmentStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        purpose: "enroll-license-subject-key".to_owned(),
        license_id: payload.license_id.clone(),
        issuer_id: payload.issuer.issuer_id.clone(),
        issuer_key_id: payload.issuer.key_id.clone(),
        audiences,
        subject_id: "subject-001".to_owned(),
        subject_key_fingerprint: binding.fingerprint.clone(),
        subject_key_set_digest: digest(&key_set_bytes),
        required_algorithms: required_algorithms.clone(),
        challenge_id: challenge.challenge_id.clone(),
        nonce: challenge.nonce.clone(),
        challenge_issued_at: challenge.issued_at.clone(),
        challenge_expires_at: challenge.expires_at.clone(),
        proved_at: proved_at.clone(),
    };
    let statement_value = serde_json::to_value(&statement).unwrap();
    let statement_bytes = encode_json_cbor(&statement_value, Some(&challenge.nonce));
    let signer = MajikSignatureV2Adapter::with_signing_key(recipient_key, cbor);
    let signature = signer
        .sign_detached(&MajikSignatureDetachedSignRequest {
            payload: statement_bytes,
            domain: MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN.to_owned(),
            required_algorithms,
            timestamp: proved_at.clone(),
            valid_until: Some(challenge.expires_at.clone()),
            allow_experimental: false,
        })
        .unwrap();
    SubjectEnrollmentProofInputV1 {
        subject_id: "subject-001".to_owned(),
        key_fingerprint: binding.fingerprint.clone(),
        proof: SubjectEnrollmentProofV1 {
            challenge,
            proved_at,
            signature,
        },
    }
}

#[test]
fn issuer_only_issue_seals_and_attests_the_document_immediately() {
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let issuer_key = create_key("lifecycle immediate issuer");
    let fingerprint = issuer_key.lock().unwrap().fingerprint().to_owned();
    let issued_at = format!("{:.3}", Timestamp::now());
    let draft = draft_for(
        &factory,
        "license-immediate-finalization",
        &fingerprint,
        &issued_at,
        json!({"mode":"none"}),
        json!([{"subjectId":"subject-001"}]),
    );
    let cbor = codec();
    let signature = Arc::new(MajikSignatureV2Adapter::with_signing_key(
        issuer_key.clone(),
        cbor.clone(),
    ));
    let service = MajikLicenseIssuerV1Service::new(MajikLicenseIssuerV1ServiceOptions {
        issuer_id: "publisher.example".to_owned(),
        issuer_key_id: "issuer-key".to_owned(),
        signing_key: issuer_key,
        factory,
        cbor,
        signature_adapter: signature.clone(),
        allow_experimental: false,
        subject_enrollment_state_provider: None,
    })
    .unwrap();

    let license = service.issue(&draft, &IssueOptions::default()).unwrap();
    assert!(license.is_finalized());
    assert!(license.document().proofs.finalization_attestation.is_some());
    assert!(signature.verify_seal(&license.document().proofs.signature_envelope));
}

#[test]
fn issuer_recipient_enrollment_acceptance_collection_and_finalization_round_trip() {
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let issuer_key = create_key("lifecycle acceptance issuer");
    let recipient_key = create_key("lifecycle acceptance recipient");
    let issuer_fingerprint = issuer_key.lock().unwrap().fingerprint().to_owned();
    let issued_at = format!("{:.3}", Timestamp::now());
    let issuer_keys = key_provider(issuer_key.clone(), "issuer");
    let recipient_keys = key_provider(recipient_key.clone(), "subject-001");
    let issuer_binding = issuer_keys
        .get_subject_key_bindings("issuer")
        .unwrap()
        .remove(0);
    let recipient_binding = recipient_keys
        .get_subject_key_bindings("subject-001")
        .unwrap()
        .remove(0);

    let draft = draft_for(
        &factory,
        "license-recipient-acceptance",
        &issuer_fingerprint,
        &issued_at,
        json!({"mode":"all"}),
        json!([{
            "subjectId":"subject-001",
            "acceptanceKeyBindingFingerprint":recipient_binding.fingerprint,
            "keyBindings":[recipient_binding]
        }]),
    );

    let cbor = codec();
    let issuer_signature = Arc::new(MajikSignatureV2Adapter::with_signing_key(
        issuer_key.clone(),
        cbor.clone(),
    ));
    let state = Arc::new(MemoryEnrollmentState::default());
    let issuer = MajikLicenseIssuerV1Service::new(MajikLicenseIssuerV1ServiceOptions {
        issuer_id: "publisher.example".to_owned(),
        issuer_key_id: "issuer-key".to_owned(),
        signing_key: issuer_key.clone(),
        factory: factory.clone(),
        cbor: cbor.clone(),
        signature_adapter: issuer_signature,
        allow_experimental: false,
        subject_enrollment_state_provider: Some(state),
    })
    .unwrap();

    let challenge = issuer
        .create_subject_enrollment_challenge(
            &draft,
            &CreateSubjectEnrollmentChallengeOptions {
                subject_id: "subject-001".to_owned(),
                key_fingerprint: recipient_binding.fingerprint.clone(),
                signature_policy: None,
            },
        )
        .unwrap();
    let proof = build_enrollment_proof(
        &draft,
        &recipient_binding,
        challenge,
        recipient_key.clone(),
        cbor.clone(),
    );
    let pending = issuer
        .issue(
            &draft,
            &IssueOptions {
                signature_policy: None,
                subject_enrollment_proofs: vec![proof],
            },
        )
        .unwrap();
    assert!(pending.is_pending());
    assert!(
        pending.payload().subjects[0].key_bindings.as_ref().unwrap()[0]
            .enrollment_proof_id
            .is_some()
    );

    let trusted_issuer = TrustedIssuerKey {
        issuer_id: "publisher.example".to_owned(),
        key_id: "issuer-key".to_owned(),
        signer_id: issuer_fingerprint,
        keys: issuer_binding.keys,
        not_before: None,
        expires_at: None,
        status: TrustedIssuerKeyStatus::Active,
    };
    let recipient_signature = Arc::new(MajikSignatureV2Adapter::with_signing_key(
        recipient_key,
        cbor.clone(),
    ));
    let recipient = MajikLicenseRecipientV1Service::new(MajikLicenseRecipientV1ServiceOptions {
        factory,
        cbor,
        signature_adapter: recipient_signature,
        issuer_trust_provider: Arc::new(StaticIssuerTrust(trusted_issuer)),
        allow_experimental: false,
    })
    .unwrap();
    let response = recipient
        .accept(
            &pending,
            &RecipientAcceptOptions {
                subject_id: "subject-001".to_owned(),
                audience: "com.example.application".to_owned(),
                accepted_at: None,
            },
            &recipient_keys,
        )
        .unwrap();
    assert!(response.is_pending());

    let collected = issuer.collect_acceptance(&pending, &response).unwrap();
    let finalized = issuer.finalize(&collected).unwrap();
    assert!(finalized.is_finalized());
    assert!(finalized
        .document()
        .proofs
        .finalization_attestation
        .is_some());
}

struct TestRecoveryMaterial {
    fingerprint: String,
    secret: Option<SecretString>,
    dispose_count: Arc<AtomicUsize>,
}

impl RecipientRecoveryMaterial for TestRecoveryMaterial {
    fn key_fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn take_recovery_material(&mut self) -> Result<SecretString, String> {
        self.secret
            .take()
            .ok_or_else(|| "recovery material already consumed".to_owned())
    }

    fn dispose(&mut self) {
        self.secret.take();
        self.dispose_count.fetch_add(1, Ordering::SeqCst);
    }
}

struct TestEnrollmentSigner {
    adapter: MajikSignatureV2Adapter,
}

impl SubjectEnrollmentSigningProvider for TestEnrollmentSigner {
    fn sign_detached(
        &self,
        request: &SubjectEnrollmentSigningRequest,
    ) -> Result<JsonObject, EnrollmentProviderError> {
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
                Box::new(std::io::Error::other(error.to_string())) as EnrollmentProviderError
            })
    }
}

struct TestRecipientProvisioner {
    key: SharedMajikKey,
    dispose_count: Arc<AtomicUsize>,
}

impl RecipientKeyProvisioningProvider for TestRecipientProvisioner {
    fn generate_recipient_key(
        &self,
        request: &RecipientKeyProvisioningRequest,
    ) -> Result<RecipientKeyProvisioningOutput, String> {
        let key = self.key.clone();
        let provider = MajikKeyProviderAdapter::new(
            move |_| Some(key.clone()),
            MajikKeyProviderAdapterOptions {
                algorithms: Some(request.required_algorithms.clone()),
                allow_experimental: false,
            },
        )
        .map_err(|error| error.to_string())?;
        let public_key_binding = provider
            .get_subject_key_bindings(&request.subject_id)
            .map_err(|error| error.to_string())?
            .into_iter()
            .next()
            .ok_or_else(|| "generated key provider returned no binding".to_owned())?;
        let signer = TestEnrollmentSigner {
            adapter: MajikSignatureV2Adapter::with_signing_key(self.key.clone(), codec()),
        };
        Ok(RecipientKeyProvisioningOutput {
            public_key_binding: public_key_binding.clone(),
            signing_provider: Box::new(signer),
            recovery_material: Box::new(TestRecoveryMaterial {
                fingerprint: public_key_binding.fingerprint,
                secret: Some(SecretString::new(
                    "one-time test recovery phrase".to_owned(),
                )),
                dispose_count: self.dispose_count.clone(),
            }),
        })
    }
}

#[test]
fn generated_recipient_key_is_enrolled_separately_and_recovery_is_one_time() {
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let issuer_key = create_key("lifecycle generated-key issuer");
    let issuer_fingerprint = issuer_key.lock().unwrap().fingerprint().to_owned();
    let issued_at = format!("{:.3}", Timestamp::now());
    let draft = draft_for(
        &factory,
        "license-generated-recipient-key",
        &issuer_fingerprint,
        &issued_at,
        json!({"mode":"none"}),
        json!([{"subjectId":"subject-generated"}]),
    );
    let cbor = codec();
    let signature = Arc::new(MajikSignatureV2Adapter::with_signing_key(
        issuer_key.clone(),
        cbor.clone(),
    ));
    let state = Arc::new(MemoryEnrollmentState::default());
    let issuer = MajikLicenseIssuerV1Service::new(MajikLicenseIssuerV1ServiceOptions {
        issuer_id: "publisher.example".to_owned(),
        issuer_key_id: "issuer-key".to_owned(),
        signing_key: issuer_key,
        factory,
        cbor,
        signature_adapter: signature,
        allow_experimental: false,
        subject_enrollment_state_provider: Some(state),
    })
    .unwrap();

    let recipient_key = create_key("lifecycle generated recipient");
    let dispose_count = Arc::new(AtomicUsize::new(0));
    let provisioner = TestRecipientProvisioner {
        key: recipient_key,
        dispose_count: dispose_count.clone(),
    };
    let result = issuer
        .issue_with_generated_recipient_key(
            &draft,
            &majik_license::issuer::IssueWithGeneratedRecipientKeyOptions {
                subject_id: "subject-generated".to_owned(),
                signature_policy: None,
                provisioner: &provisioner,
            },
        )
        .unwrap();

    assert!(result.license.is_finalized());
    assert_eq!(
        result.license.payload().subjects[0]
            .key_bindings
            .as_ref()
            .unwrap()
            .len(),
        1
    );
    assert!(result.license.payload().subjects[0]
        .key_bindings
        .as_ref()
        .unwrap()[0]
        .enrolled_at
        .is_some());
    assert_eq!(
        result.public_key_binding.fingerprint,
        result.recipient_provisioning.key_fingerprint()
    );

    let mut provisioning = result.recipient_provisioning;
    let recovery = provisioning.take_recovery_material().unwrap();
    assert_eq!(recovery.as_str(), "one-time test recovery phrase");
    assert!(provisioning.take_recovery_material().is_err());
    drop(provisioning);
    assert_eq!(dispose_count.load(Ordering::SeqCst), 1);
    drop(recovery);
}
