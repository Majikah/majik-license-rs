use ciborium::value::Value as CborValue;
use majik_license::core::cbor::{CborV1Codec, DeterministicCborCodec};
use majik_license::core::limits::DEFAULT_LICENSE_LIMITS;
use majik_license::core::types::proofs::LicenseDigest;
use majik_license::core::types::subject_proof::SubjectSessionProofStatementV1;
use majik_license::subject_proof::encode_subject_session_proof_statement_v1;

fn statement() -> SubjectSessionProofStatementV1 {
    SubjectSessionProofStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        purpose: "prove-license-session".to_owned(),
        license_id: "license-001".to_owned(),
        issuer_id: "publisher.example".to_owned(),
        issuer_key_id: "issuer-key".to_owned(),
        finalized_license_digest: LicenseDigest {
            algorithm: "sha-256".to_owned(),
            value: "01".repeat(32),
        },
        payload_digest: LicenseDigest {
            algorithm: "sha-256".to_owned(),
            value: "02".repeat(32),
        },
        audience: "com.example.application".to_owned(),
        subject_id: "subject-001".to_owned(),
        subject_key_fingerprint: "subject-fingerprint".to_owned(),
        required_algorithms: vec!["classic:ed25519".to_owned()],
        challenge_id: "challenge-001".to_owned(),
        nonce: vec![7; 32],
        challenge_issued_at: "2026-12-25T00:00:00.000Z".to_owned(),
        challenge_expires_at: "2026-12-25T00:05:00.000Z".to_owned(),
        proved_at: "2026-12-25T00:01:00.000Z".to_owned(),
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
fn subject_session_nonce_is_encoded_as_a_cbor_byte_string() {
    let codec = CborV1Codec::new();
    let bytes =
        encode_subject_session_proof_statement_v1(&statement(), &codec, DEFAULT_LICENSE_LIMITS)
            .unwrap();
    let decoded: CborValue = ciborium::de::from_reader(bytes.as_slice()).unwrap();
    assert_eq!(map_value(&decoded, "nonce"), &CborValue::Bytes(vec![7; 32]));
}

#[test]
fn subject_session_statement_rejects_wrong_domain_and_short_nonce() {
    let codec = CborV1Codec::new();
    let mut value = statement();
    value.nonce.truncate(31);
    assert!(
        encode_subject_session_proof_statement_v1(&value, &codec, DEFAULT_LICENSE_LIMITS,).is_err()
    );
    let mut value = statement();
    value.purpose = "activate-license".to_owned();
    assert!(
        encode_subject_session_proof_statement_v1(&value, &codec, DEFAULT_LICENSE_LIMITS,).is_err()
    );
}

#[test]
fn subject_session_statement_encoding_is_deterministic() {
    let codec = CborV1Codec::new();
    let first =
        encode_subject_session_proof_statement_v1(&statement(), &codec, DEFAULT_LICENSE_LIMITS)
            .unwrap();
    let second =
        encode_subject_session_proof_statement_v1(&statement(), &codec, DEFAULT_LICENSE_LIMITS)
            .unwrap();
    assert_eq!(first, second);
}

use jiff::Timestamp;
use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_license::adapters::majik_key::{
    MajikKeyProvider, MajikKeyProviderAdapter, MajikKeyProviderAdapterOptions, SharedMajikKey,
};
use majik_license::adapters::majik_signature::{
    MajikSignatureAdapter, MajikSignatureDetachedSignRequest, MajikSignatureV2Adapter,
};
use majik_license::core::types::subject_enrollment::{
    SubjectEnrollmentChallengeConsumptionRequest, SubjectEnrollmentChallengeConsumptionResult,
    SubjectEnrollmentChallengeIssueRequest, SubjectEnrollmentChallengeV1,
    SubjectEnrollmentProofInputV1,
};
use majik_license::core::types::subject_proof::{
    SubjectSessionChallengeConsumptionRequest, SubjectSessionChallengeConsumptionResult,
    SubjectSessionChallengeIssueRequest, SubjectSessionChallengeV1,
    SubjectSessionProofStateProvider,
};
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use majik_license::issuer::{
    CreateSubjectEnrollmentChallengeOptions, IssueOptions, MajikLicenseIssuerPort,
    MajikLicenseIssuerV1Service, MajikLicenseIssuerV1ServiceOptions,
};
use majik_license::protocol::v1::canonical::MJKLIC_V1_SUBJECT_SESSION_DOMAIN;
use majik_license::subject_enrollment::{
    create_subject_enrollment_proof_v1, BuildSubjectEnrollmentStatementV1Options,
    CreateSubjectEnrollmentProofV1Options, EnrollmentProviderError,
    SubjectEnrollmentSigningProvider, SubjectEnrollmentSigningRequest,
    SubjectEnrollmentStateProvider,
};
use majik_license::subject_proof::{
    create_subject_session_proof_v1, issue_subject_session_challenge_v1,
    verify_subject_session_proof_v1, CreateSubjectSessionProofV1Options,
    SubjectSessionSigningProvider, VerifySubjectSessionProofV1Options,
};
use serde_json::{json, Value};
use std::error::Error;
use std::sync::{Arc, Mutex};

fn algorithms() -> Vec<String> {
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
            "majik-license-subject-session-test",
            Some(label),
            &MajikKeyCreateOptions::default(),
        )
        .unwrap(),
    ))
}

fn timestamp_after(value: &str, seconds: i64) -> String {
    let parsed = value.parse::<Timestamp>().unwrap();
    format!(
        "{:.3}",
        Timestamp::from_second(parsed.as_second() + seconds).unwrap()
    )
}

fn provider_error(message: &str) -> Box<dyn Error + Send + Sync> {
    Box::new(std::io::Error::other(message.to_owned()))
}

fn key_binding(key: SharedMajikKey) -> majik_license::core::types::key::SubjectKeyBinding {
    MajikKeyProviderAdapter::new(
        move |_| Some(key.clone()),
        MajikKeyProviderAdapterOptions {
            algorithms: Some(algorithms()),
            allow_experimental: false,
        },
    )
    .unwrap()
    .get_subject_key_bindings("subject-001")
    .unwrap()
    .remove(0)
}

fn codec() -> Arc<dyn DeterministicCborCodec> {
    Arc::new(CborV1Codec::new())
}

#[derive(Default)]
struct MemoryEnrollmentState {
    entry: Mutex<Option<EnrollmentEntry>>,
}

struct EnrollmentEntry {
    request: SubjectEnrollmentChallengeIssueRequest,
    challenge: SubjectEnrollmentChallengeV1,
    consumed: Option<(LicenseDigest, String)>,
}

impl SubjectEnrollmentStateProvider for MemoryEnrollmentState {
    fn issue_challenge(
        &self,
        request: &SubjectEnrollmentChallengeIssueRequest,
    ) -> Result<SubjectEnrollmentChallengeV1, EnrollmentProviderError> {
        let challenge = SubjectEnrollmentChallengeV1 {
            challenge_id: "subject-enrollment-001".to_owned(),
            nonce: vec![29; 32],
            issued_at: request.now.clone(),
            expires_at: timestamp_after(&request.now, 180),
        };
        *self
            .entry
            .lock()
            .map_err(|_| provider_error("enrollment state lock poisoned"))? =
            Some(EnrollmentEntry {
                request: request.clone(),
                challenge: challenge.clone(),
                consumed: None,
            });
        Ok(challenge)
    }

    fn consume_challenge(
        &self,
        request: &SubjectEnrollmentChallengeConsumptionRequest,
    ) -> Result<SubjectEnrollmentChallengeConsumptionResult, EnrollmentProviderError> {
        let mut entry = self
            .entry
            .lock()
            .map_err(|_| provider_error("enrollment state lock poisoned"))?;
        let Some(entry) = entry.as_mut() else {
            return Ok(SubjectEnrollmentChallengeConsumptionResult::ChallengeNotFound);
        };
        let expected = &entry.request;
        if request.challenge != entry.challenge
            || request.issuer_id != expected.issuer_id
            || request.issuer_key_id != expected.issuer_key_id
            || request.license_id != expected.license_id
            || request.audiences != expected.audiences
            || request.subject_id != expected.subject_id
            || request.subject_key_fingerprint != expected.subject_key_fingerprint
            || request.subject_key_set_digest != expected.subject_key_set_digest
            || request.required_algorithms != expected.required_algorithms
        {
            return Ok(SubjectEnrollmentChallengeConsumptionResult::ChallengeBindingMismatch);
        }
        if let Some((digest, consumed_at)) = &entry.consumed {
            if digest == &request.proof_digest {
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

#[derive(Default)]
struct MemorySessionState {
    entry: Mutex<Option<SessionEntry>>,
}

struct SessionEntry {
    request: SubjectSessionChallengeIssueRequest,
    challenge: SubjectSessionChallengeV1,
    consumed: Option<(LicenseDigest, String)>,
}

impl SubjectSessionProofStateProvider for MemorySessionState {
    fn issue_challenge(
        &self,
        request: &SubjectSessionChallengeIssueRequest,
    ) -> Result<SubjectSessionChallengeV1, Box<dyn Error + Send + Sync>> {
        let challenge = SubjectSessionChallengeV1 {
            challenge_id: "subject-session-001".to_owned(),
            nonce: vec![37; 32],
            issued_at: request.now.clone(),
            expires_at: timestamp_after(&request.now, 120),
        };
        *self
            .entry
            .lock()
            .map_err(|_| provider_error("session state lock poisoned"))? = Some(SessionEntry {
            request: request.clone(),
            challenge: challenge.clone(),
            consumed: None,
        });
        Ok(challenge)
    }

    fn consume_challenge(
        &self,
        request: &SubjectSessionChallengeConsumptionRequest,
    ) -> Result<SubjectSessionChallengeConsumptionResult, Box<dyn Error + Send + Sync>> {
        let mut entry = self
            .entry
            .lock()
            .map_err(|_| provider_error("session state lock poisoned"))?;
        let Some(entry) = entry.as_mut() else {
            return Ok(SubjectSessionChallengeConsumptionResult::ChallengeNotFound);
        };
        let expected = &entry.request;
        if request.challenge != entry.challenge
            || request.license_id != expected.license_id
            || request.finalized_license_digest != expected.finalized_license_digest
            || request.payload_digest != expected.payload_digest
            || request.issuer_id != expected.issuer_id
            || request.issuer_key_id != expected.issuer_key_id
            || request.subject_id != expected.subject_id
            || request.audience != expected.audience
            || request.subject_key_fingerprint != expected.subject_key_fingerprint
            || request.required_algorithms != expected.required_algorithms
            || request.max_age_seconds != expected.max_age_seconds
        {
            return Ok(SubjectSessionChallengeConsumptionResult::ChallengeBindingMismatch);
        }
        if let Some((digest, _)) = &entry.consumed {
            if digest == &request.proof_digest {
                return Ok(SubjectSessionChallengeConsumptionResult::AlreadyConsumed);
            }
            return Ok(SubjectSessionChallengeConsumptionResult::ReplayDetected);
        }
        entry.consumed = Some((request.proof_digest.clone(), request.now.clone()));
        Ok(SubjectSessionChallengeConsumptionResult::Consumed)
    }
}

struct TestSubjectSigner {
    adapter: MajikSignatureV2Adapter,
}

impl SubjectEnrollmentSigningProvider for TestSubjectSigner {
    fn sign_detached(
        &self,
        request: &SubjectEnrollmentSigningRequest,
    ) -> Result<serde_json::Map<String, Value>, EnrollmentProviderError> {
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

impl SubjectSessionSigningProvider for TestSubjectSigner {
    fn sign_detached(
        &self,
        payload: &[u8],
        required_algorithms: &[String],
        timestamp: &str,
        valid_until: &str,
        allow_experimental: bool,
    ) -> Result<serde_json::Map<String, Value>, Box<dyn Error + Send + Sync>> {
        self.adapter
            .sign_detached(&MajikSignatureDetachedSignRequest {
                payload: payload.to_vec(),
                domain: MJKLIC_V1_SUBJECT_SESSION_DOMAIN.to_owned(),
                required_algorithms: required_algorithms.to_vec(),
                timestamp: timestamp.to_owned(),
                valid_until: Some(valid_until.to_owned()),
                allow_experimental,
            })
            .map_err(|error| {
                Box::new(std::io::Error::other(error.to_string())) as Box<dyn Error + Send + Sync>
            })
    }
}

#[test]
fn issuer_enrollment_then_session_proof_round_trip_binds_audience_and_consumes_once() {
    let now = format!("{:.3}", Timestamp::now());
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let cbor = codec();
    let issuer_key = create_key("subject session issuer");
    let subject_key = create_key("subject session recipient");
    let binding = key_binding(subject_key.clone());
    let issuer_fingerprint = issuer_key.lock().unwrap().fingerprint().to_owned();

    let claims = json!({
        "schema":"MJKLIC-PAYLOAD",
        "schemaVersion":1,
        "licenseId":"license-subject-session",
        "issuer":{
            "issuerId":"publisher.example",
            "keyId":"issuer-key",
            "signerId":issuer_fingerprint
        },
        "audience":["com.example.application"],
        "subjects":[{
            "subjectId":"subject-001",
            "keyBindings":[binding]
        }],
        "entitlements":[{"name":"feature.premium","scope":{"kind":"license"}}],
        "validity":{
            "issuedAt":now,
            "expiresAt":timestamp_after(&now,600)
        },
        "acceptancePolicy":{"mode":"none"},
        "activationPolicy":{"mode":"none"},
        "subjectProofPolicy":{"mode":"session","maxAgeSeconds":300}
    });
    let draft = factory.create_draft(&claims).unwrap();
    let enrollment_state = Arc::new(MemoryEnrollmentState::default());
    let issuer_signature = Arc::new(MajikSignatureV2Adapter::with_signing_key(
        issuer_key.clone(),
        cbor.clone(),
    ));
    let issuer = MajikLicenseIssuerV1Service::new(MajikLicenseIssuerV1ServiceOptions {
        issuer_id: "publisher.example".to_owned(),
        issuer_key_id: "issuer-key".to_owned(),
        signing_key: issuer_key,
        factory: factory.clone(),
        cbor: cbor.clone(),
        signature_adapter: issuer_signature,
        allow_experimental: false,
        subject_enrollment_state_provider: Some(enrollment_state.clone()),
    })
    .unwrap();

    let enrollment_challenge = issuer
        .create_subject_enrollment_challenge(
            &draft,
            &CreateSubjectEnrollmentChallengeOptions {
                subject_id: "subject-001".to_owned(),
                key_fingerprint: binding.fingerprint.clone(),
                signature_policy: None,
            },
        )
        .unwrap();
    let required_algorithms = algorithms();
    let enrollment_proved_at = format!("{:.3}", Timestamp::now());
    let enrollment_signer = TestSubjectSigner {
        adapter: MajikSignatureV2Adapter::with_signing_key(subject_key.clone(), cbor.clone()),
    };
    let enrollment_proof =
        create_subject_enrollment_proof_v1(&CreateSubjectEnrollmentProofV1Options {
            statement: BuildSubjectEnrollmentStatementV1Options {
                payload: draft.payload(),
                challenge: &enrollment_challenge,
                subject_id: "subject-001",
                key_binding: &binding,
                required_algorithms: &required_algorithms,
                proved_at: &enrollment_proved_at,
                cbor: cbor.as_ref(),
                limits: factory.limits(),
            },
            signing_provider: &enrollment_signer,
            allow_experimental: false,
        })
        .unwrap();
    let license = issuer
        .issue(
            &draft,
            &IssueOptions {
                signature_policy: None,
                subject_enrollment_proofs: vec![SubjectEnrollmentProofInputV1 {
                    subject_id: "subject-001".to_owned(),
                    key_fingerprint: binding.fingerprint.clone(),
                    proof: enrollment_proof,
                }],
            },
        )
        .unwrap();
    assert!(license.is_finalized());
    assert!(
        license.payload().subjects[0].key_bindings.as_ref().unwrap()[0]
            .enrollment_proof_id
            .is_some()
    );

    let session_state = MemorySessionState::default();
    let session_challenge_now = format!("{:.3}", Timestamp::now());
    let challenge = issue_subject_session_challenge_v1(
        &license,
        &factory,
        cbor.as_ref(),
        &session_state,
        "subject-001",
        "com.example.application",
        &session_challenge_now,
    )
    .unwrap();
    let session_proved_at = format!("{:.3}", Timestamp::now());
    let signer = TestSubjectSigner {
        adapter: MajikSignatureV2Adapter::with_signing_key(subject_key.clone(), cbor.clone()),
    };
    let proof = create_subject_session_proof_v1(&CreateSubjectSessionProofV1Options {
        license: &license,
        factory: &factory,
        cbor: cbor.as_ref(),
        challenge: &challenge,
        subject_id: "subject-001",
        audience: "com.example.application",
        proved_at: &session_proved_at,
        signer: &signer,
        allow_experimental: false,
    })
    .unwrap();
    let signature = MajikSignatureV2Adapter::with_signing_key(subject_key, cbor.clone());
    let verification = VerifySubjectSessionProofV1Options {
        license: &license,
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        state: &session_state,
        proof: &proof,
        subject_id: "subject-001",
        audience: "com.attacker.application",
        now: &session_proved_at,
        allow_experimental: false,
    };
    assert!(verify_subject_session_proof_v1(&verification).is_err());
    assert!(session_state
        .entry
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .consumed
        .is_none());

    let verification = VerifySubjectSessionProofV1Options {
        audience: "com.example.application",
        ..verification
    };
    verify_subject_session_proof_v1(&verification).unwrap();
    assert!(session_state
        .entry
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .consumed
        .is_some());
    verify_subject_session_proof_v1(&verification).unwrap();
}
