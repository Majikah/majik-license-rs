use ciborium::value::Value as CborValue;
use majik_license::core::cbor::CborV1Codec;
use majik_license::core::limits::DEFAULT_LICENSE_LIMITS;
use majik_license::core::types::device::DeviceProofStatementV1;
use majik_license::core::types::proofs::LicenseDigest;
use majik_license::device::encode_device_proof_statement_v1;

fn statement() -> DeviceProofStatementV1 {
    DeviceProofStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        purpose: "prove-license-device-session".to_owned(),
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
        device_id: "device-001".to_owned(),
        device_signer_id: "device-signer".to_owned(),
        device_key_set_digest: LicenseDigest {
            algorithm: "sha-256".to_owned(),
            value: "03".repeat(32),
        },
        device_key_fingerprint: "device-fingerprint".to_owned(),
        required_algorithms: vec!["classic:ed25519".to_owned()],
        challenge_id: "challenge-001".to_owned(),
        nonce: vec![9; 32],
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
fn device_nonce_is_encoded_as_a_cbor_byte_string() {
    let codec = CborV1Codec::new();
    let bytes =
        encode_device_proof_statement_v1(&statement(), &codec, DEFAULT_LICENSE_LIMITS).unwrap();
    let decoded: CborValue = ciborium::de::from_reader(bytes.as_slice()).unwrap();
    assert_eq!(map_value(&decoded, "nonce"), &CborValue::Bytes(vec![9; 32]));
}

#[test]
fn device_statement_rejects_invalid_protocol_or_nonce() {
    let codec = CborV1Codec::new();
    let mut invalid = statement();
    invalid.protocol_version = 2;
    assert!(encode_device_proof_statement_v1(&invalid, &codec, DEFAULT_LICENSE_LIMITS,).is_err());
    let mut invalid = statement();
    invalid.nonce.clear();
    assert!(encode_device_proof_statement_v1(&invalid, &codec, DEFAULT_LICENSE_LIMITS,).is_err());
}

use jiff::Timestamp;
use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_license::adapters::majik_key::{
    MajikKeyProvider, MajikKeyProviderAdapter, MajikKeyProviderAdapterOptions, SharedMajikKey,
};
use majik_license::adapters::majik_signature::{
    MajikSignatureAdapter, MajikSignatureDetachedSignRequest, MajikSignatureV2Adapter,
};
use majik_license::core::cbor::DeterministicCborCodec;
use majik_license::core::types::device::{
    DeviceKeyRegistryProvider, DeviceKeyRegistryResolutionRequest,
    DeviceProofChallengeConsumptionRequest, DeviceProofChallengeConsumptionResult,
    DeviceProofChallengeIssueRequest, DeviceProofChallengeV1, DeviceProofSigningProvider,
    DeviceProofSigningRequest, DeviceProofStateProvider, RegisteredDeviceKeyStatus,
    RegisteredDeviceKeyV1,
};
use majik_license::core::types::key::SubjectKeyBinding;
use majik_license::device::{
    create_device_proof_v1, issue_device_proof_challenge_v1, verify_device_proof_v1,
    CreateDeviceProofV1Options, DeviceProofServiceOptions, VerifyDeviceProofV1Options,
};
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use majik_license::issuer::{
    IssueOptions, MajikLicenseIssuerPort, MajikLicenseIssuerV1Service,
    MajikLicenseIssuerV1ServiceOptions,
};
use serde_json::Value;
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
            "majik-license-device-proof-test",
            Some(label),
            &MajikKeyCreateOptions::default(),
        )
        .unwrap(),
    ))
}

fn key_binding(key: SharedMajikKey) -> SubjectKeyBinding {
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

fn test_codec() -> Arc<dyn DeterministicCborCodec> {
    Arc::new(majik_license::core::cbor::CborV1Codec::new())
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

struct StaticDeviceRegistry(RegisteredDeviceKeyV1);

impl DeviceKeyRegistryProvider for StaticDeviceRegistry {
    fn resolve_registered_device(
        &self,
        request: &DeviceKeyRegistryResolutionRequest,
    ) -> Result<Option<RegisteredDeviceKeyV1>, Box<dyn Error + Send + Sync>> {
        if self.0.subject_id == request.subject_id
            && self.0.fingerprint == request.device_key_fingerprint
        {
            Ok(Some(self.0.clone()))
        } else {
            Ok(None)
        }
    }
}

#[derive(Default)]
struct MemoryDeviceProofState {
    issued: Mutex<Option<(DeviceProofChallengeIssueRequest, DeviceProofChallengeV1)>>,
    consumed: Mutex<Option<DeviceProofChallengeConsumptionRequest>>,
}

impl DeviceProofStateProvider for MemoryDeviceProofState {
    fn issue_challenge(
        &self,
        request: &DeviceProofChallengeIssueRequest,
    ) -> Result<DeviceProofChallengeV1, Box<dyn Error + Send + Sync>> {
        let challenge = DeviceProofChallengeV1 {
            challenge_id: "device-challenge-001".to_owned(),
            nonce: vec![23; 32],
            issued_at: request.now.clone(),
            expires_at: timestamp_after(&request.now, 120),
        };
        *self
            .issued
            .lock()
            .map_err(|_| provider_error("device state lock poisoned"))? =
            Some((request.clone(), challenge.clone()));
        Ok(challenge)
    }

    fn consume_challenge(
        &self,
        request: &DeviceProofChallengeConsumptionRequest,
    ) -> Result<DeviceProofChallengeConsumptionResult, Box<dyn Error + Send + Sync>> {
        let issued = self
            .issued
            .lock()
            .map_err(|_| provider_error("device state lock poisoned"))?;
        let Some((expected, challenge)) = issued.as_ref() else {
            return Ok(DeviceProofChallengeConsumptionResult::ChallengeNotFound);
        };
        if request.challenge_context != expected.context
            || &request.challenge != challenge
            || request.now < expected.now
        {
            return Ok(DeviceProofChallengeConsumptionResult::ChallengeBindingMismatch);
        }
        drop(issued);
        let mut consumed = self
            .consumed
            .lock()
            .map_err(|_| provider_error("device state lock poisoned"))?;
        if let Some(previous) = consumed.as_ref() {
            if previous.challenge_context == request.challenge_context
                && previous.challenge == request.challenge
                && previous.proved_at == request.proved_at
                && previous.proof_digest == request.proof_digest
            {
                return Ok(DeviceProofChallengeConsumptionResult::AlreadyConsumed);
            }
            return Ok(DeviceProofChallengeConsumptionResult::ReplayDetected);
        }
        *consumed = Some(request.clone());
        Ok(DeviceProofChallengeConsumptionResult::Consumed)
    }
}

struct TestDeviceProofSigner {
    adapter: MajikSignatureV2Adapter,
}

impl DeviceProofSigningProvider for TestDeviceProofSigner {
    fn sign_detached(
        &self,
        request: &DeviceProofSigningRequest,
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
fn registered_device_challenge_signature_and_replay_state_round_trip() {
    let now = format!("{:.3}", Timestamp::now());
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let issuer_key = create_key("device proof issuer");
    let device_key = create_key("registered test device");
    let device_binding = key_binding(device_key.clone());
    let mut device_algorithms = device_binding
        .keys
        .iter()
        .map(|key| key.algorithm_id.clone())
        .collect::<Vec<_>>();
    device_algorithms.sort();

    let claims = serde_json::json!({
        "schema":"MJKLIC-PAYLOAD",
        "schemaVersion":1,
        "licenseId":"license-device-proof",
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
            "expiresAt":timestamp_after(&now,600)
        },
        "acceptancePolicy":{"mode":"none"},
        "activationPolicy":{"mode":"none"},
        "deviceBindingPolicy":{
            "mode":"registered-key",
            "required":true,
            "allowedFingerprints":[device_binding.fingerprint]
        }
    });
    let draft = factory.create_draft(&claims).unwrap();
    let cbor = test_codec();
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
        subject_enrollment_state_provider: None,
    })
    .unwrap();
    let license = issuer.issue(&draft, &IssueOptions::default()).unwrap();
    assert!(license.is_finalized());

    let registration = RegisteredDeviceKeyV1 {
        device_id: "device-001".to_owned(),
        subject_id: "subject-001".to_owned(),
        fingerprint: device_binding.fingerprint.clone(),
        signer_id: device_binding.fingerprint.clone(),
        keys: device_binding.keys.clone(),
        required_algorithms: device_algorithms,
        status: RegisteredDeviceKeyStatus::Active,
        registered_at: now.clone(),
        revoked_at: None,
    };
    let registry = StaticDeviceRegistry(registration);
    let state = Arc::new(MemoryDeviceProofState::default());
    let signature = MajikSignatureV2Adapter::with_signing_key(device_key.clone(), cbor.clone());
    let options = DeviceProofServiceOptions {
        factory: &factory,
        cbor: cbor.as_ref(),
        signature: &signature,
        registry: &registry,
        state: state.as_ref(),
        allow_experimental: false,
    };

    let challenge = issue_device_proof_challenge_v1(
        &options,
        &license,
        "subject-001",
        "com.example.application",
        &device_binding.fingerprint,
        &now,
    )
    .unwrap();
    let signer = TestDeviceProofSigner {
        adapter: MajikSignatureV2Adapter::with_signing_key(device_key, cbor.clone()),
    };
    let proof = create_device_proof_v1(
        &options,
        &CreateDeviceProofV1Options {
            license: &license,
            subject_id: "subject-001",
            audience: "com.example.application",
            device_fingerprint: &device_binding.fingerprint,
            challenge: &challenge,
            proved_at: &now,
            signer: &signer,
        },
    )
    .unwrap();
    let verify_options = VerifyDeviceProofV1Options {
        license: &license,
        subject_id: "subject-001",
        audience: "com.example.application",
        device_fingerprint: &device_binding.fingerprint,
        proof: &proof,
        now: &now,
    };
    verify_device_proof_v1(&options, &verify_options).unwrap();
    assert!(state.consumed.lock().unwrap().is_some());
    verify_device_proof_v1(&options, &verify_options).unwrap();
}
