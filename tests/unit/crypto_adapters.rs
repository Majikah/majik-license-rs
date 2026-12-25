use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_license::adapters::majik_key::{
    LocalSignaturePurpose, LocalSignatureRequest, MajikKeyProvider, MajikKeyProviderAdapter,
    MajikKeyProviderAdapterOptions, SharedMajikKey,
};
use majik_license::adapters::majik_signature::{
    to_cbor_value, to_majik_signature_envelope_v2_data, to_majik_signature_record_json_object,
    ExternalCborValue, MajikSignatureAdapter, MajikSignatureDetachedVerifyRequest,
    MajikSignatureSignRequest, MajikSignatureV2Adapter, MajikSignatureVerifyRequest,
    ResolveSignatureAlgorithmsRequest,
};
use majik_license::adapters::MajikLicenseAdapterError;
use majik_license::core::cbor::{CborV1Codec, DeterministicCborCodec, MJKLIC_V1_CBOR_OPTIONS};
use majik_license::core::types::key::{PublicKeyDescriptor, PublicKeyEncoding, SignerDescriptor};
use majik_license::core::types::proofs::{LicenseDigest, MajikLicenseFinalizationStatementV1};
use majik_license::protocol::v1::canonical::{
    MJKLIC_V1_ACCEPTANCE_DOMAIN, MJKLIC_V1_FINALIZATION_DOMAIN, MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
};
use majik_license::protocol::v1::wire::MajikLicenseV1WireMapper;
use majik_signature::MajikSignatureHandler;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};

fn create_key(label: &str) -> SharedMajikKey {
    let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default()).unwrap();
    Arc::new(Mutex::new(
        MajikKey::create(
            &mnemonic,
            "majik-license-test-passphrase",
            Some(label),
            &MajikKeyCreateOptions::default(),
        )
        .unwrap(),
    ))
}
fn keys() -> &'static (SharedMajikKey, SharedMajikKey, SharedMajikKey) {
    static KEYS: OnceLock<(SharedMajikKey, SharedMajikKey, SharedMajikKey)> = OnceLock::new();
    KEYS.get_or_init(|| {
        (
            create_key("MJKLIC test issuer"),
            create_key("MJKLIC test recipient"),
            create_key("MJKLIC test stranger"),
        )
    })
}
fn algorithms() -> Vec<String> {
    majik_signature::DEFAULT_SIGNATURE_ALGORITHMS
        .iter()
        .map(|id| (*id).to_owned())
        .collect()
}
fn fingerprint(key: &SharedMajikKey) -> String {
    key.lock().unwrap().fingerprint().to_owned()
}
fn descriptor(key: &SharedMajikKey, required: &[String]) -> SignerDescriptor {
    let key = key.lock().unwrap();
    SignerDescriptor {
        signer_id: key.fingerprint().to_owned(),
        keys: required
            .iter()
            .map(|id| {
                let key_id = KeyId::parse(id).unwrap();
                PublicKeyDescriptor {
                    key_id: id.clone(),
                    algorithm_id: id.clone(),
                    encoding: PublicKeyEncoding::Base64Url,
                    public_key: URL_SAFE_NO_PAD.encode(key.get_public_key(key_id).unwrap()),
                }
            })
            .collect(),
    }
}
fn codec() -> Arc<dyn DeterministicCborCodec> {
    Arc::new(CborV1Codec::new())
}
fn sign_request(
    payload: &[u8],
    domain: &str,
    required: &[String],
    allowlist: &[SignerDescriptor],
    timestamp: &str,
) -> MajikSignatureSignRequest {
    MajikSignatureSignRequest {
        payload: payload.to_vec(),
        domain: domain.to_owned(),
        required_algorithms: required.to_vec(),
        signer_allowlist: allowlist.to_vec(),
        timestamp: Some(timestamp.to_owned()),
        valid_until: None,
        allow_experimental: false,
    }
}
fn verify_request(
    envelope: majik_license::core::types::proofs::MajikSignatureEnvelopeV2Data,
    payload: &[u8],
    domain: &str,
    required: &[String],
    signer: SignerDescriptor,
) -> MajikSignatureVerifyRequest {
    MajikSignatureVerifyRequest {
        envelope,
        payload: payload.to_vec(),
        domain: domain.to_owned(),
        required_algorithms: required.to_vec(),
        expected_signer: signer,
        allow_experimental: false,
        expected_timestamp: None,
        now: None,
    }
}

#[test]
fn sdk_json_and_external_values_are_bounded_and_detached() {
    let envelope = json!({"version":2,"alg":["classic:ed25519"],"signatures":[]});
    assert_eq!(
        to_majik_signature_envelope_v2_data(&envelope)
            .unwrap()
            .version,
        2
    );
    assert!(to_majik_signature_envelope_v2_data(&json!({"version":1})).is_err());
    assert!(to_majik_signature_envelope_v2_data(&json!([])).is_err());
    let record = json!({"version":2,"signerId":"signer"});
    assert_eq!(
        to_majik_signature_record_json_object(&record).unwrap()["signerId"],
        "signer"
    );

    let mut external = ExternalCborValue::Bytes(vec![1, 2, 3]);
    let copied = to_cbor_value(
        &external,
        majik_license::core::limits::DEFAULT_LICENSE_LIMITS,
    )
    .unwrap();
    let ExternalCborValue::Bytes(bytes) = &mut external else {
        unreachable!()
    };
    bytes[0] = 9;
    assert_eq!(copied, ciborium::value::Value::Bytes(vec![1, 2, 3]));
    let limits = majik_license::core::limits::DEFAULT_LICENSE_LIMITS;
    assert!(to_cbor_value(&ExternalCborValue::Number(f64::NAN), limits).is_err());
    assert!(to_cbor_value(&ExternalCborValue::Number(1.5), limits).is_err());
    let oversized = "x".repeat(limits.max_metadata_string_bytes() + 1);
    let limit_error = to_cbor_value(&ExternalCborValue::Text(oversized), limits).unwrap_err();
    assert!(matches!(limit_error, MajikLicenseAdapterError::Limit(_)));
    assert!(to_cbor_value(
        &ExternalCborValue::Map(vec![(
            ExternalCborValue::Integer(1),
            ExternalCborValue::Null
        )]),
        limits
    )
    .is_err());
}

#[test]
fn majik_key_provider_exposes_public_bindings_and_signs_local_proof_bytes() {
    let recipient = keys().1.clone();
    let resolver_key = recipient.clone();
    let provider = MajikKeyProviderAdapter::new(
        move |subject| (subject == "subject-001").then(|| resolver_key.clone()),
        MajikKeyProviderAdapterOptions::default(),
    )
    .unwrap();
    let bindings = provider.get_subject_key_bindings("subject-001").unwrap();
    let required = algorithms();
    assert_eq!(bindings[0].fingerprint, fingerprint(&recipient));
    assert_eq!(
        bindings[0]
            .keys
            .iter()
            .map(|key| key.algorithm_id.as_str())
            .collect::<Vec<_>>(),
        required.iter().map(String::as_str).collect::<Vec<_>>()
    );
    let json = serde_json::to_string(&bindings[0])
        .unwrap()
        .to_ascii_lowercase();
    assert!(!json.contains("private") && !json.contains("mnemonic") && !json.contains("secret"));

    let message = b"MJKLIC:SUBJECT-PROOF:V1\0challenge".to_vec();
    let before = recipient
        .lock()
        .unwrap()
        .get_keypair(KeyId::Ed25519)
        .unwrap()
        .private()
        .unwrap();
    let signatures = provider
        .sign(&LocalSignatureRequest {
            subject_id: "subject-001".into(),
            key_fingerprint: bindings[0].fingerprint.clone(),
            message: message.clone(),
            required_algorithms: required,
            purpose: LocalSignaturePurpose::SubjectProof,
        })
        .unwrap();
    let after = recipient
        .lock()
        .unwrap()
        .get_keypair(KeyId::Ed25519)
        .unwrap()
        .private()
        .unwrap();
    assert_eq!(before.as_slice(), after.as_slice());
    for component in signatures {
        let public = bindings[0]
            .keys
            .iter()
            .find(|key| key.algorithm_id == component.algorithm_id)
            .unwrap();
        let signature = URL_SAFE_NO_PAD.decode(&component.signature).unwrap();
        let public_key = URL_SAFE_NO_PAD.decode(&public.public_key).unwrap();
        assert!(MajikSignatureHandler::verify(
            &component.algorithm_id,
            &message,
            &signature,
            &public_key
        )
        .unwrap());
    }
}

#[test]
fn majik_key_provider_rejects_fingerprint_substitution_and_missing_subject_keys() {
    let key = keys().1.clone();
    let resolver_key = key.clone();
    let provider = MajikKeyProviderAdapter::new(
        move |_| Some(resolver_key.clone()),
        MajikKeyProviderAdapterOptions::default(),
    )
    .unwrap();
    assert!(provider
        .sign(&LocalSignatureRequest {
            subject_id: "subject".into(),
            key_fingerprint: "wrong".into(),
            message: vec![1],
            required_algorithms: algorithms(),
            purpose: LocalSignaturePurpose::RecipientAcceptance,
        })
        .is_err());
    let missing =
        MajikKeyProviderAdapter::new(|_| None, MajikKeyProviderAdapterOptions::default()).unwrap();
    assert!(missing.get_subject_key_bindings("missing").is_err());
}

#[test]
fn v2_policy_signatures_are_role_bound_and_envelope_seals_are_independent() {
    let issuer = keys().0.clone();
    let recipient = keys().1.clone();
    let stranger = keys().2.clone();
    let required = algorithms();
    let issuer_desc = descriptor(&issuer, &required);
    let recipient_desc = descriptor(&recipient, &required);
    let stranger_desc = descriptor(&stranger, &required);
    let allowlist = vec![issuer_desc.clone(), recipient_desc.clone()];
    let issuer_adapter = MajikSignatureV2Adapter::with_signing_key(issuer.clone(), codec());
    let recipient_adapter = MajikSignatureV2Adapter::with_signing_key(recipient.clone(), codec());
    let verifier = MajikSignatureV2Adapter::verification_only();

    let grant = b"canonical-license-payload";
    let issued = issuer_adapter
        .sign(&sign_request(
            grant,
            MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
            &required,
            &allowlist,
            "2026-12-22T10:00:00.000Z",
        ))
        .unwrap();
    let acceptance = b"canonical-recipient-acceptance";
    let accepted = recipient_adapter
        .append_signature(
            &issued,
            &sign_request(
                acceptance,
                MJKLIC_V1_ACCEPTANCE_DOMAIN,
                &required,
                &allowlist,
                "2026-12-22T10:01:00.000Z",
            ),
        )
        .unwrap();

    assert!(verifier.verify(&verify_request(
        accepted.clone(),
        grant,
        MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
        &required,
        issuer_desc.clone()
    )));
    assert!(verifier.verify(&verify_request(
        accepted.clone(),
        acceptance,
        MJKLIC_V1_ACCEPTANCE_DOMAIN,
        &required,
        recipient_desc.clone()
    )));
    assert!(!verifier.verify(&verify_request(
        accepted.clone(),
        acceptance,
        MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
        &required,
        recipient_desc
    )));
    assert!(!verifier.verify(&verify_request(
        accepted.clone(),
        acceptance,
        MJKLIC_V1_ACCEPTANCE_DOMAIN,
        &required,
        stranger_desc
    )));

    let sealed = issuer_adapter
        .seal(&accepted, &fingerprint(&issuer))
        .unwrap();
    assert!(!sealed.seal_hash.is_empty());
    assert!(verifier.verify_seal(&sealed.envelope));
    assert!(recipient_adapter
        .append_signature(
            &sealed.envelope,
            &sign_request(
                acceptance,
                MJKLIC_V1_ACCEPTANCE_DOMAIN,
                &required,
                &allowlist,
                "2026-12-22T10:02:00.000Z"
            )
        )
        .is_err());

    let mut tampered = serde_json::to_value(&accepted).unwrap();
    tampered["signatures"][0]["signatures"]
        .as_array_mut()
        .unwrap()
        .pop();
    let stripped = to_majik_signature_envelope_v2_data(&tampered).unwrap();
    assert!(!verifier.verify(&verify_request(
        stripped,
        grant,
        MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
        &required,
        issuer_desc
    )));
}

#[test]
fn v2_adapter_supports_single_algorithm_profiles_and_rejects_unlisted_signers() {
    let issuer = keys().0.clone();
    let recipient = keys().2.clone();
    let single = vec!["classic:ed25519".to_owned()];
    let issuer_desc = descriptor(&issuer, &single);
    let recipient_desc = descriptor(&recipient, &single);
    let adapter = MajikSignatureV2Adapter::signing(issuer);
    let verifier = MajikSignatureV2Adapter::verification_only();
    let payload = b"single-algorithm-license";
    let envelope = adapter
        .sign(&sign_request(
            payload,
            MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
            &single,
            std::slice::from_ref(&issuer_desc),
            "2026-12-22T10:00:00.000Z",
        ))
        .unwrap();
    assert!(verifier.verify(&verify_request(
        envelope.clone(),
        payload,
        MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
        &single,
        issuer_desc.clone()
    )));
    let recipient_adapter = MajikSignatureV2Adapter::signing(recipient);
    assert!(recipient_adapter
        .append_signature(
            &envelope,
            &sign_request(
                b"append",
                MJKLIC_V1_ACCEPTANCE_DOMAIN,
                &single,
                &[issuer_desc, recipient_desc],
                "2026-12-22T10:01:00.000Z"
            )
        )
        .is_err());
}

#[test]
fn detached_finalization_uses_exact_v1_cbor_and_domain_separation() {
    let issuer = keys().0.clone();
    let required = vec!["classic:ed25519".to_owned()];
    let signer = descriptor(&issuer, &required);
    let adapter = MajikSignatureV2Adapter::signing(issuer.clone());
    let verifier = MajikSignatureV2Adapter::verification_only();
    let finalized_at = "2026-12-22T10:02:00.000Z".to_owned();
    let valid_until = "2026-12-22T11:00:00.000Z";
    let statement = MajikLicenseFinalizationStatementV1 {
        protocol_version: 1,
        payload_schema_version: 1,
        container_version: 1,
        license_id: "license-finalization-test".into(),
        issuer_id: "publisher.example".into(),
        payload_digest: LicenseDigest {
            algorithm: "sha-256".into(),
            value: "1".repeat(64),
        },
        sealed_envelope_digest: LicenseDigest {
            algorithm: "sha-256".into(),
            value: "2".repeat(64),
        },
        seal_hash: LicenseDigest {
            algorithm: "sha-256".into(),
            value: "3".repeat(64),
        },
        seal_timestamp: "2026-12-22T10:01:00.000Z".into(),
        sealed_by: fingerprint(&issuer),
        required_algorithms: required.clone(),
        finalized_at: finalized_at.clone(),
    };
    let record = adapter
        .sign_finalization(&statement, &required, Some(valid_until), false)
        .unwrap();
    let wire = MajikLicenseV1WireMapper::new()
        .finalization_statement_to_wire(&statement)
        .unwrap();
    let payload = CborV1Codec::new()
        .encode(&wire, MJKLIC_V1_CBOR_OPTIONS)
        .unwrap();
    assert!(
        verifier.verify_detached(&MajikSignatureDetachedVerifyRequest {
            record: record.clone(),
            payload: payload.clone(),
            domain: MJKLIC_V1_FINALIZATION_DOMAIN.into(),
            required_algorithms: required.clone(),
            expected_signer: signer.clone(),
            allow_experimental: false,
            expected_timestamp: finalized_at.clone(),
            expected_valid_until: Some(valid_until.into()),
            now: Some("2026-12-22T10:03:00.000Z".into()),
        })
    );
    assert!(
        !verifier.verify_detached(&MajikSignatureDetachedVerifyRequest {
            record,
            payload,
            domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN.into(),
            required_algorithms: required,
            expected_signer: signer,
            allow_experimental: false,
            expected_timestamp: finalized_at,
            expected_valid_until: Some(valid_until.into()),
            now: Some("2026-12-22T10:03:00.000Z".into()),
        })
    );
}

#[test]
fn foreign_protocol_domains_do_not_verify_as_mjklic_and_experimental_algorithms_need_opt_in() {
    let issuer = keys().0.clone();
    let required = vec!["classic:ed25519".to_owned()];
    let signer = descriptor(&issuer, &required);
    let adapter = MajikSignatureV2Adapter::signing(issuer);
    let verifier = MajikSignatureV2Adapter::verification_only();
    let falcon = vec!["pq:falcon-512".to_owned()];
    assert!(verifier
        .resolve_algorithms(ResolveSignatureAlgorithmsRequest {
            requested: Some(falcon.clone()),
            allow_experimental: false,
        })
        .is_err());
    assert!(verifier
        .resolve_algorithms(ResolveSignatureAlgorithmsRequest {
            requested: Some(falcon),
            allow_experimental: true,
        })
        .is_ok());

    let payload = b"same bytes, different protocol purpose";
    let foreign_domain = "EXAMPLE-OTHER-PROTOCOL:MESSAGE:V1\0";
    let envelope = adapter
        .sign(&sign_request(
            payload,
            foreign_domain,
            &required,
            std::slice::from_ref(&signer),
            "2026-12-22T10:00:00.000Z",
        ))
        .unwrap();
    assert!(!verifier.verify(&verify_request(
        envelope.clone(),
        payload,
        MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
        &required,
        signer.clone()
    )));
    assert!(verifier.verify(&verify_request(
        envelope,
        payload,
        foreign_domain,
        &required,
        signer
    )));
}
