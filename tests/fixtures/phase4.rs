use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};

pub fn signature_record() -> Value {
    json!({
        "version": 2,
        "payloadVersion": 2,
        "signerId": STANDARD.encode(vec![9u8; 32]),
        "keys": [{"id":"classic:ed25519","publicKey":STANDARD.encode(vec![7u8;32])}],
        "contentHash":{"alg":"hash:sha-256","hash":"04".repeat(32)},
        "timestamp":"2026-01-01T00:00:00.000Z",
        "signatures":[{"alg":"classic:ed25519","signature":STANDARD.encode(vec![5u8;64])}]
    })
}
pub fn pending_document() -> Value {
    json!({
        "format":"MJKLIC","protocolVersion":1,"containerVersion":1,
        "payload":{
            "schema":"MJKLIC-PAYLOAD","schemaVersion":1,"licenseId":"license-001",
            "issuer":{"issuerId":"publisher.example","keyId":"issuer-key","signerId":"issuer-fingerprint"},
            "audience":["com.publisher.desktop"],
            "subjects":[{
                "subjectId":"subject-001",
                "acceptanceKeyBindingFingerprint":"subject-key-fingerprint",
                "keyBindings":[{
                    "fingerprint":"subject-key-fingerprint",
                    "keys":[{"keyId":"subject-ed25519","algorithmId":"classic:ed25519","encoding":"base64url","publicKey":"YWJj"}]
                }]
            }],
            "entitlements":[{"name":"feature.premium","scope":{"kind":"license"},"quantity":5}],
            "validity":{"issuedAt":"2026-01-01T00:00:00.000Z"},
            "acceptancePolicy":{"mode":"all"},
            "activationPolicy":{"mode":"none"}
        },
        "proofs":{"signatureEnvelope":{"version":2,"alg":["classic:ed25519"],"signatures":[signature_record()]}},
        "metadata":{
            "software":{"name":"Software"},"issuer":{"name":"Publisher"},"application":{"name":"Application"},
            "description":"Display-only metadata","com.example.note":"YWJj"
        }
    })
}
pub fn draft_claims(license_id: &str) -> Value {
    json!({
        "licenseId":license_id,
        "issuer":{"issuerId":"publisher.example","keyId":"issuer-key","signerId":"issuer-fingerprint"},
        "audience":["com.publisher.desktop"],"subjects":[{"subjectId":"subject-default"}],"entitlements":[],
        "validity":{"issuedAt":"2026-01-01T00:00:00.000Z"},
        "acceptancePolicy":{"mode":"none"},"activationPolicy":{"mode":"none"}
    })
}
