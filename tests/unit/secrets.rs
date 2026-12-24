use majik_license::core::secret::{SecretBytes, SecretString};

#[test]
fn secret_debug_output_is_redacted() {
    let bytes = SecretBytes::new(b"highly-sensitive-bytes".to_vec());
    let text = SecretString::new("highly-sensitive-passphrase".to_owned());

    assert!(!format!("{bytes:?}").contains("highly-sensitive"));
    assert!(!format!("{text:?}").contains("highly-sensitive"));
    assert!(format!("{bytes:?}").contains("REDACTED"));
    assert!(format!("{text:?}").contains("REDACTED"));
}

#[test]
fn secret_access_and_explicit_clear_are_available_without_clone_or_serde() {
    let mut bytes = SecretBytes::new(vec![1, 2, 3, 4]);
    assert_eq!(bytes.as_bytes(), &[1, 2, 3, 4]);
    assert_eq!(bytes.len(), 4);
    assert!(!bytes.is_empty());
    bytes.clear();
    assert!(bytes.is_empty());

    let mut text = SecretString::new("secret".to_owned());
    assert_eq!(text.as_str(), "secret");
    assert!(!text.is_empty());
    text.clear();
    assert!(text.is_empty());
}
