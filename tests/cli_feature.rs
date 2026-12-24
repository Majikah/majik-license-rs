#![cfg(feature = "cli")]

#[test]
fn optional_cli_feature_exposes_a_versioned_root_command() {
    let command = majik_license::cli::command();

    assert_eq!(command.get_name(), "majik-license");
    assert_eq!(command.get_version(), Some(env!("CARGO_PKG_VERSION")));
}
