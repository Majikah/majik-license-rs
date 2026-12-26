#![cfg(feature = "cli")]

#[test]
fn optional_cli_feature_exposes_a_versioned_root_command() {
    let command = majik_license::cli::command();

    assert_eq!(command.get_name(), "mjklic");
    assert_eq!(command.get_version(), Some(env!("CARGO_PKG_VERSION")));

    // Keep the legacy command name available as a compatibility alias.
    assert!(majik_license::cli::command()
        .try_get_matches_from(["majik-license", "inspect", "license.mjklic"])
        .is_ok());
}
