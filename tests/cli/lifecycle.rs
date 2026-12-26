use crate::phase4_fixture;
use majik_license::adapters::majik_key::{
    LocalSignatureComponent, LocalSignatureRequest, MajikKeyProvider,
};
use majik_license::cli::{
    create_lifecycle_cli_handlers, CliError, CliIssuerResolverRequest, CliRecipientContext,
    CliRecipientResolverRequest, CliVerifier, CliVerifierResolverRequest, LifecycleCliDependencies,
    MajikLicenseCliHandlers,
};
use majik_license::core::errors::{MajikLicenseConfigurationError, MajikLicenseInputError};
use majik_license::core::model::{MajikLicense, MajikLicenseDraft};
use majik_license::core::types::key::SubjectKeyBinding;
use majik_license::core::types::subject_enrollment::SubjectEnrollmentChallengeV1;
use majik_license::factory::{LicenseDocumentCodecs, MajikLicenseFactory};
use majik_license::issuer::{
    CreateSubjectEnrollmentChallengeOptions, IssueOptions, IssueWithGeneratedRecipientKeyOptions,
    LifecycleResult, MajikLicenseIssuerPort,
};
use majik_license::provisioning::GeneratedRecipientKeyIssueResult;
use majik_license::recipient::{MajikLicenseRecipientPort, RecipientAcceptOptions};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

#[derive(Clone)]
struct FakeIssuer {
    license: MajikLicense,
    issue_calls: Arc<AtomicUsize>,
    collect_calls: Arc<AtomicUsize>,
    finalize_calls: Arc<AtomicUsize>,
}

impl MajikLicenseIssuerPort for FakeIssuer {
    fn issue(
        &self,
        _draft: &MajikLicenseDraft,
        _options: &IssueOptions,
    ) -> LifecycleResult<MajikLicense> {
        self.issue_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.license.clone())
    }

    fn create_subject_enrollment_challenge(
        &self,
        _draft: &MajikLicenseDraft,
        _options: &CreateSubjectEnrollmentChallengeOptions,
    ) -> LifecycleResult<SubjectEnrollmentChallengeV1> {
        Err(MajikLicenseConfigurationError::new("unused in CLI test").into())
    }

    fn issue_with_generated_recipient_key(
        &self,
        _draft: &MajikLicenseDraft,
        _options: &IssueWithGeneratedRecipientKeyOptions<'_>,
    ) -> LifecycleResult<GeneratedRecipientKeyIssueResult> {
        Err(MajikLicenseConfigurationError::new("unused in CLI test").into())
    }

    fn collect_acceptance(
        &self,
        _current_pending: &MajikLicense,
        _recipient_response: &MajikLicense,
    ) -> LifecycleResult<MajikLicense> {
        self.collect_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.license.clone())
    }

    fn finalize(&self, _pending: &MajikLicense) -> LifecycleResult<MajikLicense> {
        self.finalize_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.license.clone())
    }
}

struct FakeRecipient {
    license: MajikLicense,
    calls: Arc<AtomicUsize>,
}

impl MajikLicenseRecipientPort for FakeRecipient {
    fn accept(
        &self,
        _pending: &MajikLicense,
        _options: &RecipientAcceptOptions,
        _key_provider: &dyn MajikKeyProvider,
    ) -> LifecycleResult<MajikLicense> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.license.clone())
    }
}

struct FakeKeyProvider;

impl MajikKeyProvider for FakeKeyProvider {
    fn get_subject_key_bindings(
        &self,
        _subject_id: &str,
    ) -> Result<Vec<SubjectKeyBinding>, majik_license::adapters::MajikLicenseAdapterError> {
        Err(MajikLicenseInputError::new("unused in fake recipient").into())
    }

    fn sign(
        &self,
        _request: &LocalSignatureRequest,
    ) -> Result<Vec<LocalSignatureComponent>, majik_license::adapters::MajikLicenseAdapterError>
    {
        Err(MajikLicenseInputError::new("unused in fake recipient").into())
    }
}

struct FakeDependencies {
    license: MajikLicense,
    issue_calls: Arc<AtomicUsize>,
    collect_calls: Arc<AtomicUsize>,
    finalize_calls: Arc<AtomicUsize>,
    accept_calls: Arc<AtomicUsize>,
    fail_issuer: bool,
    fail_recipient: bool,
}

impl LifecycleCliDependencies for FakeDependencies {
    fn resolve_issuer(
        &self,
        _request: &CliIssuerResolverRequest,
    ) -> Result<Box<dyn MajikLicenseIssuerPort>, CliError> {
        if self.fail_issuer {
            return Err(CliError::new(
                "INVALID_CONFIGURATION",
                "issuer resolver unavailable",
            ));
        }
        Ok(Box::new(FakeIssuer {
            license: self.license.clone(),
            issue_calls: self.issue_calls.clone(),
            collect_calls: self.collect_calls.clone(),
            finalize_calls: self.finalize_calls.clone(),
        }))
    }

    fn resolve_recipient(
        &self,
        _request: &CliRecipientResolverRequest,
    ) -> Result<CliRecipientContext, CliError> {
        if self.fail_recipient {
            return Err(CliError::new(
                "INVALID_CONFIGURATION",
                "recipient resolver unavailable",
            ));
        }
        Ok(CliRecipientContext {
            recipient: Box::new(FakeRecipient {
                license: self.license.clone(),
                calls: self.accept_calls.clone(),
            }),
            key_provider: Box::new(FakeKeyProvider),
        })
    }

    fn resolve_verifier(
        &self,
        _request: &CliVerifierResolverRequest,
    ) -> Result<Box<dyn CliVerifier + '_>, CliError> {
        Err(CliError::new(
            "CLI_VERIFIER_NOT_CONFIGURED",
            "verifier unavailable",
        ))
    }
}

fn harness(
    directory: &Path,
    fail_issuer: bool,
    fail_recipient: bool,
) -> (impl MajikLicenseCliHandlers, Arc<FakeDependencies>) {
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let license = factory
        .from_json(&phase4_fixture::pending_document())
        .unwrap();
    let dependencies = Arc::new(FakeDependencies {
        license,
        issue_calls: Arc::new(AtomicUsize::new(0)),
        collect_calls: Arc::new(AtomicUsize::new(0)),
        finalize_calls: Arc::new(AtomicUsize::new(0)),
        accept_calls: Arc::new(AtomicUsize::new(0)),
        fail_issuer,
        fail_recipient,
    });
    let handlers = create_lifecycle_cli_handlers(factory, dependencies.clone());
    let _ = directory;
    (handlers, dependencies)
}

#[test]
fn delegates_issue_accept_collect_and_finalize_and_persists_cbor_outputs() {
    let directory = tempfile::tempdir().unwrap();
    let (handlers, dependencies) = harness(directory.path(), false, false);
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();

    let draft_path = directory.path().join("draft.json");
    let draft = phase4_fixture::draft_claims("cli-draft");
    fs::write(
        &draft_path,
        serde_json::to_vec(&{
            let mut value = draft;
            value["schema"] = Value::String("MJKLIC-PAYLOAD".to_owned());
            value["schemaVersion"] = Value::from(1);
            value
        })
        .unwrap(),
    )
    .unwrap();

    let pending_path = directory.path().join("pending.mjklic");
    let accepted_path = directory.path().join("accepted.mjklic");
    let collected_path = directory.path().join("collected.mjklic");
    let finalized_path = directory.path().join("final.mjklic");

    assert!(
        handlers
            .issue(majik_license::cli::IssueCliOptions {
                draft_path,
                issuer_key_path: "issuer-key-ref".to_owned(),
                output_path: pending_path.clone(),
            })
            .unwrap()
            .ok
    );

    assert!(
        handlers
            .accept(majik_license::cli::AcceptCliOptions {
                pending_path: pending_path.clone(),
                subject_id: "subject-001".to_owned(),
                audience: "com.publisher.desktop".to_owned(),
                key_path: "recipient-key-ref".to_owned(),
                trust_store_path: "publisher-trust.json".to_owned(),
                output_path: accepted_path.clone(),
            })
            .unwrap()
            .ok
    );

    assert!(
        handlers
            .collect(majik_license::cli::CollectCliOptions {
                current_pending_path: pending_path.clone(),
                recipient_response_path: accepted_path.clone(),
                issuer_key_path: "issuer-key-ref".to_owned(),
                output_path: collected_path.clone(),
            })
            .unwrap()
            .ok
    );

    assert!(
        handlers
            .finalize(majik_license::cli::FinalizeCliOptions {
                pending_path: collected_path,
                issuer_key_path: "issuer-key-ref".to_owned(),
                output_path: finalized_path.clone(),
            })
            .unwrap()
            .ok
    );

    let expected = factory.to_cbor(&dependencies.license).unwrap();
    assert_eq!(fs::read(pending_path).unwrap(), expected);
    assert_eq!(fs::read(accepted_path).unwrap(), expected);
    assert_eq!(fs::read(finalized_path).unwrap(), expected);
    assert_eq!(dependencies.issue_calls.load(Ordering::SeqCst), 1);
    assert_eq!(dependencies.accept_calls.load(Ordering::SeqCst), 1);
    assert_eq!(dependencies.collect_calls.load(Ordering::SeqCst), 1);
    assert_eq!(dependencies.finalize_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn host_resolver_failures_stop_lifecycle_operations_before_output() {
    let directory = tempfile::tempdir().unwrap();
    let (handlers, _) = harness(directory.path(), true, true);
    let draft_path = directory.path().join("draft.json");
    let mut draft = phase4_fixture::draft_claims("cli-draft");
    draft["schema"] = Value::String("MJKLIC-PAYLOAD".to_owned());
    draft["schemaVersion"] = Value::from(1);
    fs::write(&draft_path, serde_json::to_vec(&draft).unwrap()).unwrap();

    let result = handlers
        .issue(majik_license::cli::IssueCliOptions {
            draft_path,
            issuer_key_path: "issuer-key-ref".to_owned(),
            output_path: directory.path().join("must-not-exist.mjklic"),
        })
        .unwrap_err();
    assert_eq!(result.code, "INVALID_CONFIGURATION");

    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let pending = factory
        .from_json(&phase4_fixture::pending_document())
        .unwrap();
    let pending_path = directory.path().join("pending.mjklic");
    fs::write(&pending_path, factory.to_cbor(&pending).unwrap()).unwrap();
    let result = handlers
        .accept(majik_license::cli::AcceptCliOptions {
            pending_path,
            subject_id: "subject-001".to_owned(),
            audience: "com.publisher.desktop".to_owned(),
            key_path: "recipient-key-ref".to_owned(),
            trust_store_path: "publisher-trust.json".to_owned(),
            output_path: directory.path().join("must-not-exist-response.mjklic"),
        })
        .unwrap_err();
    assert_eq!(result.code, "INVALID_CONFIGURATION");
}

#[test]
fn refuses_to_overwrite_an_existing_license_output() {
    let directory = tempfile::tempdir().unwrap();
    let (handlers, dependencies) = harness(directory.path(), false, false);
    let factory = MajikLicenseFactory::new(LicenseDocumentCodecs::default()).unwrap();
    let license = factory
        .from_json(&phase4_fixture::pending_document())
        .unwrap();
    let pending_path = directory.path().join("pending.mjklic");
    let output_path = directory.path().join("accepted.mjklic");
    fs::write(&pending_path, factory.to_cbor(&license).unwrap()).unwrap();
    fs::write(&output_path, [0x00]).unwrap();

    let result = handlers
        .accept(majik_license::cli::AcceptCliOptions {
            pending_path,
            subject_id: "subject-001".to_owned(),
            audience: "com.publisher.desktop".to_owned(),
            key_path: "recipient-key-ref".to_owned(),
            trust_store_path: "publisher-trust.json".to_owned(),
            output_path: output_path.clone(),
        })
        .unwrap_err();
    assert_eq!(result.code, "CLI_OUTPUT_ALREADY_EXISTS");
    assert_eq!(dependencies.accept_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(output_path).unwrap(), [0x00]);
}
