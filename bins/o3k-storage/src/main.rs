use o3k_controller_protocol::storage::{
    ExecuteResponse, StorageCommand, StorageObservation as WireObservation,
    storage_executor_server::{StorageExecutor, StorageExecutorServer},
};
use o3k_domain::{StorageAction, StorageCommandEnvelope, StorageCommandPayload};
use o3k_storage::storage_payload_fingerprint;
use o3k_storage::{
    LvmCommandRunner, LvmConfig, LvmStorageProvider, StorageAttachmentRequest, StorageJournal,
    StorageProvider, StorageProviderError, StorageVolumeRequest, SystemLvmCommandRunner,
    storage_command_deadline_remaining,
};
use openssl::x509::X509;
use std::{env, net::SocketAddr, path::PathBuf, sync::Arc, time::SystemTime};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};

/// Result of one bounded provider action: the command outcome plus the
/// observation fields the terminal record persists.
struct ActionOutcome {
    result: Result<(), StorageProviderError>,
    provider_resource_id: Option<String>,
    device_path: Option<String>,
    resource_state: String,
}

impl ActionOutcome {
    /// Deadline expiry is never success: the command may or may not have
    /// crossed into the provider, so the recorded outcome is unknown.
    fn unknown_outcome() -> Self {
        Self {
            result: Err(StorageProviderError::UnknownOutcome),
            provider_resource_id: None,
            device_path: None,
            resource_state: "unknown".to_owned(),
        }
    }
}

#[derive(Clone)]
struct Executor<R = SystemLvmCommandRunner> {
    journal: Arc<StorageJournal>,
    agent_id: String,
    agent_epoch: String,
    provider: Arc<LvmStorageProvider<R>>,
    controller_identity: String,
}

impl<R: LvmCommandRunner + Sync> Executor<R> {
    /// Run one already-accepted provider action. The journal owns replay
    /// fencing; this only bridges into the bounded provider.
    async fn run_provider_action(
        &self,
        action: StorageAction,
        payload: StorageCommandPayload,
    ) -> ActionOutcome {
        let mut provider_resource_id = None;
        let mut device_path = None;
        let mut resource_state = "available".to_owned();
        let result = match (action, payload) {
            (StorageAction::CreateVolume, StorageCommandPayload::Volume(p)) => self
                .provider
                .create_volume(&StorageVolumeRequest {
                    volume_id: p.volume_id,
                    project_id: p.project_id,
                    size_bytes: p.size_bytes,
                    generation: p.generation,
                })
                .await
                .map(|o| {
                    provider_resource_id = Some(o.provider_reference.resource_id);
                }),
            (StorageAction::InspectVolume, StorageCommandPayload::Volume(p)) => self
                .provider
                .inspect_volume(&StorageVolumeRequest {
                    volume_id: p.volume_id,
                    project_id: p.project_id,
                    size_bytes: p.size_bytes,
                    generation: p.generation,
                })
                .await
                .map(|o| {
                    provider_resource_id = Some(o.provider_reference.resource_id);
                }),
            (StorageAction::DeleteVolume, StorageCommandPayload::Volume(p)) => {
                self.provider
                    .delete_volume(&StorageVolumeRequest {
                        volume_id: p.volume_id,
                        project_id: p.project_id,
                        size_bytes: p.size_bytes,
                        generation: p.generation,
                    })
                    .await
            }
            (action, StorageCommandPayload::Attachment(p))
                if matches!(
                    action,
                    StorageAction::PrepareAttachment
                        | StorageAction::TerminateAttachment
                        | StorageAction::Reconcile
                ) =>
            {
                let request = StorageAttachmentRequest {
                    attachment_id: p.attachment_id,
                    volume_id: p.volume_id,
                    project_id: p.project_id,
                    volume_generation: p.volume_generation,
                    server_id: p.server_id,
                    host_id: p.server_id.to_string(),
                    access_mode: p.access_mode,
                    delete_on_termination: p.delete_on_termination,
                };
                match action {
                    StorageAction::PrepareAttachment => {
                        self.provider.prepare_attachment(&request).await.map(|o| {
                            provider_resource_id = Some(o.provider_reference.resource_id.clone());
                            device_path = Some(o.device_path().to_owned());
                            resource_state = "attached".to_owned();
                        })
                    }
                    StorageAction::TerminateAttachment => {
                        self.provider.terminate_attachment(&request).await.map(|o| {
                            provider_resource_id = Some(o.provider_reference.resource_id);
                            resource_state = "available".to_owned();
                        })
                    }
                    StorageAction::Reconcile => {
                        self.provider.inspect_attachment(&request).await.map(|o| {
                            provider_resource_id = Some(o.provider_reference.resource_id);
                            resource_state =
                                if o.attached { "attached" } else { "available" }.to_owned();
                        })
                    }
                    _ => unreachable!(),
                }
            }
            _ => Err(StorageProviderError::InvalidRequest),
        };
        ActionOutcome {
            result,
            provider_resource_id,
            device_path,
            resource_state,
        }
    }

    /// Fence, execute, and durably record one authenticated command.
    async fn dispatch_command(
        &self,
        envelope: StorageCommandEnvelope,
        payload: StorageCommandPayload,
    ) -> Result<Response<ExecuteResponse>, Status> {
        if self
            .journal
            .get_envelope(&envelope.idempotency_key)
            .map_err(|_| Status::internal("journal lookup failed"))?
            .is_some()
        {
            // Re-enter the journal's authoritative replay path. This checks
            // exact envelope identity, the configured agent epoch, and the
            // current durable controller fence before returning an outcome.
            let existing = self
                .journal
                .accept(envelope.clone(), &self.agent_id, &self.agent_epoch)
                .map_err(|error| match error {
                    o3k_storage::StorageJournalError::Conflict => Status::failed_precondition(
                        "storage idempotency key conflicts with an existing command",
                    ),
                    o3k_storage::StorageJournalError::Stale => {
                        Status::failed_precondition("storage command fence is stale")
                    }
                    _ => Status::internal("journal replay validation failed"),
                })?;
            // Accepted/Running means the provider side effect may have happened
            // before this process lost the response.  Never replay a mutation
            // blindly: return an explicit unknown outcome for controller
            // reconciliation/inspection.
            if matches!(
                existing.operation_state,
                o3k_domain::StorageOperationState::Accepted
                    | o3k_domain::StorageOperationState::Running
            ) {
                let mut unknown = existing;
                unknown.operation_state = o3k_domain::StorageOperationState::UnknownOutcome;
                unknown.resource_state = "unknown".to_owned();
                self.journal
                    .record_observation(&envelope.idempotency_key, unknown.clone())
                    .map_err(|_| Status::internal("journal outcome persistence failed"))?;
                let bytes = serde_json::to_vec(&unknown)
                    .map_err(|_| Status::internal("observation encoding failed"))?;
                return Ok(Response::new(ExecuteResponse {
                    observation: Some(WireObservation {
                        observation_json: bytes,
                    }),
                    error: String::new(),
                }));
            }
            let bytes = serde_json::to_vec(&existing)
                .map_err(|_| Status::internal("observation encoding failed"))?;
            return Ok(Response::new(ExecuteResponse {
                observation: Some(WireObservation {
                    observation_json: bytes,
                }),
                error: String::new(),
            }));
        }
        let observation = self
            .journal
            .accept(envelope.clone(), &self.agent_id, &self.agent_epoch)
            .map_err(|_| Status::failed_precondition("storage command fenced or conflicting"))?;
        // The envelope deadline bounds the provider mutation. A malformed
        // deadline is a decisive protocol violation; an expired deadline
        // never executes because the controller has already stopped waiting,
        // and the outcome must be unknown — never success.
        if !o3k_storage::storage_command_deadline_is_valid(&envelope.deadline) {
            return Err(Status::invalid_argument("invalid storage command deadline"));
        }
        let outcome = match storage_command_deadline_remaining(
            &envelope.deadline,
            SystemTime::now(),
        ) {
            None => {
                tracing::warn!(
                    idempotency_key = %envelope.idempotency_key,
                    action = ?envelope.action,
                    "storage command deadline expired before execution; outcome unknown"
                );
                ActionOutcome::unknown_outcome()
            }
            Some(remaining) => {
                match tokio::time::timeout(
                    remaining,
                    self.run_provider_action(envelope.action, payload),
                )
                .await
                {
                    Ok(outcome) => outcome,
                    Err(_) => {
                        tracing::warn!(
                            idempotency_key = %envelope.idempotency_key,
                            action = ?envelope.action,
                            "storage command deadline expired during provider mutation; outcome unknown"
                        );
                        ActionOutcome::unknown_outcome()
                    }
                }
            }
        };
        let mut terminal = observation;
        terminal.observation_sequence = 2;
        terminal.error_category = outcome.result.as_ref().err().map(storage_error_category);
        terminal.redacted_message = outcome.result.as_ref().err().map(|error| error.to_string());
        terminal.operation_state = if outcome.result.is_ok() {
            o3k_domain::StorageOperationState::Succeeded
        } else if outcome
            .result
            .as_ref()
            .err()
            .is_some_and(o3k_storage::StorageProviderError::is_unknown_outcome)
        {
            o3k_domain::StorageOperationState::UnknownOutcome
        } else {
            o3k_domain::StorageOperationState::Failed
        };
        terminal.resource_state = if outcome.result.is_ok() {
            outcome.resource_state
        } else {
            "unknown".to_owned()
        };
        terminal.provider_resource_id = outcome.provider_resource_id;
        terminal.device_path = outcome.device_path;
        self.journal
            .record_observation(&envelope.idempotency_key, terminal.clone())
            .map_err(|_| Status::internal("journal outcome persistence failed"))?;
        let bytes = serde_json::to_vec(&terminal)
            .map_err(|_| Status::internal("observation encoding failed"))?;
        Ok(Response::new(ExecuteResponse {
            observation: Some(WireObservation {
                observation_json: bytes,
            }),
            error: String::new(),
        }))
    }
}

#[tonic::async_trait]
impl<R: LvmCommandRunner + Send + Sync + 'static> StorageExecutor for Executor<R> {
    async fn execute(
        &self,
        request: Request<StorageCommand>,
    ) -> Result<Response<ExecuteResponse>, Status> {
        let peer_certs = request
            .peer_certs()
            .ok_or_else(|| Status::unauthenticated("controller client certificate missing"))?;
        let peer = peer_certs
            .first()
            .ok_or_else(|| Status::unauthenticated("controller client certificate missing"))?;
        let cert = X509::from_der(peer.as_ref())
            .map_err(|_| Status::unauthenticated("invalid controller client certificate"))?;
        let identity_ok = cert
            .subject_alt_names()
            .map(|names| {
                names
                    .iter()
                    .any(|name| name.uri() == Some(self.controller_identity.as_str()))
            })
            .unwrap_or(false);
        if !identity_ok {
            return Err(Status::permission_denied(
                "controller certificate identity mismatch",
            ));
        }
        let command = request.into_inner();
        let envelope: StorageCommandEnvelope = serde_json::from_slice(&command.envelope_json)
            .map_err(|_| Status::invalid_argument("invalid storage command envelope"))?;
        envelope
            .validate_for_rpc()
            .map_err(|_| Status::invalid_argument("invalid storage command envelope"))?;
        let payload: StorageCommandPayload = serde_json::from_slice(&command.payload_json)
            .map_err(|_| Status::invalid_argument("invalid storage payload"))?;
        if storage_payload_fingerprint(&payload)
            .map_err(|_| Status::invalid_argument("invalid storage payload"))?
            != envelope.canonical_payload_fingerprint
        {
            return Err(Status::invalid_argument(
                "storage payload does not match command envelope",
            ));
        }
        let (resource_id, project_id, generation) = match &payload {
            StorageCommandPayload::Volume(p) => {
                (p.volume_id.to_string(), p.project_id.as_str(), p.generation)
            }
            StorageCommandPayload::Attachment(p) => (
                p.attachment_id.to_string(),
                p.project_id.as_str(),
                p.volume_generation,
            ),
        };
        if resource_id != envelope.resource_id
            || project_id != envelope.project_id
            || generation != envelope.resource_generation
        {
            return Err(Status::invalid_argument(
                "storage payload does not match command envelope",
            ));
        }
        self.dispatch_command(envelope, payload).await
    }
}

fn storage_error_category(
    error: &o3k_storage::StorageProviderError,
) -> o3k_domain::StorageErrorCategory {
    use o3k_domain::StorageErrorCategory as Category;
    use o3k_storage::StorageProviderError as ProviderError;

    match error {
        ProviderError::InvalidRequest | ProviderError::InvalidConfiguration => {
            Category::InvalidRequest
        }
        ProviderError::NotFound => Category::NotFound,
        ProviderError::ForeignResource => Category::OwnershipAmbiguity,
        ProviderError::Capacity => Category::CapacityExhausted,
        ProviderError::Unavailable => Category::TransientUnavailable,
        ProviderError::UnknownOutcome => Category::UnknownOutcome,
        ProviderError::CommandFailed => Category::TerminalProvider,
        ProviderError::Conflict => Category::Conflict,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Feature unification can expose multiple Rustls crypto providers in
    // workspace/all-features builds. Select the same explicit provider as the
    // other O3K daemons before tonic constructs the server TLS state.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let address: SocketAddr = env::var("O3K_STORAGE_LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:9444".into())
        .parse()?;
    let journal = PathBuf::from(
        env::var("O3K_STORAGE_JOURNAL")
            .unwrap_or_else(|_| "/var/lib/o3k/storage/journal.json".into()),
    );
    let executor = Executor {
        journal: Arc::new(StorageJournal::open(journal)?),
        agent_id: env::var("O3K_STORAGE_AGENT_ID")?,
        agent_epoch: env::var("O3K_STORAGE_AGENT_EPOCH")
            .ok()
            .filter(|epoch| !epoch.trim().is_empty())
            .ok_or("O3K_STORAGE_AGENT_EPOCH is required")?,
        provider: Arc::new(LvmStorageProvider::new(LvmConfig {
            volume_group: env::var("O3K_STORAGE_VOLUME_GROUP")?,
            thin_pool: env::var("O3K_STORAGE_THIN_POOL")?,
            provider_namespace: env::var("O3K_STORAGE_NAMESPACE").unwrap_or_else(|_| "o3k".into()),
            ownership_secret: {
                use std::os::unix::fs::MetadataExt;
                let path = env::var("O3K_STORAGE_OWNERSHIP_KEY_FILE")?;
                let metadata = std::fs::symlink_metadata(&path)?;
                if !metadata.file_type().is_file()
                    || metadata.uid() != 0
                    || metadata.gid() != 0
                    || metadata.mode() & 0o077 != 0
                    || metadata.mode() & 0o600 != 0o600
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "invalid storage ownership key posture",
                    )
                    .into());
                }
                let secret = std::fs::read_to_string(path)?.trim().to_owned();
                if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid storage ownership key format",
                    )
                    .into());
                }
                secret
            },
            installation_id: serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(
                {
                    let path = env::var("O3K_STORAGE_INSTALLATION_ID_FILE")?;
                    use std::os::unix::fs::MetadataExt;
                    let metadata = std::fs::symlink_metadata(&path)?;
                    if !metadata.file_type().is_file()
                        || metadata.uid() != 0
                        || metadata.mode() & 0o022 != 0
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "invalid installation identity posture",
                        )
                        .into());
                    }
                    path
                },
            )?)?
            .get("payload")
            .and_then(serde_json::Value::as_object)
            .and_then(|payload| payload.get("installation_id"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "installation identity has no installation_id",
                )
            })?
            .to_owned(),
        })?),
        controller_identity: env::var("O3K_STORAGE_CONTROLLER_IDENTITY")?,
    };
    tracing_subscriber::fmt::init();
    let cert = std::fs::read(env::var("O3K_STORAGE_TLS_CERT")?)?;
    let key = std::fs::read(env::var("O3K_STORAGE_TLS_KEY")?)?;
    let ca = std::fs::read(env::var("O3K_STORAGE_TLS_CLIENT_CA")?)?;
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(cert, key))
        .client_ca_root(Certificate::from_pem(ca))
        .client_auth_optional(false);
    Server::builder()
        .tls_config(tls)?
        .add_service(StorageExecutorServer::new(executor))
        .serve(address)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::storage_error_category;
    use o3k_domain::StorageErrorCategory as Category;
    use o3k_storage::StorageProviderError as ProviderError;

    #[test]
    fn installation_identity_uses_signed_payload() {
        let value: serde_json::Value = serde_json::json!({
            "payload": {"installation_id": "installation-a"},
            "verification_key": "00",
            "signature": "00"
        });
        assert_eq!(
            value
                .get("payload")
                .and_then(serde_json::Value::as_object)
                .and_then(|payload| payload.get("installation_id"))
                .and_then(serde_json::Value::as_str),
            Some("installation-a")
        );
        assert!(value.get("installation_id").is_none());
    }

    #[test]
    fn executor_error_categories_are_stable_and_redacted() {
        let cases = [
            (ProviderError::InvalidRequest, Category::InvalidRequest),
            (
                ProviderError::InvalidConfiguration,
                Category::InvalidRequest,
            ),
            (ProviderError::NotFound, Category::NotFound),
            (ProviderError::ForeignResource, Category::OwnershipAmbiguity),
            (ProviderError::Capacity, Category::CapacityExhausted),
            (ProviderError::Unavailable, Category::TransientUnavailable),
            (ProviderError::UnknownOutcome, Category::UnknownOutcome),
            (ProviderError::CommandFailed, Category::TerminalProvider),
            (ProviderError::Conflict, Category::Conflict),
        ];

        for (error, expected) in cases {
            assert_eq!(storage_error_category(&error), expected);
            let message = error.to_string();
            assert!(!message.contains("/dev/"));
            assert!(!message.contains("project"));
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod deadline_tests {
    use super::Executor;
    use o3k_domain::{
        StorageAction, StorageCommandEnvelope, StorageCommandPayload, StorageObservation,
        StorageOperationState, StorageVolumeCommandPayload, VolumeId,
    };
    use o3k_storage::{
        LvmCommandError, LvmCommandOutput, LvmCommandRunner, LvmConfig, LvmStorageProvider,
        StorageJournal, storage_command_deadline, storage_payload_fingerprint,
    };
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime};
    use uuid::Uuid;

    /// Recorded `(program, args)` invocations, shared with the test.
    type RecordedCalls = Arc<Mutex<Vec<(String, Vec<String>)>>>;

    /// Records every invocation and then blocks forever, simulating a hung
    /// lvcreate behind the bounded provider.
    #[derive(Clone, Default)]
    struct BlockingRunner {
        calls: RecordedCalls,
    }

    #[tonic::async_trait]
    impl LvmCommandRunner for BlockingRunner {
        async fn run(
            &self,
            program: &str,
            args: &[String],
        ) -> Result<LvmCommandOutput, LvmCommandError> {
            self.calls
                .lock()
                .map_err(|_| LvmCommandError::Failed)?
                .push((program.to_owned(), args.to_vec()));
            std::future::pending().await
        }
    }

    fn blocking_executor() -> (
        Executor<BlockingRunner>,
        BlockingRunner,
        Arc<tempfile::TempDir>,
    ) {
        let temp = Arc::new(tempfile::tempdir().expect("tempdir"));
        let runner = BlockingRunner::default();
        let provider = LvmStorageProvider::with_runner(
            LvmConfig {
                volume_group: "o3k-test-vg".to_owned(),
                thin_pool: "o3k-thin".to_owned(),
                provider_namespace: "testlab".to_owned(),
                ownership_secret: "test-secret".to_owned(),
                installation_id: "test-installation".to_owned(),
            },
            runner.clone(),
        )
        .expect("provider config");
        let executor = Executor::<BlockingRunner> {
            journal: Arc::new(
                StorageJournal::open(temp.path().join("journal.json")).expect("journal"),
            ),
            agent_id: "storage-a".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            provider: Arc::new(provider),
            controller_identity: "urn:o3k:compute:agent:storage-a".to_owned(),
        };
        (executor, runner, temp)
    }

    fn volume_command() -> (StorageCommandEnvelope, StorageCommandPayload) {
        let volume_id = VolumeId::from_uuid(Uuid::new_v4());
        let payload = StorageCommandPayload::Volume(StorageVolumeCommandPayload {
            volume_id,
            project_id: "project-a".to_owned(),
            size_bytes: 4096,
            generation: 1,
        });
        let fingerprint = storage_payload_fingerprint(&payload).expect("fingerprint");
        let envelope = StorageCommandEnvelope {
            protocol_version: 1,
            command_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            idempotency_key: format!("test-{}", Uuid::new_v4()),
            resource_id: volume_id.to_string(),
            resource_generation: 1,
            project_id: "project-a".to_owned(),
            controller_epoch: 1,
            fencing_token: 1,
            target_agent_id: "storage-a".to_owned(),
            target_agent_epoch: "epoch-1".to_owned(),
            deadline: storage_command_deadline(SystemTime::now(), Duration::from_secs(300))
                .expect("deadline renders"),
            trace_id: "deadline-test".to_owned(),
            action: StorageAction::CreateVolume,
            canonical_payload_fingerprint: fingerprint,
        };
        (envelope, payload)
    }

    fn observation_of(
        response: tonic::Response<o3k_controller_protocol::storage::ExecuteResponse>,
    ) -> StorageObservation {
        let bytes = response
            .into_inner()
            .observation
            .expect("observation present")
            .observation_json;
        serde_json::from_slice(&bytes).expect("observation decodes")
    }

    #[tokio::test]
    async fn expired_deadline_records_unknown_outcome_without_mutating() {
        let (executor, runner, _temp) = blocking_executor();
        let (mut envelope, payload) = volume_command();
        envelope.deadline = storage_command_deadline(
            SystemTime::now()
                .checked_sub(Duration::from_secs(60))
                .expect("clock"),
            Duration::ZERO,
        )
        .expect("past deadline renders");

        let observation = observation_of(
            executor
                .dispatch_command(envelope, payload)
                .await
                .expect("dispatch"),
        );

        assert_eq!(
            observation.operation_state,
            StorageOperationState::UnknownOutcome
        );
        assert_eq!(
            observation.error_category,
            Some(o3k_domain::StorageErrorCategory::UnknownOutcome)
        );
        assert!(
            runner.calls.lock().expect("calls").is_empty(),
            "an expired deadline must never reach the provider"
        );
    }

    #[tokio::test]
    async fn malformed_deadline_is_decisively_rejected_without_mutating() {
        let (executor, runner, _temp) = blocking_executor();
        let (mut envelope, payload) = volume_command();
        envelope.deadline = "not-a-deadline".to_owned();

        let status = executor
            .dispatch_command(envelope, payload)
            .await
            .expect_err("malformed deadline must fail decisively");
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert!(
            runner.calls.lock().expect("calls").is_empty(),
            "a malformed deadline must never reach the provider"
        );
    }

    #[tokio::test]
    async fn deadline_expiry_is_unknown_outcome_and_retry_does_not_duplicate_mutation() {
        let (executor, runner, _temp) = blocking_executor();
        let (mut envelope, payload) = volume_command();
        // Whole-second wire precision truncates the rendered deadline toward
        // the past second, so a two-second budget guarantees the provider
        // call starts with at least one second of remaining time.
        envelope.deadline = storage_command_deadline(SystemTime::now(), Duration::from_secs(2))
            .expect("deadline renders");

        let first = observation_of(
            executor
                .dispatch_command(envelope.clone(), payload.clone())
                .await
                .expect("dispatch"),
        );
        assert_eq!(first.operation_state, StorageOperationState::UnknownOutcome);
        assert_eq!(
            first.error_category,
            Some(o3k_domain::StorageErrorCategory::UnknownOutcome)
        );
        assert_eq!(
            runner.calls.lock().expect("calls").len(),
            1,
            "the blocking provider mutation must be attempted exactly once"
        );

        // The same command identity re-enters the journal replay path and
        // returns the durable terminal outcome; the hung mutation is never
        // issued again.
        let second = observation_of(
            executor
                .dispatch_command(envelope, payload)
                .await
                .expect("replay"),
        );
        assert_eq!(
            second.operation_state,
            StorageOperationState::UnknownOutcome
        );
        assert_eq!(
            runner.calls.lock().expect("calls").len(),
            1,
            "journal replay must not duplicate the mutation"
        );
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod replay_tests {
    use super::Executor;
    use hmac::{Hmac, Mac};
    use o3k_domain::{
        StorageAction, StorageAttachmentCommandPayload, StorageCommandEnvelope,
        StorageCommandPayload, StorageObservation, StorageOperationState,
        StorageVolumeCommandPayload, VolumeAttachmentId, VolumeId,
    };
    use o3k_storage::{
        LvmCommandError, LvmCommandOutput, LvmCommandRunner, LvmConfig, LvmStorageProvider,
        StorageJournal, storage_command_deadline, storage_payload_fingerprint,
    };
    use sha2::Sha256;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime};
    use uuid::Uuid;

    const NAMESPACE: &str = "testlab";
    const VOLUME_GROUP: &str = "o3k-test-vg";
    const THIN_POOL: &str = "o3k-thin";

    type RecordedCalls = Arc<Mutex<Vec<(String, Vec<String>)>>>;
    type Script = Arc<Mutex<VecDeque<ScriptedStep>>>;

    fn observation_of(
        response: tonic::Response<o3k_controller_protocol::storage::ExecuteResponse>,
    ) -> StorageObservation {
        let bytes = response
            .into_inner()
            .observation
            .expect("observation present")
            .observation_json;
        serde_json::from_slice(&bytes).expect("observation decodes")
    }

    /// One expected provider call and its canned response, consumed strictly
    /// in order; a mismatch panics the test instead of silently drifting.
    struct ScriptedStep {
        program: &'static str,
        args: Vec<String>,
        response: Result<LvmCommandOutput, LvmCommandError>,
    }

    /// Records every invocation so mutation counts are observable, and plays
    /// back the scripted read/create/read sequence of one create_volume.
    #[derive(Clone, Default)]
    struct CountingRunner {
        calls: RecordedCalls,
        script: Script,
    }

    impl CountingRunner {
        fn mutation_calls(&self) -> usize {
            self.calls
                .lock()
                .expect("calls")
                .iter()
                .filter(|(program, _)| program == "lvcreate")
                .count()
        }

        fn assert_script_consumed(&self) {
            assert!(
                self.script
                    .lock()
                    .map(|script| script.is_empty())
                    .unwrap_or(false),
                "the first execution must consume the full success script"
            );
        }
    }

    #[tonic::async_trait]
    impl LvmCommandRunner for CountingRunner {
        async fn run(
            &self,
            program: &str,
            args: &[String],
        ) -> Result<LvmCommandOutput, LvmCommandError> {
            self.calls
                .lock()
                .map_err(|_| LvmCommandError::Failed)?
                .push((program.to_owned(), args.to_vec()));
            let step = self
                .script
                .lock()
                .map_err(|_| LvmCommandError::Failed)?
                .pop_front()
                .ok_or(LvmCommandError::Failed)?;
            assert_eq!(program, step.program, "unexpected provider program");
            assert_eq!(args, step.args.as_slice(), "unexpected provider arguments");
            step.response
        }
    }

    const VGS_ARGS: &[&str] = &[
        "--reportformat",
        "json",
        "--units",
        "b",
        "--nosuffix",
        "--options",
        "vg_name,vg_size,vg_free,vg_tags",
    ];
    const LVS_ARGS: &[&str] = &[
        "--reportformat",
        "json",
        "--units",
        "b",
        "--nosuffix",
        "--options",
        "lv_name,lv_size,lv_tags,lv_attr,vg_name",
    ];
    const LVS_SELECT_ARGS: &[&str] = &[
        "--reportformat",
        "json",
        "--units",
        "b",
        "--nosuffix",
        "--options",
        "lv_name,lv_size,lv_tags,lv_attr,vg_name",
        "--select",
        "lv_name!~^o3k-s-",
    ];

    /// Same scheme the provider uses for `LvmStorageProvider::volume_marker`.
    fn volume_marker(volume_id: VolumeId, project_id: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(b"test-secret").expect("test key");
        mac.update(b"test-installation");
        mac.update(&[0]);
        mac.update(NAMESPACE.as_bytes());
        mac.update(&[0]);
        mac.update(volume_id.as_uuid().as_bytes());
        mac.update(&[0]);
        mac.update(project_id.as_bytes());
        mac.update(&[0]);
        let hex: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("o3k_volume_owner_{hex}")
    }

    /// Same scheme the provider uses for `LvmStorageProvider::scope_marker`.
    fn scope_marker(kind: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(b"test-secret").expect("test key");
        mac.update(b"test-installation");
        mac.update(&[0]);
        mac.update(NAMESPACE.as_bytes());
        mac.update(&[0]);
        mac.update(kind.as_bytes());
        mac.update(&[0]);
        let hex: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("o3k_{kind}_{hex}")
    }

    fn ok(body: String) -> Result<LvmCommandOutput, LvmCommandError> {
        Ok(LvmCommandOutput {
            status: 0,
            stdout: body,
        })
    }

    fn step(
        program: &'static str,
        args: &[&str],
        response: Result<LvmCommandOutput, LvmCommandError>,
    ) -> ScriptedStep {
        ScriptedStep {
            program,
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            response,
        }
    }

    fn vgs_json(tags: &str) -> String {
        format!(
            r#"{{"report":[{{"vg":[{{"vg_name":"{VOLUME_GROUP}","vg_size":"10000","vg_free":"4000","vg_tags":"{tags}"}}]}}]}}"#
        )
    }

    fn lv_json(name: &str, tags: &str, attr: &str) -> String {
        format!(
            r#"{{"lv_name":"{name}","lv_size":"4096","lv_tags":"{tags}","lv_attr":"{attr}","vg_name":"{VOLUME_GROUP}"}}"#
        )
    }

    fn lvs_json(entries: &[String]) -> String {
        format!(r#"{{"report":[{{"lv":[{}]}}]}}"#, entries.join(","))
    }

    /// The exact seven-call sequence of one successful create_volume:
    /// scope check, pool check, absent-select, lvcreate, then re-observe.
    fn success_script(volume_id: VolumeId, project_id: &str) -> Vec<ScriptedStep> {
        let lv_name = format!("o3k-v-{}", volume_id.as_uuid().simple());
        let marker = volume_marker(volume_id, project_id);
        vec![
            step("vgs", VGS_ARGS, ok(vgs_json(&scope_marker("storage")))),
            step(
                "lvs",
                LVS_ARGS,
                ok(lvs_json(&[lv_json(
                    THIN_POOL,
                    &scope_marker("pool"),
                    "twi-aotz--",
                )])),
            ),
            step("lvs", LVS_SELECT_ARGS, ok(lvs_json(&[]))),
            step(
                "lvcreate",
                &[
                    "--type",
                    "thin",
                    "--name",
                    &lv_name,
                    "--virtualsize",
                    "4096B",
                    "--addtag",
                    &marker,
                    &format!("{VOLUME_GROUP}/{THIN_POOL}"),
                ],
                ok(String::new()),
            ),
            step("vgs", VGS_ARGS, ok(vgs_json(&scope_marker("storage")))),
            step(
                "lvs",
                LVS_ARGS,
                ok(lvs_json(&[lv_json(
                    THIN_POOL,
                    &scope_marker("pool"),
                    "twi-aotz--",
                )])),
            ),
            step(
                "lvs",
                LVS_SELECT_ARGS,
                ok(lvs_json(&[lv_json(&lv_name, &marker, "Vwi-aotz--")])),
            ),
        ]
    }

    fn command(
        volume_id: VolumeId,
        project_id: &str,
    ) -> (StorageCommandEnvelope, StorageCommandPayload, String) {
        let payload = StorageCommandPayload::Volume(StorageVolumeCommandPayload {
            volume_id,
            project_id: project_id.to_owned(),
            size_bytes: 4096,
            generation: 1,
        });
        let fingerprint = storage_payload_fingerprint(&payload).expect("fingerprint");
        let envelope = StorageCommandEnvelope {
            protocol_version: 1,
            command_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            idempotency_key: format!("replay-{}", Uuid::new_v4()),
            resource_id: volume_id.to_string(),
            resource_generation: 1,
            project_id: project_id.to_owned(),
            controller_epoch: 1,
            fencing_token: 1,
            target_agent_id: "storage-a".to_owned(),
            target_agent_epoch: "epoch-1".to_owned(),
            deadline: storage_command_deadline(SystemTime::now(), Duration::from_secs(300))
                .expect("deadline renders"),
            trace_id: "replay-test".to_owned(),
            action: StorageAction::CreateVolume,
            canonical_payload_fingerprint: fingerprint,
        };
        let lv_name = format!("o3k-v-{}", volume_id.as_uuid().simple());
        (envelope, payload, lv_name)
    }

    fn executor_with(
        journal: &Arc<StorageJournal>,
        runner: CountingRunner,
    ) -> Executor<CountingRunner> {
        let provider = LvmStorageProvider::with_runner(
            LvmConfig {
                volume_group: VOLUME_GROUP.to_owned(),
                thin_pool: THIN_POOL.to_owned(),
                provider_namespace: NAMESPACE.to_owned(),
                ownership_secret: "test-secret".to_owned(),
                installation_id: "test-installation".to_owned(),
            },
            runner,
        )
        .expect("provider config");
        Executor::<CountingRunner> {
            journal: journal.clone(),
            agent_id: "storage-a".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            provider: Arc::new(provider),
            controller_identity: "urn:o3k:compute:agent:storage-a".to_owned(),
        }
    }

    fn observation(
        response: tonic::Response<o3k_controller_protocol::storage::ExecuteResponse>,
    ) -> StorageObservation {
        let bytes = response
            .into_inner()
            .observation
            .expect("observation present")
            .observation_json;
        serde_json::from_slice(&bytes).expect("observation decodes")
    }

    #[tokio::test]
    async fn succeeded_command_replay_returns_recorded_outcome_without_remutation() {
        let temp = tempfile::tempdir().expect("tempdir");
        let journal_path = temp.path().join("journal.json");
        let volume_id = VolumeId::from_uuid(Uuid::new_v4());
        let project_id = "project-a";
        let (envelope, payload, lv_name) = command(volume_id, project_id);

        // First execution crosses the provider and records terminal Succeeded.
        let journal = Arc::new(StorageJournal::open(&journal_path).expect("journal"));
        let first_runner = CountingRunner {
            script: Arc::new(Mutex::new(success_script(volume_id, project_id).into())),
            ..Default::default()
        };
        let executor = executor_with(&journal, first_runner.clone());
        let first = observation(
            executor
                .dispatch_command(envelope.clone(), payload.clone())
                .await
                .expect("first dispatch"),
        );
        assert_eq!(first.operation_state, StorageOperationState::Succeeded);
        assert_eq!(
            first.provider_resource_id.as_deref(),
            Some(lv_name.as_str())
        );
        assert_eq!(
            first_runner.mutation_calls(),
            1,
            "the first execution performs exactly one lvcreate"
        );
        first_runner.assert_script_consumed();

        // Replaying the identical envelope in-process is served by the
        // journal and must not re-enter the provider.
        let second = observation(
            executor
                .dispatch_command(envelope.clone(), payload.clone())
                .await
                .expect("in-process replay"),
        );
        assert_eq!(second.operation_state, StorageOperationState::Succeeded);
        assert_eq!(
            second.observation_sequence, first.observation_sequence,
            "replay returns the recorded terminal observation verbatim"
        );
        assert_eq!(
            first_runner.mutation_calls(),
            1,
            "in-process replay must not re-mutate"
        );
        first_runner.assert_script_consumed();

        // After a restart the reopened journal remains the authority: the
        // fresh executor instance serves the recorded outcome alone.
        let restarted_journal =
            Arc::new(StorageJournal::open(&journal_path).expect("journal reopen"));
        let restarted_runner = CountingRunner::default();
        let restarted = executor_with(&restarted_journal, restarted_runner.clone());
        let third = observation(
            restarted
                .dispatch_command(envelope, payload)
                .await
                .expect("replay after restart"),
        );
        assert_eq!(third.operation_state, StorageOperationState::Succeeded);
        assert!(
            restarted_runner.calls.lock().expect("calls").is_empty(),
            "a reopened journal must serve the replay without any provider call"
        );
        assert_eq!(
            first_runner.mutation_calls(),
            1,
            "replays must never accumulate extra mutations"
        );
    }

    #[tokio::test]
    async fn production_intent_prepare_attachment_reaches_provider_and_succeeds() {
        let temp = Arc::new(tempfile::tempdir().expect("tempdir"));
        let journal =
            Arc::new(StorageJournal::open(temp.path().join("journal.json")).expect("journal"));
        let volume_id = VolumeId::from_uuid(Uuid::new_v4());
        let attachment_id = VolumeAttachmentId::from_uuid(Uuid::new_v4());
        let server_id = Uuid::new_v4();
        // Mirror the production native_storage_intent() construction: the
        // generation-scoped key and the deadline rendered through the shared
        // bounded constructor (o3kd's remote_protocol_tests pins the
        // production constructor itself).  The malformed far-future literal
        // the production path used to hardcode was rejected by the executor
        // with InvalidArgument before any terminal observation.
        let generation = 1;
        let intent = o3k_reconciler::storage_workflow::StorageAttachmentIntent {
            attachment_id,
            volume_id,
            server_id,
            project_id: "project-a".to_owned(),
            access_mode: o3k_domain::AttachmentAccessMode::ReadWrite,
            delete_on_termination: false,
            controller_epoch: 1,
            target_agent_id: "compute-agent".to_owned(),
            target_agent_epoch: "1".to_owned(),
            idempotency_key: format!("native-attach:{attachment_id}:{generation}"),
            trace_id: format!("native-attach:{attachment_id}"),
            deadline: storage_command_deadline(
                SystemTime::now(),
                o3k_storage::STORAGE_COMMAND_DEADLINE,
            )
            .expect("deadline renders"),
        };
        let envelope = intent
            .envelope(
                StorageAction::PrepareAttachment,
                Uuid::new_v4(),
                Uuid::new_v4(),
                generation,
            )
            .expect("envelope");
        assert!(o3k_storage::storage_command_deadline_is_valid(
            &envelope.deadline
        ));
        // The controller injects the live WorkLease fence before the RPC
        // (inject_wire_fencing_token); the workflow persists token 0.
        let mut envelope = envelope;
        envelope.fencing_token = 1;
        let payload = intent.payload(generation);

        // The provider's prepare_attachment path: scope check, pool check,
        // then the owned-LV select.
        let lv_name = format!("o3k-v-{}", volume_id.as_uuid().simple());
        let marker = volume_marker(volume_id, "project-a");
        let runner = CountingRunner {
            calls: Arc::new(Mutex::new(Vec::new())),
            script: Arc::new(Mutex::new(VecDeque::from(vec![
                step("vgs", VGS_ARGS, ok(vgs_json(&scope_marker("storage")))),
                step(
                    "lvs",
                    LVS_ARGS,
                    ok(lvs_json(&[lv_json(
                        THIN_POOL,
                        &scope_marker("pool"),
                        "twi-aotz--",
                    )])),
                ),
                step(
                    "lvs",
                    LVS_SELECT_ARGS,
                    ok(lvs_json(&[lv_json(&lv_name, &marker, "Vwi-aotz--")])),
                ),
            ]))),
        };
        let provider = LvmStorageProvider::with_runner(
            LvmConfig {
                volume_group: VOLUME_GROUP.to_owned(),
                thin_pool: THIN_POOL.to_owned(),
                provider_namespace: NAMESPACE.to_owned(),
                ownership_secret: "test-secret".to_owned(),
                installation_id: "test-installation".to_owned(),
            },
            runner.clone(),
        )
        .expect("provider config");
        let executor = Executor::<CountingRunner> {
            journal,
            // The enrolled executor instance the envelope targets (the
            // production controller and executor share this agent identity).
            agent_id: "compute-agent".to_owned(),
            agent_epoch: "1".to_owned(),
            provider: Arc::new(provider),
            controller_identity: "urn:o3k:compute:agent:storage-a".to_owned(),
        };

        let observation = observation_of(
            executor
                .dispatch_command(envelope, payload)
                .await
                .expect("dispatch"),
        );

        assert_eq!(
            observation.operation_state,
            StorageOperationState::Succeeded
        );
        assert_eq!(
            observation.device_path.as_deref(),
            Some(format!("/dev/{VOLUME_GROUP}/{lv_name}").as_str())
        );
        assert!(runner.mutation_calls() == 0, "prepare is read-only");
        runner.assert_script_consumed();
    }

    /// A runner whose VG carries no O3K scope tag: every provider call fails
    /// closed at verify_scope, proving the command reached the provider.
    #[derive(Clone, Default)]
    struct ForeignScopeRunner;

    #[tonic::async_trait]
    impl LvmCommandRunner for ForeignScopeRunner {
        async fn run(
            &self,
            _program: &str,
            _args: &[String],
        ) -> Result<LvmCommandOutput, LvmCommandError> {
            Ok(LvmCommandOutput {
                status: 0,
                stdout: r#"{"report":[{"vg":[{"vg_name":"o3k-test-vg","vg_size":"10000","vg_free":"4000","vg_tags":"foreign_tag"}]}]}"#.to_owned(),
            })
        }
    }

    #[tokio::test]
    async fn attachment_command_with_typed_server_id_reaches_the_provider() {
        let temp = Arc::new(tempfile::tempdir().expect("tempdir"));
        let journal =
            Arc::new(StorageJournal::open(temp.path().join("journal.json")).expect("journal"));
        let server_id = Uuid::new_v4();
        let attachment_id = VolumeAttachmentId::from_uuid(Uuid::new_v4());
        let payload = StorageCommandPayload::Attachment(StorageAttachmentCommandPayload {
            attachment_id,
            volume_id: VolumeId::from_uuid(Uuid::new_v4()),
            server_id,
            project_id: "project-a".to_owned(),
            access_mode: o3k_domain::AttachmentAccessMode::ReadWrite,
            delete_on_termination: false,
            volume_generation: 1,
        });
        let envelope = StorageCommandEnvelope {
            protocol_version: 1,
            command_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            idempotency_key: format!("attachment-{attachment_id}"),
            resource_id: attachment_id.to_string(),
            resource_generation: 1,
            project_id: "project-a".to_owned(),
            controller_epoch: 1,
            fencing_token: 1,
            target_agent_id: "storage-a".to_owned(),
            target_agent_epoch: "epoch-1".to_owned(),
            deadline: storage_command_deadline(SystemTime::now(), Duration::from_secs(300))
                .expect("deadline renders"),
            trace_id: "attachment-dispatch".to_owned(),
            action: StorageAction::PrepareAttachment,
            canonical_payload_fingerprint: storage_payload_fingerprint(&payload)
                .expect("fingerprint"),
        };
        let provider = LvmStorageProvider::with_runner(
            LvmConfig {
                volume_group: VOLUME_GROUP.to_owned(),
                thin_pool: THIN_POOL.to_owned(),
                provider_namespace: NAMESPACE.to_owned(),
                ownership_secret: "test-secret".to_owned(),
                installation_id: "test-installation".to_owned(),
            },
            ForeignScopeRunner,
        )
        .expect("provider config");
        let executor = Executor::<ForeignScopeRunner> {
            journal,
            agent_id: "storage-a".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            provider: Arc::new(provider),
            controller_identity: "urn:o3k:compute:agent:storage-a".to_owned(),
        };

        let observation = observation_of(
            executor
                .dispatch_command(envelope, payload)
                .await
                .expect("dispatch"),
        );

        // The typed server identity was accepted end to end and the provider
        // was reached: verify_scope rejected the foreign VG with a decisive
        // Failed outcome — never an identity/argument rejection and never
        // success.
        assert_eq!(observation.operation_state, StorageOperationState::Failed);
        assert_eq!(
            observation.error_category,
            Some(o3k_domain::StorageErrorCategory::OwnershipAmbiguity)
        );
    }
}
