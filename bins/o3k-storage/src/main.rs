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
                    host_id: p.server_id.to_string(),
                    access_mode: p.access_mode,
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
