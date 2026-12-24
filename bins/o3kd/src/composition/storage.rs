use async_trait::async_trait;
use o3k_controller_protocol::storage::{
    StorageCommand, storage_executor_client::StorageExecutorClient,
};
use o3k_domain::{
    StorageAction, StorageAttachmentCommandPayload, StorageCapabilities, StorageCommandEnvelope,
    StorageCommandPayload, StorageObservation, StorageOperationState, StorageVolumeCommandPayload,
};
use o3k_provider::BlockDeviceAttachment;
use o3k_reconciler;
use o3k_storage::storage_payload_fingerprint;
use o3k_storage::{
    self, PreparedAttachment, StorageAttachmentObservation, StorageAttachmentRequest,
    StorageProvider, StorageProviderError, StorageSnapshotObservation, StorageSnapshotRequest,
    StorageVolumeObservation, StorageVolumeRequest,
};
use o3k_store;
use o3k_store::AgentCommandRepository;
use o3k_store::StorageRepository;
use rustix::fs::{FlockOperation, flock};
use std::fs::{File, OpenOptions};
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tracing;
use uuid::Uuid;

/// Controller-side client for the privileged storage executor.  Construction
/// requires all mTLS material and an explicit endpoint; CA-only operation is
/// deliberately rejected because the executor must authenticate this
/// controller as a specific installation identity.
pub(crate) struct RemoteStorageProvider {
    endpoint: String,
    ca: Vec<u8>,
    cert: Vec<u8>,
    key: Vec<u8>,
    expected_server_name: String,
    agent_id: String,
    agent_epoch: String,
    controller_epoch: u64,
    fencing_token: Arc<std::sync::atomic::AtomicU64>,
}

fn remote_idempotency_key(action: StorageAction, resource_id: &str, generation: u64) -> String {
    format!("remote-{action:?}-{resource_id}-{generation}")
}

fn inject_wire_fencing_token(
    supplied: &StorageCommandEnvelope,
    fencing_token: u64,
) -> Result<StorageCommandEnvelope, StorageProviderError> {
    let mut envelope = supplied.clone();
    envelope.fencing_token = fencing_token;
    envelope
        .validate_for_rpc()
        .map_err(|_| StorageProviderError::InvalidRequest)?;
    Ok(envelope)
}

fn context_matches_call(
    envelope: &StorageCommandEnvelope,
    action: StorageAction,
    resource_id: &str,
    project_id: &str,
    generation: u64,
    fingerprint: &str,
) -> bool {
    envelope.action == action
        && envelope.resource_id == resource_id
        && envelope.project_id == project_id
        && envelope.resource_generation == generation
        && envelope.canonical_payload_fingerprint == fingerprint
}

/// Map an executor RPC status to the provider error the storage workflow
/// acts on.  `FailedPrecondition` is the executor's decisive signal for a
/// stale fence or an idempotency-key identity conflict; `InvalidArgument` is
/// a decisive protocol violation (e.g. a malformed command deadline).  Both
/// must surface as decisive errors, never as unknown-outcome, or the
/// workflow could converge a real conflict to success-by-observation.
/// Everything else (transport failure, RPC deadline expiry) keeps the
/// unknown-outcome semantics the workflow already handles by observing
/// before retrying.
fn executor_status_to_provider_error(status: &tonic::Status) -> StorageProviderError {
    match status.code() {
        tonic::Code::FailedPrecondition => StorageProviderError::Conflict,
        tonic::Code::InvalidArgument => StorageProviderError::InvalidRequest,
        _ => StorageProviderError::Unavailable,
    }
}

/// Build the wire payload for an attachment command. The typed instance
/// identity (`request.server_id`) is the only server value that crosses onto
/// the wire; the opaque `host_id` label is never parsed into an identity.
fn attachment_wire_payload(request: &StorageAttachmentRequest) -> StorageCommandPayload {
    StorageCommandPayload::Attachment(StorageAttachmentCommandPayload {
        attachment_id: request.attachment_id,
        volume_id: request.volume_id,
        server_id: request.server_id,
        project_id: request.project_id.clone(),
        access_mode: request.access_mode,
        delete_on_termination: request.delete_on_termination,
        volume_generation: request.volume_generation,
    })
}

fn native_lvm_reference(
    resource_id: String,
) -> Result<o3k_domain::StorageProviderReference, StorageProviderError> {
    let reference = o3k_domain::StorageProviderReference {
        provider: "lvm".into(),
        resource_id,
    };
    reference
        .validate()
        .map_err(|_| StorageProviderError::CommandFailed)?;
    Ok(reference)
}

/// Bounded lifetime for one storage command envelope. Chosen well above the
/// storage fence renewal cadence (5s renewal, 15s lease TTL) and any single
/// LVM command so a legitimate command is never truncated, while a hung
/// executor can hold the workflow for at most one envelope lifetime before
/// the outcome is recorded as unknown.
pub(crate) const STORAGE_COMMAND_DEADLINE: Duration = o3k_storage::STORAGE_COMMAND_DEADLINE;

/// Per-request controller timeout for the storage executor. Slightly above
/// the envelope deadline so an executor-side expiry returns the durably
/// recorded UnknownOutcome instead of the RPC failing first; a timed-out RPC
/// itself maps to the same observe-before-retry semantics.
pub(crate) const STORAGE_EXECUTOR_REQUEST_TIMEOUT: Duration = Duration::from_secs(330);

/// Fresh bounded deadline for one native storage command intent. The same
/// budget bounds the executor-side provider mutation.
fn native_storage_command_deadline() -> Result<String, String> {
    o3k_storage::storage_command_deadline(std::time::SystemTime::now(), STORAGE_COMMAND_DEADLINE)
        .ok_or_else(|| "storage command deadline out of representable range".to_owned())
}

impl RemoteStorageProvider {
    pub(crate) fn from_env(
        agent_id: String,
        agent_epoch: String,
        controller_epoch: u64,
        fencing_token: Arc<std::sync::atomic::AtomicU64>,
    ) -> Result<Self, String> {
        let endpoint = std::env::var("O3K_STORAGE_ENDPOINT")
            .map_err(|_| "O3K_STORAGE_ENDPOINT is required".to_owned())?;
        let ca = std::fs::read(
            std::env::var("O3K_STORAGE_TLS_CA")
                .map_err(|_| "O3K_STORAGE_TLS_CA is required".to_owned())?,
        )
        .map_err(|e| e.to_string())?;
        let cert = std::fs::read(
            std::env::var("O3K_STORAGE_TLS_CERT")
                .map_err(|_| "O3K_STORAGE_TLS_CERT is required".to_owned())?,
        )
        .map_err(|e| e.to_string())?;
        let key = std::fs::read(
            std::env::var("O3K_STORAGE_TLS_KEY")
                .map_err(|_| "O3K_STORAGE_TLS_KEY is required".to_owned())?,
        )
        .map_err(|e| e.to_string())?;
        let expected_server_name = std::env::var("O3K_STORAGE_SERVER_NAME")
            .map_err(|_| "O3K_STORAGE_SERVER_NAME is required".to_owned())?;
        if endpoint.is_empty()
            || expected_server_name.is_empty()
            || ca.is_empty()
            || cert.is_empty()
            || key.is_empty()
            || agent_id.is_empty()
            || agent_epoch.trim().is_empty()
        {
            return Err("incomplete storage executor identity configuration".to_owned());
        }
        Ok(Self {
            endpoint,
            ca,
            cert,
            key,
            expected_server_name,
            agent_id,
            agent_epoch,
            controller_epoch,
            fencing_token,
        })
    }

    async fn execute<T: serde::Serialize>(
        &self,
        action: StorageAction,
        resource_id: String,
        project_id: String,
        generation: u64,
        payload: &T,
    ) -> Result<StorageObservation, o3k_storage::StorageProviderError> {
        self.execute_with_envelope(action, resource_id, project_id, generation, payload, None)
            .await
    }

    async fn execute_with_envelope<T: serde::Serialize>(
        &self,
        action: StorageAction,
        resource_id: String,
        project_id: String,
        generation: u64,
        payload: &T,
        supplied: Option<&StorageCommandEnvelope>,
    ) -> Result<StorageObservation, o3k_storage::StorageProviderError> {
        let fencing_token = self.fencing_token.load(Ordering::Acquire);
        if fencing_token == 0 {
            return Err(o3k_storage::StorageProviderError::Unavailable);
        }
        let mut envelope = if let Some(envelope) = supplied {
            let fingerprint = storage_payload_fingerprint(payload)
                .map_err(|_| o3k_storage::StorageProviderError::InvalidRequest)?;
            if !context_matches_call(
                envelope,
                action,
                &resource_id,
                &project_id,
                generation,
                &fingerprint,
            ) {
                return Err(o3k_storage::StorageProviderError::InvalidRequest);
            }
            inject_wire_fencing_token(envelope, fencing_token)?
        } else {
            let fingerprint = storage_payload_fingerprint(payload)
                .map_err(|_| o3k_storage::StorageProviderError::InvalidRequest)?;
            StorageCommandEnvelope {
                protocol_version: 1,
                command_id: Uuid::new_v5(
                    &Uuid::NAMESPACE_URL,
                    remote_idempotency_key(action, &resource_id, generation).as_bytes(),
                ),
                operation_id: Uuid::new_v5(
                    &Uuid::NAMESPACE_OID,
                    remote_idempotency_key(action, &resource_id, generation).as_bytes(),
                ),
                // The executor journal keys retries by canonical operation.  Include
                // the action so inspect/delete (or prepare/terminate) on the same
                // generation cannot replay one another.
                idempotency_key: remote_idempotency_key(action, &resource_id, generation),
                resource_id,
                resource_generation: generation,
                project_id,
                controller_epoch: self.controller_epoch,
                fencing_token,
                target_agent_id: self.agent_id.clone(),
                target_agent_epoch: self.agent_epoch.clone(),
                deadline: o3k_storage::storage_command_deadline(
                    std::time::SystemTime::now(),
                    STORAGE_COMMAND_DEADLINE,
                )
                .ok_or(o3k_storage::StorageProviderError::Unavailable)?,
                trace_id: "o3kd-storage".into(),
                action,
                canonical_payload_fingerprint: fingerprint,
            }
        };
        if supplied.is_none() {
            envelope.fencing_token = fencing_token;
            envelope
                .validate_for_rpc()
                .map_err(|_| o3k_storage::StorageProviderError::InvalidRequest)?;
        }
        let endpoint = tonic::transport::Endpoint::from_shared(self.endpoint.clone())
            .map_err(|_| o3k_storage::StorageProviderError::Unavailable)?
            .timeout(STORAGE_EXECUTOR_REQUEST_TIMEOUT);
        let tls = tonic::transport::ClientTlsConfig::new()
            .ca_certificate(tonic::transport::Certificate::from_pem(self.ca.clone()))
            .identity(tonic::transport::Identity::from_pem(
                self.cert.clone(),
                self.key.clone(),
            ))
            .domain_name(self.expected_server_name.clone());
        let channel = endpoint
            .tls_config(tls)
            .map_err(|_| o3k_storage::StorageProviderError::InvalidConfiguration)?
            .connect()
            .await
            .map_err(|_| o3k_storage::StorageProviderError::Unavailable)?;
        let mut client = StorageExecutorClient::new(channel);
        let response = client
            .execute(StorageCommand {
                envelope_json: serde_json::to_vec(&envelope)
                    .map_err(|_| o3k_storage::StorageProviderError::InvalidRequest)?,
                payload_json: serde_json::to_vec(payload)
                    .map_err(|_| o3k_storage::StorageProviderError::InvalidRequest)?,
            })
            .await
            .map_err(|status| executor_status_to_provider_error(&status))?
            .into_inner();
        let bytes = response
            .observation
            .ok_or(o3k_storage::StorageProviderError::CommandFailed)?
            .observation_json;
        let observation: StorageObservation = serde_json::from_slice(&bytes)
            .map_err(|_| o3k_storage::StorageProviderError::CommandFailed)?;
        observation
            .validate()
            .map_err(|_| o3k_storage::StorageProviderError::CommandFailed)?;
        observation_to_result(observation)
    }
}

/// Map a wire observation to the provider result the storage workflow acts
/// on.  A decisive `Failed` terminal carries the provider's error category:
/// NotFound must survive the wire mapping (the delete workflow's observe and
/// recovery arms converge on it — mapping every failure to CommandFailed
/// stranded deletes in `unknown_outcome` forever, EA campaign cycle 8), while
/// every other category stays a decisive CommandFailed.
pub(crate) fn observation_to_result(
    observation: StorageObservation,
) -> Result<StorageObservation, o3k_storage::StorageProviderError> {
    match observation.operation_state {
        StorageOperationState::Succeeded => Ok(observation),
        StorageOperationState::UnknownOutcome => {
            Err(o3k_storage::StorageProviderError::UnknownOutcome)
        }
        StorageOperationState::Failed => match observation.error_category {
            Some(o3k_domain::StorageErrorCategory::NotFound) => {
                Err(o3k_storage::StorageProviderError::NotFound)
            }
            _ => Err(o3k_storage::StorageProviderError::CommandFailed),
        },
        _ => Err(o3k_storage::StorageProviderError::Unavailable),
    }
}

#[async_trait]
impl StorageProvider for RemoteStorageProvider {
    async fn create_volume_with_context(
        &self,
        request: &StorageVolumeRequest,
        context: &o3k_storage::StorageExecutionContext,
    ) -> Result<StorageVolumeObservation, StorageProviderError> {
        let payload = StorageCommandPayload::Volume(StorageVolumeCommandPayload {
            volume_id: request.volume_id,
            project_id: request.project_id.clone(),
            size_bytes: request.size_bytes,
            generation: request.generation,
        });
        let o = self
            .execute_with_envelope(
                StorageAction::CreateVolume,
                request.volume_id.to_string(),
                request.project_id.clone(),
                request.generation,
                &payload,
                Some(&context.envelope),
            )
            .await?;
        Ok(StorageVolumeObservation {
            provider_reference: native_lvm_reference(
                o.provider_resource_id
                    .ok_or(StorageProviderError::CommandFailed)?,
            )?,
            size_bytes: request.size_bytes,
            owned: true,
            available: o.resource_state == "available",
        })
    }

    async fn inspect_volume_with_context(
        &self,
        request: &StorageVolumeRequest,
        context: &o3k_storage::StorageExecutionContext,
    ) -> Result<StorageVolumeObservation, StorageProviderError> {
        let payload = StorageCommandPayload::Volume(StorageVolumeCommandPayload {
            volume_id: request.volume_id,
            project_id: request.project_id.clone(),
            size_bytes: request.size_bytes,
            generation: request.generation,
        });
        let o = self
            .execute_with_envelope(
                StorageAction::InspectVolume,
                request.volume_id.to_string(),
                request.project_id.clone(),
                request.generation,
                &payload,
                Some(&context.envelope),
            )
            .await?;
        Ok(StorageVolumeObservation {
            provider_reference: native_lvm_reference(
                o.provider_resource_id
                    .ok_or(StorageProviderError::CommandFailed)?,
            )?,
            size_bytes: request.size_bytes,
            owned: true,
            available: o.resource_state == "available",
        })
    }

    async fn delete_volume_with_context(
        &self,
        request: &StorageVolumeRequest,
        context: &o3k_storage::StorageExecutionContext,
    ) -> Result<(), StorageProviderError> {
        let payload = StorageCommandPayload::Volume(StorageVolumeCommandPayload {
            volume_id: request.volume_id,
            project_id: request.project_id.clone(),
            size_bytes: request.size_bytes,
            generation: request.generation,
        });
        self.execute_with_envelope(
            StorageAction::DeleteVolume,
            request.volume_id.to_string(),
            request.project_id.clone(),
            request.generation,
            &payload,
            Some(&context.envelope),
        )
        .await
        .map(|_| ())
    }

    async fn prepare_attachment_with_context(
        &self,
        request: &StorageAttachmentRequest,
        context: &o3k_storage::StorageExecutionContext,
    ) -> Result<PreparedAttachment, StorageProviderError> {
        let payload = attachment_wire_payload(request);
        let o = self
            .execute_with_envelope(
                StorageAction::PrepareAttachment,
                request.attachment_id.to_string(),
                request.project_id.clone(),
                request.volume_generation,
                &payload,
                Some(&context.envelope),
            )
            .await?;
        PreparedAttachment::from_provider(
            o3k_domain::StorageProviderReference {
                provider: "o3k-storage".into(),
                resource_id: o.provider_resource_id.unwrap_or_default(),
            },
            o.device_path.ok_or(StorageProviderError::CommandFailed)?,
            request.attachment_id,
            request.volume_id,
        )
    }

    async fn terminate_attachment_with_context(
        &self,
        request: &StorageAttachmentRequest,
        context: &o3k_storage::StorageExecutionContext,
    ) -> Result<StorageAttachmentObservation, StorageProviderError> {
        let payload = attachment_wire_payload(request);
        let o = self
            .execute_with_envelope(
                StorageAction::TerminateAttachment,
                request.attachment_id.to_string(),
                request.project_id.clone(),
                request.volume_generation,
                &payload,
                Some(&context.envelope),
            )
            .await?;
        Ok(StorageAttachmentObservation {
            attachment_id: request.attachment_id,
            volume_id: request.volume_id,
            host_id: request.host_id.clone(),
            attached: false,
            provider_reference: o3k_domain::StorageProviderReference {
                provider: "o3k-storage".into(),
                resource_id: o.provider_resource_id.unwrap_or_default(),
            },
        })
    }

    async fn capabilities(&self) -> Result<StorageCapabilities, StorageProviderError> {
        Err(StorageProviderError::Unavailable)
    }
    async fn create_volume(
        &self,
        request: &StorageVolumeRequest,
    ) -> Result<StorageVolumeObservation, StorageProviderError> {
        let payload = StorageCommandPayload::Volume(StorageVolumeCommandPayload {
            volume_id: request.volume_id,
            project_id: request.project_id.clone(),
            size_bytes: request.size_bytes,
            generation: request.generation,
        });
        let o = self
            .execute(
                StorageAction::CreateVolume,
                request.volume_id.to_string(),
                request.project_id.clone(),
                request.generation,
                &payload,
            )
            .await?;
        Ok(StorageVolumeObservation {
            provider_reference: native_lvm_reference(
                o.provider_resource_id
                    .ok_or(StorageProviderError::CommandFailed)?,
            )?,
            size_bytes: request.size_bytes,
            owned: true,
            available: o.resource_state == "available",
        })
    }
    async fn inspect_volume(
        &self,
        request: &StorageVolumeRequest,
    ) -> Result<StorageVolumeObservation, StorageProviderError> {
        let payload = StorageCommandPayload::Volume(StorageVolumeCommandPayload {
            volume_id: request.volume_id,
            project_id: request.project_id.clone(),
            size_bytes: request.size_bytes,
            generation: request.generation,
        });
        let o = self
            .execute(
                StorageAction::InspectVolume,
                request.volume_id.to_string(),
                request.project_id.clone(),
                request.generation,
                &payload,
            )
            .await?;
        Ok(StorageVolumeObservation {
            provider_reference: native_lvm_reference(
                o.provider_resource_id
                    .ok_or(StorageProviderError::CommandFailed)?,
            )?,
            size_bytes: request.size_bytes,
            owned: true,
            available: o.resource_state == "available",
        })
    }
    async fn delete_volume(
        &self,
        request: &StorageVolumeRequest,
    ) -> Result<(), StorageProviderError> {
        let payload = StorageCommandPayload::Volume(StorageVolumeCommandPayload {
            volume_id: request.volume_id,
            project_id: request.project_id.clone(),
            size_bytes: request.size_bytes,
            generation: request.generation,
        });
        self.execute(
            StorageAction::DeleteVolume,
            request.volume_id.to_string(),
            request.project_id.clone(),
            request.generation,
            &payload,
        )
        .await
        .map(|_| ())
    }
    async fn prepare_attachment(
        &self,
        request: &StorageAttachmentRequest,
    ) -> Result<PreparedAttachment, StorageProviderError> {
        let payload = attachment_wire_payload(request);
        let o = self
            .execute(
                StorageAction::PrepareAttachment,
                request.attachment_id.to_string(),
                request.project_id.clone(),
                request.volume_generation,
                &payload,
            )
            .await?;
        PreparedAttachment::from_provider(
            o3k_domain::StorageProviderReference {
                provider: "o3k-storage".into(),
                resource_id: o.provider_resource_id.unwrap_or_default(),
            },
            o.device_path.ok_or(StorageProviderError::CommandFailed)?,
            request.attachment_id,
            request.volume_id,
        )
    }
    async fn inspect_attachment(
        &self,
        request: &StorageAttachmentRequest,
    ) -> Result<StorageAttachmentObservation, StorageProviderError> {
        let payload = attachment_wire_payload(request);
        let o = self
            .execute(
                StorageAction::Reconcile,
                request.attachment_id.to_string(),
                request.project_id.clone(),
                request.volume_generation,
                &payload,
            )
            .await?;
        Ok(StorageAttachmentObservation {
            attachment_id: request.attachment_id,
            volume_id: request.volume_id,
            host_id: request.host_id.clone(),
            attached: o.resource_state == "attached",
            provider_reference: o3k_domain::StorageProviderReference {
                provider: "o3k-storage".into(),
                resource_id: o.provider_resource_id.unwrap_or_default(),
            },
        })
    }
    async fn terminate_attachment(
        &self,
        request: &StorageAttachmentRequest,
    ) -> Result<StorageAttachmentObservation, StorageProviderError> {
        let payload = attachment_wire_payload(request);
        let o = self
            .execute(
                StorageAction::TerminateAttachment,
                request.attachment_id.to_string(),
                request.project_id.clone(),
                request.volume_generation,
                &payload,
            )
            .await?;
        Ok(StorageAttachmentObservation {
            attachment_id: request.attachment_id,
            volume_id: request.volume_id,
            host_id: request.host_id.clone(),
            attached: false,
            provider_reference: o3k_domain::StorageProviderReference {
                provider: "o3k-storage".into(),
                resource_id: o.provider_resource_id.unwrap_or_default(),
            },
        })
    }
    async fn create_snapshot(
        &self,
        _request: &StorageSnapshotRequest,
    ) -> Result<StorageSnapshotObservation, StorageProviderError> {
        Err(StorageProviderError::Unavailable)
    }
    async fn delete_snapshot(
        &self,
        _request: &StorageSnapshotRequest,
    ) -> Result<(), StorageProviderError> {
        Err(StorageProviderError::Unavailable)
    }
}

#[derive(Clone)]
pub(crate) struct LocalStorageFence {
    pub(crate) coordination: Arc<dyn o3k_store::CoordinationRepository>,
    pub(crate) controller_id: o3k_store::ControllerId,
    pub(crate) controller_epoch: o3k_store::ControllerEpoch,
    pub(crate) intent_epoch: u64,
    pub(crate) execution_lock_path: PathBuf,
    pub(crate) attempt: Arc<tokio::sync::Mutex<Option<StorageLeaseAttempt>>>,
    pub(crate) quiescing: Arc<AtomicBool>,
    pub(crate) fencing_token: Arc<std::sync::atomic::AtomicU64>,
    pub(crate) metrics: Option<o3k_metrics::Metrics>,
}

pub(crate) struct StorageLeaseAttempt {
    pub(crate) fencing_token: o3k_store::FencingToken,
    pub(crate) stop: Option<tokio::sync::oneshot::Sender<()>>,
    pub(crate) renewal: Option<tokio::task::JoinHandle<()>>,
    renewal_failed: bool,
    acquisition_pending: bool,
    pub(crate) valid: Arc<AtomicBool>,
    execution_lock: Option<File>,
    release_confirmed: bool,
}

impl Drop for StorageLeaseAttempt {
    fn drop(&mut self) {
        self.valid.store(false, Ordering::Release);
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if !self.release_confirmed
            && let Some(lock) = self.execution_lock.take()
        {
            // Unexpected owner loss cannot unlock unresolved storage work.
            // No async cleanup is launched from Drop; restart requires exit.
            std::mem::forget(lock);
        }
    }
}

const STORAGE_RENEWAL_STOP_DEADLINE: Duration = Duration::from_secs(5);
const STORAGE_LEASE_TTL: Duration = Duration::from_secs(15);

impl LocalStorageFence {
    /// Permanently closes this process-local fence to new workflow lease
    /// attempts during controller drain. Ordinary attachment begin/end cycles
    /// remain reusable until composition explicitly quiesces the fence.
    pub(crate) async fn quiesce(&self, timeout: Duration) -> Result<(), ()> {
        self.quiescing.store(true, Ordering::Release);
        let Ok(_attempt) = tokio::time::timeout(timeout, self.attempt.lock()).await else {
            return Err(());
        };
        Ok(())
    }

    fn record_lease_acquire(&self, outcome: &'static str) {
        if let Some(metrics) = &self.metrics {
            metrics.record_lease_acquisition("o3kd", "storage_workflow", outcome);
        }
    }

    fn record_lease_loss(&self, reason: &'static str) {
        if let Some(metrics) = &self.metrics {
            metrics.record_lease_loss("o3kd", "storage_workflow", reason);
        }
    }

    fn record_fencing_rejection(&self, reason: &'static str) {
        if let Some(metrics) = &self.metrics {
            metrics.record_fencing_rejection("o3kd", "storage_workflow", reason);
        }
    }

    fn record_guard_rejection(&self, reason: &'static str) {
        if let Some(metrics) = &self.metrics {
            metrics.record_lease_guard_rejection("o3kd", "storage_workflow", reason);
        }
    }
}

#[async_trait]
impl o3k_reconciler::storage_workflow::StorageControllerFence for LocalStorageFence {
    async fn begin(
        &self,
        controller_epoch: u64,
    ) -> Result<(), o3k_reconciler::storage_workflow::StorageWorkflowError> {
        if controller_epoch == 0 || controller_epoch != self.intent_epoch {
            self.record_fencing_rejection("stale_epoch");
            return Err(
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
            );
        }
        if self.quiescing.load(Ordering::Acquire) {
            self.record_guard_rejection("quiescing");
            return Err(
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
            );
        }
        let mut attempt = self.attempt.lock().await;
        if attempt.is_some() || self.quiescing.load(Ordering::Acquire) {
            self.record_guard_rejection("attempt_in_use");
            return Err(
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
            );
        }
        // Own the execution lock before submitting the first database write.
        // A cancelled/unknown acquisition remains recorded and cannot be
        // mistaken for an idle fence by shutdown.
        let execution_lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&self.execution_lock_path)
            .map_err(|_| {
                self.record_guard_rejection("execution_lock_unavailable");
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence
            })?;
        flock(&execution_lock, FlockOperation::NonBlockingLockExclusive).map_err(|_| {
            self.record_guard_rejection("execution_lock_unavailable");
            o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence
        })?;
        *attempt = Some(StorageLeaseAttempt {
            fencing_token: 0,
            stop: None,
            renewal: None,
            renewal_failed: false,
            acquisition_pending: true,
            valid: Arc::new(AtomicBool::new(false)),
            execution_lock: Some(execution_lock),
            release_confirmed: false,
        });
        let lease = match self
            .coordination
            .acquire_work_lease(
                "o3k-native-storage-controller",
                "storage-attachment",
                &self.controller_id,
                &self.controller_epoch,
                STORAGE_LEASE_TTL,
            )
            .await
            .map_err(|_| {
                self.record_lease_acquire("error");
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence
            })? {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => {
                self.record_lease_acquire("acquired");
                lease
            }
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                self.record_lease_acquire("busy");
                if let Some(current) = attempt.as_mut() {
                    current.release_confirmed = true;
                }
                attempt.take();
                return Err(
                    o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
                );
            }
        };
        let current = attempt
            .as_mut()
            .ok_or(o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence)?;
        current.fencing_token = lease.fencing_token;
        self.fencing_token
            .store(lease.fencing_token, Ordering::Release);
        current.acquisition_pending = false;
        if self.quiescing.load(Ordering::Acquire) {
            // `end` owns the recorded release; no best-effort release can
            // disappear here if quiescence races acquisition.
            self.record_guard_rejection("quiescing");
            return Err(
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
            );
        }
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let valid = Arc::new(AtomicBool::new(true));
        let coordination = self.coordination.clone();
        let controller_id = self.controller_id.clone();
        let controller_epoch_value = self.controller_epoch.clone();
        let fencing_token = lease.fencing_token;
        let renewal_valid = valid.clone();
        let renewal_metrics = self.metrics.clone();
        let renewal = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    _ = interval.tick() => {
                        match coordination.renew_work_lease(
                            "o3k-native-storage-controller",
                            &controller_id,
                            &controller_epoch_value,
                            fencing_token,
                            STORAGE_LEASE_TTL,
                        ).await {
                            Ok(true) => {}
                            Ok(false) | Err(_) => {
                                renewal_valid.store(false, Ordering::Release);
                                if let Some(metrics) = &renewal_metrics {
                                    metrics.record_lease_loss(
                                        "o3kd",
                                        "storage_workflow",
                                        "renewal_failed",
                                    );
                                }
                                break;
                            }
                        }
                    }
                }
            }
        });
        current.stop = Some(stop);
        current.renewal = Some(renewal);
        current.valid = valid;
        Ok(())
    }

    async fn assert_current(
        &self,
        controller_epoch: u64,
    ) -> Result<(), o3k_reconciler::storage_workflow::StorageWorkflowError> {
        if controller_epoch == 0 || controller_epoch != self.intent_epoch {
            self.record_fencing_rejection("stale_epoch");
            return Err(
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
            );
        }
        if self.quiescing.load(Ordering::Acquire) {
            self.record_guard_rejection("quiescing");
            return Err(
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
            );
        }
        // Hold the attempt lock until the database renewal finishes. `end`
        // acquires the same lock before stopping the background task, so it
        // cannot release the lease concurrently with this assertion.
        let attempt = self.attempt.lock().await;
        if self.quiescing.load(Ordering::Acquire) {
            self.record_guard_rejection("quiescing");
            return Err(
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
            );
        }
        let fencing_token = attempt
            .as_ref()
            .filter(|attempt| attempt.valid.load(Ordering::Acquire) && attempt.stop.is_some())
            .map(|attempt| attempt.fencing_token)
            .ok_or_else(|| {
                self.record_fencing_rejection("not_current");
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence
            })?;
        let renewed = tokio::time::timeout(
            STORAGE_RENEWAL_STOP_DEADLINE,
            self.coordination.renew_work_lease(
                "o3k-native-storage-controller",
                &self.controller_id,
                &self.controller_epoch,
                fencing_token,
                STORAGE_LEASE_TTL,
            ),
        )
        .await;
        match renewed {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => {
                if let Some(attempt) = attempt.as_ref() {
                    attempt.valid.store(false, Ordering::Release);
                }
                self.record_fencing_rejection("renewal_rejected");
                Err(o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence)
            }
            Ok(Err(_)) | Err(_) => {
                if let Some(attempt) = attempt.as_ref() {
                    attempt.valid.store(false, Ordering::Release);
                }
                self.record_lease_loss("assert_renewal_failed");
                self.record_guard_rejection("renewal_failed");
                Err(o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence)
            }
        }
    }

    async fn end(
        &self,
        controller_epoch: u64,
    ) -> Result<(), o3k_reconciler::storage_workflow::StorageWorkflowError> {
        if controller_epoch != self.intent_epoch {
            self.record_fencing_rejection("stale_epoch");
            return Err(
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
            );
        }
        let Ok(mut attempt_slot) =
            tokio::time::timeout(STORAGE_RENEWAL_STOP_DEADLINE, self.attempt.lock()).await
        else {
            self.record_guard_rejection("attempt_lock_timeout");
            return Err(
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
            );
        };
        let Some(attempt) = attempt_slot.as_mut() else {
            return Ok(());
        };
        if attempt.renewal_failed || attempt.acquisition_pending {
            self.record_guard_rejection(if attempt.acquisition_pending {
                "acquisition_pending"
            } else {
                "renewal_failed"
            });
            return Err(
                o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
            );
        }
        attempt.valid.store(false, Ordering::Release);
        if let Some(stop) = attempt.stop.take() {
            let _ = stop.send(());
        }
        if let Some(renewal) = attempt.renewal.as_mut() {
            match tokio::time::timeout(STORAGE_RENEWAL_STOP_DEADLINE, renewal).await {
                Ok(Ok(())) => attempt.renewal = None,
                Ok(Err(_)) => {
                    attempt.renewal = None;
                    attempt.renewal_failed = true;
                    self.record_guard_rejection("renewal_task_failed");
                    return Err(o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence);
                }
                Err(_) => {
                    // Keep the join handle in the attempt if this future is
                    // cancelled or times out. Dropping it would detach the
                    // renewal task while releasing the execution lock.
                    self.record_guard_rejection("renewal_stop_timeout");
                    return Err(
                        o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
                    );
                }
            }
        }
        let token = attempt.fencing_token;
        let release_result = tokio::time::timeout(
            STORAGE_RENEWAL_STOP_DEADLINE,
            self.coordination.release_work_lease(
                "o3k-native-storage-controller",
                &self.controller_id,
                &self.controller_epoch,
                token,
            ),
        )
        .await;
        match release_result {
            Ok(Ok(true)) => {
                attempt.release_confirmed = true;
                attempt_slot.take();
                self.fencing_token.store(0, Ordering::Release);
                Ok(())
            }
            Ok(Ok(false)) | Ok(Err(_)) | Err(_) => {
                // A failed response may follow a committed release. Observe
                // the durable lease before deciding whether the local lock
                // can be dropped. Unknown ownership keeps the attempt and
                // execution lock live, so composition drain fails closed.
                match tokio::time::timeout(
                    STORAGE_RENEWAL_STOP_DEADLINE,
                    self.coordination
                        .inspect_work_lease("o3k-native-storage-controller"),
                )
                .await
                {
                    Ok(Ok(Some(current)))
                        if current.fencing_token != token
                            || current.owner_controller_id != self.controller_id
                            || current.owner_controller_epoch != self.controller_epoch =>
                    {
                        attempt.release_confirmed = true;
                        attempt_slot.take();
                        self.fencing_token.store(0, Ordering::Release);
                        Ok(())
                    }
                    Ok(Ok(None)) => {
                        attempt.release_confirmed = true;
                        attempt_slot.take();
                        self.fencing_token.store(0, Ordering::Release);
                        Ok(())
                    }
                    Ok(Ok(Some(_))) | Ok(Err(_)) | Err(_) => {
                        self.record_lease_loss("release_unconfirmed");
                        self.record_guard_rejection("release_unconfirmed");
                        Err(
                            o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence,
                        )
                    }
                }
            }
        }
    }
}

pub(crate) struct LocalComputeAttachmentExecutor {
    pub(crate) compute: Arc<o3k_compute::ComputeService>,
}

#[async_trait]
impl o3k_reconciler::storage_workflow::ComputeAttachmentExecutor
    for LocalComputeAttachmentExecutor
{
    async fn attach(
        &self,
        attachment: &o3k_domain::VolumeAttachment,
        prepared: &o3k_storage::PreparedAttachment,
    ) -> Result<(), o3k_reconciler::storage_workflow::ComputeAttachmentError> {
        let device = BlockDeviceAttachment {
            volume_id: attachment.volume_id.to_string(),
            attachment_id: attachment.id.to_string(),
            driver_volume_type: "local".to_owned(),
            target_iqn: None,
            target_portal: None,
            target_lun: None,
            local_path: Some(prepared.device_path().to_owned()),
            device_path: None,
            multipath: false,
            initiator: None,
            auth_method: None,
            auth_username: None,
            auth_password: None,
        };
        self.compute
            .provider()
            .attach_block_device(attachment.server_id, &device)
            .await
            .map(|_| ())
            .map_err(|error| {
                if error.is_unknown_outcome() {
                    o3k_reconciler::storage_workflow::ComputeAttachmentError::UnknownOutcome
                } else {
                    o3k_reconciler::storage_workflow::ComputeAttachmentError::Failed
                }
            })
    }

    async fn inspect(
        &self,
        attachment: &o3k_domain::VolumeAttachment,
    ) -> Result<bool, o3k_reconciler::storage_workflow::ComputeAttachmentError> {
        self.compute
            .provider()
            .observe_block_device(attachment.server_id, &attachment.volume_id.to_string())
            .await
            .map(|observation| observation.is_some_and(|value| value.attached))
            .map_err(|error| {
                if error.is_unknown_outcome() {
                    o3k_reconciler::storage_workflow::ComputeAttachmentError::UnknownOutcome
                } else {
                    o3k_reconciler::storage_workflow::ComputeAttachmentError::Failed
                }
            })
    }

    async fn detach(
        &self,
        attachment: &o3k_domain::VolumeAttachment,
    ) -> Result<(), o3k_reconciler::storage_workflow::ComputeAttachmentError> {
        let device = BlockDeviceAttachment {
            volume_id: attachment.volume_id.to_string(),
            attachment_id: attachment.id.to_string(),
            driver_volume_type: "local".to_owned(),
            target_iqn: None,
            target_portal: None,
            target_lun: None,
            local_path: None,
            device_path: None,
            multipath: false,
            initiator: None,
            auth_method: None,
            auth_username: None,
            auth_password: None,
        };
        self.compute
            .provider()
            .detach_block_device(attachment.server_id, &device)
            .await
            .map(|_| ())
            .map_err(|error| {
                if error.is_unknown_outcome() {
                    o3k_reconciler::storage_workflow::ComputeAttachmentError::UnknownOutcome
                } else {
                    o3k_reconciler::storage_workflow::ComputeAttachmentError::Failed
                }
            })
    }
}

/// Server-delete release of native volume attachments: enumerates the
/// server's live attachments from the durable store and drives each through
/// the same fenced detach/terminate workflow as an explicit detach.  The
/// workflow's deterministic command identity makes every call idempotent, so
/// a replayed server delete replays recorded outcomes instead of
/// double-detaching.  Releases attachments only — volumes are never deleted.
pub(crate) struct NativeVolumeAttachmentReleaser {
    pub(crate) store: Arc<o3k_store::O3kStore>,
    pub(crate) workflow: Arc<dyn o3k_api::NativeAttachmentWorkflow>,
}

const NATIVE_ATTACHMENT_RELEASE_MAX_ATTEMPTS: u32 =
    o3k_reconciler::storage_workflow::DETACH_MAX_ATTEMPTS;

/// Prove that a server-delete release is actually terminal before converting
/// a failure (or an unexpected success) into idempotent success. A durable
/// `Deleted`/absent attachment is not sufficient by itself: any recoverable
/// command for that attachment, including a corrupt/unparseable row, still
/// owns reconciliation work and must not be swallowed by the releaser.
async fn release_is_settled_without_recoverable_commands(
    store: &o3k_store::O3kStore,
    attachment_id: Uuid,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let current = store
        .get_volume_attachment_v1(attachment_id)
        .await
        .map_err(|store_error| -> Box<dyn std::error::Error + Send + Sync> {
            Box::new(std::io::Error::other(store_error.to_string()))
        })?;
    let is_terminal = current
        .as_ref()
        .is_none_or(|record| record.attachment.state == o3k_domain::VolumeAttachmentState::Deleted);
    if !is_terminal {
        return Ok(false);
    }
    let commands = store.list_recoverable_agent_commands().await.map_err(
        |store_error| -> Box<dyn std::error::Error + Send + Sync> {
            Box::new(std::io::Error::other(store_error.to_string()))
        },
    )?;
    if let Some(command) = commands
        .into_iter()
        .find(|command| command.resource_id == attachment_id)
    {
        return Err(Box::new(std::io::Error::other(format!(
            "native attachment {attachment_id} still has recoverable command {} in state {:?}",
            command.command_id, command.state
        ))));
    }
    Ok(true)
}

fn map_detach_failure(
    failure: o3k_reconciler::storage_workflow::DetachFailure,
) -> o3k_api::NativeAttachmentFailure {
    let class = match failure.class() {
        o3k_reconciler::storage_workflow::DetachFailureClass::RetryablePreTransition => {
            o3k_api::NativeAttachmentFailureClass::RetryablePreTransition
        }
        o3k_reconciler::storage_workflow::DetachFailureClass::InFlightUnknown => {
            o3k_api::NativeAttachmentFailureClass::InFlightUnknown
        }
        o3k_reconciler::storage_workflow::DetachFailureClass::Deterministic => {
            o3k_api::NativeAttachmentFailureClass::Deterministic
        }
    };
    o3k_api::NativeAttachmentFailure::new(class, format!("{:?}", failure.error()))
}

#[async_trait]
impl o3k_compute::NativeVolumeAttachmentReleaser for NativeVolumeAttachmentReleaser {
    async fn release_server_volume_attachments(
        &self,
        project_id: &str,
        server_id: Uuid,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let records = self
            .store
            .list_volume_attachments_v1(project_id)
            .await
            .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> {
                Box::new(std::io::Error::other(error.to_string()))
            })?;
        for record in records {
            let attachment = &record.attachment;
            if attachment.server_id != server_id {
                continue;
            }
            // A Deleted attachment with a recoverable detach command (or a
            // corrupt recoverable row) still needs validation/finalization;
            // detach_intent_for returns None only when nothing is recoverable.
            let mut attempt = 1;
            loop {
                match self
                    .workflow
                    .detach_classified(attachment.id.as_uuid())
                    .await
                {
                    Ok(()) => {
                        if !release_is_settled_without_recoverable_commands(
                            &self.store,
                            attachment.id.as_uuid(),
                        )
                        .await?
                        {
                            return Err(Box::new(std::io::Error::other(format!(
                                "native attachment {} reported detach success without reaching a terminal deleted/absent state",
                                attachment.id
                            ))));
                        }
                        break;
                    }
                    Err(failure) => {
                        let class = failure.class();
                        if class == o3k_api::NativeAttachmentFailureClass::RetryablePreTransition
                            && attempt < NATIVE_ATTACHMENT_RELEASE_MAX_ATTEMPTS
                        {
                            tracing::warn!(
                                attachment_id = %attachment.id,
                                server_id = %server_id,
                                attempt,
                                max_attempts = NATIVE_ATTACHMENT_RELEASE_MAX_ATTEMPTS,
                                "server delete retrying transient pre-transition native volume detach failure"
                            );
                            tokio::time::sleep(
                                o3k_reconciler::storage_workflow::DETACH_RETRY_BACKOFF * attempt,
                            )
                            .await;
                            attempt += 1;
                            continue;
                        }
                        // A failed attempt may still be idempotently complete
                        // only when the durable attachment is Deleted/absent
                        // AND no recoverable command (valid or corrupt) remains.
                        // Detaching/Unknown deterministic failures therefore
                        // fail closed, and a Deleted row with corrupt command
                        // rows surfaces the unresolved command instead of
                        // swallowing it.
                        let settled = release_is_settled_without_recoverable_commands(
                            &self.store,
                            attachment.id.as_uuid(),
                        )
                        .await?;
                        if settled {
                            tracing::warn!(
                                attachment_id = %attachment.id,
                                server_id = %server_id,
                                failure = %failure.message(),
                                "server delete treated verified terminal native volume detach as idempotent success"
                            );
                            break;
                        }
                        if class == o3k_api::NativeAttachmentFailureClass::InFlightUnknown {
                            // An unknown/in-flight detach is owned by the durable
                            // storage retry seat. Keep deleting the server; do not
                            // release the volume or erase the attachment's ownership
                            // while execution may still be running. A
                            // retry/reconciler will finish this attachment after
                            // observing the command outcome.
                            tracing::warn!(
                                attachment_id = %attachment.id,
                                server_id = %server_id,
                                "server delete deferred an in-flight native volume detach to reconciliation"
                            );
                            break;
                        }
                        return Err(Box::new(std::io::Error::other(failure.into_message())));
                    }
                }
            }
        }
        Ok(())
    }
}

pub(crate) struct NativeStorageAttachmentWorkflow {
    pub(crate) store: Arc<o3k_store::O3kStore>,
    pub(crate) controller_epoch: u64,
    pub(crate) workflow: o3k_reconciler::storage_workflow::StorageAttachmentWorkflow<
        o3k_store::O3kStore,
        dyn o3k_storage::StorageProvider,
        LocalComputeAttachmentExecutor,
        LocalStorageFence,
    >,
}

/// Canonical native-volume route.  The API retains ownership and authorization;
/// this adapter only executes the already-persisted volume through the bounded
/// storage provider and observes the provider before reporting success.
pub(crate) struct NativeStorageVolumeWorkflow {
    pub(crate) store: Arc<o3k_store::O3kStore>,
    pub(crate) metering: Option<Arc<dyn o3k_kernel::LifecycleMeteringObserver>>,
    pub(crate) workflow: o3k_reconciler::native_volume_workflow::NativeVolumeWorkflow<
        o3k_store::O3kStore,
        dyn o3k_storage::StorageProvider,
        LocalStorageFence,
    >,
    pub(crate) controller_epoch: u64,
    pub(crate) target_agent_id: String,
    pub(crate) target_agent_epoch: String,
}

#[async_trait]
impl o3k_api::NativeVolumeWorkflow for NativeStorageVolumeWorkflow {
    async fn create(&self, volume_id: Uuid) -> Result<(), String> {
        let record = self
            .store
            .get_volume(volume_id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "native volume disappeared".to_owned())?;
        let intent = o3k_reconciler::storage_volume_workflow::StorageVolumeIntent {
            volume_id: record.volume.id,
            project_id: record.volume.project_id.clone(),
            size_bytes: record.volume.size_bytes,
            generation: record.volume.generation.saturating_add(1),
            controller_epoch: self.controller_epoch,
            target_agent_id: self.target_agent_id.clone(),
            target_agent_epoch: self.target_agent_epoch.clone(),
            idempotency_key: format!(
                "volume-create-{}-{}",
                volume_id,
                record.volume.generation.saturating_add(1)
            ),
            trace_id: "o3kd-native-volume".into(),
            deadline: native_storage_command_deadline()?,
        };
        self.workflow
            .create(intent)
            .await
            .map_err(|e| e.to_string())?;
        let record = self
            .store
            .get_volume(volume_id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "native volume disappeared after create".to_owned())?;
        o3k_api::observe_volume_open_if_consuming(self.metering.as_ref(), &record).await
    }

    async fn delete(&self, project_id: &str, volume_id: Uuid) -> Result<(), String> {
        let record = self
            .store
            .get_volume(volume_id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "native volume disappeared".to_owned())?;
        if record.volume.project_id != project_id {
            return Err("native volume ownership mismatch".to_owned());
        }
        let intent = o3k_reconciler::storage_volume_workflow::StorageVolumeIntent {
            volume_id: record.volume.id,
            project_id: project_id.into(),
            size_bytes: record.volume.size_bytes,
            generation: record.volume.generation.saturating_add(1),
            controller_epoch: self.controller_epoch,
            target_agent_id: self.target_agent_id.clone(),
            target_agent_epoch: self.target_agent_epoch.clone(),
            idempotency_key: format!(
                "volume-delete-{volume_id}-{}",
                record.volume.generation.saturating_add(1)
            ),
            trace_id: "o3kd-native-volume".into(),
            deadline: native_storage_command_deadline()?,
        };
        self.workflow
            .delete(intent)
            .await
            .map_err(|e| e.to_string())?;
        o3k_api::observe_volume_allocation(
            self.metering.as_ref(),
            project_id,
            &volume_id.to_string(),
            record.volume.size_bytes,
            false,
        )
        .await
    }

    async fn recover(&self) -> Result<(), String> {
        self.workflow.recover().await.map_err(|e| e.to_string())
    }
}

// Native volume and attachment mutations are dispatched through the configured
// authenticated storage executor. The controller's durable work lease remains
// the canonical mutation fence; the target identity and opaque epoch bind each
// envelope to the enrolled executor instance.
const LOCAL_STORAGE_TARGET_AGENT_EPOCH: &str = "1";

async fn detach_intent_for<S>(
    store: &S,
    controller_epoch: u64,
    attachment_id: Uuid,
) -> Result<
    Option<o3k_reconciler::storage_workflow::StorageAttachmentIntent>,
    o3k_reconciler::storage_workflow::StorageWorkflowError,
>
where
    S: o3k_store::DurableStore + o3k_store::StorageRepository + ?Sized,
{
    use o3k_reconciler::storage_workflow::StorageWorkflowError;
    let record = store
        .get_volume_attachment_v1(attachment_id)
        .await?
        .ok_or(o3k_store::StoreError::ResourceNotFound)?;
    let attachment = record.attachment;
    let mut intent = native_storage_intent(&attachment, "detach", controller_epoch)
        .map_err(|_| StorageWorkflowError::InvalidIntent)?;
    // Any recoverable terminate command for this attachment is an unfinished
    // durable detach attempt. Reuse its identity regardless of the current
    // state/generation so a retry after partial persistence or a concurrent
    // generation change resumes that command instead of stranding it under a
    // new generation-scoped key. Every candidate row is validated against the
    // durable command/attachment identity; corrupt or stray rows fail closed
    // instead of being silently skipped into a competing detach command.
    let mut selected_key: Option<String> = None;
    for command in store.list_recoverable_agent_commands().await? {
        if command.resource_id != attachment_id {
            continue;
        }
        let envelope =
            o3k_reconciler::storage_workflow::validate_attachment_command_for_attachment(
                &command,
                &attachment,
            )?;
        if envelope.action != StorageAction::TerminateAttachment {
            continue;
        }
        if let Some(existing) = &selected_key {
            if existing != &command.idempotency_key {
                return Err(StorageWorkflowError::IdempotencyConflict);
            }
        } else {
            selected_key = Some(command.idempotency_key);
        }
    }
    if let Some(key) = selected_key {
        intent.idempotency_key = key;
        Ok(Some(intent))
    } else if attachment.state == o3k_domain::VolumeAttachmentState::Deleted {
        // A fully finalized deleted attachment with no recoverable command is
        // an idempotent success. Any nonterminal detach command above was
        // selected and returned so the workflow can finalize its operation
        // and command; corrupt rows failed closed during validation.
        Ok(None)
    } else {
        Ok(Some(intent))
    }
}

impl NativeStorageAttachmentWorkflow {
    async fn detach_intent(
        &self,
        attachment_id: Uuid,
    ) -> Result<
        Option<o3k_reconciler::storage_workflow::StorageAttachmentIntent>,
        o3k_reconciler::storage_workflow::StorageWorkflowError,
    > {
        detach_intent_for(&*self.store, self.controller_epoch, attachment_id).await
    }

    /// Recover durable storage commands. The startup/test
    /// [`Self::recover_all`] path runs this together with projection cleanup;
    /// the composition periodic task runs this every 5 seconds while
    /// projection cleanup runs on its own slower cadence.
    pub(crate) async fn recover_commands(&self) -> Result<(), String> {
        let mut first_error = None;
        let commands = match self.store.list_recoverable_agent_commands().await {
            Ok(commands) => commands,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "native storage recoverable command listing failed during recovery"
                );
                return Err(format!(
                    "native storage recoverable command listing failed: {error:?}"
                ));
            }
        };
        for command in commands {
            if let Err(error) =
                o3k_reconciler::storage_workflow::decode_command_envelope(&command.payload)
            {
                // Never silently skip a durable recoverable command with an
                // undecodable payload: surface it in observability and in the
                // recovery result while continuing to converge unrelated
                // commands in this pass.
                tracing::warn!(
                    command_id = %command.command_id,
                    %error,
                    "native storage command payload decode failed during recovery"
                );
                if first_error.is_none() {
                    first_error = Some(format!(
                        "native storage command {} has invalid stored payload: {error:?}",
                        command.command_id
                    ));
                }
                continue;
            }
            match self
                .store
                .get_volume_attachment_v1(command.resource_id)
                .await
            {
                Ok(Some(_)) => {}
                Ok(None) => continue,
                Err(error) => {
                    // A corrupt or transiently unreadable canonical row for
                    // one command must not abort recovery of unrelated
                    // commands or the projection cleanup pass.
                    tracing::warn!(
                        command_id = %command.command_id,
                        %error,
                        "native storage attachment lookup failed during recovery"
                    );
                    if first_error.is_none() {
                        first_error = Some(format!(
                            "native storage command {} attachment lookup failed: {error:?}",
                            command.command_id
                        ));
                    }
                    continue;
                }
            }
            // The envelope epoch is immutable request provenance.  Recovery
            // is executed by the current controller session after the
            // storage work lease has authorized a takeover.
            if let Err(error) = self
                .workflow
                .reconcile(&command.command_id, self.controller_epoch)
                .await
            {
                // Recovery is per command.  A busy/unknown/provider-failed
                // attachment must not head-of-line block unrelated durable
                // commands in the same startup pass; the next scheduled pass
                // retries the unresolved command automatically.
                tracing::warn!(
                    command_id = %command.command_id,
                    %error,
                    "native storage command recovery deferred"
                );
                if first_error.is_none() {
                    first_error = Some(error.to_string());
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Startup/test recovery pass: converge durable commands and then run the
    /// retroactive stale projection cleanup. Preserve command error
    /// precedence while still attempting cleanup.
    pub(crate) async fn recover_all(&self) -> Result<(), String> {
        let command_result = self.recover_commands().await;
        let cleanup_result = self.cleanup_stale_projections().await;
        match (command_result, cleanup_result) {
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    /// Run the retroactive stale `native_volume_attachment` projection
    /// cleanup pass under the current controller fence.
    pub(crate) async fn cleanup_stale_projections(&self) -> Result<(), String> {
        if let Err(error) = self
            .workflow
            .reconcile_deleted_attachment_projections(self.controller_epoch)
            .await
        {
            tracing::warn!(
                error = ?error,
                "native storage attachment projection cleanup deferred"
            );
            return Err(format!("{error:?}"));
        }
        Ok(())
    }
}

#[async_trait]
impl o3k_api::NativeAttachmentWorkflow for NativeStorageAttachmentWorkflow {
    async fn attach(&self, attachment_id: Uuid) -> Result<(), String> {
        let record = self
            .store
            .get_volume_attachment_v1(attachment_id)
            .await
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "native attachment disappeared".to_owned())?;
        let attachment = record.attachment;
        let intent = native_storage_intent(&attachment, "attach", self.controller_epoch)?;
        self.workflow
            .attach(intent)
            .await
            .map_err(|error| format!("{error:?}"))?;
        Ok(())
    }

    async fn detach(&self, attachment_id: Uuid) -> Result<(), String> {
        let Some(intent) = self
            .detach_intent(attachment_id)
            .await
            .map_err(|error| format!("{error:?}"))?
        else {
            return Ok(());
        };
        self.workflow
            .detach(intent)
            .await
            .map_err(|error| format!("{error:?}"))?;
        Ok(())
    }

    async fn detach_classified(
        &self,
        attachment_id: Uuid,
    ) -> Result<(), o3k_api::NativeAttachmentFailure> {
        let Some(intent) = self.detach_intent(attachment_id).await.map_err(|error| {
            let class = match error {
                o3k_reconciler::storage_workflow::StorageWorkflowError::Store(
                    o3k_store::StoreError::Database(_),
                )
                | o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence => {
                    o3k_api::NativeAttachmentFailureClass::RetryablePreTransition
                }
                _ => o3k_api::NativeAttachmentFailureClass::Deterministic,
            };
            o3k_api::NativeAttachmentFailure::new(
                class,
                format!("native attachment lookup failed: {error:?}"),
            )
        })?
        else {
            return Ok(());
        };
        self.workflow
            .detach_classified_once(intent)
            .await
            .map(|_| ())
            .map_err(map_detach_failure)
    }

    async fn recover(&self) -> Result<(), String> {
        self.recover_all().await
    }
}

pub(crate) fn native_storage_intent(
    attachment: &o3k_domain::VolumeAttachment,
    operation: &str,
    controller_epoch: u64,
) -> Result<o3k_reconciler::storage_workflow::StorageAttachmentIntent, String> {
    Ok(o3k_reconciler::storage_workflow::StorageAttachmentIntent {
        attachment_id: attachment.id,
        volume_id: attachment.volume_id,
        server_id: attachment.server_id,
        project_id: attachment.project_id.clone(),
        access_mode: attachment.access_mode,
        delete_on_termination: attachment.delete_on_termination,
        controller_epoch,
        target_agent_id: std::env::var("O3K_STORAGE_AGENT_ID")
            .unwrap_or_else(|_| "local".to_owned()),
        target_agent_epoch: std::env::var("O3K_STORAGE_AGENT_EPOCH")
            .unwrap_or_else(|_| LOCAL_STORAGE_TARGET_AGENT_EPOCH.to_owned()),
        // The generation-scoped key gives every re-attempt of the same
        // attachment (a failed attach is re-driven from its Error state) a
        // fresh durable command identity: replaying the key replays that
        // attempt's recorded outcome without resurrecting it.
        idempotency_key: format!(
            "native-{operation}:{}:{}",
            attachment.id, attachment.generation
        ),
        trace_id: format!("native-{operation}:{}", attachment.id),
        // Rendered through the same shared bounded constructor as every
        // other storage command.  The executor rejects a malformed or
        // unbounded literal before any terminal observation, and the
        // workflow then converges the command to UnknownOutcome.
        deadline: o3k_storage::storage_command_deadline(
            std::time::SystemTime::now(),
            STORAGE_COMMAND_DEADLINE,
        )
        .ok_or_else(|| "storage command deadline out of representable range".to_owned())?,
    })
}

pub(crate) fn storage_intent_epoch(epoch: &o3k_store::ControllerEpoch) -> u64 {
    epoch.0.bytes().fold(0xcbf29ce484222325, |hash, byte| {
        hash.wrapping_mul(0x100000001b3)
            .wrapping_add(u64::from(byte))
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod remote_protocol_tests {
    use super::{
        RemoteStorageProvider, attachment_wire_payload, context_matches_call,
        executor_status_to_provider_error, inject_wire_fencing_token, native_lvm_reference,
        native_storage_intent, observation_to_result, remote_idempotency_key,
    };
    use o3k_domain::{StorageAction, StorageCommandEnvelope, StorageCommandPayload};
    use o3k_storage::{StorageExecutionContext, StorageProvider};
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;
    use uuid::Uuid;

    #[test]
    #[allow(clippy::panic)]
    fn attachment_wire_payload_carries_typed_server_id_not_host_label() {
        let request = o3k_storage::StorageAttachmentRequest {
            attachment_id: o3k_domain::VolumeAttachmentId::from_uuid(Uuid::from_u128(41)),
            volume_id: o3k_domain::VolumeId::from_uuid(Uuid::from_u128(42)),
            project_id: "project-a".into(),
            volume_generation: 3,
            server_id: Uuid::from_u128(43),
            // Symbolic enrolled executor id — parsing this as a UUID was the
            // release-blocking attach defect.
            host_id: "compute-agent".into(),
            access_mode: o3k_domain::AttachmentAccessMode::ReadWrite,
            delete_on_termination: false,
        };
        match attachment_wire_payload(&request) {
            StorageCommandPayload::Attachment(payload) => {
                assert_eq!(payload.server_id, Uuid::from_u128(43));
                assert_eq!(payload.volume_generation, 3);
            }
            _ => panic!("attachment payload expected"),
        }
    }

    #[test]
    #[allow(clippy::panic)]
    fn attachment_wire_payload_preserves_delete_on_termination() {
        for delete_on_termination in [false, true] {
            let request = o3k_storage::StorageAttachmentRequest {
                attachment_id: o3k_domain::VolumeAttachmentId::from_uuid(Uuid::from_u128(41)),
                volume_id: o3k_domain::VolumeId::from_uuid(Uuid::from_u128(42)),
                project_id: "project-a".into(),
                volume_generation: 3,
                server_id: Uuid::from_u128(43),
                host_id: "compute-agent".into(),
                access_mode: o3k_domain::AttachmentAccessMode::ReadWrite,
                delete_on_termination,
            };
            match attachment_wire_payload(&request) {
                StorageCommandPayload::Attachment(payload) => {
                    assert_eq!(payload.delete_on_termination, delete_on_termination);
                }
                _ => panic!("attachment payload expected"),
            }
        }
    }

    #[tokio::test]
    async fn delete_on_termination_true_attachment_commands_pass_context_check() {
        let mut intent = workflow_attachment_intent();
        intent.delete_on_termination = true;
        let mut request = attachment_provider_request(4);
        request.delete_on_termination = true;
        let provider = remote_provider_test_double();

        for action in [
            StorageAction::PrepareAttachment,
            StorageAction::TerminateAttachment,
        ] {
            let envelope = intent
                .envelope(action, Uuid::from_u128(54), Uuid::from_u128(55), 4)
                .expect("workflow envelope");
            let context = StorageExecutionContext { envelope };
            let error = match action {
                StorageAction::PrepareAttachment => provider
                    .prepare_attachment_with_context(&request, &context)
                    .await
                    .expect_err("absent executor"),
                StorageAction::TerminateAttachment => provider
                    .terminate_attachment_with_context(&request, &context)
                    .await
                    .expect_err("absent executor"),
                _ => unreachable!(),
            };
            assert_eq!(
                error,
                o3k_storage::StorageProviderError::InvalidConfiguration,
                "{action:?} with delete_on_termination=true must pass the provider context binding"
            );
        }
    }

    #[tokio::test]
    async fn remote_provider_accepts_persisted_generation_after_live_volume_drift() {
        // The workflow binds provider calls to the immutable envelope
        // generation even after live volume metadata advances. The real
        // RemoteStorageProvider context check must accept that persisted
        // generation and still reject a call using the drifted live value.
        let intent = workflow_attachment_intent();
        let envelope = intent
            .envelope(
                StorageAction::TerminateAttachment,
                Uuid::from_u128(54),
                Uuid::from_u128(55),
                4,
            )
            .expect("workflow envelope");
        let provider = remote_provider_test_double();
        let context = StorageExecutionContext {
            envelope: envelope.clone(),
        };

        let accepted = provider
            .terminate_attachment_with_context(&attachment_provider_request(4), &context)
            .await
            .expect_err("absent executor");
        assert_eq!(
            accepted,
            o3k_storage::StorageProviderError::InvalidConfiguration,
            "persisted envelope generation must pass context_matches_call"
        );

        let rejected = provider
            .terminate_attachment_with_context(&attachment_provider_request(5), &context)
            .await
            .expect_err("drifted generation must fail context binding");
        assert!(
            matches!(rejected, o3k_storage::StorageProviderError::InvalidRequest),
            "drifted generation must remain rejected, got {rejected:?}"
        );
    }

    #[test]
    fn failed_precondition_is_a_conflict_not_unknown_outcome() {
        let stale_fence = executor_status_to_provider_error(&tonic::Status::failed_precondition(
            "storage command fence is stale",
        ));
        assert_eq!(stale_fence, o3k_storage::StorageProviderError::Conflict);
        assert!(
            !stale_fence.is_unknown_outcome(),
            "a stale executor fence must not converge through unknown-outcome handling"
        );
        let idempotency_conflict =
            executor_status_to_provider_error(&tonic::Status::failed_precondition(
                "storage idempotency key conflicts with an existing command",
            ));
        assert_eq!(
            idempotency_conflict,
            o3k_storage::StorageProviderError::Conflict
        );
        assert!(!idempotency_conflict.is_unknown_outcome());
    }

    #[test]
    fn transport_and_deadline_failures_remain_unknown_outcome() {
        for status in [
            tonic::Status::unavailable("executor connection refused"),
            tonic::Status::deadline_exceeded("executor RPC deadline exceeded"),
            tonic::Status::unknown("executor closed the stream"),
        ] {
            let error = executor_status_to_provider_error(&status);
            assert_eq!(error, o3k_storage::StorageProviderError::Unavailable);
            assert!(
                error.is_unknown_outcome(),
                "{status:?} must keep observe-before-retry semantics"
            );
        }
    }

    #[test]
    fn native_attachment_intent_renders_a_bounded_wellformed_deadline() {
        let attachment = o3k_domain::VolumeAttachment {
            id: o3k_domain::VolumeAttachmentId::from_uuid(Uuid::from_u128(61)),
            project_id: "project-a".into(),
            volume_id: o3k_domain::VolumeId::from_uuid(Uuid::from_u128(62)),
            server_id: Uuid::from_u128(63),
            execution_scope: o3k_domain::StorageExecutionScope::Host("local".into()),
            access_mode: o3k_domain::AttachmentAccessMode::ReadWrite,
            delete_on_termination: false,
            state: o3k_domain::VolumeAttachmentState::Reserved,
            generation: 1,
            operation_id: None,
        };
        let before = std::time::SystemTime::now();
        // The production constructor used by NativeStorageAttachmentWorkflow.
        let attach = native_storage_intent(&attachment, "attach", 7).expect("attach intent");
        let detach = native_storage_intent(&attachment, "detach", 7).expect("detach intent");
        for intent in [attach, detach] {
            assert!(
                o3k_storage::storage_command_deadline_is_valid(&intent.deadline),
                "deadline must satisfy the executor's strict RFC 3339 UTC shape: {:?}",
                intent.deadline
            );
            let remaining =
                o3k_storage::storage_command_deadline_remaining(&intent.deadline, before)
                    .expect("deadline must still be in the future");
            assert!(remaining <= o3k_storage::STORAGE_COMMAND_DEADLINE);
            assert!(
                remaining
                    > o3k_storage::STORAGE_COMMAND_DEADLINE - std::time::Duration::from_secs(60),
                "deadline must be a fresh bounded budget, not a far-future literal"
            );
            // The envelope the workflow persists must carry the same value.
            let envelope = intent
                .envelope(
                    o3k_domain::StorageAction::PrepareAttachment,
                    Uuid::from_u128(64),
                    Uuid::from_u128(65),
                    9,
                )
                .expect("envelope");
            assert_eq!(envelope.deadline, intent.deadline);
        }
    }

    #[test]
    fn invalid_argument_is_decisive_not_unknown_outcome() {
        // e.g. the executor's "invalid storage command deadline": a protocol
        // violation that must fail decisively, never converge through the
        // observe-before-retry path.
        let error = executor_status_to_provider_error(&tonic::Status::invalid_argument(
            "invalid storage command deadline",
        ));
        assert_eq!(error, o3k_storage::StorageProviderError::InvalidRequest);
        assert!(
            !error.is_unknown_outcome(),
            "InvalidArgument must not enter the unknown-outcome path"
        );
    }

    fn volume_intent(
        action_key: &str,
    ) -> o3k_reconciler::storage_volume_workflow::StorageVolumeIntent {
        o3k_reconciler::storage_volume_workflow::StorageVolumeIntent {
            volume_id: o3k_domain::VolumeId::from_uuid(Uuid::from_u128(71)),
            project_id: "project-a".into(),
            size_bytes: 4096,
            generation: 4,
            controller_epoch: 3,
            target_agent_id: "compute-agent".into(),
            target_agent_epoch: "1".into(),
            idempotency_key: format!("volume-{action_key}"),
            trace_id: "trace".into(),
            deadline: "2099-01-01T00:00:00Z".into(),
        }
    }

    #[tokio::test]
    async fn volume_observe_context_passes_the_provider_action_binding() {
        let provider = remote_provider_test_double();
        let request = o3k_storage::StorageVolumeRequest {
            volume_id: o3k_domain::VolumeId::from_uuid(Uuid::from_u128(71)),
            project_id: "project-a".into(),
            size_bytes: 4096,
            generation: 4,
        };
        // The persisted DeleteVolume envelope can never serve as an inspect
        // context: the provider's action binding must keep rejecting it.
        let delete_context = {
            let envelope = volume_intent("delete")
                .envelope(o3k_domain::StorageAction::DeleteVolume)
                .expect("delete envelope");
            o3k_storage::StorageExecutionContext { envelope }
        };
        let mismatched = provider
            .inspect_volume_with_context(&request, &delete_context)
            .await;
        assert!(
            matches!(
                mismatched,
                Err(o3k_storage::StorageProviderError::InvalidRequest)
            ),
            "a DeleteVolume envelope as inspect context must be rejected, got {mismatched:?}"
        );

        // The workflow's fresh observe context binds InspectVolume and passes
        // the binding; the call then fails only on transport setup (the junk
        // test TLS material), never on the command identity.  Pre-fix there
        // was no such context: the observe reused the DeleteVolume envelope
        // and was rejected before any terminal outcome (cycle-7 stuck
        // Pending delete).
        let observe = volume_intent("delete")
            .observe_context("pre-delete")
            .expect("observe context");
        let accepted = provider
            .inspect_volume_with_context(&request, &observe)
            .await;
        assert!(
            matches!(
                accepted,
                Err(o3k_storage::StorageProviderError::InvalidConfiguration)
            ),
            "the observe context must pass the action binding and fail only on transport, got {accepted:?}"
        );
    }

    fn workflow_attachment_intent() -> o3k_reconciler::storage_workflow::StorageAttachmentIntent {
        o3k_reconciler::storage_workflow::StorageAttachmentIntent {
            attachment_id: o3k_domain::VolumeAttachmentId::from_uuid(Uuid::from_u128(51)),
            volume_id: o3k_domain::VolumeId::from_uuid(Uuid::from_u128(52)),
            server_id: Uuid::from_u128(53),
            project_id: "project-a".into(),
            access_mode: o3k_domain::AttachmentAccessMode::ReadWrite,
            delete_on_termination: false,
            controller_epoch: 3,
            target_agent_id: "compute-agent".into(),
            target_agent_epoch: "1".into(),
            idempotency_key: "native-attach:x:1".into(),
            trace_id: "trace".into(),
            deadline: "2099-01-01T00:00:00Z".into(),
        }
    }

    fn remote_provider_test_double() -> RemoteStorageProvider {
        RemoteStorageProvider {
            endpoint: "https://127.0.0.1:1".into(),
            ca: Vec::new(),
            cert: Vec::new(),
            key: Vec::new(),
            expected_server_name: "localhost".into(),
            agent_id: "compute-agent".into(),
            agent_epoch: "1".into(),
            controller_epoch: 3,
            fencing_token: Arc::new(AtomicU64::new(9)),
        }
    }

    fn attachment_provider_request(
        volume_generation: u64,
    ) -> o3k_storage::StorageAttachmentRequest {
        o3k_storage::StorageAttachmentRequest {
            attachment_id: o3k_domain::VolumeAttachmentId::from_uuid(Uuid::from_u128(51)),
            volume_id: o3k_domain::VolumeId::from_uuid(Uuid::from_u128(52)),
            project_id: "project-a".into(),
            volume_generation,
            server_id: Uuid::from_u128(53),
            host_id: "compute-agent".into(),
            access_mode: o3k_domain::AttachmentAccessMode::ReadWrite,
            delete_on_termination: false,
        }
    }

    #[tokio::test]
    async fn remote_provider_accepts_workflow_constructed_attachment_command() {
        let intent = workflow_attachment_intent();
        // The exact constructor the durable workflow persists.
        let envelope = intent
            .envelope(
                StorageAction::PrepareAttachment,
                Uuid::from_u128(54),
                Uuid::from_u128(55),
                4,
            )
            .expect("workflow envelope");
        let provider = remote_provider_test_double();
        let result = provider
            .prepare_attachment_with_context(
                &attachment_provider_request(4),
                &StorageExecutionContext { envelope },
            )
            .await;
        let error = match result {
            Err(error) => error,
            #[allow(clippy::panic)]
            Ok(_) => panic!("the absent executor must fail the RPC"),
        };
        // The legitimately constructed command passed context_matches_call;
        // the error comes from the intentionally unusable test TLS material
        // (connector construction), which execute_with_envelope only reaches
        // AFTER the envelope/payload binding check.
        assert_eq!(
            error,
            o3k_storage::StorageProviderError::InvalidConfiguration,
            "a workflow-constructed attach command must pass the identity binding and fail only on transport setup"
        );
        assert_ne!(error, o3k_storage::StorageProviderError::InvalidRequest);
    }

    #[tokio::test]
    async fn remote_provider_rejects_tampered_attachment_command() {
        let intent = workflow_attachment_intent();
        let envelope = intent
            .envelope(
                StorageAction::PrepareAttachment,
                Uuid::from_u128(54),
                Uuid::from_u128(55),
                4,
            )
            .expect("workflow envelope");
        let provider = remote_provider_test_double();

        // A payload rebuilt from a different volume generation no longer
        // matches the persisted envelope.
        let error = provider
            .prepare_attachment_with_context(
                &attachment_provider_request(99),
                &StorageExecutionContext {
                    envelope: envelope.clone(),
                },
            )
            .await;
        assert!(
            matches!(
                error,
                Err(o3k_storage::StorageProviderError::InvalidRequest)
            ),
            "drifted payload must be rejected, got {error:?}"
        );

        // A corrupted envelope fingerprint is rejected even when the payload
        // matches.
        let mut corrupted = envelope;
        let bytes = corrupted.canonical_payload_fingerprint.as_bytes();
        let flipped = if bytes[0] == b'a' { b'b' } else { b'a' };
        corrupted.canonical_payload_fingerprint =
            format!("{flipped}{}", &corrupted.canonical_payload_fingerprint[1..]);
        let error = provider
            .prepare_attachment_with_context(
                &attachment_provider_request(4),
                &StorageExecutionContext {
                    envelope: corrupted,
                },
            )
            .await;
        assert!(
            matches!(
                error,
                Err(o3k_storage::StorageProviderError::InvalidRequest)
            ),
            "corrupted fingerprint must be rejected, got {error:?}"
        );
    }

    fn wire_observation(
        state: o3k_domain::StorageOperationState,
        category: Option<o3k_domain::StorageErrorCategory>,
    ) -> o3k_domain::StorageObservation {
        o3k_domain::StorageObservation {
            agent_id: "compute-agent".into(),
            agent_epoch: "1".into(),
            resource_id: "volume-1".into(),
            provider_resource_id: None,
            operation_id: Uuid::from_u128(77),
            resource_generation: 4,
            observation_sequence: 2,
            observed_at: "2026-11-29T00:00:00Z".into(),
            operation_state: state,
            resource_state: "unknown".into(),
            error_category: category,
            redacted_message: category.map(|value| format!("{value:?}")),
            device_path: None,
        }
    }

    #[test]
    fn wire_failed_observation_preserves_the_not_found_category() {
        // The executor records an absent volume as Failed + NotFound; the
        // delete workflow's observe and recovery arms converge on
        // StorageProviderError::NotFound.  Mapping every Failed terminal to
        // CommandFailed stranded deletes in unknown_outcome forever (EA
        // campaign cycle 8).
        let absent = observation_to_result(wire_observation(
            o3k_domain::StorageOperationState::Failed,
            Some(o3k_domain::StorageErrorCategory::NotFound),
        ));
        assert_eq!(absent, Err(o3k_storage::StorageProviderError::NotFound));
        let genuine = observation_to_result(wire_observation(
            o3k_domain::StorageOperationState::Failed,
            Some(o3k_domain::StorageErrorCategory::TerminalProvider),
        ));
        assert_eq!(
            genuine,
            Err(o3k_storage::StorageProviderError::CommandFailed)
        );
        let uncategorized = observation_to_result(wire_observation(
            o3k_domain::StorageOperationState::Failed,
            None,
        ));
        assert_eq!(
            uncategorized,
            Err(o3k_storage::StorageProviderError::CommandFailed)
        );
        let ok = observation_to_result(wire_observation(
            o3k_domain::StorageOperationState::Succeeded,
            None,
        ));
        assert!(ok.is_ok());
    }

    #[test]
    fn action_is_part_of_stable_retry_identity() {
        let create = remote_idempotency_key(StorageAction::CreateVolume, "vol-1", 7);
        let create_retry = remote_idempotency_key(StorageAction::CreateVolume, "vol-1", 7);
        let delete = remote_idempotency_key(StorageAction::DeleteVolume, "vol-1", 7);
        assert_eq!(create, create_retry);
        assert_ne!(create, delete);
    }

    #[test]
    fn terminate_attachment_is_not_downgraded_to_observation() {
        assert_ne!(StorageAction::TerminateAttachment, StorageAction::Reconcile);
    }

    #[test]
    fn remote_executor_volume_identity_is_the_lvm_backend_identity()
    -> Result<(), o3k_storage::StorageProviderError> {
        let reference = native_lvm_reference("o3k-v-00000000000000000000000000000007".into())?;
        assert_eq!(reference.provider, "lvm");
        assert_eq!(
            reference.resource_id,
            "o3k-v-00000000000000000000000000000007"
        );
        Ok(())
    }

    #[test]
    fn context_identity_is_preserved_while_live_fence_is_injected()
    -> Result<(), o3k_storage::StorageProviderError> {
        let make = |suffix: &str| StorageCommandEnvelope {
            protocol_version: 1,
            command_id: Uuid::new_v5(&Uuid::NAMESPACE_URL, suffix.as_bytes()),
            operation_id: Uuid::new_v5(&Uuid::NAMESPACE_OID, suffix.as_bytes()),
            idempotency_key: format!("canonical-{suffix}"),
            resource_id: "same-volume".into(),
            resource_generation: 3,
            project_id: "project".into(),
            controller_epoch: 44,
            fencing_token: 0,
            target_agent_id: "agent".into(),
            target_agent_epoch: "7".into(),
            deadline: "2099-01-01T00:00:00Z".into(),
            trace_id: suffix.into(),
            action: StorageAction::CreateVolume,
            canonical_payload_fingerprint: "a".repeat(64),
        };
        let first = inject_wire_fencing_token(&make("one"), 8)?;
        let second = inject_wire_fencing_token(&make("two"), 8)?;
        assert_eq!(first.fencing_token, 8);
        assert_eq!(second.fencing_token, 8);
        assert_ne!(first.command_id, second.command_id);
        assert_ne!(first.operation_id, second.operation_id);
        assert_ne!(first.idempotency_key, second.idempotency_key);
        Ok(())
    }

    #[test]
    fn context_mismatch_cannot_change_privileged_call() {
        let envelope = StorageCommandEnvelope {
            protocol_version: 1,
            command_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            idempotency_key: "canonical".into(),
            resource_id: "volume".into(),
            resource_generation: 3,
            project_id: "project".into(),
            controller_epoch: 1,
            fencing_token: 0,
            target_agent_id: "agent".into(),
            target_agent_epoch: "7".into(),
            deadline: "2099-01-01T00:00:00Z".into(),
            trace_id: "trace".into(),
            action: StorageAction::CreateVolume,
            canonical_payload_fingerprint: "a".repeat(64),
        };
        assert!(!context_matches_call(
            &envelope,
            StorageAction::DeleteVolume,
            "volume",
            "project",
            3,
            &"a".repeat(64)
        ));
        assert!(!context_matches_call(
            &envelope,
            StorageAction::CreateVolume,
            "other",
            "project",
            3,
            &"a".repeat(64)
        ));
        assert!(!context_matches_call(
            &envelope,
            StorageAction::CreateVolume,
            "volume",
            "project",
            3,
            &"b".repeat(64)
        ));
    }
}

#[cfg(test)]
mod storage_lease_drain_tests {
    use super::*;
    use sqlx::Connection;

    async fn controlled_fence() -> Result<
        (
            LocalStorageFence,
            Arc<super::super::drain_test_support::ControlledCoordination>,
            PathBuf,
        ),
        Box<dyn std::error::Error>,
    > {
        let root = std::env::temp_dir().join(format!("o3kd-storage-controlled-{}", Uuid::now_v7()));
        std::fs::create_dir(&root)?;
        let store = Arc::new(o3k_store::O3kStore::connect_sqlite_memory().await?);
        let coordination = super::super::drain_test_support::ControlledCoordination::new(store);
        let fence = LocalStorageFence {
            coordination: coordination.clone(),
            controller_id: o3k_store::ControllerId::new("controlled-storage"),
            controller_epoch: o3k_store::ControllerEpoch::new("epoch-1"),
            intent_epoch: 1,
            execution_lock_path: root.join("storage.execution.lock"),
            attempt: Arc::new(tokio::sync::Mutex::new(None)),
            quiescing: Arc::new(AtomicBool::new(false)),
            fencing_token: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            metrics: None,
        };
        o3k_reconciler::storage_workflow::StorageControllerFence::begin(&fence, 1).await?;
        Ok((fence, coordination, root))
    }

    #[tokio::test]
    async fn storage_end_waits_for_in_flight_database_renewal()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_reconciler::storage_workflow::StorageControllerFence;
        let (fence, coordination, root) = controlled_fence().await?;
        coordination.renew.block();
        tokio::time::timeout(
            Duration::from_secs(7),
            coordination.renew.entered.notified(),
        )
        .await?;
        fence
            .quiesce(Duration::from_secs(1))
            .await
            .map_err(|_| "quiesce failed")?;
        let mut end = Box::pin(fence.end(1));
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(end.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(coordination.renew.active.load(Ordering::Acquire), 1);
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fence.execution_lock_path)?;
        assert!(flock(&contender, FlockOperation::NonBlockingLockExclusive).is_err());
        coordination.renew.release();
        end.await?;
        assert_eq!(coordination.renew.active.load(Ordering::Acquire), 0);
        assert!(fence.assert_current(1).await.is_err());
        assert!(fence.begin(1).await.is_err());
        assert!(flock(&contender, FlockOperation::NonBlockingLockExclusive).is_ok());
        assert_eq!(coordination.renew.active.load(Ordering::Acquire), 0);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn storage_assert_and_end_serialize_at_the_database_boundary()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_reconciler::storage_workflow::StorageControllerFence;
        let (fence, coordination, root) = controlled_fence().await?;
        coordination.renew.block();
        let mut assertion = Box::pin(fence.assert_current(1));
        tokio::select! {
            result = &mut assertion => return Err(format!("assertion escaped gate: {result:?}").into()),
            () = coordination.renew.entered.notified() => {}
        }
        let mut end = Box::pin(fence.end(1));
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(end.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(fence.attempt.try_lock().is_err());
        coordination.renew.release();
        assertion.await?;
        end.await?;
        assert_eq!(coordination.renew.active.load(Ordering::Acquire), 0);
        assert!(fence.attempt.lock().await.is_none());
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn failed_storage_renewal_is_not_repolled_or_unlocked()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_reconciler::storage_workflow::StorageControllerFence;
        let (fence, _coordination, root) = controlled_fence().await?;
        {
            let attempt = fence.attempt.lock().await;
            if let Some(renewal) = attempt
                .as_ref()
                .and_then(|attempt| attempt.renewal.as_ref())
            {
                renewal.abort();
            }
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if fence
                    .attempt
                    .lock()
                    .await
                    .as_ref()
                    .and_then(|attempt| attempt.renewal.as_ref())
                    .is_some_and(|task| task.is_finished())
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert!(fence.end(1).await.is_err());
        assert!(fence.end(1).await.is_err());
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fence.execution_lock_path)?;
        assert!(flock(&contender, FlockOperation::NonBlockingLockExclusive).is_err());
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn unknown_storage_release_retains_protection() -> Result<(), Box<dyn std::error::Error>>
    {
        use o3k_reconciler::storage_workflow::StorageControllerFence;
        let (fence, coordination, root) = controlled_fence().await?;
        coordination.unknown_release.store(true, Ordering::Release);
        assert!(fence.end(1).await.is_err());
        assert!(fence.attempt.lock().await.is_some());
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fence.execution_lock_path)?;
        assert!(flock(&contender, FlockOperation::NonBlockingLockExclusive).is_err());
        coordination.unknown_release.store(false, Ordering::Release);
        fence.end(1).await?;
        assert!(flock(&contender, FlockOperation::NonBlockingLockExclusive).is_ok());
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_acquisition_is_recorded_and_keeps_execution_lock()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3kd-storage-acquire-{}", Uuid::now_v7()));
        std::fs::create_dir(&root)?;
        let store = Arc::new(o3k_store::unified::O3kStore::connect_sqlite_memory().await?);
        let lock_path = root.join("storage.execution.lock");
        let fence = LocalStorageFence {
            coordination: store,
            controller_id: o3k_store::ControllerId::new("cancelled-acquire"),
            controller_epoch: o3k_store::ControllerEpoch::new("epoch-1"),
            intent_epoch: 1,
            execution_lock_path: lock_path.clone(),
            attempt: Arc::new(tokio::sync::Mutex::new(None)),
            quiescing: Arc::new(AtomicBool::new(false)),
            fencing_token: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            metrics: None,
        };
        let mut begin =
            Box::pin(o3k_reconciler::storage_workflow::StorageControllerFence::begin(&fence, 1));
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(begin.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(begin);
        assert!(
            fence
                .attempt
                .lock()
                .await
                .as_ref()
                .is_some_and(|attempt| attempt.acquisition_pending)
        );
        assert!(
            o3k_reconciler::storage_workflow::StorageControllerFence::end(&fence, 1)
                .await
                .is_err()
        );
        let contender = OpenOptions::new().read(true).write(true).open(&lock_path)?;
        assert!(flock(&contender, FlockOperation::NonBlockingLockExclusive).is_err());
        drop(fence);
        assert!(flock(&contender, FlockOperation::NonBlockingLockExclusive).is_err());
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn end_serializes_with_assert_and_joins_the_renewal_task()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(o3k_store::unified::O3kStore::connect_sqlite_memory().await?);
        let coordination: Arc<dyn o3k_store::CoordinationRepository> = store;
        let root = std::env::temp_dir().join(format!("o3kd-storage-drain-{}", Uuid::now_v7()));
        std::fs::create_dir(&root)?;
        let fence = LocalStorageFence {
            coordination,
            controller_id: o3k_store::ControllerId::new("storage-drain-test"),
            controller_epoch: o3k_store::ControllerEpoch::new("epoch-1"),
            intent_epoch: 1,
            execution_lock_path: root.join("storage.execution.lock"),
            attempt: Arc::new(tokio::sync::Mutex::new(None)),
            quiescing: Arc::new(AtomicBool::new(false)),
            fencing_token: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            metrics: None,
        };

        o3k_reconciler::storage_workflow::StorageControllerFence::begin(&fence, 1).await?;
        {
            let attempt = fence.attempt.lock().await;
            let attempt = attempt.as_ref().ok_or("lease attempt missing")?;
            assert!(
                attempt
                    .renewal
                    .as_ref()
                    .is_some_and(|task| !task.is_finished())
            );
        }

        let (_assert_result, end_result) = tokio::join!(
            o3k_reconciler::storage_workflow::StorageControllerFence::assert_current(&fence, 1),
            o3k_reconciler::storage_workflow::StorageControllerFence::end(&fence, 1),
        );
        end_result?;
        assert!(fence.attempt.lock().await.is_none());
        fence
            .quiesce(Duration::from_secs(1))
            .await
            .map_err(|_| "storage fence quiesce timed out")?;
        assert!(
            o3k_reconciler::storage_workflow::StorageControllerFence::begin(&fence, 1)
                .await
                .is_err(),
            "quiesced storage fence must reject a new lease attempt"
        );
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn storage_fence_metrics_record_acquisition_loss_and_fencing_rejection()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_reconciler::storage_workflow::StorageControllerFence;
        let root = std::env::temp_dir().join(format!("o3kd-storage-metrics-{}", Uuid::now_v7()));
        std::fs::create_dir(&root)?;
        let database_path = root.join("state.sqlite");
        let store =
            Arc::new(o3k_store::unified::O3kStore::connect_sqlite_file(&database_path).await?);
        let coordination: Arc<dyn o3k_store::CoordinationRepository> = store;
        let metrics = o3k_metrics::Metrics::new();
        let fence = LocalStorageFence {
            coordination,
            controller_id: o3k_store::ControllerId::new("storage-metrics-test"),
            controller_epoch: o3k_store::ControllerEpoch::new("epoch-1"),
            intent_epoch: 1,
            execution_lock_path: root.join("storage.execution.lock"),
            attempt: Arc::new(tokio::sync::Mutex::new(None)),
            quiescing: Arc::new(AtomicBool::new(false)),
            fencing_token: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            metrics: Some(metrics.clone()),
        };
        assert!(fence.begin(0).await.is_err());
        assert!(fence.assert_current(0).await.is_err());
        fence.begin(1).await?;

        let mut connection =
            sqlx::SqliteConnection::connect(&format!("sqlite://{}", database_path.display()))
                .await?;
        sqlx::query("CREATE TRIGGER block_storage_lease_release BEFORE DELETE ON work_leases WHEN OLD.work_key = 'o3k-native-storage-controller' BEGIN SELECT RAISE(ABORT, 'controlled release failure'); END")
            .execute(&mut connection)
            .await?;
        assert!(fence.end(1).await.is_err());
        let rendered = metrics.render();
        assert!(
            rendered.contains(
                "o3k_lease_acquisitions_total{kind=\"storage_workflow\",outcome=\"acquired\",service=\"o3kd\"} 1"
            ),
            "missing lease acquisition: {rendered}"
        );
        assert!(
            rendered.contains(
                "o3k_lease_losses_total{kind=\"storage_workflow\",reason=\"release_unconfirmed\",service=\"o3kd\"} 1"
            ),
            "missing lease loss: {rendered}"
        );
        assert!(
            rendered.contains(
                "o3k_fencing_rejections_total{kind=\"storage_workflow\",reason=\"stale_epoch\",service=\"o3kd\"} 2"
            ),
            "missing stale-epoch fencing rejections: {rendered}"
        );
        assert!(
            rendered.contains(
                "o3k_lease_guard_rejections_total{kind=\"storage_workflow\",reason=\"release_unconfirmed\",service=\"o3kd\"} 1"
            ),
            "missing release-unconfirmed lease guard rejection: {rendered}"
        );
        assert!(
            !rendered.contains(
                "o3k_fencing_rejections_total{kind=\"storage_workflow\",reason=\"release_unconfirmed\",service=\"o3kd\"}"
            ),
            "local release failure must not be counted as a fencing rejection: {rendered}"
        );

        sqlx::query("DROP TRIGGER block_storage_lease_release")
            .execute(&mut connection)
            .await?;
        drop(connection);
        fence.end(1).await?;
        fence
            .quiesce(Duration::from_secs(1))
            .await
            .map_err(|_| "storage fence quiesce timed out")?;
        assert!(fence.begin(1).await.is_err());
        let rendered = metrics.render();
        assert!(
            rendered.contains(
                "o3k_lease_guard_rejections_total{kind=\"storage_workflow\",reason=\"quiescing\",service=\"o3kd\"} 1"
            ),
            "missing quiescing lease guard rejection: {rendered}"
        );
        drop(fence);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn storage_synchronous_renewal_rejection_and_error_are_classified_separately()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_reconciler::storage_workflow::StorageControllerFence;
        let root = std::env::temp_dir().join(format!("o3kd-storage-renew-{}", Uuid::now_v7()));
        std::fs::create_dir(&root)?;
        let store = Arc::new(o3k_store::unified::O3kStore::connect_sqlite_memory().await?);
        let coordination = super::super::drain_test_support::ControlledCoordination::new(store);
        let metrics = o3k_metrics::Metrics::new();
        let fence = LocalStorageFence {
            coordination: coordination.clone(),
            controller_id: o3k_store::ControllerId::new("storage-renew-test"),
            controller_epoch: o3k_store::ControllerEpoch::new("epoch-1"),
            intent_epoch: 1,
            execution_lock_path: root.join("storage.execution.lock"),
            attempt: Arc::new(tokio::sync::Mutex::new(None)),
            quiescing: Arc::new(AtomicBool::new(false)),
            fencing_token: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            metrics: Some(metrics.clone()),
        };

        fence.begin(1).await?;
        coordination.renew_rejected.store(true, Ordering::Release);
        assert!(fence.assert_current(1).await.is_err());
        let rendered = metrics.render();
        assert!(
            rendered.contains(
                "o3k_fencing_rejections_total{kind=\"storage_workflow\",reason=\"renewal_rejected\",service=\"o3kd\"} 1"
            ),
            "missing renewal-rejected fencing rejection: {rendered}"
        );
        assert!(
            !rendered.contains(
                "o3k_lease_guard_rejections_total{kind=\"storage_workflow\",reason=\"renewal_failed\",service=\"o3kd\"}"
            ),
            "proven renewal rejection must not be counted as a local guard failure: {rendered}"
        );
        assert!(
            !rendered.contains(
                "o3k_lease_losses_total{kind=\"storage_workflow\",reason=\"assert_renewal_failed\",service=\"o3kd\"}"
            ),
            "proven renewal rejection must not count as an uncertain renewal loss: {rendered}"
        );
        fence.end(1).await?;

        coordination.renew_rejected.store(false, Ordering::Release);
        fence.begin(1).await?;
        coordination.renew_error.store(true, Ordering::Release);
        assert!(fence.assert_current(1).await.is_err());
        let rendered = metrics.render();
        assert!(
            rendered.contains(
                "o3k_lease_losses_total{kind=\"storage_workflow\",reason=\"assert_renewal_failed\",service=\"o3kd\"} 1"
            ),
            "missing renewal-error lease loss: {rendered}"
        );
        assert!(
            rendered.contains(
                "o3k_lease_guard_rejections_total{kind=\"storage_workflow\",reason=\"renewal_failed\",service=\"o3kd\"} 1"
            ),
            "missing renewal-error lease guard rejection: {rendered}"
        );
        assert!(
            rendered.contains(
                "o3k_fencing_rejections_total{kind=\"storage_workflow\",reason=\"renewal_rejected\",service=\"o3kd\"} 1"
            ),
            "renewal-error path must not alter the fencing rejection count: {rendered}"
        );
        assert!(
            !rendered.contains(
                "o3k_fencing_rejections_total{kind=\"storage_workflow\",reason=\"renewal_failed\",service=\"o3kd\"}"
            ),
            "transport/store renewal failure must not be counted as a proven fencing rejection: {rendered}"
        );
        coordination.renew_error.store(false, Ordering::Release);
        fence.end(1).await?;
        drop(fence);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn unknown_release_keeps_the_execution_lock_until_observed_safe()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3kd-storage-release-{}", Uuid::now_v7()));
        std::fs::create_dir(&root)?;
        let database_path = root.join("state.sqlite");
        let store =
            Arc::new(o3k_store::unified::O3kStore::connect_sqlite_file(&database_path).await?);
        let coordination: Arc<dyn o3k_store::CoordinationRepository> = store;
        let lock_path = root.join("storage.execution.lock");
        let fence = LocalStorageFence {
            coordination,
            controller_id: o3k_store::ControllerId::new("storage-release-test"),
            controller_epoch: o3k_store::ControllerEpoch::new("epoch-1"),
            intent_epoch: 1,
            execution_lock_path: lock_path.clone(),
            attempt: Arc::new(tokio::sync::Mutex::new(None)),
            quiescing: Arc::new(AtomicBool::new(false)),
            fencing_token: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            metrics: None,
        };
        o3k_reconciler::storage_workflow::StorageControllerFence::begin(&fence, 1).await?;

        let mut connection =
            sqlx::SqliteConnection::connect(&format!("sqlite://{}", database_path.display()))
                .await?;
        sqlx::query("CREATE TRIGGER block_storage_lease_release BEFORE DELETE ON work_leases WHEN OLD.work_key = 'o3k-native-storage-controller' BEGIN SELECT RAISE(ABORT, 'controlled release failure'); END")
            .execute(&mut connection)
            .await?;
        assert!(
            o3k_reconciler::storage_workflow::StorageControllerFence::end(&fence, 1)
                .await
                .is_err(),
            "a failed release with the same durable lease must fail closed"
        );
        assert!(fence.attempt.lock().await.is_some());
        let probe = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        assert!(flock(&probe, FlockOperation::NonBlockingLockExclusive).is_err());

        sqlx::query("DROP TRIGGER block_storage_lease_release")
            .execute(&mut connection)
            .await?;
        drop(connection);
        o3k_reconciler::storage_workflow::StorageControllerFence::end(&fence, 1).await?;
        assert!(fence.attempt.lock().await.is_none());
        drop(fence);
        drop(probe);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
mod releaser_tests {
    use super::{
        LocalComputeAttachmentExecutor, LocalStorageFence, NATIVE_ATTACHMENT_RELEASE_MAX_ATTEMPTS,
        NativeStorageAttachmentWorkflow, NativeVolumeAttachmentReleaser as ReleaserImpl,
        detach_intent_for, map_detach_failure, storage_intent_epoch,
    };
    use async_trait::async_trait;
    use o3k_api::NativeAttachmentWorkflow as _;
    use o3k_compute::NativeVolumeAttachmentReleaser as _;
    use o3k_domain::{
        AttachmentAccessMode, StorageAction, StorageCapabilities, StorageCommandRecord,
        StorageExecutionScope, Volume, VolumeAttachment, VolumeAttachmentId, VolumeAttachmentState,
        VolumeId, VolumeState,
    };
    use o3k_provider::{BlockDeviceAttachment, ComputeProvider as _, FakeComputeProvider};
    use o3k_reconciler::storage_workflow::{
        ComputeAttachmentError, ComputeAttachmentExecutor, StorageAttachmentIntent,
        StorageAttachmentWorkflow, StorageControllerFence,
    };
    use o3k_storage::{
        PreparedAttachment, StorageAttachmentObservation, StorageProvider, StorageProviderError,
        StorageSnapshotObservation, StorageSnapshotRequest, StorageVolumeObservation,
        StorageVolumeRequest,
    };
    use o3k_store::AgentCommandRepository;
    use o3k_store::OperationRepository;
    use o3k_store::ResourceRepository;
    use o3k_store::{
        AgentCommandRecord, AgentCommandState, ControllerEpoch, ControllerId, O3kStore,
        OperationRecord, OperationState, ResourceRecord, StorageRepository, VolumeRecord,
    };
    use std::collections::BTreeSet;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use uuid::Uuid;

    #[derive(Default)]
    struct FakeStorage {
        terminate_calls: AtomicUsize,
        terminate_fail: AtomicBool,
        terminate_unknown: AtomicBool,
        attached: Mutex<BTreeSet<Uuid>>,
    }

    impl FakeStorage {
        fn mark_attached(&self, attachment_id: Uuid) {
            self.attached.lock().unwrap().insert(attachment_id);
        }
    }

    #[async_trait]
    impl StorageProvider for FakeStorage {
        async fn capabilities(&self) -> Result<StorageCapabilities, StorageProviderError> {
            Ok(StorageCapabilities {
                create_volume: true,
                snapshots: false,
                attachment: true,
                capacity_bytes: 1_000_000,
                allocated_bytes: 0,
                allocation_unit_bytes: 4096,
            })
        }

        async fn create_volume(
            &self,
            _request: &StorageVolumeRequest,
        ) -> Result<StorageVolumeObservation, StorageProviderError> {
            unreachable!()
        }

        async fn inspect_volume(
            &self,
            _request: &StorageVolumeRequest,
        ) -> Result<StorageVolumeObservation, StorageProviderError> {
            unreachable!()
        }

        async fn delete_volume(
            &self,
            _request: &StorageVolumeRequest,
        ) -> Result<(), StorageProviderError> {
            unreachable!()
        }

        async fn prepare_attachment(
            &self,
            request: &o3k_storage::StorageAttachmentRequest,
        ) -> Result<PreparedAttachment, StorageProviderError> {
            PreparedAttachment::from_provider(
                o3k_domain::StorageProviderReference {
                    provider: "fake".to_owned(),
                    resource_id: "owned-fake-volume".to_owned(),
                },
                "/dev/fake".to_owned(),
                request.attachment_id,
                request.volume_id,
            )
        }

        async fn inspect_attachment(
            &self,
            request: &o3k_storage::StorageAttachmentRequest,
        ) -> Result<StorageAttachmentObservation, StorageProviderError> {
            Ok(StorageAttachmentObservation {
                attachment_id: request.attachment_id,
                volume_id: request.volume_id,
                host_id: request.host_id.clone(),
                attached: self
                    .attached
                    .lock()
                    .unwrap()
                    .contains(&request.attachment_id.as_uuid()),
                provider_reference: o3k_domain::StorageProviderReference {
                    provider: "fake".to_owned(),
                    resource_id: "owned-fake-volume".to_owned(),
                },
            })
        }

        async fn terminate_attachment(
            &self,
            request: &o3k_storage::StorageAttachmentRequest,
        ) -> Result<StorageAttachmentObservation, StorageProviderError> {
            self.terminate_calls.fetch_add(1, Ordering::SeqCst);
            if self.terminate_unknown.swap(false, Ordering::SeqCst) {
                return Err(StorageProviderError::UnknownOutcome);
            }
            if self.terminate_fail.swap(false, Ordering::SeqCst) {
                return Err(StorageProviderError::InvalidRequest);
            }
            Ok(StorageAttachmentObservation {
                attachment_id: request.attachment_id,
                volume_id: request.volume_id,
                host_id: request.host_id.clone(),
                attached: false,
                provider_reference: o3k_domain::StorageProviderReference {
                    provider: "fake".to_owned(),
                    resource_id: "owned-fake-volume".to_owned(),
                },
            })
        }

        async fn create_snapshot(
            &self,
            _request: &StorageSnapshotRequest,
        ) -> Result<StorageSnapshotObservation, StorageProviderError> {
            unreachable!()
        }

        async fn delete_snapshot(
            &self,
            _request: &StorageSnapshotRequest,
        ) -> Result<(), StorageProviderError> {
            unreachable!()
        }
    }

    #[derive(Default)]
    struct FakeCompute {
        detach_calls: AtomicUsize,
    }

    #[async_trait]
    impl ComputeAttachmentExecutor for FakeCompute {
        async fn attach(
            &self,
            _attachment: &VolumeAttachment,
            _prepared: &PreparedAttachment,
        ) -> Result<(), ComputeAttachmentError> {
            Ok(())
        }

        async fn inspect(
            &self,
            _attachment: &VolumeAttachment,
        ) -> Result<bool, ComputeAttachmentError> {
            Ok(false)
        }

        async fn detach(
            &self,
            _attachment: &VolumeAttachment,
        ) -> Result<(), ComputeAttachmentError> {
            self.detach_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct AcceptFence;

    #[async_trait]
    impl StorageControllerFence for AcceptFence {
        async fn assert_current(
            &self,
            controller_epoch: u64,
        ) -> Result<(), o3k_reconciler::storage_workflow::StorageWorkflowError> {
            (controller_epoch > 0)
                .then_some(())
                .ok_or(o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence)
        }
    }

    /// Mirrors the composition root's NativeAttachmentWorkflow: the intent
    /// comes from the durable record and the idempotency key is
    /// generation-scoped.
    struct TestAttachmentWorkflow {
        store: Arc<O3kStore>,
        inner: StorageAttachmentWorkflow<O3kStore, FakeStorage, FakeCompute, AcceptFence>,
        detach_classified_calls: AtomicUsize,
    }

    #[async_trait]
    impl o3k_api::NativeAttachmentWorkflow for TestAttachmentWorkflow {
        async fn attach(&self, attachment_id: Uuid) -> Result<(), String> {
            self.drive(attachment_id, "attach").await
        }

        async fn detach(&self, attachment_id: Uuid) -> Result<(), String> {
            let Some(intent) = detach_intent_for(&*self.store, 7, attachment_id)
                .await
                .map_err(|error| format!("{error:?}"))?
            else {
                return Ok(());
            };
            self.inner
                .detach(intent)
                .await
                .map(|_| ())
                .map_err(|error| format!("{error:?}"))
        }

        async fn detach_classified(
            &self,
            attachment_id: Uuid,
        ) -> Result<(), o3k_api::NativeAttachmentFailure> {
            self.detach_classified_calls.fetch_add(1, Ordering::SeqCst);
            let Some(intent) = detach_intent_for(&*self.store, 7, attachment_id)
                .await
                .map_err(|error| {
                    o3k_api::NativeAttachmentFailure::deterministic(format!("{error:?}"))
                })?
            else {
                return Ok(());
            };
            self.inner
                .detach_classified_once(intent)
                .await
                .map(|_| ())
                .map_err(map_detach_failure)
        }

        async fn recover(&self) -> Result<(), String> {
            Ok(())
        }
    }

    impl TestAttachmentWorkflow {
        async fn intent_for(
            &self,
            attachment_id: Uuid,
            operation: &str,
        ) -> Result<StorageAttachmentIntent, String> {
            let record = self
                .store
                .get_volume_attachment_v1(attachment_id)
                .await
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "attachment disappeared".to_owned())?;
            let attachment = record.attachment;
            Ok(StorageAttachmentIntent {
                attachment_id: attachment.id,
                volume_id: attachment.volume_id,
                server_id: attachment.server_id,
                project_id: attachment.project_id.clone(),
                access_mode: attachment.access_mode,
                delete_on_termination: attachment.delete_on_termination,
                controller_epoch: 7,
                target_agent_id: "compute-agent".to_owned(),
                target_agent_epoch: "1".to_owned(),
                idempotency_key: format!(
                    "native-{operation}:{}:{}",
                    attachment.id, attachment.generation
                ),
                trace_id: format!("native-{operation}:{}", attachment.id),
                deadline: o3k_storage::storage_command_deadline(
                    std::time::SystemTime::now(),
                    o3k_storage::STORAGE_COMMAND_DEADLINE,
                )
                .ok_or_else(|| "deadline out of range".to_owned())?,
            })
        }

        async fn drive(&self, attachment_id: Uuid, operation: &str) -> Result<(), String> {
            let intent = self.intent_for(attachment_id, operation).await?;
            self.inner
                .attach(intent)
                .await
                .map(|_| ())
                .map_err(|error| format!("{error:?}"))
        }
    }

    struct FlakyDetachWorkflow {
        inner: Arc<TestAttachmentWorkflow>,
        remaining_transient_failures: AtomicUsize,
        detach_calls: AtomicUsize,
    }

    #[async_trait]
    impl o3k_api::NativeAttachmentWorkflow for FlakyDetachWorkflow {
        async fn attach(&self, attachment_id: Uuid) -> Result<(), String> {
            self.inner.attach(attachment_id).await
        }

        async fn detach(&self, attachment_id: Uuid) -> Result<(), String> {
            self.inner.detach(attachment_id).await
        }

        async fn detach_classified(
            &self,
            attachment_id: Uuid,
        ) -> Result<(), o3k_api::NativeAttachmentFailure> {
            self.detach_calls.fetch_add(1, Ordering::SeqCst);
            if self.remaining_transient_failures.load(Ordering::SeqCst) > 0 {
                self.remaining_transient_failures
                    .fetch_sub(1, Ordering::SeqCst);
                return Err(o3k_api::NativeAttachmentFailure::new(
                    o3k_api::NativeAttachmentFailureClass::RetryablePreTransition,
                    "transient pre-transition detach failure".to_owned(),
                ));
            }
            self.inner.detach_classified(attachment_id).await
        }

        async fn recover(&self) -> Result<(), String> {
            Ok(())
        }
    }

    struct DeferredDetachWorkflow {
        store: Arc<O3kStore>,
        inner: Arc<TestAttachmentWorkflow>,
        deferred_attachment: Uuid,
        deferred_state: VolumeAttachmentState,
    }

    #[async_trait]
    impl o3k_api::NativeAttachmentWorkflow for DeferredDetachWorkflow {
        async fn attach(&self, attachment_id: Uuid) -> Result<(), String> {
            self.inner.attach(attachment_id).await
        }

        async fn detach(&self, attachment_id: Uuid) -> Result<(), String> {
            if attachment_id == self.deferred_attachment {
                self.mark_deferred_state(attachment_id).await?;
                return Err("detach outcome is unknown".to_owned());
            }
            self.inner.detach(attachment_id).await
        }

        async fn detach_classified(
            &self,
            attachment_id: Uuid,
        ) -> Result<(), o3k_api::NativeAttachmentFailure> {
            if attachment_id == self.deferred_attachment {
                self.mark_deferred_state(attachment_id)
                    .await
                    .map_err(o3k_api::NativeAttachmentFailure::deterministic)?;
                // Explicitly model an unknown/in-flight detach instead of
                // relying on the default opaque-error -> Deterministic
                // mapping or on the releaser inspecting durable state.
                return Err(o3k_api::NativeAttachmentFailure::new(
                    o3k_api::NativeAttachmentFailureClass::InFlightUnknown,
                    "detach outcome is unknown".to_owned(),
                ));
            }
            self.inner.detach_classified(attachment_id).await
        }

        async fn recover(&self) -> Result<(), String> {
            Ok(())
        }
    }

    impl DeferredDetachWorkflow {
        async fn mark_deferred_state(&self, attachment_id: Uuid) -> Result<(), String> {
            let mut record = self
                .store
                .get_volume_attachment_v1(attachment_id)
                .await
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "attachment disappeared".to_owned())?;
            let generation = record.attachment.generation;
            record.attachment.state = self.deferred_state;
            record.attachment.generation = generation.saturating_add(1);
            self.store
                .update_volume_attachment_v1(generation, &record)
                .await
                .map_err(|error| error.to_string())?;
            Ok(())
        }
    }

    fn volume(project_id: &str, id: Uuid) -> Volume {
        Volume {
            id: VolumeId::from_uuid(id),
            project_id: project_id.to_owned(),
            name: "volume".to_owned(),
            description: String::new(),
            metadata: std::collections::BTreeMap::new(),
            availability_zone: None,
            size_bytes: 4096,
            volume_type: "lvm-thin".to_owned(),
            backend_id: "backend-a".to_owned(),
            execution_scope: StorageExecutionScope::Host("host-a".to_owned()),
            state: VolumeState::Available,
            generation: 1,
            operation_id: None,
            provider_reference: None,
        }
    }

    fn attachment_record(
        project_id: &str,
        volume_id: VolumeId,
        server_id: Uuid,
        id: Uuid,
        state: VolumeAttachmentState,
    ) -> o3k_store::VolumeAttachmentRecordV1 {
        o3k_store::VolumeAttachmentRecordV1 {
            attachment: VolumeAttachment {
                id: VolumeAttachmentId::from_uuid(id),
                project_id: project_id.to_owned(),
                volume_id,
                server_id,
                execution_scope: StorageExecutionScope::Host("host-a".to_owned()),
                access_mode: AttachmentAccessMode::ReadWrite,
                delete_on_termination: false,
                state,
                generation: 1,
                operation_id: None,
            },
            created_at: "now".to_owned(),
        }
    }

    async fn fixture() -> Result<
        (
            Arc<O3kStore>,
            Arc<FakeStorage>,
            Arc<FakeCompute>,
            Arc<TestAttachmentWorkflow>,
            Arc<ReleaserImpl>,
        ),
        Box<dyn std::error::Error>,
    > {
        let store = Arc::new(O3kStore::connect_sqlite_memory().await?);
        let provider = Arc::new(FakeStorage::default());
        let compute = Arc::new(FakeCompute::default());
        let workflow = Arc::new(TestAttachmentWorkflow {
            store: store.clone(),
            inner: StorageAttachmentWorkflow::new(
                store.clone(),
                provider.clone(),
                compute.clone(),
                Arc::new(AcceptFence),
            ),
            detach_classified_calls: AtomicUsize::new(0),
        });
        let releaser = Arc::new(ReleaserImpl {
            store: store.clone(),
            workflow: workflow.clone(),
        });
        Ok((store, provider, compute, workflow, releaser))
    }

    async fn attach_server_attachment(
        store: &Arc<O3kStore>,
        workflow: &Arc<TestAttachmentWorkflow>,
        project_id: &str,
        server_id: Uuid,
        volume_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<VolumeId, Box<dyn std::error::Error>> {
        let volume_id = VolumeId::from_uuid(volume_id);
        store
            .insert_volume(&VolumeRecord {
                volume: volume(project_id, volume_id.as_uuid()),
                created_at: "now".to_owned(),
            })
            .await?;
        store
            .insert_volume_attachment_v1(&attachment_record(
                project_id,
                volume_id,
                server_id,
                attachment_id,
                VolumeAttachmentState::Reserved,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: project_id.to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "attached".to_owned(),
                observed_state: "reserved".to_owned(),
                provider_id: None,
            })
            .await?;
        workflow.attach(attachment_id).await?;
        Ok(volume_id)
    }

    #[tokio::test]
    async fn server_delete_releases_attachments_once_and_leaves_others_untouched()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, compute, workflow, releaser) = fixture().await?;
        let server = Uuid::from_u128(90);
        let other_server = Uuid::from_u128(91);

        let owned = (Uuid::from_u128(80), Uuid::from_u128(81));
        let other = (Uuid::from_u128(82), Uuid::from_u128(83));
        let terminal = (Uuid::from_u128(84), Uuid::from_u128(85));

        for (volume_id, attachment_id) in [owned, other, terminal] {
            let volume_id = VolumeId::from_uuid(volume_id);
            store
                .insert_volume(&VolumeRecord {
                    volume: volume("project-a", volume_id.as_uuid()),
                    created_at: "now".to_owned(),
                })
                .await?;
            let state = if attachment_id == terminal.1 {
                VolumeAttachmentState::Deleted
            } else {
                VolumeAttachmentState::Reserved
            };
            let record = attachment_record(
                "project-a",
                volume_id,
                if attachment_id == other.1 {
                    other_server
                } else {
                    server
                },
                attachment_id,
                state,
            );
            store.insert_volume_attachment_v1(&record).await?;
            store
                .insert_resource(&ResourceRecord {
                    id: attachment_id,
                    kind: "native_volume_attachment".to_owned(),
                    project_id: "project-a".to_owned(),
                    generation: 1,
                    observed_generation: 1,
                    desired_state: "attached".to_owned(),
                    observed_state: "reserved".to_owned(),
                    provider_id: None,
                })
                .await?;
            if state == VolumeAttachmentState::Reserved {
                workflow.attach(attachment_id).await?;
            }
        }

        // Server delete: only this server's live attachment is released.
        releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;

        let owned_record = store
            .get_volume_attachment_v1(owned.1)
            .await?
            .expect("owned attachment");
        assert_eq!(
            owned_record.attachment.state,
            VolumeAttachmentState::Deleted
        );
        assert_eq!(
            store
                .get_volume(owned.0)
                .await?
                .expect("owned volume")
                .volume
                .state,
            VolumeState::Available
        );
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 1);
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 1);

        // Another server's attachment and the terminal record are untouched.
        let other_record = store
            .get_volume_attachment_v1(other.1)
            .await?
            .expect("other attachment");
        assert_eq!(
            other_record.attachment.state,
            VolumeAttachmentState::Attached
        );
        assert_eq!(
            store
                .get_volume(other.0)
                .await?
                .expect("other volume")
                .volume
                .state,
            VolumeState::InUse
        );

        // A replayed server delete finds no live attachment and double-detaches
        // nothing.
        releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 1);
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn server_delete_defers_unknown_detach_to_reconciliation()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, compute, workflow, _) = fixture().await?;
        let server = Uuid::from_u128(190);
        let deferred = (Uuid::from_u128(180), Uuid::from_u128(181));
        let releasable = (Uuid::from_u128(182), Uuid::from_u128(183));

        for (volume_id, attachment_id) in [deferred, releasable] {
            let volume_id = VolumeId::from_uuid(volume_id);
            store
                .insert_volume(&VolumeRecord {
                    volume: volume("project-a", volume_id.as_uuid()),
                    created_at: "now".to_owned(),
                })
                .await?;
            let record = attachment_record(
                "project-a",
                volume_id,
                server,
                attachment_id,
                VolumeAttachmentState::Reserved,
            );
            store.insert_volume_attachment_v1(&record).await?;
            store
                .insert_resource(&ResourceRecord {
                    id: attachment_id,
                    kind: "native_volume_attachment".to_owned(),
                    project_id: "project-a".to_owned(),
                    generation: 1,
                    observed_generation: 1,
                    desired_state: "attached".to_owned(),
                    observed_state: "reserved".to_owned(),
                    provider_id: None,
                })
                .await?;
            workflow.attach(attachment_id).await?;
        }

        let deferred_workflow = Arc::new(DeferredDetachWorkflow {
            store: store.clone(),
            inner: workflow,
            deferred_attachment: deferred.1,
            deferred_state: VolumeAttachmentState::Detaching,
        });
        let releaser = ReleaserImpl {
            store: store.clone(),
            workflow: deferred_workflow,
        };
        releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;

        assert_eq!(
            store
                .get_volume_attachment_v1(deferred.1)
                .await?
                .expect("deferred attachment")
                .attachment
                .state,
            VolumeAttachmentState::Detaching
        );
        assert_eq!(
            store
                .get_volume(deferred.0)
                .await?
                .expect("deferred volume")
                .volume
                .state,
            VolumeState::InUse
        );
        assert_eq!(
            store
                .get_volume_attachment_v1(releasable.1)
                .await?
                .expect("released attachment")
                .attachment
                .state,
            VolumeAttachmentState::Deleted
        );
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 1);
        Ok(())
    }
    #[tokio::test]
    async fn server_delete_retries_transient_pre_transition_detach_failure()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, compute, workflow, _) = fixture().await?;
        let server = Uuid::from_u128(290);
        let volume_id = attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            server,
            Uuid::from_u128(280),
            Uuid::from_u128(281),
        )
        .await?;
        let flaky = Arc::new(FlakyDetachWorkflow {
            inner: workflow,
            remaining_transient_failures: AtomicUsize::new(2),
            detach_calls: AtomicUsize::new(0),
        });
        let releaser = ReleaserImpl {
            store: store.clone(),
            workflow: flaky.clone(),
        };
        releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;

        assert_eq!(flaky.detach_calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            store
                .get_volume_attachment_v1(Uuid::from_u128(281))
                .await?
                .expect("attachment")
                .attachment
                .state,
            VolumeAttachmentState::Deleted
        );
        assert_eq!(
            store
                .get_volume(volume_id.as_uuid())
                .await?
                .expect("volume")
                .volume
                .state,
            VolumeState::Available
        );
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn server_delete_retry_exhaustion_preserves_attachment_and_volume()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, compute, workflow, _) = fixture().await?;
        let server = Uuid::from_u128(390);
        let volume_id = attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            server,
            Uuid::from_u128(380),
            Uuid::from_u128(381),
        )
        .await?;
        let flaky = Arc::new(FlakyDetachWorkflow {
            inner: workflow,
            remaining_transient_failures: AtomicUsize::new(100),
            detach_calls: AtomicUsize::new(0),
        });
        let releaser = ReleaserImpl {
            store: store.clone(),
            workflow: flaky.clone(),
        };
        let error = releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .expect_err("retry exhaustion must fail the delete request");
        assert!(error.to_string().contains("transient pre-transition"));
        assert_eq!(
            flaky.detach_calls.load(Ordering::SeqCst),
            usize::try_from(NATIVE_ATTACHMENT_RELEASE_MAX_ATTEMPTS)?
        );
        assert_eq!(
            store
                .get_volume_attachment_v1(Uuid::from_u128(381))
                .await?
                .expect("attachment")
                .attachment
                .state,
            VolumeAttachmentState::Attached
        );
        assert_eq!(
            store
                .get_volume(volume_id.as_uuid())
                .await?
                .expect("volume")
                .volume
                .state,
            VolumeState::InUse
        );
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn server_delete_deterministic_detach_failure_preserves_attachment_and_volume()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, compute, workflow, releaser) = fixture().await?;
        let server = Uuid::from_u128(490);
        let volume_id = attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            server,
            Uuid::from_u128(480),
            Uuid::from_u128(481),
        )
        .await?;
        provider.terminate_fail.store(true, Ordering::SeqCst);
        let error = releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .expect_err("deterministic detach failure must fail the delete request");
        assert!(error.to_string().contains("InvalidRequest"));
        assert_eq!(
            store
                .get_volume_attachment_v1(Uuid::from_u128(481))
                .await?
                .expect("attachment")
                .attachment
                .state,
            VolumeAttachmentState::Error
        );
        assert_eq!(
            store
                .get_volume(volume_id.as_uuid())
                .await?
                .expect("volume")
                .volume
                .state,
            VolumeState::InUse
        );
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn server_delete_defers_unknown_attachment_state_to_reconciliation()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, compute, workflow, _) = fixture().await?;
        let server = Uuid::from_u128(590);
        let volume_id = attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            server,
            Uuid::from_u128(580),
            Uuid::from_u128(581),
        )
        .await?;
        let deferred_workflow = Arc::new(DeferredDetachWorkflow {
            store: store.clone(),
            inner: workflow,
            deferred_attachment: Uuid::from_u128(581),
            deferred_state: VolumeAttachmentState::Unknown,
        });
        let releaser = ReleaserImpl {
            store: store.clone(),
            workflow: deferred_workflow,
        };
        releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;

        assert_eq!(
            store
                .get_volume_attachment_v1(Uuid::from_u128(581))
                .await?
                .expect("attachment")
                .attachment
                .state,
            VolumeAttachmentState::Unknown
        );
        assert_eq!(
            store
                .get_volume(volume_id.as_uuid())
                .await?
                .expect("volume")
                .volume
                .state,
            VolumeState::InUse
        );
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    struct RejectFence;

    #[async_trait]
    impl StorageControllerFence for RejectFence {
        async fn assert_current(
            &self,
            _controller_epoch: u64,
        ) -> Result<(), o3k_reconciler::storage_workflow::StorageWorkflowError> {
            Err(o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence)
        }
    }

    async fn seed_attachment_command(
        store: &O3kStore,
        attachment: &VolumeAttachment,
        action: StorageAction,
        controller_epoch: u64,
        command_state: AgentCommandState,
    ) -> Result<(String, Uuid, String), Box<dyn std::error::Error>> {
        let volume = store
            .get_volume(attachment.volume_id.as_uuid())
            .await?
            .ok_or("volume missing")?;
        let operation = match action {
            StorageAction::TerminateAttachment => "detach",
            StorageAction::PrepareAttachment => "attach",
            _ => return Err("unsupported attachment action".into()),
        };
        let intent = super::native_storage_intent(attachment, operation, controller_epoch)
            .map_err(std::io::Error::other)?;
        let operation_id = Uuid::new_v4();
        let command_id = Uuid::new_v4();
        let envelope = intent
            .envelope(action, command_id, operation_id, volume.volume.generation)
            .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
        let payload = serde_json::to_vec(&StorageCommandRecord {
            envelope: envelope.clone(),
            payload: intent.payload(volume.volume.generation),
        })?;
        store
            .insert_operation(&OperationRecord {
                id: operation_id,
                resource_id: attachment.id.as_uuid(),
                kind: if operation == "detach" {
                    "storage:detach".to_owned()
                } else {
                    "storage:attach".to_owned()
                },
                state: OperationState::Pending,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            })
            .await?;
        let pending = command_state == AgentCommandState::Pending;
        store
            .insert_agent_command(&AgentCommandRecord {
                command_id: command_id.to_string(),
                idempotency_key: intent.idempotency_key.clone(),
                operation_id,
                resource_id: attachment.id.as_uuid(),
                agent_id: intent.target_agent_id.clone(),
                agent_epoch: intent.target_agent_epoch.clone(),
                payload_fingerprint_sha256: envelope.canonical_payload_fingerprint,
                payload,
                state: command_state,
                accepted_sequence: if pending { 0 } else { 1 },
                last_sequence: if pending { 0 } else { 1 },
                provider_operation_id: None,
                provider_resource_id: None,
            })
            .await?;
        Ok((command_id.to_string(), operation_id, intent.idempotency_key))
    }

    fn block_device(attachment: &VolumeAttachment) -> BlockDeviceAttachment {
        BlockDeviceAttachment {
            volume_id: attachment.volume_id.to_string(),
            attachment_id: attachment.id.to_string(),
            driver_volume_type: "local".to_owned(),
            target_iqn: None,
            target_portal: None,
            target_lun: None,
            local_path: Some("/dev/fake".to_owned()),
            device_path: None,
            multipath: false,
            initiator: None,
            auth_method: None,
            auth_username: None,
            auth_password: None,
        }
    }

    async fn insert_recoverable_storage_command(
        store: &O3kStore,
        attachment: &VolumeAttachment,
        key: &str,
        envelope: o3k_domain::StorageCommandEnvelope,
        payload: Vec<u8>,
        payload_fingerprint_sha256: String,
        operation_kind: &str,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let operation_id = Uuid::new_v4();
        let command_id = Uuid::new_v4().to_string();
        store
            .insert_operation(&OperationRecord {
                id: operation_id,
                resource_id: attachment.id.as_uuid(),
                kind: operation_kind.to_owned(),
                state: OperationState::Pending,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            })
            .await?;
        store
            .insert_agent_command(&AgentCommandRecord {
                command_id: command_id.clone(),
                idempotency_key: key.to_owned(),
                operation_id,
                resource_id: attachment.id.as_uuid(),
                agent_id: envelope.target_agent_id,
                agent_epoch: envelope.target_agent_epoch,
                payload_fingerprint_sha256,
                payload,
                state: AgentCommandState::Pending,
                accepted_sequence: 0,
                last_sequence: 0,
                provider_operation_id: None,
                provider_resource_id: None,
            })
            .await?;
        Ok(command_id)
    }

    #[tokio::test]
    async fn server_delete_finalizes_deleted_attachment_with_recoverable_command()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, compute, _workflow, releaser) = fixture().await?;
        let server = Uuid::from_u128(7550);
        let attachment_id = Uuid::from_u128(7551);
        let volume_id = VolumeId::from_uuid(Uuid::from_u128(7552));
        let mut deleted_volume = volume("project-a", volume_id.as_uuid());
        deleted_volume.state = VolumeState::InUse;
        store
            .insert_volume(&VolumeRecord {
                volume: deleted_volume,
                created_at: "now".to_owned(),
            })
            .await?;
        store
            .insert_volume_attachment_v1(&attachment_record(
                "project-a",
                volume_id,
                server,
                attachment_id,
                VolumeAttachmentState::Deleted,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "attached".to_owned(),
                observed_state: "attached".to_owned(),
                provider_id: None,
            })
            .await?;
        let deleted = store
            .get_volume_attachment_v1(attachment_id)
            .await?
            .expect("attachment")
            .attachment;
        let (command_id, operation_id, _) = seed_attachment_command(
            &store,
            &deleted,
            StorageAction::TerminateAttachment,
            7,
            AgentCommandState::Running,
        )
        .await?;

        releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;

        assert_eq!(
            store.get_agent_command(&command_id).await?.state,
            AgentCommandState::Succeeded
        );
        assert_eq!(
            store.get_operation(operation_id).await?.state,
            OperationState::Succeeded
        );
        assert_eq!(
            store
                .get_volume(volume_id.as_uuid())
                .await?
                .expect("volume")
                .volume
                .state,
            VolumeState::Available
        );
        let resource = store.get_resource(attachment_id).await?;
        assert_eq!(resource.desired_state, "deleted");
        assert_eq!(resource.observed_state, "deleted");
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn detach_intent_rejects_corrupt_and_stray_recoverable_commands()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_reconciler::storage_workflow::StorageWorkflowError;

        // Corrupt/unparseable stored payload for this attachment must fail
        // closed instead of being skipped into a fresh detach command.
        let (store, provider, compute, workflow, _) = fixture().await?;
        let attachment_id = Uuid::from_u128(7601);
        attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            Uuid::from_u128(7610),
            Uuid::from_u128(7602),
            attachment_id,
        )
        .await?;
        let attached = store
            .get_volume_attachment_v1(attachment_id)
            .await?
            .expect("attachment")
            .attachment;
        let intent =
            super::native_storage_intent(&attached, "detach", 7).map_err(std::io::Error::other)?;
        let envelope = intent
            .envelope(
                StorageAction::TerminateAttachment,
                Uuid::new_v4(),
                Uuid::new_v4(),
                1,
            )
            .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
        insert_recoverable_storage_command(
            &store,
            &attached,
            "corrupt-detach-payload",
            envelope.clone(),
            b"{not-json".to_vec(),
            envelope.canonical_payload_fingerprint,
            "storage:detach",
        )
        .await?;
        let error = detach_intent_for(&*store, 7, attachment_id)
            .await
            .expect_err("corrupt payload must fail closed");
        assert!(matches!(error, StorageWorkflowError::InvalidIntent));
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store
                .get_volume_attachment_v1(attachment_id)
                .await?
                .expect("attachment")
                .attachment
                .state,
            VolumeAttachmentState::Attached
        );

        // A row stored under this resource id whose envelope names another
        // attachment is stray/corrupt and must also fail closed.
        let (store, provider, compute, workflow, _) = fixture().await?;
        let attachment_id = Uuid::from_u128(7701);
        attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            Uuid::from_u128(7710),
            Uuid::from_u128(7702),
            attachment_id,
        )
        .await?;
        let attached = store
            .get_volume_attachment_v1(attachment_id)
            .await?
            .expect("attachment")
            .attachment;
        let intent =
            super::native_storage_intent(&attached, "detach", 7).map_err(std::io::Error::other)?;
        let volume = store
            .get_volume(attached.volume_id.as_uuid())
            .await?
            .ok_or("volume missing")?;
        let mut envelope = intent
            .envelope(
                StorageAction::TerminateAttachment,
                Uuid::new_v4(),
                Uuid::new_v4(),
                volume.volume.generation,
            )
            .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
        envelope.resource_id = Uuid::from_u128(7799).to_string();
        let payload = serde_json::to_vec(&StorageCommandRecord {
            envelope: envelope.clone(),
            payload: intent.payload(volume.volume.generation),
        })?;
        insert_recoverable_storage_command(
            &store,
            &attached,
            "stray-detach-identity",
            envelope.clone(),
            payload,
            envelope.canonical_payload_fingerprint,
            "storage:detach",
        )
        .await?;
        let error = detach_intent_for(&*store, 7, attachment_id)
            .await
            .expect_err("stray identity must fail closed");
        assert!(matches!(error, StorageWorkflowError::IdempotencyConflict));
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn detach_classified_maps_workflow_failure_classes()
    -> Result<(), Box<dyn std::error::Error>> {
        // Deterministic provider rejection.
        let (store, provider, compute, workflow, _) = fixture().await?;
        let attachment_id = Uuid::from_u128(7001);
        attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            Uuid::from_u128(7010),
            Uuid::from_u128(7002),
            attachment_id,
        )
        .await?;
        provider.terminate_fail.store(true, Ordering::SeqCst);
        let failure = workflow
            .detach_classified(attachment_id)
            .await
            .expect_err("deterministic failure");
        assert_eq!(
            failure.class(),
            o3k_api::NativeAttachmentFailureClass::Deterministic
        );
        assert!(failure.message().contains("InvalidRequest"));
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 1);

        // Unknown provider outcome is in-flight, never retried.
        let (store, provider, compute, workflow, _) = fixture().await?;
        let attachment_id = Uuid::from_u128(7021);
        attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            Uuid::from_u128(7030),
            Uuid::from_u128(7022),
            attachment_id,
        )
        .await?;
        provider.terminate_unknown.store(true, Ordering::SeqCst);
        let failure = workflow
            .detach_classified(attachment_id)
            .await
            .expect_err("unknown outcome");
        assert_eq!(
            failure.class(),
            o3k_api::NativeAttachmentFailureClass::InFlightUnknown
        );
        assert!(failure.message().contains("UnknownOutcome"));
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 1);

        // A stale fence before the durable transition is retryable.
        let (store, provider, compute, workflow, _) = fixture().await?;
        let attachment_id = Uuid::from_u128(7041);
        attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            Uuid::from_u128(7050),
            Uuid::from_u128(7042),
            attachment_id,
        )
        .await?;
        let record = store
            .get_volume_attachment_v1(attachment_id)
            .await?
            .ok_or("attachment missing")?;
        let intent = super::native_storage_intent(&record.attachment, "detach", 7)
            .map_err(std::io::Error::other)?;
        let rejecting = StorageAttachmentWorkflow::new(
            store.clone(),
            provider.clone(),
            compute.clone(),
            Arc::new(RejectFence),
        );
        let failure = rejecting
            .detach_classified_once(intent)
            .await
            .expect_err("stale fence");
        assert_eq!(
            failure.class(),
            o3k_reconciler::storage_workflow::DetachFailureClass::RetryablePreTransition
        );
        let mapped = map_detach_failure(failure);
        assert_eq!(
            mapped.class(),
            o3k_api::NativeAttachmentFailureClass::RetryablePreTransition
        );
        assert!(mapped.message().contains("StaleControllerFence"));
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store
                .get_volume_attachment_v1(attachment_id)
                .await?
                .expect("attachment")
                .attachment
                .state,
            VolumeAttachmentState::Attached
        );
        Ok(())
    }

    #[tokio::test]
    async fn server_delete_defers_typed_inflight_unknown_without_retry()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, compute, workflow, releaser) = fixture().await?;
        let server = Uuid::from_u128(7110);
        let attachment_id = Uuid::from_u128(7101);
        let volume_id = attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            server,
            Uuid::from_u128(7102),
            attachment_id,
        )
        .await?;
        provider.terminate_unknown.store(true, Ordering::SeqCst);
        releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;

        assert_eq!(workflow.detach_classified_calls.load(Ordering::SeqCst), 1);
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            store
                .get_volume_attachment_v1(attachment_id)
                .await?
                .expect("attachment")
                .attachment
                .state,
            VolumeAttachmentState::Detaching
        );
        assert_eq!(
            store
                .get_volume(volume_id.as_uuid())
                .await?
                .expect("volume")
                .volume
                .state,
            VolumeState::InUse
        );
        assert!(!store.list_recoverable_agent_commands().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn server_delete_retry_resumes_pending_detach_after_generation_change()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, compute, workflow, _) = fixture().await?;
        let server = Uuid::from_u128(7210);
        let attachment_id = Uuid::from_u128(7201);
        let volume_id = attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            server,
            Uuid::from_u128(7202),
            attachment_id,
        )
        .await?;
        let attached = store
            .get_volume_attachment_v1(attachment_id)
            .await?
            .expect("attachment");
        // Simulate a partial detach: the command row was persisted under the
        // old generation-scoped key, and the durable Detaching transition
        // committed (bumping generation) before the caller saw a transient
        // failure.
        let (command_id, operation_id, old_key) = seed_attachment_command(
            &store,
            &attached.attachment,
            StorageAction::TerminateAttachment,
            7,
            AgentCommandState::Pending,
        )
        .await?;
        let mut detaching = attached.clone();
        detaching.attachment.state = VolumeAttachmentState::Detaching;
        detaching.attachment.generation = attached.attachment.generation + 1;
        store
            .update_volume_attachment_v1(attached.attachment.generation, &detaching)
            .await?;
        let new_key = format!(
            "native-detach:{}:{}",
            attachment_id, detaching.attachment.generation
        );

        let flaky = Arc::new(FlakyDetachWorkflow {
            inner: workflow,
            remaining_transient_failures: AtomicUsize::new(1),
            detach_calls: AtomicUsize::new(0),
        });
        let releaser = ReleaserImpl {
            store: store.clone(),
            workflow: flaky.clone(),
        };
        releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;

        assert_eq!(flaky.detach_calls.load(Ordering::SeqCst), 2);
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 1);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 1);
        let command = store.get_agent_command(&command_id).await?;
        assert_eq!(command.idempotency_key, old_key);
        assert_eq!(command.state, AgentCommandState::Succeeded);
        assert_eq!(
            store.get_operation(operation_id).await?.state,
            OperationState::Succeeded
        );
        assert!(matches!(
            store.get_agent_command_by_idempotency_key(&new_key).await,
            Err(o3k_store::StoreError::OperationNotFound)
        ));
        assert!(store.list_recoverable_agent_commands().await?.is_empty());
        assert_eq!(
            store
                .get_volume_attachment_v1(attachment_id)
                .await?
                .expect("attachment")
                .attachment
                .state,
            VolumeAttachmentState::Deleted
        );
        assert_eq!(
            store
                .get_volume(volume_id.as_uuid())
                .await?
                .expect("volume")
                .volume
                .state,
            VolumeState::Available
        );
        Ok(())
    }

    struct DeleteOnFirstAttemptWorkflow {
        store: Arc<O3kStore>,
        inner: Arc<TestAttachmentWorkflow>,
        failure_class: o3k_api::NativeAttachmentFailureClass,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl o3k_api::NativeAttachmentWorkflow for DeleteOnFirstAttemptWorkflow {
        async fn attach(&self, attachment_id: Uuid) -> Result<(), String> {
            self.inner.attach(attachment_id).await
        }

        async fn detach(&self, attachment_id: Uuid) -> Result<(), String> {
            self.inner.detach(attachment_id).await
        }

        async fn detach_classified(
            &self,
            attachment_id: Uuid,
        ) -> Result<(), o3k_api::NativeAttachmentFailure> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call == 1 {
                let record = self
                    .store
                    .get_volume_attachment_v1(attachment_id)
                    .await
                    .map_err(|error| {
                        o3k_api::NativeAttachmentFailure::deterministic(error.to_string())
                    })?
                    .ok_or_else(|| {
                        o3k_api::NativeAttachmentFailure::deterministic(
                            "attachment missing".to_owned(),
                        )
                    })?;
                let mut deleted = record.clone();
                deleted.attachment.state = VolumeAttachmentState::Deleted;
                deleted.attachment.generation = record.attachment.generation + 1;
                let volume_id = deleted.attachment.volume_id;
                self.store
                    .update_volume_attachment_v1(record.attachment.generation, &deleted)
                    .await
                    .map_err(|error| {
                        o3k_api::NativeAttachmentFailure::deterministic(error.to_string())
                    })?;
                if let Some(mut volume) =
                    self.store
                        .get_volume(volume_id.as_uuid())
                        .await
                        .map_err(|error| {
                            o3k_api::NativeAttachmentFailure::deterministic(error.to_string())
                        })?
                    && volume.volume.state != VolumeState::Available
                {
                    let generation = volume.volume.generation;
                    volume.volume.state = VolumeState::Available;
                    volume.volume.generation = generation + 1;
                    self.store
                        .update_volume(generation, &volume)
                        .await
                        .map_err(|error| {
                            o3k_api::NativeAttachmentFailure::deterministic(error.to_string())
                        })?;
                }
                return Err(o3k_api::NativeAttachmentFailure::new(
                    self.failure_class,
                    "concurrent completion deleted the attachment".to_owned(),
                ));
            }
            self.inner.detach_classified(attachment_id).await
        }

        async fn recover(&self) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn server_delete_treats_deleted_during_retry_as_idempotent_success()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, compute, workflow, _) = fixture().await?;
        let server = Uuid::from_u128(7310);
        let attachment_id = Uuid::from_u128(7301);
        let volume_id = attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            server,
            Uuid::from_u128(7302),
            attachment_id,
        )
        .await?;
        let racing = Arc::new(DeleteOnFirstAttemptWorkflow {
            store: store.clone(),
            inner: workflow,
            failure_class: o3k_api::NativeAttachmentFailureClass::RetryablePreTransition,
            calls: AtomicUsize::new(0),
        });
        let releaser = ReleaserImpl {
            store: store.clone(),
            workflow: racing.clone(),
        };
        releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;

        assert_eq!(racing.calls.load(Ordering::SeqCst), 2);
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store
                .get_volume_attachment_v1(attachment_id)
                .await?
                .expect("attachment")
                .attachment
                .state,
            VolumeAttachmentState::Deleted
        );
        assert_eq!(
            store
                .get_volume(volume_id.as_uuid())
                .await?
                .expect("volume")
                .volume
                .state,
            VolumeState::Available
        );
        Ok(())
    }

    #[tokio::test]
    async fn server_delete_treats_durable_deleted_as_success_after_deterministic_failure()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, compute, workflow, _) = fixture().await?;
        let server = Uuid::from_u128(7410);
        let attachment_id = Uuid::from_u128(7401);
        attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            server,
            Uuid::from_u128(7402),
            attachment_id,
        )
        .await?;
        let racing = Arc::new(DeleteOnFirstAttemptWorkflow {
            store: store.clone(),
            inner: workflow,
            failure_class: o3k_api::NativeAttachmentFailureClass::Deterministic,
            calls: AtomicUsize::new(0),
        });
        let releaser = ReleaserImpl {
            store: store.clone(),
            workflow: racing.clone(),
        };
        releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;

        assert_eq!(racing.calls.load(Ordering::SeqCst), 1);
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store
                .get_volume_attachment_v1(attachment_id)
                .await?
                .expect("attachment")
                .attachment
                .state,
            VolumeAttachmentState::Deleted
        );
        Ok(())
    }

    struct StateFailureWorkflow {
        store: Arc<O3kStore>,
        inner: Arc<TestAttachmentWorkflow>,
        attachment_id: Uuid,
        state: VolumeAttachmentState,
        failure_class: o3k_api::NativeAttachmentFailureClass,
    }

    #[async_trait]
    impl o3k_api::NativeAttachmentWorkflow for StateFailureWorkflow {
        async fn attach(&self, attachment_id: Uuid) -> Result<(), String> {
            self.inner.attach(attachment_id).await
        }

        async fn detach(&self, attachment_id: Uuid) -> Result<(), String> {
            self.inner.detach(attachment_id).await
        }

        async fn detach_classified(
            &self,
            attachment_id: Uuid,
        ) -> Result<(), o3k_api::NativeAttachmentFailure> {
            if attachment_id == self.attachment_id {
                let mut record = self
                    .store
                    .get_volume_attachment_v1(attachment_id)
                    .await
                    .map_err(|error| {
                        o3k_api::NativeAttachmentFailure::deterministic(error.to_string())
                    })?
                    .ok_or_else(|| {
                        o3k_api::NativeAttachmentFailure::deterministic(
                            "attachment missing".to_owned(),
                        )
                    })?;
                let generation = record.attachment.generation;
                record.attachment.state = self.state;
                record.attachment.generation = generation.checked_add(1).ok_or_else(|| {
                    o3k_api::NativeAttachmentFailure::deterministic(
                        "attachment generation overflow".to_owned(),
                    )
                })?;
                self.store
                    .update_volume_attachment_v1(generation, &record)
                    .await
                    .map_err(|error| {
                        o3k_api::NativeAttachmentFailure::deterministic(error.to_string())
                    })?;
                return Err(o3k_api::NativeAttachmentFailure::new(
                    self.failure_class,
                    "deterministic failure marker".to_owned(),
                ));
            }
            self.inner.detach_classified(attachment_id).await
        }

        async fn recover(&self) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn server_delete_fails_closed_on_deterministic_failure_for_detaching_or_unknown_attachment()
    -> Result<(), Box<dyn std::error::Error>> {
        for (index, state) in [
            VolumeAttachmentState::Detaching,
            VolumeAttachmentState::Unknown,
        ]
        .into_iter()
        .enumerate()
        {
            let (store, provider, compute, workflow, _) = fixture().await?;
            let server = Uuid::from_u128(7450 + index as u128);
            let attachment_id = Uuid::from_u128(7460 + index as u128);
            let volume_id = attach_server_attachment(
                &store,
                &workflow,
                "project-a",
                server,
                Uuid::from_u128(7470 + index as u128),
                attachment_id,
            )
            .await?;
            let failing = Arc::new(StateFailureWorkflow {
                store: store.clone(),
                inner: workflow,
                attachment_id,
                state,
                failure_class: o3k_api::NativeAttachmentFailureClass::Deterministic,
            });
            let releaser = ReleaserImpl {
                store: store.clone(),
                workflow: failing,
            };
            let error = releaser
                .release_server_volume_attachments("project-a", server)
                .await
                .expect_err("typed deterministic failure must fail closed");
            assert!(error.to_string().contains("deterministic failure marker"));
            assert_eq!(
                store
                    .get_volume_attachment_v1(attachment_id)
                    .await?
                    .expect("attachment")
                    .attachment
                    .state,
                state
            );
            assert_eq!(
                store
                    .get_volume(volume_id.as_uuid())
                    .await?
                    .expect("volume")
                    .volume
                    .state,
                VolumeState::InUse
            );
            assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 0);
            assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn server_delete_rejects_corrupt_recoverable_detach_for_deleted_and_detaching_attachments()
    -> Result<(), Box<dyn std::error::Error>> {
        for (index, state) in [
            VolumeAttachmentState::Deleted,
            VolumeAttachmentState::Detaching,
        ]
        .into_iter()
        .enumerate()
        {
            let (store, provider, compute, workflow, _) = fixture().await?;
            let server = Uuid::from_u128(7480 + index as u128);
            let attachment_id = Uuid::from_u128(7490 + index as u128);
            let volume_id = VolumeId::from_uuid(Uuid::from_u128(7500 + index as u128));
            let mut volume_record = volume("project-a", volume_id.as_uuid());
            volume_record.state = VolumeState::InUse;
            store
                .insert_volume(&VolumeRecord {
                    volume: volume_record,
                    created_at: "now".to_owned(),
                })
                .await?;
            store
                .insert_volume_attachment_v1(&attachment_record(
                    "project-a",
                    volume_id,
                    server,
                    attachment_id,
                    state,
                ))
                .await?;
            store
                .insert_resource(&ResourceRecord {
                    id: attachment_id,
                    kind: "native_volume_attachment".to_owned(),
                    project_id: "project-a".to_owned(),
                    generation: 1,
                    observed_generation: 1,
                    desired_state: "attached".to_owned(),
                    observed_state: "attached".to_owned(),
                    provider_id: None,
                })
                .await?;
            let attachment = store
                .get_volume_attachment_v1(attachment_id)
                .await?
                .expect("attachment")
                .attachment;
            let intent = super::native_storage_intent(&attachment, "detach", 7)
                .map_err(std::io::Error::other)?;
            let envelope = intent
                .envelope(
                    StorageAction::TerminateAttachment,
                    Uuid::new_v4(),
                    Uuid::new_v4(),
                    1,
                )
                .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
            let key = format!("corrupt-releaser-detach-{index}");
            let command_id = insert_recoverable_storage_command(
                &store,
                &attachment,
                &key,
                envelope.clone(),
                b"{not-json".to_vec(),
                envelope.canonical_payload_fingerprint,
                "storage:detach",
            )
            .await?;
            let releaser = ReleaserImpl {
                store: store.clone(),
                workflow,
            };
            let error = releaser
                .release_server_volume_attachments("project-a", server)
                .await
                .expect_err("corrupt recoverable row must fail closed");
            if state == VolumeAttachmentState::Deleted {
                assert!(error.to_string().contains("recoverable command"));
            } else {
                assert!(error.to_string().contains("InvalidIntent"));
            }
            assert_eq!(
                store
                    .get_volume_attachment_v1(attachment_id)
                    .await?
                    .expect("attachment")
                    .attachment
                    .state,
                state
            );
            assert_eq!(
                store
                    .get_volume(volume_id.as_uuid())
                    .await?
                    .expect("volume")
                    .volume
                    .state,
                VolumeState::InUse
            );
            assert_eq!(
                store.get_agent_command(&command_id).await?.state,
                AgentCommandState::Pending
            );
            assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 0);
            assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn native_storage_attachment_recover_processes_persisted_typed_commands()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(O3kStore::connect_sqlite_memory().await?);
        let provider = Arc::new(FakeStorage::default());
        let compute_provider = Arc::new(FakeComputeProvider::new());
        let root = tempfile::tempdir()?;
        let controller_epoch_value = ControllerEpoch::new("recovery-epoch");
        let controller_epoch = storage_intent_epoch(&controller_epoch_value);
        let fence = LocalStorageFence {
            coordination: store.clone(),
            controller_id: ControllerId::new("recovery-controller"),
            controller_epoch: controller_epoch_value,
            intent_epoch: controller_epoch,
            execution_lock_path: root.path().join("storage.execution.lock"),
            attempt: Arc::new(tokio::sync::Mutex::new(None)),
            quiescing: Arc::new(AtomicBool::new(false)),
            fencing_token: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            metrics: None,
        };
        let compute_store: Arc<dyn o3k_store::ComputeRepository> = store.clone();
        let compute_service = Arc::new(o3k_compute::ComputeService::new_for_test(
            compute_store,
            compute_provider.clone(),
        ));
        let provider_trait: Arc<dyn StorageProvider> = provider.clone();
        let workflow = StorageAttachmentWorkflow::new(
            store.clone(),
            provider_trait,
            Arc::new(LocalComputeAttachmentExecutor {
                compute: compute_service,
            }),
            Arc::new(fence),
        );
        let native = NativeStorageAttachmentWorkflow {
            store: store.clone(),
            controller_epoch,
            workflow,
        };

        // Deferred detach: command persisted as StorageCommandRecord, durable
        // attachment already Detaching, and storage/compute both observe no
        // attachment.
        let detach_server = Uuid::from_u128(7500);
        let detach_attachment_id = Uuid::from_u128(7501);
        let detach_volume_id = VolumeId::from_uuid(Uuid::from_u128(7502));
        let mut detach_volume = volume("project-a", detach_volume_id.as_uuid());
        detach_volume.state = VolumeState::InUse;
        store
            .insert_volume(&VolumeRecord {
                volume: detach_volume,
                created_at: "now".to_owned(),
            })
            .await?;
        store
            .insert_volume_attachment_v1(&attachment_record(
                "project-a",
                detach_volume_id,
                detach_server,
                detach_attachment_id,
                VolumeAttachmentState::Reserved,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: detach_attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "attached".to_owned(),
                observed_state: "attached".to_owned(),
                provider_id: None,
            })
            .await?;
        let detach_reserved = store
            .get_volume_attachment_v1(detach_attachment_id)
            .await?
            .expect("detach attachment");
        let mut detaching = detach_reserved.clone();
        detaching.attachment.state = VolumeAttachmentState::Detaching;
        detaching.attachment.generation = detach_reserved.attachment.generation + 1;
        let detach_attachment = store
            .update_volume_attachment_v1(detach_reserved.attachment.generation, &detaching)
            .await?
            .attachment;
        let (detach_command_id, detach_operation_id, _) = seed_attachment_command(
            &store,
            &detach_attachment,
            StorageAction::TerminateAttachment,
            controller_epoch,
            AgentCommandState::Running,
        )
        .await?;

        // Deferred attach: command persisted as StorageCommandRecord, durable
        // attachment Attaching, storage and compute both observe attachment.
        let attach_server = Uuid::from_u128(7510);
        let attach_attachment_id = Uuid::from_u128(7511);
        let attach_volume_id = VolumeId::from_uuid(Uuid::from_u128(7512));
        store
            .insert_volume(&VolumeRecord {
                volume: volume("project-a", attach_volume_id.as_uuid()),
                created_at: "now".to_owned(),
            })
            .await?;
        store
            .insert_volume_attachment_v1(&attachment_record(
                "project-a",
                attach_volume_id,
                attach_server,
                attach_attachment_id,
                VolumeAttachmentState::Reserved,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: attach_attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "attached".to_owned(),
                observed_state: "preparing".to_owned(),
                provider_id: None,
            })
            .await?;
        let attach_reserved = store
            .get_volume_attachment_v1(attach_attachment_id)
            .await?
            .expect("attach attachment");
        let mut attaching = attach_reserved.clone();
        attaching.attachment.state = VolumeAttachmentState::Attaching;
        attaching.attachment.generation = attach_reserved.attachment.generation + 1;
        let attach_attachment = store
            .update_volume_attachment_v1(attach_reserved.attachment.generation, &attaching)
            .await?
            .attachment;
        let (attach_command_id, attach_operation_id, _) = seed_attachment_command(
            &store,
            &attach_attachment,
            StorageAction::PrepareAttachment,
            controller_epoch,
            AgentCommandState::Running,
        )
        .await?;
        provider.mark_attached(attach_attachment_id);
        compute_provider
            .attach_block_device(attach_server, &block_device(&attach_attachment))
            .await?;

        native.recover().await.map_err(std::io::Error::other)?;

        assert_eq!(
            store.get_agent_command(&detach_command_id).await?.state,
            AgentCommandState::Succeeded
        );
        assert_eq!(
            store.get_operation(detach_operation_id).await?.state,
            OperationState::Succeeded
        );
        assert_eq!(
            store
                .get_volume_attachment_v1(detach_attachment_id)
                .await?
                .expect("detach attachment")
                .attachment
                .state,
            VolumeAttachmentState::Deleted
        );
        assert_eq!(
            store
                .get_volume(detach_volume_id.as_uuid())
                .await?
                .expect("detach volume")
                .volume
                .state,
            VolumeState::Available
        );
        assert_eq!(
            store.get_agent_command(&attach_command_id).await?.state,
            AgentCommandState::Succeeded
        );
        assert_eq!(
            store.get_operation(attach_operation_id).await?.state,
            OperationState::Succeeded
        );
        assert_eq!(
            store
                .get_volume_attachment_v1(attach_attachment_id)
                .await?
                .expect("attach attachment")
                .attachment
                .state,
            VolumeAttachmentState::Attached
        );
        assert_eq!(
            store
                .get_volume(attach_volume_id.as_uuid())
                .await?
                .expect("attach volume")
                .volume
                .state,
            VolumeState::InUse
        );
        assert!(store.list_recoverable_agent_commands().await?.is_empty());
        Ok(())
    }

    struct DeleteRowOnDetachWorkflow {
        store: Arc<O3kStore>,
        inner: Arc<TestAttachmentWorkflow>,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl o3k_api::NativeAttachmentWorkflow for DeleteRowOnDetachWorkflow {
        async fn attach(&self, attachment_id: Uuid) -> Result<(), String> {
            self.inner.attach(attachment_id).await
        }

        async fn detach(&self, attachment_id: Uuid) -> Result<(), String> {
            self.inner.detach(attachment_id).await
        }

        async fn detach_classified(
            &self,
            attachment_id: Uuid,
        ) -> Result<(), o3k_api::NativeAttachmentFailure> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(record) = self
                .store
                .get_volume_attachment_v1(attachment_id)
                .await
                .map_err(|error| {
                    o3k_api::NativeAttachmentFailure::deterministic(error.to_string())
                })?
            {
                self.store
                    .delete_volume_attachment_v1(&record.attachment.project_id, attachment_id)
                    .await
                    .map_err(|error| {
                        o3k_api::NativeAttachmentFailure::deterministic(error.to_string())
                    })?;
            }
            self.inner.detach_classified(attachment_id).await
        }

        async fn recover(&self) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn server_delete_treats_concurrently_deleted_row_as_idempotent_success()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, compute, workflow, _) = fixture().await?;
        let server = Uuid::from_u128(7610);
        let attachment_id = Uuid::from_u128(7601);
        attach_server_attachment(
            &store,
            &workflow,
            "project-a",
            server,
            Uuid::from_u128(7602),
            attachment_id,
        )
        .await?;
        let racing = Arc::new(DeleteRowOnDetachWorkflow {
            store: store.clone(),
            inner: workflow,
            calls: AtomicUsize::new(0),
        });
        let releaser = ReleaserImpl {
            store: store.clone(),
            workflow: racing.clone(),
        };
        releaser
            .release_server_volume_attachments("project-a", server)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;

        assert_eq!(racing.calls.load(Ordering::SeqCst), 1);
        assert!(
            store
                .get_volume_attachment_v1(attachment_id)
                .await?
                .is_none()
        );
        assert_eq!(compute.detach_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    async fn native_recovery_fixture_for_store(
        store: Arc<O3kStore>,
        root: tempfile::TempDir,
    ) -> Result<
        (
            Arc<O3kStore>,
            Arc<FakeStorage>,
            Arc<FakeComputeProvider>,
            NativeStorageAttachmentWorkflow,
            tempfile::TempDir,
        ),
        Box<dyn std::error::Error>,
    > {
        let provider = Arc::new(FakeStorage::default());
        let compute_provider = Arc::new(FakeComputeProvider::new());
        let controller_epoch_value = ControllerEpoch::new("pre-transition-recovery-epoch");
        let controller_epoch = storage_intent_epoch(&controller_epoch_value);
        let fence = LocalStorageFence {
            coordination: store.clone(),
            controller_id: ControllerId::new("pre-transition-recovery-controller"),
            controller_epoch: controller_epoch_value,
            intent_epoch: controller_epoch,
            execution_lock_path: root.path().join("storage.execution.lock"),
            attempt: Arc::new(tokio::sync::Mutex::new(None)),
            quiescing: Arc::new(AtomicBool::new(false)),
            fencing_token: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            metrics: None,
        };
        let compute_store: Arc<dyn o3k_store::ComputeRepository> = store.clone();
        let compute_service = Arc::new(o3k_compute::ComputeService::new_for_test(
            compute_store,
            compute_provider.clone(),
        ));
        let provider_trait: Arc<dyn StorageProvider> = provider.clone();
        let workflow = StorageAttachmentWorkflow::new(
            store.clone(),
            provider_trait,
            Arc::new(LocalComputeAttachmentExecutor {
                compute: compute_service,
            }),
            Arc::new(fence),
        );
        let native = NativeStorageAttachmentWorkflow {
            store: store.clone(),
            controller_epoch,
            workflow,
        };
        Ok((store, provider, compute_provider, native, root))
    }

    async fn native_recovery_fixture() -> Result<
        (
            Arc<O3kStore>,
            Arc<FakeStorage>,
            Arc<FakeComputeProvider>,
            NativeStorageAttachmentWorkflow,
            tempfile::TempDir,
        ),
        Box<dyn std::error::Error>,
    > {
        let store = Arc::new(O3kStore::connect_sqlite_memory().await?);
        let root = tempfile::tempdir()?;
        native_recovery_fixture_for_store(store, root).await
    }

    async fn native_recovery_file_fixture() -> Result<
        (
            Arc<O3kStore>,
            Arc<FakeStorage>,
            Arc<FakeComputeProvider>,
            NativeStorageAttachmentWorkflow,
            tempfile::TempDir,
        ),
        Box<dyn std::error::Error>,
    > {
        let root = tempfile::tempdir()?;
        let database_path = root.path().join("o3k.sqlite");
        let store = Arc::new(O3kStore::connect_sqlite_file(&database_path).await?);
        native_recovery_fixture_for_store(store, root).await
    }

    #[tokio::test]
    async fn native_storage_attachment_recover_converges_pre_transition_commands()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, _compute_provider, native, _root) = native_recovery_fixture().await?;

        // Pre-transition detach: command persisted as Pending before the
        // durable Attached -> Detaching transition; storage still observes
        // the attachment, so recovery must legally prepare Detaching and
        // execute the same command.
        let detach_server = Uuid::from_u128(7700);
        let detach_attachment_id = Uuid::from_u128(7701);
        let detach_volume_id = VolumeId::from_uuid(Uuid::from_u128(7702));
        let mut detach_volume = volume("project-a", detach_volume_id.as_uuid());
        detach_volume.state = VolumeState::InUse;
        store
            .insert_volume(&VolumeRecord {
                volume: detach_volume,
                created_at: "now".to_owned(),
            })
            .await?;
        store
            .insert_volume_attachment_v1(&attachment_record(
                "project-a",
                detach_volume_id,
                detach_server,
                detach_attachment_id,
                VolumeAttachmentState::Attached,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: detach_attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "attached".to_owned(),
                observed_state: "attached".to_owned(),
                provider_id: None,
            })
            .await?;
        let detach_attachment = store
            .get_volume_attachment_v1(detach_attachment_id)
            .await?
            .expect("detach attachment");
        let (detach_command_id, detach_operation_id, _) = seed_attachment_command(
            &store,
            &detach_attachment.attachment,
            StorageAction::TerminateAttachment,
            native.controller_epoch,
            AgentCommandState::Pending,
        )
        .await?;
        provider.mark_attached(detach_attachment_id);

        // Pre-transition attach: command persisted as Pending while the
        // durable attachment is still Reserved; storage/compute observe no
        // attachment, so recovery must legally prepare Reserved -> Preparing
        // before executing the same command.
        let attach_server = Uuid::from_u128(7710);
        let attach_attachment_id = Uuid::from_u128(7711);
        let attach_volume_id = VolumeId::from_uuid(Uuid::from_u128(7712));
        store
            .insert_volume(&VolumeRecord {
                volume: volume("project-a", attach_volume_id.as_uuid()),
                created_at: "now".to_owned(),
            })
            .await?;
        store
            .insert_volume_attachment_v1(&attachment_record(
                "project-a",
                attach_volume_id,
                attach_server,
                attach_attachment_id,
                VolumeAttachmentState::Reserved,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: attach_attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "attached".to_owned(),
                observed_state: "reserved".to_owned(),
                provider_id: None,
            })
            .await?;
        let attach_attachment = store
            .get_volume_attachment_v1(attach_attachment_id)
            .await?
            .expect("attach attachment");
        let (attach_command_id, attach_operation_id, _) = seed_attachment_command(
            &store,
            &attach_attachment.attachment,
            StorageAction::PrepareAttachment,
            native.controller_epoch,
            AgentCommandState::Pending,
        )
        .await?;

        native.recover().await.map_err(std::io::Error::other)?;

        assert_eq!(
            store.get_agent_command(&detach_command_id).await?.state,
            AgentCommandState::Succeeded
        );
        assert_eq!(
            store.get_operation(detach_operation_id).await?.state,
            OperationState::Succeeded
        );
        assert_eq!(
            store
                .get_volume_attachment_v1(detach_attachment_id)
                .await?
                .expect("detach attachment")
                .attachment
                .state,
            VolumeAttachmentState::Deleted
        );
        assert_eq!(
            store
                .get_volume(detach_volume_id.as_uuid())
                .await?
                .expect("detach volume")
                .volume
                .state,
            VolumeState::Available
        );
        assert_eq!(
            store.get_agent_command(&attach_command_id).await?.state,
            AgentCommandState::Succeeded
        );
        assert_eq!(
            store.get_operation(attach_operation_id).await?.state,
            OperationState::Succeeded
        );
        assert_eq!(
            store
                .get_volume_attachment_v1(attach_attachment_id)
                .await?
                .expect("attach attachment")
                .attachment
                .state,
            VolumeAttachmentState::Attached
        );
        assert_eq!(
            store
                .get_volume(attach_volume_id.as_uuid())
                .await?
                .expect("attach volume")
                .volume
                .state,
            VolumeState::InUse
        );
        assert!(store.list_recoverable_agent_commands().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn native_storage_detach_finalizes_deleted_attachment_with_nonterminal_command()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, _compute_provider, native, _root) = native_recovery_fixture().await?;
        let server = Uuid::from_u128(7800);
        let attachment_id = Uuid::from_u128(7801);
        let volume_id = VolumeId::from_uuid(Uuid::from_u128(7802));
        let mut deleted_volume = volume("project-a", volume_id.as_uuid());
        deleted_volume.state = VolumeState::InUse;
        store
            .insert_volume(&VolumeRecord {
                volume: deleted_volume,
                created_at: "now".to_owned(),
            })
            .await?;
        store
            .insert_volume_attachment_v1(&attachment_record(
                "project-a",
                volume_id,
                server,
                attachment_id,
                VolumeAttachmentState::Deleted,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "attached".to_owned(),
                observed_state: "attached".to_owned(),
                provider_id: None,
            })
            .await?;
        let deleted = store
            .get_volume_attachment_v1(attachment_id)
            .await?
            .expect("attachment")
            .attachment;
        let (command_id, operation_id, _) = seed_attachment_command(
            &store,
            &deleted,
            StorageAction::TerminateAttachment,
            native.controller_epoch,
            AgentCommandState::Running,
        )
        .await?;
        assert_eq!(
            store.get_operation(operation_id).await?.state,
            OperationState::Pending
        );

        native
            .detach_classified(attachment_id)
            .await
            .map_err(|failure| std::io::Error::other(failure.into_message()))?;

        assert_eq!(
            store.get_agent_command(&command_id).await?.state,
            AgentCommandState::Succeeded
        );
        assert_eq!(
            store.get_operation(operation_id).await?.state,
            OperationState::Succeeded
        );
        assert_eq!(
            store
                .get_volume(volume_id.as_uuid())
                .await?
                .expect("volume")
                .volume
                .state,
            VolumeState::Available
        );
        let resource = store.get_resource(attachment_id).await?;
        assert_eq!(resource.desired_state, "deleted");
        assert_eq!(resource.observed_state, "deleted");
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        assert!(store.list_recoverable_agent_commands().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn native_storage_detach_rejects_corrupt_deleted_attachment_command()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, _compute_provider, native, _root) = native_recovery_fixture().await?;
        let server = Uuid::from_u128(7810);
        let attachment_id = Uuid::from_u128(7811);
        let volume_id = VolumeId::from_uuid(Uuid::from_u128(7812));
        let mut deleted_volume = volume("project-a", volume_id.as_uuid());
        deleted_volume.state = VolumeState::InUse;
        store
            .insert_volume(&VolumeRecord {
                volume: deleted_volume,
                created_at: "now".to_owned(),
            })
            .await?;
        store
            .insert_volume_attachment_v1(&attachment_record(
                "project-a",
                volume_id,
                server,
                attachment_id,
                VolumeAttachmentState::Deleted,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "deleted".to_owned(),
                observed_state: "deleted".to_owned(),
                provider_id: None,
            })
            .await?;
        let deleted = store
            .get_volume_attachment_v1(attachment_id)
            .await?
            .expect("attachment")
            .attachment;
        let intent = super::native_storage_intent(&deleted, "detach", native.controller_epoch)
            .map_err(std::io::Error::other)?;
        let envelope = intent
            .envelope(
                StorageAction::TerminateAttachment,
                Uuid::new_v4(),
                Uuid::new_v4(),
                1,
            )
            .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
        let command_id = insert_recoverable_storage_command(
            &store,
            &deleted,
            "corrupt-deleted-detach",
            envelope.clone(),
            b"{not-json".to_vec(),
            envelope.canonical_payload_fingerprint,
            "storage:detach",
        )
        .await?;

        let failure = native
            .detach_classified(attachment_id)
            .await
            .expect_err("corrupt recoverable command must fail closed");
        assert_eq!(
            failure.class(),
            o3k_api::NativeAttachmentFailureClass::Deterministic
        );
        assert!(failure.message().contains("InvalidIntent"));
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.get_agent_command(&command_id).await?.state,
            AgentCommandState::Pending
        );
        Ok(())
    }

    #[tokio::test]
    async fn native_storage_recover_surfaces_undecodable_command_payload()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, _compute_provider, native, _root) = native_recovery_fixture().await?;
        let server = Uuid::from_u128(7820);
        let attachment_id = Uuid::from_u128(7821);
        let volume_id = VolumeId::from_uuid(Uuid::from_u128(7822));
        store
            .insert_volume(&VolumeRecord {
                volume: volume("project-a", volume_id.as_uuid()),
                created_at: "now".to_owned(),
            })
            .await?;
        store
            .insert_volume_attachment_v1(&attachment_record(
                "project-a",
                volume_id,
                server,
                attachment_id,
                VolumeAttachmentState::Reserved,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "attached".to_owned(),
                observed_state: "reserved".to_owned(),
                provider_id: None,
            })
            .await?;
        let attachment = store
            .get_volume_attachment_v1(attachment_id)
            .await?
            .expect("attachment")
            .attachment;
        let intent = super::native_storage_intent(&attachment, "attach", native.controller_epoch)
            .map_err(std::io::Error::other)?;
        let envelope = intent
            .envelope(
                StorageAction::PrepareAttachment,
                Uuid::new_v4(),
                Uuid::new_v4(),
                1,
            )
            .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
        let command_id = insert_recoverable_storage_command(
            &store,
            &attachment,
            "corrupt-recover-payload",
            envelope.clone(),
            b"{not-json".to_vec(),
            envelope.canonical_payload_fingerprint,
            "storage:attach",
        )
        .await?;

        let error = native
            .recover()
            .await
            .expect_err("undecodable recoverable payload must surface");
        assert!(error.contains("invalid stored payload"));
        assert!(error.contains("InvalidIntent"));
        assert_eq!(
            store.get_agent_command(&command_id).await?.state,
            AgentCommandState::Pending
        );
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn native_storage_recover_cleans_stale_deleted_projection_without_commands()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, provider, _compute_provider, native, _root) = native_recovery_fixture().await?;
        let server = Uuid::from_u128(7830);
        let attachment_id = Uuid::from_u128(7831);
        let volume_id = VolumeId::from_uuid(Uuid::from_u128(7832));
        store
            .insert_volume_attachment_v1(&attachment_record(
                "project-a",
                volume_id,
                server,
                attachment_id,
                VolumeAttachmentState::Deleted,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "attached".to_owned(),
                observed_state: "reserved".to_owned(),
                provider_id: None,
            })
            .await?;
        assert!(store.list_recoverable_agent_commands().await?.is_empty());

        native.recover().await.map_err(std::io::Error::other)?;

        let resource = store.get_resource(attachment_id).await?;
        assert_eq!(resource.desired_state, "deleted");
        assert_eq!(resource.observed_state, "deleted");
        assert_eq!(resource.provider_id, None);
        assert_eq!(resource.generation, 2);
        assert_eq!(resource.observed_generation, 2);
        assert_eq!(provider.terminate_calls.load(Ordering::SeqCst), 0);
        Ok(())
    }
    #[tokio::test]
    async fn native_storage_recover_continues_then_cleans_after_command_lookup_error()
    -> Result<(), Box<dyn std::error::Error>> {
        use sqlx::Connection as _;

        let (store, _provider, _compute_provider, native, root) =
            native_recovery_file_fixture().await?;
        let database_path = root.path().join("o3k.sqlite");

        // Corrupt canonical attachment for one recoverable command so its
        // per-command lookup returns StoreError::Corrupt.
        let corrupt_attachment_id = Uuid::from_u128(7840);
        let corrupt_volume_id = VolumeId::from_uuid(Uuid::from_u128(7841));
        store
            .insert_volume_attachment_v1(&attachment_record(
                "project-a",
                corrupt_volume_id,
                Uuid::from_u128(7842),
                corrupt_attachment_id,
                VolumeAttachmentState::Reserved,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: corrupt_attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "attached".to_owned(),
                observed_state: "reserved".to_owned(),
                provider_id: None,
            })
            .await?;
        let corrupt_attachment = store
            .get_volume_attachment_v1(corrupt_attachment_id)
            .await?
            .expect("corrupt attachment")
            .attachment;
        let corrupt_intent =
            super::native_storage_intent(&corrupt_attachment, "attach", native.controller_epoch)
                .map_err(std::io::Error::other)?;
        let corrupt_envelope = corrupt_intent
            .envelope(
                StorageAction::PrepareAttachment,
                Uuid::new_v4(),
                Uuid::new_v4(),
                1,
            )
            .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
        let corrupt_payload = serde_json::to_vec(&StorageCommandRecord {
            envelope: corrupt_envelope.clone(),
            payload: corrupt_intent.payload(1),
        })?;
        let corrupt_command_id = insert_recoverable_storage_command(
            &store,
            &corrupt_attachment,
            "corrupt-attachment-lookup",
            corrupt_envelope.clone(),
            corrupt_payload,
            corrupt_envelope.canonical_payload_fingerprint,
            "storage:attach",
        )
        .await?;
        let mut connection =
            sqlx::SqliteConnection::connect(&format!("sqlite://{}", database_path.display()))
                .await?;
        sqlx::query("UPDATE native_volume_attachments SET payload = ? WHERE id = ?")
            .bind("{not-json")
            .bind(corrupt_attachment_id.to_string())
            .execute(&mut connection)
            .await?;
        drop(connection);

        // A second recoverable command must still converge after the lookup
        // error above, even before projection cleanup runs.
        let recoverable_attachment_id = Uuid::from_u128(7850);
        let recoverable_volume_id = VolumeId::from_uuid(Uuid::from_u128(7851));
        let mut recoverable_volume = volume("project-a", recoverable_volume_id.as_uuid());
        recoverable_volume.state = VolumeState::InUse;
        store
            .insert_volume(&VolumeRecord {
                volume: recoverable_volume,
                created_at: "now".to_owned(),
            })
            .await?;
        store
            .insert_volume_attachment_v1(&attachment_record(
                "project-a",
                recoverable_volume_id,
                Uuid::from_u128(7852),
                recoverable_attachment_id,
                VolumeAttachmentState::Deleted,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: recoverable_attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "attached".to_owned(),
                observed_state: "attached".to_owned(),
                provider_id: None,
            })
            .await?;
        let recoverable_attachment = store
            .get_volume_attachment_v1(recoverable_attachment_id)
            .await?
            .expect("recoverable attachment");
        let (recoverable_command_id, _, _) = seed_attachment_command(
            &store,
            &recoverable_attachment.attachment,
            StorageAction::TerminateAttachment,
            native.controller_epoch,
            AgentCommandState::Running,
        )
        .await?;

        // A third Deleted attachment has only a stale projection and no
        // command, proving cleanup still runs in the same recover pass.
        let cleanup_attachment_id = Uuid::from_u128(7860);
        let cleanup_volume_id = VolumeId::from_uuid(Uuid::from_u128(7861));
        store
            .insert_volume_attachment_v1(&attachment_record(
                "project-a",
                cleanup_volume_id,
                Uuid::from_u128(7862),
                cleanup_attachment_id,
                VolumeAttachmentState::Deleted,
            ))
            .await?;
        store
            .insert_resource(&ResourceRecord {
                id: cleanup_attachment_id,
                kind: "native_volume_attachment".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "attached".to_owned(),
                observed_state: "reserved".to_owned(),
                provider_id: None,
            })
            .await?;

        let error = native
            .recover()
            .await
            .expect_err("corrupt per-command lookup must surface in the result");
        assert!(error.contains(&corrupt_command_id));
        assert!(error.contains("attachment lookup failed"));
        assert_eq!(
            store.get_agent_command(&corrupt_command_id).await?.state,
            AgentCommandState::Pending
        );
        assert_eq!(
            store
                .get_agent_command(&recoverable_command_id)
                .await?
                .state,
            AgentCommandState::Succeeded
        );
        let recoverable_resource = store.get_resource(recoverable_attachment_id).await?;
        assert_eq!(recoverable_resource.desired_state, "deleted");
        assert_eq!(recoverable_resource.observed_state, "deleted");
        let cleanup_resource = store.get_resource(cleanup_attachment_id).await?;
        assert_eq!(cleanup_resource.desired_state, "deleted");
        assert_eq!(cleanup_resource.observed_state, "deleted");
        assert_eq!(cleanup_resource.generation, 2);
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
mod wire_recovery_tests {
    use super::RemoteStorageProvider;
    use async_trait::async_trait;
    use o3k_controller_protocol::storage::{
        ExecuteResponse, StorageCommand,
        storage_executor_server::{StorageExecutor, StorageExecutorServer},
    };
    use o3k_domain::StorageObservation as DomainObservation;
    use o3k_domain::{
        StorageAction, StorageCommandEnvelope, StorageErrorCategory, StorageOperationState,
    };
    use o3k_reconciler::native_volume_workflow::NativeVolumeWorkflow;
    use o3k_reconciler::storage_volume_workflow::StorageVolumeIntent;
    use o3k_store::AgentCommandRepository;
    use o3k_store::OperationRepository;
    use o3k_store::ResourceRepository;
    use o3k_store::{BootstrapRepository, O3kStore, StorageRepository};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
    use tonic::{Request, Response, Status};
    use uuid::Uuid;

    /// Scripted executor reproducing the campaign cycle-8 sequence: the first
    /// inspect finds the volume, the delete removes it, and every later
    /// inspect reports decisive NotFound (the wire shape the controller must
    /// converge on).
    #[derive(Default)]
    struct ScriptedExecutor {
        inspect_calls: AtomicUsize,
        volume_resource_id: String,
    }

    #[tonic::async_trait]
    impl StorageExecutor for ScriptedExecutor {
        async fn execute(
            &self,
            request: Request<StorageCommand>,
        ) -> Result<Response<ExecuteResponse>, Status> {
            let command = request.into_inner();
            let envelope: StorageCommandEnvelope =
                serde_json::from_slice(&command.envelope_json)
                    .map_err(|_| Status::internal("envelope decode failed"))?;
            let observation = match envelope.action {
                StorageAction::InspectVolume => {
                    if self.inspect_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        DomainObservation {
                            operation_state: StorageOperationState::Succeeded,
                            provider_resource_id: Some(self.volume_resource_id.clone()),
                            resource_state: "available".to_owned(),
                            error_category: None,
                            redacted_message: None,
                            ..wire_base(&envelope)
                        }
                    } else {
                        DomainObservation {
                            operation_state: StorageOperationState::Failed,
                            provider_resource_id: None,
                            resource_state: "unknown".to_owned(),
                            error_category: Some(StorageErrorCategory::NotFound),
                            redacted_message: Some("storage resource was not found".to_owned()),
                            ..wire_base(&envelope)
                        }
                    }
                }
                StorageAction::DeleteVolume => DomainObservation {
                    operation_state: StorageOperationState::Succeeded,
                    provider_resource_id: Some(self.volume_resource_id.clone()),
                    resource_state: "available".to_owned(),
                    error_category: None,
                    redacted_message: None,
                    ..wire_base(&envelope)
                },
                other => {
                    return Err(Status::unimplemented(format!("action {other:?}")));
                }
            };
            let bytes = serde_json::to_vec(&observation)
                .map_err(|_| Status::internal("observation encode failed"))?;
            Ok(Response::new(ExecuteResponse {
                observation: Some(o3k_controller_protocol::storage::StorageObservation {
                    observation_json: bytes,
                }),
                error: String::new(),
            }))
        }
    }

    fn wire_base(envelope: &StorageCommandEnvelope) -> DomainObservation {
        DomainObservation {
            agent_id: envelope.target_agent_id.clone(),
            agent_epoch: envelope.target_agent_epoch.clone(),
            resource_id: envelope.resource_id.clone(),
            provider_resource_id: None,
            operation_id: envelope.operation_id,
            resource_generation: envelope.resource_generation,
            observation_sequence: 2,
            observed_at: "2026-11-29T00:00:00Z".to_owned(),
            operation_state: StorageOperationState::Succeeded,
            resource_state: "unknown".to_owned(),
            error_category: None,
            redacted_message: None,
            device_path: None,
        }
    }

    struct AcceptFence;

    #[async_trait]
    impl o3k_reconciler::storage_workflow::StorageControllerFence for AcceptFence {
        async fn assert_current(
            &self,
            controller_epoch: u64,
        ) -> Result<(), o3k_reconciler::storage_workflow::StorageWorkflowError> {
            (controller_epoch > 0)
                .then_some(())
                .ok_or(o3k_reconciler::storage_workflow::StorageWorkflowError::StaleControllerFence)
        }
    }

    fn fixtures() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/o3k-compute-agent/tests/fixtures")
    }

    async fn start_scripted_executor(volume_resource_id: String) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        drop(listener);
        let identity = Identity::from_pem(
            std::fs::read(fixtures().join("server-chain.pem")).expect("server cert"),
            std::fs::read(fixtures().join("server-key.pem")).expect("server key"),
        );
        let client_ca =
            Certificate::from_pem(std::fs::read(fixtures().join("ca.pem")).expect("ca"));
        let tls = ServerTlsConfig::new()
            .identity(identity)
            .client_ca_root(client_ca)
            .client_auth_optional(true);
        tokio::spawn(async move {
            let _ = Server::builder()
                .tls_config(tls)
                .expect("server tls config")
                .add_service(StorageExecutorServer::new(ScriptedExecutor {
                    inspect_calls: AtomicUsize::new(0),
                    volume_resource_id,
                }))
                .serve(address)
                .await;
        });
        format!("https://{address}")
    }

    fn remote_provider(endpoint: String) -> RemoteStorageProvider {
        RemoteStorageProvider {
            endpoint,
            ca: std::fs::read(fixtures().join("ca.pem")).expect("ca"),
            cert: std::fs::read(fixtures().join("agent.pem")).expect("agent cert"),
            key: std::fs::read(fixtures().join("agent-key.pem")).expect("agent key"),
            expected_server_name: "o3k-control-plane".to_owned(),
            agent_id: "agent-a".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            controller_epoch: 1,
            fencing_token: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        }
    }

    async fn seeded_store(volume_id: Uuid) -> Arc<O3kStore> {
        let store = Arc::new(O3kStore::connect_sqlite_memory().await.expect("store"));
        store
            .upsert_bootstrap_state(&o3k_store::BootstrapStateRecord {
                state_id: "default".to_owned(),
                generation: 1,
                phase: "ready".to_owned(),
                cloud_identity_id: "cloud".to_owned(),
                cloud_profile_id: "ea".to_owned(),
                enrolled_agents: r#"{"agent-a":"fp"}"#.to_owned(),
                enrolled_agent_epochs: r#"{"agent-a":"epoch-1"}"#.to_owned(),
                revoked_agents: "{}".to_owned(),
                updated_at: "now".to_owned(),
            })
            .await
            .expect("bootstrap");
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: volume_id,
                kind: "volume".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 3,
                observed_generation: 3,
                desired_state: "requested".to_owned(),
                observed_state: "available".to_owned(),
                provider_id: None,
            })
            .await
            .expect("resource projection");
        store
            .insert_volume(&o3k_store::VolumeRecord {
                volume: o3k_domain::Volume {
                    id: o3k_domain::VolumeId::from_uuid(volume_id),
                    project_id: "project-a".to_owned(),
                    name: "volume".to_owned(),
                    description: String::new(),
                    metadata: std::collections::BTreeMap::new(),
                    availability_zone: None,
                    size_bytes: 4096,
                    volume_type: "lvm".to_owned(),
                    backend_id: "local".to_owned(),
                    execution_scope: o3k_domain::StorageExecutionScope::Host("agent-a".to_owned()),
                    state: o3k_domain::VolumeState::Available,
                    generation: 3,
                    operation_id: None,
                    provider_reference: Some(o3k_domain::StorageProviderReference {
                        provider: "lvm".to_owned(),
                        resource_id: format!("o3k-v-{}", volume_id.simple()),
                    }),
                },
                created_at: "now".to_owned(),
            })
            .await
            .expect("volume");
        store
    }

    fn delete_intent(volume_id: Uuid, generation: u64) -> StorageVolumeIntent {
        StorageVolumeIntent {
            volume_id: o3k_domain::VolumeId::from_uuid(volume_id),
            project_id: "project-a".to_owned(),
            size_bytes: 4096,
            generation,
            controller_epoch: 1,
            target_agent_id: "agent-a".to_owned(),
            target_agent_epoch: "epoch-1".to_owned(),
            idempotency_key: format!("volume-delete-{volume_id}-{generation}"),
            trace_id: "wire-recovery-test".to_owned(),
            deadline: o3k_storage::storage_command_deadline(
                std::time::SystemTime::now(),
                o3k_storage::STORAGE_COMMAND_DEADLINE,
            )
            .expect("deadline renders"),
        }
    }

    #[tokio::test]
    async fn wire_delete_converges_and_recovers_when_the_executor_confirms_absence() {
        // Feature unification can leave rustls without a process-level
        // provider in test builds; select the same one the daemons use.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let volume_id = Uuid::new_v4();
        let store = seeded_store(volume_id).await;
        let endpoint = start_scripted_executor(format!("o3k-v-{}", volume_id.simple())).await;
        // Wait for the scripted executor to accept connections.
        let mut connected = false;
        for _ in 0..50 {
            if std::net::TcpStream::connect(endpoint.trim_start_matches("https://")).is_ok() {
                connected = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(connected, "scripted executor did not start");
        let provider = Arc::new(remote_provider(endpoint));
        let workflow = NativeVolumeWorkflow::new(store.clone(), provider, Arc::new(AcceptFence));

        // Leg 1 — a delete whose post-delete confirm observes decisive
        // NotFound converges in one pass: operation and command Succeeded,
        // the volume row leaves deleting.
        workflow
            .delete(delete_intent(volume_id, 4))
            .await
            .expect("delete converges when the executor confirms absence");
        let volume = store
            .get_volume(volume_id)
            .await
            .expect("volume read")
            .expect("volume present");
        assert_eq!(volume.volume.state, o3k_domain::VolumeState::Deleted);
        let record = store
            .list_recoverable_agent_commands()
            .await
            .expect("recoverable listing");
        assert!(
            record.is_empty(),
            "a converged delete leaves no recoverable command behind: {record:?}"
        );

        // Leg 2 — a delete command stranded in UnknownOutcome (the campaign
        // state) converges through the recovery pass against the same
        // absence-confirmed executor.
        let stranded_id = Uuid::new_v4();
        let stranded_store = seeded_store(stranded_id).await;
        let stranded_endpoint =
            start_scripted_executor(format!("o3k-v-{}", stranded_id.simple())).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let stranded_provider = Arc::new(remote_provider(stranded_endpoint));
        let stranded_workflow = NativeVolumeWorkflow::new(
            stranded_store.clone(),
            stranded_provider,
            Arc::new(AcceptFence),
        );
        let stranded_intent = delete_intent(stranded_id, 4);
        let envelope = stranded_intent
            .envelope(StorageAction::DeleteVolume)
            .expect("envelope");
        let operation_id = envelope.operation_id;
        stranded_store
            .insert_operation(&o3k_store::OperationRecord {
                id: operation_id,
                resource_id: stranded_id,
                kind: "storage:volume".to_owned(),
                state: o3k_store::OperationState::UnknownOutcome,
                provider_operation_id: None,
                error_category: Some("unknown_outcome".to_owned()),
                error_message: Some("observe before retry".to_owned()),
            })
            .await
            .expect("operation");
        let fingerprint = envelope.canonical_payload_fingerprint.clone();
        let payload = serde_json::to_vec(&o3k_domain::StorageCommandRecord {
            envelope: envelope.clone(),
            payload: stranded_intent.payload(),
        })
        .expect("record");
        stranded_store
            .insert_agent_command(&o3k_store::AgentCommandRecord {
                command_id: envelope.command_id.to_string(),
                idempotency_key: envelope.idempotency_key.clone(),
                operation_id,
                resource_id: stranded_id,
                agent_id: "agent-a".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                payload_fingerprint_sha256: fingerprint,
                payload,
                state: o3k_store::AgentCommandState::UnknownOutcome,
                accepted_sequence: 1,
                last_sequence: 1,
                provider_operation_id: None,
                provider_resource_id: None,
            })
            .await
            .expect("command");
        // The stranded volume sits in deleting, as the campaign observed.
        let mut deleting = stranded_store
            .get_volume(stranded_id)
            .await
            .expect("volume read")
            .expect("volume present");
        deleting.volume.state = o3k_domain::VolumeState::Deleting;
        stranded_store
            .update_volume(deleting.volume.generation, &deleting)
            .await
            .expect("volume deleting");

        stranded_workflow.recover().await.expect("recovery pass");

        let operation = stranded_store
            .get_operation(operation_id)
            .await
            .expect("operation read");
        assert_eq!(
            operation.state,
            o3k_store::OperationState::Succeeded,
            "the recovery pass converges the stranded delete operation"
        );
        let command = stranded_store
            .get_agent_command(&envelope.command_id.to_string())
            .await
            .expect("command read");
        assert_eq!(command.state, o3k_store::AgentCommandState::Succeeded);
        let volume = stranded_store
            .get_volume(stranded_id)
            .await
            .expect("volume read")
            .expect("volume present");
        assert_eq!(
            volume.volume.state,
            o3k_domain::VolumeState::Deleted,
            "the volume row leaves deleting"
        );
    }
}
