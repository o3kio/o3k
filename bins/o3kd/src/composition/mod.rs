pub mod compute;
pub mod external_controllers;
pub mod network;
pub mod runtime;
pub mod storage;

#[cfg(target_os = "linux")]
pub mod backup;

use o3k_kernel::{Clock, Controller};
use o3k_provider::ComputeProvider;
use o3k_store::{
    BootstrapRepository, ComputeRepository, FederatedBindingRecord, IdentityRepository,
    OperatorAssignmentRecord,
};
#[cfg(target_os = "linux")]
use std::{fmt, io};
use std::{path::Path, sync::Arc, time::Duration};
use tracing::info;
use uuid::Uuid;

struct NativeAttachmentWorkflowAdapter(Arc<dyn o3k_api::NativeAttachmentWorkflow>);

fn decode_certificate_fingerprint(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = (pair[0] as char).to_digit(16)? as u8;
        let low = (pair[1] as char).to_digit(16)? as u8;
        out[index] = (high << 4) | low;
    }
    Some(out)
}

#[async_trait::async_trait]
impl o3k_native_api::resource::VolumeAttachmentWorkflow for NativeAttachmentWorkflowAdapter {
    async fn attach(&self, attachment_id: Uuid) -> Result<(), String> {
        self.0.attach(attachment_id).await
    }

    async fn detach(&self, attachment_id: Uuid) -> Result<(), String> {
        self.0.detach(attachment_id).await
    }
}

fn federated_oidc_validator_from_env()
-> Result<Option<Arc<o3k_identity::oidc::OidcValidator>>, Box<dyn std::error::Error>> {
    let values = [
        std::env::var("O3K_OIDC_TRUST_ID").ok(),
        std::env::var("O3K_OIDC_ISSUER").ok(),
        std::env::var("O3K_OIDC_AUDIENCE").ok(),
        std::env::var("O3K_OIDC_DISCOVERY_URL").ok(),
    ]
    .map(|value| value.filter(|value| !value.is_empty()));
    match values {
        [None, None, None, None] => Ok(None),
        [Some(id), Some(issuer), Some(audience), Some(discovery_url)] => {
            let allow_insecure_local = std::env::var("O3K_OIDC_ALLOW_INSECURE_LOCAL")
                .map(|value| matches!(value.as_str(), "1" | "true" | "TRUE"))
                .unwrap_or(false);
            let trusted = o3k_identity::oidc::TrustedIssuer {
                id,
                issuer: url::Url::parse(&issuer)?,
                audience,
                algorithms: vec![jsonwebtoken::Algorithm::RS256],
                discovery_url: url::Url::parse(&discovery_url)?,
                allow_insecure_local,
                timeout: Duration::from_secs(5),
                cache_ttl: Duration::from_secs(300),
                max_token_bytes: 16 * 1024,
                max_document_bytes: 512 * 1024,
                clock_skew: Duration::from_secs(30),
            };
            Ok(Some(Arc::new(o3k_identity::oidc::OidcValidator::new(
                trusted,
            )?)))
        }
        _ => Err("partial O3K_OIDC_* configuration: set trust ID, issuer, audience, and discovery URL, or none".into()),
    }
}

/// Provision the disposable TestLab's real federated human operator before the
/// identity snapshot is loaded.  This is deliberately a narrow composition
/// hook: it writes only the canonical durable `(issuer, subject)` binding and
/// `operator-console` assignment.  It never creates topology, capacity or
/// workload state, and it is inactive unless the explicit TestLab variables
/// are complete.
async fn provision_testlab_federated_operator(
    store: &dyn IdentityRepository,
) -> Result<(), Box<dyn std::error::Error>> {
    let provisioning = [
        std::env::var("O3K_TESTLAB_FEDERATED_SUBJECT").ok(),
        std::env::var("O3K_TESTLAB_FEDERATED_PRINCIPAL_ID").ok(),
        std::env::var("O3K_TESTLAB_FEDERATED_BINDING_ID").ok(),
        std::env::var("O3K_TESTLAB_OPERATOR_ASSIGNMENT_ID").ok(),
    ];
    // Ordinary OIDC configuration is also used by the P12/Araf evidence
    // gates.  Only the explicit TestLab provisioning variables activate this
    // identity bootstrap hook; otherwise those independent gates must remain
    // unaffected by the authority-mode feature.
    if provisioning.iter().all(Option::is_none) {
        return Ok(());
    }
    let [
        Some(subject),
        Some(principal),
        Some(binding_id),
        Some(assignment_id),
    ] = provisioning
    else {
        return Err("partial TestLab federated operator provisioning configuration".into());
    };
    let trust_id = std::env::var("O3K_OIDC_TRUST_ID")
        .map_err(|_| "TestLab operator provisioning requires O3K_OIDC_TRUST_ID")?;
    let issuer = std::env::var("O3K_OIDC_ISSUER")
        .map_err(|_| "TestLab operator provisioning requires O3K_OIDC_ISSUER")?;
    if subject.is_empty() || principal != "bootstrap-user" || issuer.is_empty() {
        return Err("invalid TestLab federated operator provisioning identity".into());
    }
    let now = chrono::Utc::now().to_rfc3339();
    let binding = FederatedBindingRecord {
        id: binding_id.clone(),
        trusted_issuer_id: trust_id.clone(),
        issuer: issuer.clone(),
        subject: subject.clone(),
        principal_id: principal.clone(),
        principal_type: "user".to_owned(),
        enabled: true,
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    let existing_bindings = store.list_federated_bindings().await?;
    if let Some(existing_tuple) = existing_bindings.iter().find(|candidate| {
        candidate.trusted_issuer_id == binding.trusted_issuer_id
            && candidate.issuer == binding.issuer
            && candidate.subject == binding.subject
    }) && existing_tuple.id != binding.id
    {
        return Err("existing TestLab federated identity uses a different binding ID".into());
    }
    if let Some(existing) = existing_bindings
        .into_iter()
        .find(|candidate| candidate.id == binding.id)
    {
        if existing.trusted_issuer_id != binding.trusted_issuer_id
            || existing.issuer != binding.issuer
            || existing.subject != binding.subject
            || existing.principal_id != binding.principal_id
            || existing.principal_type != binding.principal_type
        {
            return Err(
                "existing TestLab federated binding does not match the canonical identity".into(),
            );
        }
        if !existing.enabled {
            store
                .set_federated_binding_enabled(&binding.id, true)
                .await?;
        }
    } else {
        store.insert_federated_binding(&binding).await?;
    }
    let assignment = OperatorAssignmentRecord {
        id: assignment_id,
        user_id: principal,
        profile: "operator-console".to_owned(),
        enabled: true,
        created_at: now.clone(),
        updated_at: now,
    };
    let existing_assignments = store.list_operator_assignments().await?;
    if let Some(existing_scope) = existing_assignments.iter().find(|candidate| {
        candidate.user_id == assignment.user_id && candidate.profile == assignment.profile
    }) && existing_scope.id != assignment.id
    {
        return Err("existing TestLab operator assignment uses a different assignment ID".into());
    }
    if let Some(existing_id) = existing_assignments
        .iter()
        .find(|candidate| candidate.id == assignment.id)
        && (existing_id.user_id != assignment.user_id || existing_id.profile != assignment.profile)
    {
        return Err("existing TestLab assignment ID has a different operator scope".into());
    }
    store.insert_operator_assignment(&assignment).await?;
    Ok(())
}

/// Reads the canonical O3K location topology from deployment configuration.
///
/// Regions and availability domains are provided via the `O3K_LOCATIONS`
/// environment variable as a JSON array of `RegionDeclaration`:
///
/// ```json
/// [{"id":"region-a","availability_domains":[{"id":"az-1"},{"id":"az-2"}]}]
/// ```
///
/// When unset or empty, an empty registry is returned (no regions configured —
/// the endpoint reports no location truth rather than fabricating any). The
/// registry is validated deterministically and is the single authority for
/// region/AZ identity; it is never derived from providers/hosts/backends.
fn locations_from_env() -> Result<o3k_kernel::LocationRegistry, Box<dyn std::error::Error>> {
    let raw = std::env::var("O3K_LOCATIONS").ok();
    let Some(raw) = raw.filter(|value| !value.trim().is_empty()) else {
        return Ok(o3k_kernel::LocationRegistry::default());
    };
    locations_from_declarations(&raw)
}

/// Parses and validates canonical location declarations from configuration.
///
/// `raw` is a JSON array of `RegionDeclaration`. Deterministic validation is
/// applied by [`o3k_kernel::LocationRegistry::from_declarations`]; any
/// malformed or invalid topology fails closed.
fn locations_from_declarations(
    raw: &str,
) -> Result<o3k_kernel::LocationRegistry, Box<dyn std::error::Error>> {
    let declarations: Vec<o3k_kernel::RegionDeclaration> = serde_json::from_str(raw)?;
    Ok(o3k_kernel::LocationRegistry::from_declarations(
        declarations,
    )?)
}

use self::compute::{
    DaemonCreateResolver, agent_inspect_probe_from_env, parse_extra_project_seeds,
};
use self::external_controllers::external_controllers_from_config;
use self::network::{
    NetworkBindingProjector, network_dispatcher_from_env, public_allocator_from_env,
};
use self::runtime::{control_shutdown_signal, spawn_console_event_consumer};
use self::storage::{
    LocalComputeAttachmentExecutor, LocalStorageFence, NativeStorageAttachmentWorkflow,
    NativeStorageVolumeWorkflow, storage_intent_epoch,
};

fn placement_consumer_ids(resources: &[o3k_store::ResourceRecord]) -> Vec<String> {
    let mut ids = resources
        .iter()
        .filter(|resource| resource.observed_state != "DELETED")
        .map(|resource| resource.id.to_string())
        .collect::<Vec<_>>();
    ids.sort();
    ids.dedup();
    ids
}

fn unix_time_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis() as u64)
}

type DurableAdmissionMetadata = (
    std::collections::BTreeMap<String, String>,
    std::collections::BTreeMap<String, String>,
    std::collections::BTreeMap<String, bool>,
);

/// Parse durable admission authority before rehydrating the live registry.
fn durable_admission_metadata(
    bootstrap: &o3k_store::BootstrapStateRecord,
) -> Result<DurableAdmissionMetadata, std::io::Error> {
    let enrolled: std::collections::BTreeMap<String, String> =
        serde_json::from_str(&bootstrap.enrolled_agents).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid durable bootstrap enrolled_agents: {error}"),
            )
        })?;
    let epochs: std::collections::BTreeMap<String, String> =
        serde_json::from_str(&bootstrap.enrolled_agent_epochs).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid durable bootstrap enrolled_agent_epochs: {error}"),
            )
        })?;
    let revoked: std::collections::BTreeMap<String, bool> =
        serde_json::from_str(&bootstrap.revoked_agents).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid durable bootstrap revoked_agents: {error}"),
            )
        })?;
    for agent_id in enrolled.keys() {
        if !revoked.get(agent_id).copied().unwrap_or(false) && !epochs.contains_key(agent_id) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("missing durable epoch for enrolled agent {agent_id}"),
            ));
        }
    }
    Ok((enrolled, epochs, revoked))
}

#[cfg(test)]
mod drain_test_support;
#[cfg(test)]
mod drain_tests;

pub struct Composition {
    pub state: o3k_api::AppState,
    /// Shared bounded process-metrics registry exposed by the optional
    /// dedicated loopback `/metrics` listener.
    pub metrics: Arc<o3k_metrics::Metrics>,
    controller_id: o3k_store::ControllerId,
    controller_epoch: o3k_store::ControllerEpoch,
    coordination_store: Arc<dyn o3k_store::CoordinationRepository>,
    operation_store: Arc<dyn o3k_store::DurableStore>,
    network_lease_tasks: network::NetworkLeaseTaskRegistry,
    compute_agent_registry: o3k_compute_agent::NodeRegistry,
    storage_fence: Option<LocalStorageFence>,
    native_lvm_provider: Option<Arc<o3k_storage::LvmStorageProvider>>,
    session_heartbeat_task: tokio::task::JoinHandle<()>,
    event_task: tokio::task::JoinHandle<()>,
    console_event_task: tokio::task::JoinHandle<()>,
    attachment_reconciler: tokio::task::JoinHandle<()>,
    create_convergence_reconciler: tokio::task::JoinHandle<()>,
    lifecycle_convergence_reconciler: tokio::task::JoinHandle<()>,
    orphan_endpoint_reconciler: tokio::task::JoinHandle<()>,
    fabric_recovery_task: Option<tokio::task::JoinHandle<()>>,
    inventory_task: Option<tokio::task::JoinHandle<()>>,
    composition_task: Option<tokio::task::JoinHandle<()>>,
    native_storage_recovery_task: Option<tokio::task::JoinHandle<()>>,
    control_task: Option<tokio::task::JoinHandle<()>>,
    inspect_probe_task: Option<tokio::task::JoinHandle<()>>,
    diagnostics_probe_task: tokio::task::JoinHandle<()>,
    metrics_sampler_task: tokio::task::JoinHandle<()>,
    external_cinder_probe_task: Option<tokio::task::JoinHandle<()>>,
    // Declared last so it is released after the daemon's owned task handles.
    _store_access_lock: Option<o3k_store::StoreAccessLock>,
}

impl Composition {
    fn owned_task_handles(&mut self) -> Vec<&mut tokio::task::JoinHandle<()>> {
        let mut tasks = vec![
            &mut self.session_heartbeat_task,
            &mut self.event_task,
            &mut self.console_event_task,
            &mut self.attachment_reconciler,
            &mut self.create_convergence_reconciler,
            &mut self.lifecycle_convergence_reconciler,
            &mut self.orphan_endpoint_reconciler,
            &mut self.diagnostics_probe_task,
            &mut self.metrics_sampler_task,
        ];
        tasks.extend(
            [
                &mut self.fabric_recovery_task,
                &mut self.inventory_task,
                &mut self.composition_task,
                &mut self.native_storage_recovery_task,
                &mut self.control_task,
                &mut self.inspect_probe_task,
                &mut self.external_cinder_probe_task,
            ]
            .into_iter()
            .filter_map(Option::as_mut),
        );
        tasks
    }

    pub async fn shutdown(mut self) -> Result<ControllerDrainProof, Box<dyn std::error::Error>> {
        let mut retained_locks = DrainLockRetention {
            store_lock: self._store_access_lock.take(),
            storage_fence: self.storage_fence.clone(),
        };
        let store_lock = &mut retained_locks.store_lock;
        let _api_exclusion = match self
            .state
            .begin_backup_exclusion(Duration::from_secs(5))
            .await
        {
            Ok(exclusion) => exclusion,
            Err(error) => {
                return Err(error.into());
            }
        };
        let storage_quiesce_error = if let Some(fence) = &self.storage_fence
            && fence.quiesce(Duration::from_secs(5)).await.is_err()
        {
            Some("storage workflow did not enter quiescence".to_owned())
        } else {
            None
        };
        let tasks = self.owned_task_handles();
        for task in &tasks {
            task.abort();
        }
        let mut task_error = storage_quiesce_error;
        for task in tasks {
            match tokio::time::timeout(Duration::from_secs(5), task).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) if error.is_cancelled() => {}
                Ok(Err(error)) => {
                    task_error.get_or_insert_with(|| format!("composition worker failed: {error}"));
                }
                Err(_) => {
                    task_error.get_or_insert_with(|| {
                        "composition worker did not stop before drain deadline".to_owned()
                    });
                }
            }
        }
        if let Err(error) = self
            .compute_agent_registry
            .drain_owned_tasks(Duration::from_secs(5))
            .await
        {
            return Err(std::io::Error::other(error).into());
        }
        if let Err(error) = self.network_lease_tasks.drain(Duration::from_secs(5)).await {
            return Err(std::io::Error::other(error).into());
        }
        if let Some(error) = task_error {
            return Err(std::io::Error::other(error).into());
        }
        if let Some(provider) = &self.native_lvm_provider {
            provider
                .drain_owned_commands(Duration::from_secs(5))
                .await
                .map_err(|_| std::io::Error::other("native storage subprocesses did not drain"))?;
        }
        let operations = match tokio::time::timeout(
            Duration::from_secs(5),
            self.operation_store.list_non_terminal_operations(),
        )
        .await
        {
            Ok(Ok(operations)) => operations,
            Ok(Err(error)) => {
                return Err(format!("non-terminal Operation inventory failed: {error}").into());
            }
            Err(_) => {
                return Err(
                    std::io::Error::other("non-terminal Operation inventory timed out").into(),
                );
            }
        };
        let mut unresolved = Vec::new();
        let mut unknown_outcomes = Vec::new();
        for operation in operations {
            match classify_operation_for_drain(operation.state, true) {
                OperationDrainDisposition::DurableUnresolved => unresolved.push(operation.id),
                OperationDrainDisposition::UnknownProviderOutcome => {
                    unknown_outcomes.push(operation.id)
                }
                OperationDrainDisposition::Terminal => {}
                OperationDrainDisposition::ActiveExecution => {
                    return Err(std::io::Error::other(
                        "an Operation executor remains active during drain",
                    )
                    .into());
                }
            }
        }
        info!(
            unresolved_operation_ids = ?unresolved,
            unknown_outcome_operation_ids = ?unknown_outcomes,
            "durable Operations remain unchanged after executor drain"
        );
        if let Some(fence) = &self.storage_fence
            && let Err(error) = o3k_reconciler::storage_workflow::StorageControllerFence::end(
                fence,
                fence.intent_epoch,
            )
            .await
        {
            return Err(format!("native storage lease did not drain: {error:?}").into());
        }
        match tokio::time::timeout(
            Duration::from_secs(5),
            self.coordination_store
                .drain_controller_session(&self.controller_id, &self.controller_epoch),
        )
        .await
        {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => {
                return Err(
                    std::io::Error::other("controller-session drain was not confirmed").into(),
                );
            }
            Ok(Err(error)) => {
                return Err(error.into());
            }
            Err(_) => {
                return Err(std::io::Error::other("controller-session drain timed out").into());
            }
        }
        // Task cancellation does not cancel a statement already submitted to
        // SQLite's connection thread. Close and join those workers before
        // issuing the proof, while the lifetime lock is still retained.
        tokio::time::timeout(
            Duration::from_secs(5),
            self.operation_store.close_for_controller_drain(),
        )
        .await
        .map_err(|_| std::io::Error::other("database connection workers did not drain"))??;
        info!(controller_id = %self.controller_id, controller_epoch = %self.controller_epoch, "controller session drained");
        info!(
            fabric_recovery_enabled = self.fabric_recovery_task.is_some(),
            storage_recovery_enabled = self.native_storage_recovery_task.is_some(),
            "controller writers drained"
        );
        let Some(store_access_lock) = store_lock.take() else {
            return Err(
                std::io::Error::other("controller drain lost its lifetime store lock").into(),
            );
        };
        // A successful drain verdict carries the lifetime lock. The caller
        // holds this proof through daemon exit or a future authenticated
        // transfer, so a new controller cannot enter the gap after drain.
        retained_locks.storage_fence.take();
        Ok(ControllerDrainProof {
            _store_access_lock: store_access_lock,
            _api_exclusion,
        })
    }
}

impl Drop for Composition {
    fn drop(&mut self) {
        for task in self.owned_task_handles() {
            task.abort();
        }
        if self._store_access_lock.is_some() {
            preserve_drain_locks(&mut self._store_access_lock, self.storage_fence.as_ref());
        }
    }
}

/// Evidence that all controller-owned writers drained while the daemon still
/// owned the canonical store lock. Dropping the proof releases that lock.
#[must_use = "keep the drain proof alive until daemon exit or authenticated lock transfer"]
pub struct ControllerDrainProof {
    _store_access_lock: o3k_store::StoreAccessLock,
    _api_exclusion: o3k_api::BackupExclusion,
}

/// Why transferring the drained store lock to the authenticated backup
/// executor failed. The daemon treats every variant identically — it retains
/// the lock until process exit and exits non-zero — but the distinction
/// records whether the executor can already hold duplicate lock descriptors,
/// which an operator must know before restarting anything.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub enum HandoffTransferError {
    /// The descriptors were not transferred (for example a pre-send I/O
    /// failure or an unusable timeout); the executor cannot hold them.
    TransferRejected(io::Error),
    /// The transfer may have reached the peer but no valid acknowledgement
    /// came back (ack timeout, truncated stream, invalid ack frame, or a
    /// post-send ambiguity such as a zero-length write, a past-deadline
    /// interrupt, or a connection reset / broken pipe on the post-send
    /// exchange). The executor may already hold duplicate lock descriptors,
    /// so only process exit — which closes every descriptor — is a safe
    /// continuation.
    UnknownOutcome(io::Error),
}

/// Classifies a failed lock handoff by error kind. Post-send ambiguities —
/// anything that can happen after the descriptors may already be with the
/// peer (ack timeout, truncated stream, invalid ack frame, zero-length write,
/// past-deadline interrupt, connection reset, broken pipe) — must map to
/// [`HandoffTransferError::UnknownOutcome`], never to `TransferRejected`, so
/// an operator never concludes the executor cannot hold duplicate descriptors
/// when it might.
#[cfg(target_os = "linux")]
fn classify_handoff_transfer_error(error: io::Error) -> HandoffTransferError {
    match error.kind() {
        io::ErrorKind::TimedOut
        | io::ErrorKind::UnexpectedEof
        | io::ErrorKind::InvalidData
        | io::ErrorKind::WriteZero
        | io::ErrorKind::Interrupted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe => HandoffTransferError::UnknownOutcome(error),
        _ => HandoffTransferError::TransferRejected(error),
    }
}

#[cfg(target_os = "linux")]
impl fmt::Display for HandoffTransferError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TransferRejected(error) => {
                write!(
                    formatter,
                    "store-lock handoff rejected before transfer: {error}"
                )
            }
            Self::UnknownOutcome(error) => write!(
                formatter,
                "store-lock handoff outcome unknown (acknowledgement lost): {error}"
            ),
        }
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for HandoffTransferError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TransferRejected(error) | Self::UnknownOutcome(error) => Some(error),
        }
    }
}

impl ControllerDrainProof {
    /// Transfers the retained lifetime store lock to the authenticated backup
    /// executor over `stream`. On success the executor owns the lock and the
    /// daemon must exit. On failure the lock is retained until process exit
    /// (fail closed); the receiver may already hold duplicate descriptors, so
    /// process exit is the only safe continuation either way.
    #[cfg(target_os = "linux")]
    pub fn handoff_store_lock(
        self,
        stream: &mut std::os::unix::net::UnixStream,
        timeout: Duration,
    ) -> Result<(), HandoffTransferError> {
        // Test-only crash hook (feature `backup-test-hooks`): simulate a
        // daemon that dies after the drain proof exists but before any
        // descriptor is transferred.
        #[cfg(feature = "backup-test-hooks")]
        if std::env::var_os("O3K_BACKUP_TEST_EXIT_BEFORE_HANDOFF").is_some_and(|value| value == "1")
        {
            std::process::exit(98);
        }
        let Self {
            _store_access_lock,
            _api_exclusion,
        } = self;
        match _store_access_lock.handoff(stream, timeout) {
            Ok(()) => {
                // Test-only crash hook (feature `backup-test-hooks`): simulate
                // a daemon that dies after the executor acknowledged lock
                // ownership.
                #[cfg(feature = "backup-test-hooks")]
                if std::env::var_os("O3K_BACKUP_TEST_EXIT_AFTER_ACK")
                    .is_some_and(|value| value == "1")
                {
                    std::process::exit(99);
                }
                Ok(())
            }
            Err((lock, error)) => {
                // Fail closed, exactly like a cancelled drain: keep the lock
                // until process exit. The receiver may already hold duplicate
                // descriptors, so dropping our guard here could split lock
                // ownership between a restarted daemon and the executor.
                std::mem::forget(lock);
                Err(classify_handoff_transfer_error(error))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperationDrainDisposition {
    ActiveExecution,
    DurableUnresolved,
    UnknownProviderOutcome,
    Terminal,
}

fn classify_operation_for_drain(
    state: o3k_store::OperationState,
    executor_stopped: bool,
) -> OperationDrainDisposition {
    match state {
        o3k_store::OperationState::Succeeded | o3k_store::OperationState::Failed => {
            OperationDrainDisposition::Terminal
        }
        _ if !executor_stopped => OperationDrainDisposition::ActiveExecution,
        o3k_store::OperationState::UnknownOutcome => {
            OperationDrainDisposition::UnknownProviderOutcome
        }
        o3k_store::OperationState::Pending
        | o3k_store::OperationState::Running
        | o3k_store::OperationState::Retryable => OperationDrainDisposition::DurableUnresolved,
    }
}

// Cancellation is an unsuccessful drain too. Keep both exclusion locks until
// process exit unless shutdown constructs the successful proof.
struct DrainLockRetention {
    store_lock: Option<o3k_store::StoreAccessLock>,
    storage_fence: Option<LocalStorageFence>,
}

impl Drop for DrainLockRetention {
    fn drop(&mut self) {
        preserve_drain_locks(&mut self.store_lock, self.storage_fence.as_ref());
    }
}

fn preserve_drain_locks(
    store_lock: &mut Option<o3k_store::StoreAccessLock>,
    storage_fence: Option<&LocalStorageFence>,
) {
    if let Some(lock) = store_lock.take() {
        std::mem::forget(lock);
    }
    if let Some(fence) = storage_fence {
        std::mem::forget(fence.clone());
    }
}

#[cfg(test)]
mod operation_drain_classification_tests {
    use super::{OperationDrainDisposition, classify_operation_for_drain};
    use o3k_store::OperationState;

    #[cfg(target_os = "linux")]
    #[test]
    fn cancelled_drain_retains_the_lifetime_lock() -> Result<(), Box<dyn std::error::Error>> {
        let directory =
            std::env::temp_dir().join(format!("o3k-cancelled-drain-{}", uuid::Uuid::new_v4()));
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&directory)?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
        let lock = o3k_store::StoreAccessLock::acquire(&directory)?;
        drop(super::DrainLockRetention {
            store_lock: Some(lock),
            storage_fence: None,
        });
        assert!(o3k_store::StoreAccessLock::acquire(&directory).is_err());
        std::fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[test]
    fn operation_states_keep_executor_and_provider_outcome_distinct() {
        assert_eq!(
            classify_operation_for_drain(OperationState::Running, false),
            OperationDrainDisposition::ActiveExecution
        );
        assert_eq!(
            classify_operation_for_drain(OperationState::Running, true),
            OperationDrainDisposition::DurableUnresolved
        );
        assert_eq!(
            classify_operation_for_drain(OperationState::UnknownOutcome, true),
            OperationDrainDisposition::UnknownProviderOutcome
        );
        assert_eq!(
            classify_operation_for_drain(OperationState::Succeeded, true),
            OperationDrainDisposition::Terminal
        );
        assert_eq!(
            classify_operation_for_drain(OperationState::Failed, true),
            OperationDrainDisposition::Terminal
        );
    }
}

#[cfg(target_os = "linux")]
#[cfg(test)]
mod handoff_transfer_error_classification_tests {
    use super::{HandoffTransferError, classify_handoff_transfer_error};
    use std::io;

    #[test]
    fn post_send_ambiguities_map_to_unknown_outcome() {
        for kind in [
            io::ErrorKind::TimedOut,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::InvalidData,
            io::ErrorKind::WriteZero,
            io::ErrorKind::Interrupted,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::BrokenPipe,
        ] {
            assert!(
                matches!(
                    classify_handoff_transfer_error(io::Error::new(kind, "test")),
                    HandoffTransferError::UnknownOutcome(_)
                ),
                "{kind:?} must map to UnknownOutcome"
            );
        }
    }

    #[test]
    fn pre_send_failures_map_to_transfer_rejected() {
        assert!(matches!(
            classify_handoff_transfer_error(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "test"
            )),
            HandoffTransferError::TransferRejected(_)
        ));
    }
}

#[cfg(test)]
mod interrupted_backup_marker_tests {
    use super::{deny_interrupted_backup_markers, warn_pending_backup_operations};

    fn temp_data_dir() -> std::io::Result<std::path::PathBuf> {
        let directory =
            std::env::temp_dir().join(format!("o3k-marker-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(directory)
    }

    #[test]
    fn utf8_marker_denies_startup() -> Result<(), Box<dyn std::error::Error>> {
        let directory = temp_data_dir()?;
        std::fs::write(directory.join(".o3k-backup-in-progress-deadbeef"), b"{}")?;
        assert!(deny_interrupted_backup_markers(&directory).is_err());
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_marker_name_still_denies_startup() -> Result<(), Box<dyn std::error::Error>> {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let directory = temp_data_dir()?;
        // The marker name is deliberately not valid UTF-8: the byte-prefix
        // comparison must still catch it (the old `to_str()` skip let it
        // through).
        let marker_name = OsStr::from_bytes(b".o3k-backup-in-progress-\xff\xfe");
        std::fs::write(directory.join(marker_name), b"{}")?;
        let error = match deny_interrupted_backup_markers(&directory) {
            Err(error) => error,
            Ok(()) => {
                std::fs::remove_dir_all(&directory)?;
                return Err("non-UTF-8 interrupted-backup marker did not deny startup".into());
            }
        };
        assert!(
            error.to_string().contains("interrupted backup marker"),
            "unexpected error: {error}"
        );
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    fn clean_directory_allows_startup() -> Result<(), Box<dyn std::error::Error>> {
        let directory = temp_data_dir()?;
        deny_interrupted_backup_markers(&directory)?;
        // A similarly named file outside the marker prefix must not block.
        std::fs::write(directory.join(".o3k-backup-other"), b"{}")?;
        deny_interrupted_backup_markers(&directory)?;
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    /// A staged (publication-pending) operation must not deny startup: the
    /// staged artifact is not canonical state. Publication itself still runs
    /// under the lifetime store lock in `o3k backup create`, so a live
    /// controller blocks a replay. The marker remains the only denial
    /// authority.
    #[test]
    fn pending_backup_operation_journal_does_not_deny_startup()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_store::backup_journal::{
            BackupOperationPhase, BackupOperationRecord, write_backup_operation,
        };

        let directory = temp_data_dir()?;
        let operation_id = uuid::Uuid::new_v4();
        let record = BackupOperationRecord {
            format: o3k_store::backup_journal::BACKUP_OPERATION_FORMAT.to_owned(),
            operation_id,
            phase: BackupOperationPhase::Staged,
            backup_id: operation_id.to_string(),
            destination: "/var/lib/o3k/backups".to_owned(),
            staging_path: format!("/var/lib/o3k/backups/.o3k-backup-artifact-{operation_id}"),
            request_sha256: Some("a".repeat(64)),
            artifact_sha256: None,
            reserved_bytes: None,
            site_id: "site-1".to_owned(),
            installation_id: "install-1".to_owned(),
            created_at: "2026-10-23T12:00:00Z".to_owned(),
            updated_at: "2026-10-23T12:00:01Z".to_owned(),
        };
        write_backup_operation(&directory, &record)?;

        deny_interrupted_backup_markers(&directory)?;
        warn_pending_backup_operations(&directory);
        let scan = o3k_store::backup_journal::pending_backup_operations(&directory)?;
        assert_eq!(scan.pending.len(), 1);
        assert_eq!(scan.pending[0].phase, BackupOperationPhase::Staged);

        // A terminal record is not reported, and still does not deny.
        let published = BackupOperationRecord {
            phase: BackupOperationPhase::Published,
            updated_at: "2026-10-23T12:05:00Z".to_owned(),
            artifact_sha256: Some("b".repeat(64)),
            ..record
        };
        write_backup_operation(&directory, &published)?;
        deny_interrupted_backup_markers(&directory)?;
        warn_pending_backup_operations(&directory);
        assert!(
            o3k_store::backup_journal::pending_backup_operations(&directory)?
                .pending
                .is_empty()
        );

        // The marker still wins: a journal entry never substitutes for it.
        std::fs::write(
            directory.join(format!(".o3k-backup-in-progress-{operation_id}")),
            b"{}",
        )?;
        assert!(deny_interrupted_backup_markers(&directory).is_err());
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }
}

/// Prefix of the denial-only interrupted-backup marker (SPEC-0050 §7). A
/// backup executor records a marker in the data directory while it owns the
/// transferred store lock; a replacement controller must refuse to open
/// canonical state while one is present.
const INTERRUPTED_BACKUP_MARKER_PREFIX: &str = ".o3k-backup-in-progress-";

/// Reports non-terminal backup-operation journal entries **without** denying
/// startup.
///
/// Only the denial-only marker blocks a replacement controller. A `captured`,
/// `staged` or `publishing` operation means a backup artifact is incomplete,
/// but the staged artifact is not canonical state; under ADR-0190 Option A the
/// marker (not the journal) denies startup while publication is pending, and
/// publication itself is completed by the operator invocation. The scan is
/// diagnostic: unreadable entries and scan failures are warnings, never a
/// startup denial.
fn warn_pending_backup_operations(data_dir: &Path) {
    match o3k_store::backup_journal::pending_backup_operations(data_dir) {
        Ok(scan) => {
            for record in &scan.pending {
                tracing::warn!(
                    operation_id = %record.operation_id,
                    phase = record.phase.as_str(),
                    "backup operation has not reached a terminal phase; staged artifacts are not canonical state and publication is still pending"
                );
            }
            for entry in &scan.unreadable {
                tracing::warn!(
                    entry = %entry,
                    "unreadable backup-operation journal entry; operator follow-up required"
                );
            }
        }
        Err(error) => tracing::warn!(
            reason = error.reason(),
            "backup-operation journal could not be scanned"
        ),
    }
}

/// Refuses to start when the data directory contains an interrupted-backup
/// marker. The marker is untrusted, denial-only forensic metadata: presence
/// blocks startup until an operator inspects and removes the marker(s), and
/// absence must not be inferred from. Entries are inspected without following
/// symlinks, and any unreadable entry fails closed. Names are compared as
/// raw bytes (not `to_str`), so a non-UTF-8 marker name still denies startup
/// instead of being skipped.
///
/// Under ADR-0190 Option A the marker is created before capture and stays in
/// place through offline signing and verified publication (or the safe abort),
/// so it is the authority that keeps the controller stopped for that window.
fn deny_interrupted_backup_markers(data_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut markers = Vec::new();
    for entry in std::fs::read_dir(data_dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        if !file_name
            .as_encoded_bytes()
            .starts_with(INTERRUPTED_BACKUP_MARKER_PREFIX.as_bytes())
        {
            continue;
        }
        let name = file_name.to_string_lossy();
        // `DirEntry::file_type` does not traverse a trailing symlink, so a
        // marker path replaced by a symlink is still observed and denies
        // startup instead of being followed.
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            markers.push(format!("{name} (symlink)"));
        } else if file_type.is_file() {
            markers.push(name.into_owned());
        } else {
            markers.push(format!("{name} (non-regular entry)"));
        }
    }
    if markers.is_empty() {
        return Ok(());
    }
    Err(format!(
        "interrupted backup marker(s) present in the data directory; an operator must \
         inspect and remove them before this controller may mutate canonical state: {}",
        markers.join(", ")
    )
    .into())
}

/// Builds the authenticated executor identity the backup control listener
/// accepts: the canonicalized sibling `o3k` of the running daemon executable,
/// the daemon's effective uid, and the installation/site identity tokens both
/// sides derive independently from the canonical data directory.
///
/// Returns `None` — backup capability unavailable, ordinary startup continues
/// — when the sibling executable is absent or the tokens cannot be derived.
#[cfg(target_os = "linux")]
pub fn expected_backup_executor(data_dir: &Path) -> Option<o3k_store::ExpectedExecutor> {
    let current_exe = std::env::current_exe().ok()?.canonicalize().ok()?;
    expected_backup_executor_from(&current_exe, data_dir)
}

/// [`expected_backup_executor`] resolved against an explicit daemon-executable
/// path instead of the running process; the testable resolution rule.
#[cfg(target_os = "linux")]
pub fn expected_backup_executor_from(
    current_exe: &Path,
    data_dir: &Path,
) -> Option<o3k_store::ExpectedExecutor> {
    let parent = current_exe.parent()?;
    let exe = parent.join("o3k").canonicalize().ok()?;
    let (installation, site) = o3k_store::identity_tokens(data_dir).ok()?;
    Some(o3k_store::ExpectedExecutor {
        exe,
        uid: rustix::process::geteuid().as_raw(),
        installation,
        site,
    })
}

pub async fn build_composition(
    config: o3k_config::Config,
) -> Result<Composition, Box<dyn std::error::Error>> {
    let data_dir = config.data_dir.clone();
    let backend = config.database_backend;
    let startup_guard = tokio::task::spawn_blocking(move || {
        acquire_startup_guard(&data_dir, backend).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| std::io::Error::other(format!("startup guard task failed: {error}")))?
    .map_err(std::io::Error::other)?;
    build_composition_with_guard(config, startup_guard).await
}

#[cfg(target_os = "linux")]
fn deny_restore_state_for_backend(
    data_dir: &Path,
    backend: o3k_config::DatabaseBackend,
) -> Result<(), &'static str> {
    o3k::restore_preflight::deny_startup_if_restore_state_for_backend(
        data_dir,
        match backend {
            o3k_config::DatabaseBackend::Sqlite => "sqlite",
            o3k_config::DatabaseBackend::Postgres => "postgresql",
        },
    )
}

#[cfg(not(target_os = "linux"))]
fn deny_restore_state_for_backend(
    _data_dir: &Path,
    _backend: o3k_config::DatabaseBackend,
) -> Result<(), &'static str> {
    Err("restore quarantine preflight requires Linux host support")
}

/// Acquires the process-lifetime store guard and rejects configured restore
/// recovery state before callers bind an API listener or open canonical state.
pub fn acquire_startup_guard(
    data_dir: &Path,
    backend: o3k_config::DatabaseBackend,
) -> Result<o3k_store::StoreAccessLock, Box<dyn std::error::Error>> {
    // Authenticate the installed recovery selector before acquiring even the
    // canonical store-access guard. A selected but incomplete v2 generation
    // must not create a lock file or progress to listener/provider startup.
    deny_restore_state_for_backend(data_dir, backend).map_err(std::io::Error::other)?;
    deny_interrupted_backup_markers(data_dir)?;
    let guard = o3k_store::StoreAccessLock::acquire(data_dir)?;
    Ok(guard)
}

/// Builds the operational composition while retaining the already acquired
/// startup guard for the lifetime of the daemon.
pub async fn build_composition_with_guard(
    config: o3k_config::Config,
    store_lock: o3k_store::StoreAccessLock,
) -> Result<Composition, Box<dyn std::error::Error>> {
    build_composition_with_guard_and_installation(config, store_lock, None).await
}

/// Builds the operational composition with the installation identity verified
/// by the process entry point before any listener or store opening.
pub async fn build_composition_with_guard_and_installation(
    config: o3k_config::Config,
    store_lock: o3k_store::StoreAccessLock,
    verified_installation: Option<o3k_native_api::installation::EarlyAccessInstallation>,
) -> Result<Composition, Box<dyn std::error::Error>> {
    let installation = match verified_installation {
        Some(installation) => {
            o3k_native_api::installation::InstallationContext::Verified(installation)
        }
        None => o3k_native_api::installation::InstallationContext::NotEarlyAccess,
    };
    let metrics = Arc::new(o3k_metrics::Metrics::new());
    // This must precede every store open and all readiness/worker/session work.
    // The lock is local to this data directory and does not fence remote
    // PostgreSQL writers or a controller on another host.
    let mut startup_locks = DrainLockRetention {
        store_lock: Some(store_lock),
        storage_fence: None,
    };
    // Repeat the denial check under the retained lock at the store-opening
    // boundary. This also protects direct composition callers that do not use
    // the process entry point's pre-bind gate.
    deny_restore_state_for_backend(&config.data_dir, config.database_backend)
        .map_err(std::io::Error::other)?;
    // An interrupted backup is denial-only forensic metadata (SPEC-0050 §7):
    // its presence blocks replacement-controller startup before any canonical
    // state is opened; its absence proves nothing and is never treated as
    // positive evidence.
    deny_interrupted_backup_markers(&config.data_dir)?;
    // Non-terminal backup operations are operator follow-up, not a denial:
    // a staged artifact is not canonical state and publication does not need
    // the store lock.
    warn_pending_backup_operations(&config.data_dir);
    let store = match config.database_backend {
        o3k_config::DatabaseBackend::Sqlite => {
            let database_path = config.data_dir.join("o3k.sqlite");
            Arc::new(o3k_store::O3kStore::connect_sqlite_file(&database_path).await?)
        }
        o3k_config::DatabaseBackend::Postgres => {
            let url = config
                .database_url()
                .map(|s| s.expose())
                .ok_or("missing O3K_DATABASE_URL for PostgreSQL backend")?;
            Arc::new(o3k_store::O3kStore::connect_postgres(url).await?)
        }
    };
    let native_api_store = store.clone();

    // Canonical O3K topology is durable. The store is the authority; deployment
    // configuration declarations (O3K_LOCATIONS) are converged into it
    // idempotently at startup. A restart therefore reconstructs regions,
    // availability domains, failure domains and bindings from durable state
    // (ADR-0181/SPEC-0038; ADR-0184/SPEC-0047).
    let topology_store: Arc<dyn o3k_kernel::TopologyStore> = store.clone();
    let mut native_locations = o3k_kernel::LocationRegistry::from_snapshot(
        topology_store
            .load_snapshot()
            .await
            .map_err(|error| format!("canonical topology load failed: {error}"))?,
    )
    .map_err(|error| format!("stored canonical topology is invalid: {error}"))?;
    let declared_locations = locations_from_env()
        .map_err(|error| format!("native location configuration failed: {error}"))?;
    for region in declared_locations.regions() {
        // Startup convergence is not an HTTP mutation request, so no audit
        // event (it is a restart-safe idempotent seed).
        native_locations
            .declare_region(&*topology_store, &region.id, None)
            .await
            .map_err(|error| format!("canonical region convergence failed: {error}"))?;
        for az in &region.availability_domains {
            native_locations
                .declare_availability_domain(&*topology_store, &region.id, &az.id, None)
                .await
                .map_err(|error| {
                    format!("canonical availability-domain convergence failed: {error}")
                })?;
        }
    }
    // OpenStack region projection: the canonical region when exactly one is
    // configured, otherwise the historical RegionOne default. Multi-region
    // catalog projection is deferred (see SPEC-0047 traceability).
    let catalog_region = match native_locations.regions() {
        [only] => only.id.clone(),
        _ => "RegionOne".to_owned(),
    };

    let controller_id = o3k_store::ControllerId::new(
        std::env::var("O3K_CONTROLLER_ID").unwrap_or_else(|_| uuid::Uuid::new_v4().to_string()),
    );
    let controller_epoch = std::env::var("O3K_CONTROLLER_EPOCH")
        .map(o3k_store::ControllerEpoch::new)
        .unwrap_or_else(|_| o3k_store::ControllerEpoch::random());
    let session = o3k_store::ControllerSession {
        controller_id: controller_id.clone(),
        controller_epoch: controller_epoch.clone(),
        started_at: String::new(),
        heartbeat_at: String::new(),
        lease_until: String::new(),
        software_version: env!("CARGO_PKG_VERSION").to_owned(),
        source_commit: std::env::var("O3K_SOURCE_COMMIT").unwrap_or_else(|_| "HEAD".to_owned()),
        state: o3k_store::ControllerState::Active,
    };

    let coordination_store: Arc<dyn o3k_store::CoordinationRepository> = store.clone();
    coordination_store
        .register_controller_session(&session, Duration::from_secs(15))
        .await?;

    info!(
        controller_id = %controller_id,
        controller_epoch = %controller_epoch,
        "controller session registered"
    );

    let heartbeat_store = coordination_store.clone();
    let heartbeat_ctrl_id = controller_id.clone();
    let heartbeat_ctrl_epoch = controller_epoch.clone();
    let session_heartbeat_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(error) = heartbeat_store
                .heartbeat_controller_session(
                    &heartbeat_ctrl_id,
                    &heartbeat_ctrl_epoch,
                    Duration::from_secs(15),
                )
                .await
            {
                tracing::warn!(%error, "controller session heartbeat failed");
            }
        }
    });

    let identity_store = store.clone();
    // Production composition uses the durable repository as the sole
    // authoritative Audit sink. Test-only constructors may still inject
    // Memory/Noop sinks explicitly, but no production service is allowed to
    // silently fall back to either implementation.
    let audit_sink: Arc<dyn o3k_kernel::RequiredAuditPublisher> =
        Arc::new(o3k_kernel::DurableAuditSink::new(store.clone()));
    let image_repository: Arc<dyn o3k_store::ImageRepository> = store.clone();
    // This is the image-store free-space reserve, distinct from the host
    // qualification RAM/disk reserve. The EA guest has about 16 GiB free root
    // space; a 2 GiB store reserve admits the 597 MiB Ubuntu image while
    // retaining operational headroom. Operators may raise it explicitly.
    let image_free_reserve_bytes = std::env::var("O3K_IMAGE_FREE_RESERVE_BYTES")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(2 * 1024 * 1024 * 1024);
    let image_service = o3k_image::ImageService::open(
        config.data_dir.join("images"),
        o3k_image::max_upload_bytes_from_env(),
        image_repository,
        audit_sink.clone(),
    )
    .await?
    .with_capacity_admission(Arc::new(o3k_image::FilesystemImageCapacity::new(
        config.data_dir.join("images"),
        image_free_reserve_bytes,
    )))
    .with_required_audit_publisher(audit_sink.clone());
    let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
    let network_service = o3k_network::NetworkService::open(
        config.data_dir.join("network"),
        network_repository,
        audit_sink.clone(),
    )
    .await?
    .with_required_audit_publisher(audit_sink.clone());
    let fabric_domain_id = std::env::var("O3K_FABRIC_DOMAIN_ID")
        .ok()
        .map(|value| Uuid::parse_str(&value))
        .transpose()?;
    if std::env::var_os("O3K_FABRIC_HOST_IDENTITIES").is_some() && fabric_domain_id.is_none() {
        return Err("O3K_FABRIC_HOST_IDENTITIES requires O3K_FABRIC_DOMAIN_ID".into());
    }
    if fabric_domain_id.is_some() && std::env::var_os("O3K_NETWORK_AGENT_DIRECTORY").is_none() {
        return Err(
            "O3K_FABRIC_DOMAIN_ID requires target-aware O3K_NETWORK_AGENT_DIRECTORY dispatch"
                .into(),
        );
    }
    network::enroll_fabric_hosts_from_env(&network_service).await?;
    let config_drive_root = config.data_dir.join("config-drive");
    let config_drive_store = o3k_config_drive::ConfigDriveStore::open(&config_drive_root)?;
    let console_service = o3k_console::ConsoleService::open(config.data_dir.join("console"))?;
    // The registry's durable store is load-bearing for the console-log path:
    // o3k-api persists dispatched console commands through
    // `registry.persist_pending_command`, which requires this store to be
    // wired before the registry is shared.
    let registry = o3k_compute_agent::NodeRegistry::default()
        .with_store(store.clone())
        .with_coordination(
            coordination_store.clone(),
            controller_id.clone(),
            controller_epoch.clone(),
        );
    // Rehydrate the live mTLS admission map from canonical joined identities
    // before exposing the control-plane listener. The bootstrap state stores
    // only certificate fingerprints, so no private or certificate material is
    // loaded at restart and environment configuration cannot override it.
    if let Some(bootstrap) = store.get_bootstrap_state("default").await? {
        let (enrolled, epochs, revoked) = durable_admission_metadata(&bootstrap)?;
        for (agent_id, fingerprint) in enrolled {
            if revoked.get(&agent_id).copied().unwrap_or(false) {
                tracing::info!(agent_id = %agent_id, "not rehydrating revoked compute identity");
                continue;
            }
            let Some(bytes) = decode_certificate_fingerprint(&fingerprint) else {
                tracing::warn!(agent_id = %agent_id, "ignoring malformed durable compute certificate fingerprint");
                continue;
            };
            let Some(epoch) = epochs.get(&agent_id) else {
                return Err(format!("missing durable epoch for enrolled agent {agent_id}").into());
            };
            registry
                .authorize_agent_fingerprint_with_epoch(&agent_id, bytes, epoch)
                .await?;
        }
    }
    // The console-log consumer keeps its own durable liveness handle: the
    // `store` arc itself is moved into the compute service below.
    let console_store: Arc<dyn o3k_store::DurableStore> = store.clone();
    let placement_repository: Arc<dyn o3k_store::PlacementRepository> = store.clone();
    let placement = o3k_placement::PlacementLedger::open(
        config.data_dir.join("placement"),
        placement_repository,
    )
    .await
    .map_err(|error| format!("open Placement ledger: {error}"))?;
    let durable_compute_resources = store.list_resources_by_kind("compute_instance").await?;
    let consumer_ids = placement_consumer_ids(&durable_compute_resources);
    let reconciliation = placement
        .reconcile_consumers(&consumer_ids)
        .await
        .map_err(|error| format!("reconcile Placement consumers: {error}"))?;
    if !reconciliation.orphaned_allocations.is_empty()
        || !reconciliation.abandoned_intents.is_empty()
    {
        info!(
            orphaned_allocations = reconciliation.orphaned_allocations.len(),
            abandoned_intents = reconciliation.abandoned_intents.len(),
            "reconciled Placement state against durable compute resources"
        );
    }
    let scheduler = o3k_scheduler::Scheduler::new(placement.clone());
    let durable_store: Arc<dyn o3k_store::DurableStore> = store.clone();
    let network_lease_tasks =
        network::NetworkLeaseTaskRegistry::default().with_metrics((*metrics).clone());
    let network_dispatcher = network_dispatcher_from_env(
        coordination_store.clone(),
        durable_store.clone(),
        controller_id.clone(),
        controller_epoch.clone(),
        network_lease_tasks.clone(),
    )?;
    if fabric_domain_id.is_some() {
        let dispatcher = network_dispatcher
            .as_deref()
            .ok_or("O3K_FABRIC_DOMAIN_ID requires network-agent target dispatch")?;
        network::validate_fabric_control_targets(&network_service, dispatcher).await?;
    }
    let public_allocator = public_allocator_from_env(&config.data_dir)?;
    let public_allocator_for_binding = public_allocator_from_env(&config.data_dir)?.map(Arc::new);
    let network_external_realm_id = std::env::var("O3K_NETWORK_EXTERNAL_REALM_ID")
        .ok()
        .map(|value| Uuid::parse_str(&value))
        .transpose()?;
    if fabric_domain_id.is_some() && std::env::var_os("O3K_NETWORK_FENCING_TOKEN").is_some() {
        return Err(
            "O3K_NETWORK_FENCING_TOKEN is legacy-only and cannot be configured with Fabric v3"
                .into(),
        );
    }
    let network_controller = o3k_network::NetworkControllerLease {
        controller_id: controller_id.to_string(),
        controller_epoch: controller_epoch.to_string(),
        // Fabric v3 commands receive their authority only after the
        // target-aware dispatcher acquires the per-agent coordination lease.
        // Zero is an inert placeholder and can never authorize provider work.
        fencing_token: if fabric_domain_id.is_some() {
            0
        } else {
            std::env::var("O3K_NETWORK_FENCING_TOKEN")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(1)
        },
    };
    let fabric_reconciler = match (fabric_domain_id, network_dispatcher.as_ref()) {
        (Some(fabric_domain_id), Some(dispatcher)) => {
            Some(Arc::new(network::FabricRealmReconciler {
                network: network_service.clone(),
                coordination: coordination_store.clone(),
                durable: durable_store.clone(),
                registry: Arc::new(registry.clone()),
                dispatcher: dispatcher.clone(),
                controller: network_controller.clone(),
                fabric_domain_id,
                network_external_realm_id,
                public_allocator: public_allocator_for_binding.clone(),
                reconciliation_locks: Arc::new(std::sync::Mutex::new(
                    std::collections::BTreeMap::new(),
                )),
                lease_tasks: network_lease_tasks.clone(),
            }))
        }
        (Some(_), None) => {
            return Err("O3K_FABRIC_DOMAIN_ID requires target-aware network-agent dispatch".into());
        }
        (None, _) => None,
    };
    let network_agent_identity = match (
        std::env::var("O3K_NETWORK_AGENT_ID").ok(),
        std::env::var("O3K_NETWORK_AGENT_EPOCH").ok(),
    ) {
        (Some(agent_id), Some(agent_epoch)) => Some(o3k_network::NetworkAgentIdentity {
            agent_id,
            agent_epoch,
        }),
        (None, None) => None,
        _ => {
            return Err(
                "O3K_NETWORK_AGENT_ID and O3K_NETWORK_AGENT_EPOCH must be set together".into(),
            );
        }
    };
    let agent_control_enabled = config.provider == o3k_config::Provider::Agent
        && config.compute_server_certificate.is_some()
        && config.compute_server_private_key.is_some()
        && config.compute_client_ca.is_some();
    let binding_projector = Arc::new(NetworkBindingProjector {
        network: network_service.clone(),
        registry: Arc::new(registry.clone()),
        network_dispatcher: network_dispatcher.clone(),
        network_controller: network_controller.clone(),
        network_external_realm_id,
        network_agent: network_agent_identity.clone(),
        fabric_reconciler: fabric_reconciler.clone(),
        public_allocator: public_allocator_for_binding.clone(),
        unbind_lock: Arc::new(tokio::sync::Mutex::new(())),
    });

    // Build compute service based on configured provider.
    let mut compute_service = if config.provider == o3k_config::Provider::Agent {
        let resolver = Arc::new(DaemonCreateResolver {
            store: store.clone(),
            image: image_service.clone(),
            network: network_service.clone(),
            config_drive: config_drive_store.clone(),
            network_dispatcher: network_dispatcher.clone(),
            fabric_reconciler: fabric_reconciler.clone(),
            network_controller: network_controller.clone(),
            network_external_realm_id,
            network_agent: network_agent_identity.clone(),
            public_allocator: public_allocator_for_binding.clone(),
        });
        o3k_compute::ComputeService::new(
            store.clone(),
            Arc::new(
                o3k_compute_agent::AgentComputeProvider::new_with_store(
                    registry.clone(),
                    resolver.clone(),
                    Some(store.clone()),
                )
                .with_artifact_resolver(resolver),
            ),
            audit_sink.clone(),
        )
        .with_binding_projector(binding_projector.clone())
        .with_config_drive_cleaner(config_drive_store.clone())
    } else {
        match config.provider {
            o3k_config::Provider::Libvirt => {
                return Err(o3k_config::ConfigError::DirectLibvirtProviderUnavailable.into());
            }
            o3k_config::Provider::Fake => o3k_compute::ComputeService::new(
                store.clone(),
                Arc::new(o3k_provider::FakeComputeProvider::new()),
                audit_sink.clone(),
            )
            .with_binding_projector(binding_projector.clone()),
            o3k_config::Provider::CellHv => {
                let provider = o3k_cellhv::CellHvProvider::connect(&o3k_cellhv::CellHvConfig {
                    endpoint: config
                        .cellhv_endpoint
                        .clone()
                        .ok_or("missing CellHV endpoint")?,
                    expected_version: config
                        .cellhv_expected_version
                        .clone()
                        .ok_or("missing CellHV expected version")?,
                    ca_certificate: config.cellhv_ca_certificate.clone(),
                    client_certificate: config.cellhv_client_certificate.clone(),
                    client_key: config.cellhv_client_key.clone(),
                })
                .await?;
                o3k_compute::ComputeService::new(
                    store.clone(),
                    Arc::new(provider),
                    audit_sink.clone(),
                )
                .with_binding_projector(binding_projector.clone())
            }
            o3k_config::Provider::Agent => unreachable!("agent provider handled above"),
        }
    };
    if config.testlab_bootstrap_flavors {
        compute_service =
            compute_service.with_bootstrap_flavors(o3k_compute::testlab_bootstrap_flavors());
    }
    compute_service = compute_service.with_coordination(
        coordination_store.clone(),
        controller_id.clone(),
        controller_epoch.clone(),
    );
    compute_service = compute_service.with_required_audit_publisher(audit_sink.clone());
    compute_service = compute_service.with_metrics((*metrics).clone());
    if agent_control_enabled {
        compute_service = compute_service
            .with_scheduler(scheduler)
            .with_agent_registry(Arc::new(registry.clone()));
    }
    let mut external_cinder_client: Option<Arc<o3k_cinder::CinderClient>> = None;
    if let (Some(cinder_password), Ok(cinder_endpoint)) = (
        config.cinder_password(),
        std::env::var("O3K_CINDER_ENDPOINT"),
    ) {
        let catalog_endpoint = format!("http://{}", config.listen_addr);
        let cinder_client = Arc::new(o3k_cinder::CinderClient::new(
            o3k_cinder::CinderClientConfig {
                keystone_endpoint: catalog_endpoint,
                cinder_endpoint,
                username: "cinder".to_owned(),
                password: o3k_identity::Secret::new(cinder_password.expose().to_owned()),
                domain_name: "Default".to_owned(),
            },
        ));
        compute_service = compute_service.with_attachment_provider(cinder_client.clone());
        external_cinder_client = Some(cinder_client);
        info!("external Cinder attachment client enabled");
    }
    let inventory_task = agent_control_enabled.then(|| {
        o3k_compute::spawn_agent_inventory_publisher(
            Arc::new(registry.clone()),
            placement.clone(),
            registry.registration_notify(),
        )
    });
    let compute_ready = if config.provider == o3k_config::Provider::Agent && agent_control_enabled {
        // The authenticated agent is deliberately started after o3kd's health
        // endpoint.  A capability probe before registration would permanently
        // publish `not_ready`, deadlocking the agent bootstrap.  The compute
        // process owns the agent-registration/libvirt readiness gate; o3kd's
        // readyz here means that its authenticated control endpoint can accept
        // that registration.  If the control task later stops, the task below
        // clears readiness again.
        info!("agent control plane is ready for authenticated registration");
        true
    } else {
        match tokio::time::timeout(
            Duration::from_secs(5),
            compute_service.provider().capabilities(),
        )
        .await
        {
            Ok(Ok(capabilities)) => {
                info!(provider = %capabilities.provider_name, "compute provider is ready");
                true
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, "compute provider is not ready");
                false
            }
            Err(_) => {
                tracing::warn!("compute provider readiness probe timed out");
                false
            }
        }
    };
    let event_task = compute_service.spawn_agent_event_consumer(Arc::new(registry.clone()));
    let console_event_task = spawn_console_event_consumer(
        registry.subscribe_events(),
        console_service.clone(),
        console_store.clone(),
    );
    let attachment_reconciler = compute_service.spawn_attachment_reconciler(5);
    let create_convergence_reconciler = compute_service.spawn_create_convergence_reconciler(5);
    let lifecycle_convergence_reconciler =
        compute_service.spawn_lifecycle_convergence_reconciler(5);
    // #1035 repair discovery is an independent bounded schedule.  It must not
    // wait behind unrelated lifecycle convergence operations/provider calls.
    let orphan_endpoint_reconciler = compute_service.spawn_orphan_endpoint_reconciler(5);
    let extra_projects = parse_extra_project_seeds()?;
    let mut identity = match (config.bootstrap_password(), config.token_signing_key()) {
        (Some(password), Some(signing_key)) => {
            let catalog_endpoint = format!("http://{}", config.listen_addr);
            o3k_identity::seed_identity_defaults_in_region(
                identity_store.as_ref(),
                &o3k_identity::BootstrapConfig {
                    catalog_endpoint: catalog_endpoint.clone(),
                    bootstrap_password: o3k_identity::Secret::new(password.expose().to_owned()),
                    cinder_password: config
                        .cinder_password()
                        .map(|secret| o3k_identity::Secret::new(secret.expose().to_owned())),
                    cinder_endpoint: std::env::var("O3K_CINDER_ENDPOINT").ok(),
                    pbkdf2_iterations: 0,
                    extra_projects,
                },
                &catalog_region,
            )
            .await?;
            provision_testlab_federated_operator(identity_store.as_ref()).await?;
            let verification_keys = config
                .token_verification_keys()
                .iter()
                .map(|key| o3k_identity::Secret::new(key.expose().to_owned()))
                .collect();
            Some(
                o3k_identity::TokenService::load_with_verification_keys(
                    identity_store.clone(),
                    o3k_identity::Secret::new(signing_key.expose().to_owned()),
                    verification_keys,
                    Duration::from_secs(3600),
                )
                .await?
                .with_catalog_endpoint(catalog_endpoint.clone())
                // Keystone catalog/project projection of canonical O3K topology.
                .with_registry(o3k_kernel::KernelRegistry::standard_in_region(
                    &catalog_endpoint,
                    std::env::var("O3K_CINDER_ENDPOINT").ok().as_deref(),
                    &catalog_region,
                )),
            )
        }
        _ => {
            tracing::warn!(
                "identity is not configured: token authentication is disabled until O3K_BOOTSTRAP_PASSWORD and O3K_TOKEN_SIGNING_KEY are set (see scripts/generate-passwords.sh)"
            );
            None
        }
    };
    let oidc_validator = federated_oidc_validator_from_env()?;

    let authorized_agents = config
        .compute_authorized_agents
        .as_deref()
        .map(o3k_compute_agent::parse_authorized_agents)
        .transpose()?
        .unwrap_or_default();

    let mut native_manifest_registry = o3k_kernel::ManifestRegistry::new();
    // Core manifests publish cloud-wide availability over the canonical
    // topology reconstructed above (regions/AZs are references, never
    // invented here).
    native_manifest_registry
        .seed_core_with_locations(&native_locations)
        .map_err(|e| format!("native manifest seed_core failed: {e}"))?;
    if let Ok(manifest_directory) = std::env::var("O3K_MANIFEST_DIR") {
        let path = std::path::Path::new(&manifest_directory);
        native_manifest_registry
            .register_json_directory(path)
            .map_err(|e| format!("external manifest directory failed: {e}"))?;
        info!(directory = %path.display(), "external service manifests loaded");
    }

    // Canonical O3K location topology is the single source of region and
    // availability-domain truth (ADR-0181/SPEC-0038): durable store plus
    // converged deployment declarations, never derived from hosts, providers,
    // or backends (see the topology bootstrap above).
    native_locations
        .validate_manifest_registry(&native_manifest_registry)
        .map_err(|e| format!("service manifest references unknown location: {e}"))?;
    if !native_locations.is_empty() {
        info!(
            regions = native_locations.len(),
            "canonical native location topology configured"
        );
    }

    // Compatibility metadata is subordinate to the canonical manifests.  It
    // is registered only after identity validation, so an orphan projection
    // can never become a catalog service.
    // External Cinder is not an O3K native manifest (its API and lifecycle are
    // owned by the external deployment), but its canonical compatibility
    // identity still lives in the same authority. This lets the projection
    // remain lifecycle-gated without making native discovery claim Cinder.
    if external_cinder_client.is_some() {
        native_manifest_registry
            .register_external_service(
                "cinder",
                "cinder",
                o3k_kernel::ServiceLifecycleState::NotReady,
            )
            .map_err(|e| format!("external Cinder identity registration failed: {e}"))?;
    }
    let compatibility_template = o3k_kernel::KernelRegistry::standard_in_region(
        &format!("http://{}", config.listen_addr),
        std::env::var("O3K_CINDER_ENDPOINT").ok().as_deref(),
        &catalog_region,
    );
    compatibility_template
        .register_projections_into(&mut native_manifest_registry)
        .map_err(|e| format!("compatibility projection registration failed: {e}"))?;

    // Wire native API service adapters.
    let server_reader: Option<std::sync::Arc<dyn o3k_native_api::compute::ServerReader>> = Some(
        std::sync::Arc::new(crate::native_adapters::ServerReaderAdapter {
            service: std::sync::Arc::new(compute_service.clone()),
        }) as std::sync::Arc<dyn o3k_native_api::compute::ServerReader>,
    );
    let volume_reader: Option<std::sync::Arc<dyn o3k_native_api::volume::VolumeReader>> = Some(
        std::sync::Arc::new(crate::native_adapters::VolumeReaderAdapter {
            store: native_api_store.clone(),
            authorizer: std::sync::Arc::new(o3k_kernel::StaticAuthorizer::standard()),
        }) as std::sync::Arc<dyn o3k_native_api::volume::VolumeReader>,
    );
    let network_reader: Option<std::sync::Arc<dyn o3k_native_api::network::NetworkReader>> = Some(
        std::sync::Arc::new(crate::native_adapters::NetworkReaderAdapter {
            store: native_api_store.clone(),
            authorizer: std::sync::Arc::new(o3k_kernel::StaticAuthorizer::standard()),
        }) as std::sync::Arc<dyn o3k_native_api::network::NetworkReader>,
    );
    let operation_reader: std::sync::Arc<dyn o3k_native_api::operation::OperationReader> =
        std::sync::Arc::new(crate::native_adapters::OperationReaderAdapter {
            store: native_api_store.clone(),
        });
    let mut token_issuer: Option<std::sync::Arc<dyn o3k_native_api::auth::TokenIssuer>> =
        identity.as_ref().map(|id_service| {
            std::sync::Arc::new(crate::native_adapters::TokenIssuerAdapter {
                service: std::sync::Arc::new(id_service.clone()),
                oidc_validator: oidc_validator.clone(),
                installation: installation.clone(),
            }) as std::sync::Arc<dyn o3k_native_api::auth::TokenIssuer>
        });
    // The governance adapter shares the same identity snapshot as the token
    // issuer, so role/operator grant and revoke converge into subsequent token
    // issuance and scope discovery without a process restart.
    let external_controllers = external_controllers_from_config().await?;
    // The diagnostics controller probe needs the same external-controller set
    // that is later moved into the generic resource application, so keep a
    // private clone for it.
    let probe_external_controllers = external_controllers.clone();
    for (service_id, controller) in &external_controllers {
        let manifest = native_manifest_registry
            .get(service_id)
            .ok_or_else(|| format!("external controller has no manifest: {service_id}"))?;
        let capabilities = controller.capabilities().await;
        let declared_types = manifest
            .resource_types
            .iter()
            .map(|resource| resource.resource_type.to_string())
            .collect::<std::collections::BTreeSet<_>>();
        let required_actions = manifest
            .resource_types
            .iter()
            .flat_map(|resource| resource.operations.values().map(ToString::to_string))
            .collect::<std::collections::BTreeSet<_>>();
        if !capabilities
            .resource_types
            .iter()
            .all(|resource| declared_types.contains(resource))
            || !capabilities
                .actions
                .iter()
                .all(|action| manifest.actions.iter().any(|declared| declared == action))
            || !required_actions.iter().all(|action| {
                capabilities
                    .actions
                    .iter()
                    .any(|advertised| advertised == action)
            })
        {
            return Err(
                format!("external controller capabilities exceed manifest: {service_id}").into(),
            );
        }
        native_manifest_registry.register_controller(service_id, controller.session().clone())?;
        let health = controller.health().await;
        native_manifest_registry.update_controller_health(service_id, health)?;
    }

    // Native EA storage always crosses the dedicated mTLS executor boundary.
    // Missing executor identity is a fail-closed configuration error.
    let storage_fencing_token = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let native_lvm_provider: Option<Arc<o3k_storage::LvmStorageProvider>> = None;
    let native_storage_provider: Option<Arc<dyn o3k_storage::StorageProvider>> =
        if std::env::var_os("O3K_STORAGE_ENDPOINT").is_some() {
            Some(Arc::new(
                crate::composition::storage::RemoteStorageProvider::from_env(
                    std::env::var("O3K_STORAGE_AGENT_ID").map_err(|_| {
                        "O3K_STORAGE_AGENT_ID is required for storage executor".to_owned()
                    })?,
                    std::env::var("O3K_STORAGE_AGENT_EPOCH").map_err(|_| {
                        "O3K_STORAGE_AGENT_EPOCH is required for storage executor".to_owned()
                    })?,
                    storage_intent_epoch(&controller_epoch),
                    storage_fencing_token.clone(),
                )?,
            ) as Arc<dyn o3k_storage::StorageProvider>)
        } else {
            None
        };

    // Metering authority: the durable authority window is anchored once at
    // daemon start so consumption before this instant is never invented. The
    // same adapter is both the bounded read projection and the lifecycle write
    // projection, so reads and observations share one authority.
    let metering_clock: Arc<dyn Clock> = Arc::new(o3k_kernel::SystemClock);
    // A meter is advertised only when this composition can actually produce it:
    // the compute-instance meter requires the compute authority (always
    // configured by this composition root) and the volume allocation meter
    // requires a native storage provider.
    let metering_adapter = Arc::new(
        crate::native_adapters::MeteringAdapter::new(store.clone(), metering_clock.clone())
            .with_producible_meters(crate::native_adapters::metering::producible_meters(
                true,
                native_storage_provider.is_some(),
            )),
    );
    o3k_kernel::MeteringRepository::ensure_authority(&*store, metering_clock.now_unix_ms()).await?;
    let metering_observer: Arc<dyn o3k_kernel::LifecycleMeteringObserver> =
        metering_adapter.clone();
    // The compute service forwards the observer to its reconciliation journal
    // as well, so both the direct and the reconciled lifecycle paths project
    // the same compute-instance meter.
    compute_service = compute_service.with_metering_observer(metering_observer.clone());

    // First-party services remain in-process in the modular o3kd composition,
    // but they still publish the shared controller lifecycle state used by
    // native discovery and mutation dispatch.  Each readiness value is tied
    // to the dependency that the service actually needs; no manifest is
    // promoted to Ready merely because it was seeded.
    for (service_id, ready, detail) in [
        (
            "identity",
            token_issuer.is_some(),
            if token_issuer.is_some() {
                Some("identity service is configured".to_owned())
            } else {
                Some("identity service is not configured".to_owned())
            },
        ),
        (
            "image",
            true,
            Some("image service and repository are available".to_owned()),
        ),
        (
            "compute",
            compute_ready,
            Some(
                if compute_ready {
                    "compute provider is available"
                } else {
                    "compute provider is unavailable"
                }
                .to_owned(),
            ),
        ),
        (
            "network",
            true,
            Some("network service and repository are available".to_owned()),
        ),
        (
            "volume",
            native_storage_provider.is_some(),
            Some(
                if native_storage_provider.is_some() {
                    "native storage provider is available"
                } else {
                    "native storage provider is not configured"
                }
                .to_owned(),
            ),
        ),
    ] {
        if external_controllers.contains_key(service_id) {
            // An explicitly configured external controller owns its own
            // session/readiness and must not be replaced by in-process state.
            continue;
        }
        native_manifest_registry.register_in_process_controller(service_id, ready, detail)?;
    }

    // From this point onward every runtime consumer shares one canonical
    // service authority.  The Keystone adapter receives a derived facade
    // bound to this handle; it cannot maintain an independent inventory.
    let canonical_manifest_registry =
        std::sync::Arc::new(std::sync::RwLock::new(native_manifest_registry));
    // External Cinder is advertised only after the real attachment client can
    // authenticate and execute a read against the configured service.  An
    // endpoint environment variable alone is never sufficient for Ready.
    let external_cinder_probe_task = external_cinder_client.map(|client| {
        let lifecycle_registry = canonical_manifest_registry.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                interval.tick().await;
                let ready = tokio::time::timeout(
                    Duration::from_secs(5),
                    client.list_volumes("eba29e2d-53de-461d-ae91-ede7402713cb"),
                )
                .await
                .is_ok_and(|result| result.is_ok());
                if let Ok(mut registry) = lifecycle_registry.write() {
                    let _ = registry.update_external_service_lifecycle(
                        "cinder",
                        if ready {
                            o3k_kernel::ServiceLifecycleState::Ready
                        } else {
                            o3k_kernel::ServiceLifecycleState::NotReady
                        },
                    );
                }
            }
        })
    });
    if let Some(identity_service) = identity.as_mut() {
        *identity_service = identity_service
            .clone()
            .with_manifest_registry(canonical_manifest_registry.clone());
    }
    token_issuer = identity.as_ref().map(|id_service| {
        std::sync::Arc::new(crate::native_adapters::TokenIssuerAdapter {
            service: std::sync::Arc::new(id_service.clone()),
            oidc_validator: oidc_validator.clone(),
            installation: installation.clone(),
        }) as std::sync::Arc<dyn o3k_native_api::auth::TokenIssuer>
    });
    let governance_identity = identity
        .as_ref()
        .map(|id_service| std::sync::Arc::new(id_service.clone()));
    // SPEC-0052 check 12 bounded native administrative IAM workflow. Startup
    let governance_admin_adapter =
        std::sync::Arc::new(crate::native_adapters::GovernanceAdminAdapter {
            store: native_api_store.clone(),
            identity: governance_identity.clone(),
            password_hash_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
        });
    let operator_bootstrap_adapter: std::sync::Arc<
        dyn o3k_native_api::operator_bootstrap::OperatorBootstrap,
    > = std::sync::Arc::new(crate::native_adapters::OperatorBootstrapAdapter {
        store: native_api_store.clone(),
        password_hash_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    });
    let storage_intent_epoch = storage_intent_epoch(&controller_epoch);
    let mut storage_fence_for_drain = None;
    let native_attachment_workflow_concrete: Option<Arc<NativeStorageAttachmentWorkflow>> =
        native_storage_provider.as_ref().map(|provider| {
            let storage_fence = LocalStorageFence {
                coordination: coordination_store.clone(),
                controller_id: controller_id.clone(),
                controller_epoch: controller_epoch.clone(),
                intent_epoch: storage_intent_epoch,
                execution_lock_path: config.data_dir.join("storage.execution.lock"),
                attempt: Arc::new(tokio::sync::Mutex::new(None)),
                quiescing: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                fencing_token: storage_fencing_token.clone(),
                metrics: Some((*metrics).clone()),
            };
            storage_fence_for_drain = Some(storage_fence.clone());
            let workflow = o3k_reconciler::storage_workflow::StorageAttachmentWorkflow::new(
                store.clone(),
                provider.clone(),
                Arc::new(LocalComputeAttachmentExecutor {
                    compute: Arc::new(compute_service.clone()),
                }),
                Arc::new(storage_fence.clone()),
            );
            Arc::new(NativeStorageAttachmentWorkflow {
                store: store.clone(),
                controller_epoch: storage_intent_epoch,
                workflow,
            })
        });
    let native_attachment_workflow: Option<Arc<dyn o3k_api::NativeAttachmentWorkflow>> =
        native_attachment_workflow_concrete
            .as_ref()
            .map(|workflow| workflow.clone() as Arc<dyn o3k_api::NativeAttachmentWorkflow>);
    // Server delete releases native volume attachments through the same
    // durable workflow as an explicit detach. The workflow's compute
    // executor captured an earlier clone of the compute service; the
    // releaser only needs the workflow handle, so wiring it here breaks no
    // initialization order.
    if let Some(workflow) = native_attachment_workflow.clone() {
        compute_service = compute_service.with_volume_attachment_releaser(Arc::new(
            super::composition::storage::NativeVolumeAttachmentReleaser {
                store: store.clone(),
                workflow,
            },
        ));
    }
    let native_volume_workflow: Option<Arc<dyn o3k_api::NativeVolumeWorkflow>> =
        native_storage_provider.as_ref().and_then(|provider| {
            let storage_fence = storage_fence_for_drain.clone()?;
            let target_agent_id = std::env::var("O3K_STORAGE_AGENT_ID").ok()?;
            let target_agent_epoch = std::env::var("O3K_STORAGE_AGENT_EPOCH").ok()?;
            let workflow = o3k_reconciler::native_volume_workflow::NativeVolumeWorkflow::new(
                store.clone(),
                provider.clone(),
                Arc::new(storage_fence),
            );
            Some(Arc::new(NativeStorageVolumeWorkflow {
                store: store.clone(),
                metering: Some(metering_observer.clone()),
                workflow,
                controller_epoch: storage_intent_epoch,
                target_agent_id,
                target_agent_epoch,
            }) as Arc<dyn o3k_api::NativeVolumeWorkflow>)
        });
    let generic_application: std::sync::Arc<dyn o3k_native_api::resource::ResourceApplication> =
        std::sync::Arc::new(crate::native_adapters::GenericResourceApplication {
            compute: std::sync::Arc::new(compute_service.clone()),
            image: Some(std::sync::Arc::new(image_service.clone())),
            network_service: std::sync::Arc::new(network_service.clone()),
            realm_deletion: fabric_reconciler.as_ref().map(|reconciler| {
                reconciler.clone()
                    as Arc<dyn crate::native_adapters::resource::RealmDeletionWorkflow>
            }),
            store: native_api_store.clone(),
            storage_provider: native_storage_provider.clone(),
            volume_workflow: native_volume_workflow.clone(),
            server: server_reader
                .clone()
                .ok_or("generic native application requires compute reader")?,
            network: network_reader
                .clone()
                .ok_or("generic native application requires network reader")?,
            external_controllers: std::sync::Arc::new(external_controllers),
            public_allocator: public_allocator_for_binding.clone(),
            public_address_workflow: Some(binding_projector.clone()),
            network_external_realm_id,
            attachment_workflow: native_attachment_workflow.as_ref().map(|workflow| {
                Arc::new(NativeAttachmentWorkflowAdapter(workflow.clone()))
                    as Arc<dyn o3k_native_api::resource::VolumeAttachmentWorkflow>
            }),
            metering: Some(metering_observer.clone()),
        });

    let composition_task = if let Ok(listen_addr) = std::env::var("O3K_COMPOSITION_LISTEN_ADDR") {
        let address: std::net::SocketAddr = listen_addr
            .parse()
            .map_err(|_| "invalid O3K_COMPOSITION_LISTEN_ADDR")?;
        let ca = std::env::var("O3K_COMPOSITION_CLIENT_CA")
            .map_err(|_| "O3K_COMPOSITION_CLIENT_CA is required")?;
        let certificate = std::env::var("O3K_COMPOSITION_SERVER_CERT")
            .map_err(|_| "O3K_COMPOSITION_SERVER_CERT is required")?;
        let key = std::env::var("O3K_COMPOSITION_SERVER_KEY")
            .map_err(|_| "O3K_COMPOSITION_SERVER_KEY is required")?;
        let service_id = std::env::var("O3K_COMPOSITION_SERVICE_ID")
            .map_err(|_| "O3K_COMPOSITION_SERVICE_ID is required")?;
        let service_principal = std::env::var("O3K_COMPOSITION_SERVICE_PRINCIPAL")
            .map_err(|_| "O3K_COMPOSITION_SERVICE_PRINCIPAL is required")?;
        let key_id = std::env::var("O3K_COMPOSITION_DELEGATION_KEY_ID")
            .map_err(|_| "O3K_COMPOSITION_DELEGATION_KEY_ID is required")?;
        let key_path = std::env::var("O3K_COMPOSITION_DELEGATION_KEY")
            .map_err(|_| "O3K_COMPOSITION_DELEGATION_KEY is required")?;
        let key_bytes = std::fs::read(key_path)?;
        let key_bytes: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| "delegation verification key must be 32 bytes")?;
        let verification_key = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| "invalid delegation verification key")?;
        let tls = o3k_service_sdk::tls::server(&ca, &certificate, &key)
            .map_err(|error| format!("composition TLS configuration failed: {error}"))?;
        let handler = std::sync::Arc::new(crate::native_adapters::CompositionResourceHandler {
            application: generic_application.clone(),
            store: native_api_store.clone(),
            manifests: std::sync::Arc::new(
                canonical_manifest_registry
                    .read()
                    .map_err(|_| "canonical manifest registry poisoned")?
                    .clone(),
            ),
            delegation_keys: std::collections::HashMap::from([(key_id.clone(), verification_key)]),
            dispatcher:
                o3k_native_api::resource::ResourceDispatcher::from_shared_manifest_registry(
                    canonical_manifest_registry.clone(),
                )
                .map_err(|_| "failed to build composition resource descriptors")?,
        });
        let service = o3k_service_sdk::composition::CompositionServiceAdapter::new(
            handler,
            service_id,
            service_principal,
        )
        .with_delegation_keys(
            "o3k-composition",
            std::collections::HashMap::from([(key_id, verification_key)]),
        );
        info!(address = %address, "generic composition service enabled");
        Some(tokio::spawn(async move {
            let mut builder = match tonic::transport::Server::builder().tls_config(tls) {
                Ok(builder) => builder,
                Err(error) => {
                    tracing::error!(%error, "composition server configuration failed");
                    return;
                }
            };
            if let Err(error) = builder
                .add_service(service.into_server())
                .serve(address)
                .await
            {
                tracing::error!(%error, "composition service stopped");
            }
        }))
    } else {
        None
    };

    let inspect_compute_service = compute_service.clone();
    // Native storage is always wired in this composition root; the adapter
    // selects the canonical native path when external Cinder is absent.
    let volume_attachments_enabled = true;
    let mut state = if let Some(identity) = identity {
        o3k_api::AppState::new()
            .with_identity(identity)
            .with_image(image_service)
            .with_network(network_service)
            .with_console(console_service.clone())
            .with_agent_registry(registry.clone())
            .with_volume_attachments_enabled(volume_attachments_enabled)
            .with_compute(compute_service)
    } else {
        o3k_api::AppState::new()
            .with_image(image_service)
            .with_network(network_service)
            .with_console(console_service)
            .with_agent_registry(registry.clone())
            .with_volume_attachments_enabled(volume_attachments_enabled)
            .with_compute(compute_service)
    };
    state = state.with_metrics(metrics.clone());
    if let Some(reconciler) = &fabric_reconciler {
        state = state.with_realm_deletion_workflow(
            reconciler.clone() as Arc<dyn o3k_api::RealmDeletionWorkflow>
        );
    }
    // Native pagination is reachable only when IAM is configured.  In the
    // IAM-disabled health/operational profile, keep the API unavailable and
    // avoid requiring production secrets solely to start healthz.
    let cursor_config = if token_issuer.is_some() {
        o3k_native_api::pagination::CursorConfig::from_env()
            .map_err(|error| format!("native cursor configuration failed: {error}"))?
    } else {
        o3k_native_api::pagination::CursorConfig::default()
    };
    let native_state = o3k_native_api::NativeApiState::new_shared(
        canonical_manifest_registry.clone(),
        cursor_config,
        token_issuer,
        server_reader,
        volume_reader,
        network_reader,
    )?;
    let lifecycle_lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    let enrollment_signer = std::env::var_os("O3K_ENROLLMENT_SIGNER").map(|path| {
        Arc::new(o3k_compute_agent::UnixSocketEnrollmentSigner::new(path))
            as Arc<dyn o3k_compute_agent::EnrollmentSigner>
    });
    let remote_enrollment = Arc::new(crate::native_adapters::RemoteEnrollmentAdapter {
        store: store.clone(),
        placement: placement.clone(),
        agents: std::sync::Arc::new(registry.clone()),
        locations: native_locations.clone(),
        signer: enrollment_signer,
        identity: Some(
            crate::native_adapters::InstallationIdentity::from_data_dir(&config.data_dir).map_err(
                |error| format!("remote enrollment installation identity failed: {error:?}"),
            )?,
        ),
        bootstrap_secret: config
            .bootstrap_secret()
            .map(|secret| secret.expose().to_owned()),
        lock: lifecycle_lock.clone(),
        readiness: state.clone(),
    });
    remote_enrollment
        .reconcile_pending_grants(unix_time_millis())
        .await
        .map_err(|error| format!("remote enrollment reconciliation failed: {error:?}"))?;
    let native_state = native_state
        .with_remote_enrollment_workflow(remote_enrollment.clone())
        .with_remote_credential_authority(remote_enrollment.clone())
        .with_host_replacement_workflow(remote_enrollment.clone())
        .with_bootstrap_workflow(std::sync::Arc::new(
            crate::native_adapters::BootstrapAdapter {
                store: store.clone(),
                placement: placement.clone(),
                agents: std::sync::Arc::new(registry.clone()),
                locations: native_locations.clone(),
                bootstrap_secret: config
                    .bootstrap_secret()
                    .map(|secret| secret.expose().to_owned()),
                lock: lifecycle_lock.clone(),
                readiness: state.clone(),
            },
        ))
        .with_composition_reader(std::sync::Arc::new(
            crate::native_adapters::CloudProfileAdapter {
                store: store.clone(),
                registry: canonical_manifest_registry.clone(),
            },
        ))
        .with_building_block_reader(std::sync::Arc::new(
            crate::native_adapters::BuildingBlockAdapter {
                store: store.clone(),
                placement: placement.clone(),
                agents: std::sync::Arc::new(registry.clone()),
                locations: native_locations.clone(),
                lifecycle_lock: lifecycle_lock.clone(),
            },
        ))
        .with_locations(std::sync::Arc::new(
            o3k_native_api::topology::TopologyGuard::new(native_locations.clone()),
        ))
        .with_topology_store(store.clone())
        .with_operation_reader(operation_reader)
        .with_quota_reader(std::sync::Arc::new(
            crate::native_adapters::QuotaReaderAdapter::new(store.clone()),
        ))
        .with_audit_reader(std::sync::Arc::new(
            crate::native_adapters::AuditReaderAdapter {
                store: store.clone(),
            },
        ))
        .with_governance_reader(std::sync::Arc::new(
            crate::native_adapters::GovernanceReaderAdapter {
                store: native_api_store.clone(),
                identity: governance_identity,
            },
        ))
        .with_governance_admin(governance_admin_adapter)
        .with_installation(installation)
        .with_operator_bootstrap(operator_bootstrap_adapter);
    let native_state = if let Some(secret) = config.bootstrap_secret() {
        native_state.with_bootstrap_secret(secret.expose().to_owned())
    } else {
        native_state
    };
    let native_state = native_state
        .with_resource_application(generic_application)
        .with_authorizer(std::sync::Arc::new(o3k_kernel::StaticAuthorizer::standard()));
    let native_lifecycle_registry = native_state
        .lifecycle_registry()
        .ok_or_else(|| "lifecycle registry not configured".to_owned())?;
    // Diagnostics reader adapter: projects canonical authority (lifecycle
    // registry, agent registry, placement store, location registry) into the
    // operator diagnostics contract. The same lifecycle registry is shared so
    // the projection always reflects the canonical controller state.
    let diagnostics_agents: std::sync::Arc<dyn o3k_provider::AgentNodeRegistry> =
        Arc::new(registry.clone());
    let diagnostics_adapter =
        std::sync::Arc::new(crate::native_adapters::DiagnosticsReaderAdapter::new(
            native_lifecycle_registry.clone(),
            diagnostics_agents,
            store.clone(),
            native_locations.clone(),
        ));
    let diagnostics_probe_task = spawn_diagnostics_controller_probe(
        native_lifecycle_registry.clone(),
        probe_external_controllers,
        diagnostics_adapter.observations(),
    );
    let metrics_sampler_task =
        spawn_metrics_sampler(metrics.clone(), store.clone(), registry.clone());
    let native_state = native_state.with_diagnostics_reader(diagnostics_adapter);
    // Bounded read projection of the same canonical metering authority the
    // lifecycle observer writes to.
    let native_state = native_state.with_metering_reader(metering_adapter.clone());
    state = state.with_native_api(native_state);
    state = state.with_metering_observer(metering_observer.clone());
    state = state.with_storage_store(store.clone());
    if let Some(provider) = native_storage_provider {
        state = state.with_storage_provider(provider);
    }
    if let Some(workflow) = native_volume_workflow {
        workflow
            .recover()
            .await
            .map_err(|error| format!("native volume recovery required before startup: {error}"))?;
        state = state.with_native_volume_workflow(workflow);
    }
    let native_storage_recovery_task =
        if let Some(workflow) = native_attachment_workflow_concrete.clone() {
            state = state.with_native_attachment_workflow(workflow.clone());
            if let Err(error) = workflow.recover_all().await {
                tracing::warn!(%error, "native storage attachment recovery is incomplete");
            }
            // Startup can race the previous controller's lease expiry. Keep
            // command recovery on the existing 5-second retry boundary so a
            // Busy takeover or in-flight command converges automatically.
            // Retroactive projection cleanup is a backlog repair that scans
            // every attachment projection plus its canonical row; running it
            // every 5 seconds would impose continuous read load for healthy
            // active attachments. Run it every 12 ticks (60 seconds) instead;
            // startup already runs it once via recover_all() above.
            const NATIVE_STORAGE_RECOVERY_INTERVAL: Duration = Duration::from_secs(5);
            const NATIVE_STORAGE_CLEANUP_EVERY_TICKS: u32 = 12;
            Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(NATIVE_STORAGE_RECOVERY_INTERVAL);
                interval.tick().await;
                let mut ticks_until_cleanup = NATIVE_STORAGE_CLEANUP_EVERY_TICKS;
                loop {
                    interval.tick().await;
                    if let Err(error) = workflow.recover_commands().await {
                        tracing::warn!(%error, "native storage recovery pass deferred");
                    }
                    ticks_until_cleanup -= 1;
                    if ticks_until_cleanup == 0 {
                        if let Err(error) = workflow.cleanup_stale_projections().await {
                            tracing::warn!(%error, "native storage projection cleanup deferred");
                        }
                        ticks_until_cleanup = NATIVE_STORAGE_CLEANUP_EVERY_TICKS;
                    }
                }
            }))
        } else {
            None
        };
    if let Some(allocator) = public_allocator {
        state = state.with_public_allocator(allocator);
    }
    if let Some(realm_id) = network_external_realm_id {
        state = state.with_network_external_realm(realm_id);
    }
    if let Some(dispatcher) = network_dispatcher {
        state = state.with_network_dispatcher(dispatcher, network_controller);
    }
    if let Some(agent) = network_agent_identity {
        state = state.with_network_agent_identity(agent);
    }
    if !config.network_gateway_realization {
        info!(
            "host-side L3 gateway realization disabled (O3K_NETWORK_GATEWAY_REALIZATION=disabled)"
        );
    }
    state = state.with_network_gateway_realization(config.network_gateway_realization);
    // Recover canonical gateway and gateway-attachment deletion reservations
    // after the execution boundary is available.  This is intentionally
    // startup work, not a replay of an HTTP request.
    o3k_api::recover_l3_gateway_operations(&state).await;
    // A production bootstrap profile is not ready until canonical init/join
    // state is durable. TestLab/legacy profiles without a bootstrap secret
    // retain their existing compute readiness semantics.
    let bootstrap_ready = if config.bootstrap_secret().is_some() {
        store
            .get_bootstrap_state("default")
            .await
            .ok()
            .flatten()
            .is_some_and(|record| record.phase == "ready")
    } else {
        true
    };
    // Keep runtime/provider and canonical bootstrap readiness independent.
    // The bootstrap adapter updates only its gate after init/join durably
    // reaches `ready`; a control-plane failure therefore cannot be masked by
    // a concurrent bootstrap transition.
    state.set_runtime_ready(compute_ready);
    state.set_bootstrap_ready(bootstrap_ready);
    let control_task = match (
        config.compute_server_certificate.clone(),
        config.compute_server_private_key.clone(),
        config.compute_client_ca.clone(),
    ) {
        (Some(server_certificate), Some(server_private_key), Some(client_ca_certificate)) => {
            let server = o3k_compute_agent::ControlPlaneServer {
                registry: registry.clone(),
                address: config.compute_control_addr,
                tls: o3k_compute_agent::ControlPlaneTls {
                    server_certificate,
                    server_private_key,
                    client_ca_certificate,
                },
                authorized_agents,
            };
            let readiness = state.clone();
            let lifecycle_readiness = native_lifecycle_registry.clone();
            info!(address = %config.compute_control_addr, "compute-agent control plane enabled");
            Some(tokio::spawn(async move {
                let result = server.serve(control_shutdown_signal()).await;
                if let Err(error) = &result {
                    readiness.set_runtime_ready(false);
                    if let Ok(mut registry) = lifecycle_readiness.write() {
                        let _ = registry.update_controller_health(
                            "compute",
                            o3k_kernel::controller::ControllerHealth {
                                healthy: false,
                                detail: Some("compute-agent control plane stopped".to_owned()),
                                protocol_version: o3k_kernel::controller::ProtocolVersion::V1,
                            },
                        );
                    }
                    tracing::error!(%error, "compute-agent control plane stopped before shutdown");
                }
                let _ = result;
            }))
        }
        _ => {
            info!(
                "compute-agent control plane disabled; configure all compute TLS paths to enable it"
            );
            None
        }
    };
    let _enrollment_task = match (
        std::env::var("O3K_ENROLLMENT_LISTEN_ADDR").ok(),
        config.compute_server_certificate.clone(),
        config.compute_server_private_key.clone(),
        config.compute_client_ca.clone(),
        std::env::var_os("O3K_ENROLLMENT_SIGNER"),
    ) {
        (
            Some(address),
            Some(server_certificate),
            Some(server_private_key),
            Some(client_ca_certificate),
            Some(signer_path),
        ) => {
            let address: std::net::SocketAddr = match address.parse() {
                Ok(value) => value,
                Err(_) => {
                    tracing::error!("invalid O3K_ENROLLMENT_LISTEN_ADDR");
                    return Err("invalid enrollment listener address".into());
                }
            };
            if !address.ip().is_loopback() {
                tracing::error!(%address, "enrollment listener must be loopback-only");
                return Err("enrollment listener must bind to loopback".into());
            }
            let service = o3k_compute_agent::EnrollmentServiceHandle::new(
                o3k_compute_agent::DurableComputeEnrollmentService::new(
                    o3k_compute_agent::EnrollmentIssuer::new(
                        Vec::new(),
                        o3k_compute_agent::UnixSocketEnrollmentSigner::new(signer_path),
                    ),
                    crate::native_adapters::StoreEnrollmentGrants(store.clone()),
                ),
            );
            let tls = o3k_compute_agent::ControlPlaneTls {
                server_certificate,
                server_private_key,
                client_ca_certificate,
            };
            Some(tokio::spawn(async move {
                let listener = match tokio::net::TcpListener::bind(address).await {
                    Ok(value) => value,
                    Err(error) => {
                        tracing::error!(%error, "enrollment listener bind failed");
                        return;
                    }
                };
                if let Err(error) =
                    o3k_compute_agent::ControlPlaneServer::serve_enrollment_listener(
                        listener,
                        tls,
                        service,
                        control_shutdown_signal(),
                    )
                    .await
                {
                    tracing::error!(%error, "enrollment listener stopped");
                }
            }))
        }
        _ => None,
    };
    let inspect_probe_task = agent_inspect_probe_from_env(inspect_compute_service);
    let fabric_recovery_task = fabric_reconciler.as_ref().map(|reconciler| {
        network::spawn_fabric_recovery(
            Arc::clone(reconciler),
            durable_store.clone(),
            registry.registration_notify(),
        )
    });

    Ok(Composition {
        state,
        metrics: metrics.clone(),
        _store_access_lock: startup_locks.store_lock.take(),
        controller_id,
        controller_epoch,
        coordination_store,
        operation_store: durable_store,
        network_lease_tasks,
        compute_agent_registry: registry.clone(),
        storage_fence: storage_fence_for_drain,
        native_lvm_provider,
        session_heartbeat_task,
        event_task,
        console_event_task,
        attachment_reconciler,
        create_convergence_reconciler,
        lifecycle_convergence_reconciler,
        orphan_endpoint_reconciler,
        fabric_recovery_task,
        inventory_task,
        composition_task,
        native_storage_recovery_task,
        control_task,
        inspect_probe_task,
        diagnostics_probe_task,
        metrics_sampler_task,
        external_cinder_probe_task,
    })
}

/// Periodically samples bounded process-level state: durable non-terminal
/// operations, database pool connections and readiness probe latency, and
/// compute-agent session counts. Only fixed state vocabularies are exported.
fn spawn_metrics_sampler(
    metrics: Arc<o3k_metrics::Metrics>,
    store: Arc<o3k_store::O3kStore>,
    registry: o3k_compute_agent::NodeRegistry,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let backend = store.pool_metrics().backend;
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            let pool = store.pool_metrics();
            metrics.set_db_pool_connections("o3kd", backend, "total", pool.total);
            metrics.set_db_pool_connections("o3kd", backend, "idle", pool.idle);

            let probe_started = std::time::Instant::now();
            let probe_success =
                tokio::time::timeout(Duration::from_secs(5), store.readiness_check())
                    .await
                    .is_ok_and(|result| result.is_ok());
            metrics.record_db_probe("o3kd", backend, probe_success, probe_started.elapsed());

            apply_operation_state_sample(&metrics, store.operation_state_counts().await);

            let sessions = registry.session_counts().await;
            metrics.set_agent_sessions("o3kd", "registered_node", sessions.registered_nodes);
            metrics.set_agent_sessions("o3kd", "active_connection", sessions.active_connections);
        }
    })
}

/// Applies one bounded operation-state sample. On a store error the gauge
/// values are left untouched (retaining the last successful sample) and a
/// bounded failure counter/log records that the gauges are stale; a failed
/// query must never be reported as zero operations.
fn apply_operation_state_sample(
    metrics: &o3k_metrics::Metrics,
    result: Result<Vec<(o3k_store::OperationState, u64)>, o3k_store::StoreError>,
) {
    let operations = match result {
        Ok(operations) => operations,
        Err(error) => {
            tracing::warn!(
                %error,
                "bounded metrics operation-state sample failed; retaining last successful operation gauges"
            );
            metrics.record_sampler_error("o3kd", "operation_state_counts");
            return;
        }
    };
    let mut counts = [
        ("pending", 0u64),
        ("running", 0u64),
        ("retryable", 0u64),
        ("unknown_outcome", 0u64),
    ];
    for (state, count) in operations {
        let label = match state {
            o3k_store::OperationState::Pending => "pending",
            o3k_store::OperationState::Running => "running",
            o3k_store::OperationState::Retryable => "retryable",
            o3k_store::OperationState::UnknownOutcome => "unknown_outcome",
            o3k_store::OperationState::Succeeded | o3k_store::OperationState::Failed => continue,
        };
        if let Some((_, slot)) = counts.iter_mut().find(|(name, _)| *name == label) {
            *slot = count;
        }
    }
    for (state, count) in counts {
        metrics.set_operations_state("o3kd", state, count);
    }
}

/// Spawns the periodic external-controller re-probe task for operator
/// diagnostics.
///
/// Every 15 seconds it walks the controllers present in the shared lifecycle
/// registry. For each service backed by an external controller it issues a
/// bounded health probe (5s timeout): on success it records the reported
/// health and on timeout it synthesizes an unhealthy health so a dead external
/// controller can never stay `healthy` forever. In-process services have no
/// transport I/O; they are simply re-observed. Every probe records a fresh
/// observation timestamp so the projection can distinguish "observed" from
/// "stale" services.
fn spawn_diagnostics_controller_probe(
    registry: std::sync::Arc<std::sync::RwLock<o3k_kernel::ManifestRegistry>>,
    external_controllers: std::collections::BTreeMap<
        String,
        std::sync::Arc<o3k_service_sdk::GrpcControllerAdapter>,
    >,
    observations: std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, i64>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        interval.tick().await;
        loop {
            interval.tick().await;
            let controller_ids: Vec<String> = match registry.read() {
                Ok(reg) => reg
                    .all_controllers()
                    .into_iter()
                    .map(|registration| registration.service_id.clone())
                    .collect(),
                Err(_) => continue,
            };
            for service_id in controller_ids {
                if let Some(controller) = external_controllers.get(&service_id) {
                    let health = tokio::time::timeout(Duration::from_secs(5), controller.health())
                        .await
                        .unwrap_or(o3k_kernel::controller::ControllerHealth {
                            healthy: false,
                            detail: None,
                            protocol_version: o3k_kernel::controller::ProtocolVersion::V1,
                        });
                    if let Ok(mut reg) = registry.write() {
                        let _ = reg.update_controller_health(&service_id, health);
                    }
                }
                // In-process services re-observe configuration without I/O;
                // external controllers record an observation after their probe.
                // The timestamp is taken at the moment of observation, not at
                // the loop start: a serial probe pass over a large fleet can
                // otherwise record an observation far older than the
                // 75 s freshness threshold for controllers that were just
                // confirmed healthy.
                if let Ok(mut observations) = observations.write() {
                    let observed_at = crate::native_adapters::diagnostics::now_unix_ms();
                    observations.insert(service_id, observed_at);
                }
            }
        }
    })
}

/// Waits for Ctrl+C or SIGTERM and then clears runtime readiness. Kept as
/// the signal-only entry point; backup-capable compositions use
/// [`shutdown_signal_with_backup`].
pub async fn shutdown_signal(state: o3k_api::AppState) {
    // A Notify nobody signals keeps the plain signal-only path unchanged.
    shutdown_signal_with_backup(state, Arc::new(tokio::sync::Notify::new())).await;
}

/// Waits for Ctrl+C, SIGTERM, or an authenticated backup handoff request.
/// Every exit path clears runtime readiness, so the axum serve ends
/// identically for an OS signal and for a backup-triggered handoff.
pub async fn shutdown_signal_with_backup(
    state: o3k_api::AppState,
    backup: Arc<tokio::sync::Notify>,
) {
    let ctrl_c = async { tokio::signal::ctrl_c().await };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
                Ok(())
            }
            Err(error) => Err(error),
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<Option<()>>();

    tokio::select! {
        result = ctrl_c => match result {
            Ok(()) => info!("received Ctrl+C, shutting down"),
            Err(error) => tracing::error!(%error, "Ctrl+C handler failed; shutting down"),
        },
        result = terminate => match result {
            Ok(()) => info!("received SIGTERM, shutting down"),
            Err(error) => tracing::error!(%error, "SIGTERM handler failed; shutting down"),
        },
        _ = backup.notified() => {
            info!("backup handoff admitted, shutting down for lock transfer");
        },
    }
    state.set_runtime_ready(false);
}

#[cfg(test)]
mod pp4_endpoint_lifecycle;
#[cfg(test)]
mod tests {
    use super::{
        DaemonCreateResolver, NetworkBindingProjector, durable_admission_metadata,
        locations_from_declarations, placement_consumer_ids,
    };
    use crate::composition::compute::validate_inspect_probe_paths;
    use o3k_compute::PortBindingProjector;
    use std::net::Ipv4Addr;
    use std::path::Path;
    use std::sync::Arc;
    use uuid::Uuid;

    #[test]
    fn corrupt_durable_admission_metadata_fails_closed() {
        let mut bootstrap = o3k_store::BootstrapStateRecord {
            state_id: "default".into(),
            generation: 3,
            phase: "ready".into(),
            cloud_identity_id: "cloud".into(),
            cloud_profile_id: "default".into(),
            enrolled_agents: r#"{"host-a":"fingerprint"}"#.into(),
            enrolled_agent_epochs: r#"{"host-a":"epoch-1"}"#.into(),
            revoked_agents: r#"{"host-a":true}"#.into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        };
        for (field, value) in [
            ("enrolled_agents", "not-json"),
            ("enrolled_agents", "[\"host-a\"]"),
            ("enrolled_agent_epochs", "not-json"),
            ("enrolled_agent_epochs", "[\"epoch-1\"]"),
            ("revoked_agents", "not-json"),
            ("revoked_agents", "[\"host-a\"]"),
        ] {
            match field {
                "enrolled_agents" => bootstrap.enrolled_agents = value.into(),
                "enrolled_agent_epochs" => bootstrap.enrolled_agent_epochs = value.into(),
                "revoked_agents" => bootstrap.revoked_agents = value.into(),
                _ => unreachable!(),
            }
            assert!(
                durable_admission_metadata(&bootstrap).is_err(),
                "{field} value should fail closed: {value}"
            );
            bootstrap.enrolled_agents = r#"{"host-a":"fingerprint"}"#.into();
            bootstrap.enrolled_agent_epochs = r#"{"host-a":"epoch-1"}"#.into();
            bootstrap.revoked_agents = r#"{"host-a":true}"#.into();
        }
        bootstrap.enrolled_agent_epochs = "{}".into();
        bootstrap.revoked_agents = r#"{"host-a":false}"#.into();
        assert!(durable_admission_metadata(&bootstrap).is_err());
    }

    #[test]
    fn operation_state_sampler_retains_last_values_on_store_error() {
        let metrics = o3k_metrics::Metrics::new();
        super::apply_operation_state_sample(
            &metrics,
            Ok(vec![
                (o3k_store::OperationState::Pending, 3),
                (o3k_store::OperationState::UnknownOutcome, 2),
            ]),
        );
        let first = metrics.render();
        assert!(first.contains("o3k_operations{service=\"o3kd\",state=\"pending\"} 3"));
        assert!(first.contains("o3k_operations{service=\"o3kd\",state=\"unknown_outcome\"} 2"));

        super::apply_operation_state_sample(
            &metrics,
            Err(o3k_store::StoreError::OperationEnumerationUnavailable),
        );
        let after_error = metrics.render();
        assert!(
            after_error.contains("o3k_operations{service=\"o3kd\",state=\"pending\"} 3"),
            "store error fabricated zero pending operations: {after_error}"
        );
        assert!(
            after_error.contains("o3k_operations{service=\"o3kd\",state=\"unknown_outcome\"} 2"),
            "store error fabricated zero unknown-outcome operations: {after_error}"
        );
        assert!(after_error.contains(
            "o3k_metrics_sampler_errors_total{sampler=\"operation_state_counts\",service=\"o3kd\"} 1"
        ));
    }

    #[derive(Clone, Default)]
    struct RecordingNetworkDispatcher {
        commands: Arc<std::sync::Mutex<Vec<o3k_network::NetworkPlanCommand>>>,
    }

    fn compute_snapshot(
        agent_id: &str,
        host_id: &str,
        epoch: &str,
    ) -> o3k_provider::AgentNodeSnapshot {
        o3k_provider::AgentNodeSnapshot {
            agent_id: agent_id.to_owned(),
            host_id: host_id.to_owned(),
            agent_epoch: epoch.to_owned(),
            availability: o3k_provider::AgentAvailability::Available,
            administrative_state: o3k_provider::AgentAdministrativeState::Enabled,
            capabilities: o3k_provider::AgentCapabilities {
                agent_provider_name: "test".to_owned(),
                agent_provider_version: "1".to_owned(),
                max_vcpus: 8,
                max_memory_mib: 8192,
                max_disk_gb: 100,
                lifecycle_actions: vec!["create".to_owned()],
                console_log: false,
                flags: Vec::new(),
            },
        }
    }

    #[async_trait::async_trait]
    impl o3k_network::NetworkPlanDispatcher for RecordingNetworkDispatcher {
        async fn target_for_host(
            &self,
            host_id: &str,
        ) -> Result<Option<o3k_network::NetworkAgentIdentity>, o3k_network::NetworkDispatchError>
        {
            let suffix = host_id.strip_prefix("host-").ok_or_else(|| {
                o3k_network::NetworkDispatchError::Rejected("unknown test host".to_owned())
            })?;
            Ok(Some(o3k_network::NetworkAgentIdentity {
                agent_id: format!("network-agent-{suffix}"),
                agent_epoch: "network-epoch-1".to_owned(),
            }))
        }

        fn configured_target_hosts(&self) -> Vec<String> {
            ["host-a", "host-b", "host-c"]
                .into_iter()
                .map(str::to_owned)
                .collect()
        }

        async fn dispatch(
            &self,
            command: o3k_network::NetworkPlanCommand,
        ) -> Result<o3k_network::NetworkPlanStatus, o3k_network::NetworkDispatchError> {
            self.commands
                .lock()
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
                .push(command);
            Ok(o3k_network::NetworkPlanStatus::Succeeded)
        }
    }

    #[test]
    fn location_config_parses_region_topology_deterministically() -> Result<(), String> {
        let raw = r#"[{"id":"region-b","availability_domains":[{"id":"az-2"},{"id":"az-1"}]},
                          {"id":"region-a","availability_domains":[{"id":"az-3"}]}]"#
            .to_owned();
        let locations = locations_from_declarations(&raw).map_err(|e| e.to_string())?;
        let ids: Vec<&str> = locations
            .regions()
            .iter()
            .map(|region| region.id.as_str())
            .collect();
        assert_eq!(ids, vec!["region-a", "region-b"]);
        let azs: Vec<&str> = locations
            .availability_domains_of("region-b")
            .iter()
            .map(|az| az.id.as_str())
            .collect();
        assert_eq!(azs, vec!["az-1", "az-2"]);
        Ok(())
    }

    #[test]
    fn location_config_rejects_duplicate_region() {
        let raw = r#"[{"id":"region-a"},{"id":"region-a"}]"#.to_owned();
        let text = locations_from_declarations(&raw)
            .map(|_| "ok".to_owned())
            .unwrap_or_else(|error| error.to_string());
        assert!(text.contains("duplicate region"), "unexpected: {text}");
    }

    #[test]
    fn location_config_rejects_ambiguous_availability_domain() {
        let raw = r#"[{"id":"region-a","availability_domains":[{"id":"az-1"}]},
                       {"id":"region-b","availability_domains":[{"id":"az-1"}]}]"#
            .to_owned();
        let text = locations_from_declarations(&raw)
            .map(|_| "ok".to_owned())
            .unwrap_or_else(|error| error.to_string());
        assert!(text.contains("ambiguous"), "unexpected: {text}");
    }

    #[test]
    fn config_drive_iso_is_published_beside_owned_instance_directory() -> Result<(), String> {
        let server_id = Uuid::now_v7();
        let directory = Path::new("/var/lib/o3k-testlab/config-drive").join(server_id.to_string());
        let output = DaemonCreateResolver::config_drive_iso_path(&directory, server_id)
            .map_err(|error| error.to_string())?;
        let parent = directory
            .parent()
            .ok_or_else(|| "instance directory should have a parent".to_owned())?;
        assert_eq!(output, parent.join(format!("{server_id}.iso")));
        Ok(())
    }

    #[test]
    fn placement_startup_consumer_set_is_live_sorted_and_deduplicated() {
        let live = Uuid::now_v7();
        let deleted = Uuid::now_v7();
        let resources = vec![
            o3k_store::ResourceRecord {
                id: deleted,
                kind: "compute_instance".to_owned(),
                project_id: "p".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: String::new(),
                observed_state: "DELETED".to_owned(),
                provider_id: None,
            },
            o3k_store::ResourceRecord {
                id: live,
                kind: "compute_instance".to_owned(),
                project_id: "p".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: String::new(),
                observed_state: "ACTIVE".to_owned(),
                provider_id: None,
            },
        ];
        assert_eq!(placement_consumer_ids(&resources), vec![live.to_string()]);
    }

    #[test]
    fn agent_inspect_probe_rejects_invalid_relative_traversal_or_symlinked_paths() {
        assert!(!validate_inspect_probe_paths(
            Some("relative/path.json"),
            None
        ));
        assert!(!validate_inspect_probe_paths(
            Some("/tmp/valid-output.json"),
            Some("/tmp/../etc/passwd")
        ));
        assert!(validate_inspect_probe_paths(
            Some("/tmp/valid-output.json"),
            Some("/tmp/valid-resource-file")
        ));
    }

    #[tokio::test]
    async fn console_observation_rejects_stale_replay_for_deleted_or_absent_resource()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3kd-console-guard-{}", Uuid::now_v7()));
        let sqlite_path = root.with_extension("sqlite");
        std::fs::create_dir_all(&root)?;
        let store = Arc::new(o3k_store::testkit::open_file(&sqlite_path).await?);
        let store_handle: Arc<dyn o3k_store::DurableStore> = store.clone();
        let console = o3k_console::ConsoleService::open(root.join("console"))?;

        let live_id = Uuid::now_v7();
        let deleted_id = Uuid::now_v7();
        let absent_id = Uuid::now_v7();
        let record = |id: Uuid, observed_state: &str| o3k_store::ResourceRecord {
            id,
            kind: "compute_instance".to_owned(),
            project_id: "project-a".to_owned(),
            generation: 1,
            observed_generation: 1,
            desired_state: "{}".to_owned(),
            observed_state: observed_state.to_owned(),
            provider_id: None,
        };
        store_handle
            .insert_resource(&record(live_id, "ACTIVE"))
            .await?;
        // The delete projection keeps a DELETED tombstone (issue #89, defect
        // 4: a crash + journal replay must not resurrect the console log).
        store_handle
            .insert_resource(&record(deleted_id, "DELETED"))
            .await?;

        let (sender, receiver) = tokio::sync::broadcast::channel(16);
        let task = super::spawn_console_event_consumer(receiver, console.clone(), store_handle);
        let observation = |resource_id: Uuid, bytes: &[u8]| {
            o3k_provider::AgentEvent::Observation(Box::new(o3k_provider::AgentObservation {
                agent_id: "agent-1".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                resource_id,
                provider_resource_id: None,
                state: o3k_provider::InstanceState::Running,
                operation_id: Uuid::now_v7(),
                operation_state: o3k_provider::AgentOperationState::Succeeded,
                observation_sequence: 1,
                observed_at_unix_ms: 0,
                redacted_message: None,
                console_log_bytes: bytes.to_vec(),
                console_log_offset: 0,
                console_log_complete: true,
                console_log_truncated: false,
                block_device: None,
            }))
        };
        sender.send(observation(deleted_id, b"stale delete replay"))?;
        sender.send(observation(absent_id, b"stale absent replay"))?;
        sender.send(observation(live_id, b"live boot"))?;
        drop(sender);
        task.await?;

        assert!(
            matches!(
                console.read(deleted_id),
                Err(o3k_console::ConsoleError::NotFound)
            ),
            "deleted resource console replay must not write the console log"
        );
        assert!(
            matches!(
                console.read(absent_id),
                Err(o3k_console::ConsoleError::NotFound)
            ),
            "absent resource console replay must not write the console log"
        );
        assert_eq!(
            console.read(live_id)?,
            b"live boot",
            "live resource console observation must still be written"
        );

        drop(console);
        std::fs::remove_dir_all(&root)?;
        let _ = std::fs::remove_file(&sqlite_path);
        let _ = std::fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", sqlite_path.display()));
        Ok(())
    }

    #[tokio::test]
    async fn binding_intent_is_recorded_only_after_attachment_resolution_succeeds()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3kd-resolver-{}", Uuid::now_v7()));
        let sqlite_path = root.with_extension("sqlite");
        std::fs::create_dir_all(&root)?;
        let store = Arc::new(o3k_store::testkit::open_file(&sqlite_path).await?);
        let image = o3k_image::ImageService::open_for_test(
            root.join("images"),
            o3k_image::DEFAULT_MAX_UPLOAD_BYTES,
            store.clone(),
        )
        .await?;
        let config_drive = o3k_config_drive::ConfigDriveStore::open(root.join("config-drive"))?;
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), network_repository)
                .await?;
        let public_address: std::net::Ipv4Addr = "198.51.100.10".parse()?;
        let public_allocator = o3k_network::PublicAddressAllocator::open(
            root.join("public-addresses"),
            o3k_network::PublicAddressPool {
                prefix: o3k_domain::Ipv4Prefix::new("198.51.100.0".parse()?, 24)
                    .ok_or("invalid test prefix")?,
                first_usable: public_address,
                last_usable: public_address,
            },
        )?;
        let dispatcher = RecordingNetworkDispatcher::default();
        let commands = dispatcher.commands.clone();
        let resolver = DaemonCreateResolver {
            store: store.clone(),
            image,
            network: network.clone(),
            config_drive,
            network_dispatcher: Some(Arc::new(dispatcher)),
            fabric_reconciler: None,
            network_controller: o3k_network::NetworkControllerLease {
                controller_id: "test-controller".to_owned(),
                controller_epoch: "test-epoch".to_owned(),
                fencing_token: 1,
            },
            network_agent: None,
            network_external_realm_id: None,
            public_allocator: Some(Arc::new(public_allocator)),
        };
        let net = network
            .create_network_for_project("project-a", "flat".to_owned())
            .await?;
        let _subnet = network
            .create_subnet_for_project(
                "project-a",
                net.id,
                "lab".to_owned(),
                "192.0.2.0/29".to_owned(),
                None,
                None,
                None,
            )
            .await?;
        let port = network
            .create_port_for_project("project-a", net.id, "one".to_owned())
            .await?;
        let security_group = network
            .create_security_group_for_project(
                "project-a",
                "default-deny".to_owned(),
                String::new(),
            )
            .await?;
        network
            .replace_security_group_bindings_for_project(
                "project-a",
                port.id,
                vec![security_group.id],
            )
            .await?;
        let allocation = resolver
            .public_allocator
            .as_ref()
            .ok_or("missing public allocator")?
            .allocate("project-a", "test-public-operation")?;
        resolver
            .public_allocator
            .as_ref()
            .ok_or("missing public allocator")?
            .associate("project-a", allocation.allocation_id, port.id)?;
        let request = o3k_provider::CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "server".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 1,
            image_id: None,
            key_name: None,
            keypair_id: None,
            network_ids: vec![port.id.to_string()],
            placement_provider_id: None,
            placement_allocation_id: None,
            config_drive: None,
            idempotency_key: "test".to_owned(),
        };
        let (attachments, _) = resolver
            .resolve_network(
                &request,
                &compute_snapshot("compute-1", "compute-1", "epoch-1"),
            )
            .await?;
        assert_eq!(attachments.len(), 1);
        assert_eq!(attachments[0].port_id, port.id.to_string());
        let bound = network.get_port_for_project("project-a", port.id).await?;
        assert_eq!(bound.binding_host.as_deref(), Some("compute-1"));
        assert_eq!(bound.binding_state.as_deref(), Some("binding"));
        {
            let commands = commands.lock().map_err(|_| "commands poisoned")?;
            assert_eq!(commands.len(), 1);
            assert!(commands[0].plan.intents.iter().any(|intent| matches!(
                intent,
                o3k_domain::NetworkPlanIntent::PublicAddressBinding(binding)
                    if binding.public_address == public_address
            )));
            assert!(commands[0].plan.intents.iter().any(|intent| matches!(
                intent,
                o3k_domain::NetworkPlanIntent::PolicyDefault(default)
                    if default.endpoint_id == port.id
                        && default.policy_id == security_group.id
                        && default.unmatched_action == o3k_domain::PolicyAction::Deny
            )));
        }

        let unresolved_port = o3k_store::PortRecord {
            id: Uuid::now_v7(),
            network_id: net.id,
            subnet_id: None,
            project_id: "project-a".to_owned(),
            name: "legacy-unresolvable".to_owned(),
            mac_address: "02:00:00:00:00:77".to_owned(),
            fixed_ip: Ipv4Addr::new(192, 0, 2, 7),
            status: "ACTIVE".to_owned(),
            binding_host: None,
            binding_state: None,
            binding_generation: 0,
        };
        store.insert_port(&unresolved_port).await?;
        let unresolved = o3k_provider::CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "server".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 1,
            image_id: None,
            key_name: None,
            keypair_id: None,
            network_ids: vec![unresolved_port.id.to_string()],
            placement_provider_id: None,
            placement_allocation_id: None,
            config_drive: None,
            idempotency_key: "test".to_owned(),
        };
        let failed = resolver
            .resolve_network(
                &unresolved,
                &compute_snapshot("compute-1", "compute-1", "epoch-1"),
            )
            .await;
        assert!(failed.is_err());
        let after = store
            .get_port("project-a", &unresolved_port.id)
            .await?
            .ok_or("legacy projection disappeared")?;
        assert_eq!(after.binding_host, None);
        assert_eq!(after.binding_state, None);
        drop(resolver);
        drop(network);
        std::fs::remove_dir_all(&root)?;
        let _ = std::fs::remove_file(&sqlite_path);
        let _ = std::fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", sqlite_path.display()));
        Ok(())
    }

    #[tokio::test]
    async fn server_attachment_resolution_reconciles_each_fabric_host()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3kd-fabric-attachment-{}", Uuid::now_v7()));
        let sqlite_path = root.with_extension("sqlite");
        std::fs::create_dir_all(&root)?;
        let store = Arc::new(o3k_store::testkit::open_file(&sqlite_path).await?);
        let image = o3k_image::ImageService::open_for_test(
            root.join("images"),
            o3k_image::DEFAULT_MAX_UPLOAD_BYTES,
            store.clone(),
        )
        .await?;
        let config_drive = o3k_config_drive::ConfigDriveStore::open(root.join("config-drive"))?;
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), network_repository)
                .await?;
        let network_record = network
            .create_network_for_project("project-a", "fabric-a".to_owned())
            .await?;
        network
            .create_subnet_for_project(
                "project-a",
                network_record.id,
                "fabric-a-subnet".to_owned(),
                "10.91.0.0/24".to_owned(),
                None,
                None,
                None,
            )
            .await?;

        let hosts = [
            (
                "host-a",
                "network-agent-a",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                11_u8,
            ),
            (
                "host-b",
                "network-agent-b",
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                12_u8,
            ),
            (
                "host-c",
                "network-agent-c",
                "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                13_u8,
            ),
        ];
        let registry = Arc::new(o3k_compute_agent::NodeRegistry::default());
        for (host_id, agent_id, public_key, octet) in hosts {
            network
                .enroll_fabric_host_transport_identity(
                    &o3k_store::FabricHostTransportIdentityRecord {
                        host_id: host_id.to_owned(),
                        agent_id: agent_id.to_owned(),
                        public_key: public_key.to_owned(),
                        underlay_endpoint: format!("192.0.2.{octet}:65001"),
                        fabric_transport_ip: std::net::Ipv4Addr::new(198, 18, 1, octet),
                        provider_version: "0.1.5".to_owned(),
                        fabric_generation: 1,
                        underlay_mtu: 1500,
                        fabric_mtu: 1440,
                        administrative_state: "enabled".to_owned(),
                    },
                    None,
                )
                .await?;
            registry
                .register(&o3k_compute_agent::proto::RegisterRequest {
                    agent_id: format!("compute-agent-{}", &host_id[5..]),
                    agent_epoch: "epoch-1".to_owned(),
                    software_version: "test".to_owned(),
                    host_label: host_id.to_owned(),
                    supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                    capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
                })
                .await?;
        }
        let dispatched = RecordingNetworkDispatcher::default();
        let commands = dispatched.commands.clone();
        let fabric_reconciler = Arc::new(super::network::FabricRealmReconciler {
            network: network.clone(),
            coordination: store.clone(),
            durable: store.clone(),
            registry,
            dispatcher: Arc::new(dispatched),
            controller: o3k_network::NetworkControllerLease {
                controller_id: "test-controller".to_owned(),
                controller_epoch: "epoch-1".to_owned(),
                fencing_token: 1,
            },
            fabric_domain_id: Uuid::from_u128(991),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(
                std::sync::Mutex::new(std::collections::BTreeMap::new()),
            ),
            lease_tasks: super::network::NetworkLeaseTaskRegistry::default(),
        });
        let resolver = DaemonCreateResolver {
            store: store.clone(),
            image,
            network: network.clone(),
            config_drive,
            network_dispatcher: None,
            fabric_reconciler: Some(fabric_reconciler.clone()),
            network_controller: o3k_network::NetworkControllerLease {
                controller_id: "test-controller".to_owned(),
                controller_epoch: "epoch-1".to_owned(),
                fencing_token: 1,
            },
            network_agent: None,
            network_external_realm_id: None,
            public_allocator: None,
        };
        let ports = [
            network
                .create_port_for_project("project-a", network_record.id, "endpoint-a".to_owned())
                .await?,
            network
                .create_port_for_project("project-a", network_record.id, "endpoint-b".to_owned())
                .await?,
            network
                .create_port_for_project("project-a", network_record.id, "endpoint-c".to_owned())
                .await?,
            network
                .create_port_for_project("project-a", network_record.id, "endpoint-a2".to_owned())
                .await?,
        ];

        let placements = [
            ("compute-agent-a", "host-a"),
            ("compute-agent-b", "host-b"),
            ("compute-agent-c", "host-c"),
            ("compute-agent-a", "host-a"),
        ];
        for (index, ((compute_agent_id, host_id), port)) in
            placements.iter().zip(&ports).enumerate()
        {
            let selected = compute_snapshot(compute_agent_id, host_id, "epoch-1");
            fabric_reconciler
                .validate_compute_placement(&selected)
                .await
                .map_err(|error| format!("placement validation failed: {error}"))?;
            let request = o3k_provider::CreateInstanceRequest {
                operation_id: Uuid::from_u128(10_000 + index as u128),
                o3k_server_id: Uuid::now_v7(),
                project_id: "project-a".to_owned(),
                name: format!("server-{compute_agent_id}"),
                vcpus: 1,
                memory_mib: 512,
                flavor_id: String::new(),
                disk_gib: 1,
                image_id: None,
                key_name: None,
                keypair_id: None,
                network_ids: vec![port.id.to_string()],
                placement_provider_id: None,
                placement_allocation_id: None,
                config_drive: None,
                idempotency_key: format!("attach-{compute_agent_id}"),
            };
            let (attachments, _) = resolver
                .resolve_network(&request, &selected)
                .await
                .map_err(|error| {
                    format!(
                        "resolve index {index} agent {compute_agent_id} host {host_id}: {error:?}"
                    )
                })?;
            assert_eq!(attachments.len(), 1);
            assert_eq!(attachments[0].port_id, port.id.to_string());
        }

        {
            let dispatched = commands.lock().map_err(|_| "commands poisoned")?;
            assert_eq!(
                dispatched.len(),
                9,
                "each addition reconciles all participants"
            );
            for (host_index, (host_id, network_agent_id, _, _)) in hosts.into_iter().enumerate() {
                let host_commands = dispatched
                    .iter()
                    .filter(|command| command.target.agent_id == network_agent_id)
                    .collect::<Vec<_>>();
                assert_eq!(
                    host_commands.len(),
                    [4, 3, 2][host_index],
                    "each newly accepted endpoint updates every current participant"
                );
                let latest = host_commands
                    .iter()
                    .max_by_key(|command| {
                        command
                            .plan
                            .fabric
                            .as_ref()
                            .map(|fabric| fabric.directory_generation)
                    })
                    .ok_or("host did not receive a Fabric plan")?;
                assert_eq!(latest.plan.node_id, host_id);
                let fabric = latest.plan.fabric.as_ref().ok_or("missing Fabric plan")?;
                assert_eq!(fabric.local_host, host_id);
                assert_eq!(fabric.peers.len(), 2);
                assert_eq!(fabric.directory.entries.len(), 4);
                assert_eq!(
                    fabric
                        .directory
                        .entries
                        .iter()
                        .filter(|entry| entry.selected_host == host_id)
                        .count(),
                    if host_id == "host-a" { 2 } else { 1 }
                );
            }
        }
        for port in &ports {
            let bound = network.get_port_for_project("project-a", port.id).await?;
            assert_eq!(bound.binding_state.as_deref(), Some("binding"));
        }

        drop(resolver);
        drop(network);
        std::fs::remove_dir_all(&root)?;
        let _ = std::fs::remove_file(&sqlite_path);
        let _ = std::fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", sqlite_path.display()));
        Ok(())
    }

    #[tokio::test]
    async fn configured_network_agent_owns_binding_target_separately_from_compute_host()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3kd-network-target-{}", Uuid::now_v7()));
        let sqlite_path = root.with_extension("sqlite");
        std::fs::create_dir_all(&root)?;
        let store = Arc::new(o3k_store::testkit::open_file(&sqlite_path).await?);
        let image = o3k_image::ImageService::open_for_test(
            root.join("images"),
            o3k_image::DEFAULT_MAX_UPLOAD_BYTES,
            store.clone(),
        )
        .await?;
        let config_drive = o3k_config_drive::ConfigDriveStore::open(root.join("config-drive"))?;
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), network_repository)
                .await?;
        let resolver = DaemonCreateResolver {
            store: store.clone(),
            image,
            network: network.clone(),
            config_drive,
            network_dispatcher: None,
            fabric_reconciler: None,
            network_controller: o3k_network::NetworkControllerLease {
                controller_id: "test-controller".to_owned(),
                controller_epoch: "test-epoch".to_owned(),
                fencing_token: 1,
            },
            network_agent: Some(o3k_network::NetworkAgentIdentity {
                agent_id: "network-agent-1".to_owned(),
                agent_epoch: "network-epoch-1".to_owned(),
            }),
            network_external_realm_id: None,
            public_allocator: None,
        };
        let net = network
            .create_network_for_project("project-a", "flat".to_owned())
            .await?;
        network
            .create_subnet_for_project(
                "project-a",
                net.id,
                "lab".to_owned(),
                "192.0.2.0/29".to_owned(),
                None,
                None,
                None,
            )
            .await?;
        let port = network
            .create_port_for_project("project-a", net.id, "one".to_owned())
            .await?;
        let request = o3k_provider::CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "server".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 1,
            image_id: None,
            key_name: None,
            keypair_id: None,
            network_ids: vec![port.id.to_string()],
            placement_provider_id: None,
            placement_allocation_id: None,
            config_drive: None,
            idempotency_key: "test-network-agent-target".to_owned(),
        };
        let (attachments, _) = resolver
            .resolve_network(
                &request,
                &compute_snapshot("compute-agent-1", "compute-agent-1", "compute-epoch-1"),
            )
            .await?;
        assert_eq!(attachments[0].port_id, port.id.to_string());
        let bound = network.get_port_for_project("project-a", port.id).await?;
        assert_eq!(bound.binding_host.as_deref(), Some("network-agent-1"));
        assert_eq!(bound.binding_state.as_deref(), Some("binding"));
        drop(resolver);
        drop(network);
        std::fs::remove_dir_all(&root)?;
        let _ = std::fs::remove_file(&sqlite_path);
        let _ = std::fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", sqlite_path.display()));
        Ok(())
    }

    #[tokio::test]
    async fn terminal_fake_provider_outcome_dispatches_unbound_network_once()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let root = std::env::temp_dir().join(format!("o3kd-terminal-binding-{}", Uuid::now_v7()));
        let sqlite_path = root.with_extension("sqlite");
        std::fs::create_dir_all(&root)?;
        let store = Arc::new(o3k_store::testkit::open_file(&sqlite_path).await?);
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), network_repository)
                .await?;
        let net = network
            .create_network_for_project("project-a", "terminal".to_owned())
            .await?;
        network
            .create_subnet_for_project(
                "project-a",
                net.id,
                "subnet".to_owned(),
                "192.0.2.0/29".to_owned(),
                None,
                None,
                None,
            )
            .await?;
        let port = network
            .create_port_for_project("project-a", net.id, "endpoint".to_owned())
            .await?;
        let public_root = root.join("public-addresses");
        let public_address: std::net::Ipv4Addr = "198.51.100.10".parse()?;
        let public_allocator = o3k_network::PublicAddressAllocator::open(
            &public_root,
            o3k_network::PublicAddressPool {
                prefix: o3k_domain::Ipv4Prefix::new("198.51.100.0".parse()?, 24)
                    .ok_or("invalid test prefix")?,
                first_usable: public_address,
                last_usable: public_address,
            },
        )?;
        let allocation = public_allocator.allocate("project-a", "test-operation")?;
        public_allocator.associate("project-a", allocation.allocation_id, port.id)?;
        let dispatcher = RecordingNetworkDispatcher::default();
        let commands = dispatcher.commands.clone();
        let projector = NetworkBindingProjector {
            network: network.clone(),
            registry: Arc::new(o3k_compute_agent::NodeRegistry::default()),
            network_dispatcher: Some(Arc::new(dispatcher)),
            network_controller: o3k_network::NetworkControllerLease {
                controller_id: "controller".to_owned(),
                controller_epoch: "epoch".to_owned(),
                fencing_token: 1,
            },
            network_external_realm_id: None,
            network_agent: Some(o3k_network::NetworkAgentIdentity {
                agent_id: "network-agent".to_owned(),
                agent_epoch: "agent-epoch".to_owned(),
            }),
            fabric_reconciler: None,
            public_allocator: Some(Arc::new(public_allocator)),
            unbind_lock: Arc::new(tokio::sync::Mutex::new(())),
        };
        projector
            .project_create_outcome("project-a", &port.id.to_string(), true)
            .await?;
        projector
            .project_create_outcome("project-a", &port.id.to_string(), true)
            .await?;
        let bound = network.get_port_for_project("project-a", port.id).await?;
        assert_eq!(bound.binding_host.as_deref(), Some("network-agent"));
        assert_eq!(bound.binding_state.as_deref(), Some("bound"));
        let first = projector.clone();
        let second = projector.clone();
        let first_port_id = port.id.to_string();
        let second_port_id = first_port_id.clone();
        let first_unbind = tokio::spawn(async move {
            first
                .unbind_port("project-a", &first_port_id, uuid::Uuid::now_v7())
                .await
        });
        let second_unbind = tokio::spawn(async move {
            second
                .unbind_port("project-a", &second_port_id, uuid::Uuid::now_v7())
                .await
        });
        first_unbind.await??;
        second_unbind.await??;
        // A late successful create outcome must not recreate a binding after
        // terminal unbind has persisted the `down` tombstone.
        assert!(
            projector
                .project_create_outcome("project-a", &port.id.to_string(), true)
                .await
                .is_err()
        );
        let commands = commands.lock().map_err(|_| "commands poisoned")?;
        assert_eq!(commands.len(), 2);
        assert_eq!(
            commands
                .iter()
                .filter(|command| command.action == o3k_network::NetworkPlanAction::Remove)
                .count(),
            1
        );
        assert!(commands[0].plan.intents.iter().any(|intent| matches!(
            intent,
            o3k_domain::NetworkPlanIntent::PublicAddressBinding(binding)
                if binding.public_address == public_address
        )));
        std::fs::remove_dir_all(&root)?;
        let _ = std::fs::remove_file(&sqlite_path);
        let _ = std::fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", sqlite_path.display()));
        Ok(())
    }

    #[tokio::test]
    async fn network_binding_projector_reflects_outcomes_on_recorded_intent()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let root = std::env::temp_dir().join(format!("o3kd-projector-{}", Uuid::now_v7()));
        let sqlite_path = root.with_extension("sqlite");
        std::fs::create_dir_all(&root)?;
        let store = Arc::new(o3k_store::testkit::open_file(&sqlite_path).await?);
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), network_repository)
                .await?;
        let projector = NetworkBindingProjector {
            network: network.clone(),
            registry: Arc::new(o3k_compute_agent::NodeRegistry::default()),
            network_dispatcher: None,
            network_controller: o3k_network::NetworkControllerLease {
                controller_id: "test-controller".to_owned(),
                controller_epoch: "test-epoch".to_owned(),
                fencing_token: 1,
            },
            network_agent: None,
            network_external_realm_id: None,
            fabric_reconciler: None,
            public_allocator: None,
            unbind_lock: Arc::new(tokio::sync::Mutex::new(())),
        };
        let net = network
            .create_network_for_project("project-a", "flat".to_owned())
            .await?;
        network
            .create_subnet_for_project(
                "project-a",
                net.id,
                "lab".to_owned(),
                "192.0.2.0/29".to_owned(),
                None,
                None,
                None,
            )
            .await?;
        let port = network
            .create_port_for_project("project-a", net.id, "one".to_owned())
            .await?;
        // Projection without a recorded intent is rejected (logged upstream).
        assert!(
            projector
                .project_create_outcome("project-a", &port.id.to_string(), true)
                .await
                .is_err()
        );
        network
            .record_binding_intent("project-a", port.id, "compute-1")
            .await?;
        projector
            .project_create_outcome("project-a", &port.id.to_string(), true)
            .await?;
        let bound = network.get_port_for_project("project-a", port.id).await?;
        assert_eq!(bound.binding_host.as_deref(), Some("compute-1"));
        assert_eq!(bound.binding_state.as_deref(), Some("bound"));
        projector
            .unbind_port("project-a", &port.id.to_string(), uuid::Uuid::now_v7())
            .await?;
        let unbound = network.get_port_for_project("project-a", port.id).await?;
        assert_eq!(unbound.binding_host, None);
        assert_eq!(unbound.binding_state.as_deref(), Some("down"));
        drop(projector);
        drop(network);
        std::fs::remove_dir_all(&root)?;
        let _ = std::fs::remove_file(&sqlite_path);
        let _ = std::fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", sqlite_path.display()));
        Ok(())
    }
}

#[cfg(test)]
mod backup_startup_tests {
    use super::{
        INTERRUPTED_BACKUP_MARKER_PREFIX, acquire_startup_guard, deny_interrupted_backup_markers,
    };
    #[cfg(target_os = "linux")]
    use super::{expected_backup_executor_from, shutdown_signal_with_backup};
    #[cfg(target_os = "linux")]
    use std::sync::Arc;

    struct TestDir(std::path::PathBuf);

    impl TestDir {
        fn new(name: &str) -> std::io::Result<Self> {
            let path = std::env::temp_dir().join(format!(
                "{name}-{}-{}",
                std::process::id(),
                uuid::Uuid::now_v7()
            ));
            std::fs::create_dir(&path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
            }
            Ok(Self(path))
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn clean_data_directory_passes_marker_denial() -> Result<(), Box<dyn std::error::Error>> {
        let root = TestDir::new("o3kd-backup-markers-clean")?;
        std::fs::write(root.0.join("o3k.sqlite"), b"")?;
        std::fs::write(root.0.join(".o3k-store.lock"), b"")?;
        std::fs::write(root.0.join("unrelated-o3k-backup-in-progress-x"), b"")?;
        deny_interrupted_backup_markers(&root.0)?;
        Ok(())
    }

    #[test]
    fn interrupted_backup_marker_denies_startup() -> Result<(), Box<dyn std::error::Error>> {
        let root = TestDir::new("o3kd-backup-markers-present")?;
        let marker =
            format!("{INTERRUPTED_BACKUP_MARKER_PREFIX}7c9e6679-7425-40de-944b-e07fc1f90ae7");
        std::fs::write(root.0.join(&marker), b"interrupted")?;
        let error = match deny_interrupted_backup_markers(&root.0) {
            Ok(()) => return Err("marker presence must deny startup".into()),
            Err(error) => error,
        };
        let message = error.to_string();
        assert!(
            message.contains(&marker),
            "error must name the offending marker: {message}"
        );
        assert!(
            message.contains("inspect"),
            "error must demand inspection: {message}"
        );
        Ok(())
    }

    #[test]
    fn denied_startup_does_not_create_store_access_lock() -> Result<(), Box<dyn std::error::Error>>
    {
        let root = TestDir::new("o3kd-backup-marker-no-store-lock")?;
        let marker =
            format!("{INTERRUPTED_BACKUP_MARKER_PREFIX}7c9e6679-7425-40de-944b-e07fc1f90ae7");
        std::fs::write(root.0.join(marker), b"interrupted")?;

        let result = acquire_startup_guard(&root.0, o3k_config::DatabaseBackend::Sqlite);

        assert!(result.is_err(), "interrupted recovery must deny startup");
        assert!(
            !root.0.join(".o3k-store.lock").exists(),
            "denied startup must not create the canonical store lock"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_backup_marker_denies_startup() -> Result<(), Box<dyn std::error::Error>> {
        let root = TestDir::new("o3kd-backup-markers-symlink")?;
        let target = root.0.join("elsewhere");
        std::fs::write(&target, b"elsewhere")?;
        let marker = root
            .0
            .join(format!("{INTERRUPTED_BACKUP_MARKER_PREFIX}symlinked"));
        std::os::unix::fs::symlink(&target, &marker)?;
        let error = match deny_interrupted_backup_markers(&root.0) {
            Ok(()) => return Err("symlinked marker must deny startup".into()),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("(symlink)"),
            "symlink anomaly must be reported: {error}"
        );
        Ok(())
    }

    #[test]
    fn non_regular_marker_entry_denies_startup() -> Result<(), Box<dyn std::error::Error>> {
        let root = TestDir::new("o3kd-backup-markers-dir")?;
        std::fs::create_dir(
            root.0
                .join(format!("{INTERRUPTED_BACKUP_MARKER_PREFIX}directory")),
        )?;
        assert!(deny_interrupted_backup_markers(&root.0).is_err());
        Ok(())
    }

    #[test]
    fn unreadable_data_directory_fails_closed() -> std::io::Result<()> {
        let file_path = std::env::temp_dir().join(format!(
            "o3kd-backup-markers-notadir-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::write(&file_path, b"not a directory")?;
        assert!(deny_interrupted_backup_markers(&file_path).is_err());
        std::fs::remove_file(&file_path)?;
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_startup_guard_refuses_without_creating_store_lock()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = TestDir::new("o3kd-nonlinux-startup-refusal")?;
        let preflight_error = match super::deny_restore_state_for_backend(
            &root.0,
            o3k_config::DatabaseBackend::Sqlite,
        ) {
            Ok(()) => return Err("non-Linux restore preflight unexpectedly succeeded".into()),
            Err(error) => error,
        };
        assert!(
            preflight_error.contains("requires Linux host support"),
            "restore preflight must explain the Linux-only refusal: {preflight_error}"
        );
        let guard_error = match acquire_startup_guard(&root.0, o3k_config::DatabaseBackend::Sqlite)
        {
            Ok(_) => return Err("non-Linux startup guard unexpectedly succeeded".into()),
            Err(error) => error,
        };
        assert!(
            guard_error
                .to_string()
                .contains("requires Linux host support"),
            "startup guard must fail closed on non-Linux: {guard_error}"
        );
        assert!(
            !root.0.join(".o3k-store.lock").exists(),
            "refused startup must not create the canonical store lock"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn expected_executor_rejects_missing_sibling_executable()
    -> Result<(), Box<dyn std::error::Error>> {
        let bin_dir = TestDir::new("o3kd-backup-executor-missing")?;
        let data_dir = TestDir::new("o3kd-backup-executor-missing-data")?;
        let fake_daemon = bin_dir.0.join("o3kd");
        assert!(expected_backup_executor_from(&fake_daemon, &data_dir.0).is_none());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn expected_executor_resolves_sibling_and_identity_tokens()
    -> Result<(), Box<dyn std::error::Error>> {
        let bin_dir = TestDir::new("o3kd-backup-executor-present")?;
        let data_dir = TestDir::new("o3kd-backup-executor-present-data")?;
        // A regular file is enough: acceptance compares canonical path plus
        // device/inode against the live peer, not file contents.
        let sibling = bin_dir.0.join("o3k");
        std::fs::write(&sibling, b"executor placeholder")?;
        let fake_daemon = bin_dir.0.join("o3kd");
        let expected = expected_backup_executor_from(&fake_daemon, &data_dir.0)
            .ok_or("expected executor should resolve")?;
        assert_eq!(expected.exe, std::fs::canonicalize(&sibling)?);
        assert_eq!(
            expected.uid,
            rustix::process::geteuid().as_raw(),
            "executor must run as the daemon's effective uid"
        );
        let (installation, site) = o3k_store::identity_tokens(&data_dir.0)?;
        assert_eq!(expected.installation, installation);
        assert_eq!(expected.site, site);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn backup_notify_ends_the_shutdown_signal() -> Result<(), Box<dyn std::error::Error>> {
        let state = o3k_api::AppState::new();
        let notify = Arc::new(tokio::sync::Notify::new());
        let signal = shutdown_signal_with_backup(state, Arc::clone(&notify));
        notify.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), signal)
            .await
            .map_err(|_| std::io::Error::other("backup notify did not end the shutdown signal"))?;
        Ok(())
    }
}
