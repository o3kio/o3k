//! Compute application service: server CRUD, keypairs, flavors,
//! convergence sweeps, agent event dispatch, binding projection.
//!
//! ## Responsibility
//!
//! `o3k-compute` implements the compute-domain use cases. It drives the
//! reconciler's durable state machine from the application layer and
//! handles compute-specific post-processing (port binding projection,
//! config-drive cleanup, failed-create compensation, inventory sync).
//!
//! ## Boundary
//!
//! The durable reconciliation state machine (operation journal, evidence
//! fencing, retry budget) lives in `o3k-reconciler`. `o3k-compute` calls
//! into it; it does not duplicate journaling or state-machine logic.
//!
//! ## Sub-modules
//!
//! - `types` — compute-domain types (flavors, keypairs, errors)
//! - `attachment` — Cinder volume attachment orchestration
//!
//! See also: `o3k-reconciler` for the reconciliation state machine.

use std::sync::Arc;

use async_trait::async_trait;
pub use o3k_domain::{Server, ServerId, ServerState};
#[cfg(test)]
use o3k_kernel::LimitValue;
#[cfg(test)]
use o3k_kernel::{ActionId, ScopeId};
use o3k_kernel::{
    AuthContext, Authorizer, LimitKey, OwnershipScope, ResourceAmount, ResourceId, ResourceTarget,
    ResourceType, StaticAuthorizer,
};
#[cfg(test)]
use o3k_provider::FakeComputeProvider;
use o3k_provider::{
    AgentAdministrativeState, AgentAvailability, AgentNodeRegistry, BlockDeviceAttachment,
    BlockDeviceObservation, Capabilities, ComputeProvider, ConnectorInfo, CreateInstanceRequest,
    DeleteInstanceRequest, Instance, InstanceAction, Operation, ProviderError,
    VolumeAttachmentProvider,
};
use o3k_reconciler::{LifecycleAction, OperationJournal, ReconcileError};
use o3k_scheduler::{Flavor as SchedulerFlavor, Scheduler};
#[cfg(test)]
use o3k_store::server_state_to_storage;
use o3k_store::{ComputeRepository, StoreError, VolumeAttachmentRecord, server_state_from_storage};

use std::{collections::BTreeSet, time::Duration};
use thiserror::Error;
use uuid::Uuid;

#[cfg(test)]
use o3k_scheduler::SchedulerError;
#[cfg(test)]
use std::collections::BTreeMap;

pub mod attachment;

pub use attachment::AttachmentOrchestrator;

/// Test-only fault pause (issue #87): sleeps the configured duration when the
/// named env var is set. Absent, empty, non-numeric, or zero values are no-ops;
/// production configuration never sets these variables. The pause is async so
/// a configured test pause never blocks a Tokio worker thread.
#[cfg(any(test, feature = "fault-injection"))]
async fn test_fault_pause_ms(name: &str, env_var: &str) {
    test_fault_pause_ms_with(name, test_fault_pause_ms_value(std::env::var(env_var).ok())).await;
}

/// The unconditional half of `test_fault_pause_ms`, split out so a caller can
/// inject the pause value and tests can exercise the failpoint seam without
/// mutating the process environment.
#[cfg(any(test, feature = "fault-injection"))]
async fn test_fault_pause_ms_with(name: &str, ms: Option<u64>) {
    let Some(ms) = ms else {
        return;
    };
    tracing::warn!(pause_ms = ms, "test-only fault pause {} engaged", name);
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    tracing::warn!(pause_ms = ms, "test-only fault pause {} released", name);
}

/// Async endpoint-release fault pause. Keeping the runtime schedulable lets
/// concurrent repair/replay and unrelated DB-backed requests contend with the
/// held serialization boundary while the crash window is open.
#[cfg(any(test, feature = "fault-injection"))]
async fn test_fault_pause_async_with(name: &str, ms: Option<u64>) {
    let Some(ms) = ms else {
        return;
    };
    tracing::warn!(pause_ms = ms, "test-only fault pause {} engaged", name);
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    tracing::warn!(pause_ms = ms, "test-only fault pause {} released", name);
}

#[cfg(any(test, feature = "fault-injection"))]
async fn test_fault_pause_until_release_file(name: &str) -> Result<(), crate::ComputeError> {
    let Some(path) = std::env::var_os("O3K_TEST_FAULT_PAUSE_BEFORE_ENDPOINT_RELEASE_RELEASE_FILE")
        .map(std::path::PathBuf::from)
    else {
        return Ok(());
    };

    tracing::warn!(
        pause_gate = "file",
        "test-only fault pause {} engaged; awaiting release gate",
        name
    );
    let released = tokio::time::timeout(Duration::from_secs(30), async {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    if released.is_err() {
        tracing::error!(
            pause_gate = "file",
            "test-only fault pause {} release gate timed out",
            name
        );
        return Err(crate::ComputeError::Unavailable);
    }
    tracing::warn!(
        pause_gate = "file",
        "test-only fault pause {} released",
        name
    );
    Ok(())
}

/// Apply the endpoint-release crash-window pause only to the explicitly
/// targeted server when a target is configured.  The protected #1035 journey
/// arms the daemon before a delete is dispatched, so unrelated terminal
/// projections/replays must not consume the one crash window first.
#[cfg(any(test, feature = "fault-injection"))]
pub(crate) async fn test_fault_pause_async_for_resource(
    name: &str,
    ms: Option<u64>,
    resource_id: Option<uuid::Uuid>,
) -> Result<(), crate::ComputeError> {
    let raw_target = std::env::var_os("O3K_TEST_FAULT_PAUSE_BEFORE_ENDPOINT_RELEASE_RESOURCE_ID");
    if !test_fault_target_matches(raw_target.as_deref(), resource_id) {
        if raw_target.is_some() {
            tracing::debug!("test-only endpoint-release fault target did not match");
        }
        return Ok(());
    }
    test_fault_pause_until_release_file(name).await?;
    test_fault_pause_async_with(name, ms).await;
    Ok(())
}

#[cfg(any(test, feature = "fault-injection"))]
fn test_fault_target_matches(
    raw_target: Option<&std::ffi::OsStr>,
    resource_id: Option<uuid::Uuid>,
) -> bool {
    let Some(raw_target) = raw_target else {
        return true;
    };
    let Ok(target) = raw_target.to_string_lossy().parse::<uuid::Uuid>() else {
        return false;
    };
    resource_id == Some(target)
}

/// Return whether the protected crash experiment must keep the terminal
/// delete release seat parked for this exact resource.  The replacement
/// process replays the already-terminal delete after a crash; without this
/// test-only seam that replay can release the endpoint before the orphan
/// repair sweep observes it.  The seam is deliberately inert unless all of
/// the following hold:
///
/// * the target resource UUID matches;
/// * the configured run identity matches the live process run identity; and
/// * the run-owned orphan checkpoint does not exist yet.
///
/// The checkpoint path is the phase boundary.  Once the repair sweep publishes
/// it, replay is allowed to resume and normal production behavior is restored
/// even though the replacement process inherited its environment at startup.
#[cfg(any(test, feature = "fault-injection"))]
fn test_fault_suppress_terminal_delete_release_matches(
    raw_target: Option<&std::ffi::OsStr>,
    raw_run: Option<&std::ffi::OsStr>,
    current_run: Option<&std::ffi::OsStr>,
    checkpoint_exists: bool,
    resource_id: uuid::Uuid,
) -> bool {
    if checkpoint_exists {
        return false;
    }
    let Some(raw_target) = raw_target else {
        return false;
    };
    let Ok(target) = raw_target.to_string_lossy().parse::<uuid::Uuid>() else {
        return false;
    };
    if target != resource_id {
        return false;
    }
    let Some(raw_run) = raw_run else {
        return false;
    };
    let Some(current_run) = current_run else {
        return false;
    };
    let configured_run = raw_run.to_string_lossy();
    let live_run = current_run.to_string_lossy();
    !configured_run.is_empty() && configured_run == live_run
}

/// Validate the checkpoint that ends the replay-suppression window.  Merely
/// seeing a file at the expected path is not sufficient: a stale or foreign
/// marker must not re-enable endpoint release for the current crash target.
#[cfg(any(test, feature = "fault-injection"))]
fn test_fault_checkpoint_matches_current_run(
    path: &std::path::Path,
    resource_id: uuid::Uuid,
) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(checkpoint) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    let configured_run = std::env::var_os("O3K_TEST_FAULT_ORPHAN_REPAIR_RUN_ID");
    let live_run = std::env::var_os("O3K_PP5_RUN_ID");
    let target_endpoint = std::env::var_os("O3K_TEST_FAULT_ORPHAN_REPAIR_TARGET_ENDPOINT_ID");
    let Some(configured_run) = configured_run else {
        return false;
    };
    let Some(live_run) = live_run else {
        return false;
    };
    let Some(target_endpoint) = target_endpoint else {
        return false;
    };
    let configured_run = configured_run.to_string_lossy();
    let live_run = live_run.to_string_lossy();
    let target_endpoint = target_endpoint.to_string_lossy();
    test_fault_checkpoint_document_matches(
        &checkpoint,
        resource_id,
        configured_run.as_ref(),
        live_run.as_ref(),
        target_endpoint.as_ref(),
    )
}

#[cfg(any(test, feature = "fault-injection"))]
fn test_fault_checkpoint_document_matches(
    checkpoint: &serde_json::Value,
    resource_id: uuid::Uuid,
    configured_run: &str,
    live_run: &str,
    target_endpoint: &str,
) -> bool {
    let binding_state_valid = checkpoint.get("binding_state").is_some_and(|value| {
        value.is_null()
            || value
                .as_str()
                .is_some_and(|state| matches!(state, "binding" | "bound" | "down" | "error"))
    });
    let Some(server_id) = checkpoint
        .get("server_id")
        .and_then(serde_json::Value::as_str)
    else {
        return false;
    };
    let Some(endpoint_id) = checkpoint
        .get("endpoint_id")
        .and_then(serde_json::Value::as_str)
    else {
        return false;
    };
    configured_run == live_run
        && !configured_run.is_empty()
        && checkpoint
            .get("schema_version")
            .and_then(serde_json::Value::as_u64)
            == Some(2)
        && checkpoint.get("run_id").and_then(serde_json::Value::as_str) == Some(configured_run)
        && server_id == resource_id.to_string()
        && endpoint_id == target_endpoint
        && checkpoint.get("phase").and_then(serde_json::Value::as_str)
            == Some("orphan_confirmed_pre_mutation")
        && checkpoint
            .get("orphan_confirmed")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        && checkpoint
            .get("orphan_repair_lock_held")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        && checkpoint
            .get("server_terminal_deleted")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        && checkpoint
            .get("server_owned")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        && checkpoint
            .get("live_reference_absent")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        && binding_state_valid
        && checkpoint
            .get("unbind_not_started")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        && checkpoint
            .get("endpoint_release_not_started")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
}

/// Runtime wrapper for [`test_fault_suppress_terminal_delete_release_matches`].
/// This only reads test-only environment and never changes production behavior.
#[cfg(any(test, feature = "fault-injection"))]
pub(crate) fn test_fault_suppress_terminal_delete_release(resource_id: uuid::Uuid) -> bool {
    let checkpoint_published = std::env::var_os("O3K_TEST_FAULT_ORPHAN_REPAIR_CHECKPOINT_FILE")
        .map(std::path::PathBuf::from)
        .is_some_and(|path| test_fault_checkpoint_matches_current_run(&path, resource_id));
    test_fault_suppress_terminal_delete_release_matches(
        std::env::var_os("O3K_TEST_FAULT_SUPPRESS_TERMINAL_DELETE_RELEASE_RESOURCE_ID").as_deref(),
        std::env::var_os("O3K_TEST_FAULT_SUPPRESS_TERMINAL_DELETE_RELEASE_RUN_ID").as_deref(),
        std::env::var_os("O3K_PP5_RUN_ID").as_deref(),
        checkpoint_published,
        resource_id,
    )
}

#[cfg(any(test, feature = "fault-injection"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TestFaultCheckpointDisposition {
    Inactive,
    PublishedAndReleased,
}

#[cfg(any(test, feature = "fault-injection"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TestFaultCheckpointPublicationFailure {
    step: &'static str,
    kind: &'static str,
    errno: Option<i32>,
}

#[cfg(any(test, feature = "fault-injection"))]
impl std::fmt::Display for TestFaultCheckpointPublicationFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keep the event's human-readable reason bounded and path-free.  The
        // structured step/kind/errno fields carry the actionable diagnostic;
        // filesystem error strings can contain run-local paths.
        write!(formatter, "{} ({})", self.step, self.kind)
    }
}

#[cfg(any(test, feature = "fault-injection"))]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum TestFaultCheckpointError {
    #[error("targeted orphan checkpoint configuration is invalid: {0}")]
    InvalidConfiguration(String),
    #[error("targeted orphan checkpoint run identity does not match the live PP5 run")]
    RunIdentityMismatch,
    #[error("targeted orphan checkpoint publication failed: {0}")]
    Publication(TestFaultCheckpointPublicationFailure),
    #[error("targeted orphan checkpoint release wait timed out")]
    ReleaseTimeout,
    #[error("targeted orphan checkpoint authoritative precondition is missing")]
    PreconditionMissing,
}

#[cfg(any(test, feature = "fault-injection"))]
impl TestFaultCheckpointError {
    pub(crate) fn failure_step(&self) -> &'static str {
        match self {
            Self::InvalidConfiguration(_) => "configuration",
            Self::RunIdentityMismatch => "run_identity",
            Self::Publication(failure) => failure.step,
            Self::ReleaseTimeout => "release_wait",
            Self::PreconditionMissing => "precondition",
        }
    }

    pub(crate) fn failure_kind(&self) -> &'static str {
        match self {
            Self::InvalidConfiguration(_) => "invalid_configuration",
            Self::RunIdentityMismatch => "run_identity_mismatch",
            Self::Publication(failure) => failure.kind,
            Self::ReleaseTimeout => "release_timeout",
            Self::PreconditionMissing => "precondition_missing",
        }
    }

    pub(crate) fn failure_errno(&self) -> Option<i32> {
        match self {
            Self::Publication(failure) => failure.errno,
            Self::InvalidConfiguration(_)
            | Self::RunIdentityMismatch
            | Self::ReleaseTimeout
            | Self::PreconditionMissing => None,
        }
    }
}

#[cfg(any(test, feature = "fault-injection"))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct TestFaultCheckpointConfig {
    checkpoint_path: std::path::PathBuf,
    target_server_id: Uuid,
    target_endpoint_id: String,
    run_id: String,
    live_run_id: String,
    lock_release_path: std::path::PathBuf,
    lock_timeout: Duration,
}

#[cfg(any(test, feature = "fault-injection"))]
fn test_fault_checkpoint_config_from_values(
    checkpoint_path: Option<&std::ffi::OsStr>,
    target_server_id: Option<&str>,
    target_endpoint_id: Option<&str>,
    run_id: Option<&str>,
    live_run_id: Option<&str>,
    lock_release_path: Option<&std::ffi::OsStr>,
    lock_timeout_ms: Option<&str>,
) -> Result<Option<TestFaultCheckpointConfig>, TestFaultCheckpointError> {
    let Some(checkpoint_path) = checkpoint_path else {
        return Ok(None);
    };
    if checkpoint_path.is_empty() {
        return Err(TestFaultCheckpointError::InvalidConfiguration(
            "checkpoint path is empty".to_owned(),
        ));
    }
    let target_server_id = target_server_id
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            TestFaultCheckpointError::InvalidConfiguration("target server id is missing".to_owned())
        })?
        .parse::<Uuid>()
        .map_err(|_| {
            TestFaultCheckpointError::InvalidConfiguration(
                "target server id is not a UUID".to_owned(),
            )
        })?;
    let target_endpoint_id = target_endpoint_id
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            TestFaultCheckpointError::InvalidConfiguration(
                "target endpoint id is missing".to_owned(),
            )
        })?
        .to_owned();
    let run_id = run_id
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            TestFaultCheckpointError::InvalidConfiguration("target run id is missing".to_owned())
        })?
        .to_owned();
    let live_run_id = live_run_id
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            TestFaultCheckpointError::InvalidConfiguration("live PP5 run id is missing".to_owned())
        })?
        .to_owned();
    let lock_release_path = lock_release_path
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .ok_or_else(|| {
            TestFaultCheckpointError::InvalidConfiguration(
                "lock release path is missing".to_owned(),
            )
        })?;
    let timeout_ms = lock_timeout_ms
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            TestFaultCheckpointError::InvalidConfiguration("lock timeout is missing".to_owned())
        })?
        .parse::<u64>()
        .ok()
        .filter(|value| (1..=30_000).contains(value))
        .ok_or_else(|| {
            TestFaultCheckpointError::InvalidConfiguration(
                "lock timeout is outside the bounded range".to_owned(),
            )
        })?;
    Ok(Some(TestFaultCheckpointConfig {
        checkpoint_path: std::path::PathBuf::from(checkpoint_path),
        target_server_id,
        target_endpoint_id,
        run_id,
        live_run_id,
        lock_release_path,
        lock_timeout: Duration::from_millis(timeout_ms),
    }))
}

#[cfg(any(test, feature = "fault-injection"))]
fn test_fault_checkpoint_config_from_env()
-> Result<Option<TestFaultCheckpointConfig>, TestFaultCheckpointError> {
    let target_server = std::env::var("O3K_TEST_FAULT_ORPHAN_REPAIR_TARGET_SERVER_ID").ok();
    let target_endpoint = std::env::var("O3K_TEST_FAULT_ORPHAN_REPAIR_TARGET_ENDPOINT_ID").ok();
    let run_id = std::env::var("O3K_TEST_FAULT_ORPHAN_REPAIR_RUN_ID").ok();
    let live_run_id = std::env::var("O3K_PP5_RUN_ID").ok();
    let timeout = std::env::var("O3K_TEST_FAULT_ORPHAN_REPAIR_LOCK_TIMEOUT_MS").ok();
    test_fault_checkpoint_config_from_values(
        std::env::var_os("O3K_TEST_FAULT_ORPHAN_REPAIR_CHECKPOINT_FILE").as_deref(),
        target_server.as_deref(),
        target_endpoint.as_deref(),
        run_id.as_deref(),
        live_run_id.as_deref(),
        std::env::var_os("O3K_TEST_FAULT_ORPHAN_REPAIR_LOCK_RELEASE_FILE").as_deref(),
        timeout.as_deref(),
    )
}

#[cfg(any(test, feature = "fault-injection"))]
fn test_fault_checkpoint_publication_failure(
    step: &'static str,
    error: std::io::Error,
) -> TestFaultCheckpointError {
    let kind = match error.kind() {
        std::io::ErrorKind::AlreadyExists => "destination_exists",
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        std::io::ErrorKind::NotFound => "not_found",
        std::io::ErrorKind::InvalidInput => "invalid_input",
        std::io::ErrorKind::Unsupported => "unsupported",
        std::io::ErrorKind::WouldBlock => "would_block",
        _ => "io_error",
    };
    TestFaultCheckpointError::Publication(TestFaultCheckpointPublicationFailure {
        step,
        kind,
        errno: error.raw_os_error(),
    })
}

#[cfg(any(test, feature = "fault-injection"))]
fn test_fault_checkpoint_publication_failure_text(
    step: &'static str,
    kind: &'static str,
) -> TestFaultCheckpointError {
    TestFaultCheckpointError::Publication(TestFaultCheckpointPublicationFailure {
        step,
        kind,
        errno: None,
    })
}

#[cfg(any(test, feature = "fault-injection"))]
pub(crate) fn test_fault_orphan_checkpoint_validate_configuration()
-> Result<(), TestFaultCheckpointError> {
    let _ = test_fault_checkpoint_config_from_env()?;
    Ok(())
}

#[cfg(any(test, feature = "fault-injection"))]
fn test_fault_checkpoint_publish(
    config: &TestFaultCheckpointConfig,
    server_id: Uuid,
    endpoint_id: &str,
    binding_state: Option<&str>,
) -> Result<(), TestFaultCheckpointError> {
    if config.checkpoint_path.exists() {
        let server_id_string = server_id.to_string();
        let existing_is_this_checkpoint = std::fs::read_to_string(&config.checkpoint_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .is_some_and(|existing| {
                existing
                    .get("schema_version")
                    .and_then(serde_json::Value::as_u64)
                    == Some(2)
                    && existing.get("run_id").and_then(serde_json::Value::as_str)
                        == Some(config.run_id.as_str())
                    && existing
                        .get("server_id")
                        .and_then(serde_json::Value::as_str)
                        == Some(server_id_string.as_str())
                    && existing
                        .get("endpoint_id")
                        .and_then(serde_json::Value::as_str)
                        == Some(endpoint_id)
                    && existing.get("phase").and_then(serde_json::Value::as_str)
                        == Some("orphan_confirmed_pre_mutation")
                    && existing
                        .get("orphan_confirmed")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                    && existing
                        .get("server_terminal_deleted")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                    && existing
                        .get("server_owned")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                    && existing
                        .get("live_reference_absent")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                    && existing
                        .get("orphan_repair_lock_held")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                    && existing
                        .get("unbind_not_started")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                    && existing
                        .get("endpoint_release_not_started")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
            });
        if existing_is_this_checkpoint {
            return Ok(());
        }
        return Err(test_fault_checkpoint_publication_failure_text(
            "destination_precheck",
            "destination_exists",
        ));
    }
    let sweep_id = uuid::Uuid::new_v4().to_string();
    let published_at = chrono::Utc::now().to_rfc3339();
    let checkpoint = serde_json::json!({
        "schema_version": 2,
        "run_id": config.run_id,
        "sweep_id": sweep_id,
        "published_at": published_at,
        "server_id": server_id,
        "endpoint_id": endpoint_id,
        "phase": "orphan_confirmed_pre_mutation",
        "orphan_confirmed": true,
        "server_terminal_deleted": true,
        "server_owned": true,
        "live_reference_absent": true,
        "binding_state": binding_state,
        "orphan_repair_lock_held": true,
        "unbind_not_started": true,
        "endpoint_release_not_started": true,
    });
    let Some(parent) = config.checkpoint_path.parent() else {
        return Err(test_fault_checkpoint_publication_failure_text(
            "directory_parent",
            "invalid_path",
        ));
    };
    std::fs::create_dir_all(parent)
        .map_err(|error| test_fault_checkpoint_publication_failure("directory_create", error))?;
    let temp = parent.join(format!(
        ".{}.{}.tmp",
        config
            .checkpoint_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy(),
        std::process::id()
    ));
    let result = (|| -> Result<(), TestFaultCheckpointError> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|error| {
                test_fault_checkpoint_publication_failure("temporary_create", error)
            })?;
        serde_json::to_writer(&mut file, &checkpoint)
            .map_err(std::io::Error::other)
            .map_err(|error| test_fault_checkpoint_publication_failure("json_serialize", error))?;
        file.write_all(b"\n")
            .map_err(|error| test_fault_checkpoint_publication_failure("temporary_write", error))?;
        file.sync_all()
            .map_err(|error| test_fault_checkpoint_publication_failure("file_fsync", error))?;
        std::fs::hard_link(&temp, &config.checkpoint_path).map_err(|error| {
            test_fault_checkpoint_publication_failure("destination_link", error)
        })?;
        std::fs::remove_file(&temp).map_err(|error| {
            test_fault_checkpoint_publication_failure("temporary_cleanup", error)
        })?;
        let dir = std::fs::File::open(parent)
            .map_err(|error| test_fault_checkpoint_publication_failure("directory_open", error))?;
        dir.sync_all()
            .map_err(|error| test_fault_checkpoint_publication_failure("directory_fsync", error))?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    Ok(())
}

#[cfg(any(test, feature = "fault-injection"))]
async fn test_fault_checkpoint_wait_for_release(
    config: &TestFaultCheckpointConfig,
) -> Result<(), TestFaultCheckpointError> {
    let deadline = tokio::time::Instant::now() + config.lock_timeout;
    loop {
        if std::fs::metadata(&config.lock_release_path).is_ok_and(|metadata| metadata.is_file()) {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(TestFaultCheckpointError::ReleaseTimeout);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(any(test, feature = "fault-injection"))]
pub(crate) async fn test_fault_orphan_checkpoint_and_wait(
    server_id: uuid::Uuid,
    project_id: &str,
    endpoint_id: &str,
    binding_state: Option<&str>,
    live_reference_absent: bool,
) -> Result<TestFaultCheckpointDisposition, TestFaultCheckpointError> {
    let Some(config) = test_fault_checkpoint_config_from_env()? else {
        return Ok(TestFaultCheckpointDisposition::Inactive);
    };
    if config.target_server_id != server_id || config.target_endpoint_id != endpoint_id {
        return Ok(TestFaultCheckpointDisposition::Inactive);
    }
    tracing::info!(event = "orphan_repair_checkpoint_targeted", resource_id = %server_id, project_id, port_id = endpoint_id, run_id = %config.run_id, binding_state = ?binding_state, "targeted orphan repair checkpoint engaged");
    if config.run_id != config.live_run_id {
        return Err(TestFaultCheckpointError::RunIdentityMismatch);
    }
    if !live_reference_absent {
        return Err(TestFaultCheckpointError::PreconditionMissing);
    }
    test_fault_checkpoint_publish(&config, server_id, endpoint_id, binding_state)?;
    tracing::info!(
        event = "orphan_repair_pre_mutation_checkpoint",
        resource_id = %server_id,
        project_id,
        port_id = endpoint_id,
        server_id = %server_id,
        endpoint_id,
        binding_state = ?binding_state,
        run_id = %config.run_id,
        "test-only orphan pre-mutation checkpoint published"
    );
    test_fault_checkpoint_wait_for_release(&config).await?;
    tracing::info!(event = "orphan_repair_checkpoint_released", resource_id = %server_id, project_id, port_id = endpoint_id, run_id = %config.run_id, binding_state = ?binding_state, "test-only fault pause orphan-repair-lock released; targeted orphan repair checkpoint release observed");
    Ok(TestFaultCheckpointDisposition::PublishedAndReleased)
}

/// Parse/guard half of `test_fault_pause_ms`; split out so the no-op
/// conditions can be unit-tested without sleeping.
#[cfg(any(test, feature = "fault-injection"))]
fn test_fault_pause_ms_value(raw: Option<String>) -> Option<u64> {
    let raw = raw?;
    let Ok(ms) = raw.parse::<u64>() else {
        return None;
    };
    if ms == 0 {
        return None;
    }
    Some(ms)
}

#[cfg(any(test, feature = "fault-injection"))]
pub(crate) fn test_fault_pause_before_endpoint_release_ms() -> Option<u64> {
    test_fault_pause_ms_value(std::env::var("O3K_TEST_FAULT_PAUSE_BEFORE_ENDPOINT_RELEASE_MS").ok())
}

#[cfg(any(test, feature = "fault-injection"))]
pub(crate) fn test_fault_orphan_repair_run_id() -> Option<String> {
    std::env::var("O3K_TEST_FAULT_ORPHAN_REPAIR_RUN_ID").ok()
}

#[cfg(any(test, feature = "fault-injection"))]
pub(crate) async fn test_fault_pause_after_placement_commit() {
    test_fault_pause_ms(
        "after-placement-commit",
        "O3K_TEST_FAULT_PAUSE_AFTER_PLACEMENT_COMMIT_MS",
    )
    .await;
}

/// No-op stubs for release/production builds without the `fault-injection`
/// feature. No test environment variable names or fault behavior are compiled
/// into these builds.
#[cfg(not(any(test, feature = "fault-injection")))]
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TestFaultCheckpointDisposition {
    Inactive,
    PublishedAndReleased,
}

#[cfg(not(any(test, feature = "fault-injection")))]
#[allow(dead_code)]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("fault injection is disabled in this build")]
pub(crate) enum TestFaultCheckpointError {
    Disabled,
}

#[cfg(not(any(test, feature = "fault-injection")))]
impl TestFaultCheckpointError {
    pub(crate) fn failure_step(&self) -> &'static str {
        "disabled"
    }

    pub(crate) fn failure_kind(&self) -> &'static str {
        "disabled"
    }

    pub(crate) fn failure_errno(&self) -> Option<i32> {
        None
    }
}

#[cfg(not(any(test, feature = "fault-injection")))]
pub(crate) async fn test_fault_pause_async_for_resource(
    _name: &str,
    _ms: Option<u64>,
    _resource_id: Option<uuid::Uuid>,
) -> Result<(), crate::ComputeError> {
    Ok(())
}

#[cfg(not(any(test, feature = "fault-injection")))]
pub(crate) fn test_fault_suppress_terminal_delete_release(_resource_id: uuid::Uuid) -> bool {
    false
}

#[cfg(not(any(test, feature = "fault-injection")))]
pub(crate) fn test_fault_pause_before_endpoint_release_ms() -> Option<u64> {
    None
}

#[cfg(not(any(test, feature = "fault-injection")))]
pub(crate) fn test_fault_orphan_repair_run_id() -> Option<String> {
    None
}

#[cfg(not(any(test, feature = "fault-injection")))]
pub(crate) async fn test_fault_pause_after_placement_commit() {}

#[cfg(not(any(test, feature = "fault-injection")))]
pub(crate) fn test_fault_orphan_checkpoint_validate_configuration()
-> Result<(), TestFaultCheckpointError> {
    Ok(())
}

#[cfg(not(any(test, feature = "fault-injection")))]
pub(crate) async fn test_fault_orphan_checkpoint_and_wait(
    _server_id: uuid::Uuid,
    _project_id: &str,
    _endpoint_id: &str,
    _binding_state: Option<&str>,
    _live_reference_absent: bool,
) -> Result<TestFaultCheckpointDisposition, TestFaultCheckpointError> {
    Ok(TestFaultCheckpointDisposition::Inactive)
}

pub mod types;
pub use read::{CreateDependencyDisposition, CreateDependencyState};
pub use types::*;

#[derive(Clone)]
pub struct ComputeService {
    store: Arc<dyn ComputeRepository>,
    provider: Arc<ProviderBackend>,
    journal: OperationJournal<dyn ComputeRepository, ProviderBackend>,
    scheduler: Option<Scheduler>,
    agent_registry: Option<Arc<dyn AgentNodeRegistry>>,
    cinder: Option<Arc<dyn VolumeAttachmentProvider>>,
    attachments: AttachmentOrchestrator,
    binding_projector: Option<Arc<dyn PortBindingProjector>>,
    /// Releases native volume attachments when a server reaches terminal
    /// deletion. Wired by the composition root against the durable storage
    /// attachment workflow; `None` leaves the delete path unchanged on
    /// hosts without native storage.
    volume_attachment_releaser: Option<Arc<dyn NativeVolumeAttachmentReleaser>>,
    /// Serializes the orphan-endpoint repair sweep (#1035) against the create
    /// paths that make a non-terminal server durably reference an existing
    /// port. Both the repair pass and the create's durable-intent persist take
    /// this lock before any store read and before any projector/network call,
    /// so a sweep can never release a port while a create is persisting a
    /// durable reference to it, and a create cannot durably reference a port
    /// the sweep just released. `tokio::sync::Mutex` is fair and leaf-level
    /// here, so there is no inversion with the layer's network-mutation locks.
    orphan_repair_lock: Arc<tokio::sync::Mutex<()>>,
    config_drive_cleaner: Option<o3k_config_drive::ConfigDriveStore>,
    authorizer: Arc<dyn Authorizer>,
    audit_sink: Arc<dyn o3k_kernel::RequiredAuditPublisher>,
    /// Bootstrap/TestLab flavor catalog. Empty by default in production
    /// construction; the composition root and tests provide it explicitly.
    bootstrap_flavors: Vec<Flavor>,
    /// Optional metering observer that projects each durably applied compute
    /// lifecycle state into O3K metering authority. Wired by the composition
    /// root; without it the projection is a no-op so existing tests and hosts
    /// are unchanged.
    metering: Option<Arc<dyn o3k_kernel::LifecycleMeteringObserver>>,
    coordination: Option<(
        Arc<dyn o3k_store::CoordinationRepository>,
        o3k_store::ControllerId,
        o3k_store::ControllerEpoch,
    )>,
    /// Optional bounded process-metrics registry for reconciler and lease
    /// instrumentation at the compute authority boundary.
    metrics: Option<o3k_metrics::Metrics>,
}

#[derive(Clone)]
pub struct ProviderBackend(Arc<dyn ComputeProvider>);

/// Reconciles native volume attachments after a server is already durably
/// deleted. New server deletes reject live attachments before lifecycle
/// acceptance; this callback is retained for retries of terminal outcomes
/// committed before that guard existed. The composition root uses the same
/// fenced storage detach workflow as an explicit detach. Volumes are never
/// deleted here.
#[async_trait]
pub trait NativeVolumeAttachmentReleaser: Send + Sync {
    /// Drive any remaining native attachment of `server_id` through storage
    /// reconciliation and return once the persisted cleanup has terminated.
    async fn release_server_volume_attachments(
        &self,
        project_id: &str,
        server_id: Uuid,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;
}

/// Projects terminal compute outcomes into the durable port binding state
/// owned by the network control plane. Implementations are provided by the
/// composition root (`o3kd` wires the network service); a `None` projector
/// leaves binding state at the dispatch intent. Projection is best-effort:
/// a failed projection is logged, never a compute failure.
#[async_trait]
pub trait PortBindingProjector: Send + Sync {
    /// A terminal create outcome for the server owning `port_id`:
    /// `succeeded` projects `bound`, otherwise `error`.
    async fn project_create_outcome(
        &self,
        project_id: &str,
        port_id: &str,
        succeeded: bool,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;

    /// The server owning `port_id` reached terminal deletion; the binding
    /// must be cleared so the port is reusable.
    async fn unbind_port(
        &self,
        project_id: &str,
        port_id: &str,
        operation_id: uuid::Uuid,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;

    /// The server owning `port_id` reached terminal deletion and its binding is
    /// already cleared: the endpoint itself must now be released when it carries
    /// O3K's reserved server-owned identity, so its address and network-port
    /// quota become reusable. An endpoint the caller supplied itself is left
    /// untouched — a server attaching an endpoint does not own it — and an
    /// already-absent endpoint is success, so replays converge.
    ///
    /// The ownership decision stays entirely inside the implementation, from
    /// the durable endpoint row. The returned [`ServerEndpointRelease`] is the
    /// observability contract for the #1035 orphan repair sweep; the request
    /// path ignores it.
    async fn release_server_owned_endpoint(
        &self,
        project_id: &str,
        port_id: &str,
    ) -> Result<ServerEndpointRelease, Box<dyn std::error::Error + Send + Sync>>;

    /// Read-only snapshot of a port's durable binding and server-owned
    /// identity, used by the orphan-repair sweep to decide whether an orphan
    /// still bound to its dead owner needs an unbind (dispatch network Remove +
    /// record `down`) before it can be released. `None` when the port does not
    /// resolve in `project_id`.
    ///
    /// The repair must not unbind a caller-supplied or foreign endpoint, so the
    /// server-owned discriminator is resolved here, from the durable endpoint
    /// row, not guessed from the request.
    async fn port_binding(
        &self,
        project_id: &str,
        port_id: &str,
    ) -> Result<Option<PortBindingInfo>, Box<dyn std::error::Error + Send + Sync>>;
}

/// A port's durable binding and ownership snapshot, resolved by the binding
/// projector from the durable endpoint row (never from the request).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortBindingInfo {
    /// Whether the port carries O3K's reserved server-owned name for this
    /// project, so a terminally-deleted server may release it.
    pub server_owned: bool,
    /// The durable binding state when a host was selected: one of
    /// `bound`/`binding`/`down`/`error`. `None` means no host was ever
    /// selected and no observation exists.
    pub binding_state: Option<String>,
}

/// Bounded, endpoint-counted outcome of releasing one terminally deleted
/// server's O3K-owned endpoint.
///
/// Counts only, so the report is safe to log and to assert on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServerEndpointRelease {
    /// O3K server-owned endpoints observed present in the owning project.
    pub discovered: usize,
    /// Of those, the ones now gone. A concurrent equivalent cleanup that won
    /// the race restores the same invariant, so it counts here too.
    pub released: usize,
    /// Present endpoints that are not O3K server-owned — a caller-supplied
    /// endpoint, or another project's — preserved untouched.
    pub preserved: usize,
    /// Nothing present to repair: an already-released endpoint, or an
    /// identifier that does not resolve inside the owning project.
    pub absent: usize,
}

/// Projects one authenticated agent capability snapshot into the inventory
/// shape required by the scheduler. Missing capacity is represented as zero
/// and makes the provider unschedulable; capability flags and disk formats are
/// never treated as capacity.
pub mod inventory;
pub use inventory::{agent_inventory, spawn_agent_inventory_publisher, sync_agent_inventory};

mod actions;
mod attachments;
mod construction;
mod flavors;
pub use flavors::testlab_bootstrap_flavors;
mod keypairs;
mod lifecycle;
mod read;

fn provider_error_category_from_name(name: &str) -> Option<o3k_provider::ErrorCategory> {
    match name {
        "invalid_request" => Some(o3k_provider::ErrorCategory::InvalidRequest),
        "conflict" => Some(o3k_provider::ErrorCategory::Conflict),
        "capacity" => Some(o3k_provider::ErrorCategory::Capacity),
        "not_found" => Some(o3k_provider::ErrorCategory::NotFound),
        "retryable" => Some(o3k_provider::ErrorCategory::Retryable),
        "unknown_outcome" => Some(o3k_provider::ErrorCategory::UnknownOutcome),
        "terminal" => Some(o3k_provider::ErrorCategory::Terminal),
        _ => None,
    }
}

fn durable_inspect_error(error: &ProviderError) -> (o3k_store::OperationState, &'static str) {
    match error {
        ProviderError::Retryable | ProviderError::Storage => {
            (o3k_store::OperationState::Retryable, "retryable")
        }
        ProviderError::UnknownOutcome { .. } | ProviderError::StaleState => {
            (o3k_store::OperationState::UnknownOutcome, "unknown_outcome")
        }
        ProviderError::InvalidRequest => (o3k_store::OperationState::Failed, "invalid_request"),
        ProviderError::NotFound => (o3k_store::OperationState::Failed, "not_found"),
        ProviderError::Conflict => (o3k_store::OperationState::Failed, "conflict"),
        ProviderError::Capacity => (o3k_store::OperationState::Failed, "capacity"),
        ProviderError::Terminal => (o3k_store::OperationState::Failed, "terminal"),
        ProviderError::UnsupportedBlockDevice(_) => (o3k_store::OperationState::Failed, "terminal"),
    }
}

impl<P: ComputeProvider + 'static> From<Arc<P>> for ProviderBackend {
    fn from(provider: Arc<P>) -> Self {
        Self(provider)
    }
}

#[async_trait]
impl ComputeProvider for ProviderBackend {
    async fn capabilities(&self) -> Result<Capabilities, ProviderError> {
        self.0.capabilities().await
    }
    async fn create_instance(
        &self,
        request: CreateInstanceRequest,
    ) -> Result<Operation, ProviderError> {
        self.0.create_instance(request).await
    }
    async fn get_instance(&self, id: &str) -> Result<Instance, ProviderError> {
        self.0.get_instance(id).await
    }
    async fn inspect_instance(
        &self,
        provider_id: &str,
        resource_id: &str,
        id: &str,
        operation_id: Uuid,
        idempotency_key: &str,
    ) -> Result<Operation, ProviderError> {
        self.0
            .inspect_instance(provider_id, resource_id, id, operation_id, idempotency_key)
            .await
    }
    async fn delete_instance(
        &self,
        request: DeleteInstanceRequest,
    ) -> Result<Operation, ProviderError> {
        self.0.delete_instance(request).await
    }
    async fn action_instance(
        &self,
        id: &str,
        action: InstanceAction,
        operation_id: Uuid,
        key: &str,
    ) -> Result<Operation, ProviderError> {
        self.0.action_instance(id, action, operation_id, key).await
    }
    async fn get_operation(&self, id: Uuid) -> Result<Operation, ProviderError> {
        self.0.get_operation(id).await
    }
    async fn collect_connector(&self, resource_id: Uuid) -> Result<ConnectorInfo, ProviderError> {
        self.0.collect_connector(resource_id).await
    }
    async fn attach_block_device(
        &self,
        resource_id: Uuid,
        device: &BlockDeviceAttachment,
    ) -> Result<BlockDeviceObservation, ProviderError> {
        self.0.attach_block_device(resource_id, device).await
    }
    async fn detach_block_device(
        &self,
        resource_id: Uuid,
        device: &BlockDeviceAttachment,
    ) -> Result<BlockDeviceObservation, ProviderError> {
        self.0.detach_block_device(resource_id, device).await
    }
    async fn observe_block_device(
        &self,
        resource_id: Uuid,
        volume_id: &str,
    ) -> Result<Option<BlockDeviceObservation>, ProviderError> {
        self.0.observe_block_device(resource_id, volume_id).await
    }
}

impl ProviderBackend {
    pub async fn attach_block_device(
        &self,
        resource_id: Uuid,
        device: &BlockDeviceAttachment,
    ) -> Result<BlockDeviceObservation, ProviderError> {
        self.0.attach_block_device(resource_id, device).await
    }

    pub async fn detach_block_device(
        &self,
        resource_id: Uuid,
        device: &BlockDeviceAttachment,
    ) -> Result<BlockDeviceObservation, ProviderError> {
        self.0.detach_block_device(resource_id, device).await
    }

    pub async fn observe_block_device(
        &self,
        resource_id: Uuid,
        volume_id: &str,
    ) -> Result<Option<BlockDeviceObservation>, ProviderError> {
        self.0.observe_block_device(resource_id, volume_id).await
    }
}

fn requests_match_with_keypair_migration(
    existing: &CreateInstanceRequest,
    requested: &CreateInstanceRequest,
) -> bool {
    if existing.keypair_id.is_some() || requested.keypair_id.is_none() {
        return false;
    }
    let migrated = CreateInstanceRequest {
        keypair_id: requested.keypair_id,
        ..existing.clone()
    };
    migrated == *requested
}

/// Why a durable resource row could not be projected into a canonical
/// `Server`. Distinguishing corrupt lifecycle state from an unresolvable
/// intent matters: corruption is a server-side integrity failure (500),
/// while an unparseable create intent or missing flavor is the pre-existing
/// invalid-request category (400).
enum ServerProjectionError {
    /// The persisted server lifecycle state is not a decodable canonical
    /// state. Carries the store corruption error for reporting.
    CorruptState(StoreError),
    /// The create intent cannot be parsed or its flavor cannot be resolved.
    Unresolvable,
}

fn server_from_resource(
    resource: o3k_store::ResourceRecord,
    flavors: &[Flavor],
) -> Result<Server, ServerProjectionError> {
    let request: CreateInstanceRequest = serde_json::from_str(&resource.desired_state)
        .map_err(|_| ServerProjectionError::Unresolvable)?;
    let flavor = if request.flavor_id.trim().is_empty() {
        flavors
            .iter()
            .find(|flavor| flavor.vcpus == request.vcpus && flavor.ram_mib == request.memory_mib)
    } else {
        let flavor_id = request
            .flavor_id
            .parse::<Uuid>()
            .map_err(|_| ServerProjectionError::Unresolvable)?;
        flavors.iter().find(|flavor| flavor.id == flavor_id)
    }
    .ok_or(ServerProjectionError::Unresolvable)?;
    let state = server_state_from_storage(&resource.observed_state)
        .map_err(ServerProjectionError::CorruptState)?;
    Ok(Server {
        id: ServerId::from_uuid(resource.id),
        name: request.name,
        project_id: resource.project_id,
        flavor_id: flavor.id,
        image_id: request.image_id.unwrap_or_default(),
        state,
        key_name: None,
        config_drive: request.config_drive.is_some(),
        network_ids: request.network_ids,
        host: request.placement_provider_id,
    })
}

fn validate_keypair_name(name: &str) -> Result<(), ComputeError> {
    if name.is_empty()
        || name.len() > 255
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(ComputeError::InvalidRequest);
    }
    Ok(())
}

fn keypair_from_record(record: o3k_store::KeypairRecord) -> Keypair {
    Keypair {
        id: record.id,
        user_id: record.user_id,
        project_id: record.project_id,
        name: record.name,
        key_type: record.key_type,
        public_key: record.public_key,
        fingerprint: record.fingerprint,
        created_at: record.created_at,
    }
}

#[cfg(test)]
#[path = "checkpoint_tests.rs"]
mod checkpoint_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use o3k_provider::{
        AgentAdministrativeState, AgentAvailability, AgentCapabilities, AgentErrorCategory,
        AgentNodeSnapshot, AgentObservation, AgentOperationState, AgentOperationUpdate,
        FailureInjection,
    };
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn endpoint_release_fault_target_is_fail_closed_and_resource_scoped() {
        let resource = uuid::Uuid::new_v4();
        assert!(test_fault_target_matches(None, Some(resource)));
        assert!(test_fault_target_matches(
            Some(std::ffi::OsStr::new(&resource.to_string())),
            Some(resource)
        ));
        assert!(!test_fault_target_matches(
            Some(std::ffi::OsStr::new(&uuid::Uuid::new_v4().to_string())),
            Some(resource)
        ));
        assert!(!test_fault_target_matches(
            Some(std::ffi::OsStr::new("not-a-uuid")),
            Some(resource)
        ));
        assert!(!test_fault_target_matches(
            Some(std::ffi::OsStr::new(&resource.to_string())),
            None
        ));
    }

    #[allow(clippy::expect_used, clippy::unwrap_used)]
    fn checkpoint_test_config(
        checkpoint_path: &std::path::Path,
        release_path: &std::path::Path,
        server_id: Uuid,
        run_id: &str,
        timeout_ms: &str,
    ) -> TestFaultCheckpointConfig {
        test_fault_checkpoint_config_from_values(
            Some(checkpoint_path.as_os_str()),
            Some(&server_id.to_string()),
            Some("endpoint-1"),
            Some(run_id),
            Some(run_id),
            Some(release_path.as_os_str()),
            Some(timeout_ms),
        )
        .expect("valid checkpoint test configuration")
        .expect("checkpoint seam should be active")
    }

    #[test]
    #[allow(clippy::expect_used, clippy::unwrap_used)]
    fn targeted_checkpoint_configuration_is_inactive_only_when_absent() {
        assert_eq!(
            test_fault_checkpoint_config_from_values(None, None, None, None, None, None, None)
                .expect("absent seam is valid"),
            None
        );
        let server = Uuid::new_v4();
        let error = test_fault_checkpoint_config_from_values(
            Some(std::ffi::OsStr::new("/tmp/checkpoint")),
            Some(&server.to_string()),
            None,
            Some("run"),
            Some("run"),
            Some(std::ffi::OsStr::new("/tmp/release")),
            Some("100"),
        )
        .expect_err("incomplete targeted configuration must fail closed");
        assert!(matches!(
            error,
            TestFaultCheckpointError::InvalidConfiguration(_)
        ));
    }

    #[test]
    #[allow(clippy::expect_used, clippy::unwrap_used)]
    fn targeted_checkpoint_scope_and_run_mismatch_are_distinct() {
        let server = Uuid::new_v4();
        let config = checkpoint_test_config(
            Path::new("/tmp/o3k-checkpoint-test.json"),
            Path::new("/tmp/o3k-release-test"),
            server,
            "run-1",
            "100",
        );
        assert_eq!(config.target_server_id, server);
        assert_eq!(config.target_endpoint_id, "endpoint-1");
        assert_ne!(config.run_id, "run-2");
    }

    #[test]
    #[allow(clippy::expect_used, clippy::unwrap_used)]
    fn targeted_checkpoint_publication_rejects_existing_destination() {
        let root = std::env::temp_dir().join(format!("o3k-checkpoint-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("test directory");
        let checkpoint_path = root.join("checkpoint.json");
        let release_path = root.join("release");
        std::fs::write(&checkpoint_path, b"stale").expect("stale checkpoint");
        let server = Uuid::new_v4();
        let config =
            checkpoint_test_config(&checkpoint_path, &release_path, server, "run-1", "100");
        let error = test_fault_checkpoint_publish(&config, server, "endpoint-1", Some("bound"))
            .expect_err("existing destination must fail closed");
        assert!(matches!(error, TestFaultCheckpointError::Publication(_)));
        assert_eq!(
            std::fs::read(&checkpoint_path).expect("checkpoint"),
            b"stale"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    #[allow(clippy::expect_used, clippy::unwrap_used)]
    async fn targeted_checkpoint_release_wait_is_bounded_and_succeeds_only_on_file() {
        let root = std::env::temp_dir().join(format!("o3k-checkpoint-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("test directory");
        let checkpoint_path = root.join("checkpoint.json");
        let release_path = root.join("release");
        let server = Uuid::new_v4();
        let timeout_config =
            checkpoint_test_config(&checkpoint_path, &release_path, server, "run-1", "1");
        assert_eq!(
            test_fault_checkpoint_wait_for_release(&timeout_config)
                .await
                .expect_err("missing release must fail closed"),
            TestFaultCheckpointError::ReleaseTimeout
        );
        std::fs::write(&release_path, b"release").expect("release marker");
        let success_config =
            checkpoint_test_config(&checkpoint_path, &release_path, server, "run-1", "100");
        test_fault_checkpoint_wait_for_release(&success_config)
            .await
            .expect("release marker should allow mutation");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn terminal_release_replay_suppression_is_run_and_phase_scoped() {
        let resource = uuid::Uuid::new_v4();
        let other = uuid::Uuid::new_v4();
        let resource_text = resource.to_string();
        let target = std::ffi::OsStr::new(&resource_text);
        let run = std::ffi::OsStr::new("run-123");
        let same_run = std::ffi::OsStr::new("run-123");
        let different_run = std::ffi::OsStr::new("run-456");

        assert!(test_fault_suppress_terminal_delete_release_matches(
            Some(target),
            Some(run),
            Some(same_run),
            false,
            resource,
        ));
        assert!(!test_fault_suppress_terminal_delete_release_matches(
            Some(target),
            Some(run),
            Some(different_run),
            false,
            resource,
        ));
        assert!(!test_fault_suppress_terminal_delete_release_matches(
            Some(target),
            Some(run),
            Some(same_run),
            false,
            other,
        ));
        assert!(!test_fault_suppress_terminal_delete_release_matches(
            Some(target),
            Some(run),
            Some(same_run),
            true,
            resource,
        ));
        assert!(!test_fault_suppress_terminal_delete_release_matches(
            Some(target),
            None,
            Some(same_run),
            false,
            resource,
        ));
    }

    #[test]
    fn orphan_checkpoint_requires_pre_mutation_authoritative_snapshot() {
        let resource = uuid::Uuid::new_v4();
        let endpoint = "endpoint-1";
        let mut checkpoint = serde_json::json!({
            "schema_version": 2,
            "run_id": "run-1",
            "server_id": resource,
            "endpoint_id": endpoint,
            "phase": "orphan_confirmed_pre_mutation",
            "orphan_confirmed": true,
            "server_terminal_deleted": true,
            "server_owned": true,
            "live_reference_absent": true,
            "binding_state": "bound",
            "orphan_repair_lock_held": true,
            "unbind_not_started": true,
            "endpoint_release_not_started": true,
        });
        assert!(test_fault_checkpoint_document_matches(
            &checkpoint,
            resource,
            "run-1",
            "run-1",
            endpoint,
        ));

        checkpoint["binding_state"] = serde_json::Value::Null;
        assert!(test_fault_checkpoint_document_matches(
            &checkpoint,
            resource,
            "run-1",
            "run-1",
            endpoint,
        ));
        assert!(
            checkpoint
                .as_object_mut()
                .and_then(|object| object.remove("binding_state"))
                .is_some()
        );
        assert!(!test_fault_checkpoint_document_matches(
            &checkpoint,
            resource,
            "run-1",
            "run-1",
            endpoint,
        ));
        checkpoint["binding_state"] = serde_json::json!("unbound");
        assert!(!test_fault_checkpoint_document_matches(
            &checkpoint,
            resource,
            "run-1",
            "run-1",
            endpoint,
        ));
        checkpoint["binding_state"] = serde_json::json!("bound");

        for field in [
            "server_terminal_deleted",
            "server_owned",
            "live_reference_absent",
            "orphan_repair_lock_held",
            "unbind_not_started",
            "endpoint_release_not_started",
        ] {
            checkpoint[field] = serde_json::json!(false);
            assert!(
                !test_fault_checkpoint_document_matches(
                    &checkpoint,
                    resource,
                    "run-1",
                    "run-1",
                    endpoint,
                ),
                "checkpoint accepted without {field}"
            );
            checkpoint[field] = serde_json::json!(true);
        }
        checkpoint["phase"] = serde_json::json!("orphan_confirmed");
        assert!(!test_fault_checkpoint_document_matches(
            &checkpoint,
            resource,
            "run-1",
            "run-1",
            endpoint,
        ));
        checkpoint["phase"] = serde_json::json!("orphan_confirmed_pre_mutation");
        checkpoint["schema_version"] = serde_json::json!(1);
        assert!(!test_fault_checkpoint_document_matches(
            &checkpoint,
            resource,
            "run-1",
            "run-1",
            endpoint,
        ));
    }

    /// Stateful in-memory agent registry used to test application scheduling
    /// and inventory behavior without wire types. The snapshots are
    /// application-level values, so the tests exercise exactly what the
    /// transport adapter would publish after its boundary conversion.
    #[derive(Clone, Default)]
    struct FakeAgentRegistry {
        nodes: Arc<tokio::sync::RwLock<BTreeMap<String, AgentNodeSnapshot>>>,
    }

    struct FakeAgentEpochLease {
        _nodes: tokio::sync::OwnedRwLockReadGuard<BTreeMap<String, AgentNodeSnapshot>>,
    }

    impl o3k_provider::AgentEpochLease for FakeAgentEpochLease {}

    #[async_trait]
    impl AgentNodeRegistry for FakeAgentRegistry {
        async fn all(&self) -> Vec<AgentNodeSnapshot> {
            self.nodes.read().await.values().cloned().collect()
        }

        async fn snapshot(&self, agent_id: &str) -> Option<AgentNodeSnapshot> {
            self.nodes.read().await.get(agent_id).cloned()
        }

        async fn lease_current_epoch(
            &self,
            agent_id: &str,
            agent_epoch: &str,
        ) -> Option<Box<dyn o3k_provider::AgentEpochLease>> {
            let nodes = self.nodes.clone().read_owned().await;
            if nodes
                .get(agent_id)
                .is_some_and(|node| node.agent_epoch == agent_epoch)
            {
                Some(Box::new(FakeAgentEpochLease { _nodes: nodes }))
            } else {
                None
            }
        }

        fn subscribe_events(&self) -> tokio::sync::broadcast::Receiver<o3k_provider::AgentEvent> {
            let (_, receiver) = tokio::sync::broadcast::channel(1);
            receiver
        }
        async fn revoke_agent_identity(&self, _agent_id: &str) {}
    }

    impl FakeAgentRegistry {
        async fn upsert(&self, node: AgentNodeSnapshot) {
            self.nodes.write().await.insert(node.agent_id.clone(), node);
        }

        async fn set_unavailable(&self, agent_id: &str) {
            if let Some(node) = self.nodes.write().await.get_mut(agent_id) {
                node.availability = AgentAvailability::Unavailable;
            }
        }
    }

    fn agent_node(agent_id: &str, vcpus: u64, memory_mib: u64, disk_gib: u64) -> AgentNodeSnapshot {
        agent_node_with_state(
            agent_id,
            AgentAdministrativeState::Enabled,
            vcpus,
            memory_mib,
            disk_gib,
        )
    }

    fn agent_node_with_state(
        agent_id: &str,
        administrative_state: AgentAdministrativeState,
        vcpus: u64,
        memory_mib: u64,
        disk_gib: u64,
    ) -> AgentNodeSnapshot {
        AgentNodeSnapshot {
            agent_id: agent_id.to_owned(),
            host_id: agent_id.to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            availability: AgentAvailability::Available,
            administrative_state,
            capabilities: AgentCapabilities {
                agent_provider_name: "o3k-compute".to_owned(),
                agent_provider_version: "test".to_owned(),
                max_vcpus: vcpus,
                max_memory_mib: memory_mib,
                max_disk_gb: disk_gib,
                lifecycle_actions: vec!["start".to_owned(), "stop".to_owned()],
                console_log: true,
                flags: Vec::new(),
            },
        }
    }

    #[derive(Debug, PartialEq, Eq, Clone)]
    enum ProjectorCall {
        CreateOutcome {
            project: String,
            port: String,
            succeeded: bool,
        },
        Unbind {
            project: String,
            port: String,
        },
        Release {
            project: String,
            port: String,
        },
        Binding {
            port: String,
        },
    }

    #[derive(Default)]
    struct RecordingProjector {
        calls: std::sync::Mutex<Vec<ProjectorCall>>,
    }

    #[async_trait]
    impl PortBindingProjector for RecordingProjector {
        async fn project_create_outcome(
            &self,
            project_id: &str,
            port_id: &str,
            succeeded: bool,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.calls
                .lock()
                .map_err(|_| "recording projector lock poisoned".to_owned())?
                .push(ProjectorCall::CreateOutcome {
                    project: project_id.to_owned(),
                    port: port_id.to_owned(),
                    succeeded,
                });
            Ok(())
        }

        async fn unbind_port(
            &self,
            project_id: &str,
            port_id: &str,
            _operation_id: uuid::Uuid,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.calls
                .lock()
                .map_err(|_| "recording projector lock poisoned".to_owned())?
                .push(ProjectorCall::Unbind {
                    project: project_id.to_owned(),
                    port: port_id.to_owned(),
                });
            Ok(())
        }

        async fn release_server_owned_endpoint(
            &self,
            project_id: &str,
            port_id: &str,
        ) -> Result<ServerEndpointRelease, Box<dyn std::error::Error + Send + Sync>> {
            self.calls
                .lock()
                .map_err(|_| "recording projector lock poisoned".to_owned())?
                .push(ProjectorCall::Release {
                    project: project_id.to_owned(),
                    port: port_id.to_owned(),
                });
            Ok(ServerEndpointRelease {
                discovered: 1,
                released: 1,
                ..ServerEndpointRelease::default()
            })
        }

        async fn port_binding(
            &self,
            _project_id: &str,
            port_id: &str,
        ) -> Result<Option<PortBindingInfo>, Box<dyn std::error::Error + Send + Sync>> {
            self.calls
                .lock()
                .map_err(|_| "recording projector lock poisoned".to_owned())?
                .push(ProjectorCall::Binding {
                    port: port_id.to_owned(),
                });
            Ok(None)
        }
    }

    fn projector_calls(projector: &RecordingProjector) -> Vec<ProjectorCall> {
        projector
            .calls
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// A projector that counts unbind dispatches and models a stale `bound`
    /// orphan (an unbound port reports `down`). Used to assert the sweep's
    /// one-unbind-per-pass availability cap (issue #1035).
    #[derive(Default)]
    struct CapCountingProjector {
        unbound: std::sync::Mutex<std::collections::HashSet<String>>,
        unbinds: std::sync::Mutex<usize>,
        releases: std::sync::Mutex<usize>,
    }

    #[async_trait]
    impl PortBindingProjector for CapCountingProjector {
        async fn project_create_outcome(
            &self,
            _project_id: &str,
            _port_id: &str,
            _succeeded: bool,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        async fn unbind_port(
            &self,
            _project_id: &str,
            port_id: &str,
            _operation_id: uuid::Uuid,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.unbound
                .lock()
                .map_err(|_| "cap projector lock poisoned")?
                .insert(port_id.to_owned());
            *self
                .unbinds
                .lock()
                .map_err(|_| "cap projector lock poisoned")? += 1;
            Ok(())
        }
        async fn release_server_owned_endpoint(
            &self,
            _project_id: &str,
            _port_id: &str,
        ) -> Result<ServerEndpointRelease, Box<dyn std::error::Error + Send + Sync>> {
            *self
                .releases
                .lock()
                .map_err(|_| "cap projector lock poisoned")? += 1;
            Ok(ServerEndpointRelease {
                discovered: 1,
                released: 1,
                ..ServerEndpointRelease::default()
            })
        }
        async fn port_binding(
            &self,
            _project_id: &str,
            port_id: &str,
        ) -> Result<Option<PortBindingInfo>, Box<dyn std::error::Error + Send + Sync>> {
            let is_bound = !self
                .unbound
                .lock()
                .map_err(|_| "cap projector lock poisoned")?
                .contains(port_id);
            Ok(Some(PortBindingInfo {
                server_owned: true,
                binding_state: Some(if is_bound { "bound" } else { "down" }.to_owned()),
            }))
        }
    }

    async fn service(label: &str) -> Result<ComputeService, ComputeError> {
        let path = PathBuf::from(format!(
            "/tmp/o3k-compute-{label}-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Ok(ComputeService::new_for_test(
            Arc::new(o3k_store::testkit::open_file(&path).await?),
            Arc::new(FakeComputeProvider::new()),
        ))
    }

    #[tokio::test]
    async fn corrupt_persisted_server_state_fails_closed() -> Result<(), ComputeError> {
        let service = service("corrupt-state").await?;
        let corrupt_id = Uuid::now_v7();
        let flavor = service.flavors()[0].id;
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: corrupt_id,
            project_id: "project-a".to_owned(),
            name: "corrupt".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: flavor.to_string(),
            disk_gib: 10,
            image_id: Some("image-1".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: Vec::new(),
            placement_provider_id: Some("node-a".to_owned()),
            placement_allocation_id: Some("alloc-1".to_owned()),
            config_drive: None,
            idempotency_key: "corrupt-state".to_owned(),
        };
        service
            .store
            .insert_resource(&o3k_store::ResourceRecord {
                id: corrupt_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: serde_json::to_string(&request)
                    .map_err(|_| ComputeError::Conflict)?,
                observed_state: "garbage-state".to_owned(),
                provider_id: Some("node-a".to_owned()),
            })
            .await?;
        // The corrupt value must never be misclassified as a valid lifecycle
        // state: show fails closed as a server-side integrity failure, list
        // skips the row, actions reject it.
        assert!(matches!(
            service
                .show_server("project-a", ServerId::from_uuid(corrupt_id))
                .await,
            Err(ComputeError::Store(StoreError::Corrupt(_)))
        ));
        assert!(
            !service
                .list_servers("project-a")
                .await?
                .iter()
                .any(|server| server.id.as_uuid() == corrupt_id)
        );
        assert!(matches!(
            service
                .action(
                    "project-a",
                    ServerId::from_uuid(corrupt_id),
                    InstanceAction::Stop
                )
                .await,
            Err(ComputeError::Conflict)
        ));
        // The destructive path must also fail closed: delete rejects the
        // corrupt row instead of dispatching a provider delete on an unknown
        // instance and overwriting the evidence needed for repair.
        assert!(matches!(
            service
                .delete_server("project-a", ServerId::from_uuid(corrupt_id))
                .await,
            Err(ComputeError::Store(StoreError::Corrupt(_)))
        ));
        assert_eq!(
            service.store.get_resource(corrupt_id).await?.observed_state,
            "garbage-state"
        );
        Ok(())
    }

    #[tokio::test]
    async fn inspect_server_validates_existing_placement_without_reallocation()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-inspect-service-{}.sqlite",
            std::process::id()
        ));
        let placement_path = PathBuf::from(format!(
            "/tmp/o3k-compute-inspect-placement-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let _ = std::fs::remove_dir_all(&placement_path);
        // The production composition keeps the compute store and the
        // placement ledger on one durable SQLite file; the decorated create
        // intent references an allocation that must already be committed in
        // the same store (ASR-018 ordering).
        let raw_store = o3k_store::testkit::open_file(&database_path).await?;
        let store: Arc<dyn ComputeRepository> = Arc::new(raw_store.clone());
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> = Arc::new(raw_store);
        let placement = o3k_placement::PlacementLedger::open(&placement_path, placement_repository)
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        placement
            .register_provider(
                "node-a",
                std::collections::BTreeMap::from([
                    (
                        o3k_placement::VCPU.to_owned(),
                        o3k_placement::Inventory {
                            total: 4,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::MEMORY_MB.to_owned(),
                        o3k_placement::Inventory {
                            total: 4096,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::DISK_GB.to_owned(),
                        o3k_placement::Inventory {
                            total: 100,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                ]),
            )
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        let service =
            ComputeService::new_for_test(store.clone(), Arc::new(FakeComputeProvider::new()))
                .with_scheduler(Scheduler::new(placement.clone()));
        let server = service
            .create_server(
                "project-a",
                "inspectable".to_owned(),
                "image-1".to_owned(),
                Uuid::from_u128(1),
                vec!["port-1".to_owned()],
                "inspectable-request".to_owned(),
            )
            .await?;
        let before = placement
            .provider("node-a")
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        let inspected = service
            .inspect_server("project-a", server.id, "inspectable-request")
            .await?;
        assert_eq!(inspected.state, o3k_provider::OperationState::Succeeded);
        let repeated = service
            .inspect_server("project-a", server.id, "inspectable-request")
            .await?;
        assert_eq!(repeated.o3k_operation_id, inspected.o3k_operation_id);
        let second_request = service
            .inspect_server("project-a", server.id, "inspectable-request-2")
            .await?;
        assert_ne!(second_request.o3k_operation_id, inspected.o3k_operation_id);
        assert_eq!(
            before,
            placement
                .provider("node-a")
                .await
                .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?
        );
        assert!(matches!(
            service
                .inspect_server("project-b", server.id, "inspectable-request")
                .await,
            Err(ComputeError::NotFound)
        ));
        std::fs::remove_file(database_path)?;
        std::fs::remove_dir_all(placement_path)?;
        Ok(())
    }

    #[tokio::test]
    async fn custom_flavors_are_project_scoped_durable_and_delete_safely()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = PathBuf::from(format!(
            "/tmp/o3k-compute-flavor-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&path).await?);
        let service = ComputeService::new_for_test(store, Arc::new(FakeComputeProvider::new()));
        let flavor = service
            .create_flavor("project-a", "custom.small".to_owned(), 1, 1024, 5)
            .await?;
        let same_dimensions = service
            .create_flavor("project-a", "custom.small-alias".to_owned(), 1, 1024, 5)
            .await?;
        assert!(
            service
                .flavors_for_project("project-b")
                .await?
                .iter()
                .all(|value| value.id != flavor.id)
        );
        assert!(
            service
                .flavors_for_project("project-a")
                .await?
                .iter()
                .any(|value| value == &flavor)
        );
        let reopened = ComputeService::new_for_test(
            Arc::new(o3k_store::testkit::open_file(&path).await?),
            Arc::new(FakeComputeProvider::new()),
        );
        assert_eq!(
            reopened.flavor_for_project("project-a", flavor.id).await?,
            flavor
        );
        let server = reopened
            .create_server(
                "project-a",
                "custom-flavor-server".to_owned(),
                "image-1".to_owned(),
                same_dimensions.id,
                vec!["network-1".to_owned()],
                "custom-flavor-request".to_owned(),
            )
            .await?;
        assert_eq!(
            reopened
                .show_server("project-a", server.id)
                .await?
                .flavor_id,
            same_dimensions.id
        );
        let persisted_intent: CreateInstanceRequest = serde_json::from_str(
            &reopened
                .store
                .get_resource(server.id.as_uuid())
                .await?
                .desired_state,
        )?;
        assert_eq!(persisted_intent.flavor_id, same_dimensions.id.to_string());
        assert_eq!(persisted_intent.disk_gib, same_dimensions.disk_gib);
        reopened.delete_flavor("project-a", flavor.id).await?;
        reopened.delete_server("project-a", server.id).await?;
        reopened
            .delete_flavor("project-a", same_dimensions.id)
            .await?;
        assert!(matches!(
            reopened.flavor_for_project("project-a", flavor.id).await,
            Err(ComputeError::NotFound)
        ));
        std::fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn agent_inventory_requires_explicit_disk_capacity() {
        let capabilities = AgentCapabilities {
            agent_provider_name: "o3k-compute".to_owned(),
            agent_provider_version: "test".to_owned(),
            max_vcpus: 4,
            max_memory_mib: 4096,
            max_disk_gb: 0,
            lifecycle_actions: Vec::new(),
            console_log: false,
            flags: Vec::new(),
        };
        let inventory = agent_inventory(&capabilities);
        assert_eq!(inventory[o3k_placement::VCPU].total, 4);
        assert_eq!(inventory[o3k_placement::MEMORY_MB].total, 4096);
        assert_eq!(inventory[o3k_placement::DISK_GB].total, 0);
    }

    #[tokio::test]
    async fn agent_inventory_is_published_and_state_fenced()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = PathBuf::from(format!(
            "/tmp/o3k-placement-agent-inventory-{}",
            Uuid::now_v7()
        ));
        let placement_store = o3k_store::testkit::open_memory().await?;
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> =
            Arc::new(placement_store);
        let placement = o3k_placement::PlacementLedger::open(&root, placement_repository).await?;
        let registry = FakeAgentRegistry::default();
        registry.upsert(agent_node("agent-a", 4, 4096, 20)).await;

        sync_agent_inventory(&registry, &placement).await?;
        let provider = placement.provider("agent-a").await?;
        assert_eq!(provider.state, o3k_placement::ProviderState::Enabled);
        assert_eq!(provider.inventories[o3k_placement::VCPU].total, 4);
        assert_eq!(provider.inventories[o3k_placement::MEMORY_MB].total, 4096);
        assert_eq!(provider.inventories[o3k_placement::DISK_GB].total, 20);

        placement
            .allocate(
                "agent-a",
                "allocation-1",
                "server-1",
                BTreeMap::from([
                    (o3k_placement::VCPU.to_owned(), 1),
                    (o3k_placement::MEMORY_MB.to_owned(), 512),
                    (o3k_placement::DISK_GB.to_owned(), 1),
                ]),
                provider.generation,
            )
            .await?;
        registry
            .upsert(agent_node_with_state(
                "agent-a",
                AgentAdministrativeState::Draining,
                4,
                4096,
                20,
            ))
            .await;
        sync_agent_inventory(&registry, &placement).await?;
        let refreshed = placement.provider("agent-a").await?;
        assert_eq!(refreshed.state, o3k_placement::ProviderState::Draining);
        assert_eq!(refreshed.allocations.len(), 1);
        assert_eq!(refreshed.inventories[o3k_placement::VCPU].used, 1);

        // A block transition may durably gate Placement before the agent has
        // acknowledged the desired state. A subsequent capability refresh
        // must preserve that drain rather than reopening scheduling.
        registry.upsert(agent_node("agent-a", 4, 4096, 20)).await;
        placement
            .set_state("agent-a", o3k_placement::ProviderState::Draining)
            .await?;
        sync_agent_inventory(&registry, &placement).await?;
        assert_eq!(
            placement.provider("agent-a").await?.state,
            o3k_placement::ProviderState::Draining
        );

        // The same fence holds for a removed block's deleted provider: a
        // still-heartbeating agent must not reopen scheduling on it.
        placement
            .set_state("agent-a", o3k_placement::ProviderState::Deleted)
            .await?;
        sync_agent_inventory(&registry, &placement).await?;
        assert_eq!(
            placement.provider("agent-a").await?.state,
            o3k_placement::ProviderState::Deleted
        );

        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    /// Issue #606: the inventory publisher must publish a registered agent's
    /// capacity immediately when the registration notify fires, without
    /// waiting for the next 5 s tick. The publisher starts with an empty
    /// registry and its immediate first tick is consumed before the agent is
    /// upserted, so the sub-second appearance below can only come from the
    /// notify, not from the periodic cadence.
    #[tokio::test]
    async fn registration_notify_publishes_inventory_before_the_next_tick()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = PathBuf::from(format!(
            "/tmp/o3k-placement-agent-registration-{}",
            Uuid::now_v7()
        ));
        let placement_store = o3k_store::testkit::open_memory().await?;
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> =
            Arc::new(placement_store);
        let placement = o3k_placement::PlacementLedger::open(&root, placement_repository).await?;
        let registry = FakeAgentRegistry::default();
        let registration = Arc::new(tokio::sync::Notify::new());
        let task = spawn_agent_inventory_publisher(
            Arc::new(registry.clone()),
            placement.clone(),
            registration.clone(),
        );
        // Let the publisher's immediate first tick (empty registry, nothing
        // to publish) complete before the agent exists; the next tick is
        // 5 s away, so only the registration notify can publish it within
        // the sub-second bound below.
        tokio::time::sleep(Duration::from_millis(100)).await;
        registry.upsert(agent_node("agent-a", 4, 4096, 20)).await;
        registration.notify_one();
        tokio::time::timeout(Duration::from_millis(500), async {
            loop {
                if placement.provider("agent-a").await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        let provider = placement.provider("agent-a").await?;
        assert_eq!(provider.state, o3k_placement::ProviderState::Enabled);
        assert_eq!(provider.inventories[o3k_placement::VCPU].total, 4);
        assert_eq!(provider.inventories[o3k_placement::MEMORY_MB].total, 4096);
        assert_eq!(provider.inventories[o3k_placement::DISK_GB].total, 20);
        task.abort();
        let _ = task.await;
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn action_waits_for_asynchronous_provider_completion()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = PathBuf::from(format!(
            "/tmp/o3k-compute-async-action-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&path).await?);
        let provider = Arc::new(FakeComputeProvider::new());
        let service = ComputeService::new_for_test(store.clone(), provider.clone());
        let flavor = service.flavors()[0].id;
        let server = service
            .create_server(
                "project-a",
                "server".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-1".to_owned()],
                "request-1".to_owned(),
            )
            .await?;
        // An agent-backed provider reports Running until the asynchronous
        // command completes. The action must keep reconciling instead of
        // returning a conflict while the provider is still converging.
        provider.set_failure(o3k_provider::FailureInjection::PartialCompletion)?;
        let resource = store.get_resource(server.id.as_uuid()).await?;
        let action_operation_id = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!(
                "o3k:action:project-a:{}:SHUTOFF:{}",
                server.id, resource.generation
            )
            .as_bytes(),
        );
        let flipping_provider = provider.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = flipping_provider
                .set_operation_state(action_operation_id, o3k_provider::OperationState::Succeeded);
        });
        let stopped = service
            .action("project-a", server.id, InstanceAction::Stop)
            .await?;
        assert_eq!(stopped.state, ServerState::Stopped);
        std::fs::remove_file(&path)?;
        Ok(())
    }

    #[tokio::test]
    async fn server_lifecycle_and_actions_are_project_scoped() -> Result<(), ComputeError> {
        let service = service("lifecycle").await?;
        let flavor = service.flavors()[0].id;
        let server = service
            .create_server(
                "project-a",
                "server".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-1".to_owned()],
                "request-1".to_owned(),
            )
            .await?;
        let retry = service
            .create_server(
                "project-a",
                "server".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-1".to_owned()],
                "request-1".to_owned(),
            )
            .await?;
        assert_eq!(retry.id, server.id);
        assert!(matches!(
            service
                .create_server(
                    "project-a",
                    "different-name".to_owned(),
                    "image-1".to_owned(),
                    flavor,
                    vec!["network-1".to_owned()],
                    "request-1".to_owned(),
                )
                .await,
            Err(ComputeError::Conflict)
        ));
        assert_eq!(server.state, ServerState::Active);
        assert_eq!(
            service
                .action("project-a", server.id, InstanceAction::Stop)
                .await?
                .state,
            ServerState::Stopped
        );
        assert_eq!(
            service
                .action("project-a", server.id, InstanceAction::Start)
                .await?
                .state,
            ServerState::Active
        );
        assert!(matches!(
            service.show_server("project-b", server.id).await,
            Err(ComputeError::NotFound)
        ));
        service.delete_server("project-a", server.id).await?;
        assert!(matches!(
            service.show_server("project-a", server.id).await,
            Err(ComputeError::NotFound)
        ));
        Ok(())
    }

    #[derive(Default)]
    struct RecordingVolumeReleaser {
        calls: std::sync::Mutex<Vec<(String, Uuid)>>,
    }

    #[async_trait]
    impl NativeVolumeAttachmentReleaser for RecordingVolumeReleaser {
        async fn release_server_volume_attachments(
            &self,
            project_id: &str,
            server_id: Uuid,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.calls
                .lock()
                .map_err(|_| std::io::Error::other("releaser lock poisoned"))?
                .push((project_id.to_owned(), server_id));
            Ok(())
        }
    }

    #[tokio::test]
    async fn delete_server_with_live_native_attachment_conflicts_without_mutation()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_store::VolumeAttachmentRecord;

        let releaser = Arc::new(RecordingVolumeReleaser::default());
        let service = service("delete-attached-volume")
            .await?
            .with_volume_attachment_releaser(releaser.clone());
        let flavor = service.flavors()[0].id;
        let server = service
            .create_server(
                "project-a",
                "server-with-attached-volume".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-1".to_owned()],
                "delete-attached-volume".to_owned(),
            )
            .await?;
        let attachment = VolumeAttachmentRecord {
            id: Uuid::now_v7(),
            server_id: server.id.as_uuid(),
            volume_id: Uuid::now_v7(),
            device: "/dev/vdb".to_owned(),
            tag: None,
            delete_on_termination: false,
            created_at: "2026-12-12T00:00:00Z".to_owned(),
            status: "attached".to_owned(),
            operation_id: None,
            idempotency_key: Some("attached-delete-regression".to_owned()),
            cinder_attachment_id: None,
            connector_host: None,
            connector_ip: None,
            connector_initiator: None,
            driver_volume_type: None,
            target_iqn: None,
            target_portal: None,
            target_lun: None,
            connection_info_digest: None,
            error: None,
        };
        service.store.insert_volume_attachment(&attachment).await?;
        let before = service.store.get_resource(server.id.as_uuid()).await?;

        let result = service.delete_server("project-a", server.id).await;

        assert!(matches!(result, Err(ComputeError::Conflict)));
        let after = service.store.get_resource(server.id.as_uuid()).await?;
        assert_eq!(
            after, before,
            "rejected deletion must not mutate the server"
        );
        assert_eq!(
            service
                .store
                .get_volume_attachment_by_id(attachment.id)
                .await?,
            Some(attachment.clone()),
            "rejected deletion must preserve the attached volume record"
        );

        let auth = test_compute_auth("project-a", "user-a", "member");
        let context = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "DeleteServer")?,
            "user-a".to_owned(),
            auth.effective_scope().clone(),
            None,
            "canonical-delete-attached-volume".to_owned(),
            serde_json::json!({"resource_id": server.id.to_string()}),
        )?;
        let canonical = service
            .delete_server_for_auth_canonical(&auth, server.id, context)
            .await;
        assert!(matches!(canonical, Err(ComputeError::Conflict)));
        assert_eq!(
            service.store.get_resource(server.id.as_uuid()).await?,
            before,
            "canonical rejection must precede lifecycle-operation acceptance"
        );
        assert_eq!(
            service
                .store
                .get_volume_attachment_by_id(attachment.id)
                .await?,
            Some(attachment),
        );
        assert!(
            releaser
                .calls
                .lock()
                .map_err(|_| ComputeError::Conflict)?
                .is_empty(),
            "rejected deletion must not dispatch attachment release"
        );
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_server_delete_and_volume_attach_admission_are_serialized()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_store::VolumeAttachmentRecord;

        let service = service("delete-attach-admission-race").await?;
        let server = service
            .create_server(
                "project-a",
                "server-delete-attach-race".to_owned(),
                "image-1".to_owned(),
                service.flavors()[0].id,
                vec!["network-1".to_owned()],
                "delete-attach-race-create".to_owned(),
            )
            .await?;
        let attachment = VolumeAttachmentRecord {
            id: Uuid::now_v7(),
            server_id: server.id.as_uuid(),
            volume_id: Uuid::now_v7(),
            device: "/dev/vdb".to_owned(),
            tag: None,
            delete_on_termination: false,
            created_at: "2026-12-12T00:00:00Z".to_owned(),
            status: "validated".to_owned(),
            operation_id: Some(Uuid::now_v7()),
            idempotency_key: Some("concurrent-delete-attach-race".to_owned()),
            cinder_attachment_id: None,
            connector_host: None,
            connector_ip: None,
            connector_initiator: None,
            driver_volume_type: None,
            target_iqn: None,
            target_portal: None,
            target_lun: None,
            connection_info_digest: None,
            error: None,
        };
        let auth = test_compute_auth("project-a", "user-a", "member");
        let context = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "DeleteServer")?,
            "user-a".to_owned(),
            auth.effective_scope().clone(),
            None,
            "concurrent-delete-attach-race".to_owned(),
            serde_json::json!({"resource_id": server.id.to_string()}),
        )?;
        let operation_id = Uuid::now_v7();

        let (delete, attach) = tokio::join!(
            service.journal.begin_canonical_lifecycle(
                server.id.as_uuid(),
                operation_id,
                LifecycleAction::Delete,
                &context,
            ),
            service.store.insert_volume_attachment(&attachment),
        );
        let delete_accepted = matches!(
            delete,
            Ok(o3k_store::CanonicalAcceptanceOutcome::Created { .. })
        );
        let attach_accepted = attach.is_ok();
        assert!(
            !(delete_accepted && attach_accepted),
            "delete and attachment admission must not both commit"
        );
        if delete_accepted {
            assert!(matches!(
                attach,
                Err(o3k_store::StoreError::VolumeAttachmentConflict)
            ));
        } else {
            assert!(matches!(
                delete,
                Err(o3k_reconciler::ReconcileError::Store(
                    o3k_store::StoreError::VolumeAttachmentConflict
                ))
            ));
            assert!(attach_accepted);
        }
        Ok(())
    }

    #[tokio::test]
    async fn delete_releases_native_volume_attachments_at_every_terminal_seat()
    -> Result<(), ComputeError> {
        let recorder = Arc::new(RecordingVolumeReleaser::default());
        let service = service("delete-volume-release")
            .await?
            .with_volume_attachment_releaser(recorder.clone());
        let flavor = service.flavors()[0].id;
        let server = service
            .create_server(
                "project-a",
                "server-with-volume".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-1".to_owned()],
                "delete-volume-release".to_owned(),
            )
            .await?;

        // Main provider-path terminal seat: the delete converged and the
        // release ran for this server exactly once.
        service.delete_server("project-a", server.id).await?;
        // The retry seat (server already Deleted) replays the release so a
        // delete that crashed mid-cleanup finishes it; the workflow-level
        // command identity prevents a double-detach.
        service.delete_server("project-a", server.id).await?;

        let calls = recorder.calls.lock().map_err(|_| ComputeError::Conflict)?;
        assert_eq!(calls.len(), 2, "main seat and retry seat each release once");
        for (project_id, server_id) in calls.iter() {
            assert_eq!(project_id, "project-a");
            assert_eq!(*server_id, server.id.as_uuid());
        }
        Ok(())
    }

    #[tokio::test]
    async fn deleted_server_is_not_resurrected_by_a_late_agent_observation()
    -> Result<(), ComputeError> {
        let service = service("observation-guard").await?;
        let flavor = service.flavors()[0].id;
        let server = service
            .create_server(
                "project-a",
                "server".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-1".to_owned()],
                "observation-guard".to_owned(),
            )
            .await?;
        service.delete_server("project-a", server.id).await?;
        let deleted = service.store.get_resource(server.id.as_uuid()).await?;
        assert_eq!(
            deleted.observed_state,
            o3k_store::server_state_to_storage(o3k_domain::ServerState::Deleted)
        );
        let request: CreateInstanceRequest =
            serde_json::from_str(&deleted.desired_state).map_err(|_| ComputeError::Conflict)?;

        // The campaign shape: a late, re-sequenced ACTIVE observation from
        // the create era arrives after the delete converged.  Bind it to a
        // durable command for the create operation (the real create flow may
        // already own one).
        let (agent_id, agent_epoch, next_sequence) = match service
            .store
            .insert_agent_command(&o3k_store::AgentCommandRecord {
                command_id: format!("command-{}", request.operation_id),
                idempotency_key: request.idempotency_key.clone(),
                operation_id: request.operation_id,
                resource_id: request.o3k_server_id,
                agent_id: "agent-1".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                payload_fingerprint_sha256: "0".repeat(64),
                payload: Vec::new(),
                state: o3k_store::AgentCommandState::Succeeded,
                accepted_sequence: 1,
                last_sequence: 1,
                provider_operation_id: None,
                provider_resource_id: None,
            })
            .await
        {
            Ok(_) => ("agent-1".to_owned(), "epoch-1".to_owned(), 2u64),
            Err(StoreError::ResourceAlreadyExists) | Err(StoreError::IdempotencyConflict) => {
                let command = service
                    .store
                    .get_agent_command_by_operation(request.operation_id)
                    .await?;
                let next = command.last_sequence.saturating_add(1).max(2);
                (command.agent_id, command.agent_epoch, next)
            }
            Err(error) => return Err(ComputeError::Store(error)),
        };
        let observation = AgentObservation {
            agent_id,
            agent_epoch,
            resource_id: request.o3k_server_id,
            provider_resource_id: Some("agent-domain-1".to_owned()),
            state: o3k_provider::InstanceState::Running,
            operation_id: request.operation_id,
            operation_state: AgentOperationState::Succeeded,
            observation_sequence: next_sequence,
            observed_at_unix_ms: 0,
            redacted_message: None,
            console_log_bytes: Vec::new(),
            console_log_offset: 0,
            console_log_complete: false,
            console_log_truncated: false,
            block_device: None,
        };
        service.apply_agent_observation(&observation).await?;

        assert!(matches!(
            service.show_server("project-a", server.id).await,
            Err(ComputeError::NotFound)
        ));
        let after = service.store.get_resource(server.id.as_uuid()).await?;
        assert_eq!(
            after.observed_state,
            o3k_store::server_state_to_storage(o3k_domain::ServerState::Deleted),
            "a late create-era observation must not resurrect a deleted server"
        );
        assert!(matches!(
            service
                .store
                .get_provider_reference(request.o3k_server_id, "compute-agent")
                .await,
            Err(StoreError::ProviderReferenceNotFound),
        ));
        Ok(())
    }

    #[tokio::test]
    async fn keypair_crud_is_user_scoped_and_server_validation_precedes_provider()
    -> Result<(), ComputeError> {
        let service = service("keypairs").await?;
        let public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBJuQvak7YBzsbN71EyvJnDK8pODWM1Ox/3wO3tT8Adj o3k-test".to_owned();
        let keypair = service
            .create_keypair(
                "user-a",
                "project-a",
                "test-key".to_owned(),
                public_key.clone(),
            )
            .await?;
        assert_eq!(service.list_keypairs("user-a", "project-a").await?.len(), 1);
        assert!(matches!(
            service
                .show_keypair("user-b", "project-a", "test-key")
                .await,
            Err(ComputeError::NotFound)
        ));
        assert!(matches!(
            service
                .create_keypair("user-a", "project-a", "test-key".to_owned(), public_key)
                .await,
            Err(ComputeError::Conflict)
        ));
        assert!(matches!(
            service
                .create_server_for_user(ServerCreateInput {
                    user_id: "user-a".to_owned(),
                    project_id: "project-a".to_owned(),
                    name: "server".to_owned(),
                    image_id: "image".to_owned(),
                    flavor_id: service.flavors()[0].id,
                    network_ids: vec!["network".to_owned()],
                    key_name: Some("missing".to_owned()),
                    config_drive: None,
                    idempotency_key: "request".to_owned(),
                })
                .await,
            Err(ComputeError::NotFound)
        ));
        let server = service
            .create_server_for_user(ServerCreateInput {
                user_id: "user-a".to_owned(),
                project_id: "project-a".to_owned(),
                name: "server".to_owned(),
                image_id: "image".to_owned(),
                flavor_id: service.flavors()[0].id,
                network_ids: vec!["network".to_owned()],
                key_name: Some("test-key".to_owned()),
                config_drive: None,
                idempotency_key: "request-2".to_owned(),
            })
            .await?;
        assert_eq!(server.key_name.as_deref(), Some("test-key"));
        assert_eq!(
            service
                .show_server("project-a", server.id)
                .await?
                .key_name
                .as_deref(),
            Some("test-key")
        );
        assert!(matches!(
            service
                .create_server_for_user(ServerCreateInput {
                    user_id: "user-a".to_owned(),
                    project_id: "project-a".to_owned(),
                    name: "server".to_owned(),
                    image_id: "image".to_owned(),
                    flavor_id: service.flavors()[0].id,
                    network_ids: vec!["network".to_owned()],
                    key_name: None,
                    config_drive: None,
                    idempotency_key: "request-2".to_owned(),
                })
                .await,
            Err(ComputeError::Conflict)
        ));
        assert!(matches!(
            service
                .delete_keypair("user-a", "project-a", &keypair.name)
                .await,
            Err(ComputeError::Store(StoreError::KeypairInUse))
        ));
        service.delete_server("project-a", server.id).await?;
        service
            .delete_keypair("user-a", "project-a", &keypair.name)
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn agent_update_forwarding_uses_durable_journal() -> Result<(), ComputeError> {
        let service = service("agent-forwarding").await?;
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "agent-server".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-1".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: vec!["network-1".to_owned()],
            placement_provider_id: None,
            placement_allocation_id: None,
            config_drive: None,
            idempotency_key: "agent-forwarding".to_owned(),
        };
        service
            .journal
            .begin_create("project-a", &request)
            .await
            .map_err(ComputeError::Reconcile)?;
        service
            .store
            .insert_agent_command(&o3k_store::AgentCommandRecord {
                command_id: format!("command-{}", request.operation_id),
                idempotency_key: request.idempotency_key.clone(),
                operation_id: request.operation_id,
                resource_id: request.o3k_server_id,
                agent_id: "agent-1".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                payload_fingerprint_sha256: "0".repeat(64),
                payload: Vec::new(),
                state: o3k_store::AgentCommandState::Pending,
                accepted_sequence: 0,
                last_sequence: 0,
                provider_operation_id: None,
                provider_resource_id: None,
            })
            .await?;
        let update = AgentOperationUpdate {
            agent_id: "agent-1".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            operation_sequence: 1,
            operation_id: request.operation_id,
            resource_id: request.o3k_server_id,
            state: AgentOperationState::Succeeded,
            error_category: None,
            redacted_message: None,
            provider_resource_id: Some("agent-domain-1".to_owned()),
        };
        assert_eq!(
            service.apply_agent_update(&update).await?,
            o3k_store::OperationState::Succeeded
        );
        assert_eq!(
            service.apply_agent_update(&update).await?,
            o3k_store::OperationState::Succeeded
        );
        assert_eq!(
            service
                .store
                .get_resource(request.o3k_server_id)
                .await?
                .observed_state,
            "REQUESTED"
        );
        Ok(())
    }

    #[tokio::test]
    async fn agent_failed_create_update_marks_error_and_compensates_idempotently()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-agent-failed-{}.sqlite",
            std::process::id()
        ));
        let placement_path = PathBuf::from(format!(
            "/tmp/o3k-compute-agent-failed-placement-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let _ = std::fs::remove_dir_all(&placement_path);
        // The production composition keeps the compute store and the
        // placement ledger on one durable SQLite file; the decorated create
        // intent references an allocation that must already be committed in
        // the same store (ASR-018 ordering).
        let raw_store = o3k_store::testkit::open_file(&database_path).await?;
        let store: Arc<dyn ComputeRepository> = Arc::new(raw_store.clone());
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> = Arc::new(raw_store);
        let placement =
            o3k_placement::PlacementLedger::open(&placement_path, placement_repository).await?;
        placement
            .register_provider(
                "node-a",
                std::collections::BTreeMap::from([(
                    o3k_placement::VCPU.to_owned(),
                    o3k_placement::Inventory {
                        total: 4,
                        reserved: 0,
                        allocation_ratio: 1.0,
                        used: 0,
                    },
                )]),
            )
            .await?;
        let service =
            ComputeService::new_for_test(store.clone(), Arc::new(FakeComputeProvider::new()))
                .with_scheduler(Scheduler::new(placement.clone()));
        let keypair = service
            .create_keypair(
                "user-a",
                "project-a",
                "agent-failed-key".to_owned(),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBJuQvak7YBzsbN71EyvJnDK8pODWM1Ox/3wO3tT8Adj o3k-test".to_owned(),
            )
            .await?;
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "failed-server".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-1".to_owned()),
            key_name: Some("agent-failed-key".to_owned()),
            keypair_id: Some(keypair.id),
            network_ids: vec!["network-1".to_owned()],
            placement_provider_id: Some("node-a".to_owned()),
            placement_allocation_id: Some("alloc-1".to_owned()),
            config_drive: None,
            idempotency_key: "agent-failed".to_owned(),
        };
        let generation = placement.provider("node-a").await?.generation;
        placement
            .allocate(
                "node-a",
                "alloc-1",
                &request.o3k_server_id.to_string(),
                std::collections::BTreeMap::from([(o3k_placement::VCPU.to_owned(), 1_u64)]),
                generation,
            )
            .await?;
        service
            .journal
            .begin_create("project-a", &request)
            .await
            .map_err(ComputeError::Reconcile)?;
        service
            .store
            .insert_agent_command(&o3k_store::AgentCommandRecord {
                command_id: format!("command-{}", request.operation_id),
                idempotency_key: request.idempotency_key.clone(),
                operation_id: request.operation_id,
                resource_id: request.o3k_server_id,
                agent_id: "agent-1".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                payload_fingerprint_sha256: "0".repeat(64),
                payload: Vec::new(),
                state: o3k_store::AgentCommandState::Pending,
                accepted_sequence: 0,
                last_sequence: 0,
                provider_operation_id: None,
                provider_resource_id: None,
            })
            .await?;
        service
            .store
            .attach_server_keypair(request.o3k_server_id, keypair.id)
            .await?;

        let update = AgentOperationUpdate {
            agent_id: "agent-1".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            operation_sequence: 1,
            operation_id: request.operation_id,
            resource_id: request.o3k_server_id,
            state: AgentOperationState::Failed,
            error_category: Some(AgentErrorCategory::Terminal),
            redacted_message: None,
            provider_resource_id: None,
        };
        assert_eq!(
            service.apply_agent_update(&update).await?,
            o3k_store::OperationState::Failed
        );
        assert_eq!(
            service
                .store
                .get_resource(request.o3k_server_id)
                .await?
                .observed_state,
            "ERROR"
        );
        assert_eq!(
            service
                .store
                .get_server_keypair_name(request.o3k_server_id)
                .await?,
            None
        );
        assert!(placement.provider("node-a").await?.allocations.is_empty());
        // A replayed delivery of the same terminal update compensates safely.
        assert_eq!(
            service.apply_agent_update(&update).await?,
            o3k_store::OperationState::Failed
        );
        assert_eq!(
            service
                .store
                .get_resource(request.o3k_server_id)
                .await?
                .observed_state,
            "ERROR"
        );
        std::fs::remove_file(database_path)?;
        std::fs::remove_dir_all(placement_path)?;
        Ok(())
    }

    /// Builds a service with a real scheduler/placement ledger and a server
    /// create intent whose operation is left in `UnknownOutcome`: the create
    /// dispatch timed out, so the provider operation carries no durable
    /// resource identity and only presence observation can converge it
    /// (issue #481 criterion 3).
    #[allow(clippy::type_complexity)]
    async fn unknown_outcome_create_fixture<P>(
        label: &str,
        provider: Arc<P>,
    ) -> Result<
        (
            ComputeService,
            Arc<dyn ComputeRepository>,
            o3k_placement::PlacementLedger,
            CreateInstanceRequest,
            Uuid,
            String,
        ),
        Box<dyn std::error::Error>,
    >
    where
        P: ComputeProvider + 'static,
    {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-{label}-{}.sqlite",
            std::process::id()
        ));
        let placement_path = PathBuf::from(format!(
            "/tmp/o3k-compute-{label}-placement-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let _ = std::fs::remove_dir_all(&placement_path);
        // The production composition keeps the compute store and the
        // placement ledger on one durable SQLite file; the decorated create
        // intent references an allocation that must already be committed in
        // the same store (ASR-018 ordering).
        let raw_store = o3k_store::testkit::open_file(&database_path).await?;
        let store: Arc<dyn ComputeRepository> = Arc::new(raw_store.clone());
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> = Arc::new(raw_store);
        let placement =
            o3k_placement::PlacementLedger::open(&placement_path, placement_repository).await?;
        placement
            .register_provider(
                "node-a",
                std::collections::BTreeMap::from([
                    (
                        o3k_placement::VCPU.to_owned(),
                        o3k_placement::Inventory {
                            total: 4,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::MEMORY_MB.to_owned(),
                        o3k_placement::Inventory {
                            total: 4096,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::DISK_GB.to_owned(),
                        o3k_placement::Inventory {
                            total: 100,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                ]),
            )
            .await?;
        let service = ComputeService::new_for_test(store.clone(), provider.clone())
            .with_scheduler(Scheduler::new(placement.clone()));
        let keypair = service
            .create_keypair(
                "user-a",
                "project-a",
                format!("{label}-key"),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBJuQvak7YBzsbN71EyvJnDK8pODWM1Ox/3wO3tT8Adj o3k-test".to_owned(),
            )
            .await?;
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: format!("{label}-server"),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-1".to_owned()),
            key_name: Some(format!("{label}-key")),
            keypair_id: Some(keypair.id),
            network_ids: vec!["port-1".to_owned()],
            placement_provider_id: Some("node-a".to_owned()),
            placement_allocation_id: Some("alloc-1".to_owned()),
            config_drive: None,
            idempotency_key: format!("{label}-request"),
        };
        let generation = placement.provider("node-a").await?.generation;
        placement
            .allocate(
                "node-a",
                "alloc-1",
                &request.o3k_server_id.to_string(),
                std::collections::BTreeMap::from([(o3k_placement::VCPU.to_owned(), 1_u64)]),
                generation,
            )
            .await?;
        service
            .journal
            .begin_create("project-a", &request)
            .await
            .map_err(ComputeError::Reconcile)?;
        service
            .store
            .attach_server_keypair(request.o3k_server_id, keypair.id)
            .await?;
        // The caller keeps the injected timeout active, so the synchronous
        // pass leaves the create operation unknown with no resource identity.
        let reconcile_state = service
            .journal
            .reconcile_once(request.operation_id)
            .await
            .map_err(ComputeError::Reconcile)?;
        assert_eq!(reconcile_state, o3k_store::OperationState::UnknownOutcome);
        let operation = service.store.get_operation(request.operation_id).await?;
        let provider_operation_id = operation
            .provider_operation_id
            .ok_or("create provider operation id is missing")?
            .parse::<Uuid>()?;
        let provider_operation = provider.get_operation(provider_operation_id).await?;
        let instance_id = provider_operation
            .provider_resource_id
            .ok_or("create provider resource id is missing")?;
        Ok((
            service,
            store,
            placement,
            request,
            provider_operation_id,
            instance_id,
        ))
    }

    /// A create left in UnknownOutcome whose presence inspection provably
    /// finds no instance converges to ERROR on the show path with the same
    /// reverse-order compensation as the async agent-failure path.
    #[tokio::test]
    async fn unknown_outcome_create_converges_to_error_and_compensates_on_show()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        fake.set_failure(FailureInjection::Timeout)?;
        let (service, store, placement, request, provider_operation_id, instance_id) =
            unknown_outcome_create_fixture("presence-absent", fake.clone()).await?;
        fake.set_operation_provider_resource_id(provider_operation_id, None)?;
        // The instance provably does not exist: the create never took effect.
        fake.remove_instance(&instance_id)?;
        fake.set_failure(FailureInjection::None)?;

        let server = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(server.state, ServerState::Error);
        let operation = store.get_operation(request.operation_id).await?;
        assert_eq!(operation.state, o3k_store::OperationState::Failed);
        assert_eq!(operation.error_category.as_deref(), Some("not_found"));
        // Reverse-order compensation: keypair detached, placement released.
        assert_eq!(
            store.get_server_keypair_name(request.o3k_server_id).await?,
            None
        );
        assert!(placement.provider("node-a").await?.allocations.is_empty());
        // A repeated show stays terminal without re-driving the failure.
        let repeated = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(repeated.state, ServerState::Error);
        Ok(())
    }

    /// A create left in UnknownOutcome whose presence inspection finds the
    /// instance converges to ACTIVE on the show path with the provider
    /// resource identity recorded and dependencies retained.
    #[tokio::test]
    async fn unknown_outcome_create_converges_to_active_on_show()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        fake.set_failure(FailureInjection::Timeout)?;
        let (service, store, placement, request, provider_operation_id, _instance_id) =
            unknown_outcome_create_fixture("presence-present", fake.clone()).await?;
        fake.set_operation_provider_resource_id(provider_operation_id, None)?;
        fake.set_failure(FailureInjection::None)?;

        let server = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(server.state, ServerState::Active);
        let resource = store.get_resource(request.o3k_server_id).await?;
        assert!(resource.provider_id.is_some());
        assert_eq!(
            store.get_operation(request.operation_id).await?.state,
            o3k_store::OperationState::Succeeded
        );
        // The converged create keeps its keypair and placement allocation.
        assert_eq!(
            store.get_server_keypair_name(request.o3k_server_id).await?,
            Some("presence-present-key".to_owned())
        );
        assert!(!placement.provider("node-a").await?.allocations.is_empty());
        Ok(())
    }

    /// A create whose re-drive fails deterministically (not an unknown
    /// outcome) converges to a terminal ERROR on the show path: the drive
    /// projects the failure onto the resource so the poll surface renders
    /// ERROR instead of BUILD forever, and applies the same reverse-order
    /// compensation as the async agent-failure path. The operation is seeded
    /// `Pending` (the crash window between persisting the intent and the
    /// synchronous pass), which is the only stuck state the drive re-drives
    /// besides `UnknownOutcome` — a `Running` operation converges through
    /// the agent event stream and is never re-driven from the poll path.
    #[tokio::test]
    async fn unknown_outcome_create_terminal_failure_projects_error_on_show()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        fake.set_failure(FailureInjection::Timeout)?;
        let (service, store, placement, request, provider_operation_id, _instance_id) =
            unknown_outcome_create_fixture("presence-terminal", fake.clone()).await?;
        fake.set_operation_provider_resource_id(provider_operation_id, None)?;
        // Every re-drive after the accepted create fails terminally (a
        // deterministic rejection), so the drive's terminal-failure
        // projection and compensation are exercised.
        fake.set_failure(FailureInjection::TerminalOnRedrive)?;
        // The synchronous pass never ran to completion (crash window): the
        // operation is stuck in Pending and the re-drive below fails
        // terminally instead of reporting an unknown outcome.
        store
            .update_operation(
                request.operation_id,
                o3k_store::OperationState::Pending,
                None,
                None,
                None,
            )
            .await?;

        let server = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(server.state, ServerState::Error);
        let operation = store.get_operation(request.operation_id).await?;
        assert_eq!(operation.state, o3k_store::OperationState::Failed);
        assert_eq!(operation.error_category.as_deref(), Some("terminal"));
        // Reverse-order compensation: keypair detached, placement released.
        assert_eq!(
            store.get_server_keypair_name(request.o3k_server_id).await?,
            None
        );
        assert!(placement.provider("node-a").await?.allocations.is_empty());
        // A repeated show stays terminal.
        let repeated = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(repeated.state, ServerState::Error);
        Ok(())
    }

    /// The show path drives convergence lazily: repeated polls reuse the
    /// in-flight presence inspection (same deterministic operation identity)
    /// instead of dispatching duplicates, and the terminal agent evidence
    /// converges the next poll without another dispatch.
    #[tokio::test]
    async fn repeated_show_polls_do_not_duplicate_presence_inspection()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        fake.set_failure(FailureInjection::Timeout)?;
        let (service, _store, _placement, request, provider_operation_id, instance_id) =
            unknown_outcome_create_fixture("presence-inflight", fake.clone()).await?;
        fake.set_operation_provider_resource_id(provider_operation_id, None)?;
        // The presence inspection dispatches but stays accepted (in-flight).
        fake.set_failure(FailureInjection::InspectAccepted)?;

        // The first poll drives the presence inspection; it stays in-flight.
        let first = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(first.state, ServerState::Requested);
        assert_eq!(fake.inspect_dispatch_count(), 1);
        // The real provider's `dispatch_recorded` persists the inspection's
        // durable command row (with the real payload) before sending it, and
        // the terminal agent update/observation are bound to that row. Model
        // that binding here exactly as the real adapter leaves it, so the
        // evidence below can be applied (the fake provider does not create
        // command rows itself).
        let inspect_operation_id = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!("o3k:inspect-create:{}", request.operation_id).as_bytes(),
        );
        service
            .store
            .insert_agent_command(&o3k_store::AgentCommandRecord {
                command_id: format!("o3k-inspect-command-{inspect_operation_id}"),
                idempotency_key: format!("o3k-inspect-create-{}", request.operation_id),
                operation_id: inspect_operation_id,
                resource_id: request.o3k_server_id,
                agent_id: "node-a".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                payload_fingerprint_sha256: "0".repeat(64),
                payload: Vec::new(),
                state: o3k_store::AgentCommandState::Pending,
                accepted_sequence: 0,
                last_sequence: 0,
                provider_operation_id: None,
                provider_resource_id: None,
            })
            .await?;
        // A repeated poll must reuse the in-flight inspection, not re-dispatch.
        let second = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(second.state, ServerState::Requested);
        assert_eq!(fake.inspect_dispatch_count(), 1);

        // The agent completes the inspection: terminal update + observation.
        let update = AgentOperationUpdate {
            agent_id: "node-a".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            operation_sequence: 1,
            operation_id: inspect_operation_id,
            resource_id: request.o3k_server_id,
            state: AgentOperationState::Succeeded,
            error_category: None,
            redacted_message: None,
            provider_resource_id: Some(instance_id.clone()),
        };
        assert_eq!(
            service.apply_agent_update(&update).await?,
            o3k_store::OperationState::Succeeded
        );
        let observation = AgentObservation {
            agent_id: "node-a".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            resource_id: request.o3k_server_id,
            provider_resource_id: Some(instance_id),
            state: o3k_provider::InstanceState::Running,
            operation_id: inspect_operation_id,
            operation_state: AgentOperationState::Succeeded,
            observation_sequence: 2,
            observed_at_unix_ms: 0,
            redacted_message: None,
            console_log_bytes: Vec::new(),
            console_log_offset: 0,
            console_log_complete: false,
            console_log_truncated: false,
            block_device: None,
        };
        service.apply_agent_observation(&observation).await?;
        // The next poll converges to ACTIVE without another dispatch.
        let converged = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(converged.state, ServerState::Active);
        assert_eq!(fake.inspect_dispatch_count(), 1);
        Ok(())
    }

    /// Seeds the issue-87 S1 crash residue: the create intent is durable, the
    /// operation is `Running` with no provider operation identity (the
    /// Pending→Running transition in `reconcile_once` persisted, then o3kd
    /// died before the dispatch reached the provider), and — unless a command
    /// record is inserted by the caller — no agent command row exists. The
    /// placement allocation the decorated request references is committed
    /// first, mirroring the scheduler-decorated create ordering (ASR-018).
    #[allow(clippy::type_complexity)]
    async fn crash_before_dispatch_fixture(
        label: &str,
        provider: Arc<FakeComputeProvider>,
    ) -> Result<
        (
            ComputeService,
            Arc<dyn ComputeRepository>,
            CreateInstanceRequest,
        ),
        Box<dyn std::error::Error>,
    > {
        let path = PathBuf::from(format!(
            "/tmp/o3k-compute-{label}-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let raw_store = o3k_store::testkit::open_file(&path).await?;
        let store: Arc<dyn ComputeRepository> = Arc::new(raw_store.clone());
        let placement_store: Arc<dyn o3k_store::PlacementRepository> = Arc::new(raw_store);
        let service = ComputeService::new_for_test(store.clone(), provider);
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: format!("{label}-server"),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-1".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: Vec::new(),
            placement_provider_id: Some("node-a".to_owned()),
            placement_allocation_id: Some("alloc-1".to_owned()),
            config_drive: None,
            idempotency_key: format!("{label}-request"),
        };
        placement_store
            .register_provider(
                "node-a",
                &[o3k_store::PlacementInventoryRecord {
                    resource_class: "VCPU".to_owned(),
                    total: 8,
                    reserved: 0,
                    allocation_ratio: 1.0,
                    used: 0,
                }],
            )
            .await?;
        let generation = placement_store
            .get_provider("node-a")
            .await?
            .ok_or(StoreError::PlacementProviderNotFound)?
            .generation;
        placement_store
            .commit_allocation(
                "node-a",
                generation,
                &o3k_store::PlacementAllocationRecord {
                    id: "alloc-1".to_owned(),
                    provider_id: "node-a".to_owned(),
                    consumer_id: request.o3k_server_id.to_string(),
                    resources: vec![o3k_store::PlacementResourceRecord {
                        resource_class: "VCPU".to_owned(),
                        amount: 1,
                    }],
                },
            )
            .await?;
        service
            .journal
            .begin_create("project-a", &request)
            .await
            .map_err(ComputeError::Reconcile)?;
        // The synchronous pass persisted `Running` and died before the
        // provider returned anything: no provider operation identity, no
        // agent command record (issue-87 S1 residue).
        store
            .update_operation(
                request.operation_id,
                o3k_store::OperationState::Running,
                None,
                None,
                None,
            )
            .await?;
        Ok((service, store, request))
    }

    /// The issue-87 S1 residue: a create operation durably `Running` with no
    /// provider operation identity and no agent command record (o3kd died
    /// between the Pending→Running persist in `reconcile_once` and the
    /// dispatch reaching the provider). The provider never accepted a
    /// command, so nothing else can ever advance the operation; the show path
    /// must re-drive it to convergence.
    #[tokio::test]
    async fn running_create_without_provider_operation_is_redriven_on_show()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        let (service, store, request) =
            crash_before_dispatch_fixture("s1-residue", fake.clone()).await?;
        assert_eq!(fake.instance_count(), 0);

        let server = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(server.state, ServerState::Active);
        let operation = store.get_operation(request.operation_id).await?;
        assert_eq!(operation.state, o3k_store::OperationState::Succeeded);
        assert!(
            operation.provider_operation_id.is_some(),
            "the re-drive must attach the provider operation identity"
        );
        assert_eq!(
            fake.instance_count(),
            1,
            "the re-drive must actually reach the provider"
        );
        Ok(())
    }

    /// The issue-87 S1 residue with the agent command record persisted before
    /// the crash (the insert-before-send window): the operation is `Running`,
    /// no provider operation identity, and the command row is still
    /// `pending`. Nothing else re-sends a pending row; the show path must
    /// re-drive it exactly like the no-row residue. The agent journal dedups
    /// by command id/operation/idempotency key + fingerprint, so a re-dispatch
    /// of an already-accepted command is safe and never re-executes.
    #[tokio::test]
    async fn running_create_with_pending_agent_command_is_redriven_on_show()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        let (service, store, request) =
            crash_before_dispatch_fixture("s1-pending-row", fake.clone()).await?;
        store
            .insert_agent_command(&o3k_store::AgentCommandRecord {
                command_id: format!("command-{}", request.operation_id),
                idempotency_key: request.idempotency_key.clone(),
                operation_id: request.operation_id,
                resource_id: request.o3k_server_id,
                agent_id: "node-a".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                payload_fingerprint_sha256: "0".repeat(64),
                payload: Vec::new(),
                state: o3k_store::AgentCommandState::Pending,
                accepted_sequence: 0,
                last_sequence: 0,
                provider_operation_id: None,
                provider_resource_id: None,
            })
            .await?;

        let server = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(server.state, ServerState::Active);
        assert_eq!(
            store.get_operation(request.operation_id).await?.state,
            o3k_store::OperationState::Succeeded
        );
        assert_eq!(
            fake.instance_count(),
            1,
            "the re-drive must reach the provider even with a pending row"
        );
        Ok(())
    }

    /// The accepted-command invariant (#542): a `Running` create WITH a
    /// provider operation identity was accepted by the provider, and its
    /// terminal update arrives through the agent event stream. The show path
    /// must NOT re-drive it — a re-dispatch would race the event stream on
    /// the same operation records. The seeded durable shape is exactly the
    /// accepted window, and a poll must leave it untouched: any re-dispatch
    /// would have converged the create to Succeeded/ACTIVE on the fresh fake.
    #[tokio::test]
    async fn running_create_with_provider_operation_is_not_redriven_on_show()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        let (service, store, request) =
            crash_before_dispatch_fixture("s1-accepted", fake.clone()).await?;
        store
            .update_operation(
                request.operation_id,
                o3k_store::OperationState::Running,
                Some(&request.operation_id.to_string()),
                None,
                None,
            )
            .await?;

        let server = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(server.state, ServerState::Requested);
        let operation = store.get_operation(request.operation_id).await?;
        assert_eq!(operation.state, o3k_store::OperationState::Running);
        assert_eq!(
            operation.provider_operation_id,
            Some(request.operation_id.to_string())
        );
        assert_eq!(
            fake.instance_count(),
            0,
            "an accepted create must never be re-dispatched"
        );
        Ok(())
    }

    /// Command success alone is not a running-instance observation. In
    /// particular, a delayed or missing observation must not fabricate ACTIVE.
    #[tokio::test]
    async fn succeeded_create_without_instance_does_not_project_active_on_show()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        let (service, store, request) =
            crash_before_dispatch_fixture("succeeded-no-instance", fake.clone()).await?;
        store
            .update_operation(
                request.operation_id,
                o3k_store::OperationState::Succeeded,
                Some(&request.operation_id.to_string()),
                None,
                None,
            )
            .await?;
        let server = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(server.state, ServerState::Requested);
        assert_eq!(fake.instance_count(), 0);
        assert_eq!(
            store
                .get_resource(request.o3k_server_id)
                .await?
                .observed_state,
            "REQUESTED"
        );
        Ok(())
    }

    /// The periodic create-convergence sweep must recover the issue-87 S1
    /// residue after a control-plane restart WITHOUT any API call: the lazy
    /// show path alone would leave the server stuck in REQUESTED until a
    /// client polls it.
    #[tokio::test]
    async fn create_convergence_sweep_recovers_crash_before_dispatch_without_api_call()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        let (service, store, request) =
            crash_before_dispatch_fixture("s1-sweep", fake.clone()).await?;
        let task = service.spawn_create_convergence_reconciler(1);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let operation = store.get_operation(request.operation_id).await?;
            let resource = store.get_resource(request.o3k_server_id).await?;
            if operation.state == o3k_store::OperationState::Succeeded
                && resource.observed_state == "ACTIVE"
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "create convergence sweep did not converge the S1 residue"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(fake.instance_count(), 1);
        assert_eq!(
            store
                .get_resource(request.o3k_server_id)
                .await?
                .observed_state,
            "ACTIVE"
        );
        task.abort();
        let _ = task.await;
        Ok(())
    }

    /// Builds an artifact transfer row for the given operation, mirroring the
    /// rows the compute-agent persists during the artifact handshake.
    fn artifact_transfer(
        transfer_id: &str,
        operation_id: Uuid,
        resource_id: Uuid,
        state: o3k_store::ArtifactTransferState,
        contiguous_bytes: u64,
        next_chunk_index: u64,
    ) -> o3k_store::ArtifactTransferRecord {
        o3k_store::ArtifactTransferRecord {
            transfer_id: transfer_id.to_owned(),
            command_id: format!("command-{transfer_id}"),
            operation_id,
            resource_id,
            agent_id: "agent-1".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            artifact_id: "image-1".to_owned(),
            artifact_kind: "image_base".to_owned(),
            sha256: "a".repeat(64),
            size_bytes: 512 * 1024,
            expires_at_unix_ms: i64::MAX,
            format: "qcow2".to_owned(),
            chunk_size_bytes: 256 * 1024,
            chunk_count: 2,
            state,
            contiguous_bytes,
            next_chunk_index,
            retry_count: 0,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    /// Issue #88: an operation that terminalizes through the reconciler sweep
    /// (the issue-88 live evidence: a create terminalized Failed after the
    /// agent crashed and the sweep re-dispatch timed out) leaves its
    /// non-terminal artifact transfers `expired` afterward — two rows stayed
    /// `offered` past their admission expiry while the operation was already
    /// terminal. Committed transfers of the same operation stay committed:
    /// they are durable cache/evidence the agent's committed manifests rely
    /// on. Transfers of a still non-terminal operation stay untouched.
    #[tokio::test]
    async fn create_convergence_sweep_expires_transfers_of_terminalized_operations()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        fake.set_failure(FailureInjection::Terminal)?;
        let (service, store, request) =
            crash_before_dispatch_fixture("sweep-transfer-expiry", fake.clone()).await?;
        // A still-running operation keeps its own offer: the sweep must not
        // touch transfers whose operation is not terminal. The desired state
        // is intentionally unparseable so the drive loop skips this resource
        // (only the sweep cares about it).
        let running_resource = o3k_store::ResourceRecord {
            id: Uuid::now_v7(),
            kind: "compute_instance".to_owned(),
            project_id: "project-a".to_owned(),
            generation: 1,
            observed_generation: 0,
            desired_state: "unparseable-intent".to_owned(),
            observed_state: "BUILD".to_owned(),
            provider_id: None,
        };
        let running_operation = o3k_store::OperationRecord {
            id: Uuid::now_v7(),
            resource_id: running_resource.id,
            kind: "create".to_owned(),
            state: o3k_store::OperationState::Running,
            provider_operation_id: None,
            error_category: None,
            error_message: None,
        };
        store
            .insert_resource_and_operation(&running_resource, &running_operation, None)
            .await?;
        for transfer in [
            artifact_transfer(
                "t-offered",
                request.operation_id,
                request.o3k_server_id,
                o3k_store::ArtifactTransferState::Offered,
                0,
                0,
            ),
            artifact_transfer(
                "t-receiving",
                request.operation_id,
                request.o3k_server_id,
                o3k_store::ArtifactTransferState::Receiving,
                256 * 1024,
                1,
            ),
            artifact_transfer(
                "t-committed",
                request.operation_id,
                request.o3k_server_id,
                o3k_store::ArtifactTransferState::Committed,
                512 * 1024,
                2,
            ),
            artifact_transfer(
                "t-running",
                running_operation.id,
                running_resource.id,
                o3k_store::ArtifactTransferState::Offered,
                0,
                0,
            ),
        ] {
            store.insert_artifact_transfer(&transfer).await?;
        }

        // One pass: the drive terminalizes the create through the reconciler
        // path and the per-pass sweep expires its abandoned handshake rows.
        service.drive_all_create_convergence().await?;

        assert_eq!(
            store.get_operation(request.operation_id).await?.state,
            o3k_store::OperationState::Failed
        );
        assert_eq!(
            store.get_artifact_transfer("t-offered").await?.state,
            o3k_store::ArtifactTransferState::Expired
        );
        assert_eq!(
            store.get_artifact_transfer("t-receiving").await?.state,
            o3k_store::ArtifactTransferState::Expired
        );
        assert_eq!(
            store.get_artifact_transfer("t-committed").await?.state,
            o3k_store::ArtifactTransferState::Committed
        );
        assert_eq!(
            store.get_artifact_transfer("t-running").await?.state,
            o3k_store::ArtifactTransferState::Offered
        );
        // The sweep is idempotent: a second pass expires nothing.
        service.drive_all_create_convergence().await?;
        assert_eq!(
            store.get_artifact_transfer("t-offered").await?.state,
            o3k_store::ArtifactTransferState::Expired
        );
        Ok(())
    }

    /// Issue #88 S5 rerun: an operation marked `Retryable` by `retry_or_fail`
    /// (the live shape: a create whose artifact-transfer dispatch was
    /// rejected mid-flight when the agent was killed during the handshake)
    /// must be re-driven by the create-convergence sweep. Before the fix the
    /// re-drive gate skipped Retryable, so the scheduled retry never fired:
    /// the operation stayed Retryable forever, the API delete 409'd against
    /// it, and every owned residue (op row, command, allocation, config-drive
    /// media, transfer part) was held. The retry budget in `retry_or_fail`
    /// still bounds the re-drive (attempts >= max_attempts terminalizes
    /// Failed).
    #[tokio::test]
    async fn create_convergence_re_drives_retryable_operations()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        let (service, store, request) =
            crash_before_dispatch_fixture("retryable-re-drive", fake).await?;
        store
            .update_operation(
                request.operation_id,
                o3k_store::OperationState::Retryable,
                None,
                Some("retryable"),
                None,
            )
            .await?;
        service.drive_all_create_convergence().await?;
        let operation = store.get_operation(request.operation_id).await?;
        assert_ne!(
            operation.state,
            o3k_store::OperationState::Retryable,
            "a Retryable create must be re-driven by the convergence sweep"
        );
        assert!(
            matches!(
                operation.state,
                o3k_store::OperationState::Succeeded | o3k_store::OperationState::Failed
            ),
            "the re-driven Retryable create must reach a terminal state, got {:?}",
            operation.state
        );
        Ok(())
    }

    /// Seeds the issue-88 B1 residue: a delete lifecycle operation durably
    /// `UnknownOutcome` with a provider operation identity (exactly what
    /// `handle_lifecycle_result` persists when the provider reports an
    /// unknown delete outcome) on a resource that still projects ACTIVE,
    /// while the provider-side domain is already gone — the undefine
    /// executed and the agent's outcome report was lost when libvirtd
    /// restarted mid-race. The provider answers the presence inspection
    /// (`get_instance`) with NotFound, which is what lets `observe_lifecycle`
    /// reach its adoption/terminalization arm for a delete.
    #[allow(clippy::type_complexity)]
    async fn lifecycle_unknown_outcome_fixture<P>(
        label: &str,
        provider: Arc<P>,
    ) -> Result<
        (ComputeService, Arc<dyn ComputeRepository>, Uuid, Uuid, Uuid),
        Box<dyn std::error::Error>,
    >
    where
        P: ComputeProvider + 'static,
    {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-{label}-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let service = ComputeService::new_for_test(store.clone(), provider);
        let resource_id = Uuid::now_v7();
        let operation_id = Uuid::now_v7();
        let provider_operation_id = Uuid::now_v7();
        let request = CreateInstanceRequest {
            operation_id,
            o3k_server_id: resource_id,
            project_id: "project-a".to_owned(),
            name: format!("{label}-server"),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-1".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: Vec::new(),
            placement_provider_id: Some("node-a".to_owned()),
            placement_allocation_id: Some("alloc-1".to_owned()),
            config_drive: None,
            idempotency_key: format!("{label}-request"),
        };
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: resource_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: serde_json::to_string(&request)?,
                observed_state: "ACTIVE".to_owned(),
                provider_id: Some("fake-instance-1".to_owned()),
            })
            .await?;
        service
            .journal
            .begin_lifecycle(resource_id, operation_id, LifecycleAction::Delete)
            .await
            .map_err(ComputeError::Reconcile)?;
        store
            .update_operation(
                operation_id,
                o3k_store::OperationState::UnknownOutcome,
                Some(&provider_operation_id.to_string()),
                Some("unknown_outcome"),
                None,
            )
            .await?;
        Ok((
            service,
            store,
            operation_id,
            resource_id,
            provider_operation_id,
        ))
    }

    /// Issue #88 B1: a delete lifecycle operation left in `UnknownOutcome`
    /// is never converged by anything after the API's synchronous 10s poll
    /// returns — the create-convergence sweep only drives create operations,
    /// the event stream rejects non-Succeeded observations
    /// (`apply_agent_observation`), and no periodic path calls
    /// `reconcile_lifecycle_once` again. The resource stays ACTIVE, the
    /// delete retry 409s, and every owned residue (op row, command row,
    /// allocation, config-drive media) is held. The periodic lifecycle sweep
    /// must re-drive the operation so `observe_lifecycle`'s presence
    /// inspection adopts the already-executed delete (provider domain absent
    /// → terminal DELETED). Before the fix the sweep does not exist: the
    /// operation stays UnknownOutcome forever.
    #[tokio::test]
    async fn lifecycle_convergence_sweep_terminalizes_unknown_outcome_delete()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(RecordingDeleteProvider::new());
        let (service, store, operation_id, resource_id, _provider_operation_id) =
            lifecycle_unknown_outcome_fixture("b1-sweep", provider.clone()).await?;

        service.drive_all_lifecycle_convergence().await?;

        assert_eq!(
            store.get_operation(operation_id).await?.state,
            o3k_store::OperationState::Succeeded,
            "the lifecycle sweep must converge the UnknownOutcome delete"
        );
        assert_eq!(
            store.get_resource(resource_id).await?.observed_state,
            "DELETED",
            "the resource must converge to DELETED"
        );
        assert_eq!(
            provider.delete_calls(),
            0,
            "an UnknownOutcome delete is observed (presence inspection), never re-dispatched"
        );
        Ok(())
    }

    /// The accepted-command invariant (#542) extends to lifecycle operations:
    /// a `Running` lifecycle operation WITH a provider operation identity was
    /// accepted by the provider and its terminal evidence arrives through the
    /// agent event stream. The lifecycle sweep must NOT re-drive it — a
    /// re-dispatch would race the event stream on the same operation records.
    #[tokio::test]
    async fn lifecycle_convergence_sweep_skips_running_operations_with_provider_operation()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(RecordingDeleteProvider::new());
        let (service, store, operation_id, resource_id, provider_operation_id) =
            lifecycle_unknown_outcome_fixture("running-skip", provider.clone()).await?;
        // The accepted window: durably Running with the provider operation
        // identity, exactly as the reconciler persists an accepted in-flight
        // provider operation.
        store
            .update_operation(
                operation_id,
                o3k_store::OperationState::Running,
                Some(&provider_operation_id.to_string()),
                None,
                None,
            )
            .await?;

        service.drive_all_lifecycle_convergence().await?;

        assert_eq!(
            store.get_operation(operation_id).await?.state,
            o3k_store::OperationState::Running,
            "an in-flight lifecycle operation must never be re-driven"
        );
        assert_eq!(
            store.get_resource(resource_id).await?.observed_state,
            "ACTIVE",
            "an in-flight lifecycle operation must never be re-driven"
        );
        assert_eq!(
            provider.delete_calls(),
            0,
            "no provider dispatch may happen for an in-flight lifecycle operation"
        );
        Ok(())
    }

    /// Issue #88 S5 rerun, lifecycle analogue: a lifecycle operation marked
    /// `Retryable` by `retry_or_fail` (a delete dispatch rejected mid-flight
    /// when the agent was killed) must be re-driven by the lifecycle sweep —
    /// before the fix no periodic path ever re-dispatches it, so the
    /// scheduled retry never fires and the operation stays Retryable
    /// forever. The retry budget in `retry_or_fail` still bounds the re-drive
    /// (attempts >= max_attempts terminalizes Failed), and the deterministic
    /// `o3k-operation-{id}` idempotency key makes the re-dispatch idempotent
    /// at the provider.
    #[tokio::test]
    async fn lifecycle_convergence_sweep_re_drives_retryable_operations()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(RecordingDeleteProvider::new());
        let (service, store, operation_id, resource_id, _provider_operation_id) =
            lifecycle_unknown_outcome_fixture("retryable-re-drive", provider.clone()).await?;
        store
            .update_operation(
                operation_id,
                o3k_store::OperationState::Retryable,
                None,
                Some("retryable"),
                None,
            )
            .await?;

        service.drive_all_lifecycle_convergence().await?;

        let operation = store.get_operation(operation_id).await?;
        assert_ne!(
            operation.state,
            o3k_store::OperationState::Retryable,
            "a Retryable lifecycle operation must be re-driven by the sweep"
        );
        assert!(
            matches!(
                operation.state,
                o3k_store::OperationState::Succeeded | o3k_store::OperationState::Failed
            ),
            "the re-driven Retryable lifecycle operation must reach a terminal state, got {:?}",
            operation.state
        );
        assert_eq!(
            provider.delete_calls(),
            1,
            "the Retryable delete must be re-dispatched exactly once"
        );
        assert_eq!(
            store.get_resource(resource_id).await?.observed_state,
            "DELETED",
            "the re-driven delete must converge the resource"
        );
        Ok(())
    }

    /// Terminal lifecycle operations are the reconciler's sticky terminal
    /// predicate: the sweep must never touch a Succeeded or Failed lifecycle
    /// operation.
    #[tokio::test]
    async fn lifecycle_convergence_sweep_leaves_terminal_operations_untouched()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(RecordingDeleteProvider::new());
        let (service, store, _operation_id, _resource_id, _provider_operation_id) =
            lifecycle_unknown_outcome_fixture("terminal-untouched", provider.clone()).await?;
        let mut terminal_operations = Vec::new();
        for (label, state) in [
            ("succeeded", o3k_store::OperationState::Succeeded),
            ("failed", o3k_store::OperationState::Failed),
        ] {
            let resource_id = Uuid::now_v7();
            let operation_id = Uuid::now_v7();
            store
                .insert_resource(&o3k_store::ResourceRecord {
                    id: resource_id,
                    kind: "compute_instance".to_owned(),
                    project_id: "project-a".to_owned(),
                    generation: 1,
                    observed_generation: 1,
                    desired_state: "{}".to_owned(),
                    observed_state: "ACTIVE".to_owned(),
                    provider_id: Some(format!("fake-{label}-instance")),
                })
                .await?;
            service
                .journal
                .begin_lifecycle(resource_id, operation_id, LifecycleAction::Delete)
                .await
                .map_err(ComputeError::Reconcile)?;
            store
                .update_operation(
                    operation_id,
                    state,
                    Some(&operation_id.to_string()),
                    None,
                    None,
                )
                .await?;
            terminal_operations.push((operation_id, state));
        }

        service.drive_all_lifecycle_convergence().await?;

        assert_eq!(
            provider.delete_calls(),
            0,
            "terminal lifecycle operations must never be re-driven"
        );
        for (operation_id, state) in terminal_operations {
            assert_eq!(
                store.get_operation(operation_id).await?.state,
                state,
                "a terminal lifecycle operation must be untouched"
            );
        }
        Ok(())
    }

    /// Wraps the stateful fake provider with the agent-registry lifecycle of
    /// the issue-87 empty-registry defect: while the agent is in reconnect
    /// backoff no node is registered, so the create dispatch reports NotFound
    /// (the command can provably never be delivered); `register()` simulates
    /// the agent re-registering on a later sweep tick.
    struct EmptyRegistryUntilRegisteredProvider {
        inner: FakeComputeProvider,
        registered: AtomicBool,
        create_attempts: AtomicUsize,
    }

    impl EmptyRegistryUntilRegisteredProvider {
        fn new() -> Self {
            Self {
                inner: FakeComputeProvider::new(),
                registered: AtomicBool::new(false),
                create_attempts: AtomicUsize::new(0),
            }
        }

        fn register(&self) {
            self.registered.store(true, Ordering::SeqCst);
        }

        fn create_attempts(&self) -> usize {
            self.create_attempts.load(Ordering::SeqCst)
        }

        fn instance_count(&self) -> usize {
            self.inner.instance_count()
        }
    }

    #[async_trait]
    impl ComputeProvider for EmptyRegistryUntilRegisteredProvider {
        async fn capabilities(&self) -> Result<Capabilities, ProviderError> {
            self.inner.capabilities().await
        }

        async fn create_instance(
            &self,
            request: CreateInstanceRequest,
        ) -> Result<Operation, ProviderError> {
            self.create_attempts.fetch_add(1, Ordering::SeqCst);
            if !self.registered.load(Ordering::SeqCst) {
                // No agent is registered: `selected_agent` fails before any
                // dispatch, so the create command was never delivered.
                return Err(ProviderError::NotFound);
            }
            self.inner.create_instance(request).await
        }

        async fn get_instance(
            &self,
            provider_instance_id: &str,
        ) -> Result<Instance, ProviderError> {
            self.inner.get_instance(provider_instance_id).await
        }

        async fn delete_instance(
            &self,
            request: DeleteInstanceRequest,
        ) -> Result<Operation, ProviderError> {
            self.inner.delete_instance(request).await
        }

        async fn action_instance(
            &self,
            provider_instance_id: &str,
            action: InstanceAction,
            operation_id: Uuid,
            idempotency_key: &str,
        ) -> Result<Operation, ProviderError> {
            self.inner
                .action_instance(provider_instance_id, action, operation_id, idempotency_key)
                .await
        }

        async fn get_operation(
            &self,
            provider_operation_id: Uuid,
        ) -> Result<Operation, ProviderError> {
            self.inner.get_operation(provider_operation_id).await
        }
    }

    /// The issue-87 rerun timeline with the real periodic sweep: the crash
    /// residue is re-driven at +5s while the preserved agent is still in
    /// reconnect backoff (registry empty), and the agent registers only at
    /// +13.6s. The empty-registry drive must NOT mark the create terminal
    /// Failed — the command was never delivered — and once the agent
    /// registers, a later sweep tick must re-dispatch the create and converge
    /// to ACTIVE.
    #[tokio::test]
    async fn create_convergence_sweep_survives_empty_registry_until_agent_registers()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = PathBuf::from(format!(
            "/tmp/o3k-compute-empty-registry-sweep-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&path).await?);
        let provider = Arc::new(EmptyRegistryUntilRegisteredProvider::new());
        let service = ComputeService::new_for_test(store.clone(), provider.clone());
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "empty-registry-server".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-1".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: Vec::new(),
            // No scheduler/placement in this fixture: the residue is the
            // crash-before-dispatch shape without a placement binding.
            placement_provider_id: None,
            placement_allocation_id: None,
            config_drive: None,
            idempotency_key: "empty-registry-request".to_owned(),
        };
        service
            .journal
            .begin_create("project-a", &request)
            .await
            .map_err(ComputeError::Reconcile)?;
        // The crash-before-dispatch residue: `Running` with no provider
        // operation identity — the exact shape the sweep re-drives.
        store
            .update_operation(
                request.operation_id,
                o3k_store::OperationState::Running,
                None,
                None,
                None,
            )
            .await?;

        let task = service.spawn_create_convergence_reconciler(1);
        // The first drive(s) hit the empty registry; the operation must stay
        // re-drivable and never become terminal Failed.
        // Each of the two waits below is an independent convergence property,
        // so each gets its own freshly-armed budget. A single deadline shared
        // across both sequential loops is wrong: a first wait deferred by
        // external load consumes most of the shared deadline, leaving the
        // second wait to fail its assertion even though convergence is
        // genuinely occurring (issue #1040).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while provider.create_attempts() == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "create convergence sweep never attempted the create dispatch"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_ne!(
            store.get_operation(request.operation_id).await?.state,
            o3k_store::OperationState::Failed,
            "an undelivered create must not become terminal while the registry is empty"
        );
        // The agent re-registers (reconnect backoff completed); a later sweep
        // tick re-dispatches the create and the provider reports the running
        // instance observation. Re-arm a fresh budget: the first wait above
        // already consumed part of its own deadline, and this second wait must
        // not inherit that consumption.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        provider.register();
        loop {
            let operation = store.get_operation(request.operation_id).await?;
            if operation.state == o3k_store::OperationState::Succeeded {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "create convergence sweep did not converge after the agent registered"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // The terminal operation state and the ACTIVE projection are separate
        // committed writes on the create-observation path (the atomic
        // terminalization primitive covers lifecycle finishes, not create
        // projections), so poll the projection with a bounded deadline instead
        // of asserting it synchronously — under parallel load the gap between
        // the two writes stretches and a synchronous assert flakes (issue
        // #1040 family: test timing, not a production budget regression).
        let projection_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if store
                .get_resource(request.o3k_server_id)
                .await?
                .observed_state
                == "ACTIVE"
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < projection_deadline,
                "create convergence sweep did not project ACTIVE after the operation succeeded"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(provider.instance_count(), 1);
        task.abort();
        let _ = task.await;
        Ok(())
    }

    /// Counts and records provider delete dispatches so tests can prove a
    /// local delete completion reaches the provider boundary exactly once,
    /// with the best-effort reap shape (server id as the provider instance
    /// identity, the deterministic delete operation id, and the dedicated
    /// reap idempotency key).
    struct RecordingDeleteProvider {
        inner: FakeComputeProvider,
        delete_calls: AtomicUsize,
        delete_requests: std::sync::Mutex<Vec<DeleteInstanceRequest>>,
    }

    impl RecordingDeleteProvider {
        fn new() -> Self {
            Self {
                inner: FakeComputeProvider::new(),
                delete_calls: AtomicUsize::new(0),
                delete_requests: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn delete_calls(&self) -> usize {
            self.delete_calls.load(Ordering::SeqCst)
        }

        fn delete_requests(&self) -> Vec<DeleteInstanceRequest> {
            self.delete_requests
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or_default()
        }
    }

    #[async_trait]
    impl ComputeProvider for RecordingDeleteProvider {
        async fn capabilities(&self) -> Result<Capabilities, ProviderError> {
            self.inner.capabilities().await
        }

        async fn create_instance(
            &self,
            request: CreateInstanceRequest,
        ) -> Result<Operation, ProviderError> {
            self.inner.create_instance(request).await
        }

        async fn get_instance(
            &self,
            provider_instance_id: &str,
        ) -> Result<Instance, ProviderError> {
            self.inner.get_instance(provider_instance_id).await
        }

        async fn delete_instance(
            &self,
            request: DeleteInstanceRequest,
        ) -> Result<Operation, ProviderError> {
            self.delete_calls.fetch_add(1, Ordering::SeqCst);
            self.delete_requests
                .lock()
                .map(|mut guard| guard.push(request.clone()))
                .unwrap_or_default();
            self.inner.delete_instance(request).await
        }

        async fn action_instance(
            &self,
            provider_instance_id: &str,
            action: InstanceAction,
            operation_id: Uuid,
            idempotency_key: &str,
        ) -> Result<Operation, ProviderError> {
            self.inner
                .action_instance(provider_instance_id, action, operation_id, idempotency_key)
                .await
        }

        async fn get_operation(
            &self,
            provider_operation_id: Uuid,
        ) -> Result<Operation, ProviderError> {
            self.inner.get_operation(provider_operation_id).await
        }
    }

    /// Seeds a stranded terminal create failure (issue #87): the create
    /// operation is durably Failed with no provider operation identity (the
    /// dispatch never reached an agent — the empty-registry terminal catch),
    /// the resource projects ERROR, no provider reference exists, and the
    /// keypair and placement allocation are still held.
    #[allow(clippy::type_complexity)]
    async fn stranded_failed_create_fixture(
        label: &str,
        provider: Arc<RecordingDeleteProvider>,
    ) -> Result<
        (
            ComputeService,
            Arc<dyn ComputeRepository>,
            o3k_placement::PlacementLedger,
            CreateInstanceRequest,
        ),
        Box<dyn std::error::Error>,
    > {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-{label}-{}.sqlite",
            std::process::id()
        ));
        let placement_path = PathBuf::from(format!(
            "/tmp/o3k-compute-{label}-placement-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let _ = std::fs::remove_dir_all(&placement_path);
        // The production composition keeps the compute store and the
        // placement ledger on one durable SQLite file; the decorated create
        // intent references an allocation that must already be committed in
        // the same store (ASR-018 ordering).
        let raw_store = o3k_store::testkit::open_file(&database_path).await?;
        let store: Arc<dyn ComputeRepository> = Arc::new(raw_store.clone());
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> = Arc::new(raw_store);
        let placement =
            o3k_placement::PlacementLedger::open(&placement_path, placement_repository).await?;
        placement
            .register_provider(
                "node-a",
                std::collections::BTreeMap::from([
                    (
                        o3k_placement::VCPU.to_owned(),
                        o3k_placement::Inventory {
                            total: 4,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::MEMORY_MB.to_owned(),
                        o3k_placement::Inventory {
                            total: 4096,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::DISK_GB.to_owned(),
                        o3k_placement::Inventory {
                            total: 100,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                ]),
            )
            .await?;
        let service = ComputeService::new_for_test(store.clone(), provider.clone())
            .with_scheduler(Scheduler::new(placement.clone()));
        let keypair = service
            .create_keypair(
                "user-a",
                "project-a",
                format!("{label}-key"),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBJuQvak7YBzsbN71EyvJnDK8pODWM1Ox/3wO3tT8Adj o3k-test".to_owned(),
            )
            .await?;
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: format!("{label}-server"),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-1".to_owned()),
            key_name: Some(format!("{label}-key")),
            keypair_id: Some(keypair.id),
            network_ids: vec!["port-1".to_owned()],
            placement_provider_id: Some("node-a".to_owned()),
            placement_allocation_id: Some("alloc-1".to_owned()),
            config_drive: None,
            idempotency_key: format!("{label}-request"),
        };
        let generation = placement.provider("node-a").await?.generation;
        placement
            .allocate(
                "node-a",
                "alloc-1",
                &request.o3k_server_id.to_string(),
                std::collections::BTreeMap::from([(o3k_placement::VCPU.to_owned(), 1_u64)]),
                generation,
            )
            .await?;
        service
            .journal
            .begin_create("project-a", &request)
            .await
            .map_err(ComputeError::Reconcile)?;
        service
            .store
            .attach_server_keypair(request.o3k_server_id, keypair.id)
            .await?;
        // The stranded terminal shape: Failed create with no provider
        // operation identity (the dispatch never reached an agent), resource
        // projected ERROR, no provider reference attached.
        store
            .update_operation(
                request.operation_id,
                o3k_store::OperationState::Failed,
                None,
                Some("terminal"),
                Some("no agent was registered to receive the create dispatch"),
            )
            .await?;
        let resource = store.get_resource(request.o3k_server_id).await?;
        store
            .update_resource(
                resource.id,
                resource.generation,
                &resource.desired_state,
                server_state_to_storage(ServerState::Error),
                resource.generation,
                None,
            )
            .await?;
        Ok((service, store, placement, request))
    }

    /// A stranded create failure with no provider operation identity — the
    /// create never reached any agent, so no provider side effect can exist —
    /// must be deletable: the delete completes without a provider call, the
    /// delete operation is terminal Succeeded, the resource ends DELETED, and
    /// the reverse-order compensation (placement allocation, keypair, ports)
    /// runs. Today the missing provider reference 409s the delete and leaves
    /// the server stranded in ERROR.
    #[tokio::test]
    async fn delete_stranded_failed_create_without_provider_reference_succeeds()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(RecordingDeleteProvider::new());
        let (service, store, placement, request) =
            stranded_failed_create_fixture("delete-no-ref", provider.clone()).await?;
        let generation_at_delete = store.get_resource(request.o3k_server_id).await?.generation;

        service
            .delete_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;

        let resource = store.get_resource(request.o3k_server_id).await?;
        assert_eq!(resource.observed_state, "DELETED");
        assert_eq!(
            store.get_server_keypair_name(request.o3k_server_id).await?,
            None,
            "the delete must run reverse-order compensation for the keypair"
        );
        assert!(
            placement.provider("node-a").await?.allocations.is_empty(),
            "the delete must release the placement allocation"
        );
        assert_eq!(
            provider.delete_calls(),
            1,
            "a create that never reached a provider must still get one \
             best-effort reap dispatch (the empty-registry terminal is a \
             clean provider NotFound)"
        );
        let delete_operation_id = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!(
                "o3k:delete:project-a:{}:{}",
                request.o3k_server_id, generation_at_delete
            )
            .as_bytes(),
        );
        assert_eq!(
            store.get_operation(delete_operation_id).await?.state,
            o3k_store::OperationState::Succeeded,
            "the local delete must record a terminal Succeeded delete operation"
        );
        Ok(())
    }

    /// Issue #1041: the local delete completion terminalizes the operation and
    /// the resource projection in ONE durable transaction. After the delete,
    /// both rows must be terminal with exactly one generation advance; a
    /// replay through the already-Deleted seat converges without re-applying.
    #[tokio::test]
    async fn local_delete_completion_terminalizes_operation_and_resource_together()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(RecordingDeleteProvider::new());
        let (service, store, placement, request) =
            stranded_failed_create_fixture("delete-atomic-terminal", provider.clone()).await?;
        let generation_at_delete = store.get_resource(request.o3k_server_id).await?.generation;

        service
            .delete_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;

        // Both halves terminal, applied exactly once.
        let resource = store.get_resource(request.o3k_server_id).await?;
        assert_eq!(resource.observed_state, "DELETED");
        assert_eq!(
            resource.generation,
            generation_at_delete + 1,
            "the terminalization must apply exactly one generation advance"
        );
        let delete_operation_id = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!(
                "o3k:delete:project-a:{}:{}",
                request.o3k_server_id, generation_at_delete
            )
            .as_bytes(),
        );
        assert_eq!(
            store.get_operation(delete_operation_id).await?.state,
            o3k_store::OperationState::Succeeded,
            "the operation and the resource projection must be terminal together"
        );
        assert!(
            store
                .list_non_terminal_lifecycle_operations()
                .await?
                .iter()
                .all(|operation| operation.resource_id != request.o3k_server_id),
            "a terminalized delete must leave no non-terminal lifecycle operation"
        );
        assert!(
            placement.provider("node-a").await?.allocations.is_empty(),
            "the delete must release the placement allocation"
        );

        // Replay through the already-Deleted seat: converges without
        // double-applying the projection.
        service
            .delete_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        let resource = store.get_resource(request.o3k_server_id).await?;
        assert_eq!(
            resource.generation,
            generation_at_delete + 1,
            "a replay must not double-apply the terminal projection"
        );
        assert_eq!(resource.observed_state, "DELETED");
        Ok(())
    }

    /// Issue #88 S3 residue: a create that WAS accepted by an agent (the
    /// config-drive transfers committed before acceptance) which then crashed
    /// before any libvirt mutation leaves the ConfigDriveIso manifests and
    /// content on the agent host with zero durable bindings. The
    /// local-completion delete proves absence and succeeds without a provider
    /// call — but the agent still holds the media and nothing else tells it
    /// to reap them. The local delete must now dispatch a BEST-EFFORT
    /// provider delete with the same deterministic delete operation identity
    /// (idempotent re-dispatch via the durable command record) and a
    /// dedicated reap idempotency key; the agent's delete executor reaps the
    /// config-drive media through its "domain already absent" arm. The
    /// provider call never changes the already-terminal local outcome.
    #[tokio::test]
    async fn locally_completed_delete_dispatches_best_effort_reap()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(RecordingDeleteProvider::new());
        let (service, store, _placement, request) =
            stranded_failed_create_fixture("delete-reap", provider.clone()).await?;
        let generation_at_delete = store.get_resource(request.o3k_server_id).await?.generation;

        service
            .delete_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;

        let resource = store.get_resource(request.o3k_server_id).await?;
        assert_eq!(resource.observed_state, "DELETED");
        let delete_operation_id = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!(
                "o3k:delete:project-a:{}:{}",
                request.o3k_server_id, generation_at_delete
            )
            .as_bytes(),
        );
        assert_eq!(
            store.get_operation(delete_operation_id).await?.state,
            o3k_store::OperationState::Succeeded,
            "the local delete must record a terminal Succeeded delete operation"
        );
        let requests = provider.delete_requests();
        assert_eq!(
            requests.len(),
            1,
            "the local-completion delete must dispatch exactly one best-effort reap"
        );
        assert_eq!(
            requests[0].provider_instance_id,
            request.o3k_server_id.to_string(),
            "the reap must address the never-defined resource by its server id"
        );
        assert_eq!(
            requests[0].operation_id, delete_operation_id,
            "the reap must reuse the deterministic delete operation identity"
        );
        assert_eq!(
            requests[0].idempotency_key,
            format!("o3k:delete-reap:{}", request.o3k_server_id),
            "the reap must carry the dedicated idempotency key"
        );
        Ok(())
    }
    /// before the crash — the operation carries a provider operation identity
    /// — but the durable presence inspection provably found no instance, and
    /// `converge_absent_create` recorded a terminal Failed operation with
    /// error_category "not_found" and the resource projected ERROR with no
    /// provider reference. Absence is proven by inspection, so no provider
    /// side effect can exist; the delete must complete locally exactly like
    /// the never-dispatched #550 shape: no provider call, resource DELETED,
    /// delete operation terminal Succeeded, and the reverse-order
    /// compensation (placement allocation, keypair, ports) runs. Today the
    /// provider_operation_id makes the local-completion gate 409 the delete
    /// even though the durable not_found evidence proves absence.
    #[tokio::test]
    async fn delete_proven_absent_failed_create_with_provider_operation_succeeds()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(RecordingDeleteProvider::new());
        let (service, store, placement, request) =
            stranded_failed_create_fixture("delete-proven-absent", provider.clone()).await?;
        // Seed exactly what converge_absent_create leaves: terminal Failed,
        // the pre-crash provider operation identity preserved, error_category
        // "not_found" recording the absent presence inspection.
        store
            .update_operation(
                request.operation_id,
                o3k_store::OperationState::Failed,
                Some(&request.operation_id.to_string()),
                Some("not_found"),
                Some("presence inspection: create never took effect; instance is absent"),
            )
            .await?;
        let generation_at_delete = store.get_resource(request.o3k_server_id).await?.generation;

        service
            .delete_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;

        let resource = store.get_resource(request.o3k_server_id).await?;
        assert_eq!(resource.observed_state, "DELETED");
        assert_eq!(
            store.get_server_keypair_name(request.o3k_server_id).await?,
            None,
            "the delete must run reverse-order compensation for the keypair"
        );
        assert!(
            placement.provider("node-a").await?.allocations.is_empty(),
            "the delete must release the placement allocation"
        );
        assert_eq!(
            provider.delete_calls(),
            1,
            "an absence-proven create must get exactly one best-effort reap \
             dispatch so the accepting agent reaps its config-drive media"
        );
        let delete_operation_id = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!(
                "o3k:delete:project-a:{}:{}",
                request.o3k_server_id, generation_at_delete
            )
            .as_bytes(),
        );
        assert_eq!(
            store.get_operation(delete_operation_id).await?.state,
            o3k_store::OperationState::Succeeded,
            "the local delete must record a terminal Succeeded delete operation"
        );
        Ok(())
    }

    /// The issue-87 C-1 qemu-img shape: the create was accepted before the
    /// failure — the operation carries a provider operation identity — and
    /// then failed definitively before libvirt could define the domain:
    /// image materialization (qemu-img) failed, so absence is proven BY
    /// CONSTRUCTION and the agent records the category it uses for
    /// definitive pre-libvirt failures. No provider side effect can exist;
    /// the delete must complete locally exactly like the never-dispatched
    /// (#550) and presence-inspected (#554) shapes: no provider call,
    /// resource DELETED, delete operation terminal Succeeded, and the
    /// reverse-order compensation (placement allocation, keypair, ports)
    /// runs. Before the fix, the category the agent recorded for this path
    /// ("terminal") made the local-completion gate 409 the delete even
    /// though absence is proven.
    #[tokio::test]
    async fn delete_definitive_pre_libvirt_failed_create_with_provider_operation_succeeds()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(RecordingDeleteProvider::new());
        let (service, store, placement, request) =
            stranded_failed_create_fixture("delete-definitive", provider.clone()).await?;
        // Seed exactly what the definitive pre-libvirt failure path leaves:
        // terminal Failed, the accepted provider operation identity
        // preserved, the absence-proven category, and the redacted qemu-img
        // materialization reason.
        store
            .update_operation(
                request.operation_id,
                o3k_store::OperationState::Failed,
                Some(&request.operation_id.to_string()),
                Some("not_found"),
                Some("instance image overlay could not be realized"),
            )
            .await?;
        let generation_at_delete = store.get_resource(request.o3k_server_id).await?.generation;

        service
            .delete_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;

        let resource = store.get_resource(request.o3k_server_id).await?;
        assert_eq!(resource.observed_state, "DELETED");
        assert_eq!(
            store.get_server_keypair_name(request.o3k_server_id).await?,
            None,
            "the delete must run reverse-order compensation for the keypair"
        );
        assert!(
            placement.provider("node-a").await?.allocations.is_empty(),
            "the delete must release the placement allocation"
        );
        assert_eq!(
            provider.delete_calls(),
            1,
            "an absence-proven create must get exactly one best-effort reap \
             dispatch so the accepting agent reaps its config-drive media"
        );
        let delete_operation_id = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!(
                "o3k:delete:project-a:{}:{}",
                request.o3k_server_id, generation_at_delete
            )
            .as_bytes(),
        );
        assert_eq!(
            store.get_operation(delete_operation_id).await?.state,
            o3k_store::OperationState::Succeeded,
            "the local delete must record a terminal Succeeded delete operation"
        );
        Ok(())
    }

    /// Invariant pin (#550 rationale): a terminal Failed create that carries
    /// a provider operation identity but whose durable error category is NOT
    /// "not_found" has no absence proof — the provider may hold side effects
    /// (a real dispatch failure, a created-then-errored instance) that only
    /// the provider delete can remove. The delete must still fail closed with
    /// a conflict; the proven-absence exception must not weaken the guard for
    /// every Failed shape.
    #[tokio::test]
    async fn failed_create_with_provider_operation_and_terminal_category_still_conflicts()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(RecordingDeleteProvider::new());
        let (service, store, _placement, request) =
            stranded_failed_create_fixture("delete-terminal-guard", provider.clone()).await?;
        store
            .update_operation(
                request.operation_id,
                o3k_store::OperationState::Failed,
                Some(&request.operation_id.to_string()),
                Some("terminal"),
                Some("provider operation failed"),
            )
            .await?;

        assert!(matches!(
            service
                .delete_server("project-a", ServerId::from_uuid(request.o3k_server_id))
                .await,
            Err(ComputeError::Conflict)
        ));
        assert_eq!(
            provider.delete_calls(),
            0,
            "the conflicted delete must not dispatch a provider delete"
        );
        Ok(())
    }

    /// The accepted-command invariant (#542/#549): a create with a provider
    /// operation identity was accepted and must never be re-driven by the
    /// convergence path, and its delete must still fail closed on the missing
    /// provider reference — the provider may hold side effects that only the
    /// provider delete can remove. Pins that the empty-registry and
    /// never-created delete fixes do not weaken either invariant.
    #[tokio::test]
    async fn accepted_create_is_never_redriven_and_delete_guard_unchanged()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        let (service, store, request) =
            crash_before_dispatch_fixture("accepted-guard", fake.clone()).await?;
        store
            .update_operation(
                request.operation_id,
                o3k_store::OperationState::Running,
                Some(&request.operation_id.to_string()),
                None,
                None,
            )
            .await?;

        let server = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(server.state, ServerState::Requested);
        assert_eq!(
            fake.instance_count(),
            0,
            "an accepted create must never be re-dispatched"
        );
        assert!(matches!(
            service
                .delete_server("project-a", ServerId::from_uuid(request.o3k_server_id))
                .await,
            Err(ComputeError::Conflict)
        ));
        Ok(())
    }

    /// Project isolation is preserved on the lazy convergence path: a foreign
    /// project cannot trigger the presence inspection dispatch.
    #[tokio::test]
    async fn foreign_project_show_cannot_trigger_presence_dispatch()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        fake.set_failure(FailureInjection::Timeout)?;
        let (service, _store, _placement, request, provider_operation_id, _instance_id) =
            unknown_outcome_create_fixture("presence-isolation", fake.clone()).await?;
        fake.set_operation_provider_resource_id(provider_operation_id, None)?;
        fake.set_failure(FailureInjection::None)?;

        assert!(matches!(
            service
                .show_server("project-b", ServerId::from_uuid(request.o3k_server_id))
                .await,
            Err(ComputeError::NotFound)
        ));
        assert_eq!(
            fake.inspect_dispatch_count(),
            0,
            "foreign project show must not dispatch a provider mutation"
        );
        // The owning project still converges normally.
        let server = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(server.state, ServerState::Active);
        assert_eq!(fake.inspect_dispatch_count(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn terminal_agent_updates_project_create_binding_outcomes()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-binding-projection-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let projector = Arc::new(RecordingProjector::default());
        let service =
            ComputeService::new_for_test(store.clone(), Arc::new(FakeComputeProvider::new()))
                .with_binding_projector(projector.clone());
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "binding-server".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-1".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: vec!["port-1".to_owned(), "port-2".to_owned()],
            placement_provider_id: None,
            placement_allocation_id: None,
            config_drive: None,
            idempotency_key: "binding-projection".to_owned(),
        };
        service
            .journal
            .begin_create("project-a", &request)
            .await
            .map_err(ComputeError::Reconcile)?;
        service
            .store
            .insert_agent_command(&o3k_store::AgentCommandRecord {
                command_id: format!("command-{}", request.operation_id),
                idempotency_key: request.idempotency_key.clone(),
                operation_id: request.operation_id,
                resource_id: request.o3k_server_id,
                agent_id: "agent-1".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                payload_fingerprint_sha256: "0".repeat(64),
                payload: Vec::new(),
                state: o3k_store::AgentCommandState::Pending,
                accepted_sequence: 0,
                last_sequence: 0,
                provider_operation_id: None,
                provider_resource_id: None,
            })
            .await?;
        let failed = AgentOperationUpdate {
            agent_id: "agent-1".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            operation_sequence: 1,
            operation_id: request.operation_id,
            resource_id: request.o3k_server_id,
            state: AgentOperationState::Failed,
            error_category: Some(AgentErrorCategory::Terminal),
            redacted_message: None,
            provider_resource_id: None,
        };
        assert_eq!(
            service.apply_agent_update(&failed).await?,
            o3k_store::OperationState::Failed
        );
        assert_eq!(
            projector_calls(&projector),
            vec![
                ProjectorCall::CreateOutcome {
                    project: "project-a".to_owned(),
                    port: "port-1".to_owned(),
                    succeeded: false,
                },
                ProjectorCall::CreateOutcome {
                    project: "project-a".to_owned(),
                    port: "port-2".to_owned(),
                    succeeded: false,
                },
            ]
        );
        // A replayed terminal update projects the same outcome again; the
        // projection is an idempotent side observation.
        service.apply_agent_update(&failed).await?;
        assert_eq!(projector_calls(&projector).len(), 4);

        // Terminal states are sticky in both the operation and command
        // journals: conflicting later evidence fails closed and cannot
        // trigger another binding projection.
        let succeeded = AgentOperationUpdate {
            operation_sequence: 2,
            state: AgentOperationState::Succeeded,
            ..failed.clone()
        };
        assert!(matches!(
            service.apply_agent_update(&succeeded).await,
            Err(ComputeError::Reconcile(ReconcileError::InvalidIntent))
        ));
        assert_eq!(projector_calls(&projector).len(), 4);
        assert_eq!(
            store
                .get_agent_command_by_operation(request.operation_id)
                .await?
                .state,
            o3k_store::AgentCommandState::Failed
        );
        std::fs::remove_file(database_path)?;
        Ok(())
    }

    /// Issue #606: an agent-side capacity rejection (the create arm's
    /// disk-capacity backstop) must land in the durable ledger with the same
    /// `capacity` classification the placement gate produces, so the failed
    /// operation is indistinguishable from a placement rejection.
    #[tokio::test]
    async fn capacity_classified_agent_failure_persists_capacity_category()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-capacity-projection-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let projector = Arc::new(RecordingProjector::default());
        let service =
            ComputeService::new_for_test(store.clone(), Arc::new(FakeComputeProvider::new()))
                .with_binding_projector(projector.clone());
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "capacity-server".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 10,
            image_id: Some("image-1".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: vec!["port-1".to_owned()],
            placement_provider_id: None,
            placement_allocation_id: None,
            config_drive: None,
            idempotency_key: "capacity-projection".to_owned(),
        };
        service
            .journal
            .begin_create("project-a", &request)
            .await
            .map_err(ComputeError::Reconcile)?;
        service
            .store
            .insert_agent_command(&o3k_store::AgentCommandRecord {
                command_id: format!("command-{}", request.operation_id),
                idempotency_key: request.idempotency_key.clone(),
                operation_id: request.operation_id,
                resource_id: request.o3k_server_id,
                agent_id: "agent-1".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                payload_fingerprint_sha256: "0".repeat(64),
                payload: Vec::new(),
                state: o3k_store::AgentCommandState::Pending,
                accepted_sequence: 0,
                last_sequence: 0,
                provider_operation_id: None,
                provider_resource_id: None,
            })
            .await?;
        let failed = AgentOperationUpdate {
            agent_id: "agent-1".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            operation_sequence: 1,
            operation_id: request.operation_id,
            resource_id: request.o3k_server_id,
            state: AgentOperationState::Failed,
            error_category: Some(AgentErrorCategory::Capacity),
            redacted_message: Some(
                "create requires 10 GiB disk but the agent capacity is 1 GiB".to_owned(),
            ),
            provider_resource_id: None,
        };
        assert_eq!(
            service.apply_agent_update(&failed).await?,
            o3k_store::OperationState::Failed
        );
        let operation = store.get_operation(request.operation_id).await?;
        assert_eq!(operation.state, o3k_store::OperationState::Failed);
        assert_eq!(
            operation.error_category.as_deref(),
            Some("capacity"),
            "the durable operation must carry the placement-gate category"
        );
        assert!(
            operation
                .error_message
                .as_deref()
                .is_some_and(|message| message.contains("10 GiB"))
        );
        assert_eq!(
            store
                .get_agent_command_by_operation(request.operation_id)
                .await?
                .state,
            o3k_store::AgentCommandState::Failed
        );
        let resource = store.get_resource(request.o3k_server_id).await?;
        assert_eq!(
            server_state_from_storage(&resource.observed_state)?,
            ServerState::Error,
            "a terminally failed create must project the durable ERROR state"
        );
        assert_eq!(
            projector_calls(&projector),
            vec![ProjectorCall::CreateOutcome {
                project: "project-a".to_owned(),
                port: "port-1".to_owned(),
                succeeded: false,
            }]
        );
        std::fs::remove_file(database_path)?;
        Ok(())
    }

    #[tokio::test]
    async fn create_and_delete_project_binding_outcomes_through_fake_provider()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-binding-lifecycle-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let projector = Arc::new(RecordingProjector::default());
        let service =
            ComputeService::new_for_test(store.clone(), Arc::new(FakeComputeProvider::new()))
                .with_binding_projector(projector.clone());
        let flavor = service
            .create_flavor("project-a", "tiny".to_owned(), 1, 512, 1)
            .await?;
        let server = service
            .create_server(
                "project-a",
                "bound-server".to_owned(),
                "image-1".to_owned(),
                flavor.id,
                vec!["port-1".to_owned()],
                "binding-lifecycle".to_owned(),
            )
            .await?;
        // The fake provider completes create synchronously; the reconcile
        // path projects the terminal outcome. A create never releases the
        // endpoints it attached: only a terminal *delete* does.
        assert_eq!(
            projector_calls(&projector),
            vec![ProjectorCall::CreateOutcome {
                project: "project-a".to_owned(),
                port: "port-1".to_owned(),
                succeeded: true,
            }]
        );
        service.delete_server("project-a", server.id).await?;
        // The endpoint release must follow the binding unbind: the fabric
        // teardown plan reads the durable endpoint it has to remove.
        assert_eq!(
            projector_calls(&projector),
            vec![
                ProjectorCall::CreateOutcome {
                    project: "project-a".to_owned(),
                    port: "port-1".to_owned(),
                    succeeded: true,
                },
                ProjectorCall::Unbind {
                    project: "project-a".to_owned(),
                    port: "port-1".to_owned(),
                },
                ProjectorCall::Release {
                    project: "project-a".to_owned(),
                    port: "port-1".to_owned(),
                },
            ]
        );
        // Deleting again takes the already-deleted shortcut: the unbind and
        // the endpoint release are retried idempotently, so a transient
        // release failure is recoverable by replaying the delete.
        service.delete_server("project-a", server.id).await?;
        assert_eq!(
            projector_calls(&projector)
                .iter()
                .filter(|call| matches!(call, ProjectorCall::Unbind { .. }))
                .count(),
            2
        );
        assert_eq!(
            projector_calls(&projector)
                .iter()
                .filter(|call| matches!(call, ProjectorCall::Release { .. }))
                .count(),
            2
        );
        std::fs::remove_file(database_path)?;
        Ok(())
    }

    /// Issue #1035: a replayed/late terminal delete projection must skip a port
    /// that a NEW live server now references. A's delete is durably terminal
    /// (the projection seat) but the request-path release never ran; B then
    /// re-attaches A's port and is still `ACTIVE`. `project_terminal_binding_outcome`'s
    /// delete branch gates every port on the live reference set, so it must not
    /// unbind or release B's port — B's own delete releases it.
    #[tokio::test]
    async fn delete_terminal_projection_preserves_a_live_reattached_port()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-replay-terminal-bind-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let projector = Arc::new(RecordingProjector::default());
        let service =
            ComputeService::new_for_test(store.clone(), Arc::new(FakeComputeProvider::new()))
                .with_binding_projector(projector.clone());

        let a_id = Uuid::now_v7();
        let b_id = Uuid::now_v7();
        let delete_op = Uuid::now_v7();
        let project = "project-a".to_owned();
        let desired = |server_id: Uuid, name: &str| -> Result<String, serde_json::Error> {
            serde_json::to_string(&serde_json::json!({
                "operation_id": Uuid::now_v7().to_string(),
                "o3k_server_id": server_id.to_string(),
                "project_id": project,
                "name": name,
                "vcpus": 1,
                "memory_mib": 512,
                "flavor_id": "flavor-1",
                "disk_gib": 1,
                "image_id": "image-1",
                "key_name": null,
                "keypair_id": null,
                "network_ids": ["port-1"],
                "placement_provider_id": null,
                "placement_allocation_id": null,
                "config_drive": null,
                "idempotency_key": format!("idem-{name}"),
            }))
        };
        // A: terminally deleted, delete operation terminal success, request-path
        // release never ran (the crash window leaves port-1 present).
        let desired_a = desired(a_id, "server-a")?;
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: a_id,
                kind: "compute_instance".to_owned(),
                project_id: project.clone(),
                generation: 1,
                observed_generation: 0,
                desired_state: desired_a,
                observed_state: "DELETED".to_owned(),
                provider_id: None,
            })
            .await?;
        store
            .insert_operation(&o3k_store::OperationRecord {
                id: delete_op,
                resource_id: a_id,
                kind: "lifecycle:delete".to_owned(),
                state: o3k_store::OperationState::Succeeded,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            })
            .await?;
        // B: a NEW live server that explicitly re-attached A's port.
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: b_id,
                kind: "compute_instance".to_owned(),
                project_id: project.clone(),
                generation: 1,
                observed_generation: 0,
                desired_state: desired(b_id, "server-b")?,
                observed_state: "ACTIVE".to_owned(),
                provider_id: None,
            })
            .await?;

        // Replay A's terminal delete through the projection seat.
        service
            .project_terminal_binding_outcome(
                delete_op.to_string().as_str(),
                o3k_store::OperationState::Succeeded,
            )
            .await?;

        // B's live re-attached port must be preserved: the gate skips it, so
        // the projector records neither an unbind nor a release.
        assert!(
            projector_calls(&projector).is_empty(),
            "the replayed terminal delete must not strip a live re-attached port: {:?}",
            projector_calls(&projector)
        );
        std::fs::remove_file(database_path)?;
        Ok(())
    }

    /// Issue #1035, availability bound: the repair sweep makes at most ONE
    /// fabric unbind dispatch per pass, so a burst of stale-bound orphans cannot
    /// hold the orphan-repair lock (and therefore block every port-attaching
    /// create) for the sum of their dispatch deadlines. Two stale-bound orphans
    /// therefore take two passes — one unbind each — and converge.
    #[tokio::test]
    async fn sweep_makes_at_most_one_unbind_dispatch_per_pass()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path =
            PathBuf::from(format!("/tmp/o3k-sweep-cap-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let projector = Arc::new(CapCountingProjector::default());
        let service =
            ComputeService::new_for_test(store.clone(), Arc::new(FakeComputeProvider::new()))
                .with_binding_projector(projector.clone());
        let project = "project-a".to_owned();

        // Two terminally-deleted servers, each leaving a stale-bound orphan port.
        for (server_id, port_id) in [(Uuid::now_v7(), "port-1"), (Uuid::now_v7(), "port-2")] {
            let desired = serde_json::to_string(&serde_json::json!({
                "operation_id": Uuid::now_v7().to_string(),
                "o3k_server_id": server_id.to_string(),
                "project_id": project,
                "name": "server",
                "vcpus": 1,
                "memory_mib": 512,
                "flavor_id": "flavor-1",
                "disk_gib": 1,
                "image_id": "image-1",
                "key_name": null,
                "keypair_id": null,
                "network_ids": [port_id],
                "placement_provider_id": null,
                "placement_allocation_id": null,
                "config_drive": null,
                "idempotency_key": format!("idem-{port_id}"),
            }))?;
            store
                .insert_resource(&o3k_store::ResourceRecord {
                    id: server_id,
                    kind: "compute_instance".to_owned(),
                    project_id: project.clone(),
                    generation: 1,
                    observed_generation: 0,
                    desired_state: desired,
                    observed_state: "DELETED".to_owned(),
                    provider_id: None,
                })
                .await?;
        }

        // Pass 1: exactly one unbind dispatch, despite two bound orphans.
        service.repair_orphaned_server_endpoints().await?;
        assert_eq!(
            *projector
                .unbinds
                .lock()
                .map_err(|_| "cap projector lock poisoned")?,
            1,
            "a single sweep pass must dispatch at most one fabric unbind"
        );

        // Pass 2: the second stale-bound orphan is repaired; total converges.
        service.repair_orphaned_server_endpoints().await?;
        assert_eq!(
            *projector
                .unbinds
                .lock()
                .map_err(|_| "cap projector lock poisoned")?,
            2,
            "repair must converge one unbind per pass"
        );
        std::fs::remove_file(database_path)?;
        Ok(())
    }

    /// A waiting port-reference create receives the FIFO opportunity between
    /// one-orphan repair passes. The Tokio mutex contract is FIFO: once these
    /// three acquisitions are queued in order, a later periodic pass cannot
    /// repeatedly jump ahead of the create. Combined with the one-dispatch
    /// cap above, multiple repairable orphans cannot starve the create.
    #[tokio::test]
    async fn orphan_repair_lock_gives_waiting_create_fifo_turn_between_passes()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-repair-fairness-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let service = Arc::new(ComputeService::new_for_test(
            store,
            Arc::new(FakeComputeProvider::new()),
        ));
        let first_pass = service.orphan_repair_lock_guard().await;
        let (queued_tx, mut queued_rx) = tokio::sync::mpsc::unbounded_channel();
        let order = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        for label in ["waiting_create", "next_repair_pass"] {
            let service = service.clone();
            let queued_tx = queued_tx.clone();
            let order = order.clone();
            tokio::spawn(async move {
                let _ = queued_tx.send(label);
                let _guard = service.orphan_repair_lock_guard().await;
                order.lock().await.push(label);
            });
            assert_eq!(queued_rx.recv().await, Some(label));
            // This is a current-thread Tokio test. Yield once after the
            // notification so the waiter polls lock() and enters its FIFO
            // queue before the next waiter is spawned.
            tokio::task::yield_now().await;
        }
        drop(first_pass);
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(*order.lock().await, ["waiting_create", "next_repair_pass"]);
        std::fs::remove_file(database_path)?;
        Ok(())
    }

    #[tokio::test]
    async fn create_lock_wait_marker_is_written_only_after_mutex_waits()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-repair-wait-marker-{}.sqlite",
            std::process::id()
        ));
        let marker_path = PathBuf::from(format!(
            "/tmp/o3k-repair-wait-marker-{}.observed",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let _ = std::fs::remove_file(&marker_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let service = Arc::new(ComputeService::new_for_test(
            store,
            Arc::new(FakeComputeProvider::new()),
        ));
        let held = service.orphan_repair_lock_guard().await;
        let waiting_service = service.clone();
        let waiting_marker = marker_path.clone();
        let waiter = tokio::spawn(async move {
            let _guard = waiting_service
                .orphan_repair_create_lock_guard(Some(&waiting_marker))
                .await;
        });
        for _ in 0..32 {
            if marker_path.exists() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            marker_path.exists(),
            "waiter marker must prove mutex Pending"
        );
        drop(held);
        waiter.await?;
        std::fs::remove_file(marker_path)?;
        std::fs::remove_file(database_path)?;
        Ok(())
    }

    #[derive(Default)]
    struct FailingUnbindProjector {
        unbinds: std::sync::Mutex<usize>,
        releases: std::sync::Mutex<usize>,
    }

    #[async_trait]
    impl PortBindingProjector for FailingUnbindProjector {
        async fn project_create_outcome(
            &self,
            _project_id: &str,
            _port_id: &str,
            _succeeded: bool,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        async fn unbind_port(
            &self,
            _project_id: &str,
            _port_id: &str,
            _operation_id: uuid::Uuid,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            *self
                .unbinds
                .lock()
                .map_err(|_| "failing projector lock poisoned")? += 1;
            Err(std::io::Error::other("fabric unavailable").into())
        }
        async fn release_server_owned_endpoint(
            &self,
            _project_id: &str,
            _port_id: &str,
        ) -> Result<ServerEndpointRelease, Box<dyn std::error::Error + Send + Sync>> {
            *self
                .releases
                .lock()
                .map_err(|_| "failing projector lock poisoned")? += 1;
            Ok(ServerEndpointRelease::default())
        }
        async fn port_binding(
            &self,
            _project_id: &str,
            _port_id: &str,
        ) -> Result<Option<PortBindingInfo>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(Some(PortBindingInfo {
                server_owned: true,
                binding_state: Some("bound".to_owned()),
            }))
        }
    }

    #[tokio::test]
    async fn request_terminal_delete_propagates_fabric_unbind_failure_without_reversing_delete()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-delete-unbind-error-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let projector = Arc::new(FailingUnbindProjector::default());
        let service =
            ComputeService::new_for_test(store.clone(), Arc::new(FakeComputeProvider::new()))
                .with_binding_projector(projector.clone());
        let server_id = Uuid::now_v7();
        let operation_id = Uuid::now_v7();
        let desired_state = serde_json::json!({
            "operation_id": operation_id.to_string(),
            "o3k_server_id": server_id.to_string(),
            "project_id": "project-a",
            "name": "terminal-server",
            "vcpus": 1,
            "memory_mib": 512,
            "flavor_id": "flavor-1",
            "disk_gib": 1,
            "image_id": "image-1",
            "key_name": null,
            "keypair_id": null,
            "network_ids": ["port-c"],
            "placement_provider_id": null,
            "placement_allocation_id": null,
            "config_drive": null,
            "idempotency_key": "terminal-delete",
        })
        .to_string();
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: server_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 2,
                observed_generation: 2,
                desired_state,
                observed_state: "DELETED".to_owned(),
                provider_id: None,
            })
            .await?;
        store
            .insert_operation(&o3k_store::OperationRecord {
                id: operation_id,
                resource_id: server_id,
                kind: "lifecycle:delete".to_owned(),
                state: o3k_store::OperationState::Succeeded,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            })
            .await?;

        let result = service
            .delete_server("project-a", ServerId::from_uuid(server_id))
            .await;
        let error = match result {
            Err(error) => error,
            Ok(()) => return Err("request-path server deletion hid failed Fabric cleanup".into()),
        };
        assert!(matches!(error, ComputeError::EndpointRelease(_)));
        assert_eq!(
            store.get_resource(server_id).await?.observed_state,
            "DELETED",
            "cleanup failure must not roll back durable server deletion"
        );
        assert_eq!(
            *projector
                .unbinds
                .lock()
                .map_err(|_| "failing projector lock poisoned")?,
            1
        );
        assert_eq!(
            *projector
                .releases
                .lock()
                .map_err(|_| "failing projector lock poisoned")?,
            0,
            "endpoint release must wait for successful unbind"
        );
        std::fs::remove_file(database_path)?;
        Ok(())
    }

    /// The one-unbind-per-pass cap must count ATTEMPTS, not successes: under a
    /// fabric outage a single pass must not dispatch a failing unbind per
    /// stale-bound orphan (each up to the dispatch deadline) while holding the
    /// orphan-repair lock. Before the cap moved ahead of the dispatch, a
    /// failed unbind `continue`d to the next orphan and a pass could burn the
    /// sum of the deadlines — contradicting the documented availability bound.
    #[tokio::test]
    async fn sweep_dispatches_at_most_one_unbind_attempt_per_pass_even_when_unbind_fails()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-sweep-cap-failure-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let projector = Arc::new(FailingUnbindProjector::default());
        let service =
            ComputeService::new_for_test(store.clone(), Arc::new(FakeComputeProvider::new()))
                .with_binding_projector(projector.clone());
        let project = "project-a".to_owned();

        for (server_id, port_id) in [(Uuid::now_v7(), "port-1"), (Uuid::now_v7(), "port-2")] {
            let desired = serde_json::to_string(&serde_json::json!({
                "operation_id": Uuid::now_v7().to_string(),
                "o3k_server_id": server_id.to_string(),
                "project_id": project,
                "name": "server",
                "vcpus": 1,
                "memory_mib": 512,
                "flavor_id": "flavor-1",
                "disk_gib": 1,
                "image_id": "image-1",
                "key_name": null,
                "keypair_id": null,
                "network_ids": [port_id],
                "placement_provider_id": null,
                "placement_allocation_id": null,
                "config_drive": null,
                "idempotency_key": format!("idem-{port_id}"),
            }))?;
            store
                .insert_resource(&o3k_store::ResourceRecord {
                    id: server_id,
                    kind: "compute_instance".to_owned(),
                    project_id: project.clone(),
                    generation: 1,
                    observed_generation: 0,
                    desired_state: desired,
                    observed_state: "DELETED".to_owned(),
                    provider_id: None,
                })
                .await?;
        }

        // Pass 1 under fabric outage: exactly one unbind ATTEMPT, and the
        // bound orphan is never released while bound.
        service.repair_orphaned_server_endpoints().await?;
        assert_eq!(
            *projector
                .unbinds
                .lock()
                .map_err(|_| "failing projector lock poisoned")?,
            1,
            "a single sweep pass must dispatch at most one unbind attempt, even on failure"
        );
        assert_eq!(
            *projector
                .releases
                .lock()
                .map_err(|_| "failing projector lock poisoned")?,
            0,
            "a bound orphan must never be released while its unbind has not completed"
        );

        // Pass 2: the next bound orphan gets its single attempt; the pass
        // stays bounded and retry-convergent across passes.
        service.repair_orphaned_server_endpoints().await?;
        assert_eq!(
            *projector
                .unbinds
                .lock()
                .map_err(|_| "failing projector lock poisoned")?,
            2,
            "repair must converge one unbind attempt per pass"
        );
        std::fs::remove_file(database_path)?;
        Ok(())
    }

    /// The periodic repair scheduler is an independent authority for timing:
    /// a lifecycle convergence backlog cannot prevent a repair tick from
    /// reaching the same durable, fenced repair pass.
    #[tokio::test]
    async fn orphan_repair_scheduler_runs_without_lifecycle_drive()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-repair-scheduler-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let projector = Arc::new(CapCountingProjector::default());
        let service =
            ComputeService::new_for_test(store.clone(), Arc::new(FakeComputeProvider::new()))
                .with_binding_projector(projector.clone());
        let server_id = Uuid::now_v7();
        let desired = serde_json::to_string(&serde_json::json!({
            "operation_id": Uuid::now_v7().to_string(),
            "o3k_server_id": server_id.to_string(),
            "project_id": "project-a",
            "name": "server",
            "vcpus": 1,
            "memory_mib": 512,
            "flavor_id": "flavor-1",
            "disk_gib": 1,
            "image_id": "image-1",
            "key_name": null,
            "keypair_id": null,
            "network_ids": ["port-1"],
            "placement_provider_id": null,
            "placement_allocation_id": null,
            "config_drive": null,
            "idempotency_key": "idem-port-1",
        }))?;
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: server_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 0,
                desired_state: desired,
                observed_state: "DELETED".to_owned(),
                provider_id: None,
            })
            .await?;

        let task = service.spawn_orphan_endpoint_reconciler(1);
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            *projector
                .releases
                .lock()
                .map_err(|_| "scheduler projector lock poisoned")?,
            1,
            "a repair tick must run without a lifecycle convergence call"
        );
        task.abort();
        let _ = task.await;
        std::fs::remove_file(database_path)?;
        Ok(())
    }

    /// The orphan-repair pass must be fenced by the same coordination lease
    /// that fences the re-drive arms: the orphan_repair_lock is process-local,
    /// so a second controller on a shared PostgreSQL database must not sweep
    /// concurrently. A Busy lease skips the pass (the orphan survives); once
    /// the lease frees, one pass repairs it and releases the lease.
    #[tokio::test]
    async fn orphan_repair_pass_is_fenced_by_the_coordination_lease()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_store::DurableStore;
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-sweep-lease-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store = Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let coord: Arc<dyn o3k_store::CoordinationRepository> = store.clone();
        let projector = Arc::new(CapCountingProjector::default());
        let ctrl_a = o3k_store::ControllerId::new("ctrl-a");
        let epoch_a = o3k_store::ControllerEpoch::new("epoch-a");
        let ctrl_b = o3k_store::ControllerId::new("ctrl-b");
        let epoch_b = o3k_store::ControllerEpoch::new("epoch-b");
        let service =
            ComputeService::new_for_test(store.clone(), Arc::new(FakeComputeProvider::new()))
                .with_binding_projector(projector.clone())
                .with_coordination(coord.clone(), ctrl_a, epoch_a.clone());
        let project = "project-a".to_owned();
        let server_id = Uuid::now_v7();
        let desired = serde_json::to_string(&serde_json::json!({
            "operation_id": Uuid::now_v7().to_string(),
            "o3k_server_id": server_id.to_string(),
            "project_id": project,
            "name": "server",
            "vcpus": 1,
            "memory_mib": 512,
            "flavor_id": "flavor-1",
            "disk_gib": 1,
            "image_id": "image-1",
            "key_name": null,
            "keypair_id": null,
            "network_ids": ["port-1"],
            "placement_provider_id": null,
            "placement_allocation_id": null,
            "config_drive": null,
            "idempotency_key": "idem-port-1",
        }))?;
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: server_id,
                kind: "compute_instance".to_owned(),
                project_id: project.clone(),
                generation: 1,
                observed_generation: 0,
                desired_state: desired,
                observed_state: "DELETED".to_owned(),
                provider_id: None,
            })
            .await?;

        // Controller B holds the repair lease: controller A's dedicated repair pass
        // must skip the sweep, leaving the orphan untouched.
        let busy = coord
            .acquire_work_lease(
                "server-endpoint-orphan-repair",
                "repair",
                &ctrl_b,
                &epoch_b,
                std::time::Duration::from_secs(60),
            )
            .await?;
        let lease = match busy {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            _ => return Err("expected controller B to acquire the repair lease".into()),
        };
        service.run_orphan_repair_pass().await?;
        assert_eq!(
            *projector
                .releases
                .lock()
                .map_err(|_| "cap projector lock poisoned")?,
            0,
            "a Busy repair lease must skip the sweep on this controller"
        );

        // Once the lease frees, one pass repairs the orphan and releases the
        // lease again (controller B can re-acquire immediately).
        coord
            .release_work_lease(
                "server-endpoint-orphan-repair",
                &ctrl_b,
                &epoch_b,
                lease.fencing_token,
            )
            .await?;
        service.run_orphan_repair_pass().await?;
        assert_eq!(
            *projector
                .releases
                .lock()
                .map_err(|_| "cap projector lock poisoned")?,
            1,
            "the sweep must run once the lease is free"
        );
        let stale = coord
            .acquire_work_lease(
                "server-endpoint-orphan-repair",
                "repair",
                &ctrl_b,
                &epoch_b,
                std::time::Duration::from_millis(20),
            )
            .await?;
        assert!(
            matches!(stale, o3k_store::LeaseAcquireOutcome::Acquired { .. }),
            "controller B must be able to acquire after controller A releases"
        );
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        service.run_orphan_repair_pass().await?;
        let after_takeover = coord
            .acquire_work_lease(
                "server-endpoint-orphan-repair",
                "repair",
                &ctrl_b,
                &epoch_b,
                std::time::Duration::from_secs(5),
            )
            .await?;
        assert!(
            matches!(
                after_takeover,
                o3k_store::LeaseAcquireOutcome::Acquired { .. }
            ),
            "an expired durable lease must eventually permit the repair pass"
        );
        std::fs::remove_file(database_path)?;
        Ok(())
    }

    /// A process-local delete/create critical section must be entered before
    /// the controller claims the durable cross-controller repair lease. If a
    /// controller is killed while merely waiting for this local lock, it must
    /// not strand a 60-second lease that delays the replacement controller's
    /// first legal repair opportunity.
    #[tokio::test]
    async fn orphan_repair_waiting_on_local_lock_does_not_claim_durable_lease()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-sweep-lock-before-lease-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store = Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let coord: Arc<dyn o3k_store::CoordinationRepository> = store.clone();
        let projector = Arc::new(CapCountingProjector::default());
        let service = Arc::new(
            ComputeService::new_for_test(store, Arc::new(FakeComputeProvider::new()))
                .with_binding_projector(projector)
                .with_coordination(
                    coord.clone(),
                    o3k_store::ControllerId::new("ctrl-a"),
                    o3k_store::ControllerEpoch::new("epoch-a"),
                ),
        );

        let held = service.orphan_repair_lock_guard().await;
        let waiting_service = service.clone();
        let pass = tokio::spawn(async move { waiting_service.run_orphan_repair_pass().await });
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        assert!(
            coord
                .inspect_work_lease("server-endpoint-orphan-repair")
                .await?
                .is_none(),
            "a repair pass waiting on the local lock must not strand a durable lease"
        );

        drop(held);
        pass.await??;
        assert!(
            coord
                .inspect_work_lease("server-endpoint-orphan-repair")
                .await?
                .is_none(),
            "a completed repair pass must release its durable lease"
        );
        std::fs::remove_file(database_path)?;
        Ok(())
    }

    /// The release decision comes from durable canonical state, never from the
    /// error an API layer happens to be reporting (#1034).
    #[tokio::test]
    async fn create_dependency_disposition_follows_durable_state()
    -> Result<(), Box<dyn std::error::Error>> {
        use CreateDependencyDisposition::{Compensate, Preserve};

        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-disposition-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let provider = Arc::new(FakeComputeProvider::new());
        let service = ComputeService::new_for_test(store.clone(), provider.clone());
        let flavor = service
            .create_flavor("project-a", "tiny".to_owned(), 1, 512, 1)
            .await?;
        let auth = test_compute_auth("project-a", "user-a", "admin");

        // No durable identity at all: nothing can own the endpoints, so they
        // are compensated, and the read discloses no attachment intent.
        let absent = service
            .create_dependency_state_for_auth(&auth, ServerId::from_uuid(Uuid::now_v7()))
            .await?;
        assert_eq!(absent.disposition, Compensate);
        assert!(absent.network_ids.is_empty());

        // A live server owns its endpoints.
        let live = service
            .create_server(
                "project-a",
                "live-server".to_owned(),
                "image-1".to_owned(),
                flavor.id,
                vec!["port-live".to_owned()],
                "disposition-live".to_owned(),
            )
            .await?;
        let state = service
            .create_dependency_state_for_auth(&auth, live.id)
            .await?;
        assert_eq!(state.disposition, Preserve);
        assert_eq!(state.network_ids, vec!["port-live".to_owned()]);

        // A deleted server leaves nothing to preserve.
        service.delete_server("project-a", live.id).await?;
        let state = service
            .create_dependency_state_for_auth(&auth, live.id)
            .await?;
        assert_eq!(state.disposition, Compensate);

        std::fs::remove_file(database_path)?;
        Ok(())
    }

    fn config_drive_input(instance_id: &str) -> o3k_config_drive::ConfigDriveInput {
        o3k_config_drive::ConfigDriveInput {
            instance_id: instance_id.to_owned(),
            hostname: "cd-server".to_owned(),
            ssh_public_key: "ssh-ed25519 AAAA test@example".to_owned(),
            user_data: b"#cloud-config\nhostname: cd-server\n".to_vec(),
            metadata: BTreeMap::new(),
            network_data: BTreeMap::new(),
            vendor_data: None,
        }
    }

    /// Publishes an ISO pair that satisfies the config-drive ownership
    /// contract (managed_by `o3k-config-drive-iso`, schema_version 1,
    /// matching instance id and output name). Used to assert that terminal
    /// deletes reap the transfer-source media without invoking an ISO builder.
    fn publish_config_drive_iso_pair(
        root: &Path,
        instance_id: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let iso = root.join(format!("{instance_id}.iso"));
        std::fs::write(&iso, b"owned-iso-bytes")?;
        let manifest = serde_json::json!({
            "schema_version": 1,
            "managed_by": "o3k-config-drive-iso",
            "instance_id": instance_id,
            "source_fingerprint_sha256": "0".repeat(64),
            "artifact_fingerprint_sha256": "0".repeat(64),
            "output_name": format!("{instance_id}.iso"),
        });
        std::fs::write(
            root.join(format!("{instance_id}.iso.o3k-iso-ownership.json")),
            serde_json::to_vec_pretty(&manifest)?,
        )?;
        Ok(())
    }

    #[tokio::test]
    async fn terminal_delete_reaps_owned_config_drive_media()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-config-drive-reap-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let config_drive_root =
            std::env::temp_dir().join(format!("o3k-compute-config-drive-{}", Uuid::now_v7()));
        let config_drive = o3k_config_drive::ConfigDriveStore::open(&config_drive_root)?;
        let service =
            ComputeService::new_for_test(store.clone(), Arc::new(FakeComputeProvider::new()))
                .with_config_drive_cleaner(config_drive.clone());

        // The already-deleted shortcut: a server whose delete completed in a
        // previous run still owns config-drive media on this control plane.
        let shortcut_id = Uuid::now_v7();
        let shortcut_request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: shortcut_id,
            project_id: "project-a".to_owned(),
            name: "shortcut".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-1".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: Vec::new(),
            placement_provider_id: None,
            placement_allocation_id: None,
            config_drive: None,
            idempotency_key: "shortcut-cd".to_owned(),
        };
        config_drive.generate(&config_drive_input(&shortcut_id.to_string()))?;
        publish_config_drive_iso_pair(&config_drive_root, &shortcut_id.to_string())?;
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: shortcut_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: serde_json::to_string(&shortcut_request)?,
                observed_state: server_state_to_storage(ServerState::Deleted).to_owned(),
                provider_id: None,
            })
            .await?;
        service
            .delete_server("project-a", ServerId::from_uuid(shortcut_id))
            .await?;
        assert!(
            !config_drive_root.join(shortcut_id.to_string()).exists(),
            "the already-deleted shortcut must reap the config-drive directory"
        );
        assert!(
            !config_drive_root
                .join(format!("{shortcut_id}.iso"))
                .exists(),
            "the already-deleted shortcut must reap the config-drive ISO"
        );
        assert!(
            !config_drive_root
                .join(format!("{shortcut_id}.iso.o3k-iso-ownership.json"))
                .exists(),
            "the already-deleted shortcut must reap the config-drive ISO manifest"
        );

        // The terminal projection path (delete completed through the provider
        // and reconciler) reaps the media too, and a repeated delete takes
        // the already-deleted shortcut without disturbing the reaping.
        let server = service
            .create_server(
                "project-a",
                "cd-server".to_owned(),
                "image-1".to_owned(),
                service.flavors()[0].id,
                vec!["network-1".to_owned()],
                "terminal-cd".to_owned(),
            )
            .await?;
        let live_id = server.id.as_uuid();
        config_drive.generate(&config_drive_input(&live_id.to_string()))?;
        publish_config_drive_iso_pair(&config_drive_root, &live_id.to_string())?;
        service.delete_server("project-a", server.id).await?;
        assert!(!config_drive_root.join(live_id.to_string()).exists());
        assert!(!config_drive_root.join(format!("{live_id}.iso")).exists());
        assert!(
            !config_drive_root
                .join(format!("{live_id}.iso.o3k-iso-ownership.json"))
                .exists()
        );
        service.delete_server("project-a", server.id).await?;

        std::fs::remove_dir_all(&config_drive_root)?;
        std::fs::remove_file(&database_path)?;
        Ok(())
    }

    #[tokio::test]
    async fn agent_observation_forwarding_projects_stopped_server() -> Result<(), ComputeError> {
        let service = service("agent-observation-forwarding").await?;
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "observed-server".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-1".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: vec!["network-1".to_owned()],
            placement_provider_id: None,
            placement_allocation_id: None,
            config_drive: None,
            idempotency_key: "agent-observation-forwarding".to_owned(),
        };
        service
            .journal
            .begin_create("project-a", &request)
            .await
            .map_err(ComputeError::Reconcile)?;
        service
            .store
            .insert_agent_command(&o3k_store::AgentCommandRecord {
                command_id: format!("command-{}", request.operation_id),
                idempotency_key: request.idempotency_key.clone(),
                operation_id: request.operation_id,
                resource_id: request.o3k_server_id,
                agent_id: "agent-1".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                payload_fingerprint_sha256: "0".repeat(64),
                payload: Vec::new(),
                state: o3k_store::AgentCommandState::Succeeded,
                accepted_sequence: 1,
                last_sequence: 1,
                provider_operation_id: None,
                provider_resource_id: None,
            })
            .await?;
        let observation = AgentObservation {
            agent_id: "agent-1".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            resource_id: request.o3k_server_id,
            provider_resource_id: Some("agent-domain-stopped".to_owned()),
            state: o3k_provider::InstanceState::Stopped,
            operation_id: request.operation_id,
            operation_state: AgentOperationState::Succeeded,
            observation_sequence: 1,
            observed_at_unix_ms: 0,
            redacted_message: None,
            console_log_bytes: Vec::new(),
            console_log_offset: 0,
            console_log_complete: false,
            console_log_truncated: false,
            block_device: None,
        };
        service.apply_agent_observation(&observation).await?;
        assert_eq!(
            service
                .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
                .await?
                .state,
            ServerState::Stopped
        );
        Ok(())
    }

    #[tokio::test]
    async fn scheduler_binding_is_persisted_idempotently_and_released_on_delete()
    -> Result<(), ComputeError> {
        let placement_root =
            PathBuf::from(format!("/tmp/o3k-placement-compute-{}", Uuid::now_v7()));
        // The production composition keeps the compute store and the
        // placement ledger on one durable SQLite file (ASR-018 ordering).
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-scheduler-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let raw_store = o3k_store::testkit::open_file(&database_path).await?;
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> =
            Arc::new(raw_store.clone());
        let placement = o3k_placement::PlacementLedger::open(&placement_root, placement_repository)
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        placement
            .register_provider(
                "node-a",
                std::collections::BTreeMap::from([
                    (
                        o3k_placement::VCPU.to_owned(),
                        o3k_placement::Inventory {
                            total: 8,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::MEMORY_MB.to_owned(),
                        o3k_placement::Inventory {
                            total: 8192,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::DISK_GB.to_owned(),
                        o3k_placement::Inventory {
                            total: 100,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                ]),
            )
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        let service = ComputeService::new_for_test(
            Arc::new(raw_store) as Arc<dyn ComputeRepository>,
            Arc::new(FakeComputeProvider::new()),
        )
        .with_scheduler(Scheduler::new(placement.clone()));
        let flavor = service.flavors()[0].id;
        let server = service
            .create_server(
                "project-a",
                "scheduled".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-1".to_owned()],
                "request-scheduled".to_owned(),
            )
            .await?;
        let resource = service.store.get_resource(server.id.as_uuid()).await?;
        let intent: CreateInstanceRequest =
            serde_json::from_str(&resource.desired_state).map_err(|_| ComputeError::Conflict)?;
        assert_eq!(intent.placement_provider_id.as_deref(), Some("node-a"));
        assert_eq!(server.host.as_deref(), Some("node-a"));
        assert_eq!(
            intent.placement_allocation_id.as_deref(),
            Some(format!("allocation-{}", server.id).as_str())
        );
        assert_eq!(
            placement
                .provider("node-a")
                .await
                .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?
                .allocations
                .len(),
            1
        );
        let retry = service
            .create_server(
                "project-a",
                "scheduled".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-1".to_owned()],
                "request-scheduled".to_owned(),
            )
            .await?;
        assert_eq!(retry.id, server.id);
        service.delete_server("project-a", server.id).await?;
        assert_eq!(
            placement
                .provider("node-a")
                .await
                .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?
                .allocations
                .len(),
            0
        );
        let _ = std::fs::remove_dir_all(placement_root);
        Ok(())
    }

    #[tokio::test]
    async fn duplicate_server_names_release_each_new_placement_allocation()
    -> Result<(), ComputeError> {
        let placement_root = PathBuf::from(format!(
            "/tmp/o3k-placement-duplicate-name-{}",
            Uuid::now_v7()
        ));
        // The production composition keeps the compute store and the
        // placement ledger on one durable SQLite file (ASR-018 ordering).
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-duplicate-name-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let raw_store = o3k_store::testkit::open_file(&database_path).await?;
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> =
            Arc::new(raw_store.clone());
        let placement = o3k_placement::PlacementLedger::open(&placement_root, placement_repository)
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        placement
            .register_provider(
                "node-a",
                std::collections::BTreeMap::from([
                    (
                        o3k_placement::VCPU.to_owned(),
                        o3k_placement::Inventory {
                            total: 2,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::MEMORY_MB.to_owned(),
                        o3k_placement::Inventory {
                            total: 1024,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::DISK_GB.to_owned(),
                        o3k_placement::Inventory {
                            total: 20,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                ]),
            )
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        let service = ComputeService::new_for_test(
            Arc::new(raw_store) as Arc<dyn ComputeRepository>,
            Arc::new(FakeComputeProvider::new()),
        )
        .with_scheduler(Scheduler::new(placement.clone()));
        let flavor = service.flavors()[0].id;
        service
            .create_server(
                "project-a",
                "duplicate-name".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-1".to_owned()],
                "initial-request".to_owned(),
            )
            .await?;
        let generation_after_initial_create = placement
            .provider("node-a")
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?
            .generation;

        for attempt in 0..3 {
            assert!(matches!(
                service
                    .create_server(
                        "project-a",
                        "duplicate-name".to_owned(),
                        "image-1".to_owned(),
                        flavor,
                        vec!["network-1".to_owned()],
                        format!("conflicting-request-{attempt}"),
                    )
                    .await,
                Err(ComputeError::Conflict)
            ));
            assert_eq!(
                placement
                    .provider("node-a")
                    .await
                    .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?
                    .allocations
                    .len(),
                1
            );
            assert_eq!(
                placement
                    .provider("node-a")
                    .await
                    .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?
                    .generation,
                generation_after_initial_create
            );
        }

        let _ = std::fs::remove_dir_all(placement_root);
        Ok(())
    }

    #[tokio::test]
    async fn create_race_releases_placement_not_owned_by_winner() -> Result<(), ComputeError> {
        let placement_root =
            PathBuf::from(format!("/tmp/o3k-placement-create-race-{}", Uuid::now_v7()));
        // The production composition keeps the compute store and the
        // placement ledger on one durable SQLite file (ASR-018 ordering).
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-create-race-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let raw_store = o3k_store::testkit::open_file(&database_path).await?;
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> =
            Arc::new(raw_store.clone());
        let placement = o3k_placement::PlacementLedger::open(&placement_root, placement_repository)
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        let inventory = |vcpus| {
            std::collections::BTreeMap::from([
                (
                    o3k_placement::VCPU.to_owned(),
                    o3k_placement::Inventory {
                        total: vcpus,
                        reserved: 0,
                        allocation_ratio: 1.0,
                        used: 0,
                    },
                ),
                (
                    o3k_placement::MEMORY_MB.to_owned(),
                    o3k_placement::Inventory {
                        total: 512,
                        reserved: 0,
                        allocation_ratio: 1.0,
                        used: 0,
                    },
                ),
                (
                    o3k_placement::DISK_GB.to_owned(),
                    o3k_placement::Inventory {
                        total: 10,
                        reserved: 0,
                        allocation_ratio: 1.0,
                        used: 0,
                    },
                ),
            ])
        };
        placement
            .register_provider("node-a", inventory(2))
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        placement
            .register_provider("node-b", inventory(3))
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        let service = ComputeService::new_for_test(
            Arc::new(raw_store) as Arc<dyn ComputeRepository>,
            Arc::new(FakeComputeProvider::new()),
        )
        .with_scheduler(Scheduler::new(placement.clone()));
        let flavor = service.flavors()[0].id;
        let left = service.create_server(
            "project-a",
            "racing".to_owned(),
            "image-1".to_owned(),
            flavor,
            vec!["network-1".to_owned()],
            "same-request".to_owned(),
        );
        let right = service.create_server(
            "project-a",
            "racing".to_owned(),
            "image-1".to_owned(),
            flavor,
            vec!["network-1".to_owned()],
            "same-request".to_owned(),
        );
        let (left, right) = tokio::join!(left, right);
        // Exactly one request wins; the loser either converges on the winner's
        // server (begin_create's ResourceAlreadyExists path is idempotent and
        // a show-path re-drive short-circuits on the first-writer terminal
        // outcome) or surfaces the name/placement collision as a Conflict.
        // No other error is legitimate: a stale provider generation cannot
        // produce NoValidHost here (both providers fit, and same-id commits
        // short-circuit in the store), so Scheduler errors must not be masked.
        assert!(
            left.is_ok() && (right.is_ok() || matches!(right, Err(ComputeError::Conflict)))
                || right.is_ok() && matches!(left, Err(ComputeError::Conflict)),
            "unexpected race results: {left:?} {right:?}"
        );
        let allocation_count = placement
            .providers()
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?
            .into_iter()
            .map(|provider| provider.allocations.len())
            .sum::<usize>();
        assert_eq!(allocation_count, 1);
        let _ = std::fs::remove_dir_all(placement_root);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_scheduler_attempts_do_not_over_allocate() -> Result<(), ComputeError> {
        // Two independent compute services over two store instances on one
        // file database: provider capacity and allocations are shared through
        // the repository, so the atomic allocation commit gates both create
        // paths and exactly one may acquire the VCPU capacity. The losing
        // service surfaces the scheduler's NoValidHost mapping to the API.
        let database_path =
            std::env::temp_dir().join(format!("o3k-compute-concurrent-{}.sqlite", Uuid::now_v7()));
        let _ = std::fs::remove_file(&database_path);
        let placement_root =
            std::env::temp_dir().join(format!("o3k-compute-concurrent-pl-{}", Uuid::now_v7()));
        let raw_store_a = o3k_store::testkit::open_file(&database_path).await?;
        let raw_store_b = o3k_store::testkit::open_file(&database_path).await?;
        let store_a: Arc<dyn ComputeRepository> = Arc::new(raw_store_a.clone());
        let store_b: Arc<dyn ComputeRepository> = Arc::new(raw_store_b.clone());
        let repository_a: Arc<dyn o3k_store::PlacementRepository> = Arc::new(raw_store_a);
        let repository_b: Arc<dyn o3k_store::PlacementRepository> = Arc::new(raw_store_b);
        let placement_a = o3k_placement::PlacementLedger::open(&placement_root, repository_a)
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        let placement_b = o3k_placement::PlacementLedger::open(&placement_root, repository_b)
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        placement_a
            .register_provider(
                "node-a",
                std::collections::BTreeMap::from([
                    (
                        o3k_placement::VCPU.to_owned(),
                        o3k_placement::Inventory {
                            total: 2,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::MEMORY_MB.to_owned(),
                        o3k_placement::Inventory {
                            total: 2048,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::DISK_GB.to_owned(),
                        o3k_placement::Inventory {
                            total: 20,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                ]),
            )
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        let service_a = ComputeService::new_for_test(store_a, Arc::new(FakeComputeProvider::new()))
            .with_scheduler(Scheduler::new(placement_a.clone()));
        let service_b = ComputeService::new_for_test(store_b, Arc::new(FakeComputeProvider::new()))
            .with_scheduler(Scheduler::new(placement_b));
        let flavor = service_a.flavors()[1].id;
        let left = service_a.create_server(
            "project-a",
            "concurrent-a".to_owned(),
            "image-1".to_owned(),
            flavor,
            vec!["network-1".to_owned()],
            "concurrent-a-request".to_owned(),
        );
        let right = service_b.create_server(
            "project-a",
            "concurrent-b".to_owned(),
            "image-1".to_owned(),
            flavor,
            vec!["network-1".to_owned()],
            "concurrent-b-request".to_owned(),
        );
        let (left, right) = tokio::join!(left, right);
        let mut created = 0;
        let mut rejected = 0;
        for result in [left, right] {
            match result {
                Ok(_) => created += 1,
                Err(ComputeError::Scheduler(SchedulerError::NoValidHost)) => rejected += 1,
                Err(error) => return Err(error),
            }
        }
        assert_eq!(created, 1);
        assert_eq!(rejected, 1);
        // The final state is deterministic: exactly one durable allocation
        // and the reported VCPU usage reflects it on both stores.
        let provider = placement_a
            .provider("node-a")
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        assert_eq!(provider.allocations.len(), 1);
        assert_eq!(provider.inventories[o3k_placement::VCPU].used, 2);
        let _ = std::fs::remove_file(&database_path);
        let _ = std::fs::remove_dir_all(&placement_root);
        Ok(())
    }

    #[tokio::test]
    async fn existing_resource_conflict_does_not_acquire_placement_allocation()
    -> Result<(), ComputeError> {
        let placement_root = PathBuf::from(format!(
            "/tmp/o3k-placement-existing-resource-{}",
            Uuid::now_v7()
        ));
        let placement_store = o3k_store::testkit::open_memory().await?;
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> =
            Arc::new(placement_store);
        let placement = o3k_placement::PlacementLedger::open(&placement_root, placement_repository)
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        placement
            .register_provider(
                "node-a",
                std::collections::BTreeMap::from([
                    (
                        o3k_placement::VCPU.to_owned(),
                        o3k_placement::Inventory {
                            total: 2,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::MEMORY_MB.to_owned(),
                        o3k_placement::Inventory {
                            total: 1024,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::DISK_GB.to_owned(),
                        o3k_placement::Inventory {
                            total: 20,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                ]),
            )
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        let service = service("existing-resource")
            .await?
            .with_scheduler(Scheduler::new(placement.clone()));
        let flavor = service.flavors()[0].clone();
        let idempotency_key = "existing-resource-request";
        let server_id = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!("o3k:server:project-a:{idempotency_key}").as_bytes(),
        );
        let operation_id = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!("o3k:operation:project-a:{idempotency_key}").as_bytes(),
        );
        let existing_request = CreateInstanceRequest {
            operation_id,
            o3k_server_id: server_id,
            project_id: "project-a".to_owned(),
            name: "existing-name".to_owned(),
            vcpus: flavor.vcpus,
            memory_mib: flavor.ram_mib,
            flavor_id: flavor.id.to_string(),
            disk_gib: flavor.disk_gib,
            image_id: Some("image-1".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: vec!["network-1".to_owned()],
            placement_provider_id: None,
            placement_allocation_id: None,
            config_drive: None,
            idempotency_key: idempotency_key.to_owned(),
        };
        service
            .store
            .insert_resource(&o3k_store::ResourceRecord {
                id: server_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 0,
                desired_state: serde_json::to_string(&existing_request)
                    .map_err(|_| ComputeError::Conflict)?,
                observed_state: "requested".to_owned(),
                provider_id: None,
            })
            .await?;

        assert!(matches!(
            service
                .create_server(
                    "project-a",
                    "different-name".to_owned(),
                    "image-1".to_owned(),
                    flavor.id,
                    vec!["network-1".to_owned()],
                    idempotency_key.to_owned(),
                )
                .await,
            Err(ComputeError::Conflict)
        ));
        assert_eq!(
            placement
                .provider("node-a")
                .await
                .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?
                .allocations
                .len(),
            0
        );

        std::fs::remove_dir_all(placement_root).map_err(|error| {
            ComputeError::Scheduler(SchedulerError::Placement(
                o3k_placement::PlacementError::Storage(error),
            ))
        })?;
        Ok(())
    }

    /// One-line TestLab recreate contract (issue #613 blocker B): a create
    /// with the same name and idempotency key after a COMPLETED delete must
    /// converge — the prior lifecycle is terminal and the name is free —
    /// instead of conflicting. The deterministic server identity is reused
    /// and a fresh lifecycle operation is started; a differing network intent
    /// is part of the new lifecycle, not a conflicting retry of the old one.
    #[tokio::test]
    async fn create_after_completed_delete_reuses_identity_and_converges()
    -> Result<(), ComputeError> {
        let service = service("recreate-after-delete").await?;
        let flavor = service.flavors()[0].id;
        let first = service
            .create_server(
                "project-a",
                "recreate-vm".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-1".to_owned()],
                "recreate-vm".to_owned(),
            )
            .await?;
        service.delete_server("project-a", first.id).await?;
        assert!(
            service.list_servers("project-a").await?.is_empty(),
            "the completed delete must leave no visible server"
        );
        // The recreation carries a new network intent; the completed delete
        // must make the deterministic identity free for a new lifecycle.
        let second = service
            .create_server(
                "project-a",
                "recreate-vm".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-2".to_owned()],
                "recreate-vm".to_owned(),
            )
            .await?;
        assert_eq!(
            second.id, first.id,
            "the deterministic server identity is reused across lifecycles"
        );
        assert_eq!(second.state, ServerState::Active);
        Ok(())
    }

    #[test]
    fn server_create_identity_is_stable_and_scope_bound() {
        let first = ComputeService::server_id_for_create("project-a", "request-1");
        assert_eq!(
            first,
            ComputeService::server_id_for_create("project-a", "request-1")
        );
        assert_ne!(
            first,
            ComputeService::server_id_for_create("project-b", "request-1")
        );
        assert_ne!(
            first,
            ComputeService::server_id_for_create("project-a", "request-2")
        );
        let canonical = uuid::Uuid::new_v4();
        assert_eq!(
            canonical,
            ComputeService::server_id_for_create(
                "project-a",
                &format!("project-a:canonical:{canonical}")
            )
        );
        assert_eq!(
            canonical,
            ComputeService::server_id_for_create("project-a", &format!("canonical:{canonical}"))
        );
    }

    /// A retry of the recreation (a crash between the revive persist and the
    /// provider dispatch, or a plain caller retry) must recompute the same
    /// fresh lifecycle identity from the tombstone fence and converge on the
    /// persisted row instead of conflicting or dispatching a second create.
    #[tokio::test]
    async fn recreated_server_retry_converges_on_the_persisted_revive() -> Result<(), ComputeError>
    {
        let fake = Arc::new(FakeComputeProvider::new());
        let path = PathBuf::from(format!(
            "/tmp/o3k-compute-recreate-retry-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&path).await?);
        let service = ComputeService::new_for_test(store, fake.clone());
        let flavor = service.flavors()[0].id;
        let first = service
            .create_server(
                "project-a",
                "recreate-vm".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-1".to_owned()],
                "recreate-vm".to_owned(),
            )
            .await?;
        service.delete_server("project-a", first.id).await?;
        let second = service
            .create_server(
                "project-a",
                "recreate-vm".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-2".to_owned()],
                "recreate-vm".to_owned(),
            )
            .await?;
        assert_eq!(second.id, first.id);
        assert_eq!(second.state, ServerState::Active);
        let retry = service
            .create_server(
                "project-a",
                "recreate-vm".to_owned(),
                "image-1".to_owned(),
                flavor,
                vec!["network-2".to_owned()],
                "recreate-vm".to_owned(),
            )
            .await?;
        assert_eq!(
            retry.id, first.id,
            "the retry must converge on the revived identity"
        );
        assert_eq!(retry.state, ServerState::Active);
        assert_eq!(
            fake.instance_count(),
            1,
            "the retry must not dispatch a second provider create"
        );
        Ok(())
    }

    /// Test-only placement repository that fails a bounded number of
    /// `release_allocation` calls at the repository port. The legacy
    /// file-backed ledger test broke persistence by placing a directory at
    /// the `placement.json` path; with the repository-backed ledger the
    /// equivalent injection point is the port boundary itself. Every other
    /// method delegates to the in-memory adapter.
    struct FailingReleaseRepository {
        inner: o3k_store::testkit::TestStore,
        fail_releases: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl o3k_store::PlacementRepository for FailingReleaseRepository {
        async fn get_provider(
            &self,
            provider_id: &str,
        ) -> Result<Option<o3k_store::PlacementProviderRecord>, o3k_store::StoreError> {
            self.inner.get_provider(provider_id).await
        }
        async fn get_provider_id_by_node_id(
            &self,
            node_id: &str,
        ) -> Result<Option<String>, o3k_store::StoreError> {
            self.inner.get_provider_id_by_node_id(node_id).await
        }
        async fn list_providers(
            &self,
        ) -> Result<Vec<o3k_store::PlacementProviderRecord>, o3k_store::StoreError> {
            self.inner.list_providers().await
        }
        async fn capacity_summary(
            &self,
            limit: usize,
        ) -> Result<o3k_store::PlacementCapacitySummary, o3k_store::StoreError> {
            self.inner.capacity_summary(limit).await
        }
        async fn list_providers_bounded(
            &self,
            after_id: Option<&str>,
            limit: usize,
        ) -> Result<Vec<o3k_store::PlacementProviderRecord>, o3k_store::StoreError> {
            self.inner.list_providers_bounded(after_id, limit).await
        }
        async fn list_provider_states(
            &self,
            after_id: Option<&str>,
            limit: usize,
        ) -> Result<Vec<o3k_store::PlacementProviderStateRecord>, o3k_store::StoreError> {
            self.inner.list_provider_states(after_id, limit).await
        }
        async fn register_provider(
            &self,
            node_id: &str,
            inventories: &[o3k_store::PlacementInventoryRecord],
        ) -> Result<o3k_store::PlacementProviderRecord, o3k_store::StoreError> {
            self.inner.register_provider(node_id, inventories).await
        }
        async fn register_provider_metadata(
            &self,
            node_id: &str,
            inventories: &[o3k_store::PlacementInventoryRecord],
            parent_provider_id: Option<&str>,
            traits: &[String],
            failure_domains: &[String],
            location: Option<&str>,
        ) -> Result<o3k_store::PlacementProviderRecord, o3k_store::StoreError> {
            self.inner
                .register_provider_metadata(
                    node_id,
                    inventories,
                    parent_provider_id,
                    traits,
                    failure_domains,
                    location,
                )
                .await
        }
        async fn update_provider_metadata(
            &self,
            provider_id: &str,
            expected_generation: u64,
            parent_provider_id: Option<&str>,
            traits: &[String],
            failure_domains: &[String],
            location: Option<&str>,
        ) -> Result<o3k_store::PlacementProviderRecord, o3k_store::StoreError> {
            self.inner
                .update_provider_metadata(
                    provider_id,
                    expected_generation,
                    parent_provider_id,
                    traits,
                    failure_domains,
                    location,
                )
                .await
        }
        async fn sync_provider(
            &self,
            node_id: &str,
            state: &str,
            inventories: &[o3k_store::PlacementInventoryRecord],
        ) -> Result<o3k_store::PlacementProviderRecord, o3k_store::StoreError> {
            self.inner.sync_provider(node_id, state, inventories).await
        }
        async fn refresh_inventories(
            &self,
            provider_id: &str,
            expected_generation: u64,
            inventories: &[o3k_store::PlacementInventoryRecord],
        ) -> Result<o3k_store::PlacementProviderRecord, o3k_store::StoreError> {
            self.inner
                .refresh_inventories(provider_id, expected_generation, inventories)
                .await
        }
        async fn set_provider_state(
            &self,
            provider_id: &str,
            state: &str,
        ) -> Result<(), o3k_store::StoreError> {
            self.inner.set_provider_state(provider_id, state).await
        }
        async fn commit_allocation(
            &self,
            provider_id: &str,
            expected_generation: u64,
            allocation: &o3k_store::PlacementAllocationRecord,
        ) -> Result<o3k_store::PlacementAllocationRecord, o3k_store::StoreError> {
            self.inner
                .commit_allocation(provider_id, expected_generation, allocation)
                .await
        }
        async fn release_allocation(
            &self,
            provider_id: &str,
            allocation_id: &str,
        ) -> Result<(), o3k_store::StoreError> {
            if self
                .fail_releases
                .fetch_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |remaining| remaining.checked_sub(1),
                )
                .is_ok()
            {
                return Err(o3k_store::StoreError::ResourceNotFound);
            }
            self.inner
                .release_allocation(provider_id, allocation_id)
                .await
        }
        async fn upsert_intent(
            &self,
            intent: &o3k_store::PlacementIntentRecord,
        ) -> Result<o3k_store::PlacementIntentRecord, o3k_store::StoreError> {
            self.inner.upsert_intent(intent).await
        }
        async fn get_intent(
            &self,
            allocation_id: &str,
        ) -> Result<Option<o3k_store::PlacementIntentRecord>, o3k_store::StoreError> {
            self.inner.get_intent(allocation_id).await
        }
        async fn list_intents(
            &self,
        ) -> Result<Vec<o3k_store::PlacementIntentRecord>, o3k_store::StoreError> {
            self.inner.list_intents().await
        }
        async fn delete_intent(&self, allocation_id: &str) -> Result<(), o3k_store::StoreError> {
            self.inner.delete_intent(allocation_id).await
        }
        async fn reconcile_consumers(
            &self,
            durable_consumer_ids: &[String],
        ) -> Result<o3k_store::PlacementReconcileRecord, o3k_store::StoreError> {
            self.inner.reconcile_consumers(durable_consumer_ids).await
        }
        async fn import_provider(
            &self,
            provider: &o3k_store::PlacementProviderRecord,
        ) -> Result<(), o3k_store::StoreError> {
            self.inner.import_provider(provider).await
        }
    }

    #[tokio::test]
    async fn deleted_server_retries_failed_placement_release() -> Result<(), ComputeError> {
        let placement_root = PathBuf::from(format!(
            "/tmp/o3k-placement-delete-release-{}",
            Uuid::now_v7()
        ));
        // The production composition keeps the compute store and the
        // placement ledger on one durable SQLite file (ASR-018 ordering).
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-delete-release-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let raw_store = o3k_store::testkit::open_file(&database_path).await?;
        let fail_releases = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> =
            Arc::new(FailingReleaseRepository {
                inner: raw_store.clone(),
                fail_releases: fail_releases.clone(),
            });
        let placement = o3k_placement::PlacementLedger::open(&placement_root, placement_repository)
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        placement
            .register_provider(
                "node-a",
                std::collections::BTreeMap::from([
                    (
                        o3k_placement::VCPU.to_owned(),
                        o3k_placement::Inventory {
                            total: 2,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::MEMORY_MB.to_owned(),
                        o3k_placement::Inventory {
                            total: 1024,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::DISK_GB.to_owned(),
                        o3k_placement::Inventory {
                            total: 20,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                ]),
            )
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        // The compute service is constructed once; the scheduler reaches the
        // repository through the failing wrapper, so the release failure is
        // injected before the first delete and the retry succeeds.
        let service = ComputeService::new_for_test(
            Arc::new(raw_store) as Arc<dyn ComputeRepository>,
            Arc::new(FakeComputeProvider::new()),
        )
        .with_scheduler(Scheduler::new(placement.clone()));
        let server = service
            .create_server(
                "project-a",
                "delete-release".to_owned(),
                "image-1".to_owned(),
                service.flavors()[0].id,
                vec!["network-1".to_owned()],
                "delete-release-request".to_owned(),
            )
            .await?;

        // The first delete reaches terminal server deletion but the placement
        // release fails once at the repository boundary (the repository-backed
        // mapping of the legacy journal write failure). The allocation is
        // retained so a retry can release it.
        assert!(matches!(
            service.delete_server("project-a", server.id).await,
            Err(ComputeError::Scheduler(SchedulerError::Placement(
                o3k_placement::PlacementError::Store(_)
            )))
        ));
        assert_eq!(
            placement
                .provider("node-a")
                .await
                .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?
                .allocations
                .len(),
            1
        );
        assert_eq!(
            service
                .store
                .get_resource(server.id.as_uuid())
                .await?
                .observed_state,
            "DELETED"
        );

        // The retried delete takes the already-deleted shortcut and releases
        // the retained allocation.
        service.delete_server("project-a", server.id).await?;
        assert_eq!(
            placement
                .provider("node-a")
                .await
                .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?
                .allocations
                .len(),
            0
        );

        let _ = std::fs::remove_dir_all(placement_root);
        Ok(())
    }

    #[tokio::test]
    async fn registry_gate_excludes_unavailable_draining_and_disabled_agents()
    -> Result<(), ComputeError> {
        let placement_root =
            PathBuf::from(format!("/tmp/o3k-placement-registry-{}", Uuid::now_v7()));
        // The production composition keeps the compute store and the
        // placement ledger on one durable SQLite file (ASR-018 ordering).
        let database_path = PathBuf::from(format!(
            "/tmp/o3k-compute-registry-gate-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let raw_store = o3k_store::testkit::open_file(&database_path).await?;
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> =
            Arc::new(raw_store.clone());
        let placement = o3k_placement::PlacementLedger::open(&placement_root, placement_repository)
            .await
            .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        let inventory = || {
            std::collections::BTreeMap::from([
                (
                    o3k_placement::VCPU.to_owned(),
                    o3k_placement::Inventory {
                        total: 8,
                        reserved: 0,
                        allocation_ratio: 1.0,
                        used: 0,
                    },
                ),
                (
                    o3k_placement::MEMORY_MB.to_owned(),
                    o3k_placement::Inventory {
                        total: 8192,
                        reserved: 0,
                        allocation_ratio: 1.0,
                        used: 0,
                    },
                ),
                (
                    o3k_placement::DISK_GB.to_owned(),
                    o3k_placement::Inventory {
                        total: 100,
                        reserved: 0,
                        allocation_ratio: 1.0,
                        used: 0,
                    },
                ),
            ])
        };
        for agent in ["unavailable", "draining", "disabled", "enabled"] {
            placement
                .register_provider(agent, inventory())
                .await
                .map_err(|error| ComputeError::Scheduler(SchedulerError::Placement(error)))?;
        }

        let registry = FakeAgentRegistry::default();
        registry
            .upsert(agent_node_with_state(
                "unavailable",
                AgentAdministrativeState::Enabled,
                8,
                8192,
                100,
            ))
            .await;
        registry.set_unavailable("unavailable").await;
        registry
            .upsert(agent_node_with_state(
                "draining",
                AgentAdministrativeState::Draining,
                8,
                8192,
                100,
            ))
            .await;
        registry
            .upsert(agent_node_with_state(
                "disabled",
                AgentAdministrativeState::Disabled,
                8,
                8192,
                100,
            ))
            .await;
        registry
            .upsert(agent_node_with_state(
                "enabled",
                AgentAdministrativeState::Enabled,
                8,
                8192,
                100,
            ))
            .await;

        let service = ComputeService::new_for_test(
            Arc::new(raw_store) as Arc<dyn ComputeRepository>,
            Arc::new(FakeComputeProvider::new()),
        )
        .with_scheduler(Scheduler::new(placement.clone()))
        .with_agent_registry(Arc::new(registry));
        let server = service
            .create_server(
                "project-a",
                "registry-gated".to_owned(),
                "image-1".to_owned(),
                service.flavors()[0].id,
                vec!["network-1".to_owned()],
                "registry-gated-request".to_owned(),
            )
            .await?;
        let resource = service.store.get_resource(server.id.as_uuid()).await?;
        let request: CreateInstanceRequest =
            serde_json::from_str(&resource.desired_state).map_err(|_| ComputeError::Conflict)?;
        assert_eq!(request.placement_provider_id.as_deref(), Some("enabled"));

        let _ = std::fs::remove_dir_all(placement_root);
        Ok(())
    }

    #[tokio::test]
    async fn store_not_found_does_not_dispatch_provider_mutation() -> Result<(), ComputeError> {
        let database_path =
            std::env::temp_dir().join(format!("o3k-compute-notfound-{}.sqlite", Uuid::now_v7()));
        let _ = std::fs::remove_file(&database_path);
        let store: Arc<dyn ComputeRepository> =
            Arc::new(o3k_store::testkit::open_file(&database_path).await?);
        let provider = Arc::new(FakeComputeProvider::new());
        let service = ComputeService::new_for_test(store, provider.clone());

        let non_existent_id = Uuid::now_v7();
        assert!(matches!(
            service
                .delete_server("project-a", ServerId::from_uuid(non_existent_id))
                .await,
            Err(ComputeError::NotFound)
        ));
        assert!(matches!(
            service
                .inspect_server("project-a", ServerId::from_uuid(non_existent_id), "key-1")
                .await,
            Err(ComputeError::NotFound)
        ));
        assert_eq!(provider.instance_count(), 0);

        let _ = std::fs::remove_file(&database_path);
        Ok(())
    }

    /// Regression test: the inspect probe must use the durable project *ID* "eba29e2d-53de-461d-ae91-ede7402713cb",
    /// not the project *name* "admin" from the CLI/token context.
    ///
    /// The bootstrap token encodes:
    ///   "project": "admin"                  ← project name (display name only)
    ///   "project_id": "eba29e2d-53de-461d-ae91-ede7402713cb"   ← durable ID used by compute service
    ///
    /// Passing the project name instead of the project ID causes the compute service to return
    /// NotFound on every inspect call because `resource.project_id != project_id` at the
    /// project isolation guard inside `inspect_server`.
    #[tokio::test]
    async fn inspect_probe_requires_project_id_not_project_name()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path =
            std::env::temp_dir().join(format!("o3k-compute-projid-{}.sqlite", Uuid::now_v7()));
        let placement_path =
            std::env::temp_dir().join(format!("o3k-compute-projid-pl-{}", Uuid::now_v7()));
        let _ = std::fs::remove_file(&database_path);
        let _ = std::fs::remove_dir_all(&placement_path);
        // The production composition keeps the compute store and the
        // placement ledger on one durable SQLite file (ASR-018 ordering).
        let raw_store = o3k_store::testkit::open_file(&database_path).await?;
        let store: Arc<dyn ComputeRepository> = Arc::new(raw_store.clone());
        let provider = Arc::new(FakeComputeProvider::new());
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> = Arc::new(raw_store);
        let placement =
            o3k_placement::PlacementLedger::open(&placement_path, placement_repository).await?;
        placement
            .register_provider(
                "node-a",
                std::collections::BTreeMap::from([
                    (
                        o3k_placement::VCPU.to_owned(),
                        o3k_placement::Inventory {
                            total: 4,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::MEMORY_MB.to_owned(),
                        o3k_placement::Inventory {
                            total: 4096,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::DISK_GB.to_owned(),
                        o3k_placement::Inventory {
                            total: 100,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                ]),
            )
            .await?;
        let service = ComputeService::new_for_test(store, provider.clone())
            .with_scheduler(Scheduler::new(placement.clone()));

        // Create a server under the durable project ID used by TestLab.
        let server = service
            .create_server(
                "eba29e2d-53de-461d-ae91-ede7402713cb",
                "testlab-server".to_owned(),
                "cirros-image".to_owned(),
                Uuid::from_u128(1),
                vec!["net-1".to_owned()],
                "testlab-create-key".to_owned(),
            )
            .await?;

        // Passing the correct project ID ("eba29e2d-53de-461d-ae91-ede7402713cb") succeeds.
        let result = service
            .inspect_server(
                "eba29e2d-53de-461d-ae91-ede7402713cb",
                server.id,
                "testlab-inspect-key",
            )
            .await?;
        assert_eq!(
            result.state,
            o3k_provider::OperationState::Succeeded,
            "inspect with correct project ID must succeed"
        );

        // Passing the project *name* "admin" (as was hard-coded in the probe by mistake)
        // must return NotFound and must not dispatch to the provider.
        let calls_before = provider.instance_count();
        assert!(
            matches!(
                service
                    .inspect_server("admin", server.id, "wrong-project-name-key")
                    .await,
                Err(ComputeError::NotFound)
            ),
            "inspect with project name 'admin' instead of project ID must return NotFound"
        );
        assert_eq!(
            provider.instance_count(),
            calls_before,
            "wrong project ID must not dispatch a provider mutation"
        );

        let _ = std::fs::remove_file(&database_path);
        let _ = std::fs::remove_dir_all(&placement_path);
        Ok(())
    }

    /// Regression test: project isolation is preserved — a server created in
    /// "eba29e2d-53de-461d-ae91-ede7402713cb" is invisible to a caller using a different project ID.
    #[tokio::test]
    async fn inspect_probe_project_isolation_rejects_foreign_project()
    -> Result<(), Box<dyn std::error::Error>> {
        let database_path =
            std::env::temp_dir().join(format!("o3k-compute-isolation-{}.sqlite", Uuid::now_v7()));
        let placement_path =
            std::env::temp_dir().join(format!("o3k-compute-isolation-pl-{}", Uuid::now_v7()));
        let _ = std::fs::remove_file(&database_path);
        let _ = std::fs::remove_dir_all(&placement_path);
        // The production composition keeps the compute store and the
        // placement ledger on one durable SQLite file (ASR-018 ordering).
        let raw_store = o3k_store::testkit::open_file(&database_path).await?;
        let store: Arc<dyn ComputeRepository> = Arc::new(raw_store.clone());
        let provider = Arc::new(FakeComputeProvider::new());
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> = Arc::new(raw_store);
        let placement =
            o3k_placement::PlacementLedger::open(&placement_path, placement_repository).await?;
        placement
            .register_provider(
                "node-a",
                std::collections::BTreeMap::from([
                    (
                        o3k_placement::VCPU.to_owned(),
                        o3k_placement::Inventory {
                            total: 4,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::MEMORY_MB.to_owned(),
                        o3k_placement::Inventory {
                            total: 4096,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::DISK_GB.to_owned(),
                        o3k_placement::Inventory {
                            total: 100,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                ]),
            )
            .await?;
        let service = ComputeService::new_for_test(store, provider.clone())
            .with_scheduler(Scheduler::new(placement.clone()));

        let server = service
            .create_server(
                "eba29e2d-53de-461d-ae91-ede7402713cb",
                "isolation-server".to_owned(),
                "cirros-image".to_owned(),
                Uuid::from_u128(1),
                vec!["net-1".to_owned()],
                "isolation-create-key".to_owned(),
            )
            .await?;

        // A caller using a different project ID must not reach the server.
        let calls_before = provider.instance_count();
        assert!(
            matches!(
                service
                    .inspect_server("other-project", server.id, "isolation-inspect-key")
                    .await,
                Err(ComputeError::NotFound)
            ),
            "inspect from a foreign project must return NotFound"
        );
        assert_eq!(
            provider.instance_count(),
            calls_before,
            "foreign project inspect must not dispatch a provider mutation"
        );

        // The owning project can still inspect successfully.
        let owner_result = service
            .inspect_server(
                "eba29e2d-53de-461d-ae91-ede7402713cb",
                server.id,
                "isolation-owner-key",
            )
            .await?;
        assert_eq!(
            owner_result.state,
            o3k_provider::OperationState::Succeeded,
            "inspect from the owning project must succeed"
        );

        let _ = std::fs::remove_file(&database_path);
        let _ = std::fs::remove_dir_all(&placement_path);
        Ok(())
    }

    #[tokio::test]
    async fn attachment_reconciler_starts_and_shuts_down_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let service = service("reconcile").await?;
        let task = service.spawn_attachment_reconciler(1);
        // The reconciler is a bounded background task that periodically calls
        // AttachmentOrchestrator::reconcile. Prove it starts and can be aborted
        // cleanly; the convergence behavior itself is covered by the
        // attachment.rs restart tests.
        task.abort();
        let _ = task.await;
        Ok(())
    }

    fn test_compute_auth(project_id: &str, user_id: &str, role: &str) -> AuthContext {
        AuthContext::new(
            o3k_kernel::Principal::User(o3k_kernel::UserPrincipal::new(
                o3k_kernel::PrincipalId::new_unchecked(user_id),
                user_id,
                Some("default".to_string()),
            )),
            o3k_kernel::OwnershipScope::project(
                o3k_kernel::ScopeId::new_unchecked(project_id),
                Some(project_id.to_string()),
                Some("default".to_string()),
            ),
            vec![role.to_string()],
            1000,
            u64::MAX,
            uuid::Uuid::now_v7().to_string(),
            uuid::Uuid::now_v7().to_string(),
            None,
        )
    }

    #[tokio::test]
    async fn compute_service_authorization_enforcement() -> Result<(), Box<dyn std::error::Error>> {
        let service = service("compute-auth-test").await?;
        let member_auth = test_compute_auth("proj-a", "user-1", "member");
        let reader_auth = test_compute_auth("proj-a", "user-2", "reader");
        let other_auth = test_compute_auth("proj-b", "user-3", "member");

        // With standard authorizer, unauthorized action when empty authorizer is used
        let empty_service = service
            .clone()
            .with_authorizer(Arc::new(StaticAuthorizer::empty()));
        let empty_create = empty_service
            .create_flavor_for_auth(&reader_auth, "custom-flavor".to_owned(), 2, 2048, 10)
            .await;
        assert!(matches!(empty_create, Err(ComputeError::Unauthorized)));

        // Member can list flavors with standard authorizer
        let flavors = service.flavors_for_auth(&member_auth).await?;
        assert!(!flavors.is_empty());

        // Member can import a keypair
        let kp = service
            .create_keypair_for_auth(
                &member_auth,
                "my-key".to_owned(),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBJuQvak7YBzsbN71EyvJnDK8pODWM1Ox/3wO3tT8Adj o3k-test".to_owned(),
            )
            .await?;
        assert_eq!(kp.name, "my-key");

        // Member can list keypairs
        let kps = service.list_keypairs_for_auth(&member_auth).await?;
        assert_eq!(kps.len(), 1);

        // Foreign project cannot read or delete the keypair
        let foreign_get = service.show_keypair_for_auth(&other_auth, "my-key").await;
        assert!(matches!(foreign_get, Err(ComputeError::NotFound)));

        let foreign_del = service.delete_keypair_for_auth(&other_auth, "my-key").await;
        assert!(matches!(foreign_del, Err(ComputeError::NotFound)));

        // Owner can read and delete keypair
        let owner_kp = service
            .show_keypair_for_auth(&member_auth, "my-key")
            .await?;
        assert_eq!(owner_kp.name, "my-key");
        service
            .delete_keypair_for_auth(&member_auth, "my-key")
            .await?;

        Ok(())
    }

    #[tokio::test]
    async fn flavor_management_requires_tenant_admin_and_bootstrap_catalog_is_explicit()
    -> Result<(), Box<dyn std::error::Error>> {
        let service = service("flavor-roles").await?;
        let reader_auth = test_compute_auth("proj-a", "user-reader", "reader");
        let member_auth = test_compute_auth("proj-a", "user-member", "member");
        let admin_auth = test_compute_auth("proj-a", "user-admin", "admin");

        assert!(!service.flavors_for_auth(&reader_auth).await?.is_empty());
        assert!(!service.flavors_for_auth(&member_auth).await?.is_empty());

        for auth in [&reader_auth, &member_auth] {
            assert!(matches!(
                service
                    .create_flavor_for_auth(auth, "member-flavor".to_owned(), 1, 512, 5)
                    .await,
                Err(ComputeError::Unauthorized)
            ));
        }
        let created = service
            .create_flavor_for_auth(&admin_auth, "admin-flavor".to_owned(), 1, 512, 5)
            .await?;
        assert_eq!(created.name, "admin-flavor");
        for auth in [&reader_auth, &member_auth] {
            assert!(matches!(
                service.delete_flavor_for_auth(auth, created.id).await,
                Err(ComputeError::Unauthorized)
            ));
        }
        // Missing/foreign resource still conceals existence as NotFound after
        // the caller's role requirement is satisfied.
        assert!(matches!(
            service
                .delete_flavor_for_auth(&admin_auth, Uuid::from_u128(99))
                .await,
            Err(ComputeError::NotFound)
        ));
        assert!(matches!(
            service
                .flavor_for_auth(&reader_auth, Uuid::from_u128(99))
                .await,
            Err(ComputeError::NotFound)
        ));
        service
            .delete_flavor_for_auth(&admin_auth, created.id)
            .await?;

        let path = PathBuf::from(format!(
            "/tmp/o3k-compute-production-flavors-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store = Arc::new(o3k_store::testkit::open_file(&path).await?);
        let production = ComputeService::new(
            store,
            Arc::new(FakeComputeProvider::new()),
            Arc::new(o3k_kernel::MemoryAuditSink::new()),
        );
        assert!(
            production.flavors().is_empty(),
            "production ComputeService::new must not synthesize TestLab flavors"
        );
        let explicit = production.with_bootstrap_flavors(testlab_bootstrap_flavors());
        assert_eq!(explicit.flavors().len(), 2);
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    #[tokio::test]
    async fn canonical_native_create_replays_one_compute_operation()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_store::DurableStore;
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let provider = Arc::new(FakeComputeProvider::default());
        let service = ComputeService::new_for_test(store.clone(), provider.clone());
        let auth = test_compute_auth("project-a", "user-a", "member");
        let input = ServerCreateInput {
            user_id: "user-a".into(),
            project_id: "project-a".into(),
            name: "native".into(),
            image_id: "image-a".into(),
            flavor_id: Uuid::from_u128(1),
            network_ids: vec!["network-a".into()],
            key_name: None,
            config_drive: None,
            idempotency_key: "create-A".into(),
        };
        let context = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "CreateServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "create-A".into(),
            serde_json::json!({"spec":{"name":"native","image_id":"image-a","flavor_id":Uuid::from_u128(1),"network_ids":["network-a"]}}),
        )?;
        let first = service
            .create_server_for_auth_canonical(&auth, input.clone(), context.clone())
            .await?;
        let replay = service
            .create_server_for_auth_canonical(&auth, input, context)
            .await?;
        assert_eq!(first.operation_id, replay.operation_id);
        assert_eq!(first.resource.id, replay.resource.id);
        assert_eq!(
            store
                .list_resources("project-a", "compute_instance")
                .await?
                .len(),
            1
        );
        let public = o3k_kernel::Operation::try_from(
            store.get_canonical_operation(first.operation_id).await?,
        )?;
        assert_eq!(public.action.to_string(), "compute:CreateServer");
        if matches!(
            public.state,
            o3k_kernel::OperationState::Succeeded | o3k_kernel::OperationState::Failed
        ) {
            assert!(public.finished_at.is_some());
        }
        assert_eq!(
            public.resource_id.as_ref().map(ToString::to_string),
            Some(first.resource.id.to_string())
        );
        assert_eq!(provider.instance_count(), 1);
        let delete_context = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "DeleteServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "delete-A".into(),
            serde_json::json!({"resource_id":first.resource.id.to_string()}),
        )?;
        let deleted = service
            .delete_server_for_auth_canonical(&auth, first.resource.id, delete_context.clone())
            .await?;
        let delete_replay = service
            .delete_server_for_auth_canonical(&auth, first.resource.id, delete_context)
            .await?;
        assert_eq!(deleted.operation_id, delete_replay.operation_id);
        let public_delete = o3k_kernel::Operation::try_from(
            store.get_canonical_operation(deleted.operation_id).await?,
        )?;
        assert_eq!(public_delete.action.to_string(), "compute:DeleteServer");
        Ok(())
    }

    #[tokio::test]
    async fn canonical_native_create_replay_preserves_in_flight_and_failed_operations()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_provider::FailureInjection;

        let auth = test_compute_auth("project-a", "user-a", "member");
        let input = ServerCreateInput {
            user_id: "user-a".into(),
            project_id: "project-a".into(),
            name: "native-in-flight".into(),
            image_id: "image-a".into(),
            flavor_id: Uuid::from_u128(1),
            network_ids: vec!["network-a".into()],
            key_name: None,
            config_drive: None,
            idempotency_key: "create-in-flight".into(),
        };
        let context = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "CreateServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "create-in-flight".into(),
            serde_json::json!({"spec":{"name":"native-in-flight","image_id":"image-a","flavor_id":Uuid::from_u128(1),"network_ids":["network-a"]}}),
        )?;
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let provider = Arc::new(FakeComputeProvider::default());
        provider.set_failure(FailureInjection::PartialCompletion)?;
        let service = ComputeService::new_for_test(store, provider.clone());
        let first = service
            .create_server_for_auth_canonical(&auth, input.clone(), context.clone())
            .await?;
        assert_eq!(first.operation_state, o3k_store::OperationState::Running);
        let replay = service
            .create_server_for_auth_canonical(&auth, input, context)
            .await?;
        assert_eq!(replay.operation_id, first.operation_id);
        assert_eq!(replay.resource.id, first.resource.id);
        assert_eq!(replay.operation_state, o3k_store::OperationState::Running);
        assert_eq!(provider.instance_count(), 1);

        let failed_store = Arc::new(o3k_store::testkit::open_memory().await?);
        let failed_provider = Arc::new(FakeComputeProvider::default());
        failed_provider.set_failure(FailureInjection::Terminal)?;
        let failed_service = ComputeService::new_for_test(failed_store, failed_provider.clone());
        let failed_input = ServerCreateInput {
            user_id: "user-a".into(),
            project_id: "project-a".into(),
            name: "native-failed".into(),
            image_id: "image-a".into(),
            flavor_id: Uuid::from_u128(1),
            network_ids: vec!["network-a".into()],
            key_name: None,
            config_drive: None,
            idempotency_key: "create-failed".into(),
        };
        let failed_context = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "CreateServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "create-failed".into(),
            serde_json::json!({"spec":{"name":"native-failed","image_id":"image-a","flavor_id":Uuid::from_u128(1),"network_ids":["network-a"]}}),
        )?;
        let first_failure = failed_service
            .create_server_for_auth_canonical(&auth, failed_input.clone(), failed_context.clone())
            .await;
        assert!(matches!(first_failure, Err(ComputeError::Conflict)));
        let failed_replay = failed_service
            .create_server_for_auth_canonical(&auth, failed_input, failed_context)
            .await?;
        assert_eq!(
            failed_replay.operation_state,
            o3k_store::OperationState::Failed
        );
        assert_eq!(failed_provider.instance_count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn canonical_native_create_delete_same_key_no_revive()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_store::DurableStore;
        // CANONICAL INVARIANT: a deleted resource must NOT be revived into a
        // new lifecycle when the SAME canonical Idempotency-Key is reused.
        // The original key represents the original accepted mutation; the
        // caller must use a NEW key to create a subsequent lifecycle.
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let provider = Arc::new(FakeComputeProvider::default());
        let service = ComputeService::new_for_test(store.clone(), provider.clone());
        let auth = test_compute_auth("project-a", "user-a", "member");
        let input = ServerCreateInput {
            user_id: "user-a".into(),
            project_id: "project-a".into(),
            name: "same-key".into(),
            image_id: "image-a".into(),
            flavor_id: Uuid::from_u128(1),
            network_ids: vec!["network-a".into()],
            key_name: None,
            config_drive: None,
            idempotency_key: "create-A".into(),
        };
        let create_ctx = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "CreateServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "create-A".into(),
            serde_json::json!({"spec":{"name":"same-key","image_id":"image-a","flavor_id":Uuid::from_u128(1),"network_ids":["network-a"]}}),
        )?;
        // 1. Create the server
        let created = service
            .create_server_for_auth_canonical(&auth, input.clone(), create_ctx.clone())
            .await?;
        assert_eq!(provider.instance_count(), 1);
        // 2. Delete the server
        let delete_ctx = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "DeleteServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "delete-A".into(),
            serde_json::json!({"resource_id":created.resource.id.to_string()}),
        )?;
        service
            .delete_server_for_auth_canonical(&auth, created.resource.id, delete_ctx)
            .await?;
        assert_eq!(provider.instance_count(), 0);
        // 3. Retry create with SAME key — must fail closed (the original key
        //    represents the original accepted mutation; recreating requires a
        //    new Idempotency-Key).
        let retry = service
            .create_server_for_auth_canonical(&auth, input, create_ctx)
            .await;
        assert!(
            matches!(
                retry,
                Err(ComputeError::Conflict) | Err(ComputeError::NotFound)
            ),
            "retry with same key after delete must fail closed, got {:?}",
            retry
        );
        // 4. No duplicate provider mutation occurred
        assert_eq!(provider.instance_count(), 0);
        // 5. No second resource was created
        let resources = store
            .list_resources("project-a", "compute_instance")
            .await?;
        assert_eq!(resources.len(), 1, "only the original tombstone must exist");
        Ok(())
    }

    #[tokio::test]
    async fn canonical_native_create_delete_new_key_creates()
    -> Result<(), Box<dyn std::error::Error>> {
        // CANONICAL INVARIANT: a NEW Idempotency-Key after delete creates the
        // next lifecycle correctly.
        use o3k_store::DurableStore;
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let provider = Arc::new(FakeComputeProvider::default());
        let service = ComputeService::new_for_test(store.clone(), provider.clone());
        let auth = test_compute_auth("project-a", "user-a", "member");
        let input_a = ServerCreateInput {
            user_id: "user-a".into(),
            project_id: "project-a".into(),
            name: "first-srv".into(),
            image_id: "image-a".into(),
            flavor_id: Uuid::from_u128(1),
            network_ids: vec!["network-a".into()],
            key_name: None,
            config_drive: None,
            idempotency_key: "create-A".into(),
        };
        let ctx_a = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "CreateServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "create-A".into(),
            serde_json::json!({"spec":{"name":"first-srv","image_id":"image-a","flavor_id":Uuid::from_u128(1),"network_ids":["network-a"]}}),
        )?;
        // 1. Create first server
        let first = service
            .create_server_for_auth_canonical(&auth, input_a, ctx_a)
            .await?;
        assert_eq!(provider.instance_count(), 1);
        // 2. Delete it
        let del_ctx = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "DeleteServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "delete-A".into(),
            serde_json::json!({"resource_id":first.resource.id.to_string()}),
        )?;
        service
            .delete_server_for_auth_canonical(&auth, first.resource.id, del_ctx)
            .await?;
        assert_eq!(provider.instance_count(), 0);
        // 3. Create second server with NEW key and a different deterministic
        //    server_id (derived from the new idempotency key).
        let input_b = ServerCreateInput {
            user_id: "user-a".into(),
            project_id: "project-a".into(),
            name: "second-srv".into(),
            image_id: "image-a".into(),
            flavor_id: Uuid::from_u128(1),
            network_ids: vec!["network-a".into()],
            key_name: None,
            config_drive: None,
            idempotency_key: "create-B".into(),
        };
        let ctx_b = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "CreateServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "create-B".into(),
            serde_json::json!({"spec":{"name":"second-srv","image_id":"image-a","flavor_id":Uuid::from_u128(1),"network_ids":["network-a"]}}),
        )?;
        let second = service
            .create_server_for_auth_canonical(&auth, input_b, ctx_b)
            .await?;
        assert!(
            second.resource.id != first.resource.id,
            "new key must produce a different server_id"
        );
        assert_eq!(provider.instance_count(), 1);
        // 4. Verify two resource rows exist (one tombstone, one active)
        let resources = store
            .list_resources("project-a", "compute_instance")
            .await?;
        assert_eq!(resources.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn canonical_native_create_context_actor_mismatch_rejected()
    -> Result<(), Box<dyn std::error::Error>> {
        // CANONICAL INVARIANT: a context with mismatched actor is rejected.
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let provider = Arc::new(FakeComputeProvider::default());
        let service = ComputeService::new_for_test(store.clone(), provider.clone());
        let auth = test_compute_auth("project-a", "user-a", "member");
        let input = ServerCreateInput {
            user_id: "user-a".into(),
            project_id: "project-a".into(),
            name: "mismatch".into(),
            image_id: "image-a".into(),
            flavor_id: Uuid::from_u128(1),
            network_ids: vec!["network-a".into()],
            key_name: None,
            config_drive: None,
            idempotency_key: "create-A".into(),
        };
        // Context with a DIFFERENT actor than the auth principal
        let bad_actor = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "CreateServer")?,
            "user-evil".into(),
            auth.effective_scope().clone(),
            None,
            "create-A".into(),
            serde_json::json!({"spec":{"name":"mismatch","image_id":"image-a","flavor_id":Uuid::from_u128(1),"network_ids":["network-a"]}}),
        )?;
        let result = service
            .create_server_for_auth_canonical(&auth, input.clone(), bad_actor)
            .await;
        assert!(
            matches!(result, Err(ComputeError::Unauthorized)),
            "mismatched actor must be Unauthorized, got {:?}",
            result
        );
        let bad_scope_ctx = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "CreateServer")?,
            "user-a".into(),
            o3k_kernel::OwnershipScope::project(
                o3k_kernel::ScopeId::new_unchecked("different-project"),
                None,
                None,
            ),
            None,
            "create-A".into(),
            serde_json::json!({"spec":{"name":"mismatch","image_id":"image-a","flavor_id":Uuid::from_u128(1),"network_ids":["network-a"]}}),
        )?;
        let result2 = service
            .create_server_for_auth_canonical(&auth, input, bad_scope_ctx)
            .await;
        assert!(
            matches!(result2, Err(ComputeError::Unauthorized)),
            "mismatched scope must be Unauthorized, got {:?}",
            result2
        );
        Ok(())
    }

    #[tokio::test]
    async fn canonical_native_delete_returns_state_not_conflict()
    -> Result<(), Box<dyn std::error::Error>> {
        // CANONICAL INVARIANT: a canonical delete returns the actual operation
        // state rather than unconditionally converting non-terminal to
        // Conflict, enabling the native API to produce a real 202.
        //
        // This test uses a fake provider that returns a non-terminal state
        // (Accepted), proving the first async delete request returns the
        // non-terminal state instead of ComputeError::Conflict.
        use o3k_provider::FailureInjection;
        use o3k_store::DurableStore;
        let fake = Arc::new(FakeComputeProvider::new());
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let service = ComputeService::new_for_test(store.clone(), fake.clone());
        let auth = test_compute_auth("project-a", "user-a", "member");
        let input = ServerCreateInput {
            user_id: "user-a".into(),
            project_id: "project-a".into(),
            name: "async-delete".into(),
            image_id: "image-a".into(),
            flavor_id: Uuid::from_u128(1),
            network_ids: vec!["network-a".into()],
            key_name: None,
            config_drive: None,
            idempotency_key: "create-A".into(),
        };
        let create_ctx = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "CreateServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "create-A".into(),
            serde_json::json!({"spec":{"name":"async-delete","image_id":"image-a","flavor_id":Uuid::from_u128(1),"network_ids":["network-a"]}}),
        )?;
        // 1. Create server normally (no failure injection)
        let created = service
            .create_server_for_auth_canonical(&auth, input, create_ctx)
            .await?;
        // 2. Set provider to Timeout so delete stays non-terminal on first pass
        fake.set_failure(FailureInjection::Timeout)?;
        let delete_ctx = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "DeleteServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "delete-A".into(),
            serde_json::json!({"resource_id":created.resource.id.to_string()}),
        )?;
        let delete_receipt = service
            .delete_server_for_auth_canonical(&auth, created.resource.id, delete_ctx)
            .await?;
        // The delete must return a non-terminal state (UnknownOutcome — the
        // provider timed out) instead of erroring with Conflict.
        assert_eq!(
            delete_receipt.operation_state,
            o3k_store::OperationState::UnknownOutcome,
            "delete with timing-out provider must be UnknownOutcome"
        );
        // 4. GET /operations/O returns the canonical operation
        let public_op = o3k_kernel::Operation::try_from(
            store
                .get_canonical_operation(delete_receipt.operation_id)
                .await?,
        )?;
        assert_eq!(public_op.action.to_string(), "compute:DeleteServer");
        assert_eq!(
            public_op.resource_id.as_ref().map(ToString::to_string),
            Some(created.resource.id.to_string())
        );
        assert_eq!(
            public_op.state,
            o3k_kernel::OperationState::from(delete_receipt.operation_state)
        );
        // 5. Replay returns the SAME operation
        let delete_ctx2 = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "DeleteServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "delete-A".into(),
            serde_json::json!({"resource_id":created.resource.id.to_string()}),
        )?;
        let replay = service
            .delete_server_for_auth_canonical(&auth, created.resource.id, delete_ctx2)
            .await?;
        assert_eq!(
            replay.operation_id, delete_receipt.operation_id,
            "replay must return same operation_id"
        );
        // 6. Clear failure and let delete converge
        fake.set_failure(FailureInjection::None)?;
        // Drive convergence
        let _ = service
            .journal
            .reconcile_lifecycle_once(delete_receipt.operation_id)
            .await;
        Ok(())
    }

    #[tokio::test]
    async fn canonical_native_create_action_mismatch_rejected()
    -> Result<(), Box<dyn std::error::Error>> {
        // CANONICAL INVARIANT: create_server_for_auth_canonical requires
        // context.action == compute:CreateServer; a different action returns
        // InvalidRequest.
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let provider = Arc::new(FakeComputeProvider::default());
        let service = ComputeService::new_for_test(store.clone(), provider.clone());
        let auth = test_compute_auth("project-a", "user-a", "member");
        let input = ServerCreateInput {
            user_id: "user-a".into(),
            project_id: "project-a".into(),
            name: "action-test".into(),
            image_id: "image-a".into(),
            flavor_id: Uuid::from_u128(1),
            network_ids: vec!["network-a".into()],
            key_name: None,
            config_drive: None,
            idempotency_key: "create-A".into(),
        };
        // Context with DeleteServer action on a create call
        let bad_action = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "DeleteServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "create-A".into(),
            serde_json::json!({"spec":{"name":"action-test","image_id":"image-a","flavor_id":Uuid::from_u128(1),"network_ids":["network-a"]}}),
        )?;
        let result = service
            .create_server_for_auth_canonical(&auth, input, bad_action)
            .await;
        assert!(
            matches!(result, Err(ComputeError::InvalidRequest)),
            "action mismatch must be InvalidRequest, got {:?}",
            result
        );
        Ok(())
    }

    #[tokio::test]
    async fn canonical_native_delete_action_mismatch_rejected()
    -> Result<(), Box<dyn std::error::Error>> {
        // CANONICAL INVARIANT: delete_server_for_auth_canonical requires
        // context.action == compute:DeleteServer; a different action returns
        // InvalidRequest.
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let provider = Arc::new(FakeComputeProvider::default());
        let service = ComputeService::new_for_test(store.clone(), provider.clone());
        let auth = test_compute_auth("project-a", "user-a", "member");
        // First create a server so we have something to pass to delete
        let input = ServerCreateInput {
            user_id: "user-a".into(),
            project_id: "project-a".into(),
            name: "del-action".into(),
            image_id: "image-a".into(),
            flavor_id: Uuid::from_u128(1),
            network_ids: vec!["network-a".into()],
            key_name: None,
            config_drive: None,
            idempotency_key: "create-A".into(),
        };
        let create_ctx = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "CreateServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "create-A".into(),
            serde_json::json!({"spec":{"name":"del-action","image_id":"image-a","flavor_id":Uuid::from_u128(1),"network_ids":["network-a"]}}),
        )?;
        let created = service
            .create_server_for_auth_canonical(&auth, input, create_ctx)
            .await?;
        // Context with CreateServer action on a delete call
        let bad_action = o3k_reconciler::CanonicalMutationContext::new(
            ActionId::new("compute", "CreateServer")?,
            "user-a".into(),
            auth.effective_scope().clone(),
            None,
            "delete-A".into(),
            serde_json::json!({"resource_id":created.resource.id.to_string()}),
        )?;
        let result = service
            .delete_server_for_auth_canonical(&auth, created.resource.id, bad_action)
            .await;
        assert!(
            matches!(result, Err(ComputeError::InvalidRequest)),
            "action mismatch must be InvalidRequest, got {:?}",
            result
        );
        Ok(())
    }

    #[tokio::test]
    async fn canonical_operation_attempt_synchronization() -> Result<(), Box<dyn std::error::Error>>
    {
        use o3k_store::DurableStore;
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let resource_id = Uuid::now_v7();
        let operation_id = Uuid::now_v7();
        // Insert a resource first
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: resource_id,
                kind: "compute:server".into(),
                project_id: "project-a".into(),
                generation: 1,
                observed_generation: 0,
                desired_state: "active".into(),
                observed_state: "active".into(),
                provider_id: None,
            })
            .await?;
        // Create canonical operation via the store
        let operation = o3k_store::OperationRecord {
            id: operation_id,
            resource_id,
            kind: "lifecycle:create".into(),
            state: o3k_store::OperationState::Pending,
            provider_operation_id: None,
            error_category: None,
            error_message: None,
        };
        let canonical = o3k_store::CanonicalOperationRecord {
            id: operation_id,
            service: "compute".into(),
            action: "compute:CreateServer".into(),
            actor: "user-a".into(),
            owner_scope: "project-a".into(),
            resource_type: "compute:server".into(),
            resource_id: Some(resource_id.to_string()),
            state: o3k_store::OperationState::Pending,
            attempt: 0,
            created_at: "2026-01-01T00:00:00Z".into(),
            started_at: None,
            finished_at: None,
            error: None,
            request_id: Some("req".into()),
        };
        let request = o3k_store::IdempotencyReservationRequest::from_semantics(
            "project-a",
            "compute:CreateServer",
            "attempt-sync-key",
            "compute:server",
            None,
            &serde_json::json!({"name":"sync"}),
            operation_id,
        )?;
        store
            .create_or_replay_canonical_idempotent_operation(&operation, &canonical, &request)
            .await?;

        // Verify initial attempt = 0
        let meta = store.get_canonical_operation(operation_id).await?;
        assert_eq!(meta.attempt, 0, "initial canonical attempt must be 0");

        // First increment
        let retry = store.increment_operation_retry(operation_id).await?;
        assert_eq!(retry, 1, "first retry count must be 1");
        let meta = store.get_canonical_operation(operation_id).await?;
        assert_eq!(
            meta.attempt, 1,
            "canonical attempt must be 1 after first increment"
        );

        // Second increment
        let retry2 = store.increment_operation_retry(operation_id).await?;
        assert_eq!(retry2, 2, "second retry count must be 2");
        let meta2 = store.get_canonical_operation(operation_id).await?;
        assert_eq!(
            meta2.attempt, 2,
            "canonical attempt must be 2 after second increment"
        );

        Ok(())
    }

    #[tokio::test]
    async fn legacy_operation_retry_no_canonical_metadata() -> Result<(), Box<dyn std::error::Error>>
    {
        use o3k_store::DurableStore;
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let resource_id = Uuid::now_v7();
        let operation_id = Uuid::now_v7();
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: resource_id,
                kind: "compute_instance".into(),
                project_id: "project-a".into(),
                generation: 1,
                observed_generation: 0,
                desired_state: "active".into(),
                observed_state: "active".into(),
                provider_id: None,
            })
            .await?;
        store
            .insert_operation(&o3k_store::OperationRecord {
                id: operation_id,
                resource_id,
                kind: "lifecycle:create".into(),
                state: o3k_store::OperationState::Pending,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            })
            .await?;
        // Legacy operation — no canonical_operation_metadata exists

        let retry = store.increment_operation_retry(operation_id).await?;
        assert_eq!(retry, 1, "legacy retry must still work");

        // No canonical metadata should exist
        assert!(
            matches!(
                store.get_canonical_operation(operation_id).await,
                Err(o3k_store::StoreError::OperationNotFound)
            ),
            "legacy operation must not have canonical metadata fabricated"
        );

        Ok(())
    }

    #[tokio::test]
    async fn compute_quota_enforcement_and_isolation() -> Result<(), Box<dyn std::error::Error>> {
        use o3k_store::QuotaRepository;

        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let provider = Arc::new(FakeComputeProvider::default());
        let service = ComputeService::new_for_test(store.clone(), provider.clone());

        let scope_a = OwnershipScope::project(ScopeId::new_unchecked("proj-a"), None, None);

        // Limit proj-a to 1 server
        store
            .set_limit(
                &scope_a,
                &LimitKey::compute_servers(),
                LimitValue::Maximum(1),
            )
            .await?;

        let auth_a = test_compute_auth("proj-a", "user-1", "member");
        let auth_b = test_compute_auth("proj-b", "user-2", "member");

        let flavors = service.flavors_for_auth(&auth_a).await?;
        let flavor_id = flavors[0].id;

        // 1. First server for proj-a succeeds
        let server1 = service
            .create_server_for_auth(
                &auth_a,
                ServerCreateInput {
                    user_id: "user-1".to_owned(),
                    project_id: "proj-a".to_owned(),
                    name: "srv-1".to_owned(),
                    image_id: "img-1".to_owned(),
                    flavor_id,
                    network_ids: vec!["net-1".to_owned()],
                    key_name: None,
                    config_drive: None,
                    idempotency_key: "idem-1".to_owned(),
                },
            )
            .await?;
        assert_eq!(server1.name, "srv-1");

        // 2. Second server for proj-a fails with QuotaExceeded
        let res2 = service
            .create_server_for_auth(
                &auth_a,
                ServerCreateInput {
                    user_id: "user-1".to_owned(),
                    project_id: "proj-a".to_owned(),
                    name: "srv-2".to_owned(),
                    image_id: "img-1".to_owned(),
                    flavor_id,
                    network_ids: vec!["net-1".to_owned()],
                    key_name: None,
                    config_drive: None,
                    idempotency_key: "idem-2".to_owned(),
                },
            )
            .await;
        assert!(matches!(res2, Err(ComputeError::QuotaExceeded { .. })));

        // 3. Proj-b can create server because its quota is Unlimited (tenant isolation)
        let server_b = service
            .create_server_for_auth(
                &auth_b,
                ServerCreateInput {
                    user_id: "user-2".to_owned(),
                    project_id: "proj-b".to_owned(),
                    name: "srv-b1".to_owned(),
                    image_id: "img-1".to_owned(),
                    flavor_id,
                    network_ids: vec!["net-1".to_owned()],
                    key_name: None,
                    config_drive: None,
                    idempotency_key: "idem-b1".to_owned(),
                },
            )
            .await?;
        assert_eq!(server_b.name, "srv-b1");

        // 4. Deleting server1 frees quota for proj-a
        service.delete_server_for_auth(&auth_a, server1.id).await?;

        // Now srv-2 can be created
        let server2 = service
            .create_server_for_auth(
                &auth_a,
                ServerCreateInput {
                    user_id: "user-1".to_owned(),
                    project_id: "proj-a".to_owned(),
                    name: "srv-2".to_owned(),
                    image_id: "img-1".to_owned(),
                    flavor_id,
                    network_ids: vec!["net-1".to_owned()],
                    key_name: None,
                    config_drive: None,
                    idempotency_key: "idem-2".to_owned(),
                },
            )
            .await?;
        assert_eq!(server2.name, "srv-2");

        Ok(())
    }

    #[tokio::test]
    async fn compute_unknown_outcome_retains_quota_until_convergence()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_provider::FailureInjection;

        let fake = Arc::new(FakeComputeProvider::new());
        fake.set_failure(FailureInjection::Timeout)?;
        let (service, store, _placement, request, provider_operation_id, _instance_id) =
            unknown_outcome_create_fixture("quota-unknown", fake.clone()).await?;

        let scope_a = OwnershipScope::project(ScopeId::new_unchecked("project-a"), None, None);
        let auth_a = test_compute_auth("project-a", "user-1", "member");

        // Limit project-a to 1 server
        store
            .set_limit(
                &scope_a,
                &LimitKey::compute_servers(),
                LimitValue::Maximum(1),
            )
            .await?;

        let flavors = service.flavors_for_auth(&auth_a).await?;
        let flavor_id = flavors[0].id;

        // 1. While server 1 is in UnknownOutcome, attempt to create server 2 is denied (QuotaExceeded)
        let create_2_res = service
            .create_server_for_auth(
                &auth_a,
                ServerCreateInput {
                    user_id: "user-1".to_owned(),
                    project_id: "project-a".to_owned(),
                    name: "srv-unk-2".to_owned(),
                    image_id: "image-1".to_owned(),
                    flavor_id,
                    network_ids: vec!["port-1".to_owned()],
                    key_name: None,
                    config_drive: None,
                    idempotency_key: "idem-unk-2".to_owned(),
                },
            )
            .await;
        assert!(matches!(
            create_2_res,
            Err(ComputeError::QuotaExceeded { .. })
        ));

        // 2. Provider clears failure, convergence drives server 1 to active
        fake.set_operation_provider_resource_id(provider_operation_id, Some(_instance_id))?;
        fake.set_failure(FailureInjection::None)?;

        let server = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(server.state, ServerState::Active);

        // 3. Delete server 1 releases quota
        service
            .delete_server_for_auth(&auth_a, ServerId::from_uuid(request.o3k_server_id))
            .await?;

        let usage = store
            .get_usage(&scope_a, &LimitKey::compute_servers())
            .await?;
        assert_eq!(
            usage.total_consumed(),
            Some(0),
            "expected total consumed to be 0 after delete, got in_use={} reserved={}",
            usage.in_use,
            usage.reserved
        );

        // 4. Now server 2 creation succeeds
        let server2 = service
            .create_server_for_auth(
                &auth_a,
                ServerCreateInput {
                    user_id: "user-1".to_owned(),
                    project_id: "project-a".to_owned(),
                    name: "srv-unk-2".to_owned(),
                    image_id: "image-1".to_owned(),
                    flavor_id,
                    network_ids: vec!["port-1".to_owned()],
                    key_name: None,
                    config_drive: None,
                    idempotency_key: "idem-unk-2".to_owned(),
                },
            )
            .await?;
        assert_eq!(server2.name, "srv-unk-2");

        Ok(())
    }

    #[tokio::test]
    async fn compute_quota_denial_records_audit_event() -> Result<(), Box<dyn std::error::Error>> {
        use o3k_kernel::audit::MemoryAuditSink;
        use o3k_store::QuotaRepository;

        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let provider = Arc::new(FakeComputeProvider::new());
        let audit_sink = Arc::new(MemoryAuditSink::new());
        let service = ComputeService::new_for_test(store.clone(), provider.clone())
            .with_required_audit_publisher(audit_sink.clone());

        let scope = OwnershipScope::project(ScopeId::new_unchecked("proj-audit"), None, None);
        let auth = test_compute_auth("proj-audit", "user-audit", "member");

        // Set limit to 0 servers (deny all creates)
        store
            .set_limit(&scope, &LimitKey::compute_servers(), LimitValue::Maximum(0))
            .await?;

        let flavors = service.flavors_for_auth(&auth).await?;
        let flavor_id = flavors[0].id;

        let res = service
            .create_server_for_auth(
                &auth,
                ServerCreateInput {
                    user_id: "user-audit".to_owned(),
                    project_id: "proj-audit".to_owned(),
                    name: "srv-denied".to_owned(),
                    image_id: "img-1".to_owned(),
                    flavor_id,
                    network_ids: vec!["net-1".to_owned()],
                    key_name: None,
                    config_drive: None,
                    idempotency_key: "idem-audit".to_owned(),
                },
            )
            .await;
        assert!(matches!(res, Err(ComputeError::QuotaExceeded { .. })));

        // Audit event was recorded with Failed outcome
        let events = audit_sink.events();
        assert!(!events.is_empty(), "expected audit event to be recorded");
        let last_event = events.last().unwrap_or_else(|| &events[0]);
        assert_eq!(last_event.outcome, o3k_kernel::audit::AuditOutcome::Failed);
        assert!(
            last_event
                .reason_category
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("quota exceeded"),
            "audit event reason should contain quota exceeded"
        );

        Ok(())
    }

    #[tokio::test]
    async fn real_finite_server_quota_full_scenario_acceptance()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_kernel::audit::MemoryAuditSink;
        use o3k_provider::InstanceAction;

        let database_path = PathBuf::from(format!(
            "/tmp/o3k-quota-acceptance-{}.sqlite",
            std::process::id()
        ));
        let placement_path = PathBuf::from(format!(
            "/tmp/o3k-quota-acceptance-placement-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&database_path);
        let _ = std::fs::remove_dir_all(&placement_path);

        let raw_store = o3k_store::testkit::open_file(&database_path).await?;
        let store: Arc<dyn ComputeRepository> = Arc::new(raw_store.clone());
        let placement_repository: Arc<dyn o3k_store::PlacementRepository> = Arc::new(raw_store);
        let placement =
            o3k_placement::PlacementLedger::open(&placement_path, placement_repository).await?;
        placement
            .register_provider(
                "node-quota",
                std::collections::BTreeMap::from([
                    (
                        o3k_placement::VCPU.to_owned(),
                        o3k_placement::Inventory {
                            total: 16,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::MEMORY_MB.to_owned(),
                        o3k_placement::Inventory {
                            total: 16384,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                    (
                        o3k_placement::DISK_GB.to_owned(),
                        o3k_placement::Inventory {
                            total: 500,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    ),
                ]),
            )
            .await?;

        let provider = Arc::new(FakeComputeProvider::new());
        let audit_sink = Arc::new(MemoryAuditSink::new());
        let service = ComputeService::new_for_test(store.clone(), provider.clone())
            .with_scheduler(Scheduler::new(placement.clone()))
            .with_required_audit_publisher(audit_sink.clone());

        let scope = OwnershipScope::project(ScopeId::new_unchecked("proj-finite"), None, None);
        let auth = test_compute_auth("proj-finite", "user-finite", "member");

        // 1. Configure finite server quota: compute:servers = 1
        store
            .set_limit(&scope, &LimitKey::compute_servers(), LimitValue::Maximum(1))
            .await?;

        let flavors = service.flavors_for_auth(&auth).await?;
        let flavor_id = flavors[0].id;

        // SCENARIO A: Create server-1 -> reaches ACTIVE
        let server1 = service
            .create_server_for_auth(
                &auth,
                ServerCreateInput {
                    user_id: "user-finite".to_owned(),
                    project_id: "proj-finite".to_owned(),
                    name: "server-1".to_owned(),
                    image_id: "img-1".to_owned(),
                    flavor_id,
                    network_ids: vec!["net-1".to_owned()],
                    key_name: None,
                    config_drive: None,
                    idempotency_key: "create-srv-1".to_owned(),
                },
            )
            .await?;
        assert_eq!(server1.name, "server-1");
        assert_eq!(server1.state, ServerState::Active);
        assert_eq!(provider.instance_count(), 1);

        // SCENARIO B: Attempt server-2 -> must be denied by quota
        let server2_res = service
            .create_server_for_auth(
                &auth,
                ServerCreateInput {
                    user_id: "user-finite".to_owned(),
                    project_id: "proj-finite".to_owned(),
                    name: "server-2".to_owned(),
                    image_id: "img-1".to_owned(),
                    flavor_id,
                    network_ids: vec!["net-1".to_owned()],
                    key_name: None,
                    config_drive: None,
                    idempotency_key: "create-srv-2".to_owned(),
                },
            )
            .await;
        assert!(matches!(
            server2_res,
            Err(ComputeError::QuotaExceeded { .. })
        ));

        // Independent proof after denial:
        // - exactly one server instance exists in provider
        assert_eq!(provider.instance_count(), 1);
        // - exactly one active server resource exists in store
        let active_servers = service.list_servers_for_auth(&auth).await?;
        assert_eq!(active_servers.len(), 1);
        assert_eq!(active_servers[0].id, server1.id);
        // - exactly one placement allocation exists
        let allocations = placement.provider("node-quota").await?.allocations;
        assert_eq!(allocations.len(), 1);
        // - canonical quota-denial AuditEvent exists
        let events = audit_sink.events();
        assert!(events.iter().any(|e| {
            e.outcome == o3k_kernel::audit::AuditOutcome::Failed
                && e.reason_category
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains("quota exceeded")
        }));

        // SCENARIO C: Verify server-1 remains healthy across actions
        let srv_show = service.show_server_for_auth(&auth, server1.id).await?;
        assert_eq!(srv_show.state, ServerState::Active);

        let srv_stopped = service
            .action_for_auth(&auth, server1.id, InstanceAction::Stop)
            .await?;
        assert_eq!(srv_stopped.state, ServerState::Stopped);

        let srv_started = service
            .action_for_auth(&auth, server1.id, InstanceAction::Start)
            .await?;
        assert_eq!(srv_started.state, ServerState::Active);

        let srv_rebooted = service
            .action_for_auth(&auth, server1.id, InstanceAction::Reboot)
            .await?;
        assert_eq!(srv_rebooted.state, ServerState::Active);

        // SCENARIO D: Delete server-1 and wait for terminal absence
        service.delete_server_for_auth(&auth, server1.id).await?;
        assert_eq!(provider.instance_count(), 0);

        let usage_after_del = store
            .get_usage(&scope, &LimitKey::compute_servers())
            .await?;
        assert_eq!(usage_after_del.total_consumed(), Some(0));

        // SCENARIO E: Create server-2 / replacement -> must now succeed
        let replacement = service
            .create_server_for_auth(
                &auth,
                ServerCreateInput {
                    user_id: "user-finite".to_owned(),
                    project_id: "proj-finite".to_owned(),
                    name: "server-2".to_owned(),
                    image_id: "img-1".to_owned(),
                    flavor_id,
                    network_ids: vec!["net-1".to_owned()],
                    key_name: None,
                    config_drive: None,
                    idempotency_key: "create-srv-2-replacement".to_owned(),
                },
            )
            .await?;
        assert_eq!(replacement.name, "server-2");
        assert_eq!(replacement.state, ServerState::Active);
        assert_eq!(provider.instance_count(), 1);

        // SCENARIO F: Delete replacement
        service
            .delete_server_for_auth(&auth, replacement.id)
            .await?;
        assert_eq!(provider.instance_count(), 0);

        // SCENARIO G: Independent leak & residue verification
        let final_usage = store
            .get_usage(&scope, &LimitKey::compute_servers())
            .await?;
        assert_eq!(
            final_usage.total_consumed(),
            Some(0),
            "final quota consumed must be 0"
        );
        let final_servers = service.list_servers_for_auth(&auth).await?;
        assert_eq!(
            final_servers.len(),
            0,
            "no active servers must remain in store"
        );

        let _ = std::fs::remove_file(&database_path);
        let _ = std::fs::remove_dir_all(&placement_path);

        Ok(())
    }

    #[tokio::test]
    async fn failed_create_releases_quota_reservation() -> Result<(), Box<dyn std::error::Error>> {
        use o3k_provider::FailureInjection;
        use o3k_store::QuotaRepository;

        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let provider = Arc::new(FakeComputeProvider::new());
        provider.set_failure(FailureInjection::Terminal)?;
        let service = ComputeService::new_for_test(store.clone(), provider);
        let scope = OwnershipScope::project(ScopeId::new_unchecked("proj-failed"), None, None);
        let auth = test_compute_auth("proj-failed", "user-failed", "member");
        store
            .set_limit(&scope, &LimitKey::compute_servers(), LimitValue::Maximum(1))
            .await?;
        let flavor_id = service.flavors_for_auth(&auth).await?[0].id;

        let result = service
            .create_server_for_user(ServerCreateInput {
                user_id: "user-failed".to_owned(),
                project_id: "proj-failed".to_owned(),
                name: "failed-server".to_owned(),
                image_id: "img-1".to_owned(),
                flavor_id,
                network_ids: vec!["net-1".to_owned()],
                key_name: None,
                config_drive: None,
                idempotency_key: "failed-create".to_owned(),
            })
            .await;
        assert!(
            result.is_err(),
            "terminal provider failure must fail create: {result:?}"
        );

        let usage = store
            .get_usage(&scope, &LimitKey::compute_servers())
            .await?;
        assert_eq!(usage.reserved, 0);
        Ok(())
    }

    #[tokio::test]
    async fn multi_controller_reconciler_leases_mutating_work_and_skips_busy()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(o3k_store::O3kStore::connect_sqlite_memory().await?);
        let coord: Arc<dyn o3k_store::CoordinationRepository> = store.clone();

        let ctrl_a = o3k_store::ControllerId::new("ctrl-a");
        let epoch_a = o3k_store::ControllerEpoch::new("epoch-a");
        let ctrl_b = o3k_store::ControllerId::new("ctrl-b");
        let epoch_b = o3k_store::ControllerEpoch::new("epoch-b");

        let provider = Arc::new(FakeComputeProvider::new());
        let service = ComputeService::new_for_test(store.clone(), provider.clone())
            .with_coordination(coord.clone(), ctrl_a.clone(), epoch_a.clone());

        // 1. When Controller B holds the attachment reconciler lease, Controller A skips
        let busy_lease = coord
            .acquire_work_lease(
                "reconcile:volume_attachments",
                "volume_attachment_reconciler",
                &ctrl_b,
                &epoch_b,
                std::time::Duration::from_secs(30),
            )
            .await?;
        assert!(matches!(
            busy_lease,
            o3k_store::LeaseAcquireOutcome::Acquired { .. }
        ));

        // Controller A spawns reconciler task and skips leased work without panic
        let handle = service.spawn_attachment_reconciler(1);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        handle.abort();

        // 2. When Controller B holds create convergence for an instance, Controller A skips
        let instance_id = Uuid::new_v4();
        let create_key = format!("convergence:create:{}", instance_id);
        let busy_create = coord
            .acquire_work_lease(
                &create_key,
                "create_convergence",
                &ctrl_b,
                &epoch_b,
                std::time::Duration::from_secs(30),
            )
            .await?;
        assert!(matches!(
            busy_create,
            o3k_store::LeaseAcquireOutcome::Acquired { .. }
        ));

        // Controller A runs create convergence sweep and skips without error
        let sweep_create_res = service.drive_all_create_convergence().await;
        assert!(
            sweep_create_res.is_ok(),
            "Controller A must skip leased create convergence"
        );

        // 3. When Controller B holds lifecycle convergence for an operation, Controller A skips
        let op_id = Uuid::new_v4();
        let op_key = format!("operation:{}", op_id);
        let busy_op = coord
            .acquire_work_lease(
                &op_key,
                "operation",
                &ctrl_b,
                &epoch_b,
                std::time::Duration::from_secs(30),
            )
            .await?;
        assert!(matches!(
            busy_op,
            o3k_store::LeaseAcquireOutcome::Acquired { .. }
        ));

        // Controller A runs lifecycle sweep and skips without error
        let sweep_op_res = service.drive_all_lifecycle_convergence().await;
        assert!(
            sweep_op_res.is_ok(),
            "Controller A must skip leased operation convergence"
        );

        Ok(())
    }

    type MeteringObservations = Vec<(String, String, String, String)>;

    /// Recording observer that captures every projected lifecycle state in
    /// order so tests can assert what metering authority actually saw.
    #[derive(Clone, Default)]
    struct RecordingMeteringObserver {
        observed: Arc<std::sync::Mutex<MeteringObservations>>,
    }

    impl RecordingMeteringObserver {
        fn states_for(&self, resource_id: &Uuid) -> Vec<String> {
            let Ok(observed) = self.observed.lock() else {
                return Vec::new();
            };
            observed
                .iter()
                .filter(|(_, _, id, _)| id == &resource_id.to_string())
                .map(|(_, _, _, state)| state.clone())
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl o3k_kernel::LifecycleMeteringObserver for RecordingMeteringObserver {
        async fn observe_resource_state(
            &self,
            kind: &str,
            _scope: &o3k_kernel::OwnershipScope,
            resource_id: &str,
            observed_state: &str,
        ) -> Result<(), o3k_kernel::KernelError> {
            if let Ok(mut observed) = self.observed.lock() {
                observed.push((
                    kind.to_owned(),
                    _scope.id().as_str().to_owned(),
                    resource_id.to_owned(),
                    observed_state.to_owned(),
                ));
            }
            Ok(())
        }

        async fn observe_allocation(
            &self,
            _meter_key: &str,
            _scope: &o3k_kernel::OwnershipScope,
            _resource_id: &str,
            _quantity: u64,
            _consuming: bool,
        ) -> Result<(), o3k_kernel::KernelError> {
            Ok(())
        }
    }

    struct FailingMeteringObserver;

    #[async_trait::async_trait]
    impl o3k_kernel::LifecycleMeteringObserver for FailingMeteringObserver {
        async fn observe_resource_state(
            &self,
            _kind: &str,
            _scope: &o3k_kernel::OwnershipScope,
            _resource_id: &str,
            _observed_state: &str,
        ) -> Result<(), o3k_kernel::KernelError> {
            Err(o3k_kernel::KernelError::MeteringUnavailable(
                "observer down".to_owned(),
            ))
        }

        async fn observe_allocation(
            &self,
            _meter_key: &str,
            _scope: &o3k_kernel::OwnershipScope,
            _resource_id: &str,
            _quantity: u64,
            _consuming: bool,
        ) -> Result<(), o3k_kernel::KernelError> {
            Ok(())
        }
    }

    /// The compute-owned stranded-delete path durably projects DELETED; the
    /// observer must see that exact state for the canonical resource identity.
    #[tokio::test]
    async fn delete_projects_deleted_state_to_metering_observer()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(RecordingDeleteProvider::new());
        let (service, store, _placement, request) =
            stranded_failed_create_fixture("delete-metering", provider.clone()).await?;
        let observer = RecordingMeteringObserver::default();
        let service = service.with_metering_observer(Arc::new(observer.clone()));

        service
            .delete_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;

        assert_eq!(
            store
                .get_resource(request.o3k_server_id)
                .await?
                .observed_state,
            "DELETED"
        );
        let observed = match observer.observed.lock() {
            Ok(entries) => entries.clone(),
            Err(_) => Vec::new(),
        };
        assert!(
            observed
                .iter()
                .any(|(kind, project_id, resource_id, state)| {
                    kind == "compute_instance"
                        && project_id == "project-a"
                        && resource_id == &request.o3k_server_id.to_string()
                        && state == "DELETED"
                }),
            "expected a DELETED compute_instance projection, saw {observed:?}"
        );
        Ok(())
    }

    /// A metering authority failure during a compute-owned projection must
    /// surface, never be silently dropped.
    #[tokio::test]
    async fn failing_metering_observer_surfaces_compute_error()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(RecordingDeleteProvider::new());
        let (service, _store, _placement, request) =
            stranded_failed_create_fixture("delete-metering-failure", provider.clone()).await?;
        let service = service.with_metering_observer(Arc::new(FailingMeteringObserver));

        let result = service
            .delete_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await;
        assert!(
            matches!(result, Err(ComputeError::Metering(_))),
            "expected ComputeError::Metering, got {result:?}"
        );
        Ok(())
    }

    /// A metering failure on the read-path convergence drive must be
    /// best-effort: the GET still succeeds and the durable projection is still
    /// written (metering is never allowed to fail the request).
    #[tokio::test]
    async fn failing_metering_observer_does_not_fail_convergence_read_path()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake = Arc::new(FakeComputeProvider::new());
        fake.set_failure(FailureInjection::Timeout)?;
        let (service, store, _placement, request, provider_operation_id, _instance_id) =
            unknown_outcome_create_fixture("metering-read-path", fake.clone()).await?;
        fake.set_operation_provider_resource_id(provider_operation_id, None)?;
        // Every re-drive after the accepted create fails terminally, so the
        // drive is the one that durably projects ERROR.
        fake.set_failure(FailureInjection::TerminalOnRedrive)?;
        store
            .update_operation(
                request.operation_id,
                o3k_store::OperationState::Pending,
                None,
                None,
                None,
            )
            .await?;
        let service = service.with_metering_observer(Arc::new(FailingMeteringObserver));

        let server = service
            .show_server("project-a", ServerId::from_uuid(request.o3k_server_id))
            .await?;
        assert_eq!(server.state, ServerState::Error);
        assert_eq!(
            store
                .get_resource(request.o3k_server_id)
                .await?
                .observed_state,
            "ERROR",
            "the durable write must happen even when metering fails"
        );
        Ok(())
    }

    /// R1: the read-path repair only ever opens/refreshes a consuming interval.
    /// An idle durable state (`ERROR`) is skipped entirely, so a read can never
    /// close an interval at the read instant; a consuming durable state
    /// (`ACTIVE`) is repaired. A previous version of this test asserted the
    /// opposite (repairing `ERROR`), which is the defect R1 fixes.
    #[tokio::test]
    async fn read_path_repair_skips_idle_and_projects_consuming()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_store::DurableStore as _;

        let raw = Arc::new(o3k_store::testkit::open_memory().await?);
        let idle_id = Uuid::now_v7();
        let active_id = Uuid::now_v7();
        raw.insert_resource(&metered_resource(idle_id, "ERROR"))
            .await?;
        raw.insert_resource(&metered_resource(active_id, "ACTIVE"))
            .await?;
        let repo: Arc<dyn o3k_store::ComputeRepository> = raw.clone();
        let observer = RecordingMeteringObserver::default();
        let service = ComputeService::new_for_test(repo, Arc::new(FakeComputeProvider::new()))
            .with_metering_observer(Arc::new(observer.clone()));

        let idle = raw.get_resource(idle_id).await?;
        service.drive_create_convergence(&idle).await;
        assert!(
            observer.states_for(&idle_id).is_empty(),
            "an idle durable state must never be projected by a read repair"
        );

        let active = raw.get_resource(active_id).await?;
        service.drive_create_convergence(&active).await;
        assert_eq!(
            observer.states_for(&active_id),
            vec!["ACTIVE".to_owned()],
            "a consuming durable state must be repaired by a read"
        );
        Ok(())
    }

    #[tokio::test]
    async fn read_path_repair_skips_undecodable_durable_state()
    -> Result<(), Box<dyn std::error::Error>> {
        use o3k_store::DurableStore as _;

        let raw = Arc::new(o3k_store::testkit::open_memory().await?);
        let corrupt_id = Uuid::now_v7();
        raw.insert_resource(&metered_resource(corrupt_id, "NOT_A_SERVER_STATE"))
            .await?;
        let repo: Arc<dyn o3k_store::ComputeRepository> = raw.clone();
        let observer = RecordingMeteringObserver::default();
        let service = ComputeService::new_for_test(repo, Arc::new(FakeComputeProvider::new()))
            .with_metering_observer(Arc::new(observer.clone()));

        let corrupt = raw.get_resource(corrupt_id).await?;
        service.drive_create_convergence(&corrupt).await;
        assert!(
            observer.states_for(&corrupt_id).is_empty(),
            "undecodable durable state must not trigger create convergence or metering projection"
        );
        Ok(())
    }

    /// A minimal durable compute-instance row used by read-path repair tests.
    /// The `desired_state` is deliberately not a valid create intent: the
    /// repair runs before the drive parses it, which is exactly the read-path
    /// behavior under test.
    fn metered_resource(id: Uuid, observed_state: &str) -> o3k_store::ResourceRecord {
        o3k_store::ResourceRecord {
            id,
            kind: "compute_instance".to_owned(),
            project_id: "project-a".to_owned(),
            generation: 1,
            observed_generation: 1,
            desired_state: "{}".to_owned(),
            observed_state: observed_state.to_owned(),
            provider_id: None,
        }
    }
}
