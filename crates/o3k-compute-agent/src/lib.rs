//! Secure registration and liveness runtime for the host-local compute agent,
//! plus the control-plane dispatch adapter that drives agent commands and
//! artifact offers over the authenticated control stream (`provider.rs`).
//!
//! This crate deliberately contains no hypervisor or VM lifecycle code.  It
//! owns the authenticated control stream, node state, bounded reconnect
//! behavior described by SPEC-0015, and the wire-to-application conversion
//! for agent events and command dispatch.

use std::{
    collections::HashMap,
    fs,
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use hyper_util::rt::TokioIo;
use o3k_provider::{AgentEvent as ProviderAgentEvent, ResolvedConfigDrive};
pub use o3k_provider_contract::compute_proto as proto;
pub use prost::Message;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
        ServerName,
    },
    server::WebPkiClientVerifier,
};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{Notify, RwLock, Semaphore, broadcast, mpsc},
    time,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_stream::{
    StreamExt,
    wrappers::{ReceiverStream, TcpListenerStream},
};
use tonic::{
    Request, Response, Status, Streaming,
    transport::{Endpoint, Server},
};
use tower::service_fn;
use tracing::{info, warn};
use uuid::Uuid;

mod artifact;
mod config_drive;
mod enrollment;
mod events;
mod image;
mod provider;

mod client;
mod command;
mod executor;
mod identity;
mod journal;
mod registry;
mod service;
mod tls;

use command::{
    matches_stream_identity, o3k_console_limit, sha256_hex, valid_reference, valid_sha256,
    validate_artifact_dispatch, validate_artifact_metadata, validate_command,
    validate_command_with_deadline, validate_proto_create, validate_register,
};
use executor::{
    RejectingCommandExecutor, command_action_name, command_execution_error_kind,
    protocol_error_for_command, replay_journal_entries, replay_journal_entry,
    send_command_accepted,
};
use identity::{
    administrative_state_from_i32, install_crypto_provider, is_terminal_startup_admission_error,
    load_administrative_state, persist_administrative_state, run_startup_admission,
    validate_register_response,
};
use journal::{CommandJournal, JournalDecision, JournalEntry, JournalState};
use registry::valid_admin_state;
use tls::{peer_matches_agent, pem_certificates, pem_private_key, unix_ms};

#[cfg(test)]
use client::handle_artifact_response;
#[cfg(test)]
use command::{
    command_payload_fingerprint, validate_command_action, validate_proto_create_identity,
};
#[cfg(test)]
use executor::{fake_success, observation_from_result};
#[cfg(test)]
use journal::{command_journal_file, journal_key};
#[cfg(test)]
use tls::certificate_has_uri_san;

pub mod types;
pub use artifact::{
    ArtifactCleanup, ArtifactReceipt, ArtifactStore, ArtifactStoreError, CommittedArtifactQuery,
    MAX_ARTIFACT_BYTES, MAX_ARTIFACT_CHUNK_BYTES, MAX_ARTIFACT_CHUNKS,
};
pub use client::AgentClient;
pub use command::{
    BlockDeviceCommand, CreateCommandSpec, LifecycleCommand, NetworkAttachmentSpec,
    build_block_device_command, build_console_log_command, build_create_command,
    build_lifecycle_command, deterministic_artifact_transfer_id,
};
pub use config_drive::{
    ConfigDriveMaterializationError, ConfigDriveMaterializationRequest,
    config_drive_materialization_request, config_drive_requested,
};
pub use enrollment::{AsyncDurableEnrollmentGrants, DurableComputeEnrollmentService};
pub use enrollment::{
    ComputeEnrollmentService, DurableEnrollmentIssue, EnrollmentGrantBinding, EnrollmentIssueError,
    EnrollmentIssuer, EnrollmentSigner, IssuedEnrollment, RootHelperEnrollmentSigner,
    UnixSocketEnrollmentSigner, certificate_fingerprint_sha256, validate_issued_enrollment,
    validate_issuer_peer_uid,
};
pub use executor::{CommandExecutor, FakeCommandExecutor, FakeFailureStage};
pub use identity::{administrative_state_file, load_or_create_identity};
pub use image::{
    ImageMaterialization, ImageMaterializationRequest, ImageMaterializer, ImageMaterializerError,
    image_materialization_request,
};
pub use journal::{
    CommandExecutionResult, ConsoleLogResult, load_journal_lifecycle_resource_states,
    load_journal_successful_create_network_attachments,
};
pub use provider::AgentComputeProvider;
#[cfg(test)]
pub(crate) use provider::{
    AgentProviderState, apply_agent_provider_event, instance_state_from_observed,
};
pub(crate) use registry::persist_command_record;
pub use registry::{AgentSessionCounts, NodeRegistry, agent_snapshot};
pub use service::{
    ComputeAgentService, ControlPlaneServer, ControlPlaneTls, EnrollmentServiceHandle,
};
pub use tls::{certificate_der, validate_csr_uri_sans};
pub use types::*;

pub const PROTOCOL_VERSION: proto::ProtocolVersion = proto::ProtocolVersion {
    major: 1,
    minor: 0,
    wire_revision: 1,
};
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
pub const DEFAULT_LEASE: Duration = Duration::from_secs(15);
const MAX_AGENT_ID: usize = 128;
pub const MAX_MESSAGE_SIZE: usize = 1024 * 1024;
pub const MAX_CONCURRENT_ARTIFACT_TRANSFERS_PER_AGENT: usize = 2;
pub const MAX_IN_FLIGHT_ARTIFACT_CHUNKS_PER_TRANSFER: usize = 4;
const ADMINISTRATIVE_STATE_FILE_EXTENSION: &str = "state";
const COMMAND_JOURNAL_FILE_EXTENSION: &str = "commands";
const COMMAND_JOURNAL_TEMP_EXTENSION: &str = "commands.tmp";
const COMMAND_JOURNAL_MAGIC: &[u8] = b"O3KCMDJ1";
const LEGACY_COMMAND_JOURNAL_VERSION: u8 = 1;
const COMMAND_JOURNAL_VERSION: u8 = 2;
const MAX_COMMAND_JOURNAL_ENTRIES: usize = 4096;
const MAX_COMMAND_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_REDACTED_RESULT_BYTES: usize = 4096;
// Keep the journal field within the same hard bound as one authenticated wire
// message. The real connector contains only bounded text, but the journal
// must reject any future expansion instead of allowing unbounded local state.
const MAX_BLOCK_DEVICE_RESULT_BYTES: usize = MAX_MESSAGE_SIZE;
const ARTIFACT_STORE_FILE_EXTENSION: &str = "artifacts";
pub(crate) const ARTIFACT_TRANSFER_CAPABILITY: &str = "artifact_transfer";

#[cfg(test)]
mod startup_admission_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn startup_admission_is_consumed_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let mut admission = Some(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        });

        assert!(run_startup_admission(&mut admission).await.is_ok());
        assert!(run_startup_admission(&mut admission).await.is_ok());

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(admission.is_none());
    }

    #[tokio::test]
    async fn startup_admission_error_is_terminal() {
        let mut admission = Some(|| async { Err(AgentError::Protocol("denied".to_owned())) });

        let result = run_startup_admission(&mut admission).await;
        assert!(matches!(result, Err(AgentError::StartupAdmission(_))));
        assert!(
            result
                .as_ref()
                .err()
                .is_some_and(is_terminal_startup_admission_error)
        );
        assert!(admission.is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use o3k_provider::{
        AgentArtifactStatus, AgentErrorCategory, AgentNodeSnapshot, AgentObservation,
        AgentOperationState, AgentOperationUpdate, ComputeProvider, ConfigDriveRequest,
        CreateInstanceRequest, DeleteInstanceRequest, NetworkAttachmentSpec, Operation,
        ProviderError, ResolvedCreateInputs, ResolvedCreateResolver,
        UnconfiguredCreateArtifactResolver, UnconfiguredResolvedCreateResolver,
    };
    use o3k_store::{ArtifactTransferRecord, ArtifactTransferState, ComputeRepository};
    use std::sync::atomic::Ordering;
    use tokio::sync::RwLock;

    struct ShortReadSource(std::sync::Mutex<std::io::Cursor<Vec<u8>>>);
    impl o3k_provider::ReopenableArtifactSource for ShortReadSource {
        fn open(&self) -> Result<Box<dyn std::io::Read + Send>, ProviderError> {
            let data = self
                .0
                .lock()
                .map_err(|_| ProviderError::Storage)?
                .get_ref()
                .clone();
            Ok(Box::new(ShortReader {
                cursor: std::io::Cursor::new(data),
            }))
        }
    }
    struct ShortReader {
        cursor: std::io::Cursor<Vec<u8>>,
    }
    impl std::io::Read for ShortReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let limit = buf.len().min(1);
            self.cursor.read(&mut buf[..limit])
        }
    }

    fn capabilities() -> proto::Capabilities {
        proto::Capabilities {
            architecture: "x86_64".to_owned(),
            agent_provider_name: "o3k-compute".to_owned(),
            agent_provider_version: "test".to_owned(),
            flags: vec![proto::CapabilityFlag {
                name: ARTIFACT_TRANSFER_CAPABILITY.to_owned(),
                supported: true,
                bounded_value: String::new(),
            }],
            ..Default::default()
        }
    }
    fn register(id: &str, epoch: &str) -> proto::RegisterRequest {
        proto::RegisterRequest {
            agent_id: id.to_owned(),
            agent_epoch: epoch.to_owned(),
            software_version: "test".to_owned(),
            host_label: "host".to_owned(),
            supported_versions: vec![PROTOCOL_VERSION],
            capabilities: Some(capabilities()),
        }
    }

    #[test]
    fn registration_rejects_protocol_version_without_matching_wire_revision() {
        let mut request = register("node", "epoch");
        request.supported_versions = vec![proto::ProtocolVersion {
            major: PROTOCOL_VERSION.major,
            minor: PROTOCOL_VERSION.minor,
            wire_revision: PROTOCOL_VERSION.wire_revision + 1,
        }];
        assert!(matches!(
            validate_register(&request),
            Err(ref error) if error.code() == tonic::Code::FailedPrecondition
        ));
    }

    #[test]
    fn registration_requires_capabilities_and_identity() {
        let mut request = register("node", "epoch");
        request.capabilities = None;
        assert!(matches!(
            validate_register(&request),
            Err(ref error) if error.code() == tonic::Code::InvalidArgument
        ));

        let request = register("", "epoch");
        assert!(matches!(
            validate_register(&request),
            Err(ref error) if error.code() == tonic::Code::InvalidArgument
        ));

        let mut request = register("node", "epoch");
        request.host_label = "host identity with spaces".to_owned();
        assert!(matches!(
            validate_register(&request),
            Err(ref error) if error.code() == tonic::Code::InvalidArgument
        ));
    }

    #[test]
    fn identity_bearing_stream_messages_are_fenced_to_registration() {
        assert!(matches_stream_identity(
            "node-a", "epoch-a", "node-a", "epoch-a"
        ));
        assert!(!matches_stream_identity(
            "node-b", "epoch-a", "node-a", "epoch-a"
        ));
        assert!(!matches_stream_identity(
            "node-a", "epoch-b", "node-a", "epoch-a"
        ));
    }

    #[tokio::test]
    async fn reconnect_reuses_stable_node_and_retains_inventory_on_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch-1")).await?;
        registry
            .heartbeat(&proto::Heartbeat {
                agent_id: "node".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                sequence: 1,
                state: proto::AdministrativeState::Enabled as i32,
                ..Default::default()
            })
            .await?;
        registry.register(&register("node", "epoch-2")).await?;
        let nodes = registry.all().await;
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].agent_epoch, "epoch-2");
        registry.mark_unavailable(Duration::ZERO).await;
        let node = registry.snapshot("node").await.ok_or("node retained")?;
        assert_eq!(node.availability, Availability::Unavailable);
        assert_eq!(node.capabilities.architecture, "x86_64");
        Ok(())
    }

    #[tokio::test]
    async fn durable_epoch_authorization_rejects_stale_epoch_and_revocation()
    -> Result<(), AgentError> {
        let registry = NodeRegistry::default();
        let certificate = b"test-certificate";
        let fingerprint: [u8; 32] = Sha256::digest(certificate).into();
        registry
            .authorize_agent_fingerprint_with_epoch("node", fingerprint, "epoch-2")
            .await?;
        assert!(
            registry
                .is_authorized_for_epoch("node", certificate, "epoch-2")
                .await
        );
        assert!(
            !registry
                .is_authorized_for_epoch("node", certificate, "epoch-1")
                .await
        );

        registry.revoke_agent_identity("node").await;
        assert!(
            !registry
                .is_authorized_for_epoch("node", certificate, "epoch-2")
                .await
        );
        Ok(())
    }

    #[tokio::test]
    async fn previously_checked_stream_cannot_attach_after_revocation()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        let certificate = b"old-agent-certificate";
        let fingerprint: [u8; 32] = Sha256::digest(certificate).into();
        registry
            .authorize_agent_fingerprint_with_epoch("node", fingerprint, "epoch-2")
            .await?;
        // Model the TLS check that used to happen before registration.  The
        // second check inside register_authenticated_connection is the race
        // closing operation.
        assert!(
            registry
                .is_authorized_for_epoch("node", certificate, "epoch-2")
                .await
        );
        registry.revoke_agent_identity("node").await;

        let (sender, _receiver) = mpsc::channel(1);
        let result = registry
            .register_authenticated_connection(&register("node", "epoch-2"), certificate, sender)
            .await;
        assert!(matches!(
            result,
            Err(status) if status.code() == tonic::Code::PermissionDenied
        ));
        assert!(!registry.is_current_connection("node", "epoch-2").await);
        assert!(
            !registry
                .is_authorized_for_epoch("node", certificate, "epoch-2")
                .await
        );
        Ok(())
    }

    /// Issue #606: every successful registration must wake the inventory
    /// publisher immediately, so a restarted agent's real capacity is visible
    /// to placement without waiting for the next 5 s tick. A re-registration
    /// (restart) wakes it again.
    #[tokio::test]
    async fn registration_wakes_the_inventory_publisher_notify()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        let notify = registry.registration_notify();
        registry.register(&register("node", "epoch-1")).await?;
        tokio::time::timeout(Duration::from_millis(100), notify.notified()).await?;
        registry.register(&register("node", "epoch-2")).await?;
        tokio::time::timeout(Duration::from_millis(100), notify.notified()).await?;
        Ok(())
    }

    #[tokio::test]
    async fn replacing_a_connection_fences_the_old_event_stream()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch-1")).await?;
        let (old_sender, _) = mpsc::channel(1);
        registry
            .attach_connection("node", "epoch-1", old_sender)
            .await?;
        assert!(registry.connection_is_current("node", "epoch-1").await);

        registry.register(&register("node", "epoch-2")).await?;
        let (new_sender, _) = mpsc::channel(1);
        registry
            .attach_connection("node", "epoch-2", new_sender)
            .await?;
        assert!(!registry.connection_is_current("node", "epoch-1").await);
        assert!(registry.connection_is_current("node", "epoch-2").await);
        Ok(())
    }

    #[tokio::test]
    async fn current_epoch_lease_blocks_replacement_registration()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch-1")).await?;
        let lease =
            o3k_provider::AgentNodeRegistry::lease_current_epoch(&registry, "node", "epoch-1")
                .await
                .ok_or("current epoch lease")?;

        let replacement_registry = registry.clone();
        let mut replacement = tokio::spawn(async move {
            replacement_registry
                .register(&register("node", "epoch-2"))
                .await
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut replacement)
                .await
                .is_err(),
            "replacement epoch became current while the E1 lease was held"
        );
        drop(lease);
        tokio::time::timeout(Duration::from_secs(1), replacement).await???;
        assert_eq!(
            registry
                .snapshot("node")
                .await
                .map(|node| node.agent_epoch)
                .as_deref(),
            Some("epoch-2")
        );
        Ok(())
    }

    #[tokio::test]
    async fn duplicate_or_fenced_heartbeat_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let heartbeat = proto::Heartbeat {
            agent_id: "node".to_owned(),
            agent_epoch: "epoch".to_owned(),
            sequence: 1,
            state: proto::AdministrativeState::Enabled as i32,
            ..Default::default()
        };
        registry.heartbeat(&heartbeat).await?;
        assert!(registry.heartbeat(&heartbeat).await.is_err());
        assert!(
            registry
                .heartbeat(&proto::Heartbeat {
                    agent_id: "node".to_owned(),
                    agent_epoch: "old".to_owned(),
                    sequence: 2,
                    state: proto::AdministrativeState::Enabled as i32,
                    ..Default::default()
                })
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn administrative_state_transition_is_durable_and_acknowledged()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let transition = registry
            .set_desired_state("node", proto::AdministrativeState::Draining)
            .await?;
        let ack = registry
            .heartbeat(&proto::Heartbeat {
                agent_id: "node".to_owned(),
                agent_epoch: "epoch".to_owned(),
                sequence: 1,
                state: proto::AdministrativeState::Enabled as i32,
                ..Default::default()
            })
            .await?;
        assert_eq!(
            ack.desired_state,
            proto::AdministrativeState::Draining as i32
        );
        assert_eq!(ack.transition_sequence, transition);
        registry
            .acknowledge_state(&proto::AgentStateAck {
                agent_id: "node".to_owned(),
                agent_epoch: "epoch".to_owned(),
                applied_state: proto::AdministrativeState::Draining as i32,
                transition_sequence: transition,
                active_operation_count: 0,
            })
            .await?;
        assert_eq!(
            registry.snapshot("node").await.ok_or("node")?.applied_state,
            proto::AdministrativeState::Draining as i32
        );
        Ok(())
    }

    #[tokio::test]
    async fn command_dispatch_is_fenced_and_stream_bound() -> Result<(), Box<dyn std::error::Error>>
    {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, mut receiver) = mpsc::channel(1);
        registry.attach_connection("node", "epoch", sender).await?;
        let mut command = build_lifecycle_command(
            LifecycleCommand::Inspect,
            "node",
            "epoch",
            "operation-1",
            "resource-1",
        )?;
        command.command_id = "command-1".to_owned();
        command.idempotency_key = "request-1".to_owned();
        registry.dispatch_command(command.clone()).await?;
        let response = receiver.recv().await.ok_or("command response")??;
        assert!(matches!(
            response.body,
            Some(proto::control_response::Body::Command(received))
                if received.command_id == "command-1"
        ));
        let mut fenced = command;
        fenced.agent_epoch = "old-epoch".to_owned();
        assert!(registry.dispatch_command(fenced).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn command_observation_wait_times_out_without_agent_progress()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, _receiver) = mpsc::channel(1);
        registry.attach_connection("node", "epoch", sender).await?;
        let command = build_lifecycle_command(
            LifecycleCommand::Inspect,
            "node",
            "epoch",
            "operation-timeout",
            "resource-1",
        )?;
        let started = std::time::Instant::now();
        let result = registry
            .dispatch_command_and_wait(command, Duration::from_millis(50))
            .await;
        assert!(
            matches!(result, Err(AgentError::Protocol(message)) if message == "agent observation timed out")
        );
        assert!(started.elapsed() >= Duration::from_millis(50));
        Ok(())
    }

    #[tokio::test]
    async fn command_observation_wait_returns_the_matching_observation()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, mut receiver) = mpsc::channel(1);
        registry.attach_connection("node", "epoch", sender).await?;
        let operation_id = "11111111-1111-1111-1111-111111111111";
        let resource_id = "22222222-2222-2222-2222-222222222222";
        let command = build_lifecycle_command(
            LifecycleCommand::Inspect,
            "node",
            "epoch",
            operation_id,
            resource_id,
        )?;
        let waiting = {
            let registry = registry.clone();
            tokio::spawn(async move {
                registry
                    .dispatch_command_and_wait(command, Duration::from_secs(5))
                    .await
            })
        };
        // Receiving the dispatched command proves the waiter subscribed before
        // dispatching, so the observation published now cannot be missed.
        let _dispatched = receiver.recv().await.ok_or("dispatched command")??;
        registry.publish_event(ProviderAgentEvent::Observation(Box::new(
            o3k_provider::AgentObservation {
                agent_id: "node".to_owned(),
                agent_epoch: "epoch".to_owned(),
                resource_id: Uuid::parse_str(resource_id)?,
                provider_resource_id: None,
                operation_id: Uuid::parse_str(operation_id)?,
                state: o3k_provider::InstanceState::Creating,
                operation_state: o3k_provider::AgentOperationState::Succeeded,
                observation_sequence: 1,
                observed_at_unix_ms: 0,
                redacted_message: None,
                console_log_bytes: Vec::new(),
                console_log_offset: 0,
                console_log_complete: false,
                console_log_truncated: false,
                block_device: None,
            },
        )));
        let observation = waiting.await??;
        assert_eq!(observation.operation_id, Uuid::parse_str(operation_id)?);
        Ok(())
    }

    #[tokio::test]
    async fn command_observation_wait_accepts_current_epoch_replay_after_reconnect()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch-1")).await?;
        let (old_sender, mut old_receiver) = mpsc::channel(1);
        registry
            .attach_connection("node", "epoch-1", old_sender)
            .await?;
        let operation_id = "33333333-3333-3333-3333-333333333333";
        let resource_id = "44444444-4444-4444-4444-444444444444";
        let command = build_lifecycle_command(
            LifecycleCommand::Inspect,
            "node",
            "epoch-1",
            operation_id,
            resource_id,
        )?;
        let waiting = {
            let registry = registry.clone();
            tokio::spawn(async move {
                registry
                    .dispatch_command_and_wait(command, Duration::from_secs(5))
                    .await
            })
        };
        let _dispatched = old_receiver.recv().await.ok_or("dispatched command")??;

        // The old stream is replaced before its terminal journal replay is
        // observed. Its evidence must remain fenced even though the command
        // identities match.
        registry.register(&register("node", "epoch-2")).await?;
        let (new_sender, _new_receiver) = mpsc::channel(1);
        registry
            .attach_connection("node", "epoch-2", new_sender)
            .await?;
        let operation_uuid = Uuid::parse_str(operation_id)?;
        let resource_uuid = Uuid::parse_str(resource_id)?;
        let observation = |epoch: &str| o3k_provider::AgentObservation {
            agent_id: "node".to_owned(),
            agent_epoch: epoch.to_owned(),
            resource_id: resource_uuid,
            provider_resource_id: None,
            operation_id: operation_uuid,
            state: o3k_provider::InstanceState::Creating,
            operation_state: o3k_provider::AgentOperationState::Succeeded,
            observation_sequence: 1,
            observed_at_unix_ms: 0,
            redacted_message: None,
            console_log_bytes: Vec::new(),
            console_log_offset: 0,
            console_log_complete: false,
            console_log_truncated: false,
            block_device: None,
        };
        registry.publish_event(ProviderAgentEvent::Observation(Box::new(observation(
            "epoch-1",
        ))));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished(), "stale epoch completed the waiter");

        registry.publish_event(ProviderAgentEvent::Observation(Box::new(observation(
            "epoch-2",
        ))));
        let accepted = waiting.await??;
        assert_eq!(accepted.agent_epoch, "epoch-2");
        Ok(())
    }

    #[test]
    fn command_action_names_are_stable_for_diagnostics() -> Result<(), Box<dyn std::error::Error>> {
        for (action, expected) in [
            (LifecycleCommand::Inspect, "inspect"),
            (LifecycleCommand::Start, "start"),
            (LifecycleCommand::Stop, "stop"),
            (LifecycleCommand::HardReboot, "reboot"),
            (LifecycleCommand::Delete, "delete"),
        ] {
            let command =
                build_lifecycle_command(action, "node", "epoch", "operation-1", "resource-1")?;
            assert_eq!(command_action_name(&command), expected);
        }
        let console =
            build_console_log_command("node", "epoch", "operation-1", "resource-1", 0, 1024)?;
        assert_eq!(command_action_name(&console), "console_log");
        let mut missing = console;
        missing.action = None;
        assert_eq!(command_action_name(&missing), "missing");
        Ok(())
    }

    #[tokio::test]
    async fn artifact_dispatch_sends_bounded_sequential_messages()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, mut receiver) = mpsc::channel(8);
        registry.attach_connection("node", "epoch", sender).await?;
        let (offer, data) = test_artifact_offer("node");

        registry
            .dispatch_artifact(offer.clone(), data.clone())
            .await?;

        let offered = receiver.recv().await.ok_or("artifact offer")??;
        assert!(matches!(
            offered.body,
            Some(proto::control_response::Body::ArtifactOffer(received))
                if received == offer
        ));
        let chunk = receiver.recv().await.ok_or("artifact chunk")??;
        assert!(matches!(
            chunk.body,
            Some(proto::control_response::Body::ArtifactChunk(received))
                if received.transfer_id == offer.transfer_id
                    && received.chunk_index == 0
                    && received.offset_bytes == 0
                    && received.data == data
                    && received.chunk_sha256 == offer.sha256
        ));
        let end = receiver.recv().await.ok_or("artifact end")??;
        assert!(matches!(
            end.body,
            Some(proto::control_response::Body::ArtifactEnd(received))
                if received.transfer_id == offer.transfer_id
                    && received.sha256 == offer.sha256
                    && received.size_bytes == offer.size_bytes
        ));
        Ok(())
    }

    #[tokio::test]
    async fn artifact_dispatch_allows_two_transfers_but_admits_no_third()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(MAX_CONCURRENT_ARTIFACT_TRANSFERS_PER_AGENT, 2);
        assert_eq!(MAX_IN_FLIGHT_ARTIFACT_CHUNKS_PER_TRANSFER, 4);

        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, mut receiver) = mpsc::channel(1);
        registry.attach_connection("node", "epoch", sender).await?;
        let (mut first, data) = test_artifact_offer("node");
        first.transfer_id = "transfer-first".to_owned();
        let (mut second, _) = test_artifact_offer("node");
        second.transfer_id = "transfer-second".to_owned();
        let (mut third, _) = test_artifact_offer("node");
        third.transfer_id = "transfer-third".to_owned();

        let first_task = {
            let registry = registry.clone();
            let data = data.clone();
            tokio::spawn(async move { registry.dispatch_artifact(first, data).await })
        };
        let second_task = {
            let registry = registry.clone();
            let data = data.clone();
            tokio::spawn(async move { registry.dispatch_artifact(second, data).await })
        };

        let mut offers = 0;
        while offers < 2 {
            let response = receiver.recv().await.ok_or("artifact response")??;
            if matches!(
                response.body,
                Some(proto::control_response::Body::ArtifactOffer(_))
            ) {
                offers += 1;
            }
        }

        let third_result = tokio::time::timeout(
            Duration::from_millis(100),
            registry.dispatch_artifact(third, data.clone()),
        )
        .await;
        assert!(
            third_result.is_err(),
            "third transfer bypassed the per-agent bound"
        );

        let mut ends = 0;
        while ends < 2 {
            let response = receiver.recv().await.ok_or("artifact response")??;
            if matches!(
                response.body,
                Some(proto::control_response::Body::ArtifactEnd(_))
            ) {
                ends += 1;
            }
        }
        first_task.await??;
        second_task.await??;

        Ok(())
    }

    #[tokio::test]
    async fn artifact_dispatch_resume_skips_authenticated_prefix()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, mut receiver) = mpsc::channel(8);
        registry.attach_connection("node", "epoch", sender).await?;
        let (mut offer, _) = test_artifact_offer("node");
        let data = b"abcdefgh".to_vec();
        offer.size_bytes = data.len() as u64;
        offer.chunk_size_bytes = 4;
        offer.chunk_count = 2;
        offer.sha256 = sha256_hex(&data);

        registry
            .dispatch_artifact_from(offer.clone(), data, 1)
            .await?;
        let _ = receiver.recv().await.ok_or("artifact offer")??;
        let chunk = receiver.recv().await.ok_or("resumed artifact chunk")??;
        assert!(matches!(
            chunk.body,
            Some(proto::control_response::Body::ArtifactChunk(received))
                if received.chunk_index == 1
                    && received.offset_bytes == 4
                    && received.data == b"efgh"
        ));
        let end = receiver.recv().await.ok_or("artifact end")??;
        assert!(matches!(
            end.body,
            Some(proto::control_response::Body::ArtifactEnd(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn artifact_source_dispatch_coalesces_short_reads_into_chunks()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, mut receiver) = mpsc::channel(8);
        registry.attach_connection("node", "epoch", sender).await?;
        let (mut offer, _) = test_artifact_offer("node");
        let data = b"abcdefgh".to_vec();
        offer.size_bytes = data.len() as u64;
        offer.chunk_size_bytes = 4;
        offer.chunk_count = 2;
        offer.sha256 = sha256_hex(&data);
        let source = std::sync::Arc::new(ShortReadSource(std::sync::Mutex::new(
            std::io::Cursor::new(data),
        )));
        registry
            .dispatch_artifact_from_source(offer, source, 0)
            .await?;
        let _ = receiver.recv().await.ok_or("artifact offer")??;
        for (index, expected) in [(0u32, b"abcd".as_slice()), (1u32, b"efgh".as_slice())] {
            let response = receiver.recv().await.ok_or("artifact chunk")??;
            assert!(
                matches!(response.body, Some(proto::control_response::Body::ArtifactChunk(chunk)) if chunk.chunk_index == index && chunk.offset_bytes == u64::from(index) * 4 && chunk.data == expected)
            );
        }
        let end = receiver.recv().await.ok_or("artifact end")??;
        assert!(matches!(
            end.body,
            Some(proto::control_response::Body::ArtifactEnd(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn artifact_source_dispatch_reopens_and_rejects_digest_mismatch()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, mut receiver) = mpsc::channel(8);
        registry.attach_connection("node", "epoch", sender).await?;
        let (mut offer, _) = test_artifact_offer("node");
        let data = b"abcdefgh".to_vec();
        offer.size_bytes = data.len() as u64;
        offer.chunk_size_bytes = 4;
        offer.chunk_count = 2;
        offer.sha256 = sha256_hex(&data);
        let source = std::sync::Arc::new(o3k_provider::MemoryArtifactSource::new(data));

        registry
            .dispatch_artifact_from_source(offer.clone(), source.clone(), 1)
            .await?;
        let _ = receiver.recv().await.ok_or("artifact offer")??;
        let chunk = receiver.recv().await.ok_or("resumed artifact chunk")??;
        assert!(matches!(
            chunk.body,
            Some(proto::control_response::Body::ArtifactChunk(received))
                if received.chunk_index == 1 && received.data == b"efgh"
        ));
        let end = receiver.recv().await.ok_or("artifact end")??;
        assert!(matches!(
            end.body,
            Some(proto::control_response::Body::ArtifactEnd(_))
        ));

        let (mut bad_offer, _) = test_artifact_offer("node");
        bad_offer.size_bytes = 8;
        bad_offer.chunk_size_bytes = 4;
        bad_offer.chunk_count = 2;
        bad_offer.sha256 = "0".repeat(64);
        let bad_result = registry
            .dispatch_artifact_from_source(bad_offer, source, 0)
            .await;
        assert!(
            bad_result.is_err(),
            "digest mismatch must fail before ArtifactEnd"
        );
        let _ = receiver.recv().await.ok_or("mismatched artifact offer")??;
        while let Ok(Some(response)) =
            tokio::time::timeout(Duration::from_millis(20), receiver.recv()).await
        {
            let response = response?;
            assert!(!matches!(
                response.body,
                Some(proto::control_response::Body::ArtifactEnd(_))
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn artifact_dispatch_waits_for_matching_commit_ack()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, mut receiver) = mpsc::channel(8);
        registry.attach_connection("node", "epoch", sender).await?;
        let (offer, data) = test_artifact_offer("node");
        let publisher = registry.clone();
        let expected = offer.clone();
        tokio::spawn(async move {
            for _ in 0..3 {
                receiver.recv().await;
            }
            let operation_id = expected.operation_id.parse::<uuid::Uuid>();
            let resource_id = expected.resource_id.parse::<uuid::Uuid>();
            let (operation_id, resource_id) = match (operation_id, resource_id) {
                (Ok(operation_id), Ok(resource_id)) => (operation_id, resource_id),
                _ => return,
            };
            publisher.publish_event(ProviderAgentEvent::ArtifactAck(
                o3k_provider::AgentArtifactAck {
                    transfer_id: expected.transfer_id,
                    command_id: expected.command_id,
                    operation_id,
                    resource_id,
                    agent_id: expected.agent_id,
                    agent_epoch: "epoch".to_owned(),
                    contiguous_bytes: expected.size_bytes,
                    next_chunk_index: expected.chunk_count,
                    state: o3k_provider::ArtifactTransferState::Committed,
                    redacted_message: None,
                },
            ));
        });

        let ack = registry
            .dispatch_artifact_and_wait(offer, data, Duration::from_secs(1))
            .await?;
        assert_eq!(ack.state, o3k_provider::ArtifactTransferState::Committed);
        Ok(())
    }

    #[tokio::test]
    async fn artifact_source_dispatch_drains_progress_acks_while_sending()
    -> Result<(), Box<dyn std::error::Error>> {
        const CHUNK_COUNT: u32 = 600;

        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, mut receiver) = mpsc::channel(8);
        registry.attach_connection("node", "epoch", sender).await?;
        let (mut offer, _) = test_artifact_offer("node");
        let data = vec![0x5a; CHUNK_COUNT as usize];
        offer.size_bytes = u64::from(CHUNK_COUNT);
        offer.chunk_size_bytes = 1;
        offer.chunk_count = CHUNK_COUNT;
        offer.sha256 = sha256_hex(&data);
        let source = std::sync::Arc::new(o3k_provider::MemoryArtifactSource::new(data));
        let operation_id = Uuid::parse_str(&offer.operation_id)?;
        let resource_id = Uuid::parse_str(&offer.resource_id)?;
        let publisher = registry.clone();
        let expected = offer.clone();
        let agent = tokio::spawn(async move {
            let mut next_chunk_index = 0u32;
            loop {
                let response = receiver.recv().await.ok_or_else(|| {
                    AgentError::Protocol("artifact stream ended before commit".to_owned())
                })?;
                let response = response.map_err(|error| AgentError::Protocol(error.to_string()))?;
                let (state, contiguous_bytes) = match response.body {
                    Some(proto::control_response::Body::ArtifactOffer(received)) => {
                        assert_eq!(received, expected);
                        (o3k_provider::ArtifactTransferState::Offered, 0)
                    }
                    Some(proto::control_response::Body::ArtifactChunk(chunk)) => {
                        assert_eq!(chunk.chunk_index, next_chunk_index);
                        assert_eq!(chunk.offset_bytes, u64::from(next_chunk_index));
                        assert_eq!(chunk.data, [0x5a]);
                        next_chunk_index += 1;
                        (
                            o3k_provider::ArtifactTransferState::Receiving,
                            u64::from(next_chunk_index),
                        )
                    }
                    Some(proto::control_response::Body::ArtifactEnd(end)) => {
                        assert_eq!(next_chunk_index, CHUNK_COUNT);
                        assert_eq!(end.sha256, expected.sha256);
                        publisher.publish_event(ProviderAgentEvent::ArtifactAck(
                            o3k_provider::AgentArtifactAck {
                                transfer_id: expected.transfer_id,
                                command_id: expected.command_id,
                                operation_id,
                                resource_id,
                                agent_id: expected.agent_id,
                                agent_epoch: "epoch".to_owned(),
                                contiguous_bytes: expected.size_bytes,
                                next_chunk_index,
                                state: o3k_provider::ArtifactTransferState::Committed,
                                redacted_message: None,
                            },
                        ));
                        return Ok(next_chunk_index);
                    }
                    _ => {
                        return Err(AgentError::Protocol(
                            "unexpected artifact response in streaming test".to_owned(),
                        ));
                    }
                };
                publisher.publish_event(ProviderAgentEvent::ArtifactAck(
                    o3k_provider::AgentArtifactAck {
                        transfer_id: expected.transfer_id.clone(),
                        command_id: expected.command_id.clone(),
                        operation_id,
                        resource_id,
                        agent_id: expected.agent_id.clone(),
                        agent_epoch: "epoch".to_owned(),
                        contiguous_bytes,
                        next_chunk_index,
                        state,
                        redacted_message: None,
                    },
                ));
            }
        });

        let ack = registry
            .dispatch_artifact_and_wait_source(offer, source, 0, Duration::from_secs(5))
            .await?;
        assert_eq!(ack.state, o3k_provider::ArtifactTransferState::Committed);
        assert_eq!(ack.next_chunk_index, CHUNK_COUNT);
        assert_eq!(agent.await??, CHUNK_COUNT);
        Ok(())
    }

    #[tokio::test]
    async fn artifact_lag_does_not_affect_queued_third_transfer()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, mut receiver) = mpsc::channel(32);
        registry.attach_connection("node", "epoch", sender).await?;
        let (first_offer, data) = test_artifact_offer("node");
        let mut second_offer = first_offer.clone();
        second_offer.transfer_id = "transfer-second".to_owned();
        second_offer.command_id = "command-second".to_owned();
        let mut third_offer = first_offer.clone();
        third_offer.transfer_id = "transfer-third".to_owned();
        third_offer.command_id = "command-third".to_owned();

        let first_task = {
            let registry = registry.clone();
            let offer = first_offer.clone();
            let data = data.clone();
            tokio::spawn(async move {
                registry
                    .dispatch_artifact_and_wait(offer, data, Duration::from_secs(5))
                    .await
            })
        };
        let second_task = {
            let registry = registry.clone();
            let offer = second_offer.clone();
            let data = data.clone();
            tokio::spawn(async move {
                registry
                    .dispatch_artifact_and_wait(offer, data, Duration::from_secs(5))
                    .await
            })
        };
        for _ in 0..6 {
            let _ = receiver.recv().await.ok_or("active artifact message")??;
        }

        let third_task = {
            let registry = registry.clone();
            let offer = third_offer.clone();
            tokio::spawn(async move {
                registry
                    .dispatch_artifact_and_wait(offer, data, Duration::from_secs(5))
                    .await
            })
        };
        tokio::task::yield_now().await;
        for index in 0..600 {
            publish_test_artifact_ack(
                &registry,
                &first_offer,
                o3k_provider::ArtifactTransferState::Receiving,
                0,
            );
            if index % 4 == 0 {
                tokio::task::yield_now().await;
            }
        }
        publish_test_artifact_ack(
            &registry,
            &first_offer,
            o3k_provider::ArtifactTransferState::Committed,
            first_offer.chunk_count,
        );
        publish_test_artifact_ack(
            &registry,
            &second_offer,
            o3k_provider::ArtifactTransferState::Committed,
            second_offer.chunk_count,
        );
        first_task.await??;
        second_task.await??;

        let committer_registry = registry.clone();
        let expected_third = third_offer.clone();
        let committer = tokio::spawn(async move {
            while let Some(response) = receiver.recv().await {
                let response = response.map_err(|error| AgentError::Protocol(error.to_string()))?;
                if matches!(
                    response.body,
                    Some(proto::control_response::Body::ArtifactEnd(ref end))
                        if end.transfer_id == expected_third.transfer_id
                ) {
                    publish_test_artifact_ack(
                        &committer_registry,
                        &expected_third,
                        o3k_provider::ArtifactTransferState::Committed,
                        expected_third.chunk_count,
                    );
                    return Ok::<(), AgentError>(());
                }
            }
            Err(AgentError::Protocol(
                "queued artifact stream ended before commit".to_owned(),
            ))
        });
        let third_ack = third_task.await??;
        committer.await??;
        assert_eq!(third_ack.transfer_id, third_offer.transfer_id);
        Ok(())
    }

    #[tokio::test]
    async fn artifact_lag_during_send_does_not_abort_progress()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (offer, _) = test_artifact_offer("node");
        let mut unrelated = offer.clone();
        unrelated.transfer_id = "unrelated-transfer".to_owned();
        unrelated.command_id = "unrelated-command".to_owned();
        let dispatch_registry = registry.clone();
        let expected = offer.clone();
        let dispatch = async move {
            for index in 0..600 {
                publish_test_artifact_ack(
                    &dispatch_registry,
                    &unrelated,
                    o3k_provider::ArtifactTransferState::Receiving,
                    0,
                );
                if index % 4 == 0 {
                    tokio::task::yield_now().await;
                }
            }
            time::sleep(Duration::from_millis(20)).await;
            publish_test_artifact_ack(
                &dispatch_registry,
                &expected,
                o3k_provider::ArtifactTransferState::Committed,
                expected.chunk_count,
            );
            Ok::<(), AgentError>(())
        };

        let ack = registry
            .dispatch_artifact_and_wait_inner(&offer, Duration::from_secs(5), |_| dispatch)
            .await?;
        assert_eq!(ack.transfer_id, offer.transfer_id);
        Ok(())
    }

    #[tokio::test]
    async fn artifact_lag_after_terminal_ack_preserves_commit()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (offer, _) = test_artifact_offer("node");
        let mut unrelated = offer.clone();
        unrelated.transfer_id = "unrelated-transfer".to_owned();
        unrelated.command_id = "unrelated-command".to_owned();
        let dispatch_registry = registry.clone();
        let expected = offer.clone();
        let dispatch = async move {
            publish_test_artifact_ack(
                &dispatch_registry,
                &expected,
                o3k_provider::ArtifactTransferState::Committed,
                expected.chunk_count,
            );
            time::sleep(Duration::from_millis(20)).await;
            for index in 0..600 {
                publish_test_artifact_ack(
                    &dispatch_registry,
                    &unrelated,
                    o3k_provider::ArtifactTransferState::Receiving,
                    0,
                );
                if index % 4 == 0 {
                    tokio::task::yield_now().await;
                }
            }
            Ok::<(), AgentError>(())
        };

        let ack = registry
            .dispatch_artifact_and_wait_inner(&offer, Duration::from_secs(5), |_| dispatch)
            .await?;
        assert_eq!(ack.transfer_id, offer.transfer_id);
        assert_eq!(ack.state, o3k_provider::ArtifactTransferState::Committed);
        Ok(())
    }

    #[tokio::test]
    async fn artifact_lag_after_send_is_unknown_outcome() -> Result<(), Box<dyn std::error::Error>>
    {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (offer, _) = test_artifact_offer("node");
        let mut unrelated = offer.clone();
        unrelated.transfer_id = "unrelated-transfer".to_owned();
        unrelated.command_id = "unrelated-command".to_owned();
        let dispatch_registry = registry.clone();
        let dispatch = async move {
            for _ in 0..600 {
                publish_test_artifact_ack(
                    &dispatch_registry,
                    &unrelated,
                    o3k_provider::ArtifactTransferState::Receiving,
                    0,
                );
            }
            Ok::<(), AgentError>(())
        };

        let result = registry
            .dispatch_artifact_and_wait_inner(&offer, Duration::from_secs(5), |_| dispatch)
            .await;
        let error = match result {
            Ok(_) => return Err("post-send lag unexpectedly committed".into()),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            AgentError::Protocol(ref message) if message == "artifact transfer outcome is unknown"
        ));
        Ok(())
    }

    #[tokio::test]
    async fn artifact_followup_rejection_stops_send_before_stream_teardown()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, mut receiver) = mpsc::channel(8);
        registry.attach_connection("node", "epoch", sender).await?;
        let (mut offer, _) = test_artifact_offer("node");
        let data = vec![0x5a; 9 * 1024 * 1024];
        offer.size_bytes = data.len() as u64;
        offer.chunk_size_bytes = MAX_ARTIFACT_CHUNK_BYTES as u32;
        offer.chunk_count = u32::try_from(data.len().div_ceil(MAX_ARTIFACT_CHUNK_BYTES))?;
        offer.sha256 = sha256_hex(&data);
        assert!(offer.chunk_count > 32);
        let source = std::sync::Arc::new(o3k_provider::MemoryArtifactSource::new(data));
        let rejecting_registry = registry.clone();
        let rejected_offer = offer.clone();
        let agent = tokio::spawn(async move {
            let response = receiver
                .recv()
                .await
                .ok_or_else(|| AgentError::Protocol("artifact offer was not sent".to_owned()))?;
            let response = response.map_err(|error| AgentError::Protocol(error.to_string()))?;
            assert!(matches!(
                response.body,
                Some(proto::control_response::Body::ArtifactOffer(_))
            ));
            publish_test_artifact_ack(
                &rejecting_registry,
                &rejected_offer,
                o3k_provider::ArtifactTransferState::Rejected,
                0,
            );
            let mut continued_chunks = 0usize;
            while let Ok(Some(response)) =
                time::timeout(Duration::from_millis(50), receiver.recv()).await
            {
                let response = response.map_err(|error| AgentError::Protocol(error.to_string()))?;
                if matches!(
                    response.body,
                    Some(proto::control_response::Body::ArtifactChunk(_))
                ) {
                    continued_chunks += 1;
                }
            }
            Ok::<usize, AgentError>(continued_chunks)
        });

        let result = registry
            .dispatch_artifact_and_wait_source(offer, source, 0, Duration::from_secs(1))
            .await;
        let error = match result {
            Ok(_) => return Err("a rejected artifact unexpectedly committed".into()),
            Err(error) => error,
        };
        let continued_chunks = agent.await??;
        assert!(
            matches!(
                error,
                AgentError::Protocol(ref message) if message == "agent rejected artifact transfer"
            ),
            "unexpected rejection outcome: {error:?}"
        );
        assert!(
            continued_chunks < 32,
            "dispatch continued for {continued_chunks} chunks after terminal rejection"
        );
        Ok(())
    }

    #[tokio::test]
    async fn artifact_simultaneous_commit_outranks_send_error()
    -> Result<(), Box<dyn std::error::Error>> {
        for index in 0..32 {
            let registry = NodeRegistry::default();
            registry.register(&register("node", "epoch")).await?;
            let (mut offer, _) = test_artifact_offer("node");
            offer.transfer_id = format!("simultaneous-commit-{index}");
            let dispatch_registry = registry.clone();
            let expected = offer.clone();
            let dispatch = async move {
                publish_test_artifact_ack(
                    &dispatch_registry,
                    &expected,
                    o3k_provider::ArtifactTransferState::Committed,
                    expected.chunk_count,
                );
                Err(AgentError::Protocol(
                    "agent control stream is closed".to_owned(),
                ))
            };
            let ack = registry
                .dispatch_artifact_and_wait_inner(&offer, Duration::from_secs(1), |_| dispatch)
                .await?;
            assert_eq!(ack.transfer_id, offer.transfer_id);
            assert_eq!(ack.state, o3k_provider::ArtifactTransferState::Committed);
        }
        Ok(())
    }

    #[tokio::test]
    async fn artifact_simultaneous_rejection_outranks_send_error()
    -> Result<(), Box<dyn std::error::Error>> {
        for index in 0..32 {
            let registry = NodeRegistry::default();
            registry.register(&register("node", "epoch")).await?;
            let (mut offer, _) = test_artifact_offer("node");
            offer.transfer_id = format!("simultaneous-rejection-{index}");
            let dispatch_registry = registry.clone();
            let expected = offer.clone();
            let dispatch = async move {
                publish_test_artifact_ack(
                    &dispatch_registry,
                    &expected,
                    o3k_provider::ArtifactTransferState::Rejected,
                    0,
                );
                Err(AgentError::Protocol(
                    "agent control stream is closed".to_owned(),
                ))
            };
            let result = registry
                .dispatch_artifact_and_wait_inner(&offer, Duration::from_secs(1), |_| dispatch)
                .await;
            let error = match result {
                Ok(_) => return Err("simultaneous rejection unexpectedly committed".into()),
                Err(error) => error,
            };
            assert!(
                matches!(
                    error,
                    AgentError::Protocol(ref message) if message == "agent rejected artifact transfer"
                ),
                "iteration {index} returned the wrong outcome: {error:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn artifact_followup_reconnect_while_queued_binds_current_epoch()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, mut old_receiver) = mpsc::channel(32);
        registry.attach_connection("node", "epoch", sender).await?;
        let (first_offer, data) = test_artifact_offer("node");
        let mut second_offer = first_offer.clone();
        second_offer.transfer_id = "transfer-second".to_owned();
        second_offer.command_id = "command-second".to_owned();
        let mut third_offer = first_offer.clone();
        third_offer.transfer_id = "transfer-third".to_owned();
        third_offer.command_id = "command-third".to_owned();

        let first_task = {
            let registry = registry.clone();
            let offer = first_offer.clone();
            let data = data.clone();
            tokio::spawn(async move {
                registry
                    .dispatch_artifact_and_wait(offer, data, Duration::from_secs(1))
                    .await
            })
        };
        let second_task = {
            let registry = registry.clone();
            let offer = second_offer.clone();
            let data = data.clone();
            tokio::spawn(async move {
                registry
                    .dispatch_artifact_and_wait(offer, data, Duration::from_secs(1))
                    .await
            })
        };
        for _ in 0..6 {
            let _ = old_receiver
                .recv()
                .await
                .ok_or("active artifact message")??;
        }

        let third_task = {
            let registry = registry.clone();
            let offer = third_offer.clone();
            let source = std::sync::Arc::new(o3k_provider::MemoryArtifactSource::new(data));
            tokio::spawn(async move {
                registry
                    .dispatch_artifact_and_wait_source(offer, source, 0, Duration::from_millis(250))
                    .await
            })
        };
        tokio::task::yield_now().await;
        registry.register(&register("node", "epoch-2")).await?;
        let (new_sender, mut new_receiver) = mpsc::channel(32);
        registry
            .attach_connection("node", "epoch-2", new_sender)
            .await?;
        publish_test_artifact_ack(
            &registry,
            &first_offer,
            o3k_provider::ArtifactTransferState::Committed,
            first_offer.chunk_count,
        );
        publish_test_artifact_ack(
            &registry,
            &second_offer,
            o3k_provider::ArtifactTransferState::Committed,
            second_offer.chunk_count,
        );
        first_task.await??;
        second_task.await??;

        let responding_registry = registry.clone();
        let expected_third = third_offer.clone();
        let responder = tokio::spawn(async move {
            let mut saw_offer = false;
            let mut saw_chunk = false;
            while let Some(response) = new_receiver.recv().await {
                let response = response.map_err(|error| AgentError::Protocol(error.to_string()))?;
                match response.body {
                    Some(proto::control_response::Body::ArtifactOffer(offer))
                        if offer.transfer_id == expected_third.transfer_id =>
                    {
                        saw_offer = true;
                    }
                    Some(proto::control_response::Body::ArtifactChunk(chunk))
                        if chunk.transfer_id == expected_third.transfer_id =>
                    {
                        saw_chunk = true;
                    }
                    Some(proto::control_response::Body::ArtifactEnd(end))
                        if end.transfer_id == expected_third.transfer_id =>
                    {
                        publish_test_artifact_ack_for_epoch(
                            &responding_registry,
                            &expected_third,
                            "epoch-2",
                            o3k_provider::ArtifactTransferState::Committed,
                            expected_third.chunk_count,
                        );
                        return Ok::<(bool, bool), AgentError>((saw_offer, saw_chunk));
                    }
                    _ => {}
                }
            }
            Err(AgentError::Protocol(
                "reconnected artifact stream ended before commit".to_owned(),
            ))
        });
        let third_ack = third_task.await??;
        assert_eq!(responder.await??, (true, true));
        assert_eq!(third_ack.transfer_id, third_offer.transfer_id);
        assert_eq!(third_ack.agent_epoch, "epoch-2");
        Ok(())
    }

    #[tokio::test]
    async fn artifact_dispatch_rejects_payload_and_fenced_offer()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&register("node", "epoch")).await?;
        let (sender, _receiver) = mpsc::channel(1);
        registry.attach_connection("node", "epoch", sender).await?;
        let (mut offer, data) = test_artifact_offer("node");
        offer.agent_id = "other-node".to_owned();
        assert!(registry.dispatch_artifact(offer, data).await.is_err());

        let (offer, mut data) = test_artifact_offer("node");
        data[0] = b'X';
        assert!(registry.dispatch_artifact(offer, data).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn artifact_transfer_requires_negotiated_capability()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        let mut request = register("node", "epoch");
        if let Some(capabilities) = request.capabilities.as_mut() {
            capabilities.flags.clear();
        }
        registry.register(&request).await?;
        let (sender, _receiver) = mpsc::channel(1);
        registry.attach_connection("node", "epoch", sender).await?;
        let (offer, data) = test_artifact_offer("node");
        let error = registry.dispatch_artifact(offer, data).await;
        assert!(error.is_err());
        if let Err(error) = error {
            assert!(error.to_string().contains("not negotiated"));
        }
        Ok(())
    }

    fn valid_create_spec() -> CreateCommandSpec {
        CreateCommandSpec {
            agent_id: "node".to_owned(),
            agent_epoch: "epoch".to_owned(),
            project_id: "project".to_owned(),
            operation_id: Uuid::new_v5(&Uuid::NAMESPACE_URL, b"fake-operation").to_string(),
            resource_id: Uuid::new_v5(&Uuid::NAMESPACE_URL, b"fake-resource").to_string(),
            idempotency_key: "fake-create".to_owned(),
            deadline_unix_ms: unix_ms().saturating_add(10_000),
            image_id: "image-1".to_owned(),
            flavor_id: "flavor-1".to_owned(),
            image_artifact_id: "image-artifact-1".to_owned(),
            image_sha256: "a".repeat(64),
            image_format: "qcow2".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            disk_gib: 10,
            config_drive: Some(o3k_provider::ResolvedConfigDrive {
                artifact_id: "config-drive-1".to_owned(),
                sha256: "b".repeat(64),
            }),
            network_attachments: vec![NetworkAttachmentSpec {
                port_id: "port-1".to_owned(),
                mac: "02:00:00:00:00:01".to_owned(),
                fixed_ipv4: "192.0.2.10".to_owned(),
                subnet_cidr: "192.0.2.0/24".to_owned(),
                gateway_ipv4: "192.0.2.1".to_owned(),
            }],
        }
    }

    fn fake_create_command() -> Result<proto::Command, AgentError> {
        build_create_command(valid_create_spec())
    }

    #[test]
    fn resolved_create_inputs_reject_paths_digests_and_duplicate_ports() {
        let mut invalid = valid_create_spec();
        invalid.image_artifact_id = "/var/lib/o3k/image.qcow2".to_owned();
        assert!(build_create_command(invalid).is_err());

        let mut invalid = valid_create_spec();
        invalid.image_sha256 = "not-a-sha256".to_owned();
        assert!(build_create_command(invalid).is_err());

        let mut invalid = valid_create_spec();
        invalid.network_attachments.push(NetworkAttachmentSpec {
            port_id: "port-1".to_owned(),
            mac: "02:00:00:00:00:02".to_owned(),
            fixed_ipv4: "192.0.2.11".to_owned(),
            subnet_cidr: "192.0.2.0/24".to_owned(),
            gateway_ipv4: "192.0.2.1".to_owned(),
        });
        assert!(build_create_command(invalid).is_err());

        let mut invalid = valid_create_spec();
        invalid.network_attachments.clear();
        assert!(build_create_command(invalid).is_err());
    }

    #[test]
    fn create_command_accepts_scoped_idempotency_keys_with_resource_paths() {
        let mut spec = valid_create_spec();
        spec.idempotency_key = "scope:create:server/resource".to_owned();
        assert!(build_create_command(spec).is_ok());

        let mut invalid = valid_create_spec();
        invalid.idempotency_key = "scope:create:server/resource with spaces".to_owned();
        assert!(build_create_command(invalid).is_err());
    }

    #[test]
    fn create_command_carries_deterministic_artifact_transfer_identities() -> Result<(), AgentError>
    {
        let command = fake_create_command()?;
        let Some(proto::command::Action::Create(create)) = command.action.as_ref() else {
            return Err(AgentError::Protocol("expected create action".to_owned()));
        };
        let Some(resolved) = create.resolved.as_ref() else {
            return Err(AgentError::Protocol("expected resolved inputs".to_owned()));
        };
        assert_eq!(
            resolved
                .image_transfer
                .as_ref()
                .map(|reference| reference.transfer_id.clone())
                .unwrap_or_default(),
            deterministic_artifact_transfer_id(
                &command.command_id,
                proto::ArtifactKind::ImageBase,
                "image-artifact-1",
            )
        );
        assert_eq!(
            resolved
                .config_drive_transfer
                .as_ref()
                .map(|reference| reference.transfer_id.clone())
                .unwrap_or_default(),
            deterministic_artifact_transfer_id(
                &command.command_id,
                proto::ArtifactKind::ConfigDriveIso,
                "config-drive-1",
            )
        );
        Ok(())
    }

    #[test]
    fn proto_create_rejects_missing_or_expired_transfer_references() -> Result<(), AgentError> {
        let mut command = fake_create_command()?;
        let Some(proto::command::Action::Create(create)) = command.action.as_mut() else {
            return Err(AgentError::Protocol("expected create action".to_owned()));
        };
        let Some(resolved) = create.resolved.as_mut() else {
            return Err(AgentError::Protocol("expected resolved inputs".to_owned()));
        };
        resolved.image_transfer = None;
        let _ = create;
        assert!(validate_command_action(&command, true).is_err());

        let mut command = fake_create_command()?;
        let Some(proto::command::Action::Create(create)) = command.action.as_mut() else {
            return Err(AgentError::Protocol("expected create action".to_owned()));
        };
        let Some(resolved) = create.resolved.as_mut() else {
            return Err(AgentError::Protocol("expected resolved inputs".to_owned()));
        };
        if let Some(reference) = resolved.image_transfer.as_mut() {
            reference.expires_at_unix_ms = unix_ms().saturating_sub(1);
        }
        let _ = create;
        assert!(validate_command_action(&command, true).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn fake_create_is_idempotent_and_delete_is_absent_safe()
    -> Result<(), Box<dyn std::error::Error>> {
        let executor = FakeCommandExecutor::default();
        let command = fake_create_command()?;
        let first = executor.execute(&command).await?;
        let second = executor.execute(&command).await?;
        assert_eq!(first, second);
        assert_eq!(executor.resource_count(), 1);
        assert_eq!(executor.artifact_count(), 3);

        let mut changed = command.clone();
        changed.payload_fingerprint_sha256 = "changed-fingerprint".to_owned();
        assert!(executor.execute(&changed).await.is_err());
        let delete = proto::Command {
            action: Some(proto::command::Action::Delete(proto::DeleteCommand {})),
            ..command
        };
        executor.execute(&delete).await?;
        executor.execute(&delete).await?;
        assert_eq!(executor.resource_count(), 0);
        assert_eq!(executor.artifact_count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn fake_executor_rejects_unresolved_create_commands() -> Result<(), AgentError> {
        let executor = FakeCommandExecutor::default();
        let mut command = fake_create_command()?;
        if let Some(proto::command::Action::Create(create)) = command.action.as_mut() {
            create.resolved = None;
        }
        assert!(executor.execute(&command).await.is_err());
        assert_eq!(executor.resource_count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn fake_executor_reads_bounded_console_output() -> Result<(), AgentError> {
        let executor = FakeCommandExecutor::default();
        let create = fake_create_command()?;
        executor.execute(&create).await?;
        let mut console = create;
        console.action = Some(proto::command::Action::ConsoleLog(
            proto::ConsoleLogCommand {
                offset: 5,
                max_bytes: 4,
            },
        ));
        let result = executor.execute(&console).await?;
        let output = result.console_log.ok_or_else(|| {
            AgentError::Protocol("fake console output was not returned".to_owned())
        })?;
        assert_eq!(output.bytes, b"boot");
        assert_eq!(output.offset, 5);
        assert!(output.truncated);
        assert!(!output.complete);
        Ok(())
    }

    #[tokio::test]
    async fn successful_command_results_become_complete_observations()
    -> Result<(), Box<dyn std::error::Error>> {
        let executor = FakeCommandExecutor::default();
        let create = fake_create_command()?;
        executor.execute(&create).await?;

        let mut start = create.clone();
        start.operation_id = "start-operation".to_owned();
        start.action = Some(proto::command::Action::Start(proto::StartCommand {}));
        let lifecycle_result = executor.execute(&start).await?;
        let lifecycle_observation =
            observation_from_result("node", "epoch", &start, &lifecycle_result, 7);
        assert_eq!(lifecycle_observation.operation_id, "start-operation");
        assert_eq!(lifecycle_observation.resource_id, start.resource_id);
        assert_eq!(
            lifecycle_observation.provider_resource_id,
            lifecycle_result.provider_resource_id
        );
        assert_eq!(
            lifecycle_observation.operation_state,
            proto::OperationState::Succeeded as i32
        );
        assert_eq!(
            lifecycle_observation.state,
            proto::ResourceState::Running as i32
        );
        assert!(lifecycle_observation.console_log_bytes.is_empty());
        assert_eq!(lifecycle_observation.console_log_offset, 0);
        assert!(!lifecycle_observation.console_log_complete);
        assert!(!lifecycle_observation.console_log_truncated);

        let mut console = create;
        console.operation_id = "console-operation".to_owned();
        console.action = Some(proto::command::Action::ConsoleLog(
            proto::ConsoleLogCommand {
                offset: 5,
                max_bytes: 4,
            },
        ));
        let console_result = executor.execute(&console).await?;
        let console_observation =
            observation_from_result("node", "epoch", &console, &console_result, 8);
        assert_eq!(
            console_observation.state,
            proto::ResourceState::Running as i32
        );
        assert_eq!(console_observation.console_log_bytes, b"boot");
        assert_eq!(console_observation.console_log_offset, 5);
        assert!(!console_observation.console_log_complete);
        assert!(console_observation.console_log_truncated);
        Ok(())
    }

    #[tokio::test]
    async fn terminal_failed_result_is_reported_as_failed_not_unknown()
    -> Result<(), Box<dyn std::error::Error>> {
        let command = fake_create_command()?;
        let result = CommandExecutionResult {
            state: proto::OperationState::Failed as i32,
            error_category: proto::ErrorCategory::Terminal as i32,
            resource_state: proto::ResourceState::Error as i32,
            redacted_message: "definitive pre-definition failure".to_owned(),
            provider_resource_id: String::new(),
            console_log: None,
            block_device: None,
        };
        let entry = JournalEntry {
            command: command.clone(),
            state: JournalState::Terminal,
            accepted_sequence: 1,
            last_sequence: 2,
            result: Some(result),
        };
        let (tx, mut rx) = mpsc::channel(4);
        replay_journal_entry(&tx, &entry, &command, "agent-1", "epoch-1").await?;
        drop(tx);
        let mut bodies = Vec::new();
        while let Some(request) = rx.recv().await {
            bodies.push(request.body.ok_or("control request body is missing")?);
        }
        assert_eq!(bodies.len(), 2);
        match &bodies[0] {
            proto::control_request::Body::Observation(observation) => {
                assert_eq!(
                    observation.operation_state,
                    proto::OperationState::Failed as i32
                );
                assert_eq!(observation.state, proto::ResourceState::Error as i32);
            }
            _ => return Err("expected observation before operation update".into()),
        }
        match &bodies[1] {
            proto::control_request::Body::Operation(update) => {
                assert_eq!(update.state, proto::OperationState::Failed as i32);
                assert_eq!(update.error_category, proto::ErrorCategory::Terminal as i32);
                assert_eq!(update.operation_sequence, 2);
            }
            _ => return Err("expected operation update after observation".into()),
        }
        Ok(())
    }

    #[tokio::test]
    async fn fake_create_failure_cleans_each_owned_stage() -> Result<(), Box<dyn std::error::Error>>
    {
        for stage in [
            FakeFailureStage::Image,
            FakeFailureStage::Network,
            FakeFailureStage::Domain,
        ] {
            let executor = FakeCommandExecutor::default();
            executor.set_failure_stage(Some(stage))?;
            assert!(executor.execute(&fake_create_command()?).await.is_err());
            assert_eq!(executor.resource_count(), 0);
            assert_eq!(executor.artifact_count(), 0);
        }
        Ok(())
    }

    #[test]
    fn create_command_identity_and_fingerprint_are_deterministic() -> Result<(), AgentError> {
        let deadline = unix_ms().saturating_add(10_000);
        let first = build_create_command(CreateCommandSpec {
            agent_id: "node".to_owned(),
            agent_epoch: "epoch".to_owned(),
            project_id: "project".to_owned(),
            operation_id: "operation-1".to_owned(),
            resource_id: "resource-1".to_owned(),
            idempotency_key: "request-1".to_owned(),
            deadline_unix_ms: deadline,
            image_id: "image-1".to_owned(),
            flavor_id: "flavor-1".to_owned(),
            image_artifact_id: "image-artifact-1".to_owned(),
            image_sha256: "a".repeat(64),
            image_format: "qcow2".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            disk_gib: 10,
            config_drive: Some(o3k_provider::ResolvedConfigDrive {
                artifact_id: "config-drive-1".to_owned(),
                sha256: "b".repeat(64),
            }),
            network_attachments: vec![NetworkAttachmentSpec {
                port_id: "port-1".to_owned(),
                mac: "02:00:00:00:00:01".to_owned(),
                fixed_ipv4: "192.0.2.10".to_owned(),
                subnet_cidr: "192.0.2.0/24".to_owned(),
                gateway_ipv4: "192.0.2.1".to_owned(),
            }],
        })?;
        let second = build_create_command(CreateCommandSpec {
            agent_id: "node".to_owned(),
            agent_epoch: "epoch".to_owned(),
            project_id: "project".to_owned(),
            operation_id: "operation-1".to_owned(),
            resource_id: "resource-1".to_owned(),
            idempotency_key: "request-1".to_owned(),
            deadline_unix_ms: deadline,
            image_id: "image-1".to_owned(),
            flavor_id: "flavor-1".to_owned(),
            image_artifact_id: "image-artifact-1".to_owned(),
            image_sha256: "a".repeat(64),
            image_format: "qcow2".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            disk_gib: 10,
            config_drive: Some(o3k_provider::ResolvedConfigDrive {
                artifact_id: "config-drive-1".to_owned(),
                sha256: "b".repeat(64),
            }),
            network_attachments: vec![NetworkAttachmentSpec {
                port_id: "port-1".to_owned(),
                mac: "02:00:00:00:00:01".to_owned(),
                fixed_ipv4: "192.0.2.10".to_owned(),
                subnet_cidr: "192.0.2.0/24".to_owned(),
                gateway_ipv4: "192.0.2.1".to_owned(),
            }],
        })?;
        assert_eq!(first, second);
        let changed = build_create_command(CreateCommandSpec {
            agent_id: "node".to_owned(),
            agent_epoch: "epoch".to_owned(),
            project_id: "project".to_owned(),
            operation_id: "operation-1".to_owned(),
            resource_id: "resource-1".to_owned(),
            idempotency_key: "request-1".to_owned(),
            deadline_unix_ms: deadline,
            image_id: "image-1".to_owned(),
            flavor_id: "flavor-1".to_owned(),
            image_artifact_id: "image-artifact-1".to_owned(),
            image_sha256: "a".repeat(64),
            image_format: "qcow2".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            disk_gib: 10,
            config_drive: Some(o3k_provider::ResolvedConfigDrive {
                artifact_id: "config-drive-1".to_owned(),
                sha256: "b".repeat(64),
            }),
            network_attachments: vec![NetworkAttachmentSpec {
                port_id: "port-2".to_owned(),
                mac: "02:00:00:00:00:02".to_owned(),
                fixed_ipv4: "192.0.2.11".to_owned(),
                subnet_cidr: "192.0.2.0/24".to_owned(),
                gateway_ipv4: "192.0.2.1".to_owned(),
            }],
        })?;
        assert_eq!(first.command_id, changed.command_id);
        assert_ne!(
            first.payload_fingerprint_sha256,
            changed.payload_fingerprint_sha256
        );
        Ok(())
    }

    #[test]
    fn config_drive_absence_is_explicit_and_fingerprinted() -> Result<(), AgentError> {
        let deadline = unix_ms().saturating_add(10_000);
        let mut no_drive_spec = valid_create_spec();
        no_drive_spec.operation_id = "config-drive-optional-operation".to_owned();
        no_drive_spec.resource_id = "config-drive-optional-resource".to_owned();
        no_drive_spec.idempotency_key = "config-drive-optional".to_owned();
        no_drive_spec.config_drive = None;
        no_drive_spec.deadline_unix_ms = deadline;

        let no_drive = build_create_command(no_drive_spec.clone())?;
        let repeated_no_drive = build_create_command(no_drive_spec)?;
        assert_eq!(no_drive, repeated_no_drive);
        validate_proto_create_identity(&no_drive)?;
        let Some(proto::command::Action::Create(no_drive_create)) = no_drive.action.as_ref() else {
            return Err(AgentError::Protocol("expected create action".to_owned()));
        };
        let Some(no_drive_resolved) = no_drive_create.resolved.as_ref() else {
            return Err(AgentError::Protocol("expected resolved inputs".to_owned()));
        };
        assert_eq!(no_drive_resolved.config_drive_enabled, Some(false));
        assert!(no_drive_resolved.config_drive_artifact_id.is_empty());
        assert!(no_drive_resolved.config_drive_sha256.is_empty());
        assert!(no_drive_resolved.config_drive_transfer.is_none());

        let identity = PathBuf::from(format!(
            "/tmp/o3k-config-drive-optional-journal-{}",
            std::process::id()
        ));
        let path = command_journal_file(&identity);
        let _ = fs::remove_file(&path);
        let mut journal = CommandJournal::open(&identity, "node")?;
        if !matches!(journal.accept(&no_drive)?, JournalDecision::New { .. }) {
            return Err(AgentError::Protocol(
                "no-config-drive command unexpectedly replayed".to_owned(),
            ));
        }
        drop(journal);
        let reopened = CommandJournal::open(&identity, "node")?;
        assert!(matches!(
            reopened.entries.values().next().map(|entry| entry.state),
            Some(JournalState::Unknown)
        ));
        assert_eq!(
            reopened
                .entries
                .values()
                .next()
                .map(|entry| entry.command.payload_fingerprint_sha256.as_str()),
            Some(no_drive.payload_fingerprint_sha256.as_str())
        );
        fs::remove_file(path).map_err(AgentError::IdentityStore)?;

        let mut with_drive_spec = valid_create_spec();
        with_drive_spec.operation_id = "config-drive-optional-operation".to_owned();
        with_drive_spec.resource_id = "config-drive-optional-resource".to_owned();
        with_drive_spec.idempotency_key = "config-drive-optional".to_owned();
        with_drive_spec.deadline_unix_ms = deadline;
        let with_drive = build_create_command(with_drive_spec)?;
        assert_ne!(
            no_drive.payload_fingerprint_sha256,
            with_drive.payload_fingerprint_sha256
        );

        let mut malformed = no_drive.clone();
        if let Some(proto::command::Action::Create(create)) = malformed.action.as_mut()
            && let Some(resolved) = create.resolved.as_mut()
        {
            resolved.config_drive_artifact_id = "config-drive-1".to_owned();
        }
        assert!(validate_proto_create_identity(&malformed).is_err());

        let mut legacy_complete = with_drive.clone();
        if let Some(proto::command::Action::Create(create)) = legacy_complete.action.as_mut()
            && let Some(resolved) = create.resolved.as_mut()
        {
            resolved.config_drive_enabled = None;
        }
        assert!(validate_proto_create_identity(&legacy_complete).is_ok());

        let mut legacy_absent = no_drive;
        if let Some(proto::command::Action::Create(create)) = legacy_absent.action.as_mut()
            && let Some(resolved) = create.resolved.as_mut()
        {
            resolved.config_drive_enabled = None;
        }
        assert!(validate_proto_create_identity(&legacy_absent).is_err());
        Ok(())
    }

    #[test]
    fn command_journal_deduplicates_and_marks_inflight_unknown() -> Result<(), AgentError> {
        let identity = PathBuf::from(format!("/tmp/o3k-command-journal-{}", std::process::id()));
        let path = command_journal_file(&identity);
        let _ = fs::remove_file(&path);
        let command = fake_create_command()?;
        let mut journal = CommandJournal::open(&identity, "node")?;
        let decision = journal.accept(&command)?;
        let key = match decision {
            JournalDecision::New { key, .. } => key,
            JournalDecision::Existing(_) => {
                return Err(AgentError::Protocol(
                    "journal unexpectedly deduplicated".to_owned(),
                ));
            }
        };
        journal.mark_running(&key)?;
        assert!(matches!(
            journal.accept(&command)?,
            JournalDecision::Existing(_)
        ));
        let mut conflicting = command.clone();
        conflicting.payload_fingerprint_sha256 = "f".repeat(64);
        assert!(journal.accept(&conflicting).is_err());
        drop(journal);

        let reopened = CommandJournal::open(&identity, "node")?;
        assert!(matches!(
            reopened.entries.values().next().map(|entry| entry.state),
            Some(JournalState::Unknown)
        ));
        fs::remove_file(path).map_err(AgentError::IdentityStore)?;
        Ok(())
    }

    /// Host-reboot restoration authority (issue #613 blocker A): the journal
    /// must expose the LAST terminal lifecycle mutation per resource — a
    /// stop after a create wins over the create, an accepted-but-unfinished
    /// mutation excludes the resource (the control plane owns that
    /// convergence), and passive console/inspect entries never count.
    #[test]
    fn journal_last_lifecycle_states_prefer_latest_terminal_mutation() -> Result<(), AgentError> {
        let identity = PathBuf::from(format!(
            "/tmp/o3k-journal-last-states-{}",
            std::process::id()
        ));
        let path = command_journal_file(&identity);
        let _ = fs::remove_file(&path);
        let mut journal = CommandJournal::open(&identity, "node")?;

        let accept_and_complete =
            |journal: &mut CommandJournal, command: &proto::Command, resource_state: i32| {
                let decision = journal
                    .accept(command)
                    .map_err(|error| AgentError::Protocol(format!("accept failed: {error}")))?;
                let key = match decision {
                    JournalDecision::New { key, .. } => key,
                    JournalDecision::Existing(_) => {
                        return Err(AgentError::Protocol(
                            "journal unexpectedly deduplicated".to_owned(),
                        ));
                    }
                };
                journal
                    .complete(&key, fake_success("provider-a".to_owned(), resource_state))
                    .map_err(|error| AgentError::Protocol(format!("complete failed: {error}")))?;
                Ok(())
            };

        // Resource "server-a": create (running) followed by a stop (stopped).
        let create_a = build_create_command(CreateCommandSpec {
            agent_id: "node".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            project_id: "project-a".to_owned(),
            operation_id: Uuid::now_v7().to_string(),
            resource_id: "server-a".to_owned(),
            idempotency_key: "create-a".to_owned(),
            deadline_unix_ms: unix_ms() + 60_000,
            image_id: "image-1".to_owned(),
            flavor_id: "flavor-1".to_owned(),
            image_artifact_id: "image-artifact-1".to_owned(),
            image_sha256: "a".repeat(64),
            image_format: "qcow2".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            disk_gib: 10,
            config_drive: Some(o3k_provider::ResolvedConfigDrive {
                artifact_id: "config-drive-1".to_owned(),
                sha256: "b".repeat(64),
            }),
            network_attachments: vec![NetworkAttachmentSpec {
                port_id: "port-1".to_owned(),
                mac: "02:00:00:00:00:01".to_owned(),
                fixed_ipv4: "192.0.2.10".to_owned(),
                subnet_cidr: "192.0.2.0/24".to_owned(),
                gateway_ipv4: "192.0.2.1".to_owned(),
            }],
        })?;
        accept_and_complete(
            &mut journal,
            &create_a,
            proto::ResourceState::Running as i32,
        )?;
        let stop_a = build_lifecycle_command(
            LifecycleCommand::Stop,
            "node",
            "epoch-1",
            &Uuid::now_v7().to_string(),
            "server-a",
        )?;
        accept_and_complete(&mut journal, &stop_a, proto::ResourceState::Stopped as i32)?;

        // Resource "server-b": start (running) only.
        let start_b = build_lifecycle_command(
            LifecycleCommand::Start,
            "node",
            "epoch-1",
            &Uuid::now_v7().to_string(),
            "server-b",
        )?;
        accept_and_complete(&mut journal, &start_b, proto::ResourceState::Running as i32)?;

        // Resource "server-c": an accepted create that never completed; the
        // resource must be excluded (no proof of any executed outcome).
        let create_c = build_create_command(CreateCommandSpec {
            agent_id: "node".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            project_id: "project-a".to_owned(),
            operation_id: Uuid::now_v7().to_string(),
            resource_id: "server-c".to_owned(),
            idempotency_key: "create-c".to_owned(),
            deadline_unix_ms: unix_ms() + 60_000,
            image_id: "image-1".to_owned(),
            flavor_id: "flavor-1".to_owned(),
            image_artifact_id: "image-artifact-1".to_owned(),
            image_sha256: "a".repeat(64),
            image_format: "qcow2".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            disk_gib: 10,
            config_drive: Some(o3k_provider::ResolvedConfigDrive {
                artifact_id: "config-drive-1".to_owned(),
                sha256: "b".repeat(64),
            }),
            network_attachments: vec![NetworkAttachmentSpec {
                port_id: "port-2".to_owned(),
                mac: "02:00:00:00:00:02".to_owned(),
                fixed_ipv4: "192.0.2.11".to_owned(),
                subnet_cidr: "192.0.2.0/24".to_owned(),
                gateway_ipv4: "192.0.2.1".to_owned(),
            }],
        })?;
        assert!(matches!(
            journal.accept(&create_c)?,
            JournalDecision::New { .. }
        ));

        let states = journal.last_lifecycle_resource_states();
        assert_eq!(
            states.get("server-a").map(|(_, state)| *state),
            Some(proto::ResourceState::Stopped),
            "the stop after the create must be the last lifecycle state"
        );
        assert_eq!(
            states.get("server-b").map(|(_, state)| *state),
            Some(proto::ResourceState::Running),
            "a terminal start must be the last lifecycle state"
        );
        assert!(
            !states.contains_key("server-c"),
            "an unfinished mutation has no provable outcome and must be excluded"
        );
        let attachments = load_journal_successful_create_network_attachments(&identity, "node")?;
        assert_eq!(
            attachments.get("server-a"),
            Some(&vec![NetworkAttachmentSpec {
                port_id: "port-1".to_owned(),
                mac: "02:00:00:00:00:01".to_owned(),
                fixed_ipv4: "192.0.2.10".to_owned(),
                subnet_cidr: "192.0.2.0/24".to_owned(),
                gateway_ipv4: "192.0.2.1".to_owned(),
            }]),
            "startup projection retains the last accepted guest attachment identity"
        );
        assert!(
            !attachments.contains_key("server-c"),
            "an unfinished create cannot authorize external TAP attachment"
        );
        fs::remove_file(path).map_err(AgentError::IdentityStore)?;
        Ok(())
    }

    fn expire_create_transfers(command: &mut proto::Command) -> Result<(), AgentError> {
        let Some(proto::command::Action::Create(create)) = command.action.as_mut() else {
            return Err(AgentError::Protocol("expected create action".to_owned()));
        };
        let Some(resolved) = create.resolved.as_mut() else {
            return Err(AgentError::Protocol("expected resolved inputs".to_owned()));
        };
        let expired = unix_ms().saturating_sub(1);
        if let Some(reference) = resolved.image_transfer.as_mut() {
            reference.expires_at_unix_ms = expired;
        }
        if let Some(reference) = resolved.config_drive_transfer.as_mut() {
            reference.expires_at_unix_ms = expired;
        }
        // The command deadline and the embedded transfer expiry are the same
        // value at build time; a restart after the deadline sees both in the
        // past. The transfer fields are part of the canonical payload, so
        // recompute the fingerprint that admission would have recorded.
        command.deadline_unix_ms = expired;
        command.payload_fingerprint_sha256 = command_payload_fingerprint(command)?;
        Ok(())
    }

    #[test]
    fn journal_decode_ignores_transfer_expiry_for_admitted_create() -> Result<(), AgentError> {
        // A journaled create was already admitted when accepted, so decoding
        // the journal on a later restart must accept it regardless of age:
        // the embedded transfer references expire with the command deadline
        // (seconds after build), and rejecting them bricks every subsequent
        // agent restart on the first journaled create (issue #87: SIGKILL
        // 0.11s after accept, then every restart exits
        // "create command resolved inputs are invalid" before any network
        // connect). This mirrors the artifact-statuses replay fix (#78/#542):
        // expiry fences new transfer admission, not replay of admitted work.
        let identity = PathBuf::from(format!(
            "/tmp/o3k-journal-expired-create-{}",
            std::process::id()
        ));
        let path = command_journal_file(&identity);
        let _ = fs::remove_file(&path);
        let command = fake_create_command()?;
        let mut expired_command = command.clone();
        expire_create_transfers(&mut expired_command)?;

        // Admission still rejects the expired command; only decode/replay is
        // exempt from the fence.
        let mut probe = CommandJournal::open(&identity, "node")?;
        assert!(probe.accept(&expired_command).is_err());
        drop(probe);

        let key = journal_key("node", &command.operation_id);
        let mut journal = CommandJournal::open(&identity, "node")?;
        assert!(matches!(
            journal.accept(&command)?,
            JournalDecision::New { .. }
        ));
        journal
            .entries
            .get_mut(&key)
            .ok_or_else(|| AgentError::Protocol("command journal entry is missing".to_owned()))?
            .command = expired_command;
        let expired_fingerprint = journal
            .entries
            .get(&key)
            .ok_or_else(|| AgentError::Protocol("journaled command is missing".to_owned()))?
            .command
            .payload_fingerprint_sha256
            .clone();
        journal.persist()?;
        drop(journal);

        // Restart after the command deadline: decode must succeed and the
        // journaled command must survive for replay.
        let reopened = CommandJournal::open(&identity, "node")?;
        let entry = reopened
            .entries
            .get(&key)
            .ok_or_else(|| AgentError::Protocol("journaled command is missing".to_owned()))?;
        assert_eq!(entry.command.command_id, command.command_id);
        assert_eq!(entry.command.operation_id, command.operation_id);
        assert_eq!(
            entry.command.payload_fingerprint_sha256,
            expired_fingerprint
        );
        fs::remove_file(path).map_err(AgentError::IdentityStore)?;
        Ok(())
    }

    #[test]
    fn journal_decode_keeps_committed_create_past_its_deadline() -> Result<(), AgentError> {
        // The real-host case: the restart bricked on an earlier COMPLETED
        // create whose deadline (and embedded transfer expiry) had passed six
        // minutes before the agent restart; a terminal record must decode and
        // keep its committed result.
        let identity = PathBuf::from(format!(
            "/tmp/o3k-journal-expired-terminal-{}",
            std::process::id()
        ));
        let path = command_journal_file(&identity);
        let _ = fs::remove_file(&path);
        let command = fake_create_command()?;
        let key = journal_key("node", &command.operation_id);
        let mut journal = CommandJournal::open(&identity, "node")?;
        let decision = journal.accept(&command)?;
        let accepted_key = match decision {
            JournalDecision::New { key, .. } => key,
            JournalDecision::Existing(_) => {
                return Err(AgentError::Protocol(
                    "journal unexpectedly deduplicated".to_owned(),
                ));
            }
        };
        assert_eq!(accepted_key, key);
        journal.complete(
            &key,
            fake_success(
                "fake-provider-1".to_owned(),
                proto::ResourceState::Running as i32,
            ),
        )?;
        expire_create_transfers(
            &mut journal
                .entries
                .get_mut(&key)
                .ok_or_else(|| AgentError::Protocol("command journal entry is missing".to_owned()))?
                .command,
        )?;
        journal.persist()?;
        drop(journal);

        let reopened = CommandJournal::open(&identity, "node")?;
        let entry = reopened
            .entries
            .get(&key)
            .ok_or_else(|| AgentError::Protocol("journaled command is missing".to_owned()))?;
        assert!(matches!(entry.state, JournalState::Terminal));
        let result = entry
            .result
            .as_ref()
            .ok_or_else(|| AgentError::Protocol("terminal result is missing".to_owned()))?;
        assert_eq!(result.provider_resource_id, "fake-provider-1");
        fs::remove_file(path).map_err(AgentError::IdentityStore)?;
        Ok(())
    }

    #[test]
    fn command_journal_round_trips_block_device_observations() -> Result<(), AgentError> {
        let identity = PathBuf::from(format!(
            "/tmp/o3k-journal-block-device-{}",
            std::process::id()
        ));
        let path = command_journal_file(&identity);
        let _ = fs::remove_file(&path);
        let command = fake_create_command()?;
        let key = journal_key("node", &command.operation_id);
        let mut journal = CommandJournal::open(&identity, "node")?;
        assert!(matches!(
            journal.accept(&command)?,
            JournalDecision::New { .. }
        ));
        let mut result = fake_success(
            "fake-provider-1".to_owned(),
            proto::ResourceState::Running as i32,
        );
        result.block_device = Some(proto::BlockDeviceObservation {
            volume_id: "volume-1".to_owned(),
            attachment_id: "attachment-1".to_owned(),
            driver_volume_type: "iscsi".to_owned(),
            device_path: "/dev/vdb".to_owned(),
            host_path: "/dev/sdb".to_owned(),
            attached: true,
            found: true,
            initiator: "iqn.1993-08.org.debian:01:o3k".to_owned(),
            host_name: "compute-host".to_owned(),
            ip_address: "192.0.2.10".to_owned(),
            iscsi_logged_in: true,
        });
        journal.complete(&key, result)?;
        drop(journal);

        let reopened = CommandJournal::open(&identity, "node")?;
        let saved = reopened
            .entries
            .get(&key)
            .and_then(|entry| entry.result.as_ref())
            .and_then(|result| result.block_device.as_ref())
            .ok_or_else(|| {
                AgentError::Protocol("block-device journal result was not restored".to_owned())
            })?;
        assert_eq!(saved.volume_id, "volume-1");
        assert_eq!(saved.host_path, "/dev/sdb");
        assert!(saved.attached);
        fs::remove_file(path).map_err(AgentError::IdentityStore)?;
        Ok(())
    }

    #[test]
    fn console_commands_with_distinct_operations_do_not_conflict() -> Result<(), AgentError> {
        // Each console API request is a distinct operation. Two sequential
        // polls for the same server, offset, and bound must both be accepted;
        // sharing a deterministic idempotency key across operations would make
        // the second poll conflict with the durable record and starve the
        // caller of any terminal observation.
        let identity = PathBuf::from(format!(
            "/tmp/o3k-command-journal-console-{}",
            std::process::id()
        ));
        let path = command_journal_file(&identity);
        let _ = fs::remove_file(&path);
        let mut journal = CommandJournal::open(&identity, "node")?;
        let first =
            build_console_log_command("node", "epoch", "operation-1", "resource-1", 0, 1024)?;
        let second =
            build_console_log_command("node", "epoch", "operation-2", "resource-1", 0, 1024)?;
        assert!(matches!(
            journal.accept(&first)?,
            JournalDecision::New { .. }
        ));
        assert!(matches!(
            journal.accept(&second)?,
            JournalDecision::New { .. }
        ));
        drop(journal);
        fs::remove_file(path).map_err(AgentError::IdentityStore)?;
        Ok(())
    }

    #[test]
    fn lifecycle_commands_are_fenced_and_deterministic() -> Result<(), AgentError> {
        let first = build_lifecycle_command(
            LifecycleCommand::HardReboot,
            "agent-1",
            "epoch-1",
            "operation-1",
            "resource-1",
        )?;
        let second = build_lifecycle_command(
            LifecycleCommand::HardReboot,
            "agent-1",
            "epoch-1",
            "operation-1",
            "resource-1",
        )?;
        let first_deadline = first.deadline_unix_ms;
        let second_deadline = second.deadline_unix_ms;
        let mut normalized_second = second.clone();
        normalized_second.deadline_unix_ms = first_deadline;
        assert_eq!(first, normalized_second);
        assert!(first_deadline > unix_ms());
        assert!(second_deadline > unix_ms());
        assert!(first.deadline_unix_ms > unix_ms());
        assert!(first.idempotency_key.starts_with("hard-reboot:resource-1:"));
        assert!(matches!(
            first.action,
            Some(proto::command::Action::Reboot(proto::RebootCommand {
                r#type: value
            })) if value == proto::reboot_command::RebootType::Hard as i32
        ));
        assert!(
            build_lifecycle_command(
                LifecycleCommand::Delete,
                "agent/invalid",
                "epoch-1",
                "operation-1",
                "resource-1",
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn console_query_command_is_bounded_and_fenced() -> Result<(), AgentError> {
        let command =
            build_console_log_command("agent-1", "epoch-1", "operation-1", "resource-1", 12, 128)?;
        assert_eq!(command.agent_id, "agent-1");
        assert_eq!(command.agent_epoch, "epoch-1");
        assert!(command.deadline_unix_ms > unix_ms());
        assert!(matches!(
            command.action,
            Some(proto::command::Action::ConsoleLog(
                proto::ConsoleLogCommand {
                    offset: 12,
                    max_bytes: 128,
                }
            ))
        ));
        assert!(
            build_console_log_command("agent-1", "epoch-1", "operation-1", "resource-1", 0, 0,)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn identity_is_stable_and_temporary_file_is_not_exposed()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!("o3k-agent-identity-{}", Uuid::now_v7()));
        let first = load_or_create_identity(&path)?;
        let second = load_or_create_identity(&path)?;
        assert_eq!(first, second);
        assert!(!format!("{first:?}").contains("private"));
        fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn administrative_state_defaults_and_round_trips_atomically()
    -> Result<(), Box<dyn std::error::Error>> {
        let identity = std::env::temp_dir().join(format!("o3k-agent-state-{}", Uuid::now_v7()));
        let state_path = administrative_state_file(&identity);
        assert_eq!(
            load_administrative_state(&state_path)?,
            proto::AdministrativeState::Enabled
        );
        persist_administrative_state(&state_path, proto::AdministrativeState::Draining)?;
        assert_eq!(
            load_administrative_state(&state_path)?,
            proto::AdministrativeState::Draining
        );
        assert!(!state_path.with_extension("state.tmp").exists());
        fs::remove_file(state_path)?;
        Ok(())
    }

    #[test]
    fn administrative_state_rejects_corrupt_and_unspecified_values()
    -> Result<(), Box<dyn std::error::Error>> {
        let identity = std::env::temp_dir().join(format!("o3k-agent-state-{}", Uuid::now_v7()));
        let state_path = administrative_state_file(&identity);
        fs::write(&state_path, "not-a-state\n")?;
        assert!(matches!(
            load_administrative_state(&state_path),
            Err(AgentError::InvalidConfiguration(_))
        ));
        fs::write(
            &state_path,
            format!("{}\n", proto::AdministrativeState::Unspecified as i32),
        )?;
        assert!(load_administrative_state(&state_path).is_err());
        fs::remove_file(state_path)?;
        Ok(())
    }

    #[test]
    fn malformed_tls_material_is_rejected_before_transport_start() {
        assert!(pem_certificates(b"not a certificate").is_err());
        assert!(pem_private_key(b"not a private key").is_err());
    }

    #[test]
    fn bootstrap_certificate_is_normalized_to_one_der_leaf() -> Result<(), AgentError> {
        let pem = include_bytes!("../tests/fixtures/agent.pem");
        let der = certificate_der(pem)?;
        assert!(!der.is_empty());
        assert!(certificate_der(include_bytes!("../tests/fixtures/agent-chain.pem")).is_err());
        Ok(())
    }

    #[test]
    fn protocol_version_is_wire_stable() {
        assert_eq!(PROTOCOL_VERSION.wire_revision, 1);
        assert!(!std::sync::atomic::AtomicBool::new(false).load(Ordering::Relaxed));
    }

    #[test]
    fn authorized_agent_fingerprint_is_strictly_parsed() -> Result<(), Box<dyn std::error::Error>> {
        let fingerprint = "ab".repeat(32);
        let agents = parse_authorized_agents(&format!("node={fingerprint}"))?;
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].certificate_sha256, [0xab; 32]);
        assert!(parse_authorized_agents("node=not-hex").is_err());
        assert!(
            parse_authorized_agents(&format!("node={fingerprint}, node={fingerprint}")).is_err()
        );
        Ok(())
    }

    #[test]
    fn certificate_uri_san_binding_is_exact() {
        let uri = b"urn:o3k:compute:agent:node";
        let certificate = normalize_certificate(include_bytes!("../tests/fixtures/agent.pem"));
        assert!(certificate_has_uri_san(
            &certificate,
            b"urn:o3k:compute:agent:node-test"
        ));
        assert!(!certificate_has_uri_san(
            &certificate,
            b"urn:o3k:compute:agent:other"
        ));
        assert!(!certificate_has_uri_san(&certificate, uri));
    }

    fn test_artifact_offer(agent_id: &str) -> (proto::ArtifactOffer, Vec<u8>) {
        let data = b"abc".to_vec();
        let digest = Sha256::digest(&data);
        let mut sha256 = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut sha256, "{byte:02x}");
        }
        (
            proto::ArtifactOffer {
                transfer_id: "transfer-1".to_owned(),
                command_id: "command-1".to_owned(),
                operation_id: "11111111-1111-1111-1111-111111111111".to_owned(),
                resource_id: "22222222-2222-2222-2222-222222222222".to_owned(),
                agent_id: agent_id.to_owned(),
                artifact_id: "artifact-1".to_owned(),
                kind: proto::ArtifactKind::ImageBase as i32,
                sha256,
                size_bytes: data.len() as u64,
                format: "raw".to_owned(),
                chunk_size_bytes: data.len() as u32,
                chunk_count: 1,
                expires_at_unix_ms: unix_ms().saturating_add(10_000),
            },
            data,
        )
    }

    fn publish_test_artifact_ack(
        registry: &NodeRegistry,
        offer: &proto::ArtifactOffer,
        state: o3k_provider::ArtifactTransferState,
        next_chunk_index: u32,
    ) {
        publish_test_artifact_ack_for_epoch(registry, offer, "epoch", state, next_chunk_index);
    }

    fn publish_test_artifact_ack_for_epoch(
        registry: &NodeRegistry,
        offer: &proto::ArtifactOffer,
        agent_epoch: &str,
        state: o3k_provider::ArtifactTransferState,
        next_chunk_index: u32,
    ) {
        let contiguous_bytes = if state == o3k_provider::ArtifactTransferState::Committed {
            offer.size_bytes
        } else {
            u64::from(next_chunk_index) * u64::from(offer.chunk_size_bytes)
        };
        registry.publish_event(ProviderAgentEvent::ArtifactAck(
            o3k_provider::AgentArtifactAck {
                transfer_id: offer.transfer_id.clone(),
                command_id: offer.command_id.clone(),
                operation_id: Uuid::from_bytes([0x11; 16]),
                resource_id: Uuid::from_bytes([0x22; 16]),
                agent_id: offer.agent_id.clone(),
                agent_epoch: agent_epoch.to_owned(),
                contiguous_bytes,
                next_chunk_index,
                state,
                redacted_message: None,
            },
        ));
    }

    async fn next_artifact_ack(
        receiver: &mut mpsc::Receiver<proto::ControlRequest>,
    ) -> Result<proto::ArtifactAck, AgentError> {
        let request = receiver
            .recv()
            .await
            .ok_or_else(|| AgentError::Protocol("artifact ack was not emitted".to_owned()))?;
        match request.body {
            Some(proto::control_request::Body::ArtifactAck(ack)) => Ok(ack),
            _ => Err(AgentError::Protocol(
                "unexpected artifact response in test".to_owned(),
            )),
        }
    }

    #[tokio::test]
    async fn artifact_messages_acknowledge_offer_progress_and_commit()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3k-agent-artifacts-{}", Uuid::now_v7()));
        let store = ArtifactStore::open(&root, "node")?;
        let (offer, data) = test_artifact_offer("node");
        let chunk = proto::ArtifactChunk {
            transfer_id: offer.transfer_id.clone(),
            chunk_index: 0,
            offset_bytes: 0,
            data: data.clone(),
            chunk_sha256: offer.sha256.clone(),
        };
        let end = proto::ArtifactEnd {
            transfer_id: offer.transfer_id.clone(),
            sha256: offer.sha256.clone(),
            size_bytes: offer.size_bytes,
        };
        let (tx, mut receiver) = mpsc::channel(4);
        let mut offers = HashMap::new();

        handle_artifact_response(
            proto::control_response::Body::ArtifactOffer(offer.clone()),
            &store,
            &mut offers,
            &tx,
            "node",
            "epoch-1",
        )
        .await?;
        let offered = next_artifact_ack(&mut receiver).await?;
        assert_eq!(offered.state, proto::ArtifactTransferState::Offered as i32);
        assert_eq!(offered.agent_epoch, "epoch-1");

        handle_artifact_response(
            proto::control_response::Body::ArtifactChunk(chunk),
            &store,
            &mut offers,
            &tx,
            "node",
            "epoch-1",
        )
        .await?;
        let receiving = next_artifact_ack(&mut receiver).await?;
        assert_eq!(
            receiving.state,
            proto::ArtifactTransferState::Receiving as i32
        );
        assert_eq!(receiving.contiguous_bytes, data.len() as u64);
        assert_eq!(receiving.next_chunk_index, 1);

        handle_artifact_response(
            proto::control_response::Body::ArtifactEnd(end),
            &store,
            &mut offers,
            &tx,
            "node",
            "epoch-1",
        )
        .await?;
        let committed = next_artifact_ack(&mut receiver).await?;
        assert_eq!(
            committed.state,
            proto::ArtifactTransferState::Committed as i32
        );
        assert_eq!(committed.contiguous_bytes, data.len() as u64);
        assert!(store.resolve(&offer).is_ok());
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn retried_artifact_offer_may_refresh_expiry_but_not_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        let root =
            std::env::temp_dir().join(format!("o3k-agent-artifact-retry-{}", Uuid::now_v7()));
        let store = ArtifactStore::open(&root, "node")?;
        let (offer, _) = test_artifact_offer("node");
        let (tx, mut receiver) = mpsc::channel(4);
        let mut offers = HashMap::new();
        handle_artifact_response(
            proto::control_response::Body::ArtifactOffer(offer.clone()),
            &store,
            &mut offers,
            &tx,
            "node",
            "epoch-1",
        )
        .await?;
        let _ = next_artifact_ack(&mut receiver).await?;

        let mut refreshed = offer.clone();
        refreshed.expires_at_unix_ms = offer.expires_at_unix_ms.saturating_add(60_000);
        handle_artifact_response(
            proto::control_response::Body::ArtifactOffer(refreshed),
            &store,
            &mut offers,
            &tx,
            "node",
            "epoch-1",
        )
        .await?;
        let retry_ack = next_artifact_ack(&mut receiver).await?;
        assert_eq!(
            retry_ack.state,
            proto::ArtifactTransferState::Offered as i32
        );

        let mut conflicting = offer;
        conflicting.sha256 = "f".repeat(64);
        assert!(
            handle_artifact_response(
                proto::control_response::Body::ArtifactOffer(conflicting),
                &store,
                &mut offers,
                &tx,
                "node",
                "epoch-1",
            )
            .await
            .is_err()
        );
        let rejected = next_artifact_ack(&mut receiver).await?;
        assert_eq!(
            rejected.state,
            proto::ArtifactTransferState::Rejected as i32
        );
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn artifact_identity_or_chunk_errors_reject_and_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3k-agent-artifacts-{}", Uuid::now_v7()));
        let store = ArtifactStore::open(&root, "node")?;
        let (mut offer, data) = test_artifact_offer("other-node");
        let (tx, mut receiver) = mpsc::channel(4);
        let mut offers = HashMap::new();
        assert!(
            handle_artifact_response(
                proto::control_response::Body::ArtifactOffer(offer.clone()),
                &store,
                &mut offers,
                &tx,
                "node",
                "epoch-1",
            )
            .await
            .is_err()
        );
        assert!(receiver.try_recv().is_err());

        offer.agent_id = "node".to_owned();
        handle_artifact_response(
            proto::control_response::Body::ArtifactOffer(offer.clone()),
            &store,
            &mut offers,
            &tx,
            "node",
            "epoch-1",
        )
        .await?;
        let _ = next_artifact_ack(&mut receiver).await?;
        let mut invalid = data;
        invalid[0] = b'X';
        assert!(
            handle_artifact_response(
                proto::control_response::Body::ArtifactChunk(proto::ArtifactChunk {
                    transfer_id: offer.transfer_id.clone(),
                    chunk_index: 0,
                    offset_bytes: 0,
                    data: invalid,
                    chunk_sha256: offer.sha256.clone(),
                }),
                &store,
                &mut offers,
                &tx,
                "node",
                "epoch-1",
            )
            .await
            .is_err()
        );
        let rejected = next_artifact_ack(&mut receiver).await?;
        assert_eq!(
            rejected.state,
            proto::ArtifactTransferState::Rejected as i32
        );
        assert_eq!(rejected.agent_id, "node");
        assert_eq!(rejected.agent_epoch, "epoch-1");
        fs::remove_dir_all(root)?;
        Ok(())
    }
    #[derive(Debug, Default)]
    struct TestResolvedCreateResolver;

    #[async_trait]
    impl ResolvedCreateResolver for TestResolvedCreateResolver {
        async fn resolve(
            &self,
            _request: &CreateInstanceRequest,
            _agent: &AgentNodeSnapshot,
        ) -> Result<ResolvedCreateInputs, ProviderError> {
            Ok(ResolvedCreateInputs {
                flavor_id: "flavor.test".to_owned(),
                image_artifact_id: "artifact.test".to_owned(),
                image_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
                image_format: "qcow2".to_owned(),
                disk_gib: 10,
                config_drive: Some(o3k_provider::ResolvedConfigDrive {
                    artifact_id: "config-drive.test".to_owned(),
                    sha256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
                        .to_owned(),
                }),
                network_attachments: vec![NetworkAttachmentSpec {
                    port_id: "port.test".to_owned(),
                    mac: "52:54:00:12:34:56".to_owned(),
                    fixed_ipv4: "192.0.2.10".to_owned(),
                    subnet_cidr: "192.0.2.0/24".to_owned(),
                    gateway_ipv4: "192.0.2.1".to_owned(),
                }],
            })
        }
    }

    fn registered_agent(id: &str) -> proto::RegisterRequest {
        proto::RegisterRequest {
            agent_id: id.to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            software_version: "test".to_owned(),
            host_label: id.to_owned(),
            supported_versions: vec![PROTOCOL_VERSION],
            capabilities: Some(proto::Capabilities {
                agent_provider_name: "o3k-compute".to_owned(),
                agent_provider_version: "test".to_owned(),
                max_vcpus: 8,
                max_memory_mib: 16_384,
                max_disk_gb: 100,
                lifecycle_actions: vec!["start".to_owned(), "stop".to_owned()],
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn agent_provider_reads_capabilities_from_selected_registered_agent()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&registered_agent("node-a")).await?;
        let provider =
            AgentComputeProvider::new(registry, Arc::new(UnconfiguredResolvedCreateResolver));
        let capabilities = provider.capabilities().await?;
        assert_eq!(capabilities.provider_name, "o3k-compute");
        assert!(
            capabilities
                .capabilities
                .iter()
                .any(|value| value == "start")
        );
        Ok(())
    }

    #[tokio::test]
    async fn agent_provider_rehydrates_instance_binding_from_durable_store()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&registered_agent("node-a")).await?;
        let store: Arc<dyn ComputeRepository> = Arc::new(o3k_store::testkit::open_memory().await?);
        let server_id = Uuid::now_v7();
        let operation_id = Uuid::now_v7();
        let request = CreateInstanceRequest {
            operation_id,
            o3k_server_id: server_id,
            project_id: "project-a".to_owned(),
            name: "server-a".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: "flavor-1".to_owned(),
            disk_gib: 10,
            image_id: Some("image-a".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: vec!["port-a".to_owned()],
            placement_provider_id: Some("node-a".to_owned()),
            placement_allocation_id: Some("allocation-a".to_owned()),
            config_drive: None,
            idempotency_key: "request-a".to_owned(),
        };
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: server_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: serde_json::to_string(&request)?,
                observed_state: "ACTIVE".to_owned(),
                provider_id: Some("domain-a".to_owned()),
            })
            .await?;
        store
            .attach_provider_reference(&o3k_store::ProviderReference {
                resource_id: server_id,
                provider_name: "agent".to_owned(),
                provider_resource_id: "domain-a".to_owned(),
            })
            .await?;
        let provider = AgentComputeProvider::new_with_store(
            registry,
            Arc::new(UnconfiguredResolvedCreateResolver),
            Some(store),
        );
        let instance = provider.get_instance("domain-a").await?;
        assert_eq!(instance.o3k_server_id, server_id);
        assert_eq!(instance.state, o3k_provider::InstanceState::Running);
        Ok(())
    }

    #[tokio::test]
    async fn agent_lifecycle_commands_use_the_o3k_server_id_as_resource_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&registered_agent("node-a")).await?;
        let store: Arc<dyn ComputeRepository> = Arc::new(o3k_store::testkit::open_memory().await?);
        let server_id = Uuid::now_v7();
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: server_id,
            project_id: "project-a".to_owned(),
            name: "server-a".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: "flavor-1".to_owned(),
            disk_gib: 10,
            image_id: Some("image-a".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: vec!["port-a".to_owned()],
            placement_provider_id: Some("node-a".to_owned()),
            placement_allocation_id: Some("allocation-a".to_owned()),
            config_drive: None,
            idempotency_key: "request-a".to_owned(),
        };
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: server_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: serde_json::to_string(&request)?,
                observed_state: "ACTIVE".to_owned(),
                provider_id: Some("domain-a".to_owned()),
            })
            .await?;
        store
            .attach_provider_reference(&o3k_store::ProviderReference {
                resource_id: server_id,
                provider_name: "agent".to_owned(),
                provider_resource_id: "domain-a".to_owned(),
            })
            .await?;
        let provider = AgentComputeProvider::new_with_store(
            registry,
            Arc::new(UnconfiguredResolvedCreateResolver),
            Some(store.clone()),
        );
        // Lifecycle commands must carry the O3K server id, not the provider
        // (libvirt domain) name: the agent derives the domain name from the
        // server id, and the durable command store requires a UUID. Dispatch
        // fails without a live stream, but the durable record proves the
        // command identity that would be sent.
        let stop_operation_id = Uuid::now_v7();
        store
            .insert_operation(&o3k_store::OperationRecord {
                id: stop_operation_id,
                resource_id: server_id,
                kind: "lifecycle:stop".to_owned(),
                state: o3k_store::OperationState::Running,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            })
            .await?;
        let stop = provider
            .action_instance(
                "domain-a",
                o3k_provider::InstanceAction::Stop,
                stop_operation_id,
                "stop-a",
            )
            .await;
        let stop_error = match stop {
            Err(error) => error,
            Ok(_) => return Err("stop dispatch unexpectedly succeeded without a stream".into()),
        };
        assert!(
            matches!(stop_error, ProviderError::Retryable),
            "stop failed with {stop_error:?}"
        );
        let record = store
            .get_agent_command_by_operation(stop_operation_id)
            .await?;
        let command = proto::Command::decode(record.payload.as_slice())?;
        assert_eq!(command.resource_id, server_id.to_string());
        assert!(matches!(
            command.action,
            Some(proto::command::Action::Stop(_))
        ));
        let delete_operation_id = Uuid::now_v7();
        store
            .insert_operation(&o3k_store::OperationRecord {
                id: delete_operation_id,
                resource_id: server_id,
                kind: "lifecycle:delete".to_owned(),
                state: o3k_store::OperationState::Running,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            })
            .await?;
        let delete = provider
            .delete_instance(DeleteInstanceRequest {
                operation_id: delete_operation_id,
                provider_instance_id: "domain-a".to_owned(),
                idempotency_key: "delete-a".to_owned(),
            })
            .await;
        let delete_error = match delete {
            Err(error) => error,
            Ok(_) => {
                return Err("delete dispatch unexpectedly succeeded without a stream".into());
            }
        };
        assert!(
            matches!(delete_error, ProviderError::Retryable),
            "delete failed with {delete_error:?}"
        );
        let record = store
            .get_agent_command_by_operation(delete_operation_id)
            .await?;
        let command = proto::Command::decode(record.payload.as_slice())?;
        assert_eq!(command.resource_id, server_id.to_string());
        assert!(matches!(
            command.action,
            Some(proto::command::Action::Delete(_))
        ));
        // A reconcile retry of the same operation must reuse the durable
        // command payload. Rebuilding it would drift the embedded deadline
        // and conflict with the durable record instead of replaying.
        let retry = provider
            .delete_instance(DeleteInstanceRequest {
                operation_id: delete_operation_id,
                provider_instance_id: "domain-a".to_owned(),
                idempotency_key: "delete-a".to_owned(),
            })
            .await;
        let retry_error = match retry {
            Err(error) => error,
            Ok(_) => return Err("delete retry unexpectedly succeeded without a stream".into()),
        };
        assert!(
            matches!(retry_error, ProviderError::Retryable),
            "delete retry failed with {retry_error:?}"
        );
        let replayed = store
            .get_agent_command_by_operation(delete_operation_id)
            .await?;
        assert_eq!(replayed.payload, record.payload);
        Ok(())
    }

    #[tokio::test]
    async fn agent_provider_requires_placement_and_never_invents_resolved_inputs()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&registered_agent("node-a")).await?;
        let provider =
            AgentComputeProvider::new(registry, Arc::new(UnconfiguredResolvedCreateResolver));
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "server-a".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-a".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: vec!["port-a".to_owned()],
            placement_provider_id: None,
            placement_allocation_id: None,
            config_drive: None,
            idempotency_key: "request-a".to_owned(),
        };
        assert_eq!(
            provider.create_instance(request).await,
            Err(ProviderError::InvalidRequest)
        );
        Ok(())
    }

    /// The provider contract behind the issue-87 empty-registry defect: with
    /// no agent registered (a preserved agent still in reconnect backoff),
    /// `create_instance` must report NotFound — `selected_agent` fails before
    /// any dispatch, so the command can provably never be delivered — which
    /// lets the reconciler keep the operation re-drivable instead of treating
    /// the dispatch as a terminal failure.
    #[tokio::test]
    async fn agent_provider_create_with_empty_registry_reports_not_found()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        let provider = AgentComputeProvider::new(registry, Arc::new(TestResolvedCreateResolver));
        let request = CreateInstanceRequest {
            operation_id: Uuid::now_v7(),
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "server-a".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-a".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: vec!["port-a".to_owned()],
            placement_provider_id: Some("node-a".to_owned()),
            placement_allocation_id: Some("allocation-a".to_owned()),
            config_drive: None,
            idempotency_key: "request-a".to_owned(),
        };
        assert!(matches!(
            provider.create_instance(request).await,
            Err(ProviderError::NotFound)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn agent_provider_rejects_create_without_verified_artifacts()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&registered_agent("node-a")).await?;
        let provider = AgentComputeProvider::new(registry, Arc::new(TestResolvedCreateResolver));
        let operation_id = Uuid::now_v7();
        let request = CreateInstanceRequest {
            operation_id,
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "server-a".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-a".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: vec!["port-a".to_owned()],
            placement_provider_id: Some("node-a".to_owned()),
            placement_allocation_id: Some("allocation-a".to_owned()),
            config_drive: None,
            idempotency_key: "request-a".to_owned(),
        };
        assert_eq!(
            provider.create_instance(request).await,
            Err(ProviderError::InvalidRequest)
        );
        assert_eq!(
            provider.get_operation(operation_id).await,
            Err(ProviderError::NotFound)
        );
        Ok(())
    }

    #[tokio::test]
    async fn agent_provider_rejects_config_drive_without_backend_capability()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NodeRegistry::default();
        registry.register(&registered_agent("node-a")).await?;
        let provider = AgentComputeProvider::new(registry, Arc::new(TestResolvedCreateResolver));
        let operation_id = Uuid::now_v7();
        let request = CreateInstanceRequest {
            operation_id,
            o3k_server_id: Uuid::now_v7(),
            project_id: "project-a".to_owned(),
            name: "server-a".to_owned(),
            vcpus: 1,
            memory_mib: 512,
            flavor_id: String::new(),
            disk_gib: 0,
            image_id: Some("image-a".to_owned()),
            key_name: None,
            keypair_id: None,
            network_ids: vec!["port-a".to_owned()],
            placement_provider_id: Some("node-a".to_owned()),
            placement_allocation_id: Some("allocation-a".to_owned()),
            config_drive: Some(ConfigDriveRequest {
                user_data: b"#cloud-config\n".to_vec(),
                vendor_data: None,
                ssh_public_key: "ssh-ed25519 AAAA".to_owned(),
            }),
            idempotency_key: "request-a".to_owned(),
        };
        assert_eq!(
            provider.create_instance(request).await,
            Err(ProviderError::InvalidRequest)
        );
        assert_eq!(
            provider.get_operation(operation_id).await,
            Err(ProviderError::NotFound)
        );
        Ok(())
    }

    #[tokio::test]
    async fn agent_provider_projects_observations_and_agent_errors()
    -> Result<(), Box<dyn std::error::Error>> {
        let state = Arc::new(RwLock::new(AgentProviderState::default()));
        let operation_id = Uuid::now_v7();
        state.write().await.operations.insert(
            operation_id,
            Operation {
                provider_operation_id: operation_id,
                o3k_operation_id: operation_id,
                state: o3k_provider::OperationState::Accepted,
                error_category: None,
                provider_resource_id: None,
            },
        );
        let update = AgentOperationUpdate {
            agent_id: "node-a".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            operation_sequence: 1,
            operation_id,
            resource_id: Uuid::parse_str("11111111-1111-1111-1111-111111111111")
                .map_err(|_| ProviderError::InvalidRequest)?,
            state: AgentOperationState::Succeeded,
            error_category: None,
            redacted_message: None,
            provider_resource_id: Some("domain-a".to_owned()),
        };
        apply_agent_provider_event(
            &state,
            None,
            None,
            o3k_provider::AgentEvent::Operation(update.clone()),
        )
        .await;
        apply_agent_provider_event(
            &state,
            None,
            None,
            o3k_provider::AgentEvent::Observation(Box::new(AgentObservation {
                agent_id: "node-a".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                resource_id: update.resource_id,
                provider_resource_id: Some("domain-a".to_owned()),
                state: o3k_provider::InstanceState::Running,
                operation_id,
                operation_state: AgentOperationState::Succeeded,
                observation_sequence: 1,
                observed_at_unix_ms: 1,
                redacted_message: Some("running".to_owned()),
                console_log_bytes: Vec::new(),
                console_log_offset: 0,
                console_log_complete: false,
                console_log_truncated: false,
                block_device: None,
            })),
        )
        .await;
        let provider = AgentComputeProvider {
            registry: NodeRegistry::default(),
            resolver: Arc::new(UnconfiguredResolvedCreateResolver),
            state: state.clone(),
            store: None,
            artifact_resolver: Arc::new(UnconfiguredCreateArtifactResolver),
            command_timeout: Duration::from_secs(30),
        };
        assert_eq!(
            provider.get_instance("domain-a").await?.state,
            o3k_provider::InstanceState::Running
        );
        assert_eq!(
            provider
                .get_operation(operation_id)
                .await?
                .provider_resource_id
                .as_deref(),
            Some("domain-a")
        );
        apply_agent_provider_event(
            &state,
            None,
            None,
            o3k_provider::AgentEvent::Error(o3k_provider::AgentProtocolError {
                category: Some(AgentErrorCategory::Retryable),
                code: "agent-retry".to_owned(),
                redacted_message: Some("retry".to_owned()),
                operation_id: Some(operation_id),
                retryable: true,
                command_id: None,
            }),
        )
        .await;
        assert_eq!(
            provider.get_operation(operation_id).await?.state,
            o3k_provider::OperationState::Retryable
        );
        Ok(())
    }

    #[tokio::test]
    async fn artifact_status_rebinds_epoch_and_rejects_identity_conflicts()
    -> Result<(), Box<dyn std::error::Error>> {
        let store: Arc<dyn ComputeRepository> = Arc::new(o3k_store::testkit::open_memory().await?);
        let operation_id = Uuid::now_v7();
        let resource_id = Uuid::now_v7();
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: resource_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: "{}".to_owned(),
                observed_state: "BUILD".to_owned(),
                provider_id: None,
            })
            .await?;
        store
            .insert_operation(&o3k_store::OperationRecord {
                id: operation_id,
                resource_id,
                kind: "compute_create".to_owned(),
                state: o3k_store::OperationState::Running,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            })
            .await?;
        store
            .insert_artifact_transfer(&ArtifactTransferRecord {
                transfer_id: "transfer-1".to_owned(),
                command_id: "command-1".to_owned(),
                operation_id,
                resource_id,
                agent_id: "agent-1".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                artifact_id: "artifact-1".to_owned(),
                artifact_kind: "image_base".to_owned(),
                sha256: sha256.to_owned(),
                size_bytes: 8,
                expires_at_unix_ms: i64::MAX,
                format: "raw".to_owned(),
                chunk_size_bytes: 4,
                chunk_count: 2,
                state: ArtifactTransferState::Offered,
                contiguous_bytes: 0,
                next_chunk_index: 0,
                retry_count: 0,
                created_at: String::new(),
                updated_at: String::new(),
            })
            .await?;
        let state = Arc::new(RwLock::new(AgentProviderState::default()));
        apply_agent_provider_event(
            &state,
            Some(store.as_ref()),
            None,
            o3k_provider::AgentEvent::ArtifactStatus(AgentArtifactStatus {
                transfer_id: "transfer-1".to_owned(),
                command_id: "command-1".to_owned(),
                operation_id,
                resource_id,
                agent_id: "agent-1".to_owned(),
                agent_epoch: "epoch-2".to_owned(),
                contiguous_bytes: 4,
                next_chunk_index: 1,
                state: o3k_provider::ArtifactTransferState::Receiving,
            }),
        )
        .await;
        let transfer = store.get_artifact_transfer("transfer-1").await?;
        assert_eq!(transfer.agent_epoch, "epoch-2");
        assert_eq!(transfer.state, ArtifactTransferState::Receiving);
        assert_eq!(transfer.contiguous_bytes, 4);

        apply_agent_provider_event(
            &state,
            Some(store.as_ref()),
            None,
            o3k_provider::AgentEvent::ArtifactStatus(AgentArtifactStatus {
                transfer_id: "transfer-1".to_owned(),
                command_id: "different-command".to_owned(),
                operation_id,
                resource_id,
                agent_id: "agent-1".to_owned(),
                agent_epoch: "epoch-2".to_owned(),
                contiguous_bytes: 8,
                next_chunk_index: 2,
                state: o3k_provider::ArtifactTransferState::Committed,
            }),
        )
        .await;
        let unchanged = store.get_artifact_transfer("transfer-1").await?;
        assert_eq!(unchanged.state, ArtifactTransferState::Receiving);
        assert_eq!(unchanged.contiguous_bytes, 4);
        Ok(())
    }

    #[tokio::test]
    async fn multi_controller_agent_stream_busy_rejection_and_dispatch_fencing()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(o3k_store::O3kStore::connect_sqlite_memory().await?);
        let coord: Arc<dyn o3k_store::CoordinationRepository> = store.clone();

        let ctrl_a = o3k_store::ControllerId::new("ctrl-a");
        let epoch_a = o3k_store::ControllerEpoch::new("epoch-a");
        let ctrl_b = o3k_store::ControllerId::new("ctrl-b");
        let epoch_b = o3k_store::ControllerEpoch::new("epoch-b");

        let agent_id = "test-agent-1";
        let agent_epoch = "agent-epoch-1";

        let registry_a = NodeRegistry::default().with_coordination(
            coord.clone(),
            ctrl_a.clone(),
            epoch_a.clone(),
        );
        let registry_b = NodeRegistry::default().with_coordination(
            coord.clone(),
            ctrl_b.clone(),
            epoch_b.clone(),
        );

        // Register agent on both registries
        registry_a
            .register(&register(agent_id, agent_epoch))
            .await?;
        registry_b
            .register(&register(agent_id, agent_epoch))
            .await?;

        let (tx_a, mut rx_a) = mpsc::channel(16);
        let (tx_b, _rx_b) = mpsc::channel(16);

        // Controller A attaches successfully
        let attach_a = registry_a
            .attach_connection(agent_id, agent_epoch, tx_a)
            .await;
        assert!(attach_a.is_ok(), "Controller A must acquire stream lease");

        // Controller B attempts attach and gets Busy -> PermissionDenied
        let attach_b = registry_b
            .attach_connection(agent_id, agent_epoch, tx_b)
            .await;
        match attach_b {
            Err(e) => assert_eq!(e.code(), tonic::Code::PermissionDenied),
            Ok(_) => {
                return Err(
                    "Controller B must be rejected when stream is owned by Controller A".into(),
                );
            }
        }

        // Controller A can dispatch command
        let mut spec = valid_create_spec();
        spec.agent_id = agent_id.to_owned();
        spec.agent_epoch = agent_epoch.to_owned();
        let command = build_create_command(spec)?;

        let dispatch_a = registry_a.dispatch_command(command.clone()).await;
        assert!(
            dispatch_a.is_ok(),
            "Controller A must be able to dispatch with valid lease"
        );
        let received = rx_a.try_recv();
        assert!(
            received.is_ok(),
            "Agent stream on Controller A must receive the command"
        );

        // Now simulate expired takeover: stop A's background renewal, let lease expire, and B takes over with fence 2
        registry_a.abort_stream_renewal(agent_id).await;
        let work_key = format!("agent:{}", agent_id);
        // Renew with 1s TTL and wait 2.2s for expiry in SQLite
        let _ = coord
            .renew_work_lease(&work_key, &ctrl_a, &epoch_a, 1, Duration::from_secs(1))
            .await;
        tokio::time::sleep(Duration::from_millis(2200)).await;

        let takeover = coord
            .acquire_work_lease(
                &work_key,
                "agent_stream",
                &ctrl_b,
                &epoch_b,
                Duration::from_secs(15),
            )
            .await?;
        match takeover {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => {
                assert_eq!(lease.fencing_token, 2);
            }
            _ => {
                return Err(
                    "Controller B must acquire expired lease with incremented fence".into(),
                );
            }
        }

        // Stale Controller A attempts dispatch -> strictly rejected and sends ZERO commands
        let mut spec_stale = valid_create_spec();
        spec_stale.idempotency_key = "cmd-stale-2".to_owned();
        spec_stale.agent_id = agent_id.to_owned();
        spec_stale.agent_epoch = agent_epoch.to_owned();
        let command_stale = build_create_command(spec_stale)?;

        let dispatch_stale = registry_a.dispatch_command(command_stale).await;
        assert!(
            dispatch_stale.is_err(),
            "Controller A dispatch must fail when lease is stolen/fenced"
        );
        assert!(
            rx_a.try_recv().is_err(),
            "No command must be dispatched over stale socket"
        );
        Ok(())
    }
}

#[test]
fn durable_server_states_project_to_the_provider_vocabulary() {
    use o3k_provider::InstanceState as ProviderState;
    let expected = [
        ("REQUESTED", ProviderState::Creating),
        ("BUILD", ProviderState::Creating),
        ("ACTIVE", ProviderState::Running),
        ("STOPPING", ProviderState::Creating),
        ("SHUTOFF", ProviderState::Stopped),
        ("STARTING", ProviderState::Creating),
        ("REBOOTING", ProviderState::Creating),
        ("DELETING", ProviderState::Deleting),
        ("DELETED", ProviderState::Deleted),
        ("ERROR", ProviderState::Error),
    ];
    assert_eq!(expected.len(), 10);
    for (stored, provider) in expected {
        assert_eq!(
            instance_state_from_observed(stored),
            Some(provider),
            "{stored} must project to {provider:?}"
        );
    }
    // Legacy lowercase spellings and corrupt values: legacy spellings
    // decode, corrupt values fail closed.
    assert_eq!(
        instance_state_from_observed("active"),
        Some(ProviderState::Running)
    );
    assert_eq!(
        instance_state_from_observed("requested"),
        Some(ProviderState::Creating)
    );
    assert_eq!(instance_state_from_observed("garbage-state"), None);
}

#[tokio::test]
async fn owned_task_drain_joins_children_and_rejects_late_registration() {
    let registry = NodeRegistry::default();
    assert!(registry.spawn_owned_task(std::future::pending::<()>()));
    assert!(
        registry
            .drain_owned_tasks(Duration::from_secs(1))
            .await
            .is_ok()
    );
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task_started = started.clone();
    assert!(!registry.spawn_owned_task(async move {
        task_started.store(true, std::sync::atomic::Ordering::Release);
    }));
    assert!(!started.load(std::sync::atomic::Ordering::Acquire));
}

#[tokio::test]
async fn owned_task_drain_waits_for_a_worker_holding_a_write_guard() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct InFlightWrite(Arc<AtomicUsize>);
    impl Drop for InFlightWrite {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    let registry = NodeRegistry::default();
    let writers = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let task_writers = writers.clone();
    let task_entered = entered.clone();
    assert!(registry.spawn_owned_task(async move {
        task_writers.fetch_add(1, Ordering::AcqRel);
        let _write = InFlightWrite(task_writers);
        task_entered.notify_one();
        std::future::pending::<()>().await;
    }));
    entered.notified().await;
    assert_eq!(writers.load(Ordering::Acquire), 1);

    let drain_result = registry.drain_owned_tasks(Duration::from_secs(1)).await;
    assert!(
        drain_result.is_ok(),
        "worker cancellation and join must complete"
    );
    assert_eq!(writers.load(Ordering::Acquire), 0);
    assert!(!registry.spawn_owned_task(std::future::pending::<()>()));
    assert_eq!(writers.load(Ordering::Acquire), 0);
}

#[cfg(test)]
#[allow(clippy::module_inception)]
mod block_device_tests;

#[tokio::test]
#[allow(clippy::panic)] // Deliberate child-task panic exercises the failure verdict.
async fn failed_owned_task_drain_is_sticky() -> Result<(), Box<dyn std::error::Error>> {
    let registry = NodeRegistry::default();
    let entered = Arc::new(tokio::sync::Notify::new());
    let task_entered = entered.clone();
    assert!(registry.spawn_owned_task(async move {
        task_entered.notify_one();
        panic!("controlled worker failure");
    }));
    entered.notified().await;
    // Wait for completion without consuming the registry's join handle.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if registry
                .owned_tasks
                .lock()
                .map_err(|_| std::io::Error::other("task registry poisoned"))?
                .iter()
                .all(|task| {
                    task.try_lock()
                        .is_ok_and(|slot| slot.as_ref().is_none_or(|task| task.is_finished()))
                })
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        Ok::<(), std::io::Error>(())
    })
    .await??;
    assert!(
        registry
            .drain_owned_tasks(Duration::from_secs(1))
            .await
            .is_err()
    );
    assert!(
        registry
            .drain_owned_tasks(Duration::from_secs(1))
            .await
            .is_err()
    );
    Ok(())
}
