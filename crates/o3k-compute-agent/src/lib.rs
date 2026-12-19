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
#[allow(clippy::module_inception)]
mod block_device_tests;
#[cfg(test)]
#[path = "tests/startup_admission.rs"]
mod startup_admission_tests;
#[cfg(test)]
mod tests;
