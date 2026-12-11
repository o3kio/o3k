//! Application-level representation of authenticated compute-agent nodes and
//! their artifact-transfer contract.
//!
//! These types are the bounded application surface for agent eligibility,
//! inventory publication, and resolved create inputs. The transport adapter
//! (`o3k-compute-agent`) owns the wire forms and converts them into these
//! values at its boundary.

use async_trait::async_trait;
use std::io::Cursor;
use std::io::Read;
use std::sync::Arc;

use crate::{AgentEvent, CreateInstanceRequest, ProviderError};

/// Stable host IDs are bounded operator/protocol identifiers, never inferred
/// from an agent ID, address, hostname lookup, or observed network state.
pub fn is_valid_host_id(host_id: &str) -> bool {
    let mut bytes = host_id.bytes();
    matches!(bytes.next(), Some(first) if first.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && host_id.len() <= 255
}

/// Whether the agent's control connection is currently alive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentAvailability {
    Available,
    Unavailable,
}

/// The control plane's administrative intent for the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentAdministrativeState {
    Enabled,
    Draining,
    Disabled,
}

/// A named, versioned capability flag negotiated by the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCapabilityFlag {
    pub name: String,
    pub supported: bool,
}

/// Bounded capability facts needed for scheduling and compatibility
/// decisions. Capability flags and disk formats are never treated as
/// capacity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCapabilities {
    pub agent_provider_name: String,
    pub agent_provider_version: String,
    pub max_vcpus: u64,
    pub max_memory_mib: u64,
    pub max_disk_gb: u64,
    pub lifecycle_actions: Vec<String>,
    pub console_log: bool,
    pub flags: Vec<AgentCapabilityFlag>,
}

/// Application-level snapshot of one authenticated compute agent.
/// `host_id` is the stable O3K host identity carried by the registration's
/// host identity field. It joins compute placement to Fabric host state;
/// `agent_id` and `agent_epoch` identify only this compute execution process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentNodeSnapshot {
    pub agent_id: String,
    pub agent_epoch: String,
    pub host_id: String,
    pub availability: AgentAvailability,
    pub administrative_state: AgentAdministrativeState,
    pub capabilities: AgentCapabilities,
}

/// A read-side lease on one registry epoch. While this value is alive, the
/// registry implementation must not make a replacement epoch current for the
/// same agent. Evidence consumers hold the lease across their durable write,
/// making current-epoch validation and projection one linearizable action.
pub trait AgentEpochLease: Send {}

/// The bounded application port for authenticated agent nodes. Dispatch and
/// wire conversion stay in the transport adapter; application services only
/// read node snapshots and the application-level event stream.
#[async_trait]
pub trait AgentNodeRegistry: Send + Sync {
    async fn all(&self) -> Vec<AgentNodeSnapshot>;
    async fn snapshot(&self, agent_id: &str) -> Option<AgentNodeSnapshot>;

    /// Returns compute agents claiming this authenticated stable host ID.
    /// Callers that require a unique host must reject zero or multiple matches.
    async fn snapshots_for_host(&self, host_id: &str) -> Vec<AgentNodeSnapshot> {
        self.all()
            .await
            .into_iter()
            .filter(|snapshot| snapshot.host_id == host_id)
            .collect()
    }
    async fn lease_current_epoch(
        &self,
        agent_id: &str,
        agent_epoch: &str,
    ) -> Option<Box<dyn AgentEpochLease>>;
    fn subscribe_events(&self) -> tokio::sync::broadcast::Receiver<AgentEvent>;

    /// Permanently fences a host identity from live admission and closes its
    /// active stream. Durable host lifecycle authorities must persist
    /// revocation before calling this method. Implementations must complete
    /// the in-memory fence before returning.
    async fn revoke_agent_identity(&self, agent_id: &str);

    /// Unix milliseconds of the most recent authenticated heartbeat observed
    /// for an agent, or `None` when no heartbeat has ever been observed by
    /// this registry.
    ///
    /// This is the observation clock for provider diagnostics. `AgentAvailability`
    /// already encodes lease-based staleness for scheduling; diagnostics need
    /// the timestamp as well so a last-known-good observation can be reported
    /// as `stale` rather than silently presented as current truth. Registries
    /// that cannot supply an observation time return `None`, which diagnostics
    /// project as `unknown` — never as healthy.
    async fn observed_at_unix_ms(&self, _agent_id: &str) -> Option<i64> {
        None
    }
}

/// Artifact kinds the agent realizes on a host. Wire `Unspecified` has no
/// application representation and is rejected at the transport boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactKind {
    ImageBase,
    ConfigDriveIso,
}

/// One network attachment the agent must realize for a create command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAttachmentSpec {
    pub port_id: String,
    pub mac: String,
    pub fixed_ipv4: String,
    pub subnet_cidr: String,
    pub gateway_ipv4: String,
}

/// Verified config-drive identity when a create explicitly requests media.
/// Absence is represented as `None`; placeholder artifact identifiers and
/// digests are never used for a disabled config drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConfigDrive {
    pub artifact_id: String,
    pub sha256: String,
}

/// Fully resolved, immutable inputs required by the agent create command.
/// The control plane constructs this value from its image, network, and
/// config-drive services; the agent provider never guesses paths, checksums,
/// addresses, or flavor values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCreateInputs {
    pub flavor_id: String,
    pub image_artifact_id: String,
    pub image_sha256: String,
    pub image_format: String,
    pub disk_gib: u64,
    pub config_drive: Option<ResolvedConfigDrive>,
    pub network_attachments: Vec<NetworkAttachmentSpec>,
}

/// Verified bytes that must be present on the agent before a create command
/// is dispatched. Implementations must source these bytes from managed,
/// digest-checked stores; paths are intentionally not part of this contract.
pub struct ResolvedCreateArtifact {
    pub artifact_id: String,
    pub kind: ArtifactKind,
    pub sha256: String,
    pub format: String,
    pub size_bytes: u64,
    /// Opaque, reopenable source. The provider never receives a host path or
    /// an entire image in memory; each retry opens a fresh bounded reader.
    pub source: Arc<dyn ReopenableArtifactSource>,
}

pub trait ReopenableArtifactSource: Send + Sync {
    fn open(&self) -> Result<Box<dyn Read + Send>, ProviderError>;
}

/// Bounded in-memory source for small artifacts and tests. Production image
/// resolution should use a file-backed implementation.
pub struct MemoryArtifactSource(Arc<[u8]>);
impl MemoryArtifactSource {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Arc::from(bytes))
    }
}
impl ReopenableArtifactSource for MemoryArtifactSource {
    fn open(&self) -> Result<Box<dyn Read + Send>, ProviderError> {
        Ok(Box::new(Cursor::new(Arc::clone(&self.0))))
    }
}

/// Resolves control-plane-owned resources into the bounded protocol inputs
/// required by an agent. Implementations must return verified references and
/// digests; returning placeholder values is intentionally not supported.
#[async_trait]
pub trait ResolvedCreateResolver: Send + Sync {
    async fn resolve(
        &self,
        request: &CreateInstanceRequest,
        agent: &AgentNodeSnapshot,
    ) -> Result<ResolvedCreateInputs, ProviderError>;
}

/// A resolver used by profiles that have not yet wired image/config-drive/
/// network realization. It fails closed, making the missing integration
/// explicit instead of sending fabricated protocol data to a host.
#[derive(Debug, Default)]
pub struct UnconfiguredResolvedCreateResolver;

#[async_trait]
impl ResolvedCreateResolver for UnconfiguredResolvedCreateResolver {
    async fn resolve(
        &self,
        _request: &CreateInstanceRequest,
        _agent: &AgentNodeSnapshot,
    ) -> Result<ResolvedCreateInputs, ProviderError> {
        Err(ProviderError::InvalidRequest)
    }
}

#[async_trait]
pub trait CreateArtifactResolver: Send + Sync {
    async fn resolve_artifacts(
        &self,
        request: &CreateInstanceRequest,
        agent: &AgentNodeSnapshot,
        inputs: &ResolvedCreateInputs,
    ) -> Result<Vec<ResolvedCreateArtifact>, ProviderError>;
}

#[derive(Debug, Default)]
pub struct UnconfiguredCreateArtifactResolver;

#[async_trait]
impl CreateArtifactResolver for UnconfiguredCreateArtifactResolver {
    async fn resolve_artifacts(
        &self,
        _request: &CreateInstanceRequest,
        _agent: &AgentNodeSnapshot,
        _inputs: &ResolvedCreateInputs,
    ) -> Result<Vec<ResolvedCreateArtifact>, ProviderError> {
        Err(ProviderError::InvalidRequest)
    }
}
