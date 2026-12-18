use std::net::Ipv4Addr;

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Durable desired CloudProfile projection. The payload is validated by the
/// Cloud Kernel before persistence; keeping it opaque here prevents the store
/// from becoming a second composition authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudProfileRecord {
    pub profile_id: String,
    pub generation: u64,
    pub payload: String,
    pub updated_at: String,
}

/// Durable BuildingBlock lifecycle/link record.  Provider, topology, agent,
/// and profile values are references only; their authorities remain in their
/// respective canonical stores/registries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildingBlockRecord {
    pub id: String,
    pub generation: u64,
    pub state: String,
    pub execution_identity: String,
    pub resource_provider_ids: String,
    pub failure_domain_id: Option<String>,
    pub cloud_profile_id: Option<String>,
    pub drain_blockers: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPlanWorkState {
    Pending,
    Accepted,
    Running,
    Retryable,
    UnknownOutcome,
    Succeeded,
    Failed,
}
impl NetworkPlanWorkState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Running => "running",
            Self::Retryable => "retryable",
            Self::UnknownOutcome => "unknown_outcome",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }
    pub fn parse(v: &str) -> Result<Self, crate::StoreError> {
        match v {
            "pending" => Ok(Self::Pending),
            "accepted" => Ok(Self::Accepted),
            "running" => Ok(Self::Running),
            "retryable" => Ok(Self::Retryable),
            "unknown_outcome" => Ok(Self::UnknownOutcome),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            _ => Err(crate::StoreError::Corrupt(format!(
                "invalid network plan work state `{v}`"
            ))),
        }
    }
    pub fn terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed)
    }
    pub fn can_transition_to(self, next: Self) -> bool {
        if self == next {
            return true;
        }
        match self {
            Self::Pending => matches!(
                next,
                Self::Accepted
                    | Self::Running
                    | Self::Retryable
                    | Self::UnknownOutcome
                    | Self::Succeeded
                    | Self::Failed
            ),
            Self::Accepted => matches!(
                next,
                Self::Running
                    | Self::Retryable
                    | Self::UnknownOutcome
                    | Self::Succeeded
                    | Self::Failed
            ),
            Self::Running => matches!(
                next,
                Self::Retryable | Self::UnknownOutcome | Self::Succeeded | Self::Failed
            ),
            Self::Retryable => matches!(
                next,
                Self::Running | Self::UnknownOutcome | Self::Succeeded | Self::Failed
            ),
            Self::UnknownOutcome => matches!(
                next,
                Self::Running | Self::Retryable | Self::Succeeded | Self::Failed
            ),
            Self::Succeeded | Self::Failed => false,
        }
    }
}

/// Durable Cloud Kernel bootstrap state. The enrolled-agent map is a
/// certificate-fingerprint projection; Placement and the agent registry remain
/// authoritative for capacity and live execution state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapStateRecord {
    pub state_id: String,
    pub generation: u64,
    pub phase: String,
    pub cloud_identity_id: String,
    pub cloud_profile_id: String,
    pub enrolled_agents: String,
    /// JSON map of agent id to the currently admitted epoch. Kept separate
    /// from the legacy fingerprint projection for backward-compatible reads.
    pub enrolled_agent_epochs: String,
    /// JSON set/map of revoked agent ids. Revocation is durable and
    /// fail-closed during restart rehydration.
    pub revoked_agents: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentGrantRecord {
    pub grant_id: String,
    pub agent_id: String,
    pub agent_epoch: String,
    pub token_digest: String,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub used_at_unix_ms: Option<u64>,
}

/// Public result of one successful grant-bound certificate issuance. The
/// target private key is never persisted; the certificate chain is public and
/// is retained so an interrupted response can be replayed exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentResultRecord {
    pub grant_id: String,
    pub agent_id: String,
    pub agent_epoch: String,
    pub token_digest: String,
    pub csr_sha256: String,
    pub certificate_fingerprint_sha256: String,
    pub client_certificate_chain_pem: String,
    pub ca_certificate_pem: String,
    pub ca_fingerprint_sha256: String,
    pub certificate_expires_at_unix_ms: u64,
    pub rotation_deadline_unix_ms: u64,
    pub issued_at_unix_ms: u64,
    pub registered_at_unix_ms: Option<u64>,
}

/// Durable per-attempt remote enrollment bootstrap credential (ADR-0194).
/// Only the salted verifier is persisted; the bearer credential itself is
/// never stored, logged, or returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEnrollmentCredentialRecord {
    pub credential_id: String,
    pub installation_id: String,
    pub site_id: String,
    /// `"v1$<salt-hex>$<sha256-hex(salt || credential)>"`.
    pub verifier: String,
    pub bound_grant_id: Option<String>,
    pub pinned_agent_id: String,
    pub pinned_agent_epoch: String,
    pub pinned_csr_sha256: String,
    pub state: String,
    pub created_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

impl RemoteEnrollmentCredentialRecord {
    pub fn credential_state(&self) -> Result<o3k_kernel::RemoteCredentialState, StoreError> {
        o3k_kernel::RemoteCredentialState::parse(&self.state)
            .map_err(|_| StoreError::Corrupt(format!("remote credential state: {0}", self.state)))
    }
}

/// Durable tuple-bound remote enrollment grant (ADR-0194). Carries the exact
/// `(installation, site, agent, epoch, csr)` binding, the issuance saga
/// (`attempt_id`), and the provider-operation identity/result. Only SHA-256
/// fingerprints of secret-bearing material are persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEnrollmentGrantRecord {
    pub grant_id: String,
    pub installation_id: String,
    pub site_id: String,
    pub credential_id: String,
    pub agent_id: String,
    pub agent_epoch: String,
    pub csr_sha256: String,
    pub state: String,
    pub certificate_fingerprint_sha256: Option<String>,
    pub certificate_chain_pem: Option<String>,
    pub certificate_ca_pem: Option<String>,
    pub certificate_expires_at_unix_ms: Option<u64>,
    pub attempt_id: Option<String>,
    pub issuer_error: Option<String>,
    pub provider_operation_id: Option<String>,
    pub provider_id: Option<String>,
    /// `pending` | `applied` | `unknown` | terminal failure reason category.
    pub provider_result: Option<String>,
    pub rejection_reason: Option<String>,
    pub created_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    pub consumed_at_unix_ms: Option<u64>,
}

impl RemoteEnrollmentGrantRecord {
    pub fn grant_state(&self) -> Result<o3k_kernel::RemoteGrantState, StoreError> {
        o3k_kernel::RemoteGrantState::parse(&self.state)
            .map_err(|_| StoreError::Corrupt(format!("remote grant state: {0}", self.state)))
    }
}

/// Durable two-identity host replacement operation (ADR-0194). The full
/// request binding is retained so equivalent replays return the recorded
/// result and a changed binding under the same idempotency key is rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteHostReplacementRecord {
    pub operation_id: String,
    pub idempotency_key: String,
    pub block_id: String,
    pub installation_id: String,
    pub site_id: String,
    pub expected_generation: u64,
    pub request_json: String,
    pub phase: String,
    pub provider_state: String,
    pub old_identity_fenced: bool,
    pub old_identity_revoked: bool,
    pub audit_event_id: String,
    pub blockers_json: String,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

impl RemoteHostReplacementRecord {
    pub fn replacement_phase(&self) -> Result<o3k_kernel::ReplacementPhase, StoreError> {
        o3k_kernel::ReplacementPhase::parse(&self.phase)
            .map_err(|_| StoreError::Corrupt(format!("remote replacement phase: {0}", self.phase)))
    }

    pub fn request(&self) -> Result<RemoteHostReplacementRequestRecord, StoreError> {
        serde_json::from_str(&self.request_json)
            .map_err(|e| StoreError::Corrupt(format!("remote replacement request: {e}")))
    }
}

/// Serde-stable shape of the durable replacement request binding.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RemoteHostReplacementRequestRecord {
    pub expected_generation: u64,
    pub idempotency_key: String,
    pub old_identity: o3k_kernel::RemoteHostIdentity,
    pub new_identity: o3k_kernel::RemoteHostIdentity,
}

impl BuildingBlockRecord {
    pub fn from_block(
        block: &o3k_kernel::BuildingBlock,
        updated_at: impl Into<String>,
    ) -> Result<Self, StoreError> {
        block
            .validate()
            .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Ok(Self {
            id: block.id.clone(),
            generation: block.generation,
            state: block.state.as_str().to_owned(),
            execution_identity: block.execution_identity.clone(),
            resource_provider_ids: serde_json::to_string(&block.resource_provider_ids)
                .map_err(|e| StoreError::Corrupt(format!("building block providers: {e}")))?,
            failure_domain_id: block.failure_domain_id.clone(),
            cloud_profile_id: block.cloud_profile_id.clone(),
            drain_blockers: serde_json::to_string(&block.drain_blockers)
                .map_err(|e| StoreError::Corrupt(format!("building block blockers: {e}")))?,
            updated_at: updated_at.into(),
        })
    }

    pub fn block(&self) -> Result<o3k_kernel::BuildingBlock, StoreError> {
        let providers: Vec<String> = serde_json::from_str(&self.resource_provider_ids)
            .map_err(|e| StoreError::Corrupt(format!("building block providers: {e}")))?;
        let blockers: Vec<o3k_kernel::DrainBlocker> = serde_json::from_str(&self.drain_blockers)
            .map_err(|e| StoreError::Corrupt(format!("building block blockers: {e}")))?;
        let state = match self.state.as_str() {
            "enrolling" => o3k_kernel::BuildingBlockState::Enrolling,
            "ready" => o3k_kernel::BuildingBlockState::Ready,
            "unavailable" => o3k_kernel::BuildingBlockState::Unavailable,
            "draining" => o3k_kernel::BuildingBlockState::Draining,
            "removed" => o3k_kernel::BuildingBlockState::Removed,
            "failed" => o3k_kernel::BuildingBlockState::Failed,
            _ => return Err(StoreError::Corrupt("unknown building block state".into())),
        };
        let block = o3k_kernel::BuildingBlock {
            id: self.id.clone(),
            generation: self.generation,
            state,
            execution_identity: self.execution_identity.clone(),
            resource_provider_ids: providers,
            failure_domain_id: self.failure_domain_id.clone(),
            cloud_profile_id: self.cloud_profile_id.clone(),
            drain_blockers: blockers,
        };
        block
            .validate()
            .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Ok(block)
    }
}

impl CloudProfileRecord {
    pub fn from_profile(
        profile: &o3k_kernel::CloudProfile,
        updated_at: impl Into<String>,
    ) -> Result<Self, StoreError> {
        profile
            .validate()
            .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let payload = serde_json::to_string(profile)
            .map_err(|e| StoreError::Corrupt(format!("cloud profile serialization: {e}")))?;
        Ok(Self {
            profile_id: profile.profile_id.clone(),
            generation: profile.generation,
            payload,
            updated_at: updated_at.into(),
        })
    }
    pub fn profile(&self) -> Result<o3k_kernel::CloudProfile, StoreError> {
        let profile: o3k_kernel::CloudProfile = serde_json::from_str(&self.payload)
            .map_err(|e| StoreError::Corrupt(format!("cloud profile payload: {e}")))?;
        profile
            .validate()
            .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        if profile.profile_id != self.profile_id || profile.generation != self.generation {
            return Err(StoreError::Corrupt(
                "cloud profile identity mismatch".into(),
            ));
        }
        Ok(profile)
    }
}

/// Secret-safe durable audit projection.  This deliberately contains only
/// canonical identifiers and bounded reason categories; request/provider
/// payloads are not representable by this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEventRecord {
    pub event_id: String,
    pub timestamp: String,
    pub request_id: String,
    pub audit_id: String,
    pub principal_id: String,
    pub principal_kind: String,
    pub effective_scope: String,
    /// Durable scope kind for `effective_scope` (`project`, `domain`, or
    /// `system`). Scope ID alone is not unique across kinds.
    pub effective_scope_kind: String,
    pub service: String,
    pub action: String,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub owner_scope: Option<String>,
    /// Durable scope kind for `owner_scope`, when an owner is recorded.
    pub owner_scope_kind: Option<String>,
    pub operation_id: Option<String>,
    pub outcome: String,
    pub reason_category: Option<String>,
}

impl AuditEventRecord {
    /// Project a kernel event into the bounded, secret-safe durable shape.
    /// Raw request/provider payloads are intentionally not representable here.
    pub fn from_kernel_event(event: &o3k_kernel::AuditEvent) -> Self {
        Self {
            event_id: event.event_id.as_str().to_owned(),
            timestamp: event.timestamp.clone(),
            request_id: event.request_id.clone(),
            audit_id: event.audit_id.clone(),
            principal_id: event.principal_id.to_string(),
            principal_kind: match event.principal_kind {
                o3k_kernel::PrincipalKind::User => "user".to_owned(),
                o3k_kernel::PrincipalKind::Service => "service".to_owned(),
            },
            effective_scope: event.effective_scope.id().as_str().to_owned(),
            effective_scope_kind: event.effective_scope.kind().as_str().to_owned(),
            service: event.service_namespace.to_string(),
            action: event.action.to_string(),
            resource_type: event.resource_type.as_ref().map(|v| v.to_string()),
            resource_id: event.resource_id.as_ref().map(|v| v.to_string()),
            owner_scope: event
                .owner_scope
                .as_ref()
                .map(|v| v.id().as_str().to_owned()),
            owner_scope_kind: event
                .owner_scope
                .as_ref()
                .map(|v| v.kind().as_str().to_owned()),
            operation_id: event.operation_id.map(|v| v.to_string()),
            outcome: event.outcome.to_string(),
            reason_category: event.reason_category.as_deref().map(normalize_audit_reason),
        }
    }
}

fn normalize_audit_reason(reason: &str) -> String {
    const MAX_REASON_BYTES: usize = 128;
    let mut out = reason
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_REASON_BYTES)
        .collect::<String>();
    if out.is_empty() {
        out.push_str("unspecified");
    }
    out
}

use super::error::StoreError;
use super::state::{AgentCommandState, ImageOverlayState, OperationState};

// ─── Model types ─────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseHealth {
    pub status: String,
    pub journal_mode: String,
    pub foreign_keys: bool,
    pub integrity_check: String,
    pub page_count: i64,
    pub page_size: i64,
    pub wal_checkpoint_status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeypairRecord {
    pub id: Uuid,
    pub user_id: String,
    pub project_id: String,
    pub name: String,
    pub key_type: String,
    pub public_key: String,
    pub fingerprint: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageMetadataRecord {
    pub id: Uuid,
    pub name: String,
    pub project_id: String,
    pub status: String,
    pub visibility: String,
    pub container_format: String,
    pub disk_format: String,
    pub size: Option<i64>,
    pub checksum: Option<String>,
}

/// Durable ownership record for an image upload publication transaction.
/// Paths are service-managed relative paths; this record never authorizes
/// deleting arbitrary filesystem content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImagePublicationRecord {
    pub upload_id: Uuid,
    pub image_id: Uuid,
    pub project_id: String,
    pub temporary_path: String,
    pub final_path: String,
    pub checksum: String,
    pub size: u64,
    pub quota_reservation_id: String,
    pub phase: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReceivingRecord {
    pub upload_id: Uuid,
    pub image_id: Uuid,
    pub project_id: String,
    pub temporary_path: String,
    pub final_path: String,
    pub expected_size: Option<u64>,
    pub expected_checksum: Option<String>,
    pub file_device: Option<u64>,
    pub file_inode: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRecord {
    pub id: Uuid,
    pub name: String,
    pub project_id: String,
    pub status: String,
}

/// Canonical Network identity introduced by ADR-0176. `NetworkRecord` remains
/// the legacy OpenStack projection until the compatibility adapter is migrated;
/// these records are the authoritative durable Network rows going forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalNetworkRecord {
    pub id: Uuid,
    pub project_id: String,
    pub name: String,
    pub admin_state_up: bool,
    pub generation: u64,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalAddressRealmRecord {
    pub id: Uuid,
    pub network_id: Uuid,
    pub project_id: String,
    pub prefix: String,
    pub overlapping_prefixes: bool,
    pub generation: u64,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalAddressPoolRecord {
    pub id: Uuid,
    pub realm_id: Uuid,
    pub project_id: String,
    pub prefix: String,
    pub gateway: Option<Ipv4Addr>,
    pub first_usable: Ipv4Addr,
    pub last_usable: Ipv4Addr,
    pub generation: u64,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalL3GatewayRecord {
    pub id: Uuid,
    pub project_id: String,
    pub name: String,
    pub external_realm_id: Option<Uuid>,
    pub enable_snat: bool,
    pub generation: u64,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalL3GatewayAttachmentRecord {
    pub id: Uuid,
    pub gateway_id: Uuid,
    pub realm_id: Uuid,
    pub project_id: String,
    pub generation: u64,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalEndpointRecord {
    pub id: Uuid,
    pub realm_id: Uuid,
    pub project_id: String,
    pub fixed_ip: Ipv4Addr,
    pub mac: String,
    pub generation: u64,
    pub state: String,
}

/// Derived execution truth for one Endpoint's canonical policy snapshot.
/// This record is never a source for NetworkPolicy, Rule, or Attachment
/// desired state; it exists so independent Endpoint realizations remain
/// truthful across retries and process restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalPolicyRealizationRecord {
    pub endpoint_id: Uuid,
    pub project_id: String,
    /// Unique durable fence for one reconciliation attempt. This is derived
    /// execution state, never canonical policy identity.
    pub attempt_id: Uuid,
    pub desired_fingerprint: String,
    pub desired_generation: u64,
    pub observed_fingerprint: Option<String>,
    pub observed_generation: Option<u64>,
    pub state: String,
    pub provider_resource_id: Option<String>,
    pub last_outcome: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRealmBindingRecord {
    pub fabric_domain_id: String,
    pub realm_id: Uuid,
    pub provider_kind: String,
    pub provider_segment_id: u64,
    pub binding_generation: u64,
    pub state: String,
}

/// Durable, non-secret host Fabric enrollment. `host_id` is the only join to
/// placement and execution directories. `agent_id` is retained as deprecated
/// enrollment metadata for stored-record compatibility; it is not a compute
/// identity, network-agent identity, or source of an execution epoch.
/// WireGuard private keys are intentionally absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FabricHostTransportIdentityRecord {
    pub host_id: String,
    pub agent_id: String,
    pub public_key: String,
    pub underlay_endpoint: String,
    pub fabric_transport_ip: Ipv4Addr,
    pub provider_version: String,
    pub fabric_generation: u64,
    pub underlay_mtu: u16,
    pub fabric_mtu: u16,
    pub administrative_state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubnetRecord {
    pub id: Uuid,
    pub network_id: Uuid,
    pub name: String,
    pub project_id: String,
    pub cidr: String,
    pub gateway_ip: Ipv4Addr,
    pub allocation_start: Ipv4Addr,
    pub allocation_end: Ipv4Addr,
    pub ip_version: u8,
    pub enable_dhcp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortRecord {
    pub id: Uuid,
    pub network_id: Uuid,
    pub subnet_id: Option<Uuid>,
    pub project_id: String,
    pub name: String,
    pub mac_address: String,
    pub fixed_ip: Ipv4Addr,
    /// Legacy/imported Neutron status for records without canonical endpoint
    /// state. Canonical ports derive their public status from endpoint and
    /// binding lifecycle instead of treating this copy as authoritative.
    pub status: String,
    pub binding_host: Option<String>,
    pub binding_state: Option<String>,
    /// Generation of the accepted compute-host placement represented by
    /// `binding_host`. It advances only when that selected host changes.
    pub binding_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityGroupRecord {
    pub id: Uuid,
    pub project_id: String,
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityGroupRuleRecord {
    pub id: Uuid,
    pub security_group_id: Uuid,
    pub project_id: String,
    pub direction: String,
    pub protocol: String,
    pub port_min: Option<u16>,
    pub port_max: Option<u16>,
    pub remote_ip_prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityGroupBindingRecord {
    pub project_id: String,
    pub endpoint_id: Uuid,
    pub security_group_id: Uuid,
}

/// Transitional persisted execution/projection data for the legacy P9 path.
/// Canonical Network, Realm, Pool, Endpoint, and Policy rows are authoritative;
/// this payload is migration input or a derived cache and must never recreate
/// or override canonical state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkIntentRecord {
    pub id: Uuid,
    pub project_id: String,
    pub generation: u64,
    pub payload: String,
    pub plan_fingerprint_sha256: Option<String>,
    pub status: String,
}

/// Canonical policy desired state.  NetworkIntent payloads are migration input
/// only; this row is the authority used by runtime reconstruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalNetworkPolicyRecord {
    pub id: Uuid,
    pub project_id: String,
    pub endpoint_id: Uuid,
    pub direction: String,
    pub protocol: String,
    pub port_min: Option<u16>,
    pub port_max: Option<u16>,
    pub source: Option<String>,
    pub destination: Option<String>,
    pub action: String,
    pub generation: u64,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalReusableNetworkPolicyRecord {
    pub id: Uuid,
    pub project_id: String,
    pub name: String,
    pub description: String,
    pub stateful_mode: String,
    pub unmatched_action: String,
    pub generation: u64,
    pub state: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalNetworkPolicyRuleRecord {
    pub id: Uuid,
    pub policy_id: Uuid,
    pub project_id: String,
    pub direction: String,
    pub address_family: String,
    pub protocol: String,
    pub port_min: Option<u16>,
    pub port_max: Option<u16>,
    pub remote_selector: Option<String>,
    pub action: String,
    pub state: String,
    pub generation: u64,
    pub enforcement_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalPolicyAttachmentRecord {
    pub id: Uuid,
    pub policy_id: Uuid,
    pub endpoint_id: Uuid,
    pub project_id: String,
    pub state: String,
    pub generation: u64,
}

pub(crate) fn legacy_policy_records(
    payload: &str,
    project_id: &str,
) -> Result<Vec<CanonicalNetworkPolicyRecord>, StoreError> {
    let value: serde_json::Value = serde_json::from_str(payload)
        .map_err(|error| StoreError::Corrupt(format!("invalid network intent JSON: {error}")))?;
    let Some(policies) = value.get("policies").and_then(serde_json::Value::as_array) else {
        return Ok(Vec::new());
    };
    policies
        .iter()
        .map(|policy| {
            let id = policy
                .get("id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| StoreError::Corrupt("legacy policy has no id".into()))?
                .parse()
                .map_err(StoreError::InvalidUuid)?;
            let endpoint_id = policy
                .get("endpoint_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| StoreError::Corrupt("legacy policy has no endpoint".into()))?
                .parse()
                .map_err(StoreError::InvalidUuid)?;
            let ports = policy.get("ports").and_then(|ports| {
                Some((ports.get("start")?.as_u64()?, ports.get("end")?.as_u64()?))
            });
            let prefix = |value: Option<&serde_json::Value>| -> Result<Option<String>, StoreError> {
                let Some(value) = value.filter(|value| !value.is_null()) else {
                    return Ok(None);
                };
                let network = value
                    .get("network")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        StoreError::Corrupt("legacy policy prefix has no network".into())
                    })?;
                let prefix_len = value
                    .get("prefix_len")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| {
                        StoreError::Corrupt("legacy policy prefix has no length".into())
                    })?;
                if prefix_len > 32 {
                    return Err(StoreError::Corrupt(
                        "legacy policy prefix length is invalid".into(),
                    ));
                }
                Ok(Some(format!("{network}/{prefix_len}")))
            };
            let (port_min, port_max) = match ports {
                Some((start, end)) if start <= end && end <= u64::from(u16::MAX) => {
                    (Some(start as u16), Some(end as u16))
                }
                Some(_) => {
                    return Err(StoreError::Corrupt(
                        "legacy policy port range is invalid".into(),
                    ));
                }
                None => (None, None),
            };
            Ok(CanonicalNetworkPolicyRecord {
                id,
                project_id: project_id.to_owned(),
                endpoint_id,
                direction: policy
                    .get("direction")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| StoreError::Corrupt("legacy policy has no direction".into()))?
                    .to_owned(),
                protocol: policy
                    .get("protocol")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| StoreError::Corrupt("legacy policy has no protocol".into()))?
                    .to_owned(),
                port_min,
                port_max,
                source: prefix(policy.get("source"))?,
                destination: prefix(policy.get("destination"))?,
                action: policy
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| StoreError::Corrupt("legacy policy has no action".into()))?
                    .to_owned(),
                generation: 1,
                state: "active".to_owned(),
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAddressAllocationRecord {
    pub realm_id: Uuid,
    pub project_id: String,
    pub endpoint_id: Uuid,
    pub operation_id: String,
    pub address: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlacementInventoryRecord {
    pub resource_class: String,
    pub total: u64,
    pub reserved: u64,
    pub allocation_ratio: f64,
    pub used: u64,
}

/// Redacted provenance for a provider mutation. This is internal diagnostic
/// context; it must never contain tokens, keys, headers, or payloads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProviderMutationContext {
    pub origin: String,
    pub site_identity: Option<String>,
    pub installation_identity: Option<String>,
    pub operation_id: Option<String>,
    pub request_id: Option<String>,
    pub agent_id: Option<String>,
    pub agent_epoch: Option<String>,
    pub bootstrap_phase: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct PlacementProviderMetadata<'a> {
    pub node_id: &'a str,
    pub inventories: &'a [PlacementInventoryRecord],
    pub parent_provider_id: Option<&'a str>,
    pub traits: &'a [String],
    pub failure_domains: &'a [String],
    pub location: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementResourceRecord {
    pub resource_class: String,
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementAllocationRecord {
    pub id: String,
    pub provider_id: String,
    pub consumer_id: String,
    pub resources: Vec<PlacementResourceRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementIntentRecord {
    pub id: String,
    pub provider_id: String,
    pub consumer_id: String,
    pub resources: Vec<PlacementResourceRecord>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlacementProviderRecord {
    pub id: String,
    pub node_id: String,
    pub state: String,
    pub generation: u64,
    pub inventories: Vec<PlacementInventoryRecord>,
    pub allocations: Vec<PlacementAllocationRecord>,
    /// Optional generic parent provider; `None` preserves the flat model.
    pub parent_provider_id: Option<String>,
    /// Provider-neutral capability names, deterministically sorted.
    pub traits: Vec<String>,
    /// Canonical LocationRegistry failure-domain IDs bound to this provider.
    pub failure_domains: Vec<String>,
    /// Optional canonical region or availability-domain ID.
    pub location: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementReconcileRecord {
    pub orphaned_allocations: Vec<PlacementAllocationRecord>,
    pub abandoned_intents: Vec<PlacementIntentRecord>,
}

/// One repository-computed capacity aggregate row, keyed by resource class.
///
/// This is a durable-authority projection, not a scheduler view. `allocatable`
/// is `Σ floor(total × allocation_ratio)` across providers, `reserved` is
/// `Σ reserved`, and `allocated` is `Σ used`. `available` is derived by the
/// caller as the saturating remainder so overflow can never wrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementCapacityClassRecord {
    pub resource_class: String,
    pub allocatable: u64,
    pub reserved: u64,
    pub allocated: u64,
}

/// Bounded capacity aggregate over the durable placement authority.
///
/// `classes` contains at most the caller's limit; the repository fails closed
/// if the stored class set exceeds it rather than silently truncating.
/// Provider counts are by canonical placement provider state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PlacementCapacitySummary {
    pub classes: Vec<PlacementCapacityClassRecord>,
    pub providers_enabled: u64,
    pub providers_draining: u64,
    pub providers_unavailable: u64,
    pub providers_deleted: u64,
    /// Providers that have at least one resource class where
    /// `used > allocatable - reserved` (a drifted/corrupt durable invariant).
    pub providers_over_allocated: u64,
}

/// One provider id + durable state row, used by operator diagnostics to
/// aggregate fleet status without materializing inventories or allocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementProviderStateRecord {
    pub id: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeAttachmentRecord {
    pub id: Uuid,
    pub server_id: Uuid,
    pub volume_id: Uuid,
    pub device: String,
    pub tag: Option<String>,
    pub delete_on_termination: bool,
    pub created_at: String,
    pub status: String,
    pub operation_id: Option<Uuid>,
    pub idempotency_key: Option<String>,
    pub cinder_attachment_id: Option<String>,
    pub connector_host: Option<String>,
    pub connector_ip: Option<String>,
    pub connector_initiator: Option<String>,
    pub driver_volume_type: Option<String>,
    pub target_iqn: Option<String>,
    pub target_portal: Option<String>,
    pub target_lun: Option<u32>,
    pub connection_info_digest: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeystoneDomainRecord {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeystoneProjectRecord {
    pub id: String,
    pub domain_id: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeystoneUserRecord {
    pub id: String,
    pub domain_id: String,
    pub name: String,
    pub password_hash: String,
    pub email: Option<String>,
    pub enabled: bool,
    pub created_at: String,
}

/// An explicitly provisioned mapping from a validated external identity to a
/// canonical O3K identity. The external subject is the only federated user
/// identity key; display attributes and raw tokens are intentionally absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederatedBindingRecord {
    pub id: String,
    pub trusted_issuer_id: String,
    pub issuer: String,
    pub subject: String,
    pub principal_id: String,
    pub principal_type: String,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// Explicit durable authorization for a human operator profile. This is
/// intentionally separate from project role assignments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorAssignmentRecord {
    pub id: String,
    pub user_id: String,
    pub profile: String,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// Durable record of a principal's native administrative authentication
/// credential (SPEC-0052 check 12 / SPEC-0044 EA qualification extension).
/// Only the verifier and application disclosure state are durable. The
/// recoverable secret is generated in-process and can be included in only the
/// winning authenticated response; commitment does not prove client receipt
/// or storage, and the secret is never persisted or logged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceCredentialRecord {
    pub id: String,
    pub principal_id: String,
    pub kind: String,
    pub verifier: String,
    pub status: String,
    pub disclosure_state: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Durable request identity for the bounded native administrative IAM
/// workflow. `response_json` pins the original secret-free durable result so
/// an equivalent retry returns it verbatim without repeating a mutation or a
/// secret disclosure; a key reuse with different request content is rejected by
/// fingerprint mismatch without disclosing existence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceRequestRecord {
    pub request_id: String,
    pub action: String,
    pub fingerprint: String,
    pub operation_id: String,
    pub response_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeystoneRoleRecord {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeystoneRoleAssignmentRecord {
    pub id: String,
    pub user_id: String,
    pub project_id: String,
    pub role_id: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeystoneServiceRecord {
    pub id: String,
    pub name: String,
    pub r#type: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeystoneEndpointRecord {
    pub id: String,
    pub service_id: String,
    pub interface: String,
    pub url: String,
    pub region: String,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeystoneRegionRecord {
    pub id: String,
    pub description: Option<String>,
    pub parent_region_id: Option<String>,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord {
    pub id: Uuid,
    pub kind: String,
    pub project_id: String,
    pub generation: i64,
    pub observed_generation: i64,
    pub desired_state: String,
    pub observed_state: String,
    pub provider_id: Option<String>,
}

pub struct ObservationUpdate<'a> {
    pub expected_generation: i64,
    pub desired_state: &'a str,
    pub observed_state: &'a str,
    pub observed_generation: i64,
    pub provider_id: Option<&'a str>,
    pub agent_epoch: &'a str,
    pub observation_sequence: u64,
}

/// One-transaction terminalization of a lifecycle operation and the terminal
/// observed-state projection of its resource (issue #1041).
///
/// Lifecycle success previously committed two durable writes in sequence —
/// the operation row terminal, then the resource projection terminal (e.g.
/// `DELETED`) — and a crash between them left exactly one half committed,
/// which neither lifecycle reconciliation nor the orphan-endpoint sweep
/// repairs. This primitive makes the pair atomic: either both rows reach
/// their terminal shape or neither does.
///
/// Semantics, applied in a single database transaction:
///
/// - the operation row transitions to `terminal_state` carrying the provider
///   operation identity and error fields, exactly as
///   [`DurableStore::update_operation`](crate::DurableStore) would persist
///   them, including the canonical metadata (`started_at`/`finished_at`/
///   `error`) row when one exists;
/// - the resource row receives the terminal projection
///   (`observed_state`/`observed_generation`/`provider_id`) behind a
///   generation fence (`WHERE generation = expected_generation`), so a stale
///   writer is rejected with [`StoreError::StaleGeneration`] exactly like
///   [`DurableStore::update_resource`](crate::DurableStore) rejects it, and
///   nothing is committed at all when the fence fails;
/// - an equivalent replay — the operation already terminal with the same
///   terminal state and a compatible provider identity — succeeds without
///   touching the resource row: the first terminalization's projection was
///   committed in the same transaction as the terminal state, so re-applying
///   it could only double-bump the generation or clobber a newer legitimate
///   write. Conflicting terminal state or provider identity is rejected with
///   [`StoreError::Corrupt`], mirroring `update_operation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleTerminalization<'a> {
    pub operation_id: Uuid,
    /// Contract: [`OperationState::Succeeded`] or [`OperationState::Failed`].
    /// Anything else is rejected before a transaction is opened.
    pub terminal_state: OperationState,
    pub provider_operation_id: Option<&'a str>,
    pub error_category: Option<&'a str>,
    pub error_message: Option<&'a str>,
    pub resource_id: Uuid,
    pub expected_generation: i64,
    pub desired_state: &'a str,
    pub observed_state: &'a str,
    pub observed_generation: i64,
    pub provider_id: Option<&'a str>,
}

impl LifecycleTerminalization<'_> {
    /// Checks that hold before a backend opens a transaction, so both
    /// adapters fail identically without depending on engine behavior.
    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        if !matches!(
            self.terminal_state,
            OperationState::Succeeded | OperationState::Failed
        ) {
            return Err(StoreError::Corrupt(
                "lifecycle terminalization requires a terminal state".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationRecord {
    pub id: Uuid,
    pub resource_id: Uuid,
    pub kind: String,
    pub state: OperationState,
    pub provider_operation_id: Option<String>,
    pub error_category: Option<String>,
    pub error_message: Option<String>,
}

/// Canonical metadata persisted separately so historical OperationJournal
/// rows remain readable without inventing public identity fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalOperationRecord {
    pub id: Uuid,
    pub service: String,
    pub action: String,
    pub actor: String,
    pub owner_scope: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub state: OperationState,
    pub attempt: u32,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub error: Option<String>,
    pub request_id: Option<String>,
}

/// Durable public lifecycle projection for a canonical operation.  Updates
/// are committed together with the provider-neutral OperationRecord.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalOperationLifecycleUpdate {
    pub state: OperationState,
    pub attempt: u32,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub public_error: Option<String>,
}

impl CanonicalOperationLifecycleUpdate {
    /// Build a lifecycle update from the typed kernel state.  Timestamp and
    /// terminal-state rules are checked before a transaction is opened.
    pub fn new(
        state: o3k_kernel::OperationState,
        attempt: u32,
        started_at: Option<String>,
        finished_at: Option<String>,
        public_error: Option<String>,
    ) -> Result<Self, StoreError> {
        let update = Self {
            state: state.into(),
            attempt,
            started_at,
            finished_at,
            public_error,
        };
        validate_canonical_lifecycle_update(&update)?;
        Ok(update)
    }
}

pub(crate) fn validate_canonical_lifecycle_update(
    update: &CanonicalOperationLifecycleUpdate,
) -> Result<(), StoreError> {
    for timestamp in [&update.started_at, &update.finished_at]
        .into_iter()
        .flatten()
    {
        if DateTime::parse_from_rfc3339(timestamp).is_err() {
            return Err(StoreError::Corrupt(
                "invalid canonical operation timestamp".into(),
            ));
        }
    }
    if matches!(update.state, OperationState::Running) && update.started_at.is_none() {
        return Err(StoreError::Corrupt(
            "running operation requires started_at".into(),
        ));
    }
    if matches!(
        update.state,
        OperationState::Succeeded | OperationState::Failed
    ) && update.finished_at.is_none()
    {
        return Err(StoreError::Corrupt(
            "terminal operation requires finished_at".into(),
        ));
    }
    if matches!(update.state, OperationState::UnknownOutcome) && update.finished_at.is_some() {
        return Err(StoreError::Corrupt(
            "unknown outcome cannot have finished_at".into(),
        ));
    }
    Ok(())
}

impl TryFrom<CanonicalOperationRecord> for o3k_kernel::Operation {
    type Error = StoreError;
    fn try_from(value: CanonicalOperationRecord) -> Result<Self, Self::Error> {
        if value.created_at.trim().is_empty()
            || DateTime::parse_from_rfc3339(&value.created_at).is_err()
            || value
                .started_at
                .as_deref()
                .is_some_and(|v| DateTime::parse_from_rfc3339(v).is_err())
            || value
                .finished_at
                .as_deref()
                .is_some_and(|v| DateTime::parse_from_rfc3339(v).is_err())
        {
            return Err(StoreError::Corrupt(
                "invalid canonical operation timestamp".into(),
            ));
        }
        let action = o3k_kernel::ActionId::parse(&value.action)
            .map_err(|e| StoreError::Corrupt(format!("invalid operation action: {e}")))?;
        let scope = o3k_kernel::OwnershipScope::project(
            o3k_kernel::ScopeId::new(value.owner_scope)
                .map_err(|e| StoreError::Corrupt(format!("invalid operation scope: {e}")))?,
            None,
            None,
        );
        let (namespace, name) = value
            .resource_type
            .split_once(':')
            .ok_or_else(|| StoreError::Corrupt("invalid operation resource type".into()))?;
        let resource_type = o3k_kernel::ResourceType::new(namespace, name)
            .map_err(|e| StoreError::Corrupt(format!("invalid operation resource type: {e}")))?;
        let resource_id = value
            .resource_id
            .map(|id| {
                o3k_kernel::ResourceId::new(id)
                    .map_err(|e| StoreError::Corrupt(format!("invalid operation resource id: {e}")))
            })
            .transpose()?;
        Ok(o3k_kernel::Operation {
            id: value.id,
            service: value.service,
            action,
            actor: value.actor,
            owner_scope: scope,
            resource_type,
            resource_id,
            state: value.state.into(),
            attempt: value.attempt,
            created_at: value.created_at,
            started_at: value.started_at,
            finished_at: value.finished_at,
            error: value.error,
            request_id: value.request_id,
        })
    }
}

impl CanonicalOperationRecord {
    /// Construct canonical durable metadata without losing the scope kind.
    /// P12.4 currently persists project-owned operations only; callers using
    /// a domain or system operation are rejected before any string encoding.
    pub fn from_kernel_operation(operation: &o3k_kernel::Operation) -> Result<Self, StoreError> {
        if operation.owner_scope.kind() != o3k_kernel::ScopeKind::Project {
            return Err(StoreError::Corrupt(
                "canonical operations require a project ownership scope".into(),
            ));
        }
        Ok(Self {
            id: operation.id,
            service: operation.service.clone(),
            action: operation.action.to_string(),
            actor: operation.actor.clone(),
            owner_scope: operation.owner_scope.id().as_str().to_owned(),
            resource_type: operation.resource_type.to_string(),
            resource_id: operation.resource_id.as_ref().map(ToString::to_string),
            state: operation.state.into(),
            attempt: operation.attempt,
            created_at: operation.created_at.clone(),
            started_at: operation.started_at.clone(),
            finished_at: operation.finished_at.clone(),
            error: operation.error.clone(),
            request_id: operation.request_id.clone(),
        })
    }
}

// ─── Idempotency types ───────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyReservationRequest {
    pub owner_scope: String,
    pub action: String,
    pub resource_type: String,
    pub key: String,
    pub fingerprint: String,
    pub operation_id: Uuid,
}

/// A durable idempotency reservation as stored, without the request-side
/// resource-type material. Lets callers distinguish a true replay (identical
/// request semantics) from a key reuse with different semantics before
/// re-validating mutable preconditions such as resource generations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredIdempotencyReservation {
    pub fingerprint: String,
    pub operation_id: Uuid,
}

impl IdempotencyReservationRequest {
    pub const MAX_KEY_LENGTH: usize = 128;

    pub fn from_semantics(
        owner_scope: impl Into<String>,
        action: impl Into<String>,
        key: impl Into<String>,
        resource_type: &str,
        target: Option<&str>,
        body: &serde_json::Value,
        operation_id: Uuid,
    ) -> Result<Self, StoreError> {
        let owner_scope = owner_scope.into();
        let action = action.into();
        let key = key.into();
        if owner_scope.is_empty()
            || action.is_empty()
            || key.is_empty()
            || key.len() > Self::MAX_KEY_LENGTH
        {
            return Err(StoreError::Corrupt("invalid idempotency identity".into()));
        }
        let action_id = o3k_kernel::ActionId::parse(&action)
            .map_err(|error| StoreError::Corrupt(format!("invalid idempotency action: {error}")))?;
        let (resource_namespace, resource_name) = resource_type
            .split_once(':')
            .ok_or_else(|| StoreError::Corrupt("invalid idempotency resource type".into()))?;
        let resource_type = o3k_kernel::ResourceType::new(resource_namespace, resource_name)
            .map_err(|error| {
                StoreError::Corrupt(format!("invalid idempotency resource type: {error}"))
            })?;
        if action_id.namespace() != resource_type.namespace() {
            return Err(StoreError::Corrupt(
                "idempotency action and resource namespaces differ".into(),
            ));
        }
        let resource_type = resource_type.to_string();
        let canonical = canonical_json(body);
        let material = format!(
            "{action}\n{resource_type}\n{}\n{canonical}",
            target.unwrap_or("")
        );
        use sha2::{Digest, Sha256};
        let fingerprint = format!("{:x}", Sha256::digest(material.as_bytes()));
        Ok(Self {
            owner_scope,
            action,
            resource_type,
            key,
            fingerprint,
            operation_id,
        })
    }
}

fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by_key(|(key, _)| *key);
            let fields = entries
                .into_iter()
                .map(|(k, v)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        canonical_json(v)
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!("{{{fields}}}")
        }
        serde_json::Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        _ => value.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderReference {
    pub resource_id: Uuid,
    pub provider_name: String,
    pub provider_resource_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageOverlayIdentity {
    pub resource_id: Uuid,
    pub operation_id: Uuid,
    pub command_id: String,
    pub agent_id: String,
    pub agent_epoch: String,
    pub base_sha256: String,
    pub base_format: String,
    pub overlay_format: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageOverlayOwnershipRecord {
    pub overlay_id: String,
    pub identity: ImageOverlayIdentity,
    pub state: ImageOverlayState,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageOverlayUpdate {
    pub state: ImageOverlayState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCommandRecord {
    pub command_id: String,
    pub idempotency_key: String,
    pub operation_id: Uuid,
    pub resource_id: Uuid,
    pub agent_id: String,
    pub agent_epoch: String,
    pub payload_fingerprint_sha256: String,
    pub payload: Vec<u8>,
    pub state: AgentCommandState,
    pub accepted_sequence: u64,
    pub last_sequence: u64,
    pub provider_operation_id: Option<String>,
    pub provider_resource_id: Option<String>,
}

/// Opaque, durable execution snapshot for a network plan. Canonical network
/// state remains authoritative; this row only supports replay and recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPlanWorkRecord {
    pub command_id: String,
    pub operation_id: Uuid,
    pub idempotency_key: String,
    pub target_host_id: String,
    pub target_agent_id: String,
    pub target_agent_epoch: String,
    pub controller_id: String,
    pub controller_epoch: String,
    pub fencing_token: u64,
    pub deadline_unix_ms: u64,
    pub fingerprint_sha256: String,
    pub snapshot: Vec<u8>,
    pub state: NetworkPlanWorkState,
    pub revision: u64,
    pub outcome: Option<Vec<u8>>,
}

impl NetworkPlanWorkRecord {
    /// The persisted state/revision/outcome evolve, while these fields define
    /// the exact command admitted for replay. A retry is idempotent only when
    /// every immutable command field and serialized snapshot matches.
    pub fn same_command_identity(&self, other: &Self) -> bool {
        self.command_id == other.command_id
            && self.operation_id == other.operation_id
            && self.idempotency_key == other.idempotency_key
            && self.target_host_id == other.target_host_id
            && self.target_agent_id == other.target_agent_id
            && self.target_agent_epoch == other.target_agent_epoch
            && self.controller_id == other.controller_id
            && self.controller_epoch == other.controller_epoch
            && self.fencing_token == other.fencing_token
            && self.deadline_unix_ms == other.deadline_unix_ms
            && self.fingerprint_sha256 == other.fingerprint_sha256
            && self.snapshot == other.snapshot
    }

    /// Compares canonical desired work while ignoring its controller execution
    /// envelope, deadline, and serialized attempt snapshot. This is used only
    /// to make a completed reconciliation idempotent across controller
    /// takeovers; it is not sufficient to authorize replay of an unresolved
    /// command.
    pub fn same_desired_identity(&self, other: &Self) -> bool {
        self.command_id == other.command_id
            && self.operation_id == other.operation_id
            && self.idempotency_key == other.idempotency_key
            && self.target_host_id == other.target_host_id
            && self.target_agent_id == other.target_agent_id
            && self.target_agent_epoch == other.target_agent_epoch
            && self.fingerprint_sha256 == other.fingerprint_sha256
    }

    pub fn validate(&self) -> Result<(), crate::StoreError> {
        if self.command_id.is_empty()
            || self.idempotency_key.is_empty()
            || self.target_host_id.is_empty()
            || self.target_agent_id.is_empty()
            || self.target_agent_epoch.is_empty()
            || self.controller_id.is_empty()
            || self.controller_epoch.is_empty()
            || self.fingerprint_sha256.is_empty()
            || self.snapshot.is_empty()
            || self.deadline_unix_ms == 0
        {
            return Err(crate::StoreError::Corrupt(
                "network plan work has an empty identity or invalid deadline/snapshot".into(),
            ));
        }
        if self.revision != 0
            || self.state != NetworkPlanWorkState::Pending
            || self.outcome.is_some()
        {
            return Err(crate::StoreError::Corrupt(
                "new network plan work must begin pending at revision zero without outcome".into(),
            ));
        }
        Ok(())
    }
}
