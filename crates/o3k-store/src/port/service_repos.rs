use async_trait::async_trait;
use o3k_kernel::AuditQuery;
use uuid::Uuid;

use crate::domain::error::StoreError;
use crate::domain::records::{
    AuditEventRecord, BootstrapStateRecord, BuildingBlockRecord, CanonicalAddressPoolRecord,
    CanonicalAddressRealmRecord, CanonicalEndpointRecord, CanonicalL3GatewayAttachmentRecord,
    CanonicalL3GatewayRecord, CanonicalNetworkPolicyRecord, CanonicalNetworkRecord,
    CanonicalOperationLifecycleUpdate, CanonicalRealmBindingRecord, CloudProfileRecord,
    EnrollmentGrantRecord, EnrollmentResultRecord, FabricHostTransportIdentityRecord,
    FederatedBindingRecord, GovernanceCredentialRecord, ImageMetadataRecord,
    ImagePublicationRecord, ImageReceivingRecord, KeypairRecord, KeystoneDomainRecord,
    KeystoneEndpointRecord, KeystoneProjectRecord, KeystoneRegionRecord,
    KeystoneRoleAssignmentRecord, KeystoneRoleRecord, KeystoneServiceRecord, KeystoneUserRecord,
    NetworkAddressAllocationRecord, NetworkIntentRecord, NetworkRecord, OperatorAssignmentRecord,
    PlacementAllocationRecord, PlacementCapacitySummary, PlacementIntentRecord,
    PlacementInventoryRecord, PlacementProviderRecord, PlacementProviderStateRecord,
    PlacementReconcileRecord, PortRecord, RemoteEnrollmentCredentialRecord,
    RemoteEnrollmentGrantRecord, RemoteHostReplacementRecord, ResourceRecord,
    SecurityGroupBindingRecord, SecurityGroupRecord, SecurityGroupRuleRecord, SubnetRecord,
    VolumeAttachmentRecord,
};
use crate::port::durable::DurableStore;
use crate::quota::QuotaRepository;

/// Durable CloudProfile desired-state authority. Implementations must enforce
/// optimistic generation fencing; the payload is canonical kernel JSON and is
/// never interpreted as observed service state by this repository.
#[async_trait]
pub trait CompositionRepository: Send + Sync {
    async fn get_cloud_profile(
        &self,
        profile_id: &str,
    ) -> Result<Option<CloudProfileRecord>, StoreError>;
    async fn list_cloud_profiles(&self) -> Result<Vec<CloudProfileRecord>, StoreError>;
    async fn upsert_cloud_profile(
        &self,
        profile: &CloudProfileRecord,
        expected_generation: Option<u64>,
    ) -> Result<CloudProfileRecord, StoreError>;
    async fn upsert_cloud_profile_with_audit(
        &self,
        profile: &CloudProfileRecord,
        expected_generation: Option<u64>,
        audit: &AuditEventRecord,
    ) -> Result<CloudProfileRecord, StoreError>;
    async fn delete_cloud_profile(
        &self,
        profile_id: &str,
        expected_generation: u64,
    ) -> Result<(), StoreError>;
}

/// Durable bootstrap and single-use enrollment authority. Secrets are never
/// persisted: only a token digest and certificate fingerprint are retained.
#[async_trait]
pub trait BootstrapRepository: Send + Sync {
    async fn get_bootstrap_state(
        &self,
        state_id: &str,
    ) -> Result<Option<BootstrapStateRecord>, StoreError>;
    async fn upsert_bootstrap_state(
        &self,
        state: &BootstrapStateRecord,
    ) -> Result<BootstrapStateRecord, StoreError>;
    async fn get_enrollment_grant(
        &self,
        grant_id: &str,
    ) -> Result<Option<EnrollmentGrantRecord>, StoreError>;
    async fn insert_enrollment_grant(
        &self,
        grant: &EnrollmentGrantRecord,
    ) -> Result<(), StoreError>;
    async fn consume_enrollment_grant(
        &self,
        grant_id: &str,
        agent_epoch: &str,
        token_digest: &str,
        now_unix_ms: u64,
    ) -> Result<EnrollmentGrantRecord, StoreError>;
    /// Atomically consumes a grant and persists its issued public certificate
    /// result, or returns the identical prior result for a safe retry.
    async fn complete_enrollment_issue(
        &self,
        result: &EnrollmentResultRecord,
        now_unix_ms: u64,
    ) -> Result<EnrollmentResultRecord, StoreError>;
    async fn get_enrollment_result(
        &self,
        grant_id: &str,
    ) -> Result<Option<EnrollmentResultRecord>, StoreError>;
    /// Consumes a matching issued result for canonical host registration.
    async fn consume_enrollment_result(
        &self,
        grant_id: &str,
        token_digest: &str,
        agent_id: &str,
        agent_epoch: &str,
        certificate_fingerprint_sha256: &str,
        now_unix_ms: u64,
    ) -> Result<EnrollmentResultRecord, StoreError>;
}

/// Durable ADR-0194 remote enrollment authority: per-attempt bootstrap
/// credentials (verifier only), tuple-bound grants with validated conditional
/// transitions, and two-identity replacement operations.
///
/// Every mutation is a single conditional statement (or one transaction) so
/// SQLite and PostgreSQL expose equivalent conflict and serialization
/// semantics. A conditional transition that matches no row because the state
/// differs returns `StoreError::OwnershipConflict`; a missing row returns
/// `StoreError::ResourceNotFound`.
#[async_trait]
#[allow(clippy::too_many_arguments)]
pub trait RemoteEnrollmentRepository: Send + Sync {
    // ── Per-attempt bootstrap credentials (verifier only) ────────────────
    async fn insert_remote_credential(
        &self,
        credential: &RemoteEnrollmentCredentialRecord,
    ) -> Result<(), StoreError>;
    async fn get_remote_credential(
        &self,
        credential_id: &str,
    ) -> Result<Option<RemoteEnrollmentCredentialRecord>, StoreError>;
    /// Active credentials pinned to one host tuple (rotation target set).
    async fn list_active_remote_credentials_for_host(
        &self,
        installation_id: &str,
        site_id: &str,
        agent_id: &str,
        agent_epoch: &str,
    ) -> Result<Vec<RemoteEnrollmentCredentialRecord>, StoreError>;
    /// Conditional `active -> revoked`; conflicts when already terminal.
    async fn revoke_remote_credential(
        &self,
        credential_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentCredentialRecord, StoreError>;
    /// Conditional `active -> consumed`, binding the completed grant.
    async fn consume_remote_credential(
        &self,
        credential_id: &str,
        grant_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentCredentialRecord, StoreError>;
    /// Best-effort expiry sweep for active credentials past their deadline.
    async fn expire_remote_credentials(&self, now_unix_ms: u64) -> Result<u64, StoreError>;

    // ── Tuple-bound enrollment grants ────────────────────────────────────
    async fn insert_remote_grant(
        &self,
        grant: &RemoteEnrollmentGrantRecord,
    ) -> Result<(), StoreError>;
    async fn get_remote_grant(
        &self,
        grant_id: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError>;
    /// The most recent grant bound to one credential, in any state. A
    /// per-attempt credential authorizes at most one enrollment attempt.
    async fn find_remote_grant_by_credential(
        &self,
        credential_id: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError>;
    /// The most recent grant for an exact tuple, in any state. Callers decide
    /// whether to replay it, reject the retry, or create a fresh grant.
    async fn find_remote_grant_by_tuple(
        &self,
        installation_id: &str,
        site_id: &str,
        agent_id: &str,
        agent_epoch: &str,
        csr_sha256: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError>;
    /// Most recent grant for one installation-scoped agent, used to fence
    /// conflicting re-enrollment before creating a new durable attempt.
    async fn find_latest_remote_grant_for_agent(
        &self,
        installation_id: &str,
        site_id: &str,
        agent_id: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError>;
    /// Pending provider operations requiring observation before retry or expiry.
    async fn list_remote_provider_pending_grants(
        &self,
    ) -> Result<Vec<RemoteEnrollmentGrantRecord>, StoreError>;

    // Conditional issuance saga transitions.
    async fn begin_remote_issuance(
        &self,
        grant_id: &str,
        attempt_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError>;
    async fn complete_remote_issuance(
        &self,
        grant_id: &str,
        attempt_id: &str,
        certificate_fingerprint_sha256: &str,
        certificate_chain_pem: &str,
        certificate_ca_pem: &str,
        certificate_expires_at_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError>;
    /// Observed issuance failure: returns the grant to `issued` for a
    /// retryable error, or moves it to `rejected` for a binding error.
    async fn fail_remote_issuance(
        &self,
        grant_id: &str,
        attempt_id: &str,
        rejected: bool,
        reason: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError>;

    // Conditional join/provider saga transitions.
    async fn begin_remote_provider_operation(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError>;
    async fn record_remote_provider_applied(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        provider_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError>;
    async fn complete_remote_join_consumption(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError>;
    async fn reject_remote_provider_operation(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        reason: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError>;
    /// Records an unknown provider outcome without leaving `provider_pending`:
    /// the result is observed by operation identity before any retry.
    async fn mark_remote_provider_unknown(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError>;

    // Revocation and expiry.
    /// Conditional `issued | certificate_bound -> revoked` for every grant
    /// bound to one credential. Grants with a durable provider-operation
    /// intent are preserved (never revoked behind an applied mutation's back);
    /// returns the number of grants revoked.
    async fn revoke_remote_grants_for_credential(
        &self,
        credential_id: &str,
        now_unix_ms: u64,
    ) -> Result<u64, StoreError>;
    /// Conditional `issued | certificate_bound -> revoked`. Grants with a
    /// durable provider-operation intent are preserved (never revoked behind
    /// an applied mutation's back).
    async fn revoke_remote_grant(
        &self,
        grant_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError>;
    /// Documented expiry procedure for grants whose deadline passed while
    /// non-terminal (including an unresolved `issuing` or `provider_pending`
    /// intent). Applied provider mutations are never expired behind their
    /// reconciliation.
    async fn expire_remote_grants(&self, now_unix_ms: u64) -> Result<u64, StoreError>;

    // ── Two-identity replacement operations ──────────────────────────────
    async fn insert_remote_host_replacement(
        &self,
        replacement: &RemoteHostReplacementRecord,
    ) -> Result<(), StoreError>;
    async fn get_remote_host_replacement(
        &self,
        operation_id: &str,
    ) -> Result<Option<RemoteHostReplacementRecord>, StoreError>;
    async fn find_remote_host_replacement_by_key(
        &self,
        block_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<RemoteHostReplacementRecord>, StoreError>;
    /// Full-record upsert keyed on `operation_id` (the o3kd lifecycle lock
    /// serializes phase progression).
    async fn upsert_remote_host_replacement(
        &self,
        replacement: &RemoteHostReplacementRecord,
    ) -> Result<RemoteHostReplacementRecord, StoreError>;
}

/// Durable BuildingBlock lifecycle/link authority.  Implementations persist
/// lifecycle state and references only; capacity and capabilities are derived
/// from Placement and authenticated execution registries by the application.
#[async_trait]
pub trait BuildingBlockRepository: Send + Sync {
    async fn get_building_block(
        &self,
        block_id: &str,
    ) -> Result<Option<BuildingBlockRecord>, StoreError>;
    async fn list_building_blocks(&self) -> Result<Vec<BuildingBlockRecord>, StoreError>;
    async fn upsert_building_block(
        &self,
        block: &BuildingBlockRecord,
        expected_generation: Option<u64>,
    ) -> Result<BuildingBlockRecord, StoreError>;
    async fn upsert_building_block_with_audit(
        &self,
        block: &BuildingBlockRecord,
        expected_generation: Option<u64>,
        audit: &AuditEventRecord,
    ) -> Result<BuildingBlockRecord, StoreError>;
}

/// Durable, scope-aware audit persistence. Implementations must enforce the
/// page bound in SQL and never materialize the complete history.
#[async_trait]
pub trait AuditRepository: Send + Sync {
    async fn insert_audit_event(&self, event: &AuditEventRecord) -> Result<(), StoreError>;
    async fn get_audit_event(
        &self,
        scope: &str,
        event_id: &str,
    ) -> Result<AuditEventRecord, StoreError>;
    async fn list_audit_events_page(
        &self,
        scope: &str,
        after_event_id: Option<&str>,
        limit: usize,
    ) -> Result<crate::RepositoryPage<AuditEventRecord>, StoreError>;
    /// Execute the complete canonical AuditQuery at the concrete persistence
    /// boundary. Implementations must push every supported predicate into SQL.
    async fn list_audit_events_page_query(
        &self,
        query: &AuditQuery,
    ) -> Result<crate::RepositoryPage<AuditEventRecord>, StoreError>;
    async fn prune_audit_events_before(
        &self,
        cutoff: &str,
        limit: usize,
    ) -> Result<u64, StoreError>;
}

/// Durable Keystone-compatible identity records used by the identity
/// application service: deterministic bootstrap seeding (upserts) and the
/// one-time snapshot load that feeds token issuance and the catalog.
///
/// This is a narrow port around the identity use cases, not a generic
/// persistence surface. Application code depends on this trait (or a broader
/// combined port) instead of on the concrete `SqliteStore` adapter.
#[async_trait]
pub trait IdentityRepository: Send + Sync {
    async fn insert_keystone_domain(&self, domain: &KeystoneDomainRecord)
    -> Result<(), StoreError>;
    async fn list_keystone_domains(&self) -> Result<Vec<KeystoneDomainRecord>, StoreError>;
    async fn insert_keystone_project(
        &self,
        project: &KeystoneProjectRecord,
    ) -> Result<(), StoreError>;
    async fn list_keystone_projects(&self) -> Result<Vec<KeystoneProjectRecord>, StoreError>;
    async fn insert_keystone_user(&self, user: &KeystoneUserRecord) -> Result<(), StoreError>;
    async fn list_keystone_users(&self) -> Result<Vec<KeystoneUserRecord>, StoreError>;
    /// Compare-and-swap upgrade of an enabled user's password verifier after
    /// a successful login against a weaker legacy hash. Returns `true` only
    /// when the durable verifier still matched `expected_hash`.
    async fn upgrade_keystone_user_password_hash(
        &self,
        user_id: &str,
        expected_hash: &str,
        replacement_hash: &str,
    ) -> Result<bool, StoreError>;
    /// Compare-and-swap upgrade of an active governance credential verifier
    /// after a successful login against a weaker legacy hash.
    async fn upgrade_governance_credential_verifier(
        &self,
        credential_id: &str,
        expected_verifier: &str,
        replacement_verifier: &str,
        updated_at: &str,
    ) -> Result<bool, StoreError>;
    async fn insert_federated_binding(
        &self,
        binding: &FederatedBindingRecord,
    ) -> Result<(), StoreError>;
    async fn find_federated_binding(
        &self,
        trusted_issuer_id: &str,
        subject: &str,
    ) -> Result<Option<FederatedBindingRecord>, StoreError>;
    async fn list_federated_bindings(&self) -> Result<Vec<FederatedBindingRecord>, StoreError>;
    async fn set_federated_binding_enabled(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<(), StoreError>;
    async fn insert_operator_assignment(
        &self,
        assignment: &OperatorAssignmentRecord,
    ) -> Result<(), StoreError>;
    async fn list_operator_assignments(&self) -> Result<Vec<OperatorAssignmentRecord>, StoreError>;
    async fn set_operator_assignment_enabled(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<(), StoreError>;
    /// Loads the native administrative credential records (verifier + state
    /// only) so token authentication can validate against enabled
    /// governance-registered credentials. The recoverable secret is never
    /// representable here.
    async fn list_governance_credentials(
        &self,
    ) -> Result<Vec<GovernanceCredentialRecord>, StoreError>;
    async fn insert_keystone_role(&self, role: &KeystoneRoleRecord) -> Result<(), StoreError>;
    async fn list_keystone_roles(&self) -> Result<Vec<KeystoneRoleRecord>, StoreError>;
    async fn insert_keystone_role_assignment(
        &self,
        assignment: &KeystoneRoleAssignmentRecord,
    ) -> Result<(), StoreError>;
    async fn list_keystone_role_assignments(
        &self,
    ) -> Result<Vec<KeystoneRoleAssignmentRecord>, StoreError>;
    async fn insert_keystone_service(
        &self,
        service: &KeystoneServiceRecord,
    ) -> Result<(), StoreError>;
    async fn list_keystone_services(&self) -> Result<Vec<KeystoneServiceRecord>, StoreError>;
    async fn insert_keystone_endpoint(
        &self,
        endpoint: &KeystoneEndpointRecord,
    ) -> Result<(), StoreError>;
    async fn list_keystone_endpoints(&self) -> Result<Vec<KeystoneEndpointRecord>, StoreError>;
    async fn insert_keystone_region(&self, region: &KeystoneRegionRecord)
    -> Result<(), StoreError>;
    async fn list_keystone_regions(&self) -> Result<Vec<KeystoneRegionRecord>, StoreError>;
}

/// Durable keypair records owned by the compute service. The trait keeps the
/// scoped uniqueness, attach, and delete semantics available to application
/// code without naming the concrete adapter.
#[async_trait]
pub trait KeypairRepository: Send + Sync {
    async fn insert_keypair(&self, keypair: &KeypairRecord) -> Result<(), StoreError>;
    async fn list_keypairs(
        &self,
        user_id: &str,
        project_id: &str,
    ) -> Result<Vec<KeypairRecord>, StoreError>;
    async fn get_keypair(
        &self,
        user_id: &str,
        project_id: &str,
        name: &str,
    ) -> Result<KeypairRecord, StoreError>;
    async fn delete_keypair(
        &self,
        user_id: &str,
        project_id: &str,
        name: &str,
    ) -> Result<(), StoreError>;
    async fn attach_server_keypair(
        &self,
        server_id: Uuid,
        keypair_id: Uuid,
    ) -> Result<(), StoreError>;
    async fn detach_server_keypair(&self, server_id: Uuid) -> Result<(), StoreError>;
    async fn get_server_keypair_name(&self, server_id: Uuid) -> Result<Option<String>, StoreError>;
}

/// Durable Nova volume-attachment records owned by the compute attachment
/// orchestrator. Phase and outcome updates carry the frozen Cinder attachment
/// lifecycle; the port exposes the exact transitions the orchestrator uses.
#[async_trait]
pub trait VolumeAttachmentRepository: Send + Sync {
    async fn insert_volume_attachment(
        &self,
        record: &VolumeAttachmentRecord,
    ) -> Result<(), StoreError>;
    async fn update_volume_attachment_phase(
        &self,
        id: Uuid,
        status: &str,
        error: Option<&str>,
    ) -> Result<VolumeAttachmentRecord, StoreError>;
    #[allow(clippy::too_many_arguments)]
    async fn update_volume_attachment_outcome(
        &self,
        id: Uuid,
        status: &str,
        cinder_attachment_id: Option<&str>,
        connector_host: Option<&str>,
        connector_ip: Option<&str>,
        connector_initiator: Option<&str>,
        driver_volume_type: Option<&str>,
        target_iqn: Option<&str>,
        target_portal: Option<&str>,
        target_lun: Option<u32>,
        connection_info_digest: Option<&str>,
        device: Option<&str>,
    ) -> Result<VolumeAttachmentRecord, StoreError>;
    async fn get_volume_attachment_by_id(
        &self,
        id: Uuid,
    ) -> Result<Option<VolumeAttachmentRecord>, StoreError>;
    async fn get_volume_attachment_by_volume(
        &self,
        volume_id: Uuid,
    ) -> Result<Option<VolumeAttachmentRecord>, StoreError>;

    async fn get_volume_attachment_by_volume_for_server(
        &self,
        volume_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<VolumeAttachmentRecord>, StoreError>;
    async fn get_volume_attachment_by_idempotency(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<VolumeAttachmentRecord>, StoreError>;
    async fn list_volume_attachments_by_status(
        &self,
        terminal: &[&str],
    ) -> Result<Vec<VolumeAttachmentRecord>, StoreError>;
    async fn list_volume_attachments(
        &self,
        server_id: Uuid,
    ) -> Result<Vec<VolumeAttachmentRecord>, StoreError>;
    async fn get_volume_attachment(
        &self,
        server_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<VolumeAttachmentRecord>, StoreError>;
    async fn delete_volume_attachment(
        &self,
        server_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<(), StoreError>;
}

/// Durable Glance-compatible image metadata owned by the image service:
/// project ownership, format/visibility, and the size/checksum sealed by the
/// queued -> active transition. The bounded artifact bytes stay in the
/// filesystem content directory; this port owns only the metadata.
///
/// This is a narrow port around the image use cases, not a generic
/// persistence surface. Application code depends on this trait instead of on
/// the concrete `SqliteStore` adapter.
#[async_trait]
pub trait ImageRepository: Send + Sync + QuotaRepository {
    async fn create_image_receiving(
        &self,
        receiving: &ImageReceivingRecord,
    ) -> Result<(), StoreError>;
    async fn delete_image_receiving(
        &self,
        project_id: &str,
        upload_id: &Uuid,
    ) -> Result<(), StoreError>;
    async fn list_image_receiving(&self) -> Result<Vec<ImageReceivingRecord>, StoreError>;
    async fn create_image_publication(
        &self,
        publication: &ImagePublicationRecord,
    ) -> Result<(), StoreError>;
    async fn get_image_publication(
        &self,
        project_id: &str,
        upload_id: &Uuid,
    ) -> Result<Option<ImagePublicationRecord>, StoreError>;
    async fn list_pending_image_publications(
        &self,
    ) -> Result<Vec<ImagePublicationRecord>, StoreError>;
    async fn transition_image_publication(
        &self,
        project_id: &str,
        upload_id: &Uuid,
        from_phase: &str,
        to_phase: &str,
    ) -> Result<(), StoreError>;
    async fn insert_image(&self, image: &ImageMetadataRecord) -> Result<(), StoreError>;
    /// Enumerate queued image metadata for startup reconciliation. Queued rows
    /// are durable create intents and must be owner-bound by project_id.
    async fn list_queued_images(&self) -> Result<Vec<ImageMetadataRecord>, StoreError>;
    async fn list_pending_image_create_operations(&self) -> Result<Vec<String>, StoreError>;
    async fn list_images(&self, project_id: &str) -> Result<Vec<ImageMetadataRecord>, StoreError>;
    async fn get_image(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<ImageMetadataRecord>, StoreError>;
    async fn activate_image(
        &self,
        project_id: &str,
        id: &Uuid,
        size: u64,
        checksum: &str,
    ) -> Result<ImageMetadataRecord, StoreError>;
    async fn delete_image(&self, project_id: &str, id: &Uuid) -> Result<(), StoreError>;
}

/// Durable Fabric host transport identities.
#[async_trait]
pub trait FabricHostIdentityRepository: Send + Sync {
    async fn get_fabric_host_identity(
        &self,
        host_id: &str,
    ) -> Result<Option<FabricHostTransportIdentityRecord>, StoreError>;
    async fn list_fabric_host_identities(
        &self,
    ) -> Result<Vec<FabricHostTransportIdentityRecord>, StoreError>;
    /// Inserts a new accepted host identity when `expected_generation` is
    /// absent, or replaces the current generation with exactly its successor.
    /// Exact same-generation replay is idempotent; conflicting replay fails.
    async fn upsert_fabric_host_identity(
        &self,
        identity: &FabricHostTransportIdentityRecord,
        expected_generation: Option<u64>,
    ) -> Result<FabricHostTransportIdentityRecord, StoreError>;
}

/// Canonical network records and project ownership checks.
#[async_trait]
pub trait CanonicalNetworkRepository: Send + Sync {
    /// Resolves canonical ownership for authorization without exposing an
    /// unscoped public read API. The network service uses this only to build
    /// an authorization target before applying project non-disclosure.
    async fn get_canonical_owner(
        &self,
        resource_name: &str,
        id: &Uuid,
    ) -> Result<Option<String>, StoreError>;
    async fn insert_canonical_network(
        &self,
        network: &CanonicalNetworkRecord,
    ) -> Result<(), StoreError>;
    async fn get_canonical_network(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<CanonicalNetworkRecord>, StoreError>;
    async fn list_canonical_networks(
        &self,
        project_id: &str,
    ) -> Result<Vec<CanonicalNetworkRecord>, StoreError>;
    async fn update_canonical_network(
        &self,
        project_id: &str,
        id: &Uuid,
        expected_generation: u64,
        name: &str,
        admin_state_up: bool,
    ) -> Result<CanonicalNetworkRecord, StoreError>;
    async fn delete_canonical_network(
        &self,
        project_id: &str,
        network_id: &Uuid,
    ) -> Result<(), StoreError>;
    async fn backfill_canonical_network_state(&self) -> Result<(), StoreError>;
}

/// Canonical address realms, bindings, and realm cleanup state.
#[async_trait]
pub trait CanonicalRealmRepository: Send + Sync {
    async fn insert_canonical_realm(
        &self,
        realm: &CanonicalAddressRealmRecord,
    ) -> Result<(), StoreError>;
    async fn get_canonical_realm(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<CanonicalAddressRealmRecord>, StoreError>;
    async fn list_canonical_realms(
        &self,
        project_id: &str,
        network_id: &Uuid,
    ) -> Result<Vec<CanonicalAddressRealmRecord>, StoreError>;
    /// Enumerates canonical active realms for controller recovery. This is
    /// derived from the canonical realm table, never from resource mirrors or
    /// provider observations.
    async fn list_active_canonical_realms(
        &self,
    ) -> Result<Vec<CanonicalAddressRealmRecord>, StoreError>;
    /// Enumerates realms durably waiting for provider-aware deletion recovery.
    async fn list_deleting_canonical_realms(
        &self,
    ) -> Result<Vec<CanonicalAddressRealmRecord>, StoreError>;
    async fn begin_canonical_realm_deletion(
        &self,
        project_id: &str,
        realm_id: &Uuid,
        expected_generation: u64,
    ) -> Result<CanonicalAddressRealmRecord, StoreError>;
    async fn advance_canonical_realm_generation(
        &self,
        project_id: &str,
        realm_id: &Uuid,
        expected_generation: u64,
    ) -> Result<CanonicalAddressRealmRecord, StoreError>;
    /// Atomically finalizes an accepted canonical Realm cleanup in ONE
    /// transaction (issue #1047): the guarded realm DELETE, the terminal
    /// `resources` projection, and the canonical operation's terminal
    /// lifecycle update. These used to be three separate durable writes with
    /// `.await` boundaries, and a crash between them stranded the projection
    /// in `deleting` while the operation went terminal — a state no
    /// reconciliation pass repairs. The tombstone is conditional on
    /// projection existence and fenced on `expected_generation`
    /// (Neutron-compatible Subnets have no projection); a missing projection
    /// is not an error. The realm DELETE keeps its generation fence and
    /// dependent checks. Replay after a full commit is an idempotent no-op;
    /// a conflicting terminal state, a stale projection generation, or
    /// remaining dependents roll the WHOLE transaction back and commit
    /// nothing, leaving the cleanup re-drivable.
    async fn finalize_realm_cleanup(
        &self,
        project_id: &str,
        realm_id: &Uuid,
        expected_generation: u64,
        operation_id: Uuid,
        lifecycle: &CanonicalOperationLifecycleUpdate,
    ) -> Result<(), StoreError>;
    async fn list_canonical_realm_bindings(
        &self,
        realm_id: &Uuid,
    ) -> Result<Vec<CanonicalRealmBindingRecord>, StoreError>;
    async fn insert_canonical_realm_binding(
        &self,
        binding: &CanonicalRealmBindingRecord,
    ) -> Result<(), StoreError>;
    async fn get_canonical_realm_binding(
        &self,
        fabric_domain_id: &str,
        realm_id: &Uuid,
    ) -> Result<Option<CanonicalRealmBindingRecord>, StoreError>;
    async fn delete_canonical_realm_binding(
        &self,
        binding: &CanonicalRealmBindingRecord,
        expected_realm_generation: u64,
    ) -> Result<(), StoreError>;
    async fn delete_canonical_realm(
        &self,
        project_id: &str,
        realm_id: &Uuid,
    ) -> Result<(), StoreError>;
}

/// Canonical L3 gateways and gateway attachments.
#[async_trait]
pub trait CanonicalL3GatewayRepository: Send + Sync {
    async fn insert_canonical_l3_gateway(
        &self,
        gateway: &CanonicalL3GatewayRecord,
    ) -> Result<(), StoreError>;
    async fn get_canonical_l3_gateway(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<CanonicalL3GatewayRecord>, StoreError>;
    async fn list_canonical_l3_gateways(
        &self,
        project_id: &str,
    ) -> Result<Vec<CanonicalL3GatewayRecord>, StoreError>;
    /// Transitional-resource inventory used by startup recovery.
    async fn list_canonical_l3_gateways_by_state(
        &self,
        state: &str,
    ) -> Result<Vec<CanonicalL3GatewayRecord>, StoreError>;
    async fn update_canonical_l3_gateway(
        &self,
        project_id: &str,
        id: &Uuid,
        expected_generation: u64,
        name: &str,
        external_realm_id: Option<Uuid>,
        enable_snat: bool,
    ) -> Result<CanonicalL3GatewayRecord, StoreError>;
    async fn begin_canonical_l3_gateway_deletion(
        &self,
        project_id: &str,
        id: &Uuid,
        expected_generation: u64,
    ) -> Result<CanonicalL3GatewayRecord, StoreError>;
    async fn finalize_canonical_l3_gateway_deletion(
        &self,
        project_id: &str,
        id: &Uuid,
        expected_generation: u64,
    ) -> Result<(), StoreError>;
    async fn insert_canonical_l3_gateway_attachment(
        &self,
        attachment: &CanonicalL3GatewayAttachmentRecord,
    ) -> Result<(), StoreError>;
    async fn get_canonical_l3_gateway_attachment(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<CanonicalL3GatewayAttachmentRecord>, StoreError>;
    async fn list_canonical_l3_gateway_attachments(
        &self,
        project_id: &str,
        gateway_id: &Uuid,
    ) -> Result<Vec<CanonicalL3GatewayAttachmentRecord>, StoreError>;
    async fn list_canonical_l3_gateway_attachments_by_state(
        &self,
        state: &str,
    ) -> Result<Vec<CanonicalL3GatewayAttachmentRecord>, StoreError>;
    async fn list_canonical_realm_l3_gateway_attachments(
        &self,
        project_id: &str,
        realm_id: &Uuid,
    ) -> Result<Vec<CanonicalL3GatewayAttachmentRecord>, StoreError>;
    async fn begin_canonical_l3_gateway_attachment_deletion(
        &self,
        project_id: &str,
        id: &Uuid,
        expected_generation: u64,
    ) -> Result<CanonicalL3GatewayAttachmentRecord, StoreError>;
    async fn finalize_canonical_l3_gateway_attachment_deletion(
        &self,
        project_id: &str,
        id: &Uuid,
        expected_generation: u64,
    ) -> Result<(), StoreError>;
}

/// Canonical pools, endpoints, endpoint policies, and address allocations.
#[async_trait]
pub trait CanonicalEndpointRepository: Send + Sync {
    async fn insert_canonical_pool(
        &self,
        pool: &CanonicalAddressPoolRecord,
    ) -> Result<(), StoreError>;
    async fn insert_subnet_bundle(
        &self,
        realm: &CanonicalAddressRealmRecord,
        pool: &CanonicalAddressPoolRecord,
        subnet: &SubnetRecord,
    ) -> Result<(), StoreError>;
    async fn list_canonical_pools(
        &self,
        project_id: &str,
        realm_id: &Uuid,
    ) -> Result<Vec<CanonicalAddressPoolRecord>, StoreError>;
    async fn delete_canonical_pool(
        &self,
        project_id: &str,
        pool_id: &Uuid,
    ) -> Result<(), StoreError>;
    async fn update_canonical_pool(
        &self,
        project_id: &str,
        pool_id: &Uuid,
        expected_generation: u64,
        gateway: Option<std::net::Ipv4Addr>,
    ) -> Result<CanonicalAddressPoolRecord, StoreError>;
    async fn insert_canonical_endpoint(
        &self,
        endpoint: &CanonicalEndpointRecord,
    ) -> Result<(), StoreError>;
    async fn insert_canonical_endpoint_and_port(
        &self,
        endpoint: &CanonicalEndpointRecord,
        port: &PortRecord,
    ) -> Result<(), StoreError>;
    async fn list_canonical_endpoints(
        &self,
        project_id: &str,
        realm_id: &Uuid,
    ) -> Result<Vec<CanonicalEndpointRecord>, StoreError>;
    async fn get_canonical_endpoint(
        &self,
        project_id: &str,
        endpoint_id: &Uuid,
    ) -> Result<Option<CanonicalEndpointRecord>, StoreError>;
    async fn delete_canonical_endpoint(
        &self,
        project_id: &str,
        endpoint_id: &Uuid,
    ) -> Result<(), StoreError>;
    async fn delete_canonical_endpoint_and_port(
        &self,
        project_id: &str,
        endpoint_id: &Uuid,
    ) -> Result<(), StoreError>;
    async fn upsert_canonical_policy(
        &self,
        policy: &CanonicalNetworkPolicyRecord,
    ) -> Result<(), StoreError>;
    async fn list_canonical_policies(
        &self,
        project_id: &str,
        network_id: &Uuid,
    ) -> Result<Vec<CanonicalNetworkPolicyRecord>, StoreError>;
    async fn delete_canonical_policy(
        &self,
        project_id: &str,
        policy_id: &Uuid,
    ) -> Result<(), StoreError>;
    async fn allocate_network_address(
        &self,
        realm_id: &Uuid,
        project_id: &str,
        endpoint_id: &Uuid,
        operation_id: &str,
        prefix: &str,
    ) -> Result<NetworkAddressAllocationRecord, StoreError>;
    async fn release_network_address(
        &self,
        project_id: &str,
        endpoint_id: &Uuid,
    ) -> Result<(), StoreError>;
}

/// Legacy network intent persistence and lifecycle transitions.
#[async_trait]
pub trait NetworkIntentRepository: Send + Sync {
    async fn insert_network_intent(&self, intent: &NetworkIntentRecord) -> Result<(), StoreError>;
    async fn list_network_intents(
        &self,
        project_id: &str,
    ) -> Result<Vec<NetworkIntentRecord>, StoreError>;
    async fn get_network_intent(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<NetworkIntentRecord>, StoreError>;
    async fn update_network_intent(
        &self,
        project_id: &str,
        id: &Uuid,
        expected_generation: u64,
        payload: &str,
        plan_fingerprint_sha256: Option<&str>,
        status: &str,
    ) -> Result<NetworkIntentRecord, StoreError>;
}

/// Neutron-compatible network, subnet, and port metadata.
#[async_trait]
pub trait NetworkProjectionRepository: Send + Sync {
    async fn insert_network(&self, network: &NetworkRecord) -> Result<(), StoreError>;
    async fn list_networks(&self, project_id: &str) -> Result<Vec<NetworkRecord>, StoreError>;
    async fn get_network(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<NetworkRecord>, StoreError>;
    async fn delete_network(&self, project_id: &str, id: &Uuid) -> Result<(), StoreError>;

    async fn insert_subnet(&self, subnet: &SubnetRecord) -> Result<(), StoreError>;
    async fn list_subnets(&self, project_id: &str) -> Result<Vec<SubnetRecord>, StoreError>;
    async fn list_subnets_for_network(
        &self,
        project_id: &str,
        network_id: &Uuid,
    ) -> Result<Vec<SubnetRecord>, StoreError>;
    async fn get_subnet(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<SubnetRecord>, StoreError>;
    async fn delete_subnet(&self, project_id: &str, id: &Uuid) -> Result<(), StoreError>;
    async fn delete_subnet_bundle(&self, project_id: &str, id: &Uuid) -> Result<(), StoreError>;
    async fn update_subnet(&self, subnet: &SubnetRecord) -> Result<(), StoreError>;
    async fn update_subnet_bundle(
        &self,
        subnet: &SubnetRecord,
        pool_id: &Uuid,
        expected_pool_generation: u64,
    ) -> Result<(), StoreError>;

    async fn insert_port(&self, port: &PortRecord) -> Result<(), StoreError>;
    async fn list_ports(&self, project_id: &str) -> Result<Vec<PortRecord>, StoreError>;
    async fn list_ports_for_network(
        &self,
        project_id: &str,
        network_id: &Uuid,
    ) -> Result<Vec<PortRecord>, StoreError>;
    async fn get_port(&self, project_id: &str, id: &Uuid)
    -> Result<Option<PortRecord>, StoreError>;
    async fn get_port_by_id(&self, id: &Uuid) -> Result<Option<PortRecord>, StoreError>;
    async fn delete_port(&self, project_id: &str, id: &Uuid) -> Result<(), StoreError>;
    async fn update_port_binding(
        &self,
        project_id: &str,
        id: &Uuid,
        binding_host: Option<&str>,
        binding_state: Option<&str>,
    ) -> Result<PortRecord, StoreError>;
    async fn update_port_name(
        &self,
        project_id: &str,
        id: &Uuid,
        name: &str,
    ) -> Result<PortRecord, StoreError>;
}

/// Security groups, rules, and endpoint bindings.
#[async_trait]
pub trait SecurityGroupRepository: Send + Sync {
    async fn insert_security_group(&self, group: &SecurityGroupRecord) -> Result<(), StoreError>;
    async fn list_security_groups(
        &self,
        project_id: &str,
    ) -> Result<Vec<SecurityGroupRecord>, StoreError>;
    async fn get_security_group(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<SecurityGroupRecord>, StoreError>;
    async fn update_security_group(
        &self,
        project_id: &str,
        id: &Uuid,
        name: &str,
        description: &str,
    ) -> Result<SecurityGroupRecord, StoreError>;
    async fn delete_security_group(&self, project_id: &str, id: &Uuid) -> Result<(), StoreError>;
    async fn insert_security_group_rule(
        &self,
        rule: &SecurityGroupRuleRecord,
    ) -> Result<(), StoreError>;
    async fn list_security_group_rules(
        &self,
        project_id: &str,
        group_id: &Uuid,
    ) -> Result<Vec<SecurityGroupRuleRecord>, StoreError>;
    async fn get_security_group_rule(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<SecurityGroupRuleRecord>, StoreError>;
    async fn delete_security_group_rule(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<(), StoreError>;
    async fn list_security_group_bindings(
        &self,
        project_id: &str,
        endpoint_id: Option<&Uuid>,
    ) -> Result<Vec<SecurityGroupBindingRecord>, StoreError>;
    async fn replace_security_group_bindings(
        &self,
        project_id: &str,
        endpoint_id: &Uuid,
        group_ids: &[Uuid],
    ) -> Result<(), StoreError>;
}

/// Compatibility aggregate for the network repository domain ports. It declares no methods directly; prefer the narrow sub-trait a caller needs.
pub trait NetworkRepository:
    Send
    + Sync
    + DurableStore
    + QuotaRepository
    + crate::CanonicalPolicyRepository
    + FabricHostIdentityRepository
    + CanonicalNetworkRepository
    + CanonicalRealmRepository
    + CanonicalL3GatewayRepository
    + CanonicalEndpointRepository
    + NetworkIntentRepository
    + NetworkProjectionRepository
    + SecurityGroupRepository
{
}

impl<T> NetworkRepository for T where
    T: Send
        + Sync
        + DurableStore
        + QuotaRepository
        + crate::CanonicalPolicyRepository
        + FabricHostIdentityRepository
        + CanonicalNetworkRepository
        + CanonicalRealmRepository
        + CanonicalL3GatewayRepository
        + CanonicalEndpointRepository
        + NetworkIntentRepository
        + NetworkProjectionRepository
        + SecurityGroupRepository
{
}

/// Durable Placement-compatible provider inventory, allocation, and intent
/// records owned by the placement service: provider registration and state,
/// generation-guarded inventory refresh, allocation commit/release with
/// idempotent retries, allocation intents recorded before capacity is
/// committed, consumer reconciliation, and row-granular provider import.
///
/// This is a narrow port around the placement use cases, not a generic
/// persistence surface. Application code depends on this trait instead of on
/// the concrete `SqliteStore` adapter.
#[async_trait]
pub trait PlacementRepository: Send + Sync {
    async fn get_provider(
        &self,
        provider_id: &str,
    ) -> Result<Option<PlacementProviderRecord>, StoreError>;
    /// Resolve the canonical provider id for a durable node identity without
    /// loading inventories or allocations.
    async fn get_provider_id_by_node_id(&self, node_id: &str)
    -> Result<Option<String>, StoreError>;
    async fn list_providers(&self) -> Result<Vec<PlacementProviderRecord>, StoreError>;

    /// Bounded, paginated provider read for operator diagnostics.
    ///
    /// Returns providers (with inventories but not allocations) whose id
    /// sorts after `after_id`, at most `limit`, ordered by id. Allocations are
    /// deliberately omitted: `Inventory.used` already reflects durable
    /// allocation, and diagnostics must not materialize every allocation row.
    async fn list_providers_bounded(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<PlacementProviderRecord>, StoreError>;

    /// Bounded read of provider id + durable state only, for operator
    /// diagnostics aggregation. Ordered by id, at most `limit`, continuing
    /// after `after_id`. Never materializes inventories or allocations.
    async fn list_provider_states(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<PlacementProviderStateRecord>, StoreError>;

    /// Bounded, repository-computed capacity aggregate over the durable
    /// placement authority.
    ///
    /// This exists so operator diagnostics can read authoritative capacity
    /// without materializing every provider, inventory row and allocation.
    /// The implementation must aggregate in the database and fail closed
    /// (never silently truncate) when the stored class set exceeds `limit`.
    async fn capacity_summary(&self, limit: usize) -> Result<PlacementCapacitySummary, StoreError>;
    /// Registers or re-enrolls a placement provider keyed by `node_id`.
    ///
    /// Admission authority remains with the caller (for example the
    /// authenticated join/bootstrap path): this trait does not consult the
    /// agent registry or revocation state, so callers MUST verify that the
    /// presented node identity is currently admitted before registering.
    /// The store enforces identity ownership and fails closed with
    /// [`StoreError::ProviderReferenceAlreadyExists`] when the canonical
    /// provider id or node id belongs to a conflicting durable row. As
    /// defense in depth against stale re-registration, an existing
    /// `Draining` or `Deleted` lifecycle hold is preserved rather than
    /// reopened to `Enabled`; any other existing state (`Enabled` or
    /// `Unavailable`) is reactivated to `Enabled`.
    async fn register_provider(
        &self,
        node_id: &str,
        inventories: &[PlacementInventoryRecord],
    ) -> Result<PlacementProviderRecord, StoreError>;
    async fn register_provider_with_context(
        &self,
        node_id: &str,
        inventories: &[PlacementInventoryRecord],
        _context: &crate::ProviderMutationContext,
    ) -> Result<PlacementProviderRecord, StoreError> {
        self.register_provider(node_id, inventories).await
    }
    /// Registers or re-enrolls a placement provider with hierarchy and
    /// capability metadata.
    ///
    /// Like [`Self::register_provider`], callers MUST establish node
    /// admission authority before invoking this method. Conflicting durable
    /// provider/node identity mappings fail closed. An existing `Draining` or
    /// `Deleted` lifecycle hold is preserved instead of being reopened to
    /// `Enabled`; any other existing state (`Enabled` or `Unavailable`) is
    /// reactivated to `Enabled`.
    async fn register_provider_metadata(
        &self,
        node_id: &str,
        inventories: &[PlacementInventoryRecord],
        parent_provider_id: Option<&str>,
        traits: &[String],
        failure_domains: &[String],
        location: Option<&str>,
    ) -> Result<PlacementProviderRecord, StoreError>;
    async fn register_provider_metadata_with_context(
        &self,
        metadata: crate::PlacementProviderMetadata<'_>,
        _context: &crate::ProviderMutationContext,
    ) -> Result<PlacementProviderRecord, StoreError> {
        self.register_provider_metadata(
            metadata.node_id,
            metadata.inventories,
            metadata.parent_provider_id,
            metadata.traits,
            metadata.failure_domains,
            metadata.location,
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
    ) -> Result<PlacementProviderRecord, StoreError>;
    async fn sync_provider(
        &self,
        node_id: &str,
        state: &str,
        inventories: &[PlacementInventoryRecord],
    ) -> Result<PlacementProviderRecord, StoreError>;
    async fn sync_provider_with_context(
        &self,
        node_id: &str,
        state: &str,
        inventories: &[PlacementInventoryRecord],
        _context: &crate::ProviderMutationContext,
    ) -> Result<PlacementProviderRecord, StoreError> {
        self.sync_provider(node_id, state, inventories).await
    }
    async fn refresh_inventories(
        &self,
        provider_id: &str,
        expected_generation: u64,
        inventories: &[PlacementInventoryRecord],
    ) -> Result<PlacementProviderRecord, StoreError>;
    async fn set_provider_state(&self, provider_id: &str, state: &str) -> Result<(), StoreError>;
    async fn commit_allocation(
        &self,
        provider_id: &str,
        expected_generation: u64,
        allocation: &PlacementAllocationRecord,
    ) -> Result<PlacementAllocationRecord, StoreError>;
    async fn release_allocation(
        &self,
        provider_id: &str,
        allocation_id: &str,
    ) -> Result<(), StoreError>;
    async fn upsert_intent(
        &self,
        intent: &PlacementIntentRecord,
    ) -> Result<PlacementIntentRecord, StoreError>;
    async fn get_intent(
        &self,
        allocation_id: &str,
    ) -> Result<Option<PlacementIntentRecord>, StoreError>;
    async fn list_intents(&self) -> Result<Vec<PlacementIntentRecord>, StoreError>;
    async fn delete_intent(&self, allocation_id: &str) -> Result<(), StoreError>;
    async fn reconcile_consumers(
        &self,
        durable_consumer_ids: &[String],
    ) -> Result<PlacementReconcileRecord, StoreError>;
    async fn import_provider(&self, provider: &PlacementProviderRecord) -> Result<(), StoreError>;
    async fn import_provider_with_context(
        &self,
        provider: &PlacementProviderRecord,
        _context: &crate::ProviderMutationContext,
    ) -> Result<(), StoreError> {
        self.import_provider(provider).await
    }
}

/// The persistence surface of the compute application service.
///
/// Combines the reconciler's `DurableStore` semantics (resources, operations,
/// agent commands, artifact transfers, image overlays, provider references —
/// already consumed generically by `OperationJournal`) with the keypair,
/// volume-attachment, and recovery-list capabilities the compute service uses.
/// Application code depends on this port; the composition root chooses the
/// concrete adapter.
#[async_trait]
pub trait ComputeRepository:
    DurableStore + KeypairRepository + VolumeAttachmentRepository + QuotaRepository
{
    /// Lists every resource of `kind` across all projects, ordered by resource
    /// id. `DELETED` is a retained tombstone (issue #89), not an absence, so
    /// terminal records are included: callers that only want live resources
    /// filter on `observed_state` themselves. Both adapters must return the
    /// same set for the same durable state; a backend that filters terminal
    /// records here hides them from repair scans that exist precisely to
    /// reconcile tombstones.
    async fn list_resources_by_kind(&self, kind: &str) -> Result<Vec<ResourceRecord>, StoreError>;
}
