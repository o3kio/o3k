//! Test-only delegating store with targeted fault injection for the native
//! storage workflow tests.

#![allow(dead_code)]

use o3k_store::testkit::TestStore;
use o3k_store::{
    AgentCommandRecord, AgentCommandRepository, AgentCommandState, ArtifactTransferRepository,
    CanonicalAcceptanceOutcome, CanonicalOperationRecord, DurableStore,
    IdempotencyReservationRequest, ImageOverlayRepository, NetworkPlanWorkRepository,
    ObservationUpdate, OperationRecord, OperationRepository, OperationState, ProviderReference,
    ProviderReferenceRepository, ResourceRecord, ResourceRepository, StorageRepository,
    StoreControlRepository, StoreError,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use uuid::Uuid;

/// Delegates every durable/storage repository call to a real in-memory
/// adapter while allowing one test to fail the post-update attachment read as
/// a transient `Database` error even though the update committed.
pub(crate) struct FaultInjectingStore {
    inner: Arc<TestStore>,
    fail_attachment_update_after_commit: AtomicBool,
    fail_insert_operation_after_commit: AtomicBool,
    fail_insert_agent_command_after_commit: AtomicBool,
    fail_command_update_after_commit: AtomicBool,
    fail_terminal_command_update_after_commit: AtomicBool,
    fail_failed_command_update_before_commit: AtomicBool,
    fail_operation_update_after_commit: AtomicBool,
    skip_next_command_lookup: AtomicBool,
    concurrent_resource_update_before_update: AtomicBool,
    injected_attachment_update_failures: AtomicUsize,
    injected_insert_operation_failures: AtomicUsize,
    injected_insert_agent_command_failures: AtomicUsize,
    injected_command_update_failures: AtomicUsize,
    injected_operation_update_failures: AtomicUsize,
    injected_resource_update_conflicts: AtomicUsize,
}

impl FaultInjectingStore {
    pub(crate) fn new(inner: Arc<TestStore>) -> Self {
        Self {
            inner,
            fail_attachment_update_after_commit: AtomicBool::new(false),
            fail_insert_operation_after_commit: AtomicBool::new(false),
            fail_insert_agent_command_after_commit: AtomicBool::new(false),
            fail_command_update_after_commit: AtomicBool::new(false),
            fail_terminal_command_update_after_commit: AtomicBool::new(false),
            fail_failed_command_update_before_commit: AtomicBool::new(false),
            fail_operation_update_after_commit: AtomicBool::new(false),
            skip_next_command_lookup: AtomicBool::new(false),
            concurrent_resource_update_before_update: AtomicBool::new(false),
            injected_attachment_update_failures: AtomicUsize::new(0),
            injected_insert_operation_failures: AtomicUsize::new(0),
            injected_insert_agent_command_failures: AtomicUsize::new(0),
            injected_command_update_failures: AtomicUsize::new(0),
            injected_operation_update_failures: AtomicUsize::new(0),
            injected_resource_update_conflicts: AtomicUsize::new(0),
        }
    }

    pub(crate) fn arm_attachment_update_after_commit_failure(&self) {
        self.fail_attachment_update_after_commit
            .store(true, Ordering::SeqCst);
    }

    pub(crate) fn arm_insert_operation_after_commit_failure(&self) {
        self.fail_insert_operation_after_commit
            .store(true, Ordering::SeqCst);
    }

    pub(crate) fn arm_insert_agent_command_after_commit_failure(&self) {
        self.fail_insert_agent_command_after_commit
            .store(true, Ordering::SeqCst);
    }

    pub(crate) fn arm_command_update_after_commit_failure(&self) {
        self.fail_command_update_after_commit
            .store(true, Ordering::SeqCst);
    }

    pub(crate) fn arm_terminal_command_update_after_commit_failure(&self) {
        self.fail_terminal_command_update_after_commit
            .store(true, Ordering::SeqCst);
    }

    /// Fail the next transition of a command to `Failed` before it commits,
    /// modelling a crash/failure after an earlier operation finalization.
    pub(crate) fn arm_failed_command_update_before_commit_failure(&self) {
        self.fail_failed_command_update_before_commit
            .store(true, Ordering::SeqCst);
    }

    pub(crate) fn arm_operation_update_after_commit_failure(&self) {
        self.fail_operation_update_after_commit
            .store(true, Ordering::SeqCst);
    }

    /// Simulate a race where the idempotency-key lookup misses a command row
    /// that is already durable (forcing `prepare_detach` down the insert
    /// collision path) exactly once.
    pub(crate) fn skip_next_command_lookup(&self) {
        self.skip_next_command_lookup.store(true, Ordering::SeqCst);
    }

    /// Simulate a concurrent writer advancing a resource projection between
    /// the cleanup pass's read and its generation-checked update.
    pub(crate) fn arm_concurrent_resource_update_before_update(&self) {
        self.concurrent_resource_update_before_update
            .store(true, Ordering::SeqCst);
    }

    pub(crate) fn injected_attachment_update_failures(&self) -> usize {
        self.injected_attachment_update_failures
            .load(Ordering::SeqCst)
    }

    pub(crate) fn injected_insert_operation_failures(&self) -> usize {
        self.injected_insert_operation_failures
            .load(Ordering::SeqCst)
    }

    pub(crate) fn injected_insert_agent_command_failures(&self) -> usize {
        self.injected_insert_agent_command_failures
            .load(Ordering::SeqCst)
    }

    pub(crate) fn injected_command_update_failures(&self) -> usize {
        self.injected_command_update_failures.load(Ordering::SeqCst)
    }

    pub(crate) fn injected_operation_update_failures(&self) -> usize {
        self.injected_operation_update_failures
            .load(Ordering::SeqCst)
    }

    pub(crate) fn injected_resource_update_conflicts(&self) -> usize {
        self.injected_resource_update_conflicts
            .load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl NetworkPlanWorkRepository for FaultInjectingStore {
    async fn insert_network_plan_work(
        &self,
        work: &o3k_store::NetworkPlanWorkRecord,
    ) -> Result<o3k_store::NetworkPlanWorkRecord, StoreError> {
        self.inner.insert_network_plan_work(work).await
    }

    async fn insert_network_plan_work_under_lease(
        &self,
        realm_work_key: &str,
        controller_id: &str,
        controller_epoch: &str,
        fencing_token: u64,
        work: &o3k_store::NetworkPlanWorkRecord,
    ) -> Result<o3k_store::NetworkPlanWorkRecord, StoreError> {
        self.inner
            .insert_network_plan_work_under_lease(
                realm_work_key,
                controller_id,
                controller_epoch,
                fencing_token,
                work,
            )
            .await
    }

    async fn get_network_plan_work(
        &self,
        command_id: &str,
    ) -> Result<o3k_store::NetworkPlanWorkRecord, StoreError> {
        self.inner.get_network_plan_work(command_id).await
    }

    async fn update_network_plan_work(
        &self,
        command_id: &str,
        expected_revision: u64,
        state: o3k_store::NetworkPlanWorkState,
        outcome: Option<&[u8]>,
    ) -> Result<o3k_store::NetworkPlanWorkRecord, StoreError> {
        self.inner
            .update_network_plan_work(command_id, expected_revision, state, outcome)
            .await
    }

    async fn update_network_plan_work_under_lease(
        &self,
        realm_work_key: &str,
        controller_id: &str,
        controller_epoch: &str,
        fencing_token: u64,
        command_id: &str,
        expected_revision: u64,
        state: o3k_store::NetworkPlanWorkState,
        outcome: Option<&[u8]>,
    ) -> Result<o3k_store::NetworkPlanWorkRecord, StoreError> {
        self.inner
            .update_network_plan_work_under_lease(
                realm_work_key,
                controller_id,
                controller_epoch,
                fencing_token,
                command_id,
                expected_revision,
                state,
                outcome,
            )
            .await
    }

    async fn supersede_network_plan_work_under_lease(
        &self,
        realm_work_key: &str,
        controller_id: &str,
        controller_epoch: &str,
        fencing_token: u64,
        old_command_id: &str,
        expected_old_revision: u64,
        successor: &o3k_store::NetworkPlanWorkRecord,
    ) -> Result<
        (
            o3k_store::NetworkPlanWorkRecord,
            o3k_store::NetworkPlanWorkRecord,
        ),
        StoreError,
    > {
        self.inner
            .supersede_network_plan_work_under_lease(
                realm_work_key,
                controller_id,
                controller_epoch,
                fencing_token,
                old_command_id,
                expected_old_revision,
                successor,
            )
            .await
    }

    async fn list_unresolved_network_plan_work(
        &self,
    ) -> Result<Vec<o3k_store::NetworkPlanWorkRecord>, StoreError> {
        self.inner.list_unresolved_network_plan_work().await
    }

    async fn list_network_plan_work_history(
        &self,
    ) -> Result<Vec<o3k_store::NetworkPlanWorkRecord>, StoreError> {
        self.inner.list_network_plan_work_history().await
    }
}

#[async_trait::async_trait]
impl ResourceRepository for FaultInjectingStore {
    async fn list_resources_for_reconciliation(
        &self,
        kind: &str,
    ) -> Result<Vec<ResourceRecord>, StoreError> {
        self.inner.list_resources_for_reconciliation(kind).await
    }

    async fn insert_resource(&self, resource: &ResourceRecord) -> Result<(), StoreError> {
        self.inner.insert_resource(resource).await
    }

    async fn get_resource(&self, id: Uuid) -> Result<ResourceRecord, StoreError> {
        self.inner.get_resource(id).await
    }

    async fn list_resources(
        &self,
        project_id: &str,
        kind: &str,
    ) -> Result<Vec<ResourceRecord>, StoreError> {
        self.inner.list_resources(project_id, kind).await
    }

    async fn list_resources_page(
        &self,
        project_id: &str,
        kind: &str,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<o3k_store::RepositoryPage<ResourceRecord>, StoreError> {
        self.inner
            .list_resources_page(project_id, kind, after_id, limit)
            .await
    }

    async fn update_resource(
        &self,
        id: Uuid,
        expected_generation: i64,
        desired_state: &str,
        observed_state: &str,
        observed_generation: i64,
        provider_id: Option<&str>,
    ) -> Result<ResourceRecord, StoreError> {
        if self
            .concurrent_resource_update_before_update
            .swap(false, Ordering::SeqCst)
        {
            let current = self.inner.get_resource(id).await?;
            let next_generation = current
                .generation
                .checked_add(1)
                .ok_or(StoreError::StaleGeneration)?;
            self.inner
                .update_resource(
                    id,
                    current.generation,
                    "attached",
                    "attached",
                    next_generation,
                    None,
                )
                .await?;
            self.injected_resource_update_conflicts
                .fetch_add(1, Ordering::SeqCst);
        }
        self.inner
            .update_resource(
                id,
                expected_generation,
                desired_state,
                observed_state,
                observed_generation,
                provider_id,
            )
            .await
    }

    async fn update_resource_and_complete_operation(
        &self,
        resource_id: Uuid,
        expected_generation: i64,
        desired_state: &str,
        observed_state: &str,
        observed_generation: i64,
        provider_id: Option<&str>,
        operation_id: Uuid,
        lifecycle: &o3k_store::CanonicalOperationLifecycleUpdate,
    ) -> Result<ResourceRecord, StoreError> {
        self.inner
            .update_resource_and_complete_operation(
                resource_id,
                expected_generation,
                desired_state,
                observed_state,
                observed_generation,
                provider_id,
                operation_id,
                lifecycle,
            )
            .await
    }

    async fn update_resource_from_observation(
        &self,
        id: Uuid,
        update: &ObservationUpdate<'_>,
    ) -> Result<ResourceRecord, StoreError> {
        self.inner
            .update_resource_from_observation(id, update)
            .await
    }

    async fn terminalize_lifecycle(
        &self,
        terminalization: &o3k_store::LifecycleTerminalization<'_>,
    ) -> Result<(OperationRecord, ResourceRecord), StoreError> {
        self.inner.terminalize_lifecycle(terminalization).await
    }

    async fn insert_resource_and_operation(
        &self,
        resource: &ResourceRecord,
        operation: &OperationRecord,
        expected_placement_allocation_id: Option<&str>,
    ) -> Result<(), StoreError> {
        self.inner
            .insert_resource_and_operation(resource, operation, expected_placement_allocation_id)
            .await
    }

    async fn revive_resource_and_operation(
        &self,
        id: Uuid,
        expected_generation: i64,
        desired_state: &str,
        observed_state: &str,
        observed_generation: i64,
        provider_id: Option<&str>,
        operation: &OperationRecord,
        expected_placement_allocation_id: Option<&str>,
    ) -> Result<ResourceRecord, StoreError> {
        self.inner
            .revive_resource_and_operation(
                id,
                expected_generation,
                desired_state,
                observed_state,
                observed_generation,
                provider_id,
                operation,
                expected_placement_allocation_id,
            )
            .await
    }
}

#[async_trait::async_trait]
impl OperationRepository for FaultInjectingStore {
    async fn get_idempotency_reservation(
        &self,
        owner_scope: &str,
        action: &str,
        key: &str,
    ) -> Result<Option<o3k_store::StoredIdempotencyReservation>, StoreError> {
        self.inner
            .get_idempotency_reservation(owner_scope, action, key)
            .await
    }

    async fn insert_operation(&self, operation: &OperationRecord) -> Result<(), StoreError> {
        let result = self.inner.insert_operation(operation).await;
        if self
            .fail_insert_operation_after_commit
            .swap(false, Ordering::SeqCst)
            && result.is_ok()
        {
            self.injected_insert_operation_failures
                .fetch_add(1, Ordering::SeqCst);
            return Err(o3k_store::testkit::transient_database_error());
        }
        result
    }

    async fn reserve_idempotent_operation(
        &self,
        request: &IdempotencyReservationRequest,
    ) -> Result<o3k_store::IdempotencyReservation, StoreError> {
        self.inner.reserve_idempotent_operation(request).await
    }

    async fn create_or_replay_idempotent_operation(
        &self,
        operation: &OperationRecord,
        request: &IdempotencyReservationRequest,
    ) -> Result<o3k_store::IdempotencyReservation, StoreError> {
        self.inner
            .create_or_replay_idempotent_operation(operation, request)
            .await
    }

    async fn create_or_replay_canonical_idempotent_operation(
        &self,
        operation: &OperationRecord,
        canonical: &CanonicalOperationRecord,
        request: &IdempotencyReservationRequest,
    ) -> Result<o3k_store::IdempotencyReservation, StoreError> {
        self.inner
            .create_or_replay_canonical_idempotent_operation(operation, canonical, request)
            .await
    }

    async fn create_or_replay_canonical_scoped_operation(
        &self,
        operation: &OperationRecord,
        canonical: &CanonicalOperationRecord,
        request: &IdempotencyReservationRequest,
    ) -> Result<o3k_store::IdempotencyReservation, StoreError> {
        self.inner
            .create_or_replay_canonical_scoped_operation(operation, canonical, request)
            .await
    }

    async fn create_or_replay_canonical_resource_operation(
        &self,
        resource: &ResourceRecord,
        operation: &OperationRecord,
        canonical: &CanonicalOperationRecord,
        request: &IdempotencyReservationRequest,
        expected_placement_allocation_id: Option<&str>,
    ) -> Result<CanonicalAcceptanceOutcome, StoreError> {
        self.inner
            .create_or_replay_canonical_resource_operation(
                resource,
                operation,
                canonical,
                request,
                expected_placement_allocation_id,
            )
            .await
    }

    async fn create_or_replay_canonical_lifecycle_operation(
        &self,
        operation: &OperationRecord,
        canonical: &CanonicalOperationRecord,
        request: &IdempotencyReservationRequest,
    ) -> Result<CanonicalAcceptanceOutcome, StoreError> {
        self.inner
            .create_or_replay_canonical_lifecycle_operation(operation, canonical, request)
            .await
    }

    async fn get_operation(&self, id: Uuid) -> Result<OperationRecord, StoreError> {
        self.inner.get_operation(id).await
    }

    async fn get_canonical_operation(
        &self,
        id: Uuid,
    ) -> Result<CanonicalOperationRecord, StoreError> {
        self.inner.get_canonical_operation(id).await
    }

    async fn list_canonical_operations_page(
        &self,
        owner_scope: &str,
        after_id: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<CanonicalOperationRecord>, StoreError> {
        self.inner
            .list_canonical_operations_page(owner_scope, after_id, limit)
            .await
    }

    async fn update_canonical_operation_lifecycle(
        &self,
        id: Uuid,
        update: &o3k_store::CanonicalOperationLifecycleUpdate,
    ) -> Result<CanonicalOperationRecord, StoreError> {
        self.inner
            .update_canonical_operation_lifecycle(id, update)
            .await
    }

    async fn update_operation(
        &self,
        id: Uuid,
        state: OperationState,
        provider_operation_id: Option<&str>,
        error_category: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<OperationRecord, StoreError> {
        let result = self
            .inner
            .update_operation(
                id,
                state,
                provider_operation_id,
                error_category,
                error_message,
            )
            .await;
        if self
            .fail_operation_update_after_commit
            .swap(false, Ordering::SeqCst)
            && result.is_ok()
        {
            self.injected_operation_update_failures
                .fetch_add(1, Ordering::SeqCst);
            return Err(o3k_store::testkit::transient_database_error());
        }
        result
    }

    async fn list_non_terminal_lifecycle_operations(
        &self,
    ) -> Result<Vec<OperationRecord>, StoreError> {
        self.inner.list_non_terminal_lifecycle_operations().await
    }

    async fn increment_operation_retry(&self, operation_id: Uuid) -> Result<u8, StoreError> {
        self.inner.increment_operation_retry(operation_id).await
    }
}

#[async_trait::async_trait]
impl StoreControlRepository for FaultInjectingStore {
    async fn readiness_check(&self) -> Result<(), StoreError> {
        self.inner.readiness_check().await
    }
}

#[async_trait::async_trait]
impl ProviderReferenceRepository for FaultInjectingStore {
    async fn attach_provider_reference(
        &self,
        reference: &ProviderReference,
    ) -> Result<(), StoreError> {
        self.inner.attach_provider_reference(reference).await
    }

    async fn get_provider_reference(
        &self,
        resource_id: Uuid,
        provider_name: &str,
    ) -> Result<ProviderReference, StoreError> {
        self.inner
            .get_provider_reference(resource_id, provider_name)
            .await
    }
}

#[async_trait::async_trait]
impl AgentCommandRepository for FaultInjectingStore {
    async fn insert_agent_command(
        &self,
        command: &AgentCommandRecord,
    ) -> Result<AgentCommandRecord, StoreError> {
        let result = self.inner.insert_agent_command(command).await;
        if self
            .fail_insert_agent_command_after_commit
            .swap(false, Ordering::SeqCst)
            && result.is_ok()
        {
            self.injected_insert_agent_command_failures
                .fetch_add(1, Ordering::SeqCst);
            return Err(o3k_store::testkit::transient_database_error());
        }
        result
    }

    async fn get_agent_command(&self, command_id: &str) -> Result<AgentCommandRecord, StoreError> {
        self.inner.get_agent_command(command_id).await
    }

    async fn get_agent_command_by_idempotency_key(
        &self,
        idempotency_key: &str,
    ) -> Result<AgentCommandRecord, StoreError> {
        if self.skip_next_command_lookup.swap(false, Ordering::SeqCst) {
            return Err(StoreError::OperationNotFound);
        }
        self.inner
            .get_agent_command_by_idempotency_key(idempotency_key)
            .await
    }

    async fn get_agent_command_by_operation(
        &self,
        operation_id: Uuid,
    ) -> Result<AgentCommandRecord, StoreError> {
        self.inner
            .get_agent_command_by_operation(operation_id)
            .await
    }

    async fn update_agent_command(
        &self,
        command_id: &str,
        state: AgentCommandState,
        accepted_sequence: u64,
        last_sequence: u64,
        provider_operation_id: Option<&str>,
        provider_resource_id: Option<&str>,
    ) -> Result<AgentCommandRecord, StoreError> {
        if state == AgentCommandState::Failed
            && self
                .fail_failed_command_update_before_commit
                .swap(false, Ordering::SeqCst)
        {
            self.injected_command_update_failures
                .fetch_add(1, Ordering::SeqCst);
            return Err(o3k_store::testkit::transient_database_error());
        }
        let result = self
            .inner
            .update_agent_command(
                command_id,
                state,
                accepted_sequence,
                last_sequence,
                provider_operation_id,
                provider_resource_id,
            )
            .await;
        if self
            .fail_command_update_after_commit
            .swap(false, Ordering::SeqCst)
            && result.is_ok()
        {
            self.injected_command_update_failures
                .fetch_add(1, Ordering::SeqCst);
            return Err(o3k_store::testkit::transient_database_error());
        }
        if (matches!(
            state,
            AgentCommandState::Succeeded | AgentCommandState::Failed
        )) && self
            .fail_terminal_command_update_after_commit
            .swap(false, Ordering::SeqCst)
            && result.is_ok()
        {
            self.injected_command_update_failures
                .fetch_add(1, Ordering::SeqCst);
            return Err(o3k_store::testkit::transient_database_error());
        }
        result
    }

    async fn list_recoverable_agent_commands(&self) -> Result<Vec<AgentCommandRecord>, StoreError> {
        self.inner.list_recoverable_agent_commands().await
    }
}

#[async_trait::async_trait]
impl ArtifactTransferRepository for FaultInjectingStore {
    async fn insert_artifact_transfer(
        &self,
        transfer: &o3k_store::ArtifactTransferRecord,
    ) -> Result<o3k_store::ArtifactTransferRecord, StoreError> {
        self.inner.insert_artifact_transfer(transfer).await
    }

    async fn get_artifact_transfer(
        &self,
        transfer_id: &str,
    ) -> Result<o3k_store::ArtifactTransferRecord, StoreError> {
        self.inner.get_artifact_transfer(transfer_id).await
    }

    async fn rebind_artifact_transfer_epoch(
        &self,
        transfer_id: &str,
        expected_agent_epoch: &str,
        new_agent_epoch: &str,
    ) -> Result<o3k_store::ArtifactTransferRecord, StoreError> {
        self.inner
            .rebind_artifact_transfer_epoch(transfer_id, expected_agent_epoch, new_agent_epoch)
            .await
    }

    async fn update_artifact_transfer(
        &self,
        transfer_id: &str,
        expected_agent_epoch: &str,
        update: o3k_store::ArtifactTransferUpdate,
    ) -> Result<o3k_store::ArtifactTransferRecord, StoreError> {
        self.inner
            .update_artifact_transfer(transfer_id, expected_agent_epoch, update)
            .await
    }

    async fn list_recoverable_artifact_transfers(
        &self,
    ) -> Result<Vec<o3k_store::ArtifactTransferRecord>, StoreError> {
        self.inner.list_recoverable_artifact_transfers().await
    }

    async fn expire_transfers_of_terminal_operations(&self) -> Result<u64, StoreError> {
        self.inner.expire_transfers_of_terminal_operations().await
    }
}

#[async_trait::async_trait]
impl ImageOverlayRepository for FaultInjectingStore {
    async fn insert_image_overlay(
        &self,
        overlay: &o3k_store::ImageOverlayOwnershipRecord,
    ) -> Result<o3k_store::ImageOverlayOwnershipRecord, StoreError> {
        self.inner.insert_image_overlay(overlay).await
    }

    async fn get_image_overlay(
        &self,
        overlay_id: &str,
    ) -> Result<o3k_store::ImageOverlayOwnershipRecord, StoreError> {
        self.inner.get_image_overlay(overlay_id).await
    }

    async fn update_image_overlay(
        &self,
        overlay_id: &str,
        expected_identity: &o3k_store::ImageOverlayIdentity,
        update: o3k_store::ImageOverlayUpdate,
    ) -> Result<o3k_store::ImageOverlayOwnershipRecord, StoreError> {
        self.inner
            .update_image_overlay(overlay_id, expected_identity, update)
            .await
    }

    async fn list_image_overlays(
        &self,
        resource_id: Uuid,
    ) -> Result<Vec<o3k_store::ImageOverlayOwnershipRecord>, StoreError> {
        self.inner.list_image_overlays(resource_id).await
    }

    async fn count_image_overlay_references(
        &self,
        base_sha256: &str,
        base_format: &str,
    ) -> Result<u64, StoreError> {
        self.inner
            .count_image_overlay_references(base_sha256, base_format)
            .await
    }

    async fn delete_image_overlay(
        &self,
        overlay_id: &str,
        expected_identity: &o3k_store::ImageOverlayIdentity,
    ) -> Result<o3k_store::ImageOverlayOwnershipRecord, StoreError> {
        self.inner
            .delete_image_overlay(overlay_id, expected_identity)
            .await
    }
}

#[async_trait::async_trait]
impl StorageRepository for FaultInjectingStore {
    async fn insert_storage_backend(
        &self,
        record: &o3k_store::StorageBackendRecord,
    ) -> Result<(), StoreError> {
        self.inner.insert_storage_backend(record).await
    }

    async fn get_storage_backend(
        &self,
        id: &str,
    ) -> Result<Option<o3k_store::StorageBackendRecord>, StoreError> {
        self.inner.get_storage_backend(id).await
    }

    async fn list_storage_backends(
        &self,
    ) -> Result<Vec<o3k_store::StorageBackendRecord>, StoreError> {
        self.inner.list_storage_backends().await
    }

    async fn insert_volume(&self, record: &o3k_store::VolumeRecord) -> Result<(), StoreError> {
        self.inner.insert_volume(record).await
    }

    async fn get_volume(&self, id: Uuid) -> Result<Option<o3k_store::VolumeRecord>, StoreError> {
        self.inner.get_volume(id).await
    }

    async fn list_volumes(
        &self,
        project_id: &str,
    ) -> Result<Vec<o3k_store::VolumeRecord>, StoreError> {
        self.inner.list_volumes(project_id).await
    }

    async fn list_all_volumes(&self) -> Result<Vec<o3k_store::VolumeRecord>, StoreError> {
        self.inner.list_all_volumes().await
    }

    async fn update_volume(
        &self,
        expected_generation: u64,
        record: &o3k_store::VolumeRecord,
    ) -> Result<o3k_store::VolumeRecord, StoreError> {
        self.inner.update_volume(expected_generation, record).await
    }

    async fn delete_volume(&self, project_id: &str, id: Uuid) -> Result<(), StoreError> {
        self.inner.delete_volume(project_id, id).await
    }

    async fn insert_volume_attachment_v1(
        &self,
        record: &o3k_store::VolumeAttachmentRecordV1,
    ) -> Result<(), StoreError> {
        self.inner.insert_volume_attachment_v1(record).await
    }

    async fn get_volume_attachment_v1(
        &self,
        id: Uuid,
    ) -> Result<Option<o3k_store::VolumeAttachmentRecordV1>, StoreError> {
        self.inner.get_volume_attachment_v1(id).await
    }

    async fn list_volume_attachments_v1(
        &self,
        project_id: &str,
    ) -> Result<Vec<o3k_store::VolumeAttachmentRecordV1>, StoreError> {
        self.inner.list_volume_attachments_v1(project_id).await
    }

    async fn update_volume_attachment_v1(
        &self,
        expected_generation: u64,
        record: &o3k_store::VolumeAttachmentRecordV1,
    ) -> Result<o3k_store::VolumeAttachmentRecordV1, StoreError> {
        let result = self
            .inner
            .update_volume_attachment_v1(expected_generation, record)
            .await;
        if self
            .fail_attachment_update_after_commit
            .swap(false, Ordering::SeqCst)
            && result.is_ok()
        {
            // The update committed (including the generation/state change),
            // but the caller observes a transient database failure instead of
            // the post-update re-read result.
            self.injected_attachment_update_failures
                .fetch_add(1, Ordering::SeqCst);
            return Err(o3k_store::testkit::transient_database_error());
        }
        result
    }

    async fn delete_volume_attachment_v1(
        &self,
        project_id: &str,
        id: Uuid,
    ) -> Result<(), StoreError> {
        self.inner.delete_volume_attachment_v1(project_id, id).await
    }

    async fn insert_snapshot(&self, record: &o3k_store::SnapshotRecord) -> Result<(), StoreError> {
        self.inner.insert_snapshot(record).await
    }

    async fn get_snapshot(
        &self,
        id: Uuid,
    ) -> Result<Option<o3k_store::SnapshotRecord>, StoreError> {
        self.inner.get_snapshot(id).await
    }

    async fn list_snapshots(
        &self,
        project_id: &str,
    ) -> Result<Vec<o3k_store::SnapshotRecord>, StoreError> {
        self.inner.list_snapshots(project_id).await
    }

    async fn update_snapshot(
        &self,
        expected_generation: u64,
        record: &o3k_store::SnapshotRecord,
    ) -> Result<o3k_store::SnapshotRecord, StoreError> {
        self.inner
            .update_snapshot(expected_generation, record)
            .await
    }

    async fn delete_snapshot(&self, project_id: &str, id: Uuid) -> Result<(), StoreError> {
        self.inner.delete_snapshot(project_id, id).await
    }
}
