use super::{
    ComputeAttachmentExecutor, StorageAttachmentWorkflow, StorageControllerFence,
    StorageWorkflowError,
};
use o3k_domain::VolumeAttachmentState;
use o3k_storage::StorageProvider;
use o3k_store::{DurableStore, ResourceRecord, StorageRepository, StoreError};

const NATIVE_VOLUME_ATTACHMENT_KIND: &str = "native_volume_attachment";

impl<S, P, C, F> StorageAttachmentWorkflow<S, P, C, F>
where
    S: DurableStore + StorageRepository + Send + Sync + 'static,
    P: StorageProvider + ?Sized + 'static,
    C: ComputeAttachmentExecutor + 'static,
    F: StorageControllerFence + 'static,
{
    pub(super) async fn update_attachment_resource_projection(
        &self,
        resource: &ResourceRecord,
        desired_state: &str,
        observed_state: &str,
    ) -> Result<(), StorageWorkflowError> {
        if resource.desired_state == desired_state
            && resource.observed_state == observed_state
            && resource.provider_id.is_none()
        {
            return Ok(());
        }
        let observed_generation = resource
            .generation
            .checked_add(1)
            .ok_or(StorageWorkflowError::StaleGeneration)?;
        self.store
            .update_resource(
                resource.id,
                resource.generation,
                desired_state,
                observed_state,
                observed_generation,
                None,
            )
            .await?;
        Ok(())
    }

    /// Retroactively converge stale `native_volume_attachment` resource
    /// projections whose canonical attachment has already reached terminal
    /// `Deleted`. The canonical row remains authoritative: missing,
    /// nonterminal, corrupt, or cross-project records are never rewritten.
    /// Each mutation uses the listed generation as the update fence, so a
    /// concurrent writer is rejected rather than overwritten.
    pub async fn reconcile_deleted_attachment_projections(
        &self,
        controller_epoch: u64,
    ) -> Result<(), StorageWorkflowError> {
        if controller_epoch == 0 {
            return Err(StorageWorkflowError::StaleControllerFence);
        }
        // Always enter/exit the controller fence, including no-op scans, so a
        // superseded controller cannot report a successful cleanup pass.
        self.fence.begin(controller_epoch).await?;
        let result = self
            .reconcile_deleted_attachment_projections_inner(controller_epoch)
            .await;
        let end = self.fence.end(controller_epoch).await;
        match (result, end) {
            (Err(error), _) => Err(error),
            (Ok(_value), Err(error)) => Err(error),
            (Ok(value), Ok(())) => Ok(value),
        }
    }

    async fn reconcile_deleted_attachment_projections_inner(
        &self,
        controller_epoch: u64,
    ) -> Result<(), StorageWorkflowError> {
        self.fence.assert_current(controller_epoch).await?;
        let projections = self
            .store
            .list_resources_for_reconciliation(NATIVE_VOLUME_ATTACHMENT_KIND)
            .await?;
        let mut candidates = Vec::new();
        let mut first_error = None;
        for projection in projections {
            if let Err(error) = validate_attachment_projection(&projection) {
                tracing::warn!(
                    attachment_id = %projection.id,
                    error = ?error,
                    "native volume attachment projection cleanup skipped record"
                );
                if first_error.is_none() {
                    first_error = Some(error);
                }
                continue;
            }
            if projection.desired_state == "deleted"
                && projection.observed_state == "deleted"
                && projection.provider_id.is_none()
            {
                continue;
            }
            match self
                .attachment_projection_canonical_deleted(&projection)
                .await
            {
                Ok(true) => candidates.push(projection),
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(
                        attachment_id = %projection.id,
                        error = ?error,
                        "native volume attachment projection cleanup skipped record"
                    );
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        if candidates.is_empty() {
            return first_error.map_or(Ok(()), Err);
        }
        for projection in &candidates {
            match self
                .reconcile_deleted_attachment_projection(projection, controller_epoch)
                .await
            {
                Ok(()) => {}
                Err(error @ StorageWorkflowError::StaleControllerFence) => return Err(error),
                Err(error) => {
                    tracing::warn!(
                        attachment_id = %projection.id,
                        error = ?error,
                        "native volume attachment projection cleanup skipped record"
                    );
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn reconcile_deleted_attachment_projection(
        &self,
        projection: &ResourceRecord,
        controller_epoch: u64,
    ) -> Result<(), StorageWorkflowError> {
        validate_attachment_projection(projection)?;
        if !self
            .attachment_projection_canonical_deleted(projection)
            .await?
        {
            return Ok(());
        }
        self.fence.assert_current(controller_epoch).await?;
        self.update_attachment_resource_projection(projection, "deleted", "deleted")
            .await
    }

    async fn attachment_projection_canonical_deleted(
        &self,
        projection: &ResourceRecord,
    ) -> Result<bool, StorageWorkflowError> {
        let Some(record) = self.store.get_volume_attachment_v1(projection.id).await? else {
            // The canonical attachment may have been physically removed after
            // a completed detach; an absent canonical row is not corruption.
            return Ok(false);
        };
        if record.attachment.id.as_uuid() != projection.id
            || record.attachment.project_id != projection.project_id
        {
            return Err(StorageWorkflowError::Store(StoreError::Corrupt(format!(
                "native volume attachment projection {} does not match canonical project identity",
                projection.id
            ))));
        }
        Ok(record.attachment.state == VolumeAttachmentState::Deleted)
    }
}

fn validate_attachment_projection(resource: &ResourceRecord) -> Result<(), StorageWorkflowError> {
    let valid = resource.kind == NATIVE_VOLUME_ATTACHMENT_KIND
        && !resource.project_id.is_empty()
        && resource.generation > 0
        && resource.observed_generation > 0
        && valid_attachment_projection_desired_state(&resource.desired_state)
        && valid_attachment_projection_observed_state(&resource.observed_state);
    if !valid {
        return Err(StorageWorkflowError::Store(StoreError::Corrupt(format!(
            "native volume attachment projection {} has malformed fields",
            resource.id
        ))));
    }
    Ok(())
}

fn valid_attachment_projection_desired_state(value: &str) -> bool {
    matches!(value, "attached" | "deleted")
        || matches!(
            serde_json::from_str::<serde_json::Value>(value),
            Ok(serde_json::Value::Object(_))
        )
}

fn valid_attachment_projection_observed_state(value: &str) -> bool {
    matches!(
        value,
        "reserved"
            | "preparing"
            | "attaching"
            | "attached"
            | "detaching"
            | "detached"
            | "unknown"
            | "error"
            | "deleted"
    )
}
