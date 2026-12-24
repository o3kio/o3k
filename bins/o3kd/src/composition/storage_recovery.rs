use super::storage::NativeStorageAttachmentWorkflow;
use o3k_store::AgentCommandRepository;
use o3k_store::StorageRepository;
use std::sync::Arc;
use std::time::Duration;

impl NativeStorageAttachmentWorkflow {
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

/// Startup can race the previous controller's lease expiry. Keep command
/// recovery on the existing 5-second retry boundary so a Busy takeover or
/// in-flight command converges automatically. Retroactive projection cleanup
/// is a backlog repair that scans every attachment projection plus its
/// canonical row; running it every 5 seconds would impose continuous read load
/// for healthy active attachments. Run it every 12 ticks (60 seconds) instead;
/// startup already runs it once via recover_all().
pub(crate) fn spawn_native_storage_recovery_task(
    workflow: Arc<NativeStorageAttachmentWorkflow>,
) -> tokio::task::JoinHandle<()> {
    const NATIVE_STORAGE_RECOVERY_INTERVAL: Duration = Duration::from_secs(5);
    const NATIVE_STORAGE_CLEANUP_EVERY_TICKS: u32 = 12;
    tokio::spawn(async move {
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
    })
}
