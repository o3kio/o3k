//! Durable command identity for native Volume execution.
//!
//! This module deliberately keeps provider-native paths out of the durable
//! command.  The route/composition layer supplies the already-owned fence and
//! target identity; execution is performed only through the context-bound
//! `StorageProvider` methods.

use o3k_domain::{
    StorageAction, StorageCommandEnvelope, StorageCommandPayload, StorageVolumeCommandPayload,
    VolumeId,
};
use o3k_storage::storage_payload_fingerprint;
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StorageVolumeIntent {
    pub volume_id: VolumeId,
    pub project_id: String,
    pub size_bytes: u64,
    pub generation: u64,
    pub controller_epoch: u64,
    pub target_agent_id: String,
    pub target_agent_epoch: String,
    pub idempotency_key: String,
    pub trace_id: String,
    pub deadline: String,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum StorageVolumeIntentError {
    #[error("invalid native volume intent")]
    Invalid,
}

impl StorageVolumeIntent {
    pub fn validate(&self) -> Result<(), StorageVolumeIntentError> {
        if self.project_id.is_empty()
            || self.project_id.len() > 256
            || self.size_bytes == 0
            || self.generation == 0
            || self.controller_epoch == 0
            || self.target_agent_id.is_empty()
            || self.target_agent_id.len() > 128
            || self.target_agent_epoch.is_empty()
            || self.idempotency_key.is_empty()
            || self.idempotency_key.len() > 256
            || self.trace_id.is_empty()
            || self.trace_id.len() > 256
            || self.deadline.is_empty()
            || self.deadline.len() > 128
        {
            return Err(StorageVolumeIntentError::Invalid);
        }
        Ok(())
    }

    pub fn payload(&self) -> StorageCommandPayload {
        StorageCommandPayload::Volume(StorageVolumeCommandPayload {
            volume_id: self.volume_id,
            project_id: self.project_id.clone(),
            size_bytes: self.size_bytes,
            generation: self.generation,
        })
    }

    pub fn deterministic_id(&self, kind: &str, action: StorageAction) -> Uuid {
        let action = format!("{action:?}");
        let mut bytes =
            Vec::with_capacity(kind.len() + action.len() + self.idempotency_key.len() + 32);
        bytes.extend_from_slice(kind.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(action.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(self.volume_id.to_string().as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(self.generation.to_string().as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(self.idempotency_key.as_bytes());
        Uuid::new_v5(&Uuid::NAMESPACE_OID, &bytes)
    }

    pub fn envelope(
        &self,
        action: StorageAction,
    ) -> Result<StorageCommandEnvelope, StorageVolumeIntentError> {
        self.validate()?;
        let payload = self.payload();
        let fingerprint =
            storage_payload_fingerprint(&payload).map_err(|_| StorageVolumeIntentError::Invalid)?;
        Ok(StorageCommandEnvelope {
            protocol_version: 1,
            command_id: self.deterministic_id("command", action),
            operation_id: self.deterministic_id("operation", action),
            idempotency_key: self.idempotency_key.clone(),
            resource_id: self.volume_id.to_string(),
            resource_generation: self.generation,
            project_id: self.project_id.clone(),
            controller_epoch: self.controller_epoch,
            // The provider boundary fills the live WorkLease fence.
            fencing_token: 0,
            target_agent_id: self.target_agent_id.clone(),
            target_agent_epoch: self.target_agent_epoch.clone(),
            deadline: self.deadline.clone(),
            trace_id: self.trace_id.clone(),
            action,
            canonical_payload_fingerprint: fingerprint,
        })
    }

    /// Fresh read-only observation context for this intent.  The envelope
    /// binds an InspectVolume command whose durable identity is scoped to the
    /// observe action and `scope`, so it can never replay against — or
    /// block — the mutation command (or an observe from another seat under
    /// the same attempt) under the same idempotency key.  Reusing the
    /// mutation's persisted envelope instead makes the provider's
    /// `context_matches_call` reject the observe (envelope.action !=
    /// InspectVolume) before any terminal outcome is recorded.
    pub fn observe_context(
        &self,
        scope: &str,
    ) -> Result<o3k_storage::StorageExecutionContext, StorageVolumeIntentError> {
        let mut envelope = self.envelope(StorageAction::InspectVolume)?;
        envelope.idempotency_key = format!("{}:observe:{scope}", envelope.idempotency_key);
        envelope.command_id = Uuid::new_v5(
            &Uuid::NAMESPACE_OID,
            format!("{}:observe:{scope}:command", self.idempotency_key).as_bytes(),
        );
        envelope.operation_id = Uuid::new_v5(
            &Uuid::NAMESPACE_OID,
            format!("{}:observe:{scope}:operation", self.idempotency_key).as_bytes(),
        );
        Ok(o3k_storage::StorageExecutionContext { envelope })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn intent() -> StorageVolumeIntent {
        StorageVolumeIntent {
            volume_id: VolumeId::from_uuid(Uuid::from_u128(7)),
            project_id: "p".into(),
            size_bytes: 4096,
            generation: 2,
            controller_epoch: 3,
            target_agent_id: "agent".into(),
            target_agent_epoch: "4".into(),
            idempotency_key: "volume-create-7".into(),
            trace_id: "trace".into(),
            deadline: "2099-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn observe_context_binds_inspect_volume_with_scoped_identity() {
        let base = intent();
        let observe = base.observe_context("pre-delete").expect("observe");
        assert_eq!(observe.envelope.action, StorageAction::InspectVolume);
        // The observe can never replay against — or block — the mutation
        // command under the same idempotency key.
        assert_ne!(observe.envelope.idempotency_key, base.idempotency_key);
        assert_eq!(
            observe.envelope.idempotency_key,
            format!("{}:observe:pre-delete", base.idempotency_key)
        );
        assert_ne!(
            observe.envelope.command_id,
            base.envelope(StorageAction::DeleteVolume)
                .expect("delete")
                .command_id
        );
        // Distinct seats get distinct observe identities.
        let other = base.observe_context("post-delete").expect("observe");
        assert_ne!(
            observe.envelope.idempotency_key,
            other.envelope.idempotency_key
        );
        // The fingerprint still binds the exact wire payload the provider
        // will rebuild for the inspect request.
        let wire_hash = storage_payload_fingerprint(&base.payload()).expect("wire hash");
        assert_eq!(observe.envelope.canonical_payload_fingerprint, wire_hash);
        assert_eq!(observe.envelope.resource_generation, base.generation);
        assert!(observe.envelope.validate().is_ok());
    }

    #[test]
    fn envelope_is_deterministic_and_payload_bound() -> Result<(), StorageVolumeIntentError> {
        let a = intent().envelope(StorageAction::CreateVolume)?;
        let b = intent().envelope(StorageAction::CreateVolume)?;
        assert_eq!(a, b);
        assert!(a.validate().is_ok());
        assert_eq!(a.resource_id, intent().volume_id.to_string());
        Ok(())
    }

    #[test]
    fn envelope_preserves_opaque_enrolled_executor_epoch() {
        let mut intent = intent();
        intent.target_agent_id = "compute-storage-a".into();
        intent.target_agent_epoch = "550e8400-e29b-41d4-a716-446655440000".into();

        let envelope = intent
            .envelope(StorageAction::CreateVolume)
            .expect("envelope");

        assert_eq!(envelope.target_agent_id, "compute-storage-a");
        assert_eq!(
            envelope.target_agent_epoch,
            "550e8400-e29b-41d4-a716-446655440000"
        );
    }

    #[test]
    fn create_and_delete_with_same_key_have_distinct_command_identity() {
        let create = intent()
            .envelope(StorageAction::CreateVolume)
            .expect("create");
        let delete = intent()
            .envelope(StorageAction::DeleteVolume)
            .expect("delete");
        assert_ne!(create.command_id, delete.command_id);
        assert_ne!(create.operation_id, delete.operation_id);
        // The payload is intentionally the same resource description; the
        // action-bound command identity is what prevents cross-action replay.
        assert_eq!(
            create.canonical_payload_fingerprint,
            delete.canonical_payload_fingerprint
        );
    }
}
