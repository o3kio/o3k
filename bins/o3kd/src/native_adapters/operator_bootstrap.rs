//! SPEC-0052 one-time Early Access initial operator bootstrap adapter.
//!
//! Owns durable replay resolution, duplicate-name pre-check, and the single
//! atomic `GovernanceMutationRepository::bootstrap_initial_operator` transaction.

use std::sync::Arc;

use o3k_native_api::governance::PrincipalView;
use o3k_native_api::governance_admin::{CredentialView, RedactedSecret};
use o3k_native_api::operator_bootstrap::{
    BOOTSTRAP_ACTION, BootstrapOperatorRequest, DEFAULT_DOMAIN_ID, OPERATOR_PROFILE,
    OperatorBootstrap, OperatorBootstrapError,
};
use o3k_store::governance::{
    BootstrapInitialOperatorOutcome, GOVERNANCE_CREDENTIAL_KIND_PASSWORD,
    GOVERNANCE_CREDENTIAL_STATUS_ACTIVE, GOVERNANCE_DISCLOSURE_COMMITTED,
    GovernanceMutationRepository, GovernanceReadRepository,
};
use o3k_store::{
    AuditEventRecord, GovernanceCredentialRecord, GovernanceRequestRecord, KeystoneUserRecord,
    OperatorAssignmentRecord, StoreError,
};

pub struct OperatorBootstrapAdapter {
    pub store: Arc<o3k_store::unified::O3kStore>,
    pub password_hash_slots: Arc<tokio::sync::Semaphore>,
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn map_store(error: StoreError) -> OperatorBootstrapError {
    match error {
        StoreError::Corrupt(_) => OperatorBootstrapError::Internal,
        _ => OperatorBootstrapError::Unavailable,
    }
}

fn canonical_uuid_v4() -> String {
    uuid::Uuid::new_v4().to_string()
}

impl OperatorBootstrapAdapter {
    async fn derive_verifier(
        &self,
        secret: &o3k_identity::Secret,
    ) -> Result<o3k_identity::PasswordHash, OperatorBootstrapError> {
        let password = secret.expose().to_owned();
        let permit = self
            .password_hash_slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| OperatorBootstrapError::Unavailable)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            o3k_identity::PasswordHash::derive(&password)
        })
        .await
        .map_err(|_| OperatorBootstrapError::Internal)?
        .map_err(|_| OperatorBootstrapError::Internal)
    }

    async fn replay(
        &self,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<Option<serde_json::Value>, OperatorBootstrapError> {
        let Some(stored) = self
            .store
            .get_governance_request(request_id)
            .await
            .map_err(map_store)?
        else {
            return Ok(None);
        };
        if stored.action != BOOTSTRAP_ACTION || stored.fingerprint != fingerprint {
            return Err(OperatorBootstrapError::Conflict);
        }
        let value: serde_json::Value = serde_json::from_str(&stored.response_json)
            .map_err(|_| OperatorBootstrapError::Internal)?;
        let serde_json::Value::Object(mut object) = value else {
            return Err(OperatorBootstrapError::Internal);
        };
        // The durable creation-time snapshot is secret-free; guarantee that a
        // replay can never disclose a secret even if stored data were altered.
        object.remove("secret");
        Ok(Some(serde_json::Value::Object(object)))
    }

    async fn raced_or_conflict(
        &self,
        request_id: &str,
        fingerprint: &str,
    ) -> Result<serde_json::Value, OperatorBootstrapError> {
        match self.replay(request_id, fingerprint).await? {
            Some(value) => Ok(value),
            None => Err(OperatorBootstrapError::Conflict),
        }
    }
}

#[async_trait::async_trait]
impl OperatorBootstrap for OperatorBootstrapAdapter {
    async fn bootstrap_initial_operator(
        &self,
        request: &BootstrapOperatorRequest,
        fingerprint: &str,
        correlation_request_id: &str,
    ) -> Result<serde_json::Value, OperatorBootstrapError> {
        // 5. Durable replay resolution before any live authority read.
        if let Some(value) = self.replay(&request.request_id, fingerprint).await? {
            return Ok(value);
        }

        // 6. Duplicate principal name pre-check without latch/pin/audit writes.
        if self
            .store
            .governance_principal_name_exists(&request.operator_name)
            .await
            .map_err(map_store)?
        {
            // A concurrent identical request_id may have committed its atomic
            // transaction between the replay read above and this name check.
            // Resolve that race as a secret-free replay; a genuinely duplicate
            // name with no matching pin remains a conflict.
            return self
                .raced_or_conflict(&request.request_id, fingerprint)
                .await;
        }

        let operation_id = canonical_uuid_v4();
        let principal_id = canonical_uuid_v4();
        let credential_id = canonical_uuid_v4();
        let operator_assignment_id = canonical_uuid_v4();
        let timestamp = now_rfc3339();
        let secret = o3k_identity::generate_credential_secret()
            .map_err(|_| OperatorBootstrapError::Internal)?;
        let verifier = self.derive_verifier(&secret).await?;

        let user = KeystoneUserRecord {
            id: principal_id.clone(),
            domain_id: DEFAULT_DOMAIN_ID.to_owned(),
            name: request.operator_name.clone(),
            password_hash: o3k_identity::placeholder_password_hash(),
            email: None,
            enabled: true,
            created_at: timestamp.clone(),
        };
        let credential = GovernanceCredentialRecord {
            id: credential_id.clone(),
            principal_id: principal_id.clone(),
            kind: GOVERNANCE_CREDENTIAL_KIND_PASSWORD.to_owned(),
            verifier: verifier.encoded().to_owned(),
            status: GOVERNANCE_CREDENTIAL_STATUS_ACTIVE.to_owned(),
            disclosure_state: GOVERNANCE_DISCLOSURE_COMMITTED.to_owned(),
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
        };
        let assignment = OperatorAssignmentRecord {
            id: operator_assignment_id.clone(),
            user_id: principal_id.clone(),
            profile: OPERATOR_PROFILE.to_owned(),
            enabled: true,
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
        };

        let principal_view = PrincipalView {
            id: principal_id.clone(),
            domain_id: DEFAULT_DOMAIN_ID.to_owned(),
            name: request.operator_name.clone(),
            kind: "user".to_owned(),
            email: None,
            enabled: true,
            created_at: timestamp.clone(),
        };
        let credential_view = CredentialView {
            id: credential_id.clone(),
            principal_id: principal_id.clone(),
            kind: GOVERNANCE_CREDENTIAL_KIND_PASSWORD.to_owned(),
            status: GOVERNANCE_CREDENTIAL_STATUS_ACTIVE.to_owned(),
            disclosure_state: GOVERNANCE_DISCLOSURE_COMMITTED.to_owned(),
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
        };
        let assignment_view = o3k_native_api::governance::OperatorAssignmentView {
            id: operator_assignment_id.clone(),
            principal_id: principal_id.clone(),
            profile: OPERATOR_PROFILE.to_owned(),
            enabled: true,
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
        };

        let durable_value = serde_json::json!({
            "operation_id": operation_id,
            "principal": principal_view,
            "credential": credential_view,
            "operator_assignment": assignment_view,
        });
        let response_value = serde_json::json!({
            "operation_id": operation_id,
            "principal": durable_value["principal"],
            "credential": durable_value["credential"],
            "operator_assignment": durable_value["operator_assignment"],
            "secret": RedactedSecret::new(secret.expose().to_owned()),
        });
        let response_json = durable_value.to_string();

        let audit = AuditEventRecord {
            event_id: canonical_uuid_v4(),
            timestamp: timestamp.clone(),
            request_id: correlation_request_id.to_owned(),
            audit_id: canonical_uuid_v4(),
            principal_id: "o3k-bootstrap".to_owned(),
            principal_kind: "service".to_owned(),
            effective_scope: "system".to_owned(),
            effective_scope_kind: "system".to_owned(),
            service: "governance".to_owned(),
            action: BOOTSTRAP_ACTION.to_owned(),
            resource_type: Some("governance:governance".to_owned()),
            resource_id: Some(principal_id.clone()),
            owner_scope: Some("system".to_owned()),
            owner_scope_kind: Some("system".to_owned()),
            operation_id: Some(operation_id.clone()),
            outcome: "succeeded".to_owned(),
            reason_category: Some(format!(
                "installation_id={};site_id={};credential_id={};operator_assignment_id={}",
                request.installation_id, request.site_id, credential_id, operator_assignment_id
            )),
        };
        let pin = GovernanceRequestRecord {
            request_id: request.request_id.clone(),
            action: BOOTSTRAP_ACTION.to_owned(),
            fingerprint: fingerprint.to_owned(),
            operation_id: operation_id.clone(),
            response_json,
            created_at: timestamp.clone(),
        };

        match self
            .store
            .bootstrap_initial_operator(
                &request.installation_id,
                &request.site_id,
                &timestamp,
                &user,
                &credential,
                &assignment,
                &audit,
                &pin,
            )
            .await
        {
            Ok(BootstrapInitialOperatorOutcome::Committed) => Ok(response_value),
            Ok(BootstrapInitialOperatorOutcome::Conflict) => {
                self.raced_or_conflict(&request.request_id, fingerprint)
                    .await
            }
            Err(StoreError::IdempotencyConflict) => {
                self.raced_or_conflict(&request.request_id, fingerprint)
                    .await
            }
            Err(error) => Err(map_store(error)),
        }
    }
}
