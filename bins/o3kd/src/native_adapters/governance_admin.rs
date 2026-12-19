//! SPEC-0052 check 12 bounded native administrative IAM workflow adapter
//! (SPEC-0044 EA qualification extension).
//!
//! Implements the `GovernanceAdmin` port over the canonical durable O3K IAM
//! authority plus the shared identity snapshot. Every mutation:
//! - resolves durable request-identity replay first (equivalent retries
//!   return the original secret-free durable result; a reused identity with
//!   different content is a bounded conflict without existence disclosure);
//! - commits the domain change, the required audit event, and the request pin
//!   in ONE store transaction;
//! - reloads the identity snapshot after successful durable changes so
//!   authentication, scope discovery, and disabled-identity validation
//!   converge without a process restart.
//!
//! Credential secrets are generated in-process and are never persisted or
//! logged. The application durably commits authorization for one secret-bearing
//! response before returning it; this does not assert client receipt or durable
//! storage. An unknown response is never redisclosed; recovery requires an
//! explicitly authenticated rotation or revocation.

use o3k_store::GovernanceMutationRepository;
use o3k_store::GovernanceReadRepository;
use std::sync::Arc;
use std::time::SystemTime;

use o3k_kernel::{
    ActionId, AuditEvent, AuditOutcome, AuthContext, OwnershipScope, ResourceId, ResourceType,
    ScopeId, ServiceNamespace,
};
use o3k_native_api::governance_admin::{
    CredentialCreatedView, CredentialView, GovernanceAdmin, GovernanceAdminError,
    IdentityDisabledView, IssueProjectTokenRequest, MembershipAssignedView, MembershipRemovedView,
    PrincipalCreatedView, ProjectCreatedView, TokenIssuedView, request_fingerprint,
};
use o3k_store::governance::{
    CreateAssignmentOutcome, CreateGovernanceIdentityOutcome, GOVERNANCE_CREDENTIAL_KIND_PASSWORD,
    GOVERNANCE_CREDENTIAL_STATUS_ACTIVE, GOVERNANCE_CREDENTIAL_STATUS_DISABLED,
    GOVERNANCE_DISCLOSURE_COMMITTED,
};
use o3k_store::{
    GovernanceCredentialRecord, GovernanceRequestRecord, IdentityRepository, KeystoneProjectRecord,
    KeystoneRoleAssignmentRecord, KeystoneUserRecord, StoreError,
};

const SERVICE: &str = "governance";
const RESOURCE: &str = "governance";
const DEFAULT_DOMAIN_ID: &str = "default";

pub struct GovernanceAdminAdapter {
    pub store: Arc<o3k_store::unified::O3kStore>,
    /// Canonical identity service. Token issuance and the post-mutation
    /// snapshot reload both run through this shared snapshot.
    pub identity: Option<Arc<o3k_identity::TokenService>>,
    /// Bounds CPU-heavy credential verifier derivation admitted for this
    /// adapter; PBKDF2 always runs off Tokio worker threads.
    pub password_hash_slots: Arc<tokio::sync::Semaphore>,
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn map_store(error: StoreError) -> GovernanceAdminError {
    match error {
        StoreError::ResourceNotFound => GovernanceAdminError::NotFound,
        StoreError::ResourceAlreadyExists | StoreError::IdempotencyConflict => {
            GovernanceAdminError::Conflict
        }
        StoreError::Corrupt(_) => GovernanceAdminError::Internal,
        _ => GovernanceAdminError::Unavailable,
    }
}

fn json<T: serde::Serialize>(value: &T) -> Result<serde_json::Value, GovernanceAdminError> {
    serde_json::to_value(value).map_err(|_| GovernanceAdminError::Internal)
}

fn parse_stored(response_json: &str) -> Result<serde_json::Value, GovernanceAdminError> {
    serde_json::from_str(response_json).map_err(|_| GovernanceAdminError::Internal)
}

/// Secret-free durable metadata for replaying an issued token. The bearer
/// token itself is reconstructed through the identity service from the exact
/// signed claims, so it is never stored in the governance request table.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct TokenReplayRecord {
    operation_id: String,
    claims: o3k_identity::ProjectTokenReplayRecord,
}

impl GovernanceAdminAdapter {
    async fn derive_credential_verifier(
        &self,
        secret: &o3k_identity::Secret,
    ) -> Result<o3k_identity::PasswordHash, GovernanceAdminError> {
        let password = secret.expose().to_owned();
        let permit = self
            .password_hash_slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| GovernanceAdminError::Unavailable)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            o3k_identity::PasswordHash::derive(&password)
        })
        .await
        .map_err(|_| GovernanceAdminError::Internal)?
        .map_err(|_| GovernanceAdminError::Internal)
    }

    fn token_request_binding(
        request_id: &str,
        body: &serde_json::Value,
        operation_id: &str,
    ) -> Result<String, GovernanceAdminError> {
        serde_json::to_string(&(request_id, request_fingerprint(body), operation_id))
            .map_err(|_| GovernanceAdminError::Internal)
    }

    fn token_request_body(auth: &AuthContext, body: &serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "request": body,
            "actor_id": auth.principal().id().as_str(),
            "scope_kind": auth.effective_scope().kind().as_str(),
            "scope_id": auth.effective_scope().id().as_str(),
        })
    }

    fn audit(
        auth: &AuthContext,
        action: &str,
        resource_id: &str,
        operation_id: &str,
        reason: &str,
    ) -> o3k_store::AuditEventRecord {
        let event = AuditEvent::from_auth(
            auth,
            ServiceNamespace::new_unchecked(SERVICE.to_owned()),
            ActionId::new_unchecked(SERVICE, action),
            AuditOutcome::Succeeded,
        )
        .with_resource(
            ResourceType::new_unchecked(SERVICE, RESOURCE),
            Some(ResourceId::new_unchecked(resource_id.to_owned())),
            Some(auth.effective_scope().clone()),
        )
        .with_operation(
            uuid::Uuid::parse_str(operation_id).unwrap_or_else(|_| uuid::Uuid::now_v7()),
        )
        .with_reason(reason.to_owned());
        o3k_store::AuditEventRecord::from_kernel_event(&event)
    }

    fn pin(
        request_id: &str,
        action: &str,
        body: &serde_json::Value,
        operation_id: &str,
        response: &serde_json::Value,
    ) -> GovernanceRequestRecord {
        GovernanceRequestRecord {
            request_id: request_id.to_owned(),
            action: format!("{SERVICE}:{action}"),
            fingerprint: request_fingerprint(body),
            operation_id: operation_id.to_owned(),
            response_json: response.to_string(),
            created_at: now_rfc3339(),
        }
    }

    /// Durable replay resolution. An equivalent retry returns the original
    /// durable result; a reused identity with different content is a bounded
    /// conflict that never discloses whether the original request succeeded.
    async fn replay(
        &self,
        request_id: &str,
        body: &serde_json::Value,
    ) -> Result<Option<serde_json::Value>, GovernanceAdminError> {
        let Some(stored) = self
            .store
            .get_governance_request(request_id)
            .await
            .map_err(map_store)?
        else {
            return Ok(None);
        };
        if stored.fingerprint != request_fingerprint(body) {
            return Err(GovernanceAdminError::Conflict);
        }
        Ok(Some(parse_stored(&stored.response_json)?))
    }

    /// Re-read and return the durable result after a raced request pin. The
    /// winner's fingerprint necessarily matches (identical bodies raced), so
    /// this converges without repeating the mutation.
    async fn raced_replay(
        &self,
        request_id: &str,
    ) -> Result<serde_json::Value, GovernanceAdminError> {
        let stored = self
            .store
            .get_governance_request(request_id)
            .await
            .map_err(map_store)?
            .ok_or(GovernanceAdminError::Conflict)?;
        parse_stored(&stored.response_json)
    }

    async fn replay_token(
        &self,
        request_id: &str,
        body: &serde_json::Value,
    ) -> Result<Option<serde_json::Value>, GovernanceAdminError> {
        let Some(stored) = self
            .store
            .get_governance_request(request_id)
            .await
            .map_err(map_store)?
        else {
            return Ok(None);
        };
        if stored.fingerprint != request_fingerprint(body)
            || stored.action != "governance:IssueProjectToken"
        {
            return Err(GovernanceAdminError::Conflict);
        }
        let replay: TokenReplayRecord = serde_json::from_str(&stored.response_json)
            .map_err(|_| GovernanceAdminError::Internal)?;
        let expected_binding = Self::token_request_binding(request_id, body, &stored.operation_id)?;
        if replay.operation_id != stored.operation_id
            || replay.claims.request_binding() != expected_binding.as_str()
        {
            return Err(GovernanceAdminError::Internal);
        }
        let identity = self
            .identity
            .as_ref()
            .ok_or(GovernanceAdminError::Unavailable)?;
        let max_ttl = self.max_token_ttl();
        let token = identity
            .replay_project_token_with_binding_and_max_ttl(
                &replay.claims,
                SystemTime::now(),
                &expected_binding,
                max_ttl,
            )
            .map_err(|error| match error {
                o3k_identity::AuthError::Unauthorized => GovernanceAdminError::InvalidReference,
                o3k_identity::AuthError::IdentityUnavailable => GovernanceAdminError::Unavailable,
                _ => GovernanceAdminError::Internal,
            })?;
        Ok(Some(json(&TokenIssuedView {
            operation_id: replay.operation_id,
            token_type: "Bearer".to_owned(),
            token,
            issued_at: replay.claims.issued_at(),
            expires_at: replay.claims.expires_at(),
        })?))
    }

    /// Governance-issued access tokens were already bounded at 900 seconds
    /// unconditionally before the EA amendment; this retains that existing
    /// bound on every profile, so no profile-conditional TTL state is needed.
    fn max_token_ttl(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            o3k_native_api::governance_admin::EA_ACCESS_TOKEN_TTL_MAX_SECS,
        )
    }

    async fn reload_identity(&self) -> Result<(), GovernanceAdminError> {
        let Some(identity) = self.identity.as_ref() else {
            return Ok(());
        };
        let store: Arc<dyn IdentityRepository> = self.store.clone();
        identity.reload(store).await.map_err(|error| {
            tracing::warn!(%error, "identity snapshot reload after governance admin mutation failed");
            GovernanceAdminError::Unavailable
        })
    }

    fn credential_view(record: &GovernanceCredentialRecord) -> CredentialView {
        CredentialView {
            id: record.id.clone(),
            principal_id: record.principal_id.clone(),
            kind: record.kind.clone(),
            status: record.status.clone(),
            disclosure_state: record.disclosure_state.clone(),
            created_at: record.created_at.clone(),
            updated_at: record.updated_at.clone(),
        }
    }

    /// Commits authorization for one secret-bearing response, then returns
    /// it. This is an at-most-once application disclosure contract; it cannot
    /// guarantee client receipt or storage. A lost response after commitment
    /// requires explicit authenticated rotation or revocation; the secret is
    /// never reconstructed or disclosed again.
    async fn commit_disclosure_and_respond(
        &self,
        _credential_id: &str,
        operation_id: &str,
        record: &GovernanceCredentialRecord,
        secret: o3k_identity::Secret,
    ) -> Result<serde_json::Value, GovernanceAdminError> {
        let mut view = Self::credential_view(record);
        view.disclosure_state = GOVERNANCE_DISCLOSURE_COMMITTED.to_owned();
        let response = CredentialCreatedView {
            operation_id: operation_id.to_owned(),
            credential: view,
            secret: Some(o3k_native_api::governance_admin::RedactedSecret::new(
                secret.expose().to_owned(),
            )),
        };
        json(&response)
    }

    async fn issue_credential(
        &self,
        auth: &AuthContext,
        principal_id: &str,
        request_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError> {
        if let Some(response) = self.replay(request_id, body).await? {
            return Ok(response);
        }
        let operation_id = uuid::Uuid::now_v7().to_string();
        let principal = self
            .store
            .get_governance_principal(principal_id)
            .await
            .map_err(map_store)?
            .ok_or(GovernanceAdminError::InvalidReference)?;
        if !principal.enabled {
            return Err(GovernanceAdminError::InvalidReference);
        }
        let secret = o3k_identity::generate_credential_secret()
            .map_err(|_| GovernanceAdminError::Internal)?;
        let verifier = self.derive_credential_verifier(&secret).await?;
        let timestamp = now_rfc3339();
        let credential = GovernanceCredentialRecord {
            id: uuid::Uuid::new_v4().to_string(),
            principal_id: principal_id.to_owned(),
            kind: GOVERNANCE_CREDENTIAL_KIND_PASSWORD.to_owned(),
            verifier: verifier.encoded().to_owned(),
            status: GOVERNANCE_CREDENTIAL_STATUS_ACTIVE.to_owned(),
            disclosure_state: GOVERNANCE_DISCLOSURE_COMMITTED.to_owned(),
            created_at: timestamp.clone(),
            updated_at: timestamp,
        };
        // The replay pin remains secret-free. The secret exists only in this
        // process and only the winning live response can carry it.
        let durable_response = json(&CredentialCreatedView {
            operation_id: operation_id.clone(),
            credential: Self::credential_view(&credential),
            secret: None,
        })?;
        let audit = Self::audit(
            auth,
            "ManageCredential",
            &credential.id,
            &operation_id,
            &format!("credential-create;principal={principal_id}"),
        );
        let pin = Self::pin(
            request_id,
            "ManageCredential",
            body,
            &operation_id,
            &durable_response,
        );
        let created = self
            .store
            .create_governance_credential_with_audit(&credential, &audit, &pin)
            .await;
        let created = match created {
            Ok(created) => created,
            Err(StoreError::IdempotencyConflict) => {
                // The exact same request identity may have been pinned by a
                // concurrent winner. Replay performs the body comparison.
                if let Some(response) = self.replay(request_id, body).await? {
                    return Ok(response);
                }
                return Err(GovernanceAdminError::Conflict);
            }
            Err(error) => return Err(map_store(error)),
        };
        if !created {
            // A concurrent equivalent request may have installed the durable
            // pin while this request was deriving its verifier. Return only
            // that secret-free result; never return this request's secret.
            if let Some(response) = self.replay(request_id, body).await? {
                return Ok(response);
            }
            // An active credential already exists; rotation is the separate,
            // explicitly authorized path. Never disclose which identity owns
            // the conflicting record beyond the caller's own reference.
            return Err(GovernanceAdminError::Conflict);
        }
        self.commit_disclosure_and_respond(&credential.id, &operation_id, &credential, secret)
            .await
    }
}

#[async_trait::async_trait]
impl GovernanceAdmin for GovernanceAdminAdapter {
    async fn create_project(
        &self,
        auth: &AuthContext,
        request: &o3k_native_api::governance_admin::CreateProjectRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError> {
        if let Some(response) = self.replay(&request.request_id, body).await? {
            return Ok(response);
        }
        let domain_id = request.domain_id.as_deref().unwrap_or(DEFAULT_DOMAIN_ID);
        let domain_known = self
            .store
            .list_keystone_domains()
            .await
            .map_err(map_store)?
            .iter()
            .any(|domain| domain.id == domain_id);
        if !domain_known {
            return Err(GovernanceAdminError::InvalidReference);
        }
        let project = KeystoneProjectRecord {
            id: uuid::Uuid::new_v4().to_string(),
            domain_id: domain_id.to_owned(),
            name: request.name.clone(),
            description: request.description.clone(),
            enabled: true,
            created_at: now_rfc3339(),
        };
        let response = json(&ProjectCreatedView {
            operation_id: uuid::Uuid::now_v7().to_string(),
            project: o3k_native_api::governance::ProjectView {
                id: project.id.clone(),
                domain_id: project.domain_id.clone(),
                name: project.name.clone(),
                description: project.description.clone(),
                enabled: project.enabled,
                created_at: project.created_at.clone(),
            },
        })?;
        let operation_id = response["operation_id"]
            .as_str()
            .ok_or(GovernanceAdminError::Internal)?
            .to_owned();
        let audit = Self::audit(
            auth,
            "ManageProject",
            &project.id,
            &operation_id,
            &format!("domain={domain_id}"),
        );
        let pin = Self::pin(
            &request.request_id,
            "ManageProject",
            body,
            &operation_id,
            &response,
        );
        match self
            .store
            .create_governance_project_with_audit(&project, &audit, &pin)
            .await
            .map_err(map_store)?
        {
            CreateGovernanceIdentityOutcome::Created(_) => {
                self.reload_identity().await?;
                Ok(response)
            }
            CreateGovernanceIdentityOutcome::Existing(_) => Err(GovernanceAdminError::Conflict),
        }
    }

    async fn create_principal(
        &self,
        auth: &AuthContext,
        request: &o3k_native_api::governance_admin::CreatePrincipalRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError> {
        if let Some(response) = self.replay(&request.request_id, body).await? {
            return Ok(response);
        }
        let domain_id = request.domain_id.as_deref().unwrap_or(DEFAULT_DOMAIN_ID);
        let domain_known = self
            .store
            .list_keystone_domains()
            .await
            .map_err(map_store)?
            .iter()
            .any(|domain| domain.id == domain_id);
        if !domain_known {
            return Err(GovernanceAdminError::InvalidReference);
        }
        let user = KeystoneUserRecord {
            id: uuid::Uuid::new_v4().to_string(),
            domain_id: domain_id.to_owned(),
            name: request.name.clone(),
            // Non-authenticating placeholder: authentication for this
            // principal runs through its governance-registered credential.
            password_hash: o3k_identity::placeholder_password_hash(),
            email: request.email.clone(),
            enabled: true,
            created_at: now_rfc3339(),
        };
        let response = json(&PrincipalCreatedView {
            operation_id: uuid::Uuid::now_v7().to_string(),
            principal: o3k_native_api::governance::PrincipalView {
                id: user.id.clone(),
                domain_id: user.domain_id.clone(),
                name: user.name.clone(),
                kind: "user".to_owned(),
                email: user.email.clone(),
                enabled: user.enabled,
                created_at: user.created_at.clone(),
            },
        })?;
        let operation_id = response["operation_id"]
            .as_str()
            .ok_or(GovernanceAdminError::Internal)?
            .to_owned();
        let audit = Self::audit(
            auth,
            "ManagePrincipal",
            &user.id,
            &operation_id,
            &format!("domain={domain_id}"),
        );
        let pin = Self::pin(
            &request.request_id,
            "ManagePrincipal",
            body,
            &operation_id,
            &response,
        );
        match self
            .store
            .create_governance_principal_with_audit(&user, &audit, &pin)
            .await
            .map_err(map_store)?
        {
            CreateGovernanceIdentityOutcome::Created(_) => {
                self.reload_identity().await?;
                Ok(response)
            }
            CreateGovernanceIdentityOutcome::Existing(_) => Err(GovernanceAdminError::Conflict),
        }
    }

    async fn create_credential(
        &self,
        auth: &AuthContext,
        request: &o3k_native_api::governance_admin::CreateCredentialRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError> {
        let response = self
            .issue_credential(auth, &request.principal_id, &request.request_id, body)
            .await?;
        self.reload_identity().await?;
        Ok(response)
    }

    async fn show_credential(&self, id: &str) -> Result<serde_json::Value, GovernanceAdminError> {
        let record = self
            .store
            .get_governance_credential(id)
            .await
            .map_err(map_store)?
            .ok_or(GovernanceAdminError::NotFound)?;
        json(&Self::credential_view(&record))
    }

    async fn rotate_credential(
        &self,
        auth: &AuthContext,
        id: &str,
        request: &o3k_native_api::governance_admin::CredentialActionRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError> {
        if let Some(response) = self.replay(&request.request_id, body).await? {
            return Ok(response);
        }
        let existing = self
            .store
            .get_governance_credential(id)
            .await
            .map_err(map_store)?
            .ok_or(GovernanceAdminError::NotFound)?;
        if existing.status != GOVERNANCE_CREDENTIAL_STATUS_ACTIVE {
            return Err(GovernanceAdminError::Conflict);
        }
        let secret = o3k_identity::generate_credential_secret()
            .map_err(|_| GovernanceAdminError::Internal)?;
        let verifier = self.derive_credential_verifier(&secret).await?;
        let timestamp = now_rfc3339();
        let replacement = GovernanceCredentialRecord {
            id: uuid::Uuid::new_v4().to_string(),
            principal_id: existing.principal_id.clone(),
            kind: existing.kind.clone(),
            verifier: verifier.encoded().to_owned(),
            status: GOVERNANCE_CREDENTIAL_STATUS_ACTIVE.to_owned(),
            disclosure_state: GOVERNANCE_DISCLOSURE_COMMITTED.to_owned(),
            created_at: timestamp.clone(),
            updated_at: timestamp,
        };
        let operation_id = uuid::Uuid::now_v7().to_string();
        let durable_response = json(&CredentialCreatedView {
            operation_id: operation_id.clone(),
            credential: Self::credential_view(&replacement),
            secret: None,
        })?;
        let audit = Self::audit(
            auth,
            "ManageCredential",
            &replacement.id,
            &operation_id,
            &format!(
                "credential-rotate;replaced={id};principal={}",
                existing.principal_id
            ),
        );
        let pin = Self::pin(
            &request.request_id,
            "ManageCredential",
            body,
            &operation_id,
            &durable_response,
        );
        let rotated = self
            .store
            .rotate_governance_credential_with_audit(id, &replacement, &audit, &pin, &now_rfc3339())
            .await;
        let rotated = match rotated {
            Ok(rotated) => rotated,
            Err(StoreError::IdempotencyConflict) => {
                if let Some(response) = self.replay(&request.request_id, body).await? {
                    return Ok(response);
                }
                return Err(GovernanceAdminError::Conflict);
            }
            Err(error) => return Err(map_store(error)),
        };
        let Some(rotated) = rotated else {
            // A concurrent equivalent rotation may have won the request pin.
            // Its durable response contains no secret, so it is safe to replay.
            if let Some(response) = self.replay(&request.request_id, body).await? {
                return Ok(response);
            }
            return Err(GovernanceAdminError::Conflict);
        };
        let response = self
            .commit_disclosure_and_respond(&rotated.id, &operation_id, &rotated, secret)
            .await?;
        self.reload_identity().await?;
        Ok(response)
    }

    async fn disable_credential(
        &self,
        auth: &AuthContext,
        id: &str,
        request: &o3k_native_api::governance_admin::CredentialActionRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError> {
        if let Some(response) = self.replay(&request.request_id, body).await? {
            return Ok(response);
        }
        let existing = self
            .store
            .get_governance_credential(id)
            .await
            .map_err(map_store)?
            .ok_or(GovernanceAdminError::NotFound)?;
        let operation_id = uuid::Uuid::now_v7().to_string();
        let mut view = Self::credential_view(&existing);
        view.status = GOVERNANCE_CREDENTIAL_STATUS_DISABLED.to_owned();
        let response = json(&CredentialCreatedView {
            operation_id: operation_id.clone(),
            credential: view,
            secret: None,
        })?;
        let audit = Self::audit(
            auth,
            "ManageCredential",
            id,
            &operation_id,
            &format!("credential-disable;principal={}", existing.principal_id),
        );
        let pin = Self::pin(
            &request.request_id,
            "ManageCredential",
            body,
            &operation_id,
            &response,
        );
        if !self
            .store
            .disable_governance_credential_with_audit(id, &audit, &pin, &now_rfc3339())
            .await
            .map_err(map_store)?
        {
            return Err(GovernanceAdminError::Conflict);
        }
        self.reload_identity().await?;
        Ok(response)
    }

    async fn issue_project_token(
        &self,
        auth: &AuthContext,
        request: &IssueProjectTokenRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError> {
        let token_body = Self::token_request_body(auth, body);
        if let Some(response) = self.replay_token(&request.request_id, &token_body).await? {
            return Ok(response);
        }
        let identity = self
            .identity
            .as_ref()
            .ok_or(GovernanceAdminError::Unavailable)?;
        let operation_id = uuid::Uuid::now_v7().to_string();
        let request_binding =
            Self::token_request_binding(&request.request_id, &token_body, &operation_id)?;
        let max_ttl = self.max_token_ttl();
        let replay_claims = identity
            .prepare_project_token_replay_record_with_binding(
                &request.principal_id,
                &request.project_id,
                SystemTime::now(),
                max_ttl,
                &request_binding,
            )
            .map_err(|error| {
                tracing::debug!(%error, "governance project token issuance rejected");
                match error {
                    o3k_identity::AuthError::IdentityUnavailable => {
                        GovernanceAdminError::Unavailable
                    }
                    o3k_identity::AuthError::Unauthorized => GovernanceAdminError::InvalidReference,
                    _ => GovernanceAdminError::InvalidRequest,
                }
            })?;
        let audit = Self::audit(
            auth,
            "IssueProjectToken",
            &operation_id,
            &operation_id,
            &format!(
                "principal={};project={};expires_at={}",
                request.principal_id,
                request.project_id,
                replay_claims.expires_at()
            ),
        );
        let replay_record = TokenReplayRecord {
            operation_id: operation_id.clone(),
            claims: replay_claims,
        };
        let pin = Self::pin(
            &request.request_id,
            "IssueProjectToken",
            &token_body,
            &operation_id,
            &json(&replay_record)?,
        );
        if let Err(error) = self
            .store
            .record_governance_audit_request(&audit, &pin)
            .await
        {
            return match error {
                StoreError::IdempotencyConflict => {
                    // A raced equivalent request pinned first; answer with the
                    // durable winner instead of this duplicate issuance.
                    self.replay_token(&request.request_id, &token_body)
                        .await?
                        .ok_or(GovernanceAdminError::Conflict)
                }
                other => Err(map_store(other)),
            };
        }
        // Persist authorization and immutable claims before signing. A raced
        // request ID can therefore replay the winner exactly without signing
        // or disclosing a second token.
        let token = identity
            .replay_project_token_with_binding_and_max_ttl(
                &replay_record.claims,
                SystemTime::now(),
                &request_binding,
                max_ttl,
            )
            .map_err(|error| {
                tracing::debug!(%error, "reserved governance project token could not be reconstructed");
                match error {
                    o3k_identity::AuthError::IdentityUnavailable => {
                        GovernanceAdminError::Unavailable
                    }
                    o3k_identity::AuthError::ExpiredToken => GovernanceAdminError::Conflict,
                    o3k_identity::AuthError::Unauthorized
                    | o3k_identity::AuthError::InvalidToken => {
                        GovernanceAdminError::InvalidReference
                    }
                    _ => GovernanceAdminError::Internal,
                }
            })?;
        let view = TokenIssuedView {
            operation_id,
            token_type: "Bearer".to_owned(),
            token,
            issued_at: replay_record.claims.issued_at(),
            expires_at: replay_record.claims.expires_at(),
        };
        let response = json(&view)?;
        Ok(response)
    }

    async fn disable_identity(
        &self,
        auth: &AuthContext,
        request: &o3k_native_api::governance_admin::DisableIdentityRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError> {
        use o3k_native_api::governance_admin::IdentityKind;
        if let Some(response) = self.replay(&request.request_id, body).await? {
            return Ok(response);
        }
        let (response, disabled) = match request.kind {
            IdentityKind::Principal => {
                let exists = self
                    .store
                    .get_governance_principal(&request.id)
                    .await
                    .map_err(map_store)?
                    .is_some();
                if !exists {
                    return Err(GovernanceAdminError::NotFound);
                }
                let operation_id = uuid::Uuid::now_v7().to_string();
                let response = json(&IdentityDisabledView {
                    operation_id: operation_id.clone(),
                    kind: "principal".to_owned(),
                    id: request.id.clone(),
                    enabled: false,
                })?;
                let audit = Self::audit(
                    auth,
                    "DisableIdentity",
                    &request.id,
                    &operation_id,
                    "kind=principal",
                );
                let pin = Self::pin(
                    &request.request_id,
                    "DisableIdentity",
                    body,
                    &operation_id,
                    &response,
                );
                let disabled = self
                    .store
                    .disable_governance_user_with_audit(&request.id, &audit, &pin)
                    .await
                    .map_err(map_store)?;
                (response, disabled)
            }
            IdentityKind::Project => {
                let exists = self
                    .store
                    .get_governance_project(&request.id)
                    .await
                    .map_err(map_store)?
                    .is_some();
                if !exists {
                    return Err(GovernanceAdminError::NotFound);
                }
                let operation_id = uuid::Uuid::now_v7().to_string();
                let response = json(&IdentityDisabledView {
                    operation_id: operation_id.clone(),
                    kind: "project".to_owned(),
                    id: request.id.clone(),
                    enabled: false,
                })?;
                let audit = Self::audit(
                    auth,
                    "DisableIdentity",
                    &request.id,
                    &operation_id,
                    "kind=project",
                );
                let pin = Self::pin(
                    &request.request_id,
                    "DisableIdentity",
                    body,
                    &operation_id,
                    &response,
                );
                let disabled = self
                    .store
                    .disable_governance_project_with_audit(&request.id, &audit, &pin)
                    .await
                    .map_err(map_store)?;
                (response, disabled)
            }
        };
        if !disabled {
            return Err(GovernanceAdminError::Conflict);
        }
        // SPEC-0020 disabled-identity validation is enforced by the token
        // service against the refreshed snapshot; already-issued tokens for
        // the disabled identity are rejected on their next validation.
        self.reload_identity().await?;
        Ok(response)
    }

    async fn assign_membership(
        &self,
        auth: &AuthContext,
        request: &o3k_native_api::governance_admin::MembershipAssignRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError> {
        if let Some(response) = self.replay(&request.request_id, body).await? {
            return Ok(response);
        }
        let references = self
            .store
            .check_governance_references(
                &request.principal_id,
                &request.project_id,
                &request.role_id,
            )
            .await
            .map_err(map_store)?;
        if !references.principal_exists
            || !references.principal_enabled
            || !references.project_exists
            || !references.project_enabled
            || !references.role_exists
        {
            return Err(GovernanceAdminError::InvalidReference);
        }
        let assignment = KeystoneRoleAssignmentRecord {
            id: uuid::Uuid::new_v4().to_string(),
            user_id: request.principal_id.clone(),
            project_id: request.project_id.clone(),
            role_id: request.role_id.clone(),
            created_at: now_rfc3339(),
        };
        let operation_id = uuid::Uuid::now_v7().to_string();
        let response = json(&MembershipAssignedView {
            operation_id: operation_id.clone(),
            assignment: o3k_native_api::governance::AssignmentView {
                id: assignment.id.clone(),
                principal_id: assignment.user_id.clone(),
                project_id: assignment.project_id.clone(),
                role_id: assignment.role_id.clone(),
                created_at: assignment.created_at.clone(),
            },
        })?;
        let audit = Self::audit(
            auth,
            "ManageAssignment",
            &assignment.id,
            &operation_id,
            &format!("role={}", request.role_id),
        );
        let pin = Self::pin(
            &request.request_id,
            "ManageAssignment",
            body,
            &operation_id,
            &response,
        );
        match self
            .store
            .create_governance_assignment_with_audit(&assignment, &audit, &pin)
            .await
            .map_err(map_store)?
        {
            CreateAssignmentOutcome::Created(_) => {
                self.reload_identity().await?;
                Ok(response)
            }
            CreateAssignmentOutcome::Existing(existing) => {
                // No authority changed: pin THIS request identity to the
                // canonical row so an equivalent retry returns it verbatim.
                let corrected = json(&MembershipAssignedView {
                    operation_id: operation_id.clone(),
                    assignment: o3k_native_api::governance::AssignmentView {
                        id: existing.id.clone(),
                        principal_id: existing.user_id.clone(),
                        project_id: existing.project_id.clone(),
                        role_id: existing.role_id.clone(),
                        created_at: existing.created_at.clone(),
                    },
                })?;
                let pin = Self::pin(
                    &request.request_id,
                    "ManageAssignment",
                    body,
                    &operation_id,
                    &corrected,
                );
                match self.store.insert_governance_request(&pin).await {
                    Ok(true) => Ok(corrected),
                    Ok(false) | Err(StoreError::IdempotencyConflict) => {
                        self.raced_replay(&request.request_id).await
                    }
                    Err(other) => Err(map_store(other)),
                }
            }
        }
    }

    async fn remove_membership(
        &self,
        auth: &AuthContext,
        request: &o3k_native_api::governance_admin::MembershipRemoveRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError> {
        if let Some(response) = self.replay(&request.request_id, body).await? {
            return Ok(response);
        }
        let existing = self
            .store
            .get_governance_assignment_by_triple(
                &request.principal_id,
                &request.project_id,
                &request.role_id,
            )
            .await
            .map_err(map_store)?
            .ok_or(GovernanceAdminError::NotFound)?;
        let operation_id = uuid::Uuid::now_v7().to_string();
        let response = json(&MembershipRemovedView {
            operation_id: operation_id.clone(),
            principal_id: existing.user_id.clone(),
            project_id: existing.project_id.clone(),
            role_id: existing.role_id.clone(),
            removed: true,
        })?;
        let owner_scope = OwnershipScope::project(
            ScopeId::new_unchecked(existing.project_id.clone()),
            None,
            None,
        );
        let event = AuditEvent::from_auth(
            auth,
            ServiceNamespace::new_unchecked(SERVICE.to_owned()),
            ActionId::new_unchecked(SERVICE, "ManageAssignment"),
            AuditOutcome::Succeeded,
        )
        .with_resource(
            ResourceType::new_unchecked(SERVICE, RESOURCE),
            Some(ResourceId::new_unchecked(existing.id.clone())),
            Some(owner_scope),
        )
        .with_operation(
            uuid::Uuid::parse_str(&operation_id).unwrap_or_else(|_| uuid::Uuid::now_v7()),
        )
        .with_reason(format!("role={}", existing.role_id));
        let audit = o3k_store::AuditEventRecord::from_kernel_event(&event);
        let pin = Self::pin(
            &request.request_id,
            "ManageAssignment",
            body,
            &operation_id,
            &response,
        );
        if !self
            .store
            .delete_governance_assignment_with_audit(&existing.id, &audit, &pin)
            .await
            .map_err(map_store)?
        {
            return Err(GovernanceAdminError::NotFound);
        }
        self.reload_identity().await?;
        Ok(response)
    }
}
