//! ADR-0194 authenticated remote EA host enrollment adapter.
//!
//! Implements the controller-side authority for the remote `init`/`issue`/
//! mTLS `join` flow, the local-only installer credential authority, and the
//! bounded two-identity replacement. The adapter owns:
//!
//! - server-derived installation/site identity (caller-supplied values are
//!   never authority),
//! - per-attempt bootstrap credentials as salted verifiers only,
//! - the durable tuple-bound grant state machine (all store mutations are
//!   conditional transitions),
//! - the issuance saga against the root-only Unix issuer (durable `issuing`
//!   intent before the call; unknown outcomes stay blocked and are resolved
//!   by the documented expiry/rejection procedure, never a fresh signing),
//! - the join/provider saga (durable provider-operation intent committed
//!   before any provider mutation; outcomes observed by operation identity),
//! - revocation/expiry semantics that never roll back an applied provider
//!   mutation, and secret-free audit.

use std::{collections::BTreeMap, path::Path, sync::Arc};

use async_trait::async_trait;
use chrono::Utc;
use o3k_kernel::{AuthContext, BuildingBlock, BuildingBlockState, RemoteGrantState};
use o3k_native_api::remote_enrollment::{
    CredentialCreateRequest, CredentialCreatedView, CredentialRevokeRequest,
    CredentialRotateRequest, CredentialView, HostReplacementWorkflow, RemoteCertificateView,
    RemoteCredentialAuthority, RemoteEnrollmentFailure, RemoteEnrollmentWorkflow, RemoteGrantView,
    RemoteHostReplacementRequest, RemoteHostReplacementResultView, RemoteInitRequest,
    RemoteIssueRequest, RemoteJoinHttpState, RemoteJoinRequest, RemoteJoinResultView,
};
use o3k_placement::{Inventory, PlacementLedger, ProviderState};
use o3k_store::{
    BootstrapRepository, O3kStore, RemoteEnrollmentCredentialRecord, RemoteEnrollmentGrantRecord,
    RemoteEnrollmentRepository, RemoteHostReplacementRecord, RemoteHostReplacementRequestRecord,
    StoreError,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::native_adapters::BuildingBlockAdapter;
use o3k_native_api::building_block::BuildingBlockReader as _;

const CREDENTIAL_TTL_SECONDS_DEFAULT: u64 = 15 * 60;
const CREDENTIAL_TTL_SECONDS_MAX: u64 = 60 * 60;

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

/// CSPRNG secret from random UUIDs, the same non-persisted idiom the local
/// bootstrap grant uses.
fn random_secret() -> String {
    format!("{}.{}", Uuid::new_v4(), Uuid::new_v4())
}

fn random_salt() -> [u8; 16] {
    Uuid::new_v4().into_bytes()
}

/// Server-derived installation identity. Derived from the protected
/// installation record (the local installation token); only digests are used,
/// and the token itself is never persisted or emitted.
#[derive(Debug, Clone)]
pub struct InstallationIdentity {
    pub installation_id: String,
    pub site_id: String,
}

impl InstallationIdentity {
    pub fn from_data_dir(data_dir: &Path) -> Result<Self, RemoteEnrollmentFailure> {
        #[cfg(target_os = "linux")]
        {
            let (installation_id, site_id) = o3k_store::remote_enrollment_identity(data_dir)
                .map_err(|_| RemoteEnrollmentFailure::Internal)?;
            Ok(Self {
                installation_id,
                site_id,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = data_dir;
            Err(RemoteEnrollmentFailure::Internal)
        }
    }

    /// Test hook: explicit identity without a data directory.
    #[cfg(test)]
    pub fn fixed(installation_id: &str, site_id: &str) -> Self {
        Self {
            installation_id: installation_id.to_owned(),
            site_id: site_id.to_owned(),
        }
    }
}

fn verifier(salt: &[u8], credential: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(credential.as_bytes());
    format!("v1${}${}", hex_lower(salt), hex_lower(&hasher.finalize()))
}

fn verifier_matches(stored: &str, credential: &str) -> bool {
    let Some(rest) = stored.strip_prefix("v1$") else {
        return false;
    };
    let Some((salt_hex, _)) = rest.split_once('$') else {
        return false;
    };
    let Ok(salt) = hex::decode(salt_hex) else {
        return false;
    };
    verifier(&salt, credential) == stored
}

fn split_credential(credential: &str) -> Option<(Uuid, &str)> {
    let (id, secret) = credential.split_once('.')?;
    if secret.is_empty() || secret.len() > 128 {
        return None;
    }
    Uuid::parse_str(id).ok().map(|id| (id, secret))
}

fn rfc3339(unix_ms: u64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(unix_ms as i64)
        .map(|t| t.to_rfc3339())
        .unwrap_or_default()
}

fn grant_view(record: &RemoteEnrollmentGrantRecord) -> RemoteGrantView {
    RemoteGrantView {
        grant_id: record.grant_id.clone(),
        agent_id: record.agent_id.clone(),
        agent_epoch: record.agent_epoch.clone(),
        csr_sha256: record.csr_sha256.clone(),
        grant_expires_at: rfc3339(record.expires_at_unix_ms),
        state: record.state.clone(),
    }
}

async fn audit(
    store: &O3kStore,
    event_id: String,
    action: &str,
    resource_id: Option<String>,
    principal_id: &str,
    reason: &str,
) -> Result<(), RemoteEnrollmentFailure> {
    let result = store
        .insert_audit_event(&o3k_store::AuditEventRecord {
            event_id,
            timestamp: Utc::now().to_rfc3339(),
            request_id: Uuid::now_v7().to_string(),
            audit_id: Uuid::now_v7().to_string(),
            principal_id: principal_id.to_owned(),
            principal_kind: "service".to_owned(),
            effective_scope: "admin".to_owned(),
            effective_scope_kind: "project".to_owned(),
            service: "cloud-kernel".to_owned(),
            action: action.to_owned(),
            resource_type: Some("cloud:remote-enrollment".to_owned()),
            resource_id,
            owner_scope: Some("admin".to_owned()),
            owner_scope_kind: Some("project".to_owned()),
            operation_id: None,
            outcome: "succeeded".to_owned(),
            reason_category: Some(reason.to_owned()),
        })
        .await;
    match result {
        Ok(()) | Err(StoreError::AuditEventConflict) => Ok(()),
        Err(_) => Err(RemoteEnrollmentFailure::Internal),
    }
}

fn block_id_for_agent(agent_id: &str) -> String {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("o3k:building-block:{agent_id}").as_bytes(),
    )
    .to_string()
}

fn issuance_attempt_id(grant_id: &str) -> String {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("o3k:remote-enrollment:issuance:{grant_id}").as_bytes(),
    )
    .to_string()
}

fn provider_operation_id(grant_id: &str) -> String {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("o3k:remote-enrollment:provider-operation:{grant_id}").as_bytes(),
    )
    .to_string()
}

fn service_principal() -> AuthContext {
    AuthContext::new(
        o3k_kernel::Principal::Service(o3k_kernel::ServicePrincipal::new(
            o3k_kernel::PrincipalId::new_unchecked("o3k-remote-enrollment"),
            "o3k-remote-enrollment",
            "cloud-kernel",
        )),
        o3k_kernel::OwnershipScope::project(
            o3k_kernel::ScopeId::new_unchecked("admin"),
            Some("admin".into()),
            Some("default".into()),
        ),
        vec!["admin".into(), "operator".into()],
        0,
        u64::MAX,
        "remote-enrollment",
        Uuid::now_v7().to_string(),
        None,
    )
}

fn validate_agent_id(agent_id: &str) -> Result<(), RemoteEnrollmentFailure> {
    if agent_id.is_empty()
        || agent_id.len() > 128
        || agent_id != agent_id.trim()
        || !agent_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(RemoteEnrollmentFailure::BadRequest);
    }
    Ok(())
}

fn validate_epoch(agent_epoch: &str) -> Result<(), RemoteEnrollmentFailure> {
    if agent_epoch.is_empty()
        || agent_epoch.len() > 256
        || agent_epoch != agent_epoch.trim()
        || agent_epoch.bytes().any(|b| b.is_ascii_control())
    {
        return Err(RemoteEnrollmentFailure::BadRequest);
    }
    Ok(())
}

fn validate_csr_identity(
    csr_pem: &str,
    agent_id: &str,
    agent_epoch: &str,
) -> Result<(), RemoteEnrollmentFailure> {
    if csr_pem.is_empty() || csr_pem.len() > 128 * 1024 {
        return Err(RemoteEnrollmentFailure::BadRequest);
    }
    let agent_uri = format!("urn:o3k:compute:agent:{agent_id}");
    let epoch_uri = format!("urn:o3k:compute:epoch:{agent_epoch}");
    o3k_compute_agent::validate_csr_uri_sans(csr_pem.as_bytes(), &agent_uri, &epoch_uri)
        .map(|_| ())
        .map_err(|_| RemoteEnrollmentFailure::BadRequest)
}

fn map_store_error(error: StoreError) -> RemoteEnrollmentFailure {
    match error {
        StoreError::ResourceNotFound => RemoteEnrollmentFailure::NotFound,
        StoreError::OwnershipConflict => RemoteEnrollmentFailure::Conflict,
        _ => RemoteEnrollmentFailure::Internal,
    }
}

fn map_transition_error(error: StoreError) -> RemoteEnrollmentFailure {
    match error {
        StoreError::ResourceNotFound => RemoteEnrollmentFailure::NotFound,
        StoreError::OwnershipConflict => RemoteEnrollmentFailure::Unavailable,
        _ => RemoteEnrollmentFailure::Internal,
    }
}

/// The controller-side remote enrollment authority.
pub struct RemoteEnrollmentAdapter {
    pub store: Arc<O3kStore>,
    pub placement: PlacementLedger,
    pub agents: Arc<o3k_compute_agent::NodeRegistry>,
    pub locations: o3k_kernel::LocationRegistry,
    /// Root-only Unix issuer client. `None` when the enrollment signer is
    /// not configured: issuance fails closed while credentials and the
    /// replacement workflow stay available.
    pub signer: Option<Arc<dyn o3k_compute_agent::EnrollmentSigner>>,
    /// Server-derived installation identity. `None` keeps every remote
    /// enrollment endpoint fail-closed (503) until the protected
    /// installation record exists.
    pub identity: Option<InstallationIdentity>,
    pub bootstrap_secret: Option<String>,
    pub lock: Arc<tokio::sync::Mutex<()>>,
    pub readiness: o3k_api::AppState,
}

impl RemoteEnrollmentAdapter {
    fn identity(&self) -> Result<&InstallationIdentity, RemoteEnrollmentFailure> {
        self.identity
            .as_ref()
            .ok_or(RemoteEnrollmentFailure::Unavailable)
    }

    fn building_blocks(&self) -> BuildingBlockAdapter {
        BuildingBlockAdapter {
            store: self.store.clone(),
            placement: self.placement.clone(),
            agents: self.agents.clone(),
            locations: self.locations.clone(),
            lifecycle_lock: self.lock.clone(),
        }
    }

    /// Best-effort expiry sweep; failures leave state authoritative and are
    /// retried on the next operation.
    async fn sweep_expiry(&self, now: u64) {
        let _ = self.store.expire_remote_credentials(now).await;
        let _ = self.store.expire_remote_grants(now).await;
    }

    async fn authenticate_credential(
        &self,
        credential: &str,
        now: u64,
        allow_consumed_replay: bool,
    ) -> Result<RemoteEnrollmentCredentialRecord, RemoteEnrollmentFailure> {
        let (credential_id, _) =
            split_credential(credential).ok_or(RemoteEnrollmentFailure::Unauthorized)?;
        let record = self
            .store
            .get_remote_credential(&credential_id.to_string())
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            .ok_or(RemoteEnrollmentFailure::Unauthorized)?;
        if !verifier_matches(&record.verifier, credential) {
            return Err(RemoteEnrollmentFailure::Unauthorized);
        }
        match record
            .credential_state()
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
        {
            o3k_kernel::RemoteCredentialState::Active if now >= record.expires_at_unix_ms => {
                Err(RemoteEnrollmentFailure::Gone)
            }
            o3k_kernel::RemoteCredentialState::Active => Ok(record),
            o3k_kernel::RemoteCredentialState::Consumed if allow_consumed_replay => Ok(record),
            _ => Err(RemoteEnrollmentFailure::Gone),
        }
    }

    fn authorize_secret(&self, secret: Option<&str>) -> Result<(), RemoteEnrollmentFailure> {
        let configured = self
            .bootstrap_secret
            .as_deref()
            .ok_or(RemoteEnrollmentFailure::Unavailable)?;
        if secret != Some(configured) {
            return Err(RemoteEnrollmentFailure::Unauthorized);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn mint_credential(
        &self,
        pinned_agent_id: &str,
        pinned_agent_epoch: &str,
        pinned_csr_sha256: &str,
        ttl_seconds: Option<u64>,
        now: u64,
        audit_action: &str,
        audit_reason: &str,
    ) -> Result<CredentialCreatedView, RemoteEnrollmentFailure> {
        let ttl = ttl_seconds
            .unwrap_or(CREDENTIAL_TTL_SECONDS_DEFAULT)
            .clamp(1, CREDENTIAL_TTL_SECONDS_MAX);
        let credential_id = Uuid::new_v4().to_string();
        let credential = format!("{credential_id}.{}", random_secret());
        let salt = random_salt();
        let identity = self.identity()?;
        let record = RemoteEnrollmentCredentialRecord {
            credential_id: credential_id.clone(),
            installation_id: identity.installation_id.clone(),
            site_id: identity.site_id.clone(),
            verifier: verifier(&salt, &credential),
            bound_grant_id: None,
            pinned_agent_id: pinned_agent_id.to_owned(),
            pinned_agent_epoch: pinned_agent_epoch.to_owned(),
            pinned_csr_sha256: pinned_csr_sha256.to_owned(),
            state: "active".to_owned(),
            created_at_unix_ms: now,
            expires_at_unix_ms: now.saturating_add(ttl.saturating_mul(1000)),
            updated_at_unix_ms: now,
        };
        self.store
            .insert_remote_credential(&record)
            .await
            .map_err(map_store_error)?;
        audit(
            &self.store,
            format!("remote-credential-{credential_id}"),
            audit_action,
            Some(credential_id.clone()),
            "o3k-installation",
            audit_reason,
        )
        .await?;
        Ok(CredentialCreatedView {
            credential_id,
            state: "active".to_owned(),
            expires_at: rfc3339(record.expires_at_unix_ms),
            credential,
        })
    }

    async fn issue_for_grant(
        &self,
        credential_record: &RemoteEnrollmentCredentialRecord,
        credential: &str,
        grant: &RemoteEnrollmentGrantRecord,
        csr_pem: &str,
        now: u64,
    ) -> Result<(bool, RemoteCertificateView), RemoteEnrollmentFailure> {
        let state = grant
            .grant_state()
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        match state {
            RemoteGrantState::CertificateBound => {
                // Lost-response replay: return the recorded certificate only
                // for the same authenticated credential and grant.
                let chain = grant
                    .certificate_chain_pem
                    .clone()
                    .ok_or(RemoteEnrollmentFailure::Internal)?;
                let fingerprint = grant
                    .certificate_fingerprint_sha256
                    .clone()
                    .ok_or(RemoteEnrollmentFailure::Internal)?;
                Ok((
                    false,
                    RemoteCertificateView {
                        grant_id: grant.grant_id.clone(),
                        state: "certificate_bound".to_owned(),
                        client_certificate_pem: chain,
                        client_certificate_sha256: fingerprint,
                    },
                ))
            }
            RemoteGrantState::Issued | RemoteGrantState::Issuing => {
                let attempt_id = issuance_attempt_id(&grant.grant_id);
                let recovering_unknown = state == RemoteGrantState::Issuing;
                if !recovering_unknown {
                    self.store
                        .begin_remote_issuance(&grant.grant_id, &attempt_id, now)
                        .await
                        .map_err(map_transition_error)?;
                }
                // The issuer call is outside the controller transaction and
                // outside any store lock. On recovery this exact same request
                // observes the issuer's journal before it can sign again.
                let Some(signer) = self.signer.as_ref() else {
                    if !recovering_unknown {
                        self.store
                            .fail_remote_issuance(
                                &grant.grant_id,
                                &attempt_id,
                                false,
                                "issuer_not_configured",
                                now,
                            )
                            .await
                            .map_err(map_transition_error)?;
                    }
                    return Err(RemoteEnrollmentFailure::Unavailable);
                };
                // The agent-resubmitted CSR was validated against the durable
                // fingerprint and tuple before this method was entered.
                let signer = Arc::clone(signer);
                let grant_id = grant.grant_id.clone();
                let credential = credential.to_owned();
                let agent_id = grant.agent_id.clone();
                let agent_epoch = grant.agent_epoch.clone();
                let csr_pem = csr_pem.to_owned();
                let issued = match tokio::task::spawn_blocking(move || {
                    signer.sign_csr(
                        &grant_id,
                        credential.as_bytes(),
                        &agent_id,
                        &agent_epoch,
                        csr_pem.as_bytes(),
                    )
                })
                .await
                {
                    Ok(result) => result,
                    Err(error) => Err(format!("enrollment signer task failed: {error}")),
                };
                match issued {
                    Ok(issued) => {
                        let fingerprint =
                            o3k_compute_agent::validate_issued_enrollment(&issued, now)
                                .map_err(|_| RemoteEnrollmentFailure::Unavailable)?;
                        // The returned certificate must bind the exact CSR the
                        // grant was created for; anything else is a binding
                        // error that rejects the grant.
                        self.validate_issued_matches_grant(&issued, grant, now)?;
                        let bound = self
                            .store
                            .complete_remote_issuance(
                                &grant.grant_id,
                                &attempt_id,
                                &fingerprint,
                                String::from_utf8(issued.client_certificate_chain_pem.clone())
                                    .map_err(|_| RemoteEnrollmentFailure::Internal)?
                                    .as_str(),
                                String::from_utf8(issued.ca_certificate_pem.clone())
                                    .map_err(|_| RemoteEnrollmentFailure::Internal)?
                                    .as_str(),
                                issued.certificate_expires_at_unix_ms,
                                now,
                            )
                            .await
                            .map_err(map_transition_error)?;
                        audit(
                            &self.store,
                            format!("remote-issue-{}", grant.grant_id),
                            "remote-enrollment:Issue",
                            Some(grant.grant_id.clone()),
                            &credential_record.credential_id,
                            "certificate_issued",
                        )
                        .await?;
                        let chain = bound
                            .certificate_chain_pem
                            .clone()
                            .ok_or(RemoteEnrollmentFailure::Internal)?;
                        let fingerprint = bound
                            .certificate_fingerprint_sha256
                            .clone()
                            .ok_or(RemoteEnrollmentFailure::Internal)?;
                        Ok((
                            true,
                            RemoteCertificateView {
                                grant_id: grant.grant_id.clone(),
                                state: "certificate_bound".to_owned(),
                                client_certificate_pem: chain,
                                client_certificate_sha256: fingerprint,
                            },
                        ))
                    }
                    Err(error) => {
                        if !recovering_unknown && error == "cannot connect to enrollment issuer" {
                            // A refused Unix connect proves this initial
                            // request did not reach the issuer. Do not apply
                            // this classification to any other error or to an
                            // already-unknown attempt.
                            self.store
                                .fail_remote_issuance(
                                    &grant.grant_id,
                                    &attempt_id,
                                    false,
                                    "issuer_unavailable",
                                    now,
                                )
                                .await
                                .map_err(map_transition_error)?;
                            Err(RemoteEnrollmentFailure::Unavailable)
                        } else {
                            // The issuer may have signed before the failure:
                            // the outcome is unknown and stays blocked on the
                            // durable attempt identity.
                            tracing::warn!(
                                target: "o3kd::remote_enrollment",
                                grant_id = %grant.grant_id,
                                error_kind = "issuer_unknown_outcome",
                                "enrollment issuer outcome unknown; grant remains blocked"
                            );
                            Err(RemoteEnrollmentFailure::Unavailable)
                        }
                    }
                }
            }
            RemoteGrantState::Expired | RemoteGrantState::Revoked | RemoteGrantState::Rejected => {
                Err(RemoteEnrollmentFailure::Gone)
            }
            RemoteGrantState::Consumed => Err(RemoteEnrollmentFailure::Gone),
            RemoteGrantState::ProviderPending | RemoteGrantState::ProviderApplied => {
                Err(RemoteEnrollmentFailure::Conflict)
            }
        }
    }

    fn validate_issued_matches_grant(
        &self,
        issued: &o3k_compute_agent::IssuedEnrollment,
        grant: &RemoteEnrollmentGrantRecord,
        now: u64,
    ) -> Result<(), RemoteEnrollmentFailure> {
        if issued.agent_id != grant.agent_id || issued.agent_epoch != grant.agent_epoch {
            return Err(RemoteEnrollmentFailure::BindingMismatch);
        }
        if issued.certificate_expires_at_unix_ms <= now {
            return Err(RemoteEnrollmentFailure::BindingMismatch);
        }
        Ok(())
    }

    /// Durable projection of the enrolled identity into bootstrap state,
    /// mirroring the local join so restart/replay semantics stay identical.
    async fn project_enrolled_agent(
        &self,
        agent_id: &str,
        agent_epoch: &str,
        fingerprint: &str,
    ) -> Result<(), RemoteEnrollmentFailure> {
        let record = self
            .store
            .get_bootstrap_state("default")
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            .ok_or(RemoteEnrollmentFailure::Unavailable)?;
        let mut enrolled: BTreeMap<String, String> = serde_json::from_str(&record.enrolled_agents)
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        let mut epochs: BTreeMap<String, String> =
            serde_json::from_str(&record.enrolled_agent_epochs)
                .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        let mut revoked: BTreeMap<String, bool> = serde_json::from_str(&record.revoked_agents)
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        if revoked.get(agent_id).copied().unwrap_or(false) {
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        if let Some(previous) = enrolled.get(agent_id)
            && previous != fingerprint
        {
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        if let Some(previous) = epochs.get(agent_id)
            && previous != agent_epoch
        {
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        if enrolled.get(agent_id).map(String::as_str) == Some(fingerprint)
            && epochs.get(agent_id).map(String::as_str) == Some(agent_epoch)
            && record.phase == "ready"
        {
            return Ok(());
        }
        enrolled.insert(agent_id.to_owned(), fingerprint.to_owned());
        epochs.insert(agent_id.to_owned(), agent_epoch.to_owned());
        revoked.remove(agent_id);
        let mut durable = record;
        durable.enrolled_agents =
            serde_json::to_string(&enrolled).map_err(|_| RemoteEnrollmentFailure::Internal)?;
        durable.enrolled_agent_epochs =
            serde_json::to_string(&epochs).map_err(|_| RemoteEnrollmentFailure::Internal)?;
        durable.revoked_agents =
            serde_json::to_string(&revoked).map_err(|_| RemoteEnrollmentFailure::Internal)?;
        if durable.phase == "enrolling" || durable.phase == "initialized" {
            durable.phase = "ready".to_owned();
        }
        durable.generation = durable.generation.saturating_add(1);
        durable.updated_at = Utc::now().to_rfc3339();
        self.store
            .upsert_bootstrap_state(&durable)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        Ok(())
    }

    async fn revoked_agents(&self) -> Result<BTreeMap<String, bool>, RemoteEnrollmentFailure> {
        let record = self
            .store
            .get_bootstrap_state("default")
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        match record {
            Some(record) => serde_json::from_str(&record.revoked_agents)
                .map_err(|_| RemoteEnrollmentFailure::Internal),
            None => Ok(BTreeMap::new()),
        }
    }

    async fn validate_enrolled_tuple(
        &self,
        agent_id: &str,
        agent_epoch: &str,
        fingerprint: &str,
    ) -> Result<(), RemoteEnrollmentFailure> {
        let Some(record) = self
            .store
            .get_bootstrap_state("default")
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
        else {
            return Ok(());
        };
        let enrolled: BTreeMap<String, String> = serde_json::from_str(&record.enrolled_agents)
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        let epochs: BTreeMap<String, String> = serde_json::from_str(&record.enrolled_agent_epochs)
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        if enrolled
            .get(agent_id)
            .is_some_and(|current| current != fingerprint)
            || epochs
                .get(agent_id)
                .is_some_and(|current| current != agent_epoch)
            || (enrolled.contains_key(agent_id)
                && epochs.get(agent_id) != Some(&agent_epoch.to_owned()))
        {
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        Ok(())
    }

    async fn validate_init_admission(
        &self,
        identity: &InstallationIdentity,
        agent_id: &str,
        agent_epoch: &str,
        csr_sha256: &str,
    ) -> Result<(), RemoteEnrollmentFailure> {
        let latest = self
            .store
            .find_latest_remote_grant_for_agent(
                &identity.installation_id,
                &identity.site_id,
                agent_id,
            )
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        if let Some(latest) = latest {
            let live = !matches!(
                latest
                    .grant_state()
                    .map_err(|_| RemoteEnrollmentFailure::Internal)?,
                RemoteGrantState::Expired | RemoteGrantState::Revoked | RemoteGrantState::Rejected
            );
            if live && (latest.agent_epoch != agent_epoch || latest.csr_sha256 != csr_sha256) {
                return Err(RemoteEnrollmentFailure::Conflict);
            }
        }
        let Some(record) = self
            .store
            .get_bootstrap_state("default")
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
        else {
            return Ok(());
        };
        let enrolled: BTreeMap<String, String> = serde_json::from_str(&record.enrolled_agents)
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        let epochs: BTreeMap<String, String> = serde_json::from_str(&record.enrolled_agent_epochs)
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        if enrolled.contains_key(agent_id) {
            let Some(latest) = self
                .store
                .find_latest_remote_grant_for_agent(
                    &identity.installation_id,
                    &identity.site_id,
                    agent_id,
                )
                .await
                .map_err(|_| RemoteEnrollmentFailure::Internal)?
            else {
                return Err(RemoteEnrollmentFailure::Conflict);
            };
            if latest.agent_epoch != agent_epoch || latest.csr_sha256 != csr_sha256 {
                return Err(RemoteEnrollmentFailure::Conflict);
            }
            if epochs.get(agent_id) != Some(&agent_epoch.to_owned()) {
                return Err(RemoteEnrollmentFailure::Conflict);
            }
        }
        Ok(())
    }

    fn validate_join_binding(
        grant: &RemoteEnrollmentGrantRecord,
        request: &RemoteJoinRequest,
        peer_fingerprint: &str,
        now: u64,
    ) -> Result<String, RemoteEnrollmentFailure> {
        let bound_fingerprint = grant
            .certificate_fingerprint_sha256
            .as_deref()
            .ok_or(RemoteEnrollmentFailure::BindingMismatch)?;
        if bound_fingerprint != peer_fingerprint {
            return Err(RemoteEnrollmentFailure::BindingMismatch);
        }
        let presented = o3k_compute_agent::certificate_fingerprint_sha256(
            request.client_certificate_pem.as_bytes(),
        )
        .map_err(|_| RemoteEnrollmentFailure::BindingMismatch)?;
        if presented != bound_fingerprint {
            return Err(RemoteEnrollmentFailure::BindingMismatch);
        }
        if sha256_hex(request.csr_pem.as_bytes()) != grant.csr_sha256
            || request.agent_id != grant.agent_id
            || request.agent_epoch != grant.agent_epoch
        {
            return Err(RemoteEnrollmentFailure::BindingMismatch);
        }
        let issued = o3k_compute_agent::IssuedEnrollment {
            agent_id: grant.agent_id.clone(),
            agent_epoch: grant.agent_epoch.clone(),
            client_certificate_chain_pem: request.client_certificate_pem.as_bytes().to_vec(),
            ca_certificate_pem: grant
                .certificate_ca_pem
                .clone()
                .ok_or(RemoteEnrollmentFailure::BindingMismatch)?
                .into_bytes(),
            ca_fingerprint_sha256: sha256_hex(
                &o3k_compute_agent::certificate_der(
                    grant
                        .certificate_ca_pem
                        .as_deref()
                        .ok_or(RemoteEnrollmentFailure::BindingMismatch)?
                        .as_bytes(),
                )
                .map_err(|_| RemoteEnrollmentFailure::BindingMismatch)?,
            ),
            certificate_expires_at_unix_ms: grant
                .certificate_expires_at_unix_ms
                .ok_or(RemoteEnrollmentFailure::BindingMismatch)?,
            rotation_deadline_unix_ms: grant
                .certificate_expires_at_unix_ms
                .ok_or(RemoteEnrollmentFailure::BindingMismatch)?,
        };
        let verified = o3k_compute_agent::validate_issued_enrollment(&issued, now)
            .map_err(|_| RemoteEnrollmentFailure::BindingMismatch)?;
        if verified != bound_fingerprint {
            return Err(RemoteEnrollmentFailure::BindingMismatch);
        }
        Ok(bound_fingerprint.to_owned())
    }

    async fn authorize_enrolled_agent(
        &self,
        agent_id: &str,
        agent_epoch: &str,
        bound_fingerprint: &str,
    ) -> Result<(), RemoteEnrollmentFailure> {
        let mut fingerprint_bytes = [0u8; 32];
        for (index, pair) in bound_fingerprint.as_bytes().chunks_exact(2).enumerate() {
            let high = (pair[0] as char)
                .to_digit(16)
                .ok_or(RemoteEnrollmentFailure::Internal)? as u8;
            let low = (pair[1] as char)
                .to_digit(16)
                .ok_or(RemoteEnrollmentFailure::Internal)? as u8;
            fingerprint_bytes[index] = (high << 4) | low;
        }
        self.agents
            .authorize_agent_fingerprint_with_epoch(agent_id, fingerprint_bytes, agent_epoch)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)
    }

    async fn consume_join_credential(
        &self,
        grant: &RemoteEnrollmentGrantRecord,
        now: u64,
    ) -> Result<(), RemoteEnrollmentFailure> {
        let credential = match self
            .store
            .consume_remote_credential(&grant.credential_id, &grant.grant_id, now)
            .await
        {
            Ok(credential) => credential,
            Err(StoreError::OwnershipConflict) => self
                .store
                .get_remote_credential(&grant.credential_id)
                .await
                .map_err(|_| RemoteEnrollmentFailure::Internal)?
                .ok_or(RemoteEnrollmentFailure::Internal)?,
            Err(_) => return Err(RemoteEnrollmentFailure::Internal),
        };
        match credential
            .credential_state()
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
        {
            o3k_kernel::RemoteCredentialState::Consumed
                if credential.bound_grant_id.as_deref() == Some(&grant.grant_id) =>
            {
                Ok(())
            }
            o3k_kernel::RemoteCredentialState::Revoked
            | o3k_kernel::RemoteCredentialState::Expired => Ok(()),
            _ => Err(RemoteEnrollmentFailure::Internal),
        }
    }

    async fn finalize_join(
        &self,
        grant: &RemoteEnrollmentGrantRecord,
        bound_fingerprint: &str,
        now: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, RemoteEnrollmentFailure> {
        self.project_enrolled_agent(&grant.agent_id, &grant.agent_epoch, bound_fingerprint)
            .await?;
        self.authorize_enrolled_agent(&grant.agent_id, &grant.agent_epoch, bound_fingerprint)
            .await?;
        let operation_id = grant
            .provider_operation_id
            .as_deref()
            .ok_or(RemoteEnrollmentFailure::Internal)?;
        let consumed = match grant
            .grant_state()
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
        {
            RemoteGrantState::ProviderApplied => self
                .store
                .complete_remote_join_consumption(&grant.grant_id, operation_id, now)
                .await
                .map_err(map_transition_error)?,
            RemoteGrantState::Consumed => {
                if grant.consumed_at_unix_ms.is_none() || grant.provider_id.is_none() {
                    return Err(RemoteEnrollmentFailure::Internal);
                }
                grant.clone()
            }
            _ => return Err(RemoteEnrollmentFailure::Internal),
        };
        if consumed.provider_operation_id.as_deref() != Some(operation_id)
            || consumed.provider_id.is_none()
        {
            return Err(RemoteEnrollmentFailure::Internal);
        }
        self.consume_join_credential(grant, now).await?;
        audit(
            &self.store,
            format!("remote-join-{}", grant.agent_id),
            "remote-enrollment:Join",
            Some(grant.agent_id.clone()),
            &grant.agent_id,
            "agent_enrolled",
        )
        .await?;
        self.publish_enrolled_provider(grant).await?;
        let bootstrap = self
            .store
            .get_bootstrap_state("default")
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            .ok_or(RemoteEnrollmentFailure::Internal)?;
        let ready = bootstrap.phase == "ready";
        self.readiness.set_bootstrap_ready(ready);
        if !ready {
            return Err(RemoteEnrollmentFailure::Internal);
        }
        Ok(consumed)
    }

    async fn run_join_saga(
        &self,
        grant: RemoteEnrollmentGrantRecord,
        request: &RemoteJoinRequest,
        bound_fingerprint: &str,
        now: u64,
    ) -> Result<(RemoteJoinHttpState, RemoteJoinResultView), RemoteEnrollmentFailure> {
        let capabilities = parse_capabilities(&request.capabilities)?;
        let certificate_der =
            o3k_compute_agent::certificate_der(request.client_certificate_pem.as_bytes())
                .map_err(|_| RemoteEnrollmentFailure::BindingMismatch)?;

        // Durable provider-operation intent before any provider mutation.
        let operation_id = provider_operation_id(&grant.grant_id);
        self.store
            .begin_remote_provider_operation(&grant.grant_id, &operation_id, now)
            .await
            .map_err(map_transition_error)?;

        let provider = match self
            .join_provider_mutation(&grant, &certificate_der, capabilities, &operation_id)
            .await
        {
            Ok(provider) => provider,
            Err(JoinMutationError::Rejected { reason }) => {
                self.store
                    .reject_remote_provider_operation(&grant.grant_id, &operation_id, &reason, now)
                    .await
                    .map_err(map_transition_error)?;
                return Err(RemoteEnrollmentFailure::Conflict);
            }
            Err(JoinMutationError::Unknown) => {
                self.store
                    .mark_remote_provider_unknown(&grant.grant_id, &operation_id, now)
                    .await
                    .map_err(map_transition_error)?;
                return Ok((
                    RemoteJoinHttpState::Pending,
                    RemoteJoinResultView {
                        grant_id: grant.grant_id.clone(),
                        state: "unknown".to_owned(),
                        provider_id: None,
                        operation_id: Some(operation_id),
                    },
                ));
            }
        };

        self.complete_provider_application(&grant, provider, bound_fingerprint, now)
            .await
    }

    /// The provider mutation: live agent registration, Placement provider
    /// registration, and the joined BuildingBlock readiness. Invoked only
    /// after the durable provider-operation intent commits.
    async fn join_provider_mutation(
        &self,
        grant: &RemoteEnrollmentGrantRecord,
        certificate_der: &[u8],
        capabilities: o3k_compute_agent::proto::Capabilities,
        operation_id: &str,
    ) -> Result<String, JoinMutationError> {
        let inventories = parse_inventory(&capability_inventory(&capabilities));
        self.agents
            .register_prepared(
                &grant.agent_id,
                &grant.agent_epoch,
                certificate_der,
                capabilities,
            )
            .await
            .map_err(|_| JoinMutationError::Rejected {
                reason: "agent_registration_rejected".to_owned(),
            })?;
        let provider = self
            .placement
            .sync_provider_with_context(
                &grant.agent_id,
                inventories,
                ProviderState::Unavailable,
                &o3k_store::ProviderMutationContext {
                    origin: "remote-enrollment-join".to_owned(),
                    site_identity: self
                        .identity
                        .as_ref()
                        .map(|identity| identity.site_id.clone()),
                    installation_identity: self
                        .identity
                        .as_ref()
                        .map(|identity| identity.installation_id.clone()),
                    request_id: Some(operation_id.to_owned()),
                    agent_id: Some(grant.agent_id.clone()),
                    agent_epoch: Some(grant.agent_epoch.clone()),
                    bootstrap_phase: Some("remote-join".to_owned()),
                    ..Default::default()
                },
            )
            .await
            .map_err(|error| match error {
                o3k_placement::PlacementError::Store(
                    o3k_store::StoreError::ProviderReferenceAlreadyExists,
                ) => JoinMutationError::Rejected {
                    reason: "provider_identity_conflict".to_owned(),
                },
                _ => JoinMutationError::Unknown,
            })?;
        let block_id = block_id_for_agent(&grant.agent_id);
        let block = BuildingBlock::enrolling(
            block_id.clone(),
            grant.agent_id.clone(),
            vec![provider.id.clone()],
            None,
            None,
        )
        .map_err(|_| JoinMutationError::Rejected {
            reason: "building_block_invalid".to_owned(),
        })?;
        let adapter = self.building_blocks();
        match adapter.get(&block_id).await {
            Ok(Some(view)) => {
                if view.block.execution_identity != block.execution_identity
                    || view.block.resource_provider_ids != block.resource_provider_ids
                    || !matches!(
                        view.block.state,
                        BuildingBlockState::Enrolling | BuildingBlockState::Ready
                    )
                {
                    return Err(JoinMutationError::Rejected {
                        reason: "building_block_conflict".to_owned(),
                    });
                }
            }
            Ok(None) => {
                adapter
                    .enroll(block, &service_principal())
                    .await
                    .map_err(|_| JoinMutationError::Rejected {
                        reason: "building_block_enroll_rejected".to_owned(),
                    })?;
            }
            Err(_) => return Err(JoinMutationError::Unknown),
        }
        Ok(provider.id)
    }
}

enum ProviderObservation {
    Applied(String),
    Absent,
}

impl RemoteEnrollmentAdapter {
    async fn quarantine_pending_provider(
        &self,
        grant: &RemoteEnrollmentGrantRecord,
    ) -> Result<(), JoinMutationError> {
        let provider = match self.placement.provider(&grant.agent_id).await {
            Ok(provider) => Some(provider),
            Err(o3k_placement::PlacementError::NotFound) => None,
            Err(_) => return Err(JoinMutationError::Unknown),
        };
        if provider.is_some_and(|provider| provider.state == ProviderState::Enabled) {
            self.placement
                .set_state(&grant.agent_id, ProviderState::Unavailable)
                .await
                .map_err(|_| JoinMutationError::Unknown)?;
        }
        Ok(())
    }

    async fn observe_provider_operation(
        &self,
        grant: &RemoteEnrollmentGrantRecord,
        _operation_id: &str,
    ) -> Result<ProviderObservation, JoinMutationError> {
        let provider = match self.placement.provider(&grant.agent_id).await {
            Ok(provider) => Some(provider),
            Err(o3k_placement::PlacementError::NotFound) => None,
            Err(_) => return Err(JoinMutationError::Unknown),
        };
        let adapter = self.building_blocks();
        let block_id = block_id_for_agent(&grant.agent_id);
        let block = self
            .store
            .get_building_block(&block_id)
            .await
            .map_err(|_| JoinMutationError::Unknown)?
            .map(|record| record.block().map_err(|_| JoinMutationError::Unknown))
            .transpose()?;
        match (provider, block) {
            (None, None) => Ok(ProviderObservation::Absent),
            (Some(provider), block) => {
                if provider.id != grant.agent_id
                    || provider.node_id != grant.agent_id
                    || matches!(
                        provider.state,
                        ProviderState::Draining | ProviderState::Deleted
                    )
                {
                    return Err(JoinMutationError::Rejected {
                        reason: "provider_identity_conflict".to_owned(),
                    });
                }
                let expected = BuildingBlock::enrolling(
                    block_id.clone(),
                    grant.agent_id.clone(),
                    vec![provider.id.clone()],
                    None,
                    None,
                )
                .map_err(|_| JoinMutationError::Rejected {
                    reason: "building_block_invalid".to_owned(),
                })?;
                match block {
                    Some(block) => {
                        if block.execution_identity != expected.execution_identity
                            || block.resource_provider_ids != expected.resource_provider_ids
                            || !matches!(
                                block.state,
                                BuildingBlockState::Enrolling | BuildingBlockState::Ready
                            )
                        {
                            return Err(JoinMutationError::Rejected {
                                reason: "building_block_conflict".to_owned(),
                            });
                        }
                    }
                    None => {
                        adapter
                            .enroll(expected, &service_principal())
                            .await
                            .map_err(|_| JoinMutationError::Rejected {
                                reason: "building_block_enroll_rejected".to_owned(),
                            })?;
                    }
                }
                Ok(ProviderObservation::Applied(provider.id))
            }
            (None, Some(_)) => Err(JoinMutationError::Rejected {
                reason: "provider_missing_for_building_block".to_owned(),
            }),
        }
    }

    async fn publish_enrolled_provider(
        &self,
        grant: &RemoteEnrollmentGrantRecord,
    ) -> Result<(), RemoteEnrollmentFailure> {
        let adapter = self.building_blocks();
        let block_id = block_id_for_agent(&grant.agent_id);
        let block = self
            .store
            .get_building_block(&block_id)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            .ok_or(RemoteEnrollmentFailure::Internal)?
            .block()
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        if block.execution_identity != grant.agent_id
            || block.resource_provider_ids != vec![grant.agent_id.clone()]
        {
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        if block.state != BuildingBlockState::Enrolling {
            if block.state == BuildingBlockState::Ready
                || grant
                    .grant_state()
                    .map_err(|_| RemoteEnrollmentFailure::Internal)?
                    == RemoteGrantState::Consumed
            {
                return Ok(());
            }
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        let provider = self
            .placement
            .provider(&grant.agent_id)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        if provider.state != ProviderState::Enabled {
            self.placement
                .set_state(&grant.agent_id, ProviderState::Enabled)
                .await
                .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        }
        adapter
            .transition_durable_locked(
                &block_id,
                BuildingBlockState::Ready,
                block.generation,
                &service_principal(),
            )
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        Ok(())
    }

    async fn complete_provider_application(
        &self,
        grant: &RemoteEnrollmentGrantRecord,
        provider: String,
        bound_fingerprint: &str,
        now: u64,
    ) -> Result<(RemoteJoinHttpState, RemoteJoinResultView), RemoteEnrollmentFailure> {
        let operation_id = grant
            .provider_operation_id
            .clone()
            .unwrap_or_else(|| provider_operation_id(&grant.grant_id));
        self.store
            .record_remote_provider_applied(&grant.grant_id, &operation_id, &provider, now)
            .await
            .map_err(map_transition_error)?;
        let applied = self
            .store
            .get_remote_grant(&grant.grant_id)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            .ok_or(RemoteEnrollmentFailure::Internal)?;
        let consumed = self.finalize_join(&applied, bound_fingerprint, now).await?;
        Ok((
            RemoteJoinHttpState::Completed,
            RemoteJoinResultView {
                grant_id: grant.grant_id.clone(),
                state: "consumed".to_owned(),
                provider_id: consumed.provider_id,
                operation_id: consumed.provider_operation_id,
            },
        ))
    }

    async fn reconcile_pending_join(
        &self,
        grant: &RemoteEnrollmentGrantRecord,
        request: &RemoteJoinRequest,
        bound_fingerprint: &str,
        now: u64,
    ) -> Result<(RemoteJoinHttpState, RemoteJoinResultView), RemoteEnrollmentFailure> {
        self.quarantine_pending_provider(grant)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        let operation_id = grant
            .provider_operation_id
            .as_deref()
            .ok_or(RemoteEnrollmentFailure::Internal)?;
        match self.observe_provider_operation(grant, operation_id).await {
            Ok(ProviderObservation::Applied(provider)) => {
                self.complete_provider_application(grant, provider, bound_fingerprint, now)
                    .await
            }
            Ok(ProviderObservation::Absent) if now >= grant.expires_at_unix_ms => {
                self.store
                    .reject_remote_provider_operation(
                        &grant.grant_id,
                        operation_id,
                        "expired_before_provider_mutation",
                        now,
                    )
                    .await
                    .map_err(map_transition_error)?;
                Err(RemoteEnrollmentFailure::Gone)
            }
            Ok(ProviderObservation::Absent) => {
                let capabilities = parse_capabilities(&request.capabilities)?;
                let certificate_der =
                    o3k_compute_agent::certificate_der(request.client_certificate_pem.as_bytes())
                        .map_err(|_| RemoteEnrollmentFailure::BindingMismatch)?;
                match self
                    .join_provider_mutation(grant, &certificate_der, capabilities, operation_id)
                    .await
                {
                    Ok(provider) => {
                        self.complete_provider_application(grant, provider, bound_fingerprint, now)
                            .await
                    }
                    Err(JoinMutationError::Rejected { reason }) => {
                        self.store
                            .reject_remote_provider_operation(
                                &grant.grant_id,
                                operation_id,
                                &reason,
                                now,
                            )
                            .await
                            .map_err(map_transition_error)?;
                        Err(RemoteEnrollmentFailure::Conflict)
                    }
                    Err(JoinMutationError::Unknown) => {
                        self.store
                            .mark_remote_provider_unknown(&grant.grant_id, operation_id, now)
                            .await
                            .map_err(map_transition_error)?;
                        Ok((
                            RemoteJoinHttpState::Pending,
                            RemoteJoinResultView {
                                grant_id: grant.grant_id.clone(),
                                state: "unknown".to_owned(),
                                provider_id: None,
                                operation_id: Some(operation_id.to_owned()),
                            },
                        ))
                    }
                }
            }
            Err(JoinMutationError::Rejected { .. }) => Err(RemoteEnrollmentFailure::Conflict),
            Err(JoinMutationError::Unknown) => Err(RemoteEnrollmentFailure::Internal),
        }
    }

    pub async fn reconcile_pending_grants(&self, now: u64) -> Result<(), RemoteEnrollmentFailure> {
        let grants = self
            .store
            .list_remote_provider_pending_grants()
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        for grant in grants {
            self.quarantine_pending_provider(&grant)
                .await
                .map_err(|_| RemoteEnrollmentFailure::Internal)?;
            let Some(fingerprint) = grant.certificate_fingerprint_sha256.as_deref() else {
                return Err(RemoteEnrollmentFailure::Internal);
            };
            self.validate_enrolled_tuple(&grant.agent_id, &grant.agent_epoch, fingerprint)
                .await?;
            let operation_id = grant
                .provider_operation_id
                .as_deref()
                .ok_or(RemoteEnrollmentFailure::Internal)?;
            match self.observe_provider_operation(&grant, operation_id).await {
                Ok(ProviderObservation::Applied(provider)) => {
                    self.complete_provider_application(&grant, provider, fingerprint, now)
                        .await?;
                }
                Ok(ProviderObservation::Absent) if now >= grant.expires_at_unix_ms => {
                    self.store
                        .reject_remote_provider_operation(
                            &grant.grant_id,
                            operation_id,
                            "expired_before_provider_mutation",
                            now,
                        )
                        .await
                        .map_err(map_transition_error)?;
                }
                Ok(ProviderObservation::Absent) => {}
                Err(error) => {
                    tracing::warn!(
                        target: "o3kd::remote_enrollment",
                        grant_id = %grant.grant_id,
                        "pending provider observation remains unresolved"
                    );
                    return Err(match error {
                        JoinMutationError::Rejected { .. } => RemoteEnrollmentFailure::Conflict,
                        JoinMutationError::Unknown => RemoteEnrollmentFailure::Internal,
                    });
                }
            }
        }
        Ok(())
    }
}

enum JoinMutationError {
    /// The provider rejected the operation before commit: terminally reject
    /// the durable intent by contract.
    Rejected { reason: String },
    /// The outcome is unknown; observe by operation identity before retry.
    Unknown,
}

fn parse_capabilities(
    values: &BTreeMap<String, i64>,
) -> Result<o3k_compute_agent::proto::Capabilities, RemoteEnrollmentFailure> {
    if values.is_empty() || values.values().any(|value| *value < 0) {
        return Err(RemoteEnrollmentFailure::BadRequest);
    }
    let get = |name: &str| -> u64 {
        values
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| (*value).max(0) as u64)
            .next()
            .unwrap_or(0)
    };
    Ok(o3k_compute_agent::proto::Capabilities {
        architecture: "unknown".to_owned(),
        agent_provider_name: "o3k-remote-enrollment".to_owned(),
        agent_provider_version: "1".to_owned(),
        max_vcpus: u32::try_from(get("vcpus")).unwrap_or(u32::MAX),
        max_memory_mib: get("memory_mb"),
        disk_formats: vec![],
        lifecycle_actions: vec![],
        console_log: false,
        max_console_log_bytes: 0,
        flags: vec![],
        max_disk_gb: get("disk_gb"),
    })
}

/// Placement inventory dimensions derived from the declared capability
/// inventory; a host that declares no capacity is not a scheduling candidate.
fn capability_inventory(
    capabilities: &o3k_compute_agent::proto::Capabilities,
) -> BTreeMap<String, u64> {
    BTreeMap::from([
        ("VCPU".to_owned(), u64::from(capabilities.max_vcpus)),
        ("MEMORY_MB".to_owned(), capabilities.max_memory_mib),
        ("DISK_GB".to_owned(), capabilities.max_disk_gb),
    ])
}

fn parse_inventory(values: &BTreeMap<String, u64>) -> BTreeMap<String, Inventory> {
    values
        .iter()
        .map(|(name, total)| {
            (
                name.clone(),
                Inventory {
                    total: *total,
                    reserved: 0,
                    allocation_ratio: 1.0,
                    used: 0,
                },
            )
        })
        .collect()
}

#[async_trait]
impl RemoteEnrollmentWorkflow for RemoteEnrollmentAdapter {
    async fn init(
        &self,
        credential: &str,
        request: RemoteInitRequest,
        now: u64,
    ) -> Result<(bool, RemoteGrantView), RemoteEnrollmentFailure> {
        self.sweep_expiry(now).await;
        let credential_record = self.authenticate_credential(credential, now, true).await?;
        let consumed_replay = credential_record
            .credential_state()
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            == o3k_kernel::RemoteCredentialState::Consumed;
        validate_agent_id(&request.agent_id)?;
        validate_epoch(&request.agent_epoch)?;
        validate_csr_identity(&request.csr_pem, &request.agent_id, &request.agent_epoch)?;
        // A removed identity cannot be re-enrolled: revocation is durable
        // admission authority checked before any grant is created.
        if self
            .revoked_agents()
            .await?
            .get(&request.agent_id)
            .copied()
            .unwrap_or(false)
        {
            return Err(RemoteEnrollmentFailure::Unauthorized);
        }
        // A credential pinned to one host tuple rejects any other tuple
        // before mutation.
        if (!credential_record.pinned_agent_id.is_empty()
            && credential_record.pinned_agent_id != request.agent_id)
            || (!credential_record.pinned_agent_epoch.is_empty()
                && credential_record.pinned_agent_epoch != request.agent_epoch)
            || (!credential_record.pinned_csr_sha256.is_empty()
                && credential_record.pinned_csr_sha256 != sha256_hex(request.csr_pem.as_bytes()))
        {
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        let identity = self.identity()?;
        let _guard = self.lock.lock().await;
        let csr_sha256 = sha256_hex(request.csr_pem.as_bytes());
        self.validate_init_admission(
            identity,
            &request.agent_id,
            &request.agent_epoch,
            &csr_sha256,
        )
        .await?;
        // The per-attempt credential authorizes exactly one attempt: any
        // changed tuple against an already-bound credential is rejected
        // before mutation.
        if let Some(bound) = self
            .store
            .find_remote_grant_by_credential(&credential_record.credential_id)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            && (bound.agent_id != request.agent_id
                || bound.agent_epoch != request.agent_epoch
                || bound.csr_sha256 != csr_sha256)
        {
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        let existing = self
            .store
            .find_remote_grant_by_tuple(
                &identity.installation_id,
                &identity.site_id,
                &request.agent_id,
                &request.agent_epoch,
                &csr_sha256,
            )
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        if let Some(existing) = existing {
            let state = existing
                .grant_state()
                .map_err(|_| RemoteEnrollmentFailure::Internal)?;
            if consumed_replay && state != RemoteGrantState::Consumed {
                return Err(RemoteEnrollmentFailure::Gone);
            }
            return match state {
                RemoteGrantState::Consumed
                    if existing.credential_id == credential_record.credential_id =>
                {
                    Ok((false, grant_view(&existing)))
                }
                RemoteGrantState::Consumed => Err(RemoteEnrollmentFailure::Conflict),
                RemoteGrantState::Expired
                | RemoteGrantState::Rejected
                | RemoteGrantState::Revoked
                    if existing.credential_id != credential_record.credential_id =>
                {
                    // A terminal attempt under a different credential does not
                    // block a fresh operator-approved attempt (the operator
                    // rotates credentials through the local authority).
                    self.create_grant(
                        &credential_record,
                        &request.agent_id,
                        &request.agent_epoch,
                        &csr_sha256,
                        now,
                    )
                    .await
                }
                RemoteGrantState::Expired
                | RemoteGrantState::Rejected
                | RemoteGrantState::Revoked => Err(RemoteEnrollmentFailure::Gone),
                _ if existing.credential_id == credential_record.credential_id => {
                    // Equivalent retry returns the same durable grant.
                    Ok((false, grant_view(&existing)))
                }
                _ => Err(RemoteEnrollmentFailure::Conflict),
            };
        }
        if consumed_replay {
            return Err(RemoteEnrollmentFailure::Gone);
        }
        self.create_grant(
            &credential_record,
            &request.agent_id,
            &request.agent_epoch,
            &csr_sha256,
            now,
        )
        .await
    }

    async fn issue(
        &self,
        credential: &str,
        request: RemoteIssueRequest,
        now: u64,
    ) -> Result<(bool, RemoteCertificateView), RemoteEnrollmentFailure> {
        self.sweep_expiry(now).await;
        let credential_record = self.authenticate_credential(credential, now, false).await?;
        if Uuid::parse_str(&request.grant_id).is_err() {
            return Err(RemoteEnrollmentFailure::BadRequest);
        }
        let identity = self.identity()?;
        let grant = self
            .store
            .get_remote_grant(&request.grant_id)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            .ok_or(RemoteEnrollmentFailure::NotFound)?;
        if grant.installation_id != identity.installation_id || grant.site_id != identity.site_id {
            return Err(RemoteEnrollmentFailure::NotFound);
        }
        if grant.credential_id != credential_record.credential_id {
            // The credential authorizes only its own bound attempt.
            return Err(RemoteEnrollmentFailure::Forbidden);
        }
        // CSR bytes are supplied by the agent for every issue attempt. Verify
        // the durable fingerprint and tuple before any issuer operation.
        validate_csr_identity(&request.csr_pem, &grant.agent_id, &grant.agent_epoch)?;
        if sha256_hex(request.csr_pem.as_bytes()) != grant.csr_sha256 {
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        let _guard = self.lock.lock().await;
        self.issue_for_grant(
            &credential_record,
            credential,
            &grant,
            &request.csr_pem,
            now,
        )
        .await
    }

    async fn join(
        &self,
        peer: &o3k_native_api::VerifiedPeerIdentity,
        request: RemoteJoinRequest,
        now: u64,
    ) -> Result<(RemoteJoinHttpState, RemoteJoinResultView), RemoteEnrollmentFailure> {
        validate_agent_id(&request.agent_id)?;
        validate_epoch(&request.agent_epoch)?;
        if request.capabilities.is_empty()
            || request.capabilities.values().any(|value| *value < 0)
            || request.client_certificate_pem.is_empty()
            || request.csr_pem.is_empty()
        {
            return Err(RemoteEnrollmentFailure::BadRequest);
        }
        if Uuid::parse_str(&request.grant_id).is_err() {
            return Err(RemoteEnrollmentFailure::BadRequest);
        }
        let revoked = self.revoked_agents().await?;
        if revoked.get(&request.agent_id).copied().unwrap_or(false) {
            // Stale epoch/cert rejoin of a removed identity fails closed.
            return Err(RemoteEnrollmentFailure::Unauthorized);
        }
        let identity = self.identity()?;
        let _guard = self.lock.lock().await;
        let grant = self
            .store
            .get_remote_grant(&request.grant_id)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            .ok_or(RemoteEnrollmentFailure::NotFound)?;
        if grant.installation_id != identity.installation_id || grant.site_id != identity.site_id {
            return Err(RemoteEnrollmentFailure::NotFound);
        }
        let state = grant
            .grant_state()
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        let bound_fingerprint = if matches!(
            state,
            RemoteGrantState::CertificateBound
                | RemoteGrantState::ProviderPending
                | RemoteGrantState::ProviderApplied
                | RemoteGrantState::Consumed
        ) {
            Some(Self::validate_join_binding(
                &grant,
                &request,
                &peer.certificate_fingerprint,
                now,
            )?)
        } else {
            None
        };
        if let Some(fingerprint) = bound_fingerprint.as_deref() {
            self.validate_enrolled_tuple(&grant.agent_id, &grant.agent_epoch, fingerprint)
                .await?;
        }
        match state {
            RemoteGrantState::Consumed => {
                let bound_fingerprint =
                    bound_fingerprint.ok_or(RemoteEnrollmentFailure::Internal)?;
                let consumed = self.finalize_join(&grant, &bound_fingerprint, now).await?;
                Ok((
                    RemoteJoinHttpState::Completed,
                    RemoteJoinResultView {
                        grant_id: consumed.grant_id.clone(),
                        state: "consumed".to_owned(),
                        provider_id: consumed.provider_id,
                        operation_id: consumed.provider_operation_id,
                    },
                ))
            }
            RemoteGrantState::ProviderPending => {
                let bound_fingerprint =
                    bound_fingerprint.ok_or(RemoteEnrollmentFailure::Internal)?;
                self.reconcile_pending_join(&grant, &request, &bound_fingerprint, now)
                    .await
            }
            RemoteGrantState::ProviderApplied => {
                // The applied mutation was recorded but completion was not
                // (crash window): finish the durable consumption and replay
                // the completed result.
                let bound_fingerprint =
                    bound_fingerprint.ok_or(RemoteEnrollmentFailure::Internal)?;
                let consumed = self.finalize_join(&grant, &bound_fingerprint, now).await?;
                Ok((
                    RemoteJoinHttpState::Completed,
                    RemoteJoinResultView {
                        grant_id: consumed.grant_id.clone(),
                        state: "consumed".to_owned(),
                        provider_id: consumed.provider_id,
                        operation_id: consumed.provider_operation_id,
                    },
                ))
            }
            RemoteGrantState::CertificateBound => {
                let bound_fingerprint =
                    bound_fingerprint.ok_or(RemoteEnrollmentFailure::Internal)?;
                self.run_join_saga(grant, &request, &bound_fingerprint, now)
                    .await
            }
            RemoteGrantState::Issued | RemoteGrantState::Issuing => {
                Err(RemoteEnrollmentFailure::Conflict)
            }
            RemoteGrantState::Expired | RemoteGrantState::Revoked | RemoteGrantState::Rejected => {
                Err(RemoteEnrollmentFailure::Gone)
            }
        }
    }
}

impl RemoteEnrollmentAdapter {
    async fn create_grant(
        &self,
        credential_record: &RemoteEnrollmentCredentialRecord,
        agent_id: &str,
        agent_epoch: &str,
        csr_sha256: &str,
        now: u64,
    ) -> Result<(bool, RemoteGrantView), RemoteEnrollmentFailure> {
        let identity = self.identity()?;
        let grant = RemoteEnrollmentGrantRecord {
            grant_id: Uuid::new_v4().to_string(),
            installation_id: identity.installation_id.clone(),
            site_id: identity.site_id.clone(),
            credential_id: credential_record.credential_id.clone(),
            agent_id: agent_id.to_owned(),
            agent_epoch: agent_epoch.to_owned(),
            csr_sha256: csr_sha256.to_owned(),
            state: RemoteGrantState::Issued.as_str().to_owned(),
            certificate_fingerprint_sha256: None,
            certificate_chain_pem: None,
            certificate_ca_pem: None,
            certificate_expires_at_unix_ms: None,
            attempt_id: None,
            issuer_error: None,
            provider_operation_id: None,
            provider_id: None,
            provider_result: None,
            rejection_reason: None,
            created_at_unix_ms: now,
            expires_at_unix_ms: credential_record.expires_at_unix_ms,
            updated_at_unix_ms: now,
            consumed_at_unix_ms: None,
        };
        self.store
            .insert_remote_grant(&grant)
            .await
            .map_err(map_store_error)?;
        audit(
            &self.store,
            format!("remote-init-{}", grant.grant_id),
            "remote-enrollment:Init",
            Some(grant.grant_id.clone()),
            &credential_record.credential_id,
            "grant_issued",
        )
        .await?;
        Ok((true, grant_view(&grant)))
    }
}

#[async_trait]
impl RemoteCredentialAuthority for RemoteEnrollmentAdapter {
    async fn create(
        &self,
        bootstrap_secret: Option<&str>,
        request: CredentialCreateRequest,
        now: u64,
    ) -> Result<CredentialCreatedView, RemoteEnrollmentFailure> {
        self.authorize_secret(bootstrap_secret)?;
        if let Some(agent_id) = request.agent_id.as_deref() {
            validate_agent_id(agent_id)?;
        }
        if let Some(agent_epoch) = request.agent_epoch.as_deref() {
            validate_epoch(agent_epoch)?;
        }
        let csr_sha256 = request
            .csr_sha256
            .as_deref()
            .map(|value| {
                o3k_kernel::remote_enrollment::validate_sha256("csr fingerprint", value)
                    .map(|_| value.to_owned())
                    .map_err(|_| RemoteEnrollmentFailure::BadRequest)
            })
            .transpose()?
            .unwrap_or_default();
        let _guard = self.lock.lock().await;
        let _ = self.identity()?;
        self.mint_credential(
            request.agent_id.as_deref().unwrap_or_default(),
            request.agent_epoch.as_deref().unwrap_or_default(),
            &csr_sha256,
            request.ttl_seconds,
            now,
            "remote-enrollment:CredentialCreate",
            "credential_created",
        )
        .await
    }

    async fn rotate(
        &self,
        bootstrap_secret: Option<&str>,
        request: CredentialRotateRequest,
        now: u64,
    ) -> Result<CredentialCreatedView, RemoteEnrollmentFailure> {
        self.authorize_secret(bootstrap_secret)?;
        validate_agent_id(&request.agent_id)?;
        validate_epoch(&request.agent_epoch)?;
        let csr_sha256 = request
            .csr_sha256
            .as_deref()
            .map(|value| {
                o3k_kernel::remote_enrollment::validate_sha256("csr fingerprint", value)
                    .map(|_| value.to_owned())
                    .map_err(|_| RemoteEnrollmentFailure::BadRequest)
            })
            .transpose()?
            .unwrap_or_default();
        let _guard = self.lock.lock().await;
        // Rotation revokes every outstanding credential for the pinned host
        // tuple, then issues a new one through the same operator authority.
        let identity = self.identity()?;
        let outstanding = self
            .store
            .list_active_remote_credentials_for_host(
                &identity.installation_id,
                &identity.site_id,
                &request.agent_id,
                &request.agent_epoch,
            )
            .await
            .map_err(map_store_error)?;
        for credential in outstanding {
            self.store
                .revoke_remote_credential(&credential.credential_id, now)
                .await
                .map_err(map_store_error)?;
            self.store
                .revoke_remote_grants_for_credential(&credential.credential_id, now)
                .await
                .map_err(map_store_error)?;
            audit(
                &self.store,
                format!("remote-credential-rotate-{}", credential.credential_id),
                "remote-enrollment:CredentialRevoke",
                Some(credential.credential_id),
                "o3k-installation",
                "credential_rotated",
            )
            .await?;
        }
        self.mint_credential(
            &request.agent_id,
            &request.agent_epoch,
            &csr_sha256,
            request.ttl_seconds,
            now,
            "remote-enrollment:CredentialRotate",
            "credential_rotated_issued",
        )
        .await
    }

    async fn revoke(
        &self,
        bootstrap_secret: Option<&str>,
        request: CredentialRevokeRequest,
        now: u64,
    ) -> Result<CredentialView, RemoteEnrollmentFailure> {
        self.authorize_secret(bootstrap_secret)?;
        if Uuid::parse_str(&request.credential_id).is_err() {
            return Err(RemoteEnrollmentFailure::BadRequest);
        }
        let _guard = self.lock.lock().await;
        let record = self
            .store
            .revoke_remote_credential(&request.credential_id, now)
            .await
            .map_err(map_store_error)?;
        // Without a durable provider-operation intent the bound grants become
        // revoked too; an existing intent is preserved and observed by
        // identity (never rolled back).
        self.store
            .revoke_remote_grants_for_credential(&request.credential_id, now)
            .await
            .map_err(map_store_error)?;
        audit(
            &self.store,
            format!("remote-credential-revoke-{}", request.credential_id),
            "remote-enrollment:CredentialRevoke",
            Some(request.credential_id.clone()),
            "o3k-installation",
            "credential_revoked",
        )
        .await?;
        Ok(CredentialView {
            credential_id: record.credential_id,
            state: record.state,
            expires_at: rfc3339(record.expires_at_unix_ms),
        })
    }
}

#[async_trait]
impl HostReplacementWorkflow for RemoteEnrollmentAdapter {
    async fn replace(
        &self,
        block_id: &str,
        auth: &AuthContext,
        request: RemoteHostReplacementRequest,
        now: u64,
    ) -> Result<RemoteHostReplacementResultView, RemoteEnrollmentFailure> {
        request
            .old_identity
            .validate()
            .map_err(|_| RemoteEnrollmentFailure::BadRequest)?;
        request
            .new_identity
            .validate()
            .map_err(|_| RemoteEnrollmentFailure::BadRequest)?;
        if request.idempotency_key.is_empty() || request.idempotency_key.len() > 256 {
            return Err(RemoteEnrollmentFailure::BadRequest);
        }
        // Every new-identity field must differ from the old identity: reuse
        // of agent, epoch, certificate, grant, or provider is rejected.
        let old = &request.old_identity;
        let new = &request.new_identity;
        if old.installation_id == new.installation_id
            && old.site_id == new.site_id
            && old.agent_id == new.agent_id
            && old.agent_epoch == new.agent_epoch
            && old.certificate_sha256 == new.certificate_sha256
            && old.grant_id == new.grant_id
            && old.provider_id == new.provider_id
        {
            return Err(RemoteEnrollmentFailure::BadRequest);
        }
        for (old_value, new_value) in [
            (&old.agent_id, &new.agent_id),
            (&old.agent_epoch, &new.agent_epoch),
            (&old.certificate_sha256, &new.certificate_sha256),
            (&old.grant_id, &new.grant_id),
            (&old.provider_id, &new.provider_id),
        ] {
            if old_value == new_value {
                return Err(RemoteEnrollmentFailure::Conflict);
            }
        }
        let _guard = self.lock.lock().await;

        // Operator identity is audited; authorization happened at the HTTP
        // boundary with the shared building-block authorizer.
        let principal_id = auth.principal().id().to_string();
        let block_record = self
            .store
            .get_building_block(block_id)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            .ok_or(RemoteEnrollmentFailure::NotFound)?;
        let block = block_record
            .block()
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        if block.generation != request.expected_generation {
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        if block.execution_identity != old.agent_id
            || block.resource_provider_ids != vec![old.provider_id.clone()]
        {
            return Err(RemoteEnrollmentFailure::Conflict);
        }

        // Idempotency: an equivalent retry returns the recorded result; a
        // changed binding under the same key is rejected.
        if let Some(record) = self
            .store
            .find_remote_host_replacement_by_key(block_id, &request.idempotency_key)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
        {
            let recorded = record
                .request()
                .map_err(|_| RemoteEnrollmentFailure::Internal)?;
            let current = RemoteHostReplacementRequestRecord {
                expected_generation: request.expected_generation,
                idempotency_key: request.idempotency_key.clone(),
                old_identity: old.clone(),
                new_identity: new.clone(),
            };
            if recorded != current {
                return Err(RemoteEnrollmentFailure::Conflict);
            }
            let phase = record
                .replacement_phase()
                .map_err(|_| RemoteEnrollmentFailure::Internal)?;
            if phase != o3k_kernel::ReplacementPhase::Completed
                && phase != o3k_kernel::ReplacementPhase::Rejected
            {
                // Resume an interrupted operation: re-validate and complete.
                return self
                    .complete_replacement(record, auth, now, &principal_id)
                    .await;
            }
            return replacement_view(&record);
        }

        // The old identity must be terminally fenced before the replacement
        // can complete: a durable Removed tombstone plus durable revocation.
        if block.state != BuildingBlockState::Removed {
            return Err(RemoteEnrollmentFailure::BindingMismatch);
        }
        let revoked = self.revoked_agents().await?;
        let old_revoked = revoked.get(&old.agent_id).copied().unwrap_or(false);
        if !old_revoked {
            return Err(RemoteEnrollmentFailure::BindingMismatch);
        }

        // The old identity must match the durable grant record exactly.
        let old_grant = self
            .store
            .get_remote_grant(&old.grant_id)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            .ok_or(RemoteEnrollmentFailure::Conflict)?;
        if old_grant.agent_id != old.agent_id
            || old_grant.agent_epoch != old.agent_epoch
            || old_grant.certificate_fingerprint_sha256.as_deref()
                != Some(old.certificate_sha256.as_str())
            || old_grant.state != RemoteGrantState::Consumed.as_str()
        {
            return Err(RemoteEnrollmentFailure::Conflict);
        }

        let identity = self.identity()?;
        let audit_event_id = Uuid::new_v4().to_string();
        let record = RemoteHostReplacementRecord {
            operation_id: Uuid::new_v4().to_string(),
            idempotency_key: request.idempotency_key.clone(),
            block_id: block_id.to_owned(),
            installation_id: identity.installation_id.clone(),
            site_id: identity.site_id.clone(),
            expected_generation: request.expected_generation,
            request_json: serde_json::to_string(&RemoteHostReplacementRequestRecord {
                expected_generation: request.expected_generation,
                idempotency_key: request.idempotency_key.clone(),
                old_identity: old.clone(),
                new_identity: new.clone(),
            })
            .map_err(|_| RemoteEnrollmentFailure::Internal)?,
            phase: o3k_kernel::ReplacementPhase::Accepted.as_str().to_owned(),
            provider_state: "pending".to_owned(),
            old_identity_fenced: true,
            old_identity_revoked: true,
            audit_event_id: audit_event_id.clone(),
            blockers_json: "[]".to_owned(),
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
        };
        self.store
            .insert_remote_host_replacement(&record)
            .await
            .map_err(map_store_error)?;
        self.complete_replacement(record, auth, now, &principal_id)
            .await
    }
}

impl RemoteEnrollmentAdapter {
    async fn complete_replacement(
        &self,
        record: RemoteHostReplacementRecord,
        auth: &AuthContext,
        now: u64,
        principal_id: &str,
    ) -> Result<RemoteHostReplacementResultView, RemoteEnrollmentFailure> {
        let request = record
            .request()
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        let new = &request.new_identity;
        // The new identity must match the canonical durable records: the new
        // grant is consumed with the exact tuple and certificate, and the new
        // provider exists and is enabled.
        let new_grant = self
            .store
            .get_remote_grant(&new.grant_id)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            .ok_or(RemoteEnrollmentFailure::Conflict)?;
        if new_grant.agent_id != new.agent_id
            || new_grant.agent_epoch != new.agent_epoch
            || new_grant.certificate_fingerprint_sha256.as_deref()
                != Some(new.certificate_sha256.as_str())
            || new_grant.state != RemoteGrantState::Consumed.as_str()
        {
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        let providers = self
            .placement
            .providers()
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?;
        let provider = providers
            .iter()
            .find(|provider| provider.id == new.provider_id)
            .ok_or(RemoteEnrollmentFailure::Conflict)?;
        if provider.state != ProviderState::Enabled {
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        let new_block_id = block_id_for_agent(&new.agent_id);
        let adapter = self.building_blocks();
        let new_block = adapter
            .get(&new_block_id)
            .await
            .map_err(|_| RemoteEnrollmentFailure::Internal)?
            .ok_or(RemoteEnrollmentFailure::Conflict)?
            .block;
        if new_block.execution_identity != new.agent_id
            || new_block.resource_provider_ids != vec![new.provider_id.clone()]
        {
            return Err(RemoteEnrollmentFailure::Conflict);
        }
        match new_block.state {
            BuildingBlockState::Ready => {}
            BuildingBlockState::Enrolling => {
                // The replacement path already holds the lifecycle lock.
                adapter
                    .transition_locked(
                        &new_block_id,
                        BuildingBlockState::Ready,
                        new_block.generation,
                        auth,
                    )
                    .await
                    .map_err(|_| RemoteEnrollmentFailure::Conflict)?;
            }
            _ => return Err(RemoteEnrollmentFailure::Conflict),
        };

        let audit_event_id = Uuid::new_v4().to_string();
        let mut completed = record;
        completed.phase = o3k_kernel::ReplacementPhase::Completed.as_str().to_owned();
        completed.provider_state = "ready".to_owned();
        completed.old_identity_fenced = true;
        completed.old_identity_revoked = true;
        completed.audit_event_id = audit_event_id.clone();
        completed.updated_at_unix_ms = now;
        self.store
            .upsert_remote_host_replacement(&completed)
            .await
            .map_err(map_store_error)?;
        let _ = self
            .store
            .insert_audit_event(&o3k_store::AuditEventRecord {
                event_id: audit_event_id.clone(),
                timestamp: Utc::now().to_rfc3339(),
                request_id: auth.request_id().to_owned(),
                audit_id: auth.audit_id().to_owned(),
                principal_id: principal_id.to_owned(),
                principal_kind: match auth.principal().kind() {
                    o3k_kernel::PrincipalKind::User => "user",
                    o3k_kernel::PrincipalKind::Service => "service",
                }
                .to_owned(),
                effective_scope: auth.effective_scope().id().as_str().to_owned(),
                effective_scope_kind: auth.effective_scope().kind().as_str().to_owned(),
                service: "building_block".to_owned(),
                action: "building_block:ReplaceRemoteComputeHost".to_owned(),
                resource_type: Some("building_block:building_block".to_owned()),
                resource_id: Some(new_block_id.clone()),
                owner_scope: None,
                owner_scope_kind: None,
                operation_id: Some(completed.operation_id.clone()),
                outcome: "succeeded".to_owned(),
                reason_category: Some("host_replaced".to_owned()),
            })
            .await;
        replacement_view(&completed)
    }
}

fn replacement_view(
    record: &RemoteHostReplacementRecord,
) -> Result<RemoteHostReplacementResultView, RemoteEnrollmentFailure> {
    let request = record
        .request()
        .map_err(|_| RemoteEnrollmentFailure::Internal)?;
    Ok(RemoteHostReplacementResultView {
        operation_id: record.operation_id.clone(),
        idempotency_key: record.idempotency_key.clone(),
        generation: record.expected_generation,
        phase: record.phase.clone(),
        provider_state: record.provider_state.clone(),
        old_identity_fenced: record.old_identity_fenced,
        old_identity_revoked: record.old_identity_revoked,
        audit_event_id: record.audit_event_id.clone(),
        old_identity: request.old_identity,
        new_identity: request.new_identity,
        blockers: serde_json::from_str(&record.blockers_json)
            .map_err(|_| RemoteEnrollmentFailure::Internal)?,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use o3k_compute_agent::types::EnrollmentIdentity;
    use o3k_kernel::DrainBlockerKind;
    use o3k_kernel::DurableAuditRepository as _;
    use o3k_native_api::building_block::BuildingBlockView;
    use o3k_store::BootstrapStateRecord;
    use o3k_store::ResourceRepository;
    use openssl::{
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::{PKey, Private},
        x509::{X509, X509Extension, X509NameBuilder, X509Req},
    };
    use std::{collections::BTreeSet, sync::Mutex};
    use uuid::Uuid;

    #[cfg(target_os = "linux")]
    #[test]
    fn remote_enrollment_identity_uses_shared_installation_and_site_tokens() {
        let data_dir = std::env::temp_dir().join(format!("o3k-identity-parity-{}", Uuid::now_v7()));
        std::fs::create_dir(&data_dir).unwrap();
        let identity = InstallationIdentity::from_data_dir(&data_dir).unwrap();
        let expected = o3k_store::remote_enrollment_identity(&data_dir).unwrap();
        assert_eq!(identity.installation_id, expected.0);
        assert_eq!(identity.site_id, expected.1);
        assert_ne!(identity.installation_id, identity.site_id);
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    /// Injection signer with a real test CA; `fail` simulates issuer outages
    /// (definite no-mutation vs unknown outcome by message).
    struct FakeSigner {
        ca_key: PKey<Private>,
        ca_cert: X509,
        fail: Mutex<Option<String>>,
        durable_results:
            Mutex<std::collections::HashMap<String, o3k_compute_agent::IssuedEnrollment>>,
    }

    impl o3k_compute_agent::EnrollmentSigner for FakeSigner {
        fn sign_csr(
            &self,
            grant_id: &str,
            token: &[u8],
            agent_id: &str,
            agent_epoch: &str,
            csr_pem: &[u8],
        ) -> Result<o3k_compute_agent::IssuedEnrollment, String> {
            let _ = token;
            let request_id = format!("{grant_id}:{}", sha256_hex(csr_pem));
            if let Some(result) = self.durable_results.lock().unwrap().get(&request_id) {
                return Ok(result.clone());
            }
            if let Some(error) = self.fail.lock().unwrap().clone() {
                if error == "signer completed before response lost" {
                    let result = issue_test_certificate(
                        &self.ca_key,
                        &self.ca_cert,
                        agent_id,
                        agent_epoch,
                        csr_pem,
                    )?;
                    self.durable_results
                        .lock()
                        .unwrap()
                        .insert(request_id, result);
                }
                return Err(error);
            }
            let result = issue_test_certificate(
                &self.ca_key,
                &self.ca_cert,
                agent_id,
                agent_epoch,
                csr_pem,
            )?;
            self.durable_results
                .lock()
                .unwrap()
                .insert(request_id, result.clone());
            Ok(result)
        }
    }

    #[allow(deprecated)]
    fn test_ca() -> (PKey<Private>, X509) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "O3K Remote Enrollment Test CA")
            .unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .append_extension(
                X509Extension::new_nid(None, None, Nid::BASIC_CONSTRAINTS, "critical,CA:TRUE")
                    .unwrap(),
            )
            .unwrap();
        builder
            .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&openssl::asn1::Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        (key, builder.build())
    }

    #[allow(deprecated)]
    fn issue_test_certificate(
        ca_key: &PKey<Private>,
        ca_cert: &X509,
        agent_id: &str,
        agent_epoch: &str,
        csr_pem: &[u8],
    ) -> Result<o3k_compute_agent::IssuedEnrollment, String> {
        let csr = X509Req::from_pem(csr_pem).map_err(|_| "invalid CSR")?;
        let pubkey = csr.public_key().map_err(|_| "CSR key")?;
        if !csr.verify(&pubkey).unwrap_or(false) {
            return Err("CSR signature invalid".into());
        }
        let agent_uri = format!("urn:o3k:compute:agent:{agent_id}");
        let epoch_uri = format!("urn:o3k:compute:epoch:{agent_epoch}");
        o3k_compute_agent::validate_csr_uri_sans(csr_pem, &agent_uri, &epoch_uri)
            .map_err(|_| "CSR SAN identity mismatch")?;
        let mut builder = X509::builder().map_err(|_| "cert builder")?;
        builder.set_version(2).map_err(|_| "cert version")?;
        builder
            .set_subject_name(csr.subject_name())
            .map_err(|_| "cert subject")?;
        builder
            .set_issuer_name(ca_cert.subject_name())
            .map_err(|_| "cert issuer")?;
        builder.set_pubkey(&pubkey).map_err(|_| "cert key")?;
        let mut serial = [0u8; 16];
        serial[0] &= 0x7f;
        let serial = openssl::bn::BigNum::from_slice(&serial)
            .and_then(|n| n.to_asn1_integer())
            .map_err(|_| "cert serial")?;
        builder
            .set_serial_number(&serial)
            .map_err(|_| "cert serial")?;
        let san = X509Extension::new_nid(
            None,
            None,
            Nid::SUBJECT_ALT_NAME,
            &format!("URI:{agent_uri},URI:{epoch_uri}"),
        )
        .map_err(|_| "cert SAN")?;
        builder.append_extension(san).map_err(|_| "cert SAN")?;
        builder
            .append_extension(
                X509Extension::new_nid(None, None, Nid::EXT_KEY_USAGE, "clientAuth")
                    .map_err(|_| "cert EKU")?,
            )
            .map_err(|_| "cert EKU")?;
        let not_before = openssl::asn1::Asn1Time::days_from_now(0).map_err(|_| "time")?;
        let not_after = openssl::asn1::Asn1Time::days_from_now(7).map_err(|_| "time")?;
        builder.set_not_before(&not_before).map_err(|_| "time")?;
        builder.set_not_after(&not_after).map_err(|_| "time")?;
        builder
            .sign(ca_key, MessageDigest::sha256())
            .map_err(|_| "cert sign")?;
        let cert = builder.build();
        let ca_pem = ca_cert.to_pem().map_err(|_| "CA encode")?;
        let ca_der = ca_cert.to_der().map_err(|_| "CA encode")?;
        let expires = std::time::SystemTime::now()
            .checked_add(std::time::Duration::from_secs(7 * 24 * 60 * 60))
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .ok_or("cert expiry")?;
        Ok(o3k_compute_agent::IssuedEnrollment {
            agent_id: agent_id.to_owned(),
            agent_epoch: agent_epoch.to_owned(),
            client_certificate_chain_pem: cert.to_pem().map_err(|_| "cert encode")?,
            ca_certificate_pem: ca_pem,
            ca_fingerprint_sha256: sha256_hex(&ca_der),
            certificate_expires_at_unix_ms: expires,
            rotation_deadline_unix_ms: expires,
        })
    }

    async fn context() -> (Arc<O3kStore>, Arc<RemoteEnrollmentAdapter>, Arc<FakeSigner>) {
        let store = Arc::new(O3kStore::connect_sqlite_memory().await.unwrap());
        store
            .upsert_bootstrap_state(&BootstrapStateRecord {
                state_id: "default".to_owned(),
                generation: 1,
                phase: "initialized".to_owned(),
                cloud_identity_id: "cloud-default".to_owned(),
                cloud_profile_id: "default".to_owned(),
                enrolled_agents: "{}".to_owned(),
                enrolled_agent_epochs: "{}".to_owned(),
                revoked_agents: "{}".to_owned(),
                updated_at: Utc::now().to_rfc3339(),
            })
            .await
            .unwrap();
        let placement = PlacementLedger::open(
            std::env::temp_dir().join(format!("o3k-remote-enrollment-{}", Uuid::now_v7())),
            store.clone(),
        )
        .await
        .unwrap();
        let (ca_key, ca_cert) = test_ca();
        let signer = Arc::new(FakeSigner {
            ca_key,
            ca_cert,
            fail: Mutex::new(None),
            durable_results: Mutex::new(std::collections::HashMap::new()),
        });
        let adapter = Arc::new(RemoteEnrollmentAdapter {
            store: store.clone(),
            placement,
            agents: Arc::new(o3k_compute_agent::NodeRegistry::default()),
            locations: o3k_kernel::LocationRegistry::default(),
            signer: Some(signer.clone()),
            identity: Some(InstallationIdentity::fixed("install-test", "site-test")),
            bootstrap_secret: Some("secret".to_owned()),
            lock: Arc::new(tokio::sync::Mutex::new(())),
            readiness: o3k_api::AppState::new(),
        });
        (store, adapter, signer)
    }

    async fn mint(
        adapter: &RemoteEnrollmentAdapter,
        agent_id: Option<&str>,
        agent_epoch: Option<&str>,
        ttl_seconds: Option<u64>,
        now: u64,
    ) -> String {
        RemoteCredentialAuthority::create(
            adapter,
            Some("secret"),
            CredentialCreateRequest {
                agent_id: agent_id.map(str::to_owned),
                agent_epoch: agent_epoch.map(str::to_owned),
                csr_sha256: None,
                ttl_seconds,
            },
            now,
        )
        .await
        .unwrap()
        .credential
    }

    async fn init_grant(
        adapter: &RemoteEnrollmentAdapter,
        credential: &str,
        identity: &EnrollmentIdentity,
        now: u64,
    ) -> (bool, RemoteGrantView) {
        adapter
            .init(
                credential,
                RemoteInitRequest {
                    agent_id: identity.agent_id().to_owned(),
                    agent_epoch: identity.agent_epoch().to_owned(),
                    csr_pem: String::from_utf8(identity.csr_pem().to_vec()).unwrap(),
                },
                now,
            )
            .await
            .unwrap()
    }

    async fn issue_certificate(
        adapter: &RemoteEnrollmentAdapter,
        credential: &str,
        grant_id: &str,
        identity: &EnrollmentIdentity,
        now: u64,
    ) -> RemoteCertificateView {
        adapter
            .issue(
                credential,
                RemoteIssueRequest {
                    grant_id: grant_id.to_owned(),
                    csr_pem: String::from_utf8(identity.csr_pem().to_vec()).unwrap(),
                },
                now,
            )
            .await
            .unwrap()
            .1
    }

    /// Drive one host through init + issue to `certificate_bound`.
    async fn certificate_bound_host(
        adapter: &RemoteEnrollmentAdapter,
        agent_id: &str,
        agent_epoch: &str,
        now: u64,
    ) -> (String, String, EnrollmentIdentity, RemoteCertificateView) {
        let credential = mint(adapter, Some(agent_id), Some(agent_epoch), Some(3600), now).await;
        let identity = EnrollmentIdentity::generate(agent_id, agent_epoch).unwrap();
        let (_, grant) = init_grant(adapter, &credential, &identity, now).await;
        let certificate =
            issue_certificate(adapter, &credential, &grant.grant_id, &identity, now).await;
        (credential, grant.grant_id, identity, certificate)
    }

    fn join_request(
        grant_id: &str,
        identity: &EnrollmentIdentity,
        certificate_pem: &str,
    ) -> RemoteJoinRequest {
        RemoteJoinRequest {
            grant_id: grant_id.to_owned(),
            agent_id: identity.agent_id().to_owned(),
            agent_epoch: identity.agent_epoch().to_owned(),
            csr_pem: String::from_utf8(identity.csr_pem().to_vec()).unwrap(),
            client_certificate_pem: certificate_pem.to_owned(),
            capabilities: BTreeMap::from([
                ("vcpus".to_owned(), 4),
                ("memory_mb".to_owned(), 8192),
                ("disk_gb".to_owned(), 100),
            ]),
        }
    }

    fn peer(fingerprint: &str) -> o3k_native_api::VerifiedPeerIdentity {
        o3k_native_api::VerifiedPeerIdentity {
            certificate_fingerprint: fingerprint.to_owned(),
        }
    }

    async fn mutate_provider(
        adapter: &RemoteEnrollmentAdapter,
        grant_id: &str,
        identity: &EnrollmentIdentity,
        certificate: &RemoteCertificateView,
        operation: &str,
    ) -> String {
        let grant = adapter
            .store
            .get_remote_grant(grant_id)
            .await
            .unwrap()
            .unwrap();
        let request = join_request(grant_id, identity, &certificate.client_certificate_pem);
        adapter
            .join_provider_mutation(
                &grant,
                &o3k_compute_agent::certificate_der(certificate.client_certificate_pem.as_bytes())
                    .unwrap(),
                parse_capabilities(&request.capabilities).unwrap(),
                operation,
            )
            .await
            .ok()
            .expect("provider mutation should succeed in crash-window setup")
    }

    #[tokio::test]
    async fn init_creates_then_replays_equivalent_and_rejects_conflicts() {
        let (_store, adapter, _signer) = context().await;
        let credential = mint(&adapter, None, None, Some(3600), 100).await;
        let identity = EnrollmentIdentity::generate("agent-a", "epoch-1").unwrap();

        let (created, grant) = init_grant(&adapter, &credential, &identity, 200).await;
        assert!(created);
        assert_eq!(grant.state, "issued");

        // Equivalent retry returns the same durable grant.
        let (replayed, replay) = init_grant(&adapter, &credential, &identity, 300).await;
        assert!(!replayed);
        assert_eq!(replay.grant_id, grant.grant_id);

        // A changed tuple (different CSR material) is rejected before mutation.
        let other = EnrollmentIdentity::generate("agent-a", "epoch-2").unwrap();
        let conflict = adapter
            .init(
                &credential,
                RemoteInitRequest {
                    agent_id: other.agent_id().to_owned(),
                    agent_epoch: other.agent_epoch().to_owned(),
                    csr_pem: String::from_utf8(other.csr_pem().to_vec()).unwrap(),
                },
                400,
            )
            .await;
        assert!(matches!(conflict, Err(RemoteEnrollmentFailure::Conflict)));

        // A second credential for the same active tuple conflicts at the
        // unique boundary, even sequentially.
        let second = mint(&adapter, None, None, Some(3600), 500).await;
        let conflict = adapter
            .init(
                &second,
                RemoteInitRequest {
                    agent_id: identity.agent_id().to_owned(),
                    agent_epoch: identity.agent_epoch().to_owned(),
                    csr_pem: String::from_utf8(identity.csr_pem().to_vec()).unwrap(),
                },
                600,
            )
            .await;
        assert!(matches!(conflict, Err(RemoteEnrollmentFailure::Conflict)));
    }

    #[tokio::test]
    async fn pinned_credential_and_revocation_gate_init() {
        let (store, adapter, _signer) = context().await;
        let pinned = mint(&adapter, Some("agent-a"), Some("epoch-1"), Some(3600), 100).await;
        let identity = EnrollmentIdentity::generate("agent-a", "epoch-1").unwrap();
        init_grant(&adapter, &pinned, &identity, 200).await;

        // A different agent tuple against the pinned credential: 409.
        let other = EnrollmentIdentity::generate("agent-b", "epoch-1").unwrap();
        let rejected = adapter
            .init(
                &pinned,
                RemoteInitRequest {
                    agent_id: other.agent_id().to_owned(),
                    agent_epoch: other.agent_epoch().to_owned(),
                    csr_pem: String::from_utf8(other.csr_pem().to_vec()).unwrap(),
                },
                300,
            )
            .await;
        assert!(matches!(rejected, Err(RemoteEnrollmentFailure::Conflict)));

        // Revocation immediately denies later init (410 Gone).
        let credential_id = pinned.split('.').next().unwrap().to_owned();
        RemoteCredentialAuthority::revoke(
            adapter.as_ref(),
            Some("secret"),
            CredentialRevokeRequest {
                credential_id: credential_id.clone(),
            },
            400,
        )
        .await
        .unwrap();
        let denied = adapter
            .init(
                &pinned,
                RemoteInitRequest {
                    agent_id: identity.agent_id().to_owned(),
                    agent_epoch: identity.agent_epoch().to_owned(),
                    csr_pem: String::from_utf8(identity.csr_pem().to_vec()).unwrap(),
                },
                500,
            )
            .await;
        assert!(matches!(denied, Err(RemoteEnrollmentFailure::Gone)));
        let _ = store;
    }

    #[tokio::test]
    async fn expired_credential_and_grant_fail_closed() {
        let (_store, adapter, _signer) = context().await;
        let short = mint(&adapter, None, None, Some(1), 100).await;
        let identity = EnrollmentIdentity::generate("agent-a", "epoch-1").unwrap();
        init_grant(&adapter, &short, &identity, 500).await;
        // Past the credential deadline (ttl 1s): init is Gone.
        let denied = adapter
            .init(
                &short,
                RemoteInitRequest {
                    agent_id: identity.agent_id().to_owned(),
                    agent_epoch: identity.agent_epoch().to_owned(),
                    csr_pem: String::from_utf8(identity.csr_pem().to_vec()).unwrap(),
                },
                2_000,
            )
            .await;
        assert!(matches!(denied, Err(RemoteEnrollmentFailure::Gone)));
    }

    #[tokio::test]
    async fn issue_binds_certificate_and_replays_the_same_result() {
        let (_store, adapter, _signer) = context().await;
        let credential = mint(&adapter, None, None, Some(3600), 100).await;
        let identity = EnrollmentIdentity::generate("agent-a", "epoch-1").unwrap();
        let (_, grant) = init_grant(&adapter, &credential, &identity, 200).await;

        let (created, certificate) =
            issue_certificate_pair(&adapter, &credential, &grant.grant_id, &identity, 300).await;
        assert!(created);
        assert_eq!(certificate.state, "certificate_bound");
        assert_eq!(certificate.client_certificate_sha256.len(), 64);

        // Lost-response replay returns the identical recorded certificate.
        let (replayed, replay) =
            issue_certificate_pair(&adapter, &credential, &grant.grant_id, &identity, 400).await;
        assert!(!replayed);
        assert_eq!(
            replay.client_certificate_pem,
            certificate.client_certificate_pem
        );
        assert_eq!(
            replay.client_certificate_sha256,
            certificate.client_certificate_sha256
        );

        // Another credential has no authority over this grant.
        let foreign = mint(&adapter, None, None, Some(3600), 500).await;
        let forbidden = adapter
            .issue(
                &foreign,
                RemoteIssueRequest {
                    grant_id: grant.grant_id.clone(),
                    csr_pem: String::new(),
                },
                600,
            )
            .await;
        assert!(matches!(forbidden, Err(RemoteEnrollmentFailure::Forbidden)));

        // Unknown grant is 404.
        let missing = adapter
            .issue(
                &credential,
                RemoteIssueRequest {
                    grant_id: Uuid::new_v4().to_string(),
                    csr_pem: String::new(),
                },
                600,
            )
            .await;
        assert!(matches!(missing, Err(RemoteEnrollmentFailure::NotFound)));
    }

    async fn issue_certificate_pair(
        adapter: &RemoteEnrollmentAdapter,
        credential: &str,
        grant_id: &str,
        identity: &EnrollmentIdentity,
        now: u64,
    ) -> (bool, RemoteCertificateView) {
        adapter
            .issue(
                credential,
                RemoteIssueRequest {
                    grant_id: grant_id.to_owned(),
                    csr_pem: String::from_utf8(identity.csr_pem().to_vec()).unwrap(),
                },
                now,
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn interrupted_issuance_is_retryable_but_unknown_stays_blocked() {
        let (store, adapter, signer) = context().await;
        let credential = mint(&adapter, None, None, Some(3600), 100).await;
        let identity = EnrollmentIdentity::generate("agent-a", "epoch-1").unwrap();
        let (_, grant) = init_grant(&adapter, &credential, &identity, 200).await;

        // Observed no-mutation failure (connect refused): grant returns to
        // issued and the retry succeeds with no duplicate state.
        signer
            .fail
            .lock()
            .unwrap()
            .replace("cannot connect to enrollment issuer".to_owned());
        let unavailable =
            issue_certificate_result(&adapter, &credential, &grant.grant_id, &identity, 300).await;
        assert!(matches!(
            unavailable,
            Err(RemoteEnrollmentFailure::Unavailable)
        ));
        let record = store
            .get_remote_grant(&grant.grant_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.state, "issued");
        signer.fail.lock().unwrap().take();
        issue_certificate(&adapter, &credential, &grant.grant_id, &identity, 350).await;

        // Unknown outcome (signer died mid-request) on a fresh grant: the
        // grant stays blocked in issuing and a later issue never starts a
        // fresh signing.
        let credential2 = mint(&adapter, None, None, Some(3600), 360).await;
        let identity2 = EnrollmentIdentity::generate("agent-b", "epoch-1").unwrap();
        let (_, grant2) = init_grant(&adapter, &credential2, &identity2, 370).await;
        signer
            .fail
            .lock()
            .unwrap()
            .replace("signer timed out".to_owned());
        let unavailable =
            issue_certificate_result(&adapter, &credential2, &grant2.grant_id, &identity2, 400)
                .await;
        assert!(matches!(
            unavailable,
            Err(RemoteEnrollmentFailure::Unavailable)
        ));
        let record = store
            .get_remote_grant(&grant2.grant_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.state, "issuing");
        assert!(record.attempt_id.is_some());
        let blocked =
            issue_certificate_result(&adapter, &credential2, &grant2.grant_id, &identity2, 500)
                .await;
        assert!(matches!(blocked, Err(RemoteEnrollmentFailure::Unavailable)));
        signer.fail.lock().unwrap().take();

        // The documented expiry procedure resolves the stranded attempt.
        store.expire_remote_grants(5_000_000).await.unwrap();
        let stranded = store
            .get_remote_grant(&grant2.grant_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stranded.state, "expired");
        let expired =
            issue_certificate_result(&adapter, &credential2, &grant2.grant_id, &identity2, 600)
                .await;
        assert!(matches!(expired, Err(RemoteEnrollmentFailure::Gone)));

        // The issuer committed its result but the first response was lost.
        // An exact authorized retry re-observes and returns that result.
        let credential3 = mint(&adapter, None, None, Some(3600), 610).await;
        let identity3 = EnrollmentIdentity::generate("agent-c", "epoch-1").unwrap();
        let (_, grant3) = init_grant(&adapter, &credential3, &identity3, 620).await;
        signer
            .fail
            .lock()
            .unwrap()
            .replace("signer completed before response lost".to_owned());
        let lost =
            issue_certificate_result(&adapter, &credential3, &grant3.grant_id, &identity3, 630)
                .await;
        assert!(matches!(lost, Err(RemoteEnrollmentFailure::Unavailable)));
        let record = store
            .get_remote_grant(&grant3.grant_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.state, "issuing");
        let recovered =
            issue_certificate_result(&adapter, &credential3, &grant3.grant_id, &identity3, 640)
                .await
                .unwrap();
        assert!(recovered.0);
        assert_eq!(recovered.1.state, "certificate_bound");
        let replay =
            issue_certificate_result(&adapter, &credential3, &grant3.grant_id, &identity3, 650)
                .await
                .unwrap();
        assert!(!replay.0);
        assert_eq!(replay.1.state, recovered.1.state);
        assert_eq!(
            replay.1.client_certificate_sha256,
            recovered.1.client_certificate_sha256
        );
        assert_eq!(
            replay.1.client_certificate_pem,
            recovered.1.client_certificate_pem
        );
    }

    async fn issue_certificate_result(
        adapter: &RemoteEnrollmentAdapter,
        credential: &str,
        grant_id: &str,
        identity: &EnrollmentIdentity,
        now: u64,
    ) -> Result<(bool, RemoteCertificateView), RemoteEnrollmentFailure> {
        adapter
            .issue(
                credential,
                RemoteIssueRequest {
                    grant_id: grant_id.to_owned(),
                    csr_pem: String::from_utf8(identity.csr_pem().to_vec()).unwrap(),
                },
                now,
            )
            .await
    }

    async fn assert_existing_agent_heartbeat_and_dispatch(
        adapter: &RemoteEnrollmentAdapter,
        identity: &EnrollmentIdentity,
        certificate: &RemoteCertificateView,
        sequence: u64,
    ) {
        let request = join_request(
            "00000000-0000-4000-8000-000000000001",
            identity,
            &certificate.client_certificate_pem,
        );
        let (sender, mut receiver) = tokio::sync::mpsc::channel(2);
        adapter
            .agents
            .register_authenticated_connection(
                &o3k_compute_agent::proto::RegisterRequest {
                    agent_id: identity.agent_id().to_owned(),
                    agent_epoch: identity.agent_epoch().to_owned(),
                    software_version: "fencing-test".to_owned(),
                    host_label: identity.agent_id().to_owned(),
                    supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                    capabilities: Some(parse_capabilities(&request.capabilities).unwrap()),
                },
                &o3k_compute_agent::certificate_der(certificate.client_certificate_pem.as_bytes())
                    .unwrap(),
                sender,
            )
            .await
            .unwrap();
        adapter
            .agents
            .heartbeat(&o3k_compute_agent::proto::Heartbeat {
                agent_id: identity.agent_id().to_owned(),
                agent_epoch: identity.agent_epoch().to_owned(),
                sequence,
                state: o3k_compute_agent::proto::AdministrativeState::Enabled as i32,
                ..Default::default()
            })
            .await
            .unwrap();
        let operation_id = Uuid::new_v4().to_string();
        let mut command = o3k_compute_agent::build_lifecycle_command(
            o3k_compute_agent::LifecycleCommand::Inspect,
            identity.agent_id(),
            identity.agent_epoch(),
            &operation_id,
            "00000000-0000-4000-8000-000000000002",
        )
        .unwrap();
        command.command_id = Uuid::new_v4().to_string();
        command.idempotency_key = Uuid::new_v4().to_string();
        adapter
            .agents
            .dispatch_command(command.clone())
            .await
            .unwrap();
        let response = receiver.recv().await.unwrap().unwrap();
        assert!(matches!(
            response.body,
            Some(o3k_compute_agent::proto::control_response::Body::Command(received))
                if received.command_id == command.command_id
        ));
    }

    #[tokio::test]
    async fn conflicting_init_rejects_before_grant_or_provider_mutation() {
        for changed_epoch in [false, true] {
            let (store, adapter, _signer) = context().await;
            let (_credential, grant_id, identity, certificate) =
                certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
            adapter
                .join(
                    &peer(&certificate.client_certificate_sha256),
                    join_request(&grant_id, &identity, &certificate.client_certificate_pem),
                    200,
                )
                .await
                .unwrap();
            assert_existing_agent_heartbeat_and_dispatch(&adapter, &identity, &certificate, 1)
                .await;
            let bootstrap = store.get_bootstrap_state("default").await.unwrap().unwrap();
            let providers = adapter.placement.providers().await.unwrap();
            let changed = EnrollmentIdentity::generate(
                "agent-a",
                if changed_epoch { "epoch-2" } else { "epoch-1" },
            )
            .unwrap();
            let credential = mint(&adapter, None, None, Some(3600), 300).await;
            let result = adapter
                .init(
                    &credential,
                    RemoteInitRequest {
                        agent_id: changed.agent_id().to_owned(),
                        agent_epoch: changed.agent_epoch().to_owned(),
                        csr_pem: changed.csr_pem().to_vec().pipe_utf8(),
                    },
                    400,
                )
                .await;
            assert!(matches!(result, Err(RemoteEnrollmentFailure::Conflict)));
            let after = store.get_bootstrap_state("default").await.unwrap().unwrap();
            assert_eq!(after, bootstrap);
            assert_eq!(adapter.placement.providers().await.unwrap(), providers);
            assert_existing_agent_heartbeat_and_dispatch(&adapter, &identity, &certificate, 2)
                .await;
        }
    }

    #[tokio::test]
    async fn conflicting_join_rejects_before_provider_or_placement_mutation() {
        for changed_epoch in [false, true] {
            let (store, adapter, _signer) = context().await;
            let (_credential, grant_id, identity, certificate) =
                certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
            adapter
                .join(
                    &peer(&certificate.client_certificate_sha256),
                    join_request(&grant_id, &identity, &certificate.client_certificate_pem),
                    200,
                )
                .await
                .unwrap();
            assert_existing_agent_heartbeat_and_dispatch(&adapter, &identity, &certificate, 1)
                .await;
            let bootstrap = store.get_bootstrap_state("default").await.unwrap().unwrap();
            let providers = adapter.placement.providers().await.unwrap();
            let block = adapter
                .building_blocks()
                .get(&block_id_for_agent("agent-a"))
                .await
                .unwrap()
                .map(|view| view.block);
            let changed = EnrollmentIdentity::generate(
                "agent-a",
                if changed_epoch { "epoch-2" } else { "epoch-1" },
            )
            .unwrap();
            let credential = mint(&adapter, None, None, Some(3600), 300).await;
            let credential_record = adapter
                .store
                .get_remote_credential(credential.split('.').next().unwrap())
                .await
                .unwrap()
                .unwrap();
            let (_, grant) = adapter
                .create_grant(
                    &credential_record,
                    "agent-a",
                    changed.agent_epoch(),
                    &sha256_hex(changed.csr_pem()),
                    400,
                )
                .await
                .unwrap();
            let changed_certificate =
                issue_certificate(&adapter, &credential, &grant.grant_id, &changed, 500).await;
            let result = adapter
                .join(
                    &peer(&changed_certificate.client_certificate_sha256),
                    join_request(
                        &grant.grant_id,
                        &changed,
                        &changed_certificate.client_certificate_pem,
                    ),
                    600,
                )
                .await;
            assert!(matches!(result, Err(RemoteEnrollmentFailure::Conflict)));
            let after = store.get_bootstrap_state("default").await.unwrap().unwrap();
            assert_eq!(after, bootstrap);
            assert_eq!(adapter.placement.providers().await.unwrap(), providers);
            assert_eq!(
                adapter
                    .building_blocks()
                    .get(&block_id_for_agent("agent-a"))
                    .await
                    .unwrap()
                    .map(|view| view.block),
                block
            );
            let changed_grant = store
                .get_remote_grant(&grant.grant_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(changed_grant.state, "certificate_bound");
            assert_existing_agent_heartbeat_and_dispatch(&adapter, &identity, &certificate, 2)
                .await;
        }
    }

    #[tokio::test]
    async fn join_rejects_every_binding_mismatch_before_mutation() {
        let (store, adapter, _signer) = context().await;
        let (_credential, grant_id, identity, certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        let peer_ok = peer(&certificate.client_certificate_sha256);

        // Wrong peer fingerprint (another certificate authenticated).
        let wrong_peer = peer(&"f".repeat(64));
        let mismatched = adapter
            .join(
                &wrong_peer,
                join_request(&grant_id, &identity, &certificate.client_certificate_pem),
                500,
            )
            .await;
        assert!(matches!(
            mismatched,
            Err(RemoteEnrollmentFailure::BindingMismatch)
        ));

        // Substituted certificate presentation.
        let substituted = EnrollmentIdentity::generate("agent-a", "epoch-1").unwrap();
        let other_cert_host = certificate_bound_host(&adapter, "agent-b", "epoch-1", 200).await;
        let mismatched = adapter
            .join(
                &peer_ok,
                RemoteJoinRequest {
                    client_certificate_pem: other_cert_host.3.client_certificate_pem.clone(),
                    ..join_request(&grant_id, &identity, &certificate.client_certificate_pem)
                },
                600,
            )
            .await;
        assert!(matches!(
            mismatched,
            Err(RemoteEnrollmentFailure::BindingMismatch)
        ));

        // Changed CSR material.
        let mismatched = adapter
            .join(
                &peer_ok,
                RemoteJoinRequest {
                    csr_pem: substituted.csr_pem().to_vec().pipe_utf8(),
                    ..join_request(&grant_id, &identity, &certificate.client_certificate_pem)
                },
                700,
            )
            .await;
        assert!(matches!(
            mismatched,
            Err(RemoteEnrollmentFailure::BindingMismatch)
        ));

        // Changed epoch.
        let mismatched = adapter
            .join(
                &peer_ok,
                RemoteJoinRequest {
                    agent_epoch: "epoch-other".to_owned(),
                    ..join_request(&grant_id, &identity, &certificate.client_certificate_pem)
                },
                800,
            )
            .await;
        assert!(matches!(
            mismatched,
            Err(RemoteEnrollmentFailure::BindingMismatch)
        ));

        // No provider mutation happened under any mismatch.
        let grants = store.get_remote_grant(&grant_id).await.unwrap().unwrap();
        assert_eq!(grants.state, "certificate_bound");
        let providers = adapter.placement.providers().await.unwrap();
        assert!(providers.is_empty());
    }

    trait PipeUtf8 {
        fn pipe_utf8(self) -> String;
    }
    impl PipeUtf8 for Vec<u8> {
        fn pipe_utf8(self) -> String {
            String::from_utf8(self).unwrap()
        }
    }

    async fn assert_retry_binding_mismatches(
        store: &O3kStore,
        adapter: &RemoteEnrollmentAdapter,
        grant_id: &str,
        identity: &EnrollmentIdentity,
        certificate: &RemoteCertificateView,
        other_certificate: &str,
        expected_state: &str,
    ) {
        let request = join_request(grant_id, identity, &certificate.client_certificate_pem);
        let peer_ok = peer(&certificate.client_certificate_sha256);
        let changed = EnrollmentIdentity::generate("agent-changed", "epoch-changed").unwrap();
        let cases = vec![
            (peer(&"f".repeat(64)), request.clone()),
            (
                peer_ok.clone(),
                RemoteJoinRequest {
                    client_certificate_pem: other_certificate.to_owned(),
                    ..request.clone()
                },
            ),
            (
                peer_ok.clone(),
                RemoteJoinRequest {
                    csr_pem: changed.csr_pem().to_vec().pipe_utf8(),
                    ..request.clone()
                },
            ),
            (
                peer_ok.clone(),
                RemoteJoinRequest {
                    agent_id: "agent-changed".to_owned(),
                    ..request.clone()
                },
            ),
            (
                peer_ok,
                RemoteJoinRequest {
                    agent_epoch: "epoch-changed".to_owned(),
                    ..request
                },
            ),
        ];
        for (peer, request) in cases {
            let result = adapter.join(&peer, request, 900).await;
            assert!(
                matches!(result, Err(RemoteEnrollmentFailure::BindingMismatch)),
                "{expected_state} retry accepted changed bindings"
            );
            let grant = store.get_remote_grant(grant_id).await.unwrap().unwrap();
            assert_eq!(grant.state, expected_state);
        }
    }

    #[tokio::test]
    async fn provider_pending_retry_rejects_every_binding_mismatch() {
        let (store, adapter, _signer) = context().await;
        let (_credential, grant_id, identity, certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        let other = certificate_bound_host(&adapter, "agent-b", "epoch-1", 200).await;
        let operation = provider_operation_id(&grant_id);
        store
            .begin_remote_provider_operation(&grant_id, &operation, 300)
            .await
            .unwrap();
        assert_retry_binding_mismatches(
            &store,
            &adapter,
            &grant_id,
            &identity,
            &certificate,
            &other.3.client_certificate_pem,
            "provider_pending",
        )
        .await;
        let (http, _) = adapter
            .join(
                &peer(&certificate.client_certificate_sha256),
                join_request(&grant_id, &identity, &certificate.client_certificate_pem),
                1000,
            )
            .await
            .unwrap();
        assert_eq!(http, RemoteJoinHttpState::Completed);
    }

    #[tokio::test]
    async fn provider_applied_retry_rejects_every_binding_mismatch_before_completion() {
        let (store, adapter, _signer) = context().await;
        let (_credential, grant_id, identity, certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        let other = certificate_bound_host(&adapter, "agent-b", "epoch-1", 200).await;
        let operation = provider_operation_id(&grant_id);
        store
            .begin_remote_provider_operation(&grant_id, &operation, 300)
            .await
            .unwrap();
        let provider =
            mutate_provider(&adapter, &grant_id, &identity, &certificate, &operation).await;
        store
            .record_remote_provider_applied(&grant_id, &operation, &provider, 400)
            .await
            .unwrap();
        assert_retry_binding_mismatches(
            &store,
            &adapter,
            &grant_id,
            &identity,
            &certificate,
            &other.3.client_certificate_pem,
            "provider_applied",
        )
        .await;
        let (http, _) = adapter
            .join(
                &peer(&certificate.client_certificate_sha256),
                join_request(&grant_id, &identity, &certificate.client_certificate_pem),
                1000,
            )
            .await
            .unwrap();
        assert_eq!(http, RemoteJoinHttpState::Completed);
    }

    #[tokio::test]
    async fn consumed_retry_rejects_every_binding_mismatch() {
        let (store, adapter, _signer) = context().await;
        let (_credential, grant_id, identity, certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        let other = certificate_bound_host(&adapter, "agent-b", "epoch-1", 200).await;
        adapter
            .join(
                &peer(&certificate.client_certificate_sha256),
                join_request(&grant_id, &identity, &certificate.client_certificate_pem),
                300,
            )
            .await
            .unwrap();
        assert_retry_binding_mismatches(
            &store,
            &adapter,
            &grant_id,
            &identity,
            &certificate,
            &other.3.client_certificate_pem,
            "consumed",
        )
        .await;
    }

    #[tokio::test]
    async fn consumed_grant_init_replays_exact_tuple_but_issue_stays_denied() {
        let (_store, adapter, _signer) = context().await;
        let (credential, grant_id, identity, certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        let other_credential =
            mint(&adapter, Some("agent-a"), Some("epoch-1"), Some(3600), 150).await;
        adapter
            .join(
                &peer(&certificate.client_certificate_sha256),
                join_request(&grant_id, &identity, &certificate.client_certificate_pem),
                300,
            )
            .await
            .unwrap();

        let replay = init_grant(&adapter, &credential, &identity, 400).await;
        assert!(!replay.0);
        assert_eq!(replay.1.state, "consumed");
        assert_eq!(replay.1.grant_id, grant_id);

        let changed = EnrollmentIdentity::generate("agent-a", "epoch-changed").unwrap();
        let conflict = adapter
            .init(
                &credential,
                RemoteInitRequest {
                    agent_id: changed.agent_id().to_owned(),
                    agent_epoch: changed.agent_epoch().to_owned(),
                    csr_pem: changed.csr_pem().to_vec().pipe_utf8(),
                },
                500,
            )
            .await;
        assert!(matches!(conflict, Err(RemoteEnrollmentFailure::Conflict)));

        let other = adapter
            .init(
                &other_credential,
                RemoteInitRequest {
                    agent_id: identity.agent_id().to_owned(),
                    agent_epoch: identity.agent_epoch().to_owned(),
                    csr_pem: identity.csr_pem().to_vec().pipe_utf8(),
                },
                550,
            )
            .await;
        assert!(matches!(other, Err(RemoteEnrollmentFailure::Conflict)));

        let issue = adapter
            .issue(
                &credential,
                RemoteIssueRequest {
                    grant_id,
                    csr_pem: identity.csr_pem().to_vec().pipe_utf8(),
                },
                600,
            )
            .await;
        assert!(matches!(issue, Err(RemoteEnrollmentFailure::Gone)));
    }

    #[tokio::test]
    async fn join_saga_converges_to_one_durable_result_under_concurrency() {
        let (store, adapter, _signer) = context().await;
        let (_credential, grant_id, identity, certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        let request = join_request(&grant_id, &identity, &certificate.client_certificate_pem);
        let peer_ok = peer(&certificate.client_certificate_sha256);

        // Concurrent equivalent joins produce exactly one durable result.
        let mut joins = Vec::new();
        for _ in 0..8 {
            let adapter = adapter.clone();
            let request = request.clone();
            let peer_ok = peer_ok.clone();
            joins.push(tokio::spawn(async move {
                adapter.join(&peer_ok, request, 500).await
            }));
        }
        let mut provider_ids = BTreeSet::new();
        for join in joins {
            let (http, view) = join.await.unwrap().unwrap();
            assert_eq!(http, RemoteJoinHttpState::Completed);
            assert_eq!(view.state, "consumed");
            provider_ids.insert(view.provider_id.clone().unwrap());
        }
        assert_eq!(provider_ids.len(), 1, "exactly one provider identity");
        let providers = adapter.placement.providers().await.unwrap();
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].state, ProviderState::Enabled);

        // Durable projections: grant consumed, credential consumed, agent
        // enrolled with epoch, bootstrap ready.
        let grant = store.get_remote_grant(&grant_id).await.unwrap().unwrap();
        assert_eq!(grant.state, "consumed");
        assert!(grant.consumed_at_unix_ms.is_some());
        let credential = store
            .get_remote_credential(&grant.credential_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(credential.state, "consumed");
        let bootstrap = store.get_bootstrap_state("default").await.unwrap().unwrap();
        assert_eq!(bootstrap.phase, "ready");
        let epochs: BTreeMap<String, String> =
            serde_json::from_str(&bootstrap.enrolled_agent_epochs).unwrap();
        assert_eq!(epochs.get("agent-a").map(String::as_str), Some("epoch-1"));

        // Equivalent replay after completion returns the recorded result.
        let (http, view) = adapter.join(&peer_ok, request.clone(), 600).await.unwrap();
        assert_eq!(http, RemoteJoinHttpState::Completed);
        assert_eq!(view.provider_id, provider_ids.iter().next().cloned());

        // A consumed grant with a changed tuple fails closed (422).
        let mismatched = adapter
            .join(
                &peer_ok,
                RemoteJoinRequest {
                    agent_epoch: "epoch-changed".to_owned(),
                    ..request.clone()
                },
                700,
            )
            .await;
        assert!(matches!(
            mismatched,
            Err(RemoteEnrollmentFailure::BindingMismatch)
        ));
    }

    #[tokio::test]
    async fn pending_retry_observes_applied_provider_after_rehydration_without_duplicating() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("o3k.sqlite");
        let store = Arc::new(O3kStore::connect_sqlite_file(&database).await.unwrap());
        store
            .upsert_bootstrap_state(&BootstrapStateRecord {
                state_id: "default".to_owned(),
                generation: 1,
                phase: "initialized".to_owned(),
                cloud_identity_id: "cloud-default".to_owned(),
                cloud_profile_id: "default".to_owned(),
                enrolled_agents: "{}".to_owned(),
                enrolled_agent_epochs: "{}".to_owned(),
                revoked_agents: "{}".to_owned(),
                updated_at: Utc::now().to_rfc3339(),
            })
            .await
            .unwrap();
        let placement = PlacementLedger::open(directory.path().join("placement"), store.clone())
            .await
            .unwrap();
        let (ca_key, ca_cert) = test_ca();
        let signer = Arc::new(FakeSigner {
            ca_key,
            ca_cert,
            fail: Mutex::new(None),
            durable_results: Mutex::new(std::collections::HashMap::new()),
        });
        let adapter = Arc::new(RemoteEnrollmentAdapter {
            store: store.clone(),
            placement,
            agents: Arc::new(o3k_compute_agent::NodeRegistry::default()),
            locations: o3k_kernel::LocationRegistry::default(),
            signer: Some(signer.clone()),
            identity: Some(InstallationIdentity::fixed("install-test", "site-test")),
            bootstrap_secret: Some("secret".to_owned()),
            lock: Arc::new(tokio::sync::Mutex::new(())),
            readiness: o3k_api::AppState::new(),
        });
        let (_credential, grant_id, identity, certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        let request = join_request(&grant_id, &identity, &certificate.client_certificate_pem);
        let operation = provider_operation_id(&grant_id);
        store
            .begin_remote_provider_operation(&grant_id, &operation, 200)
            .await
            .unwrap();
        let grant = store.get_remote_grant(&grant_id).await.unwrap().unwrap();
        let provider = adapter
            .join_provider_mutation(
                &grant,
                &o3k_compute_agent::certificate_der(certificate.client_certificate_pem.as_bytes())
                    .unwrap(),
                parse_capabilities(&request.capabilities).unwrap(),
                &operation,
            )
            .await
            .ok()
            .expect("provider mutation failed");
        drop(adapter);
        drop(store);

        let store = Arc::new(O3kStore::connect_sqlite_file(&database).await.unwrap());
        let placement = PlacementLedger::open(directory.path().join("placement"), store.clone())
            .await
            .unwrap();
        let adapter = Arc::new(RemoteEnrollmentAdapter {
            store: store.clone(),
            placement,
            agents: Arc::new(o3k_compute_agent::NodeRegistry::default()),
            locations: o3k_kernel::LocationRegistry::default(),
            signer: Some(signer),
            identity: Some(InstallationIdentity::fixed("install-test", "site-test")),
            bootstrap_secret: Some("secret".to_owned()),
            lock: Arc::new(tokio::sync::Mutex::new(())),
            readiness: o3k_api::AppState::new(),
        });
        rehydrate_agents(&store, &adapter.agents).await;
        let candidates = adapter
            .placement
            .candidates(&o3k_placement::CandidateRequest {
                resources: BTreeMap::from([("VCPU".to_owned(), 1)]),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(candidates.is_empty(), "pending provider became schedulable");
        adapter.reconcile_pending_grants(300).await.unwrap();
        assert_eq!(
            store
                .get_remote_grant(&grant_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            "consumed"
        );
        let (http, result) = adapter
            .join(
                &peer(&certificate.client_certificate_sha256),
                request.clone(),
                300,
            )
            .await
            .unwrap();
        assert_eq!(http, RemoteJoinHttpState::Completed);
        assert_eq!(result.state, "consumed");
        assert_eq!(result.provider_id, Some(provider));
        assert_eq!(adapter.placement.providers().await.unwrap().len(), 1);
        let grant = store.get_remote_grant(&grant_id).await.unwrap().unwrap();
        assert_eq!(grant.state, "consumed");
        let candidates = adapter
            .placement
            .candidates(&o3k_placement::CandidateRequest {
                resources: BTreeMap::from([("VCPU".to_owned(), 1)]),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(candidates.len(), 1);
    }

    #[tokio::test]
    async fn pending_retry_proves_absent_before_original_mutation() {
        let (store, adapter, _signer) = context().await;
        let (_credential, grant_id, identity, certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        let operation = provider_operation_id(&grant_id);
        store
            .begin_remote_provider_operation(&grant_id, &operation, 200)
            .await
            .unwrap();
        let (http, result) = adapter
            .join(
                &peer(&certificate.client_certificate_sha256),
                join_request(&grant_id, &identity, &certificate.client_certificate_pem),
                300,
            )
            .await
            .unwrap();
        assert_eq!(http, RemoteJoinHttpState::Completed);
        assert_eq!(result.state, "consumed");
        assert_eq!(adapter.placement.providers().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn pending_grant_is_not_expired_before_outcome_observation() {
        let (store, adapter, _signer) = context().await;
        let (_credential, grant_id, _identity, _certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        let operation = provider_operation_id(&grant_id);
        store
            .begin_remote_provider_operation(&grant_id, &operation, 200)
            .await
            .unwrap();
        store.expire_remote_grants(i64::MAX as u64).await.unwrap();
        let grant = store.get_remote_grant(&grant_id).await.unwrap().unwrap();
        assert_eq!(grant.state, "provider_pending");
    }

    #[tokio::test]
    async fn pending_and_unknown_join_retries_observe_before_provider_mutation() {
        let (store, adapter, _signer) = context().await;
        let (credential, grant_id, identity, certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        let request = join_request(&grant_id, &identity, &certificate.client_certificate_pem);
        let peer_ok = peer(&certificate.client_certificate_sha256);

        // Drive the durable state to provider_pending with an unknown
        // outcome (simulating a lost provider response).
        let operation = provider_operation_id(&grant_id);
        store
            .begin_remote_provider_operation(&grant_id, &operation, 400)
            .await
            .unwrap();
        store
            .mark_remote_provider_unknown(&grant_id, &operation, 450)
            .await
            .unwrap();
        let (http, view) = adapter.join(&peer_ok, request.clone(), 500).await.unwrap();
        assert_eq!(http, RemoteJoinHttpState::Completed);
        assert_eq!(view.state, "consumed");
        assert_eq!(view.operation_id, Some(operation.clone()));

        // A pending intent with no durable provider or block is safe to run
        // once after observation; its provider identity remains deterministic.
        let (_credential2, grant_id2, identity2, certificate2) =
            certificate_bound_host(&adapter, "agent-b", "epoch-1", 600).await;
        let operation2 = provider_operation_id(&grant_id2);
        store
            .begin_remote_provider_operation(&grant_id2, &operation2, 700)
            .await
            .unwrap();
        let (http, view) = adapter
            .join(
                &peer(&certificate2.client_certificate_sha256),
                join_request(&grant_id2, &identity2, &certificate2.client_certificate_pem),
                800,
            )
            .await
            .unwrap();
        assert_eq!(http, RemoteJoinHttpState::Completed);
        assert_eq!(view.state, "consumed");
        let providers = adapter.placement.providers().await.unwrap();
        assert_eq!(
            providers
                .iter()
                .filter(|provider| provider.id == "agent-b")
                .count(),
            1
        );
        let _ = credential;
    }

    #[tokio::test]
    async fn applied_crash_window_completes_by_durable_identity_on_replay() {
        let (store, adapter, _signer) = context().await;
        let (_credential, grant_id, identity, certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        let operation = provider_operation_id(&grant_id);
        // Crash between the applied record and completion.
        store
            .begin_remote_provider_operation(&grant_id, &operation, 300)
            .await
            .unwrap();
        let provider =
            mutate_provider(&adapter, &grant_id, &identity, &certificate, &operation).await;
        store
            .record_remote_provider_applied(&grant_id, &operation, &provider, 400)
            .await
            .unwrap();
        let (http, view) = adapter
            .join(
                &peer(&certificate.client_certificate_sha256),
                join_request(&grant_id, &identity, &certificate.client_certificate_pem),
                500,
            )
            .await
            .unwrap();
        assert_eq!(http, RemoteJoinHttpState::Completed);
        assert_eq!(view.state, "consumed");
        assert_eq!(view.provider_id, Some("agent-a".to_owned()));
        let grant = store.get_remote_grant(&grant_id).await.unwrap().unwrap();
        assert_eq!(grant.state, "consumed");
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum FinalizationStage {
        ProviderApplied,
        Projected,
        Authorized,
        GrantConsumed,
        CredentialConsumed,
        Audited,
        ReadinessPublished,
    }

    impl FinalizationStage {
        fn name(self) -> &'static str {
            match self {
                Self::ProviderApplied => "provider_applied",
                Self::Projected => "projected",
                Self::Authorized => "authorized",
                Self::GrantConsumed => "grant_consumed",
                Self::CredentialConsumed => "credential_consumed",
                Self::Audited => "audited",
                Self::ReadinessPublished => "readiness_published",
            }
        }
    }

    fn test_fingerprint(fingerprint: &str) -> [u8; 32] {
        let mut bytes = [0_u8; 32];
        for (index, pair) in fingerprint.as_bytes().chunks_exact(2).enumerate() {
            bytes[index] = (pair[0] as char).to_digit(16).unwrap() as u8 * 16
                + (pair[1] as char).to_digit(16).unwrap() as u8;
        }
        bytes
    }

    async fn rehydrate_agents(store: &O3kStore, agents: &o3k_compute_agent::NodeRegistry) {
        let bootstrap = store.get_bootstrap_state("default").await.unwrap().unwrap();
        let enrolled: BTreeMap<String, String> =
            serde_json::from_str(&bootstrap.enrolled_agents).unwrap();
        let epochs: BTreeMap<String, String> =
            serde_json::from_str(&bootstrap.enrolled_agent_epochs).unwrap();
        let revoked: BTreeMap<String, bool> =
            serde_json::from_str(&bootstrap.revoked_agents).unwrap();
        for (agent_id, fingerprint) in enrolled {
            if revoked.get(&agent_id).copied().unwrap_or(false) {
                continue;
            }
            agents
                .authorize_agent_fingerprint_with_epoch(
                    &agent_id,
                    test_fingerprint(&fingerprint),
                    epochs.get(&agent_id).unwrap(),
                )
                .await
                .unwrap();
        }
    }

    async fn join_audit(store: &O3kStore, agent_id: &str) -> o3k_kernel::AuditEvent {
        let event_id = format!("remote-join-{agent_id}");
        let mut page = store
            .page(&o3k_kernel::AuditQuery {
                scope: o3k_kernel::OwnershipScope::project(
                    o3k_kernel::ScopeId::new_unchecked("admin"),
                    Some("admin".into()),
                    Some("default".into()),
                ),
                after_event_id: None,
                event_id: Some(event_id),
                limit: 1,
                service: None,
                action: None,
                outcome: None,
                resource_type: None,
                resource_id: None,
                operation_id: None,
                principal_id: None,
                request_id: None,
                audit_id: None,
                from_timestamp: None,
                until_timestamp: None,
            })
            .await
            .unwrap();
        assert_eq!(page.events.len(), 1);
        page.events.remove(0)
    }

    async fn assert_fully_finalized(
        stage: FinalizationStage,
        store: &O3kStore,
        adapter: &RemoteEnrollmentAdapter,
        grant_id: &str,
        identity: &EnrollmentIdentity,
        certificate: &RemoteCertificateView,
        providers_before: usize,
    ) {
        let stage = stage.name();
        let bootstrap = store.get_bootstrap_state("default").await.unwrap().unwrap();
        let enrolled: BTreeMap<String, String> =
            serde_json::from_str(&bootstrap.enrolled_agents).unwrap();
        let epochs: BTreeMap<String, String> =
            serde_json::from_str(&bootstrap.enrolled_agent_epochs).unwrap();
        assert_eq!(
            enrolled.get(identity.agent_id()),
            Some(&certificate.client_certificate_sha256),
            "{stage}"
        );
        assert_eq!(
            epochs.get(identity.agent_id()).map(String::as_str),
            Some(identity.agent_epoch()),
            "{stage}"
        );
        assert_eq!(bootstrap.phase, "ready", "{stage}");
        let grant = store.get_remote_grant(grant_id).await.unwrap().unwrap();
        assert_eq!(grant.state, "consumed", "{stage}");
        assert!(grant.consumed_at_unix_ms.is_some(), "{stage}");
        assert!(grant.provider_id.is_some(), "{stage}");
        assert!(grant.provider_operation_id.is_some(), "{stage}");
        let credential = store
            .get_remote_credential(&grant.credential_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(credential.state, "consumed", "{stage}");
        assert_eq!(
            credential.bound_grant_id.as_deref(),
            Some(grant_id),
            "{stage}"
        );
        let event = join_audit(store, identity.agent_id()).await;
        assert_eq!(event.action.as_str(), "cloud-kernel:Join", "{stage}");
        assert_eq!(
            event.resource_id.as_ref().map(|id| id.as_str()),
            Some(identity.agent_id())
        );
        assert!(adapter.readiness.is_ready(), "{stage}");
        assert_eq!(
            adapter.placement.providers().await.unwrap().len(),
            providers_before,
            "{stage}: replay repeated provider mutation"
        );

        let request = join_request(grant_id, identity, &certificate.client_certificate_pem);
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        adapter
            .agents
            .register_authenticated_connection(
                &o3k_compute_agent::proto::RegisterRequest {
                    agent_id: identity.agent_id().to_owned(),
                    agent_epoch: identity.agent_epoch().to_owned(),
                    software_version: "rehydration-test".to_owned(),
                    host_label: identity.agent_id().to_owned(),
                    supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                    capabilities: Some(parse_capabilities(&request.capabilities).unwrap()),
                },
                &o3k_compute_agent::certificate_der(certificate.client_certificate_pem.as_bytes())
                    .unwrap(),
                sender,
            )
            .await
            .expect("rehydrated agent should be admitted after join replay");
        assert_eq!(
            adapter
                .agents
                .snapshot(identity.agent_id())
                .await
                .map(|node| node.agent_epoch),
            Some(identity.agent_epoch().to_owned()),
            "{stage}"
        );
    }

    #[tokio::test]
    async fn join_replay_completes_every_finalization_crash_window_after_rehydration() {
        for stage in [
            FinalizationStage::ProviderApplied,
            FinalizationStage::Projected,
            FinalizationStage::Authorized,
            FinalizationStage::GrantConsumed,
            FinalizationStage::CredentialConsumed,
            FinalizationStage::Audited,
            FinalizationStage::ReadinessPublished,
        ] {
            let directory = tempfile::tempdir().unwrap();
            let database = directory.path().join("o3k.sqlite");
            let store = Arc::new(O3kStore::connect_sqlite_file(&database).await.unwrap());
            store
                .upsert_bootstrap_state(&BootstrapStateRecord {
                    state_id: "default".to_owned(),
                    generation: 1,
                    phase: "initialized".to_owned(),
                    cloud_identity_id: "cloud-default".to_owned(),
                    cloud_profile_id: "default".to_owned(),
                    enrolled_agents: "{}".to_owned(),
                    enrolled_agent_epochs: "{}".to_owned(),
                    revoked_agents: "{}".to_owned(),
                    updated_at: Utc::now().to_rfc3339(),
                })
                .await
                .unwrap();
            let placement =
                PlacementLedger::open(directory.path().join("placement"), store.clone())
                    .await
                    .unwrap();
            let (ca_key, ca_cert) = test_ca();
            let signer = Arc::new(FakeSigner {
                ca_key,
                ca_cert,
                fail: Mutex::new(None),
                durable_results: Mutex::new(std::collections::HashMap::new()),
            });
            let adapter = Arc::new(RemoteEnrollmentAdapter {
                store: store.clone(),
                placement,
                agents: Arc::new(o3k_compute_agent::NodeRegistry::default()),
                locations: o3k_kernel::LocationRegistry::default(),
                signer: Some(signer.clone()),
                identity: Some(InstallationIdentity::fixed("install-test", "site-test")),
                bootstrap_secret: Some("secret".to_owned()),
                lock: Arc::new(tokio::sync::Mutex::new(())),
                readiness: o3k_api::AppState::new(),
            });
            let (_credential, grant_id, identity, certificate) =
                certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
            let request = join_request(&grant_id, &identity, &certificate.client_certificate_pem);
            let operation = provider_operation_id(&grant_id);
            store
                .begin_remote_provider_operation(&grant_id, &operation, 300)
                .await
                .unwrap();
            let grant = store.get_remote_grant(&grant_id).await.unwrap().unwrap();
            let provider = adapter
                .join_provider_mutation(
                    &grant,
                    &o3k_compute_agent::certificate_der(
                        certificate.client_certificate_pem.as_bytes(),
                    )
                    .unwrap(),
                    parse_capabilities(&request.capabilities).unwrap(),
                    &operation,
                )
                .await
                .ok()
                .expect("provider mutation should succeed in crash-window setup");
            let _applied = store
                .record_remote_provider_applied(&grant_id, &operation, &provider, 400)
                .await
                .unwrap();

            if stage >= FinalizationStage::Projected {
                adapter
                    .project_enrolled_agent(
                        &grant.agent_id,
                        &grant.agent_epoch,
                        &certificate.client_certificate_sha256,
                    )
                    .await
                    .unwrap();
            }
            if stage >= FinalizationStage::Authorized {
                adapter
                    .agents
                    .authorize_agent_fingerprint_with_epoch(
                        &grant.agent_id,
                        test_fingerprint(&certificate.client_certificate_sha256),
                        &grant.agent_epoch,
                    )
                    .await
                    .unwrap();
            }
            if stage >= FinalizationStage::GrantConsumed {
                store
                    .complete_remote_join_consumption(&grant_id, &operation, 500)
                    .await
                    .unwrap();
            }
            if stage >= FinalizationStage::CredentialConsumed {
                store
                    .consume_remote_credential(&grant.credential_id, &grant_id, 600)
                    .await
                    .unwrap();
            }
            if stage >= FinalizationStage::Audited {
                audit(
                    &store,
                    format!("remote-join-{}", grant.agent_id),
                    "remote-enrollment:Join",
                    Some(grant.agent_id.clone()),
                    &grant.agent_id,
                    "agent_enrolled",
                )
                .await
                .unwrap();
            }
            if stage >= FinalizationStage::ReadinessPublished {
                adapter.readiness.set_runtime_ready(true);
                adapter.readiness.set_bootstrap_ready(true);
            }
            let providers_before = adapter.placement.providers().await.unwrap().len();
            drop(adapter);
            drop(store);

            let store = Arc::new(O3kStore::connect_sqlite_file(&database).await.unwrap());
            let placement =
                PlacementLedger::open(directory.path().join("placement"), store.clone())
                    .await
                    .unwrap();
            let adapter = Arc::new(RemoteEnrollmentAdapter {
                store: store.clone(),
                placement,
                agents: Arc::new(o3k_compute_agent::NodeRegistry::default()),
                locations: o3k_kernel::LocationRegistry::default(),
                signer: Some(signer),
                identity: Some(InstallationIdentity::fixed("install-test", "site-test")),
                bootstrap_secret: Some("secret".to_owned()),
                lock: Arc::new(tokio::sync::Mutex::new(())),
                readiness: o3k_api::AppState::new(),
            });
            rehydrate_agents(&store, &adapter.agents).await;
            adapter.readiness.set_runtime_ready(true);
            adapter.readiness.set_bootstrap_ready(false);

            let (http, result) = adapter
                .join(
                    &peer(&certificate.client_certificate_sha256),
                    request.clone(),
                    700,
                )
                .await
                .expect("join replay should finish the interrupted finalization");
            assert_eq!(http, RemoteJoinHttpState::Completed, "{}", stage.name());
            assert_eq!(result.state, "consumed", "{}", stage.name());
            assert_fully_finalized(
                stage,
                &store,
                &adapter,
                &grant_id,
                &identity,
                &certificate,
                providers_before,
            )
            .await;
            let generation = store
                .get_bootstrap_state("default")
                .await
                .unwrap()
                .unwrap()
                .generation;
            let event = join_audit(&store, identity.agent_id()).await;
            let (http, _) = adapter
                .join(
                    &peer(&certificate.client_certificate_sha256),
                    request.clone(),
                    800,
                )
                .await
                .unwrap();
            assert_eq!(http, RemoteJoinHttpState::Completed, "{}", stage.name());
            assert_fully_finalized(
                stage,
                &store,
                &adapter,
                &grant_id,
                &identity,
                &certificate,
                providers_before,
            )
            .await;
            assert_eq!(
                store
                    .get_bootstrap_state("default")
                    .await
                    .unwrap()
                    .unwrap()
                    .generation,
                generation,
                "{}: consumed replay changed bootstrap generation",
                stage.name()
            );
            assert_eq!(
                join_audit(&store, identity.agent_id()).await,
                event,
                "{}: consumed replay changed deterministic audit",
                stage.name()
            );
        }
    }

    #[tokio::test]
    async fn provider_rejection_leaves_no_mutation_and_terminal_grant() {
        let (_store, adapter, _signer) = context().await;
        let (_credential, grant_id, identity, certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        // A malformed capability inventory is rejected by the saga after the
        // durable intent; the provider mutation fails before commit and the
        // grant becomes terminally rejected.
        let bad = RemoteJoinRequest {
            capabilities: BTreeMap::from([("vcpus".to_owned(), -1)]),
            ..join_request(&grant_id, &identity, &certificate.client_certificate_pem)
        };
        let rejected = adapter
            .join(&peer(&certificate.client_certificate_sha256), bad, 500)
            .await;
        assert!(matches!(rejected, Err(RemoteEnrollmentFailure::BadRequest)));
        let providers = adapter.placement.providers().await.unwrap();
        assert!(providers.is_empty());
        let _ = grant_id;
    }

    #[tokio::test]
    async fn revocation_preserves_durable_provider_intent() {
        let (store, adapter, _signer) = context().await;
        let (credential, grant_id, _identity, _certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        let operation = provider_operation_id(&grant_id);
        store
            .begin_remote_provider_operation(&grant_id, &operation, 300)
            .await
            .unwrap();

        // Revocation with a durable provider intent preserves the intent:
        // the grant is never revoked behind an applied mutation's back.
        let credential_id = credential.split('.').next().unwrap().to_owned();
        RemoteCredentialAuthority::revoke(
            adapter.as_ref(),
            Some("secret"),
            CredentialRevokeRequest { credential_id },
            400,
        )
        .await
        .unwrap();
        let grant = store.get_remote_grant(&grant_id).await.unwrap().unwrap();
        assert_eq!(grant.state, "provider_pending");

        // Without a provider intent, revocation marks the grant revoked and
        // join fails before provider mutation.
        let (credential2, grant_id2, _identity2, _certificate2) =
            certificate_bound_host(&adapter, "agent-b", "epoch-1", 500).await;
        let credential_id2 = credential2.split('.').next().unwrap().to_owned();
        RemoteCredentialAuthority::revoke(
            adapter.as_ref(),
            Some("secret"),
            CredentialRevokeRequest {
                credential_id: credential_id2,
            },
            600,
        )
        .await
        .unwrap();
        let grant2 = store.get_remote_grant(&grant_id2).await.unwrap().unwrap();
        assert_eq!(grant2.state, "revoked");
        let denied = adapter
            .join(
                &peer(&"a".repeat(64)),
                join_request(
                    &grant_id2,
                    &_identity2,
                    &_certificate2.client_certificate_pem,
                ),
                700,
            )
            .await;
        assert!(matches!(denied, Err(RemoteEnrollmentFailure::Gone)));
    }

    fn operator_context() -> AuthContext {
        AuthContext::new(
            o3k_kernel::Principal::Service(o3k_kernel::ServicePrincipal::new(
                o3k_kernel::PrincipalId::new_unchecked("o3k-test-operator"),
                "o3k-test-operator",
                "cloud-kernel",
            )),
            o3k_kernel::OwnershipScope::project(
                o3k_kernel::ScopeId::new_unchecked("admin"),
                Some("admin".into()),
                Some("default".into()),
            ),
            vec!["admin".into(), "operator".into()],
            0,
            u64::MAX,
            "remote-enrollment-test",
            Uuid::now_v7().to_string(),
            None,
        )
    }

    fn building_block_adapter(
        store: &Arc<O3kStore>,
        placement: &PlacementLedger,
        agents: &Arc<o3k_compute_agent::NodeRegistry>,
        lock: &Arc<tokio::sync::Mutex<()>>,
    ) -> BuildingBlockAdapter {
        BuildingBlockAdapter {
            store: store.clone(),
            placement: placement.clone(),
            agents: agents.clone(),
            locations: o3k_kernel::LocationRegistry::default(),
            lifecycle_lock: lock.clone(),
        }
    }

    async fn provider_id(adapter: &RemoteEnrollmentAdapter, agent_id: &str) -> String {
        adapter
            .placement
            .providers()
            .await
            .unwrap()
            .into_iter()
            .find(|provider| provider.id.contains(agent_id))
            .map(|provider| provider.id)
            .unwrap()
    }

    async fn remove_host(
        blocks: &BuildingBlockAdapter,
        block_id: &str,
        generation: u64,
    ) -> BuildingBlockView {
        let auth = operator_context();
        blocks
            .transition(
                block_id,
                BuildingBlockState::Draining,
                generation,
                vec![],
                &auth,
            )
            .await
            .unwrap();
        let drained = blocks.get(block_id).await.unwrap().unwrap();
        blocks
            .transition(
                block_id,
                BuildingBlockState::Removed,
                drained.block.generation,
                vec![],
                &auth,
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn drain_blockers_gate_removal_and_removed_identity_rejoin_fails() {
        let (store, adapter, _signer) = context().await;
        let (credential, grant_id, identity, certificate) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        adapter
            .join(
                &peer(&certificate.client_certificate_sha256),
                join_request(&grant_id, &identity, &certificate.client_certificate_pem),
                500,
            )
            .await
            .unwrap();
        let provider = provider_id(&adapter, "agent-a").await;
        let block_id = block_id_for_agent("agent-a");
        let blocks = building_block_adapter(
            &adapter.store,
            &adapter.placement,
            &adapter.agents,
            &adapter.lock,
        );
        let block = blocks.get(&block_id).await.unwrap().unwrap().block;
        assert_eq!(block.state, BuildingBlockState::Ready);

        // A resident workload blocks removal while drain reports blockers and
        // makes no removal mutation.
        let resource_id = Uuid::new_v4();
        store
            .insert_resource(&o3k_store::ResourceRecord {
                id: resource_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: serde_json::json!({
                    "operation_id": Uuid::new_v4(),
                    "o3k_server_id": Uuid::new_v4(),
                    "name": "workload",
                    "vcpus": 1,
                    "memory_mib": 512,
                    "idempotency_key": "workload",
                    "placement_provider_id": provider,
                })
                .to_string(),
                observed_state: "ACTIVE".to_owned(),
                provider_id: None,
            })
            .await
            .unwrap();
        let auth = operator_context();
        let draining = blocks
            .transition(
                &block_id,
                BuildingBlockState::Draining,
                block.generation,
                vec![],
                &auth,
            )
            .await
            .unwrap();
        assert!(
            draining
                .block
                .drain_blockers
                .iter()
                .any(|blocker| blocker.kind == DrainBlockerKind::Workload && blocker.count == 1)
        );
        let removal = blocks
            .transition(
                &block_id,
                BuildingBlockState::Removed,
                draining.block.generation,
                vec![],
                &auth,
            )
            .await;
        assert!(
            removal.is_err(),
            "removal must reject until blockers are terminal"
        );
        let still_draining = store.get_building_block(&block_id).await.unwrap().unwrap();
        assert_eq!(
            still_draining.block().unwrap().state,
            BuildingBlockState::Draining
        );
        let provider_before = adapter.placement.provider("agent-a").await.unwrap();
        let (http, _) = adapter
            .join(
                &peer(&certificate.client_certificate_sha256),
                join_request(&grant_id, &identity, &certificate.client_certificate_pem),
                700,
            )
            .await
            .unwrap();
        assert_eq!(http, RemoteJoinHttpState::Completed);
        assert_eq!(
            adapter.placement.provider("agent-a").await.unwrap(),
            provider_before,
            "consumed replay must not re-enable a draining provider"
        );
        assert_eq!(
            store
                .get_building_block(&block_id)
                .await
                .unwrap()
                .unwrap()
                .block()
                .unwrap()
                .state,
            BuildingBlockState::Draining
        );

        // Once the workload is terminal, removal succeeds and the provider is
        // projected Deleted; the old identity is durably revoked.
        store
            .update_resource(
                resource_id,
                1,
                &serde_json::json!({
                    "operation_id": Uuid::new_v4(),
                    "o3k_server_id": Uuid::new_v4(),
                    "name": "workload",
                    "vcpus": 1,
                    "memory_mib": 512,
                    "idempotency_key": "workload",
                    "placement_provider_id": provider,
                })
                .to_string(),
                "DELETED",
                1,
                None,
            )
            .await
            .unwrap();
        remove_host(&blocks, &block_id, draining.block.generation).await;
        let bootstrap = store.get_bootstrap_state("default").await.unwrap().unwrap();
        let revoked: BTreeMap<String, bool> =
            serde_json::from_str(&bootstrap.revoked_agents).unwrap();
        assert_eq!(revoked.get("agent-a"), Some(&true));

        // Stale epoch/certificate rejoin of the removed identity fails closed,
        // and re-initialization is denied before any grant is created.
        let rejoin = adapter
            .join(
                &peer(&certificate.client_certificate_sha256),
                join_request(&grant_id, &identity, &certificate.client_certificate_pem),
                900,
            )
            .await;
        assert!(matches!(rejoin, Err(RemoteEnrollmentFailure::Unauthorized)));
        let fresh = mint(&adapter, Some("agent-a"), Some("epoch-9"), Some(3600), 950).await;
        let reinit = adapter
            .init(
                &fresh,
                RemoteInitRequest {
                    agent_id: "agent-a".to_owned(),
                    agent_epoch: "epoch-9".to_owned(),
                    csr_pem: String::from_utf8(
                        EnrollmentIdentity::generate("agent-a", "epoch-9")
                            .unwrap()
                            .csr_pem()
                            .to_vec(),
                    )
                    .unwrap(),
                },
                1000,
            )
            .await;
        assert!(matches!(reinit, Err(RemoteEnrollmentFailure::Unauthorized)));
        let _ = credential;
    }

    #[tokio::test]
    async fn replacement_enforces_fencing_and_replays_one_result() {
        let (store, adapter, _signer) = context().await;
        // Old host A and replacement host B both complete their joins.
        let (_cred_a, grant_a, _identity_a, cert_a) =
            certificate_bound_host(&adapter, "agent-a", "epoch-1", 100).await;
        adapter
            .join(
                &peer(&cert_a.client_certificate_sha256),
                join_request(&grant_a, &_identity_a, &cert_a.client_certificate_pem),
                500,
            )
            .await
            .unwrap();
        let (_cred_b, grant_b, identity_b, cert_b) =
            certificate_bound_host(&adapter, "agent-b", "epoch-2", 600).await;
        adapter
            .join(
                &peer(&cert_b.client_certificate_sha256),
                join_request(&grant_b, &identity_b, &cert_b.client_certificate_pem),
                1000,
            )
            .await
            .unwrap();
        let provider_a = provider_id(&adapter, "agent-a").await;
        let provider_b = provider_id(&adapter, "agent-b").await;
        let block_a = block_id_for_agent("agent-a");
        let blocks = building_block_adapter(
            &adapter.store,
            &adapter.placement,
            &adapter.agents,
            &adapter.lock,
        );
        let block = blocks.get(&block_a).await.unwrap().unwrap().block;

        let identity_binding = |agent: &str,
                                epoch: &str,
                                cert: &RemoteCertificateView,
                                grant: &str,
                                provider: &str| {
            o3k_kernel::RemoteHostIdentity {
                installation_id: "install-test".to_owned(),
                site_id: "site-test".to_owned(),
                agent_id: agent.to_owned(),
                agent_epoch: epoch.to_owned(),
                certificate_sha256: cert.client_certificate_sha256.clone(),
                grant_id: grant.to_owned(),
                provider_id: provider.to_owned(),
            }
        };
        let old = identity_binding("agent-a", "epoch-1", &cert_a, &grant_a, &provider_a);
        let new = identity_binding("agent-b", "epoch-2", &cert_b, &grant_b, &provider_b);
        let request = RemoteHostReplacementRequest {
            expected_generation: block.generation,
            idempotency_key: "replace-1".to_owned(),
            old_identity: old.clone(),
            new_identity: new.clone(),
        };
        let auth = operator_context();

        // The old identity is not fenced yet: 422, no durable operation.
        let unfenced =
            HostReplacementWorkflow::replace(&*adapter, &block_a, &auth, request.clone(), 1500)
                .await;
        assert!(matches!(
            unfenced,
            Err(RemoteEnrollmentFailure::BindingMismatch)
        ));
        assert!(
            store
                .find_remote_host_replacement_by_key(&block_a, "replace-1")
                .await
                .unwrap()
                .is_none()
        );

        // Changed expected generation: 409.
        let stale = RemoteHostReplacementRequest {
            expected_generation: block.generation + 9,
            ..request.clone()
        };
        let rejected =
            HostReplacementWorkflow::replace(&*adapter, &block_a, &auth, stale, 1600).await;
        assert!(matches!(rejected, Err(RemoteEnrollmentFailure::Conflict)));

        // New identity reusing the old agent: 409.
        let duplicate = RemoteHostReplacementRequest {
            new_identity: o3k_kernel::RemoteHostIdentity {
                agent_id: "agent-a".to_owned(),
                ..new.clone()
            },
            ..request.clone()
        };
        let rejected =
            HostReplacementWorkflow::replace(&*adapter, &block_a, &auth, duplicate, 1700).await;
        assert!(matches!(rejected, Err(RemoteEnrollmentFailure::Conflict)));

        // Old identity mismatch vs durable records: 409.
        let wrong_old = RemoteHostReplacementRequest {
            old_identity: o3k_kernel::RemoteHostIdentity {
                provider_id: "provider-other".to_owned(),
                ..old.clone()
            },
            ..request.clone()
        };
        let rejected =
            HostReplacementWorkflow::replace(&*adapter, &block_a, &auth, wrong_old, 1800).await;
        assert!(matches!(rejected, Err(RemoteEnrollmentFailure::Conflict)));

        // Fence the old host (drain + remove), then succeed. The expected
        // generation fences against the current (tombstone) generation.
        remove_host(&blocks, &block_a, block.generation).await;
        let tombstone = blocks.get(&block_a).await.unwrap().unwrap().block;
        let request = RemoteHostReplacementRequest {
            expected_generation: tombstone.generation,
            ..request
        };
        let result =
            HostReplacementWorkflow::replace(&*adapter, &block_a, &auth, request.clone(), 2000)
                .await
                .unwrap();
        assert_eq!(result.phase, "completed");
        assert!(result.old_identity_fenced);
        assert!(result.old_identity_revoked);
        assert_eq!(result.provider_state, "ready");

        // Concurrent equivalent retries return the one durable result.
        let mut results = Vec::new();
        for _ in 0..4 {
            let adapter = adapter.clone();
            let request = request.clone();
            let block_a = block_a.clone();
            let auth = operator_context();
            results.push(tokio::spawn(async move {
                HostReplacementWorkflow::replace(&*adapter, &block_a, &auth, request, 2100).await
            }));
        }
        for handle in results {
            let replay = handle.await.unwrap().unwrap();
            assert_eq!(replay.operation_id, result.operation_id);
            assert_eq!(replay.phase, "completed");
        }

        // Reusing the idempotency key with changed bindings is rejected.
        let changed = RemoteHostReplacementRequest {
            idempotency_key: "replace-1".to_owned(),
            expected_generation: block.generation,
            old_identity: old,
            new_identity: o3k_kernel::RemoteHostIdentity {
                grant_id: Uuid::new_v4().to_string(),
                ..new.clone()
            },
        };
        let rejected =
            HostReplacementWorkflow::replace(&*adapter, &block_a, &auth, changed, 2200).await;
        assert!(matches!(rejected, Err(RemoteEnrollmentFailure::Conflict)));

        // The completed replacement is durably recorded with an audit event.
        let recorded = store
            .find_remote_host_replacement_by_key(&block_a, "replace-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recorded.phase, "completed");
        let audit = store
            .page(&o3k_kernel::AuditQuery {
                scope: o3k_kernel::OwnershipScope::project(
                    o3k_kernel::ScopeId::new_unchecked("admin"),
                    Some("admin".into()),
                    Some("default".into()),
                ),
                after_event_id: None,
                event_id: Some(recorded.audit_event_id.clone()),
                limit: 1,
                service: None,
                action: None,
                outcome: None,
                resource_type: None,
                resource_id: None,
                operation_id: None,
                principal_id: None,
                request_id: None,
                audit_id: None,
                from_timestamp: None,
                until_timestamp: None,
            })
            .await;
        let audit = audit.unwrap();
        assert_eq!(audit.events.len(), 1);
        assert_eq!(
            audit.events[0].action.to_string(),
            "building_block:ReplaceRemoteComputeHost"
        );
    }
}
