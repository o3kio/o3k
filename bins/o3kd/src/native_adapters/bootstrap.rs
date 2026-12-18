use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
};

use async_trait::async_trait;
use chrono::Utc;
use sha2::{Digest, Sha256};
use uuid::Uuid;

fn installation_diagnostic_identity() -> Option<String> {
    let data_dir = std::env::var_os("O3K_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/o3k"));
    #[cfg(target_os = "linux")]
    {
        o3k_store::installation_token(&data_dir).ok().map(|token| {
            // The installation token authenticates the local backup socket.
            // Keep diagnostics correlation-only; never emit the token itself.
            let fingerprint = Sha256::digest(token);
            format!("sha256:{fingerprint:x}")
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = data_dir;
        None
    }
}

use o3k_kernel::{
    AuthContext, BootstrapPhase, BootstrapState, BuildingBlock, BuildingBlockState, OwnershipScope,
    Principal, PrincipalId, ScopeId, ServicePrincipal,
};
use o3k_native_api::bootstrap::{
    BootstrapFailure, BootstrapWorkflow, ClientConfig, InitRequest, InitResponse, JoinRequest,
    JoinResponse,
};
use o3k_native_api::building_block::BuildingBlockReader;
use o3k_placement::{Inventory, PlacementLedger};
use o3k_store::{
    BootstrapRepository, BootstrapStateRecord, EnrollmentGrantRecord, EnrollmentResultRecord,
    O3kStore,
};

/// Durable enrollment-grant adapter.  The store retains only the token digest;
/// plaintext bearer material is never passed to or returned by this boundary.
pub struct StoreEnrollmentGrants(pub Arc<O3kStore>);

#[async_trait]
impl o3k_compute_agent::AsyncDurableEnrollmentGrants for StoreEnrollmentGrants {
    async fn lookup(
        &self,
        grant_id: &str,
        token_digest_hex: &str,
        now_unix_ms: u64,
    ) -> Result<o3k_compute_agent::EnrollmentGrantBinding, o3k_compute_agent::EnrollmentIssueError>
    {
        let record = self
            .0
            .get_enrollment_grant(grant_id)
            .await
            .map_err(|_| o3k_compute_agent::EnrollmentIssueError::State)?
            .ok_or(o3k_compute_agent::EnrollmentIssueError::UnauthorizedGrant)?;
        if record.token_digest != token_digest_hex || now_unix_ms >= record.expires_at_unix_ms {
            return Err(o3k_compute_agent::EnrollmentIssueError::UnauthorizedGrant);
        }
        Ok(o3k_compute_agent::EnrollmentGrantBinding {
            grant_id: record.grant_id,
            token_digest: decode_digest(&record.token_digest)
                .ok_or(o3k_compute_agent::EnrollmentIssueError::State)?,
            agent_id: record.agent_id,
            agent_epoch: record.agent_epoch,
            expires_at_unix_ms: record.expires_at_unix_ms,
            consumed_at_unix_ms: record.used_at_unix_ms,
        })
    }

    async fn existing_issue(
        &self,
        grant_id: &str,
        token_digest_hex: &str,
        agent_id: &str,
        agent_epoch: &str,
        csr_sha256: &str,
        now_unix_ms: u64,
    ) -> Result<Option<o3k_compute_agent::IssuedEnrollment>, o3k_compute_agent::EnrollmentIssueError>
    {
        let result = self
            .0
            .get_enrollment_result(grant_id)
            .await
            .map_err(|_| o3k_compute_agent::EnrollmentIssueError::State)?;
        let Some(result) = result else {
            return Ok(None);
        };
        if result.token_digest != token_digest_hex
            || result.agent_id != agent_id
            || result.agent_epoch != agent_epoch
            || result.csr_sha256 != csr_sha256
            || result.certificate_expires_at_unix_ms <= now_unix_ms
        {
            return Err(o3k_compute_agent::EnrollmentIssueError::UnauthorizedGrant);
        }
        let issued = issued_from_result(&result);
        let fingerprint = o3k_compute_agent::validate_issued_enrollment(&issued, now_unix_ms)
            .map_err(|_| o3k_compute_agent::EnrollmentIssueError::UnauthorizedGrant)?;
        if fingerprint != result.certificate_fingerprint_sha256 {
            return Err(o3k_compute_agent::EnrollmentIssueError::UnauthorizedGrant);
        }
        Ok(Some(issued))
    }

    async fn complete_issue(
        &self,
        issue: &o3k_compute_agent::DurableEnrollmentIssue,
        now_unix_ms: u64,
    ) -> Result<o3k_compute_agent::IssuedEnrollment, o3k_compute_agent::EnrollmentIssueError> {
        let result = EnrollmentResultRecord {
            grant_id: issue.grant_id.clone(),
            agent_id: issue.agent_id.clone(),
            agent_epoch: issue.agent_epoch.clone(),
            token_digest: issue.token_digest_hex.clone(),
            csr_sha256: issue.csr_sha256.clone(),
            certificate_fingerprint_sha256: issue.certificate_fingerprint_sha256.clone(),
            client_certificate_chain_pem: String::from_utf8(
                issue.issued.client_certificate_chain_pem.clone(),
            )
            .map_err(|_| o3k_compute_agent::EnrollmentIssueError::Signer)?,
            ca_certificate_pem: String::from_utf8(issue.issued.ca_certificate_pem.clone())
                .map_err(|_| o3k_compute_agent::EnrollmentIssueError::Signer)?,
            ca_fingerprint_sha256: issue.issued.ca_fingerprint_sha256.clone(),
            certificate_expires_at_unix_ms: issue.issued.certificate_expires_at_unix_ms,
            rotation_deadline_unix_ms: issue.issued.rotation_deadline_unix_ms,
            issued_at_unix_ms: issue.issued_at_unix_ms,
            registered_at_unix_ms: None,
        };
        let persisted = self
            .0
            .complete_enrollment_issue(&result, now_unix_ms)
            .await
            .map_err(|_| o3k_compute_agent::EnrollmentIssueError::UnauthorizedGrant)?;
        Ok(issued_from_result(&persisted))
    }
}

fn issued_from_result(result: &EnrollmentResultRecord) -> o3k_compute_agent::IssuedEnrollment {
    o3k_compute_agent::IssuedEnrollment {
        agent_id: result.agent_id.clone(),
        agent_epoch: result.agent_epoch.clone(),
        client_certificate_chain_pem: result.client_certificate_chain_pem.as_bytes().to_vec(),
        ca_certificate_pem: result.ca_certificate_pem.as_bytes().to_vec(),
        ca_fingerprint_sha256: result.ca_fingerprint_sha256.clone(),
        certificate_expires_at_unix_ms: result.certificate_expires_at_unix_ms,
        rotation_deadline_unix_ms: result.rotation_deadline_unix_ms,
    }
}

fn decode_digest(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut out = [0_u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(out)
}

use crate::native_adapters::BuildingBlockAdapter;

const STATE_ID: &str = "default";
const GRANT_TTL_MS: u64 = 5 * 60 * 1000;

pub struct BootstrapAdapter {
    pub store: Arc<O3kStore>,
    pub placement: PlacementLedger,
    pub agents: Arc<o3k_compute_agent::NodeRegistry>,
    pub locations: o3k_kernel::LocationRegistry,
    pub bootstrap_secret: Option<String>,
    pub lock: Arc<tokio::sync::Mutex<()>>,
    /// Runtime readiness projection.  The durable bootstrap row remains the
    /// authority; this handle only publishes its latest phase to the
    /// independent readiness gate after a successful durable write.
    pub readiness: o3k_api::AppState,
}

fn now_ms() -> u64 {
    Utc::now().timestamp_millis().max(0) as u64
}
fn digest(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn client_config(profile: &str) -> ClientConfig {
    ClientConfig {
        api_url: std::env::var("O3K_API_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:18080/o3k/v1".into()),
        discovery_path: "/services".into(),
        profile_id: profile.into(),
    }
}

async fn record_bootstrap_audit(
    store: &O3kStore,
    event_id: String,
    action: &str,
    resource_id: Option<String>,
    reason: &str,
) -> Result<(), BootstrapFailure> {
    let result = store
        .insert_audit_event(&o3k_store::AuditEventRecord {
            event_id,
            timestamp: Utc::now().to_rfc3339(),
            request_id: Uuid::now_v7().to_string(),
            audit_id: Uuid::now_v7().to_string(),
            principal_id: "o3k-bootstrap".into(),
            principal_kind: "service".into(),
            effective_scope: "admin".into(),
            effective_scope_kind: "project".into(),
            service: "cloud-kernel".into(),
            action: action.into(),
            resource_type: Some("cloud:bootstrap".into()),
            resource_id,
            owner_scope: Some("admin".into()),
            owner_scope_kind: Some("project".into()),
            operation_id: None,
            outcome: "succeeded".into(),
            reason_category: Some(reason.into()),
        })
        .await;
    match result {
        Ok(()) | Err(o3k_store::StoreError::AuditEventConflict) => Ok(()),
        Err(_) => Err(BootstrapFailure::Internal),
    }
}

async fn enroll_joined_building_block(
    adapter: &BuildingBlockAdapter,
    expected: BuildingBlock,
) -> Result<(), String> {
    let current = match adapter.get(&expected.id).await? {
        Some(view) => {
            let block = &view.block;
            if block.execution_identity != expected.execution_identity
                || block.resource_provider_ids != expected.resource_provider_ids
                || block.failure_domain_id != expected.failure_domain_id
                || block.cloud_profile_id != expected.cloud_profile_id
                || !matches!(
                    block.state,
                    BuildingBlockState::Enrolling | BuildingBlockState::Ready
                )
            {
                return Err("building block conflicts with authenticated join".into());
            }
            view
        }
        None => adapter.enroll(expected, &principal_context()).await?,
    };
    match current.block.state {
        BuildingBlockState::Ready => Ok(()),
        BuildingBlockState::Enrolling => {
            adapter
                .transition_locked(
                    &current.block.id,
                    BuildingBlockState::Ready,
                    current.block.generation,
                    &principal_context(),
                )
                .await?;
            Ok(())
        }
        _ => Err("building block is not eligible to become ready".into()),
    }
}

async fn ensure_joined_building_block_ready(
    adapter: &BuildingBlockAdapter,
    id: &str,
) -> Result<(), String> {
    let current = adapter
        .get(id)
        .await?
        .ok_or_else(|| "joined building block is missing".to_owned())?;
    match current.block.state {
        BuildingBlockState::Ready => Ok(()),
        BuildingBlockState::Enrolling => {
            adapter
                .transition_locked(
                    id,
                    BuildingBlockState::Ready,
                    current.block.generation,
                    &principal_context(),
                )
                .await?;
            Ok(())
        }
        _ => Err("joined building block is not ready".into()),
    }
}

fn principal_context() -> AuthContext {
    AuthContext::new(
        Principal::Service(ServicePrincipal::new(
            PrincipalId::new_unchecked("o3k-bootstrap"),
            "o3k-bootstrap",
            "cloud-kernel",
        )),
        OwnershipScope::project(
            ScopeId::new_unchecked("admin"),
            Some("admin".into()),
            Some("default".into()),
        ),
        vec!["admin".into(), "operator".into()],
        0,
        u64::MAX,
        "bootstrap",
        Uuid::now_v7().to_string(),
        None,
    )
}

fn state_from_record(record: BootstrapStateRecord) -> Result<BootstrapState, BootstrapFailure> {
    let phase = match record.phase.as_str() {
        "uninitialized" => BootstrapPhase::Uninitialized,
        "initialized" => BootstrapPhase::Initialized,
        "enrolling" => BootstrapPhase::Enrolling,
        "ready" => BootstrapPhase::Ready,
        "failed" => BootstrapPhase::Failed,
        _ => return Err(BootstrapFailure::Internal),
    };
    let enrolled_agents =
        serde_json::from_str(&record.enrolled_agents).map_err(|_| BootstrapFailure::Internal)?;
    Ok(BootstrapState {
        generation: record.generation,
        phase,
        cloud_identity_id: record.cloud_identity_id,
        cloud_profile_id: record.cloud_profile_id,
        enrolled_agents,
    })
}
fn state_record(state: &BootstrapState) -> Result<BootstrapStateRecord, BootstrapFailure> {
    Ok(BootstrapStateRecord {
        state_id: STATE_ID.into(),
        generation: state.generation,
        phase: serde_json::to_string(&state.phase)
            .map_err(|_| BootstrapFailure::Internal)?
            .trim_matches('"')
            .into(),
        cloud_identity_id: state.cloud_identity_id.clone(),
        cloud_profile_id: state.cloud_profile_id.clone(),
        enrolled_agents: serde_json::to_string(&state.enrolled_agents)
            .map_err(|_| BootstrapFailure::Internal)?,
        enrolled_agent_epochs: "{}".into(),
        revoked_agents: "{}".into(),
        updated_at: Utc::now().to_rfc3339(),
    })
}

fn parse_agent_epochs(value: &str) -> Result<BTreeMap<String, String>, BootstrapFailure> {
    serde_json::from_str(value).map_err(|_| BootstrapFailure::Internal)
}

fn parse_revoked_agents(value: &str) -> Result<BTreeMap<String, bool>, BootstrapFailure> {
    serde_json::from_str(value).map_err(|_| BootstrapFailure::Internal)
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

fn parse_capabilities(
    value: &serde_json::Value,
) -> Result<o3k_compute_agent::proto::Capabilities, BootstrapFailure> {
    let object = value.as_object();
    let string = |name: &str, default: &str| {
        object
            .and_then(|o| o.get(name))
            .and_then(serde_json::Value::as_str)
            .unwrap_or(default)
            .to_owned()
    };
    let u32_value = |name: &str| {
        object
            .and_then(|o| o.get(name))
            .and_then(serde_json::Value::as_u64)
            .map(u32::try_from)
            .transpose()
            .map_err(|_| BootstrapFailure::Invalid)
            .map(|v| v.unwrap_or_default())
    };
    let u64_value = |name: &str| {
        Ok(object
            .and_then(|o| o.get(name))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_default())
    };
    let strings = |name: &str| {
        object
            .and_then(|o| o.get(name))
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|item| {
                        item.as_str()
                            .map(str::to_owned)
                            .ok_or(BootstrapFailure::Invalid)
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()
            .map(|v| v.unwrap_or_default())
    };
    let flags = object
        .and_then(|o| o.get("flags"))
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    let item = item.as_object().ok_or(BootstrapFailure::Invalid)?;
                    Ok(o3k_compute_agent::proto::CapabilityFlag {
                        name: item
                            .get("name")
                            .and_then(serde_json::Value::as_str)
                            .ok_or(BootstrapFailure::Invalid)?
                            .to_owned(),
                        supported: item
                            .get("supported")
                            .and_then(serde_json::Value::as_bool)
                            .ok_or(BootstrapFailure::Invalid)?,
                        bounded_value: item
                            .get("bounded_value")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                    })
                })
                .collect::<Result<Vec<_>, BootstrapFailure>>()
        })
        .transpose()
        .map(|v| v.unwrap_or_default())?;
    Ok(o3k_compute_agent::proto::Capabilities {
        architecture: string("architecture", "unknown"),
        agent_provider_name: string("provider_name", "o3k-bootstrap"),
        agent_provider_version: string("provider_version", "1"),
        max_vcpus: u32_value("max_vcpus")?,
        max_memory_mib: u64_value("max_memory_mib")?,
        disk_formats: strings("disk_formats")?,
        lifecycle_actions: strings("lifecycle_actions")?,
        console_log: object
            .and_then(|o| o.get("console_log"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        max_console_log_bytes: u64_value("max_console_log_bytes")?,
        flags,
        max_disk_gb: u64_value("max_disk_gb")?,
    })
}

#[async_trait]
impl BootstrapWorkflow for BootstrapAdapter {
    async fn init(
        &self,
        request: InitRequest,
        bootstrap_secret: Option<&str>,
    ) -> Result<InitResponse, BootstrapFailure> {
        let configured = self
            .bootstrap_secret
            .as_deref()
            .ok_or(BootstrapFailure::Unauthorized)?;
        if bootstrap_secret != Some(configured) {
            return Err(BootstrapFailure::Unauthorized);
        }
        let _guard = self.lock.lock().await;
        let init_request_id = request.request_id.clone();
        let profile_id = request.profile_id.unwrap_or_else(|| "default".into());
        if request
            .agent_id
            .as_deref()
            .is_some_and(|agent| agent.trim().is_empty())
        {
            return Err(BootstrapFailure::Invalid);
        }
        // `init` is intentionally repeatable for an already bootstrapped
        // cloud.  The disposable TestLab bootstrap performs one canonical
        // init before the P15.7 journey enrolls additional real hosts.  Do
        // not rewrite an existing profile with an unconditional
        // `expected_generation = None`: the store must reject that stale
        // write, and turning that rejection into a 409 makes a valid
        // idempotent init unusable.  Reuse the durable profile after
        // validating it instead; only a genuinely fresh profile is inserted.
        let profile = if let Some(record) = self
            .store
            .get_cloud_profile(&profile_id)
            .await
            .map_err(|_| BootstrapFailure::Internal)?
        {
            let profile = record.profile().map_err(|_| BootstrapFailure::Internal)?;
            if profile.profile_id != profile_id {
                return Err(BootstrapFailure::Conflict);
            }
            profile
        } else {
            let mut profile = o3k_kernel::CloudProfile::implicit_default();
            profile.profile_id = profile_id.clone();
            let record =
                o3k_store::CloudProfileRecord::from_profile(&profile, Utc::now().to_rfc3339())
                    .map_err(|_| BootstrapFailure::Internal)?;
            self.store
                .upsert_cloud_profile(&record, None)
                .await
                .map_err(|_| BootstrapFailure::Conflict)?;
            profile
        };
        let cloud_identity_id = "cloud-default";
        let previous_record = self
            .store
            .get_bootstrap_state(STATE_ID)
            .await
            .map_err(|_| BootstrapFailure::Internal)?;
        let mut state = previous_record
            .clone()
            .map(state_from_record)
            .transpose()?
            .unwrap_or_else(BootstrapState::uninitialized);
        state
            .initialize(cloud_identity_id, &profile.profile_id)
            .map_err(|_| BootstrapFailure::Conflict)?;
        let mut durable = state_record(&state)?;
        if let Some(previous) = previous_record {
            // Reinitialization must preserve durable epoch fencing and
            // revocation state; malformed metadata fails closed.
            parse_agent_epochs(&previous.enrolled_agent_epochs)?;
            parse_revoked_agents(&previous.revoked_agents)?;
            durable.enrolled_agent_epochs = previous.enrolled_agent_epochs;
            durable.revoked_agents = previous.revoked_agents;
        }
        self.store
            .upsert_bootstrap_state(&durable)
            .await
            .map_err(|_| BootstrapFailure::Internal)?;
        self.readiness.set_bootstrap_ready(state.is_ready());
        record_bootstrap_audit(
            &self.store,
            format!(
                "bootstrap-init-{}-{}",
                profile.profile_id,
                init_request_id.unwrap_or_else(|| Uuid::now_v7().to_string())
            ),
            "cloud-kernel:Init",
            Some(profile.profile_id.clone()),
            "bootstrap_initialized",
        )
        .await?;
        let issued_at = now_ms();
        let expires_at = issued_at.saturating_add(GRANT_TTL_MS);
        let raw = format!("{}.{}", Uuid::new_v4(), Uuid::new_v4());
        let grant_id = raw.split('.').next().unwrap_or_default().to_owned();
        self.store
            .insert_enrollment_grant(&EnrollmentGrantRecord {
                grant_id,
                agent_id: request.agent_id.unwrap_or_else(|| "*".into()),
                // Init precedes host registration; the epoch is bound when the
                // grant is consumed by the enrollment RPC.
                agent_epoch: request.agent_epoch.unwrap_or_default(),
                token_digest: digest(&raw),
                issued_at_unix_ms: issued_at,
                expires_at_unix_ms: expires_at,
                used_at_unix_ms: None,
            })
            .await
            .map_err(|_| BootstrapFailure::Internal)?;
        Ok(InitResponse {
            phase: "initialized".into(),
            cloud_identity_id: cloud_identity_id.into(),
            cloud_profile_id: profile.profile_id.clone(),
            enrollment_token: Some(raw),
            enrollment_expires_at_unix_ms: Some(expires_at),
            ready: state.is_ready(),
            config: client_config(&profile.profile_id),
        })
    }

    async fn join(&self, request: JoinRequest) -> Result<JoinResponse, BootstrapFailure> {
        self.join_with_request_id(request, "none").await
    }

    async fn join_with_request_id(
        &self,
        request: JoinRequest,
        request_id: &str,
    ) -> Result<JoinResponse, BootstrapFailure> {
        if request.agent_id.trim().is_empty()
            || request.agent_epoch.trim().is_empty()
            || request.enrollment_token.trim().is_empty()
            || request.certificate.trim().is_empty()
        {
            return Err(BootstrapFailure::Invalid);
        }
        if request.inventories.is_empty() {
            return Err(BootstrapFailure::Invalid);
        }
        let _guard = self.lock.lock().await;
        let fingerprint =
            o3k_compute_agent::certificate_fingerprint_sha256(request.certificate.as_bytes())
                .map_err(|_| BootstrapFailure::Invalid)?;
        let (grant_id, _) = request
            .enrollment_token
            .split_once('.')
            .ok_or(BootstrapFailure::Unauthorized)?;
        let grant_id = if let Some(id) = request.enrollment_grant_id.as_deref() {
            if id.trim().is_empty() || id != grant_id {
                return Err(BootstrapFailure::Invalid);
            }
            Some(id.to_owned())
        } else {
            Some(grant_id.to_owned())
        };
        let token_digest = digest(&request.enrollment_token);
        let durable_record = self
            .store
            .get_bootstrap_state(STATE_ID)
            .await
            .map_err(|_| BootstrapFailure::Internal)?;
        // Revocation is durable admission authority and must be checked
        // before consuming a grant or projecting an agent identity.
        let (mut epochs, mut revoked) = match durable_record.as_ref() {
            Some(record) => (
                parse_agent_epochs(&record.enrolled_agent_epochs)?,
                parse_revoked_agents(&record.revoked_agents)?,
            ),
            None => (BTreeMap::new(), BTreeMap::new()),
        };
        let mut state = durable_record
            .clone()
            .map(state_from_record)
            .transpose()?
            .ok_or(BootstrapFailure::Unavailable)?;
        if revoked.get(&request.agent_id).copied().unwrap_or(false) {
            return Err(BootstrapFailure::Unauthorized);
        }
        let stored_issue = self
            .store
            .get_enrollment_result(grant_id.as_deref().ok_or(BootstrapFailure::Unauthorized)?)
            .await
            .map_err(|_| BootstrapFailure::Internal)?;
        let issued_enrollment = if let Some(result) = stored_issue {
            if result.token_digest != token_digest
                || result.agent_id != request.agent_id
                || result.agent_epoch != request.agent_epoch
                || result.certificate_fingerprint_sha256 != fingerprint
            {
                return Err(BootstrapFailure::Unauthorized);
            }
            let issued = issued_from_result(&result);
            let verified_fingerprint =
                o3k_compute_agent::validate_issued_enrollment(&issued, now_ms())
                    .map_err(|_| BootstrapFailure::Unauthorized)?;
            if verified_fingerprint != result.certificate_fingerprint_sha256 {
                return Err(BootstrapFailure::Unauthorized);
            }
            Some(
                self.store
                    .consume_enrollment_result(
                        grant_id.as_deref().ok_or(BootstrapFailure::Unauthorized)?,
                        &token_digest,
                        &request.agent_id,
                        &request.agent_epoch,
                        &fingerprint,
                        now_ms(),
                    )
                    .await
                    .map_err(|_| BootstrapFailure::Unauthorized)?,
            )
        } else {
            None
        };
        let legacy_grant = if issued_enrollment.is_none() {
            let id = grant_id.as_deref().ok_or(BootstrapFailure::Unauthorized)?;
            let grant = self
                .store
                .get_enrollment_grant(id)
                .await
                .map_err(|_| BootstrapFailure::Internal)?
                .ok_or(BootstrapFailure::Unauthorized)?;
            let old_identity_matches = state
                .enrolled_agents
                .get(&request.agent_id)
                .is_some_and(|old| old == &fingerprint);
            if (grant.agent_id != "*" && grant.agent_id != request.agent_id)
                || (!grant.agent_epoch.is_empty() && grant.agent_epoch != request.agent_epoch)
                || grant.token_digest != token_digest
                || (grant.used_at_unix_ms.is_some() && !old_identity_matches)
                || (grant.used_at_unix_ms.is_none() && now_ms() >= grant.expires_at_unix_ms)
            {
                return Err(BootstrapFailure::Unauthorized);
            }
            true
        } else {
            false
        };
        if let Some(region) = request.region.as_deref() {
            if !self.locations.contains_region(region) {
                return Err(BootstrapFailure::Invalid);
            }
            if let Some(az) = request.availability_domain.as_deref()
                && !self
                    .locations
                    .availability_domains_of(region)
                    .iter()
                    .any(|candidate| candidate.id == az)
            {
                return Err(BootstrapFailure::Invalid);
            }
        } else if request.availability_domain.is_some() {
            return Err(BootstrapFailure::Invalid);
        }
        let adapter = BuildingBlockAdapter {
            store: self.store.clone(),
            placement: self.placement.clone(),
            agents: self.agents.clone(),
            locations: self.locations.clone(),
            lifecycle_lock: self.lock.clone(),
        };
        if let Some(old) = state.enrolled_agents.get(&request.agent_id) {
            if old != &fingerprint {
                return Err(BootstrapFailure::Conflict);
            }
            self.agents
                .authorize_agent_fingerprint_with_epoch(
                    &request.agent_id,
                    Sha256::digest(
                        &o3k_compute_agent::certificate_der(request.certificate.as_bytes())
                            .map_err(|_| BootstrapFailure::Unauthorized)?,
                    )
                    .into(),
                    &request.agent_epoch,
                )
                .await
                .map_err(|_| BootstrapFailure::Internal)?;
            // Re-project the durable enrolled identity into the live agent
            // registry when no live registration exists — e.g. after an
            // o3kd restart or an uninstall/reinstall cycle, where the
            // canonical join legitimately arrives before the compute agent
            // reconnects (the installer defers the agent start until after
            // the join). Without this the BuildingBlock readiness view
            // rejects the joined block with "unknown execution identity"
            // and every reinstall deadlocks at the join (issue #971). The
            // request certificate was authenticated above against the
            // durable enrolled fingerprint, so the projection can only
            // restore the durable truth, never mint a new identity. When a
            // live registration already exists (plain rerun), leave it
            // untouched: replacing it would trip the epoch lease fence.
            if self.agents.snapshot(&request.agent_id).await.is_none()
                && let (Ok(capabilities), Ok(certificate_der)) = (
                    parse_capabilities(&request.capabilities),
                    o3k_compute_agent::certificate_der(request.certificate.as_bytes()),
                )
            {
                let replay_registration = self
                    .agents
                    .register_prepared(
                        &request.agent_id,
                        &request.agent_epoch,
                        &certificate_der,
                        capabilities,
                    )
                    .await;
                match replay_registration {
                    Ok(_) => tracing::info!(
                        target: "o3kd::bootstrap",
                        origin = "authenticated_join_replay",
                        bootstrap_phase = ?state.phase,
                        canonical_node_id = %request.agent_id,
                        agent_principal = %request.agent_id,
                        agent_epoch = %request.agent_epoch,
                        request_id,
                        operation_id = "none",
                        controller_instance_id = ?std::env::var("O3K_CONTROLLER_INSTANCE_ID").ok(),
                        process_id = std::process::id(),
                        enrollment_order = "agent_reprojection_before_building_block_readiness",
                        "replayed agent registration succeeded"
                    ),
                    Err(_error) => {
                        tracing::warn!(
                        target: "o3kd::bootstrap",
                        origin = "authenticated_join_replay",
                        bootstrap_phase = ?state.phase,
                        canonical_node_id = %request.agent_id,
                        agent_principal = %request.agent_id,
                        agent_epoch = %request.agent_epoch,
                        request_id,
                        operation_id = "none",
                        controller_instance_id = ?std::env::var("O3K_CONTROLLER_INSTANCE_ID").ok(),
                        process_id = std::process::id(),
                        transaction_outcome = "replay_registration_rejected",
                        enrollment_order = "agent_reprojection_before_building_block_readiness",
                        error_kind = "agent_registration_error",
                        "replayed agent registration failed"
                        );
                        return Err(BootstrapFailure::Internal);
                    }
                }
            }
            let block_id = Uuid::new_v5(
                &Uuid::NAMESPACE_URL,
                format!("o3k:building-block:{}", request.agent_id).as_bytes(),
            )
            .to_string();
            ensure_joined_building_block_ready(&adapter, &block_id)
                .await
                .map_err(|error| {
                    tracing::warn!(
                        target: "o3kd::bootstrap",
                        agent_id = %request.agent_id,
                        error = %error,
                        "replayed bootstrap join has no ready building block"
                    );
                    BootstrapFailure::Conflict
                })?;
            // Publish readiness only after the live identity and its joined
            // building block have both been re-established. A failed replay
            // must not leave the process readiness gate claiming bootstrap
            // success.
            self.readiness.set_bootstrap_ready(state.is_ready());
            return Ok(JoinResponse {
                phase: "ready".into(),
                agent_id: request.agent_id.clone(),
                execution_identity: request.agent_id.clone(),
                certificate_fingerprint: fingerprint,
                resource_provider_id: request.agent_id.clone(),
                building_block_id: block_id,
                ready: true,
                config: client_config(&state.cloud_profile_id),
            });
        }
        if issued_enrollment.as_ref().is_some_and(|issued| {
            issued.agent_id != request.agent_id || issued.agent_epoch != request.agent_epoch
        }) {
            return Err(BootstrapFailure::Unauthorized);
        }
        let capabilities = parse_capabilities(&request.capabilities)?;
        let certificate_der = o3k_compute_agent::certificate_der(request.certificate.as_bytes())
            .map_err(|_| BootstrapFailure::Invalid)?;
        // Capture the durable and authenticated context before provider
        // mutation.  These fields are identifiers/epochs only; enrollment
        // tokens and certificate material are deliberately excluded.
        let (existing_provider_id, existing_provider_lookup_status) =
            match self.placement.provider_id_for_node(&request.agent_id).await {
                Ok(Some(provider_id)) => (Some(provider_id), "found"),
                Ok(None) => (None, "absent"),
                Err(error) => {
                    let status = match error {
                        o3k_placement::PlacementError::Store(o3k_store::StoreError::Database(
                            _,
                        )) => "database_error",
                        o3k_placement::PlacementError::Store(o3k_store::StoreError::Corrupt(_)) => {
                            "corrupt_state"
                        }
                        _ => "lookup_error",
                    };
                    (None, status)
                }
            };
        let controller_instance_id = std::env::var("O3K_CONTROLLER_INSTANCE_ID").ok();
        tracing::info!(
            target: "o3kd::bootstrap",
            origin = "authenticated_join",
            bootstrap_phase = ?state.phase,
            site_identity = %state.cloud_identity_id,
            cloud_profile_id = %state.cloud_profile_id,
            canonical_node_id = %request.agent_id,
            requested_provider_id = %request.agent_id,
            existing_provider_id = ?existing_provider_id,
            existing_provider_lookup_status,
            agent_principal = %request.agent_id,
            agent_epoch = %request.agent_epoch,
            enrollment_grant_id = ?grant_id,
            request_id,
            operation_id = "none",
            certificate_fingerprint = %fingerprint,
            controller_instance_id = ?controller_instance_id,
            process_id = std::process::id(),
            enrollment_order = "agent_registration_then_provider_registration",
            "bootstrap provider registration start"
        );
        self.agents
            .register_prepared(
                &request.agent_id,
                &request.agent_epoch,
                &certificate_der,
                capabilities,
            )
            .await
            .map_err(|_| BootstrapFailure::Unauthorized)?;
        let provider = self
            .placement
            .register_provider_hierarchical_with_context(
                &request.agent_id,
                parse_inventory(&request.inventories),
                o3k_placement::ProviderRegistrationMetadata {
                    parent_provider_id: None,
                    traits: &BTreeSet::new(),
                    failure_domains: &request.failure_domain_id.iter().cloned().collect(),
                    location: request.region.as_deref(),
                    mutation_context: &o3k_store::ProviderMutationContext {
                        origin: "authenticated-join".to_owned(),
                        site_identity: Some(state.cloud_identity_id.clone()),
                        installation_identity: installation_diagnostic_identity(),
                        request_id: Some(request_id.to_owned()),
                        agent_id: Some(request.agent_id.clone()),
                        agent_epoch: Some(request.agent_epoch.clone()),
                        bootstrap_phase: Some(
                            "agent-registration-then-provider-registration".to_owned(),
                        ),
                        ..Default::default()
                    },
                },
            )
            .await
            .map_err(|error| {
                let error_kind = match &error {
                    o3k_placement::PlacementError::Store(o3k_store::StoreError::Database(_)) => {
                        "database"
                    }
                    o3k_placement::PlacementError::Store(o3k_store::StoreError::Corrupt(_)) => {
                        "corrupt_state"
                    }
                    o3k_placement::PlacementError::Store(
                        o3k_store::StoreError::ProviderReferenceAlreadyExists,
                    ) => "provider_identity_conflict",
                    o3k_placement::PlacementError::NotFound => "provider_not_found",
                    _ => "store_error",
                };
                // Keep the public problem deliberately generic, but leave a
                // non-secret operator diagnostic identifying which canonical
                // authority rejected enrollment. Protected TestLab evidence
                // can then distinguish provider conflicts from block-store
                // conflicts without exposing tokens or certificates.
                tracing::warn!(
                    target: "o3kd::bootstrap",
                    origin = "authenticated_join",
                    bootstrap_phase = ?state.phase,
                    site_identity = %state.cloud_identity_id,
                    cloud_profile_id = %state.cloud_profile_id,
                    agent_id = %request.agent_id,
                    canonical_node_id = %request.agent_id,
                    requested_provider_id = %request.agent_id,
                    existing_provider_id = ?existing_provider_id,
                    existing_provider_lookup_status,
                    agent_principal = %request.agent_id,
                    agent_epoch = %request.agent_epoch,
                    enrollment_grant_id = ?grant_id,
                    request_id,
                    operation_id = "none",
                    certificate_fingerprint = %fingerprint,
                    controller_instance_id = ?controller_instance_id,
                    process_id = std::process::id(),
                    transaction_outcome = "rolled_back_or_unknown",
                    enrollment_order = "agent_registration_then_provider_registration",
                    error_kind,
                    "bootstrap provider registration rejected"
                );
                BootstrapFailure::Conflict
            })?;
        let block_id = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!("o3k:building-block:{}", request.agent_id).as_bytes(),
        )
        .to_string();
        let block = BuildingBlock::enrolling(
            block_id.clone(),
            request.agent_id.clone(),
            vec![provider.id.clone()],
            request.failure_domain_id.clone(),
            Some(state.cloud_profile_id.clone()),
        )
        .map_err(|_| BootstrapFailure::Invalid)?;
        enroll_joined_building_block(&adapter, block)
            .await
            .map_err(|error| {
                tracing::warn!(
                    target: "o3kd::bootstrap",
                    agent_id = %request.agent_id,
                    error = %error,
                    "bootstrap building-block readiness rejected"
                );
                BootstrapFailure::Conflict
            })?;
        state
            .begin_enrollment()
            .map_err(|_| BootstrapFailure::Conflict)?;
        state
            .record_agent(&request.agent_id, &fingerprint)
            .map_err(|_| BootstrapFailure::Conflict)?;
        let mut durable = state_record(&state)?;
        epochs.insert(request.agent_id.clone(), request.agent_epoch.clone());
        durable.enrolled_agent_epochs =
            serde_json::to_string(&epochs).map_err(|_| BootstrapFailure::Internal)?;
        revoked.remove(&request.agent_id);
        durable.revoked_agents =
            serde_json::to_string(&revoked).map_err(|_| BootstrapFailure::Internal)?;
        self.store
            .upsert_bootstrap_state(&durable)
            .await
            .map_err(|_| BootstrapFailure::Internal)?;
        // Publish the canonical certificate fingerprint to the live admission
        // map only after the durable join projection commits. This closes the
        // crash window between bootstrap persistence and compute-listener
        // authorization while keeping durable state authoritative.
        let mut fingerprint_bytes = [0u8; 32];
        if fingerprint.len() != 64 {
            return Err(BootstrapFailure::Internal);
        }
        for (index, pair) in fingerprint.as_bytes().chunks_exact(2).enumerate() {
            let high = (pair[0] as char)
                .to_digit(16)
                .ok_or(BootstrapFailure::Internal)? as u8;
            let low = (pair[1] as char)
                .to_digit(16)
                .ok_or(BootstrapFailure::Internal)? as u8;
            fingerprint_bytes[index] = (high << 4) | low;
        }
        self.agents
            .authorize_agent_fingerprint_with_epoch(
                &request.agent_id,
                fingerprint_bytes,
                &request.agent_epoch,
            )
            .await
            .map_err(|_| BootstrapFailure::Internal)?;
        self.readiness.set_bootstrap_ready(state.is_ready());
        // Mark the grant consumed only after all bounded provider/lifecycle
        // side effects and the durable enrolled projection have succeeded.
        // A crash before this point can safely replay through the durable
        // agent projection; a replay after it is rejected as single-use.
        if legacy_grant {
            self.store
                .consume_enrollment_grant(
                    grant_id.as_deref().ok_or(BootstrapFailure::Unauthorized)?,
                    &request.agent_epoch,
                    &digest(&request.enrollment_token),
                    now_ms(),
                )
                .await
                .map_err(|_| BootstrapFailure::Unauthorized)?;
        }
        record_bootstrap_audit(
            &self.store,
            format!("bootstrap-join-{}", request.agent_id),
            "cloud-kernel:Join",
            Some(request.agent_id.clone()),
            "agent_enrolled",
        )
        .await?;
        Ok(JoinResponse {
            phase: "ready".into(),
            agent_id: request.agent_id.clone(),
            execution_identity: request.agent_id,
            certificate_fingerprint: fingerprint,
            resource_provider_id: provider.id,
            building_block_id: block_id,
            ready: true,
            config: client_config(&state.cloud_profile_id),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use o3k_store::BootstrapRepository;

    #[test]
    fn corrupt_agent_fencing_metadata_fails_closed() {
        assert!(parse_agent_epochs("not-json").is_err());
        assert!(parse_revoked_agents("not-json").is_err());
    }

    #[tokio::test]
    async fn init_join_projects_live_and_restart_readiness()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(o3k_store::O3kStore::connect_sqlite_memory().await?);
        let placement = o3k_placement::PlacementLedger::open(
            std::env::temp_dir().join(format!("o3k-bootstrap-{}", Uuid::now_v7())),
            store.clone(),
        )
        .await?;
        let readiness = o3k_api::AppState::new();
        readiness.set_runtime_ready(true);
        readiness.set_bootstrap_ready(false);
        let adapter = BootstrapAdapter {
            store: store.clone(),
            placement,
            agents: Arc::new(o3k_compute_agent::NodeRegistry::default()),
            locations: o3k_kernel::LocationRegistry::default(),
            bootstrap_secret: Some("secret".to_owned()),
            lock: Arc::new(tokio::sync::Mutex::new(())),
            readiness: readiness.clone(),
        };

        let init = adapter
            .init(
                InitRequest {
                    profile_id: None,
                    request_id: Some("test-init".to_owned()),
                    agent_id: Some("node-test".to_owned()),
                    agent_epoch: Some("epoch-1".to_owned()),
                },
                Some("secret"),
            )
            .await
            .map_err(|error| format!("init failed: {error:?}"))?;
        assert_eq!(init.phase, "initialized");
        assert!(!readiness.is_ready());
        let enrollment_token = init.enrollment_token.ok_or("missing grant")?;
        let grant_id = enrollment_token
            .split_once('.')
            .map(|(id, _)| id.to_owned())
            .ok_or("malformed grant token")?;

        // A public certificate and grant identifier are insufficient to join;
        // the one-use grant token must also be presented.
        assert!(adapter
            .join(JoinRequest {
                enrollment_token: String::new(),
                enrollment_grant_id: Some(grant_id.clone()),
                agent_id: "node-test".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                certificate: String::from_utf8(include_bytes!("../../../../crates/o3k-compute-agent/tests/fixtures/agent.pem").to_vec())?,
                region: None,
                availability_domain: None,
                failure_domain_id: None,
                capabilities: serde_json::json!({"architecture":"x86_64","provider_name":"o3k-compute","provider_version":"test"}),
                inventories: BTreeMap::from([(String::from("VCPU"), 2), (String::from("MEMORY_MB"), 1024)]),
            })
            .await
            .is_err());

        let join = adapter
            .join(JoinRequest {
                enrollment_token: enrollment_token.clone(),
                enrollment_grant_id: None,
                agent_id: "node-test".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                certificate: String::from_utf8(include_bytes!("../../../../crates/o3k-compute-agent/tests/fixtures/agent.pem").to_vec())?,
                region: None,
                availability_domain: None,
                failure_domain_id: None,
                capabilities: serde_json::json!({"architecture":"x86_64","provider_name":"o3k-compute","provider_version":"test"}),
                inventories: BTreeMap::from([(String::from("VCPU"), 2), (String::from("MEMORY_MB"), 1024)]),
            })
            .await
            .map_err(|error| format!("join failed: {error:?}"))?;
        let first_block = store
            .get_building_block(&join.building_block_id)
            .await?
            .ok_or("building block missing after successful join")?
            .block()?;
        assert_eq!(first_block.state, o3k_kernel::BuildingBlockState::Ready);
        let first_generation = first_block.generation;
        assert!(readiness.is_ready());
        let durable = store
            .get_bootstrap_state("default")
            .await?
            .ok_or("bootstrap state missing")?;
        assert_eq!(durable.phase, "ready");
        let consumed_grant = store
            .get_enrollment_grant(&grant_id)
            .await?
            .ok_or("grant missing")?;
        assert_eq!(consumed_grant.agent_id, "node-test");
        assert_eq!(consumed_grant.agent_epoch, "epoch-1");
        assert_eq!(consumed_grant.token_digest, digest(&enrollment_token));
        assert!(consumed_grant.used_at_unix_ms.is_some());

        let replay = adapter
            .join(JoinRequest {
                enrollment_token: enrollment_token.clone(),
                enrollment_grant_id: None,
                agent_id: "node-test".into(),
                agent_epoch: "epoch-1".into(),
                certificate: String::from_utf8(include_bytes!("../../../../crates/o3k-compute-agent/tests/fixtures/agent.pem").to_vec())?,
                region: None,
                availability_domain: None,
                failure_domain_id: None,
                capabilities: serde_json::json!({"architecture":"x86_64","provider_name":"o3k-compute","provider_version":"test"}),
                inventories: BTreeMap::from([(String::from("VCPU"), 2), (String::from("MEMORY_MB"), 1024)]),
            })
            .await
            .map_err(|error| format!("replayed join failed: {error:?}"))?;
        assert_eq!(replay.building_block_id, join.building_block_id);
        let replayed_block = store
            .get_building_block(&replay.building_block_id)
            .await?
            .ok_or("building block missing after replayed join")?
            .block()?;
        assert_eq!(replayed_block.state, o3k_kernel::BuildingBlockState::Ready);
        assert_eq!(replayed_block.generation, first_generation);

        // A disposable bootstrap may have already initialized this same
        // profile before a later journey enrolls another host.  Repeating
        // init must issue a new, host-bound grant without conflicting on the
        // profile's optimistic-concurrency generation.
        let repeat = adapter
            .init(
                InitRequest {
                    profile_id: None,
                    request_id: Some("test-init-repeat".to_owned()),
                    agent_id: Some("node-second".to_owned()),
                    agent_epoch: Some("epoch-2".to_owned()),
                },
                Some("secret"),
            )
            .await
            .map_err(|error| format!("repeat init failed: {error:?}"))?;
        assert_eq!(repeat.phase, "initialized");
        let second_token = repeat.enrollment_token.ok_or("missing second grant")?;

        adapter
            .join(JoinRequest {
                enrollment_token: second_token,
                enrollment_grant_id: None,
                agent_id: "node-second".to_owned(),
                agent_epoch: "epoch-2".to_owned(),
                certificate: String::from_utf8(include_bytes!("../../../../crates/o3k-compute-agent/tests/fixtures/agent.pem").to_vec())?,
                region: None,
                availability_domain: None,
                failure_domain_id: None,
                capabilities: serde_json::json!({"architecture":"x86_64","provider_name":"o3k-compute","provider_version":"test"}),
                inventories: BTreeMap::from([(String::from("VCPU"), 2), (String::from("MEMORY_MB"), 1024)]),
            })
            .await
            .map_err(|error| format!("second join failed: {error:?}"))?;

        let after_second_join = store
            .get_bootstrap_state("default")
            .await?
            .ok_or("bootstrap state missing after second join")?;
        let epochs: BTreeMap<String, String> =
            serde_json::from_str(&after_second_join.enrolled_agent_epochs)?;
        assert_eq!(epochs.get("node-test").map(String::as_str), Some("epoch-1"));
        assert_eq!(
            epochs.get("node-second").map(String::as_str),
            Some("epoch-2")
        );
        let revoked: BTreeMap<String, bool> =
            serde_json::from_str(&after_second_join.revoked_agents)?;
        assert!(revoked.is_empty());

        // A newly created runtime reconstructs the bootstrap gate from the
        // durable phase; no restart is needed for the preceding transition,
        // and a restart does not lose it.
        let restarted = o3k_api::AppState::new();
        restarted.set_runtime_ready(true);
        restarted.set_bootstrap_ready(durable.phase == "ready");
        assert!(restarted.is_ready());

        // Reinstall/restart convergence (issue #971): a NEW runtime over the
        // SAME durable store starts with an EMPTY live agent registry (the
        // compute agent has not reconnected yet — the installer defers its
        // start until after the join). A replayed join must re-project the
        // durable enrolled identity into the live registry instead of
        // failing the joined BuildingBlock readiness with "unknown execution
        // identity".
        let restarted_readiness = o3k_api::AppState::new();
        restarted_readiness.set_runtime_ready(true);
        restarted_readiness.set_bootstrap_ready(false);
        let restarted_adapter = BootstrapAdapter {
            store: store.clone(),
            placement: o3k_placement::PlacementLedger::open(
                std::env::temp_dir().join(format!("o3k-bootstrap-restart-{}", Uuid::now_v7())),
                store.clone(),
            )
            .await?,
            agents: Arc::new(o3k_compute_agent::NodeRegistry::default()),
            locations: o3k_kernel::LocationRegistry::default(),
            bootstrap_secret: Some("secret".to_owned()),
            lock: Arc::new(tokio::sync::Mutex::new(())),
            readiness: restarted_readiness.clone(),
        };
        assert!(
            restarted_adapter
                .agents
                .snapshot("node-test")
                .await
                .is_none(),
            "fresh runtime must start with an empty live registry"
        );
        let failed_replay = restarted_adapter
            .join(JoinRequest {
                enrollment_token: "malformed-replay".into(),
                enrollment_grant_id: None,
                agent_id: "node-test".into(),
                agent_epoch: "epoch-3".into(),
                certificate: String::from_utf8(
                    include_bytes!("../../../../crates/o3k-compute-agent/tests/fixtures/agent.pem")
                        .to_vec(),
                )?,
                region: None,
                availability_domain: None,
                failure_domain_id: None,
                capabilities: serde_json::json!({"flags": ["malformed"]}),
                inventories: BTreeMap::from([
                    (String::from("VCPU"), 2),
                    (String::from("MEMORY_MB"), 1024),
                ]),
            })
            .await;
        assert!(failed_replay.is_err(), "malformed replay must fail closed");
        assert!(
            !restarted_readiness.is_ready(),
            "failed replay must not publish bootstrap readiness"
        );
        let reinstall_replay = restarted_adapter
            .join(JoinRequest {
                enrollment_token: enrollment_token.clone(),
                enrollment_grant_id: None,
                agent_id: "node-test".into(),
                agent_epoch: "epoch-1".into(),
                certificate: String::from_utf8(include_bytes!("../../../../crates/o3k-compute-agent/tests/fixtures/agent.pem").to_vec())?,
                region: None,
                availability_domain: None,
                failure_domain_id: None,
                capabilities: serde_json::json!({"architecture":"x86_64","provider_name":"o3k-compute","provider_version":"test"}),
                inventories: BTreeMap::from([(String::from("VCPU"), 2), (String::from("MEMORY_MB"), 1024)]),
            })
            .await
            .map_err(|error| format!("reinstall replay join failed: {error:?}"))?;
        assert_eq!(reinstall_replay.building_block_id, join.building_block_id);
        assert_eq!(reinstall_replay.phase, "ready");
        assert!(restarted_readiness.is_ready());
        assert!(
            restarted_adapter
                .agents
                .snapshot("node-test")
                .await
                .is_some(),
            "replayed join must re-project the durable identity into the live registry"
        );

        // A removal's durable revocation survives controller restart and is
        // checked before the enrolled-identity replay path can re-authorize
        // the old credential. A separately authorized replacement identity
        // (node-second above) remains enrolled.
        let mut removed_state = store
            .get_bootstrap_state("default")
            .await?
            .ok_or("bootstrap state missing before removal replay")?;
        removed_state.revoked_agents =
            serde_json::to_string(&BTreeMap::from([(String::from("node-test"), true)]))?;
        store.upsert_bootstrap_state(&removed_state).await?;
        let after_removal_restart = BootstrapAdapter {
            store: store.clone(),
            placement: o3k_placement::PlacementLedger::open(
                std::env::temp_dir().join(format!("o3k-bootstrap-revoked-{}", Uuid::now_v7())),
                store.clone(),
            )
            .await?,
            agents: Arc::new(o3k_compute_agent::NodeRegistry::default()),
            locations: o3k_kernel::LocationRegistry::default(),
            bootstrap_secret: Some("secret".to_owned()),
            lock: Arc::new(tokio::sync::Mutex::new(())),
            readiness: o3k_api::AppState::new(),
        };
        let old_credential_replay = after_removal_restart
            .join(JoinRequest {
                enrollment_token,
                enrollment_grant_id: None,
                agent_id: "node-test".into(),
                agent_epoch: "epoch-1".into(),
                certificate: String::from_utf8(
                    include_bytes!("../../../../crates/o3k-compute-agent/tests/fixtures/agent.pem")
                        .to_vec(),
                )?,
                region: None,
                availability_domain: None,
                failure_domain_id: None,
                capabilities: serde_json::json!({"architecture":"x86_64","provider_name":"o3k-compute","provider_version":"test"}),
                inventories: BTreeMap::from([(String::from("VCPU"), 2), (String::from("MEMORY_MB"), 1024)]),
            })
            .await;
        assert!(
            matches!(old_credential_replay, Err(BootstrapFailure::Unauthorized)),
            "removed agent credentials must stay rejected after controller restart"
        );
        assert!(
            after_removal_restart
                .agents
                .snapshot("node-test")
                .await
                .is_none(),
            "revoked identity must not be projected into the fresh runtime"
        );
        Ok(())
    }

    /// Replays the protected P15.7 failure at the workflow layer: the first
    /// init commits but its response is lost, so init runs twice with
    /// identical logical parameters (the CLI's bounded transport retry).
    /// The durable authority must show exactly one cloud profile and one
    /// bootstrap state record — the profile must be reused, never rewritten
    /// — while the designed side effect of a replayed init, a second
    /// distinct agent-scoped one-time grant, is minted honestly.
    #[tokio::test]
    async fn init_retry_replay_preserves_single_profile_and_mints_distinct_grant()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(o3k_store::O3kStore::connect_sqlite_memory().await?);
        let adapter = BootstrapAdapter {
            store: store.clone(),
            placement: o3k_placement::PlacementLedger::open(
                std::env::temp_dir().join(format!("o3k-bootstrap-retry-{}", Uuid::now_v7())),
                store.clone(),
            )
            .await?,
            agents: Arc::new(o3k_compute_agent::NodeRegistry::default()),
            locations: o3k_kernel::LocationRegistry::default(),
            bootstrap_secret: Some("secret".to_owned()),
            lock: Arc::new(tokio::sync::Mutex::new(())),
            readiness: o3k_api::AppState::new(),
        };

        let request = || InitRequest {
            profile_id: None,
            request_id: Some("init-retry-replay".to_owned()),
            agent_id: Some("node-retry".to_owned()),
            agent_epoch: Some("epoch-retry".to_owned()),
        };
        let committed = adapter
            .init(request(), Some("secret"))
            .await
            .map_err(|error| format!("first init failed: {error:?}"))?;
        let profiles_after_first = store.list_cloud_profiles().await?;
        assert_eq!(
            profiles_after_first.len(),
            1,
            "exactly one cloud profile after the first init"
        );

        // The client's response was lost mid-read; it retries init with the
        // identical logical parameters.
        let recovered = adapter
            .init(request(), Some("secret"))
            .await
            .map_err(|error| format!("retried init failed: {error:?}"))?;
        let first_token = committed
            .enrollment_token
            .clone()
            .ok_or("missing first grant")?;
        let second_token = recovered
            .enrollment_token
            .clone()
            .ok_or("missing second grant")?;
        assert_ne!(first_token, second_token, "each init mints a fresh token");

        // No duplicate or rewritten profile: still one row, same generation
        // and payload, so the retry neither created nor updated the profile.
        let profiles = store.list_cloud_profiles().await?;
        assert_eq!(
            profiles.len(),
            1,
            "retried init must not create a second profile"
        );
        assert_eq!(
            profiles[0].generation, profiles_after_first[0].generation,
            "retried init must not rewrite the profile (generation unchanged)"
        );
        assert_eq!(profiles[0].payload, profiles_after_first[0].payload);

        // Exactly one bootstrap state record, initialized exactly once (the
        // phase becomes "ready" only after the first enrollment below).
        let state = store
            .get_bootstrap_state(STATE_ID)
            .await?
            .ok_or("bootstrap state missing")?;
        assert_eq!(state.state_id, STATE_ID);
        assert_eq!(state.phase, "initialized");
        assert_eq!(state.cloud_identity_id, "cloud-default");
        assert_eq!(state.cloud_profile_id, "default");

        // The designed, honest side effect: two distinct grant rows with
        // distinct token digests, both agent-scoped and initially unused.
        let first_grant_id = first_token.split('.').next().ok_or("malformed token")?;
        let second_grant_id = second_token.split('.').next().ok_or("malformed token")?;
        assert_ne!(first_grant_id, second_grant_id);
        let first_grant = store
            .get_enrollment_grant(first_grant_id)
            .await?
            .ok_or("first grant row missing")?;
        let second_grant = store
            .get_enrollment_grant(second_grant_id)
            .await?
            .ok_or("second grant row missing")?;
        assert_ne!(
            first_grant.token_digest, second_grant.token_digest,
            "grant rows must carry distinct token digests"
        );
        assert_eq!(first_grant.token_digest, digest(&first_token));
        assert_eq!(second_grant.token_digest, digest(&second_token));
        for grant in [&first_grant, &second_grant] {
            assert_eq!(grant.agent_id, "node-retry");
            assert!(grant.used_at_unix_ms.is_none());
            assert!(grant.expires_at_unix_ms > grant.issued_at_unix_ms);
        }

        // The recovered (second) token is usable: a join with it succeeds.
        adapter
            .join(JoinRequest {
                enrollment_token: second_token.clone(),
                enrollment_grant_id: None,
                agent_id: "node-retry".to_owned(),
                agent_epoch: "epoch-retry".to_owned(),
                certificate: String::from_utf8(
                    include_bytes!("../../../../crates/o3k-compute-agent/tests/fixtures/agent.pem")
                        .to_vec(),
                )?,
                region: None,
                availability_domain: None,
                failure_domain_id: None,
                capabilities: serde_json::json!({"architecture":"x86_64","provider_name":"o3k-compute","provider_version":"test"}),
                inventories: BTreeMap::from([
                    (String::from("VCPU"), 2),
                    (String::from("MEMORY_MB"), 1024),
                ]),
            })
            .await
            .map_err(|error| format!("join with the recovered token failed: {error:?}"))?;

        // One-time use: the consumed token cannot enroll a different agent.
        // (A replay for the ALREADY-enrolled same agent is intentionally
        // accepted through the durable identity projection; grant
        // single-use is enforced for new enrollments.)
        let reuse = adapter
            .join(JoinRequest {
                enrollment_token: second_token.clone(),
                enrollment_grant_id: None,
                agent_id: "node-other".to_owned(),
                agent_epoch: "epoch-other".to_owned(),
                certificate: String::from_utf8(
                    include_bytes!(
                        "../../../../crates/o3k-compute-agent/tests/fixtures/agent.pem"
                    )
                    .to_vec(),
                )?,
                region: None,
                availability_domain: None,
                failure_domain_id: None,
                capabilities: serde_json::json!({"architecture":"x86_64","provider_name":"o3k-compute","provider_version":"test"}),
                inventories: BTreeMap::from([
                    (String::from("VCPU"), 2),
                    (String::from("MEMORY_MB"), 1024),
                ]),
            })
            .await;
        assert!(
            matches!(reuse, Err(BootstrapFailure::Unauthorized)),
            "a consumed grant must not enroll a new agent"
        );

        // Consumption is durable and row-scoped: the second grant is marked
        // used, the first (never-presented) grant is untouched, and the
        // single bootstrap state record moved to ready exactly once.
        let state = store
            .get_bootstrap_state(STATE_ID)
            .await?
            .ok_or("bootstrap state missing after join")?;
        assert_eq!(state.phase, "ready");
        let consumed = store
            .get_enrollment_grant(second_grant_id)
            .await?
            .ok_or("consumed grant row missing")?;
        assert!(consumed.used_at_unix_ms.is_some());
        let untouched = store
            .get_enrollment_grant(first_grant_id)
            .await?
            .ok_or("first grant row missing after join")?;
        assert!(untouched.used_at_unix_ms.is_none());
        Ok(())
    }
}
