//! Compilation of reusable canonical policy state into endpoint execution
//! intents. This module deliberately has no OpenStack or provider types.

use async_trait::async_trait;
use o3k_domain::{
    NetworkPlanIntent, NetworkProtocol, PolicyAction, PolicyDefaultIntent, PolicyDirection,
    PolicyIntent, PolicyStatefulMode, PortRange,
};
#[cfg(test)]
use o3k_store::CanonicalEndpointRepository;
use o3k_store::{
    CanonicalAddressRealmRecord, CanonicalEndpointRecord, CanonicalNetworkPolicyRuleRecord,
    CanonicalPolicyAttachmentRecord, CanonicalPolicyRealizationRecord,
    CanonicalReusableNetworkPolicyRecord, NetworkRepository,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use thiserror::Error;
use uuid::Uuid;

pub use crate::linux_fabric::policy_realization::LinuxPolicySnapshotRealizer;
#[cfg(test)]
use crate::linux_fabric::policy_realization::{test_ip_output, test_ip_status};
use crate::{NetworkPlanError, NodeNetworkPlan, canonical_plan_fingerprint};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CanonicalPolicyCompileError {
    #[error("canonical policy graph has invalid ownership")]
    Ownership,
    #[error("canonical policy graph has an invalid lifecycle or generation")]
    InvalidState,
    #[error("canonical policy graph has incompatible unmatched actions")]
    ConflictingDefaults,
    #[error("canonical policy graph has unsupported stateful mode")]
    UnsupportedStatefulMode,
    #[error("canonical policy graph has invalid rule semantics")]
    InvalidRule,
    #[error("canonical policy graph does not match the endpoint realm")]
    RealmMismatch,
}

/// The provider boundary used by the canonical policy reconciler. Providers
/// report uncertainty explicitly; they never become policy authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyApplyOutcome {
    Success {
        provider_resource_id: Option<String>,
    },
    DefiniteFailure {
        reason: String,
    },
    Unknown {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyObservation {
    Observed {
        fingerprint: String,
        generation: Option<u64>,
        provider_resource_id: Option<String>,
    },
    Absent,
    Unknown {
        reason: String,
    },
}

#[async_trait]
pub trait PolicySnapshotRealizer: Send + Sync {
    async fn apply_policy_snapshot(
        &self,
        endpoint_id: Uuid,
        snapshot: &[NetworkPlanIntent],
        fingerprint: &str,
    ) -> PolicyApplyOutcome;

    async fn observe_policy_snapshot(&self, _endpoint_id: Uuid) -> PolicyObservation {
        PolicyObservation::Unknown {
            reason: "provider observation is unavailable".into(),
        }
    }
}

#[derive(Debug, Error)]
pub enum CanonicalPolicyServiceError {
    #[error("policy resource is not visible in this project")]
    NotFound,
    #[error("canonical policy snapshot is stale")]
    StaleSnapshot,
    #[error("canonical policy graph is invalid: {0}")]
    Compile(#[from] CanonicalPolicyCompileError),
    #[error("policy store error: {0}")]
    Store(#[from] o3k_store::StoreError),
    #[error("policy snapshot fingerprint serialization failed: {0}")]
    Fingerprint(#[from] serde_json::Error),
}

#[derive(Clone)]
pub struct CanonicalPolicyService<R: ?Sized> {
    repository: Arc<R>,
}

impl<R> CanonicalPolicyService<R>
where
    R: NetworkRepository + ?Sized,
{
    pub fn new(repository: Arc<R>) -> Self {
        Self { repository }
    }

    /// Rebuild one Endpoint's policy graph from canonical storage. This is the
    /// only service entry point that can create a realization record.
    pub async fn compile_endpoint(
        &self,
        project_id: &str,
        endpoint_id: Uuid,
    ) -> Result<(Vec<NetworkPlanIntent>, String), CanonicalPolicyServiceError> {
        let (snapshot, fingerprint, _) = self
            .compile_endpoint_with_metadata(project_id, endpoint_id)
            .await?;
        Ok((snapshot, fingerprint))
    }

    pub async fn compile_endpoint_with_metadata(
        &self,
        project_id: &str,
        endpoint_id: Uuid,
    ) -> Result<(Vec<NetworkPlanIntent>, String, u64), CanonicalPolicyServiceError> {
        let endpoint = self
            .repository
            .get_canonical_endpoint(project_id, &endpoint_id)
            .await?
            .ok_or(CanonicalPolicyServiceError::NotFound)?;
        let realm = self
            .repository
            .get_canonical_realm(project_id, &endpoint.realm_id)
            .await?
            .ok_or(CanonicalPolicyServiceError::NotFound)?;
        let policies = self.repository.list_reusable_policies(project_id).await?;
        let mut rules = Vec::new();
        for policy in &policies {
            rules.extend(
                self.repository
                    .list_policy_rules(project_id, &policy.id)
                    .await?,
            );
        }
        let attachments = self
            .repository
            .list_endpoint_policy_attachments(project_id, &endpoint_id)
            .await?;
        let snapshot = compile_endpoint_policy(&endpoint, &realm, &policies, &rules, &attachments)?;
        let fingerprint = policy_snapshot_fingerprint(
            &endpoint,
            &realm,
            &policies,
            &rules,
            &attachments,
            &snapshot,
        )?;
        let generation = snapshot_generation(&endpoint, &realm, &policies, &rules, &attachments);
        Ok((snapshot, fingerprint, generation))
    }

    /// Return every active Endpoint affected by a policy mutation, sorted by
    /// canonical Endpoint UUID. Callers must reconcile each result
    /// independently; a reusable policy is not a single realization.
    pub async fn affected_endpoints_for_policy(
        &self,
        project_id: &str,
        policy_id: Uuid,
    ) -> Result<Vec<Uuid>, CanonicalPolicyServiceError> {
        let policy = self
            .repository
            .get_reusable_policy(project_id, &policy_id)
            .await?
            .ok_or(CanonicalPolicyServiceError::NotFound)?;
        if policy.state != "active" {
            return Ok(Vec::new());
        }
        let mut endpoints = self
            .repository
            .list_policy_attachments(project_id, &policy_id)
            .await?
            .into_iter()
            .filter(|attachment| attachment.state == "active")
            .map(|attachment| attachment.endpoint_id)
            .collect::<Vec<_>>();
        endpoints.sort_unstable();
        endpoints.dedup();
        Ok(endpoints)
    }

    /// Reconcile every active attachment independently. A returned failure on
    /// one Endpoint does not erase or downgrade another Endpoint's durable
    /// realization record.
    pub async fn reconcile_policy_endpoints<P>(
        &self,
        project_id: &str,
        policy_id: Uuid,
        provider: &P,
    ) -> Result<Vec<(Uuid, PolicyApplyOutcome)>, CanonicalPolicyServiceError>
    where
        P: PolicySnapshotRealizer,
    {
        let endpoints = self
            .affected_endpoints_for_policy(project_id, policy_id)
            .await?;
        let mut outcomes = Vec::with_capacity(endpoints.len());
        for endpoint_id in endpoints {
            outcomes.push((
                endpoint_id,
                self.reconcile_endpoint_policy(project_id, endpoint_id, None, provider)
                    .await?,
            ));
        }
        Ok(outcomes)
    }

    /// Restart recovery enumerates durable Endpoint realization rows. Unknown
    /// provider state is observed first; only a non-realized row is retried.
    pub async fn recover_policy_realizations<P>(
        &self,
        project_id: &str,
        provider: &P,
    ) -> Result<Vec<(Uuid, PolicyApplyOutcome)>, CanonicalPolicyServiceError>
    where
        P: PolicySnapshotRealizer,
    {
        let records = self.repository.list_policy_realizations(project_id).await?;
        let mut outcomes = Vec::new();
        for record in records {
            let (_, current_fingerprint, current_generation) = self
                .compile_endpoint_with_metadata(project_id, record.endpoint_id)
                .await?;
            if record.state == "realized"
                && record.desired_fingerprint == current_fingerprint
                && record.observed_fingerprint.as_deref() == Some(current_fingerprint.as_str())
            {
                continue;
            }
            if record.desired_fingerprint != current_fingerprint {
                self.repository
                    .requeue_policy_realization(
                        &record.attempt_id,
                        &CanonicalPolicyRealizationRecord {
                            attempt_id: record.attempt_id,
                            desired_fingerprint: current_fingerprint.clone(),
                            desired_generation: current_generation,
                            state: "pending".into(),
                            ..record.clone()
                        },
                    )
                    .await?;
            }
            if matches!(record.state.as_str(), "unknown" | "applying") {
                let observation = provider.observe_policy_snapshot(record.endpoint_id).await;
                match observation {
                    PolicyObservation::Observed {
                        fingerprint,
                        generation,
                        provider_resource_id,
                    } if fingerprint == current_fingerprint => {
                        let observed_outcome = PolicyApplyOutcome::Success {
                            provider_resource_id: provider_resource_id.clone(),
                        };
                        self.repository
                            .set_policy_realization_outcome(
                                project_id,
                                &record.endpoint_id,
                                &current_fingerprint,
                                &record.attempt_id,
                                "realized",
                                Some(&fingerprint),
                                generation.or(Some(current_generation)),
                                provider_resource_id.as_deref(),
                                Some("observed after unknown outcome"),
                            )
                            .await?;
                        outcomes.push((record.endpoint_id, observed_outcome));
                    }
                    PolicyObservation::Observed { .. } | PolicyObservation::Absent => {
                        outcomes.push((
                            record.endpoint_id,
                            self.reconcile_endpoint_policy(
                                project_id,
                                record.endpoint_id,
                                Some(&current_fingerprint),
                                provider,
                            )
                            .await?,
                        ));
                    }
                    PolicyObservation::Unknown { reason } => {
                        outcomes.push((record.endpoint_id, PolicyApplyOutcome::Unknown { reason }));
                    }
                }
                continue;
            }
            outcomes.push((
                record.endpoint_id,
                self.reconcile_endpoint_policy(
                    project_id,
                    record.endpoint_id,
                    Some(&current_fingerprint),
                    provider,
                )
                .await?,
            ));
        }
        Ok(outcomes)
    }

    /// Reconcile only the currently canonical snapshot. `expected_fingerprint`
    /// fences queued work before any provider mutation.
    pub async fn reconcile_endpoint_policy<P>(
        &self,
        project_id: &str,
        endpoint_id: Uuid,
        expected_fingerprint: Option<&str>,
        provider: &P,
    ) -> Result<PolicyApplyOutcome, CanonicalPolicyServiceError>
    where
        P: PolicySnapshotRealizer,
    {
        let (snapshot, fingerprint, generation) = self
            .compile_endpoint_with_metadata(project_id, endpoint_id)
            .await?;
        if expected_fingerprint.is_some_and(|expected| expected != fingerprint) {
            return Err(CanonicalPolicyServiceError::StaleSnapshot);
        }
        let attempt_id = Uuid::now_v7();
        let previous = self
            .repository
            .get_policy_realization(project_id, &endpoint_id)
            .await?;
        self.repository
            .upsert_policy_realization(&CanonicalPolicyRealizationRecord {
                endpoint_id,
                project_id: project_id.to_owned(),
                attempt_id,
                desired_fingerprint: fingerprint.clone(),
                desired_generation: generation,
                observed_fingerprint: previous
                    .as_ref()
                    .and_then(|r| r.observed_fingerprint.clone()),
                observed_generation: previous.as_ref().and_then(|r| r.observed_generation),
                state: "applying".into(),
                provider_resource_id: None,
                last_outcome: None,
            })
            .await?;
        let outcome = provider
            .apply_policy_snapshot(endpoint_id, &snapshot, &fingerprint)
            .await;
        let realization = match &outcome {
            PolicyApplyOutcome::Success {
                provider_resource_id,
            } => CanonicalPolicyRealizationRecord {
                endpoint_id,
                project_id: project_id.to_owned(),
                attempt_id,
                desired_fingerprint: fingerprint.clone(),
                desired_generation: generation,
                observed_fingerprint: Some(fingerprint),
                observed_generation: Some(generation),
                state: "realized".into(),
                provider_resource_id: provider_resource_id.clone(),
                last_outcome: Some("success".into()),
            },
            PolicyApplyOutcome::DefiniteFailure { reason } => CanonicalPolicyRealizationRecord {
                endpoint_id,
                project_id: project_id.to_owned(),
                attempt_id,
                desired_fingerprint: fingerprint,
                desired_generation: generation,
                observed_fingerprint: None,
                observed_generation: None,
                state: "failed".into(),
                provider_resource_id: None,
                last_outcome: Some(reason.clone()),
            },
            PolicyApplyOutcome::Unknown { reason } => CanonicalPolicyRealizationRecord {
                endpoint_id,
                project_id: project_id.to_owned(),
                attempt_id,
                desired_fingerprint: fingerprint,
                desired_generation: generation,
                observed_fingerprint: None,
                observed_generation: None,
                state: "unknown".into(),
                provider_resource_id: None,
                last_outcome: Some(reason.clone()),
            },
        };
        if matches!(outcome, PolicyApplyOutcome::Success { .. }) {
            // The canonical graph may have changed while the provider call
            // was in flight. Never record an old snapshot as current.
            let (_, current_fingerprint, current_generation) = self
                .compile_endpoint_with_metadata(project_id, endpoint_id)
                .await?;
            if current_fingerprint != realization.desired_fingerprint {
                let observed_fingerprint = realization.observed_fingerprint.clone();
                let observed_generation = realization.observed_generation;
                let expected_attempt_id = realization.attempt_id;
                let mut pending = realization;
                pending.desired_fingerprint = current_fingerprint;
                pending.desired_generation = current_generation;
                pending.state = "pending".into();
                pending.observed_fingerprint = observed_fingerprint;
                pending.observed_generation = observed_generation;
                pending.last_outcome = Some("stale provider success; requeue".into());
                // Keep the attempt fence attached to the provider result. A
                // newer worker cannot be overwritten by this late success;
                // its CAS outcome below will fail against the new attempt.
                self.repository
                    .requeue_policy_realization(&expected_attempt_id, &pending)
                    .await?;
                return Ok(outcome);
            }
        }
        self.repository
            .set_policy_realization_outcome(
                project_id,
                &endpoint_id,
                &realization.desired_fingerprint,
                &realization.attempt_id,
                &realization.state,
                realization.observed_fingerprint.as_deref(),
                realization.observed_generation,
                realization.provider_resource_id.as_deref(),
                realization.last_outcome.as_deref(),
            )
            .await?;
        Ok(outcome)
    }
}

fn snapshot_generation(
    endpoint: &CanonicalEndpointRecord,
    realm: &CanonicalAddressRealmRecord,
    policies: &[CanonicalReusableNetworkPolicyRecord],
    rules: &[CanonicalNetworkPolicyRuleRecord],
    attachments: &[CanonicalPolicyAttachmentRecord],
) -> u64 {
    let policy_ids = attachments
        .iter()
        .filter(|attachment| attachment.endpoint_id == endpoint.id && attachment.state != "deleted")
        .map(|attachment| attachment.policy_id)
        .collect::<std::collections::BTreeSet<_>>();
    std::iter::once(endpoint.generation)
        .chain(std::iter::once(realm.generation))
        .chain(
            policies
                .iter()
                .filter(|policy| policy_ids.contains(&policy.id))
                .map(|policy| policy.generation),
        )
        .chain(
            rules
                .iter()
                .filter(|rule| policy_ids.contains(&rule.policy_id) && rule.state != "deleted")
                .map(|rule| rule.generation),
        )
        .chain(
            attachments
                .iter()
                .filter(|attachment| {
                    attachment.endpoint_id == endpoint.id && attachment.state != "deleted"
                })
                .map(|attachment| attachment.generation),
        )
        .max()
        .unwrap_or(1)
}

fn policy_snapshot_fingerprint(
    endpoint: &CanonicalEndpointRecord,
    realm: &CanonicalAddressRealmRecord,
    policies: &[CanonicalReusableNetworkPolicyRecord],
    rules: &[CanonicalNetworkPolicyRuleRecord],
    attachments: &[CanonicalPolicyAttachmentRecord],
    snapshot: &[NetworkPlanIntent],
) -> Result<String, serde_json::Error> {
    let mut hasher = Sha256::new();
    hasher.update(endpoint.id.as_bytes());
    hasher.update(endpoint.generation.to_be_bytes());
    hasher.update(realm.id.as_bytes());
    hasher.update(realm.generation.to_be_bytes());
    let mut relevant_attachments = attachments
        .iter()
        .filter(|attachment| attachment.endpoint_id == endpoint.id && attachment.state != "deleted")
        .cloned()
        .collect::<Vec<_>>();
    relevant_attachments.sort_by_key(|attachment| attachment.id);
    let policy_ids = relevant_attachments
        .iter()
        .map(|attachment| attachment.policy_id)
        .collect::<std::collections::BTreeSet<_>>();
    let mut relevant_policies = policies
        .iter()
        .filter(|policy| policy_ids.contains(&policy.id))
        .cloned()
        .collect::<Vec<_>>();
    relevant_policies.sort_by_key(|policy| policy.id);
    let mut relevant_rules = rules
        .iter()
        .filter(|rule| policy_ids.contains(&rule.policy_id) && rule.state != "deleted")
        .cloned()
        .collect::<Vec<_>>();
    relevant_rules.sort_by_key(|rule| rule.id);
    for policy in &relevant_policies {
        hasher.update(policy.id.as_bytes());
        hasher.update(policy.project_id.as_bytes());
        hasher.update(policy.stateful_mode.as_bytes());
        hasher.update(policy.unmatched_action.as_bytes());
        hasher.update(policy.generation.to_be_bytes());
        hasher.update(policy.state.as_bytes());
    }
    for rule in &relevant_rules {
        hasher.update(rule.id.as_bytes());
        hasher.update(rule.policy_id.as_bytes());
        hasher.update(rule.project_id.as_bytes());
        hasher.update(rule.enforcement_key.as_bytes());
        hasher.update(rule.generation.to_be_bytes());
        hasher.update(rule.state.as_bytes());
    }
    for attachment in &relevant_attachments {
        hasher.update(attachment.id.as_bytes());
        hasher.update(attachment.policy_id.as_bytes());
        hasher.update(attachment.endpoint_id.as_bytes());
        hasher.update(attachment.generation.to_be_bytes());
        hasher.update(attachment.state.as_bytes());
    }
    hasher.update(serde_json::to_vec(snapshot)?);
    Ok(format!("sha256:{:x}", hasher.finalize()))
}

/// Compile all active policies attached to one endpoint. Empty output is
/// intentional: an endpoint without a policy retains the existing baseline.
pub fn compile_endpoint_policy(
    endpoint: &CanonicalEndpointRecord,
    realm: &CanonicalAddressRealmRecord,
    policies: &[CanonicalReusableNetworkPolicyRecord],
    rules: &[CanonicalNetworkPolicyRuleRecord],
    attachments: &[CanonicalPolicyAttachmentRecord],
) -> Result<Vec<NetworkPlanIntent>, CanonicalPolicyCompileError> {
    if endpoint.id.is_nil()
        || endpoint.project_id.is_empty()
        || realm.id != endpoint.realm_id
        || realm.project_id != endpoint.project_id
    {
        return Err(CanonicalPolicyCompileError::RealmMismatch);
    }
    if realm.state != "active" {
        return Err(CanonicalPolicyCompileError::InvalidState);
    }
    let realm_prefix =
        parse_prefix(Some(&realm.prefix))?.ok_or(CanonicalPolicyCompileError::RealmMismatch)?;
    if !realm_prefix.contains(endpoint.fixed_ip) {
        return Err(CanonicalPolicyCompileError::RealmMismatch);
    }

    let mut active_attachments = attachments
        .iter()
        .filter(|attachment| attachment.endpoint_id == endpoint.id && attachment.state == "active")
        .collect::<Vec<_>>();
    active_attachments.sort_by_key(|attachment| attachment.id);

    let mut selected = Vec::new();
    for attachment in active_attachments {
        if attachment.project_id != endpoint.project_id || attachment.policy_id.is_nil() {
            return Err(CanonicalPolicyCompileError::Ownership);
        }
        let policy = policies
            .iter()
            .find(|policy| policy.id == attachment.policy_id)
            .ok_or(CanonicalPolicyCompileError::Ownership)?;
        if policy.project_id != endpoint.project_id
            || policy.state != "active"
            || policy.generation == 0
            || attachment.generation == 0
        {
            return Err(CanonicalPolicyCompileError::InvalidState);
        }
        if policy.stateful_mode != "Stateful" {
            return Err(CanonicalPolicyCompileError::UnsupportedStatefulMode);
        }
        let action = parse_action(&policy.unmatched_action)?;
        if selected
            .first()
            .is_some_and(|(_, existing)| *existing != action)
        {
            return Err(CanonicalPolicyCompileError::ConflictingDefaults);
        }
        selected.push((policy, action));
    }
    if selected.is_empty() {
        return Ok(Vec::new());
    }

    let (_, unmatched_action) = selected[0];
    let generation = selected
        .iter()
        .map(|(policy, _)| policy.generation)
        .max()
        .ok_or(CanonicalPolicyCompileError::InvalidState)?;
    let mut output = vec![NetworkPlanIntent::PolicyDefault(PolicyDefaultIntent {
        policy_id: selected[0].0.id,
        endpoint_id: endpoint.id,
        unmatched_action,
        stateful_mode: PolicyStatefulMode::Stateful,
        generation,
    })];

    let policy_ids = selected
        .iter()
        .map(|(policy, _)| policy.id)
        .collect::<Vec<_>>();
    for rule in rules
        .iter()
        .filter(|rule| policy_ids.contains(&rule.policy_id))
    {
        if rule.project_id != endpoint.project_id {
            return Err(CanonicalPolicyCompileError::Ownership);
        }
    }
    let mut selected_rules = rules
        .iter()
        .filter(|rule| rule.state == "active" && policy_ids.contains(&rule.policy_id))
        .collect::<Vec<_>>();
    selected_rules.sort_by_key(|rule| rule.id);
    for rule in selected_rules {
        if rule.generation == 0
            || rule.id.is_nil()
            || rule.policy_id.is_nil()
            || rule.address_family != "Ipv4"
            || rule.port_min.is_some() != rule.port_max.is_some()
        {
            return Err(CanonicalPolicyCompileError::InvalidState);
        }
        let direction = parse_direction(&rule.direction)?;
        let protocol = parse_protocol(&rule.protocol)?;
        let source = if direction == PolicyDirection::Ingress {
            parse_prefix(rule.remote_selector.as_deref())?
        } else {
            None
        };
        let destination = if direction == PolicyDirection::Egress {
            parse_prefix(rule.remote_selector.as_deref())?
        } else {
            None
        };
        output.push(NetworkPlanIntent::Policy(PolicyIntent {
            id: rule.id,
            endpoint_id: endpoint.id,
            direction,
            protocol,
            ports: rule
                .port_min
                .zip(rule.port_max)
                .map(|(start, end)| PortRange { start, end }),
            source,
            destination,
            action: parse_action(&rule.action)?,
        }));
    }
    Ok(output)
}

/// Replace the derived policy portion of an existing node plan with one
/// complete canonical Endpoint snapshot. Existing non-policy network intents
/// are preserved and the plan fingerprint is rebound to the canonical
/// generations involved in the snapshot.
pub fn attach_endpoint_policy_to_plan(
    mut plan: NodeNetworkPlan,
    endpoint: &CanonicalEndpointRecord,
    realm: &CanonicalAddressRealmRecord,
    policies: &[CanonicalReusableNetworkPolicyRecord],
    rules: &[CanonicalNetworkPolicyRuleRecord],
    attachments: &[CanonicalPolicyAttachmentRecord],
) -> Result<NodeNetworkPlan, NetworkPlanError> {
    let compiled = compile_endpoint_policy(endpoint, realm, policies, rules, attachments)
        .map_err(|_| NetworkPlanError::InvalidPolicy)?;
    plan.intents.retain(|intent| {
        !matches!(
            intent,
            NetworkPlanIntent::Policy(policy) if policy.endpoint_id == endpoint.id
        ) && !matches!(
            intent,
            NetworkPlanIntent::PolicyDefault(default) if default.endpoint_id == endpoint.id
        )
    });
    plan.intents.extend(compiled.clone());
    plan.intents
        .sort_by_key(|intent| serde_json::to_string(intent).unwrap_or_default());
    for policy in policies {
        plan.resource_generations
            .insert(policy.id, policy.generation);
    }
    for rule in rules {
        plan.resource_generations.insert(rule.id, rule.generation);
    }
    for attachment in attachments {
        plan.resource_generations
            .insert(attachment.id, attachment.generation);
    }
    if let Some(mut fabric) = plan.fabric.take() {
        let current_generation = fabric.policy_generation;
        fabric
            .policies
            .retain(|policy| policy.endpoint_id != endpoint.id);
        fabric
            .policy_defaults
            .retain(|default| default.endpoint_id != endpoint.id);
        let mut fabric_policies = fabric.policies.clone();
        let mut fabric_defaults = fabric.policy_defaults.clone();
        for intent in &compiled {
            match intent {
                NetworkPlanIntent::Policy(policy) => fabric_policies.push(policy.clone()),
                NetworkPlanIntent::PolicyDefault(default) => fabric_defaults.push(default.clone()),
                _ => {}
            }
        }
        let compiled_generation = policies
            .iter()
            .map(|policy| policy.generation)
            .chain(rules.iter().map(|rule| rule.generation))
            .chain(attachments.iter().map(|attachment| attachment.generation))
            .max()
            .unwrap_or(current_generation);
        fabric = fabric
            .with_canonical_policy_snapshot(
                current_generation.max(compiled_generation),
                fabric_defaults,
                fabric_policies,
            )
            .map_err(|_| NetworkPlanError::InvalidFabricPlan)?;
        plan.fabric = Some(fabric);
    }
    plan.fingerprint_sha256 = canonical_plan_fingerprint(&plan)?;
    Ok(plan)
}

fn parse_action(value: &str) -> Result<PolicyAction, CanonicalPolicyCompileError> {
    match value {
        "Allow" | "allow" => Ok(PolicyAction::Allow),
        "Deny" | "deny" => Ok(PolicyAction::Deny),
        _ => Err(CanonicalPolicyCompileError::InvalidState),
    }
}

fn parse_direction(value: &str) -> Result<PolicyDirection, CanonicalPolicyCompileError> {
    match value {
        "Ingress" | "ingress" => Ok(PolicyDirection::Ingress),
        "Egress" | "egress" => Ok(PolicyDirection::Egress),
        _ => Err(CanonicalPolicyCompileError::InvalidRule),
    }
}

fn parse_protocol(value: &str) -> Result<NetworkProtocol, CanonicalPolicyCompileError> {
    match value {
        "Any" | "any" => Ok(NetworkProtocol::Any),
        "Tcp" | "tcp" => Ok(NetworkProtocol::Tcp),
        "Udp" | "udp" => Ok(NetworkProtocol::Udp),
        "Icmp" | "icmp" => Ok(NetworkProtocol::Icmp),
        _ => Err(CanonicalPolicyCompileError::InvalidRule),
    }
}

fn parse_prefix(
    value: Option<&str>,
) -> Result<Option<o3k_domain::Ipv4Prefix>, CanonicalPolicyCompileError> {
    let Some(value) = value else { return Ok(None) };
    let (address, length) = value
        .split_once('/')
        .ok_or(CanonicalPolicyCompileError::InvalidRule)?;
    let address = address
        .parse()
        .map_err(|_| CanonicalPolicyCompileError::InvalidRule)?;
    let length = length
        .parse()
        .map_err(|_| CanonicalPolicyCompileError::InvalidRule)?;
    o3k_domain::Ipv4Prefix::new(address, length)
        .map(Some)
        .ok_or(CanonicalPolicyCompileError::InvalidRule)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::PolicyEndpoint;
    use async_trait::async_trait;
    use o3k_store::CanonicalPolicyRepository;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn endpoint() -> CanonicalEndpointRecord {
        CanonicalEndpointRecord {
            id: Uuid::from_u128(1),
            realm_id: Uuid::from_u128(2),
            project_id: "p".into(),
            fixed_ip: Ipv4Addr::new(10, 0, 0, 2),
            mac: "02:00:00:00:00:02".into(),
            generation: 1,
            state: "active".into(),
        }
    }
    fn realm() -> CanonicalAddressRealmRecord {
        CanonicalAddressRealmRecord {
            id: Uuid::from_u128(2),
            network_id: Uuid::from_u128(3),
            project_id: "p".into(),
            prefix: "10.0.0.0/24".into(),
            overlapping_prefixes: false,
            generation: 1,
            state: "active".into(),
        }
    }

    async fn sqlite_policy_fixture() -> (impl o3k_store::NetworkRepository + Clone, Uuid) {
        let store = o3k_store::testkit::open_memory()
            .await
            .expect("sqlite store");
        let network_id = Uuid::from_u128(30);
        let realm_id = Uuid::from_u128(31);
        let endpoint_id = Uuid::from_u128(32);
        let policy_id = Uuid::from_u128(33);
        store
            .insert_canonical_network(&o3k_store::CanonicalNetworkRecord {
                id: network_id,
                project_id: "p".into(),
                name: "network".into(),
                admin_state_up: true,
                generation: 1,
                state: "active".into(),
            })
            .await
            .expect("network");
        store
            .insert_canonical_realm(&CanonicalAddressRealmRecord {
                id: realm_id,
                network_id,
                project_id: "p".into(),
                prefix: "10.0.0.0/24".into(),
                overlapping_prefixes: false,
                generation: 1,
                state: "active".into(),
            })
            .await
            .expect("realm");
        store
            .insert_canonical_endpoint(&CanonicalEndpointRecord {
                id: endpoint_id,
                realm_id,
                project_id: "p".into(),
                fixed_ip: Ipv4Addr::new(10, 0, 0, 2),
                mac: "02:00:00:00:00:02".into(),
                generation: 1,
                state: "active".into(),
            })
            .await
            .expect("endpoint");
        store
            .insert_reusable_policy(&CanonicalReusableNetworkPolicyRecord {
                id: policy_id,
                project_id: "p".into(),
                name: "policy".into(),
                description: String::new(),
                stateful_mode: "Stateful".into(),
                unmatched_action: "Deny".into(),
                generation: 1,
                state: "active".into(),
                created_at: String::new(),
                updated_at: String::new(),
            })
            .await
            .expect("policy");
        store
            .insert_policy_attachment(&CanonicalPolicyAttachmentRecord {
                id: Uuid::from_u128(34),
                policy_id,
                endpoint_id,
                project_id: "p".into(),
                state: "active".into(),
                generation: 1,
            })
            .await
            .expect("attachment");
        (store, endpoint_id)
    }

    struct ControlledRealizer {
        applies: std::sync::Mutex<Vec<PolicyApplyOutcome>>,
        observations: std::sync::Mutex<Vec<PolicyObservation>>,
        apply_count: AtomicUsize,
    }

    #[async_trait]
    impl PolicySnapshotRealizer for ControlledRealizer {
        async fn apply_policy_snapshot(
            &self,
            _endpoint_id: Uuid,
            _snapshot: &[NetworkPlanIntent],
            _fingerprint: &str,
        ) -> PolicyApplyOutcome {
            self.apply_count.fetch_add(1, Ordering::SeqCst);
            self.applies
                .lock()
                .expect("apply queue")
                .pop()
                .unwrap_or(PolicyApplyOutcome::Success {
                    provider_resource_id: Some("controlled".into()),
                })
        }

        async fn observe_policy_snapshot(&self, _endpoint_id: Uuid) -> PolicyObservation {
            self.observations
                .lock()
                .expect("observation queue")
                .pop()
                .unwrap_or(PolicyObservation::Unknown {
                    reason: "controlled observation unavailable".into(),
                })
        }
    }

    #[tokio::test]
    async fn reconciliation_failure_retry_and_unknown_recovery_are_durable() {
        let (store, endpoint_id) = sqlite_policy_fixture().await;
        let repository = Arc::new(store.clone());
        let service = CanonicalPolicyService::new(repository.clone());
        let (_, fingerprint) = service
            .compile_endpoint("p", endpoint_id)
            .await
            .expect("compile");
        let provider = ControlledRealizer {
            // pop() makes the first result the final queue item.
            applies: std::sync::Mutex::new(vec![
                PolicyApplyOutcome::Success {
                    provider_resource_id: Some("retry".into()),
                },
                PolicyApplyOutcome::DefiniteFailure {
                    reason: "definitive test failure".into(),
                },
            ]),
            observations: std::sync::Mutex::new(Vec::new()),
            apply_count: AtomicUsize::new(0),
        };
        let failed = service
            .reconcile_endpoint_policy("p", endpoint_id, Some(&fingerprint), &provider)
            .await
            .expect("failed reconcile");
        assert!(matches!(failed, PolicyApplyOutcome::DefiniteFailure { .. }));
        let recovered = service
            .recover_policy_realizations("p", &provider)
            .await
            .expect("retry recovery");
        assert!(matches!(recovered[0].1, PolicyApplyOutcome::Success { .. }));
        assert_eq!(provider.apply_count.load(Ordering::SeqCst), 2);
        assert_eq!(
            store
                .get_policy_realization("p", &endpoint_id)
                .await
                .expect("realization")
                .expect("realization row")
                .state,
            "realized"
        );

        let (store, endpoint_id) = sqlite_policy_fixture().await;
        let service = CanonicalPolicyService::new(Arc::new(store.clone()));
        let (_, fingerprint) = service
            .compile_endpoint("p", endpoint_id)
            .await
            .expect("compile unknown");
        let provider = ControlledRealizer {
            applies: std::sync::Mutex::new(vec![PolicyApplyOutcome::Unknown {
                reason: "response lost after possible apply".into(),
            }]),
            observations: std::sync::Mutex::new(vec![PolicyObservation::Observed {
                fingerprint: fingerprint.clone(),
                generation: None,
                provider_resource_id: Some("controlled".into()),
            }]),
            apply_count: AtomicUsize::new(0),
        };
        let unknown = service
            .reconcile_endpoint_policy("p", endpoint_id, Some(&fingerprint), &provider)
            .await
            .expect("unknown reconcile");
        assert!(matches!(unknown, PolicyApplyOutcome::Unknown { .. }));
        service
            .recover_policy_realizations("p", &provider)
            .await
            .expect("unknown recovery");
        assert_eq!(provider.apply_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            store
                .get_policy_realization("p", &endpoint_id)
                .await
                .expect("unknown realization")
                .expect("unknown row")
                .state,
            "realized"
        );
    }

    #[tokio::test]
    async fn one_policy_reconciles_each_attached_endpoint_independently() {
        let (store, endpoint_a) = sqlite_policy_fixture().await;
        let realm_id = Uuid::from_u128(31);
        let policy_id = Uuid::from_u128(33);
        let endpoint_b = Uuid::from_u128(35);
        store
            .insert_canonical_endpoint(&CanonicalEndpointRecord {
                id: endpoint_b,
                realm_id,
                project_id: "p".into(),
                fixed_ip: Ipv4Addr::new(10, 0, 0, 3),
                mac: "02:00:00:00:00:03".into(),
                generation: 1,
                state: "active".into(),
            })
            .await
            .expect("second endpoint");
        store
            .insert_policy_attachment(&CanonicalPolicyAttachmentRecord {
                id: Uuid::from_u128(36),
                policy_id,
                endpoint_id: endpoint_b,
                project_id: "p".into(),
                state: "active".into(),
                generation: 1,
            })
            .await
            .expect("second attachment");
        let provider = ControlledRealizer {
            applies: std::sync::Mutex::new(vec![
                PolicyApplyOutcome::DefiniteFailure {
                    reason: "endpoint B failed".into(),
                },
                PolicyApplyOutcome::Success {
                    provider_resource_id: Some("endpoint A".into()),
                },
            ]),
            observations: std::sync::Mutex::new(Vec::new()),
            apply_count: AtomicUsize::new(0),
        };
        let service = CanonicalPolicyService::new(Arc::new(store.clone()));
        let outcomes = service
            .reconcile_policy_endpoints("p", policy_id, &provider)
            .await
            .expect("independent reconciliation");
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].0, endpoint_a);
        assert!(matches!(outcomes[0].1, PolicyApplyOutcome::Success { .. }));
        assert_eq!(outcomes[1].0, endpoint_b);
        assert!(matches!(
            outcomes[1].1,
            PolicyApplyOutcome::DefiniteFailure { .. }
        ));
        assert_eq!(provider.apply_count.load(Ordering::SeqCst), 2);
        assert_eq!(
            store
                .get_policy_realization("p", &endpoint_a)
                .await
                .expect("endpoint A realization")
                .expect("endpoint A row")
                .state,
            "realized"
        );
        assert_eq!(
            store
                .get_policy_realization("p", &endpoint_b)
                .await
                .expect("endpoint B realization")
                .expect("endpoint B row")
                .state,
            "failed"
        );
    }

    #[tokio::test]
    async fn unknown_observation_never_blindly_applies_and_stale_observation_retries() {
        let (store, endpoint_id) = sqlite_policy_fixture().await;
        let service = CanonicalPolicyService::new(Arc::new(store.clone()));
        let (_, fingerprint) = service
            .compile_endpoint("p", endpoint_id)
            .await
            .expect("compile");
        let provider = ControlledRealizer {
            applies: std::sync::Mutex::new(vec![
                PolicyApplyOutcome::Success {
                    provider_resource_id: Some("retry".into()),
                },
                PolicyApplyOutcome::Unknown {
                    reason: "provider response lost".into(),
                },
            ]),
            observations: std::sync::Mutex::new(vec![PolicyObservation::Unknown {
                reason: "provider unreadable".into(),
            }]),
            apply_count: AtomicUsize::new(0),
        };
        service
            .reconcile_endpoint_policy("p", endpoint_id, Some(&fingerprint), &provider)
            .await
            .expect("initial unknown");
        let recovered = service
            .recover_policy_realizations("p", &provider)
            .await
            .expect("unknown recovery");
        assert!(matches!(recovered[0].1, PolicyApplyOutcome::Unknown { .. }));
        assert_eq!(provider.apply_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            store
                .get_policy_realization("p", &endpoint_id)
                .await
                .expect("realization")
                .expect("row")
                .state,
            "unknown"
        );

        let (store, endpoint_id) = sqlite_policy_fixture().await;
        let service = CanonicalPolicyService::new(Arc::new(store.clone()));
        let (_, fingerprint) = service
            .compile_endpoint("p", endpoint_id)
            .await
            .expect("compile stale");
        let provider = ControlledRealizer {
            applies: std::sync::Mutex::new(vec![
                PolicyApplyOutcome::Success {
                    provider_resource_id: Some("retry".into()),
                },
                PolicyApplyOutcome::Unknown {
                    reason: "provider response lost".into(),
                },
            ]),
            observations: std::sync::Mutex::new(vec![PolicyObservation::Observed {
                fingerprint: "sha256:old".into(),
                generation: Some(1),
                provider_resource_id: Some("controlled".into()),
            }]),
            apply_count: AtomicUsize::new(0),
        };
        service
            .reconcile_endpoint_policy("p", endpoint_id, Some(&fingerprint), &provider)
            .await
            .expect("stale unknown");
        assert_eq!(
            store
                .get_policy_realization("p", &endpoint_id)
                .await
                .expect("pre-recovery realization")
                .expect("pre-recovery row")
                .state,
            "unknown"
        );
        let recovered = service
            .recover_policy_realizations("p", &provider)
            .await
            .expect("stale recovery");
        assert!(!recovered.is_empty(), "stale recovery produced no outcome");
        assert!(matches!(recovered[0].1, PolicyApplyOutcome::Success { .. }));
        assert_eq!(provider.apply_count.load(Ordering::SeqCst), 2);
        assert_eq!(
            store
                .get_policy_realization("p", &endpoint_id)
                .await
                .expect("stale realization")
                .expect("stale row")
                .state,
            "realized"
        );
    }

    #[tokio::test]
    async fn applying_recovery_observes_before_retrying() {
        let (store, endpoint_id) = sqlite_policy_fixture().await;
        let service = CanonicalPolicyService::new(Arc::new(store.clone()));
        let (_, fingerprint, generation) = service
            .compile_endpoint_with_metadata("p", endpoint_id)
            .await
            .expect("compile");
        let attempt_id = Uuid::from_u128(37);
        store
            .upsert_policy_realization(&CanonicalPolicyRealizationRecord {
                endpoint_id,
                project_id: "p".into(),
                attempt_id,
                desired_fingerprint: fingerprint.clone(),
                desired_generation: generation,
                observed_fingerprint: None,
                observed_generation: None,
                state: "applying".into(),
                provider_resource_id: None,
                last_outcome: Some("crash before completion".into()),
            })
            .await
            .expect("applying realization");
        let provider = ControlledRealizer {
            applies: std::sync::Mutex::new(Vec::new()),
            observations: std::sync::Mutex::new(vec![PolicyObservation::Observed {
                fingerprint,
                generation: Some(generation),
                provider_resource_id: Some("controlled".into()),
            }]),
            apply_count: AtomicUsize::new(0),
        };
        service
            .recover_policy_realizations("p", &provider)
            .await
            .expect("applying recovery");
        assert_eq!(provider.apply_count.load(Ordering::SeqCst), 0);
        assert_eq!(
            store
                .get_policy_realization("p", &endpoint_id)
                .await
                .expect("applying row")
                .expect("applying realization")
                .state,
            "realized"
        );
    }
    fn policy(action: &str) -> CanonicalReusableNetworkPolicyRecord {
        CanonicalReusableNetworkPolicyRecord {
            id: Uuid::from_u128(4),
            project_id: "p".into(),
            name: "p".into(),
            description: String::new(),
            stateful_mode: "Stateful".into(),
            unmatched_action: action.into(),
            generation: 2,
            state: "active".into(),
            created_at: String::new(),
            updated_at: String::new(),
        }
    }
    fn attachment() -> CanonicalPolicyAttachmentRecord {
        CanonicalPolicyAttachmentRecord {
            id: Uuid::from_u128(5),
            policy_id: Uuid::from_u128(4),
            endpoint_id: Uuid::from_u128(1),
            project_id: "p".into(),
            state: "active".into(),
            generation: 1,
        }
    }
    #[test]
    fn no_policy_preserves_baseline() {
        assert!(
            compile_endpoint_policy(&endpoint(), &realm(), &[], &[], &[])
                .expect("empty policy graph")
                .is_empty()
        );
    }
    #[test]
    fn zero_rule_policy_emits_default() {
        let result = compile_endpoint_policy(
            &endpoint(),
            &realm(),
            &[policy("Deny")],
            &[],
            &[attachment()],
        )
        .expect("deny default compilation");
        assert!(matches!(
            result[0],
            NetworkPlanIntent::PolicyDefault(PolicyDefaultIntent {
                unmatched_action: PolicyAction::Deny,
                ..
            })
        ));
    }
    #[test]
    fn mixed_defaults_are_rejected() {
        let mut second = attachment();
        second.id = Uuid::from_u128(6);
        second.policy_id = Uuid::from_u128(7);
        assert_eq!(
            compile_endpoint_policy(
                &endpoint(),
                &realm(),
                &[
                    policy("Allow"),
                    CanonicalReusableNetworkPolicyRecord {
                        id: Uuid::from_u128(7),
                        ..policy("Deny")
                    }
                ],
                &[],
                &[attachment(), second]
            ),
            Err(CanonicalPolicyCompileError::ConflictingDefaults)
        );
    }

    #[test]
    fn active_rules_are_compiled_with_stable_rule_identity() {
        let rule = CanonicalNetworkPolicyRuleRecord {
            id: Uuid::from_u128(8),
            policy_id: Uuid::from_u128(4),
            project_id: "p".into(),
            direction: "Ingress".into(),
            address_family: "Ipv4".into(),
            protocol: "Tcp".into(),
            port_min: Some(443),
            port_max: Some(443),
            remote_selector: Some("198.51.100.0/24".into()),
            action: "Allow".into(),
            state: "active".into(),
            generation: 3,
            enforcement_key: "canonical".into(),
        };
        let result = compile_endpoint_policy(
            &endpoint(),
            &realm(),
            &[policy("Deny")],
            &[rule],
            &[attachment()],
        )
        .expect("rule compilation");
        assert!(matches!(
            result[1],
            NetworkPlanIntent::Policy(PolicyIntent {
                id,
                action: PolicyAction::Allow,
                ..
            }) if id == Uuid::from_u128(8)
        ));
    }

    #[test]
    fn compatible_policies_compile_as_one_endpoint_snapshot() {
        let mut second_policy = policy("Deny");
        second_policy.id = Uuid::from_u128(7);
        let mut second_attachment = attachment();
        second_attachment.id = Uuid::from_u128(6);
        second_attachment.policy_id = second_policy.id;
        let first_rule = CanonicalNetworkPolicyRuleRecord {
            id: Uuid::from_u128(8),
            policy_id: Uuid::from_u128(4),
            project_id: "p".into(),
            direction: "Ingress".into(),
            address_family: "Ipv4".into(),
            protocol: "Tcp".into(),
            port_min: Some(80),
            port_max: Some(80),
            remote_selector: Some("198.51.100.0/24".into()),
            action: "Allow".into(),
            state: "active".into(),
            generation: 1,
            enforcement_key: "first".into(),
        };
        let mut second_rule = first_rule.clone();
        second_rule.id = Uuid::from_u128(9);
        second_rule.policy_id = second_policy.id;
        second_rule.port_min = Some(443);
        second_rule.port_max = Some(443);
        let result = compile_endpoint_policy(
            &endpoint(),
            &realm(),
            &[policy("Deny"), second_policy],
            &[first_rule, second_rule],
            &[attachment(), second_attachment],
        )
        .expect("compatible policy composition");
        assert_eq!(result.len(), 3);
        assert!(matches!(
            result[0],
            NetworkPlanIntent::PolicyDefault(PolicyDefaultIntent {
                unmatched_action: PolicyAction::Deny,
                ..
            })
        ));
        assert!(matches!(
            result[1],
            NetworkPlanIntent::Policy(PolicyIntent { id, .. }) if id == Uuid::from_u128(8)
        ));
        assert!(matches!(
            result[2],
            NetworkPlanIntent::Policy(PolicyIntent { id, .. }) if id == Uuid::from_u128(9)
        ));
    }

    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN; run in the privileged Linux provider gate"]
    async fn linux_realizer_observes_exact_fingerprint_after_fresh_instances() {
        let namespace = format!("o3k-r2a-{}", Uuid::now_v7().simple());
        let root = std::env::temp_dir().join(format!("o3k-r2a-{}", Uuid::now_v7()));
        let add = test_ip_status(&["netns", "add", &namespace]).expect("create isolated namespace");
        assert!(add.success(), "ip netns add failed");
        let endpoint_id = Uuid::from_u128(1);
        let endpoint = PolicyEndpoint {
            endpoint_id,
            address: Ipv4Addr::new(10, 0, 0, 2),
        };
        let snapshot = vec![NetworkPlanIntent::PolicyDefault(PolicyDefaultIntent {
            policy_id: Uuid::from_u128(2),
            endpoint_id,
            unmatched_action: PolicyAction::Deny,
            stateful_mode: PolicyStatefulMode::Stateful,
            generation: 1,
        })];
        let first = LinuxPolicySnapshotRealizer::open_in_namespace(
            &root,
            &namespace,
            vec![endpoint.clone()],
        )
        .expect("first realizer");
        assert!(matches!(
            first
                .apply_policy_snapshot(endpoint_id, &snapshot, "canonical-f1")
                .await,
            PolicyApplyOutcome::Success { .. }
        ));
        drop(first);

        let second = LinuxPolicySnapshotRealizer::open_in_namespace(
            &root,
            &namespace,
            vec![endpoint.clone()],
        )
        .expect("second realizer");
        assert_eq!(
            second.observe_policy_snapshot(endpoint_id).await,
            PolicyObservation::Observed {
                fingerprint: "canonical-f1".into(),
                generation: None,
                provider_resource_id: Some(format!("linux-policy:{endpoint_id}")),
            }
        );
        assert_eq!(
            second.observe_policy_snapshot(Uuid::from_u128(99)).await,
            PolicyObservation::Unknown {
                reason: "policy provider state is corrupt".into()
            }
        );

        drop(second);
        let third =
            LinuxPolicySnapshotRealizer::open_in_namespace(&root, &namespace, vec![endpoint])
                .expect("third realizer");
        let snapshot_f2 = vec![NetworkPlanIntent::PolicyDefault(PolicyDefaultIntent {
            policy_id: Uuid::from_u128(2),
            endpoint_id,
            unmatched_action: PolicyAction::Allow,
            stateful_mode: PolicyStatefulMode::Stateful,
            generation: 2,
        })];
        assert_eq!(
            third.observe_policy_snapshot(endpoint_id).await,
            PolicyObservation::Observed {
                fingerprint: "canonical-f1".into(),
                generation: None,
                provider_resource_id: Some(format!("linux-policy:{endpoint_id}")),
            }
        );
        assert!(matches!(
            third
                .apply_policy_snapshot(endpoint_id, &snapshot_f2, "canonical-f2")
                .await,
            PolicyApplyOutcome::Success { .. }
        ));
        drop(third);
        let fourth = LinuxPolicySnapshotRealizer::open_in_namespace(
            &root,
            &namespace,
            vec![PolicyEndpoint {
                endpoint_id,
                address: Ipv4Addr::new(10, 0, 0, 2),
            }],
        )
        .expect("fourth realizer");
        assert_eq!(
            fourth.observe_policy_snapshot(endpoint_id).await,
            PolicyObservation::Observed {
                fingerprint: "canonical-f2".into(),
                generation: None,
                provider_resource_id: Some(format!("linux-policy:{endpoint_id}")),
            }
        );
        drop(fourth);
        let _ = test_ip_status(&["netns", "del", &namespace]);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN; run in the privileged Linux provider gate"]
    async fn linux_realizer_rebuilds_one_endpoint_without_removing_another() {
        let namespace = format!("o3k-r2a-ab-{}", Uuid::now_v7().simple());
        let root = std::env::temp_dir().join(format!("o3k-r2a-ab-{}", Uuid::now_v7()));
        let add = test_ip_status(&["netns", "add", &namespace]).expect("create isolated namespace");
        assert!(add.success(), "ip netns add failed");
        let endpoint_a = Uuid::from_u128(101);
        let endpoint_b = Uuid::from_u128(102);
        let endpoints = vec![
            PolicyEndpoint {
                endpoint_id: endpoint_a,
                address: Ipv4Addr::new(10, 0, 0, 10),
            },
            PolicyEndpoint {
                endpoint_id: endpoint_b,
                address: Ipv4Addr::new(10, 0, 0, 11),
            },
        ];
        let default = |endpoint_id, policy_id, action, generation| {
            NetworkPlanIntent::PolicyDefault(PolicyDefaultIntent {
                policy_id,
                endpoint_id,
                unmatched_action: action,
                stateful_mode: PolicyStatefulMode::Stateful,
                generation,
            })
        };
        let first =
            LinuxPolicySnapshotRealizer::open_in_namespace(&root, &namespace, endpoints.clone())
                .expect("first realizer");
        assert!(matches!(
            first
                .apply_policy_snapshot(
                    endpoint_a,
                    &[default(
                        endpoint_a,
                        Uuid::from_u128(201),
                        PolicyAction::Deny,
                        1,
                    )],
                    "FA1",
                )
                .await,
            PolicyApplyOutcome::Success { .. }
        ));
        assert!(matches!(
            first
                .apply_policy_snapshot(
                    endpoint_b,
                    &[default(
                        endpoint_b,
                        Uuid::from_u128(202),
                        PolicyAction::Deny,
                        1,
                    )],
                    "FB1",
                )
                .await,
            PolicyApplyOutcome::Success { .. }
        ));
        drop(first);

        let second =
            LinuxPolicySnapshotRealizer::open_in_namespace(&root, &namespace, endpoints.clone())
                .expect("second realizer");
        assert_eq!(
            second.observe_policy_snapshot(endpoint_a).await,
            PolicyObservation::Observed {
                fingerprint: "FA1".into(),
                generation: None,
                provider_resource_id: Some(format!("linux-policy:{endpoint_a}")),
            }
        );
        assert_eq!(
            second.observe_policy_snapshot(endpoint_b).await,
            PolicyObservation::Observed {
                fingerprint: "FB1".into(),
                generation: None,
                provider_resource_id: Some(format!("linux-policy:{endpoint_b}")),
            }
        );
        drop(second);

        let third =
            LinuxPolicySnapshotRealizer::open_in_namespace(&root, &namespace, endpoints.clone())
                .expect("third realizer");
        assert!(matches!(
            third
                .apply_policy_snapshot(
                    endpoint_a,
                    &[default(
                        endpoint_a,
                        Uuid::from_u128(201),
                        PolicyAction::Deny,
                        2
                    )],
                    "FA2",
                )
                .await,
            PolicyApplyOutcome::Success { .. }
        ));
        drop(third);

        let fourth =
            LinuxPolicySnapshotRealizer::open_in_namespace(&root, &namespace, endpoints.clone())
                .expect("fourth realizer");
        assert_eq!(
            fourth.observe_policy_snapshot(endpoint_a).await,
            PolicyObservation::Observed {
                fingerprint: "FA2".into(),
                generation: None,
                provider_resource_id: Some(format!("linux-policy:{endpoint_a}")),
            }
        );
        assert_eq!(
            fourth.observe_policy_snapshot(endpoint_b).await,
            PolicyObservation::Observed {
                fingerprint: "FB1".into(),
                generation: None,
                provider_resource_id: Some(format!("linux-policy:{endpoint_b}")),
            }
        );
        let (_, listing) = test_ip_output(&[
            "netns",
            "exec",
            &namespace,
            "nft",
            "list",
            "table",
            "ip",
            "o3k_policy",
        ])
        .expect("inspect isolated nftables table");
        assert!(listing.contains("10.0.0.10"), "nft listing: {listing}");
        assert!(listing.contains("10.0.0.11"), "nft listing: {listing}");
        drop(fourth);

        let fifth =
            LinuxPolicySnapshotRealizer::open_in_namespace(&root, &namespace, endpoints.clone())
                .expect("fifth realizer");
        assert!(matches!(
            fifth
                .apply_policy_snapshot(endpoint_b, &[], "FB-absent")
                .await,
            PolicyApplyOutcome::Success { .. }
        ));
        drop(fifth);

        let sixth = LinuxPolicySnapshotRealizer::open_in_namespace(&root, &namespace, endpoints)
            .expect("sixth realizer");
        assert_eq!(
            sixth.observe_policy_snapshot(endpoint_a).await,
            PolicyObservation::Observed {
                fingerprint: "FA2".into(),
                generation: None,
                provider_resource_id: Some(format!("linux-policy:{endpoint_a}")),
            }
        );
        assert_eq!(
            sixth.observe_policy_snapshot(endpoint_b).await,
            PolicyObservation::Absent
        );
        drop(sixth);
        let _ = test_ip_status(&["netns", "del", &namespace]);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn fingerprint_ignores_unrelated_policy_and_is_order_independent() {
        let attached = policy("Deny");
        let mut unrelated = policy("Allow");
        unrelated.id = Uuid::from_u128(40);
        let rule = CanonicalNetworkPolicyRuleRecord {
            id: Uuid::from_u128(41),
            policy_id: attached.id,
            project_id: "p".into(),
            direction: "Ingress".into(),
            address_family: "Ipv4".into(),
            protocol: "Tcp".into(),
            port_min: Some(80),
            port_max: Some(80),
            remote_selector: Some("198.51.100.0/24".into()),
            action: "Allow".into(),
            state: "active".into(),
            generation: 5,
            enforcement_key: "attached".into(),
        };
        let unrelated_rule = CanonicalNetworkPolicyRuleRecord {
            policy_id: unrelated.id,
            id: Uuid::from_u128(42),
            enforcement_key: "unrelated".into(),
            ..rule.clone()
        };
        let snapshot = compile_endpoint_policy(
            &endpoint(),
            &realm(),
            std::slice::from_ref(&attached),
            std::slice::from_ref(&rule),
            &[attachment()],
        )
        .expect("attached graph");
        let first = policy_snapshot_fingerprint(
            &endpoint(),
            &realm(),
            &[attached.clone(), unrelated.clone()],
            &[rule.clone(), unrelated_rule.clone()],
            &[attachment()],
            &snapshot,
        )
        .expect("fingerprint");
        unrelated.generation = 9;
        let second = policy_snapshot_fingerprint(
            &endpoint(),
            &realm(),
            &[unrelated, attached],
            &[unrelated_rule, rule],
            &[attachment()],
            &snapshot,
        )
        .expect("fingerprint");
        assert_eq!(first, second);
    }

    #[test]
    fn same_summary_generation_does_not_collapse_distinct_graphs() {
        let p = policy("Deny");
        let first = first_rule_for_test(p.id, 5);
        let second = second_rule_for_test(p.id, 2);
        let snapshot_a = compile_endpoint_policy(
            &endpoint(),
            &realm(),
            std::slice::from_ref(&p),
            &[first.clone(), second.clone()],
            &[attachment()],
        )
        .expect("graph A");
        let generation_a = snapshot_generation(
            &endpoint(),
            &realm(),
            std::slice::from_ref(&p),
            &[first.clone(), second.clone()],
            &[attachment()],
        );
        let first_b = first_rule_for_test(p.id, 2);
        let second_b = second_rule_for_test(p.id, 5);
        let snapshot_b = compile_endpoint_policy(
            &endpoint(),
            &realm(),
            std::slice::from_ref(&p),
            &[first_b.clone(), second_b.clone()],
            &[attachment()],
        )
        .expect("graph B");
        let generation_b = snapshot_generation(
            &endpoint(),
            &realm(),
            std::slice::from_ref(&p),
            &[first_b.clone(), second_b.clone()],
            &[attachment()],
        );
        let fingerprint_a = policy_snapshot_fingerprint(
            &endpoint(),
            &realm(),
            std::slice::from_ref(&p),
            &[first.clone(), second.clone()],
            &[attachment()],
            &snapshot_a,
        )
        .expect("fingerprint A");
        let fingerprint_b = policy_snapshot_fingerprint(
            &endpoint(),
            &realm(),
            std::slice::from_ref(&p),
            &[first_b, second_b],
            &[attachment()],
            &snapshot_b,
        )
        .expect("fingerprint B");
        assert_eq!(generation_a, generation_b);
        assert_ne!(fingerprint_a, fingerprint_b);
    }

    fn first_rule_for_test(policy_id: Uuid, generation: u64) -> CanonicalNetworkPolicyRuleRecord {
        CanonicalNetworkPolicyRuleRecord {
            id: Uuid::from_u128(50),
            policy_id,
            project_id: "p".into(),
            direction: "Ingress".into(),
            address_family: "Ipv4".into(),
            protocol: "Tcp".into(),
            port_min: Some(80),
            port_max: Some(80),
            remote_selector: None,
            action: "Allow".into(),
            state: "active".into(),
            generation,
            enforcement_key: "a".into(),
        }
    }
    fn second_rule_for_test(policy_id: Uuid, generation: u64) -> CanonicalNetworkPolicyRuleRecord {
        CanonicalNetworkPolicyRuleRecord {
            id: Uuid::from_u128(51),
            policy_id,
            project_id: "p".into(),
            direction: "Ingress".into(),
            address_family: "Ipv4".into(),
            protocol: "Tcp".into(),
            port_min: Some(443),
            port_max: Some(443),
            remote_selector: None,
            action: "Allow".into(),
            state: "active".into(),
            generation,
            enforcement_key: "b".into(),
        }
    }
}
