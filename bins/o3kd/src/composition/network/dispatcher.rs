use super::{
    AgentControlLeaseGuard, FabricWorkDispatch, NETWORK_AGENT_CONTROL_TTL,
    NETWORK_AGENT_REMOTE_LEASE, NetworkAgentDispatcher, NetworkAgentTransport,
    execution_command_id_for_agent_epoch,
};
use async_trait::async_trait;
use std::sync::Arc;
use tracing;
use uuid::Uuid;

impl NetworkAgentDispatcher {
    async fn dispatch_inner(
        &self,
        mut command: o3k_network::NetworkPlanCommand,
        dispatch_work: FabricWorkDispatch,
    ) -> Result<o3k_network::NetworkPlanStatus, o3k_network::NetworkDispatchError> {
        let transport = self.transport_for(&command)?;
        let dynamic_fabric = command.plan.fabric.is_some();
        let realm_id = command.plan.fabric.as_ref().map(|fabric| fabric.realm_id);
        let _control_guard = if dynamic_fabric {
            Some(self.control_lock.lock().await)
        } else {
            None
        };
        let (controller_lease, work): (
            Option<o3k_network_protocol::proto::ControllerLease>,
            Option<(o3k_store::NetworkPlanWorkRecord, AgentControlLeaseGuard)>,
        ) = if dynamic_fabric {
            let control = self.control.as_ref().ok_or_else(|| {
                o3k_network::NetworkDispatchError::Rejected(
                    "Fabric v3 requires coordination-backed network-agent control ownership"
                        .to_owned(),
                )
            })?;
            let realm_id = realm_id.ok_or_else(|| {
                o3k_network::NetworkDispatchError::Rejected("missing Fabric realm".to_owned())
            })?;
            for unresolved in control
                .durable
                .list_unresolved_network_plan_work()
                .await
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
            {
                let prior: o3k_network::NetworkPlanCommand =
                    serde_json::from_slice(&unresolved.snapshot)
                        .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?;
                if prior
                    .plan
                    .fabric
                    .as_ref()
                    .is_some_and(|fabric| fabric.realm_id == realm_id)
                {
                    let allowed_id = match &dispatch_work {
                        FabricWorkDispatch::Supersede { command_id, .. }
                        | FabricWorkDispatch::ExistingSuccessor { command_id } => Some(command_id),
                        FabricWorkDispatch::New => None,
                    };
                    if allowed_id.is_some_and(|id| id == &unresolved.command_id) {
                        continue;
                    }
                    return Err(o3k_network::NetworkDispatchError::Unavailable);
                }
            }
            let work_key = format!("network-agent:{}", command.target.agent_id);
            let mut admission = self
                .lease_tasks
                .admit()
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?;
            let acquired = control
                .coordination
                .acquire_work_lease(
                    &work_key,
                    "network_agent_control",
                    &control.controller_id,
                    &control.controller_epoch,
                    NETWORK_AGENT_CONTROL_TTL,
                )
                .await
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?;
            let lease = match acquired {
                o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
                o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                    admission.resolved = true;
                    return Err(o3k_network::NetworkDispatchError::Unavailable);
                }
            };
            let agent_control_lease = AgentControlLeaseGuard::start(
                self.lease_tasks.clone(),
                control.coordination.clone(),
                work_key.clone(),
                control.controller_id.clone(),
                control.controller_epoch.clone(),
                lease.fencing_token,
                admission,
            );
            let still_owner = control
                .coordination
                .inspect_work_lease(&work_key)
                .await
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
                .is_some_and(|current| {
                    current.owner_controller_id == control.controller_id
                        && current.owner_controller_epoch == control.controller_epoch
                        && current.fencing_token == lease.fencing_token
                });
            if !still_owner {
                return Err(o3k_network::NetworkDispatchError::Unavailable);
            }
            // Keep execution identity stable across controller takeovers.
            // A changed agent epoch gets a fresh immutable attempt because an
            // agent restart/reenrollment creates a new execution boundary;
            // controller epoch and fencing token remain envelope authority.
            let semantic_command_id = command.command_id;
            let semantic_idempotency_key = command.idempotency_key.clone();
            command.controller = o3k_network::NetworkControllerLease {
                controller_id: control.controller_id.to_string(),
                controller_epoch: control.controller_epoch.to_string(),
                fencing_token: lease.fencing_token,
            };
            match &dispatch_work {
                FabricWorkDispatch::New => {
                    command.command_id = execution_command_id_for_agent_epoch(
                        semantic_command_id,
                        &command.target.agent_epoch,
                    );
                    command.idempotency_key = format!(
                        "{semantic_idempotency_key}:agent-epoch:{}",
                        command.target.agent_epoch
                    );
                }
                FabricWorkDispatch::Supersede { command_id, .. } => {
                    let historical_id = Uuid::parse_str(command_id).map_err(|_| {
                        o3k_network::NetworkDispatchError::Rejected(
                            "historical network command ID is malformed".to_owned(),
                        )
                    })?;
                    command.command_id = Uuid::new_v5(
                        &historical_id,
                        format!(
                            "recovery-successor:{}:{}:{}",
                            command.target.agent_epoch,
                            command.action as u8,
                            command.plan.fingerprint_sha256
                        )
                        .as_bytes(),
                    );
                    command.idempotency_key = format!(
                        "{semantic_idempotency_key}:successor-of:{command_id}:agent-epoch:{}",
                        command.target.agent_epoch
                    );
                }
                FabricWorkDispatch::ExistingSuccessor { command_id } => {
                    command.command_id = Uuid::parse_str(command_id).map_err(|_| {
                        o3k_network::NetworkDispatchError::Rejected(
                            "successor network command ID is malformed".to_owned(),
                        )
                    })?;
                }
            }
            let now = super::unix_time_millis();
            if command.deadline_unix_ms <= now {
                return Err(o3k_network::NetworkDispatchError::Rejected(
                    "network plan deadline has expired".to_owned(),
                ));
            }
            let work_record = o3k_store::NetworkPlanWorkRecord {
                command_id: command.command_id.to_string(),
                operation_id: command.operation_id,
                idempotency_key: command.idempotency_key.clone(),
                target_host_id: command.plan.node_id.clone(),
                target_agent_id: command.target.agent_id.clone(),
                target_agent_epoch: command.target.agent_epoch.clone(),
                controller_id: command.controller.controller_id.clone(),
                controller_epoch: command.controller.controller_epoch.clone(),
                fencing_token: command.controller.fencing_token,
                deadline_unix_ms: command.deadline_unix_ms,
                fingerprint_sha256: command.plan.fingerprint_sha256.clone(),
                snapshot: serde_json::to_vec(&command).map_err(|error| {
                    o3k_network::NetworkDispatchError::Rejected(error.to_string())
                })?,
                state: o3k_store::NetworkPlanWorkState::Pending,
                revision: 0,
                outcome: None,
            };
            let persisted = if let FabricWorkDispatch::Supersede {
                command_id: old_command_id,
                revision: old_revision,
            } = &dispatch_work
            {
                #[cfg(test)]
                if let Some((reached, proceed)) = &self.pre_supersession_gate {
                    reached.notify_one();
                    proceed.notified().await;
                }
                self.supersede_fabric_work(realm_id, old_command_id, *old_revision, &work_record)
                    .await?
                    .1
            } else {
                self.insert_fabric_work(realm_id, &work_record).await?
            };
            if !persisted.same_desired_identity(&work_record) {
                return Err(o3k_network::NetworkDispatchError::Rejected(
                    "network plan work command identity conflict".to_owned(),
                ));
            }
            // A prior attempt may have been rejected before admission and
            // atomically superseded after an authoritative `not_found`
            // observation. If that durable successor already converged the
            // exact same desired plan, this fresh lifecycle entry can reuse
            // that proof rather than trying to reopen the immutable terminal
            // historical command (which would remain failed forever).
            if persisted.state == o3k_store::NetworkPlanWorkState::Failed
                && let Some(outcome) = persisted.outcome.as_deref()
                && let Ok(outcome) = serde_json::from_slice::<serde_json::Value>(outcome)
                && outcome["classification"] == "superseded_not_admitted"
                && let Some(successor_id) = outcome["successor_command_id"].as_str()
            {
                let successor = control
                    .durable
                    .get_network_plan_work(successor_id)
                    .await
                    .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?;
                let successor_command: o3k_network::NetworkPlanCommand =
                    serde_json::from_slice(&successor.snapshot).map_err(|_| {
                        o3k_network::NetworkDispatchError::Rejected(
                            "superseding network plan snapshot is corrupt".to_owned(),
                        )
                    })?;
                let same_plan = successor.target_host_id == work_record.target_host_id
                    && successor.target_agent_id == work_record.target_agent_id
                    && successor.target_agent_epoch == work_record.target_agent_epoch
                    && successor.fingerprint_sha256 == work_record.fingerprint_sha256
                    && successor_command.action == command.action
                    && successor_command.target == command.target
                    && successor_command
                        .plan
                        .fabric
                        .as_ref()
                        .zip(command.plan.fabric.as_ref())
                        .is_some_and(|(accepted, desired)| {
                            accepted.realm_id == desired.realm_id
                                && accepted.local_host == desired.local_host
                        })
                    && successor_command.plan.fingerprint_sha256 == command.plan.fingerprint_sha256;
                if same_plan && successor.state == o3k_store::NetworkPlanWorkState::Succeeded {
                    return Ok(o3k_network::NetworkPlanStatus::Succeeded);
                }
                if same_plan
                    && matches!(
                        successor.state,
                        o3k_store::NetworkPlanWorkState::Pending
                            | o3k_store::NetworkPlanWorkState::Accepted
                            | o3k_store::NetworkPlanWorkState::Running
                            | o3k_store::NetworkPlanWorkState::Retryable
                            | o3k_store::NetworkPlanWorkState::UnknownOutcome
                    )
                {
                    return Err(o3k_network::NetworkDispatchError::Unavailable);
                }
            }
            #[cfg(test)]
            if matches!(&dispatch_work, FabricWorkDispatch::Supersede { .. })
                && let Some((committed, continue_dispatch)) = &self.supersession_gate
            {
                // The test gate sits after the atomic old-row/successor
                // transaction and before the first network-agent RPC. It
                // allows the test to inspect the committed rows and stop the
                // service to exercise restart recovery at this boundary.
                committed.notify_one();
                continue_dispatch.notified().await;
            }
            if persisted.state == o3k_store::NetworkPlanWorkState::Succeeded {
                return Ok(o3k_network::NetworkPlanStatus::Succeeded);
            }
            let runnable = if matches!(&dispatch_work, FabricWorkDispatch::ExistingSuccessor { .. })
                && persisted.state != o3k_store::NetworkPlanWorkState::Pending
            {
                if !matches!(
                    persisted.state,
                    o3k_store::NetworkPlanWorkState::Accepted
                        | o3k_store::NetworkPlanWorkState::Running
                        | o3k_store::NetworkPlanWorkState::Retryable
                        | o3k_store::NetworkPlanWorkState::UnknownOutcome
                ) {
                    return Err(o3k_network::NetworkDispatchError::Rejected(
                        "durable successor is not safely retryable".to_owned(),
                    ));
                }
                if persisted.state == o3k_store::NetworkPlanWorkState::Retryable {
                    persisted
                } else {
                    self.transition_fabric_work(
                        realm_id,
                        &persisted.command_id,
                        persisted.revision,
                        o3k_store::NetworkPlanWorkState::Retryable,
                        Some(b"agent_observation_not_found"),
                    )
                    .await?
                }
            } else if persisted.state == o3k_store::NetworkPlanWorkState::Pending {
                persisted
            } else {
                return Err(o3k_network::NetworkDispatchError::Rejected(
                    "network plan command is unresolved and requires observation before retry"
                        .to_owned(),
                ));
            };
            let running = self
                .transition_fabric_work(
                    realm_id,
                    &runnable.command_id,
                    runnable.revision,
                    o3k_store::NetworkPlanWorkState::Running,
                    None,
                )
                .await?;
            let remote_expiry = now
                .saturating_add(NETWORK_AGENT_REMOTE_LEASE.as_millis().min(u64::MAX as u128) as u64)
                .min(command.deadline_unix_ms);
            (
                Some(o3k_network_protocol::proto::ControllerLease {
                    controller_id: command.controller.controller_id.clone(),
                    controller_epoch: command.controller.controller_epoch.clone(),
                    fencing_token: command.controller.fencing_token,
                    lease_expiry_unix_ms: remote_expiry,
                }),
                Some((running, agent_control_lease)),
            )
        } else {
            (None, None)
        };
        let client = match o3k_network_protocol::NetworkAgentClient::connect(
            &transport.endpoint,
            &transport.server_name,
            &self.ca_certificate,
            &self.client_certificate,
            &self.client_key,
        )
        .await
        {
            Ok(client) => client,
            Err(error) => {
                if let Some((current, lease_guard)) = &work
                    && lease_guard.assert_current().await.is_ok()
                    && let Some(realm_id) = realm_id
                {
                    let _ = self
                        .transition_fabric_work(
                            realm_id,
                            &current.command_id,
                            current.revision,
                            o3k_store::NetworkPlanWorkState::Retryable,
                            Some(b"transport_connection_failed_before_command_send"),
                        )
                        .await;
                }
                return Err(o3k_network::NetworkDispatchError::Transport(
                    error.to_string(),
                ));
            }
        };
        let command_id = command.command_id.to_string();
        if let Some((_, lease_guard)) = &work {
            lease_guard.assert_current().await?;
        }
        let result = client
            .execute_with_lease(
                o3k_network_protocol::proto::Register {
                    agent_id: command.target.agent_id.clone(),
                    agent_epoch: command.target.agent_epoch.clone(),
                },
                o3k_network_protocol::proto::NetworkCommand {
                    command_id: command_id.clone(),
                    operation_id: command.operation_id.to_string(),
                    idempotency_key: command.idempotency_key,
                    agent_id: command.target.agent_id,
                    agent_epoch: command.target.agent_epoch,
                    controller_id: command.controller.controller_id,
                    controller_epoch: command.controller.controller_epoch,
                    fencing_token: command.controller.fencing_token,
                    deadline_unix_ms: command.deadline_unix_ms,
                    plan_json: serde_json::to_string(&command.plan).map_err(|error| {
                        o3k_network::NetworkDispatchError::Rejected(error.to_string())
                    })?,
                    remove: matches!(command.action, o3k_network::NetworkPlanAction::Remove),
                },
                controller_lease,
            )
            .await
            .map_err(|error| {
                tracing::warn!(
                    command_id = %command_id,
                    operation_id = %command.operation_id,
                    error = %error,
                    "network agent dispatch failed"
                );
                o3k_network::NetworkDispatchError::Transport(error.to_string())
            });
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                if let Some((current, lease_guard)) = &work {
                    let outcome = error.to_string();
                    if lease_guard.assert_current().await.is_ok()
                        && let Some(realm_id) = realm_id
                    {
                        let _ = self
                            .transition_fabric_work(
                                realm_id,
                                &current.command_id,
                                current.revision,
                                o3k_store::NetworkPlanWorkState::UnknownOutcome,
                                Some(outcome.as_bytes()),
                            )
                            .await;
                    }
                }
                return Err(error);
            }
        };
        #[cfg(test)]
        if let Some((received, persist)) = &self.result_persistence_gate {
            received.notify_one();
            persist.notified().await;
        }
        if let Some((_, lease_guard)) = &work {
            lease_guard.assert_current().await?;
        }
        tracing::debug!(
            command_id = %command_id,
            operation_id = %command.operation_id,
            status = %result.status,
            replayed = result.replayed,
            error_code = %result.error_code,
            "network agent dispatch completed"
        );
        let status = match result.status.as_str() {
            "succeeded" | "replayed" | "recovered" => o3k_network::NetworkPlanStatus::Succeeded,
            "unknown" | "requires_observation" => o3k_network::NetworkPlanStatus::Unknown,
            other => {
                if let Some((current, lease_guard)) = &work {
                    lease_guard.assert_current().await?;
                    let outcome = if result.error_code.is_empty() {
                        other.to_owned()
                    } else {
                        result.error_code.clone()
                    };
                    if let Some(realm_id) = realm_id {
                        let _ = self
                            .transition_fabric_work(
                                realm_id,
                                &current.command_id,
                                current.revision,
                                o3k_store::NetworkPlanWorkState::Failed,
                                Some(outcome.as_bytes()),
                            )
                            .await;
                    }
                }
                return Err(o3k_network::NetworkDispatchError::Rejected(
                    if result.error_code.is_empty() {
                        other.to_owned()
                    } else {
                        result.error_code
                    },
                ));
            }
        };
        if let Some((current, mut lease_guard)) = work {
            lease_guard.assert_current().await?;
            let next = if status == o3k_network::NetworkPlanStatus::Succeeded {
                o3k_store::NetworkPlanWorkState::Succeeded
            } else {
                o3k_store::NetworkPlanWorkState::UnknownOutcome
            };
            self.transition_fabric_work(
                realm_id.ok_or(o3k_network::NetworkDispatchError::Unavailable)?,
                &current.command_id,
                current.revision,
                next,
                Some(result.status.as_bytes()),
            )
            .await?;
            lease_guard.close().await?;
        }
        Ok(status)
    }
}

#[async_trait]
impl o3k_network::NetworkPlanDispatcher for NetworkAgentDispatcher {
    async fn target_for_host(
        &self,
        host_id: &str,
    ) -> Result<Option<o3k_network::NetworkAgentIdentity>, o3k_network::NetworkDispatchError> {
        let Some(target) = self.fabric_targets.get(host_id) else {
            if !self.fabric_targets.is_empty() {
                return Err(o3k_network::NetworkDispatchError::Rejected(
                    "stable host has no target in the Fabric network-agent directory".to_owned(),
                ));
            }
            return Ok(None);
        };
        Ok(Some({
            o3k_network::NetworkAgentIdentity {
                agent_id: target.agent_id.clone(),
                agent_epoch: target.agent_epoch.clone(),
            }
        }))
    }

    fn configured_target_hosts(&self) -> Vec<String> {
        self.fabric_targets.keys().cloned().collect()
    }

    async fn dispatch(
        &self,
        command: o3k_network::NetworkPlanCommand,
    ) -> Result<o3k_network::NetworkPlanStatus, o3k_network::NetworkDispatchError> {
        self.dispatch_inner(command, FabricWorkDispatch::New).await
    }

    async fn dispatch_superseding(
        &self,
        command: o3k_network::NetworkPlanCommand,
        historical_command_id: String,
        historical_revision: u64,
    ) -> Result<o3k_network::NetworkPlanStatus, o3k_network::NetworkDispatchError> {
        self.dispatch_inner(
            command,
            FabricWorkDispatch::Supersede {
                command_id: historical_command_id,
                revision: historical_revision,
            },
        )
        .await
    }

    async fn dispatch_existing_successor(
        &self,
        command: o3k_network::NetworkPlanCommand,
        successor_command_id: String,
    ) -> Result<o3k_network::NetworkPlanStatus, o3k_network::NetworkDispatchError> {
        self.dispatch_inner(
            command,
            FabricWorkDispatch::ExistingSuccessor {
                command_id: successor_command_id,
            },
        )
        .await
    }

    async fn observe_command(
        &self,
        target_host_id: &str,
        target: o3k_network::NetworkAgentIdentity,
        command_id: Uuid,
    ) -> Result<Option<o3k_network::NetworkPlanStatus>, o3k_network::NetworkDispatchError> {
        let _control_guard = self.control_lock.lock().await;
        let control = self.control.as_ref().ok_or_else(|| {
            o3k_network::NetworkDispatchError::Rejected(
                "historical Fabric command observation requires coordination ownership".to_owned(),
            )
        })?;
        let configured = self.fabric_targets.get(target_host_id).ok_or_else(|| {
            o3k_network::NetworkDispatchError::Rejected(
                "historical target agent is not enrolled".to_owned(),
            )
        })?;
        if configured.agent_id != target.agent_id || configured.agent_epoch != target.agent_epoch {
            return Err(o3k_network::NetworkDispatchError::Rejected(
                "historical target does not match enrolled host identity".to_owned(),
            ));
        }
        let mut admission = self
            .lease_tasks
            .admit()
            .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?;
        let key = format!("network-agent:{}", target.agent_id);
        let lease = match control
            .coordination
            .acquire_work_lease(
                &key,
                "network_agent_control",
                &control.controller_id,
                &control.controller_epoch,
                NETWORK_AGENT_CONTROL_TTL,
            )
            .await
            .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                admission.resolved = true;
                return Err(o3k_network::NetworkDispatchError::Unavailable);
            }
        };
        let mut lease_guard = AgentControlLeaseGuard::start(
            self.lease_tasks.clone(),
            control.coordination.clone(),
            key.clone(),
            control.controller_id.clone(),
            control.controller_epoch.clone(),
            lease.fencing_token,
            admission,
        );
        lease_guard.assert_current().await?;
        let current = control
            .coordination
            .inspect_work_lease(&key)
            .await
            .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?;
        if !current.is_some_and(|current| {
            current.owner_controller_id == control.controller_id
                && current.owner_controller_epoch == control.controller_epoch
                && current.fencing_token == lease.fencing_token
        }) {
            return Err(o3k_network::NetworkDispatchError::Unavailable);
        }
        let now = super::unix_time_millis();
        let client = o3k_network_protocol::NetworkAgentClient::connect(
            &configured.endpoint,
            &configured.tls_server_name,
            &self.ca_certificate,
            &self.client_certificate,
            &self.client_key,
        )
        .await
        .map_err(|error| o3k_network::NetworkDispatchError::Transport(error.to_string()))?;
        let result = client
            .observe_with_lease(
                o3k_network_protocol::proto::Register {
                    agent_id: target.agent_id.clone(),
                    agent_epoch: target.agent_epoch,
                },
                o3k_network_protocol::proto::ControllerLease {
                    controller_id: control.controller_id.to_string(),
                    controller_epoch: control.controller_epoch.to_string(),
                    fencing_token: lease.fencing_token,
                    lease_expiry_unix_ms: now.saturating_add(
                        NETWORK_AGENT_REMOTE_LEASE.as_millis().min(u64::MAX as u128) as u64,
                    ),
                },
                command_id.to_string(),
            )
            .await
            .map_err(|error| o3k_network::NetworkDispatchError::Transport(error.to_string()))?;
        lease_guard.assert_current().await?;
        let status = match result.status.as_str() {
            "succeeded" => Some(o3k_network::NetworkPlanStatus::Succeeded),
            "unknown" => Some(o3k_network::NetworkPlanStatus::Unknown),
            "running" | "accepted" => Some(o3k_network::NetworkPlanStatus::Applying),
            "not_found" => None,
            other => {
                return Err(o3k_network::NetworkDispatchError::Rejected(
                    if result.error_code.is_empty() {
                        other.to_owned()
                    } else {
                        result.error_code
                    },
                ));
            }
        };
        lease_guard.close().await?;
        Ok(status)
    }
}

impl NetworkAgentDispatcher {
    async fn fabric_work_fence(
        &self,
        realm_id: Uuid,
    ) -> Result<
        (Arc<dyn o3k_store::DurableStore>, String, String, u64),
        o3k_network::NetworkDispatchError,
    > {
        let control = self
            .control
            .as_ref()
            .ok_or(o3k_network::NetworkDispatchError::Unavailable)?;
        let work_key = format!("fabric-realm:{realm_id}");
        let lease = control
            .coordination
            .inspect_work_lease(&work_key)
            .await
            .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
            .ok_or(o3k_network::NetworkDispatchError::Unavailable)?;
        if lease.owner_controller_id != control.controller_id
            || lease.owner_controller_epoch != control.controller_epoch
        {
            return Err(o3k_network::NetworkDispatchError::Unavailable);
        }
        Ok((
            control.durable.clone(),
            work_key,
            control.controller_id.0.clone(),
            lease.fencing_token,
        ))
    }

    async fn insert_fabric_work(
        &self,
        realm_id: Uuid,
        work: &o3k_store::NetworkPlanWorkRecord,
    ) -> Result<o3k_store::NetworkPlanWorkRecord, o3k_network::NetworkDispatchError> {
        let (durable, work_key, controller_id, token) = self.fabric_work_fence(realm_id).await?;
        let control = self
            .control
            .as_ref()
            .ok_or(o3k_network::NetworkDispatchError::Unavailable)?;
        durable
            .insert_network_plan_work_under_lease(
                &work_key,
                &controller_id,
                &control.controller_epoch.0,
                token,
                work,
            )
            .await
            .map_err(|error| o3k_network::NetworkDispatchError::Rejected(error.to_string()))
    }

    async fn supersede_fabric_work(
        &self,
        realm_id: Uuid,
        old_command_id: &str,
        old_revision: u64,
        successor: &o3k_store::NetworkPlanWorkRecord,
    ) -> Result<
        (
            o3k_store::NetworkPlanWorkRecord,
            o3k_store::NetworkPlanWorkRecord,
        ),
        o3k_network::NetworkDispatchError,
    > {
        let (durable, work_key, controller_id, token) = self.fabric_work_fence(realm_id).await?;
        let control = self
            .control
            .as_ref()
            .ok_or(o3k_network::NetworkDispatchError::Unavailable)?;
        durable
            .supersede_network_plan_work_under_lease(
                &work_key,
                &controller_id,
                &control.controller_epoch.0,
                token,
                old_command_id,
                old_revision,
                successor,
            )
            .await
            .map_err(|error| o3k_network::NetworkDispatchError::Rejected(error.to_string()))
    }

    async fn transition_fabric_work(
        &self,
        realm_id: Uuid,
        command_id: &str,
        revision: u64,
        state: o3k_store::NetworkPlanWorkState,
        outcome: Option<&[u8]>,
    ) -> Result<o3k_store::NetworkPlanWorkRecord, o3k_network::NetworkDispatchError> {
        let (durable, work_key, controller_id, token) = self.fabric_work_fence(realm_id).await?;
        let control = self
            .control
            .as_ref()
            .ok_or(o3k_network::NetworkDispatchError::Unavailable)?;
        durable
            .update_network_plan_work_under_lease(
                &work_key,
                &controller_id,
                &control.controller_epoch.0,
                token,
                command_id,
                revision,
                state,
                outcome,
            )
            .await
            .map_err(|error| o3k_network::NetworkDispatchError::Rejected(error.to_string()))
    }

    pub(super) fn transport_for(
        &self,
        command: &o3k_network::NetworkPlanCommand,
    ) -> Result<NetworkAgentTransport, o3k_network::NetworkDispatchError> {
        let target_host = command
            .plan
            .fabric
            .as_ref()
            .map_or(command.plan.node_id.as_str(), |fabric| {
                fabric.local_host.as_str()
            });
        if let Some(target) = self.fabric_targets.get(target_host).filter(|target| {
            target.agent_id == command.target.agent_id
                && target.agent_epoch == command.target.agent_epoch
        }) {
            return Ok(NetworkAgentTransport {
                endpoint: target.endpoint.clone(),
                server_name: target.tls_server_name.clone(),
            });
        }
        if command.plan.fabric.is_some() || !self.fabric_targets.is_empty() {
            return Err(o3k_network::NetworkDispatchError::Rejected(
                "network plan target does not resolve to its enrolled host control endpoint"
                    .to_owned(),
            ));
        }
        self.legacy_target.clone().ok_or_else(|| {
            o3k_network::NetworkDispatchError::Rejected(
                "legacy network agent endpoint is not configured".to_owned(),
            )
        })
    }
}
