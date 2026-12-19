use super::unix_time_millis;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

mod binding;
mod config;
mod dispatcher;
mod fabric;
mod lease;

#[cfg(test)]
#[allow(clippy::expect_used)]
#[path = "network/tests/dispatcher.rs"]
mod dispatcher_tests;
#[cfg(test)]
#[path = "network/tests/lease_drain.rs"]
mod network_lease_drain_tests;
#[cfg(test)]
#[path = "network/tests/module_tests.rs"]
mod tests;

#[cfg(test)]
use binding::select_active_external_realm;
pub(crate) use binding::{NetworkBindingProjector, public_allocator_from_env};
pub(crate) use config::{
    enroll_fabric_hosts_from_env, network_dispatcher_from_env, validate_fabric_control_targets,
};
#[cfg(test)]
use fabric::recover_fabric_state;
pub(crate) use fabric::{FabricRealmReconciler, spawn_fabric_recovery};
pub(crate) use lease::NetworkLeaseTaskRegistry;
use lease::{AgentControlLeaseGuard, RealmReconciliationLease};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkAgentControlTarget {
    host_id: String,
    agent_id: String,
    agent_epoch: String,
    endpoint: String,
    tls_server_name: String,
}

#[derive(Clone)]
struct NetworkAgentTransport {
    endpoint: String,
    server_name: String,
}

#[derive(Clone)]
pub(crate) struct NetworkAgentDispatcher {
    legacy_target: Option<NetworkAgentTransport>,
    /// Indexed by stable host identity. Network-agent IDs and epochs belong
    /// only to this independent execution directory.
    fabric_targets: BTreeMap<String, NetworkAgentControlTarget>,
    control: Option<NetworkAgentControlLease>,
    lease_tasks: NetworkLeaseTaskRegistry,
    control_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) ca_certificate: PathBuf,
    pub(crate) client_certificate: PathBuf,
    pub(crate) client_key: PathBuf,
    #[cfg(test)]
    pre_supersession_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    #[cfg(test)]
    supersession_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    #[cfg(test)]
    result_persistence_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
}

#[derive(Clone)]
struct NetworkAgentControlLease {
    coordination: Arc<dyn o3k_store::CoordinationRepository>,
    durable: Arc<dyn o3k_store::DurableStore>,
    controller_id: o3k_store::ControllerId,
    controller_epoch: o3k_store::ControllerEpoch,
}

#[derive(Clone)]
enum FabricWorkDispatch {
    New,
    Supersede { command_id: String, revision: u64 },
    ExistingSuccessor { command_id: String },
}

struct RealmPlanAttempt<'a> {
    operation_id: Uuid,
    deadline_unix_ms: u64,
    lease: &'a RealmReconciliationLease,
    historical: Option<&'a o3k_store::NetworkPlanWorkRecord>,
}

struct LatestRealmHostWork {
    record: o3k_store::NetworkPlanWorkRecord,
    command: o3k_network::NetworkPlanCommand,
}

/// Durable plan history is the cleanup authority when a host disappears from
/// the current canonical endpoint directory. Realm generation, rather than
/// history listing order, selects the latest ownership-relevant host command
/// (including Apply/Remove/Apply).
fn latest_realm_host_work(
    history: Vec<o3k_store::NetworkPlanWorkRecord>,
    realm_id: Uuid,
) -> Result<BTreeMap<String, LatestRealmHostWork>, String> {
    let mut latest: BTreeMap<String, (u64, LatestRealmHostWork)> = BTreeMap::new();
    for record in history {
        let command: o3k_network::NetworkPlanCommand = serde_json::from_slice(&record.snapshot)
            .map_err(|_| format!("durable network plan {} is corrupt", record.command_id))?;
        let Some(fabric) = command.plan.fabric.as_ref() else {
            continue;
        };
        if fabric.realm_id != realm_id {
            continue;
        }
        let command_id = Uuid::parse_str(&record.command_id).map_err(|_| {
            format!(
                "durable Fabric command {} has an invalid ID",
                record.command_id
            )
        })?;
        if command.command_id != command_id
            || command.operation_id != record.operation_id
            || command.idempotency_key != record.idempotency_key
            || command.target.agent_id != record.target_agent_id
            || command.plan.node_id != record.target_host_id
            || fabric.local_host != record.target_host_id
        {
            return Err(format!(
                "durable Fabric plan {} has conflicting cleanup ownership",
                record.command_id
            ));
        }
        let generation = command
            .plan
            .resource_generations
            .get(&realm_id)
            .copied()
            .ok_or_else(|| {
                format!(
                    "durable Fabric work {} lacks Realm generation",
                    record.command_id
                )
            })?;
        let host_id = record.target_host_id.clone();
        match latest.get(&host_id) {
            Some((current_generation, _current)) if *current_generation > generation => {}
            Some((current_generation, current)) if *current_generation == generation => {
                if current.record.command_id != record.command_id
                    && current.command.action != command.action
                {
                    return Err(format!(
                        "durable Fabric host {host_id} has conflicting Apply/Remove history at Realm generation {generation}"
                    ));
                }
                if current.record.command_id != record.command_id {
                    return Err(format!(
                        "durable Fabric host {host_id} has ambiguous same-generation command history at Realm generation {generation}"
                    ));
                }
            }
            _ => {
                latest.insert(
                    host_id,
                    (generation, LatestRealmHostWork { record, command }),
                );
            }
        }
    }
    Ok(latest
        .into_iter()
        .map(|(host, (_, latest))| (host, latest))
        .collect())
}

fn realm_host_may_still_own(work: &LatestRealmHostWork) -> bool {
    !(work.command.action == o3k_network::NetworkPlanAction::Remove
        && work.record.state == o3k_store::NetworkPlanWorkState::Succeeded)
}

fn recovery_successor_parent(record: &o3k_store::NetworkPlanWorkRecord) -> Option<&str> {
    record
        .idempotency_key
        .split_once(":successor-of:")
        .map(|(_, suffix)| suffix.split(":agent-epoch:").next().unwrap_or(suffix))
}

fn execution_command_id_for_agent_epoch(command_id: Uuid, agent_epoch: &str) -> Uuid {
    Uuid::new_v5(
        &command_id,
        format!("execution-agent-epoch:{agent_epoch}").as_bytes(),
    )
}

const NETWORK_AGENT_CONTROL_TTL: std::time::Duration = std::time::Duration::from_secs(15);
// Deliberately shorter than the coordination lease. The agent independently
// stops accepting mutations if renewal is lost, even while a stale controller
// still believes its database lease is current.
const NETWORK_AGENT_REMOTE_LEASE: std::time::Duration = std::time::Duration::from_secs(8);
const FABRIC_REALM_LEASE_TTL: std::time::Duration = std::time::Duration::from_secs(30);
const FABRIC_REALM_LEASE_RENEWAL: std::time::Duration = std::time::Duration::from_secs(8);
