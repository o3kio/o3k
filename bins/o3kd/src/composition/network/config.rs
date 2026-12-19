use super::{
    NetworkAgentControlLease, NetworkAgentControlTarget, NetworkAgentDispatcher,
    NetworkAgentTransport, NetworkLeaseTaskRegistry,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

pub(crate) fn network_dispatcher_from_env(
    coordination: Arc<dyn o3k_store::CoordinationRepository>,
    durable: Arc<dyn o3k_store::DurableStore>,
    controller_id: o3k_store::ControllerId,
    controller_epoch: o3k_store::ControllerEpoch,
    lease_tasks: NetworkLeaseTaskRegistry,
) -> Result<Option<Arc<dyn o3k_network::NetworkPlanDispatcher>>, Box<dyn std::error::Error>> {
    let names = [
        "O3K_NETWORK_AGENT_ENDPOINT",
        "O3K_NETWORK_AGENT_SERVER_NAME",
        "O3K_NETWORK_AGENT_CA",
        "O3K_NETWORK_AGENT_CLIENT_CERT",
        "O3K_NETWORK_AGENT_CLIENT_KEY",
    ];
    let values = names
        .iter()
        .map(|name| std::env::var(name).ok())
        .collect::<Vec<_>>();
    let directory_json = std::env::var("O3K_NETWORK_AGENT_DIRECTORY").ok();
    if values.iter().all(Option::is_none) && directory_json.is_none() {
        return Ok(None);
    }
    let credentials_configured = values[2..].iter().all(Option::is_some);
    if !credentials_configured {
        return Err("O3K network agent CA, client certificate, and client key are required".into());
    }
    let (legacy_target, fabric_targets) = match (values[0].as_ref(), values[1].as_ref(), directory_json) {
        (Some(endpoint), Some(server_name), None) => (
            Some(NetworkAgentTransport { endpoint: endpoint.clone(), server_name: server_name.clone() }),
            BTreeMap::new(),
        ),
        (None, None, Some(json)) => {
            let configured: Vec<NetworkAgentControlTarget> = serde_json::from_str(&json)?;
            let mut targets = BTreeMap::new();
            let mut agent_ids = std::collections::BTreeSet::new();
            for target in configured {
                if !o3k_provider::is_valid_host_id(&target.host_id)
                    || target.agent_id.trim().is_empty()
                    || target.agent_epoch.trim().is_empty()
                    || !target.endpoint.starts_with("https://")
                    || target.tls_server_name.trim().is_empty()
                    || !agent_ids.insert(target.agent_id.clone())
                    || targets.insert(target.host_id.clone(), target).is_some()
                {
                    return Err("O3K_NETWORK_AGENT_DIRECTORY contains an invalid or duplicate target".into());
                }
            }
            if targets.is_empty() {
                return Err("O3K_NETWORK_AGENT_DIRECTORY must contain at least one target".into());
            }
            (None, targets)
        }
        _ => return Err("configure either the legacy single-agent endpoint or O3K_NETWORK_AGENT_DIRECTORY, not both".into()),
    };
    Ok(Some(Arc::new(NetworkAgentDispatcher {
        legacy_target,
        fabric_targets,
        control: Some(NetworkAgentControlLease {
            coordination,
            durable,
            controller_id,
            controller_epoch,
        }),
        lease_tasks,
        control_lock: Arc::new(tokio::sync::Mutex::new(())),
        ca_certificate: PathBuf::from(values[2].as_ref().ok_or("missing network agent CA")?),
        client_certificate: PathBuf::from(
            values[3]
                .as_ref()
                .ok_or("missing network agent client certificate")?,
        ),
        client_key: PathBuf::from(
            values[4]
                .as_ref()
                .ok_or("missing network agent client key")?,
        ),
        #[cfg(test)]
        pre_supersession_gate: None,
        #[cfg(test)]
        supersession_gate: None,
        #[cfg(test)]
        result_persistence_gate: None,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FabricHostEnrollmentConfig {
    host_id: String,
    agent_id: String,
    public_key: String,
    underlay_endpoint: String,
    fabric_transport_ip: String,
    provider_version: String,
    fabric_generation: u64,
    underlay_mtu: u16,
    fabric_mtu: u16,
    administrative_state: String,
}

/// Loads operator-enrolled, non-secret host identities into canonical durable
/// state. A conflicting current identity is rejected; rotating one requires
/// an explicit successor generation in configuration.
pub(crate) async fn enroll_fabric_hosts_from_env(
    network: &o3k_network::NetworkService,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(json) = std::env::var("O3K_FABRIC_HOST_IDENTITIES").ok() else {
        return Ok(());
    };
    let configured: Vec<FabricHostEnrollmentConfig> = serde_json::from_str(&json)?;
    if configured.is_empty() {
        return Err("O3K_FABRIC_HOST_IDENTITIES must not be an empty list".into());
    }
    let mut host_ids = std::collections::BTreeSet::new();
    for host in configured {
        if !host_ids.insert(host.host_id.clone()) {
            return Err("O3K_FABRIC_HOST_IDENTITIES has duplicate stable host IDs".into());
        }
        let identity = o3k_store::FabricHostTransportIdentityRecord {
            host_id: host.host_id,
            agent_id: host.agent_id,
            public_key: host.public_key,
            underlay_endpoint: host.underlay_endpoint,
            fabric_transport_ip: host.fabric_transport_ip.parse()?,
            provider_version: host.provider_version,
            fabric_generation: host.fabric_generation,
            underlay_mtu: host.underlay_mtu,
            fabric_mtu: host.fabric_mtu,
            administrative_state: host.administrative_state,
        };
        let current = network
            .list_fabric_host_transport_identities()
            .await?
            .into_iter()
            .find(|current| current.host_id == identity.host_id);
        let expected_generation = match current {
            None => None,
            Some(current) if current == identity => Some(identity.fabric_generation),
            Some(current) if identity.fabric_generation == current.fabric_generation + 1 => {
                Some(current.fabric_generation)
            }
            Some(_) => return Err("Fabric host identity conflicts with durable generation".into()),
        };
        network
            .enroll_fabric_host_transport_identity(&identity, expected_generation)
            .await?;
    }
    Ok(())
}

pub(crate) async fn validate_fabric_control_targets(
    network: &o3k_network::NetworkService,
    dispatcher: &dyn o3k_network::NetworkPlanDispatcher,
) -> Result<(), Box<dyn std::error::Error>> {
    let identities = network.list_fabric_host_transport_identities().await?;
    let configured = dispatcher.configured_target_hosts();
    let configured_set = configured.iter().cloned().collect::<BTreeSet<_>>();
    if configured_set.len() != configured.len() || configured_set.is_empty() {
        return Err("Fabric requires a non-empty, unique network-agent target directory".into());
    }
    let enrolled = identities
        .iter()
        .filter(|identity| identity.administrative_state == "enabled")
        .map(|identity| identity.host_id.clone())
        .collect::<BTreeSet<_>>();
    if enrolled != configured_set {
        return Err(
            "enabled Fabric hosts and network-agent targets must have identical host IDs".into(),
        );
    }
    for host_id in configured_set {
        if !o3k_provider::is_valid_host_id(&host_id)
            || dispatcher.target_for_host(&host_id).await?.is_none()
        {
            return Err("Fabric host has an invalid or unresolved network-agent target".into());
        }
    }
    Ok(())
}
