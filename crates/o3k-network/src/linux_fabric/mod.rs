//! Fail-closed Linux realization for the accepted edge fabric contract.
//!
//! Provider-native objects are bounded by an ownership manifest. WireGuard
//! private-key bytes are generated and retained locally and never occur in
//! plans, protocol messages, observations, or ordinary logs.

use crate::fabric::{FabricBackend, FabricError};
use o3k_domain::{
    FabricPeer, FabricProviderKind, NamespacedRoutedFabricPlan, NetworkProtocol, PolicyAction,
    PolicyDirection, PolicyStatefulMode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::Duration,
};
use tap_observation::observe_endpoint_tap;
use thiserror::Error;
use uuid::Uuid;

mod naming;
mod ownership;
mod persistence;

mod anti_spoof;
mod attachment;
pub(crate) mod dhcp_execution;
mod fabric;
mod policy;
mod public_;
mod realm;
mod shared_provider;
mod tap_observation;
mod vxlan;

pub use attachment::{
    FabricAttachmentError, FabricEndpointAttachmentEvidence, LinuxFabricAttachmentResolver,
};

pub(crate) mod gateway;
pub(crate) mod gateway_execution;
pub(crate) mod network_execution;
pub(crate) mod policy_execution;
pub(crate) mod policy_realization;
pub(crate) mod public_execution;
pub(crate) mod public_realization;
pub(crate) mod routed;
pub(crate) mod routed_execution;

pub(crate) use naming::*;
pub(crate) use ownership::*;
pub(crate) use persistence::*;
use realm::endpoint_tap_provider_error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxFabricConfig {
    pub root: PathBuf,
    pub fabric_namespace: String,
    pub fabric_interface: String,
    pub wireguard_port: u16,
    pub vxlan_port: u16,
    pub public_uplink: Option<String>,
}

impl LinuxFabricConfig {
    #[must_use]
    pub fn for_root(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            fabric_namespace: "o3k-fabric".to_owned(),
            fabric_interface: "o3k-wg".to_owned(),
            wireguard_port: 65_001,
            vxlan_port: 4_789,
            public_uplink: None,
        }
    }

    #[must_use]
    pub fn with_public_uplink(mut self, uplink: impl Into<String>) -> Self {
        self.public_uplink = Some(uplink.into());
        self
    }

    #[must_use]
    pub fn with_wireguard_port(mut self, port: u16) -> Self {
        self.wireguard_port = port;
        self
    }

    #[must_use]
    pub fn with_vxlan_port(mut self, port: u16) -> Self {
        self.vxlan_port = port;
        self
    }

    fn validate(&self) -> Result<(), LinuxFabricError> {
        if !self.root.is_absolute()
            || self.root == Path::new("/")
            || self.root.as_os_str().is_empty()
            || !valid_name(&self.fabric_namespace)
            || !valid_name(&self.fabric_interface)
            || self.wireguard_port == 0
            || self.vxlan_port != 4_789
            || self
                .public_uplink
                .as_deref()
                .is_some_and(|uplink| !valid_name(uplink))
        {
            return Err(LinuxFabricError::InvalidConfiguration);
        }
        Ok(())
    }

    /// Validate port ranges (1..=65535) and emit a warning if the selected
    /// WireGuard port falls inside the host's ephemeral range, without
    /// mutating the OS range. Returns an error if the port is already bound.
    pub fn validate_ports(&self) -> Result<(), LinuxFabricError> {
        if self.wireguard_port < 1 || self.vxlan_port != 4_789 {
            return Err(LinuxFabricError::InvalidConfiguration);
        }
        if is_port_bound(self.wireguard_port) {
            return Err(LinuxFabricError::InvalidConfiguration);
        }
        if let Some(low) = ephemeral_port_low()
            && self.wireguard_port >= low
        {
            eprintln!(
                "WARNING: WireGuard port {} lies inside the ephemeral range ({}..=65535)",
                self.wireguard_port, low
            );
        }
        Ok(())
    }
}
#[derive(Debug, Error)]
pub enum LinuxFabricError {
    #[error("Linux fabric configuration is invalid")]
    InvalidConfiguration,
    #[error("Linux fabric provider state is corrupt")]
    CorruptState,
    #[error("Linux fabric provider state is foreign or ambiguous")]
    ForeignState,
    #[error("Linux fabric provider state conflicts with the requested plan")]
    OwnershipConflict,
    #[error("Linux fabric provider command failed")]
    CommandFailed,
    #[error("shared Linux fabric provider rejected the operation: {0}")]
    Provider(String),
    #[error("Linux fabric provider state storage failed: {0}")]
    Storage(#[from] io::Error),
}

impl From<LinuxFabricError> for FabricError {
    fn from(error: LinuxFabricError) -> Self {
        Self::Backend(error.to_string())
    }
}
pub(crate) const HOST_NETWORK_COMMAND_LIMITS: o3k_host_command::CommandLimits =
    o3k_host_command::CommandLimits::new(Duration::from_secs(10), 1024 * 1024);

pub(crate) trait LinuxFabricCommand: Send + Sync {
    fn output(&self, program: &str, args: &[&str]) -> io::Result<(bool, String)>;
    fn run(&self, program: &str, args: &[&str]) -> io::Result<bool>;
    fn run_with_input(&self, program: &str, args: &[&str], input: &[u8]) -> io::Result<bool>;
}

pub(crate) struct SystemLinuxFabricCommand {
    limits: o3k_host_command::CommandLimits,
}

impl SystemLinuxFabricCommand {
    pub(crate) fn new() -> Self {
        Self {
            limits: HOST_NETWORK_COMMAND_LIMITS,
        }
    }
}

impl LinuxFabricCommand for SystemLinuxFabricCommand {
    fn output(&self, program: &str, args: &[&str]) -> io::Result<(bool, String)> {
        let output = o3k_host_command::run(Command::new(program).args(args), self.limits)
            .map_err(io::Error::from)?;
        Ok((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        ))
    }

    fn run(&self, program: &str, args: &[&str]) -> io::Result<bool> {
        let output = o3k_host_command::run(Command::new(program).args(args), self.limits)
            .map_err(io::Error::from)?;
        Ok(output.status.success())
    }

    fn run_with_input(&self, program: &str, args: &[&str], input: &[u8]) -> io::Result<bool> {
        let output =
            o3k_host_command::run_with_input(Command::new(program).args(args), input, self.limits)
                .map_err(io::Error::from)?;
        Ok(output.status.success())
    }
}
pub struct LinuxFabricBackend {
    pub(crate) config: LinuxFabricConfig,
    pub(crate) state_path: PathBuf,
    pub(crate) plans_path: PathBuf,
    pub(crate) command: Arc<dyn LinuxFabricCommand>,
    pub(crate) state: ProviderState,
    pub(crate) plans: BTreeMap<Uuid, NamespacedRoutedFabricPlan>,
    pub(crate) shared: Option<shared_provider::SharedFabricAdapter>,
}
impl LinuxFabricBackend {
    fn record_pending_endpoint_macs(
        &mut self,
        previous: Option<&NamespacedRoutedFabricPlan>,
        current: &NamespacedRoutedFabricPlan,
    ) -> Result<(), LinuxFabricError> {
        let Some(previous) = previous else {
            return Ok(());
        };
        let Some(realm) = self.state.realms.get_mut(&current.realm_id) else {
            return Err(LinuxFabricError::CorruptState);
        };
        let current_macs: BTreeSet<String> = current
            .directory
            .entries
            .iter()
            .map(|entry| entry.mac.to_ascii_lowercase())
            .collect();
        realm.pending_endpoint_macs.extend(
            previous
                .directory
                .entries
                .iter()
                .map(|entry| entry.mac.to_ascii_lowercase())
                .filter(|mac| !current_macs.contains(mac)),
        );
        store_state(&self.state_path, &self.state)
    }

    /// Withdraw canonical endpoint MACs that disappeared from a realm
    /// directory.  The shared Fabric provider only receives transport-peer
    /// identity, so endpoint ownership must be enforced at this O3K boundary.
    /// Only MACs removed from this realm and absent from every other live
    /// realm are eligible; observed rows are checked before each deletion.
    fn withdraw_removed_endpoint_macs(
        &self,
        previous: Option<&NamespacedRoutedFabricPlan>,
        current: &NamespacedRoutedFabricPlan,
        namespace: &str,
        vxlan: &str,
        bridge: &str,
    ) -> Result<(), LinuxFabricError> {
        let current_macs: BTreeSet<String> = current
            .directory
            .entries
            .iter()
            .map(|entry| entry.mac.to_ascii_lowercase())
            .collect();
        let foreign_macs: BTreeSet<String> = self
            .plans
            .values()
            .filter(|plan| plan.realm_id != current.realm_id)
            .flat_map(|plan| {
                plan.directory
                    .entries
                    .iter()
                    .map(|entry| entry.mac.to_ascii_lowercase())
            })
            .collect();
        let removed: BTreeSet<String> = previous
            .map(|previous| {
                previous
                    .directory
                    .entries
                    .iter()
                    .map(|entry| entry.mac.to_ascii_lowercase())
                    .filter(|mac| !current_macs.contains(mac) && !foreign_macs.contains(mac))
                    .collect()
            })
            .unwrap_or_default();
        let pending = self
            .state
            .realms
            .get(&current.realm_id)
            .map(|realm| realm.pending_endpoint_macs.clone())
            .unwrap_or_default();
        let removed = removed
            .union(&pending)
            .filter(|mac| !current_macs.contains(*mac) && !foreign_macs.contains(*mac))
            .cloned()
            .collect::<BTreeSet<_>>();
        let mut deletions: Vec<Vec<String>> = Vec::new();
        for mac in &removed {
            let (success, listing) = self
                .command
                .output(
                    "ip",
                    &[
                        "netns", "exec", namespace, "bridge", "fdb", "show", "dev", vxlan,
                    ],
                )
                .map_err(LinuxFabricError::Storage)?;
            if !success {
                return Err(LinuxFabricError::CommandFailed);
            }
            for line in listing.lines() {
                if line
                    .split_whitespace()
                    .next()
                    .is_some_and(|observed| observed.eq_ignore_ascii_case(mac))
                {
                    let tokens: Vec<&str> = line.split_whitespace().collect();
                    if tokens.iter().any(|token| {
                        matches!(
                            *token,
                            "permanent" | "static" | "extern_learn" | "extern_valid"
                        )
                    }) {
                        return Err(LinuxFabricError::ForeignState);
                    }
                    let device_indices: Vec<usize> = tokens
                        .iter()
                        .enumerate()
                        .filter_map(|(index, token)| (*token == "dev").then_some(index))
                        .collect();
                    if device_indices.len() > 1
                        || device_indices
                            .first()
                            .is_some_and(|index| tokens.get(index + 1) != Some(&vxlan))
                    {
                        return Err(LinuxFabricError::ForeignState);
                    }
                    let mut delete_args = vec![
                        "netns".to_owned(),
                        "exec".to_owned(),
                        namespace.to_owned(),
                        "bridge".to_owned(),
                        "fdb".to_owned(),
                        "del".to_owned(),
                        mac.clone(),
                        "dev".to_owned(),
                        vxlan.to_owned(),
                    ];
                    let dst_indices: Vec<usize> = tokens
                        .iter()
                        .enumerate()
                        .filter_map(|(i, t)| (*t == "dst").then_some(i))
                        .collect();
                    let master_indices: Vec<usize> = tokens
                        .iter()
                        .enumerate()
                        .filter_map(|(i, t)| (*t == "master").then_some(i))
                        .collect();
                    if dst_indices.len() > 1 || master_indices.len() > 1 {
                        return Err(LinuxFabricError::ForeignState);
                    }
                    if let Some(index) = master_indices.first().copied()
                        && tokens.get(index + 1) != Some(&bridge)
                    {
                        return Err(LinuxFabricError::ForeignState);
                    }
                    if let Some(index) = dst_indices.first().copied() {
                        let destination = tokens
                            .get(index + 1)
                            .ok_or(LinuxFabricError::CorruptState)?;
                        destination
                            .parse::<std::net::IpAddr>()
                            .map_err(|_| LinuxFabricError::CorruptState)?;
                        delete_args.extend(["dst".to_owned(), (*destination).to_owned()]);
                    } else if let Some(index) = master_indices.first().copied() {
                        if tokens.get(index + 1) != Some(&bridge) {
                            return Err(LinuxFabricError::CorruptState);
                        }
                        // `master` is a flag, not an argument. The bridge
                        // identity is already proven by the verified device
                        // scope and namespace.
                        let _ = index;
                        delete_args.push("master".to_owned());
                    } else {
                        return Err(LinuxFabricError::ForeignState);
                    }
                    deletions.push(delete_args);
                }
            }
        }
        for delete_args in deletions {
            let args: Vec<&str> = delete_args.iter().map(String::as_str).collect();
            let _ = self
                .command
                .run("ip", &args)
                .map_err(LinuxFabricError::Storage)?;
        }
        let (success, after) = self
            .command
            .output(
                "ip",
                &[
                    "netns", "exec", namespace, "bridge", "fdb", "show", "dev", vxlan,
                ],
            )
            .map_err(LinuxFabricError::Storage)?;
        if !success {
            return Err(LinuxFabricError::CommandFailed);
        }
        for mac in removed {
            if after.lines().any(|line| {
                line.split_whitespace()
                    .next()
                    .is_some_and(|observed| observed.eq_ignore_ascii_case(&mac))
            }) {
                return Err(LinuxFabricError::CommandFailed);
            }
        }
        Ok(())
    }

    pub fn open(config: LinuxFabricConfig) -> Result<Self, LinuxFabricError> {
        config.validate()?;
        let state_path = config.root.join("ownership.json");
        let plans_path = config.root.join("plans");
        fs::create_dir_all(&plans_path)?;
        let shared = shared_provider::SharedFabricAdapter::open(&config)?;
        let backend = Self {
            config,
            state_path: state_path.clone(),
            plans_path: plans_path.clone(),
            command: Arc::new(SystemLinuxFabricCommand::new()),
            state: load_state(&state_path)?,
            plans: load_plans(&plans_path)?,
            shared: Some(shared),
        };
        backend.validate_loaded_state()?;
        Ok(backend)
    }

    /// Exposes only the derived Realm attachment directory needed by the
    /// separate L3 gateway provider. Canonical Realm desired state remains in
    /// the control-plane store; namespace and link names stay provider-local.
    pub fn realm_execution_contexts(
        &self,
    ) -> BTreeMap<Uuid, crate::gateway::RealmExecutionContext> {
        self.state
            .realms
            .values()
            .map(|realm| {
                (
                    realm.realm_id,
                    crate::gateway::RealmExecutionContext {
                        realm_id: realm.realm_id,
                        realm_generation: realm.directory_generation,
                        namespace: realm.namespace.clone(),
                        bridge: realm.bridge.clone(),
                        realm_interface: realm.realm_veth.clone(),
                    },
                )
            })
            .collect()
    }

    /// Returns the bridge name recorded by the current Fabric ownership state
    /// for one Realm. DHCP may bind to this interface, but never creates or
    /// mutates it.
    pub fn realm_bridge_name(&self, realm_id: Uuid) -> Option<&str> {
        self.state
            .realms
            .get(&realm_id)
            .map(|realm| realm.bridge.as_str())
    }

    #[cfg(test)]
    fn with_command(
        config: LinuxFabricConfig,
        command: Arc<dyn LinuxFabricCommand>,
    ) -> Result<Self, LinuxFabricError> {
        config.validate()?;
        let state_path = config.root.join("ownership.json");
        let plans_path = config.root.join("plans");
        fs::create_dir_all(&plans_path)?;
        let backend = Self {
            config,
            state_path: state_path.clone(),
            plans_path: plans_path.clone(),
            command,
            state: load_state(&state_path)?,
            plans: load_plans(&plans_path)?,
            shared: None,
        };
        backend.validate_loaded_state()?;
        Ok(backend)
    }
}

impl LinuxFabricBackend {
    fn validate_loaded_state(&self) -> Result<(), LinuxFabricError> {
        if self.state.version != STATE_VERSION {
            return Err(LinuxFabricError::CorruptState);
        }
        let expected_key_parent = if self.shared.is_some() {
            self.config.root.join("fabric-provider")
        } else {
            self.config.root.clone()
        };
        if let Some(fabric) = &self.state.fabric
            && (fabric.namespace != self.config.fabric_namespace
                || fabric.interface != self.config.fabric_interface
                || fabric.fabric_transport_ip.is_unspecified()
                || fabric.fabric_transport_ip.is_loopback()
                || fabric.fabric_generation == 0
                || fabric.fabric_mtu == 0
                || self
                    .plans
                    .values()
                    .any(|plan| plan.local_fabric_mtu != fabric.fabric_mtu)
                || Path::new(&fabric.private_key_path).parent()
                    != Some(expected_key_parent.as_path()))
        {
            return Err(LinuxFabricError::CorruptState);
        }
        if let Some(fabric) = &self.state.fabric {
            validate_private_key_file(Path::new(&fabric.private_key_path))?;
        }
        for (realm_id, ownership) in &self.state.realms {
            let Some(plan) = self.plans.get(realm_id) else {
                return Err(LinuxFabricError::CorruptState);
            };
            if realm_id != &ownership.realm_id
                || plan.realm_id != *realm_id
                || plan.directory_generation != ownership.directory_generation
                || plan.local_fabric_generation != ownership.local_fabric_generation
            {
                return Err(LinuxFabricError::CorruptState);
            }
            if matches!(plan.encapsulation.provider_kind, FabricProviderKind::Vxlan)
                && (!ownership.fabric_veth.is_empty() || !ownership.fabric_realm_veth.is_empty())
            {
                return Err(LinuxFabricError::ForeignState);
            }
            for (target_host, geneve) in &ownership.geneve {
                if target_host != &geneve.target_host
                    || !valid_name(&geneve.interface)
                    || geneve.remote_transport_ip.is_unspecified()
                    || geneve.remote_transport_ip.is_loopback()
                    || geneve.vni == 0
                    || geneve.vni > 0x000f_ffff
                    || geneve.binding_generation == 0
                    || geneve.vni != plan.encapsulation.provider_segment_id
                    || geneve.binding_generation != plan.encapsulation.binding_generation
                    || !valid_mac(&geneve.local_tunnel_mac)
                    || !valid_mac(&geneve.remote_tunnel_mac)
                    || !valid_name(&geneve.bridge)
                    || !valid_name(&geneve.realm_veth)
                    || !valid_name(&geneve.fabric_veth)
                    || !plan.peers.iter().any(|peer| {
                        peer.host_id == geneve.target_host
                            && peer.fabric_transport_ip == geneve.remote_transport_ip
                    })
                {
                    return Err(LinuxFabricError::CorruptState);
                }
            }
            for (target_host, attachment) in &ownership.attachments {
                if target_host != &attachment.target_host
                    || !valid_name(&attachment.bridge)
                    || !valid_name(&attachment.realm_veth)
                    || !valid_name(&attachment.fabric_veth)
                    || !valid_mac(&attachment.local_tunnel_mac)
                    || !valid_mac(&attachment.remote_tunnel_mac)
                    || !ownership.geneve.contains_key(target_host)
                {
                    return Err(LinuxFabricError::CorruptState);
                }
            }
            if let Some(vxlan) = &ownership.vxlan
                && (!valid_name(&vxlan.interface)
                    || !valid_name(&vxlan.bridge)
                    || !valid_name(&vxlan.host_veth)
                    || !valid_name(&vxlan.fabric_veth)
                    || vxlan.vni == 0
                    || vxlan.vni > 0x00ff_ffff
                    || vxlan.binding_generation == 0
                    || vxlan.vni != plan.encapsulation.provider_segment_id
                    || vxlan.binding_generation != plan.encapsulation.binding_generation
                    || vxlan.local_transport_ip != plan.local_fabric_transport_ip
                    || vxlan.tenant_mtu != plan.tenant_mtu
                    || vxlan.local_transport_ip.is_unspecified()
                    || vxlan.local_transport_ip.is_loopback()
                    || vxlan.tenant_mtu == 0
                    || vxlan.flood_peers.contains(&vxlan.local_transport_ip)
                    || vxlan
                        .flood_peers
                        .iter()
                        .any(|peer| peer.is_unspecified() || peer.is_loopback())
                    || vxlan.flood_peers
                        != plan
                            .peers
                            .iter()
                            .map(|peer| peer.fabric_transport_ip)
                            .collect::<BTreeSet<_>>())
            {
                return Err(LinuxFabricError::CorruptState);
            }
            if ownership.anti_spoof_generation == 0 && !ownership.anti_spoof_fingerprint.is_empty()
                || ownership.anti_spoof_generation > plan.directory_generation
                || (ownership.anti_spoof_generation > 0
                    && ownership.anti_spoof_fingerprint.is_empty())
            {
                return Err(LinuxFabricError::CorruptState);
            }
            for (endpoint_id, tap) in &ownership.endpoint_taps {
                if endpoint_id != &tap.endpoint_id
                    || !valid_name(&tap.interface)
                    || !valid_mac(&tap.mac)
                    || !tap.interface.starts_with("o3k-t-")
                {
                    return Err(LinuxFabricError::CorruptState);
                }
            }
            for (endpoint_id, tap) in &ownership.pending_endpoint_taps {
                if endpoint_id != &tap.endpoint_id
                    || !valid_name(&tap.interface)
                    || !valid_mac(&tap.mac)
                    || !tap.interface.starts_with("o3k-t-")
                {
                    return Err(LinuxFabricError::CorruptState);
                }
            }
            if ownership
                .pending_endpoint_macs
                .iter()
                .any(|mac| !valid_mac(mac))
            {
                return Err(LinuxFabricError::CorruptState);
            }
            if ownership.policy_generation == 0 && !ownership.policy_fingerprint.is_empty() {
                return Err(LinuxFabricError::CorruptState);
            }
            if ownership.public_generation == 0 && !ownership.public_fingerprint.is_empty()
                || ownership.public_generation != 0
                    && (ownership.public_mark == 0 || ownership.public_route_table == 0)
            {
                return Err(LinuxFabricError::CorruptState);
            }
        }
        Ok(())
    }
}

impl LinuxFabricBackend {
    /// Observe the exact policy fingerprint advertised by the provider-owned
    /// nftables table. This reads provider state after restart; it does not
    /// consult the control-plane realization record and cannot reconstruct
    /// canonical policy state.
    pub fn observe_policy_fingerprint(
        &self,
        realm_id: Uuid,
    ) -> Result<Option<String>, LinuxFabricError> {
        let Some(ownership) = self.state.realms.get(&realm_id) else {
            return Ok(None);
        };
        let table = policy_table_name(realm_id);
        let (exists, listing) = self
            .command
            .output(
                "ip",
                &[
                    "netns",
                    "exec",
                    ownership.namespace.as_str(),
                    "nft",
                    "list",
                    "table",
                    "ip",
                    table.as_str(),
                ],
            )
            .map_err(LinuxFabricError::Storage)?;
        if !exists {
            return Ok(None);
        }
        Ok(Some(extract_policy_fingerprint(&listing)?))
    }

    fn persist_plan(&mut self, plan: &NamespacedRoutedFabricPlan) -> Result<(), LinuxFabricError> {
        store_plan(
            &self.plans_path.join(format!("{}.json", plan.realm_id)),
            plan,
        )?;
        self.plans.insert(plan.realm_id, plan.clone());
        Ok(())
    }
    fn remove_plan(&mut self, plan: &NamespacedRoutedFabricPlan) -> Result<(), LinuxFabricError> {
        let path = self.plans_path.join(format!("{}.json", plan.realm_id));
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.plans.remove(&plan.realm_id);
        let mut next = self.state.clone();
        if next.realms.remove(&plan.realm_id).is_some() {
            // Keep the in-memory and durable ownership snapshot until the
            // atomic state write succeeds. A failed journal update must leave
            // enough information to resume safe cleanup after restart.
            store_state(&self.state_path, &next)?;
            self.state = next;
        }
        Ok(())
    }

    fn observe_owned_realm_absent(
        &self,
        ownership: &RealmOwnership,
    ) -> Result<bool, LinuxFabricError> {
        for tap in ownership
            .endpoint_taps
            .values()
            .chain(ownership.pending_endpoint_taps.values())
        {
            if observe_endpoint_tap(self.command.as_ref(), &tap.interface)
                .map_err(endpoint_tap_provider_error)?
                .is_some()
            {
                // A same-named link is still present, even if its attributes
                // no longer match our recorded ownership. Do not clear the
                // journal or attempt to adopt/delete it.
                return Ok(false);
            }
        }

        for interface in [
            ownership.bridge.as_str(),
            ownership.host_veth.as_str(),
            ownership.public_host_veth.as_str(),
        ] {
            let (present, _) = self
                .command
                .output("ip", &["-j", "-d", "link", "show", "dev", interface])
                .map_err(LinuxFabricError::Storage)?;
            if present {
                return Ok(false);
            }
        }

        if linux_namespace_exists(self.command.as_ref(), &ownership.namespace)? {
            return Ok(false);
        }

        if let Some(vxlan) = ownership.vxlan.as_ref() {
            if let Some(shared) = self.shared.as_ref()
                && shared.ownership(ownership.realm_id).is_some()
            {
                return Ok(false);
            }
            let (present, _) = self
                .command
                .output(
                    "ip",
                    &["-j", "-d", "link", "show", "dev", vxlan.host_veth.as_str()],
                )
                .map_err(LinuxFabricError::Storage)?;
            if present {
                return Ok(false);
            }
            if self.shared.is_some() {
                for interface in [
                    vxlan.interface.as_str(),
                    vxlan.bridge.as_str(),
                    vxlan.fabric_veth.as_str(),
                ] {
                    let (present, _) = self
                        .command
                        .output(
                            "ip",
                            &[
                                "netns",
                                "exec",
                                &self.config.fabric_namespace,
                                "ip",
                                "-j",
                                "-d",
                                "link",
                                "show",
                                "dev",
                                interface,
                            ],
                        )
                        .map_err(LinuxFabricError::Storage)?;
                    if present {
                        return Ok(false);
                    }
                }
            } else {
                for interface in [
                    vxlan.interface.as_str(),
                    vxlan.bridge.as_str(),
                    vxlan.fabric_veth.as_str(),
                ] {
                    let (present, _) = self
                        .command
                        .output(
                            "ip",
                            &[
                                "netns",
                                "exec",
                                &ownership.namespace,
                                "ip",
                                "-j",
                                "-d",
                                "link",
                                "show",
                                "dev",
                                interface,
                            ],
                        )
                        .map_err(LinuxFabricError::Storage)?;
                    if present {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }
}

fn linux_namespace_exists(
    command: &dyn LinuxFabricCommand,
    namespace: &str,
) -> Result<bool, LinuxFabricError> {
    let (success, listing) = command
        .output("ip", &["netns", "list"])
        .map_err(LinuxFabricError::Storage)?;
    if !success {
        return Err(LinuxFabricError::CommandFailed);
    }
    Ok(listing
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .any(|name| name == namespace))
}

fn extract_policy_fingerprint(listing: &str) -> Result<String, LinuxFabricError> {
    let marker = "o3k-p11-policy:";
    let start = listing.find(marker).ok_or(LinuxFabricError::ForeignState)? + marker.len();
    listing[start..]
        .split(|character: char| character == '"' || character.is_whitespace())
        .next()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or(LinuxFabricError::CorruptState)
}

impl FabricBackend for LinuxFabricBackend {
    fn apply(&mut self, plan: &NamespacedRoutedFabricPlan) -> Result<(), FabricError> {
        Self::validate_policy_plan(plan)?;
        Self::validate_public_plan(plan)?;
        let previous_plan = self.plans.get(&plan.realm_id).cloned();
        self.record_pending_endpoint_macs(previous_plan.as_ref(), plan)?;
        if self.shared.is_none() {
            self.ensure_fabric(plan)?;
        }
        self.persist_plan(plan)?;
        self.ensure_realm(plan)?;
        if let Some(shared) = self.shared.as_mut() {
            shared.apply(plan)?;
            let owned = shared
                .ownership(plan.realm_id)
                .ok_or(LinuxFabricError::CorruptState)?;
            let bridge = {
                let realm = self
                    .state
                    .realms
                    .get_mut(&plan.realm_id)
                    .ok_or(LinuxFabricError::CorruptState)?;
                realm.vxlan = Some(VxlanOwnership {
                    interface: owned.vxlan_name.clone(),
                    bridge: owned.bridge_name.clone(),
                    host_veth: owned.consumer_port_veth.clone(),
                    fabric_veth: owned.fabric_port_veth.clone(),
                    vni: owned.vni,
                    binding_generation: plan.encapsulation.binding_generation,
                    local_transport_ip: plan.local_fabric_transport_ip,
                    tenant_mtu: plan.tenant_mtu,
                    flood_peers: owned.flood_peers.iter().copied().collect(),
                });
                realm.bridge.clone()
            };
            store_state(&self.state_path, &self.state)?;
            let consumer = self
                .command
                .output(
                    "ip",
                    &[
                        "-d",
                        "link",
                        "show",
                        "dev",
                        owned.consumer_port_veth.as_str(),
                    ],
                )
                .map_err(LinuxFabricError::Storage)?;
            self.withdraw_removed_endpoint_macs(
                previous_plan.as_ref(),
                plan,
                &self.config.fabric_namespace,
                &owned.vxlan_name,
                &owned.bridge_name,
            )?;
            if let Some(realm) = self.state.realms.get_mut(&plan.realm_id) {
                realm.pending_endpoint_macs.clear();
                store_state(&self.state_path, &self.state)?;
            }
            let bridge_observed = self
                .command
                .output("ip", &["-d", "link", "show", "dev", bridge.as_str()])
                .map_err(LinuxFabricError::Storage)?;
            if !consumer.0 || !consumer.1.contains("veth") {
                return Err(LinuxFabricError::ForeignState.into());
            }
            if !bridge_observed.0 || !bridge_observed.1.contains("bridge") {
                return Err(LinuxFabricError::ForeignState.into());
            }
            if !self
                .command
                .run(
                    "ip",
                    &[
                        "link",
                        "set",
                        owned.consumer_port_veth.as_str(),
                        "master",
                        bridge.as_str(),
                    ],
                )
                .map_err(LinuxFabricError::Storage)?
            {
                return Err(LinuxFabricError::CommandFailed.into());
            }
        }
        if self.shared.is_none() {
            self.configure_peers()?;
            self.ensure_vxlan(plan)?;
            self.reconcile_ingress_auth()?;
        } else {
            // Mirror only provider-derived host identity into O3K's execution
            // journal; canonical generations and VNI admission remain O3K-owned.
            let ingress_owner_token = self
                .state
                .fabric
                .as_ref()
                .map(|owned| owned.ingress_owner_token.clone())
                .unwrap_or_default();
            self.state.fabric = Some(FabricOwnership {
                namespace: self.config.fabric_namespace.clone(),
                interface: "o3k-wg".to_owned(),
                private_key_path: self
                    .config
                    .root
                    .join("fabric-provider/wireguard-private.key")
                    .display()
                    .to_string(),
                fabric_transport_ip: plan.local_fabric_transport_ip,
                fabric_generation: plan.local_fabric_generation,
                fabric_mtu: plan.local_fabric_mtu,
                ingress_owner_token,
                ingress_auth_fingerprint: String::new(),
                ingress_vni_fingerprint: String::new(),
                managed_peers: self
                    .plans
                    .values()
                    .filter(|p| self.state.realms.contains_key(&p.realm_id))
                    .flat_map(|p| p.peers.iter().map(|peer| peer.public_key.clone()))
                    .collect(),
            });
            store_state(&self.state_path, &self.state)?;
            // The shared provider authenticates the host transport; O3K still
            // owns the realm/VNI/source-host admission decision.
            self.reconcile_ingress_auth()?;
        }
        self.ensure_endpoint_taps(plan)?;
        self.attest_committed_endpoint_taps(plan.realm_id)?;
        self.ensure_anti_spoof(plan)?;
        self.attest_committed_endpoint_taps(plan.realm_id)?;
        self.ensure_policy(plan)?;
        self.attest_committed_endpoint_taps(plan.realm_id)?;
        self.ensure_public(plan)?;
        self.attest_committed_endpoint_taps(plan.realm_id)?;
        let ownership = self
            .state
            .realms
            .get(&plan.realm_id)
            .cloned()
            .ok_or(LinuxFabricError::CorruptState)?;
        self.realize_routes(plan, &ownership)?;
        self.attest_committed_endpoint_taps(plan.realm_id)?;
        Ok(())
    }

    fn remove(&mut self, plan: &NamespacedRoutedFabricPlan) -> Result<(), FabricError> {
        let Some(ownership) = self.state.realms.get(&plan.realm_id).cloned() else {
            self.remove_fabric_if_unused(plan.local_fabric_generation)?;
            return Ok(());
        };
        if plan.directory_generation < ownership.directory_generation
            || plan.local_fabric_generation < ownership.local_fabric_generation
        {
            return Err(FabricError::StaleGeneration);
        }
        self.remove_public(plan)?;
        self.remove_policy(plan)?;
        self.remove_anti_spoof(plan, &ownership)?;
        for tap in ownership.endpoint_taps.values() {
            self.remove_endpoint_tap(tap, &ownership.bridge)?;
        }
        for tap in ownership.pending_endpoint_taps.values() {
            if !ownership.endpoint_taps.contains_key(&tap.endpoint_id) {
                self.remove_endpoint_tap(tap, &ownership.bridge)?;
            }
        }
        if let Some(shared) = self.shared.as_mut() {
            // The consumer veth is owned by the shared provider but enslaved
            // to the O3K realm bridge. Detach it before provider teardown and
            // refuse a same-name foreign link.
            let Some(vxlan) = ownership.vxlan.as_ref() else {
                return Err(LinuxFabricError::CorruptState.into());
            };
            let consumer = self
                .command
                .output(
                    "ip",
                    &["-d", "link", "show", "dev", vxlan.host_veth.as_str()],
                )
                .map_err(LinuxFabricError::Storage)?;
            if consumer.0 {
                if !consumer.1.contains("veth") {
                    return Err(LinuxFabricError::ForeignState.into());
                }
                if !self
                    .command
                    .run("ip", &["link", "set", vxlan.host_veth.as_str(), "nomaster"])
                    .map_err(LinuxFabricError::Storage)?
                {
                    return Err(LinuxFabricError::CommandFailed.into());
                }
            }
            shared.remove(plan.realm_id)?;
        } else {
            self.remove_vxlan(plan, &ownership)?;
        }
        let commands = [
            vec![
                "netns",
                "exec",
                ownership.namespace.as_str(),
                "ip",
                "route",
                "flush",
                "table",
                "main",
            ],
            vec!["link", "del", ownership.host_veth.as_str()],
            vec!["link", "del", ownership.bridge.as_str()],
            vec!["netns", "del", ownership.namespace.as_str()],
        ];
        for args in commands {
            if !self
                .command
                .run("ip", &args)
                .map_err(LinuxFabricError::Storage)?
            {
                return Err(LinuxFabricError::CommandFailed.into());
            }
        }
        if !self.observe_owned_realm_absent(&ownership)? {
            return Err(LinuxFabricError::CommandFailed.into());
        }
        self.remove_plan(plan)?;
        if self.shared.is_none() && !self.state.realms.is_empty() {
            self.configure_peers()?;
            self.reconcile_ingress_auth()?;
        }
        if self.shared.is_some() && !self.state.realms.is_empty() {
            if let Some(fabric) = self.state.fabric.as_mut() {
                fabric.managed_peers = self
                    .plans
                    .values()
                    .filter(|p| self.state.realms.contains_key(&p.realm_id))
                    .flat_map(|p| p.peers.iter().map(|peer| peer.public_key.clone()))
                    .collect();
            }
            store_state(&self.state_path, &self.state)?;
            self.reconcile_ingress_auth()?;
        }
        if let Some(shared) = self.shared.as_mut() {
            shared.remove_fabric_if_unused()?;
            if self.state.realms.is_empty() {
                self.state.fabric = None;
                store_state(&self.state_path, &self.state)?;
            }
        } else {
            self.remove_fabric_if_unused(plan.local_fabric_generation)?;
        }
        Ok(())
    }

    fn observe(&self, plan: &NamespacedRoutedFabricPlan) -> Result<bool, FabricError> {
        let Some(ownership) = self.state.realms.get(&plan.realm_id) else {
            return Ok(false);
        };
        let (success, _) = self
            .command
            .output("ip", &["netns", "exec", &ownership.namespace, "true"])
            .map_err(LinuxFabricError::Storage)?;
        Ok(success && self.plans.get(&plan.realm_id) == Some(plan))
    }

    fn observe_removed(&self, plan: &NamespacedRoutedFabricPlan) -> Result<bool, FabricError> {
        if self.state.realms.contains_key(&plan.realm_id) || self.plans.contains_key(&plan.realm_id)
        {
            return Ok(false);
        }
        if self
            .plans_path
            .join(format!("{}.json", plan.realm_id))
            .try_exists()
            .map_err(LinuxFabricError::Storage)?
        {
            return Ok(false);
        }
        let expected = self.realm_ownership(plan);
        // The ownership journal has already been removed only after the
        // provider observed its recorded TAPs absent. Recheck the exact
        // deterministic TAP names from this Remove snapshot as an independent
        // postcondition; an endpoint link still present after journal removal
        // is not acceptable provider absence.
        for endpoint in plan
            .directory
            .entries
            .iter()
            .filter(|endpoint| endpoint.selected_host == plan.local_host)
        {
            if observe_endpoint_tap(
                self.command.as_ref(),
                &endpoint_tap_name(plan.realm_id, endpoint.endpoint_id),
            )
            .map_err(endpoint_tap_provider_error)?
            .is_some()
            {
                return Ok(false);
            }
        }
        for interface in [
            expected.bridge.as_str(),
            expected.host_veth.as_str(),
            expected.public_host_veth.as_str(),
        ] {
            let (present, _) = self
                .command
                .output("ip", &["-j", "-d", "link", "show", "dev", interface])
                .map_err(LinuxFabricError::Storage)?;
            if present {
                return Ok(false);
            }
        }
        if linux_namespace_exists(self.command.as_ref(), &expected.namespace)? {
            return Ok(false);
        }
        if self
            .shared
            .as_ref()
            .is_some_and(|shared| shared.ownership(plan.realm_id).is_some())
        {
            return Ok(false);
        }
        let vxlan_host_veth = vxlan_host_veth_name(plan.realm_id);
        let (present, _) = self
            .command
            .output("ip", &["-j", "-d", "link", "show", "dev", &vxlan_host_veth])
            .map_err(LinuxFabricError::Storage)?;
        if present {
            return Ok(false);
        }
        let vxlan_namespace = self
            .shared
            .as_ref()
            .map_or(expected.namespace.as_str(), |_| {
                self.config.fabric_namespace.as_str()
            });
        for interface in [
            vxlan_name(plan.realm_id),
            vxlan_bridge_name(plan.realm_id),
            vxlan_fabric_veth_name(plan.realm_id),
        ] {
            let (present, _) = self
                .command
                .output(
                    "ip",
                    &[
                        "netns",
                        "exec",
                        vxlan_namespace,
                        "ip",
                        "-j",
                        "-d",
                        "link",
                        "show",
                        "dev",
                        &interface,
                    ],
                )
                .map_err(LinuxFabricError::Storage)?;
            if present {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
// ---------------------------------------------------------------------------
// Port validation helpers
// ---------------------------------------------------------------------------

/// Check whether a UDP port is already in use on 0.0.0.0 by attempting to
/// bind a socket. Returns `true` if the port cannot be bound.
pub(crate) fn is_port_bound(port: u16) -> bool {
    use std::net::UdpSocket;
    UdpSocket::bind(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::UNSPECIFIED,
        port,
    ))
    .is_err()
}

/// Return the lower bound of the ephemeral port range, or `None` if the
/// kernel parameter cannot be read.
pub(crate) fn ephemeral_port_low() -> Option<u16> {
    let path = "/proc/sys/net/ipv4/ip_local_port_range";
    let content = std::fs::read_to_string(path).ok()?;
    let first = content.split_whitespace().next()?;
    first.parse::<u16>().ok()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) mod test_support {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
    };
    use uuid::Uuid;

    /// Disposable executable fixture for exercising real host-command adapters
    /// without touching host network state.
    pub(crate) struct TempFakeBinary {
        dir: PathBuf,
        path: PathBuf,
    }

    impl TempFakeBinary {
        pub(crate) fn new(label: &str, script: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "o3k-network-fake-{label}-{}",
                Uuid::now_v7().simple()
            ));
            fs::create_dir_all(&dir).expect("fake binary directory");
            let path = dir.join(label);
            fs::write(&path, script).expect("fake binary script");
            let mut permissions = fs::metadata(&path)
                .expect("fake binary metadata")
                .permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&path, permissions).expect("fake binary permissions");
            Self { dir, path }
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempFakeBinary {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use o3k_domain::{
        AddressRealm, EndpointLocation, FabricDhcpIntent, FabricHostIdentity, FabricProviderKind,
        Ipv4Prefix, NetworkProtocol, PolicyAction, PolicyDirection, PolicyIntent, PortRange,
        PublicAddressBindingIntent, RealmEncapsulationBinding, RealmEndpointDirectory,
    };
    use serde_json::{Value, json};
    use std::{os::unix::fs::PermissionsExt, sync::Mutex};

    struct EndpointTapCommand {
        tap_name: String,
        tap: Mutex<Option<Value>>,
        extra_taps: Mutex<BTreeMap<String, Value>>,
        bridge_present: Mutex<bool>,
        extra_links: Mutex<Vec<Value>>,
        leave_tap_on_delete: Mutex<bool>,
        set_expected_mac: bool,
        run_calls: Mutex<Vec<Vec<String>>>,
    }

    impl EndpointTapCommand {
        fn new(plan: &NamespacedRoutedFabricPlan, initially_present: bool, set_mac: bool) -> Self {
            let entry = &plan.directory.entries[0];
            let interface = endpoint_tap_name(plan.realm_id, entry.endpoint_id);
            let bridge = format!("o3k-b-{}", &plan.realm_id.simple().to_string()[..8]);
            let expected_mac = endpoint_tap_mac(plan.realm_id, entry.endpoint_id);
            let tap = initially_present.then(|| {
                json!({
                    "ifname": interface,
                    "ifindex": 41,
                    "address": expected_mac,
                    "master": bridge,
                    "linkinfo": {"info_kind":"tun", "info_data":{"type":"tap"}},
                    "flags": ["BROADCAST", "MULTICAST", "UP"],
                    "operstate": "DOWN"
                })
            });
            Self {
                tap_name: interface,
                tap: Mutex::new(tap),
                extra_taps: Mutex::new(BTreeMap::new()),
                bridge_present: Mutex::new(true),
                extra_links: Mutex::new(Vec::new()),
                leave_tap_on_delete: Mutex::new(false),
                set_expected_mac: set_mac,
                run_calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl LinuxFabricCommand for EndpointTapCommand {
        fn output(&self, program: &str, args: &[&str]) -> io::Result<(bool, String)> {
            if program == "wg" {
                return Ok((true, format!("{}\n", "A".repeat(43) + "=")));
            }
            if program == "ip" && args == ["netns", "list"] {
                return Ok((true, String::new()));
            }
            if args.first() != Some(&"-j") {
                return Ok((false, String::new()));
            }
            let name = args.last().copied().unwrap_or_default();
            if name.starts_with("o3k-b-") {
                if !*self.bridge_present.lock().expect("bridge") {
                    return Ok((false, String::new()));
                }
                return Ok((
                    true,
                    json!([{
                        "ifname": name,
                        "ifindex": 55,
                        "linkinfo": {"info_kind":"bridge", "info_data":{}}
                    }])
                    .to_string(),
                ));
            }
            if let Some(tap) = self
                .extra_taps
                .lock()
                .expect("extra taps")
                .get(name)
                .cloned()
            {
                return Ok((true, Value::Array(vec![tap]).to_string()));
            }
            if name != self.tap_name {
                return Ok((false, String::new()));
            }
            let Some(tap) = self.tap.lock().expect("tap").clone() else {
                return Ok((false, String::new()));
            };
            let mut links = vec![tap];
            links.extend(self.extra_links.lock().expect("extra links").clone());
            Ok((true, Value::Array(links).to_string()))
        }

        fn run(&self, _program: &str, args: &[&str]) -> io::Result<bool> {
            self.run_calls
                .lock()
                .expect("run calls")
                .push(args.iter().map(|value| (*value).to_owned()).collect());
            let mut tap = self.tap.lock().expect("tap");
            match args {
                ["tuntap", "add", "dev", name, "mode", "tap"] if *name == self.tap_name => {
                    *tap = Some(json!({
                        "ifname": name,
                        "ifindex": 41,
                        "address": "ea:7b:0b:df:96:4b",
                        "linkinfo": {"info_kind":"tun", "info_data":{"type":"tap"}},
                        "flags": ["BROADCAST", "MULTICAST"],
                        "operstate": "DOWN"
                    }));
                }
                ["link", "set", "dev", name, "address", mac] if *name == self.tap_name => {
                    if self.set_expected_mac {
                        tap.as_mut().expect("created TAP")["address"] = json!(mac);
                    }
                }
                ["link", "set", "dev", name, "master", bridge] if *name == self.tap_name => {
                    tap.as_mut().expect("created TAP")["master"] = json!(bridge);
                }
                ["link", "set", "dev", name, "up"] if *name == self.tap_name => {
                    tap.as_mut().expect("created TAP")["flags"] =
                        json!(["BROADCAST", "MULTICAST", "UP"]);
                }
                ["link", "del", "dev", name] if name.starts_with("o3k-t-") => {
                    if !*self.leave_tap_on_delete.lock().expect("delete behavior") {
                        if *name == self.tap_name {
                            *tap = None;
                        } else {
                            self.extra_taps.lock().expect("extra taps").remove(*name);
                        }
                    }
                }
                ["link", "del", name] if name.starts_with("o3k-b-") => {
                    *self.bridge_present.lock().expect("bridge") = false;
                }
                _ => {}
            }
            Ok(true)
        }

        fn run_with_input(
            &self,
            _program: &str,
            _args: &[&str],
            _input: &[u8],
        ) -> io::Result<bool> {
            Ok(true)
        }
    }

    fn local_endpoint_plan() -> NamespacedRoutedFabricPlan {
        plan_with_endpoint_host(Uuid::from_u128(11), "host-a")
    }

    fn endpoint_tap_backend(
        root: &Path,
        plan: &NamespacedRoutedFabricPlan,
        command: Arc<dyn LinuxFabricCommand>,
    ) -> LinuxFabricBackend {
        let mut backend =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(root), command)
                .expect("backend");
        let realm = backend.realm_ownership(plan);
        backend.state.realms.insert(plan.realm_id, realm);
        store_state(&backend.state_path, &backend.state).expect("initial ownership");
        backend
    }

    fn commit_test_tap(
        backend: &mut LinuxFabricBackend,
        plan: &NamespacedRoutedFabricPlan,
    ) -> EndpointTapOwnership {
        let endpoint_id = plan.directory.entries[0].endpoint_id;
        let tap = EndpointTapOwnership {
            endpoint_id,
            interface: endpoint_tap_name(plan.realm_id, endpoint_id),
            mac: endpoint_tap_mac(plan.realm_id, endpoint_id),
        };
        backend
            .state
            .realms
            .get_mut(&plan.realm_id)
            .expect("realm ownership")
            .endpoint_taps
            .insert(endpoint_id, tap.clone());
        store_state(&backend.state_path, &backend.state).expect("commit TAP ownership");
        backend.persist_plan(plan).expect("persist realm plan");
        tap
    }

    fn live_test_tap(realm_id: Uuid, endpoint_id: Uuid, bridge: &str, ifindex: u32) -> Value {
        json!({
            "ifname": endpoint_tap_name(realm_id, endpoint_id),
            "ifindex": ifindex,
            "address": endpoint_tap_mac(realm_id, endpoint_id),
            "master": bridge,
            "linkinfo": {"info_kind":"tun", "info_data":{"type":"tap"}},
            "flags": ["BROADCAST", "MULTICAST", "UP"],
            "operstate": "UP"
        })
    }

    struct FakeCommand {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        namespace_exists: bool,
    }

    struct FdbCommand {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        listing: String,
        delete_succeeds: bool,
        delete_removes: bool,
    }

    impl LinuxFabricCommand for FdbCommand {
        fn output(&self, program: &str, args: &[&str]) -> io::Result<(bool, String)> {
            self.calls.lock().expect("calls").push((
                program.to_owned(),
                args.iter().map(|arg| (*arg).to_owned()).collect(),
            ));
            if args
                .windows(4)
                .any(|window| window == ["bridge", "fdb", "show", "dev"])
            {
                let deleted = self
                    .calls
                    .lock()
                    .expect("calls")
                    .iter()
                    .any(|(_, call)| call.windows(2).any(|window| window == ["fdb", "del"]));
                return Ok((
                    true,
                    if deleted && self.delete_removes {
                        String::new()
                    } else {
                        self.listing.clone()
                    },
                ));
            }
            Ok((true, String::new()))
        }

        fn run(&self, program: &str, args: &[&str]) -> io::Result<bool> {
            self.calls.lock().expect("calls").push((
                program.to_owned(),
                args.iter().map(|arg| (*arg).to_owned()).collect(),
            ));
            Ok(self.delete_succeeds)
        }

        fn run_with_input(
            &self,
            _program: &str,
            _args: &[&str],
            _input: &[u8],
        ) -> io::Result<bool> {
            Ok(true)
        }
    }

    #[test]
    fn fdb_selector_validation_precedes_every_mutation() {
        for row in [
            "02:00:00:00:00:12 master foreign-bridge",
            "02:00:00:00:00:12 dst not-an-ip",
            "02:00:00:00:00:12 dst 2001:invalid::1",
            "02:00:00:00:00:12 dev foreign-vxlan master o3k-b-test",
            "02:00:00:00:00:12 dst 100.64.3.3 master foreign-bridge",
            "02:00:00:00:00:12 dst 100.64.3.3 dst 100.64.3.4",
            "02:00:00:00:00:12 master o3k-b-test master o3k-b-test",
            "02:00:00:00:00:12 dev o3k-vxlan-test dev foreign-vxlan master o3k-b-test",
        ] {
            let root = std::env::temp_dir().join(format!("o3k-fdb-selector-{}", Uuid::now_v7()));
            let command = Arc::new(FdbCommand {
                calls: Mutex::new(Vec::new()),
                listing: format!("02:00:00:00:00:12 master o3k-b-test\n{row}\n"),
                delete_succeeds: true,
                delete_removes: true,
            });
            let mut backend = LinuxFabricBackend::with_command(
                LinuxFabricConfig::for_root(&root),
                command.clone(),
            )
            .expect("backend");
            let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
            let mut current = previous.clone();
            current.directory.entries.clear();
            backend
                .state
                .realms
                .insert(current.realm_id, backend.realm_ownership(&current));
            assert!(
                backend
                    .withdraw_removed_endpoint_macs(
                        Some(&previous),
                        &current,
                        "o3k-fabric",
                        "o3k-vxlan-test",
                        "o3k-b-test"
                    )
                    .is_err(),
                "{row}"
            );
            assert!(
                !command
                    .calls
                    .lock()
                    .expect("calls")
                    .iter()
                    .any(|(_, args)| args.windows(2).any(|pair| pair == ["fdb", "del"])),
                "{row}"
            );
            fs::remove_dir_all(root).expect("cleanup");
        }
    }

    #[test]
    fn valid_combined_fdb_selectors_preserve_current_survivor_scope() {
        let root = std::env::temp_dir().join(format!("o3k-fdb-combined-{}", Uuid::now_v7()));
        let command = Arc::new(FdbCommand { calls: Mutex::new(Vec::new()), listing: "02:00:00:00:00:12 dev o3k-vxlan-test dst 100.64.3.3 master o3k-b-test\n02:00:00:00:00:11 dev o3k-vxlan-test dst 100.64.3.2 self\n".to_owned(), delete_succeeds: true, delete_removes: true });
        let mut backend =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command.clone())
                .expect("backend");
        let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        let mut current = previous.clone();
        current.directory.entries.clear();
        backend
            .state
            .realms
            .insert(current.realm_id, backend.realm_ownership(&current));
        backend
            .withdraw_removed_endpoint_macs(
                Some(&previous),
                &current,
                "o3k-fabric",
                "o3k-vxlan-test",
                "o3k-b-test",
            )
            .expect("valid combined row");
        let calls = command.calls.lock().expect("calls");
        let deletes: Vec<_> = calls
            .iter()
            .filter(|(_, args)| args.windows(2).any(|pair| pair == ["fdb", "del"]))
            .collect();
        assert_eq!(deletes.len(), 1);
        assert!(deletes[0].1.contains(&"02:00:00:00:00:12".to_owned()));
        assert!(!deletes[0].1.contains(&"02:00:00:00:00:11".to_owned()));
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn unsafe_second_mac_prevents_first_mac_deletion() {
        let root = std::env::temp_dir().join(format!("o3k-fdb-second-mac-{}", Uuid::now_v7()));
        let command = Arc::new(FdbCommand { calls: Mutex::new(Vec::new()), listing: "02:00:00:00:00:12 master o3k-b-test\n02:00:00:00:00:13 master o3k-b-test permanent\n".to_owned(), delete_succeeds: true, delete_removes: true });
        let mut backend =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command.clone())
                .expect("backend");
        let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        let mut current = previous.clone();
        current.directory.entries.clear();
        let mut realm = backend.realm_ownership(&current);
        realm
            .pending_endpoint_macs
            .insert("02:00:00:00:00:13".to_owned());
        backend.state.realms.insert(current.realm_id, realm);
        assert!(matches!(
            backend.withdraw_removed_endpoint_macs(
                Some(&previous),
                &current,
                "o3k-fabric",
                "o3k-vxlan-test",
                "o3k-b-test"
            ),
            Err(LinuxFabricError::ForeignState)
        ));
        assert!(
            !command
                .calls
                .lock()
                .expect("calls")
                .iter()
                .any(|(_, args)| args.windows(2).any(|pair| pair == ["fdb", "del"]))
        );
        fs::remove_dir_all(root).expect("cleanup");
    }

    struct RealmRecoveryCommand {
        bridge_present: bool,
        namespace_present: bool,
    }
    impl LinuxFabricCommand for RealmRecoveryCommand {
        fn output(&self, _: &str, args: &[&str]) -> io::Result<(bool, String)> {
            if args == ["netns", "list"] {
                return Ok((true, String::new()));
            }
            if args.first() == Some(&"netns") {
                return Ok((self.namespace_present, String::new()));
            }
            if args.starts_with(&["link", "show", "dev"]) {
                return Ok((self.bridge_present, String::new()));
            }
            Ok((true, String::new()))
        }
        fn run(&self, _: &str, _: &[&str]) -> io::Result<bool> {
            Ok(true)
        }
        fn run_with_input(&self, _: &str, _: &[&str], _: &[u8]) -> io::Result<bool> {
            Ok(false)
        }
    }

    #[test]
    fn actual_apply_retains_pending_mac_after_realm_failure_and_reopen() {
        let root = std::env::temp_dir().join(format!("o3k-apply-pending-{}", Uuid::now_v7()));
        let config = LinuxFabricConfig::for_root(&root);
        let command = Arc::new(RealmRecoveryCommand {
            bridge_present: true,
            namespace_present: true,
        });
        let mut backend =
            LinuxFabricBackend::with_command(config.clone(), command).expect("backend");
        let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        backend
            .state
            .realms
            .insert(previous.realm_id, backend.realm_ownership(&previous));
        store_state(&backend.state_path, &backend.state).expect("ownership");
        backend.persist_plan(&previous).expect("previous");
        let key_path = root.join("wireguard-private.key");
        fs::write(&key_path, format!("{}=\n", "B".repeat(43))).expect("key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("key mode");
        backend.state.fabric = Some(FabricOwnership {
            namespace: backend.config.fabric_namespace.clone(),
            interface: backend.config.fabric_interface.clone(),
            private_key_path: key_path.display().to_string(),
            fabric_transport_ip: previous.local_fabric_transport_ip,
            fabric_generation: previous.local_fabric_generation,
            fabric_mtu: previous.local_fabric_mtu,
            ingress_owner_token: "owned".to_owned(),
            ingress_auth_fingerprint: String::new(),
            ingress_vni_fingerprint: String::new(),
            managed_peers: Default::default(),
        });

        let mut reduced = previous.clone();
        reduced.directory.entries.clear();
        assert!(
            backend.apply(&reduced).is_err(),
            "fake policy observation must fail"
        );
        drop(backend);
        let reopened = LinuxFabricBackend::with_command(
            config,
            Arc::new(RealmRecoveryCommand {
                bridge_present: true,
                namespace_present: true,
            }),
        )
        .expect("reopen");
        assert!(
            reopened.state.realms[&reduced.realm_id]
                .pending_endpoint_macs
                .contains("02:00:00:00:00:12")
        );
        assert!(
            reopened.plans[&reduced.realm_id]
                .directory
                .entries
                .is_empty(),
            "new desired plan was durably stored before failure"
        );
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn realm_recreation_preserves_pending_intent_until_provider_observation() {
        for residual_namespace in [false, true] {
            let root =
                std::env::temp_dir().join(format!("o3k-recreate-pending-{}", Uuid::now_v7()));
            let config = LinuxFabricConfig::for_root(&root);
            let command = Arc::new(RealmRecoveryCommand {
                bridge_present: false,
                namespace_present: residual_namespace,
            });
            let mut backend =
                LinuxFabricBackend::with_command(config.clone(), command).expect("backend");
            let plan = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
            backend.persist_plan(&plan).expect("plan");
            let mut realm = backend.realm_ownership(&plan);
            realm
                .pending_endpoint_macs
                .insert("02:00:00:00:00:13".to_owned());
            backend.state.realms.insert(plan.realm_id, realm);
            store_state(&backend.state_path, &backend.state).expect("ownership");
            let result = backend.ensure_realm(&plan);
            if residual_namespace {
                assert!(matches!(result, Err(LinuxFabricError::ForeignState)));
            } else {
                result.expect("absence permits reconstruction without losing pending intent");
            }
            drop(backend);
            let reopened = LinuxFabricBackend::with_command(
                config,
                Arc::new(RealmRecoveryCommand {
                    bridge_present: false,
                    namespace_present: residual_namespace,
                }),
            )
            .expect("reopen");
            assert!(
                reopened.state.realms[&plan.realm_id]
                    .pending_endpoint_macs
                    .contains("02:00:00:00:00:13")
            );
            fs::remove_dir_all(root).expect("cleanup");
        }
    }

    #[test]
    fn removed_endpoint_master_row_uses_master_flag_and_exact_mac_ownership() {
        let root = std::env::temp_dir().join(format!("o3k-fdb-master-{}", Uuid::now_v7()));
        let command = Arc::new(FdbCommand {
            calls: Mutex::new(Vec::new()),
            listing: "02:00:00:00:00:12 master o3k-b-test\n".to_owned(),
            delete_succeeds: true,
            delete_removes: true,
        });
        let mut backend = LinuxFabricBackend::with_command(
            LinuxFabricConfig::for_root(&root),
            Arc::clone(&command) as Arc<dyn LinuxFabricCommand>,
        )
        .expect("backend");
        let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        let mut current = previous.clone();
        current.directory.entries.clear();
        current.directory_generation = 3;
        current.directory.directory_generation = 3;
        let realm = backend.realm_ownership(&current);
        backend.state.realms.insert(current.realm_id, realm);
        backend
            .withdraw_removed_endpoint_macs(
                Some(&previous),
                &current,
                "o3k-fabric",
                "o3k-vxlan-test",
                "o3k-b-test",
            )
            .expect("owned master row removed");
        let calls = command.calls.lock().expect("calls");
        assert!(calls.iter().any(|(_, args)| {
            args.windows(2).any(|window| window == ["fdb", "del"])
                && args.last() == Some(&"master".to_owned())
        }));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn removed_endpoint_permanent_row_is_preserved_fail_closed() {
        let root = std::env::temp_dir().join(format!("o3k-fdb-permanent-{}", Uuid::now_v7()));
        let command = Arc::new(FdbCommand {
            calls: Mutex::new(Vec::new()),
            listing: "02:00:00:00:00:12 master o3k-b-test permanent\n".to_owned(),
            delete_succeeds: true,
            delete_removes: false,
        });
        let mut backend = LinuxFabricBackend::with_command(
            LinuxFabricConfig::for_root(&root),
            Arc::clone(&command) as Arc<dyn LinuxFabricCommand>,
        )
        .expect("backend");
        let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        let mut current = previous.clone();
        current.directory.entries.clear();
        let realm = backend.realm_ownership(&current);
        backend.state.realms.insert(current.realm_id, realm);
        assert!(matches!(
            backend.withdraw_removed_endpoint_macs(
                Some(&previous),
                &current,
                "o3k-fabric",
                "o3k-vxlan-test",
                "o3k-b-test"
            ),
            Err(LinuxFabricError::ForeignState)
        ));
        let calls = command.calls.lock().expect("calls");
        assert!(
            !calls
                .iter()
                .any(|(_, args)| args.windows(2).any(|window| window == ["fdb", "del"])),
            "foreign row was not deleted"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn mixed_owned_and_foreign_rows_are_validated_before_any_delete() {
        let root = std::env::temp_dir().join(format!("o3k-fdb-mixed-{}", Uuid::now_v7()));
        let command = Arc::new(FdbCommand {
            calls: Mutex::new(Vec::new()),
            listing: "02:00:00:00:00:12 master o3k-b-test\n02:00:00:00:00:12 permanent\n"
                .to_owned(),
            delete_succeeds: true,
            delete_removes: true,
        });
        let mut backend = LinuxFabricBackend::with_command(
            LinuxFabricConfig::for_root(&root),
            Arc::clone(&command) as Arc<dyn LinuxFabricCommand>,
        )
        .expect("backend");
        let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        let mut current = previous.clone();
        current.directory.entries.clear();
        backend
            .state
            .realms
            .insert(current.realm_id, backend.realm_ownership(&current));
        assert!(matches!(
            backend.withdraw_removed_endpoint_macs(
                Some(&previous),
                &current,
                "o3k-fabric",
                "o3k-vxlan-test",
                "o3k-b-test"
            ),
            Err(LinuxFabricError::ForeignState)
        ));
        assert!(
            !command
                .calls
                .lock()
                .expect("calls")
                .iter()
                .any(|(_, args)| { args.windows(2).any(|window| window == ["fdb", "del"]) })
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn failed_endpoint_mac_delete_fails_closed() {
        let root = std::env::temp_dir().join(format!("o3k-fdb-delete-failure-{}", Uuid::now_v7()));
        let command = Arc::new(FdbCommand {
            calls: Mutex::new(Vec::new()),
            listing: "02:00:00:00:00:12 master o3k-b-test\n".to_owned(),
            delete_succeeds: false,
            delete_removes: false,
        });
        let mut backend = LinuxFabricBackend::with_command(
            LinuxFabricConfig::for_root(&root),
            Arc::clone(&command) as Arc<dyn LinuxFabricCommand>,
        )
        .expect("backend");
        let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        let mut current = previous.clone();
        current.directory.entries.clear();
        let realm = backend.realm_ownership(&current);
        backend.state.realms.insert(current.realm_id, realm);
        assert!(matches!(
            backend.withdraw_removed_endpoint_macs(
                Some(&previous),
                &current,
                "o3k-fabric",
                "o3k-vxlan-test",
                "o3k-b-test"
            ),
            Err(LinuxFabricError::CommandFailed)
        ));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn failed_endpoint_mac_delete_accepts_observed_absence() {
        let root = std::env::temp_dir().join(format!("o3k-fdb-delete-unknown-{}", Uuid::now_v7()));
        let command = Arc::new(FdbCommand {
            calls: Mutex::new(Vec::new()),
            listing: "02:00:00:00:00:12 master o3k-b-test\n".to_owned(),
            delete_succeeds: false,
            delete_removes: true,
        });
        let mut backend = LinuxFabricBackend::with_command(
            LinuxFabricConfig::for_root(&root),
            Arc::clone(&command) as Arc<dyn LinuxFabricCommand>,
        )
        .expect("backend");
        let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        let mut current = previous.clone();
        current.directory.entries.clear();
        let realm = backend.realm_ownership(&current);
        backend.state.realms.insert(current.realm_id, realm);
        backend
            .withdraw_removed_endpoint_macs(
                Some(&previous),
                &current,
                "o3k-fabric",
                "o3k-vxlan-test",
                "o3k-b-test",
            )
            .expect("readback proves absence despite unknown delete result");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn pending_endpoint_mac_intent_survives_reopen() {
        let root = std::env::temp_dir().join(format!("o3k-fdb-pending-reopen-{}", Uuid::now_v7()));
        let command: Arc<dyn LinuxFabricCommand> = Arc::new(FdbCommand {
            calls: Mutex::new(Vec::new()),
            listing: String::new(),
            delete_succeeds: true,
            delete_removes: true,
        });
        let config = LinuxFabricConfig::for_root(&root);
        let mut backend = LinuxFabricBackend::with_command(config.clone(), Arc::clone(&command))
            .expect("backend");
        let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        backend.persist_plan(&previous).expect("previous plan");
        let mut current = previous.clone();
        current.directory.entries.clear();
        backend.persist_plan(&current).expect("current plan");
        backend
            .state
            .realms
            .insert(current.realm_id, backend.realm_ownership(&current));
        backend
            .record_pending_endpoint_macs(Some(&previous), &current)
            .expect("durable intent");
        drop(backend);
        let reopened = LinuxFabricBackend::with_command(config, command).expect("reopen");
        assert!(
            reopened
                .state
                .realms
                .get(&current.realm_id)
                .expect("realm")
                .pending_endpoint_macs
                .contains("02:00:00:00:00:12")
        );
        let retry_command = Arc::new(FdbCommand {
            calls: Mutex::new(Vec::new()),
            listing: "02:00:00:00:00:12 master o3k-b-test\n".to_owned(),
            delete_succeeds: true,
            delete_removes: true,
        });
        let retry = LinuxFabricBackend::with_command(
            LinuxFabricConfig::for_root(&root),
            Arc::clone(&retry_command) as Arc<dyn LinuxFabricCommand>,
        )
        .expect("reopen for retry");
        let mut reduced = previous.clone();
        reduced.directory.entries.clear();
        retry
            .withdraw_removed_endpoint_macs(
                None,
                &reduced,
                "o3k-fabric",
                "o3k-vxlan-test",
                "o3k-b-test",
            )
            .expect("pending MAC retry");
        assert!(
            retry_command
                .calls
                .lock()
                .expect("calls")
                .iter()
                .any(|(_, args)| { args.windows(2).any(|window| window == ["fdb", "del"]) })
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn failed_post_observation_retains_pending_intent() {
        let root = std::env::temp_dir().join(format!("o3k-fdb-pending-failure-{}", Uuid::now_v7()));
        let command = Arc::new(FdbCommand {
            calls: Mutex::new(Vec::new()),
            listing: "02:00:00:00:00:12 master o3k-b-test\n".to_owned(),
            delete_succeeds: false,
            delete_removes: false,
        });
        let mut backend = LinuxFabricBackend::with_command(
            LinuxFabricConfig::for_root(&root),
            Arc::clone(&command) as Arc<dyn LinuxFabricCommand>,
        )
        .expect("backend");
        let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        let mut current = previous.clone();
        current.directory.entries.clear();
        backend.persist_plan(&current).expect("plan");
        backend
            .state
            .realms
            .insert(current.realm_id, backend.realm_ownership(&current));
        backend
            .record_pending_endpoint_macs(Some(&previous), &current)
            .expect("intent");
        assert!(
            backend
                .withdraw_removed_endpoint_macs(
                    None,
                    &current,
                    "o3k-fabric",
                    "o3k-vxlan-test",
                    "o3k-b-test"
                )
                .is_err()
        );
        assert!(
            backend
                .state
                .realms
                .get(&current.realm_id)
                .expect("realm")
                .pending_endpoint_macs
                .contains("02:00:00:00:00:12")
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn reactivated_endpoint_mac_is_not_withdrawn() {
        let root = std::env::temp_dir().join(format!("o3k-fdb-reactivated-{}", Uuid::now_v7()));
        let command = Arc::new(FdbCommand {
            calls: Mutex::new(Vec::new()),
            listing: "02:00:00:00:00:12 master o3k-b-test\n".to_owned(),
            delete_succeeds: true,
            delete_removes: true,
        });
        let mut backend = LinuxFabricBackend::with_command(
            LinuxFabricConfig::for_root(&root),
            Arc::clone(&command) as Arc<dyn LinuxFabricCommand>,
        )
        .expect("backend");
        let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        let plan = previous.clone();
        let mut realm = backend.realm_ownership(&plan);
        realm
            .pending_endpoint_macs
            .insert("02:00:00:00:00:12".to_owned());
        backend.state.realms.insert(plan.realm_id, realm);
        backend
            .withdraw_removed_endpoint_macs(
                Some(&previous),
                &plan,
                "o3k-fabric",
                "o3k-vxlan-test",
                "o3k-b-test",
            )
            .expect("unchanged MAC");
        assert!(
            !command
                .calls
                .lock()
                .expect("calls")
                .iter()
                .any(|(_, args)| args.windows(2).any(|window| window == ["fdb", "del"])),
            "reactivated MAC was deleted"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn mac_owned_by_another_realm_is_preserved() {
        let root = std::env::temp_dir().join(format!("o3k-fdb-cross-realm-{}", Uuid::now_v7()));
        let command = Arc::new(FdbCommand {
            calls: Mutex::new(Vec::new()),
            listing: "02:00:00:00:00:12 master o3k-b-test\n".to_owned(),
            delete_succeeds: true,
            delete_removes: true,
        });
        let mut backend = LinuxFabricBackend::with_command(
            LinuxFabricConfig::for_root(&root),
            Arc::clone(&command) as Arc<dyn LinuxFabricCommand>,
        )
        .expect("backend");
        let previous = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        let mut current = previous.clone();
        current.realm_id = Uuid::from_u128(13);
        current.directory.entries.clear();
        backend.plans.insert(Uuid::from_u128(14), previous.clone());
        backend.plans.insert(current.realm_id, current.clone());
        let realm = backend.realm_ownership(&current);
        backend.state.realms.insert(current.realm_id, realm);
        backend
            .withdraw_removed_endpoint_macs(
                Some(&previous),
                &current,
                "o3k-fabric",
                "o3k-vxlan-test",
                "o3k-b-test",
            )
            .expect("foreign MAC preserved");
        assert!(
            !command
                .calls
                .lock()
                .expect("calls")
                .iter()
                .any(|(_, args)| args.windows(2).any(|window| window == ["fdb", "del"])),
            "foreign MAC was deleted"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn malformed_pending_endpoint_mac_fails_loaded_state_validation() {
        let root =
            std::env::temp_dir().join(format!("o3k-fdb-malformed-pending-{}", Uuid::now_v7()));
        let command = Arc::new(FdbCommand {
            calls: Mutex::new(Vec::new()),
            listing: String::new(),
            delete_succeeds: true,
            delete_removes: true,
        });
        let mut backend =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("backend");
        let plan = plan_with_endpoint_host(Uuid::from_u128(12), "host-a");
        backend.persist_plan(&plan).expect("plan");
        let mut realm = backend.realm_ownership(&plan);
        realm.pending_endpoint_macs.insert("not-a-mac".to_owned());
        backend.state.realms.insert(plan.realm_id, realm);
        assert!(matches!(
            backend.validate_loaded_state(),
            Err(LinuxFabricError::CorruptState)
        ));
        let _ = fs::remove_dir_all(root);
    }

    impl LinuxFabricCommand for FakeCommand {
        fn output(&self, program: &str, args: &[&str]) -> io::Result<(bool, String)> {
            self.calls.lock().expect("calls").push((
                program.to_owned(),
                args.iter().map(|arg| (*arg).to_owned()).collect(),
            ));
            if program == "ip" && args == ["netns", "list"] {
                return Ok((
                    true,
                    if self.namespace_exists {
                        "o3k-r-00000000\n".to_owned()
                    } else {
                        String::new()
                    },
                ));
            }
            if program == "ip"
                && args
                    .windows(4)
                    .any(|window| window == ["bridge", "fdb", "show", "dev"])
            {
                let reconciled = self
                    .calls
                    .lock()
                    .expect("calls")
                    .iter()
                    .any(|(_, call)| call.windows(2).any(|window| window == ["fdb", "append"]));
                return Ok((
                    true,
                    if reconciled {
                        "00:00:00:00:00:00 dst 198.18.0.2\n".to_owned()
                    } else {
                        String::new()
                    },
                ));
            }
            if args
                .windows(3)
                .any(|window| window == ["nft", "list", "table"])
            {
                return Ok((false, String::new()));
            }
            if args.starts_with(&["netns", "exec"]) && self.namespace_exists {
                return Ok((true, String::new()));
            }
            if program == "wg" {
                return Ok((true, format!("{}\n", "A".repeat(43) + "=")));
            }
            Ok((false, String::new()))
        }

        fn run(&self, program: &str, args: &[&str]) -> io::Result<bool> {
            self.calls.lock().expect("calls").push((
                program.to_owned(),
                args.iter().map(|arg| (*arg).to_owned()).collect(),
            ));
            Ok(true)
        }

        fn run_with_input(&self, program: &str, args: &[&str], input: &[u8]) -> io::Result<bool> {
            let mut recorded: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
            recorded.push(String::from_utf8_lossy(input).into_owned());
            self.calls
                .lock()
                .expect("calls")
                .push((program.to_owned(), recorded));
            Ok(true)
        }
    }

    fn plan() -> NamespacedRoutedFabricPlan {
        plan_with_realm(Uuid::from_u128(11))
    }

    fn plan_with_realm(realm_id: Uuid) -> NamespacedRoutedFabricPlan {
        plan_with_endpoint_host(realm_id, "host-b")
    }

    fn plan_with_endpoint_host(realm_id: Uuid, endpoint_host: &str) -> NamespacedRoutedFabricPlan {
        let realm = AddressRealm {
            id: realm_id,
            network_id: Uuid::from_u128(12),
            project_id: "project-a".to_owned(),
            prefix: Ipv4Prefix::new("10.40.1.0".parse().expect("ip"), 24).expect("prefix"),
            overlapping_prefixes: false,
        };
        let directory = RealmEndpointDirectory::build(
            &realm,
            vec![EndpointLocation {
                endpoint_id: Uuid::from_u128(12),
                project_id: realm.project_id.clone(),
                realm_id: realm.id,
                fixed_ip: "10.40.1.12".parse().expect("ip"),
                mac: "02:00:00:00:00:12".to_owned(),
                selected_host: endpoint_host.to_owned(),
                endpoint_generation: 1,
                placement_generation: 1,
            }],
            &[],
            2,
        )
        .expect("directory");
        let local = FabricHostIdentity {
            host_id: "host-a".to_owned(),
            public_key: "public-a".to_owned(),
            underlay_endpoint: "192.0.2.1:65001".to_owned(),
            fabric_transport_ip: "198.18.0.1".parse().expect("transport ip"),
            provider_version: "wireguard-v1".to_owned(),
            fabric_generation: 3,
            underlay_mtu: 1500,
            fabric_mtu: 1440,
        };
        let remote = FabricHostIdentity {
            host_id: "host-b".to_owned(),
            public_key: "B".repeat(43) + "=",
            underlay_endpoint: "192.0.2.2:65001".to_owned(),
            fabric_transport_ip: "198.18.0.2".parse().expect("transport ip"),
            provider_version: "wireguard-v1".to_owned(),
            fabric_generation: 3,
            underlay_mtu: 1500,
            fabric_mtu: 1440,
        };
        let binding = RealmEncapsulationBinding {
            fabric_domain_id: Uuid::from_u128(100),
            realm_id: realm.id,
            provider_kind: FabricProviderKind::Vxlan,
            provider_segment_id: 101,
            binding_generation: 3,
        };
        directory
            .compile_fabric_plan(&local, &[local.clone(), remote], 1390, &binding)
            .expect("plan")
    }

    #[test]
    fn local_endpoint_allows_only_canonical_dhcp_bootstrap_before_ip_filter() {
        let root = std::env::temp_dir().join(format!("o3k-p11-dhcp-bootstrap-{}", Uuid::now_v7()));
        let plan = local_endpoint_plan();
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: false,
        });
        let command_for_assertion = Arc::clone(&command);
        let mut backend =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("backend");
        let mut realm = backend.realm_ownership(&plan);
        let endpoint = &plan.directory.entries[0];
        let tap = endpoint_tap_name(plan.realm_id, endpoint.endpoint_id);
        let fixed_ip = endpoint.fixed_ip.to_string();
        realm.endpoint_taps.insert(
            endpoint.endpoint_id,
            EndpointTapOwnership {
                endpoint_id: endpoint.endpoint_id,
                interface: tap.clone(),
                mac: endpoint_tap_mac(plan.realm_id, endpoint.endpoint_id),
            },
        );
        backend.state.realms.insert(plan.realm_id, realm);

        backend
            .ensure_anti_spoof(&plan)
            .expect("DHCP bootstrap anti-spoof rules");

        let table = format!("o3k-as-{:08x}", public_mark(plan.realm_id));
        let calls = command_for_assertion.calls.lock().expect("calls");
        let rules = calls
            .iter()
            .filter(|(program, _)| program == "nft")
            .map(|(_, args)| args.as_slice())
            .collect::<Vec<_>>();
        let dhcp_rule = vec![
            "add",
            "rule",
            "bridge",
            table.as_str(),
            "forward",
            "iifname",
            tap.as_str(),
            "ether",
            "saddr",
            endpoint.mac.as_str(),
            "ip",
            "saddr",
            "0.0.0.0",
            "udp",
            "sport",
            "68",
            "udp",
            "dport",
            "67",
            "accept",
            "comment",
            "\"o3k-p11-antispoof\"",
        ];
        assert!(rules.iter().any(|rule| {
            rule.iter()
                .map(String::as_str)
                .eq(dhcp_rule.iter().copied())
        }));
        assert!(rules.iter().any(|rule| {
            rule.windows(4)
                .any(|window| window == ["ip", "saddr", "!=", fixed_ip.as_str()])
                && rule.windows(2).any(|window| window == ["drop", "comment"])
        }));
        drop(calls);
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn local_dhcp_reply_is_narrowly_admitted_before_fail_closed_rule() {
        let root = std::env::temp_dir().join(format!("o3k-p11-dhcp-reply-{}", Uuid::now_v7()));
        let mut plan = plan_with_endpoint_host(Uuid::from_u128(11), "host-a");
        plan.dhcp = Some(FabricDhcpIntent {
            enabled: true,
            gateway: "10.40.1.1".parse().expect("gateway"),
        });
        let endpoint = &plan.directory.entries[0];
        let endpoint_ip = endpoint.fixed_ip.to_string();
        let endpoint_mac = endpoint.mac.clone();
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: false,
        });
        let command_for_assertion = Arc::clone(&command);
        let mut backend =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("backend");
        let mut realm = backend.realm_ownership(&plan);
        realm.vxlan = Some(VxlanOwnership {
            interface: "o3k-x-vxlan".to_owned(),
            bridge: "o3k-b-fabric".to_owned(),
            host_veth: "o3k-c-root".to_owned(),
            fabric_veth: "o3k-i-fabric".to_owned(),
            vni: plan.encapsulation.provider_segment_id,
            binding_generation: plan.encapsulation.binding_generation,
            local_transport_ip: plan.local_fabric_transport_ip,
            tenant_mtu: plan.tenant_mtu,
            flood_peers: BTreeSet::new(),
        });
        realm.endpoint_taps.insert(
            endpoint.endpoint_id,
            EndpointTapOwnership {
                endpoint_id: endpoint.endpoint_id,
                interface: endpoint_tap_name(plan.realm_id, endpoint.endpoint_id),
                mac: endpoint_tap_mac(plan.realm_id, endpoint.endpoint_id),
            },
        );
        backend.state.realms.insert(plan.realm_id, realm);

        backend
            .ensure_anti_spoof(&plan)
            .expect("install local DHCP response exception");

        let table = format!("o3k-as-{:08x}", public_mark(plan.realm_id));
        let calls = command_for_assertion.calls.lock().expect("calls");
        let rules = calls
            .iter()
            .filter(|(program, args)| {
                program == "nft"
                    && args.first().is_some_and(|arg| arg == "add")
                    && args.get(1).is_some_and(|arg| arg == "rule")
            })
            .map(|(_, args)| args)
            .collect::<Vec<_>>();
        let unicast_offer = vec![
            "add",
            "rule",
            "bridge",
            table.as_str(),
            "forward",
            "iifname",
            "o3k-c-root",
            "ether",
            "daddr",
            endpoint_mac.as_str(),
            "ip",
            "saddr",
            "10.40.1.1",
            "ip",
            "daddr",
            endpoint_ip.as_str(),
            "udp",
            "sport",
            "67",
            "udp",
            "dport",
            "68",
            "accept",
            "comment",
            "\"o3k-p11-antispoof\"",
        ];
        let broadcast_offer = vec![
            "add",
            "rule",
            "bridge",
            table.as_str(),
            "forward",
            "iifname",
            "o3k-c-root",
            "ether",
            "daddr",
            "ff:ff:ff:ff:ff:ff",
            "ip",
            "saddr",
            "10.40.1.1",
            "ip",
            "daddr",
            "255.255.255.255",
            "udp",
            "sport",
            "67",
            "udp",
            "dport",
            "68",
            "accept",
            "comment",
            "\"o3k-p11-antispoof\"",
        ];
        let fail_closed = vec![
            "add",
            "rule",
            "bridge",
            table.as_str(),
            "forward",
            "iifname",
            "o3k-c-root",
            "counter",
            "drop",
            "comment",
            "\"o3k-p11-antispoof\"",
        ];
        let unicast_index = rules
            .iter()
            .position(|args| {
                args.iter()
                    .map(String::as_str)
                    .eq(unicast_offer.iter().copied())
            })
            .expect("endpoint-scoped DHCP unicast offer rule");
        let broadcast_index = rules
            .iter()
            .position(|args| {
                args.iter()
                    .map(String::as_str)
                    .eq(broadcast_offer.iter().copied())
            })
            .expect("gateway-scoped DHCP broadcast offer rule");
        let fail_closed_index = rules
            .iter()
            .position(|args| {
                args.iter()
                    .map(String::as_str)
                    .eq(fail_closed.iter().copied())
            })
            .expect("final fail-closed rule");
        assert!(unicast_index < fail_closed_index);
        assert!(broadcast_index < fail_closed_index);
        drop(calls);
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn remote_endpoint_does_not_get_a_local_dhcp_reply_exception() {
        let root = std::env::temp_dir().join(format!("o3k-p11-dhcp-remote-{}", Uuid::now_v7()));
        let mut plan = plan();
        plan.dhcp = Some(FabricDhcpIntent {
            enabled: true,
            gateway: "10.40.1.1".parse().expect("gateway"),
        });
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: false,
        });
        let command_for_assertion = Arc::clone(&command);
        let mut backend =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("backend");
        let mut realm = backend.realm_ownership(&plan);
        realm.vxlan = Some(VxlanOwnership {
            interface: "o3k-x-vxlan".to_owned(),
            bridge: "o3k-b-fabric".to_owned(),
            host_veth: "o3k-c-root".to_owned(),
            fabric_veth: "o3k-i-fabric".to_owned(),
            vni: plan.encapsulation.provider_segment_id,
            binding_generation: plan.encapsulation.binding_generation,
            local_transport_ip: plan.local_fabric_transport_ip,
            tenant_mtu: plan.tenant_mtu,
            flood_peers: BTreeSet::new(),
        });
        backend.state.realms.insert(plan.realm_id, realm);

        backend
            .ensure_anti_spoof(&plan)
            .expect("install remote endpoint anti-spoof rules");

        let calls = command_for_assertion.calls.lock().expect("calls");
        assert!(!calls.iter().any(|(program, args)| {
            program == "nft"
                && args.windows(2).any(|window| window == ["sport", "67"])
                && args.windows(2).any(|window| window == ["dport", "68"])
                && args.iter().any(|arg| arg == "10.40.1.12")
        }));
        drop(calls);
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn disabled_fabric_dhcp_does_not_install_remote_offer_exceptions() {
        let root = std::env::temp_dir().join(format!("o3k-p11-dhcp-off-{}", Uuid::now_v7()));
        let mut plan = plan();
        plan.dhcp = Some(FabricDhcpIntent {
            enabled: false,
            gateway: "10.40.1.1".parse().expect("gateway"),
        });
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: false,
        });
        let command_for_assertion = Arc::clone(&command);
        let mut backend =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("backend");
        let mut realm = backend.realm_ownership(&plan);
        realm.vxlan = Some(VxlanOwnership {
            interface: "o3k-x-vxlan".to_owned(),
            bridge: "o3k-b-fabric".to_owned(),
            host_veth: "o3k-c-root".to_owned(),
            fabric_veth: "o3k-i-fabric".to_owned(),
            vni: plan.encapsulation.provider_segment_id,
            binding_generation: plan.encapsulation.binding_generation,
            local_transport_ip: plan.local_fabric_transport_ip,
            tenant_mtu: plan.tenant_mtu,
            flood_peers: BTreeSet::new(),
        });
        backend.state.realms.insert(plan.realm_id, realm);

        backend
            .ensure_anti_spoof(&plan)
            .expect("install disabled-DHCP anti-spoof rules");

        let calls = command_for_assertion.calls.lock().expect("calls");
        assert!(!calls.iter().any(|(program, args)| {
            program == "nft"
                && args.windows(2).any(|window| window == ["sport", "67"])
                && args.windows(2).any(|window| window == ["dport", "68"])
        }));
        drop(calls);
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn provider_refuses_foreign_fabric_namespace() {
        let root = std::env::temp_dir().join(format!("o3k-p11-linux-{}", Uuid::now_v7()));
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: true,
        });
        let mut provider =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("provider");
        assert!(matches!(
            provider.apply(&plan()),
            Err(FabricError::Backend(message)) if message.contains("foreign")
        ));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn endpoint_tap_wrong_live_mac_never_commits_even_when_mutations_succeed() {
        let root = std::env::temp_dir().join(format!("o3k-tap-wrong-mac-{}", Uuid::now_v7()));
        let plan = local_endpoint_plan();
        let command = Arc::new(EndpointTapCommand::new(&plan, false, false));
        let mut backend = endpoint_tap_backend(&root, &plan, command.clone());

        assert!(matches!(
            backend.ensure_endpoint_taps(&plan),
            Err(LinuxFabricError::ForeignState)
        ));
        let realm = backend.state.realms.get(&plan.realm_id).expect("realm");
        assert!(realm.endpoint_taps.is_empty());
        assert_eq!(realm.pending_endpoint_taps.len(), 1);
        assert!(
            fs::read_to_string(&backend.state_path)
                .expect("durable state")
                .contains("pending_endpoint_taps")
        );
        let calls = command.run_calls.lock().expect("mutation calls");
        assert!(
            calls
                .iter()
                .any(|call| call.first().is_some_and(|word| word == "tuntap"))
        );
        assert!(
            calls
                .iter()
                .any(|call| call.iter().any(|word| word == "address"))
        );
        assert!(
            calls
                .iter()
                .any(|call| call.iter().any(|word| word == "master"))
        );
        assert!(
            calls
                .iter()
                .any(|call| call.last().is_some_and(|word| word == "up"))
        );
        assert!(calls.iter().any(|call| call
            == &[
                "link",
                "del",
                "dev",
                endpoint_tap_name(plan.realm_id, plan.directory.entries[0].endpoint_id).as_str()
            ]));
        drop(calls);
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn departing_realm_remove_converges_live_tap_and_durable_ownership_together() {
        let root = std::env::temp_dir().join(format!("o3k-tap-remove-{}", Uuid::now_v7()));
        let plan = local_endpoint_plan();
        let command = Arc::new(EndpointTapCommand::new(&plan, true, true));
        let mut backend = endpoint_tap_backend(&root, &plan, command.clone());
        let tap = commit_test_tap(&mut backend, &plan);
        let second_endpoint = Uuid::from_u128(13);
        let second_tap = EndpointTapOwnership {
            endpoint_id: second_endpoint,
            interface: endpoint_tap_name(plan.realm_id, second_endpoint),
            mac: endpoint_tap_mac(plan.realm_id, second_endpoint),
        };
        backend
            .state
            .realms
            .get_mut(&plan.realm_id)
            .expect("realm ownership")
            .endpoint_taps
            .insert(second_endpoint, second_tap.clone());
        command.extra_taps.lock().expect("extra taps").insert(
            second_tap.interface.clone(),
            live_test_tap(plan.realm_id, second_endpoint, "o3k-b-00000000", 42),
        );
        store_state(&backend.state_path, &backend.state).expect("persist second TAP");

        backend.remove(&plan).expect("remove departed Realm");
        assert!(
            backend
                .observe_removed(&plan)
                .expect("observe full removal")
        );
        assert!(!backend.state.realms.contains_key(&plan.realm_id));
        assert!(!backend.plans.contains_key(&plan.realm_id));
        assert!(
            !backend
                .plans_path
                .join(format!("{}.json", plan.realm_id))
                .exists()
        );
        assert!(!backend.state.realms.values().any(|realm| {
            realm.endpoint_taps.contains_key(&tap.endpoint_id)
                || realm.pending_endpoint_taps.contains_key(&tap.endpoint_id)
        }));
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn departing_realm_remove_keeps_ownership_when_owned_tap_remains_live() {
        let root = std::env::temp_dir().join(format!("o3k-tap-remove-live-{}", Uuid::now_v7()));
        let plan = local_endpoint_plan();
        let command = Arc::new(EndpointTapCommand::new(&plan, true, true));
        *command.leave_tap_on_delete.lock().expect("delete behavior") = true;
        let mut backend = endpoint_tap_backend(&root, &plan, command.clone());
        let tap = commit_test_tap(&mut backend, &plan);

        assert!(matches!(
            backend.remove(&plan),
            Err(FabricError::Backend(_))
        ));
        assert!(backend.state.realms.contains_key(&plan.realm_id));
        assert_eq!(
            backend.state.realms[&plan.realm_id]
                .endpoint_taps
                .get(&tap.endpoint_id),
            Some(&tap),
            "live provider state must not outlast its ownership proof"
        );
        assert!(
            backend
                .plans_path
                .join(format!("{}.json", plan.realm_id))
                .exists()
        );
        assert!(!backend.observe_removed(&plan).expect("observe live tap"));
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn observe_removed_rejects_live_deterministic_tap_without_ownership_record() {
        let root = std::env::temp_dir().join(format!("o3k-tap-orphan-{}", Uuid::now_v7()));
        let plan = local_endpoint_plan();
        let command = Arc::new(EndpointTapCommand::new(&plan, true, true));
        let provider =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command.clone())
                .expect("provider");

        assert!(
            !provider.observe_removed(&plan).expect("observe removal"),
            "a live deterministic TAP must prevent Remove success even if ownership is absent"
        );
        assert!(command.run_calls.lock().expect("mutation calls").is_empty());
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn removing_one_of_two_local_endpoints_keeps_realm_and_other_tap() {
        let root = std::env::temp_dir().join(format!("o3k-tap-remove-one-{}", Uuid::now_v7()));
        let plan = local_endpoint_plan();
        let command = Arc::new(EndpointTapCommand::new(&plan, false, true));
        let mut backend = endpoint_tap_backend(&root, &plan, command.clone());
        let remaining = commit_test_tap(&mut backend, &plan);
        let removed_id = Uuid::from_u128(13);
        let removed = EndpointTapOwnership {
            endpoint_id: removed_id,
            interface: endpoint_tap_name(plan.realm_id, removed_id),
            mac: endpoint_tap_mac(plan.realm_id, removed_id),
        };
        backend
            .state
            .realms
            .get_mut(&plan.realm_id)
            .expect("realm ownership")
            .endpoint_taps
            .insert(removed_id, removed.clone());
        command.extra_taps.lock().expect("extra taps").insert(
            removed.interface.clone(),
            live_test_tap(plan.realm_id, removed_id, "o3k-b-00000000", 42),
        );
        store_state(&backend.state_path, &backend.state).expect("persist both endpoint TAPs");

        backend
            .ensure_endpoint_taps(&plan)
            .expect("withdraw only removed endpoint");
        let realm = backend
            .state
            .realms
            .get(&plan.realm_id)
            .expect("Realm remains");
        assert_eq!(realm.endpoint_taps.len(), 1);
        assert_eq!(
            realm.endpoint_taps.get(&remaining.endpoint_id),
            Some(&remaining)
        );
        assert!(!realm.endpoint_taps.contains_key(&removed_id));
        assert!(
            command
                .extra_taps
                .lock()
                .expect("extra taps")
                .get(&removed.interface)
                .is_none()
        );
        assert!(
            !command
                .run_calls
                .lock()
                .expect("mutation calls")
                .iter()
                .any(|call| call.as_slice() == ["link", "del", "dev", "o3k-b-00000000"])
        );
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn endpoint_withdrawal_keeps_ownership_until_tap_absence_is_observed() {
        let root = std::env::temp_dir().join(format!("o3k-tap-remove-pending-{}", Uuid::now_v7()));
        let plan = local_endpoint_plan();
        let command = Arc::new(EndpointTapCommand::new(&plan, false, true));
        *command.leave_tap_on_delete.lock().expect("delete behavior") = true;
        let mut backend = endpoint_tap_backend(&root, &plan, command.clone());
        let remaining = commit_test_tap(&mut backend, &plan);
        let removed_id = Uuid::from_u128(13);
        let removed = EndpointTapOwnership {
            endpoint_id: removed_id,
            interface: endpoint_tap_name(plan.realm_id, removed_id),
            mac: endpoint_tap_mac(plan.realm_id, removed_id),
        };
        backend
            .state
            .realms
            .get_mut(&plan.realm_id)
            .expect("realm ownership")
            .endpoint_taps
            .insert(removed_id, removed.clone());
        command.extra_taps.lock().expect("extra taps").insert(
            removed.interface.clone(),
            live_test_tap(plan.realm_id, removed_id, "o3k-b-00000000", 42),
        );
        store_state(&backend.state_path, &backend.state).expect("persist both endpoint TAPs");

        assert!(matches!(
            backend.ensure_endpoint_taps(&plan),
            Err(LinuxFabricError::CommandFailed)
        ));
        let realm = backend
            .state
            .realms
            .get(&plan.realm_id)
            .expect("Realm ownership is retained");
        assert_eq!(realm.endpoint_taps.get(&removed_id), Some(&removed));
        assert_eq!(
            realm.pending_endpoint_taps.get(&remaining.endpoint_id),
            Some(&remaining)
        );
        assert!(!realm.pending_endpoint_taps.contains_key(&removed_id));
        assert_eq!(
            realm.endpoint_taps.get(&remaining.endpoint_id),
            Some(&remaining)
        );
        assert!(
            command
                .extra_taps
                .lock()
                .expect("extra taps")
                .contains_key(&removed.interface)
        );
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn valid_endpoint_tap_creation_commits_only_after_live_attestation() {
        let root = std::env::temp_dir().join(format!("o3k-tap-valid-{}", Uuid::now_v7()));
        let plan = local_endpoint_plan();
        let command = Arc::new(EndpointTapCommand::new(&plan, false, true));
        let mut backend = endpoint_tap_backend(&root, &plan, command);

        backend
            .ensure_endpoint_taps(&plan)
            .expect("attested endpoint TAP creation");
        let realm = backend.state.realms.get(&plan.realm_id).expect("realm");
        assert_eq!(realm.endpoint_taps.len(), 1);
        assert!(realm.pending_endpoint_taps.is_empty());
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn existing_valid_endpoint_tap_is_reused_without_kernel_mutation() {
        let root = std::env::temp_dir().join(format!("o3k-tap-reuse-{}", Uuid::now_v7()));
        let plan = local_endpoint_plan();
        let command = Arc::new(EndpointTapCommand::new(&plan, true, true));
        let mut backend = endpoint_tap_backend(&root, &plan, command.clone());
        let entry = &plan.directory.entries[0];
        let tap = EndpointTapOwnership {
            endpoint_id: entry.endpoint_id,
            interface: endpoint_tap_name(plan.realm_id, entry.endpoint_id),
            mac: endpoint_tap_mac(plan.realm_id, entry.endpoint_id),
        };
        backend
            .state
            .realms
            .get_mut(&plan.realm_id)
            .expect("realm")
            .endpoint_taps
            .insert(entry.endpoint_id, tap);
        store_state(&backend.state_path, &backend.state).expect("committed TAP state");

        backend
            .ensure_endpoint_taps(&plan)
            .expect("reuse exact existing TAP");
        assert!(command.run_calls.lock().expect("mutation calls").is_empty());
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn pending_endpoint_tap_recovery_attests_reuses_or_safely_recreates() {
        let plan = local_endpoint_plan();
        let entry = &plan.directory.entries[0];
        let tap = EndpointTapOwnership {
            endpoint_id: entry.endpoint_id,
            interface: endpoint_tap_name(plan.realm_id, entry.endpoint_id),
            mac: endpoint_tap_mac(plan.realm_id, entry.endpoint_id),
        };

        let root = std::env::temp_dir().join(format!("o3k-tap-pending-live-{}", Uuid::now_v7()));
        let command = Arc::new(EndpointTapCommand::new(&plan, true, true));
        let mut backend = endpoint_tap_backend(&root, &plan, command.clone());
        backend
            .state
            .realms
            .get_mut(&plan.realm_id)
            .expect("realm")
            .pending_endpoint_taps
            .insert(entry.endpoint_id, tap.clone());
        store_state(&backend.state_path, &backend.state).expect("pending state");
        backend
            .ensure_endpoint_taps(&plan)
            .expect("recover valid pending TAP");
        let realm = backend.state.realms.get(&plan.realm_id).expect("realm");
        assert!(realm.pending_endpoint_taps.is_empty());
        assert_eq!(realm.endpoint_taps.get(&entry.endpoint_id), Some(&tap));
        assert!(command.run_calls.lock().expect("mutation calls").is_empty());
        fs::remove_dir_all(root).expect("remove fixture");

        let root = std::env::temp_dir().join(format!("o3k-tap-pending-absent-{}", Uuid::now_v7()));
        let command = Arc::new(EndpointTapCommand::new(&plan, false, true));
        let mut backend = endpoint_tap_backend(&root, &plan, command);
        backend
            .state
            .realms
            .get_mut(&plan.realm_id)
            .expect("realm")
            .pending_endpoint_taps
            .insert(entry.endpoint_id, tap);
        store_state(&backend.state_path, &backend.state).expect("pending state");
        backend
            .ensure_endpoint_taps(&plan)
            .expect("recreate absent pending TAP");
        let realm = backend.state.realms.get(&plan.realm_id).expect("realm");
        assert!(realm.pending_endpoint_taps.is_empty());
        assert!(realm.endpoint_taps.contains_key(&entry.endpoint_id));
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn absent_committed_tap_is_demoted_before_recreation() {
        let root =
            std::env::temp_dir().join(format!("o3k-tap-absent-committed-{}", Uuid::now_v7()));
        let plan = local_endpoint_plan();
        let entry = &plan.directory.entries[0];
        let command = Arc::new(EndpointTapCommand::new(&plan, false, false));
        let mut backend = endpoint_tap_backend(&root, &plan, command);
        let tap = EndpointTapOwnership {
            endpoint_id: entry.endpoint_id,
            interface: endpoint_tap_name(plan.realm_id, entry.endpoint_id),
            mac: endpoint_tap_mac(plan.realm_id, entry.endpoint_id),
        };
        backend
            .state
            .realms
            .get_mut(&plan.realm_id)
            .expect("realm")
            .endpoint_taps
            .insert(entry.endpoint_id, tap);
        store_state(&backend.state_path, &backend.state).expect("committed state");

        assert!(matches!(
            backend.ensure_endpoint_taps(&plan),
            Err(LinuxFabricError::ForeignState)
        ));
        let realm = backend.state.realms.get(&plan.realm_id).expect("realm");
        assert!(!realm.endpoint_taps.contains_key(&entry.endpoint_id));
        assert!(realm.pending_endpoint_taps.contains_key(&entry.endpoint_id));
        assert!(
            fs::read_to_string(&backend.state_path)
                .expect("durable state")
                .contains("pending_endpoint_taps")
        );
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn existing_mismatched_endpoint_taps_fail_closed_without_kernel_mutation() {
        let plan = local_endpoint_plan();
        let entry = &plan.directory.entries[0];
        for variant in [
            "wrong-mac",
            "wrong-bridge",
            "tun",
            "veth",
            "missing-subtype",
            "multiple",
        ] {
            let root = std::env::temp_dir().join(format!("o3k-tap-foreign-{}", Uuid::now_v7()));
            let command = Arc::new(EndpointTapCommand::new(&plan, true, true));
            let mut backend = endpoint_tap_backend(&root, &plan, command.clone());
            let tap = EndpointTapOwnership {
                endpoint_id: entry.endpoint_id,
                interface: endpoint_tap_name(plan.realm_id, entry.endpoint_id),
                mac: endpoint_tap_mac(plan.realm_id, entry.endpoint_id),
            };
            backend
                .state
                .realms
                .get_mut(&plan.realm_id)
                .expect("realm")
                .endpoint_taps
                .insert(entry.endpoint_id, tap);
            store_state(&backend.state_path, &backend.state).expect("committed TAP state");

            if variant == "multiple" {
                command
                    .extra_links
                    .lock()
                    .expect("extra links")
                    .push(json!({
                        "ifname": "unexpected", "ifindex": 42,
                        "address": "02:00:00:00:00:01",
                        "linkinfo": {"info_kind":"tun", "info_data":{"type":"tap"}}
                    }));
            } else {
                let mut live = command.tap.lock().expect("tap");
                let tap = live.as_mut().expect("initial TAP");
                match variant {
                    "wrong-mac" => tap["address"] = json!("02:aa:bb:cc:dd:ee"),
                    "wrong-bridge" => tap["master"] = json!("o3k-b-ffffffff"),
                    "tun" => tap["linkinfo"]["info_data"]["type"] = json!("tun"),
                    "veth" => tap["linkinfo"]["info_kind"] = json!("veth"),
                    "missing-subtype" => tap["linkinfo"]["info_data"] = json!({}),
                    _ => unreachable!(),
                }
            }

            assert!(
                matches!(
                    backend.ensure_endpoint_taps(&plan),
                    Err(LinuxFabricError::ForeignState)
                ),
                "{variant}"
            );
            assert!(
                command.run_calls.lock().expect("mutation calls").is_empty(),
                "{variant}"
            );
            let realm = backend.state.realms.get(&plan.realm_id).expect("realm");
            assert!(
                !realm.endpoint_taps.contains_key(&entry.endpoint_id),
                "{variant}"
            );
            assert!(
                realm.pending_endpoint_taps.contains_key(&entry.endpoint_id),
                "{variant}"
            );
            fs::remove_dir_all(root).expect("remove fixture");
        }
    }

    #[test]
    fn provider_committed_tap_is_accepted_by_the_compute_attachment_resolver() {
        let root = std::env::temp_dir().join(format!("o3k-tap-cross-boundary-{}", Uuid::now_v7()));
        let plan = local_endpoint_plan();
        let entry = &plan.directory.entries[0];
        let command = Arc::new(EndpointTapCommand::new(&plan, false, true));
        let mut backend = endpoint_tap_backend(&root, &plan, command.clone());
        backend.ensure_endpoint_taps(&plan).expect("provider TAP");

        backend.state.fabric = Some(FabricOwnership {
            namespace: "o3k-fabric".to_owned(),
            interface: "o3k-wg".to_owned(),
            private_key_path: root.join("wireguard-private.key").display().to_string(),
            fabric_transport_ip: plan.local_fabric_transport_ip,
            fabric_generation: plan.local_fabric_generation,
            fabric_mtu: plan.local_fabric_mtu,
            ingress_owner_token: "owned".to_owned(),
            ingress_auth_fingerprint: String::new(),
            ingress_vni_fingerprint: String::new(),
            managed_peers: Default::default(),
        });
        let realm = backend.state.realms.get_mut(&plan.realm_id).expect("realm");
        realm.vxlan = Some(VxlanOwnership {
            interface: "o3k-x-test".to_owned(),
            bridge: "o3k-c-test".to_owned(),
            host_veth: "o3k-v-test".to_owned(),
            fabric_veth: "o3k-i-test".to_owned(),
            vni: plan.encapsulation.provider_segment_id,
            binding_generation: plan.encapsulation.binding_generation,
            local_transport_ip: plan.local_fabric_transport_ip,
            tenant_mtu: plan.tenant_mtu,
            flood_peers: Default::default(),
        });
        store_state(&backend.state_path, &backend.state).expect("provider state");
        store_plan(
            &root.join("plans").join(format!("{}.json", plan.realm_id)),
            &plan,
        )
        .expect("current plan");

        let resolver = LinuxFabricAttachmentResolver::with_command(
            root.clone(),
            plan.local_host.clone(),
            command,
        )
        .expect("resolver");
        let evidence = resolver
            .resolve(entry.endpoint_id, &entry.mac, &plan.local_host)
            .expect("same provider TAP attests across boundary");
        assert_eq!(
            evidence.tap_mac,
            endpoint_tap_mac(plan.realm_id, entry.endpoint_id)
        );
        assert_eq!(evidence.guest_mac, entry.mac);
        assert_ne!(evidence.tap_mac, evidence.guest_mac);
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    #[ignore = "requires CAP_NET_ADMIN; creates one uniquely named disposable bridge and TAP"]
    fn real_host_provider_tap_microgate() {
        let root = std::env::temp_dir().join(format!("o3k-tap-microgate-{}", Uuid::now_v7()));
        let mut plan = plan_with_realm(Uuid::now_v7());
        plan.directory.entries[0].selected_host = plan.local_host.clone();
        let command: Arc<dyn LinuxFabricCommand> = Arc::new(SystemLinuxFabricCommand::new());
        let mut backend =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command.clone())
                .expect("provider backend");
        let mut realm = backend.realm_ownership(&plan);
        let bridge = realm.bridge.clone();
        let endpoint = &plan.directory.entries[0];
        let tap = EndpointTapOwnership {
            endpoint_id: endpoint.endpoint_id,
            interface: endpoint_tap_name(plan.realm_id, endpoint.endpoint_id),
            mac: endpoint_tap_mac(plan.realm_id, endpoint.endpoint_id),
        };
        let (exists, _) = command
            .output("ip", &["-j", "-d", "link", "show", "dev", &bridge])
            .expect("observe candidate bridge name");
        assert!(!exists, "refusing to adopt pre-existing bridge {bridge}");
        assert!(
            command
                .run("ip", &["link", "add", &bridge, "type", "bridge"])
                .expect("create disposable bridge")
        );
        assert!(
            command
                .run("ip", &["link", "set", "dev", &bridge, "up"])
                .expect("bring disposable bridge up")
        );

        realm
            .pending_endpoint_taps
            .insert(endpoint.endpoint_id, tap.clone());
        backend.state.realms.insert(plan.realm_id, realm);
        store_state(&backend.state_path, &backend.state).expect("persist provider fixture");
        store_plan(
            &root.join("plans").join(format!("{}.json", plan.realm_id)),
            &plan,
        )
        .expect("persist current plan");

        let provider_result = backend.ensure_endpoint_taps(&plan);
        assert!(
            provider_result.is_ok(),
            "provider TAP realization: {provider_result:?}"
        );
        let committed = backend
            .state
            .realms
            .get(&plan.realm_id)
            .expect("realm ownership")
            .endpoint_taps
            .get(&endpoint.endpoint_id)
            .expect("committed provider TAP");
        assert_eq!(committed, &tap);

        let (exists, observed_json) = command
            .output("ip", &["-j", "-d", "link", "show", "dev", &tap.interface])
            .expect("independent TAP observation");
        assert!(exists, "provider TAP missing from kernel");
        eprintln!("real host TAP observation: {observed_json}");
        let observed: Value = serde_json::from_str(&observed_json).expect("iproute2 JSON");
        let link = observed
            .as_array()
            .and_then(|links| (links.len() == 1).then(|| &links[0]))
            .expect("exactly one TAP link");
        assert_eq!(link["ifname"].as_str(), Some(tap.interface.as_str()));
        assert_eq!(link["linkinfo"]["info_kind"].as_str(), Some("tun"));
        assert_eq!(link["linkinfo"]["info_data"]["type"].as_str(), Some("tap"));
        assert_eq!(
            link["address"].as_str().map(str::to_ascii_lowercase),
            Some(tap.mac.clone())
        );
        assert_eq!(link["master"].as_str(), Some(bridge.as_str()));

        backend.state.fabric = Some(FabricOwnership {
            namespace: "o3k-fabric".to_owned(),
            interface: "o3k-wg".to_owned(),
            private_key_path: root
                .join("fabric-provider/wireguard-private.key")
                .display()
                .to_string(),
            fabric_transport_ip: plan.local_fabric_transport_ip,
            fabric_generation: plan.local_fabric_generation,
            fabric_mtu: plan.local_fabric_mtu,
            ingress_owner_token: "microgate-owned".to_owned(),
            ingress_auth_fingerprint: String::new(),
            ingress_vni_fingerprint: String::new(),
            managed_peers: Default::default(),
        });
        backend
            .state
            .realms
            .get_mut(&plan.realm_id)
            .expect("realm ownership")
            .vxlan = Some(VxlanOwnership {
            interface: "o3k-x-micro".to_owned(),
            bridge: "o3k-c-micro".to_owned(),
            host_veth: "o3k-v-micro".to_owned(),
            fabric_veth: "o3k-i-micro".to_owned(),
            vni: plan.encapsulation.provider_segment_id,
            binding_generation: plan.encapsulation.binding_generation,
            local_transport_ip: plan.local_fabric_transport_ip,
            tenant_mtu: plan.tenant_mtu,
            flood_peers: Default::default(),
        });
        store_state(&backend.state_path, &backend.state).expect("persist committed state");
        let resolver = LinuxFabricAttachmentResolver::open(&root, plan.local_host.clone())
            .expect("production read-only resolver");
        let evidence = resolver
            .resolve(endpoint.endpoint_id, &endpoint.mac, &plan.local_host)
            .expect("production resolver accepts provider-owned live TAP");
        assert_eq!(evidence.tap_mac, tap.mac);
        assert_eq!(evidence.guest_mac, endpoint.mac);
        assert_ne!(evidence.tap_mac, evidence.guest_mac);

        backend
            .remove_endpoint_tap(&tap, &bridge)
            .expect("ownership-safe test TAP cleanup");
        assert!(
            command
                .run("ip", &["link", "del", "dev", &bridge])
                .expect("remove disposable bridge")
        );
        fs::remove_dir_all(root).expect("remove microgate provider state");
    }

    #[test]
    fn provider_records_key_path_but_never_plan_key_material() {
        let root = std::env::temp_dir().join(format!("o3k-p11-linux-{}", Uuid::now_v7()));
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: false,
        });
        let command_for_assertion = Arc::clone(&command);
        let mut provider =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("provider");
        provider.apply(&plan()).expect("apply");
        let state = fs::read_to_string(root.join("ownership.json")).expect("state");
        let serialized =
            fs::read_to_string(root.join("plans").join(format!("{}.json", plan().realm_id)))
                .expect("plan");
        assert!(!state.contains(&"A".repeat(43)));
        assert!(!serialized.contains(&"A".repeat(43)));
        assert!(state.contains("wireguard-private.key"));
        assert_eq!(
            fs::metadata(root.join("wireguard-private.key"))
                .expect("key")
                .permissions()
                .mode()
                & 0o077,
            0
        );
        let calls = command_for_assertion.calls.lock().expect("calls");
        assert!(
            calls
                .iter()
                .any(|(program, args)| program == "wg" && args == &["genkey"])
        );
        let interface = vxlan_name(plan().realm_id);
        assert!(calls.iter().any(|(program, args)| {
            program == "ip"
                && args
                    .windows(6)
                    .any(|window| window == ["type", "vxlan", "id", "101", "dstport", "4789"])
                && args.iter().any(|arg| arg == &interface)
        }));
        assert!(calls.iter().any(|(program, args)| {
            program == "ip"
                && args
                    .windows(2)
                    .any(|window| window == ["allowed-ips", "198.18.0.2/32"])
        }));
        assert!(!calls.iter().any(|(_, args)| {
            args.windows(2)
                .any(|window| window == ["allowed-ips", "10.40.1.12/32"])
        }));
        let vxlan = provider
            .state
            .realms
            .get(&plan().realm_id)
            .and_then(|realm| realm.vxlan.as_ref())
            .expect("vxlan ownership");
        assert_eq!(vxlan.vni, 101);
        assert_eq!(
            vxlan.flood_peers,
            BTreeSet::from([Ipv4Addr::new(198, 18, 0, 2)])
        );
        assert!(calls.iter().any(|(program, args)| {
            program == "ip"
                && args.contains(&"fdb".to_owned())
                && args.contains(&"append".to_owned())
                && args.contains(&"00:00:00:00:00:00".to_owned())
                && args.contains(&"198.18.0.2".to_owned())
        }));
        let ingress_batch = calls
            .iter()
            .find_map(|(program, args)| {
                (program == "ip" && args.windows(2).any(|window| window == ["nft", "-f"]))
                    .then(|| args.last().expect("nft batch"))
            })
            .expect("atomic nftables reconciliation batch");
        assert!(ingress_batch.contains("add table netdev o3k-fabric-auth"));
        assert!(ingress_batch.contains("policy drop"));
        assert!(ingress_batch.contains("@th,96,24 101 ip saddr 198.18.0.2"));
        assert!(ingress_batch.contains("counter drop comment \"o3k-fabric-auth\""));
        assert!(ingress_batch.contains("add table bridge o3k-fabric-vni-auth"));
        assert!(ingress_batch.contains("counter drop comment \"o3k-fabric-vni-auth\""));
        assert_eq!(
            calls
                .iter()
                .filter(|(program, args)| {
                    program == "ip" && args.windows(2).any(|window| window == ["nft", "-f"])
                })
                .count(),
            1,
            "both admission tables must change in a single kernel transaction"
        );
        assert!(!calls.iter().any(|(program, args)| {
            program == "ip"
                && args
                    .windows(4)
                    .any(|window| window == ["add", "rule", "netdev", "o3k-fabric-auth"])
                && args.contains(&"vxlan".to_owned())
                && args.contains(&"vni".to_owned())
        }));
        assert!(ingress_batch.contains("add table bridge o3k-fabric-vni-auth"));
        assert!(ingress_batch.contains("counter drop comment \"o3k-fabric-vni-auth\""));
        assert!(calls.iter().any(|(program, args)| {
            program == "ip" && args.contains(&vxlan_name(plan().realm_id))
        }));
        assert!(calls.iter().any(|(program, args)| {
            program == "ip" && args.windows(2).any(|window| window == ["mtu", "1390"])
        }));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn provider_reconciles_bounded_her_entries() {
        let root = std::env::temp_dir().join(format!("o3k-p11-linux-{}", Uuid::now_v7()));
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: false,
        });
        let command_for_assertion = Arc::clone(&command);
        let mut provider =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("provider");
        provider.apply(&plan()).expect("apply");
        let calls = command_for_assertion.calls.lock().expect("calls");
        let bridge_calls: Vec<_> = calls
            .iter()
            .filter(|(prog, args)| {
                prog == "ip"
                    && args.contains(&"fdb".to_owned())
                    && args.contains(&"append".to_owned())
                    && args.contains(&"00:00:00:00:00:00".to_owned())
            })
            .collect();
        assert!(!bridge_calls.is_empty(), "no bridge fdb calls found");
        assert!(bridge_calls.iter().all(|(_, args)| {
            !args.contains(&"static".to_owned()) && !args.contains(&"permanent".to_owned())
        }));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn provider_realizes_realm_scoped_policy_with_owned_marker() {
        let root = std::env::temp_dir().join(format!("o3k-p11-linux-{}", Uuid::now_v7()));
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: false,
        });
        let command_for_assertion = Arc::clone(&command);
        let mut provider =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("provider");
        let current = plan()
            .with_policy_snapshot(
                7,
                vec![PolicyIntent {
                    id: Uuid::from_u128(13),
                    endpoint_id: Uuid::from_u128(12),
                    direction: PolicyDirection::Ingress,
                    protocol: NetworkProtocol::Tcp,
                    ports: Some(PortRange {
                        start: 443,
                        end: 443,
                    }),
                    source: Some(
                        Ipv4Prefix::new("192.0.2.0".parse().expect("ip"), 24).expect("prefix"),
                    ),
                    destination: None,
                    action: PolicyAction::Deny,
                }],
            )
            .expect("policy plan");
        provider.apply(&current).expect("apply");
        let table = policy_table_name(current.realm_id);
        let calls = command_for_assertion.calls.lock().expect("calls");
        assert!(calls.iter().any(|(program, args)| {
            program == "ip"
                && args
                    .windows(5)
                    .any(|window| window == ["nft", "add", "table", "ip", table.as_str()])
        }));
        assert!(calls.iter().any(|(program, args)| {
            program == "ip"
                && args.iter().any(|arg| arg == "drop")
                && args.iter().any(|arg| arg == "443-443")
                && args.iter().any(|arg| arg.contains("o3k-p11-policy:0"))
        }));
        let ownership = provider.state.realms.get(&current.realm_id).expect("realm");
        assert_eq!(ownership.policy_generation, 7);
        assert!(!ownership.policy_fingerprint.is_empty());
        drop(calls);
        provider.remove(&current).expect("remove");
        assert!(provider.observe_removed(&current).expect("removed"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn provider_observation_extracts_exact_owned_fingerprint() {
        assert_eq!(
            extract_policy_fingerprint(
                "table ip o3k-policy { comment \"o3k-p11-policy:sha256:f1\"; }"
            )
            .expect("marker"),
            "sha256:f1"
        );
        assert!(matches!(
            extract_policy_fingerprint("table ip o3k-policy { }"),
            Err(LinuxFabricError::ForeignState)
        ));
    }

    #[test]
    fn provider_rejects_invalid_policy_before_host_mutation() {
        let root = std::env::temp_dir().join(format!("o3k-p11-linux-{}", Uuid::now_v7()));
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: false,
        });
        let command_for_assertion = Arc::clone(&command);
        let mut provider =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("provider");
        let invalid = plan()
            .with_policy_snapshot(
                7,
                vec![PolicyIntent {
                    id: Uuid::from_u128(14),
                    endpoint_id: Uuid::from_u128(12),
                    direction: PolicyDirection::Ingress,
                    protocol: NetworkProtocol::Tcp,
                    ports: Some(PortRange {
                        start: 8443,
                        end: 443,
                    }),
                    source: None,
                    destination: None,
                    action: PolicyAction::Allow,
                }],
            )
            .expect("policy snapshot");
        assert!(matches!(
            provider.apply(&invalid),
            Err(FabricError::Backend(message)) if message.contains("conflicts")
        ));
        assert!(
            command_for_assertion
                .calls
                .lock()
                .expect("calls")
                .is_empty()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn provider_realizes_realm_scoped_public_binding_without_bare_ip_nat() {
        let root = std::env::temp_dir().join(format!("o3k-p11-linux-{}", Uuid::now_v7()));
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: false,
        });
        let command_for_assertion = Arc::clone(&command);
        let mut provider = LinuxFabricBackend::with_command(
            LinuxFabricConfig::for_root(&root).with_public_uplink("eth-public"),
            command,
        )
        .expect("provider");
        let current = plan()
            .with_public_snapshot(vec![PublicAddressBindingIntent {
                id: Uuid::from_u128(15),
                project_id: "project-a".to_owned(),
                public_address: "203.0.113.10".parse().expect("ip"),
                endpoint_id: Uuid::from_u128(12),
                generation: 4,
            }])
            .expect("public plan");
        provider.apply(&current).expect("apply");
        let calls = command_for_assertion.calls.lock().expect("calls");
        assert!(calls.iter().any(|(program, args)| {
            program == "ip"
                && args.iter().any(|arg| arg == "dnat")
                && args.iter().any(|arg| arg == "10.40.1.12")
        }));
        assert!(calls.iter().any(|(program, args)| {
            program == "ip"
                && args.iter().any(|arg| arg == "snat")
                && args.iter().any(|arg| arg == "203.0.113.10")
        }));
        assert!(calls.iter().any(|(program, args)| {
            program == "nft"
                && args.iter().any(|arg| arg == "meta")
                && args.iter().any(|arg| arg == "mark")
        }));
        let ownership = provider.state.realms.get(&current.realm_id).expect("realm");
        assert_eq!(
            ownership.public_addresses,
            vec!["203.0.113.10".parse::<Ipv4Addr>().expect("ip")]
        );
        drop(calls);
        provider.remove(&current).expect("remove");
        assert!(provider.observe_removed(&current).expect("removed"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn provider_fences_generation_changes_and_retains_host_key() {
        let root = std::env::temp_dir().join(format!("o3k-p11-linux-{}", Uuid::now_v7()));
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: false,
        });
        let mut provider =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("provider");
        let current = plan();
        provider.apply(&current).expect("apply");
        let mut changed = current.clone();
        changed.local_fabric_generation += 1;
        assert!(matches!(
            provider.apply(&changed),
            Err(FabricError::Backend(message)) if message.contains("conflicts")
        ));
        provider.remove(&current).expect("remove");
        assert!(provider.observe_removed(&current).expect("removed"));
        // The private key is provisioned host identity material and must
        // survive fabric removal.
        assert!(root.join("wireguard-private.key").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn provider_adopts_preprovisioned_host_key() {
        let root = std::env::temp_dir().join(format!("o3k-p11-linux-{}", Uuid::now_v7()));
        fs::create_dir_all(&root).expect("root");
        let key_path = root.join("wireguard-private.key");
        let provisioned = format!("{}\n", "C".repeat(43) + "=");
        fs::write(&key_path, &provisioned).expect("key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("mode");
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: false,
        });
        let command_for_assertion = Arc::clone(&command);
        let mut provider =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("provider");
        provider.apply(&plan()).expect("apply");
        assert_eq!(fs::read_to_string(&key_path).expect("key"), provisioned);
        let calls = command_for_assertion.calls.lock().expect("calls");
        assert!(
            !calls
                .iter()
                .any(|(program, args)| program == "wg" && args == &["genkey"])
        );
        let key_path_argument = key_path.to_str().expect("path").to_owned();
        assert!(calls.iter().any(|(program, args)| {
            program == "ip"
                && args
                    .windows(2)
                    .any(|window| window == ["private-key", key_path_argument.as_str()])
        }));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn provider_rejects_invalid_preprovisioned_host_key() {
        let root = std::env::temp_dir().join(format!("o3k-p11-linux-{}", Uuid::now_v7()));
        fs::create_dir_all(&root).expect("root");
        let key_path = root.join("wireguard-private.key");
        fs::write(&key_path, "not-a-wireguard-key\n").expect("key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("mode");
        let command = Arc::new(FakeCommand {
            calls: Mutex::new(Vec::new()),
            namespace_exists: false,
        });
        let mut provider =
            LinuxFabricBackend::with_command(LinuxFabricConfig::for_root(&root), command)
                .expect("provider");
        assert!(matches!(
            provider.apply(&plan()),
            Err(FabricError::Backend(message)) if message.contains("foreign")
        ));
        // Operator-provisioned material is never overwritten.
        assert_eq!(
            fs::read_to_string(&key_path).expect("key"),
            "not-a-wireguard-key\n"
        );
        let _ = fs::remove_dir_all(root);
    }
}
