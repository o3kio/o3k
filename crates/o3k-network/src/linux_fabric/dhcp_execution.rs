//! Linux command boundary for Fabric DHCP bridge-address ownership.

use super::HOST_NETWORK_COMMAND_LIMITS;
use o3k_host_command::{CommandLimits, run};
use serde::Deserialize;
use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug, Clone, Copy)]
pub(crate) enum GatewayAddressAction {
    Add,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DhcpExecutionError {
    Command,
    Observation,
}

#[derive(Debug, Deserialize)]
struct LinkAddressObservation {
    ifname: String,
    addr_info: Vec<AddressInfoObservation>,
}

#[derive(Debug, Deserialize)]
struct LinkIdentityObservation {
    ifname: String,
}

#[derive(Debug, Deserialize)]
struct AddressInfoObservation {
    local: Ipv4Addr,
    prefixlen: u8,
}

pub(crate) struct DhcpNetworkExecutor {
    ip_binary: PathBuf,
    limits: CommandLimits,
}

impl DhcpNetworkExecutor {
    pub(crate) fn new(ip_binary: impl AsRef<Path>) -> Self {
        Self {
            ip_binary: ip_binary.as_ref().to_owned(),
            limits: HOST_NETWORK_COMMAND_LIMITS,
        }
    }

    pub(crate) fn observe_ipv4(
        &self,
        interface: &str,
    ) -> Result<Vec<(Ipv4Addr, u8)>, DhcpExecutionError> {
        // `ip -j -4 addr` emits [] for a link without IPv4 state, so verify
        // the link independently before interpreting that as an empty list.
        let link_output = run(
            Command::new(&self.ip_binary).args(["-j", "link", "show", "dev", interface]),
            self.limits,
        )
        .map_err(|_| DhcpExecutionError::Command)?;
        if !link_output.status.success() {
            return Err(DhcpExecutionError::Command);
        }
        let links: Vec<LinkIdentityObservation> = serde_json::from_slice(&link_output.stdout)
            .map_err(|_| DhcpExecutionError::Observation)?;
        if links.len() != 1 || links[0].ifname != interface {
            return Err(DhcpExecutionError::Observation);
        }

        let output = run(
            Command::new(&self.ip_binary).args(["-j", "-4", "addr", "show", "dev", interface]),
            self.limits,
        )
        .map_err(|_| DhcpExecutionError::Command)?;
        if !output.status.success() {
            return Err(DhcpExecutionError::Command);
        }
        let links: Vec<LinkAddressObservation> =
            serde_json::from_slice(&output.stdout).map_err(|_| DhcpExecutionError::Observation)?;
        if links.is_empty() {
            return Ok(Vec::new());
        }
        if links.len() != 1 || links[0].ifname != interface {
            return Err(DhcpExecutionError::Observation);
        }
        Ok(links[0]
            .addr_info
            .iter()
            .map(|address| (address.local, address.prefixlen))
            .collect())
    }

    pub(crate) fn mutate_gateway_address(
        &self,
        action: GatewayAddressAction,
        interface: &str,
        address: Ipv4Addr,
        prefix_len: u8,
    ) -> Result<(), DhcpExecutionError> {
        let verb = match action {
            GatewayAddressAction::Add => "add",
            GatewayAddressAction::Delete => "del",
        };
        let address = format!("{address}/{prefix_len}");
        let output = run(
            Command::new(&self.ip_binary).args(["addr", verb, &address, "dev", interface]),
            self.limits,
        )
        .map_err(|_| DhcpExecutionError::Command)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(DhcpExecutionError::Command)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux_fabric::test_support::TempFakeBinary;

    #[test]
    fn unexpected_ip_output_maps_to_typed_observation_error() {
        let fake_ip = TempFakeBinary::new("ip", "#!/bin/sh\nprintf '{not-json'\n");
        let executor = DhcpNetworkExecutor::new(fake_ip.path());
        assert_eq!(
            executor.observe_ipv4("o3k-br0"),
            Err(DhcpExecutionError::Observation)
        );

        let wrong_shape = TempFakeBinary::new(
            "ip",
            "#!/bin/sh\ncase \"$*\" in\n  *-4*) printf '[{\"ifname\":\"o3k-br0\",\"addr_info\":[{\"local\":\"not-an-ip\",\"prefixlen\":24}]}]' ;;\n  *) printf '[{\"ifname\":\"o3k-br0\"}]' ;;\nesac\n",
        );
        let executor = DhcpNetworkExecutor::new(wrong_shape.path());
        assert_eq!(
            executor.observe_ipv4("o3k-br0"),
            Err(DhcpExecutionError::Observation)
        );
    }
}
