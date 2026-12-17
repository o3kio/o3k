use super::HOST_NETWORK_COMMAND_LIMITS;
use o3k_host_command::{CommandLimits, run};
use std::{io, process::Command};

pub(crate) trait LinuxGatewayCommand: Send + Sync {
    fn output(&self, program: &str, args: &[&str]) -> io::Result<(bool, String)>;
    fn run(&self, program: &str, args: &[&str]) -> io::Result<bool>;
    fn supports_gateway_marker(&self) -> bool {
        false
    }
    fn gateway_marker(&self, namespace: &str, table: &str) -> io::Result<Option<String>> {
        let _ = (namespace, table);
        Ok(None)
    }
}

pub(crate) struct SystemLinuxGatewayCommand {
    limits: CommandLimits,
}

impl SystemLinuxGatewayCommand {
    pub(crate) fn new() -> Self {
        Self {
            limits: HOST_NETWORK_COMMAND_LIMITS,
        }
    }
}

impl LinuxGatewayCommand for SystemLinuxGatewayCommand {
    fn output(&self, program: &str, args: &[&str]) -> io::Result<(bool, String)> {
        let output = run(Command::new(program).args(args), self.limits).map_err(io::Error::from)?;
        Ok((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        ))
    }

    fn run(&self, program: &str, args: &[&str]) -> io::Result<bool> {
        let output = run(Command::new(program).args(args), self.limits).map_err(io::Error::from)?;
        Ok(output.status.success())
    }

    fn gateway_marker(&self, namespace: &str, table: &str) -> io::Result<Option<String>> {
        let output = run(
            Command::new("ip").args([
                "netns", "exec", namespace, "nft", "list", "table", "ip", table,
            ]),
            self.limits,
        )
        .map_err(io::Error::from)?;
        if !output.status.success() {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(text
            .split("comment ")
            .nth(1)
            .and_then(|value| value.split('"').nth(1))
            .map(ToOwned::to_owned))
    }

    fn supports_gateway_marker(&self) -> bool {
        true
    }
}
