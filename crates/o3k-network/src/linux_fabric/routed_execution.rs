use super::HOST_NETWORK_COMMAND_LIMITS;
use o3k_host_command::{CommandLimits, run};
use std::{io, process::Command};

pub(crate) trait RoutedCommand: Send + Sync {
    fn output(&self, program: &str, args: &[&str]) -> io::Result<(bool, String)>;
    fn run(&self, program: &str, args: &[&str]) -> io::Result<bool>;
}

pub(crate) struct SystemRoutedCommand {
    limits: CommandLimits,
}

impl SystemRoutedCommand {
    pub(crate) fn new() -> Self {
        Self {
            limits: HOST_NETWORK_COMMAND_LIMITS,
        }
    }
}

impl RoutedCommand for SystemRoutedCommand {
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
}
