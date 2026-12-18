use super::HOST_NETWORK_COMMAND_LIMITS;
use o3k_host_command::{CommandLimits, run};
use std::{io, path::PathBuf, process::Command};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetworkCommandOutput {
    pub(crate) success: bool,
    pub(crate) stdout: String,
}

pub(crate) trait NetworkCommand: Send + Sync {
    fn output(&self, args: &[&str]) -> io::Result<NetworkCommandOutput>;
    fn status(&self, args: &[&str]) -> io::Result<bool>;
}

pub(crate) struct SystemNetworkCommand {
    ip_binary: PathBuf,
    limits: CommandLimits,
}

impl SystemNetworkCommand {
    pub(crate) fn new() -> Self {
        Self {
            ip_binary: PathBuf::from("ip"),
            limits: HOST_NETWORK_COMMAND_LIMITS,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn for_test(ip_binary: impl Into<PathBuf>, limits: CommandLimits) -> Self {
        Self {
            ip_binary: ip_binary.into(),
            limits,
        }
    }
}

impl NetworkCommand for SystemNetworkCommand {
    fn output(&self, args: &[&str]) -> io::Result<NetworkCommandOutput> {
        let output =
            run(Command::new(&self.ip_binary).args(args), self.limits).map_err(io::Error::from)?;
        Ok(NetworkCommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        })
    }

    fn status(&self, args: &[&str]) -> io::Result<bool> {
        let output =
            run(Command::new(&self.ip_binary).args(args), self.limits).map_err(io::Error::from)?;
        Ok(output.status.success())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::linux_fabric::test_support::TempFakeBinary;
    use std::time::{Duration, Instant};

    #[test]
    fn hanging_ip_binary_times_out_with_typed_error() {
        let fake_ip = TempFakeBinary::new("ip", "#!/bin/sh\nexec sleep 30\n");
        let command = SystemNetworkCommand::for_test(
            fake_ip.path(),
            CommandLimits::new(Duration::from_millis(150), 64 * 1024),
        );

        let started = Instant::now();
        let error = command
            .output(&["-j", "link", "show", "dev", "o3k-tap"])
            .expect_err("hanging ip output must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(!error.to_string().contains("sleep"));
        assert!(!error.to_string().contains("ip"));

        let started = Instant::now();
        let error = command
            .status(&["link", "set", "dev", "o3k-tap", "up"])
            .expect_err("hanging ip status must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}
