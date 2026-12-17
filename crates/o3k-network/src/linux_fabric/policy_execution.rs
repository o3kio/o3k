use super::HOST_NETWORK_COMMAND_LIMITS;
use o3k_host_command::{CommandLimits, run};
use std::{io, path::PathBuf, process::Command};

pub(crate) trait PolicyCommand: Send + Sync {
    fn output(&self, args: &[&str]) -> io::Result<(bool, String)>;
    fn run(&self, args: &[&str]) -> io::Result<bool>;
}

pub(crate) struct SystemPolicyCommand {
    pub(crate) namespace: Option<String>,
    ip_binary: PathBuf,
    nft_binary: PathBuf,
    limits: CommandLimits,
}

impl SystemPolicyCommand {
    pub(crate) fn new(namespace: Option<String>) -> Self {
        Self {
            namespace,
            ip_binary: PathBuf::from("ip"),
            nft_binary: PathBuf::from("nft"),
            limits: HOST_NETWORK_COMMAND_LIMITS,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        namespace: Option<String>,
        ip_binary: impl Into<PathBuf>,
        nft_binary: impl Into<PathBuf>,
        limits: CommandLimits,
    ) -> Self {
        Self {
            namespace,
            ip_binary: ip_binary.into(),
            nft_binary: nft_binary.into(),
            limits,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        if let Some(namespace) = &self.namespace {
            let mut command = Command::new(&self.ip_binary);
            command.args(["netns", "exec", namespace, "nft"]);
            command.args(args);
            command
        } else {
            let mut command = Command::new(&self.nft_binary);
            command.args(args);
            command
        }
    }
}

impl PolicyCommand for SystemPolicyCommand {
    fn output(&self, args: &[&str]) -> io::Result<(bool, String)> {
        let output = run(&mut self.command(args), self.limits).map_err(io::Error::from)?;
        Ok((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        ))
    }

    fn run(&self, args: &[&str]) -> io::Result<bool> {
        let output = run(&mut self.command(args), self.limits).map_err(io::Error::from)?;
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
    fn hanging_nft_and_namespaced_ip_binaries_time_out_with_typed_error() {
        let fake_ip = TempFakeBinary::new("ip", "#!/bin/sh\nexec sleep 30\n");
        let fake_nft = TempFakeBinary::new("nft", "#!/bin/sh\nexec sleep 30\n");
        let limits = CommandLimits::new(Duration::from_millis(150), 64 * 1024);

        let direct = SystemPolicyCommand::for_test(None, fake_ip.path(), fake_nft.path(), limits);
        let started = Instant::now();
        let error = direct
            .output(&["list", "table", "ip", "o3k-policy"])
            .expect_err("hanging nft must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(!error.to_string().contains("sleep"));
        assert!(!error.to_string().contains("nft"));

        let namespaced = SystemPolicyCommand::for_test(
            Some("o3k-test-ns".to_owned()),
            fake_ip.path(),
            fake_nft.path(),
            limits,
        );
        let started = Instant::now();
        let error = namespaced
            .run(&["add", "table", "ip", "o3k-policy"])
            .expect_err("hanging namespaced ip must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}
