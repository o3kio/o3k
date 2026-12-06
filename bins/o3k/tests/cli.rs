//! Process-level CLI tests for the `o3k` binary.
//!
//! Hermetic by construction: the assertions never depend on `/etc/o3k` or a
//! real installation existing. `doctor --json` must always emit a valid JSON
//! document on stdout regardless of the host state, exiting 0 (healthy) or
//! 1 (warning/unhealthy).
#![allow(clippy::panic)]

use std::process::Command;

/// Runs the binary and returns (exit code, stdout, stderr).
///
/// A failure to *execute* the binary is a harness defect, not product
/// behaviour, so it panics with the underlying error instead of reporting a
/// synthetic exit code that hides the cause. (`--version` and friends must
/// always be runnable; if they are not, the test has nothing to say about the
/// CLI.)
fn run(args: &[&str]) -> (i32, String, String) {
    let binary = env!("CARGO_BIN_EXE_o3k");
    let absent = std::env::temp_dir().join(format!("o3k-cli-absent-{}", uuid::Uuid::now_v7()));
    let mut command = Command::new(binary);
    command.args(args);
    if args.first() == Some(&"doctor") {
        let config_dir = absent.join("etc");
        let config_result = std::fs::create_dir_all(&config_dir).and_then(|()| {
            std::fs::write(
                config_dir.join("o3kd.env"),
                b"O3K_DATABASE_BACKEND=sqlite\n",
            )?;
            std::fs::write(
                config_dir.join("doctor-profile.json"),
                serde_json::to_vec(&serde_json::json!({
                    "format": "o3k-doctor-profile-v1",
                    "database_backend": "sqlite",
                    "data_dir": absent.join("data"),
                    "listen_addr": "127.0.0.1:8080"
                }))
                .map_err(std::io::Error::other)?,
            )?;
            #[cfg(unix)]
            std::fs::set_permissions(
                config_dir.join("doctor-profile.json"),
                std::os::unix::fs::PermissionsExt::from_mode(0o640),
            )?;
            Ok(())
        });
        if let Err(error) = config_result {
            panic!("could not create isolated doctor SQLite profile: {error}");
        }
        command
            .env("O3K_DOCTOR_CONFIG_DIR", &config_dir)
            .env("O3K_DOCTOR_DATA_DIR", absent.join("data"))
            .env("O3K_INSTALL_PREFIX", &absent)
            // These contract cases model a fresh SQLite/default install.
            // CI may export PostgreSQL for unrelated integration tests.
            .env_remove("O3K_DATABASE_URL");
    }
    match command.output() {
        Ok(output) => (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ),
        Err(error) => panic!("could not execute the o3k binary at {binary}: {error}"),
    }
}

/// `o3k --version` prints `o3k <version>` on stdout and exits 0.
#[test]
fn version_prints_version_and_exits_zero() {
    let (code, stdout, _stderr) = run(&["--version"]);
    assert_eq!(code, 0, "o3k --version must exit 0");
    assert_eq!(
        stdout.trim(),
        format!("o3k {}", env!("CARGO_PKG_VERSION")),
        "o3k --version must print the package version"
    );
}

#[cfg(not(feature = "a10-process-test-hooks"))]
#[test]
fn production_cli_does_not_dispatch_a10_migration_publisher() {
    let (code, stdout, stderr) = run(&["recovery-migrate-v2", "--help"]);
    assert_ne!(code, 0);
    assert!(!stdout.contains("recovery-migrate-v2"));
    assert!(!stderr.contains("Usage: o3k recovery-migrate-v2"));
    assert!(stderr.contains("unrecognized subcommand"));
}

/// `o3k` with no arguments prints usage on stderr and exits 2.
#[test]
fn no_arguments_exits_two_with_usage() {
    let (code, _stdout, stderr) = run(&[]);
    assert_eq!(code, 2, "o3k with no arguments must exit 2");
    assert!(
        stderr.contains("Usage") || stderr.contains("doctor"),
        "usage must mention available commands"
    );
}

/// `o3k --help` prints usage on stdout and exits 0.
#[test]
fn help_exits_zero() {
    let (code, stdout, _stderr) = run(&["--help"]);
    assert_eq!(code, 0, "o3k --help must exit 0");
    assert!(
        stdout.contains("doctor") || stdout.contains("Commands"),
        "help must mention available commands"
    );
}

/// `o3k help` behaves like `--help`.
#[test]
fn help_subcommand_exits_zero() {
    let (code, stdout, _stderr) = run(&["help"]);
    assert_eq!(code, 0, "o3k help must exit 0");
    assert!(stdout.contains("Usage"), "help must print usage");
}

/// `o3k doctor --help` prints subcommand help on stdout and exits 0.
#[test]
fn doctor_help_exits_zero() {
    let (code, stdout, _stderr) = run(&["doctor", "--help"]);
    assert_eq!(code, 0, "o3k doctor --help must exit 0");
    assert!(stdout.contains("doctor"), "doctor help must be printed");
}

/// Unknown commands are usage errors (exit 2).
#[test]
fn unknown_command_exits_two() {
    let (code, _stdout, stderr) = run(&["frobnicate"]);
    assert_eq!(code, 2, "unknown commands must exit 2");
    assert!(
        stderr.contains("unrecognized") || stderr.contains("error"),
        "stderr must name the error"
    );
}

/// `o3k doctor --json` always emits a JSON document on stdout and exits
/// 0 or 1, even when no /etc/o3k installation exists on this host.
#[test]
fn doctor_json_emits_contract_json_without_an_install() {
    let (code, stdout, _stderr) = run(&["doctor", "--json"]);
    assert!(
        code == 0 || code == 1,
        "doctor --json must exit 0 (healthy) or 1 (warning/unhealthy), got {code}"
    );
    let value: serde_json::Value = match serde_json::from_str(&stdout) {
        Ok(value) => value,
        Err(error) => {
            assert!(
                serde_json::from_str::<serde_json::Value>(&stdout).is_ok(),
                "doctor --json must emit valid JSON: {error}"
            );
            return;
        }
    };
    let object = match value.as_object() {
        Some(object) => object,
        None => {
            assert!(
                value.is_object(),
                "doctor --json output must be a JSON object"
            );
            return;
        }
    };
    for key in ["version", "overall_status", "timestamp", "checks"] {
        assert!(
            object.contains_key(key),
            "doctor --json output must contain {key}"
        );
    }
    let checks = match object.get("checks").and_then(serde_json::Value::as_array) {
        Some(checks) => checks,
        None => {
            assert!(
                object
                    .get("checks")
                    .is_some_and(serde_json::Value::is_array),
                "doctor --json checks must be an array"
            );
            return;
        }
    };
    // A missing installation must not cause unguarded canonical store access.
    assert_eq!(checks.len(), 1);
    assert_eq!(value["overall_status"], "unhealthy");
    assert_eq!(checks[0]["id"], "database.accessible");
    assert_eq!(checks[0]["status"], "FAIL");
    assert!(checks[0]["summary"].is_string());
    let summary = checks[0]["summary"].as_str().unwrap_or_default();
    let fixed_manifest =
        std::path::Path::new(o3k::upgrade::release_identity::FIXED_RELEASE_MANIFEST_PATH);
    let fixed_manifest_requires_selector = match std::fs::read(fixed_manifest) {
        Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
            .map(|manifest| {
                [
                    "installation_policy_authority",
                    "installation_policy_v2_authority",
                    "installation_policy_format",
                    "installation_policy_path",
                ]
                .iter()
                .any(|field| manifest.get(field).is_some())
            })
            .unwrap_or(true),
        Err(_) => fixed_manifest.exists(),
    };
    if fixed_manifest_requires_selector {
        assert_eq!(
            summary,
            "canonical store access denied: installation authority: installed executable cannot select a different data root"
        );
    } else {
        assert_eq!(
            summary,
            "canonical store access denied: store-access lock unavailable"
        );
    }
}

/// `o3k doctor` (human output) exits 0 or 1 and ends with the OVERALL line.
#[test]
fn doctor_human_output_ends_with_overall() {
    let (code, stdout, _stderr) = run(&["doctor"]);
    assert!(
        code == 0 || code == 1,
        "doctor must exit 0 or 1, got {code}"
    );
    assert!(
        stdout.starts_with("O3K Doctor v"),
        "human output must start with the header"
    );
    assert!(
        stdout.trim_end().ends_with("HEALTHY")
            || stdout.trim_end().ends_with("WARNING")
            || stdout.trim_end().ends_with("UNHEALTHY"),
        "human output must end with the OVERALL verdict"
    );
}

/// `o3k backup create` must not panic (exit 101) when its stdout pipe has no
/// reader: the result-line write fails with EPIPE and the process still exits
/// with the computed contract code (2 for the rejected precondition used
/// here), staying inside the SPEC-0050 §8 0/2/3/4 contract.
#[cfg(target_os = "linux")]
#[test]
fn backup_create_closed_stdout_keeps_contract_exit_code() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_o3k"))
        .args([
            "backup",
            "create",
            "--destination",
            "relative-destination",
            "--operation-id",
            "00000000-0000-0000-0000-000000000000",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap_or_else(|error| panic!("could not execute the o3k binary: {error}"));
    // Drop the only read end of the stdout pipe before the child writes: the
    // JSON line then fails with EPIPE (SIGPIPE is ignored by the Rust
    // runtime). The child cannot beat exec-to-drop in practice; even the racy
    // ordering would still assert the contract exit code, just without
    // exercising EPIPE.
    drop(child.stdout.take());
    let status = child
        .wait()
        .unwrap_or_else(|error| panic!("could not reap the o3k child: {error}"));
    assert_eq!(
        status.code(),
        Some(2),
        "closed stdout must not turn the contract exit code into a panic (101)"
    );
}
