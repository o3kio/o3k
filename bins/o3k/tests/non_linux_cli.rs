//! Process-level non-Linux refusal tests for gated `o3k` operator commands.
//!
//! These commands are Linux-only authority surfaces. The binary must exit 1
//! with an explicit refusal on the expected stream before touching config,
//! data, credential output, or HTTP endpoints.
#![cfg(not(target_os = "linux"))]

use std::path::Path;
use std::process::Command;

#[derive(Clone, Copy)]
enum ExpectedStream {
    Stdout,
    Stderr,
}

struct Case {
    label: &'static str,
    command_name: &'static str,
    args: Vec<String>,
    expected_stream: ExpectedStream,
}

fn assert_isolated_env_empty(root: &Path, label: &str) -> Result<(), Box<dyn std::error::Error>> {
    let entries = std::fs::read_dir(root)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        entries.is_empty(),
        "{label} must not create files or directories in the isolated environment: {entries:?}"
    );
    Ok(())
}

#[test]
fn non_linux_cli_refusals_emit_expected_output_without_side_effects()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let root_path = root.path();
    let home = root_path.join("home");
    let config = root_path.join("config");
    let data = root_path.join("data");
    let tmp = root_path.join("tmp");
    let cache = root_path.join("cache");
    let prefix = root_path.join("prefix");
    let out_dir = root_path.join("out");
    let create_out = out_dir.join("create-credential");
    let rotate_out = out_dir.join("rotate-credential");

    let cases = vec![
        Case {
            label: "doctor",
            command_name: "doctor",
            args: vec!["doctor".into(), "--json".into()],
            expected_stream: ExpectedStream::Stdout,
        },
        Case {
            label: "upgrade",
            command_name: "upgrade",
            args: vec![
                "upgrade".into(),
                "--check".into(),
                "--yes".into(),
                "--json".into(),
            ],
            expected_stream: ExpectedStream::Stderr,
        },
        Case {
            label: "rollback",
            command_name: "rollback",
            args: vec!["rollback".into(), "--yes".into(), "--json".into()],
            expected_stream: ExpectedStream::Stderr,
        },
        Case {
            label: "enrollment-credential create",
            command_name: "enrollment-credential",
            args: vec![
                "enrollment-credential".into(),
                "create".into(),
                "--out".into(),
                create_out.to_string_lossy().into_owned(),
                "--api-url".into(),
                "http://127.0.0.1:9".into(),
            ],
            expected_stream: ExpectedStream::Stderr,
        },
        Case {
            label: "enrollment-credential rotate",
            command_name: "enrollment-credential",
            args: vec![
                "enrollment-credential".into(),
                "rotate".into(),
                "--agent-id".into(),
                "compute-a".into(),
                "--agent-epoch".into(),
                "epoch-1".into(),
                "--out".into(),
                rotate_out.to_string_lossy().into_owned(),
                "--api-url".into(),
                "http://127.0.0.1:9".into(),
            ],
            expected_stream: ExpectedStream::Stderr,
        },
        Case {
            label: "enrollment-credential revoke",
            command_name: "enrollment-credential",
            args: vec![
                "enrollment-credential".into(),
                "revoke".into(),
                "--credential-id".into(),
                "credential-1".into(),
                "--api-url".into(),
                "http://127.0.0.1:9".into(),
            ],
            expected_stream: ExpectedStream::Stderr,
        },
    ];

    for case in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_o3k"))
            .args(&case.args)
            .env_clear()
            .env("HOME", &home)
            .env("TMPDIR", &tmp)
            .env("TMP", &tmp)
            .env("TEMP", &tmp)
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_DATA_HOME", &data)
            .env("XDG_CACHE_HOME", &cache)
            .env("O3K_CONFIG", config.join("o3kd.toml"))
            .env("O3K_DATA_DIR", &data)
            .env("O3K_DOCTOR_CONFIG_DIR", &config)
            .env("O3K_DOCTOR_DATA_DIR", &data)
            .env("O3K_DOCTOR_PREFIX", &prefix)
            .env("O3K_UPGRADE_PREFIX", &prefix)
            .env("O3K_UPGRADE_CONFIG_DIR", &config)
            .env("O3K_UPGRADE_BIN_DIR", prefix.join("bin"))
            .env("O3K_UPGRADE_DOWNLOAD_DIR", data.join("upgrade-download"))
            .env("NO_COLOR", "1")
            .output()?;

        assert_eq!(
            output.status.code(),
            Some(1),
            "{} must exit 1 on non-Linux; stdout={:?} stderr={:?}",
            case.label,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let (expected, unexpected, stream_name) = match case.expected_stream {
            ExpectedStream::Stdout => (&stdout, &stderr, "stdout"),
            ExpectedStream::Stderr => (&stderr, &stdout, "stderr"),
        };
        assert!(
            expected.contains("requires Linux host support"),
            "{} must emit the Linux refusal on {stream_name}; stdout={stdout:?} stderr={stderr:?}",
            case.label
        );
        assert!(
            expected.contains(case.command_name),
            "{} refusal must name `{}` on {stream_name}; stdout={stdout:?} stderr={stderr:?}",
            case.label,
            case.command_name
        );
        assert!(
            unexpected.is_empty(),
            "{} must not write to the unexpected stream; stdout={stdout:?} stderr={stderr:?}",
            case.label
        );
        assert!(
            !create_out.exists() && !rotate_out.exists(),
            "{} must not create credential output files",
            case.label
        );
        assert_isolated_env_empty(root_path, case.label)?;
    }
    Ok(())
}
