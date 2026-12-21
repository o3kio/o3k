#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::{os::unix::fs::PermissionsExt, time::Duration};

use o3k_compute_agent::types::EnrollmentIdentity;
use serde_json::json;

struct Child(std::process::Child);

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/o3k-compute-agent/tests/fixtures")
        .join(name)
}

async fn wait_ready(
    client: &reqwest::Client,
    base: &str,
    log_path: &std::path::Path,
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(response) = client.get(format!("{base}/healthz")).send().await
            && response.status().is_success()
        {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            let diagnostics = std::fs::read_to_string(log_path).unwrap_or_default();
            return Err(format!("o3kd readiness timeout: {diagnostics}"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn production_composition_serves_remote_enrollment_routes() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let api_port = port();
    let remote_port = port();
    let remote_address: std::net::SocketAddr = format!("127.0.0.1:{remote_port}").parse().unwrap();
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(directory.path().join("o3kd.log"))
        .unwrap();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_o3kd"))
        .env("O3K_LISTEN_ADDR", format!("127.0.0.1:{api_port}"))
        .env("O3K_DATA_DIR", directory.path())
        .env("O3K_DATABASE_BACKEND", "sqlite")
        .env("O3K_PROVIDER", "fake")
        .env("O3K_BOOTSTRAP_SECRET", "secret")
        .env("O3K_BOOTSTRAP_PASSWORD", "password")
        .env(
            "O3K_TOKEN_SIGNING_KEY",
            "remote-process-signing-key-at-least-32b",
        )
        .env("O3K_EA_REMOTE_ENROLLMENT", "1")
        .env(
            "O3K_REMOTE_ENROLLMENT_LISTEN_ADDR",
            remote_address.to_string(),
        )
        .env(
            "O3K_REMOTE_ENROLLMENT_TLS_SERVER_CERTIFICATE",
            fixture("server-chain.pem"),
        )
        .env(
            "O3K_REMOTE_ENROLLMENT_TLS_SERVER_PRIVATE_KEY",
            fixture("server-key.pem"),
        )
        .env("O3K_REMOTE_ENROLLMENT_TLS_CLIENT_CA", fixture("ca.pem"))
        .env("O3K_REMOTE_ENROLLMENT_MANAGEMENT_CIDRS", "127.0.0.1")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let _child = Child(child);
    let base = format!("http://127.0.0.1:{api_port}");
    let client = reqwest::Client::new();
    let result = async {
        wait_ready(&client, &base, &directory.path().join("o3kd.log")).await?;
        let credential_response = client
            .post(format!("{base}/o3k/v1/bootstrap/credentials"))
            .header("x-o3k-bootstrap-secret", "secret")
            .json(&json!({"ttl_seconds": 3600}))
            .send()
            .await?;
        assert_eq!(credential_response.status(), reqwest::StatusCode::OK);
        let credential_body: serde_json::Value = credential_response.json().await?;
        let credential = credential_body["credential"].as_str().unwrap();

        let ca = reqwest::Certificate::from_pem(&std::fs::read(fixture("ca.pem"))?)?;
        let remote = reqwest::Client::builder()
            .add_root_certificate(ca)
            .resolve("o3k-control-plane", remote_address)
            .build()?;
        let identity = EnrollmentIdentity::generate("remote-agent", "epoch-1")?;
        let csr = String::from_utf8(identity.csr_pem().to_vec())?;
        let remote_base = format!("https://o3k-control-plane:{remote_port}");
        let init = remote
            .post(format!("{remote_base}/o3k/v1/bootstrap/init"))
            .bearer_auth(credential)
            .json(&json!({
                "agent_id": "remote-agent",
                "agent_epoch": "epoch-1",
                "csr_pem": csr,
            }))
            .send()
            .await?;
        assert_eq!(init.status(), reqwest::StatusCode::CREATED);
        let grant: serde_json::Value = init.json().await?;
        let grant_id = grant["grant_id"].as_str().unwrap();
        let issue = remote
            .post(format!("{remote_base}/o3k/v1/bootstrap/issue"))
            .bearer_auth(credential)
            .json(&json!({"grant_id": grant_id, "csr_pem": csr}))
            .send()
            .await?;
        assert_eq!(issue.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            issue.json::<serde_json::Value>().await?["code"].as_str(),
            Some("NOT_AVAILABLE")
        );
        let join = remote
            .post(format!("{remote_base}/o3k/v1/bootstrap/join"))
            .json(&json!({
                "grant_id": grant_id,
                "agent_id": "remote-agent",
                "agent_epoch": "epoch-1",
                "csr_pem": csr,
                "client_certificate_pem": "not-a-certificate",
                "capabilities": {"vcpus": 1},
            }))
            .send()
            .await?;
        assert_eq!(join.status(), reqwest::StatusCode::UNAUTHORIZED);

        // The dedicated remote listener exposes exactly the remote enrollment
        // contract; the local-only credential authority is not reachable.
        for path in [
            "/o3k/v1/bootstrap/credentials",
            "/o3k/v1/bootstrap/credentials/rotate",
            "/o3k/v1/bootstrap/credentials/revoke",
        ] {
            let response = remote
                .post(format!("{remote_base}{path}"))
                .json(&json!({}))
                .send()
                .await?;
            assert_eq!(
                response.status(),
                reqwest::StatusCode::NOT_FOUND,
                "remote route {path}"
            );
        }

        let token = client
            .post(format!("{base}/v3/auth/tokens"))
            .json(&json!({
                "auth": {
                    "identity": {
                        "methods": ["password"],
                        "password": {"user": {"name": "admin", "password": "password"}}
                    },
                    "scope": {"project": {"name": "admin"}}
                }
            }))
            .send()
            .await?
            .headers()
            .get("x-subject-token")
            .unwrap()
            .to_str()?
            .to_owned();
        let identity = json!({
            "installation_id": "00000000-0000-4000-8000-000000000001",
            "site_id": "00000000-0000-4000-8000-000000000002",
            "agent_id": "remote-agent",
            "agent_epoch": "epoch-1",
            "certificate_sha256": "0".repeat(64),
            "grant_id": grant_id,
            "provider_id": "missing-provider",
        });
        let replace = client
            .post(format!(
                "{base}/o3k/v1/operator/building-blocks/missing/actions/replace"
            ))
            .bearer_auth(token)
            .json(&json!({
                "expected_generation": 0,
                "idempotency_key": "replace-1",
                "old_identity": identity,
                "new_identity": identity,
            }))
            .send()
            .await?;
        assert_ne!(replace.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        wait_ready(&client, &base, &directory.path().join("o3kd.log")).await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    }
    .await;
    result.unwrap();
}
