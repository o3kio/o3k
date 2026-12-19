#![cfg(unix)]
#![allow(clippy::expect_used, clippy::panic)]

//! Issue #1355 process-level evidence for the bounded `o3kd` metrics surface.
//!
//! Starts the real `o3kd` binary with the fake provider and an explicit
//! loopback metrics listener, drives a real create/delete lifecycle over the
//! public API, and proves:
//! - the dedicated `/metrics` listener serves Prometheus text 0.0.4;
//! - the public API router does not expose `/metrics`;
//! - request/reconciler/operation/lease/database/agent families are bounded;
//! - many project/resource identifiers collapse onto route templates without
//!   increasing series cardinality or appearing in output;
//! - bearer tokens, query secrets, bootstrap credentials, and resource IDs are
//!   absent from the scrape.

use std::{
    net::TcpListener,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use o3k_store::ResourceRepository;
use serde_json::{Value, json};
use uuid::Uuid;

const BOOTSTRAP_PASSWORD: &str = "issue-1355-metrics-bootstrap-password";
const TOKEN_SIGNING_KEY: &str = "issue-1355-metrics-signing-key-0123456789abcdef";
const FLAVOR_ID: &str = "00000000-0000-0000-0000-000000000001";

fn free_address() -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?)
}

async fn wait_ready(
    child: &mut Child,
    client: &reqwest::Client,
    api: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(response) = client.get(format!("{api}/readyz")).send().await
            && response.status().is_success()
        {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            return Err(format!("o3kd exited during startup: {status}").into());
        }
        if Instant::now() >= deadline {
            return Err("o3kd did not become ready".into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

struct O3kdGuard {
    child: Option<Child>,
}

impl O3kdGuard {
    async fn spawn(
        data_dir: &Path,
        api_address: std::net::SocketAddr,
        metrics_address: Option<std::net::SocketAddr>,
        client: &reqwest::Client,
    ) -> Result<(Self, String), Box<dyn std::error::Error>> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_o3kd"));
        command
            .args([
                "--provider",
                "fake",
                "--listen-addr",
                &api_address.to_string(),
                "--data-dir",
                data_dir.to_str().ok_or("non-utf8 data path")?,
                "--log-filter",
                "off",
            ])
            .env("O3K_BOOTSTRAP_PASSWORD", BOOTSTRAP_PASSWORD)
            .env("O3K_TESTLAB_BOOTSTRAP_FLAVORS", "enabled")
            .env("O3K_TOKEN_SIGNING_KEY", TOKEN_SIGNING_KEY)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(address) = metrics_address {
            command.args(["--metrics-listen-addr", &address.to_string()]);
        }
        let mut child = command.spawn()?;
        let api = format!("http://{api_address}");
        if let Err(error) = wait_ready(&mut child, client, &api).await {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok((Self { child: Some(child) }, api))
    }

    async fn stop(mut self) -> Result<(), Box<dyn std::error::Error>> {
        let mut child = self.child.take().ok_or("missing child")?;
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    return Err(format!("o3kd shutdown failed: {status}").into());
                }
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = child.kill();
        let _ = child.wait();
        Err("o3kd did not shut down after SIGTERM".into())
    }
}

impl Drop for O3kdGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

async fn keystone_token(
    client: &reqwest::Client,
    api: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let response = client
        .post(format!("{api}/v3/auth/tokens"))
        .header("content-type", "application/json")
        .json(&json!({
            "auth": {
                "identity": {
                    "methods": ["password"],
                    "password": {"user": {"name": "admin", "password": BOOTSTRAP_PASSWORD}}
                },
                "scope": {"project": {"name": "admin"}}
            }
        }))
        .send()
        .await?;
    let status = response.status();
    let token = response
        .headers()
        .get("x-subject-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if status != reqwest::StatusCode::CREATED {
        return Err(format!("keystone password grant failed: {status}").into());
    }
    token.ok_or_else(|| "missing x-subject-token".into())
}

fn rendered_sample_value(rendered: &str, series: &str) -> Option<f64> {
    rendered
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let (name, value) = line.rsplit_once(' ')?;
            if name != series {
                return None;
            }
            value.trim().parse::<f64>().ok()
        })
}

async fn scrape(
    client: &reqwest::Client,
    metrics: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let response = client.get(format!("{metrics}/metrics")).send().await?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!("metrics scrape failed: {}", response.status()).into());
    }
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    if !content_type.contains("text/plain") || !content_type.contains("version=0.0.4") {
        return Err(format!("unexpected metrics content type: {content_type}").into());
    }
    Ok(response.text().await?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_process_metrics_scrape_lifecycle_cardinality_and_redaction()
-> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!("o3k-metrics-process-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&root)?;
    #[cfg(unix)]
    std::fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let client = reqwest::Client::builder().build()?;
    let api_address = free_address()?;
    let metrics_address = free_address()?;
    let (guard, api) = O3kdGuard::spawn(&root, api_address, Some(metrics_address), &client).await?;
    let metrics = format!("http://{metrics_address}");
    let token = keystone_token(&client, &api).await?;

    // Public API router must not expose /metrics; only the dedicated listener does.
    let public_metrics = client.get(format!("{api}/metrics")).send().await?;
    assert_eq!(public_metrics.status(), reqwest::StatusCode::NOT_FOUND);

    // Create network + subnet, then a server through the native public API.
    let network_response = client
        .post(format!("{api}/v2.0/networks"))
        .header("x-auth-token", &token)
        .header("content-type", "application/json")
        .json(&json!({"network": {"name": "metrics-process-network"}}))
        .send()
        .await?;
    let network_status = network_response.status();
    let network: Value = network_response.json().await.unwrap_or(Value::Null);
    assert!(
        network_status.is_success(),
        "network create failed: {network_status}: {network}"
    );
    let network_id = network["network"]["id"]
        .as_str()
        .ok_or("network id missing")?
        .to_owned();
    let subnet_response = client
        .post(format!("{api}/v2.0/subnets"))
        .header("x-auth-token", &token)
        .header("content-type", "application/json")
        .json(&json!({
            "subnet": {
                "name": "metrics-process-subnet",
                "network_id": network_id,
                "cidr": "192.0.2.0/24",
                "ip_version": 4,
            }
        }))
        .send()
        .await?;
    assert!(
        subnet_response.status().is_success(),
        "subnet create failed: {}",
        subnet_response.status()
    );

    let probe = o3k_store::testkit::open_file(&root.join("o3k.sqlite")).await?;
    let create_response = client
        .post(format!("{api}/o3k/v1/compute/servers"))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("idempotency-key", "metrics-process-server")
        .json(&json!({
            "kind": "compute:server",
            "spec": {
                "name": "metrics-process-server",
                "image_id": "metrics-process-image",
                "flavor_id": FLAVOR_ID,
                "network_ids": [network_id],
            }
        }))
        .send()
        .await?;
    let create_status = create_response.status();
    let create_body: Value = create_response.json().await.unwrap_or(Value::Null);
    assert!(
        create_status.is_success(),
        "create failed: {create_status}: {create_body}"
    );
    let server_id = create_body["resource_id"]
        .as_str()
        .or_else(|| create_body["server"]["id"].as_str())
        .ok_or("server id missing")?
        .to_owned();
    let server_uuid = Uuid::parse_str(&server_id)?;

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let resource = probe.get_resource(server_uuid).await?;
        if resource.observed_state == "ACTIVE" {
            break;
        }
        if Instant::now() >= deadline {
            return Err(
                format!("server did not become ACTIVE: {}", resource.observed_state).into(),
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let delete_response = client
        .delete(format!("{api}/o3k/v1/compute/servers/{server_id}"))
        .header("authorization", format!("Bearer {token}"))
        .header("idempotency-key", "metrics-process-server-delete")
        .send()
        .await?;
    assert!(
        delete_response.status().is_success(),
        "delete failed: {}",
        delete_response.status()
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let resource = probe.get_resource(server_uuid).await?;
        if resource.observed_state == "DELETED" {
            break;
        }
        if Instant::now() >= deadline {
            return Err(
                format!("server did not become DELETED: {}", resource.observed_state).into(),
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Many distinct project and resource identifiers must collapse to route
    // templates and never become labels or appear in rendered output.
    let mut project_ids = Vec::new();
    let mut resource_ids = Vec::new();
    for _ in 0..48 {
        let project_id = Uuid::new_v4().to_string();
        let response = client
            .get(format!("{api}/v2.1/{project_id}/servers"))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await?;
        let _ = response.bytes().await?;
        project_ids.push(project_id);

        let resource_id = Uuid::new_v4().to_string();
        let response = client
            .get(format!("{api}/o3k/v1/compute/servers/{resource_id}"))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await?;
        let _ = response.bytes().await?;
        resource_ids.push(resource_id);
    }
    let mut raw_secrets = Vec::new();
    for (index, project_id) in project_ids.iter().enumerate().take(24) {
        let secret = format!("raw-secret-{index}-token-value");
        let response = client
            .get(format!(
                "{api}/v2.1/unmatched/{secret}?token={secret}&project={project_id}"
            ))
            .header("authorization", format!("Bearer {secret}"))
            .header("x-auth-token", &secret)
            .send()
            .await?;
        assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
        raw_secrets.push(secret);
    }

    // The sampler populates database/operation/agent families on first tick,
    // and the attachment reconciler must complete a real pass with a real
    // lease acquisition. Reconciler series are pre-created at zero, so wait
    // for the specific attachment series and non-zero parsed samples rather
    // than family substrings that could be satisfied by another reconciler.
    let attachment_acquired = "o3k_lease_acquisitions_total{kind=\"attachment_reconcile\",outcome=\"acquired\",service=\"o3k-compute\"}";
    let attachment_run_success = "o3k_reconciler_runs_total{outcome=\"success\",reconciler=\"attachment\",service=\"o3k-compute\"}";
    let attachment_duration_count =
        "o3k_reconciler_duration_seconds_count{reconciler=\"attachment\",service=\"o3k-compute\"}";
    let deadline = Instant::now() + Duration::from_secs(20);
    let rendered = loop {
        let rendered = scrape(&client, &metrics).await?;
        if rendered.contains("o3k_db_probe_duration_seconds")
            && rendered.contains("o3k_operations{")
            && rendered.contains("o3k_agent_sessions{")
            && rendered.contains("o3k_reconciler_duration_seconds")
            && rendered_sample_value(&rendered, attachment_acquired)
                .is_some_and(|value| value >= 1.0)
            && rendered_sample_value(&rendered, attachment_run_success)
                .is_some_and(|value| value >= 1.0)
            && rendered_sample_value(&rendered, attachment_duration_count)
                .is_some_and(|value| value >= 1.0)
        {
            break rendered;
        }
        if Instant::now() >= deadline {
            return Err(
                format!("metrics sampler or reconciler families missing:\n{rendered}").into(),
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    // Lifecycle route-template observations.
    assert!(
        rendered.contains(
            "o3k_http_requests_total{method=\"POST\",route=\"/o3k/v1/compute/servers\",service=\"o3kd\""
        ),
        "missing create route metric:\n{rendered}"
    );
    assert!(
        rendered.contains(
            "o3k_http_requests_total{method=\"DELETE\",route=\"/o3k/v1/compute/servers/{id}\",service=\"o3kd\""
        ),
        "missing delete route metric:\n{rendered}"
    );
    assert!(
        rendered.contains("route=\"/v2.1/{project_id}/servers\""),
        "project requests did not collapse onto route template:\n{rendered}"
    );
    assert!(rendered.contains("route=\"unmatched\""));
    assert!(
        rendered_sample_value(&rendered, attachment_acquired).is_some_and(|value| value >= 1.0),
        "missing/non-positive compute reconciler lease acquisition metric:\n{rendered}"
    );
    assert!(
        rendered_sample_value(&rendered, attachment_run_success).is_some_and(|value| value >= 1.0),
        "missing/non-positive attachment reconciler success metric:\n{rendered}"
    );
    assert!(
        rendered_sample_value(&rendered, attachment_duration_count)
            .is_some_and(|value| value >= 1.0),
        "missing/non-positive attachment reconciler duration observation:\n{rendered}"
    );

    // Required bounded families exist with HELP/TYPE metadata.
    for family in [
        "o3k_http_requests_total",
        "o3k_http_request_duration_seconds",
        "o3k_reconciler_runs_total",
        "o3k_reconciler_duration_seconds",
        "o3k_reconciler_lag_seconds",
        "o3k_operations",
        "o3k_lease_acquisitions_total",
        "o3k_db_pool_connections",
        "o3k_db_probe_duration_seconds",
        "o3k_db_probe_failures_total",
        "o3k_agent_sessions",
        "o3k_metrics_dropped_observations_total",
    ] {
        assert!(
            rendered.contains(&format!("# HELP {family} ")),
            "missing HELP for {family}:\n{rendered}"
        );
        assert!(
            rendered.contains(&format!("# TYPE {family} ")),
            "missing TYPE for {family}:\n{rendered}"
        );
    }

    // Redaction: credentials, tokens, IDs, query strings, and raw paths.
    assert!(!rendered.contains(&token));
    assert!(!rendered.contains(BOOTSTRAP_PASSWORD));
    assert!(!rendered.contains(&server_id));
    for secret in &raw_secrets {
        assert!(!rendered.contains(secret), "raw secret leaked into metrics");
    }
    for project_id in &project_ids {
        assert!(
            !rendered.contains(project_id),
            "project id leaked into metrics"
        );
    }
    for resource_id in &resource_ids {
        assert!(
            !rendered.contains(resource_id),
            "resource id leaked into metrics"
        );
    }
    assert!(!rendered.contains("?token="));
    assert!(!rendered.contains("/v2.1/unmatched/"));

    // Bounded cardinality: bounded sample line count and no dropped overflow.
    let sample_lines = rendered
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .count();
    assert!(
        sample_lines < 400,
        "unexpected unbounded metrics sample count: {sample_lines}"
    );
    assert!(rendered.contains("o3k_metrics_dropped_observations_total 0"));

    guard.stop().await?;
    let _ = std::fs::remove_dir_all(&root);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_enabled_process_exits_cleanly_on_sigterm_repeatedly()
-> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::builder().build()?;
    for iteration in 0..10 {
        let root = std::env::temp_dir().join(format!(
            "o3k-metrics-shutdown-{iteration}-{}",
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&root)?;
        #[cfg(unix)]
        std::fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        let iteration_result: Result<(), Box<dyn std::error::Error>> = async {
            let api_address = free_address()?;
            let metrics_address = free_address()?;
            let (guard, _api) =
                O3kdGuard::spawn(&root, api_address, Some(metrics_address), &client).await?;
            let rendered = scrape(&client, &format!("http://{metrics_address}")).await?;
            assert!(rendered.contains("o3k_metrics_dropped_observations_total 0"));
            guard.stop().await?;
            Ok(())
        }
        .await;
        let _ = std::fs::remove_dir_all(&root);
        iteration_result.map_err(|error| {
            std::io::Error::other(format!(
                "metrics-enabled shutdown iteration {iteration} failed: {error}"
            ))
        })?;
    }
    Ok(())
}

#[test]
fn non_loopback_metrics_listener_is_rejected_before_startup()
-> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!("o3k-metrics-reject-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&root)?;
    let output = Command::new(env!("CARGO_BIN_EXE_o3kd"))
        .args([
            "--provider",
            "fake",
            "--listen-addr",
            "127.0.0.1:0",
            "--metrics-listen-addr",
            "0.0.0.0:0",
            "--data-dir",
            root.to_str().ok_or("non-utf8 data path")?,
            "--log-filter",
            "off",
        ])
        .output()?;
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        !output.status.success(),
        "non-loopback metrics listener must fail startup"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.to_ascii_lowercase().contains("loopback"),
        "startup error should explain loopback requirement: {stderr}"
    );
    Ok(())
}
