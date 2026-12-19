//! O3K Compute host execution runtime.
//!
//! ## Responsibility
//!
//! This binary is the host-level compute runtime. It wires libvirt
//! hypervisor access, the compute-agent protocol bridge, TAP/networking
//! setup, config-drive publishing, and the runtime health/probe endpoint.
//!
//! ## Boundary
//!
//! Host execution (libvirt, qemu-img, network CLI) belongs here — not
//! in the control-plane o3kd binary. The compute service logic (server
//! CRUD, reconciler dispatch, port binding projection) lives in the
//! `o3k-compute` crate and is wired through the o3kd composition root.
//!
//! ## Sub-modules
//!
//! - `iscsi` — host connector and iSCSI lifecycle
//! - `process` — process ownership and pidfd safety
//! - `dhcp` — DHCP runtime and orphan recovery
//! - `network` — network preparation, rollback, and recovery
//! - `cleanup` — artifact and config-drive cleanup
//! - `runtime` — compute command execution and startup restoration
//! - `main.rs` — configuration, construction, health server, startup
//!   coordination, and shutdown

mod cleanup;
mod dhcp;
mod iscsi;
mod network;
mod process;
mod runtime;

use cleanup::reap_orphaned_transfer_parts;
use dhcp::DhcpRuntime;
use runtime::{
    CommandJournalStartupRefresh, LibvirtCommandExecutor, NetworkStartupTapRestore,
    reap_startup_residue, reconcile_dhcp_on_startup_async, restore_expected_running_domains,
};

use std::{
    env,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{Router, extract::State, http::StatusCode, response::IntoResponse, routing::get};
use o3k_compute_agent::{AgentClient, AgentConfig, AgentError, TlsFiles};
use o3k_libvirt::{LibvirtAdapter, LibvirtConfig};
use o3k_provider_contract::compute_proto as proto;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

fn normalized_hostname(value: &str) -> Option<String> {
    let value =
        value.trim_matches(|character: char| character == '\0' || character.is_whitespace());
    if value.is_empty()
        || value.len() > 253
        || value.chars().any(|character| character.is_control())
    {
        None
    } else {
        Some(value.to_owned())
    }
}

/// Test-only fault pause (issue #87): sleeps the configured duration when the
/// named env var is set. Absent, empty, non-numeric, or zero values are no-ops;
/// production configuration never sets these variables. The pause is async so
/// a configured test pause never blocks a Tokio worker thread.
#[cfg(any(test, feature = "fault-injection"))]
async fn test_fault_pause_ms(name: &str, env_var: &str) {
    let Some(ms) = test_fault_pause_ms_value(std::env::var(env_var).ok()) else {
        return;
    };
    tracing::info!(pause_ms = ms, "test-only fault pause {} enabled", name);
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
}

/// Parse/guard half of `test_fault_pause_ms`; split out so the no-op
/// conditions can be unit-tested without sleeping.
#[cfg(any(test, feature = "fault-injection"))]
fn test_fault_pause_ms_value(raw: Option<String>) -> Option<u64> {
    let raw = raw?;
    let Ok(ms) = raw.parse::<u64>() else {
        return None;
    };
    if ms == 0 {
        return None;
    }
    Some(ms)
}

/// Named, compile-time-gated post-define pause. Release builds without the
/// `fault-injection` feature compile to an empty async function and contain no
/// test fault environment variable names.
#[cfg(any(test, feature = "fault-injection"))]
async fn test_fault_pause_after_define() {
    test_fault_pause_ms("after-define", "O3K_TEST_FAULT_PAUSE_AFTER_DEFINE_MS").await;
}

#[cfg(not(any(test, feature = "fault-injection")))]
async fn test_fault_pause_after_define() {}

/// Named, compile-time-gated post-start pause. See
/// [`test_fault_pause_after_define`].
#[cfg(any(test, feature = "fault-injection"))]
async fn test_fault_pause_after_start() {
    test_fault_pause_ms("after-start", "O3K_TEST_FAULT_PAUSE_AFTER_START_MS").await;
}

#[cfg(not(any(test, feature = "fault-injection")))]
async fn test_fault_pause_after_start() {}

#[derive(Clone)]
struct HealthState {
    agent: AgentClient,
    /// Live agent identity captured at startup; `o3k doctor` reads it from
    /// the loopback `/readyz` (issue #617). Never secrets.
    agent_id: String,
    software_version: String,
    capabilities: proto::Capabilities,
    libvirt_ready: bool,
    libvirt_error: Option<String>,
    /// Long-lived bounded registry; each scrape updates the readiness gauge
    /// instead of allocating a new registry.
    metrics: o3k_metrics::Metrics,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // This must precede configuration parsing: the active selector and its
    // fixed installation root are never chosen by compute environment.
    #[cfg(target_os = "linux")]
    o3k::recovery_installation::deny_compute_startup_access().map_err(std::io::Error::other)?;
    #[cfg(not(target_os = "linux"))]
    return Err("o3k-compute requires Linux host execution support".into());
    #[allow(unreachable_code)]
    let mut config = config_from_env()?;
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::from_default_env())
        .init();
    let libvirt = LibvirtAdapter::new(libvirt_config_from_env()?)?;
    let StartupLibvirtResolution {
        libvirt_ready,
        libvirt_error,
        guest_hardware,
        projected_capabilities,
    } = resolve_startup_libvirt(libvirt.capabilities().await, libvirt.config());
    if let Some(hardware) = &guest_hardware {
        tracing::info!(
            cpu_mode = %hardware.cpu_mode,
            machine_type = %hardware.machine_type,
            "libvirt guest hardware resolved"
        );
        let max_disk_gb = config.capabilities.max_disk_gb;
        config.capabilities = o3k_provider_contract::compute_proto::Capabilities {
            max_disk_gb,
            ..projected_capabilities.unwrap_or_default()
        };
    } else if let Some(message) = &libvirt_error {
        tracing::warn!(
            error = %message,
            "libvirt capability discovery or guest hardware validation failed; agent remains unready"
        );
    }
    let agent = AgentClient::new(config.clone())?;
    let agent_id = agent.load_identity()?;
    let artifact_root = agent.identity_file().with_extension("artifacts");
    let network_root = env::var_os("O3K_COMPUTE_NETWORK_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            agent
                .identity_file()
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("network")
        });
    let network = Arc::new(o3k_network::HostNetworkManager::with_ownership_root(
        o3k_network::HostNetworkConfig {
            bridge_name: env::var("O3K_COMPUTE_BRIDGE_NAME")
                .unwrap_or_else(|_| "o3k-br0".to_owned()),
            uplink: env::var("O3K_COMPUTE_UPLINK").ok(),
        },
        network_root.clone(),
    )?);
    let network_owned_by_external_agent = matches!(
        env::var("O3K_COMPUTE_NETWORK_EXTERNAL").as_deref(),
        Ok("1" | "true" | "yes")
    );
    let local_host = if network_owned_by_external_agent {
        env::var("O3K_COMPUTE_FABRIC_HOST_ID").map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "O3K_COMPUTE_FABRIC_HOST_ID is required when external networking is enabled",
            )
        })?
    } else {
        String::new()
    };
    let fabric_attachments = if network_owned_by_external_agent {
        let root = env::var_os("O3K_COMPUTE_FABRIC_STATE_ROOT")
            .map(PathBuf::from)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "O3K_COMPUTE_FABRIC_STATE_ROOT is required when external networking is enabled",
                )
            })?;
        Some(Arc::new(o3k_network::LinuxFabricAttachmentResolver::open(
            root,
            local_host.clone(),
        )?))
    } else {
        None
    };
    let bridge_name = env::var("O3K_COMPUTE_BRIDGE_NAME").unwrap_or_else(|_| "o3k-br0".to_owned());
    let service_root = agent
        .identity_file()
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let dhcp = Arc::new(Mutex::new(DhcpRuntime::open(
        service_root.join("dhcp"),
        env::var("O3K_COMPUTE_DHCP_BINARY").unwrap_or_else(|_| "dnsmasq".to_owned()),
        bridge_name.clone(),
    )?));
    // Provider-side startup recovery is deferred until the control plane has
    // authenticated this agent registration. This is the live D8 quiescence
    // boundary; the durable installation selector above handles restart denial.
    let restore_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>> = Arc::new(Mutex::new(None));
    let startup_restore_task = Arc::clone(&restore_task);
    let startup_network = Arc::clone(&network);
    let startup_dhcp = Arc::clone(&dhcp);
    let startup_libvirt = libvirt.clone();
    let startup_artifact_root = artifact_root.clone();
    let startup_identity_path = agent.identity_file().to_path_buf();
    let startup_agent_id = agent_id.clone();
    let startup_fabric_attachments = fabric_attachments.clone();
    let startup_local_host = local_host.clone();
    let startup_admission = move || async move {
        if !network_owned_by_external_agent
            && let Err(error) =
                reap_startup_residue(&startup_network, &startup_dhcp, &startup_libvirt).await
        {
            tracing::warn!(error = %error, "startup residue reap failed; retried on the next restart");
        }
        reap_orphaned_transfer_parts(&startup_artifact_root, &startup_agent_id, None);
        if !network_owned_by_external_agent
            && let Err(error) =
                reconcile_dhcp_on_startup_async(&startup_dhcp, &startup_network).await
        {
            tracing::warn!(error = %error, "DHCP reconciliation failed at startup; the agent stays up and retries later");
        }
        let restore_states = match o3k_compute_agent::load_journal_lifecycle_resource_states(
            &startup_identity_path,
            &startup_agent_id,
        ) {
            Ok(states) => states,
            Err(error) => {
                tracing::warn!(error = %error, "command journal could not be read for domain restoration; restoration skipped for this start");
                std::collections::HashMap::new()
            }
        };
        let restore_journal_refresh = CommandJournalStartupRefresh {
            identity_path: startup_identity_path.clone(),
            agent_id: startup_agent_id.clone(),
        };
        let restore_identity_path = startup_identity_path.clone();
        let restore_agent_id = startup_agent_id.clone();
        let restore_local_host = startup_local_host.clone();
        let handle = tokio::spawn({
            let adapter = startup_libvirt.clone();
            let network = Arc::clone(&startup_network);
            async move {
                let tap_restorer = NetworkStartupTapRestore {
                    network,
                    fabric_attachments: startup_fabric_attachments,
                    external_owner: network_owned_by_external_agent,
                    local_host: restore_local_host,
                    identity_path: restore_identity_path,
                    agent_id: restore_agent_id,
                };
                let _ = restore_expected_running_domains(
                    &tap_restorer,
                    &adapter,
                    &restore_journal_refresh,
                    &restore_states,
                )
                .await;
            }
        });
        *startup_restore_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle);
        Ok::<(), AgentError>(())
    };
    let executor = Arc::new(LibvirtCommandExecutor {
        adapter: libvirt.clone(),
        artifact_root,
        image_materializer: o3k_compute_agent::ImageMaterializer::open(
            o3k_compute_agent::ArtifactStore::open(
                agent.identity_file().with_extension("artifacts"),
                agent_id.clone(),
            )?,
            service_root.join("image-cache"),
            2 * 1024 * 1024 * 1024,
        )?,
        network,
        fabric_attachments,
        local_host,
        dhcp,
        max_disk_gb: config.capabilities.max_disk_gb,
        network_owned_by_external_agent,
        guest_hardware,
    });
    info!(
        endpoint = %config.endpoint,
        host_label = %config.host_label,
        bridge = %bridge_name,
        network_root = %network_root.display(),
        network_owned_by_external_agent,
        "o3k-compute starting"
    );
    let health_addr = env::var("O3K_COMPUTE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9100".to_owned())
        .parse::<SocketAddr>()?;
    let state = HealthState {
        agent: agent.clone(),
        agent_id: agent_id.clone(),
        software_version: config.software_version.clone(),
        capabilities: config.capabilities.clone(),
        libvirt_ready,
        libvirt_error,
        metrics: o3k_metrics::Metrics::with_max_series(4),
    };
    let health_server = axum::serve(TcpListener::bind(health_addr).await?, health_router(state));
    tokio::select! {
        result = agent.run_with_executor_after_registration(shutdown_signal(), executor, startup_admission) => {
            stop_restore_task(&restore_task).await;
            result?;
        }
        result = health_server.with_graceful_shutdown(shutdown_signal()) => {
            stop_restore_task(&restore_task).await;
            result?;
        }
    }
    info!("o3k-compute stopped");
    Ok(())
}

async fn stop_restore_task(restore_task: &Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>) {
    let task = restore_task
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(task) = task {
        task.abort();
        let _ = task.await;
    }
}

fn health_router(state: HealthState) -> Router {
    Router::new()
        .route("/healthz", get(liveness))
        .route("/readyz", get(readiness))
        .route("/metrics", get(metrics))
        .with_state(state)
}

async fn liveness() -> impl IntoResponse {
    (StatusCode::OK, "{\"status\":\"alive\"}\n")
}

/// The 200 `/readyz` body (issue #617): the existing `status` key plus the
/// agent's live, loopback-only identity. `agent_epoch` is omitted until the
/// control plane has validated the current registration — a ready agent has
/// always published one first, but the field stays `skip_serializing_if None`
/// so the doctor can parse leniently. No secrets.
#[derive(serde::Serialize)]
struct ReadyBody {
    status: &'static str,
    agent_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_epoch: Option<String>,
    software_version: String,
    capabilities: ReadyCapabilities,
}

#[derive(serde::Serialize)]
struct ReadyCapabilities {
    max_vcpus: u32,
    max_memory_mib: u64,
    max_disk_gb: u64,
}

async fn readiness(State(state): State<HealthState>) -> impl IntoResponse {
    if state.agent.is_ready() && state.libvirt_ready {
        let body = ReadyBody {
            status: "ready",
            agent_id: state.agent_id.clone(),
            agent_epoch: state.agent.current_epoch().await,
            software_version: state.software_version.clone(),
            capabilities: ReadyCapabilities {
                max_vcpus: state.capabilities.max_vcpus,
                max_memory_mib: state.capabilities.max_memory_mib,
                max_disk_gb: state.capabilities.max_disk_gb,
            },
        };
        let body = match serde_json::to_string(&body) {
            Ok(serialized) => serialized,
            // Plain string/integer fields cannot fail JSON serialization;
            // never panic on the health path.
            Err(_) => "{\"status\":\"ready\"}".to_owned(),
        };
        (StatusCode::OK, format!("{body}\n"))
    } else {
        let error = state
            .libvirt_error
            .as_deref()
            .unwrap_or("control plane is not connected");
        (
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "{{\"status\":\"not_ready\",\"reason\":{}}}\n",
                serde_json::to_string(error).unwrap_or_else(|_| "\"unavailable\"".to_owned())
            ),
        )
    }
}

fn render_compute_metrics(metrics: &o3k_metrics::Metrics, ready: bool) -> String {
    metrics.set_gauge(
        "o3k_compute_ready",
        "Whether the compute execution runtime is locally ready (1) or not (0).",
        if ready { 1.0 } else { 0.0 },
        &[("service", "o3k-compute")],
    );
    metrics.render()
}

async fn metrics(State(state): State<HealthState>) -> impl IntoResponse {
    let ready = state.agent.is_ready() && state.libvirt_ready;
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, o3k_metrics::CONTENT_TYPE)],
        render_compute_metrics(&state.metrics, ready),
    )
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}

struct StartupLibvirtResolution {
    libvirt_ready: bool,
    libvirt_error: Option<String>,
    guest_hardware: Option<o3k_libvirt::GuestHardware>,
    projected_capabilities: Option<o3k_provider_contract::compute_proto::Capabilities>,
}

/// Validates discovered libvirt capabilities and the selected guest hardware
/// before any libvirt readiness is advertised. Both capability discovery
/// failures and unsupported machine/CPU selections fail closed (`ready=false`).
fn resolve_startup_libvirt(
    capabilities: Result<o3k_libvirt::LibvirtCapabilities, o3k_libvirt::LibvirtError>,
    config: &o3k_libvirt::LibvirtConfig,
) -> StartupLibvirtResolution {
    match capabilities {
        Ok(capabilities) => {
            let projected = capabilities.to_protocol_capabilities();
            match o3k_libvirt::resolve_guest_hardware(config, &capabilities) {
                Ok(hardware) => StartupLibvirtResolution {
                    libvirt_ready: true,
                    libvirt_error: None,
                    guest_hardware: Some(hardware),
                    projected_capabilities: Some(projected),
                },
                Err(error) => StartupLibvirtResolution {
                    libvirt_ready: false,
                    libvirt_error: Some(error.to_string()),
                    guest_hardware: None,
                    projected_capabilities: None,
                },
            }
        }
        Err(error) => StartupLibvirtResolution {
            libvirt_ready: false,
            libvirt_error: Some(error.to_string()),
            guest_hardware: None,
            projected_capabilities: None,
        },
    }
}

fn libvirt_config_values(
    cpu_mode: Option<&str>,
    cpu_model: Option<&str>,
    machine_type: Option<&str>,
) -> Result<LibvirtConfig, Box<dyn std::error::Error>> {
    Ok(LibvirtConfig {
        cpu_mode: o3k_libvirt::GuestCpuMode::from_config(cpu_mode, cpu_model)?,
        machine_type: o3k_libvirt::MachineTypePolicy::from_config(machine_type)?,
        ..Default::default()
    })
}

fn libvirt_config_from_env() -> Result<LibvirtConfig, Box<dyn std::error::Error>> {
    let cpu_mode = env::var("O3K_COMPUTE_CPU_MODE").ok();
    let cpu_model = env::var("O3K_COMPUTE_CPU_MODEL").ok();
    let machine_type = env::var("O3K_COMPUTE_MACHINE_TYPE").ok();
    libvirt_config_values(
        cpu_mode.as_deref(),
        cpu_model.as_deref(),
        machine_type.as_deref(),
    )
}

fn config_from_env() -> Result<AgentConfig, Box<dyn std::error::Error>> {
    let data_dir = PathBuf::from(
        env::var("O3K_COMPUTE_DATA_DIR").unwrap_or_else(|_| "./compute-data".to_owned()),
    );
    let endpoint = env::var("O3K_COMPUTE_CONTROL_ENDPOINT")
        .unwrap_or_else(|_| "https://127.0.0.1:50051".to_owned());
    let server_name =
        env::var("O3K_COMPUTE_SERVER_NAME").unwrap_or_else(|_| "o3k-control-plane".to_owned());
    let host_label =
        env::var("O3K_COMPUTE_HOST_LABEL").unwrap_or_else(|_| "compute-host".to_owned());
    let software_version =
        env::var("O3K_COMPUTE_VERSION").unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_owned());
    let tls_dir = PathBuf::from(
        env::var("O3K_COMPUTE_TLS_DIR").unwrap_or_else(|_| "./compute-tls".to_owned()),
    );
    Ok(AgentConfig {
        endpoint,
        server_name,
        tls: TlsFiles {
            ca_certificate: tls_dir.join("ca.pem"),
            certificate: tls_dir.join("agent.pem"),
            private_key: tls_dir.join("agent-key.pem"),
        },
        identity_file: data_dir.join("agent-id"),
        agent_epoch: env::var("O3K_COMPUTE_AGENT_EPOCH").ok(),
        host_label,
        software_version,
        heartbeat_interval: Duration::from_secs(5),
        max_reconnect_delay: Duration::from_secs(30),
        capabilities: o3k_provider_contract::compute_proto::Capabilities {
            architecture: env::consts::ARCH.to_owned(),
            agent_provider_name: "o3k-compute".to_owned(),
            agent_provider_version: env!("CARGO_PKG_VERSION").to_owned(),
            max_disk_gb: env::var("O3K_COMPUTE_MAX_DISK_GB")
                .unwrap_or_else(|_| "0".to_owned())
                .parse()?,
            ..Default::default()
        },
    })
}

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests;
