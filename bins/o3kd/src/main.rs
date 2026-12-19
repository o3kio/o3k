use o3kd::composition;
mod api_tls;
mod remote_listener;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

/// Hard bound on the API-serve connection drain once the shutdown signal
/// fires. A stalled client must not delay the authenticated backup handoff
/// past the executor's overall deadline; on expiry the serve future is
/// dropped, which closes the listener (axum 0.8 detaches connection tasks,
/// so stalled handlers keep running until process exit), and the bounded
/// writer drain begins either way.
const SERVE_DRAIN_BOUND: std::time::Duration = std::time::Duration::from_secs(15);

struct TlsConfigurations {
    api: Option<(std::net::SocketAddr, std::sync::Arc<rustls::ServerConfig>)>,
    remote: Option<(
        std::net::SocketAddr,
        std::sync::Arc<rustls::ServerConfig>,
        Vec<remote_listener::ManagementNet>,
    )>,
}

fn tls_configurations_from_environment() -> Result<TlsConfigurations, Box<dyn std::error::Error>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let api = api_tls::from_environment()?;
    let remote = remote_listener::from_environment()?;
    Ok(TlsConfigurations { api, remote })
}

#[cfg(target_os = "linux")]
fn verify_startup_authority(
    data_dir: &std::path::Path,
    backend: o3k_config::DatabaseBackend,
) -> Result<Option<o3k_native_api::installation::EarlyAccessInstallation>, Box<dyn std::error::Error>>
{
    let backend = match backend {
        o3k_config::DatabaseBackend::Postgres => "postgresql",
        o3k_config::DatabaseBackend::Sqlite => "sqlite",
    };
    Ok(
        o3k::recovery_installation::verify_control_plane_startup_identity(data_dir, backend)
            .map_err(std::io::Error::other)?
            .map(
                |installation| o3k_native_api::installation::EarlyAccessInstallation {
                    format: installation.format,
                    profile: installation.profile,
                    authority: installation.authority,
                    installation_id: installation.installation_id,
                    site_id: installation.site_id,
                    release_version: installation.release_version,
                    release_artifact_sha256: installation.release_artifact_sha256,
                },
            ),
    )
}

#[cfg(not(target_os = "linux"))]
fn non_linux_startup_refusal() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "o3kd requires Linux host support: startup installation authority verification and store locking are unavailable on non-Linux hosts",
    )
}

/// Non-Linux hosts have no Linux installation-authority or store-lock
/// support; the daemon must fail closed before binding listeners or opening
/// canonical state.
#[cfg(not(target_os = "linux"))]
fn verify_startup_authority(
    _data_dir: &std::path::Path,
    _backend: o3k_config::DatabaseBackend,
) -> Result<Option<o3k_native_api::installation::EarlyAccessInstallation>, Box<dyn std::error::Error>>
{
    Err(non_linux_startup_refusal().into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Fail closed before parsing configuration (including any configured
    // file read), binding listeners, or touching canonical state.
    #[cfg(not(target_os = "linux"))]
    return Err(non_linux_startup_refusal().into());
    #[allow(unreachable_code)]
    let config = o3k_config::Config::from_sources(std::env::args(), std::env::vars())?;
    // Verify the installed selector before acquiring the store lock, binding
    // the API listener, or opening canonical state. A custom TestLab data
    // directory remains accepted only when no installed release authority
    // claims this host.
    let verified_installation =
        verify_startup_authority(&config.data_dir, config.database_backend)?;
    let subscriber =
        tracing_subscriber::fmt().with_env_filter(EnvFilter::try_new(&config.log_filter)?);
    match config.log_format {
        o3k_config::LogFormat::Json => subscriber.json().init(),
        o3k_config::LogFormat::Pretty => subscriber.pretty().init(),
    }

    let listen_addr = config.listen_addr;
    let metrics_listen_addr = config.metrics_listen_addr;
    let data_dir = config.data_dir.clone();
    let provider = config.provider;
    // Acquire the lifetime store guard and reject restore quarantine before
    // opening even an API listener. Keep the exact guard through composition
    // and daemon shutdown.
    let startup_dir = data_dir.clone();
    let database_backend = config.database_backend;
    let startup_guard = tokio::task::spawn_blocking(move || {
        composition::acquire_startup_guard(&startup_dir, database_backend)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| std::io::Error::other(format!("startup guard task failed: {error}")))?
    .map_err(std::io::Error::other)?;
    let tls_configurations = tls_configurations_from_environment()?;
    let tls_listener = tls_configurations.api;
    // Remote enrollment is separately configured, mTLS protected, and
    // disabled unless all ADR-0194 environment inputs are present. Bind its
    // socket before composition starts so an explicitly enabled listener
    // cannot leave a partially started daemon after a bind failure.
    let remote_listener = match tls_configurations.remote {
        Some((address, tls, allowlist)) => {
            Some((TcpListener::bind(address).await?, tls, allowlist))
        }
        None => None,
    };
    api_tls::validate_plaintext_listener(
        listen_addr,
        plaintext_listener_requires_loopback(tls_listener.is_some(), remote_listener.is_some()),
    )
    .map_err(std::io::Error::other)?;
    // Bind before composition starts workers or opens canonical storage, so a
    // bind failure cannot leave detached background tasks behind the lock.
    let listener = TcpListener::bind(listen_addr).await?;
    // The optional dedicated metrics listener is disabled by default, loopback
    // only (validated by configuration), and separate from the public API and
    // readiness listeners. Bind it before composition for the same reason.
    let metrics_listener = match metrics_listen_addr {
        Some(address) => Some(TcpListener::bind(address).await?),
        None => None,
    };
    let composition = composition::build_composition_with_guard_and_installation(
        config,
        startup_guard,
        verified_installation,
    )
    .await?;

    let mut remote_task = remote_listener.map(|(listener, tls, allowlist)| {
        let native_state = <o3k_native_api::NativeApiState as axum::extract::FromRef<
            o3k_api::AppState,
        >>::from_ref(&composition.state);
        let router = o3k_native_api::remote_enrollment::remote_router(native_state);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let result = remote_listener::serve(listener, tls, allowlist, router).await;
            let _ = done_tx.send(result);
        });
        (task, done_rx)
    });

    // Optional authenticated backup handoff control channel (PP.6). A missing
    // sibling `o3k` executable or a bind failure disables backups with a
    // warning; ordinary daemon operation is unaffected (fail-closed semantics
    // apply to the lock handoff itself, not to daemon liveness).
    #[cfg(target_os = "linux")]
    let mut backup_control = match composition::expected_backup_executor(&data_dir) {
        Some(expected) => composition::backup::start_backup_control(&expected, &data_dir),
        None => {
            tracing::warn!(
                "backup control listener unavailable: sibling o3k executable not found; \
                 backups disabled"
            );
            None
        }
    };
    // Backup handoff is Linux-only; this binding only mirrors the shape of
    // the Linux arm (nothing consumes it off-Linux).
    #[cfg(not(target_os = "linux"))]
    let _backup_control: Option<()> = None;

    info!(
        address = %listen_addr,
        data_dir = %data_dir.display(),
        provider = ?provider,
        "o3kd listening"
    );

    let serve_state = composition.state.clone();
    if let Some((address, config)) = tls_listener {
        let listener = TcpListener::bind(address).await?;
        info!(%address, "authenticated controller HTTPS listener enabled");
        tokio::spawn(api_tls::serve(
            listener,
            config,
            o3k_api::router_with_state(composition.state.clone()),
        ));
    }
    let shutdown_state = composition.state.clone();
    #[cfg(target_os = "linux")]
    let graceful_shutdown = composition::shutdown_signal_with_backup(
        shutdown_state,
        backup_control.as_ref().map_or_else(
            || std::sync::Arc::new(tokio::sync::Notify::new()),
            composition::backup::BackupControl::shutdown_notify,
        ),
    );
    #[cfg(not(target_os = "linux"))]
    let graceful_shutdown = composition::shutdown_signal(shutdown_state);
    // Bound the post-signal connection drain: the wrapped signal future
    // notifies `serve_shutdown_began` the moment shutdown initiates, and the
    // serve gets at most `SERVE_DRAIN_BOUND` from then to finish. On expiry
    // the select drops the serve future, which closes only the listener
    // (axum 0.8 detaches connection tasks, so stalled handlers run until
    // process exit), and the bounded writer drain below begins either way.
    let serve_shutdown_began = std::sync::Arc::new(tokio::sync::Notify::new());
    let (metrics_shutdown_tx, metrics_shutdown_rx) = tokio::sync::watch::channel(false);
    let serve_graceful_shutdown = {
        let serve_shutdown_began = std::sync::Arc::clone(&serve_shutdown_began);
        async move {
            graceful_shutdown.await;
            let _ = metrics_shutdown_tx.send(true);
            serve_shutdown_began.notify_one();
        }
    };
    let metrics_shutdown_observer = metrics_shutdown_rx.clone();
    let mut metrics_task = metrics_listener.map(|listener| {
        let metrics = composition.metrics.clone();
        let mut metrics_shutdown_rx = metrics_shutdown_rx.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        info!(
            address = ?metrics_listen_addr,
            "o3kd bounded metrics listener enabled on loopback"
        );
        let task = tokio::spawn(async move {
            let router = axum::Router::new().route(
                "/metrics",
                axum::routing::get(move || {
                    let metrics = metrics.clone();
                    async move {
                        (
                            [(axum::http::header::CONTENT_TYPE, o3k_metrics::CONTENT_TYPE)],
                            metrics.render(),
                        )
                    }
                }),
            );
            let shutdown = async move {
                if !*metrics_shutdown_rx.borrow() {
                    let _ = metrics_shutdown_rx.changed().await;
                }
            };
            let result = axum::serve(listener, router)
                .with_graceful_shutdown(shutdown)
                .await;
            let _ = done_tx.send(result);
        });
        (task, done_rx)
    });
    let serve = axum::serve(
        listener,
        o3k_api::router_with_state(serve_state)
            .into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(serve_graceful_shutdown);
    let serve_result = tokio::select! {
        result = serve => result,
        remote_result = async {
            let Some((_, done)) = remote_task.as_mut() else {
                return std::future::pending::<Result<(), std::io::Error>>().await;
            };
            match done.await {
                Ok(Ok(())) => Err(std::io::Error::other(
                    "remote enrollment listener stopped unexpectedly",
                )),
                Ok(Err(error)) => Err(error),
                Err(_) => Err(std::io::Error::other(
                    "remote enrollment listener task failed",
                )),
            }
        } => {
            if let Err(error) = &remote_result {
                tracing::error!(error = %error, "remote enrollment listener stopped; shutting down o3kd");
            }
            remote_result
        },
        metrics_result = async {
            let Some((_, done)) = metrics_task.as_mut() else {
                return std::future::pending::<Result<(), std::io::Error>>().await;
            };
            let exit = match done.await {
                Ok(result) => result,
                Err(_) => Err(std::io::Error::other("metrics listener task failed")),
            };
            match metrics_listener_exit_result(exit, *metrics_shutdown_observer.borrow()) {
                Some(result) => result,
                None => std::future::pending::<Result<(), std::io::Error>>().await,
            }
        } => {
            if let Err(error) = &metrics_result {
                tracing::error!(error = %error, "metrics listener stopped; shutting down o3kd");
            }
            metrics_result
        },
        _ = async {
            serve_shutdown_began.notified().await;
            tokio::time::sleep(SERVE_DRAIN_BOUND).await;
        } => {
            tracing::warn!(
                ?SERVE_DRAIN_BOUND,
                "axum serve did not drain after the shutdown signal; closing the listener \
                 (stalled connection handlers run until process exit) and proceeding to the \
                 writer drain"
            );
            Ok(())
        }
    };

    if let Some((task, _)) = remote_task {
        task.abort();
        let _ = task.await;
    }
    if let Some((task, _)) = metrics_task {
        task.abort();
        let _ = task.await;
    }

    let drain = composition.shutdown().await;

    // A backup request ends the serve through the same readiness path as an
    // OS signal; complete the authenticated handoff instead of an ordinary
    // exit. Every failure here retains the drained store lock until process
    // exit (fail closed).
    #[cfg(target_os = "linux")]
    if let Some(control) = backup_control.as_mut()
        && control.was_requested()
    {
        let Some(request) = control.take_accepted().await else {
            // `take_accepted` already logged why. The daemon drained but the
            // authenticated request never arrived; masquerading as an
            // ordinary exit-0 would obscure the failure.
            tracing::error!(
                "backup handoff was requested but the accepted request never arrived; \
                 exiting non-zero"
            );
            std::process::exit(1);
        };
        let handoff_result: Result<(), Box<dyn std::error::Error>> = match drain {
            Ok(proof) => {
                match tokio::task::spawn_blocking(move || finish_backup_handoff(proof, request))
                    .await
                {
                    Ok(result) => result.map_err(|error| error.to_string().into()),
                    Err(error) => Err(std::io::Error::other(format!(
                        "backup handoff task failed: {error}"
                    ))
                    .into()),
                }
            }
            Err(error) => {
                request.reject(o3k_store::HandoffRejectReason::DrainFailed);
                Err(error)
            }
        };
        // The API serve must also have ended cleanly; an errored serve is a
        // failed daemon even when the handoff itself succeeded.
        if let Err(error) = serve_result {
            tracing::error!(
                %error,
                "API serve ended with an error during the backup handoff shutdown"
            );
            let error: Box<dyn std::error::Error> = Box::new(error);
            return Err(error);
        }
        handoff_result?;
        return Ok(());
    }

    let _drain_proof = drain_result_for_normal_exit(drain)?;
    serve_result?;
    Ok(())
}

/// Completes the authenticated backup handoff after a successful drain:
/// revalidates the executor against PID reuse, transfers the lifetime store
/// lock, and exits. On any failure the lock is retained until process exit
/// and the process exits non-zero.
#[cfg(target_os = "linux")]
fn finish_backup_handoff(
    proof: composition::ControllerDrainProof,
    mut request: o3k_store::AcceptedBackupRequest,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // The drain took bounded wall-clock time; revalidate against PID reuse
    // before transferring lock ownership.
    if let Err(error) = request.revalidate_peer() {
        tracing::error!(
            %error,
            operation_id = %uuid::Uuid::from_bytes(request.operation_id),
            "backup executor changed while the controller drained; \
             exiting without lock transfer"
        );
        std::process::exit(1);
    }
    let operation_id = uuid::Uuid::from_bytes(request.operation_id);
    match proof.handoff_store_lock(&mut request.stream, std::time::Duration::from_secs(10)) {
        Ok(()) => {
            info!(
                %operation_id,
                "store lock ownership transferred to the backup executor; source exiting"
            );
            // Test-only barrier (feature `backup-test-hooks`): hold the
            // process briefly after the transfer so a failure-injection test
            // can SIGKILL the daemon at the last point where it still exists,
            // proving the executor's capture does not depend on sender
            // survival. Never enabled in release or production builds.
            #[cfg(feature = "backup-test-hooks")]
            test_handoff_barrier();
            Ok(())
        }
        Err(error) => {
            tracing::error!(
                %error,
                %operation_id,
                "store lock handoff failed; lock retained until process exit"
            );
            std::process::exit(1);
        }
    }
}

/// Test-only two-way file barrier (feature `backup-test-hooks`): creates the
/// `O3K_BACKUP_TEST_DAEMON_BARRIER_READY_FILE` after the lock handoff has
/// completed, then polls for `O3K_BACKUP_TEST_DAEMON_BARRIER_WAIT_FILE` before
/// the daemon would ordinarily exit. Bounded; a broken barrier exits 91.
#[cfg(all(feature = "backup-test-hooks", target_os = "linux"))]
fn test_handoff_barrier() {
    use std::time::{Duration, Instant};
    let Some(ready) = std::env::var_os("O3K_BACKUP_TEST_DAEMON_BARRIER_READY_FILE") else {
        return;
    };
    if std::fs::File::create(std::path::PathBuf::from(&ready)).is_err() {
        std::process::exit(91);
    }
    let Some(wait) = std::env::var_os("O3K_BACKUP_TEST_DAEMON_BARRIER_WAIT_FILE") else {
        return;
    };
    let wait = std::path::PathBuf::from(wait);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !wait.exists() {
        if Instant::now() >= deadline {
            std::process::exit(91);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn plaintext_listener_requires_loopback(
    api_tls_enabled: bool,
    remote_enrollment_enabled: bool,
) -> bool {
    api_tls_enabled || remote_enrollment_enabled
}

/// Classifies the metrics listener task outcome. A clean or errored stop after
/// daemon shutdown was requested is expected and waits for the serve branch;
/// any early return or listener failure before shutdown ends `o3kd` with an
/// error and is logged by the select branch.
fn metrics_listener_exit_result(
    exit: Result<(), std::io::Error>,
    shutdown_observed: bool,
) -> Option<Result<(), std::io::Error>> {
    if shutdown_observed {
        return None;
    }
    Some(match exit {
        Ok(()) => Err(std::io::Error::other(
            "metrics listener stopped unexpectedly",
        )),
        Err(error) => Err(error),
    })
}

/// Ordinary daemon exit must remain available for adapters that cannot prove
/// backup quiescence. The drain API itself still returns an error and never
/// supplies a proof for them; its failed-drain guard retains exclusion until
/// process exit. Every other failure remains a failed daemon shutdown.
fn drain_result_for_normal_exit(
    result: Result<composition::ControllerDrainProof, Box<dyn std::error::Error>>,
) -> Result<Option<composition::ControllerDrainProof>, Box<dyn std::error::Error>> {
    match result {
        Ok(proof) => Ok(Some(proof)),
        Err(error)
            if matches!(
                error.downcast_ref::<o3k_store::StoreError>(),
                Some(o3k_store::StoreError::WriterDrainUnavailable)
            ) =>
        {
            info!("controller exiting without backup drain proof: unsupported storage adapter");
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::{api_tls, drain_result_for_normal_exit, metrics_listener_exit_result};

    #[test]
    fn remote_enrollment_requires_loopback_plaintext_api_without_api_tls()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(
            api_tls::validate_plaintext_listener(
                "0.0.0.0:8080".parse()?,
                super::plaintext_listener_requires_loopback(false, true),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn both_tls_listeners_select_provider_before_configuration()
    -> Result<(), Box<dyn std::error::Error>> {
        const CHILD: &str = "O3K_TEST_BOTH_TLS_LISTENERS_PROVIDER_CHILD";
        const RESULT: &str = "O3K_TEST_BOTH_TLS_LISTENERS_PROVIDER_RESULT";

        if std::env::var_os(CHILD).is_some() {
            let configurations = super::tls_configurations_from_environment()?;
            assert!(configurations.api.is_some());
            assert!(configurations.remote.is_some());
            std::fs::write(
                std::env::var_os(RESULT).ok_or("missing result path")?,
                b"ok",
            )?;
            return Ok(());
        }

        let directory = tempfile::tempdir()?;
        let result = directory.path().join("provider-selected");
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/o3k-compute-agent/tests/fixtures");
        let certificate = fixtures.join("server-chain.pem");
        let key = fixtures.join("server-key.pem");
        let ca = fixtures.join("ca.pem");
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "tests::both_tls_listeners_select_provider_before_configuration",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(RESULT, &result)
            .env("O3K_API_TLS_LISTEN_ADDR", "127.0.0.1:0")
            .env("O3K_API_TLS_SERVER_CERTIFICATE", &certificate)
            .env("O3K_API_TLS_SERVER_PRIVATE_KEY", &key)
            .env("O3K_API_TLS_CLIENT_CA", &ca)
            .env("O3K_EA_REMOTE_ENROLLMENT", "1")
            .env("O3K_REMOTE_ENROLLMENT_LISTEN_ADDR", "127.0.0.1:0")
            .env("O3K_REMOTE_ENROLLMENT_TLS_SERVER_CERTIFICATE", certificate)
            .env("O3K_REMOTE_ENROLLMENT_TLS_SERVER_PRIVATE_KEY", key)
            .env("O3K_REMOTE_ENROLLMENT_TLS_CLIENT_CA", ca)
            .env("O3K_REMOTE_ENROLLMENT_MANAGEMENT_CIDRS", "127.0.0.1")
            .output()?;
        assert!(
            output.status.success(),
            "production-order TLS configuration failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(result)?, b"ok");
        Ok(())
    }

    #[test]
    fn unsupported_adapter_allows_normal_exit_without_a_drain_proof() {
        assert!(matches!(
            drain_result_for_normal_exit(Err(o3k_store::StoreError::WriterDrainUnavailable.into())),
            Ok(None)
        ));
    }

    #[test]
    fn failed_writer_drain_still_fails_normal_exit() {
        assert!(
            drain_result_for_normal_exit(
                Err(std::io::Error::other("writer remains active").into())
            )
            .is_err()
        );
    }

    #[test]
    fn metrics_listener_early_stop_or_error_before_shutdown_fails_daemon() {
        let early_stop = metrics_listener_exit_result(Ok(()), false)
            .and_then(Result::err)
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(
            early_stop.contains("metrics listener stopped unexpectedly"),
            "early metrics listener return must fail the daemon: {early_stop}"
        );
        assert!(
            metrics_listener_exit_result(
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "listener failed"
                )),
                false,
            )
            .is_some_and(|result| result
                .is_err_and(|error| { error.kind() == std::io::ErrorKind::BrokenPipe }))
        );
    }

    #[test]
    fn metrics_listener_stop_after_shutdown_is_not_a_daemon_failure() {
        assert!(metrics_listener_exit_result(Ok(()), true).is_none());
        assert!(
            metrics_listener_exit_result(
                Err(std::io::Error::other("listener closed during shutdown")),
                true,
            )
            .is_none()
        );
    }
}

#[cfg(all(test, not(target_os = "linux")))]
mod non_linux_startup_tests {
    use super::{non_linux_startup_refusal, verify_startup_authority};

    #[test]
    fn non_linux_startup_authority_fails_closed() {
        let refusal = non_linux_startup_refusal();
        assert_eq!(refusal.kind(), std::io::ErrorKind::Unsupported);
        assert!(
            refusal.to_string().contains("requires Linux host support"),
            "pre-config startup refusal must explain the Linux-only gate: {refusal}"
        );
        let error = verify_startup_authority(
            std::path::Path::new("/nonexistent"),
            o3k_config::DatabaseBackend::Sqlite,
        )
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
        assert!(
            error.contains("requires Linux host support"),
            "startup authority must explain the Linux-only refusal: {error}"
        );
    }
}
