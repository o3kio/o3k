use super::unix_time_millis;
#[cfg(test)]
use o3k_store::NetworkPlanWorkRepository;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

mod binding;
mod config;
mod dispatcher;
mod fabric;
mod lease;

#[cfg(test)]
use binding::select_active_external_realm;
pub(crate) use binding::{NetworkBindingProjector, public_allocator_from_env};
pub(crate) use config::{
    enroll_fabric_hosts_from_env, network_dispatcher_from_env, validate_fabric_control_targets,
};
#[cfg(test)]
use fabric::recover_fabric_state;
pub(crate) use fabric::{FabricRealmReconciler, spawn_fabric_recovery};
pub(crate) use lease::NetworkLeaseTaskRegistry;
use lease::{AgentControlLeaseGuard, RealmReconciliationLease};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkAgentControlTarget {
    host_id: String,
    agent_id: String,
    agent_epoch: String,
    endpoint: String,
    tls_server_name: String,
}

#[derive(Clone)]
struct NetworkAgentTransport {
    endpoint: String,
    server_name: String,
}

#[derive(Clone)]
pub(crate) struct NetworkAgentDispatcher {
    legacy_target: Option<NetworkAgentTransport>,
    /// Indexed by stable host identity. Network-agent IDs and epochs belong
    /// only to this independent execution directory.
    fabric_targets: BTreeMap<String, NetworkAgentControlTarget>,
    control: Option<NetworkAgentControlLease>,
    lease_tasks: NetworkLeaseTaskRegistry,
    control_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) ca_certificate: PathBuf,
    pub(crate) client_certificate: PathBuf,
    pub(crate) client_key: PathBuf,
    #[cfg(test)]
    pre_supersession_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    #[cfg(test)]
    supersession_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    #[cfg(test)]
    result_persistence_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
}

#[derive(Clone)]
struct NetworkAgentControlLease {
    coordination: Arc<dyn o3k_store::CoordinationRepository>,
    durable: Arc<dyn o3k_store::DurableStore>,
    controller_id: o3k_store::ControllerId,
    controller_epoch: o3k_store::ControllerEpoch,
}

#[derive(Clone)]
enum FabricWorkDispatch {
    New,
    Supersede { command_id: String, revision: u64 },
    ExistingSuccessor { command_id: String },
}

struct RealmPlanAttempt<'a> {
    operation_id: Uuid,
    deadline_unix_ms: u64,
    lease: &'a RealmReconciliationLease,
    historical: Option<&'a o3k_store::NetworkPlanWorkRecord>,
}

struct LatestRealmHostWork {
    record: o3k_store::NetworkPlanWorkRecord,
    command: o3k_network::NetworkPlanCommand,
}

/// Durable plan history is the cleanup authority when a host disappears from
/// the current canonical endpoint directory. Realm generation, rather than
/// history listing order, selects the latest ownership-relevant host command
/// (including Apply/Remove/Apply).
fn latest_realm_host_work(
    history: Vec<o3k_store::NetworkPlanWorkRecord>,
    realm_id: Uuid,
) -> Result<BTreeMap<String, LatestRealmHostWork>, String> {
    let mut latest: BTreeMap<String, (u64, LatestRealmHostWork)> = BTreeMap::new();
    for record in history {
        let command: o3k_network::NetworkPlanCommand = serde_json::from_slice(&record.snapshot)
            .map_err(|_| format!("durable network plan {} is corrupt", record.command_id))?;
        let Some(fabric) = command.plan.fabric.as_ref() else {
            continue;
        };
        if fabric.realm_id != realm_id {
            continue;
        }
        let command_id = Uuid::parse_str(&record.command_id).map_err(|_| {
            format!(
                "durable Fabric command {} has an invalid ID",
                record.command_id
            )
        })?;
        if command.command_id != command_id
            || command.operation_id != record.operation_id
            || command.idempotency_key != record.idempotency_key
            || command.target.agent_id != record.target_agent_id
            || command.plan.node_id != record.target_host_id
            || fabric.local_host != record.target_host_id
        {
            return Err(format!(
                "durable Fabric plan {} has conflicting cleanup ownership",
                record.command_id
            ));
        }
        let generation = command
            .plan
            .resource_generations
            .get(&realm_id)
            .copied()
            .ok_or_else(|| {
                format!(
                    "durable Fabric work {} lacks Realm generation",
                    record.command_id
                )
            })?;
        let host_id = record.target_host_id.clone();
        match latest.get(&host_id) {
            Some((current_generation, _current)) if *current_generation > generation => {}
            Some((current_generation, current)) if *current_generation == generation => {
                if current.record.command_id != record.command_id
                    && current.command.action != command.action
                {
                    return Err(format!(
                        "durable Fabric host {host_id} has conflicting Apply/Remove history at Realm generation {generation}"
                    ));
                }
                if current.record.command_id != record.command_id {
                    return Err(format!(
                        "durable Fabric host {host_id} has ambiguous same-generation command history at Realm generation {generation}"
                    ));
                }
            }
            _ => {
                latest.insert(
                    host_id,
                    (generation, LatestRealmHostWork { record, command }),
                );
            }
        }
    }
    Ok(latest
        .into_iter()
        .map(|(host, (_, latest))| (host, latest))
        .collect())
}

fn realm_host_may_still_own(work: &LatestRealmHostWork) -> bool {
    !(work.command.action == o3k_network::NetworkPlanAction::Remove
        && work.record.state == o3k_store::NetworkPlanWorkState::Succeeded)
}

fn recovery_successor_parent(record: &o3k_store::NetworkPlanWorkRecord) -> Option<&str> {
    record
        .idempotency_key
        .split_once(":successor-of:")
        .map(|(_, suffix)| suffix.split(":agent-epoch:").next().unwrap_or(suffix))
}

fn execution_command_id_for_agent_epoch(command_id: Uuid, agent_epoch: &str) -> Uuid {
    Uuid::new_v5(
        &command_id,
        format!("execution-agent-epoch:{agent_epoch}").as_bytes(),
    )
}

const NETWORK_AGENT_CONTROL_TTL: std::time::Duration = std::time::Duration::from_secs(15);
// Deliberately shorter than the coordination lease. The agent independently
// stops accepting mutations if renewal is lost, even while a stale controller
// still believes its database lease is current.
const NETWORK_AGENT_REMOTE_LEASE: std::time::Duration = std::time::Duration::from_secs(8);
const FABRIC_REALM_LEASE_TTL: std::time::Duration = std::time::Duration::from_secs(30);
const FABRIC_REALM_LEASE_RENEWAL: std::time::Duration = std::time::Duration::from_secs(8);

#[cfg(test)]
mod network_lease_drain_tests {
    use super::{AgentControlLeaseGuard, NetworkLeaseTaskRegistry, RealmReconciliationLease};
    use o3k_store::CoordinationRepository;
    use sqlx::Connection;
    use std::time::Duration;
    use tokio::sync::Notify;

    async fn controlled_guard() -> Result<
        (
            AgentControlLeaseGuard,
            std::sync::Arc<super::super::drain_test_support::ControlledCoordination>,
            NetworkLeaseTaskRegistry,
        ),
        Box<dyn std::error::Error>,
    > {
        controlled_guard_with_registry(NetworkLeaseTaskRegistry::default()).await
    }

    async fn controlled_guard_with_registry(
        registry: NetworkLeaseTaskRegistry,
    ) -> Result<
        (
            AgentControlLeaseGuard,
            std::sync::Arc<super::super::drain_test_support::ControlledCoordination>,
            NetworkLeaseTaskRegistry,
        ),
        Box<dyn std::error::Error>,
    > {
        let store = std::sync::Arc::new(o3k_store::O3kStore::connect_sqlite_memory().await?);
        let coordination = super::super::drain_test_support::ControlledCoordination::new(store);
        let id = o3k_store::ControllerId::new("controlled-network");
        let epoch = o3k_store::ControllerEpoch::new("epoch-1");
        let admission = registry.admit().map_err(std::io::Error::other)?;
        let lease = coordination
            .acquire_work_lease(
                "controlled-network",
                "test",
                &id,
                &epoch,
                Duration::from_secs(15),
            )
            .await?;
        let o3k_store::LeaseAcquireOutcome::Acquired { lease } = lease else {
            return Err("unexpected busy lease".into());
        };
        let guard = AgentControlLeaseGuard::start(
            registry.clone(),
            coordination.clone(),
            "controlled-network".into(),
            id,
            epoch,
            lease.fencing_token,
            admission,
        );
        Ok((guard, coordination, registry))
    }

    #[tokio::test]
    async fn synchronous_renewal_errors_record_lease_loss_and_guard_metrics()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::Ordering;
        let metrics = o3k_metrics::Metrics::new();
        let registry = NetworkLeaseTaskRegistry::default().with_metrics(metrics.clone());
        let (guard, coordination, registry) = controlled_guard_with_registry(registry).await?;
        coordination.renew_error.store(true, Ordering::Release);
        assert!(guard.assert_current().await.is_err());
        let rendered = metrics.render();
        assert!(
            rendered.contains(
                "o3k_lease_losses_total{kind=\"agent_control\",reason=\"assert_renewal_failed\",service=\"o3kd\"} 1"
            ),
            "missing agent-control renewal loss: {rendered}"
        );
        assert!(
            rendered.contains(
                "o3k_lease_guard_rejections_total{kind=\"agent_control\",reason=\"renewal_failed\",service=\"o3kd\"} 1"
            ),
            "missing agent-control renewal guard rejection: {rendered}"
        );
        assert!(
            !rendered.contains(
                "o3k_fencing_rejections_total{kind=\"agent_control\",reason=\"renewal_failed\",service=\"o3kd\"}"
            ),
            "transport/store renewal failure must not be counted as a proven fence rejection: {rendered}"
        );
        drop(coordination);
        drop(guard);
        registry
            .drain(Duration::from_secs(2))
            .await
            .map_err(std::io::Error::other)?;

        let store = std::sync::Arc::new(o3k_store::O3kStore::connect_sqlite_memory().await?);
        let coordination = super::super::drain_test_support::ControlledCoordination::new(store);
        let realm_metrics = o3k_metrics::Metrics::new();
        let realm_registry =
            NetworkLeaseTaskRegistry::default().with_metrics(realm_metrics.clone());
        let controller = o3k_network::NetworkControllerLease {
            controller_id: "controlled-realm".into(),
            controller_epoch: "epoch-1".into(),
            fencing_token: 1,
        };
        let lease = RealmReconciliationLease::acquire(
            realm_registry.clone(),
            coordination.clone(),
            &controller,
            uuid::Uuid::now_v7(),
        )
        .await
        .map_err(std::io::Error::other)?;
        coordination.renew_error.store(true, Ordering::Release);
        assert!(lease.assert_current().await.is_err());
        let rendered = realm_metrics.render();
        assert!(
            rendered.contains(
                "o3k_lease_losses_total{kind=\"fabric_reconciliation\",reason=\"assert_renewal_failed\",service=\"o3kd\"} 1"
            ),
            "missing fabric renewal loss: {rendered}"
        );
        assert!(
            rendered.contains(
                "o3k_lease_guard_rejections_total{kind=\"fabric_reconciliation\",reason=\"renewal_failed\",service=\"o3kd\"} 1"
            ),
            "missing fabric renewal guard rejection: {rendered}"
        );
        assert!(
            !rendered.contains(
                "o3k_fencing_rejections_total{kind=\"fabric_reconciliation\",reason=\"renewal_failed\",service=\"o3kd\"}"
            ),
            "transport/store renewal failure must not be counted as a proven fence rejection: {rendered}"
        );
        drop(coordination);
        drop(lease);
        realm_registry
            .drain(Duration::from_secs(2))
            .await
            .map_err(std::io::Error::other)?;
        Ok(())
    }

    #[tokio::test]
    async fn dropped_network_guard_waits_for_blocked_relinquishment()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::Ordering;
        let (guard, coordination, registry) = controlled_guard().await?;
        coordination.relinquish.block();
        drop(guard);
        let mut drain = Box::pin(registry.drain(Duration::from_secs(2)));
        tokio::select! {
            result = &mut drain => return Err(format!("drain finished before blocked cleanup: {result:?}").into()),
            () = coordination.relinquish.entered.notified() => {}
        }
        assert_eq!(coordination.relinquish.active.load(Ordering::Acquire), 1);
        coordination.relinquish.release();
        drain.await.map_err(std::io::Error::other)?;
        assert_eq!(coordination.relinquish.active.load(Ordering::Acquire), 0);
        assert!(registry.admit().is_err());
        registry
            .drain(Duration::from_secs(1))
            .await
            .map_err(std::io::Error::other)?;
        assert_eq!(coordination.relinquish.active.load(Ordering::Acquire), 0);
        Ok(())
    }

    #[tokio::test]
    async fn network_quiescence_waits_for_actual_renewal_call()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::Ordering;
        let (guard, coordination, registry) = controlled_guard().await?;
        coordination.renew.block();
        tokio::time::timeout(
            Duration::from_secs(7),
            coordination.renew.entered.notified(),
        )
        .await?;
        assert_eq!(coordination.renew.active.load(Ordering::Acquire), 1);
        drop(guard);
        let mut drain = Box::pin(registry.drain(Duration::from_secs(2)));
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(drain.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        coordination.renew.release();
        drain.await.map_err(std::io::Error::other)?;
        assert_eq!(coordination.renew.active.load(Ordering::Acquire), 0);
        assert_eq!(coordination.relinquish.active.load(Ordering::Acquire), 0);
        assert!(registry.admit().is_err());
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_realm_cleanup_is_owned_by_registry() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::sync::atomic::Ordering;
        let store = std::sync::Arc::new(o3k_store::O3kStore::connect_sqlite_memory().await?);
        let coordination = super::super::drain_test_support::ControlledCoordination::new(store);
        let registry = NetworkLeaseTaskRegistry::default();
        let controller = o3k_network::NetworkControllerLease {
            controller_id: "controlled-realm".into(),
            controller_epoch: "epoch-1".into(),
            fencing_token: 1,
        };
        let mut lease = super::RealmReconciliationLease::acquire(
            registry.clone(),
            coordination.clone(),
            &controller,
            uuid::Uuid::now_v7(),
        )
        .await
        .map_err(std::io::Error::other)?;
        coordination.relinquish.block();
        let mut cleanup = Box::pin(lease.relinquish());
        tokio::select! {
            result = &mut cleanup => return Err(format!("cleanup finished before gate: {result:?}").into()),
            () = coordination.relinquish.entered.notified() => {}
        }
        drop(cleanup);
        drop(lease);
        assert_eq!(coordination.relinquish.active.load(Ordering::Acquire), 0);
        coordination.relinquish.release();
        registry
            .drain(Duration::from_secs(2))
            .await
            .map_err(std::io::Error::other)?;
        assert_eq!(coordination.relinquish.active.load(Ordering::Acquire), 0);
        Ok(())
    }

    #[tokio::test]
    async fn drain_waits_for_an_in_flight_renewal_to_finish()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NetworkLeaseTaskRegistry::default();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let entered = std::sync::Arc::new(Notify::new());
        let release = std::sync::Arc::new(Notify::new());
        let task_entered = entered.clone();
        let task_release = release.clone();
        let renewal = tokio::spawn(async move {
            task_entered.notify_one();
            // Models a coordination call already in flight when the close
            // signal arrives; it must finish before join.
            task_release.notified().await;
            drop(stopped);
        });
        let tracked = registry.register(stop, renewal);
        entered.notified().await;
        tracked.request_stop();
        let drain_registry = registry.clone();
        let drain = tokio::spawn(async move { drain_registry.drain(Duration::from_secs(2)).await });
        tokio::task::yield_now().await;
        assert!(
            !drain.is_finished(),
            "drain returned while a renewal was in flight"
        );
        release.notify_one();
        drain
            .await
            .map_err(std::io::Error::other)?
            .map_err(std::io::Error::other)?;
        Ok(())
    }

    #[tokio::test]
    async fn network_drain_closes_admission_and_rejects_live_owners()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = NetworkLeaseTaskRegistry::default();
        let mut admission = registry.admit().map_err(std::io::Error::other)?;
        admission.resolved = true;
        assert!(registry.drain(Duration::from_secs(1)).await.is_err());
        assert!(registry.admit().is_err());
        drop(admission);
        assert!(registry.drain(Duration::from_secs(1)).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_network_drain_cannot_later_report_success() {
        let registry = NetworkLeaseTaskRegistry::default();
        let (stop, _stopped) = tokio::sync::oneshot::channel();
        let release = std::sync::Arc::new(Notify::new());
        let task_release = release.clone();
        registry.register(
            stop,
            tokio::spawn(async move { task_release.notified().await }),
        );
        let mut drain = Box::pin(registry.drain(Duration::from_secs(1)));
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(drain.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(drain);
        release.notify_one();
        assert!(registry.drain(Duration::from_secs(1)).await.is_err());
    }

    #[tokio::test]
    async fn failed_relinquishment_cannot_be_counted_as_drained() {
        let registry = NetworkLeaseTaskRegistry::default();
        registry.mark_cleanup_failed();
        assert!(registry.drain(Duration::from_secs(1)).await.is_err());
    }

    #[tokio::test]
    async fn dropped_guard_stops_renewal_and_registry_completes_cleanup()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3kd-network-drop-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&root)?;
        let store = std::sync::Arc::new(
            o3k_store::unified::O3kStore::connect_sqlite_file(&root.join("state.sqlite")).await?,
        );
        let coordination: std::sync::Arc<dyn CoordinationRepository> = store;
        let controller_id = o3k_store::ControllerId::new("network-drop-test");
        let controller_epoch = o3k_store::ControllerEpoch::new("epoch-1");
        let work_key = "agent:drop-test";
        let lease = match coordination
            .acquire_work_lease(
                work_key,
                "agent_stream",
                &controller_id,
                &controller_epoch,
                Duration::from_secs(15),
            )
            .await?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                return Err("unexpected busy lease".into());
            }
        };
        let registry = NetworkLeaseTaskRegistry::default();
        let guard = AgentControlLeaseGuard::start(
            registry.clone(),
            coordination.clone(),
            work_key.to_owned(),
            controller_id.clone(),
            controller_epoch.clone(),
            lease.fencing_token,
            registry.admit().map_err(std::io::Error::other)?,
        );
        let renewal = guard.renewal.clone();
        drop(guard);

        registry.drain(Duration::from_secs(1)).await?;
        let renewal = renewal.join.lock().await;
        assert!(
            renewal.is_none(),
            "drain must consume the joined renewal handle"
        );
        drop(renewal);
        let successor_id = o3k_store::ControllerId::new("network-drop-successor");
        let successor_epoch = o3k_store::ControllerEpoch::new("epoch-2");
        let successor = coordination
            .acquire_work_lease(
                work_key,
                "agent_stream",
                &successor_id,
                &successor_epoch,
                Duration::from_secs(15),
            )
            .await?;
        assert!(
            matches!(successor, o3k_store::LeaseAcquireOutcome::Acquired { .. }),
            "owned cleanup must expire the fenced lease before drain succeeds"
        );
        assert!(registry.drain(Duration::from_secs(1)).await.is_ok());
        drop(coordination);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn failed_real_relinquishment_blocks_network_drain()
    -> Result<(), Box<dyn std::error::Error>> {
        let root =
            std::env::temp_dir().join(format!("o3kd-network-release-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&root)?;
        let database_path = root.join("state.sqlite");
        let store = std::sync::Arc::new(
            o3k_store::unified::O3kStore::connect_sqlite_file(&database_path).await?,
        );
        let coordination: std::sync::Arc<dyn CoordinationRepository> = store;
        let controller_id = o3k_store::ControllerId::new("network-release-test");
        let controller_epoch = o3k_store::ControllerEpoch::new("epoch-1");
        let work_key = "agent:release-test";
        let lease = match coordination
            .acquire_work_lease(
                work_key,
                "agent_stream",
                &controller_id,
                &controller_epoch,
                Duration::from_secs(15),
            )
            .await?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                return Err("unexpected busy lease".into());
            }
        };
        let mut connection =
            sqlx::SqliteConnection::connect(&format!("sqlite://{}", database_path.display()))
                .await?;
        sqlx::query("CREATE TRIGGER block_network_relinquishment BEFORE UPDATE OF lease_until ON work_leases WHEN OLD.work_key = 'agent:release-test' BEGIN SELECT RAISE(ABORT, 'controlled release failure'); END")
            .execute(&mut connection).await?;
        let registry = NetworkLeaseTaskRegistry::default();
        let mut guard = AgentControlLeaseGuard::start(
            registry.clone(),
            coordination.clone(),
            work_key.to_owned(),
            controller_id.clone(),
            controller_epoch.clone(),
            lease.fencing_token,
            registry.admit().map_err(std::io::Error::other)?,
        );
        assert!(guard.close().await.is_err());
        drop(guard);
        assert!(registry.drain(Duration::from_secs(1)).await.is_err());
        assert!(coordination.inspect_work_lease(work_key).await?.is_some());
        drop(connection);
        drop(coordination);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod dispatcher_tests {
    use super::*;
    use async_trait::async_trait;
    use o3k_network::NetworkPlanDispatcher as _;
    use o3k_store::CanonicalEndpointRepository;
    use o3k_store::CanonicalRealmRepository;
    use o3k_store::NetworkProjectionRepository;
    use o3k_store::OperationRepository;
    use o3k_store::ResourceRepository;
    use o3k_store::{CoordinationRepository, DurableStore};
    use std::collections::BTreeSet;
    use std::sync::Mutex;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::transport::Server;
    use tower::ServiceExt;

    // These recovery tests use the shared destructive PostgreSQL test
    // database. Keep their reset-and-exercise sequence exclusive even when
    // the test runner schedules lib tests concurrently.
    static PRODUCTION_MTLS_POSTGRES_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    struct TestTaskOwnership {
        network_servers: Vec<tokio::task::JoinHandle<Result<(), tonic::transport::Error>>>,
        reconcilers: Vec<tokio::task::JoinHandle<()>>,
    }

    struct ReopenTestCleanup {
        server: Option<tokio::task::JoinHandle<Result<(), tonic::transport::Error>>>,
        root: std::path::PathBuf,
    }

    impl ReopenTestCleanup {
        async fn stop(&mut self) {
            if let Some(server) = self.server.take() {
                server.abort();
                let _ = server.await;
            }
        }
    }

    impl Drop for ReopenTestCleanup {
        fn drop(&mut self) {
            if let Some(server) = self.server.take() {
                server.abort();
            }
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl TestTaskOwnership {
        fn new() -> Self {
            Self {
                network_servers: Vec::new(),
                reconcilers: Vec::new(),
            }
        }

        async fn stop_and_join(&mut self) -> Result<(), &'static str> {
            let mut all_stopped = true;
            for task in &self.network_servers {
                task.abort();
            }
            for task in &self.reconcilers {
                task.abort();
            }
            for task in self.network_servers.drain(..) {
                match task.await {
                    Err(error) if error.is_cancelled() => {}
                    _ => all_stopped = false,
                }
            }
            for task in self.reconcilers.drain(..) {
                match task.await {
                    Err(error) if error.is_cancelled() => {}
                    _ => all_stopped = false,
                }
            }
            if all_stopped {
                Ok(())
            } else {
                Err("test-owned background task did not stop by cancellation")
            }
        }
    }

    impl Drop for TestTaskOwnership {
        fn drop(&mut self) {
            for task in &self.network_servers {
                task.abort();
            }
            for task in &self.reconcilers {
                task.abort();
            }
        }
    }

    /// Held for a whole recovery test. The mutex serializes these tests within
    /// one process; the connection holds the shared `o3k-shared-test-database`
    /// advisory lock so that their table reset cannot interleave with other
    /// destructive PostgreSQL test groups in separate test processes.
    struct ProductionMtlsPostgresTestGuard {
        _process: tokio::sync::MutexGuard<'static, ()>,
        _database: Option<sqlx::postgres::PgConnection>,
    }

    async fn production_mtls_postgres_test_guard() -> ProductionMtlsPostgresTestGuard {
        use sqlx::Connection as _;

        let process = PRODUCTION_MTLS_POSTGRES_TEST_LOCK.lock().await;
        let database = match std::env::var("O3K_DATABASE_URL") {
            Ok(database_url) => {
                let mut connection = sqlx::postgres::PgConnection::connect(&database_url)
                    .await
                    .expect("connect to the configured PostgreSQL test database");
                o3k_store::conformance::acquire_shared_postgres_test_database_lock(&mut connection)
                    .await
                    .expect("acquire the shared PostgreSQL test-database advisory lock");
                Some(connection)
            }
            Err(_) => None,
        };
        ProductionMtlsPostgresTestGuard {
            _process: process,
            _database: database,
        }
    }

    /// A test compute execution boundary that asks the same production
    /// `DaemonCreateResolver` used by the agent provider to resolve the
    /// request before delegating the synthetic VM operation to the fake.
    /// The HTTP router, ComputeService lifecycle, placement and Fabric path
    /// remain production; only hypervisor execution is controlled here.
    #[derive(Clone)]
    struct HttpResolvedComputeProvider {
        inner: o3k_provider::FakeComputeProvider,
        resolver: Arc<super::super::compute::DaemonCreateResolver>,
        registry: o3k_compute_agent::NodeRegistry,
        resolver_errors: Arc<Mutex<Vec<String>>>,
        lifecycle_events: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl o3k_provider::ComputeProvider for HttpResolvedComputeProvider {
        async fn capabilities(
            &self,
        ) -> Result<o3k_provider::Capabilities, o3k_provider::ProviderError> {
            self.inner.capabilities().await
        }

        async fn create_instance(
            &self,
            request: o3k_provider::CreateInstanceRequest,
        ) -> Result<o3k_provider::Operation, o3k_provider::ProviderError> {
            let target = request
                .placement_provider_id
                .as_deref()
                .ok_or(o3k_provider::ProviderError::InvalidRequest)?;
            let node = o3k_provider::AgentNodeRegistry::snapshot(&self.registry, target)
                .await
                .ok_or(o3k_provider::ProviderError::NotFound)?;
            self.lifecycle_events
                .lock()
                .map_err(|_| o3k_provider::ProviderError::StaleState)?
                .push(format!(
                    "compute_selected:{}:{}:{}",
                    node.agent_id, node.agent_epoch, node.host_id
                ));
            if let Err(error) = self.resolver.resolve_network(&request, &node).await {
                self.resolver_errors
                    .lock()
                    .map_err(|_| o3k_provider::ProviderError::StaleState)?
                    .push(error.to_string());
                return Err(error);
            }
            self.lifecycle_events
                .lock()
                .map_err(|_| o3k_provider::ProviderError::StaleState)?
                .push(format!(
                    "compute_admit:{}:{}:{}",
                    node.agent_id, node.agent_epoch, node.host_id
                ));
            self.inner.create_instance(request).await
        }

        async fn get_instance(
            &self,
            provider_instance_id: &str,
        ) -> Result<o3k_provider::Instance, o3k_provider::ProviderError> {
            self.inner.get_instance(provider_instance_id).await
        }

        async fn delete_instance(
            &self,
            request: o3k_provider::DeleteInstanceRequest,
        ) -> Result<o3k_provider::Operation, o3k_provider::ProviderError> {
            self.inner.delete_instance(request).await
        }

        async fn action_instance(
            &self,
            provider_instance_id: &str,
            action: o3k_provider::InstanceAction,
            operation_id: Uuid,
            idempotency_key: &str,
        ) -> Result<o3k_provider::Operation, o3k_provider::ProviderError> {
            self.inner
                .action_instance(provider_instance_id, action, operation_id, idempotency_key)
                .await
        }

        async fn get_operation(
            &self,
            provider_operation_id: Uuid,
        ) -> Result<o3k_provider::Operation, o3k_provider::ProviderError> {
            self.inner.get_operation(provider_operation_id).await
        }
    }

    #[derive(Clone)]
    struct HttpFabricRealizer {
        plans: Arc<Mutex<Vec<o3k_network::NodeNetworkPlan>>>,
        removes: Arc<Mutex<Vec<o3k_network::NodeNetworkPlan>>>,
        removed_is_proven: Arc<std::sync::atomic::AtomicBool>,
        lifecycle_events: Arc<Mutex<Vec<String>>>,
    }

    impl Default for HttpFabricRealizer {
        fn default() -> Self {
            Self {
                plans: Arc::default(),
                removes: Arc::default(),
                removed_is_proven: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                lifecycle_events: Arc::default(),
            }
        }
    }

    impl o3k_network::NetworkPlanRealizer for HttpFabricRealizer {
        type Error = String;

        fn realize(&mut self, plan: &o3k_network::NodeNetworkPlan) -> Result<(), Self::Error> {
            self.lifecycle_events
                .lock()
                .map_err(|_| "lifecycle event log poisoned".to_owned())?
                .push(format!("fabric_realized:{}", plan.node_id));
            self.plans
                .lock()
                .map_err(|_| "realizer plan log poisoned".to_owned())?
                .push(plan.clone());
            Ok(())
        }

        fn remove(&mut self, plan: &o3k_network::NodeNetworkPlan) -> Result<(), Self::Error> {
            self.lifecycle_events
                .lock()
                .map_err(|_| "lifecycle event log poisoned".to_owned())?
                .push(format!("fabric_remove_mutated:{}", plan.node_id));
            self.removes
                .lock()
                .map_err(|_| "realizer removal log poisoned".to_owned())?
                .push(plan.clone());
            Ok(())
        }

        fn observe(&mut self, _plan: &o3k_network::NodeNetworkPlan) -> Result<bool, Self::Error> {
            Ok(true)
        }

        fn observe_removed(
            &mut self,
            plan: &o3k_network::NodeNetworkPlan,
        ) -> Result<bool, Self::Error> {
            let absent = self
                .removed_is_proven
                .load(std::sync::atomic::Ordering::SeqCst);
            if absent {
                self.lifecycle_events
                    .lock()
                    .map_err(|_| "lifecycle event log poisoned".to_owned())?
                    .push(format!("fabric_remove_absent:{}", plan.node_id));
            }
            Ok(absent)
        }
    }

    async fn http_json(
        app: &axum::Router,
        method: axum::http::Method,
        uri: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> Result<(axum::http::StatusCode, serde_json::Value), Box<dyn std::error::Error>> {
        let (status, value, _) = http_json_with_diagnostic(app, method, uri, token, body).await?;
        Ok((status, value))
    }

    async fn http_json_with_diagnostic(
        app: &axum::Router,
        method: axum::http::Method,
        uri: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> Result<
        (
            axum::http::StatusCode,
            serde_json::Value,
            Option<o3k_api::ComputeErrorDiagnostic>,
        ),
        Box<dyn std::error::Error>,
    > {
        use axum::body::Body;
        use axum::http::{Request, header};
        use tower::ServiceExt;

        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("x-auth-token", token)
            .header("authorization", format!("Bearer {token}"));
        let body = if let Some(body) = body {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&body)?)
        } else {
            Body::empty()
        };
        let response = app.clone().oneshot(request.body(body)?).await?;
        let status = response.status();
        let diagnostic = response
            .extensions()
            .get::<o3k_api::ComputeErrorDiagnostic>()
            .cloned();
        let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024).await?;
        let value = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or_else(
                |_| serde_json::json!({"body": String::from_utf8_lossy(&bytes).to_string()}),
            )
        };
        Ok((status, value, diagnostic))
    }

    async fn wait_for_server_create_convergence(
        app: &axum::Router,
        store: &o3k_store::unified::O3kStore,
        token: &str,
        server_id: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use axum::http::{Method, StatusCode};

        let mut last_state = String::from("server has not reached ACTIVE");
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let (status, body) = http_json(
                    app,
                    Method::GET,
                    &format!("/v2.1/project-a/servers/{server_id}"),
                    token,
                    None,
                )
                .await?;
                if status == StatusCode::OK && body["server"]["status"] == "ACTIVE" {
                    let server_uuid = Uuid::parse_str(server_id)?;
                    let resource = store.get_resource(server_uuid).await?;
                    let create_intent: o3k_provider::CreateInstanceRequest =
                        serde_json::from_str(&resource.desired_state)?;
                    let create_operation = store.get_operation(create_intent.operation_id).await?;
                    last_state = format!(
                        "observed_state:{}, generation:{}, observed_generation:{}, provider_id:{:?}, create_operation={{id:{}, state:{:?}, error_category:{:?}, error_message:{:?}}}",
                        resource.observed_state,
                        resource.generation,
                        resource.observed_generation,
                        resource.provider_id,
                        create_operation.id,
                        create_operation.state,
                        create_operation.error_category,
                        create_operation.error_message,
                    );
                    if resource.observed_state == "ACTIVE"
                        && resource.provider_id.is_some()
                        && create_operation.state == o3k_store::OperationState::Succeeded
                    {
                        return Ok::<(), Box<dyn std::error::Error>>(());
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| {
            format!("server {server_id} create did not durably converge: {last_state}")
        })??;
        Ok(())
    }

    struct HttpFabricBindingExpectation<'a> {
        project_id: &'a str,
        network_id: &'a str,
        realm_id: Uuid,
        port_id: Uuid,
        host_id: &'a str,
        agent_id: &'a str,
        agent_epoch: &'a str,
    }

    async fn wait_for_http_fabric_binding_convergence(
        network: &o3k_network::NetworkService,
        store: &o3k_store::unified::O3kStore,
        expected: HttpFabricBindingExpectation<'_>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let network_id = Uuid::parse_str(expected.network_id)?;
        let mut last_state = String::from("Fabric binding has not converged");
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let port = network
                    .get_port_for_project(expected.project_id, expected.port_id)
                    .await?;
                let realms = network
                    .list_canonical_realms_for_project(expected.project_id, network_id)
                    .await?;
                let active_realm = realms
                    .iter()
                    .find(|realm| realm.id == expected.realm_id && realm.state == "active");
                let history = store.list_network_plan_work_history().await?;
                let latest = latest_realm_host_work(history, expected.realm_id)
                    .map_err(std::io::Error::other)?
                    .remove(expected.host_id);
                let latest_state = latest.as_ref().map(|work| {
                    format!(
                        "action={:?}, generation={:?}, state={:?}, agent={}/{}, command={}",
                        work.command.action,
                        work.command
                            .plan
                            .resource_generations
                            .get(&expected.realm_id),
                        work.record.state,
                        work.record.target_agent_id,
                        work.record.target_agent_epoch,
                        work.record.command_id,
                    )
                });
                last_state = format!(
                    "port={{host:{:?}, state:{:?}}}; active_realm_generation={:?}; latest_host_work={latest_state:?}",
                    port.binding_host,
                    port.binding_state,
                    active_realm.map(|realm| realm.generation),
                );
                if port.binding_host.as_deref() == Some(expected.host_id)
                    && port.binding_state.as_deref() == Some("bound")
                    && let Some(realm) = active_realm
                    && let Some(work) = latest.as_ref()
                    && work.command.action == o3k_network::NetworkPlanAction::Apply
                    && work.record.state == o3k_store::NetworkPlanWorkState::Succeeded
                    && work.record.target_agent_id == expected.agent_id
                    && work.record.target_agent_epoch == expected.agent_epoch
                    && work
                        .command
                        .plan
                        .resource_generations
                        .get(&expected.realm_id)
                        == Some(&realm.generation)
                {
                    return Ok::<(), Box<dyn std::error::Error>>(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| {
            format!("Fabric binding did not durably converge before server deletion: {last_state}")
        })??;
        Ok(())
    }

    async fn wait_for_http_fabric_plan(
        logs: &BTreeMap<String, Arc<std::sync::Mutex<Vec<o3k_network::NodeNetworkPlan>>>>,
        agent_id: &str,
        host_id: &str,
        expected_peers: &BTreeSet<String>,
    ) -> Result<o3k_network::NodeNetworkPlan, Box<dyn std::error::Error>> {
        let wait = async {
            loop {
                let plan = logs
                    .get(agent_id)
                    .ok_or_else(|| std::io::Error::other("missing agent plan log"))?
                    .lock()
                    .map_err(|_| std::io::Error::other("agent plan log poisoned"))?
                    .last()
                    .cloned();
                if let Some(plan) = plan {
                    let fabric = plan.fabric.as_ref();
                    let peers = fabric.map(|fabric| {
                        fabric
                            .peers
                            .iter()
                            .map(|peer| peer.host_id.clone())
                            .collect::<BTreeSet<_>>()
                    });
                    if fabric.is_some_and(|fabric| fabric.local_host == host_id)
                        && peers.as_ref() == Some(expected_peers)
                    {
                        return Ok::<_, std::io::Error>(plan);
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        };
        match tokio::time::timeout(std::time::Duration::from_secs(10), wait).await {
            Ok(result) => Ok(result?),
            Err(_) => {
                let latest = logs
                    .iter()
                    .map(|(id, entries)| {
                        let state = entries
                            .lock()
                            .map(|plans| {
                                plans.last().map(|plan| {
                                    let peers = plan.fabric.as_ref().map(|fabric| {
                                        fabric
                                            .peers
                                            .iter()
                                            .map(|peer| peer.host_id.clone())
                                            .collect::<Vec<_>>()
                                    });
                                    (
                                        plan.fabric
                                            .as_ref()
                                            .map(|fabric| fabric.local_host.clone()),
                                        peers,
                                    )
                                })
                            })
                            .ok()
                            .flatten();
                        (id.clone(), state)
                    })
                    .collect::<Vec<_>>();
                Err(std::io::Error::other(format!(
                    "timed out waiting for {agent_id} on {host_id} with HER peers {expected_peers:?}; latest plans: {latest:?}"
                ))
                .into())
            }
        }
    }

    fn test_inventory() -> BTreeMap<String, o3k_placement::Inventory> {
        BTreeMap::from([
            (
                o3k_placement::VCPU.to_owned(),
                o3k_placement::Inventory {
                    total: 1,
                    reserved: 0,
                    allocation_ratio: 1.0,
                    used: 0,
                },
            ),
            (
                o3k_placement::MEMORY_MB.to_owned(),
                o3k_placement::Inventory {
                    total: 512,
                    reserved: 0,
                    allocation_ratio: 1.0,
                    used: 0,
                },
            ),
            (
                o3k_placement::DISK_GB.to_owned(),
                o3k_placement::Inventory {
                    total: 10,
                    reserved: 0,
                    allocation_ratio: 1.0,
                    used: 0,
                },
            ),
        ])
    }

    #[tokio::test]
    async fn fabric_reconcile_and_delete_share_realm_single_flight_without_global_serialization()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3kd-realm-lock-{}", Uuid::now_v7()));
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let network = o3k_network::NetworkService::open_for_test(&root, store.clone()).await?;
        let durable: Arc<dyn DurableStore> = store.clone();
        let coordination: Arc<dyn CoordinationRepository> = store;
        let reconciler = FabricRealmReconciler {
            network,
            coordination,
            durable,
            registry: Arc::new(o3k_compute_agent::NodeRegistry::default()),
            dispatcher: Arc::new(dispatcher()),
            controller: o3k_network::NetworkControllerLease {
                controller_id: "single-flight-controller".to_owned(),
                controller_epoch: "epoch-1".to_owned(),
                fencing_token: 1,
            },
            fabric_domain_id: Uuid::from_u128(991),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
        };

        let realm_a = Uuid::from_u128(101);
        let realm_b = Uuid::from_u128(202);
        // Both endpoint reconciliation and subnet deletion call this same
        // per-realm lock factory, so they cannot interleave for Realm A.
        let reconcile_lock = reconciler.local_realm_lock(realm_a);
        let delete_lock = reconciler.local_realm_lock(realm_a);
        assert!(Arc::ptr_eq(&reconcile_lock, &delete_lock));
        let held = reconcile_lock.lock().await;
        assert!(delete_lock.try_lock().is_err());

        // An unrelated Realm must remain runnable while Realm A is held.
        let other_realm_lock = reconciler.local_realm_lock(realm_b);
        assert!(other_realm_lock.try_lock().is_ok());
        drop(held);
        assert!(delete_lock.try_lock().is_ok());
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    #[tokio::test]
    async fn supported_http_server_lifecycle_dispatches_incremental_fabric_plans_over_mtls()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut owned_tasks = TestTaskOwnership::new();
        let test_result =
            supported_http_server_lifecycle_dispatches_incremental_fabric_plans_over_mtls_inner(
                &mut owned_tasks,
            )
            .await;
        let teardown_result = owned_tasks.stop_and_join().await;
        match (test_result, teardown_result) {
            (Err(error), Ok(())) => Err(error),
            (Err(error), Err(teardown)) => Err(std::io::Error::other(format!(
                "test failed: {error}; task teardown failed: {teardown}"
            ))
            .into()),
            (Ok(()), Err(error)) => Err(std::io::Error::other(error).into()),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    async fn supported_http_server_lifecycle_dispatches_incremental_fabric_plans_over_mtls_inner(
        owned_tasks: &mut TestTaskOwnership,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use axum::http::{Method, StatusCode};

        let root = std::env::temp_dir().join(format!("o3kd-http-fabric-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root)?;
        // This exact HTTP-to-mTLS lifecycle can be run against either the
        // default isolated SQLite store or a caller-provisioned pristine
        // PostgreSQL database. The explicit variable avoids accidentally
        // directing ordinary unit runs at a shared development database.
        let sqlite_path = root.join("control.sqlite");
        let store = Arc::new(match std::env::var("O3K_TEST_FABRIC_HTTP_POSTGRES_URL") {
            Ok(url) => o3k_store::unified::O3kStore::connect_postgres(&url).await?,
            Err(_) => o3k_store::unified::O3kStore::connect_sqlite_file(&sqlite_path).await?,
        });
        let identity = o3k_identity::testkit::test_service_with_projects(
            "http://127.0.0.1:8080",
            vec![o3k_identity::ExtraProjectSeed {
                project_id: "project-a".to_owned(),
                project_name: "project-a".to_owned(),
                user_id: "user-a".to_owned(),
                user_name: "user-a".to_owned(),
                password: o3k_identity::Secret::new("password-a".to_owned()),
            }],
        )
        .await?;
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), store.clone()).await?;
        let registry = Arc::new(o3k_compute_agent::NodeRegistry::default());
        let hosts = [
            (
                "compute-a",
                "compute-agent-a",
                "compute-epoch-a",
                "network-agent-a",
                "network-epoch-a",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                11_u8,
            ),
            (
                "compute-b",
                "compute-agent-b",
                "compute-epoch-b",
                "network-agent-b",
                "network-epoch-b",
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                12_u8,
            ),
            (
                "compute-c",
                "compute-agent-c",
                "compute-epoch-c",
                "network-agent-c",
                "network-epoch-c",
                "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                13_u8,
            ),
        ];
        let mut target_map = BTreeMap::new();
        let mut realizer_logs = BTreeMap::new();
        let mut removal_logs = BTreeMap::new();
        let mut absence_flags = BTreeMap::new();
        let lifecycle_events = Arc::new(Mutex::new(Vec::new()));
        let agent_d_realizer = HttpFabricRealizer {
            lifecycle_events: lifecycle_events.clone(),
            ..HttpFabricRealizer::default()
        };
        let agent_d_plans = agent_d_realizer.plans.clone();
        let agent_d_removes = agent_d_realizer.removes.clone();
        let agent_d_absence = agent_d_realizer.removed_is_proven.clone();
        let agent_d_journal = root.join("agent-agent-d");
        let agent_d_executor = o3k_network::NetworkPlanExecutor::open(
            &agent_d_journal,
            o3k_network::NetworkAgentIdentity {
                agent_id: "network-agent-d".to_owned(),
                agent_epoch: "network-epoch-d".to_owned(),
            },
            o3k_network::NetworkControllerLease {
                controller_id: String::new(),
                controller_epoch: String::new(),
                fencing_token: 0,
            },
        )?;
        let agent_d_service = o3k_network_bin::agent::NetworkAgentService::new_dynamic(
            agent_d_executor,
            agent_d_realizer.clone(),
        )?;
        let agent_d_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let agent_d_address = agent_d_listener.local_addr()?;
        owned_tasks
            .network_servers
            .push(start_mtls_network_agent(agent_d_listener, agent_d_service).await?);
        target_map.insert(
            "compute-d".to_owned(),
            NetworkAgentControlTarget {
                host_id: "compute-d".to_owned(),
                agent_id: "network-agent-d".to_owned(),
                agent_epoch: "network-epoch-d".to_owned(),
                endpoint: format!("https://{agent_d_address}"),
                tls_server_name: "o3k-control-plane".to_owned(),
            },
        );
        for (
            host_id,
            compute_agent_id,
            compute_epoch,
            network_agent_id,
            network_epoch,
            public_key,
            octet,
        ) in hosts
        {
            network
                .enroll_fabric_host_transport_identity(
                    &o3k_store::FabricHostTransportIdentityRecord {
                        host_id: host_id.to_owned(),
                        agent_id: format!("legacy-fabric-record-{host_id}"),
                        public_key: public_key.to_owned(),
                        underlay_endpoint: format!("192.0.2.{octet}:65001"),
                        fabric_transport_ip: std::net::Ipv4Addr::new(198, 18, 1, octet),
                        provider_version: "0.1.5".to_owned(),
                        fabric_generation: 1,
                        underlay_mtu: 1500,
                        fabric_mtu: 1440,
                        administrative_state: "enabled".to_owned(),
                    },
                    None,
                )
                .await?;
            registry
                .register(&o3k_compute_agent::proto::RegisterRequest {
                    agent_id: compute_agent_id.to_owned(),
                    agent_epoch: compute_epoch.to_owned(),
                    software_version: "http-fabric-test".to_owned(),
                    host_label: host_id.to_owned(),
                    supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                    capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
                })
                .await?;

            let realizer = HttpFabricRealizer {
                lifecycle_events: lifecycle_events.clone(),
                ..HttpFabricRealizer::default()
            };
            realizer_logs.insert(network_agent_id.to_owned(), realizer.plans.clone());
            removal_logs.insert(network_agent_id.to_owned(), realizer.removes.clone());
            absence_flags.insert(
                network_agent_id.to_owned(),
                realizer.removed_is_proven.clone(),
            );
            let executor = o3k_network::NetworkPlanExecutor::open(
                root.join(format!("agent-{network_agent_id}")),
                o3k_network::NetworkAgentIdentity {
                    agent_id: network_agent_id.to_owned(),
                    agent_epoch: network_epoch.to_owned(),
                },
                o3k_network::NetworkControllerLease {
                    controller_id: String::new(),
                    controller_epoch: String::new(),
                    fencing_token: 0,
                },
            )?;
            let service =
                o3k_network_bin::agent::NetworkAgentService::new_dynamic(executor, realizer)?;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            owned_tasks
                .network_servers
                .push(start_mtls_network_agent(listener, service).await?);
            target_map.insert(
                host_id.to_owned(),
                NetworkAgentControlTarget {
                    host_id: host_id.to_owned(),
                    agent_id: network_agent_id.to_owned(),
                    agent_epoch: network_epoch.to_owned(),
                    endpoint: format!("https://{address}"),
                    tls_server_name: "o3k-control-plane".to_owned(),
                },
            );
        }
        let durable: Arc<dyn DurableStore> = store.clone();
        let coordination: Arc<dyn CoordinationRepository> = store.clone();
        let controller_id = "http-fabric-controller";
        let controller_epoch = "epoch-1";
        let dispatcher = Arc::new(NetworkAgentDispatcher {
            legacy_target: None,
            fabric_targets: target_map,
            control: Some(NetworkAgentControlLease {
                coordination: coordination.clone(),
                durable: durable.clone(),
                controller_id: o3k_store::ControllerId::new(controller_id),
                controller_epoch: o3k_store::ControllerEpoch::new(controller_epoch),
            }),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
            control_lock: Arc::new(tokio::sync::Mutex::new(())),
            ca_certificate: network_fixture("ca.pem"),
            client_certificate: network_fixture("agent-chain.pem"),
            client_key: network_fixture("agent-key-pkcs8.pem"),
            pre_supersession_gate: None,
            supersession_gate: None,
            result_persistence_gate: None,
        });
        let fabric_reconciler = Arc::new(FabricRealmReconciler {
            network: network.clone(),
            coordination: coordination.clone(),
            durable: durable.clone(),
            registry: registry.clone(),
            dispatcher: dispatcher.clone(),
            controller: o3k_network::NetworkControllerLease {
                controller_id: controller_id.to_owned(),
                controller_epoch: controller_epoch.to_owned(),
                fencing_token: 1,
            },
            fabric_domain_id: Uuid::from_u128(991),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
        });
        let image = o3k_image::ImageService::open_for_test(
            root.join("images"),
            o3k_image::DEFAULT_MAX_UPLOAD_BYTES,
            store.clone(),
        )
        .await?;
        let config_drive = o3k_config_drive::ConfigDriveStore::open(root.join("config-drive"))?;
        let resolver = Arc::new(super::super::compute::DaemonCreateResolver {
            store: store.clone(),
            image,
            network: network.clone(),
            config_drive,
            network_dispatcher: None,
            fabric_reconciler: Some(fabric_reconciler.clone()),
            network_controller: o3k_network::NetworkControllerLease {
                controller_id: controller_id.to_owned(),
                controller_epoch: controller_epoch.to_owned(),
                fencing_token: 1,
            },
            network_external_realm_id: None,
            network_agent: None,
            public_allocator: None,
        });
        let placement =
            o3k_placement::PlacementLedger::open(root.join("placement"), store.clone()).await?;
        let placement_for_negative_tests = placement.clone();
        for (_, compute_agent_id, _, _, _, _, _) in hosts {
            placement
                .register_provider(compute_agent_id, test_inventory())
                .await?;
        }
        let resolver_errors = Arc::new(Mutex::new(Vec::new()));
        let fake_compute_provider = o3k_provider::FakeComputeProvider::new();
        let compute_provider = HttpResolvedComputeProvider {
            inner: fake_compute_provider.clone(),
            resolver,
            registry: (*registry).clone(),
            resolver_errors: resolver_errors.clone(),
            lifecycle_events: lifecycle_events.clone(),
        };
        let projector: Arc<dyn o3k_compute::PortBindingProjector> =
            Arc::new(NetworkBindingProjector {
                network: network.clone(),
                registry: registry.clone(),
                network_dispatcher: None,
                network_controller: o3k_network::NetworkControllerLease {
                    controller_id: controller_id.to_owned(),
                    controller_epoch: controller_epoch.to_owned(),
                    fencing_token: 1,
                },
                network_external_realm_id: None,
                network_agent: None,
                fabric_reconciler: Some(fabric_reconciler.clone()),
                public_allocator: None,
                unbind_lock: Arc::new(tokio::sync::Mutex::new(())),
            });
        let compute =
            o3k_compute::ComputeService::new_for_test(store.clone(), Arc::new(compute_provider))
                .with_scheduler(o3k_scheduler::Scheduler::new(placement))
                .with_agent_registry(registry.clone())
                .with_binding_projector(projector);
        owned_tasks
            .reconcilers
            .push(compute.spawn_create_convergence_reconciler(1));
        owned_tasks
            .reconcilers
            .push(compute.spawn_lifecycle_convergence_reconciler(1));
        owned_tasks
            .reconcilers
            .push(compute.spawn_orphan_endpoint_reconciler(1));
        let app = o3k_api::router_with_state(
            o3k_api::AppState::new()
                .with_identity(identity)
                .with_compute(compute)
                .with_network(network.clone())
                .with_realm_deletion_workflow(
                    fabric_reconciler.clone() as Arc<dyn o3k_api::RealmDeletionWorkflow>
                ),
        );
        // Keystone's token is deliberately only held in process memory.
        let response = app.clone().oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/v3/auth/tokens")
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(serde_json::json!({
                    "auth": {"identity":{"methods":["password"],"password":{"user":{"name":"user-a","password":"password-a"}}},"scope":{"project":{"name":"project-a"}}}
                }).to_string()))?
        ).await?;
        assert_eq!(response.status(), StatusCode::CREATED);
        let token = response
            .headers()
            .get("x-subject-token")
            .ok_or("missing token")?
            .to_str()?
            .to_owned();

        let run = Uuid::now_v7().simple().to_string();
        let (status, network_json) = http_json(
            &app,
            Method::POST,
            "/v2.0/networks",
            &token,
            Some(serde_json::json!({"network":{"name":format!("fabric-http-{run}")}})),
        )
        .await?;
        assert_eq!(status, StatusCode::CREATED, "{network_json}");
        let network_id = network_json["network"]["id"]
            .as_str()
            .ok_or("network id")?
            .to_owned();
        let (status, subnet_json) = http_json(&app, Method::POST, "/v2.0/subnets", &token,
            Some(serde_json::json!({"subnet":{"network_id":network_id,"name":format!("fabric-subnet-{run}"),"cidr":"10.77.0.0/24","gateway_ip":"10.77.0.1"}}))).await?;
        assert_eq!(status, StatusCode::CREATED, "{subnet_json}");
        let mut port_ids = Vec::new();
        for n in 0..3 {
            let (status, port_json) = http_json(&app, Method::POST, "/v2.0/ports", &token,
                Some(serde_json::json!({"port":{"network_id":network_id,"name":format!("fabric-port-{run}-{n}")}}))).await?;
            assert_eq!(status, StatusCode::CREATED, "{port_json}");
            port_ids.push(
                port_json["port"]["id"]
                    .as_str()
                    .ok_or("port id")?
                    .to_owned(),
            );
        }
        let mut server_ids = Vec::new();
        for (n, port_id) in port_ids.iter().enumerate() {
            let body = serde_json::json!({"server":{"name":format!("fabric-server-{run}-{n}"),"image":{"id":"image-a"},"flavor":{"id":"00000000-0000-0000-0000-000000000001"},"networks":[{"port":port_id}]}});
            let (status, response, create_diagnostic) = http_json_with_diagnostic(
                &app,
                Method::POST,
                "/v2.1/project-a/servers",
                &token,
                Some(body),
            )
            .await?;
            assert_eq!(
                status,
                StatusCode::ACCEPTED,
                "server {n}: {response}; compute_error={create_diagnostic:?}"
            );
            server_ids.push(
                response["server"]["id"]
                    .as_str()
                    .ok_or("server id")?
                    .to_owned(),
            );
            for (host, _, _, network_agent, _, _, _) in hosts {
                let expected_min = match (n, host) {
                    (0, "compute-a") => 1,
                    (1, "compute-a") => 2,
                    (1, "compute-b") => 1,
                    (2, "compute-a") => 3,
                    (2, "compute-b") => 2,
                    (2, "compute-c") => 1,
                    _ => 0,
                };
                if expected_min != 0 {
                    let expected_peers: BTreeSet<_> = (0..=n)
                        .map(|index| format!("compute-{}", ['a', 'b', 'c'][index]))
                        .filter(|participant| participant != host)
                        .collect();
                    let plan = wait_for_http_fabric_plan(
                        &realizer_logs,
                        network_agent,
                        host,
                        &expected_peers,
                    )
                    .await
                    .map_err(|error| {
                        let details = resolver_errors
                            .lock()
                            .map(|errors| errors.clone())
                            .unwrap_or_default();
                        std::io::Error::other(format!("{error}; resolver errors: {details:?}"))
                    })?;
                    let fabric = plan.fabric.as_ref().ok_or("missing Fabric plan")?;
                    assert_eq!(fabric.local_host, host, "host-specific API-derived plan");
                    let peers: BTreeSet<_> = fabric
                        .peers
                        .iter()
                        .map(|peer| peer.host_id.clone())
                        .collect();
                    assert_eq!(
                        peers, expected_peers,
                        "incremental HER for {network_agent} after endpoint {n}"
                    );
                }
            }
            if n == 0 {
                let events = lifecycle_events
                    .lock()
                    .map_err(|_| "lifecycle event log poisoned")?
                    .clone();
                let selected = events
                    .iter()
                    .position(|event| {
                        event == "compute_selected:compute-agent-a:compute-epoch-a:compute-a"
                    })
                    .ok_or("compute A placement event")?;
                let realized = events
                    .iter()
                    .position(|event| event == "fabric_realized:compute-a")
                    .ok_or("Fabric A realization event")?;
                let admitted = events
                    .iter()
                    .position(|event| {
                        event == "compute_admit:compute-agent-a:compute-epoch-a:compute-a"
                    })
                    .ok_or("compute A admission event")?;
                assert!(
                    selected < realized && realized < admitted,
                    "compute placement must resolve host-a, Fabric must realize via its network agent, then compute may admit the VM: {events:?}"
                );
                let history = store.list_network_plan_work_history().await?;
                assert!(
                    history.iter().any(|work| {
                        work.target_host_id == "compute-a"
                            && work.target_agent_id == "network-agent-a"
                            && work.target_agent_epoch == "network-epoch-a"
                    }),
                    "Fabric work must target network-agent-a at its own epoch"
                );
            }
        }
        let realm = store
            .list_canonical_realms("project-a", &Uuid::parse_str(&network_id)?)
            .await?;
        assert_eq!(realm.len(), 1);
        let realm_id = realm[0].id;
        assert_eq!(
            store
                .list_canonical_endpoints("project-a", &realm_id)
                .await?
                .len(),
            3
        );
        let binding = store
            .get_canonical_realm_binding(&Uuid::from_u128(991).to_string(), &realm_id)
            .await?
            .ok_or("VNI binding")?;
        for (agent, logs) in &realizer_logs {
            let plans = logs.lock().map_err(|_| "plan log poisoned")?;
            let plan = plans.last().ok_or("missing dispatched plan")?;
            let fabric = plan.fabric.as_ref().ok_or("missing fabric plan")?;
            assert_eq!(fabric.realm_id, realm_id);
            assert_eq!(
                fabric.encapsulation.provider_segment_id,
                binding.provider_segment_id as u32
            );
            let expected_host = hosts
                .iter()
                .find(|(_, _, _, network_agent, _, _, _)| network_agent == agent)
                .map(|(host, _, _, _, _, _, _)| *host)
                .ok_or("network agent has no host mapping")?;
            assert_eq!(fabric.local_host, expected_host);
            let peer_ids: BTreeSet<_> = fabric
                .peers
                .iter()
                .map(|peer| peer.host_id.clone())
                .collect();
            let own = fabric.local_host.as_str();
            let expected: BTreeSet<String> = ["compute-a", "compute-b", "compute-c"]
                .into_iter()
                .filter(|host| *host != own)
                .map(str::to_owned)
                .collect();
            assert_eq!(peer_ids, expected);
        }
        let observed_hosts: BTreeSet<_> = realizer_logs
            .values()
            .filter_map(|logs| logs.lock().ok().and_then(|plans| plans.last().cloned()))
            .filter_map(|plan| plan.fabric.map(|fabric| fabric.local_host))
            .collect();
        assert_eq!(
            observed_hosts,
            BTreeSet::from([
                "compute-a".to_owned(),
                "compute-b".to_owned(),
                "compute-c".to_owned(),
            ])
        );
        assert!(
            dispatcher
                .transport_for(&fabric_command("network-agent-b", "compute-a"))
                .is_err(),
            "a Fabric plan for compute-a must not route to agent-b or fall back to a legacy target"
        );

        // Simulate a controller context restart without another tenant write.
        // Startup recovery must consume the durable HTTP-created state and
        // regenerate host plans through the same concrete target transports.
        let restarted_reconciler = (*fabric_reconciler).clone();
        recover_fabric_state(&restarted_reconciler, store.as_ref()).await;
        for (agent, logs) in &realizer_logs {
            let plans = logs.lock().map_err(|_| "plan log poisoned")?;
            let fabric = plans
                .last()
                .and_then(|plan| plan.fabric.as_ref())
                .ok_or("recovered plan")?;
            let expected_host = hosts
                .iter()
                .find(|(_, _, _, network_agent, _, _, _)| network_agent == agent)
                .map(|(host, _, _, _, _, _, _)| *host)
                .ok_or("network agent has no host mapping")?;
            assert_eq!(fabric.local_host, expected_host);
        }

        // Public readback stays on the compatibility API surface.
        for uri in [
            format!("/v2.0/networks/{network_id}"),
            format!(
                "/v2.0/subnets/{}",
                subnet_json["subnet"]["id"].as_str().ok_or("subnet id")?
            ),
        ] {
            let (status, body) = http_json(&app, Method::GET, &uri, &token, None).await?;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        }
        for port in &port_ids {
            let (status, body) = http_json(
                &app,
                Method::GET,
                &format!("/v2.0/ports/{port}"),
                &token,
                None,
            )
            .await?;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        for server in &server_ids {
            let (status, body) = http_json(
                &app,
                Method::GET,
                &format!("/v2.1/project-a/servers/{server}"),
                &token,
                None,
            )
            .await?;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        for server in &server_ids {
            wait_for_server_create_convergence(&app, store.as_ref(), &token, server).await?;
        }

        let work_before_c_delete = store
            .list_network_plan_work_history()
            .await?
            .into_iter()
            .map(|work| work.command_id)
            .collect::<BTreeSet<_>>();
        let (status, attached_port_before_delete) = http_json(
            &app,
            Method::GET,
            &format!("/v2.0/ports/{}", port_ids[2]),
            &token,
            None,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{attached_port_before_delete}");
        let original_port_mac = attached_port_before_delete["port"]["mac_address"]
            .as_str()
            .ok_or("port MAC before server deletion")?
            .to_owned();
        let original_fixed_ip = attached_port_before_delete["port"]["fixed_ips"][0]["ip_address"]
            .as_str()
            .ok_or("port fixed IP before server deletion")?
            .to_owned();
        let event_count_before_c_delete = lifecycle_events
            .lock()
            .map_err(|_| "lifecycle event log poisoned")?
            .len();
        let (status, body, delete_diagnostic) = http_json_with_diagnostic(
            &app,
            Method::DELETE,
            &format!("/v2.1/project-a/servers/{}", server_ids[2]),
            &token,
            None,
        )
        .await?;
        let c_delete_failure = if status == StatusCode::ACCEPTED || status == StatusCode::NO_CONTENT
        {
            String::new()
        } else {
            let snapshot: Result<String, Box<dyn std::error::Error>> = async {
                let resource = store.get_resource(Uuid::parse_str(&server_ids[2])?).await?;
                let create_intent: o3k_provider::CreateInstanceRequest =
                    serde_json::from_str(&resource.desired_state)?;
                let create_operation = store.get_operation(create_intent.operation_id).await?;
                Ok(format!(
                    "durable={{state:{}, generation:{}, observed_generation:{}, provider_id:{:?}}}; create_operation={create_operation:?}; fake_provider_instance_ids={:?}",
                    resource.observed_state,
                    resource.generation,
                    resource.observed_generation,
                    resource.provider_id,
                    fake_compute_provider.instance_ids(),
                ))
            }
            .await;
            format!("compute_error={delete_diagnostic:?}; state_snapshot={snapshot:?}")
        };
        assert!(
            status == StatusCode::ACCEPTED || status == StatusCode::NO_CONTENT,
            "delete server C: {status} {body}; {c_delete_failure}"
        );
        let c_delete_work_result =
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                loop {
                    let history = store.list_network_plan_work_history().await?;
                    let work = history
                        .into_iter()
                        .filter(|work| !work_before_c_delete.contains(&work.command_id))
                        .map(|work| {
                            let command: o3k_network::NetworkPlanCommand =
                                serde_json::from_slice(&work.snapshot)?;
                            Ok::<_, Box<dyn std::error::Error>>((work, command))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    if work.iter().any(|(_, command)| {
                        command.action == o3k_network::NetworkPlanAction::Remove
                            && command.plan.node_id == "compute-c"
                            && command
                                .plan
                                .fabric
                                .as_ref()
                                .is_some_and(|fabric| fabric.realm_id == realm_id)
                    }) {
                        return Ok::<_, Box<dyn std::error::Error>>(work);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            })
            .await;
        let c_delete_work = match c_delete_work_result {
            Ok(result) => result?,
            Err(_) => {
                let port = network
                    .get_port_for_project("project-a", Uuid::parse_str(&port_ids[2])?)
                    .await?;
                let server = store.get_resource(Uuid::parse_str(&server_ids[2])?).await;
                let history = store.list_network_plan_work_history().await?;
                let events = lifecycle_events
                    .lock()
                    .map(|events| events.clone())
                    .unwrap_or_default();
                return Err(std::io::Error::other(format!(
                    "server C delete did not create durable C Remove work; port={port:?}, server={server:?}, history_len={}, events={events:?}",
                    history.len()
                )).into());
            }
        };
        let retirement_sequence = c_delete_work
            .iter()
            .filter(|(_, command)| {
                command
                    .plan
                    .fabric
                    .as_ref()
                    .is_some_and(|fabric| fabric.realm_id == realm_id)
            })
            .map(|(work, command)| {
                assert_eq!(
                    work.state,
                    o3k_store::NetworkPlanWorkState::Succeeded,
                    "request-driven Realm transition must wait for observed work success"
                );
                (
                    command.plan.node_id.as_str(),
                    command.action,
                    work.target_agent_id.as_str(),
                    command
                        .plan
                        .resource_generations
                        .get(&realm_id)
                        .copied()
                        .unwrap_or_default(),
                )
            })
            .collect::<Vec<_>>();
        let c_remove_index = retirement_sequence
            .iter()
            .position(|(host, action, agent, _)| {
                *host == "compute-c"
                    && *action == o3k_network::NetworkPlanAction::Remove
                    && *agent == "network-agent-c"
            })
            .ok_or("durable C Remove work missing after server delete")?;
        let c_remove_generation = retirement_sequence[c_remove_index].3;
        assert_eq!(
            retirement_sequence[c_remove_index].2, "network-agent-c",
            "C Remove must target the durable network agent"
        );
        let removal_events = lifecycle_events
            .lock()
            .map_err(|_| "lifecycle event log poisoned")?
            .iter()
            .skip(event_count_before_c_delete)
            .cloned()
            .collect::<Vec<_>>();
        let c_absent_index = removal_events
            .iter()
            .position(|event| event == "fabric_remove_absent:compute-c")
            .ok_or_else(|| format!("C Remove absence was not observed: {removal_events:?}"))?;
        for (host, agent) in [
            ("compute-a", "network-agent-a"),
            ("compute-b", "network-agent-b"),
        ] {
            assert!(
                retirement_sequence
                    .iter()
                    .any(|(candidate, action, target, generation)| {
                        *candidate == host
                            && *action == o3k_network::NetworkPlanAction::Apply
                            && *target == agent
                            && *generation == c_remove_generation
                    }),
                "durable survivor Apply missing for {host}: {retirement_sequence:?}"
            );
            let apply_event = format!("fabric_realized:{host}");
            let apply_event_index = removal_events
                .iter()
                .position(|event| event == &apply_event)
                .ok_or_else(|| format!("{host} Apply execution missing: {removal_events:?}"))?;
            assert!(
                c_absent_index < apply_event_index,
                "C provider absence must be observed before {host} Apply: {removal_events:?}"
            );
        }
        let (status, detached_port) = http_json(
            &app,
            Method::GET,
            &format!("/v2.0/ports/{}", port_ids[2]),
            &token,
            None,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{detached_port}");
        assert_eq!(detached_port["port"]["id"], port_ids[2]);
        assert_eq!(detached_port["port"]["mac_address"], original_port_mac);
        assert_eq!(
            detached_port["port"]["fixed_ips"][0]["ip_address"],
            original_fixed_ip
        );
        assert_eq!(
            detached_port["port"]["status"], "DOWN",
            "an explicitly unbound caller-owned endpoint projects Neutron DOWN"
        );
        assert_eq!(detached_port["port"]["device_id"], "");
        assert!(
            detached_port["port"]["binding:host_id"].is_null(),
            "server deletion must detach the caller-owned port"
        );
        let detached_record = network
            .get_port_for_project("project-a", Uuid::parse_str(&port_ids[2])?)
            .await?;
        assert_eq!(detached_record.binding_host, None);
        assert_eq!(detached_record.binding_state.as_deref(), Some("down"));
        for agent in ["network-agent-a", "network-agent-b"] {
            let plans = realizer_logs[agent]
                .lock()
                .map_err(|_| "plan log poisoned")?;
            let fabric = plans
                .last()
                .and_then(|plan| plan.fabric.as_ref())
                .ok_or("withdrawal plan")?;
            let peers: BTreeSet<_> = fabric
                .peers
                .iter()
                .map(|peer| peer.host_id.clone())
                .collect();
            let expected = if agent == "network-agent-a" {
                BTreeSet::from(["compute-b".to_owned()])
            } else {
                BTreeSet::from(["compute-a".to_owned()])
            };
            assert_eq!(peers, expected, "C must be withdrawn from {agent} HER");
        }
        assert!(
            !removal_logs["network-agent-c"]
                .lock()
                .map_err(|_| "remove log poisoned")?
                .is_empty(),
            "server C removal must remove its local endpoint realization"
        );

        // These are caller-created Neutron ports, so deleting their server
        // detaches them but preserves the ports. Remove C through the
        // supported Neutron API to retire the canonical endpoint itself.
        let (status, body) = http_json(
            &app,
            Method::DELETE,
            &format!("/v2.0/ports/{}", port_ids[2]),
            &token,
            None,
        )
        .await?;
        assert!(
            status == StatusCode::NO_CONTENT || status == StatusCode::ACCEPTED,
            "delete detached port C: {status} {body}"
        );
        let active_endpoints = store
            .list_canonical_endpoints("project-a", &realm_id)
            .await?
            .into_iter()
            .filter(|endpoint| endpoint.state == "active")
            .count();
        assert_eq!(
            active_endpoints, 2,
            "HTTP port deletion retires C from canonical Fabric membership"
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let active = store
                    .list_canonical_endpoints("project-a", &realm_id)
                    .await
                    .map_err(|error| error.to_string())?
                    .into_iter()
                    .filter(|endpoint| endpoint.state == "active")
                    .count();
                if active == 2 {
                    return Ok::<(), String>(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| "port C canonical endpoint did not retire after HTTP deletion")??;

        for server in &server_ids[..2] {
            let (status, body, diagnostic) = http_json_with_diagnostic(
                &app,
                Method::DELETE,
                &format!("/v2.1/project-a/servers/{server}"),
                &token,
                None,
            )
            .await?;
            assert!(
                status == StatusCode::ACCEPTED || status == StatusCode::NO_CONTENT,
                "delete server: {status} {body}; compute_error={diagnostic:?}"
            );
        }
        for port in &port_ids[..2] {
            let (status, body) = http_json(
                &app,
                Method::DELETE,
                &format!("/v2.0/ports/{port}"),
                &token,
                None,
            )
            .await?;
            assert!(
                status == StatusCode::NO_CONTENT || status == StatusCode::ACCEPTED,
                "delete port: {status} {body}"
            );
        }
        assert!(
            store
                .list_canonical_endpoints("project-a", &realm_id)
                .await?
                .is_empty(),
            "supported server/port deletion must remove every canonical endpoint"
        );
        for agent in ["network-agent-a", "network-agent-b", "network-agent-c"] {
            assert!(
                !removal_logs[agent]
                    .lock()
                    .map_err(|_| "remove log poisoned")?
                    .is_empty(),
                "final endpoint teardown must dispatch provider removal to {agent}"
            );
        }
        assert!(
            store
                .get_canonical_realm_binding(&Uuid::from_u128(991).to_string(), &realm_id)
                .await?
                .is_some(),
            "active subnet retains its durable VNI binding until realm teardown"
        );

        // Exercise two failure-closed HTTP attachment cases against a fourth
        // independently routed mTLS network agent. This target is deliberately
        // not Fabric-enrolled for the first request. After observing that
        // rejection, enroll it, then restart only the compute agent epoch to
        // prove network realization remains targeted to its independent identity.
        for agent in ["compute-agent-a", "compute-agent-b", "compute-agent-c"] {
            placement_for_negative_tests
                .set_state(agent, o3k_placement::ProviderState::Unavailable)
                .await?;
        }
        placement_for_negative_tests
            .register_provider("compute-agent-d", test_inventory())
            .await?;
        registry
            .register(&o3k_compute_agent::proto::RegisterRequest {
                agent_id: "compute-agent-d".to_owned(),
                agent_epoch: "compute-epoch-d-1".to_owned(),
                software_version: "http-fabric-test".to_owned(),
                host_label: "compute-d".to_owned(),
                supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
            })
            .await?;
        realizer_logs.insert("network-agent-d".to_owned(), agent_d_plans.clone());
        removal_logs.insert("network-agent-d".to_owned(), agent_d_removes.clone());
        absence_flags.insert("network-agent-d".to_owned(), agent_d_absence.clone());
        let d_identity = o3k_store::FabricHostTransportIdentityRecord {
            host_id: "compute-d".to_owned(),
            // Deprecated compatibility metadata; stable host_id is authoritative.
            agent_id: "legacy-fabric-record-compute-d".to_owned(),
            public_key: "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=".to_owned(),
            underlay_endpoint: "192.0.2.14:65001".to_owned(),
            fabric_transport_ip: std::net::Ipv4Addr::new(198, 18, 1, 14),
            provider_version: "0.1.5".to_owned(),
            fabric_generation: 1,
            underlay_mtu: 1500,
            fabric_mtu: 1440,
            administrative_state: "enabled".to_owned(),
        };
        let create_port =
            |name: String| serde_json::json!({"port":{"network_id":network_id,"name":name}});
        let resolver_error_start = resolver_errors
            .lock()
            .map_err(|_| "resolver errors poisoned")?
            .len();
        let (status, missing_port) = http_json(
            &app,
            Method::POST,
            "/v2.0/ports",
            &token,
            Some(create_port(format!("fabric-missing-identity-{run}"))),
        )
        .await?;
        assert_eq!(status, StatusCode::CREATED, "{missing_port}");
        let missing_port_id = missing_port["port"]["id"]
            .as_str()
            .ok_or("missing-identity port id")?
            .to_owned();
        let (status, missing_server) = http_json(
            &app,
            Method::POST,
            "/v2.1/project-a/servers",
            &token,
            Some(serde_json::json!({"server":{"name":format!("fabric-missing-identity-server-{run}"),"image":{"id":"image-a"},"flavor":{"id":"00000000-0000-0000-0000-000000000001"},"networks":[{"port":missing_port_id}]}})),
        )
        .await?;
        assert_eq!(status, StatusCode::CONFLICT, "{missing_server}");
        assert!(
            resolver_errors
                .lock()
                .map_err(|_| "resolver errors poisoned")?
                .len()
                > resolver_error_start,
            "supported server attachment must reach Fabric identity validation"
        );
        assert!(
            network
                .list_fabric_host_transport_identities()
                .await?
                .iter()
                .all(|identity| identity.host_id != "compute-d"),
            "O3K must not invent a missing Fabric identity"
        );
        assert!(
            agent_d_plans
                .lock()
                .map_err(|_| "agent-d plan log poisoned")?
                .is_empty(),
            "missing Fabric identity must fail before provider mutation"
        );
        let (status, unbound_port) = http_json(
            &app,
            Method::GET,
            &format!("/v2.0/ports/{missing_port_id}"),
            &token,
            None,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{unbound_port}");
        assert!(
            unbound_port["port"]["binding:host_id"].is_null(),
            "missing Fabric identity must be rejected before port binding"
        );
        let (status, body) = http_json(
            &app,
            Method::DELETE,
            &format!("/v2.0/ports/{missing_port_id}"),
            &token,
            None,
        )
        .await?;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        network
            .enroll_fabric_host_transport_identity(&d_identity, None)
            .await?;

        // Restart only the compute execution process. Fabric remains assigned
        // to the same stable host and must continue to use the independent
        // network-agent identity and epoch.
        registry
            .register(&o3k_compute_agent::proto::RegisterRequest {
                agent_id: "compute-agent-d".to_owned(),
                agent_epoch: "compute-epoch-d-2".to_owned(),
                software_version: "http-fabric-test".to_owned(),
                host_label: "compute-d".to_owned(),
                supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
            })
            .await?;
        let plans_before_compute_restart = agent_d_plans
            .lock()
            .map_err(|_| "agent-d plan log poisoned")?
            .len();
        let (status, restart_port) = http_json(
            &app,
            Method::POST,
            "/v2.0/ports",
            &token,
            Some(create_port(format!("fabric-compute-restart-{run}"))),
        )
        .await?;
        assert_eq!(status, StatusCode::CREATED, "{restart_port}");
        let restart_port_id = restart_port["port"]["id"]
            .as_str()
            .ok_or("compute-restart port id")?
            .to_owned();
        let (status, restarted_server) = http_json(
            &app,
            Method::POST,
            "/v2.1/project-a/servers",
            &token,
            Some(serde_json::json!({"server":{"name":format!("fabric-compute-restart-server-{run}"),"image":{"id":"image-a"},"flavor":{"id":"00000000-0000-0000-0000-000000000001"},"networks":[{"port":restart_port_id}]}})),
        )
        .await?;
        assert_eq!(status, StatusCode::ACCEPTED, "{restarted_server}");
        let restarted_server_id = restarted_server["server"]["id"]
            .as_str()
            .ok_or("compute-restart server id")?
            .to_owned();
        wait_for_server_create_convergence(&app, store.as_ref(), &token, &restarted_server_id)
            .await?;
        wait_for_http_fabric_binding_convergence(
            &network,
            store.as_ref(),
            HttpFabricBindingExpectation {
                project_id: "project-a",
                network_id: &network_id,
                realm_id,
                port_id: Uuid::parse_str(&restart_port_id)?,
                host_id: "compute-d",
                agent_id: "network-agent-d",
                agent_epoch: "network-epoch-d",
            },
        )
        .await?;
        let d_work = store.list_network_plan_work_history().await?;
        assert!(
            d_work.iter().any(|work| {
                work.target_host_id == "compute-d"
                    && work.target_agent_id == "network-agent-d"
                    && work.target_agent_epoch == "network-epoch-d"
            }),
            "Fabric work must retain the network-agent identity/epoch across compute-agent restart"
        );
        assert!(
            agent_d_plans
                .lock()
                .map_err(|_| "agent-d plan log poisoned")?
                .len()
                > plans_before_compute_restart,
            "the unchanged network agent must realize the endpoint after compute-agent restart"
        );
        let (status, body, delete_diagnostic) = http_json_with_diagnostic(
            &app,
            Method::DELETE,
            &format!("/v2.1/project-a/servers/{restarted_server_id}"),
            &token,
            None,
        )
        .await?;
        let delete_failure_snapshot = if status == StatusCode::ACCEPTED
            || status == StatusCode::NO_CONTENT
        {
            String::new()
        } else {
            let snapshot: Result<String, Box<dyn std::error::Error>> = async {
                let server_uuid = Uuid::parse_str(&restarted_server_id)?;
                let resource = store.get_resource(server_uuid).await?;
                let lifecycle_operations = store
                    .list_canonical_operations_page("project-a", None, 100)
                    .await?
                    .into_iter()
                    .filter(|operation| {
                        operation.resource_id.as_deref() == Some(&restarted_server_id)
                    })
                    .collect::<Vec<_>>();
                let pending_operations = lifecycle_operations
                    .iter()
                    .filter(|operation| {
                        !matches!(
                            operation.state,
                            o3k_store::OperationState::Succeeded
                                | o3k_store::OperationState::Failed
                        )
                    })
                    .collect::<Vec<_>>();
                let compute_agent = registry.snapshot("compute-agent-d").await;
                let placement_state = placement_for_negative_tests
                    .provider("compute-agent-d")
                    .await
                    .ok();
                let restart_port_uuid = Uuid::parse_str(&restart_port_id)?;
                let port_binding = store.get_port_by_id(&restart_port_uuid).await?;
                let fabric_history = store
                    .list_network_plan_work_history()
                    .await?
                    .into_iter()
                    .filter(|work| {
                        work.target_host_id == "compute-d"
                            || work.target_agent_id == "network-agent-d"
                    })
                    .collect::<Vec<_>>();
                let unresolved_fabric = store.list_unresolved_network_plan_work().await?;
                let fabric_participants = realizer_logs
                    .iter()
                    .map(|(agent, plans)| {
                        let plan_count = plans.lock().map(|plans| plans.len()).ok();
                        let remove_count = removal_logs
                            .get(agent)
                            .and_then(|logs| logs.lock().ok().map(|logs| logs.len()));
                        let absence_proven = absence_flags
                            .get(agent)
                            .map(|flag| flag.load(std::sync::atomic::Ordering::SeqCst));
                        (agent, plan_count, remove_count, absence_proven)
                    })
                    .collect::<Vec<_>>();
                let agent_d_participant = (
                    "network-agent-d",
                    agent_d_plans.lock().map(|plans| plans.len()).ok(),
                    agent_d_removes.lock().map(|removes| removes.len()).ok(),
                    Some(agent_d_absence.load(std::sync::atomic::Ordering::SeqCst)),
                );
                Ok(format!(
                    "durable={{generation:{}, observed_generation:{}, observed_state:{}, provider_instance_id:{:?}}}; \
                     lifecycle_operations={lifecycle_operations:?}; pending_operations={pending_operations:?}; \
                     compute_agent_d={compute_agent:?}; placement_compute_agent_d={placement_state:?}; \
                     fake_provider_instance_ids={:?}; port_binding={port_binding:?}; \
                     fabric_history={fabric_history:?}; unresolved_fabric={unresolved_fabric:?}; \
                     fabric_participants={fabric_participants:?}; agent_d_participant={agent_d_participant:?}",
                    resource.generation,
                    resource.observed_generation,
                    resource.observed_state,
                    resource.provider_id,
                    fake_compute_provider.instance_ids(),
                ))
            }
            .await;
            format!(
                "HTTP DELETE failed; diagnostic={delete_diagnostic:?}; state_snapshot={snapshot:?}"
            )
        };
        assert!(
            status == StatusCode::ACCEPTED || status == StatusCode::NO_CONTENT,
            "{body}; {delete_failure_snapshot}"
        );
        let (status, body) = http_json(
            &app,
            Method::DELETE,
            &format!("/v2.0/ports/{restart_port_id}"),
            &token,
            None,
        )
        .await?;
        assert!(
            status == StatusCode::NO_CONTENT || status == StatusCode::ACCEPTED,
            "{body}"
        );
        // Two current compute agents may not claim one stable host. The
        // scheduler can select the registered compute provider, but Fabric
        // must reject the ambiguous host join before binding or network-agent
        // dispatch.
        registry
            .register(&o3k_compute_agent::proto::RegisterRequest {
                agent_id: "compute-agent-d-shadow".to_owned(),
                agent_epoch: "compute-epoch-d-shadow".to_owned(),
                software_version: "http-fabric-test".to_owned(),
                host_label: "compute-d".to_owned(),
                supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
            })
            .await?;
        let plans_before_ambiguous_host = agent_d_plans
            .lock()
            .map_err(|_| "agent-d plan log poisoned")?
            .len();
        let (status, ambiguous_port) = http_json(
            &app,
            Method::POST,
            "/v2.0/ports",
            &token,
            Some(create_port(format!("fabric-ambiguous-host-{run}"))),
        )
        .await?;
        assert_eq!(status, StatusCode::CREATED, "{ambiguous_port}");
        let ambiguous_port_id = ambiguous_port["port"]["id"]
            .as_str()
            .ok_or("ambiguous-host port ID")?
            .to_owned();
        let (status, ambiguous_server) = http_json(
            &app,
            Method::POST,
            "/v2.1/project-a/servers",
            &token,
            Some(serde_json::json!({"server":{"name":format!("fabric-ambiguous-host-server-{run}"),"image":{"id":"image-a"},"flavor":{"id":"00000000-0000-0000-0000-000000000001"},"networks":[{"port":ambiguous_port_id}]}})),
        )
        .await?;
        assert_eq!(status, StatusCode::CONFLICT, "{ambiguous_server}");
        assert_eq!(
            agent_d_plans
                .lock()
                .map_err(|_| "agent-d plan log poisoned")?
                .len(),
            plans_before_ambiguous_host,
            "ambiguous host identity must fail before Fabric mutation"
        );
        let (status, unbound_port) = http_json(
            &app,
            Method::GET,
            &format!("/v2.0/ports/{ambiguous_port_id}"),
            &token,
            None,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{unbound_port}");
        assert!(
            unbound_port["port"]["binding:host_id"].is_null(),
            "ambiguous host identity must fail before port binding"
        );
        let (status, body) = http_json(
            &app,
            Method::DELETE,
            &format!("/v2.0/ports/{ambiguous_port_id}"),
            &token,
            None,
        )
        .await?;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        for agent in ["compute-agent-a", "compute-agent-b", "compute-agent-c"] {
            placement_for_negative_tests
                .set_state(agent, o3k_placement::ProviderState::Enabled)
                .await?;
        }
        let subnet_id = subnet_json["subnet"]["id"].as_str().ok_or("subnet id")?;
        // Endpoint departure has already removed every local provider owner.
        // Deleting the empty Realm must observe that durable history and must
        // not issue duplicate Remove mutations.
        let remove_counts_before_delete: BTreeMap<_, _> = removal_logs
            .iter()
            .map(|(agent, logs)| {
                Ok::<_, Box<dyn std::error::Error>>((
                    agent.clone(),
                    logs.lock().map_err(|_| "remove log poisoned")?.len(),
                ))
            })
            .collect::<Result<_, _>>()?;
        assert!(
            latest_realm_host_work(store.list_network_plan_work_history().await?, realm_id)?
                .values()
                .all(|work| !realm_host_may_still_own(work)),
            "all provider owners must have been observed absent before Realm deletion"
        );
        set_realm_delete_failpoint(
            store.as_ref(),
            &sqlite_path,
            realm_id,
            RealmDeleteFailpoint::Binding,
            true,
        )
        .await?;
        let (status, body) = http_json(
            &app,
            Method::DELETE,
            &format!("/v2.0/subnets/{subnet_id}"),
            &token,
            None,
        )
        .await?;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "injected pre-binding failure must not report subnet DELETE success: {body}"
        );
        let deleting_realm = network
            .get_canonical_realm_for_project("project-a", realm_id)
            .await?;
        assert_eq!(
            deleting_realm.state, "deleting",
            "subnet DELETE conflict response did not leave the canonical Realm deleting: {body}"
        );
        assert!(
            store
                .get_canonical_realm_binding(&Uuid::from_u128(991).to_string(), &realm_id)
                .await?
                .is_some(),
            "VNI binding must remain when the deletion transaction is interrupted"
        );
        assert_eq!(
            store
                .list_canonical_pools("project-a", &realm_id)
                .await?
                .len(),
            1,
            "Realm pools must remain when the deletion transaction is interrupted"
        );
        // Fault after provider absence but before VNI binding removal. The
        // supported DELETE must leave the durable Realm/binding intact and a
        // retry must resume without issuing another provider mutation.
        assert!(
            store
                .get_canonical_realm_binding(&Uuid::from_u128(991).to_string(), &realm_id)
                .await?
                .is_some(),
            "binding must remain when its deletion transaction fails"
        );
        set_realm_delete_failpoint(
            store.as_ref(),
            &sqlite_path,
            realm_id,
            RealmDeleteFailpoint::Binding,
            false,
        )
        .await?;

        // Fault after the binding and pools have been removed but before the
        // canonical Realm row is finalized. Restart recovery must finish from
        // that durable intermediate state without recreating the VNI or
        // repeating provider Remove.
        set_realm_delete_failpoint(
            store.as_ref(),
            &sqlite_path,
            realm_id,
            RealmDeleteFailpoint::Finalize,
            true,
        )
        .await?;
        let (finalize_failure_status, finalize_failure_body) = http_json(
            &app,
            Method::DELETE,
            &format!("/v2.0/subnets/{subnet_id}"),
            &token,
            None,
        )
        .await?;
        assert_eq!(
            finalize_failure_status,
            StatusCode::CONFLICT,
            "injected post-binding crash must not return DELETE success: {finalize_failure_body}"
        );
        let binding_after_finalize_failure = store
            .get_canonical_realm_binding(&Uuid::from_u128(991).to_string(), &realm_id)
            .await?;
        assert!(
            binding_after_finalize_failure.is_none(),
            "binding deletion must remain committed before interrupted Realm finalization; binding={binding_after_finalize_failure:?}; response={finalize_failure_body}"
        );
        assert!(
            store
                .list_canonical_pools("project-a", &realm_id)
                .await?
                .is_empty(),
            "pool cleanup must remain committed before interrupted Realm finalization"
        );
        assert_eq!(
            network
                .get_canonical_realm_for_project("project-a", realm_id)
                .await?
                .state,
            "deleting",
            "interrupted Realm finalization must preserve deleting state"
        );
        set_realm_delete_failpoint(
            store.as_ref(),
            &sqlite_path,
            realm_id,
            RealmDeleteFailpoint::Finalize,
            false,
        )
        .await?;
        // Recreate the controller-side reconciler with a successor epoch while
        // keeping all three mTLS agents and their durable journals running.
        // No tenant mutation is issued to trigger deletion recovery.
        let mut restarted_dispatcher = (*dispatcher).clone();
        if let Some(control) = restarted_dispatcher.control.as_mut() {
            control.controller_id = o3k_store::ControllerId::new("http-fabric-controller-b");
            control.controller_epoch = o3k_store::ControllerEpoch::new("epoch-2");
        }
        let restarted_controller = o3k_network::NetworkControllerLease {
            controller_id: "http-fabric-controller-b".to_owned(),
            controller_epoch: "epoch-2".to_owned(),
            fencing_token: 2,
        };
        let restarted_reconciler = FabricRealmReconciler {
            network: network.clone(),
            coordination: coordination.clone(),
            durable: durable.clone(),
            registry: registry.clone(),
            dispatcher: Arc::new(restarted_dispatcher),
            controller: restarted_controller,
            fabric_domain_id: Uuid::from_u128(991),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
        };
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            loop {
                recover_fabric_state(&restarted_reconciler, store.as_ref()).await;
                if store
                    .list_canonical_realms("project-a", &Uuid::parse_str(&network_id)?)
                    .await?
                    .is_empty()
                {
                    break Ok::<(), Box<dyn std::error::Error>>(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| "deleting AddressRealm did not finalize within 30 seconds")??;
        for (agent, logs) in &removal_logs {
            assert_eq!(
                logs.lock().map_err(|_| "remove log poisoned")?.len(),
                remove_counts_before_delete[agent],
                "Realm teardown must not repeat endpoint departure Remove mutations ({agent}); before={}",
                remove_counts_before_delete[agent]
            );
        }
        let (status, body) = http_json(
            &app,
            Method::GET,
            &format!("/v2.0/subnets/{subnet_id}"),
            &token,
            None,
        )
        .await?;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "recovery should finalize deleted subnet: {body}"
        );
        let (status, body) = http_json(
            &app,
            Method::GET,
            &format!("/v2.0/networks/{network_id}"),
            &token,
            None,
        )
        .await?;
        assert_eq!(
            status,
            StatusCode::OK,
            "network survives subnet deletion: {body}"
        );
        assert!(
            store
                .list_canonical_realms("project-a", &Uuid::parse_str(&network_id)?)
                .await?
                .is_empty(),
            "AddressRealm must be absent after supported subnet deletion"
        );
        assert!(
            store
                .get_canonical_realm_binding(&Uuid::from_u128(991).to_string(), &realm_id)
                .await?
                .is_none(),
            "VNI binding must be released only after provider absence"
        );
        assert!(
            store
                .list_canonical_pools("project-a", &realm_id)
                .await?
                .is_empty(),
            "AddressRealm pools must be removed after provider absence"
        );
        assert!(
            store.list_unresolved_network_plan_work().await?.is_empty(),
            "successful Realm deletion must leave no unresolved Fabric cleanup work"
        );
        let (status, body) = http_json(
            &app,
            Method::DELETE,
            &format!("/v2.0/networks/{network_id}"),
            &token,
            None,
        )
        .await?;
        assert!(
            status == StatusCode::NO_CONTENT || status == StatusCode::ACCEPTED,
            "delete network: {status} {body}"
        );
        owned_tasks
            .stop_and_join()
            .await
            .map_err(|error| format!("test task teardown failed: {error}"))?;
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    fn dispatcher() -> NetworkAgentDispatcher {
        NetworkAgentDispatcher {
            legacy_target: None,
            control: None,
            lease_tasks: NetworkLeaseTaskRegistry::default(),
            control_lock: Arc::new(tokio::sync::Mutex::new(())),
            fabric_targets: BTreeMap::from([
                (
                    "compute-a".to_owned(),
                    NetworkAgentControlTarget {
                        host_id: "compute-a".to_owned(),
                        agent_id: "agent-a".to_owned(),
                        agent_epoch: "epoch-1".to_owned(),
                        endpoint: "https://10.0.0.1:7443".to_owned(),
                        tls_server_name: "compute-a.internal".to_owned(),
                    },
                ),
                (
                    "compute-b".to_owned(),
                    NetworkAgentControlTarget {
                        host_id: "compute-b".to_owned(),
                        agent_id: "agent-b".to_owned(),
                        agent_epoch: "epoch-1".to_owned(),
                        endpoint: "https://10.0.0.2:7443".to_owned(),
                        tls_server_name: "compute-b.internal".to_owned(),
                    },
                ),
            ]),
            ca_certificate: PathBuf::new(),
            client_certificate: PathBuf::new(),
            client_key: PathBuf::new(),
            pre_supersession_gate: None,
            supersession_gate: None,
            result_persistence_gate: None,
        }
    }

    fn command(agent_id: &str, host_id: &str) -> o3k_network::NetworkPlanCommand {
        o3k_network::NetworkPlanCommand {
            command_id: Uuid::now_v7(),
            operation_id: Uuid::now_v7(),
            idempotency_key: "dispatch-test".to_owned(),
            action: o3k_network::NetworkPlanAction::Apply,
            target: o3k_network::NetworkAgentIdentity {
                agent_id: agent_id.to_owned(),
                agent_epoch: "epoch-1".to_owned(),
            },
            controller: o3k_network::NetworkControllerLease {
                controller_id: "controller".to_owned(),
                controller_epoch: "epoch-1".to_owned(),
                fencing_token: 1,
            },
            deadline_unix_ms: u64::MAX,
            plan: o3k_network::NodeNetworkPlan {
                schema_version: o3k_network::NODE_NETWORK_PLAN_SCHEMA_VERSION,
                plan_id: Uuid::now_v7(),
                node_id: host_id.to_owned(),
                operation_id: Uuid::now_v7(),
                deadline_unix_ms: u64::MAX,
                resource_generations: BTreeMap::new(),
                intents: Vec::new(),
                fabric: None,
                gateway: None,
                fingerprint_sha256: String::new(),
            },
        }
    }

    fn fabric_command(agent_id: &str, host_id: &str) -> o3k_network::NetworkPlanCommand {
        let mut command = command(agent_id, host_id);
        let realm = o3k_domain::AddressRealm {
            id: Uuid::from_u128(800),
            network_id: Uuid::from_u128(801),
            project_id: "project-a".to_owned(),
            prefix: o3k_domain::Ipv4Prefix::new(std::net::Ipv4Addr::new(10, 80, 0, 0), 24)
                .expect("realm prefix"),
            overlapping_prefixes: false,
        };
        let directory = o3k_domain::RealmEndpointDirectory::build(
            &realm,
            vec![o3k_domain::EndpointLocation {
                endpoint_id: Uuid::from_u128(802),
                project_id: "project-a".to_owned(),
                realm_id: realm.id,
                fixed_ip: std::net::Ipv4Addr::new(10, 80, 0, 10),
                mac: "02:00:00:00:00:10".to_owned(),
                selected_host: host_id.to_owned(),
                endpoint_generation: 1,
                placement_generation: 1,
            }],
            &[],
            1,
        )
        .expect("directory");
        let identity = o3k_domain::FabricHostIdentity {
            host_id: host_id.to_owned(),
            public_key: "public-key".to_owned(),
            underlay_endpoint: "198.18.0.1:65001".to_owned(),
            fabric_transport_ip: std::net::Ipv4Addr::new(198, 18, 0, 1),
            provider_version: "0.1.5".to_owned(),
            fabric_generation: 1,
            underlay_mtu: 1500,
            fabric_mtu: 1440,
        };
        let binding = o3k_domain::RealmEncapsulationBinding {
            fabric_domain_id: Uuid::from_u128(803),
            realm_id: realm.id,
            provider_kind: o3k_domain::FabricProviderKind::Vxlan,
            provider_segment_id: 1001,
            binding_generation: 1,
        };
        command.plan.fabric = Some(
            directory
                .compile_fabric_plan(&identity, std::slice::from_ref(&identity), 1390, &binding)
                .expect("Fabric plan"),
        );
        command
    }

    fn host_work_record(
        mut command: o3k_network::NetworkPlanCommand,
        realm_generation: u64,
        state: o3k_store::NetworkPlanWorkState,
    ) -> o3k_store::NetworkPlanWorkRecord {
        command.plan.operation_id = command.operation_id;
        let realm_id = command
            .plan
            .fabric
            .as_ref()
            .expect("Fabric history fixture")
            .realm_id;
        command
            .plan
            .resource_generations
            .insert(realm_id, realm_generation);
        command.idempotency_key = format!("history:{}", command.command_id);
        o3k_store::NetworkPlanWorkRecord {
            command_id: command.command_id.to_string(),
            operation_id: command.operation_id,
            idempotency_key: command.idempotency_key.clone(),
            target_host_id: command.plan.node_id.clone(),
            target_agent_id: command.target.agent_id.clone(),
            target_agent_epoch: command.target.agent_epoch.clone(),
            controller_id: command.controller.controller_id.clone(),
            controller_epoch: command.controller.controller_epoch.clone(),
            fencing_token: command.controller.fencing_token,
            deadline_unix_ms: command.deadline_unix_ms,
            fingerprint_sha256: command.plan.fingerprint_sha256.clone(),
            snapshot: serde_json::to_vec(&command).expect("command fixture serializes"),
            state,
            revision: 0,
            outcome: None,
        }
    }

    #[test]
    fn latest_apply_after_successful_remove_restores_retirement_obligation() {
        let mut apply_g4 = fabric_command("agent-c", "compute-c");
        apply_g4.action = o3k_network::NetworkPlanAction::Apply;
        let mut remove_g5 = fabric_command("agent-c", "compute-c");
        remove_g5.action = o3k_network::NetworkPlanAction::Remove;
        let mut apply_g6 = fabric_command("agent-c", "compute-c");
        apply_g6.action = o3k_network::NetworkPlanAction::Apply;
        let realm_id = apply_g4
            .plan
            .fabric
            .as_ref()
            .expect("Fabric fixture")
            .realm_id;

        let latest = latest_realm_host_work(
            vec![
                host_work_record(apply_g4, 4, o3k_store::NetworkPlanWorkState::Succeeded),
                host_work_record(
                    remove_g5.clone(),
                    5,
                    o3k_store::NetworkPlanWorkState::Succeeded,
                ),
                host_work_record(apply_g6, 6, o3k_store::NetworkPlanWorkState::Succeeded),
            ],
            realm_id,
        )
        .expect("durable host history parses");
        let c_latest = latest.get("compute-c").expect("host C history");
        assert_eq!(
            c_latest.command.action,
            o3k_network::NetworkPlanAction::Apply
        );
        assert!(realm_host_may_still_own(c_latest));

        let removed = latest_realm_host_work(
            vec![host_work_record(
                remove_g5,
                5,
                o3k_store::NetworkPlanWorkState::Succeeded,
            )],
            realm_id,
        )
        .expect("Remove history parses");
        assert!(!realm_host_may_still_own(
            removed.get("compute-c").expect("host C removal")
        ));
    }

    #[derive(Clone, Default)]
    struct MtlSRecoveryRealizer {
        removals: Arc<std::sync::atomic::AtomicUsize>,
        realizations: Arc<std::sync::atomic::AtomicUsize>,
        unknown_remove: bool,
    }

    impl o3k_network::NetworkPlanRealizer for MtlSRecoveryRealizer {
        type Error = String;

        fn realize(&mut self, _plan: &o3k_network::NodeNetworkPlan) -> Result<(), Self::Error> {
            self.realizations
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            Ok(())
        }

        fn remove(&mut self, _plan: &o3k_network::NodeNetworkPlan) -> Result<(), Self::Error> {
            self.removals
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if self.unknown_remove {
                Err("controlled ambiguous remove outcome".to_owned())
            } else {
                Ok(())
            }
        }

        fn observe(&mut self, _plan: &o3k_network::NodeNetworkPlan) -> Result<bool, Self::Error> {
            Ok(false)
        }

        fn observe_removed(
            &mut self,
            _plan: &o3k_network::NodeNetworkPlan,
        ) -> Result<bool, Self::Error> {
            Ok(!self.unknown_remove)
        }
    }

    #[derive(Clone)]
    struct BlockingMtlSRecoveryRealizer {
        entered: Arc<tokio::sync::Notify>,
        released: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
        removals: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl o3k_network::NetworkPlanRealizer for BlockingMtlSRecoveryRealizer {
        type Error = String;

        fn realize(&mut self, _plan: &o3k_network::NodeNetworkPlan) -> Result<(), Self::Error> {
            Ok(())
        }

        fn remove(&mut self, _plan: &o3k_network::NodeNetworkPlan) -> Result<(), Self::Error> {
            self.removals
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.entered.notify_one();
            let (released, wake) = &*self.released;
            let mut released = released.lock().map_err(|_| "release lock poisoned")?;
            while !*released {
                released = wake.wait(released).map_err(|_| "release lock poisoned")?;
            }
            Ok(())
        }

        fn observe(&mut self, _plan: &o3k_network::NodeNetworkPlan) -> Result<bool, Self::Error> {
            Ok(false)
        }

        fn observe_removed(
            &mut self,
            _plan: &o3k_network::NodeNetworkPlan,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    fn network_fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/o3k-compute-agent/tests/fixtures")
            .join(name)
    }

    #[derive(Clone, Copy)]
    enum RealmDeleteFailpoint {
        Binding,
        Finalize,
    }

    async fn set_realm_delete_failpoint(
        store: &o3k_store::unified::O3kStore,
        sqlite_path: &std::path::Path,
        realm_id: Uuid,
        failpoint: RealmDeleteFailpoint,
        enabled: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (trigger, table, column, function) = match failpoint {
            RealmDeleteFailpoint::Binding => (
                "o3k_test_block_realm_binding_delete",
                "canonical_realm_encapsulation_bindings",
                "realm_id",
                "o3k_test_block_realm_binding_delete_fn",
            ),
            RealmDeleteFailpoint::Finalize => (
                "o3k_test_block_realm_finalize",
                "canonical_address_realms",
                "id",
                "o3k_test_block_realm_finalize_fn",
            ),
        };
        let realm_id = realm_id.to_string();
        match store {
            o3k_store::unified::O3kStore::Postgres(postgres) => {
                let pool = postgres.pool();
                if enabled {
                    sqlx::query(&format!("DROP TRIGGER IF EXISTS {trigger} ON {table}"))
                        .execute(pool)
                        .await?;
                    sqlx::query(&format!(
                        "CREATE OR REPLACE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.{column} = TG_ARGV[0] THEN RAISE EXCEPTION 'injected AddressRealm deletion interruption'; END IF; RETURN OLD; END $$"
                    ))
                    .execute(pool)
                    .await?;
                    sqlx::query(&format!(
                        "CREATE TRIGGER {trigger} BEFORE DELETE ON {table} FOR EACH ROW EXECUTE FUNCTION {function}('{realm_id}')"
                    ))
                    .execute(pool)
                    .await?;
                } else {
                    sqlx::query(&format!("DROP TRIGGER IF EXISTS {trigger} ON {table}"))
                        .execute(pool)
                        .await?;
                    sqlx::query(&format!("DROP FUNCTION IF EXISTS {function}()"))
                        .execute(pool)
                        .await?;
                }
            }
            o3k_store::unified::O3kStore::Sqlite(_) => {
                let sqlite_url = format!("sqlite://{}", sqlite_path.display());
                let pool = sqlx::SqlitePool::connect(&sqlite_url).await?;
                if enabled {
                    sqlx::query(&format!(
                        "CREATE TRIGGER {trigger} BEFORE DELETE ON {table} WHEN OLD.{column} = '{realm_id}' BEGIN SELECT RAISE(ABORT, 'injected AddressRealm deletion interruption'); END"
                    ))
                    .execute(&pool)
                    .await?;
                } else {
                    sqlx::query(&format!("DROP TRIGGER IF EXISTS {trigger}"))
                        .execute(&pool)
                        .await?;
                }
                pool.close().await;
            }
        }
        Ok(())
    }

    async fn start_mtls_network_agent<R>(
        listener: tokio::net::TcpListener,
        service: o3k_network_bin::agent::NetworkAgentService<R>,
    ) -> Result<
        tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
        Box<dyn std::error::Error>,
    >
    where
        R: o3k_network::NetworkPlanRealizer + Send + 'static,
        R::Error: std::fmt::Display,
    {
        let tls = o3k_service_sdk::tls::server(
            network_fixture("ca.pem"),
            network_fixture("server-chain.pem"),
            network_fixture("server-key.pem"),
        )?;
        Ok(tokio::spawn(async move {
            Server::builder()
                .tls_config(tls)
                .expect("test mTLS configuration")
                .add_service(
                    o3k_network_bin::agent::proto::network_agent_server::NetworkAgentServer::new(
                        service,
                    ),
                )
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
        }))
    }

    fn mtls_dispatcher(
        address: std::net::SocketAddr,
        store: Arc<o3k_store::unified::O3kStore>,
        supersession_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    ) -> NetworkAgentDispatcher {
        mtls_dispatcher_as(address, store, "controller", "epoch-1", supersession_gate)
    }

    fn mtls_dispatcher_as(
        address: std::net::SocketAddr,
        store: Arc<o3k_store::unified::O3kStore>,
        controller_id: &str,
        controller_epoch: &str,
        supersession_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    ) -> NetworkAgentDispatcher {
        let durable: Arc<dyn DurableStore> = store.clone();
        let coordination: Arc<dyn CoordinationRepository> = store;
        NetworkAgentDispatcher {
            legacy_target: None,
            fabric_targets: BTreeMap::from([(
                "compute-c".to_owned(),
                NetworkAgentControlTarget {
                    host_id: "compute-c".to_owned(),
                    agent_id: "agent-c".to_owned(),
                    agent_epoch: "epoch-1".to_owned(),
                    endpoint: format!("https://{address}"),
                    tls_server_name: "o3k-control-plane".to_owned(),
                },
            )]),
            control: Some(NetworkAgentControlLease {
                coordination,
                durable,
                controller_id: o3k_store::ControllerId::new(controller_id),
                controller_epoch: o3k_store::ControllerEpoch::new(controller_epoch),
            }),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
            control_lock: Arc::new(tokio::sync::Mutex::new(())),
            ca_certificate: network_fixture("ca.pem"),
            client_certificate: network_fixture("agent-chain.pem"),
            client_key: network_fixture("agent-key-pkcs8.pem"),
            pre_supersession_gate: None,
            supersession_gate,
            result_persistence_gate: None,
        }
    }

    async fn durable_removal_command(
        store: &o3k_store::unified::O3kStore,
    ) -> Result<o3k_store::NetworkPlanWorkRecord, Box<dyn std::error::Error>> {
        let realm_id = Uuid::from_u128(800);
        let controller_id = o3k_store::ControllerId::new("controller");
        let controller_epoch = o3k_store::ControllerEpoch::new("epoch-1");
        let realm_key = format!("fabric-realm:{realm_id}");
        let lease = match store
            .acquire_work_lease(
                &realm_key,
                "fabric_reconciliation",
                &controller_id,
                &controller_epoch,
                FABRIC_REALM_LEASE_TTL,
            )
            .await?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                return Err("test realm unexpectedly busy".into());
            }
        };
        let mut old = fabric_command("agent-c", "compute-c");
        old.action = o3k_network::NetworkPlanAction::Remove;
        old.idempotency_key = format!("test-remove:{}", old.command_id);
        old.deadline_unix_ms = super::super::unix_time_millis().saturating_add(60_000);
        old.plan.operation_id = old.operation_id;
        old.plan.deadline_unix_ms = old.deadline_unix_ms;
        old.plan.fingerprint_sha256 = o3k_network::canonical_plan_fingerprint(&old.plan)?;
        let work = o3k_store::NetworkPlanWorkRecord {
            command_id: old.command_id.to_string(),
            operation_id: old.operation_id,
            idempotency_key: old.idempotency_key.clone(),
            target_host_id: old.plan.node_id.clone(),
            target_agent_id: old.target.agent_id.clone(),
            target_agent_epoch: old.target.agent_epoch.clone(),
            controller_id: controller_id.0.clone(),
            controller_epoch: controller_epoch.0.clone(),
            fencing_token: lease.fencing_token,
            deadline_unix_ms: old.deadline_unix_ms,
            fingerprint_sha256: old.plan.fingerprint_sha256.clone(),
            snapshot: serde_json::to_vec(&old)?,
            state: o3k_store::NetworkPlanWorkState::Pending,
            revision: 0,
            outcome: None,
        };
        store
            .insert_network_plan_work_under_lease(
                &realm_key,
                &controller_id.0,
                &controller_epoch.0,
                lease.fencing_token,
                &work,
            )
            .await?;
        let running = store
            .update_network_plan_work_under_lease(
                &realm_key,
                &controller_id.0,
                &controller_epoch.0,
                lease.fencing_token,
                &work.command_id,
                0,
                o3k_store::NetworkPlanWorkState::Running,
                None,
            )
            .await?;
        if !store
            .relinquish_work_lease_preserving_fence(
                &realm_key,
                &controller_id,
                &controller_epoch,
                lease.fencing_token,
            )
            .await?
        {
            return Err("test realm lease relinquishment failed".into());
        }
        Ok(running)
    }

    #[tokio::test]
    async fn target_aware_dispatch_resolves_each_host_independently() {
        let dispatcher = dispatcher();
        let a = dispatcher
            .transport_for(&fabric_command("agent-a", "compute-a"))
            .expect("host A target");
        let b = dispatcher
            .transport_for(&fabric_command("agent-b", "compute-b"))
            .expect("host B target");
        assert_eq!(a.endpoint, "https://10.0.0.1:7443");
        assert_eq!(b.endpoint, "https://10.0.0.2:7443");
        assert_ne!(a.server_name, b.server_name);
        let target = dispatcher
            .target_for_host("compute-a")
            .await
            .expect("host target lookup")
            .expect("registered target");
        assert_eq!(target.agent_id, "agent-a");
        assert_eq!(target.agent_epoch, "epoch-1");
    }

    #[test]
    fn target_aware_dispatch_rejects_unknown_or_mismatched_hosts() {
        let dispatcher = dispatcher();
        assert!(
            dispatcher
                .transport_for(&fabric_command("agent-b", "compute-a"))
                .is_err()
        );
        assert!(
            dispatcher
                .transport_for(&fabric_command("unregistered", "compute-c"))
                .is_err()
        );
        let mut stale_network_epoch = fabric_command("agent-a", "compute-a");
        stale_network_epoch.target.agent_epoch = "network-epoch-stale".to_owned();
        assert!(
            dispatcher.transport_for(&stale_network_epoch).is_err(),
            "network target epoch mismatch must fail independently of compute epoch"
        );
    }

    #[tokio::test]
    async fn network_agent_epoch_rotation_is_independent_of_compute_identity() {
        let mut dispatcher = dispatcher();
        dispatcher
            .fabric_targets
            .get_mut("compute-a")
            .expect("host A target")
            .agent_epoch = "network-epoch-2".to_owned();

        let current = dispatcher
            .target_for_host("compute-a")
            .await
            .expect("host target lookup")
            .expect("registered target");
        assert_eq!(current.agent_id, "agent-a");
        assert_eq!(current.agent_epoch, "network-epoch-2");

        let stale = fabric_command("agent-a", "compute-a");
        assert!(
            dispatcher.transport_for(&stale).is_err(),
            "a command fenced to the old network-agent epoch must not be replayed to its successor"
        );

        let mut successor = fabric_command("agent-a", "compute-a");
        successor.target.agent_epoch = "network-epoch-2".to_owned();
        assert_eq!(
            dispatcher
                .transport_for(&successor)
                .expect("current network epoch")
                .endpoint,
            "https://10.0.0.1:7443"
        );
        // Compute identity is intentionally absent from this mapping: rotating
        // the network process epoch cannot rewrite host placement or the
        // independently fenced compute command identity.
        assert_eq!(successor.plan.node_id, "compute-a");
    }

    #[derive(Default)]
    struct RecordingDispatcher {
        commands: Mutex<Vec<o3k_network::NetworkPlanCommand>>,
        unavailable_hosts: Mutex<BTreeSet<String>>,
        not_found: Mutex<BTreeSet<String>>,
        durable: Mutex<Option<Arc<dyn o3k_store::DurableStore>>>,
        coordination: Mutex<Option<Arc<dyn o3k_store::CoordinationRepository>>>,
        commit_only: std::sync::atomic::AtomicBool,
        last_successor: Mutex<Option<String>>,
        provider_mutations: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl o3k_network::NetworkPlanDispatcher for RecordingDispatcher {
        async fn target_for_host(
            &self,
            host_id: &str,
        ) -> Result<Option<o3k_network::NetworkAgentIdentity>, o3k_network::NetworkDispatchError>
        {
            if self
                .unavailable_hosts
                .lock()
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
                .contains(host_id)
            {
                return Ok(None);
            }
            let suffix = host_id.strip_prefix("compute-").ok_or_else(|| {
                o3k_network::NetworkDispatchError::Rejected("unknown test host".to_owned())
            })?;
            Ok(Some(o3k_network::NetworkAgentIdentity {
                agent_id: format!("agent-{suffix}"),
                agent_epoch: "network-epoch-1".to_owned(),
            }))
        }

        fn configured_target_hosts(&self) -> Vec<String> {
            vec![
                "compute-a".to_owned(),
                "compute-b".to_owned(),
                "compute-c".to_owned(),
            ]
        }

        async fn dispatch(
            &self,
            command: o3k_network::NetworkPlanCommand,
        ) -> Result<o3k_network::NetworkPlanStatus, o3k_network::NetworkDispatchError> {
            self.commands
                .lock()
                .map_err(|_| o3k_network::NetworkDispatchError::Rejected("poisoned".to_owned()))?
                .push(command);
            Ok(o3k_network::NetworkPlanStatus::Succeeded)
        }

        async fn dispatch_superseding(
            &self,
            mut command: o3k_network::NetworkPlanCommand,
            historical_command_id: String,
            historical_revision: u64,
        ) -> Result<o3k_network::NetworkPlanStatus, o3k_network::NetworkDispatchError> {
            let realm_id = command
                .plan
                .fabric
                .as_ref()
                .map(|fabric| fabric.realm_id)
                .ok_or_else(|| {
                    o3k_network::NetworkDispatchError::Rejected("missing realm".into())
                })?;
            let coordination = self
                .coordination
                .lock()
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
                .clone()
                .ok_or(o3k_network::NetworkDispatchError::Unavailable)?;
            let durable = self
                .durable
                .lock()
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
                .clone()
                .ok_or(o3k_network::NetworkDispatchError::Unavailable)?;
            let key = format!("fabric-realm:{realm_id}");
            let lease = coordination
                .inspect_work_lease(&key)
                .await
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
                .ok_or(o3k_network::NetworkDispatchError::Unavailable)?;
            let old_id = Uuid::parse_str(&historical_command_id)
                .map_err(|_| o3k_network::NetworkDispatchError::Rejected("bad old id".into()))?;
            command.command_id = Uuid::new_v5(
                &old_id,
                format!("test-successor:{}", command.plan.fingerprint_sha256).as_bytes(),
            );
            command.controller = o3k_network::NetworkControllerLease {
                controller_id: lease.owner_controller_id.to_string(),
                controller_epoch: lease.owner_controller_epoch.to_string(),
                fencing_token: lease.fencing_token,
            };
            let successor = o3k_store::NetworkPlanWorkRecord {
                command_id: command.command_id.to_string(),
                operation_id: command.operation_id,
                idempotency_key: format!(
                    "{}:successor-of:{historical_command_id}:agent-epoch:{}",
                    command.idempotency_key, command.target.agent_epoch
                ),
                target_host_id: command.plan.node_id.clone(),
                target_agent_id: command.target.agent_id.clone(),
                target_agent_epoch: command.target.agent_epoch.clone(),
                controller_id: lease.owner_controller_id.to_string(),
                controller_epoch: lease.owner_controller_epoch.to_string(),
                fencing_token: lease.fencing_token,
                deadline_unix_ms: command.deadline_unix_ms,
                fingerprint_sha256: command.plan.fingerprint_sha256.clone(),
                snapshot: serde_json::to_vec(&command).map_err(|error| {
                    o3k_network::NetworkDispatchError::Rejected(error.to_string())
                })?,
                state: o3k_store::NetworkPlanWorkState::Pending,
                revision: 0,
                outcome: None,
            };
            durable
                .supersede_network_plan_work_under_lease(
                    &key,
                    &lease.owner_controller_id.0,
                    &lease.owner_controller_epoch.0,
                    lease.fencing_token,
                    &historical_command_id,
                    historical_revision,
                    &successor,
                )
                .await
                .map_err(|error| o3k_network::NetworkDispatchError::Rejected(error.to_string()))?;
            *self
                .last_successor
                .lock()
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)? =
                Some(successor.command_id.clone());
            if self
                .commit_only
                .swap(false, std::sync::atomic::Ordering::AcqRel)
            {
                return Err(o3k_network::NetworkDispatchError::Transport(
                    "injected crash after atomic supersession commit".to_owned(),
                ));
            }
            let running = durable
                .update_network_plan_work_under_lease(
                    &key,
                    &lease.owner_controller_id.0,
                    &lease.owner_controller_epoch.0,
                    lease.fencing_token,
                    &successor.command_id,
                    0,
                    o3k_store::NetworkPlanWorkState::Running,
                    None,
                )
                .await
                .map_err(|error| o3k_network::NetworkDispatchError::Rejected(error.to_string()))?;
            durable
                .update_network_plan_work_under_lease(
                    &key,
                    &lease.owner_controller_id.0,
                    &lease.owner_controller_epoch.0,
                    lease.fencing_token,
                    &successor.command_id,
                    running.revision,
                    o3k_store::NetworkPlanWorkState::Succeeded,
                    Some(b"test observed success"),
                )
                .await
                .map_err(|error| o3k_network::NetworkDispatchError::Rejected(error.to_string()))?;
            self.commands
                .lock()
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
                .push(command);
            self.provider_mutations
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            Ok(o3k_network::NetworkPlanStatus::Succeeded)
        }

        async fn dispatch_existing_successor(
            &self,
            mut command: o3k_network::NetworkPlanCommand,
            successor_command_id: String,
        ) -> Result<o3k_network::NetworkPlanStatus, o3k_network::NetworkDispatchError> {
            let realm_id = command
                .plan
                .fabric
                .as_ref()
                .map(|fabric| fabric.realm_id)
                .ok_or_else(|| {
                    o3k_network::NetworkDispatchError::Rejected("missing realm".to_owned())
                })?;
            let coordination = self
                .coordination
                .lock()
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
                .clone()
                .ok_or(o3k_network::NetworkDispatchError::Unavailable)?;
            let lease = coordination
                .inspect_work_lease(&format!("fabric-realm:{realm_id}"))
                .await
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
                .ok_or(o3k_network::NetworkDispatchError::Unavailable)?;
            command.controller = o3k_network::NetworkControllerLease {
                controller_id: lease.owner_controller_id.to_string(),
                controller_epoch: lease.owner_controller_epoch.to_string(),
                fencing_token: lease.fencing_token,
            };
            let durable = self
                .durable
                .lock()
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
                .clone()
                .ok_or(o3k_network::NetworkDispatchError::Unavailable)?;
            let record = durable
                .get_network_plan_work(&successor_command_id)
                .await
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?;
            command.command_id = Uuid::parse_str(&successor_command_id).map_err(|_| {
                o3k_network::NetworkDispatchError::Rejected("bad successor id".to_owned())
            })?;
            if record.state == o3k_store::NetworkPlanWorkState::Succeeded {
                return Ok(o3k_network::NetworkPlanStatus::Succeeded);
            }
            if record.state != o3k_store::NetworkPlanWorkState::Pending {
                return Err(o3k_network::NetworkDispatchError::Unavailable);
            }
            let running = durable
                .update_network_plan_work_under_lease(
                    &format!("fabric-realm:{realm_id}"),
                    &lease.owner_controller_id.0,
                    &lease.owner_controller_epoch.0,
                    command.controller.fencing_token,
                    &successor_command_id,
                    record.revision,
                    o3k_store::NetworkPlanWorkState::Running,
                    None,
                )
                .await
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?;
            durable
                .update_network_plan_work_under_lease(
                    &format!("fabric-realm:{realm_id}"),
                    &lease.owner_controller_id.0,
                    &lease.owner_controller_epoch.0,
                    command.controller.fencing_token,
                    &successor_command_id,
                    running.revision,
                    o3k_store::NetworkPlanWorkState::Succeeded,
                    Some(b"test observed success"),
                )
                .await
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?;
            self.commands
                .lock()
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
                .push(command);
            self.provider_mutations
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            Ok(o3k_network::NetworkPlanStatus::Succeeded)
        }

        async fn observe_command(
            &self,
            _target_host_id: &str,
            _target: o3k_network::NetworkAgentIdentity,
            command_id: Uuid,
        ) -> Result<Option<o3k_network::NetworkPlanStatus>, o3k_network::NetworkDispatchError>
        {
            if self
                .not_found
                .lock()
                .map_err(|_| o3k_network::NetworkDispatchError::Unavailable)?
                .contains(&command_id.to_string())
            {
                Ok(None)
            } else {
                Ok(Some(o3k_network::NetworkPlanStatus::Succeeded))
            }
        }
    }

    fn host_identity(
        host_id: &str,
        agent_id: &str,
        public_key: &str,
        octet: u8,
    ) -> o3k_store::FabricHostTransportIdentityRecord {
        o3k_store::FabricHostTransportIdentityRecord {
            host_id: host_id.to_owned(),
            agent_id: agent_id.to_owned(),
            public_key: public_key.to_owned(),
            underlay_endpoint: format!("192.0.2.{octet}:65001"),
            fabric_transport_ip: std::net::Ipv4Addr::new(198, 18, 0, octet),
            provider_version: "0.1.5".to_owned(),
            fabric_generation: 1,
            underlay_mtu: 1500,
            fabric_mtu: 1440,
            administrative_state: "enabled".to_owned(),
        }
    }

    #[tokio::test]
    async fn canonical_network_lifecycle_derives_and_dispatches_three_host_her()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3kd-fabric-reconcile-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root)?;
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), repository).await?;
        let network_record = network
            .create_network_for_project("project-a", "tenant-a".to_owned())
            .await?;
        let subnet = network
            .create_subnet_for_project(
                "project-a",
                network_record.id,
                "tenant-a-subnet".to_owned(),
                "10.90.0.0/24".to_owned(),
                None,
                None,
                None,
            )
            .await?;
        let endpoints = [
            (
                "compute-a",
                "agent-a",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                1_u8,
            ),
            (
                "compute-b",
                "agent-b",
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                2_u8,
            ),
            (
                "compute-c",
                "agent-c",
                "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                3_u8,
            ),
        ];
        let registry = Arc::new(o3k_compute_agent::NodeRegistry::default());
        for (host_id, agent_id, public_key, octet) in endpoints.iter().copied() {
            network
                .enroll_fabric_host_transport_identity(
                    &host_identity(host_id, agent_id, public_key, octet),
                    None,
                )
                .await?;
            registry
                .register(&o3k_compute_agent::proto::RegisterRequest {
                    agent_id: agent_id.to_owned(),
                    agent_epoch: "epoch-1".to_owned(),
                    software_version: "test".to_owned(),
                    host_label: host_id.to_owned(),
                    supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                    capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
                })
                .await?;
        }
        let dispatcher = Arc::new(RecordingDispatcher::default());
        *dispatcher
            .durable
            .lock()
            .map_err(|_| "recording durable lock poisoned")? = Some(store.clone());
        let coordination: Arc<dyn o3k_store::CoordinationRepository> = store.clone();
        *dispatcher
            .coordination
            .lock()
            .map_err(|_| "recording coordination lock poisoned")? = Some(coordination);
        let reconciler = FabricRealmReconciler {
            network: network.clone(),
            coordination: store.clone(),
            durable: store.clone(),
            registry,
            dispatcher: dispatcher.clone(),
            controller: o3k_network::NetworkControllerLease {
                controller_id: "controller".to_owned(),
                controller_epoch: "epoch-1".to_owned(),
                fencing_token: 1,
            },
            fabric_domain_id: Uuid::from_u128(990),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
        };
        let mut port_by_host = BTreeMap::new();
        for (index, (host_id, _network_agent_id, _, _)) in endpoints.iter().copied().enumerate() {
            let port = network
                .create_port_for_project("project-a", network_record.id, format!("port-{host_id}"))
                .await?;
            assert_eq!(port.subnet_id, Some(subnet.id));
            network
                .record_fabric_binding_intent("project-a", port.id, host_id)
                .await?;
            port_by_host.insert(host_id.to_owned(), port.id);
            reconciler
                .reconcile_realm(
                    "project-a",
                    network_record.id,
                    Uuid::from_u128(991 + index as u128),
                    crate::composition::unix_time_millis().saturating_add(30_000),
                )
                .await?;
        }
        {
            let commands = dispatcher
                .commands
                .lock()
                .map_err(|_| "recording dispatcher poisoned")?;
            assert_eq!(commands.len(), 6);
            for (expected_entries, commands_for_addition) in [
                (1, &commands[0..1]),
                (2, &commands[1..3]),
                (3, &commands[3..6]),
            ] {
                let mut addition_hosts = std::collections::BTreeSet::new();
                for command in commands_for_addition {
                    let fabric = command
                        .plan
                        .fabric
                        .as_ref()
                        .ok_or("missing Fabric v3 plan")?;
                    let dhcp = fabric.dhcp.ok_or("missing canonical DHCP intent")?;
                    assert!(dhcp.enabled, "created DHCP-enabled subnet must propagate");
                    assert_eq!(dhcp.gateway, subnet.gateway_ip);
                    assert_eq!(command.plan.node_id, fabric.local_host);
                    assert_eq!(fabric.directory.entries.len(), expected_entries);
                    assert_eq!(fabric.peers.len(), expected_entries - 1);
                    addition_hosts.insert(fabric.local_host.clone());
                }
                let expected = endpoints[..expected_entries]
                    .iter()
                    .map(|(host_id, _, _, _)| (*host_id).to_owned())
                    .collect::<std::collections::BTreeSet<_>>();
                assert_eq!(addition_hosts, expected);
            }
        }

        // A second endpoint on C keeps C in Realm membership when only the
        // first endpoint departs. The host-level Remove is required only
        // after C's final endpoint leaves.
        let c_second_port = network
            .create_port_for_project(
                "project-a",
                network_record.id,
                "port-compute-c-second".to_owned(),
            )
            .await?;
        network
            .record_fabric_binding_intent("project-a", c_second_port.id, "compute-c")
            .await?;
        reconciler
            .reconcile_realm(
                "project-a",
                network_record.id,
                Uuid::from_u128(994),
                crate::composition::unix_time_millis().saturating_add(30_000),
            )
            .await?;
        let c_first_port = port_by_host["compute-c"];
        network
            .advance_fabric_realm_generation("project-a", network_record.id)
            .await?;
        network
            .project_binding_observation("project-a", c_first_port, "compute-c", "down")
            .await?;
        reconciler
            .reconcile_realm(
                "project-a",
                network_record.id,
                Uuid::from_u128(995),
                crate::composition::unix_time_millis().saturating_add(30_000),
            )
            .await?;
        assert!(
            !dispatcher
                .commands
                .lock()
                .map_err(|_| "recording dispatcher poisoned")?
                .iter()
                .any(|command| {
                    command.plan.node_id == "compute-c"
                        && command.action == o3k_network::NetworkPlanAction::Remove
                }),
            "removing one endpoint must not remove C while C2 remains bound"
        );
        let latest_c_apply = dispatcher
            .commands
            .lock()
            .map_err(|_| "recording dispatcher poisoned")?
            .iter()
            .rev()
            .find(|command| command.plan.node_id == "compute-c")
            .cloned()
            .ok_or("C Apply after one endpoint departure")?;
        assert_eq!(latest_c_apply.action, o3k_network::NetworkPlanAction::Apply);
        assert_eq!(
            latest_c_apply
                .plan
                .fabric
                .as_ref()
                .ok_or("C Fabric plan")?
                .directory
                .entries
                .len(),
            3,
            "C remains a participant while its second endpoint is active"
        );
        network.unbind_port("project-a", c_first_port).await?;

        // Seed the fake dispatcher with the durable ownership history the
        // production dispatcher writes on successful Apply. Retirement must
        // be derivable from this journal alone after canonical C is down.
        let realm_key = format!("fabric-realm:{}", subnet.id);
        let controller_id = o3k_store::ControllerId::new("controller");
        let controller_epoch = o3k_store::ControllerEpoch::new("epoch-1");
        let lease = match store
            .acquire_work_lease(
                &realm_key,
                "fabric_reconciliation",
                &controller_id,
                &controller_epoch,
                FABRIC_REALM_LEASE_TTL,
            )
            .await?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                return Err("realm unexpectedly busy while seeding durable Apply history".into());
            }
        };
        let mut latest_apply_by_host = BTreeMap::new();
        for command in dispatcher
            .commands
            .lock()
            .map_err(|_| "recording dispatcher poisoned")?
            .iter()
            .filter(|command| command.action == o3k_network::NetworkPlanAction::Apply)
        {
            let generation = command
                .plan
                .resource_generations
                .get(&subnet.id)
                .copied()
                .unwrap_or_default();
            let host = command.plan.node_id.clone();
            if latest_apply_by_host
                .get(&host)
                .is_none_or(|(latest_generation, _)| generation >= *latest_generation)
            {
                latest_apply_by_host.insert(host, (generation, command.clone()));
            }
        }
        for (_, mut command) in latest_apply_by_host.into_values() {
            command.controller = o3k_network::NetworkControllerLease {
                controller_id: controller_id.0.clone(),
                controller_epoch: controller_epoch.0.clone(),
                fencing_token: lease.fencing_token,
            };
            command.plan.operation_id = command.operation_id;
            let work = o3k_store::NetworkPlanWorkRecord {
                command_id: command.command_id.to_string(),
                operation_id: command.operation_id,
                idempotency_key: command.idempotency_key.clone(),
                target_host_id: command.plan.node_id.clone(),
                target_agent_id: command.target.agent_id.clone(),
                target_agent_epoch: command.target.agent_epoch.clone(),
                controller_id: controller_id.0.clone(),
                controller_epoch: controller_epoch.0.clone(),
                fencing_token: lease.fencing_token,
                deadline_unix_ms: command.deadline_unix_ms,
                fingerprint_sha256: command.plan.fingerprint_sha256.clone(),
                snapshot: serde_json::to_vec(&command)?,
                state: o3k_store::NetworkPlanWorkState::Pending,
                revision: 0,
                outcome: None,
            };
            store
                .insert_network_plan_work_under_lease(
                    &realm_key,
                    &controller_id.0,
                    &controller_epoch.0,
                    lease.fencing_token,
                    &work,
                )
                .await
                .map_err(|error| {
                    format!("cannot seed retirement work {}: {error}", work.command_id)
                })?;
            let running = store
                .update_network_plan_work_under_lease(
                    &realm_key,
                    &controller_id.0,
                    &controller_epoch.0,
                    lease.fencing_token,
                    &work.command_id,
                    0,
                    o3k_store::NetworkPlanWorkState::Running,
                    None,
                )
                .await
                .map_err(|error| {
                    format!(
                        "cannot mark retirement work {} running: {error}",
                        work.command_id
                    )
                })?;
            store
                .update_network_plan_work_under_lease(
                    &realm_key,
                    &controller_id.0,
                    &controller_epoch.0,
                    lease.fencing_token,
                    &work.command_id,
                    running.revision,
                    o3k_store::NetworkPlanWorkState::Succeeded,
                    Some(b"succeeded"),
                )
                .await
                .map_err(|error| {
                    format!(
                        "cannot mark retirement work {} succeeded: {error}",
                        work.command_id
                    )
                })?;
        }
        assert!(
            store
                .relinquish_work_lease_preserving_fence(
                    &realm_key,
                    &controller_id,
                    &controller_epoch,
                    lease.fencing_token,
                )
                .await?
        );

        // Unbinding the final endpoint on C keeps the binding tombstone until
        // the full directory has withdrawn C from A/B HER and C has received
        // an owned realm removal plan.
        let departing_port = c_second_port.id;
        network
            .advance_fabric_realm_generation("project-a", network_record.id)
            .await?;
        network
            .project_binding_observation("project-a", departing_port, "compute-c", "down")
            .await?;
        dispatcher
            .unavailable_hosts
            .lock()
            .map_err(|_| "recording unavailable-host lock poisoned")?
            .insert("compute-c".to_owned());
        let before_unavailable_reconcile = dispatcher
            .commands
            .lock()
            .map_err(|_| "recording dispatcher poisoned")?
            .len();
        // This is the controller-crash window: canonical departure is
        // recorded, but no Remove work exists yet. Startup recovery must
        // derive C from durable Apply history and stay pending while C is
        // unreachable.
        recover_fabric_state(&reconciler, store.as_ref()).await;
        assert_eq!(
            dispatcher
                .commands
                .lock()
                .map_err(|_| "recording dispatcher poisoned")?
                .len(),
            before_unavailable_reconcile,
            "survivor Apply must not overtake a retiring host that cannot be reached"
        );
        dispatcher
            .unavailable_hosts
            .lock()
            .map_err(|_| "recording unavailable-host lock poisoned")?
            .remove("compute-c");
        // On reconnect, ordinary startup reconciliation derives C's
        // retirement from durable Apply history without an API mutation or
        // ephemeral departing-host hint.
        reconciler
            .reconcile_realm(
                "project-a",
                network_record.id,
                Uuid::from_u128(993),
                crate::composition::unix_time_millis().saturating_add(30_000),
            )
            .await?;
        network.unbind_port("project-a", departing_port).await?;
        {
            let commands = dispatcher
                .commands
                .lock()
                .map_err(|_| "recording dispatcher poisoned")?;
            let retirement = &commands[before_unavailable_reconcile..];
            assert_eq!(retirement.len(), 3);
            assert_eq!(retirement[0].target.agent_id, "agent-c");
            assert_eq!(retirement[0].action, o3k_network::NetworkPlanAction::Remove);
            let withdrawn = retirement[1..]
                .iter()
                .map(|command| {
                    let fabric = command.plan.fabric.as_ref().expect("Fabric plan");
                    assert_eq!(command.action, o3k_network::NetworkPlanAction::Apply);
                    assert_eq!(fabric.directory.entries.len(), 2);
                    assert_eq!(fabric.peers.len(), 1);
                    fabric.local_host.clone()
                })
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(
                withdrawn,
                ["compute-a", "compute-b"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            );
        }
        let lease_after_retirement = match store
            .acquire_work_lease(
                &realm_key,
                "fabric_reconciliation",
                &controller_id,
                &controller_epoch,
                FABRIC_REALM_LEASE_TTL,
            )
            .await?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                return Err("realm unexpectedly busy after retirement".into());
            }
        };
        let retirement_commands = dispatcher
            .commands
            .lock()
            .map_err(|_| "recording dispatcher poisoned")?[before_unavailable_reconcile..]
            .to_vec();
        for mut command in retirement_commands {
            command.controller = o3k_network::NetworkControllerLease {
                controller_id: controller_id.0.clone(),
                controller_epoch: controller_epoch.0.clone(),
                fencing_token: lease_after_retirement.fencing_token,
            };
            command.plan.operation_id = command.operation_id;
            let work = o3k_store::NetworkPlanWorkRecord {
                command_id: command.command_id.to_string(),
                operation_id: command.operation_id,
                idempotency_key: command.idempotency_key.clone(),
                target_host_id: command.plan.node_id.clone(),
                target_agent_id: command.target.agent_id.clone(),
                target_agent_epoch: command.target.agent_epoch.clone(),
                controller_id: controller_id.0.clone(),
                controller_epoch: controller_epoch.0.clone(),
                fencing_token: lease_after_retirement.fencing_token,
                deadline_unix_ms: command.deadline_unix_ms,
                fingerprint_sha256: command.plan.fingerprint_sha256.clone(),
                snapshot: serde_json::to_vec(&command)?,
                state: o3k_store::NetworkPlanWorkState::Pending,
                revision: 0,
                outcome: None,
            };
            store
                .insert_network_plan_work_under_lease(
                    &realm_key,
                    &controller_id.0,
                    &controller_epoch.0,
                    lease_after_retirement.fencing_token,
                    &work,
                )
                .await
                .map_err(|error| {
                    format!("cannot seed retirement work {}: {error}", work.command_id)
                })?;
            let running = store
                .update_network_plan_work_under_lease(
                    &realm_key,
                    &controller_id.0,
                    &controller_epoch.0,
                    lease_after_retirement.fencing_token,
                    &work.command_id,
                    0,
                    o3k_store::NetworkPlanWorkState::Running,
                    None,
                )
                .await
                .map_err(|error| {
                    format!(
                        "cannot mark retirement work {} running: {error}",
                        work.command_id
                    )
                })?;
            store
                .update_network_plan_work_under_lease(
                    &realm_key,
                    &controller_id.0,
                    &controller_epoch.0,
                    lease_after_retirement.fencing_token,
                    &work.command_id,
                    running.revision,
                    o3k_store::NetworkPlanWorkState::Succeeded,
                    Some(b"succeeded"),
                )
                .await
                .map_err(|error| {
                    format!(
                        "cannot mark retirement work {} succeeded: {error}",
                        work.command_id
                    )
                })?;
        }
        assert!(
            store
                .relinquish_work_lease_preserving_fence(
                    &realm_key,
                    &controller_id,
                    &controller_epoch,
                    lease_after_retirement.fencing_token,
                )
                .await?
        );
        // A controller restart must recover from durable canonical state
        // without another endpoint mutation. After C's supported unbind, a
        // startup scan should recreate the current A/B realm plan set.
        dispatcher
            .commands
            .lock()
            .map_err(|_| "recording dispatcher poisoned")?
            .clear();
        let durable_realms = network.list_active_realms_for_reconciliation().await?;
        assert_eq!(durable_realms.len(), 1, "canonical realm missing");
        assert_eq!(durable_realms[0].id, subnet.id);
        recover_fabric_state(&reconciler, store.as_ref()).await;
        let first_startup = dispatcher
            .commands
            .lock()
            .map_err(|_| "recording dispatcher poisoned")?
            .iter()
            .map(|command| {
                (
                    command.operation_id,
                    command.plan.plan_id,
                    command.plan.fingerprint_sha256.clone(),
                    command.target.agent_id.clone(),
                )
            })
            .collect::<Vec<_>>();
        dispatcher
            .commands
            .lock()
            .map_err(|_| "recording dispatcher poisoned")?
            .clear();
        reconciler
            .reconcile_realm("project-a", network_record.id, Uuid::new_v4(), u64::MAX)
            .await?;
        {
            let commands = dispatcher
                .commands
                .lock()
                .map_err(|_| "recording dispatcher poisoned")?;
            assert_eq!(commands.len(), 2);
            let second_startup = commands
                .iter()
                .map(|command| {
                    (
                        command.operation_id,
                        command.plan.plan_id,
                        command.plan.fingerprint_sha256.clone(),
                        command.target.agent_id.clone(),
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(second_startup, first_startup);
            let hosts = commands
                .iter()
                .map(|command| {
                    let fabric = command.plan.fabric.as_ref().expect("Fabric plan");
                    assert_eq!(fabric.directory.entries.len(), 2);
                    assert_eq!(fabric.peers.len(), 1);
                    fabric.local_host.clone()
                })
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(
                hosts,
                ["compute-a", "compute-b"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            );
        }

        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    #[tokio::test]
    async fn production_mtls_recovery_reuses_final_endpoint_successor_after_restart()
    -> Result<(), Box<dyn std::error::Error>> {
        let _postgres_test_guard = production_mtls_postgres_test_guard().await;
        let root = std::env::temp_dir().join(format!("o3kd-mtls-recovery-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root)?;
        let store = if let Ok(database_url) = std::env::var("O3K_DATABASE_URL") {
            o3k_store::conformance::assert_destructive_postgres_test_database(&database_url)
                .map_err(|error| format!("unsafe recovery test database: {error}"))?;
            let postgres = o3k_store::PostgresStore::connect(&database_url).await?;
            postgres.clean_tables_for_testing().await?;
            Arc::new(o3k_store::unified::O3kStore::Postgres(postgres))
        } else {
            Arc::new(o3k_store::unified::O3kStore::connect_sqlite_memory().await?)
        };
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), network_repository)
                .await?;
        let historical = durable_removal_command(store.as_ref()).await?;
        let registry = Arc::new(o3k_compute_agent::NodeRegistry::default());
        registry
            .register(&o3k_compute_agent::proto::RegisterRequest {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                software_version: "test".to_owned(),
                host_label: "compute-c".to_owned(),
                supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
            })
            .await?;

        let realizer = MtlSRecoveryRealizer::default();
        let removals = realizer.removals.clone();
        let journal_root = root.join("agent-journal");
        let executor = o3k_network::NetworkPlanExecutor::open(
            &journal_root,
            o3k_network::NetworkAgentIdentity {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
            },
            o3k_network::NetworkControllerLease {
                controller_id: String::new(),
                controller_epoch: String::new(),
                fencing_token: 0,
            },
        )?;
        let service = o3k_network_bin::agent::NetworkAgentService::new_dynamic(executor, realizer)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server_task = start_mtls_network_agent(listener, service.clone()).await?;
        let endpoint = format!("https://{address}");
        assert!(
            o3k_network_protocol::NetworkAgentClient::connect(
                &endpoint,
                "wrong-server-name",
                network_fixture("ca.pem"),
                network_fixture("agent-chain.pem"),
                network_fixture("agent-key-pkcs8.pem"),
            )
            .await
            .is_err(),
            "the client must validate the server certificate name"
        );
        let wrong_client = o3k_network_protocol::NetworkAgentClient::connect(
            &endpoint,
            "o3k-control-plane",
            network_fixture("ca.pem"),
            network_fixture("server-chain.pem"),
            network_fixture("server-key.pem"),
        )
        .await?;
        let rejected = wrong_client
            .observe_with_lease(
                o3k_network_protocol::proto::Register {
                    agent_id: "agent-c".to_owned(),
                    agent_epoch: "epoch-1".to_owned(),
                },
                o3k_network_protocol::proto::ControllerLease {
                    controller_id: "controller".to_owned(),
                    controller_epoch: "epoch-1".to_owned(),
                    fencing_token: 1,
                    lease_expiry_unix_ms: super::super::unix_time_millis() + 60_000,
                },
                Uuid::now_v7().to_string(),
            )
            .await;
        assert!(
            rejected.is_err(),
            "the server must reject a non-client-auth certificate"
        );
        let committed = Arc::new(tokio::sync::Notify::new());
        let continue_dispatch = Arc::new(tokio::sync::Notify::new());
        let dispatcher = Arc::new(mtls_dispatcher(
            address,
            store.clone(),
            Some((committed.clone(), continue_dispatch.clone())),
        ));
        let dispatcher_trait: Arc<dyn o3k_network::NetworkPlanDispatcher> = dispatcher.clone();
        let reconciler = Arc::new(FabricRealmReconciler {
            network: network.clone(),
            coordination: store.clone(),
            durable: store.clone(),
            registry: registry.clone(),
            dispatcher: dispatcher_trait,
            controller: o3k_network::NetworkControllerLease {
                controller_id: "controller".to_owned(),
                controller_epoch: "epoch-1".to_owned(),
                fencing_token: 0,
            },
            fabric_domain_id: Uuid::from_u128(990),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
        });

        // Startup recovery observes historical X over mTLS. The agent journal
        // has no X, so production reconciliation invokes concrete atomic
        // supersession. The gate pauses after that commit and before the
        // concrete dispatcher opens the successor command stream.
        let recovery_reconciler = reconciler.clone();
        let recovery_store = store.clone();
        let recovery = tokio::spawn(async move {
            recover_fabric_state(&recovery_reconciler, recovery_store.as_ref()).await;
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), committed.notified()).await?;
        let terminal = store.get_network_plan_work(&historical.command_id).await?;
        assert_eq!(terminal.state, o3k_store::NetworkPlanWorkState::Failed);
        let outcome: serde_json::Value = serde_json::from_slice(
            terminal
                .outcome
                .as_deref()
                .ok_or("atomic supersession did not record its outcome")?,
        )?;
        assert_eq!(outcome["classification"], "superseded_not_admitted");
        let successor_id = outcome["successor_command_id"]
            .as_str()
            .ok_or("atomic supersession omitted successor command")?
            .to_owned();
        let successor = store.get_network_plan_work(&successor_id).await?;
        assert_eq!(successor.state, o3k_store::NetworkPlanWorkState::Pending);
        let unresolved = store.list_unresolved_network_plan_work().await?;
        assert_eq!(unresolved.len(), 1);
        assert_eq!(unresolved[0].command_id, successor_id);

        // Simulate controller/process loss after transaction commit but before
        // the concrete dispatcher is allowed to make its first RPC. The agent
        // remains running; only the controller recovery task is interrupted.
        recovery.abort();
        let _ = recovery.await;
        reconciler
            .lease_tasks
            .drain(std::time::Duration::from_secs(5))
            .await?;
        let after_controller_crash = store.get_network_plan_work(&successor_id).await?;
        assert_eq!(
            after_controller_crash.state,
            o3k_store::NetworkPlanWorkState::Pending
        );
        assert_eq!(
            removals.load(std::sync::atomic::Ordering::Acquire),
            0,
            "no mutation may occur before successor RPC admission"
        );

        // Run the production startup reconciler again through the same live
        // agent. It must reuse the one durable successor and dispatch it over
        // the concrete mTLS transport.
        let restarted_dispatcher = Arc::new(mtls_dispatcher(address, store.clone(), None));
        let dispatcher_trait: Arc<dyn o3k_network::NetworkPlanDispatcher> = restarted_dispatcher;
        let restarted_reconciler = FabricRealmReconciler {
            network,
            coordination: store.clone(),
            durable: store.clone(),
            registry,
            dispatcher: dispatcher_trait,
            controller: o3k_network::NetworkControllerLease {
                controller_id: "controller".to_owned(),
                controller_epoch: "epoch-1".to_owned(),
                fencing_token: 0,
            },
            fabric_domain_id: Uuid::from_u128(990),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                recover_fabric_state(&restarted_reconciler, store.as_ref()).await;
                let current = store.get_network_plan_work(&successor_id).await?;
                if current.state == o3k_store::NetworkPlanWorkState::Succeeded {
                    break Ok::<(), o3k_store::StoreError>(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await
        .map_err(|_| "controller B recovery did not converge after the supersession fence")??;
        let successor = store.get_network_plan_work(&successor_id).await?;
        assert_eq!(successor.state, o3k_store::NetworkPlanWorkState::Succeeded);
        assert_eq!(
            removals.load(std::sync::atomic::Ordering::Acquire),
            1,
            "the durable successor must invoke exactly one provider remove"
        );
        assert!(store.list_unresolved_network_plan_work().await?.is_empty());
        server_task.abort();
        let _ = server_task.await;
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    #[tokio::test]
    async fn production_mtls_two_controller_supersession_is_realm_fenced()
    -> Result<(), Box<dyn std::error::Error>> {
        let _postgres_test_guard = production_mtls_postgres_test_guard().await;
        let root =
            std::env::temp_dir().join(format!("o3kd-mtls-two-controller-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root)?;
        let store = if let Ok(database_url) = std::env::var("O3K_DATABASE_URL") {
            o3k_store::conformance::assert_destructive_postgres_test_database(&database_url)
                .map_err(|error| format!("unsafe recovery test database: {error}"))?;
            let postgres = o3k_store::PostgresStore::connect(&database_url).await?;
            postgres.clean_tables_for_testing().await?;
            Arc::new(o3k_store::unified::O3kStore::Postgres(postgres))
        } else {
            Arc::new(o3k_store::unified::O3kStore::connect_sqlite_memory().await?)
        };
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), network_repository)
                .await?;
        let historical = durable_removal_command(store.as_ref()).await?;
        let registry = Arc::new(o3k_compute_agent::NodeRegistry::default());
        registry
            .register(&o3k_compute_agent::proto::RegisterRequest {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                software_version: "test".to_owned(),
                host_label: "compute-c".to_owned(),
                supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
            })
            .await?;

        let realizer = MtlSRecoveryRealizer::default();
        let removals = realizer.removals.clone();
        let executor = o3k_network::NetworkPlanExecutor::open(
            root.join("agent-journal"),
            o3k_network::NetworkAgentIdentity {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
            },
            o3k_network::NetworkControllerLease {
                controller_id: String::new(),
                controller_epoch: String::new(),
                fencing_token: 0,
            },
        )?;
        let service = o3k_network_bin::agent::NetworkAgentService::new_dynamic(executor, realizer)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = start_mtls_network_agent(listener, service).await?;

        let reached = Arc::new(tokio::sync::Notify::new());
        let proceed = Arc::new(tokio::sync::Notify::new());
        let controller_a_lease_tasks = NetworkLeaseTaskRegistry::default();
        let mut dispatcher_a =
            mtls_dispatcher_as(address, store.clone(), "controller-a", "epoch-a", None);
        dispatcher_a.lease_tasks = controller_a_lease_tasks.clone();
        dispatcher_a.pre_supersession_gate = Some((reached.clone(), proceed.clone()));
        let dispatcher_a: Arc<dyn o3k_network::NetworkPlanDispatcher> = Arc::new(dispatcher_a);
        let controller_a = o3k_network::NetworkControllerLease {
            controller_id: "controller-a".to_owned(),
            controller_epoch: "epoch-a".to_owned(),
            fencing_token: 0,
        };
        let reconciler_a = Arc::new(FabricRealmReconciler {
            network: network.clone(),
            coordination: store.clone(),
            durable: store.clone(),
            registry: registry.clone(),
            dispatcher: dispatcher_a,
            controller: controller_a,
            fabric_domain_id: Uuid::from_u128(990),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: controller_a_lease_tasks.clone(),
        });

        let recovery_a = {
            let reconciler = reconciler_a.clone();
            let store = store.clone();
            tokio::spawn(async move { recover_fabric_state(&reconciler, store.as_ref()).await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), reached.notified())
            .await
            .map_err(|_| "controller A did not reach the supersession gate")?;
        let realm_key = format!("fabric-realm:{}", Uuid::from_u128(800));
        let lease_a = store
            .inspect_work_lease(&realm_key)
            .await?
            .ok_or("controller A lost realm lease before supersession gate")?;
        assert_eq!(lease_a.owner_controller_id.0, "controller-a");
        assert!(
            store
                .relinquish_work_lease_preserving_fence(
                    &realm_key,
                    &o3k_store::ControllerId::new("controller-a"),
                    &o3k_store::ControllerEpoch::new("epoch-a"),
                    lease_a.fencing_token,
                )
                .await?
        );
        let lease_b = match store
            .acquire_work_lease(
                &realm_key,
                "fabric_reconciliation",
                &o3k_store::ControllerId::new("controller-b"),
                &o3k_store::ControllerEpoch::new("epoch-b"),
                FABRIC_REALM_LEASE_TTL,
            )
            .await?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                return Err("controller B could not take over relinquished realm lease".into());
            }
        };
        assert!(lease_b.fencing_token > lease_a.fencing_token);
        // Let A reach the actual fenced atomic supersession store operation.
        proceed.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), recovery_a)
            .await
            .map_err(|_| "controller A did not stop after the supersession gate")??;
        controller_a_lease_tasks
            .drain(std::time::Duration::from_secs(5))
            .await?;
        assert_eq!(
            store
                .get_network_plan_work(&historical.command_id)
                .await?
                .state,
            o3k_store::NetworkPlanWorkState::Running,
            "stale A must not terminalize the historical row"
        );
        assert_eq!(store.list_unresolved_network_plan_work().await?.len(), 1);
        assert_eq!(removals.load(std::sync::atomic::Ordering::Acquire), 0);

        let controller_b_lease_tasks = NetworkLeaseTaskRegistry::default();
        let mut concrete_dispatcher_b =
            mtls_dispatcher_as(address, store.clone(), "controller-b", "epoch-b", None);
        concrete_dispatcher_b.lease_tasks = controller_b_lease_tasks.clone();
        let dispatcher_b: Arc<dyn o3k_network::NetworkPlanDispatcher> =
            Arc::new(concrete_dispatcher_b);
        let reconciler_b = FabricRealmReconciler {
            network,
            coordination: store.clone(),
            durable: store.clone(),
            registry,
            dispatcher: dispatcher_b,
            controller: o3k_network::NetworkControllerLease {
                controller_id: "controller-b".to_owned(),
                controller_epoch: "epoch-b".to_owned(),
                fencing_token: 0,
            },
            fabric_domain_id: Uuid::from_u128(990),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: controller_b_lease_tasks.clone(),
        };
        let controller_b_recovery =
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                loop {
                    recover_fabric_state(&reconciler_b, store.as_ref()).await;
                    if store.list_unresolved_network_plan_work().await?.is_empty() {
                        break Ok::<(), o3k_store::StoreError>(());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            })
            .await;
        if controller_b_recovery.is_err() {
            let historical_state = store.get_network_plan_work(&historical.command_id).await?;
            let lease = store.inspect_work_lease(&realm_key).await?;
            return Err(format!(
                "controller B recovery timed out: historical={:?}, lease={lease:?}",
                historical_state.state
            )
            .into());
        }
        controller_b_recovery??;
        controller_b_lease_tasks
            .drain(std::time::Duration::from_secs(5))
            .await?;
        let terminal = store.get_network_plan_work(&historical.command_id).await?;
        let outcome: serde_json::Value = serde_json::from_slice(
            terminal
                .outcome
                .as_deref()
                .ok_or("supersession outcome missing")?,
        )?;
        let successor_id = outcome["successor_command_id"]
            .as_str()
            .ok_or("successor command missing")?;
        assert_eq!(terminal.state, o3k_store::NetworkPlanWorkState::Failed);
        assert_eq!(
            store.get_network_plan_work(successor_id).await?.state,
            o3k_store::NetworkPlanWorkState::Succeeded
        );
        assert_eq!(removals.load(std::sync::atomic::Ordering::Acquire), 1);
        server.abort();
        let _ = server.await;
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    #[tokio::test]
    async fn production_mtls_not_found_crash_before_supersession_retries_safely()
    -> Result<(), Box<dyn std::error::Error>> {
        let _postgres_test_guard = production_mtls_postgres_test_guard().await;
        let root = std::env::temp_dir().join(format!("o3kd-mtls-precommit-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root)?;
        let store = if let Ok(database_url) = std::env::var("O3K_DATABASE_URL") {
            o3k_store::conformance::assert_destructive_postgres_test_database(&database_url)
                .map_err(|error| format!("unsafe recovery test database: {error}"))?;
            let postgres = o3k_store::PostgresStore::connect(&database_url).await?;
            postgres.clean_tables_for_testing().await?;
            Arc::new(o3k_store::unified::O3kStore::Postgres(postgres))
        } else {
            Arc::new(o3k_store::unified::O3kStore::connect_sqlite_memory().await?)
        };
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), network_repository)
                .await?;
        let historical = durable_removal_command(store.as_ref()).await?;
        let registry = Arc::new(o3k_compute_agent::NodeRegistry::default());
        registry
            .register(&o3k_compute_agent::proto::RegisterRequest {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                software_version: "test".to_owned(),
                host_label: "compute-c".to_owned(),
                supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
            })
            .await?;

        let realizer = MtlSRecoveryRealizer::default();
        let removals = realizer.removals.clone();
        let executor = o3k_network::NetworkPlanExecutor::open(
            root.join("agent-journal"),
            o3k_network::NetworkAgentIdentity {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
            },
            o3k_network::NetworkControllerLease {
                controller_id: String::new(),
                controller_epoch: String::new(),
                fencing_token: 0,
            },
        )?;
        let service = o3k_network_bin::agent::NetworkAgentService::new_dynamic(executor, realizer)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = start_mtls_network_agent(listener, service).await?;
        let reached = Arc::new(tokio::sync::Notify::new());
        let proceed = Arc::new(tokio::sync::Notify::new());
        let first_lease_tasks = NetworkLeaseTaskRegistry::default();
        let mut first_dispatcher =
            mtls_dispatcher_as(address, store.clone(), "controller-a", "epoch-a", None);
        first_dispatcher.lease_tasks = first_lease_tasks.clone();
        first_dispatcher.pre_supersession_gate = Some((reached.clone(), proceed));
        let first_dispatcher: Arc<dyn o3k_network::NetworkPlanDispatcher> =
            Arc::new(first_dispatcher);
        let first_reconciler = Arc::new(FabricRealmReconciler {
            network: network.clone(),
            coordination: store.clone(),
            durable: store.clone(),
            registry: registry.clone(),
            dispatcher: first_dispatcher,
            controller: o3k_network::NetworkControllerLease {
                controller_id: "controller-a".to_owned(),
                controller_epoch: "epoch-a".to_owned(),
                fencing_token: 0,
            },
            fabric_domain_id: Uuid::from_u128(990),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: first_lease_tasks.clone(),
        });
        let first_store = store.clone();
        let first = tokio::spawn(async move {
            recover_fabric_state(&first_reconciler, first_store.as_ref()).await;
        });

        // The production reconciler has observed not_found over mTLS and is
        // paused immediately before its fenced atomic supersession call.
        tokio::time::timeout(std::time::Duration::from_secs(5), reached.notified()).await?;
        first.abort();
        let _ = first.await;
        first_lease_tasks
            .drain(std::time::Duration::from_secs(5))
            .await?;
        assert_eq!(
            store
                .get_network_plan_work(&historical.command_id)
                .await?
                .state,
            o3k_store::NetworkPlanWorkState::Running
        );
        assert_eq!(store.list_unresolved_network_plan_work().await?.len(), 1);
        assert_eq!(removals.load(std::sync::atomic::Ordering::Acquire), 0);

        // A cancelled controller task may leave its realm lease to expire.
        // Relinquish that exact owned lease to model a clean process handoff;
        // the preserved token makes B's successor fence strictly higher.
        let realm_key = format!("fabric-realm:{}", Uuid::from_u128(800));
        let lease_a = store
            .inspect_work_lease(&realm_key)
            .await?
            .ok_or("controller A realm lease missing after interruption")?;
        assert_eq!(lease_a.owner_controller_id.0, "controller-a");
        assert!(
            store
                .relinquish_work_lease_preserving_fence(
                    &realm_key,
                    &lease_a.owner_controller_id,
                    &lease_a.owner_controller_epoch,
                    lease_a.fencing_token,
                )
                .await?
        );

        let second_dispatcher: Arc<dyn o3k_network::NetworkPlanDispatcher> = Arc::new(
            mtls_dispatcher_as(address, store.clone(), "controller-b", "epoch-b", None),
        );
        let second_reconciler = FabricRealmReconciler {
            network,
            coordination: store.clone(),
            durable: store.clone(),
            registry,
            dispatcher: second_dispatcher,
            controller: o3k_network::NetworkControllerLease {
                controller_id: "controller-b".to_owned(),
                controller_epoch: "epoch-b".to_owned(),
                fencing_token: 0,
            },
            fabric_domain_id: Uuid::from_u128(990),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                recover_fabric_state(&second_reconciler, store.as_ref()).await;
                if store.list_unresolved_network_plan_work().await?.is_empty() {
                    break Ok::<(), o3k_store::StoreError>(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await??;
        let terminal = store.get_network_plan_work(&historical.command_id).await?;
        assert_eq!(terminal.state, o3k_store::NetworkPlanWorkState::Failed);
        let outcome: serde_json::Value = serde_json::from_slice(
            terminal
                .outcome
                .as_deref()
                .ok_or("recovery did not persist supersession outcome")?,
        )?;
        let successor_id = outcome["successor_command_id"]
            .as_str()
            .ok_or("recovery did not create a successor")?;
        assert_eq!(
            store.get_network_plan_work(successor_id).await?.state,
            o3k_store::NetworkPlanWorkState::Succeeded
        );
        assert_eq!(store.list_unresolved_network_plan_work().await?.len(), 0);
        assert_eq!(
            removals.load(std::sync::atomic::Ordering::Acquire),
            1,
            "pre-commit crash recovery must produce one provider mutation"
        );
        server.abort();
        let _ = server.await;
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    #[tokio::test]
    async fn production_mtls_unknown_final_removal_is_not_superseded()
    -> Result<(), Box<dyn std::error::Error>> {
        let _postgres_test_guard = production_mtls_postgres_test_guard().await;
        let root = std::env::temp_dir().join(format!("o3kd-mtls-unknown-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root)?;
        let store = if let Ok(database_url) = std::env::var("O3K_DATABASE_URL") {
            o3k_store::conformance::assert_destructive_postgres_test_database(&database_url)
                .map_err(|error| format!("unsafe recovery test database: {error}"))?;
            let postgres = o3k_store::PostgresStore::connect(&database_url).await?;
            postgres.clean_tables_for_testing().await?;
            Arc::new(o3k_store::unified::O3kStore::Postgres(postgres))
        } else {
            Arc::new(o3k_store::unified::O3kStore::connect_sqlite_memory().await?)
        };
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), network_repository)
                .await?;
        let historical = durable_removal_command(store.as_ref()).await?;
        let command: o3k_network::NetworkPlanCommand =
            serde_json::from_slice(&historical.snapshot)?;
        let realm_key = format!("fabric-realm:{}", Uuid::from_u128(800));
        let controller_id = o3k_store::ControllerId::new("controller");
        let controller_epoch = o3k_store::ControllerEpoch::new("epoch-1");
        let realm_lease = match store
            .acquire_work_lease(
                &realm_key,
                "fabric_reconciliation",
                &controller_id,
                &controller_epoch,
                FABRIC_REALM_LEASE_TTL,
            )
            .await?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                return Err("test realm unexpectedly busy".into());
            }
        };
        // The seeded row models a command whose admission outcome was lost.
        // Send that exact durable successor through the production dispatcher
        // and mTLS service; the controlled provider reports an ambiguous
        // remove outcome so the agent journal remains unknown.
        let registry = Arc::new(o3k_compute_agent::NodeRegistry::default());
        registry
            .register(&o3k_compute_agent::proto::RegisterRequest {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                software_version: "test".to_owned(),
                host_label: "compute-c".to_owned(),
                supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
            })
            .await?;
        let realizer = MtlSRecoveryRealizer {
            unknown_remove: true,
            ..MtlSRecoveryRealizer::default()
        };
        let removals = realizer.removals.clone();
        let service_executor = o3k_network::NetworkPlanExecutor::open(
            root.join("agent-journal"),
            o3k_network::NetworkAgentIdentity {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
            },
            o3k_network::NetworkControllerLease {
                controller_id: String::new(),
                controller_epoch: String::new(),
                fencing_token: 0,
            },
        )?;
        let service =
            o3k_network_bin::agent::NetworkAgentService::new_dynamic(service_executor, realizer)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = start_mtls_network_agent(listener, service).await?;
        let dispatcher = Arc::new(mtls_dispatcher(address, store.clone(), None));
        let dispatch_result = dispatcher
            .dispatch_existing_successor(command.clone(), historical.command_id.clone())
            .await?;
        assert_eq!(dispatch_result, o3k_network::NetworkPlanStatus::Unknown);
        let admitted = store.get_network_plan_work(&historical.command_id).await?;
        assert_eq!(
            admitted.state,
            o3k_store::NetworkPlanWorkState::UnknownOutcome
        );
        assert_eq!(removals.load(std::sync::atomic::Ordering::Acquire), 1);
        assert!(
            store
                .relinquish_work_lease_preserving_fence(
                    &realm_key,
                    &controller_id,
                    &controller_epoch,
                    realm_lease.fencing_token,
                )
                .await?
        );

        let dispatcher_trait: Arc<dyn o3k_network::NetworkPlanDispatcher> = dispatcher;
        let reconciler = FabricRealmReconciler {
            network,
            coordination: store.clone(),
            durable: store.clone(),
            registry,
            dispatcher: dispatcher_trait,
            controller: o3k_network::NetworkControllerLease {
                controller_id: "controller".to_owned(),
                controller_epoch: "epoch-1".to_owned(),
                fencing_token: 0,
            },
            fabric_domain_id: Uuid::from_u128(990),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
        };
        recover_fabric_state(&reconciler, store.as_ref()).await;
        let after_recovery = store.get_network_plan_work(&historical.command_id).await?;
        assert_eq!(
            after_recovery.state,
            o3k_store::NetworkPlanWorkState::UnknownOutcome
        );
        assert_eq!(
            store.list_unresolved_network_plan_work().await?.len(),
            1,
            "unknown admitted final removal must remain unresolved without a successor"
        );
        assert_eq!(
            removals.load(std::sync::atomic::Ordering::Acquire),
            1,
            "observation of unknown removal must not repeat provider mutation"
        );
        server.abort();
        let _ = server.await;
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    #[tokio::test]
    async fn production_mtls_unknown_final_removal_store_reopen_sqlite()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3kd-mtls-unknown-{}", Uuid::now_v7()));
        let mut cleanup = ReopenTestCleanup {
            server: None,
            root: root.clone(),
        };
        std::fs::create_dir_all(&root)?;
        let sqlite_path = root.join("control-plane.sqlite");
        let store =
            Arc::new(o3k_store::unified::O3kStore::connect_sqlite_file(&sqlite_path).await?);
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network = o3k_network::NetworkService::open_for_test(
            root.join("network"),
            network_repository.clone(),
        )
        .await?;
        let historical = durable_removal_command(store.as_ref()).await?;
        let command: o3k_network::NetworkPlanCommand =
            serde_json::from_slice(&historical.snapshot)?;
        let realm_key = format!("fabric-realm:{}", Uuid::from_u128(800));
        let controller_id = o3k_store::ControllerId::new("controller");
        let controller_epoch = o3k_store::ControllerEpoch::new("epoch-1");
        let realm_lease = match store
            .acquire_work_lease(
                &realm_key,
                "fabric_reconciliation",
                &controller_id,
                &controller_epoch,
                FABRIC_REALM_LEASE_TTL,
            )
            .await?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                return Err("test realm unexpectedly busy".into());
            }
        };
        // The seeded row models a command whose admission outcome was lost.
        // Send that exact durable successor through the production dispatcher
        // and mTLS service; the controlled provider reports an ambiguous
        // remove outcome so the agent journal remains unknown.
        let registry = Arc::new(o3k_compute_agent::NodeRegistry::default());
        registry
            .register(&o3k_compute_agent::proto::RegisterRequest {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                software_version: "test".to_owned(),
                host_label: "compute-c".to_owned(),
                supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
            })
            .await?;
        let realizer = MtlSRecoveryRealizer {
            unknown_remove: true,
            ..MtlSRecoveryRealizer::default()
        };
        let removals = realizer.removals.clone();
        let service_executor = o3k_network::NetworkPlanExecutor::open(
            root.join("agent-journal"),
            o3k_network::NetworkAgentIdentity {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
            },
            o3k_network::NetworkControllerLease {
                controller_id: String::new(),
                controller_epoch: String::new(),
                fencing_token: 0,
            },
        )?;
        let service =
            o3k_network_bin::agent::NetworkAgentService::new_dynamic(service_executor, realizer)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        cleanup.server = Some(start_mtls_network_agent(listener, service).await?);
        let dispatcher = Arc::new(mtls_dispatcher(address, store.clone(), None));
        let dispatch_result = dispatcher
            .dispatch_existing_successor(command.clone(), historical.command_id.clone())
            .await?;
        assert_eq!(dispatch_result, o3k_network::NetworkPlanStatus::Unknown);
        let admitted = store.get_network_plan_work(&historical.command_id).await?;
        assert_eq!(
            admitted.state,
            o3k_store::NetworkPlanWorkState::UnknownOutcome
        );
        assert_eq!(removals.load(std::sync::atomic::Ordering::Acquire), 1);
        assert!(
            store
                .relinquish_work_lease_preserving_fence(
                    &realm_key,
                    &controller_id,
                    &controller_epoch,
                    realm_lease.fencing_token,
                )
                .await?
        );

        // Reopen the file-backed SQLite store after the provider has durably
        // recorded UnknownOutcome. This exercises store/adapter reopen; it does
        // not claim a full o3kd process restart or lease reacquisition.
        drop(dispatcher);
        drop(network_repository);
        drop(network);
        drop(store);
        let store =
            Arc::new(o3k_store::unified::O3kStore::connect_sqlite_file(&sqlite_path).await?);
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network = o3k_network::NetworkService::open_for_test(
            root.join("network"),
            network_repository.clone(),
        )
        .await?;
        let dispatcher = Arc::new(mtls_dispatcher(address, store.clone(), None));
        let dispatcher_trait: Arc<dyn o3k_network::NetworkPlanDispatcher> = dispatcher;
        let reconciler = FabricRealmReconciler {
            network,
            coordination: store.clone(),
            durable: store.clone(),
            registry,
            dispatcher: dispatcher_trait,
            controller: o3k_network::NetworkControllerLease {
                controller_id: "controller".to_owned(),
                controller_epoch: "epoch-1".to_owned(),
                fencing_token: 0,
            },
            fabric_domain_id: Uuid::from_u128(990),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
        };
        recover_fabric_state(&reconciler, store.as_ref()).await;
        let after_recovery = store.get_network_plan_work(&historical.command_id).await?;
        assert_eq!(after_recovery.command_id, historical.command_id);
        assert_eq!(
            after_recovery.state,
            o3k_store::NetworkPlanWorkState::UnknownOutcome
        );
        assert_eq!(
            store.list_unresolved_network_plan_work().await?.len(),
            1,
            "unknown admitted final removal must remain unresolved without a successor"
        );
        assert_eq!(
            removals.load(std::sync::atomic::Ordering::Acquire),
            1,
            "observation of unknown removal must not repeat provider mutation"
        );
        cleanup.stop().await;
        Ok(())
    }

    #[tokio::test]
    async fn production_mtls_admitted_remove_finishes_across_controller_takeover()
    -> Result<(), Box<dyn std::error::Error>> {
        let root =
            std::env::temp_dir().join(format!("o3kd-mtls-running-takeover-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root)?;
        let store = Arc::new(o3k_store::unified::O3kStore::connect_sqlite_memory().await?);
        let historical = durable_removal_command(store.as_ref()).await?;
        let historical_command: o3k_network::NetworkPlanCommand =
            serde_json::from_slice(&historical.snapshot)?;
        let realm_key = format!("fabric-realm:{}", Uuid::from_u128(800));
        let controller_a = o3k_store::ControllerId::new("controller-a");
        let epoch_a = o3k_store::ControllerEpoch::new("epoch-a");
        let realm_lease_a = match store
            .acquire_work_lease(
                &realm_key,
                "fabric_reconciliation",
                &controller_a,
                &epoch_a,
                FABRIC_REALM_LEASE_TTL,
            )
            .await?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                return Err("controller A could not acquire realm lease".into());
            }
        };
        let entered = Arc::new(tokio::sync::Notify::new());
        let released = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let removals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let service = o3k_network_bin::agent::NetworkAgentService::new_dynamic(
            o3k_network::NetworkPlanExecutor::open(
                root.join("agent-journal"),
                o3k_network::NetworkAgentIdentity {
                    agent_id: "agent-c".to_owned(),
                    agent_epoch: "epoch-1".to_owned(),
                },
                o3k_network::NetworkControllerLease {
                    controller_id: String::new(),
                    controller_epoch: String::new(),
                    fencing_token: 0,
                },
            )?,
            BlockingMtlSRecoveryRealizer {
                entered: entered.clone(),
                released: released.clone(),
                removals: removals.clone(),
            },
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = start_mtls_network_agent(listener, service).await?;
        let dispatcher_a = Arc::new(mtls_dispatcher_as(
            address,
            store.clone(),
            "controller-a",
            "epoch-a",
            None,
        ));
        let dispatch_task = {
            let dispatcher = dispatcher_a.clone();
            let command = historical_command.clone();
            let old_id = historical.command_id.clone();
            tokio::spawn(async move {
                dispatcher
                    .dispatch_existing_successor(command, old_id)
                    .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified()).await?;
        assert_eq!(removals.load(std::sync::atomic::Ordering::Acquire), 1);
        let agent_key = "network-agent:agent-c";
        let agent_lease_a = store
            .inspect_work_lease(agent_key)
            .await?
            .ok_or("controller A agent lease missing after admission")?;
        assert_eq!(agent_lease_a.owner_controller_id.0, "controller-a");
        assert!(
            store
                .relinquish_work_lease_preserving_fence(
                    agent_key,
                    &controller_a,
                    &epoch_a,
                    agent_lease_a.fencing_token,
                )
                .await?
        );
        assert!(
            store
                .relinquish_work_lease_preserving_fence(
                    &realm_key,
                    &controller_a,
                    &epoch_a,
                    realm_lease_a.fencing_token,
                )
                .await?
        );
        let controller_b = o3k_store::ControllerId::new("controller-b");
        let epoch_b = o3k_store::ControllerEpoch::new("epoch-b");
        let realm_lease_b = match store
            .acquire_work_lease(
                &realm_key,
                "fabric_reconciliation",
                &controller_b,
                &epoch_b,
                FABRIC_REALM_LEASE_TTL,
            )
            .await?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                return Err("controller B could not take over realm lease".into());
            }
        };
        assert!(realm_lease_b.fencing_token > realm_lease_a.fencing_token);
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), network_repository)
                .await?;
        let registry = Arc::new(o3k_compute_agent::NodeRegistry::default());
        registry
            .register(&o3k_compute_agent::proto::RegisterRequest {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                software_version: "test".to_owned(),
                host_label: "compute-c".to_owned(),
                supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
            })
            .await?;
        let dispatcher_b: Arc<dyn o3k_network::NetworkPlanDispatcher> = Arc::new(
            mtls_dispatcher_as(address, store.clone(), "controller-b", "epoch-b", None),
        );
        let reconciler_b = FabricRealmReconciler {
            network,
            coordination: store.clone(),
            durable: store.clone(),
            registry,
            dispatcher: dispatcher_b.clone(),
            controller: o3k_network::NetworkControllerLease {
                controller_id: "controller-b".to_owned(),
                controller_epoch: "epoch-b".to_owned(),
                fencing_token: 0,
            },
            fabric_domain_id: Uuid::from_u128(990),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
        };
        // Production recovery observes X while it is still executing. It must
        // leave the durable row unresolved and must not supersede it.
        recover_fabric_state(&reconciler_b, store.as_ref()).await;
        assert_eq!(
            store
                .get_network_plan_work(&historical.command_id)
                .await?
                .state,
            o3k_store::NetworkPlanWorkState::Running
        );
        assert_eq!(store.list_unresolved_network_plan_work().await?.len(), 1);
        assert_eq!(removals.load(std::sync::atomic::Ordering::Acquire), 1);

        {
            let (state, wake) = &*released;
            *state.lock().map_err(|_| "release lock poisoned")? = true;
            wake.notify_all();
        }
        let old_controller_result =
            tokio::time::timeout(std::time::Duration::from_secs(5), dispatch_task).await?;
        assert!(old_controller_result?.is_err());
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                recover_fabric_state(&reconciler_b, store.as_ref()).await;
                if store.list_unresolved_network_plan_work().await?.is_empty() {
                    break Ok::<(), o3k_store::StoreError>(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await??;
        assert_eq!(
            store
                .get_network_plan_work(&historical.command_id)
                .await?
                .state,
            o3k_store::NetworkPlanWorkState::Succeeded
        );
        assert_eq!(removals.load(std::sync::atomic::Ordering::Acquire), 1);
        // Recovery's RAII realm lease may already have relinquished this
        // ownership while settling X; no cleanup transition is required.
        server.abort();
        let _ = server.await;
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    #[tokio::test]
    async fn production_mtls_observes_success_after_controller_crash_before_result_persist()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3kd-mtls-after-agent-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root)?;
        let store = Arc::new(o3k_store::unified::O3kStore::connect_sqlite_memory().await?);
        let network_repository: Arc<dyn o3k_store::NetworkRepository> = store.clone();
        let network =
            o3k_network::NetworkService::open_for_test(root.join("network"), network_repository)
                .await?;
        let historical = durable_removal_command(store.as_ref()).await?;
        let registry = Arc::new(o3k_compute_agent::NodeRegistry::default());
        registry
            .register(&o3k_compute_agent::proto::RegisterRequest {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
                software_version: "test".to_owned(),
                host_label: "compute-c".to_owned(),
                supported_versions: vec![o3k_compute_agent::PROTOCOL_VERSION],
                capabilities: Some(o3k_compute_agent::proto::Capabilities::default()),
            })
            .await?;
        let realizer = MtlSRecoveryRealizer::default();
        let removals = realizer.removals.clone();
        let journal_root = root.join("agent-journal");
        let executor = o3k_network::NetworkPlanExecutor::open(
            &journal_root,
            o3k_network::NetworkAgentIdentity {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
            },
            o3k_network::NetworkControllerLease {
                controller_id: String::new(),
                controller_epoch: String::new(),
                fencing_token: 0,
            },
        )?;
        let service = o3k_network_bin::agent::NetworkAgentService::new_dynamic(executor, realizer)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = start_mtls_network_agent(listener, service).await?;
        let received = Arc::new(tokio::sync::Notify::new());
        let persist = Arc::new(tokio::sync::Notify::new());
        let mut dispatcher = mtls_dispatcher(address, store.clone(), None);
        dispatcher.result_persistence_gate = Some((received.clone(), persist));
        let dispatcher_trait: Arc<dyn o3k_network::NetworkPlanDispatcher> = Arc::new(dispatcher);
        let reconciler = Arc::new(FabricRealmReconciler {
            network,
            coordination: store.clone(),
            durable: store.clone(),
            registry,
            dispatcher: dispatcher_trait,
            controller: o3k_network::NetworkControllerLease {
                controller_id: "controller".to_owned(),
                controller_epoch: "epoch-1".to_owned(),
                fencing_token: 0,
            },
            fabric_domain_id: Uuid::from_u128(990),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
        });

        // Recovery sees X as not_found, atomically creates Y, sends Y through
        // the production mTLS path, and pauses only after the actual agent
        // response. At this point the agent journal and provider have settled
        // Y, while the controller work row intentionally remains Running.
        let running_reconciler = reconciler.clone();
        let running_store = store.clone();
        let recovery = tokio::spawn(async move {
            recover_fabric_state(&running_reconciler, running_store.as_ref()).await;
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), received.notified()).await?;
        let historical_row = store.get_network_plan_work(&historical.command_id).await?;
        let outcome: serde_json::Value = serde_json::from_slice(
            historical_row
                .outcome
                .as_deref()
                .ok_or("superseded historical row has no outcome")?,
        )?;
        let successor_id = outcome["successor_command_id"]
            .as_str()
            .ok_or("supersession omitted successor ID")?;
        let pending_successor = store.get_network_plan_work(successor_id).await?;
        assert_eq!(
            pending_successor.state,
            o3k_store::NetworkPlanWorkState::Running
        );
        assert_eq!(removals.load(std::sync::atomic::Ordering::Acquire), 1);
        let observer_executor = o3k_network::NetworkPlanExecutor::open(
            &journal_root,
            o3k_network::NetworkAgentIdentity {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
            },
            o3k_network::NetworkControllerLease {
                controller_id: String::new(),
                controller_epoch: String::new(),
                fencing_token: 0,
            },
        )?;
        assert_eq!(
            observer_executor.status(Uuid::parse_str(successor_id)?)?,
            o3k_network::NetworkPlanStatus::Succeeded,
            "agent's durable journal must show Y settled before controller result persistence"
        );

        recovery.abort();
        let _ = recovery.await;
        reconciler
            .lease_tasks
            .drain(std::time::Duration::from_secs(5))
            .await?;
        let restarted_dispatcher = Arc::new(mtls_dispatcher(address, store.clone(), None));
        let dispatcher_trait: Arc<dyn o3k_network::NetworkPlanDispatcher> = restarted_dispatcher;
        let restarted_reconciler = FabricRealmReconciler {
            network: reconciler.network.clone(),
            coordination: store.clone(),
            durable: store.clone(),
            registry: reconciler.registry.clone(),
            dispatcher: dispatcher_trait,
            controller: o3k_network::NetworkControllerLease {
                controller_id: "controller".to_owned(),
                controller_epoch: "epoch-2".to_owned(),
                fencing_token: 0,
            },
            fabric_domain_id: Uuid::from_u128(990),
            network_external_realm_id: None,
            public_allocator: None,
            reconciliation_locks: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lease_tasks: NetworkLeaseTaskRegistry::default(),
        };
        recover_fabric_state(&restarted_reconciler, store.as_ref()).await;
        assert_eq!(
            store.get_network_plan_work(successor_id).await?.state,
            o3k_store::NetworkPlanWorkState::Succeeded,
            "successor controller must observe and terminalize the admitted command"
        );
        assert_eq!(
            store.list_unresolved_network_plan_work().await?.len(),
            0,
            "observation should settle the existing successor without another work row"
        );
        assert_eq!(
            removals.load(std::sync::atomic::Ordering::Acquire),
            1,
            "controller restart must not repeat the provider mutation"
        );
        server.abort();
        let _ = server.await;
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    #[tokio::test]
    async fn production_mtls_agent_takeover_rejects_stale_controller_after_restart()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("o3kd-mtls-fencing-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root)?;
        let store = Arc::new(o3k_store::unified::O3kStore::connect_sqlite_memory().await?);
        let historical = durable_removal_command(store.as_ref()).await?;
        let command: o3k_network::NetworkPlanCommand =
            serde_json::from_slice(&historical.snapshot)?;
        let controller_a = o3k_store::ControllerId::new("controller-a");
        let epoch_a = o3k_store::ControllerEpoch::new("epoch-a");
        let realm_key = format!("fabric-realm:{}", Uuid::from_u128(800));
        let realm_lease = match store
            .acquire_work_lease(
                &realm_key,
                "fabric_reconciliation",
                &controller_a,
                &epoch_a,
                FABRIC_REALM_LEASE_TTL,
            )
            .await?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                return Err("test realm unexpectedly busy".into());
            }
        };
        let realizer = MtlSRecoveryRealizer::default();
        let removals = realizer.removals.clone();
        let realizations = realizer.realizations.clone();
        let journal_root = root.join("agent-journal");
        let executor = o3k_network::NetworkPlanExecutor::open(
            &journal_root,
            o3k_network::NetworkAgentIdentity {
                agent_id: "agent-c".to_owned(),
                agent_epoch: "epoch-1".to_owned(),
            },
            o3k_network::NetworkControllerLease {
                controller_id: String::new(),
                controller_epoch: String::new(),
                fencing_token: 0,
            },
        )?;
        let service =
            o3k_network_bin::agent::NetworkAgentService::new_dynamic(executor, realizer.clone())?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = start_mtls_network_agent(listener, service).await?;
        let dispatcher_a =
            mtls_dispatcher_as(address, store.clone(), "controller-a", "epoch-a", None);
        assert_eq!(
            dispatcher_a
                .dispatch_existing_successor(command, historical.command_id.clone())
                .await?,
            o3k_network::NetworkPlanStatus::Succeeded
        );
        assert!(
            store
                .relinquish_work_lease_preserving_fence(
                    &realm_key,
                    &controller_a,
                    &epoch_a,
                    realm_lease.fencing_token,
                )
                .await?
        );

        // Controller B acquires a strictly higher network-agent fence using
        // the concrete target-aware dispatcher and observes the completed
        // command over mTLS, without restarting the agent.
        let dispatcher_b =
            mtls_dispatcher_as(address, store.clone(), "controller-b", "epoch-b", None);
        let target = o3k_network::NetworkAgentIdentity {
            agent_id: "agent-c".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
        };
        assert_eq!(
            dispatcher_b
                .observe_command(
                    "compute-c",
                    target.clone(),
                    Uuid::parse_str(&historical.command_id)?
                )
                .await?,
            Some(o3k_network::NetworkPlanStatus::Succeeded)
        );

        let realm_key = format!("fabric-realm:{}", Uuid::from_u128(800));
        let controller_b = o3k_store::ControllerId::new("controller-b");
        let epoch_b = o3k_store::ControllerEpoch::new("epoch-b");
        let realm_lease_b = match store
            .acquire_work_lease(
                &realm_key,
                "fabric_reconciliation",
                &controller_b,
                &epoch_b,
                FABRIC_REALM_LEASE_TTL,
            )
            .await?
        {
            o3k_store::LeaseAcquireOutcome::Acquired { lease } => lease,
            o3k_store::LeaseAcquireOutcome::Busy { .. } => {
                return Err("controller B could not acquire realm lease".into());
            }
        };
        let mut current_command: o3k_network::NetworkPlanCommand =
            serde_json::from_slice(&historical.snapshot)?;
        current_command.command_id = Uuid::now_v7();
        current_command.operation_id = Uuid::now_v7();
        current_command.action = o3k_network::NetworkPlanAction::Apply;
        current_command.idempotency_key = format!("takeover-apply:{}", current_command.command_id);
        current_command.plan.operation_id = current_command.operation_id;
        current_command.plan.fingerprint_sha256 =
            o3k_network::canonical_plan_fingerprint(&current_command.plan)?;
        assert_eq!(
            dispatcher_b.dispatch(current_command.clone()).await?,
            o3k_network::NetworkPlanStatus::Succeeded,
            "the current B authority must admit a real mutation through the target-aware dispatcher"
        );
        assert_eq!(realizations.load(std::sync::atomic::Ordering::Acquire), 1);

        let old_client = o3k_network_protocol::NetworkAgentClient::connect(
            &format!("https://{address}"),
            "o3k-control-plane",
            network_fixture("ca.pem"),
            network_fixture("agent-chain.pem"),
            network_fixture("agent-key-pkcs8.pem"),
        )
        .await?;
        let stale_request = old_client
            .execute_with_lease(
                o3k_network_protocol::proto::Register {
                    agent_id: target.agent_id.clone(),
                    agent_epoch: target.agent_epoch.clone(),
                },
                o3k_network_protocol::proto::NetworkCommand {
                    command_id: Uuid::now_v7().to_string(),
                    operation_id: Uuid::now_v7().to_string(),
                    idempotency_key: "stale-controller-mutation".to_owned(),
                    agent_id: target.agent_id.clone(),
                    agent_epoch: target.agent_epoch.clone(),
                    controller_id: "controller-a".to_owned(),
                    controller_epoch: "epoch-a".to_owned(),
                    fencing_token: 1,
                    deadline_unix_ms: super::super::unix_time_millis() + 60_000,
                    plan_json: serde_json::to_string(&current_command.plan)?,
                    remove: true,
                },
                Some(o3k_network_protocol::proto::ControllerLease {
                    controller_id: "controller-a".to_owned(),
                    controller_epoch: "epoch-a".to_owned(),
                    fencing_token: 1,
                    lease_expiry_unix_ms: super::super::unix_time_millis() + 60_000,
                }),
            )
            .await;
        assert!(
            stale_request.is_err(),
            "agent must reject a later stale controller mutation over mTLS"
        );
        assert_eq!(
            removals.load(std::sync::atomic::Ordering::Acquire),
            1,
            "stale mutation must not reach the provider after B takeover"
        );
        assert!(
            store
                .relinquish_work_lease_preserving_fence(
                    &realm_key,
                    &controller_b,
                    &epoch_b,
                    realm_lease_b.fencing_token,
                )
                .await?
        );

        server.abort();
        let _ = server.await;
        let restarted_executor = o3k_network::NetworkPlanExecutor::open(
            &journal_root,
            target.clone(),
            o3k_network::NetworkControllerLease {
                controller_id: String::new(),
                controller_epoch: String::new(),
                fencing_token: 0,
            },
        )?;
        let restarted_service =
            o3k_network_bin::agent::NetworkAgentService::new_dynamic(restarted_executor, realizer)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let restarted_server = start_mtls_network_agent(listener, restarted_service).await?;
        let restarted_dispatcher_b =
            mtls_dispatcher_as(address, store.clone(), "controller-b", "epoch-b", None);
        assert_eq!(
            restarted_dispatcher_b
                .observe_command(
                    "compute-c",
                    target.clone(),
                    Uuid::parse_str(&historical.command_id)?,
                )
                .await?,
            Some(o3k_network::NetworkPlanStatus::Succeeded)
        );
        let stale_after_restart = o3k_network_protocol::NetworkAgentClient::connect(
            &format!("https://{address}"),
            "o3k-control-plane",
            network_fixture("ca.pem"),
            network_fixture("agent-chain.pem"),
            network_fixture("agent-key-pkcs8.pem"),
        )
        .await?
        .observe_with_lease(
            o3k_network_protocol::proto::Register {
                agent_id: target.agent_id,
                agent_epoch: target.agent_epoch,
            },
            o3k_network_protocol::proto::ControllerLease {
                controller_id: "controller-a".to_owned(),
                controller_epoch: "epoch-a".to_owned(),
                fencing_token: 1,
                lease_expiry_unix_ms: super::super::unix_time_millis() + 60_000,
            },
            historical.command_id,
        )
        .await;
        assert!(stale_after_restart.is_err());
        assert_eq!(
            removals.load(std::sync::atomic::Ordering::Acquire),
            1,
            "agent restart and takeover must not duplicate the provider mutation"
        );
        restarted_server.abort();
        let _ = restarted_server.await;
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::select_active_external_realm;
    use o3k_store::CanonicalAddressRealmRecord;
    use uuid::Uuid;

    fn realm(id: u128, state: &str) -> CanonicalAddressRealmRecord {
        CanonicalAddressRealmRecord {
            id: Uuid::from_u128(id),
            network_id: Uuid::from_u128(100),
            project_id: "project".to_owned(),
            prefix: "198.51.100.0/24".to_owned(),
            overlapping_prefixes: false,
            generation: 1,
            state: state.to_owned(),
        }
    }

    #[test]
    fn external_realm_selection_requires_exactly_one_active_realm() {
        let records = [realm(1, "active"), realm(2, "retired")];
        assert_eq!(
            select_active_external_realm(&records),
            Ok(Uuid::from_u128(1))
        );
    }

    #[test]
    fn external_realm_selection_fails_closed_without_active_realm() {
        assert_eq!(
            select_active_external_realm(&[realm(1, "retired")]),
            Err("configured external network has no active canonical AddressRealm")
        );
    }

    #[test]
    fn external_realm_selection_fails_closed_on_ambiguity() {
        assert_eq!(
            select_active_external_realm(&[realm(1, "active"), realm(2, "active")]),
            Err("configured external network has multiple active canonical AddressRealms")
        );
    }
}
