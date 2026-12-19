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
    let realm_registry = NetworkLeaseTaskRegistry::default().with_metrics(realm_metrics.clone());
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
async fn network_quiescence_waits_for_actual_renewal_call() -> Result<(), Box<dyn std::error::Error>>
{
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
async fn cancelled_realm_cleanup_is_owned_by_registry() -> Result<(), Box<dyn std::error::Error>> {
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
async fn drain_waits_for_an_in_flight_renewal_to_finish() -> Result<(), Box<dyn std::error::Error>>
{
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
async fn failed_real_relinquishment_blocks_network_drain() -> Result<(), Box<dyn std::error::Error>>
{
    let root = std::env::temp_dir().join(format!("o3kd-network-release-{}", uuid::Uuid::now_v7()));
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
        sqlx::SqliteConnection::connect(&format!("sqlite://{}", database_path.display())).await?;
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
