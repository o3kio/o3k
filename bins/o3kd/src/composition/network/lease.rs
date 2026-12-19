use super::{FABRIC_REALM_LEASE_RENEWAL, FABRIC_REALM_LEASE_TTL, NETWORK_AGENT_CONTROL_TTL};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use uuid::Uuid;

pub(super) struct RealmReconciliationLease {
    pub(super) coordination: Arc<dyn o3k_store::CoordinationRepository>,
    pub(super) work_key: String,
    pub(super) controller_id: o3k_store::ControllerId,
    pub(super) controller_epoch: o3k_store::ControllerEpoch,
    pub(super) fencing_token: u64,
    pub(super) valid: Arc<std::sync::atomic::AtomicBool>,
    pub(super) renewal: Arc<NetworkLeaseTask>,
    pub(super) tasks: NetworkLeaseTaskRegistry,
    pub(super) relinquished: bool,
    pub(super) admission: Option<NetworkLeaseAdmission>,
}

pub(super) struct AgentControlLeaseGuard {
    pub(super) coordination: Arc<dyn o3k_store::CoordinationRepository>,
    pub(super) work_key: String,
    pub(super) controller_id: o3k_store::ControllerId,
    pub(super) controller_epoch: o3k_store::ControllerEpoch,
    pub(super) fencing_token: u64,
    pub(super) valid: Arc<std::sync::atomic::AtomicBool>,
    pub(super) renewal: Arc<NetworkLeaseTask>,
    pub(super) tasks: NetworkLeaseTaskRegistry,
    pub(super) relinquished: bool,
    pub(super) admission: Option<NetworkLeaseAdmission>,
}

#[derive(Clone, Default)]
pub(crate) struct NetworkLeaseTaskRegistry {
    tasks: Arc<Mutex<Vec<Arc<NetworkLeaseTask>>>>,
    pending_releases: Arc<Mutex<Vec<PendingNetworkLeaseRelease>>>,
    failed_cleanup: Arc<AtomicBool>,
    admission_closed: Arc<Mutex<bool>>,
    active_leases: Arc<std::sync::atomic::AtomicUsize>,
    drain_lock: Arc<tokio::sync::Mutex<()>>,
    metrics: Option<o3k_metrics::Metrics>,
}

pub(super) struct NetworkLeaseAdmission {
    registry: NetworkLeaseTaskRegistry,
    pub(super) resolved: bool,
}

impl Drop for NetworkLeaseAdmission {
    fn drop(&mut self) {
        if !self.resolved {
            self.registry.mark_cleanup_failed();
        }
        self.registry.active_leases.fetch_sub(1, Ordering::AcqRel);
    }
}

struct PendingNetworkLeaseRelease {
    coordination: Arc<dyn o3k_store::CoordinationRepository>,
    work_key: String,
    controller_id: o3k_store::ControllerId,
    controller_epoch: o3k_store::ControllerEpoch,
    fencing_token: u64,
}

pub(super) struct NetworkLeaseTask {
    stop: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    pub(super) join: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl NetworkLeaseTask {
    pub(super) fn request_stop(&self) {
        if let Ok(mut stop) = self.stop.lock()
            && let Some(stop) = stop.take()
        {
            let _ = stop.send(());
        }
    }

    async fn stop_and_join(&self, deadline: tokio::time::Instant) -> Result<(), String> {
        self.request_stop();
        let mut join = tokio::time::timeout_at(deadline, self.join.lock())
            .await
            .map_err(|_| "network lease join ownership deadline expired")?;
        let Some(task) = join.as_mut() else {
            return Ok(());
        };
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, task).await {
            Ok(Ok(())) => {
                join.take();
                Ok(())
            }
            Ok(Err(error)) => {
                join.take();
                Err(format!("network lease renewal task failed: {error}"))
            }
            Err(_) => Err("network lease renewal did not stop before the drain deadline".into()),
        }
    }
}

struct NetworkDrainVerdict<'a> {
    failed: &'a AtomicBool,
    completed: bool,
}

impl Drop for NetworkDrainVerdict<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.failed.store(true, Ordering::Release);
        }
    }
}

impl NetworkLeaseTaskRegistry {
    pub(crate) fn with_metrics(mut self, metrics: o3k_metrics::Metrics) -> Self {
        self.metrics = Some(metrics);
        self
    }

    fn record_lease_acquire(&self, kind: &'static str, outcome: &'static str) {
        if let Some(metrics) = &self.metrics {
            metrics.record_lease_acquisition("o3kd", kind, outcome);
        }
    }

    fn record_lease_loss(&self, kind: &'static str, reason: &'static str) {
        if let Some(metrics) = &self.metrics {
            metrics.record_lease_loss("o3kd", kind, reason);
        }
    }

    fn record_fencing_rejection(&self, kind: &'static str, reason: &'static str) {
        if let Some(metrics) = &self.metrics {
            metrics.record_fencing_rejection("o3kd", kind, reason);
        }
    }

    fn record_lease_guard_rejection(&self, kind: &'static str, reason: &'static str) {
        if let Some(metrics) = &self.metrics {
            metrics.record_lease_guard_rejection("o3kd", kind, reason);
        }
    }

    pub(super) fn admit(&self) -> Result<NetworkLeaseAdmission, String> {
        let closed = self
            .admission_closed
            .lock()
            .map_err(|_| "network admission lock poisoned")?;
        if *closed {
            return Err("network writer admission is closed".into());
        }
        self.active_leases.fetch_add(1, Ordering::AcqRel);
        Ok(NetworkLeaseAdmission {
            registry: self.clone(),
            resolved: false,
        })
    }

    pub(super) fn register(
        &self,
        stop: tokio::sync::oneshot::Sender<()>,
        join: tokio::task::JoinHandle<()>,
    ) -> Arc<NetworkLeaseTask> {
        let task = Arc::new(NetworkLeaseTask {
            stop: Mutex::new(Some(stop)),
            join: tokio::sync::Mutex::new(Some(join)),
        });
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.retain(|task| !task.join.try_lock().is_ok_and(|join| join.is_none()));
            tasks.push(task.clone());
        } else {
            self.failed_cleanup.store(true, Ordering::Release);
            task.request_stop();
        }
        task
    }

    pub(crate) async fn drain(&self, timeout: std::time::Duration) -> Result<(), String> {
        *self
            .admission_closed
            .lock()
            .map_err(|_| "network admission lock poisoned")? = true;
        let mut verdict = NetworkDrainVerdict {
            failed: &self.failed_cleanup,
            completed: false,
        };
        let deadline = tokio::time::Instant::now() + timeout;
        let _drain = tokio::time::timeout_at(deadline, self.drain_lock.lock())
            .await
            .map_err(|_| "network drain ownership deadline expired")?;
        let tasks = self
            .tasks
            .lock()
            .map_err(|_| "network lease task registry lock was poisoned")?
            .clone();
        for task in tasks {
            task.stop_and_join(deadline).await?;
        }
        let pending = self
            .pending_releases
            .lock()
            .map_err(|_| "network lease cleanup queue lock was poisoned")?
            .drain(..)
            .collect::<Vec<_>>();
        for release in pending {
            if let Err(error) = relinquish_or_confirm_fenced(&release, deadline).await {
                self.failed_cleanup.store(true, Ordering::Release);
                return Err(error);
            }
        }
        if self.active_leases.load(Ordering::Acquire) != 0 {
            return Err("network lease owners remain active".into());
        }
        if self.failed_cleanup.load(Ordering::Acquire) {
            return Err("a network lease cleanup failed or could not be registered".into());
        }
        verdict.completed = true;
        Ok(())
    }

    pub(super) fn mark_cleanup_failed(&self) {
        self.failed_cleanup.store(true, Ordering::Release);
    }

    fn enqueue_release(&self, release: PendingNetworkLeaseRelease) {
        match self.pending_releases.lock() {
            Ok(mut pending) => pending.push(release),
            Err(_) => self.failed_cleanup.store(true, Ordering::Release),
        }
    }
}

async fn relinquish_or_confirm_fenced(
    release: &PendingNetworkLeaseRelease,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let result = tokio::time::timeout(
        remaining,
        release.coordination.relinquish_work_lease_preserving_fence(
            &release.work_key,
            &release.controller_id,
            &release.controller_epoch,
            release.fencing_token,
        ),
    )
    .await;
    if matches!(result, Ok(Ok(true))) {
        return Ok(());
    }
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    match tokio::time::timeout(
        remaining,
        release.coordination.inspect_work_lease(&release.work_key),
    )
    .await
    {
        Ok(Ok(None)) => Ok(()),
        Ok(Ok(Some(current)))
            if current.fencing_token != release.fencing_token
                || current.owner_controller_id != release.controller_id
                || current.owner_controller_epoch != release.controller_epoch =>
        {
            Ok(())
        }
        Ok(Ok(Some(_))) => Err("network work lease is still owned after relinquishment".into()),
        Ok(Err(error)) => Err(format!("network work lease outcome is unknown: {error}")),
        Err(_) => Err("network work lease outcome could not be observed before deadline".into()),
    }
}

impl AgentControlLeaseGuard {
    pub(super) fn start(
        tasks: NetworkLeaseTaskRegistry,
        coordination: Arc<dyn o3k_store::CoordinationRepository>,
        work_key: String,
        controller_id: o3k_store::ControllerId,
        controller_epoch: o3k_store::ControllerEpoch,
        fencing_token: u64,
        mut admission: NetworkLeaseAdmission,
    ) -> Self {
        admission.resolved = true;
        let valid = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let renewal = {
            let coordination = coordination.clone();
            let work_key = work_key.clone();
            let controller_id = controller_id.clone();
            let controller_epoch = controller_epoch.clone();
            let valid = valid.clone();
            let renewal_metrics = tasks.metrics.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(NETWORK_AGENT_CONTROL_TTL / 3);
                interval.tick().await;
                loop {
                    tokio::select! {
                        _ = &mut stopped => break,
                        _ = interval.tick() => {
                            match coordination
                                .renew_work_lease(
                                    &work_key,
                                    &controller_id,
                                    &controller_epoch,
                                    fencing_token,
                                    NETWORK_AGENT_CONTROL_TTL,
                                )
                                .await
                            {
                                Ok(true) => {}
                                Ok(false) | Err(_) => {
                                    valid.store(false, std::sync::atomic::Ordering::Release);
                                    if let Some(metrics) = &renewal_metrics {
                                        metrics.record_lease_loss(
                                            "o3kd",
                                            "agent_control",
                                            "renewal_failed",
                                        );
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            })
        };
        let renewal = tasks.register(stop, renewal);
        Self {
            coordination,
            work_key,
            controller_id,
            controller_epoch,
            fencing_token,
            valid,
            renewal,
            tasks,
            relinquished: false,
            admission: Some(admission),
        }
    }

    pub(super) async fn assert_current(&self) -> Result<(), o3k_network::NetworkDispatchError> {
        if !self.valid.load(std::sync::atomic::Ordering::Acquire) {
            self.tasks
                .record_fencing_rejection("agent_control", "not_current");
            return Err(o3k_network::NetworkDispatchError::Unavailable);
        }
        match self
            .coordination
            .renew_work_lease(
                &self.work_key,
                &self.controller_id,
                &self.controller_epoch,
                self.fencing_token,
                NETWORK_AGENT_CONTROL_TTL,
            )
            .await
        {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.valid
                    .store(false, std::sync::atomic::Ordering::Release);
                self.tasks
                    .record_fencing_rejection("agent_control", "renewal_rejected");
                Err(o3k_network::NetworkDispatchError::Unavailable)
            }
            Err(_) => {
                self.valid
                    .store(false, std::sync::atomic::Ordering::Release);
                self.tasks
                    .record_lease_loss("agent_control", "assert_renewal_failed");
                self.tasks
                    .record_lease_guard_rejection("agent_control", "renewal_failed");
                Err(o3k_network::NetworkDispatchError::Unavailable)
            }
        }
    }

    pub(super) async fn close(&mut self) -> Result<(), o3k_network::NetworkDispatchError> {
        self.valid.store(false, Ordering::Release);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        if self.renewal.stop_and_join(deadline).await.is_err() {
            self.tasks.mark_cleanup_failed();
            self.tasks
                .record_lease_loss("agent_control", "renewal_stop_failed");
            return Err(o3k_network::NetworkDispatchError::Unavailable);
        }
        let release = PendingNetworkLeaseRelease {
            coordination: self.coordination.clone(),
            work_key: self.work_key.clone(),
            controller_id: self.controller_id.clone(),
            controller_epoch: self.controller_epoch.clone(),
            fencing_token: self.fencing_token,
        };
        match relinquish_or_confirm_fenced(
            &release,
            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .await
        {
            Ok(()) => {
                self.relinquished = true;
                self.admission.take();
                Ok(())
            }
            Err(_) => {
                self.tasks.mark_cleanup_failed();
                self.tasks
                    .record_lease_loss("agent_control", "relinquish_failed");
                Err(o3k_network::NetworkDispatchError::Unavailable)
            }
        }
    }
}

impl Drop for AgentControlLeaseGuard {
    fn drop(&mut self) {
        self.valid
            .store(false, std::sync::atomic::Ordering::Release);
        // A dropped guard cannot perform asynchronous cleanup. Stop renewal
        // synchronously, then hand final relinquishment to the composition's
        // owned supervisor. Drop itself never starts an asynchronous writer.
        self.renewal.request_stop();
        if !self.relinquished {
            self.tasks.enqueue_release(PendingNetworkLeaseRelease {
                coordination: self.coordination.clone(),
                work_key: self.work_key.clone(),
                controller_id: self.controller_id.clone(),
                controller_epoch: self.controller_epoch.clone(),
                fencing_token: self.fencing_token,
            });
        }
    }
}

impl RealmReconciliationLease {
    pub(super) async fn acquire(
        tasks: NetworkLeaseTaskRegistry,
        coordination: Arc<dyn o3k_store::CoordinationRepository>,
        controller: &o3k_network::NetworkControllerLease,
        realm_id: Uuid,
    ) -> Result<Self, String> {
        let mut admission = tasks.admit()?;
        let controller_id = o3k_store::ControllerId::new(controller.controller_id.clone());
        let controller_epoch = o3k_store::ControllerEpoch::new(controller.controller_epoch.clone());
        let work_key = format!("fabric-realm:{realm_id}");
        let lease = match coordination
            .acquire_work_lease(
                &work_key,
                "fabric_reconciliation",
                &controller_id,
                &controller_epoch,
                FABRIC_REALM_LEASE_TTL,
            )
            .await
        {
            Ok(o3k_store::LeaseAcquireOutcome::Acquired { lease }) => {
                tasks.record_lease_acquire("fabric_reconciliation", "acquired");
                lease
            }
            Ok(o3k_store::LeaseAcquireOutcome::Busy { .. }) => {
                tasks.record_lease_acquire("fabric_reconciliation", "busy");
                admission.resolved = true;
                return Err(format!(
                    "realm {realm_id} reconciliation is owned by another controller"
                ));
            }
            Err(error) => {
                tasks.record_lease_acquire("fabric_reconciliation", "error");
                return Err(error.to_string());
            }
        };
        let valid = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let renewal = {
            let coordination = coordination.clone();
            let controller_id = controller_id.clone();
            let controller_epoch = controller_epoch.clone();
            let work_key = work_key.clone();
            let valid = valid.clone();
            let token = lease.fencing_token;
            let renewal_metrics = tasks.metrics.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(FABRIC_REALM_LEASE_RENEWAL);
                interval.tick().await;
                loop {
                    tokio::select! {
                        _ = &mut stopped => break,
                        _ = interval.tick() => {
                            match coordination
                                .renew_work_lease(
                                    &work_key,
                                    &controller_id,
                                    &controller_epoch,
                                    token,
                                    FABRIC_REALM_LEASE_TTL,
                                )
                                .await
                            {
                                Ok(true) => {}
                                Ok(false) | Err(_) => {
                                    valid.store(false, std::sync::atomic::Ordering::Release);
                                    if let Some(metrics) = &renewal_metrics {
                                        metrics.record_lease_loss(
                                            "o3kd",
                                            "fabric_reconciliation",
                                            "renewal_failed",
                                        );
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            })
        };
        let renewal = tasks.register(stop, renewal);
        admission.resolved = true;
        Ok(Self {
            coordination,
            work_key,
            controller_id,
            controller_epoch,
            fencing_token: lease.fencing_token,
            valid,
            renewal,
            tasks,
            relinquished: false,
            admission: Some(admission),
        })
    }

    pub(super) async fn assert_current(&self) -> Result<(), String> {
        if !self.valid.load(std::sync::atomic::Ordering::Acquire) {
            self.tasks
                .record_fencing_rejection("fabric_reconciliation", "lease_lost");
            return Err("Fabric realm reconciliation lease was lost".to_owned());
        }
        let renewed = match self
            .coordination
            .renew_work_lease(
                &self.work_key,
                &self.controller_id,
                &self.controller_epoch,
                self.fencing_token,
                FABRIC_REALM_LEASE_TTL,
            )
            .await
        {
            Ok(renewed) => renewed,
            Err(error) => {
                self.valid
                    .store(false, std::sync::atomic::Ordering::Release);
                self.tasks
                    .record_lease_loss("fabric_reconciliation", "assert_renewal_failed");
                self.tasks
                    .record_lease_guard_rejection("fabric_reconciliation", "renewal_failed");
                return Err(format!(
                    "Fabric realm reconciliation lease renewal failed: {error}"
                ));
            }
        };
        if !renewed {
            self.valid
                .store(false, std::sync::atomic::Ordering::Release);
            self.tasks
                .record_fencing_rejection("fabric_reconciliation", "renewal_rejected");
            return Err("Fabric realm reconciliation lease was fenced".to_owned());
        }
        Ok(())
    }

    pub(super) async fn relinquish(&mut self) -> Result<(), String> {
        self.valid
            .store(false, std::sync::atomic::Ordering::Release);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        self.renewal
            .stop_and_join(deadline)
            .await
            .inspect_err(|_error| {
                self.tasks.mark_cleanup_failed();
                self.tasks
                    .record_lease_loss("fabric_reconciliation", "renewal_stop_failed");
            })?;
        let release = PendingNetworkLeaseRelease {
            coordination: self.coordination.clone(),
            work_key: self.work_key.clone(),
            controller_id: self.controller_id.clone(),
            controller_epoch: self.controller_epoch.clone(),
            fencing_token: self.fencing_token,
        };
        match relinquish_or_confirm_fenced(
            &release,
            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .await
        {
            Ok(()) => {
                self.relinquished = true;
                self.admission.take();
                Ok(())
            }
            Err(error) => {
                self.tasks.mark_cleanup_failed();
                self.tasks
                    .record_lease_loss("fabric_reconciliation", "relinquish_failed");
                Err(error)
            }
        }
    }
}

impl Drop for RealmReconciliationLease {
    fn drop(&mut self) {
        self.valid
            .store(false, std::sync::atomic::Ordering::Release);
        // Unexpected drop registers final cleanup with the composition-owned
        // supervisor. Drop itself never starts a database write.
        self.renewal.request_stop();
        if !self.relinquished {
            self.tasks.enqueue_release(PendingNetworkLeaseRelease {
                coordination: self.coordination.clone(),
                work_key: self.work_key.clone(),
                controller_id: self.controller_id.clone(),
                controller_epoch: self.controller_epoch.clone(),
                fencing_token: self.fencing_token,
            });
        }
    }
}
