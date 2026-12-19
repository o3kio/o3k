use super::*;

#[derive(Clone)]
struct AgentConnection {
    epoch: String,
    fencing_token: u64,
    sender: mpsc::Sender<Result<proto::ControlResponse, Status>>,
    renewal_abort: Option<Arc<Notify>>,
}

type OwnedRegistryTask = Arc<tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>;

#[derive(Clone)]
pub struct NodeRegistry {
    nodes: Arc<RwLock<HashMap<String, NodeSnapshot>>>,
    epoch_gates: Arc<RwLock<HashMap<String, Arc<RwLock<()>>>>>,
    authorized_agents: Arc<RwLock<HashMap<String, [u8; 32]>>>,
    authorized_agent_epochs: Arc<RwLock<HashMap<String, String>>>,
    connections: Arc<RwLock<HashMap<String, AgentConnection>>>,
    artifact_transfer_slots: Arc<RwLock<HashMap<String, Arc<Semaphore>>>>,
    events: broadcast::Sender<ProviderAgentEvent>,
    /// Optional durable agent-command store used to persist dispatch records
    /// before the agent executes a command. Wired by the composition root when
    /// agent control is enabled; a `None` store keeps the transport primitive
    /// functional without durable record-keeping.
    store: Option<Arc<dyn o3k_store::ComputeRepository>>,
    /// Optional coordination repository and controller identity used to lease
    /// stream ownership across multi-controller deployments.
    coordination: Option<(
        Arc<dyn o3k_store::CoordinationRepository>,
        o3k_store::ControllerId,
        o3k_store::ControllerEpoch,
    )>,
    /// Fired on every successful registration so the inventory publisher can
    /// sync the freshly registered agent's capacity immediately instead of
    /// waiting for its next periodic tick (issue #606).
    registration_notify: Arc<Notify>,
    pub(super) owned_tasks: Arc<Mutex<Vec<OwnedRegistryTask>>>,
    pub(super) owned_tasks_closed: Arc<std::sync::atomic::AtomicBool>,
    pub(super) owned_tasks_drain_failed: Arc<std::sync::atomic::AtomicBool>,
}

/// Bounded compute-agent session counts exposed as process metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentSessionCounts {
    pub registered_nodes: usize,
    pub active_connections: usize,
}

struct NodeEpochLease {
    _epoch: tokio::sync::OwnedRwLockReadGuard<()>,
}

impl o3k_provider::AgentEpochLease for NodeEpochLease {}

impl Default for NodeRegistry {
    fn default() -> Self {
        let (events, _) = broadcast::channel(256);
        Self {
            nodes: Arc::new(RwLock::new(HashMap::new())),
            epoch_gates: Arc::new(RwLock::new(HashMap::new())),
            authorized_agents: Arc::new(RwLock::new(HashMap::new())),
            authorized_agent_epochs: Arc::new(RwLock::new(HashMap::new())),
            connections: Arc::new(RwLock::new(HashMap::new())),
            artifact_transfer_slots: Arc::new(RwLock::new(HashMap::new())),
            events,
            store: None,
            coordination: None,
            registration_notify: Arc::new(Notify::new()),
            owned_tasks: Arc::new(Mutex::new(Vec::new())),
            owned_tasks_closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            owned_tasks_drain_failed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }
}

impl NodeRegistry {
    /// Starts a registry-owned background task. Tasks requested after drain
    /// closes admission are rejected and cannot perform later writes.
    pub(crate) fn spawn_owned_task<F>(&self, task: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let Ok(mut tasks) = self.owned_tasks.lock() else {
            return false;
        };
        if self
            .owned_tasks_closed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return false;
        }
        // Consume completed results while registering new work so the
        // registry does not grow with every stream over the daemon lifetime.
        tasks.retain(|slot| {
            let Ok(mut slot) = slot.try_lock() else {
                return true;
            };
            let Some(task) = slot.as_mut() else {
                return false;
            };
            if !task.is_finished() {
                return true;
            }
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            match std::future::Future::poll(std::pin::Pin::new(task), &mut context) {
                std::task::Poll::Ready(result) => {
                    slot.take();
                    if result.is_err_and(|error| !error.is_cancelled()) {
                        self.owned_tasks_drain_failed
                            .store(true, std::sync::atomic::Ordering::Release);
                    }
                    false
                }
                std::task::Poll::Pending => true,
            }
        });
        tasks.push(Arc::new(tokio::sync::Mutex::new(Some(tokio::spawn(task)))));
        true
    }

    /// Cancels and joins every registered registry worker. The lock and
    /// handle list share one mutex, preventing a worker from registering
    /// behind the terminal empty check.
    pub async fn drain_owned_tasks(&self, timeout: Duration) -> Result<(), String> {
        if self
            .owned_tasks_drain_failed
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return Err("compute-agent drain previously failed or was cancelled".into());
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let tasks = {
                let tasks = self
                    .owned_tasks
                    .lock()
                    .map_err(|_| "compute-agent task registry lock was poisoned")?;
                self.owned_tasks_closed
                    .store(true, std::sync::atomic::Ordering::Release);
                tasks.clone()
            };
            if tasks.is_empty() {
                self.owned_tasks_drain_failed
                    .store(false, std::sync::atomic::Ordering::Release);
                return Ok(());
            }
            for task in &tasks {
                if let Ok(slot) = task.try_lock()
                    && let Some(task) = slot.as_ref()
                {
                    task.abort();
                }
            }
            for task in tasks {
                let mut slot = tokio::time::timeout_at(deadline, task.lock())
                    .await
                    .map_err(|_| "compute-agent task ownership deadline expired")?;
                let Some(task) = slot.as_mut() else { continue };
                task.abort();
                match tokio::time::timeout_at(deadline, task).await {
                    Ok(result) => {
                        slot.take();
                        if let Err(error) = result
                            && !error.is_cancelled()
                        {
                            return Err(format!("compute-agent task failed: {error}"));
                        }
                    }
                    Err(_) => {
                        return Err("compute-agent task did not stop before drain deadline".into());
                    }
                }
            }
            self.owned_tasks
                .lock()
                .map_err(|_| "compute-agent task registry lock was poisoned")?
                .clear();
        }
    }

    /// Registers a prepared host from the authenticated bootstrap workflow.
    /// The certificate is authorized before the registry epoch is created;
    /// callers cannot manufacture an execution identity without proving the
    /// certificate binding.
    pub async fn register_prepared(
        &self,
        agent_id: &str,
        agent_epoch: &str,
        certificate: &[u8],
        capabilities: proto::Capabilities,
    ) -> Result<proto::RegisterResponse, AgentError> {
        self.authorize_agent(AuthorizedAgent::new(agent_id, certificate))
            .await?;
        self.register(&proto::RegisterRequest {
            agent_id: agent_id.to_owned(),
            agent_epoch: agent_epoch.to_owned(),
            software_version: "o3k-bootstrap".to_owned(),
            host_label: agent_id.to_owned(),
            supported_versions: vec![PROTOCOL_VERSION],
            capabilities: Some(capabilities),
        })
        .await
        .map_err(|status| AgentError::Protocol(status.to_string()))
    }

    async fn epoch_gate(&self, agent_id: &str) -> Arc<RwLock<()>> {
        if let Some(gate) = self.epoch_gates.read().await.get(agent_id).cloned() {
            return gate;
        }
        self.epoch_gates
            .write()
            .await
            .entry(agent_id.to_owned())
            .or_insert_with(|| Arc::new(RwLock::new(())))
            .clone()
    }

    pub async fn snapshot(&self, agent_id: &str) -> Option<NodeSnapshot> {
        self.nodes.read().await.get(agent_id).cloned()
    }

    pub async fn all(&self) -> Vec<NodeSnapshot> {
        self.nodes.read().await.values().cloned().collect()
    }

    /// Returns bounded counts of registered agent nodes and active control
    /// connections for process metrics. Agent identities are never exposed.
    pub async fn session_counts(&self) -> AgentSessionCounts {
        let registered_nodes = self.nodes.read().await.len();
        let active_connections = self.connections.read().await.len();
        AgentSessionCounts {
            registered_nodes,
            active_connections,
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<ProviderAgentEvent> {
        self.events.subscribe()
    }

    /// Wake handle the inventory publisher waits on: every successful
    /// registration notifies it, so a freshly registered agent's capacity is
    /// published to placement without waiting for the next periodic tick
    /// (issue #606).
    pub fn registration_notify(&self) -> Arc<Notify> {
        self.registration_notify.clone()
    }

    /// Attaches the durable agent-command store used by
    /// `persist_pending_command`. Must be called before dispatch when the
    /// console-log path needs durable records.
    #[must_use]
    pub fn with_store(mut self, store: Arc<dyn o3k_store::ComputeRepository>) -> Self {
        self.store = Some(store);
        self
    }

    /// Persists a wire command as a durable pending agent command before the
    /// agent executes it, so a crash cannot lose the dispatched intent. The
    /// payload is the exact encoded wire command: replay rebuilds the same
    /// deadline and fingerprint, preserving the agent journal's idempotent
    /// identity. Returns `None` when no durable store is configured.
    pub async fn persist_pending_command(
        &self,
        command: &proto::Command,
        operation_id: Uuid,
    ) -> Result<Option<o3k_store::AgentCommandRecord>, AgentError> {
        let Some(store) = &self.store else {
            return Ok(None);
        };
        let resource_id = Uuid::parse_str(&command.resource_id).map_err(|_| {
            AgentError::Protocol("command resource identity is not a UUID".to_owned())
        })?;
        persist_command_record(store.as_ref(), command, operation_id, resource_id)
            .await
            .map_err(|_| AgentError::Protocol("agent command record already exists".to_owned()))
    }

    /// Attaches coordination store and controller credentials.
    #[must_use]
    pub fn with_coordination(
        mut self,
        coordination: Arc<dyn o3k_store::CoordinationRepository>,
        controller_id: o3k_store::ControllerId,
        controller_epoch: o3k_store::ControllerEpoch,
    ) -> Self {
        self.coordination = Some((coordination, controller_id, controller_epoch));
        self
    }

    pub async fn abort_stream_renewal(&self, agent_id: &str) {
        if let Some(conn) = self.connections.read().await.get(agent_id)
            && let Some(abort) = &conn.renewal_abort
        {
            abort.notify_waiters();
        }
    }

    pub async fn attach_connection(
        &self,
        agent_id: &str,
        agent_epoch: &str,
        sender: mpsc::Sender<Result<proto::ControlResponse, Status>>,
    ) -> Result<(), Status> {
        let _epoch = self.epoch_gate(agent_id).await.write_owned().await;
        self.attach_connection_locked(agent_id, agent_epoch, sender)
            .await
    }

    pub(super) async fn attach_connection_locked(
        &self,
        agent_id: &str,
        agent_epoch: &str,
        sender: mpsc::Sender<Result<proto::ControlResponse, Status>>,
    ) -> Result<(), Status> {
        let node = self
            .nodes
            .read()
            .await
            .get(agent_id)
            .cloned()
            .ok_or_else(|| Status::unauthenticated("agent is not registered"))?;
        if node.agent_epoch != agent_epoch {
            return Err(Status::permission_denied("agent epoch is fenced"));
        }
        let (fencing_token, renewal_abort) = if let Some((
            coordination,
            controller_id,
            controller_epoch,
        )) = &self.coordination
        {
            let work_key = format!("agent:{}", agent_id);
            let outcome = coordination
                .acquire_work_lease(
                    &work_key,
                    "agent_stream",
                    controller_id,
                    controller_epoch,
                    Duration::from_secs(15),
                )
                .await
                .map_err(|e| {
                    tracing::warn!(agent_id = %agent_id, error = ?e, "failed to acquire agent stream lease");
                    Status::internal(format!("failed to acquire agent stream lease: {e}"))
                })?;
            match outcome {
                o3k_store::LeaseAcquireOutcome::Acquired { lease } => {
                    tracing::info!(
                        agent_id = %agent_id,
                        fencing_token = %lease.fencing_token,
                        "acquired agent stream lease"
                    );
                    let abort_notify = Arc::new(Notify::new());
                    let renew_coord = coordination.clone();
                    let renew_ctrl_id = controller_id.clone();
                    let renew_ctrl_epoch = controller_epoch.clone();
                    let renew_fence = lease.fencing_token;
                    let renew_work_key = work_key.clone();
                    let renew_abort = abort_notify.clone();
                    let renew_agent_id = agent_id.to_owned();
                    let renew_epoch = agent_epoch.to_owned();
                    let registry_conns = self.connections.clone();

                    self.spawn_owned_task(async move {
                        let mut interval = tokio::time::interval(Duration::from_secs(5));
                        interval.tick().await;
                        loop {
                            tokio::select! {
                                _ = renew_abort.notified() => {
                                    tracing::debug!(agent_id = %renew_agent_id, "stream lease renewal task aborted");
                                    break;
                                }
                                _ = interval.tick() => {
                                    match renew_coord.renew_work_lease(&renew_work_key, &renew_ctrl_id, &renew_ctrl_epoch, renew_fence, Duration::from_secs(15)).await {
                                        Ok(true) => {
                                            tracing::trace!(agent_id = %renew_agent_id, "stream lease renewed");
                                        }
                                        Ok(false) => {
                                            tracing::warn!(agent_id = %renew_agent_id, "stream lease renewal rejected (fenced/lost); detaching connection");
                                            let mut conns = registry_conns.write().await;
                                            if conns.get(&renew_agent_id).is_some_and(|c| c.epoch == renew_epoch) {
                                                conns.remove(&renew_agent_id);
                                            }
                                            break;
                                        }
                                        Err(e) => {
                                            tracing::warn!(agent_id = %renew_agent_id, error = %e, "stream lease renewal DB error; detaching connection");
                                            let mut conns = registry_conns.write().await;
                                            if conns.get(&renew_agent_id).is_some_and(|c| c.epoch == renew_epoch) {
                                                conns.remove(&renew_agent_id);
                                            }
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    });

                    (lease.fencing_token, Some(abort_notify))
                }
                o3k_store::LeaseAcquireOutcome::Busy {
                    owner_controller_id,
                    fencing_token,
                    ..
                } => {
                    tracing::warn!(
                        agent_id = %agent_id,
                        owner_controller_id = %owner_controller_id,
                        fencing_token = %fencing_token,
                        "agent stream lease is currently owned by another controller; rejecting connection"
                    );
                    return Err(Status::permission_denied(
                        "agent stream lease is owned by another controller",
                    ));
                }
            }
        } else {
            (0, None)
        };
        self.connections.write().await.insert(
            agent_id.to_owned(),
            AgentConnection {
                epoch: agent_epoch.to_owned(),
                fencing_token,
                sender,
                renewal_abort,
            },
        );
        Ok(())
    }

    pub(super) async fn detach_connection(&self, agent_id: &str, agent_epoch: &str) {
        let removed = {
            let mut connections = self.connections.write().await;
            if connections
                .get(agent_id)
                .is_some_and(|connection| connection.epoch == agent_epoch)
            {
                connections.remove(agent_id)
            } else {
                None
            }
        };
        if let Some(conn) = removed
            && let Some(abort) = conn.renewal_abort
        {
            abort.notify_one();
        }
        if let Some((coordination, controller_id, controller_epoch)) = &self.coordination {
            let work_key = format!("agent:{}", agent_id);
            if let Ok(Some(lease)) = coordination.inspect_work_lease(&work_key).await
                && lease.owner_controller_id == *controller_id
                && lease.owner_controller_epoch == *controller_epoch
            {
                let _ = coordination
                    .release_work_lease(
                        &work_key,
                        controller_id,
                        controller_epoch,
                        lease.fencing_token,
                    )
                    .await;
            }
        }
    }

    pub(super) async fn connection_is_current(&self, agent_id: &str, agent_epoch: &str) -> bool {
        self.connections
            .read()
            .await
            .get(agent_id)
            .is_some_and(|connection| connection.epoch == agent_epoch)
    }

    async fn acquire_artifact_transfer_slot(
        &self,
        agent_id: &str,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, AgentError> {
        let semaphore = if let Some(semaphore) = self
            .artifact_transfer_slots
            .read()
            .await
            .get(agent_id)
            .cloned()
        {
            semaphore
        } else {
            let mut slots = self.artifact_transfer_slots.write().await;
            slots
                .entry(agent_id.to_owned())
                .or_insert_with(|| {
                    Arc::new(Semaphore::new(MAX_CONCURRENT_ARTIFACT_TRANSFERS_PER_AGENT))
                })
                .clone()
        };
        semaphore
            .acquire_owned()
            .await
            .map_err(|_| AgentError::Protocol("artifact transfer limit is closed".to_owned()))
    }

    pub async fn dispatch_command(&self, command: proto::Command) -> Result<(), AgentError> {
        validate_command(&command)?;
        let node = self
            .snapshot(&command.agent_id)
            .await
            .ok_or_else(|| AgentError::Protocol("agent is not registered".to_owned()))?;
        if node.agent_epoch != command.agent_epoch {
            return Err(AgentError::Protocol("agent epoch is fenced".to_owned()));
        }
        if node.availability != Availability::Available
            || node.desired_state != proto::AdministrativeState::Enabled as i32
        {
            return Err(AgentError::Protocol(
                "agent is unavailable or not enabled".to_owned(),
            ));
        }
        let (sender, expected_fence) = {
            let connections = self.connections.read().await;
            let connection = connections
                .get(&command.agent_id)
                .filter(|connection| connection.epoch == command.agent_epoch)
                .ok_or_else(|| {
                    AgentError::Protocol("agent control stream is unavailable".to_owned())
                })?;
            (connection.sender.clone(), connection.fencing_token)
        };

        // FENCE CHECK IMMEDIATELY BEFORE DISPATCH:
        if let Some((coordination, controller_id, controller_epoch)) = &self.coordination {
            let work_key = format!("agent:{}", command.agent_id);
            let lease_opt = coordination
                .inspect_work_lease(&work_key)
                .await
                .map_err(|e| AgentError::Protocol(format!("failed to verify stream lease: {e}")))?;
            let Some(lease) = lease_opt else {
                return Err(AgentError::Protocol(
                    "agent stream lease expired or lost".to_owned(),
                ));
            };
            if lease.owner_controller_id != *controller_id
                || lease.owner_controller_epoch != *controller_epoch
                || (expected_fence > 0 && lease.fencing_token != expected_fence)
            {
                return Err(AgentError::Protocol(
                    "agent stream lease is fenced or owned by another controller".to_owned(),
                ));
            }
        }

        sender
            .send(Ok(proto::ControlResponse {
                body: Some(proto::control_response::Body::Command(command)),
            }))
            .await
            .map_err(|_| AgentError::Protocol("agent control stream is closed".to_owned()))
    }

    /// Sends one validated artifact over the currently fenced agent stream.
    ///
    /// This is intentionally a transport primitive: it does not persist
    /// transfer state or wait for acknowledgements. The caller owns those
    /// coordination concerns.
    pub async fn dispatch_artifact(
        &self,
        offer: proto::ArtifactOffer,
        bytes: impl AsRef<[u8]>,
    ) -> Result<(), AgentError> {
        let _transfer_slot = self.acquire_artifact_transfer_slot(&offer.agent_id).await?;
        self.dispatch_artifact_from(offer, bytes, 0).await
    }

    /// Resumes an artifact transfer at a previously acknowledged contiguous
    /// chunk. The offer and transfer ID remain unchanged; a caller must only
    /// pass a start index obtained from authenticated durable status.
    pub async fn dispatch_artifact_from(
        &self,
        offer: proto::ArtifactOffer,
        bytes: impl AsRef<[u8]>,
        start_chunk_index: u32,
    ) -> Result<(), AgentError> {
        self.dispatch_artifact_from_at_epoch(offer, bytes, start_chunk_index, None)
            .await
    }

    async fn dispatch_artifact_from_at_epoch(
        &self,
        offer: proto::ArtifactOffer,
        bytes: impl AsRef<[u8]>,
        start_chunk_index: u32,
        expected_epoch: Option<String>,
    ) -> Result<(), AgentError> {
        let bytes = bytes.as_ref();
        validate_artifact_dispatch(&offer, bytes)?;
        if start_chunk_index > offer.chunk_count {
            return Err(AgentError::Protocol(
                "artifact resume offset exceeds chunk count".to_owned(),
            ));
        }
        let node = self
            .snapshot(&offer.agent_id)
            .await
            .ok_or_else(|| AgentError::Protocol("agent is not registered".to_owned()))?;
        if expected_epoch
            .as_deref()
            .is_some_and(|expected| node.agent_epoch != expected)
        {
            return Err(AgentError::Protocol("agent epoch is fenced".to_owned()));
        }
        if !node
            .capabilities
            .flags
            .iter()
            .any(|flag| flag.name == ARTIFACT_TRANSFER_CAPABILITY && flag.supported)
        {
            return Err(AgentError::Protocol(
                "agent has not negotiated artifact transfer capability".to_owned(),
            ));
        }
        if node.agent_epoch.is_empty() {
            return Err(AgentError::Protocol("agent epoch is missing".to_owned()));
        }
        if node.availability != Availability::Available
            || node.desired_state != proto::AdministrativeState::Enabled as i32
        {
            return Err(AgentError::Protocol(
                "agent is unavailable or not enabled".to_owned(),
            ));
        }

        // Keep the connection guard for the complete sequence. A reconnect
        // cannot replace the fenced sender between the offer and its chunks.
        let connections = self.connections.read().await;
        let connection = connections
            .get(&offer.agent_id)
            .filter(|connection| connection.epoch == node.agent_epoch)
            .ok_or_else(|| {
                AgentError::Protocol("agent control stream is unavailable".to_owned())
            })?;
        connection
            .sender
            .send(Ok(proto::ControlResponse {
                body: Some(proto::control_response::Body::ArtifactOffer(offer.clone())),
            }))
            .await
            .map_err(|_| AgentError::Protocol("agent control stream is closed".to_owned()))?;

        let chunk_size = offer.chunk_size_bytes as usize;
        // Chunks are deliberately emitted in index order because the agent
        // commits only contiguous data. The semaphore makes the maximum
        // in-flight chunk budget explicit for future pipelining without
        // allowing an implementation change to exceed the contract.
        let chunk_slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT_ARTIFACT_CHUNKS_PER_TRANSFER));
        for (chunk_index, chunk) in
            bytes
                .chunks(chunk_size)
                .enumerate()
                .skip(usize::try_from(start_chunk_index).map_err(|_| {
                    AgentError::Protocol("artifact resume offset is invalid".to_owned())
                })?)
        {
            let _chunk_slot = chunk_slots
                .acquire()
                .await
                .map_err(|_| AgentError::Protocol("artifact chunk limit is closed".to_owned()))?;
            let chunk_index = u32::try_from(chunk_index)
                .map_err(|_| AgentError::Protocol("artifact chunk index overflow".to_owned()))?;
            connection
                .sender
                .send(Ok(proto::ControlResponse {
                    body: Some(proto::control_response::Body::ArtifactChunk(
                        proto::ArtifactChunk {
                            transfer_id: offer.transfer_id.clone(),
                            chunk_index,
                            offset_bytes: chunk_index as u64 * offer.chunk_size_bytes as u64,
                            data: chunk.to_vec(),
                            chunk_sha256: sha256_hex(chunk),
                        },
                    )),
                }))
                .await
                .map_err(|_| AgentError::Protocol("agent control stream is closed".to_owned()))?;
        }
        connection
            .sender
            .send(Ok(proto::ControlResponse {
                body: Some(proto::control_response::Body::ArtifactEnd(
                    proto::ArtifactEnd {
                        transfer_id: offer.transfer_id,
                        sha256: offer.sha256,
                        size_bytes: offer.size_bytes,
                    },
                )),
            }))
            .await
            .map_err(|_| AgentError::Protocol("agent control stream is closed".to_owned()))
    }

    /// Stream an opaque reopenable source without materializing the artifact.
    /// The source is opened for each drive, and bytes are hashed/count-checked
    /// incrementally before the end marker is emitted.
    pub async fn dispatch_artifact_from_source(
        &self,
        offer: proto::ArtifactOffer,
        source: std::sync::Arc<dyn o3k_provider::ReopenableArtifactSource>,
        start_chunk_index: u32,
    ) -> Result<(), AgentError> {
        self.dispatch_artifact_from_source_at_epoch(offer, source, start_chunk_index, None)
            .await
    }

    async fn dispatch_artifact_from_source_at_epoch(
        &self,
        offer: proto::ArtifactOffer,
        source: std::sync::Arc<dyn o3k_provider::ReopenableArtifactSource>,
        start_chunk_index: u32,
        expected_epoch: Option<String>,
    ) -> Result<(), AgentError> {
        validate_artifact_metadata(&offer)?;
        if start_chunk_index > offer.chunk_count {
            return Err(AgentError::Protocol(
                "artifact resume offset exceeds chunk count".to_owned(),
            ));
        }
        let node = self
            .snapshot(&offer.agent_id)
            .await
            .ok_or_else(|| AgentError::Protocol("agent is not registered".to_owned()))?;
        if expected_epoch
            .as_deref()
            .is_some_and(|expected| node.agent_epoch != expected)
        {
            return Err(AgentError::Protocol("agent epoch is fenced".to_owned()));
        }
        if !node
            .capabilities
            .flags
            .iter()
            .any(|flag| flag.name == ARTIFACT_TRANSFER_CAPABILITY && flag.supported)
            || node.agent_epoch.is_empty()
            || node.availability != Availability::Available
            || node.desired_state != proto::AdministrativeState::Enabled as i32
        {
            return Err(AgentError::Protocol(
                "agent is unavailable or artifact transfer is unsupported".to_owned(),
            ));
        }
        let sender = self
            .connections
            .read()
            .await
            .get(&offer.agent_id)
            .filter(|c| c.epoch == node.agent_epoch)
            .map(|connection| connection.sender.clone())
            .ok_or_else(|| {
                AgentError::Protocol("agent control stream is unavailable".to_owned())
            })?;
        sender
            .send(Ok(proto::ControlResponse {
                body: Some(proto::control_response::Body::ArtifactOffer(offer.clone())),
            }))
            .await
            .map_err(|_| AgentError::Protocol("agent control stream is closed".to_owned()))?;
        let chunk_size = offer.chunk_size_bytes as usize;
        let mut reader = source
            .open()
            .map_err(|_| AgentError::Protocol("artifact source could not be opened".to_owned()))?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut index = 0u32;
        let mut buffer = vec![0u8; chunk_size];
        loop {
            // `Read::read` is allowed to return a short read even when the
            // source has not reached EOF. Fill each non-final protocol chunk
            // explicitly so a short source read cannot shift chunk indices or
            // offsets while keeping memory bounded to one chunk.
            let mut count = 0usize;
            while count < buffer.len() {
                let read = reader
                    .read(&mut buffer[count..])
                    .map_err(|_| AgentError::Protocol("artifact source read failed".to_owned()))?;
                if read == 0 {
                    break;
                }
                count += read;
            }
            if count == 0 {
                break;
            }
            total = total
                .checked_add(count as u64)
                .ok_or_else(|| AgentError::Protocol("artifact size overflow".to_owned()))?;
            if total > offer.size_bytes {
                return Err(AgentError::Protocol(
                    "artifact source exceeds declared size".to_owned(),
                ));
            }
            hasher.update(&buffer[..count]);
            if index >= start_chunk_index {
                sender
                    .send(Ok(proto::ControlResponse {
                        body: Some(proto::control_response::Body::ArtifactChunk(
                            proto::ArtifactChunk {
                                transfer_id: offer.transfer_id.clone(),
                                chunk_index: index,
                                offset_bytes: index as u64 * offer.chunk_size_bytes as u64,
                                data: buffer[..count].to_vec(),
                                chunk_sha256: sha256_hex(&buffer[..count]),
                            },
                        )),
                    }))
                    .await
                    .map_err(|_| {
                        AgentError::Protocol("agent control stream is closed".to_owned())
                    })?;
            }
            index = index
                .checked_add(1)
                .ok_or_else(|| AgentError::Protocol("artifact chunk index overflow".to_owned()))?;
        }
        if total != offer.size_bytes
            || index != offer.chunk_count
            || format!("{:x}", hasher.finalize()) != offer.sha256
        {
            return Err(AgentError::Protocol(
                "artifact source digest or size does not match offer".to_owned(),
            ));
        }
        sender
            .send(Ok(proto::ControlResponse {
                body: Some(proto::control_response::Body::ArtifactEnd(
                    proto::ArtifactEnd {
                        transfer_id: offer.transfer_id,
                        sha256: offer.sha256,
                        size_bytes: offer.size_bytes,
                    },
                )),
            }))
            .await
            .map_err(|_| AgentError::Protocol("agent control stream is closed".to_owned()))
    }

    /// Delivers an artifact and waits for the agent's authenticated commit
    /// acknowledgement. A timeout is deliberately reported as unknown: the
    /// agent may have durably committed the artifact after the stream stopped
    /// carrying responses.
    pub async fn dispatch_artifact_and_wait(
        &self,
        offer: proto::ArtifactOffer,
        bytes: impl AsRef<[u8]>,
        timeout: Duration,
    ) -> Result<o3k_provider::AgentArtifactAck, AgentError> {
        self.dispatch_artifact_and_wait_from(offer, bytes, 0, timeout)
            .await
    }

    pub async fn dispatch_artifact_and_wait_source(
        &self,
        offer: proto::ArtifactOffer,
        source: std::sync::Arc<dyn o3k_provider::ReopenableArtifactSource>,
        start_chunk_index: u32,
        timeout: Duration,
    ) -> Result<o3k_provider::AgentArtifactAck, AgentError> {
        self.dispatch_artifact_and_wait_inner(&offer, timeout, |agent_epoch| {
            self.dispatch_artifact_from_source_at_epoch(
                offer.clone(),
                source,
                start_chunk_index,
                Some(agent_epoch),
            )
        })
        .await
    }

    /// Resumes an artifact transfer and waits for its authenticated commit
    /// acknowledgement without changing the transfer identity.
    pub async fn dispatch_artifact_and_wait_from(
        &self,
        offer: proto::ArtifactOffer,
        bytes: impl AsRef<[u8]>,
        start_chunk_index: u32,
        timeout: Duration,
    ) -> Result<o3k_provider::AgentArtifactAck, AgentError> {
        self.dispatch_artifact_and_wait_inner(&offer, timeout, |agent_epoch| {
            self.dispatch_artifact_from_at_epoch(
                offer.clone(),
                bytes,
                start_chunk_index,
                Some(agent_epoch),
            )
        })
        .await
    }

    pub(super) async fn dispatch_artifact_and_wait_inner<D, F>(
        &self,
        offer: &proto::ArtifactOffer,
        timeout: Duration,
        dispatch: D,
    ) -> Result<o3k_provider::AgentArtifactAck, AgentError>
    where
        D: FnOnce(String) -> F,
        F: std::future::Future<Output = Result<(), AgentError>>,
    {
        let transfer_id = offer.transfer_id.clone();
        let command_id = offer.command_id.clone();
        let operation_id = offer.operation_id.clone();
        let resource_id = offer.resource_id.clone();
        let agent_id = offer.agent_id.clone();
        // Keep the transfer slot until the authenticated terminal ack. A
        // transfer remains in flight after ArtifactEnd until its outcome is
        // known, including when the outcome later becomes unknown on timeout.
        let _transfer_slot = self.acquire_artifact_transfer_slot(&agent_id).await?;
        let agent_epoch = self
            .snapshot(&agent_id)
            .await
            .ok_or_else(|| AgentError::Protocol("agent is not registered".to_owned()))?
            .agent_epoch;
        let dispatch = dispatch(agent_epoch.clone());
        let terminal_outcome = |event| {
            let ProviderAgentEvent::ArtifactAck(ack) = event else {
                return None;
            };
            if ack.transfer_id != transfer_id
                || ack.command_id != command_id
                || ack.operation_id.to_string() != operation_id
                || ack.resource_id.to_string() != resource_id
                || ack.agent_id != agent_id
                || ack.agent_epoch != agent_epoch
            {
                return None;
            }
            match ack.state {
                o3k_provider::ArtifactTransferState::Committed => Some(Ok(ack)),
                o3k_provider::ArtifactTransferState::Rejected
                | o3k_provider::ArtifactTransferState::Expired => Some(Err(AgentError::Protocol(
                    ack.redacted_message
                        .unwrap_or_else(|| "agent rejected artifact transfer".to_owned()),
                ))),
                _ => None,
            }
        };
        // Progress acknowledgements share the bounded registry broadcast with
        // the terminal acknowledgement. Drain them while the send future is
        // running so a large transfer cannot overwrite its own commit ack.
        let dispatch = time::timeout(timeout, dispatch);
        tokio::pin!(dispatch);
        // Queued transfers must not accumulate unrelated events while waiting
        // for admission. Subscribe immediately before the dispatch is polled;
        // no acknowledgement for this transfer can precede its offer.
        let mut events = self.subscribe_events();
        let send_result = loop {
            tokio::select! {
                result = &mut dispatch => break result,
                event = events.recv() => {
                    match event {
                        Ok(event) => {
                            if let Some(outcome) = terminal_outcome(event) {
                                return outcome;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => {
                            return Err(AgentError::Protocol(
                                "artifact acknowledgement stream closed".to_owned(),
                            ));
                        }
                    }
                }
            }
        };
        if !matches!(&send_result, Ok(Ok(()))) {
            // A terminal ack and dispatch failure may become ready together.
            // Drain only the events already queued at this point, without
            // starving either branch under a continuous event stream.
            let queued = events.len();
            for _ in 0..=queued {
                match events.try_recv() {
                    Ok(event) => {
                        if let Some(outcome) = terminal_outcome(event) {
                            return outcome;
                        }
                    }
                    Err(broadcast::error::TryRecvError::Empty)
                    | Err(broadcast::error::TryRecvError::Closed) => break,
                    Err(broadcast::error::TryRecvError::Lagged(_)) => {}
                }
            }
        }
        send_result.map_err(|_| {
            AgentError::Protocol(
                "artifact transfer send timeout; the control stream is stalled".to_owned(),
            )
        })??;

        time::timeout(timeout, async move {
            loop {
                let event = match events.recv().await {
                    Ok(event) => event,
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        return Err(AgentError::Protocol(
                            "artifact transfer outcome is unknown".to_owned(),
                        ));
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        return Err(AgentError::Protocol(
                            "artifact acknowledgement stream closed".to_owned(),
                        ));
                    }
                };
                if let Some(outcome) = terminal_outcome(event) {
                    return outcome;
                }
            }
        })
        .await
        .map_err(|_| AgentError::Protocol("artifact transfer outcome is unknown".to_owned()))?
    }

    /// Dispatches a fenced command and waits for its matching observation.
    /// The subscription is installed before dispatch so a fast agent response
    /// cannot be missed.
    pub async fn dispatch_command_and_wait(
        &self,
        command: proto::Command,
        timeout: Duration,
    ) -> Result<o3k_provider::AgentObservation, AgentError> {
        let mut events = self.subscribe_events();
        let agent_id = command.agent_id.clone();
        let resource_id = command.resource_id.clone();
        let operation_id = command.operation_id.clone();
        let action = command_action_name(&command);
        info!(
            agent_id = %agent_id,
            operation_id = %operation_id,
            resource_id = %resource_id,
            action,
            timeout_ms = timeout.as_millis(),
            "command dispatch start"
        );
        if let Err(error) = self.dispatch_command(command).await {
            warn!(%error, operation_id = %operation_id, action, "command dispatch failed");
            return Err(error);
        }
        match time::timeout(timeout, async move {
            loop {
                match events.recv().await {
                    Ok(ProviderAgentEvent::Observation(observation))
                        if observation.agent_id == agent_id
                            // The boundary converts identities to canonical
                            // UUIDs; O3K-built commands always carry canonical
                            // lowercase forms, so the round-trip comparison is
                            // exact for every command this control plane
                            // dispatches.
                            && observation.resource_id.to_string() == resource_id
                            && observation.operation_id.to_string() == operation_id =>
                    {
                        // A command may finish after the original control
                        // stream is replaced.  The agent journal then replays
                        // the terminal observation under the new epoch.  The
                        // registry is the authority for which epoch is live:
                        // accept only that current epoch, never merely any
                        // observation with matching operation identities.
                        let current_epoch =
                            self.snapshot(&agent_id).await.map(|node| node.agent_epoch);
                        if current_epoch.as_deref() == Some(observation.agent_epoch.as_str()) {
                            return Ok(*observation);
                        }
                        warn!(
                            agent_id = %observation.agent_id,
                            observation_epoch = %observation.agent_epoch,
                            current_epoch = ?current_epoch,
                            operation_id = %observation.operation_id,
                            resource_id = %observation.resource_id,
                            "ignored observation from a replaced agent epoch while waiting"
                        );
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(count)) => {
                        return Err(AgentError::Protocol(format!(
                            "agent observation stream lagged by {count} events"
                        )));
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        return Err(AgentError::Protocol(
                            "agent observation stream closed".to_owned(),
                        ));
                    }
                }
            }
        })
        .await
        {
            Ok(Ok(observation)) => {
                info!(
                    operation_id = %observation.operation_id,
                    operation_state = ?observation.operation_state,
                    console_bytes = observation.console_log_bytes.len(),
                    "command observation received"
                );
                Ok(observation)
            }
            Ok(Err(error)) => {
                warn!(%error, "command observation stream failed");
                Err(error)
            }
            Err(_) => {
                warn!("agent observation timed out");
                Err(AgentError::Protocol(
                    "agent observation timed out".to_owned(),
                ))
            }
        }
    }

    pub(crate) fn publish_event(&self, event: ProviderAgentEvent) {
        let _ = self.events.send(event);
    }

    pub async fn authorize_agent(&self, agent: AuthorizedAgent) -> Result<(), AgentError> {
        if agent.agent_id.trim().is_empty() || agent.agent_id.len() > MAX_AGENT_ID {
            return Err(AgentError::InvalidConfiguration(
                "authorized agent identity is invalid",
            ));
        }
        self.authorized_agents
            .write()
            .await
            .insert(agent.agent_id, agent.certificate_sha256);
        Ok(())
    }

    /// Rehydrates a canonical joined identity from durable bootstrap state.
    /// The value is already a SHA-256 certificate fingerprint; accepting it
    /// directly avoids requiring private certificate material at restart.
    pub async fn authorize_agent_fingerprint(
        &self,
        agent_id: &str,
        certificate_fingerprint: [u8; 32],
    ) -> Result<(), AgentError> {
        if agent_id.trim().is_empty() || agent_id.len() > MAX_AGENT_ID {
            return Err(AgentError::InvalidConfiguration(
                "authorized agent identity is invalid",
            ));
        }
        self.authorized_agents
            .write()
            .await
            .insert(agent_id.to_owned(), certificate_fingerprint);
        Ok(())
    }

    /// Rehydrates an identity together with the durable epoch that currently
    /// owns it.  Epochs are checked before registration, so a stale host
    /// certificate cannot regain admission after replacement.
    pub async fn authorize_agent_fingerprint_with_epoch(
        &self,
        agent_id: &str,
        certificate_fingerprint: [u8; 32],
        epoch: &str,
    ) -> Result<(), AgentError> {
        self.authorize_agent_fingerprint(agent_id, certificate_fingerprint)
            .await?;
        self.authorized_agent_epochs
            .write()
            .await
            .insert(agent_id.to_owned(), epoch.to_owned());
        Ok(())
    }

    async fn is_authorized(&self, agent_id: &str, certificate: &[u8]) -> bool {
        let digest = Sha256::digest(certificate);
        self.authorized_agents
            .read()
            .await
            .get(agent_id)
            .is_some_and(|expected| expected.as_slice() == digest.as_slice())
    }

    pub(super) async fn is_authorized_for_epoch(
        &self,
        agent_id: &str,
        certificate: &[u8],
        epoch: &str,
    ) -> bool {
        if !self.is_authorized(agent_id, certificate).await {
            return false;
        }
        self.authorized_agent_epochs
            .read()
            .await
            .get(agent_id)
            .is_none_or(|expected| expected == epoch)
    }

    /// Revokes a joined identity from live admission and fences its active
    /// stream. The public host-removal workflow owns when this is invoked;
    /// this primitive does not create a new removal authority.
    pub async fn revoke_agent_identity(&self, agent_id: &str) {
        let _epoch_change = self.epoch_gate(agent_id).await.write_owned().await;
        self.authorized_agents.write().await.remove(agent_id);
        self.authorized_agent_epochs.write().await.remove(agent_id);
        self.connections.write().await.remove(agent_id);
    }

    pub(super) async fn is_current_connection(&self, agent_id: &str, epoch: &str) -> bool {
        self.connections
            .read()
            .await
            .get(agent_id)
            .is_some_and(|connection| connection.epoch == epoch)
    }

    pub async fn register(
        &self,
        request: &proto::RegisterRequest,
    ) -> Result<proto::RegisterResponse, Status> {
        validate_register(request).map_err(|status| *status)?;
        let _epoch_change = self.epoch_gate(&request.agent_id).await.write_owned().await;
        self.register_locked(request).await
    }

    /// Atomically admits an authenticated control stream.  Authorization,
    /// epoch registration, and connection attachment share the epoch gate so
    /// revocation cannot interleave between them.
    pub async fn register_authenticated_connection(
        &self,
        request: &proto::RegisterRequest,
        certificate: &[u8],
        sender: mpsc::Sender<Result<proto::ControlResponse, Status>>,
    ) -> Result<proto::RegisterResponse, Status> {
        validate_register(request).map_err(|status| *status)?;
        let _epoch_change = self.epoch_gate(&request.agent_id).await.write_owned().await;
        if !self
            .is_authorized_for_epoch(&request.agent_id, certificate, &request.agent_epoch)
            .await
        {
            return Err(Status::permission_denied(
                "client certificate is not authorized for agent identity",
            ));
        }
        let response = self.register_locked(request).await?;
        self.attach_connection_locked(&request.agent_id, &request.agent_epoch, sender)
            .await?;
        Ok(response)
    }

    async fn register_locked(
        &self,
        request: &proto::RegisterRequest,
    ) -> Result<proto::RegisterResponse, Status> {
        let now = SystemTime::now();
        let mut nodes = self.nodes.write().await;
        let desired = nodes
            .get(&request.agent_id)
            .map_or(proto::AdministrativeState::Enabled as i32, |n| {
                n.desired_state
            });
        let highest = nodes
            .get(&request.agent_id)
            .map_or(0, |n| n.last_heartbeat_sequence);
        let applied = nodes
            .get(&request.agent_id)
            .map_or(proto::AdministrativeState::Unspecified as i32, |n| {
                n.applied_state
            });
        let snapshot = NodeSnapshot {
            agent_id: request.agent_id.clone(),
            agent_epoch: request.agent_epoch.clone(),
            host_label: request.host_label.clone(),
            software_version: request.software_version.clone(),
            capabilities: request.capabilities.clone().unwrap_or_default(),
            desired_state: desired,
            applied_state: applied,
            availability: Availability::Available,
            active_operation_count: 0,
            last_heartbeat_sequence: 0,
            last_heartbeat_at: now,
            transition_sequence: 0,
            last_heartbeat_state: proto::AdministrativeState::Unspecified as i32,
        };
        nodes.insert(request.agent_id.clone(), snapshot);
        info!(agent_id = %request.agent_id, epoch = %request.agent_epoch, "compute agent registered");
        drop(nodes);
        // Wake the inventory publisher so the registered agent's real
        // capacity is visible to placement immediately (issue #606); the
        // publisher keeps its periodic tick as the steady-state sync.
        self.registration_notify.notify_one();
        Ok(proto::RegisterResponse {
            agent_id: request.agent_id.clone(),
            agent_epoch: request.agent_epoch.clone(),
            selected_version: Some(PROTOCOL_VERSION),
            heartbeat_interval_seconds: DEFAULT_HEARTBEAT_INTERVAL.as_secs() as u32,
            max_clock_skew_seconds: 30,
            desired_state: desired,
            highest_observation_sequence: highest,
        })
    }

    pub async fn heartbeat(
        &self,
        heartbeat: &proto::Heartbeat,
    ) -> Result<proto::HeartbeatAck, Status> {
        if heartbeat.agent_id.trim().is_empty() || heartbeat.agent_epoch.trim().is_empty() {
            return Err(Status::invalid_argument("agent identity is required"));
        }
        if !valid_admin_state(heartbeat.state) {
            return Err(Status::invalid_argument("administrative state is invalid"));
        }
        let mut nodes = self.nodes.write().await;
        let node = nodes
            .get_mut(&heartbeat.agent_id)
            .ok_or_else(|| Status::unauthenticated("agent is not registered"))?;
        if node.agent_epoch != heartbeat.agent_epoch {
            return Err(Status::permission_denied("agent epoch is fenced"));
        }
        if heartbeat.sequence <= node.last_heartbeat_sequence {
            return Err(Status::invalid_argument("heartbeat sequence must increase"));
        }
        node.last_heartbeat_sequence = heartbeat.sequence;
        node.last_heartbeat_at = SystemTime::now();
        node.active_operation_count = heartbeat.active_operation_count;
        node.last_heartbeat_state = heartbeat.state;
        node.availability = Availability::Available;
        Ok(proto::HeartbeatAck {
            received_at_unix_ms: unix_ms(),
            desired_state: node.desired_state,
            acknowledged_heartbeat_sequence: heartbeat.sequence,
            highest_observation_sequence: heartbeat.highest_observation_sequence,
            transition_sequence: node.transition_sequence,
        })
    }

    pub async fn set_desired_state(
        &self,
        agent_id: &str,
        state: proto::AdministrativeState,
    ) -> Result<u64, AgentError> {
        if !matches!(
            state,
            proto::AdministrativeState::Enabled
                | proto::AdministrativeState::Draining
                | proto::AdministrativeState::Disabled
        ) {
            return Err(AgentError::InvalidConfiguration(
                "administrative state is unspecified",
            ));
        }
        let mut nodes = self.nodes.write().await;
        let node = nodes
            .get_mut(agent_id)
            .ok_or(AgentError::Protocol("agent is not registered".to_owned()))?;
        node.transition_sequence = node.transition_sequence.saturating_add(1);
        node.desired_state = state as i32;
        let transition_sequence = node.transition_sequence;
        drop(nodes);

        let connection = self.connections.read().await.get(agent_id).cloned();
        if let Some(connection) = connection {
            connection
                .sender
                .send(Ok(proto::ControlResponse {
                    body: Some(proto::control_response::Body::DesiredState(
                        proto::DesiredAgentState {
                            state: state as i32,
                            reason: "administrative state transition".to_owned(),
                            transition_sequence,
                        },
                    )),
                }))
                .await
                .map_err(|_| AgentError::Protocol("agent control stream is closed".to_owned()))?;
        }
        Ok(transition_sequence)
    }

    pub(super) async fn acknowledge_state(&self, ack: &proto::AgentStateAck) -> Result<(), Status> {
        if !valid_admin_state(ack.applied_state) {
            return Err(Status::invalid_argument("administrative state is invalid"));
        }
        let mut nodes = self.nodes.write().await;
        let node = nodes
            .get_mut(&ack.agent_id)
            .ok_or_else(|| Status::unauthenticated("agent is not registered"))?;
        if node.agent_epoch != ack.agent_epoch {
            return Err(Status::permission_denied("agent epoch is fenced"));
        }
        if ack.transition_sequence != node.transition_sequence {
            return Err(Status::failed_precondition(
                "administrative transition is stale",
            ));
        }
        node.applied_state = ack.applied_state;
        node.active_operation_count = ack.active_operation_count;
        Ok(())
    }

    pub async fn mark_unavailable(&self, lease: Duration) {
        let now = SystemTime::now();
        let mut nodes = self.nodes.write().await;
        for node in nodes.values_mut() {
            if now
                .duration_since(node.last_heartbeat_at)
                .unwrap_or_default()
                > lease
            {
                node.availability = Availability::Unavailable;
            }
        }
    }
}

/// Projects one authenticated wire node snapshot into the application-level
/// node vocabulary used by resolver ports and inventory publication.
#[async_trait]
impl o3k_provider::AgentNodeRegistry for NodeRegistry {
    async fn all(&self) -> Vec<o3k_provider::AgentNodeSnapshot> {
        self.nodes
            .read()
            .await
            .values()
            .map(agent_snapshot)
            .collect()
    }

    async fn snapshot(&self, agent_id: &str) -> Option<o3k_provider::AgentNodeSnapshot> {
        self.nodes.read().await.get(agent_id).map(agent_snapshot)
    }

    async fn observed_at_unix_ms(&self, agent_id: &str) -> Option<i64> {
        let nodes = self.nodes.read().await;
        let node = nodes.get(agent_id)?;
        // Registration seeds `last_heartbeat_at`, and every authenticated
        // heartbeat replaces it, so a present value is a real observation.
        node.last_heartbeat_at
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
    }

    async fn lease_current_epoch(
        &self,
        agent_id: &str,
        agent_epoch: &str,
    ) -> Option<Box<dyn o3k_provider::AgentEpochLease>> {
        let epoch = self.epoch_gate(agent_id).await.read_owned().await;
        self.nodes
            .read()
            .await
            .get(agent_id)
            .is_some_and(|node| node.agent_epoch == agent_epoch)
            .then(|| Box::new(NodeEpochLease { _epoch: epoch }) as Box<_>)
    }

    fn subscribe_events(&self) -> broadcast::Receiver<o3k_provider::AgentEvent> {
        self.subscribe_events()
    }

    async fn revoke_agent_identity(&self, agent_id: &str) {
        self.revoke_agent_identity(agent_id).await;
    }
}

pub fn agent_snapshot(node: &NodeSnapshot) -> o3k_provider::AgentNodeSnapshot {
    use o3k_provider::{AgentAdministrativeState, AgentAvailability};
    // Unknown administrative-state values fail closed as Disabled: a protocol
    // anomaly must make the node unschedulable, never silently enabled.
    let administrative_state = match node.desired_state {
        value if value == proto::AdministrativeState::Enabled as i32 => {
            AgentAdministrativeState::Enabled
        }
        value if value == proto::AdministrativeState::Draining as i32 => {
            AgentAdministrativeState::Draining
        }
        _ => AgentAdministrativeState::Disabled,
    };
    o3k_provider::AgentNodeSnapshot {
        agent_id: node.agent_id.clone(),
        agent_epoch: node.agent_epoch.clone(),
        host_id: node.host_label.clone(),
        availability: if node.availability == Availability::Available {
            AgentAvailability::Available
        } else {
            AgentAvailability::Unavailable
        },
        administrative_state,
        capabilities: o3k_provider::AgentCapabilities {
            agent_provider_name: node.capabilities.agent_provider_name.clone(),
            agent_provider_version: node.capabilities.agent_provider_version.clone(),
            max_vcpus: u64::from(node.capabilities.max_vcpus),
            max_memory_mib: node.capabilities.max_memory_mib,
            max_disk_gb: node.capabilities.max_disk_gb,
            lifecycle_actions: node.capabilities.lifecycle_actions.clone(),
            console_log: node.capabilities.console_log,
            flags: node
                .capabilities
                .flags
                .iter()
                .map(|flag| o3k_provider::AgentCapabilityFlag {
                    name: flag.name.clone(),
                    supported: flag.supported,
                })
                .collect(),
        },
    }
}

/// Builds and persists the durable pending record for a dispatched wire
/// command. The payload is the exact encoded wire command so replay rebuilds
/// the same deadline and fingerprint; the operation record is created when
/// missing. A concurrent dispatch that already inserted the deterministic
/// command identity (issue #88 E3 C3 — the API's synchronous create
/// reconcile races the periodic create-convergence sweep) is adopted rather
/// than reported as a conflict: the surviving row is returned so the caller
/// re-dispatches it and the fresh create is never terminalized. Callers map
/// genuine store errors to their own vocabulary.
pub(crate) async fn persist_command_record(
    store: &dyn o3k_store::ComputeRepository,
    command: &proto::Command,
    operation_id: Uuid,
    resource_id: Uuid,
) -> Result<Option<o3k_store::AgentCommandRecord>, o3k_store::StoreError> {
    let record = o3k_store::AgentCommandRecord {
        command_id: command.command_id.clone(),
        idempotency_key: command.idempotency_key.clone(),
        operation_id,
        resource_id,
        agent_id: command.agent_id.clone(),
        agent_epoch: command.agent_epoch.clone(),
        payload_fingerprint_sha256: command.payload_fingerprint_sha256.clone(),
        payload: command.encode_to_vec(),
        state: o3k_store::AgentCommandState::Pending,
        accepted_sequence: 0,
        last_sequence: 0,
        provider_operation_id: Some(operation_id.to_string()),
        provider_resource_id: None,
    };
    if store.get_operation(operation_id).await.is_err() {
        let _ = store
            .insert_operation(&o3k_store::OperationRecord {
                id: operation_id,
                resource_id: record.resource_id,
                kind: "command".to_owned(),
                state: o3k_store::OperationState::Running,
                provider_operation_id: Some(operation_id.to_string()),
                error_category: None,
                error_message: None,
            })
            .await;
    }
    match store.insert_agent_command(&record).await {
        Ok(existing) => Ok(Some(existing)),
        Err(error) => {
            // A concurrent dispatch for the same operation inserted the
            // durable command between this caller's readiness work and this
            // insert. The command identity is deterministic per operation
            // (agent + operation), so the surviving row IS this command:
            // adopt it and let the caller re-dispatch it instead of failing
            // the fresh create. The agent journal replays by command
            // identity, so the re-dispatch converges on one execution.
            match store.get_agent_command_by_operation(operation_id).await {
                Ok(existing) => Ok(Some(existing)),
                Err(_) => Err(error),
            }
        }
    }
}

pub(super) fn valid_admin_state(state: i32) -> bool {
    matches!(
        state,
        value if value == proto::AdministrativeState::Enabled as i32
            || value == proto::AdministrativeState::Draining as i32
            || value == proto::AdministrativeState::Disabled as i32
    )
}
