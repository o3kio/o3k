use super::*;

#[derive(Clone)]
pub struct AgentClient {
    config: AgentConfig,
    ready: Arc<std::sync::atomic::AtomicBool>,
    /// The agent epoch of the currently live control-plane connection. `None`
    /// before the first successful registration and while reconnecting; set
    /// only after the control plane validated the registration, before
    /// `ready` flips to true (issue #617: the loopback `/readyz` reports it
    /// for stale-epoch diagnosis).
    epoch: Arc<tokio::sync::RwLock<Option<String>>>,
}

impl AgentClient {
    pub fn new(config: AgentConfig) -> Result<Self, AgentError> {
        config.validate()?;
        Ok(Self {
            config,
            ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            epoch: Arc::new(tokio::sync::RwLock::new(None)),
        })
    }
    pub fn is_ready(&self) -> bool {
        self.ready.load(std::sync::atomic::Ordering::Acquire)
    }
    /// The agent epoch of the currently live control-plane connection, or
    /// `None` when the agent has not registered yet or is reconnecting.
    pub async fn current_epoch(&self) -> Option<String> {
        self.epoch.read().await.clone()
    }
    pub fn identity_file(&self) -> &Path {
        &self.config.identity_file
    }
    pub fn load_identity(&self) -> Result<String, AgentError> {
        load_or_create_identity(&self.config.identity_file)
    }
    pub async fn run<F>(&self, shutdown: F) -> Result<(), AgentError>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.run_with_executor(shutdown, Arc::new(RejectingCommandExecutor))
            .await
    }

    pub async fn run_with_executor<F>(
        &self,
        shutdown: F,
        executor: Arc<dyn CommandExecutor>,
    ) -> Result<(), AgentError>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.run_with_executor_after_registration(shutdown, executor, || async { Ok(()) })
            .await
    }

    /// Runs the agent with a one-shot startup admission callback. The callback
    /// is invoked only after the control plane has authenticated and validated
    /// the registration response, and before any artifact state is opened or
    /// readiness is published. A failed admission is terminal for this
    /// process; reconnects never repeat startup side effects.
    pub async fn run_with_executor_after_registration<F, C, Fut>(
        &self,
        shutdown: F,
        executor: Arc<dyn CommandExecutor>,
        startup_admission: C,
    ) -> Result<(), AgentError>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
        C: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), AgentError>> + Send + 'static,
    {
        tokio::pin!(shutdown);
        let agent_id = load_or_create_identity(&self.config.identity_file)?;
        let mut journal = CommandJournal::open(&self.config.identity_file, &agent_id)?;
        let mut startup_admission = Some(startup_admission);
        let mut delay = Duration::from_millis(250);
        loop {
            self.ready
                .store(false, std::sync::atomic::Ordering::Release);
            *self.epoch.write().await = None;
            let result = self
                .connect_once(
                    &agent_id,
                    shutdown.as_mut(),
                    executor.clone(),
                    &mut journal,
                    &mut startup_admission,
                )
                .await;
            match result {
                Ok(()) => return Ok(()),
                Err(error) => {
                    warn!(error = ?error, "compute-agent control connection lost");
                    if is_terminal_startup_admission_error(&error) {
                        return Err(error);
                    }
                }
            }
            tokio::select! { () = &mut shutdown => return Ok(()), () = time::sleep(delay) => {} }
            delay = (delay.saturating_mul(2)).min(self.config.max_reconnect_delay);
        }
    }

    async fn connect_once<F, C, Fut>(
        &self,
        agent_id: &str,
        mut shutdown: Pin<&mut F>,
        executor: Arc<dyn CommandExecutor>,
        journal: &mut CommandJournal,
        startup_admission: &mut Option<C>,
    ) -> Result<(), AgentError>
    where
        F: std::future::Future<Output = ()> + Send,
        C: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), AgentError>> + Send + 'static,
    {
        let persisted_state =
            load_administrative_state(&administrative_state_file(&self.config.identity_file))?;
        install_crypto_provider();
        let material = self.config.tls.read()?;
        let endpoint_uri = self.config.endpoint.replacen("https://", "http://", 1);
        let endpoint = Endpoint::from_shared(endpoint_uri)
            .map_err(|_| AgentError::InvalidConfiguration("endpoint is invalid"))?
            .connect_timeout(Duration::from_secs(10));
        let mut roots = RootCertStore::empty();
        for certificate in pem_certificates(&material.ca)? {
            roots
                .add(certificate)
                .map_err(|_| AgentError::TlsMaterial)?;
        }
        let client_tls = ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| AgentError::TlsMaterial)?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            pem_certificates(&material.cert)?,
            pem_private_key(&material.key)?,
        )
        .map_err(|_| AgentError::TlsMaterial)?;
        let connector = TlsConnector::from(std::sync::Arc::new(client_tls));
        let server_name = self.config.server_name.clone();
        let connector_service = service_fn(move |uri: http::Uri| {
            let connector = connector.clone();
            let server_name = server_name.clone();
            async move {
                let authority = uri.authority().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "endpoint authority is missing")
                })?;
                let stream = tokio::net::TcpStream::connect(authority.as_str()).await?;
                let name = ServerName::try_from(server_name).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "server name is invalid")
                })?;
                connector
                    .connect(name, stream)
                    .await
                    .map(TokioIo::new)
                    .map_err(io::Error::other)
            }
        });
        let channel = endpoint
            .connect_with_connector(connector_service)
            .await
            .map_err(AgentError::Transport)?;
        let mut client = proto::compute_agent_client::ComputeAgentClient::new(channel)
            .max_decoding_message_size(MAX_MESSAGE_SIZE)
            .max_encoding_message_size(MAX_MESSAGE_SIZE);
        let (tx, rx) = mpsc::channel(32);
        let epoch = self
            .config
            .agent_epoch
            .clone()
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        tx.send(proto::ControlRequest {
            body: Some(proto::control_request::Body::Register(
                proto::RegisterRequest {
                    agent_id: agent_id.to_owned(),
                    agent_epoch: epoch.clone(),
                    software_version: self.config.software_version.clone(),
                    host_label: self.config.host_label.clone(),
                    supported_versions: vec![PROTOCOL_VERSION],
                    capabilities: Some(self.config.capabilities.clone()),
                },
            )),
        })
        .await
        .map_err(|_| AgentError::Protocol("control stream closed".to_owned()))?;
        let response = client
            .control(Request::new(ReceiverStream::new(rx)))
            .await
            .map_err(|status| AgentError::Protocol(status.to_string()))?;
        let mut responses = response.into_inner();
        let register = tokio::select! {
            () = &mut shutdown => return Ok(()),
            message = responses.message() => message
                .map_err(|status| AgentError::Protocol(status.to_string()))?
                .ok_or_else(|| AgentError::Protocol("control stream ended before registration".to_owned()))?,
        };
        let register = match register.body {
            Some(proto::control_response::Body::Register(register)) => register,
            _ => {
                return Err(AgentError::Protocol(
                    "registration response is required".to_owned(),
                ));
            }
        };
        validate_register_response(&register, agent_id, &epoch)?;
        run_startup_admission(&mut *startup_admission).await?;
        // Publish the validated epoch before `ready` flips to true so a
        // concurrent loopback /readyz can never observe ready-without-epoch
        // (issue #617).
        *self.epoch.write().await = Some(epoch.clone());
        let artifact_store =
            ArtifactStore::open(artifact_store_root(&self.config.identity_file), agent_id)
                .map_err(|_| artifact_store_error())?;
        for status in artifact_store
            .artifact_statuses(&epoch)
            .map_err(|_| artifact_store_error())?
        {
            tx.send(proto::ControlRequest {
                body: Some(proto::control_request::Body::ArtifactStatus(status)),
            })
            .await
            .map_err(|_| AgentError::Protocol("control stream closed".to_owned()))?;
        }
        let mut artifact_offers = HashMap::new();
        let state = administrative_state_from_i32(register.desired_state)?;
        persist_administrative_state(
            &administrative_state_file(&self.config.identity_file),
            state,
        )?;
        self.ready.store(true, std::sync::atomic::Ordering::Release);
        let mut sequence = 0_u64;
        // Registration is the fenced control-plane authority for the current
        // epoch; the persisted state is still loaded before transport setup so
        // restart/reconnect rejects corruption and retains the last state until
        // that authoritative response arrives.
        let mut applied_state = if persisted_state == state {
            persisted_state as i32
        } else {
            state as i32
        };
        let mut state_ack_pending = true;
        replay_journal_entries(&tx, journal, agent_id, &epoch).await?;
        let mut interval = time::interval(self.config.heartbeat_interval);
        loop {
            tokio::select! {
                () = &mut shutdown => return Ok(()),
                _ = interval.tick() => { sequence = sequence.saturating_add(1); tx.send(proto::ControlRequest { body: Some(proto::control_request::Body::Heartbeat(proto::Heartbeat { agent_id: agent_id.to_owned(), agent_epoch: epoch.clone(), sequence, sent_at_unix_ms: unix_ms(), state: applied_state, active_operation_count: 0, highest_observation_sequence: 0 })) }).await.map_err(|_| AgentError::Protocol("control stream closed".to_owned()))?; }
                message = responses.message() => match message.map_err(|status| AgentError::Protocol(status.to_string()))? {
                    Some(response) => match response.body {
                        Some(proto::control_response::Body::Register(_)) => {
                            return Err(AgentError::Protocol("duplicate registration".to_owned()));
                        }
                        Some(proto::control_response::Body::Heartbeat(ack)) => {
                            if ack.desired_state != applied_state {
                                let state = administrative_state_from_i32(ack.desired_state)?;
                                persist_administrative_state(
                                    &administrative_state_file(&self.config.identity_file),
                                    state,
                                )?;
                                applied_state = state as i32;
                                state_ack_pending = true;
                            }
                            if state_ack_pending {
                                tx.send(proto::ControlRequest {
                                    body: Some(proto::control_request::Body::AgentStateAck(
                                        proto::AgentStateAck {
                                            agent_id: agent_id.to_owned(),
                                            agent_epoch: epoch.clone(),
                                            applied_state,
                                            transition_sequence: ack.transition_sequence,
                                            active_operation_count: 0,
                                        },
                                    )),
                                })
                                .await
                                .map_err(|_| AgentError::Protocol("control stream closed".to_owned()))?;
                                state_ack_pending = false;
                            }
                        }
                        Some(proto::control_response::Body::Command(command)) => {
                            tracing::warn!(
                                operation_id = %command.operation_id,
                                resource_id = %command.resource_id,
                                action = command_action_name(&command),
                                "agent command received"
                            );
                            if command.agent_id != agent_id || command.agent_epoch != epoch {
                                return Err(AgentError::Protocol(
                                    "command identity does not match registration".to_owned(),
                                ));
                            }
                            let decision = match journal.accept(&command) {
                                Ok(decision) => decision,
                                Err(error @ AgentError::Protocol(_)) => {
                                    warn!(
                                        %error,
                                        operation_id = %command.operation_id,
                                        action = command_action_name(&command),
                                        "command acceptance rejected"
                                    );
                                    tx.send(proto::ControlRequest {
                                        body: Some(proto::control_request::Body::Error(
                                            protocol_error_for_command(&command, &error),
                                        )),
                                    })
                                    .await
                                    .map_err(|_| {
                                        AgentError::Protocol("control stream closed".to_owned())
                                    })?;
                                    continue;
                                }
                                Err(error) => return Err(error),
                            };
                            match decision {
                                JournalDecision::Existing(entry) => {
                                    replay_journal_entry(&tx, &entry, &command, agent_id, &epoch)
                                        .await?;
                                }
                                JournalDecision::New {
                                    key,
                                    accepted_sequence,
                                } => {
                                    info!(
                                        command_id = %command.command_id,
                                        operation_id = %command.operation_id,
                                        resource_id = %command.resource_id,
                                        action = command_action_name(&command),
                                        "command accepted"
                                    );
                                    send_command_accepted(
                                        &tx,
                                        &command,
                                        agent_id,
                                        &epoch,
                                        accepted_sequence,
                                    )
                                    .await?;
                                    journal.mark_running(&key)?;
                                    let result = match executor.execute(&command).await {
                                        Ok(result) => {
                                            info!(
                                                operation_id = %command.operation_id,
                                                action = command_action_name(&command),
                                                state = result.state,
                                                console_bytes = result
                                                    .console_log
                                                    .as_ref()
                                                    .map_or(0, |log| log.bytes.len()),
                                                "command execution completed"
                                            );
                                            result
                                        }
                                        Err(error) => {
                                            tracing::warn!(
                                                %error,
                                                error_kind = command_execution_error_kind(&error),
                                                operation_id = %command.operation_id,
                                                action = command_action_name(&command),
                                                "command execution failed"
                                            );
                                            CommandExecutionResult {
                                            state: proto::OperationState::UnknownOutcome as i32,
                                            error_category: proto::ErrorCategory::UnknownOutcome as i32,
                                            resource_state: proto::ResourceState::Error as i32,
                                            redacted_message: "command outcome is unknown".to_owned(),
                                            provider_resource_id: String::new(),
                                            console_log: None,
                                            block_device: None,
                                            }
                                        }
                                    };
                                    let entry = journal.complete(&key, result).inspect_err(
                                        |error| {
                                            tracing::warn!(
                                                %error,
                                                operation_id = %command.operation_id,
                                                "command journal completion persistence failed"
                                            );
                                        },
                                    )?;
                                    replay_journal_entry(
                                        &tx,
                                        &entry,
                                        &command,
                                        agent_id,
                                        &epoch,
                                    )
                                    .await?;
                                }
                            }
                        }
                        Some(proto::control_response::Body::DesiredState(desired)) => {
                            let state = administrative_state_from_i32(desired.state)?;
                            persist_administrative_state(
                                &administrative_state_file(&self.config.identity_file),
                                state,
                            )?;
                            applied_state = state as i32;
                            state_ack_pending = false;
                            tx.send(proto::ControlRequest {
                                body: Some(proto::control_request::Body::AgentStateAck(
                                    proto::AgentStateAck {
                                        agent_id: agent_id.to_owned(),
                                        agent_epoch: epoch.clone(),
                                        applied_state,
                                        transition_sequence: desired.transition_sequence,
                                        active_operation_count: 0,
                                    },
                                )),
                            })
                            .await
                            .map_err(|_| AgentError::Protocol("control stream closed".to_owned()))?;
                        }
                        Some(proto::control_response::Body::ArtifactOffer(offer)) => {
                            handle_artifact_response(
                                proto::control_response::Body::ArtifactOffer(offer),
                                &artifact_store,
                                &mut artifact_offers,
                                &tx,
                                agent_id,
                                &epoch,
                            )
                            .await?;
                        }
                        Some(proto::control_response::Body::ArtifactChunk(chunk)) => {
                            handle_artifact_response(
                                proto::control_response::Body::ArtifactChunk(chunk),
                                &artifact_store,
                                &mut artifact_offers,
                                &tx,
                                agent_id,
                                &epoch,
                            )
                            .await?;
                        }
                        Some(proto::control_response::Body::ArtifactEnd(end)) => {
                            handle_artifact_response(
                                proto::control_response::Body::ArtifactEnd(end),
                                &artifact_store,
                                &mut artifact_offers,
                                &tx,
                                agent_id,
                                &epoch,
                            )
                            .await?;
                        }
                        | Some(proto::control_response::Body::ObservationAck(_))
                        | Some(proto::control_response::Body::Resync(_))
                        | Some(proto::control_response::Body::Error(_)) => {
                            return Err(AgentError::Protocol(
                                "unsupported control response".to_owned(),
                            ));
                        }
                        None => {}
                    },
                    None => return Err(AgentError::Protocol("control stream ended".to_owned())),
                }
            }
        }
    }
}

pub(super) fn artifact_store_root(identity_path: &Path) -> PathBuf {
    identity_path.with_extension(ARTIFACT_STORE_FILE_EXTENSION)
}

pub(super) fn artifact_store_error() -> AgentError {
    AgentError::Protocol("artifact transfer failed closed".to_owned())
}

pub(super) fn artifact_offer_is_current(
    offer: &proto::ArtifactOffer,
    agent_id: &str,
) -> Result<(), AgentError> {
    if offer.agent_id != agent_id {
        return Err(AgentError::Protocol(
            "artifact offer identity does not match registration".to_owned(),
        ));
    }
    if offer.expires_at_unix_ms <= unix_ms() {
        return Err(AgentError::Protocol(
            "artifact offer has expired".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn artifact_offers_have_same_transfer_identity(
    existing: &proto::ArtifactOffer,
    incoming: &proto::ArtifactOffer,
) -> bool {
    let mut existing = existing.clone();
    let mut incoming = incoming.clone();
    // A retried offer may carry a refreshed command deadline.  The transfer
    // identity and all content/command bindings must remain unchanged; the
    // expiry is the only intentionally mutable field.
    existing.expires_at_unix_ms = 0;
    incoming.expires_at_unix_ms = 0;
    existing == incoming
}

pub(super) async fn send_artifact_ack(
    tx: &mpsc::Sender<proto::ControlRequest>,
    offer: &proto::ArtifactOffer,
    agent_id: &str,
    agent_epoch: &str,
    receipt: &ArtifactReceipt,
    redacted_message: impl Into<String>,
) -> Result<(), AgentError> {
    tx.send(proto::ControlRequest {
        body: Some(proto::control_request::Body::ArtifactAck(
            proto::ArtifactAck {
                transfer_id: offer.transfer_id.clone(),
                command_id: offer.command_id.clone(),
                operation_id: offer.operation_id.clone(),
                resource_id: offer.resource_id.clone(),
                agent_id: agent_id.to_owned(),
                agent_epoch: agent_epoch.to_owned(),
                contiguous_bytes: receipt.contiguous_bytes,
                next_chunk_index: receipt.next_chunk_index,
                state: receipt.state as i32,
                redacted_message: redacted_message.into(),
            },
        )),
    })
    .await
    .map_err(|_| AgentError::Protocol("control stream closed".to_owned()))
}

pub(super) async fn reject_artifact(
    tx: &mpsc::Sender<proto::ControlRequest>,
    offer: &proto::ArtifactOffer,
    agent_id: &str,
    agent_epoch: &str,
) -> Result<(), AgentError> {
    if offer.agent_id != agent_id {
        return Ok(());
    }
    let receipt = ArtifactReceipt {
        transfer_id: offer.transfer_id.clone(),
        next_chunk_index: 0,
        contiguous_bytes: 0,
        state: proto::ArtifactTransferState::Rejected,
        path: None,
    };
    send_artifact_ack(
        tx,
        offer,
        agent_id,
        agent_epoch,
        &receipt,
        "artifact transfer rejected",
    )
    .await
}

pub(super) async fn handle_artifact_response(
    body: proto::control_response::Body,
    store: &ArtifactStore,
    offers: &mut HashMap<String, proto::ArtifactOffer>,
    tx: &mpsc::Sender<proto::ControlRequest>,
    agent_id: &str,
    agent_epoch: &str,
) -> Result<(), AgentError> {
    match body {
        proto::control_response::Body::ArtifactOffer(offer) => {
            if let Err(error) = artifact_offer_is_current(&offer, agent_id) {
                reject_artifact(tx, &offer, agent_id, agent_epoch).await?;
                return Err(error);
            }
            if let Some(existing) = offers.get(&offer.transfer_id)
                && !artifact_offers_have_same_transfer_identity(existing, &offer)
            {
                reject_artifact(tx, &offer, agent_id, agent_epoch).await?;
                return Err(AgentError::Protocol(
                    "artifact offer conflicts with this connection".to_owned(),
                ));
            }
            let receipt = match store.begin(&offer) {
                Ok(receipt) => receipt,
                Err(_) => {
                    reject_artifact(tx, &offer, agent_id, agent_epoch).await?;
                    return Err(artifact_store_error());
                }
            };
            offers.insert(offer.transfer_id.clone(), offer.clone());
            send_artifact_ack(
                tx,
                &offer,
                agent_id,
                agent_epoch,
                &receipt,
                "artifact offer accepted",
            )
            .await
        }
        proto::control_response::Body::ArtifactChunk(chunk) => {
            let offer = offers.get(&chunk.transfer_id).cloned().ok_or_else(|| {
                AgentError::Protocol("artifact chunk has no active offer".to_owned())
            })?;
            if let Err(error) = artifact_offer_is_current(&offer, agent_id) {
                reject_artifact(tx, &offer, agent_id, agent_epoch).await?;
                return Err(error);
            }
            let receipt = match store.accept_chunk(&offer, &chunk) {
                Ok(receipt) => receipt,
                Err(_) => {
                    reject_artifact(tx, &offer, agent_id, agent_epoch).await?;
                    return Err(artifact_store_error());
                }
            };
            send_artifact_ack(
                tx,
                &offer,
                agent_id,
                agent_epoch,
                &receipt,
                "artifact chunk accepted",
            )
            .await
        }
        proto::control_response::Body::ArtifactEnd(end) => {
            let offer = offers.get(&end.transfer_id).cloned().ok_or_else(|| {
                AgentError::Protocol("artifact end has no active offer".to_owned())
            })?;
            if let Err(error) = artifact_offer_is_current(&offer, agent_id) {
                reject_artifact(tx, &offer, agent_id, agent_epoch).await?;
                return Err(error);
            }
            let receipt = match store.finish(&offer, &end) {
                Ok(receipt) => receipt,
                Err(_) => {
                    reject_artifact(tx, &offer, agent_id, agent_epoch).await?;
                    return Err(artifact_store_error());
                }
            };
            send_artifact_ack(
                tx,
                &offer,
                agent_id,
                agent_epoch,
                &receipt,
                "artifact committed",
            )
            .await
        }
        _ => Err(AgentError::Protocol(
            "unexpected artifact response".to_owned(),
        )),
    }
}
