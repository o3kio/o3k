use super::*;

pub struct ComputeAgentService {
    registry: NodeRegistry,
}

impl ComputeAgentService {
    pub fn new(registry: NodeRegistry) -> Self {
        Self { registry }
    }
}

#[tonic::async_trait]
impl proto::compute_agent_server::ComputeAgent for ComputeAgentService {
    type ControlStream = ReceiverStream<Result<proto::ControlResponse, Status>>;

    async fn control(
        &self,
        request: Request<Streaming<proto::ControlRequest>>,
    ) -> Result<Response<Self::ControlStream>, Status> {
        let mut inbound = request;
        let first = inbound
            .get_mut()
            .message()
            .await?
            .ok_or_else(|| Status::unauthenticated("registration is required"))?;
        let Some(proto::control_request::Body::Register(register)) = first.body else {
            return Err(Status::unauthenticated(
                "registration must be the first message",
            ));
        };
        let Some(certs) = inbound.peer_certs() else {
            return Err(Status::permission_denied("client certificate is required"));
        };
        let Some(certificate) = certs.first() else {
            return Err(Status::permission_denied("client certificate is required"));
        };
        if !peer_matches_agent(certificate.as_ref(), &register.agent_id) {
            return Err(Status::permission_denied(
                "client certificate is not authorized for agent identity",
            ));
        }
        let (tx, rx) = mpsc::channel(32);
        let response = self
            .registry
            .register_authenticated_connection(&register, certificate.as_ref(), tx.clone())
            .await?;
        tx.send(Ok(proto::ControlResponse {
            body: Some(proto::control_response::Body::Register(response)),
        }))
        .await
        .map_err(|_| Status::unavailable("response stream closed"))?;
        let registry = self.registry.clone();
        let agent_id = register.agent_id;
        let agent_epoch = register.agent_epoch;
        self.registry.spawn_owned_task(async move {
            while let Ok(Some(message)) = inbound.get_mut().message().await {
                if !registry
                    .is_current_connection(&agent_id, &agent_epoch)
                    .await
                {
                    break;
                }
                match message.body {
                    Some(proto::control_request::Body::Heartbeat(heartbeat)) => {
                        if !matches_stream_identity(
                            &heartbeat.agent_id,
                            &heartbeat.agent_epoch,
                            &agent_id,
                            &agent_epoch,
                        ) {
                            let _ = tx
                                .send(Err(Status::permission_denied(
                                    "message identity does not match the registered stream",
                                )))
                                .await;
                            break;
                        }
                        match registry.heartbeat(&heartbeat).await {
                            Ok(ack) => {
                                if tx
                                    .send(Ok(proto::ControlResponse {
                                        body: Some(proto::control_response::Body::Heartbeat(ack)),
                                    }))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(error) => {
                                let _ = tx.send(Err(error)).await;
                                break;
                            }
                        }
                    }
                    Some(proto::control_request::Body::AgentStateAck(ack)) => {
                        if !matches_stream_identity(
                            &ack.agent_id,
                            &ack.agent_epoch,
                            &agent_id,
                            &agent_epoch,
                        ) {
                            let _ = tx
                                .send(Err(Status::permission_denied(
                                    "message identity does not match the registered stream",
                                )))
                                .await;
                            break;
                        }
                        if let Err(error) = registry.acknowledge_state(&ack).await {
                            let _ = tx.send(Err(error)).await;
                            break;
                        }
                    }
                    Some(proto::control_request::Body::Operation(operation)) => {
                        if !matches_stream_identity(
                            &operation.agent_id,
                            &operation.agent_epoch,
                            &agent_id,
                            &agent_epoch,
                        ) {
                            let _ = tx
                                .send(Err(Status::permission_denied(
                                    "message identity does not match the registered stream",
                                )))
                                .await;
                            break;
                        }
                        if !registry
                            .connection_is_current(&agent_id, &agent_epoch)
                            .await
                        {
                            break;
                        }
                        match events::operation_update(operation) {
                            Ok(update) => {
                                registry.publish_event(ProviderAgentEvent::Operation(update))
                            }
                            Err(error) => warn!(
                                %error,
                                "agent operation update rejected at the transport boundary"
                            ),
                        }
                    }
                    Some(proto::control_request::Body::Observation(observation)) => {
                        if !matches_stream_identity(
                            &observation.agent_id,
                            &observation.agent_epoch,
                            &agent_id,
                            &agent_epoch,
                        ) {
                            let _ = tx
                                .send(Err(Status::permission_denied(
                                    "message identity does not match the registered stream",
                                )))
                                .await;
                            break;
                        }
                        if !registry
                            .connection_is_current(&agent_id, &agent_epoch)
                            .await
                        {
                            break;
                        }
                        info!(
                            agent_id = %observation.agent_id,
                            operation_id = %observation.operation_id,
                            resource_id = %observation.resource_id,
                            operation_state = observation.operation_state,
                            console_bytes = observation.console_log_bytes.len(),
                            "agent observation forwarded"
                        );
                        match events::observation(observation) {
                            Ok(observation) => registry.publish_event(
                                ProviderAgentEvent::Observation(Box::new(observation)),
                            ),
                            Err(error) => warn!(
                                %error,
                                "agent observation rejected at the transport boundary"
                            ),
                        }
                    }
                    Some(proto::control_request::Body::CommandAccepted(accepted)) => {
                        if !matches_stream_identity(
                            &accepted.agent_id,
                            &accepted.agent_epoch,
                            &agent_id,
                            &agent_epoch,
                        ) {
                            let _ = tx
                                .send(Err(Status::permission_denied(
                                    "message identity does not match the registered stream",
                                )))
                                .await;
                            break;
                        }
                        if !registry
                            .connection_is_current(&agent_id, &agent_epoch)
                            .await
                        {
                            break;
                        }
                        match events::command_accepted(accepted) {
                            Ok(accepted) => registry
                                .publish_event(ProviderAgentEvent::CommandAccepted(accepted)),
                            Err(error) => warn!(
                                %error,
                                "agent command acceptance rejected at the transport boundary"
                            ),
                        }
                    }
                    Some(proto::control_request::Body::ArtifactAck(ack)) => {
                        if !matches_stream_identity(
                            &ack.agent_id,
                            &ack.agent_epoch,
                            &agent_id,
                            &agent_epoch,
                        ) {
                            let _ = tx
                                .send(Err(Status::permission_denied(
                                    "message identity does not match the registered stream",
                                )))
                                .await;
                            break;
                        }
                        if !registry
                            .connection_is_current(&agent_id, &agent_epoch)
                            .await
                        {
                            break;
                        }
                        match events::artifact_ack(ack) {
                            Ok(ack) => registry.publish_event(ProviderAgentEvent::ArtifactAck(ack)),
                            Err(error) => warn!(
                                %error,
                                "agent artifact acknowledgement rejected at the transport boundary"
                            ),
                        }
                    }
                    Some(proto::control_request::Body::ArtifactStatus(status)) => {
                        if !matches_stream_identity(
                            &status.agent_id,
                            &status.agent_epoch,
                            &agent_id,
                            &agent_epoch,
                        ) {
                            let _ = tx
                                .send(Err(Status::permission_denied(
                                    "message identity does not match the registered stream",
                                )))
                                .await;
                            break;
                        }
                        if !registry
                            .connection_is_current(&agent_id, &agent_epoch)
                            .await
                        {
                            break;
                        }
                        match events::artifact_status(status) {
                            Ok(status) => {
                                registry.publish_event(ProviderAgentEvent::ArtifactStatus(status))
                            }
                            Err(error) => warn!(
                                %error,
                                "agent artifact status rejected at the transport boundary"
                            ),
                        }
                    }
                    Some(proto::control_request::Body::ResyncSnapshot(_)) | None => {}
                    Some(proto::control_request::Body::Error(error)) => {
                        if !registry
                            .connection_is_current(&agent_id, &agent_epoch)
                            .await
                        {
                            break;
                        }
                        match events::protocol_error(error) {
                            Ok(error) => registry.publish_event(ProviderAgentEvent::Error(error)),
                            Err(conversion_error) => warn!(
                                %conversion_error,
                                "agent protocol error rejected at the transport boundary"
                            ),
                        }
                    }
                    Some(proto::control_request::Body::Register(_)) => {
                        let _ = tx
                            .send(Err(Status::invalid_argument("duplicate registration")))
                            .await;
                        break;
                    }
                }
            }
            registry.detach_connection(&agent_id, &agent_epoch).await;
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

#[derive(Clone)]
pub struct ControlPlaneTls {
    pub server_certificate: PathBuf,
    pub server_private_key: PathBuf,
    pub client_ca_certificate: PathBuf,
}

pub struct ControlPlaneServer {
    pub registry: NodeRegistry,
    pub address: SocketAddr,
    pub tls: ControlPlaneTls,
    pub authorized_agents: Vec<AuthorizedAgent>,
}

#[derive(Clone)]
pub struct EnrollmentServiceHandle {
    inner: std::sync::Arc<dyn proto::compute_enrollment_server::ComputeEnrollment>,
}

impl EnrollmentServiceHandle {
    pub fn new<S, R>(service: DurableComputeEnrollmentService<S, R>) -> Self
    where
        S: EnrollmentSigner + 'static,
        R: AsyncDurableEnrollmentGrants + 'static,
    {
        Self {
            inner: std::sync::Arc::new(service),
        }
    }
}

#[tonic::async_trait]
impl proto::compute_enrollment_server::ComputeEnrollment for EnrollmentServiceHandle {
    async fn enroll(
        &self,
        request: tonic::Request<proto::EnrollRequest>,
    ) -> Result<tonic::Response<proto::EnrollResponse>, tonic::Status> {
        self.inner.enroll(request).await
    }
    async fn rotate_certificate(
        &self,
        request: tonic::Request<proto::RotateCertificateRequest>,
    ) -> Result<tonic::Response<proto::RotateCertificateResponse>, tonic::Status> {
        self.inner.rotate_certificate(request).await
    }
}

impl ControlPlaneServer {
    /// Serve enrollment on a loopback/server-auth TLS listener.  This endpoint
    /// is intended to be reached through an authenticated SSH tunnel before a
    /// compute host has a client certificate; it deliberately does not request
    /// a client certificate.
    pub async fn serve_enrollment_listener(
        listener: tokio::net::TcpListener,
        tls: ControlPlaneTls,
        service: EnrollmentServiceHandle,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), AgentError> {
        let bound = listener.local_addr().map_err(|_| {
            AgentError::InvalidConfiguration("enrollment listener address unavailable")
        })?;
        if !bound.ip().is_loopback() {
            return Err(AgentError::InvalidConfiguration(
                "enrollment listener must bind to loopback",
            ));
        }
        install_crypto_provider();
        let cert = pem_certificates(
            &fs::read(&tls.server_certificate).map_err(|_| AgentError::TlsMaterial)?,
        )?;
        let key = pem_private_key(
            &fs::read(&tls.server_private_key).map_err(|_| AgentError::TlsMaterial)?,
        )?;
        let config = ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| AgentError::TlsMaterial)?
        .with_no_client_auth()
        .with_single_cert(cert, key)
        .map_err(|_| AgentError::TlsMaterial)?;
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
        let incoming = TcpListenerStream::new(listener).then(move |connection| {
            let acceptor = acceptor.clone();
            async move {
                match connection {
                    Ok(stream) => acceptor.accept(stream).await.map_err(io::Error::other),
                    Err(error) => Err(error),
                }
            }
        });
        Server::builder()
            .add_service(proto::compute_enrollment_server::ComputeEnrollmentServer::new(service))
            .serve_with_incoming_shutdown(incoming, shutdown)
            .await
            .map_err(AgentError::Transport)
    }

    pub async fn serve(
        self,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), AgentError> {
        let listener = tokio::net::TcpListener::bind(self.address)
            .await
            .map_err(|_| AgentError::InvalidConfiguration("control address cannot be bound"))?;
        self.serve_listener(listener, shutdown).await
    }

    pub async fn serve_listener(
        self,
        listener: tokio::net::TcpListener,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), AgentError> {
        install_crypto_provider();
        for agent in &self.authorized_agents {
            self.registry.authorize_agent(agent.clone()).await?;
        }
        let cert = pem_certificates(
            &fs::read(&self.tls.server_certificate).map_err(|_| AgentError::TlsMaterial)?,
        )?;
        let key = pem_private_key(
            &fs::read(&self.tls.server_private_key).map_err(|_| AgentError::TlsMaterial)?,
        )?;
        let ca = pem_certificates(
            &fs::read(&self.tls.client_ca_certificate).map_err(|_| AgentError::TlsMaterial)?,
        )?;
        let mut roots = RootCertStore::empty();
        for certificate in ca {
            roots
                .add(certificate)
                .map_err(|_| AgentError::TlsMaterial)?;
        }
        let verifier = WebPkiClientVerifier::builder(roots.into())
            .build()
            .map_err(|_| AgentError::TlsMaterial)?;
        let tls = ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| AgentError::TlsMaterial)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert, key)
        .map_err(|_| AgentError::TlsMaterial)?;
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(tls));
        let incoming = TcpListenerStream::new(listener).then(move |connection| {
            let acceptor = acceptor.clone();
            async move {
                match connection {
                    Ok(stream) => acceptor.accept(stream).await.map_err(io::Error::other),
                    Err(error) => Err(error),
                }
            }
        });
        let registry = self.registry.clone();
        self.registry.spawn_owned_task(async move {
            let mut tick = time::interval(DEFAULT_HEARTBEAT_INTERVAL);
            loop {
                tick.tick().await;
                registry.mark_unavailable(DEFAULT_LEASE).await;
            }
        });
        Server::builder()
            .add_service(
                proto::compute_agent_server::ComputeAgentServer::new(ComputeAgentService::new(
                    self.registry,
                ))
                .max_decoding_message_size(MAX_MESSAGE_SIZE)
                .max_encoding_message_size(MAX_MESSAGE_SIZE),
            )
            .serve_with_incoming_shutdown(incoming, shutdown)
            .await
            .map_err(|_| AgentError::InvalidConfiguration("control plane failed"))
    }
}
