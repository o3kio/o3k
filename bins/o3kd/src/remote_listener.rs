//! Explicitly enabled, disabled-by-default HTTPS management listener for
//! authenticated remote EA host enrollment (ADR-0194).
//!
//! The listener serves exactly the three contract operations from
//! `o3k_native_api::remote_enrollment::remote_router` and nothing else: the
//! local bootstrap secret, the issuer Unix socket, and every other API stay
//! unreachable here. Plaintext is never served on this address, and when the
//! listener is enabled the legacy plaintext API listener must remain
//! loopback-only (enforced in `main.rs` via `api_tls::validate_plaintext_listener`).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
};
use sha2::{Digest, Sha256};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};
use tokio_rustls::TlsAcceptor;

const MAX_ACTIVE_CONNECTIONS: usize = 64;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn listener_has_capacity(active_connections: usize) -> bool {
    active_connections < MAX_ACTIVE_CONNECTIONS
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0} is required when O3K_REMOTE_ENROLLMENT_LISTEN_ADDR is set")]
    Missing(&'static str),
    #[error("invalid remote enrollment listen address: {0}")]
    Address(#[from] std::net::AddrParseError),
    #[error("invalid management network entry {0:?}: expected IPv4 CIDR or IPv6 address")]
    Allowlist(String),
    #[error("cannot read TLS file {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid TLS material in {0}")]
    Material(String),
    #[error("invalid TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),
}

/// One management-network entry: an IPv4 CIDR or an exact IPv6 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManagementNet {
    V4 { base: u32, prefix: u32 },
    V6(u128),
}

impl ManagementNet {
    fn parse(entry: &str) -> Result<Self, Error> {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(Error::Allowlist(entry.to_owned()));
        }
        if let Some((base, prefix)) = entry.split_once('/') {
            let base = base
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| Error::Allowlist(entry.to_owned()))?
                .to_bits();
            let prefix: u32 = prefix
                .parse()
                .map_err(|_| Error::Allowlist(entry.to_owned()))?;
            if prefix == 0 || prefix > 32 {
                return Err(Error::Allowlist(entry.to_owned()));
            }
            return Ok(Self::V4 { base, prefix });
        }
        match entry.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(address)) => Ok(Self::V4 {
                base: address.to_bits(),
                prefix: 32,
            }),
            Ok(std::net::IpAddr::V6(address)) => Ok(Self::V6(address.to_bits())),
            Err(_) => Err(Error::Allowlist(entry.to_owned())),
        }
    }

    fn allows(&self, address: std::net::IpAddr) -> bool {
        match (self, address) {
            (Self::V4 { base, prefix }, std::net::IpAddr::V4(address)) => {
                let shift = 32u32.saturating_sub(*prefix);
                (*base >> shift) == (address.to_bits() >> shift)
            }
            (Self::V6(allowed), std::net::IpAddr::V6(address)) => *allowed == address.to_bits(),
            _ => false,
        }
    }
}

/// Configuration assembled purely from the environment. `None` means the
/// listener stays disabled (the default).
#[allow(clippy::type_complexity)]
pub fn from_environment()
-> Result<Option<(SocketAddr, Arc<ServerConfig>, Vec<ManagementNet>)>, Error> {
    // The installer keeps the loopback signer configuration present on EA
    // controllers, but the network listener is an explicit operator opt-in.
    // This guard preserves disabled-by-default behavior even when those
    // local-only settings are present.
    if !remote_enrollment_opted_in(std::env::var_os("O3K_EA_REMOTE_ENROLLMENT").as_deref()) {
        return Ok(None);
    }
    let address = parse_required_address(std::env::var_os("O3K_REMOTE_ENROLLMENT_LISTEN_ADDR"))?;
    let cert = required("O3K_REMOTE_ENROLLMENT_TLS_SERVER_CERTIFICATE")?;
    let key = required("O3K_REMOTE_ENROLLMENT_TLS_SERVER_PRIVATE_KEY")?;
    let ca = required("O3K_REMOTE_ENROLLMENT_TLS_CLIENT_CA")?;
    let config = Arc::new(load(&cert, &key, &ca)?);
    let allowlist = management_allowlist()?;
    Ok(Some((address, config, allowlist)))
}

fn remote_enrollment_opted_in(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|value| value == "1")
}

fn parse_required_address(value: Option<std::ffi::OsString>) -> Result<SocketAddr, Error> {
    value
        .map(|value| value.to_string_lossy().parse())
        .transpose()?
        .ok_or(Error::Missing("O3K_REMOTE_ENROLLMENT_LISTEN_ADDR"))
}

/// Management-network policy for the remote listener. When no CIDR list is
/// configured the listener stays loopback-only: remote enrollment requires an
/// explicit operator network decision.
fn management_allowlist() -> Result<Vec<ManagementNet>, Error> {
    parse_allowlist(&std::env::var("O3K_REMOTE_ENROLLMENT_MANAGEMENT_CIDRS").unwrap_or_default())
}

fn parse_allowlist(value: &str) -> Result<Vec<ManagementNet>, Error> {
    let entries: Vec<ManagementNet> = value
        .split(',')
        .filter(|entry| !entry.trim().is_empty())
        .map(ManagementNet::parse)
        .collect::<Result<_, _>>()?;
    if entries.is_empty() {
        return Ok(vec![ManagementNet::V4 {
            base: std::net::Ipv4Addr::LOCALHOST.to_bits(),
            prefix: 8,
        }]);
    }
    Ok(entries)
}

fn required(name: &'static str) -> Result<String, Error> {
    std::env::var(name).map_err(|_| Error::Missing(name))
}

fn read(path: &str) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::Read {
        path: path.into(),
        source,
    })
}

fn load(cert_path: &str, key_path: &str, ca_path: &str) -> Result<ServerConfig, Error> {
    let cert_bytes = read(cert_path)?;
    let certs = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::Material(cert_path.into()))?;
    if certs.is_empty() {
        return Err(Error::Material(cert_path.into()));
    }
    let key_bytes = read(key_path)?;
    let key = PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from_pem_slice(&key_bytes)
            .map_err(|_| Error::Material(key_path.into()))?,
    );
    let ca_bytes = read(ca_path)?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&ca_bytes) {
        roots.add(cert.map_err(|_| Error::Material(ca_path.into()))?)?;
    }
    if roots.is_empty() {
        return Err(Error::Material(ca_path.into()));
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        // ADR-0194 uses server-only TLS with a bearer credential for init/issue;
        // the join handler still requires the verified client identity.
        .allow_unauthenticated()
        .build()
        .map_err(|_| Error::Material(ca_path.into()))?;
    Ok(ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?)
}

pub async fn serve(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    allowlist: Vec<ManagementNet>,
    router: Router,
) -> Result<(), std::io::Error> {
    serve_with_http_timeout(listener, config, allowlist, router, Duration::from_secs(15)).await
}

async fn serve_with_http_timeout(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    allowlist: Vec<ManagementNet>,
    router: Router,
    http_request_timeout: Duration,
) -> Result<(), std::io::Error> {
    let acceptor = TlsAcceptor::from(config);
    // JoinSet owns every connection task: cancelling the listener during
    // daemon shutdown also cancels in-flight TLS and HTTP work. Bound accepted
    // peers so a management-network client cannot accumulate unbounded tasks.
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer_addr) = accepted?;
                if !allowlist.iter().any(|net| net.allows(peer_addr.ip())) {
                    tracing::warn!(
                        target: "o3kd::remote_listener",
                        peer = %peer_addr,
                        "remote enrollment connection rejected by management network policy"
                    );
                    drop(stream);
                    continue;
                }
                if !listener_has_capacity(connections.len()) {
                    tracing::warn!(
                        target: "o3kd::remote_listener",
                        peer = %peer_addr,
                        "remote enrollment connection rejected because the listener is at capacity"
                    );
                    drop(stream);
                    continue;
                }
                let acceptor = acceptor.clone();
                let router = router.clone();
                connections.spawn(async move {
                    let Ok(Ok(stream)) = timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await else {
                        tracing::warn!(
                            target: "o3kd::remote_listener",
                            peer = %peer_addr,
                            "remote enrollment TLS handshake failed or timed out"
                        );
                        return;
                    };
                    let fingerprint = stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|certificates| certificates.first())
                        .map(|certificate| hex::encode(Sha256::digest(certificate.as_ref())));
                    let service = router.layer(axum::middleware::from_fn(
                        move |mut request: axum::extract::Request, next: axum::middleware::Next| {
                            let fingerprint = fingerprint.clone();
                            async move {
                                if let Some(fingerprint) = fingerprint {
                                    request
                                        .extensions_mut()
                                        .insert(o3k_native_api::VerifiedPeerIdentity {
                                            certificate_fingerprint: fingerprint,
                                        });
                                }
                                request
                                    .extensions_mut()
                                    .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                                        peer_addr,
                                    ));
                                next.run(request).await
                            }
                        },
                    ));
                    let service = TowerToHyperService::new(service);
                    let connection = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service);
                    match timeout(http_request_timeout, connection).await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            tracing::debug!(
                                target: "o3kd::remote_listener",
                                peer = %peer_addr,
                                error = %error,
                                "remote enrollment connection ended"
                            );
                        }
                        Err(_) => {
                            tracing::debug!(
                                target: "o3kd::remote_listener",
                                peer = %peer_addr,
                                "remote enrollment HTTP request timed out"
                            );
                        }
                    }
                });
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    tracing::error!(target: "o3kd::remote_listener", %error, "remote enrollment connection task failed");
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn remote_listener_connection_capacity_is_bounded() {
        assert!(listener_has_capacity(0));
        assert!(listener_has_capacity(MAX_ACTIVE_CONNECTIONS - 1));
        assert!(!listener_has_capacity(MAX_ACTIVE_CONNECTIONS));
        assert!(!listener_has_capacity(MAX_ACTIVE_CONNECTIONS + 1));
    }

    #[test]
    fn management_net_parses_ipv4_cidr_and_ipv6_exact() {
        let net = ManagementNet::parse("10.20.0.0/16").unwrap();
        assert!(net.allows("10.20.30.40".parse().unwrap()));
        assert!(!net.allows("10.21.0.1".parse().unwrap()));

        let single = ManagementNet::parse("192.168.1.25").unwrap();
        assert!(single.allows("192.168.1.25".parse().unwrap()));
        assert!(!single.allows("192.168.1.26".parse().unwrap()));

        let v6 = ManagementNet::parse("fd00::1").unwrap();
        assert!(v6.allows("fd00::1".parse().unwrap()));
        assert!(!v6.allows("fd00::2".parse().unwrap()));
        assert!(!v6.allows("10.0.0.1".parse().unwrap()));

        assert!(ManagementNet::parse("").is_err());
        assert!(ManagementNet::parse("10.0.0.0/33").is_err());
        assert!(ManagementNet::parse("10.0.0.0/0").is_err());
        assert!(ManagementNet::parse("not-an-ip").is_err());
    }

    #[test]
    fn remote_enrollment_is_disabled_unless_explicitly_opted_in() {
        assert!(!remote_enrollment_opted_in(None));
        assert!(!remote_enrollment_opted_in(Some(std::ffi::OsStr::new("0"))));
        assert!(!remote_enrollment_opted_in(Some(std::ffi::OsStr::new(
            "true"
        ))));
        assert!(remote_enrollment_opted_in(Some(std::ffi::OsStr::new("1"))));
    }

    #[test]
    fn explicit_opt_in_requires_listener_address() {
        assert!(matches!(
            parse_required_address(None),
            Err(Error::Missing("O3K_REMOTE_ENROLLMENT_LISTEN_ADDR"))
        ));
    }

    #[derive(Default)]
    struct RecordingWorkflow {
        joins: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl o3k_native_api::remote_enrollment::RemoteEnrollmentWorkflow for RecordingWorkflow {
        async fn init(
            &self,
            credential: &str,
            request: o3k_native_api::remote_enrollment::RemoteInitRequest,
            _now_unix_ms: u64,
        ) -> Result<
            (bool, o3k_native_api::remote_enrollment::RemoteGrantView),
            o3k_native_api::remote_enrollment::RemoteEnrollmentFailure,
        > {
            if credential != "bootstrap" {
                return Err(
                    o3k_native_api::remote_enrollment::RemoteEnrollmentFailure::Unauthorized,
                );
            }
            Ok((
                true,
                o3k_native_api::remote_enrollment::RemoteGrantView {
                    grant_id: "grant-1".to_owned(),
                    agent_id: request.agent_id,
                    agent_epoch: request.agent_epoch,
                    csr_sha256: "0".repeat(64),
                    grant_expires_at: "2026-12-15T12:00:00Z".to_owned(),
                    state: "issued".to_owned(),
                },
            ))
        }

        async fn issue(
            &self,
            credential: &str,
            request: o3k_native_api::remote_enrollment::RemoteIssueRequest,
            _now_unix_ms: u64,
        ) -> Result<
            (
                bool,
                o3k_native_api::remote_enrollment::RemoteCertificateView,
            ),
            o3k_native_api::remote_enrollment::RemoteEnrollmentFailure,
        > {
            if credential != "bootstrap" {
                return Err(
                    o3k_native_api::remote_enrollment::RemoteEnrollmentFailure::Unauthorized,
                );
            }
            Ok((
                true,
                o3k_native_api::remote_enrollment::RemoteCertificateView {
                    grant_id: request.grant_id,
                    state: "certificate_bound".to_owned(),
                    client_certificate_pem: "certificate".to_owned(),
                    client_certificate_sha256: "1".repeat(64),
                },
            ))
        }

        async fn join(
            &self,
            peer: &o3k_native_api::VerifiedPeerIdentity,
            request: o3k_native_api::remote_enrollment::RemoteJoinRequest,
            _now_unix_ms: u64,
        ) -> Result<
            (
                o3k_native_api::remote_enrollment::RemoteJoinHttpState,
                o3k_native_api::remote_enrollment::RemoteJoinResultView,
            ),
            o3k_native_api::remote_enrollment::RemoteEnrollmentFailure,
        > {
            assert_eq!(peer.certificate_fingerprint.len(), 64);
            self.joins.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok((
                o3k_native_api::remote_enrollment::RemoteJoinHttpState::Completed,
                o3k_native_api::remote_enrollment::RemoteJoinResultView {
                    grant_id: request.grant_id,
                    state: "consumed".to_owned(),
                    provider_id: Some("provider-1".to_owned()),
                    operation_id: None,
                },
            ))
        }
    }

    fn join_body() -> serde_json::Value {
        serde_json::json!({
            "grant_id": "grant-1",
            "agent_id": "agent-1",
            "agent_epoch": "epoch-1",
            "csr_pem": "csr",
            "client_certificate_pem": "certificate",
            "capabilities": { "vcpus": 1 }
        })
    }

    #[tokio::test]
    async fn serve_uses_server_tls_for_bootstrap_and_mtls_only_for_join()
    -> Result<(), Box<dyn std::error::Error>> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/o3k-compute-agent/tests/fixtures");
        let load_config = |ca_name: &str| -> Result<ServerConfig, Box<dyn std::error::Error>> {
            Ok(load(
                fixtures
                    .join("server-chain.pem")
                    .to_str()
                    .ok_or("server cert path is not UTF-8")?,
                fixtures
                    .join("server-key.pem")
                    .to_str()
                    .ok_or("server key path is not UTF-8")?,
                fixtures
                    .join(ca_name)
                    .to_str()
                    .ok_or("CA path is not UTF-8")?,
            )?)
        };
        let workflow = Arc::new(RecordingWorkflow::default());
        let mut state = o3k_native_api::NativeApiState::default();
        state.remote_enrollment_workflow = Some(workflow.clone());
        let router = o3k_native_api::remote_enrollment::remote_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(serve(
            listener,
            Arc::new(load_config("ca.pem")?),
            vec![ManagementNet::V4 {
                base: std::net::Ipv4Addr::LOCALHOST.to_bits(),
                prefix: 8,
            }],
            router.clone(),
        ));

        let ca = reqwest::Certificate::from_pem(&std::fs::read(fixtures.join("ca.pem"))?)?;
        let bootstrap = reqwest::Client::builder()
            .add_root_certificate(ca.clone())
            .resolve("o3k-control-plane", address)
            .build()?;
        let init = bootstrap
            .post(format!(
                "https://o3k-control-plane:{}/o3k/v1/bootstrap/init",
                address.port()
            ))
            .bearer_auth("bootstrap")
            .json(&serde_json::json!({
                "agent_id": "agent-1",
                "agent_epoch": "epoch-1",
                "csr_pem": "csr"
            }))
            .send()
            .await?;
        assert_eq!(init.status(), reqwest::StatusCode::CREATED);
        let issue = bootstrap
            .post(format!(
                "https://o3k-control-plane:{}/o3k/v1/bootstrap/issue",
                address.port()
            ))
            .bearer_auth("bootstrap")
            .json(&serde_json::json!({ "grant_id": "grant-1", "csr_pem": "csr" }))
            .send()
            .await?;
        assert_eq!(issue.status(), reqwest::StatusCode::CREATED);

        let unauthenticated_join = bootstrap
            .post(format!(
                "https://o3k-control-plane:{}/o3k/v1/bootstrap/join",
                address.port()
            ))
            .json(&join_body())
            .send()
            .await?;
        assert_eq!(
            unauthenticated_join.status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(workflow.joins.load(std::sync::atomic::Ordering::SeqCst), 0);

        let mut identity_bytes = std::fs::read(fixtures.join("agent-chain.pem"))?;
        identity_bytes.extend_from_slice(&std::fs::read(fixtures.join("agent-key-pkcs8.pem"))?);
        let identity = reqwest::Identity::from_pem(&identity_bytes)?;
        let enrolled = reqwest::Client::builder()
            .add_root_certificate(ca.clone())
            .identity(identity.clone())
            .resolve("o3k-control-plane", address)
            .build()?;
        let join = enrolled
            .post(format!(
                "https://o3k-control-plane:{}/o3k/v1/bootstrap/join",
                address.port()
            ))
            .json(&join_body())
            .send()
            .await?;
        assert_eq!(join.status(), reqwest::StatusCode::OK);
        assert_eq!(workflow.joins.load(std::sync::atomic::Ordering::SeqCst), 1);

        let plaintext = reqwest::Client::builder().build()?;
        assert!(
            plaintext
                .post(format!(
                    "http://127.0.0.1:{}/o3k/v1/bootstrap/init",
                    address.port()
                ))
                .json(&serde_json::json!({}))
                .send()
                .await
                .is_err()
        );

        let mut stalled = tokio::net::TcpStream::connect(address).await?;
        tokio::time::sleep(Duration::from_millis(50)).await;
        task.abort();
        let _ = task.await;
        let mut byte = [0_u8; 1];
        let closed = timeout(
            Duration::from_secs(1),
            tokio::io::AsyncReadExt::read(&mut stalled, &mut byte),
        )
        .await??;
        assert_eq!(closed, 0);

        let wrong_ca_listener = TcpListener::bind("127.0.0.1:0").await?;
        let wrong_ca_address = wrong_ca_listener.local_addr()?;
        let wrong_ca_task = tokio::spawn(serve(
            wrong_ca_listener,
            Arc::new(load_config("untrusted-ca.pem")?),
            vec![ManagementNet::V4 {
                base: std::net::Ipv4Addr::LOCALHOST.to_bits(),
                prefix: 8,
            }],
            router,
        ));
        let wrong_ca_client = reqwest::Client::builder()
            .add_root_certificate(ca)
            .identity(identity)
            .resolve("o3k-control-plane", wrong_ca_address)
            .build()?;
        assert!(
            wrong_ca_client
                .post(format!(
                    "https://o3k-control-plane:{}/o3k/v1/bootstrap/join",
                    wrong_ca_address.port()
                ))
                .json(&join_body())
                .send()
                .await
                .is_err()
        );
        assert_eq!(workflow.joins.load(std::sync::atomic::Ordering::SeqCst), 1);
        wrong_ca_task.abort();
        let _ = wrong_ca_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn idle_post_handshake_connection_is_closed_by_http_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/o3k-compute-agent/tests/fixtures");
        let config = load(
            fixtures
                .join("server-chain.pem")
                .to_str()
                .ok_or("server cert path is not UTF-8")?,
            fixtures
                .join("server-key.pem")
                .to_str()
                .ok_or("server key path is not UTF-8")?,
            fixtures
                .join("ca.pem")
                .to_str()
                .ok_or("CA path is not UTF-8")?,
        )?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(serve_with_http_timeout(
            listener,
            Arc::new(config),
            vec![ManagementNet::V4 {
                base: std::net::Ipv4Addr::LOCALHOST.to_bits(),
                prefix: 8,
            }],
            axum::Router::new(),
            Duration::from_millis(50),
        ));
        let ca = CertificateDer::pem_slice_iter(&std::fs::read(fixtures.join("ca.pem"))?)
            .collect::<Result<Vec<_>, _>>()?;
        let mut roots = RootCertStore::empty();
        for certificate in ca {
            roots.add(certificate)?;
        }
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let stream = tokio::net::TcpStream::connect(address).await?;
        let server_name = rustls::pki_types::ServerName::try_from("o3k-control-plane")?;
        let mut stream = connector.connect(server_name, stream).await?;
        let mut byte = [0_u8; 1];
        let closed = timeout(
            Duration::from_millis(250),
            tokio::io::AsyncReadExt::read(&mut stream, &mut byte),
        )
        .await?;
        match closed {
            Ok(0) => {}
            Ok(_) => return Err("idle TLS client sent unexpected data".into()),
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
            Err(error) => return Err(error.into()),
        }
        task.abort();
        let _ = task.await;
        Ok(())
    }

    #[test]
    fn empty_allowlist_defaults_to_loopback_only() {
        let allowlist = parse_allowlist("").unwrap();
        assert_eq!(allowlist.len(), 1);
        assert!(allowlist[0].allows("127.0.0.1".parse().unwrap()));
        assert!(!allowlist[0].allows("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn configured_allowlist_uses_operator_network_policy() {
        let allowlist = parse_allowlist("10.20.0.0/16, fd00::5, 192.168.1.30").unwrap();
        assert_eq!(allowlist.len(), 3);
        assert!(
            allowlist
                .iter()
                .any(|net| net.allows("10.20.3.4".parse().unwrap()))
        );
        assert!(
            allowlist
                .iter()
                .any(|net| net.allows("fd00::5".parse().unwrap()))
        );
        assert!(
            allowlist
                .iter()
                .any(|net| net.allows("192.168.1.30".parse().unwrap()))
        );
        assert!(
            !allowlist
                .iter()
                .any(|net| net.allows("10.21.0.1".parse().unwrap()))
        );
        assert!(parse_allowlist("bogus").is_err());
    }
}
