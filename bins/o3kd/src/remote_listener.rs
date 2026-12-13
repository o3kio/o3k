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
                    let Some(certificate) = stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|certificates| certificates.first())
                    else {
                        return;
                    };
                    let fingerprint = hex::encode(Sha256::digest(certificate.as_ref()));
                    let service = router.layer(axum::middleware::from_fn(
                        move |mut request: axum::extract::Request, next: axum::middleware::Next| {
                            let fingerprint = fingerprint.clone();
                            async move {
                                request
                                    .extensions_mut()
                                    .insert(o3k_native_api::VerifiedPeerIdentity {
                                        certificate_fingerprint: fingerprint,
                                    });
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
                    if let Err(error) = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await
                    {
                        tracing::debug!(
                            target: "o3kd::remote_listener",
                            peer = %peer_addr,
                            error = %error,
                            "remote enrollment connection ended"
                        );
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

    #[tokio::test]
    async fn serve_requires_client_certificate_and_never_serves_plaintext()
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
        let router = axum::Router::new().route(
            "/",
            axum::routing::get(
                |identity: axum::Extension<o3k_native_api::VerifiedPeerIdentity>| async move {
                    identity.0.certificate_fingerprint
                },
            ),
        );
        let task = tokio::spawn(serve(
            listener,
            std::sync::Arc::new(config),
            vec![ManagementNet::V4 {
                base: std::net::Ipv4Addr::LOCALHOST.to_bits(),
                prefix: 8,
            }],
            router,
        ));

        // An mTLS client is authenticated and sees its peer fingerprint.
        let ca = reqwest::Certificate::from_pem(&std::fs::read(fixtures.join("ca.pem"))?)?;
        let mut identity_bytes = std::fs::read(fixtures.join("agent-chain.pem"))?;
        identity_bytes.extend_from_slice(&std::fs::read(fixtures.join("agent-key-pkcs8.pem"))?);
        let client = reqwest::Client::builder()
            .add_root_certificate(ca.clone())
            .identity(reqwest::Identity::from_pem(&identity_bytes)?)
            .resolve("o3k-control-plane", address)
            .build()?;
        let response = client
            .get(format!("https://o3k-control-plane:{}/", address.port()))
            .send()
            .await?;
        assert!(response.status().is_success());
        let fingerprint = response.text().await?;
        assert_eq!(fingerprint.len(), 64);

        // A client without a certificate is rejected at the TLS layer.
        let unauthenticated = reqwest::Client::builder()
            .add_root_certificate(ca)
            .resolve("o3k-control-plane", address)
            .build()?;
        assert!(
            unauthenticated
                .get(format!("https://o3k-control-plane:{}/", address.port()))
                .send()
                .await
                .is_err()
        );

        // Plaintext HTTP is never answered: the port speaks TLS only, so an
        // HTTP request cannot complete (no plaintext fallback exists).
        let plaintext = reqwest::Client::builder().build()?;
        assert!(
            plaintext
                .get(format!("http://127.0.0.1:{}/", address.port()))
                .send()
                .await
                .is_err()
        );

        // A stalled TLS peer is closed with the listener task on shutdown;
        // connection tasks must not outlive daemon composition shutdown.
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
