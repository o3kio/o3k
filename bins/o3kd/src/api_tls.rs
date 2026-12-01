use std::{net::SocketAddr, path::Path, sync::Arc};

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0} is required when O3K_API_TLS_LISTEN_ADDR is set")]
    Missing(&'static str),
    #[error("invalid TLS listen address: {0}")]
    Address(#[from] std::net::AddrParseError),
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

pub fn from_environment() -> Result<Option<(SocketAddr, Arc<ServerConfig>)>, Error> {
    let Some(address) = std::env::var_os("O3K_API_TLS_LISTEN_ADDR") else {
        return Ok(None);
    };
    let address = address.to_string_lossy().parse()?;
    let cert = required("O3K_API_TLS_SERVER_CERTIFICATE")?;
    let key = required("O3K_API_TLS_SERVER_PRIVATE_KEY")?;
    let ca = required("O3K_API_TLS_CLIENT_CA")?;
    Ok(Some((address, Arc::new(load(&cert, &key, &ca)?))))
}

fn required(name: &'static str) -> Result<String, Error> {
    std::env::var(name).map_err(|_| Error::Missing(name))
}

fn read(path: &str) -> Result<Vec<u8>, Error> {
    std::fs::read(Path::new(path)).map_err(|source| Error::Read {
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
    router: Router,
) -> Result<(), std::io::Error> {
    let acceptor = TlsAcceptor::from(config);
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let Ok(stream) = acceptor.accept(stream).await else {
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
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, extract::Extension, response::IntoResponse, routing::get};
    use reqwest::{Certificate, Identity};

    #[test]
    fn empty_certificate_material_is_rejected() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let cert = directory.path().join("cert.pem");
        let key = directory.path().join("key.pem");
        let ca = directory.path().join("ca.pem");
        std::fs::write(&cert, b"").expect("certificate fixture");
        std::fs::write(&key, b"").expect("key fixture");
        std::fs::write(&ca, b"").expect("CA fixture");
        assert!(matches!(
            load(
                cert.to_str().expect("cert path"),
                key.to_str().expect("key path"),
                ca.to_str().expect("CA path")
            ),
            Err(Error::Material(_))
        ));
    }

    #[tokio::test]
    async fn serve_requires_client_certificate_and_injects_fingerprint() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/o3k-compute-agent/tests/fixtures");
        let config = load(
            fixtures
                .join("server-chain.pem")
                .to_str()
                .expect("server cert"),
            fixtures
                .join("server-key.pem")
                .to_str()
                .expect("server key"),
            fixtures.join("ca.pem").to_str().expect("CA"),
        )
        .expect("fixture TLS configuration");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let router = Router::new().route(
            "/",
            get(
                |Extension(identity): Extension<o3k_native_api::VerifiedPeerIdentity>,
                 axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<
                    std::net::SocketAddr,
                >| async move {
                    format!("{}|{}", identity.certificate_fingerprint, peer.ip()).into_response()
                },
            ),
        );
        let task = tokio::spawn(serve(listener, Arc::new(config), router));
        let ca_bytes = std::fs::read(fixtures.join("ca.pem")).expect("CA");
        let ca = Certificate::from_pem(&ca_bytes).expect("CA certificate");
        let mut identity_bytes =
            std::fs::read(fixtures.join("agent-chain.pem")).expect("agent chain");
        identity_bytes.extend_from_slice(
            &std::fs::read(fixtures.join("agent-key-pkcs8.pem")).expect("agent key"),
        );
        let identity = Identity::from_pem(&identity_bytes).expect("agent identity");
        let client = reqwest::Client::builder()
            .add_root_certificate(ca)
            .identity(identity)
            .resolve("o3k-control-plane", address)
            .build()
            .expect("client");
        let response = client
            .get(format!("https://o3k-control-plane:{}/", address.port()))
            .send()
            .await
            .expect("authenticated request");
        assert!(response.status().is_success());
        let body = response.text().await.expect("fingerprint");
        assert!(body.ends_with("|127.0.0.1"));
        assert_eq!(body.split('|').next().expect("fingerprint").len(), 64);
        let unauthenticated = reqwest::Client::builder()
            .add_root_certificate(
                Certificate::from_pem(&std::fs::read(fixtures.join("ca.pem")).expect("CA"))
                    .expect("CA certificate"),
            )
            .resolve("o3k-control-plane", address)
            .build()
            .expect("client");
        assert!(
            unauthenticated
                .get(format!("https://o3k-control-plane:{}/", address.port()))
                .send()
                .await
                .is_err()
        );
        task.abort();
    }
}
