//! ADR-0194 remote enrollment installer commands.
//!
//! Two bounded surfaces:
//!
//! - `enrollment-credential create|rotate|revoke` — local-only, root-only
//!   installer operations against the controller's authenticated local
//!   bootstrap channel. The minted per-attempt credential is written exactly
//!   once to an explicitly selected mode-0600 file; it is never placed in
//!   argv, the environment, logs, or images.
//! - `enroll-remote` — the target-side enrollment client: generates the key
//!   and CSR locally, runs authenticated `init`/`issue` over validated
//!   HTTPS, installs the returned certificate atomically, joins over
//!   installation-local mTLS, and erases the bootstrap credential after join.

use std::io::Write as _;
use std::path::Path;

/// Upper bound on response bodies accepted from the enrollment endpoints.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, serde::Deserialize)]
#[allow(dead_code)]
struct GrantResponse {
    grant_id: String,
    agent_id: String,
    agent_epoch: String,
    csr_sha256: String,
    grant_expires_at: String,
    state: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[allow(dead_code)]
struct CertificateResponse {
    grant_id: String,
    state: String,
    client_certificate_pem: String,
    client_certificate_sha256: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
struct JoinResponse {
    grant_id: String,
    state: String,
    #[serde(default)]
    provider_id: Option<String>,
    #[serde(default)]
    operation_id: Option<String>,
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))
}

fn require_root(operation: &str) -> Result<(), String> {
    let euid = rustix::process::geteuid().as_raw();
    if euid != 0 {
        return Err(format!(
            "{operation} is a local installation-owner operation and requires root"
        ));
    }
    Ok(())
}

fn api_base(explicit: Option<&str>) -> String {
    explicit
        .map(str::to_owned)
        .or_else(|| std::env::var("O3K_API_URL").ok())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:18080/o3k/v1".to_owned())
}

fn secret_from_env_or_file(env_var: &str) -> Result<String, String> {
    if let Some(value) = std::env::var(env_var).ok()
        && !value.trim().is_empty()
    {
        return Ok(value);
    }
    let path = std::env::var(format!("{env_var}_FILE"))
        .map_err(|_| format!("{env_var} (or {env_var}_FILE) is required"))?;
    let content = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read secret file at {path}: {e}"))?;
    let value = content.trim().to_owned();
    if value.is_empty() {
        return Err(format!("secret file at {path} is empty"));
    }
    Ok(value)
}

fn write_mode_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let parent = path
        .parent()
        .ok_or_else(|| "output path has no parent directory".to_owned())?;
    std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {parent:?}: {e}"))?;
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("credential"),
        uuid::Uuid::new_v4()
    ));
    let write_result = (|| -> Result<(), String> {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options
            .open(&tmp)
            .map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("cannot sync {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path)
            .map_err(|e| format!("cannot install {}: {e}", path.display()))?;
        Ok(())
    })();
    let _ = std::fs::remove_file(&tmp);
    write_result
}

/// Erase a bootstrap credential file after join, revocation, or expiry.
fn erase_credential_file(path: &Path) -> Result<(), String> {
    let Ok(mut bytes) = std::fs::read(path) else {
        return Ok(());
    };
    use zeroize::Zeroize as _;
    bytes.zeroize();
    let _ = std::fs::write(path, &bytes);
    std::fs::remove_file(path).map_err(|e| format!("cannot erase {}: {e}", path.display()))
}

fn bearer_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .build()
        .map_err(|e| format!("cannot build enrollment client: {e}"))
}

async fn post_json(
    client: &reqwest::Client,
    url: &str,
    bearer: Option<&str>,
    bootstrap_secret: Option<&str>,
    body: &serde_json::Value,
) -> Result<(reqwest::StatusCode, serde_json::Value), String> {
    let mut request = client.post(url).json(body);
    if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    if let Some(secret) = bootstrap_secret {
        request = request.header("x-o3k-bootstrap-secret", secret);
    }
    let response = request
        .send()
        .await
        .map_err(|e| format!("enrollment request failed: {e}"))?;
    let status = response.status();
    let bytes = response
        .bytes()
        .await
        .map_err(|e| format!("cannot read enrollment response: {e}"))?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err("enrollment response exceeds the bounded size".to_owned());
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| format!("enrollment endpoint returned a non-JSON body (status {status})"))?;
    Ok((status, value))
}

fn check_ok(
    status: reqwest::StatusCode,
    body: &serde_json::Value,
    what: &str,
) -> Result<(), String> {
    if status.is_success() {
        return Ok(());
    }
    let code = body
        .get("code")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    Err(format!("{what} rejected (status {status}, code {code})"))
}

pub fn credential_create(
    api_url: Option<&str>,
    agent_id: Option<&str>,
    agent_epoch: Option<&str>,
    csr_sha256: Option<&str>,
    ttl_seconds: Option<u64>,
    out: &Path,
) -> Result<(), String> {
    require_root("enrollment-credential create")?;
    let secret = secret_from_env_or_file("O3K_BOOTSTRAP_SECRET")?;
    let body = serde_json::json!({
        "agent_id": agent_id,
        "agent_epoch": agent_epoch,
        "csr_sha256": csr_sha256,
        "ttl_seconds": ttl_seconds,
    });
    let (status, value) = runtime()?.block_on(async {
        let client = bearer_client()?;
        post_json(
            &client,
            &format!("{}/bootstrap/credentials", api_base(api_url)),
            None,
            Some(&secret),
            &body,
        )
        .await
    })?;
    check_ok(status, &value, "credential creation")?;
    let credential = value
        .get("credential")
        .and_then(serde_json::Value::as_str)
        .ok_or("credential response is missing the credential")?;
    write_mode_0600(out, credential.as_bytes())?;
    serde_json::to_writer_pretty(
        std::io::stdout(),
        &serde_json::json!({
            "credential_id": value["credential_id"],
            "state": value["state"],
            "expires_at": value["expires_at"],
            "file": out,
        }),
    )
    .map_err(|e| format!("cannot print result: {e}"))?;
    Ok(())
}

pub fn credential_rotate(
    api_url: Option<&str>,
    agent_id: &str,
    agent_epoch: &str,
    csr_sha256: Option<&str>,
    ttl_seconds: Option<u64>,
    out: &Path,
) -> Result<(), String> {
    require_root("enrollment-credential rotate")?;
    let secret = secret_from_env_or_file("O3K_BOOTSTRAP_SECRET")?;
    let body = serde_json::json!({
        "agent_id": agent_id,
        "agent_epoch": agent_epoch,
        "csr_sha256": csr_sha256,
        "ttl_seconds": ttl_seconds,
    });
    let (status, value) = runtime()?.block_on(async {
        let client = bearer_client()?;
        post_json(
            &client,
            &format!("{}/bootstrap/credentials/rotate", api_base(api_url)),
            None,
            Some(&secret),
            &body,
        )
        .await
    })?;
    check_ok(status, &value, "credential rotation")?;
    let credential = value
        .get("credential")
        .and_then(serde_json::Value::as_str)
        .ok_or("rotation response is missing the credential")?;
    write_mode_0600(out, credential.as_bytes())?;
    serde_json::to_writer_pretty(
        std::io::stdout(),
        &serde_json::json!({
            "credential_id": value["credential_id"],
            "state": value["state"],
            "expires_at": value["expires_at"],
            "file": out,
        }),
    )
    .map_err(|e| format!("cannot print result: {e}"))?;
    Ok(())
}

pub fn credential_revoke(api_url: Option<&str>, credential_id: &str) -> Result<(), String> {
    require_root("enrollment-credential revoke")?;
    let secret = secret_from_env_or_file("O3K_BOOTSTRAP_SECRET")?;
    let body = serde_json::json!({ "credential_id": credential_id });
    let (status, value) = runtime()?.block_on(async {
        let client = bearer_client()?;
        post_json(
            &client,
            &format!("{}/bootstrap/credentials/revoke", api_base(api_url)),
            None,
            Some(&secret),
            &body,
        )
        .await
    })?;
    check_ok(status, &value, "credential revocation")?;
    serde_json::to_writer_pretty(std::io::stdout(), &value)
        .map_err(|e| format!("cannot print result: {e}"))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn enroll_remote(
    controller: &str,
    credential_file: &Path,
    agent_id: &str,
    agent_epoch: &str,
    out_dir: &Path,
    server_ca_file: Option<&Path>,
    vcpus: u64,
    memory_mb: u64,
    disk_gb: u64,
) -> Result<(), String> {
    let credential = std::fs::read_to_string(credential_file).map_err(|e| {
        format!(
            "cannot read credential file {}: {e}",
            credential_file.display()
        )
    })?;
    let credential = credential.trim().to_owned();
    if credential.is_empty() {
        return Err("credential file is empty".to_owned());
    }
    let base = controller.trim_end_matches('/');
    if !(base.starts_with("https://") || base.starts_with("http://")) {
        return Err("controller endpoint must be an http or https URL".to_owned());
    }
    let identity = o3k_compute_agent::types::EnrollmentIdentity::generate(agent_id, agent_epoch)
        .map_err(|e| format!("cannot generate enrollment identity: {e}"))?;
    let csr_pem = String::from_utf8(identity.csr_pem().to_vec())
        .map_err(|_| "generated CSR is not valid UTF-8".to_owned())?;

    let runtime = runtime()?;
    let (grant, certificate) = runtime.block_on(async {
        let client = enroll_client(server_ca_file)?;
        // Authenticated init: create or replay the tuple-bound grant.
        let (status, body) = post_json(
            &client,
            &format!("{base}/o3k/v1/bootstrap/init"),
            Some(&credential),
            None,
            &serde_json::json!({
                "agent_id": agent_id,
                "agent_epoch": agent_epoch,
                "csr_pem": csr_pem,
            }),
        )
        .await?;
        if !status.is_success() {
            return Err(format!(
                "init rejected (status {status}): {}",
                body["code"].as_str().unwrap_or("unknown")
            ));
        }
        let grant: GrantResponse =
            serde_json::from_value(body).map_err(|_| "malformed init response".to_owned())?;
        if grant.agent_id != agent_id || grant.agent_epoch != agent_epoch {
            return Err("init response identity does not match the request".to_owned());
        }
        // Authenticated issue: the same certificate is replayed on a lost
        // response; the private key never leaves this host.
        let (status, body) = post_json(
            &client,
            &format!("{base}/o3k/v1/bootstrap/issue"),
            Some(&credential),
            None,
            &serde_json::json!({ "grant_id": grant.grant_id }),
        )
        .await?;
        if !status.is_success() {
            return Err(format!(
                "issue rejected (status {status}): {}",
                body["code"].as_str().unwrap_or("unknown")
            ));
        }
        let certificate: CertificateResponse =
            serde_json::from_value(body).map_err(|_| "malformed issue response".to_owned())?;
        Ok::<(GrantResponse, CertificateResponse), String>((grant, certificate))
    })?;

    // Validate the issued chain before installing it: the response
    // fingerprint must equal the presented certificate's fingerprint; the
    // server additionally verifies the chain to the installation-local CA at
    // join before any provider mutation.
    let presented_fingerprint = o3k_compute_agent::certificate_fingerprint_sha256(
        certificate.client_certificate_pem.as_bytes(),
    )
    .map_err(|e| format!("issued certificate is malformed: {e:?}"))?;
    if presented_fingerprint != certificate.client_certificate_sha256 {
        return Err("issued certificate fingerprint does not match the response".to_owned());
    }

    // Atomic installation: private key mode-0600, certificate and CA public.
    identity
        .write_private_key(&out_dir.join("enrollment-key.pem"))
        .map_err(|e| format!("cannot install enrollment key: {e}"))?;
    write_public(
        &out_dir.join("enrollment-cert.pem"),
        certificate.client_certificate_pem.as_bytes(),
    )?;

    // mTLS join with the issued identity.
    let join = runtime.block_on(async {
        use zeroize::Zeroize as _;
        let mut identity_bytes = identity_bytes(out_dir)?;
        let client_identity = reqwest::Identity::from_pem(&identity_bytes)
            .map_err(|e| format!("cannot build mTLS identity: {e}"))?;
        identity_bytes.zeroize();
        let mut builder = reqwest::Client::builder().identity(client_identity);
        if let Some(ca) = server_ca_file {
            let ca_bytes = std::fs::read(ca)
                .map_err(|e| format!("cannot read server CA {}: {e}", ca.display()))?;
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_pem(&ca_bytes)
                    .map_err(|e| format!("invalid server CA: {e}"))?,
            );
        }
        let client = builder
            .build()
            .map_err(|e| format!("cannot build mTLS client: {e}"))?;
        let (status, body) = post_json(
            &client,
            &format!("{base}/o3k/v1/bootstrap/join"),
            None,
            None,
            &serde_json::json!({
                "grant_id": grant.grant_id,
                "agent_id": agent_id,
                "agent_epoch": agent_epoch,
                "csr_pem": csr_pem,
                "client_certificate_pem": certificate.client_certificate_pem,
                "capabilities": { "vcpus": vcpus, "memory_mb": memory_mb, "disk_gb": disk_gb },
            }),
        )
        .await?;
        let join: JoinResponse =
            serde_json::from_value(body).map_err(|_| "malformed join response".to_owned())?;
        Ok::<(reqwest::StatusCode, JoinResponse), String>((status, join))
    })?;

    match join.0 {
        status if status.is_success() => {
            erase_credential_file(credential_file)?;
            serde_json::to_writer_pretty(
                std::io::stdout(),
                &serde_json::json!({
                    "state": join.1.state,
                    "grant_id": join.1.grant_id,
                    "provider_id": join.1.provider_id,
                    "operation_id": join.1.operation_id,
                    "certificate_sha256": certificate.client_certificate_sha256,
                    "certificate_file": out_dir.join("enrollment-cert.pem"),
                }),
            )
            .map_err(|e| format!("cannot print result: {e}"))?;
            Ok(())
        }
        status if status == reqwest::StatusCode::ACCEPTED => {
            serde_json::to_writer_pretty(
                std::io::stdout(),
                &serde_json::json!({
                    "state": join.1.state,
                    "grant_id": join.1.grant_id,
                    "operation_id": join.1.operation_id,
                }),
            )
            .map_err(|e| format!("cannot print result: {e}"))?;
            Err(
                "join is pending or unknown; observe the operation by its durable identity"
                    .to_owned(),
            )
        }
        status => Err(format!("join rejected (status {status})")),
    }
}

fn enroll_client(server_ca_file: Option<&Path>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder();
    if let Some(ca) = server_ca_file {
        let ca_bytes = std::fs::read(ca)
            .map_err(|e| format!("cannot read server CA {}: {e}", ca.display()))?;
        builder = builder.add_root_certificate(
            reqwest::Certificate::from_pem(&ca_bytes)
                .map_err(|e| format!("invalid server CA: {e}"))?,
        );
    }
    builder
        .build()
        .map_err(|e| format!("cannot build enrollment client: {e}"))
}

fn identity_bytes(out_dir: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = std::fs::read(out_dir.join("enrollment-key.pem"))
        .map_err(|e| format!("cannot read installed key: {e}"))?;
    bytes.extend_from_slice(
        &std::fs::read(out_dir.join("enrollment-cert.pem"))
            .map_err(|e| format!("cannot read installed certificate: {e}"))?,
    );
    Ok(bytes)
}

fn write_public(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "output path has no parent directory".to_owned())?;
    std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {parent:?}: {e}"))?;
    std::fs::write(path, bytes).map_err(|e| format!("cannot install {}: {e}", path.display()))
}
