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

fn issue_request_body(grant_id: &str, csr_pem: &str) -> serde_json::Value {
    serde_json::json!({ "grant_id": grant_id, "csr_pem": csr_pem })
}

fn validate_remote_controller(controller: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(controller)
        .map_err(|_| "controller endpoint must be a valid HTTPS URL".to_owned())?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !matches!(url.path(), "" | "/")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "controller endpoint must be a canonical HTTPS authority without credentials, path, query, or fragment"
                .to_owned(),
        );
    }
    Ok(url)
}

#[cfg(target_os = "linux")]
fn open_trusted_regular_file(path: &Path, max_bytes: u64) -> Result<std::fs::File, String> {
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|_| "cannot resolve enrollment input path".to_owned())?
            .join(path)
    };
    let fd = rustix::fs::openat2(
        rustix::fs::CWD,
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|_| "cannot securely open enrollment input file".to_owned())?;
    let file = std::fs::File::from(fd);
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect enrollment input file".to_owned())?;
    if !metadata.file_type().is_file() || metadata.len() > max_bytes {
        return Err("enrollment input must be a bounded regular file".to_owned());
    }
    Ok(file)
}

#[cfg(not(target_os = "linux"))]
fn open_trusted_regular_file(_path: &Path, _max_bytes: u64) -> Result<std::fs::File, String> {
    Err("remote enrollment requires no-follow path resolution support".to_owned())
}

#[cfg(target_os = "linux")]
fn read_owner_only_credential(path: &Path) -> Result<String, String> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let file = open_trusted_regular_file(path, 4096)?;
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect enrollment credential file".to_owned())?;
    if !metadata.file_type().is_file()
        || metadata.mode() & 0o077 != 0
        || metadata.mode() & 0o7000 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.len() > 4096
    {
        return Err(
            "enrollment credential file must be a bounded regular owner-only file".to_owned(),
        );
    }
    let mut credential = String::new();
    file.take(4097)
        .read_to_string(&mut credential)
        .map_err(|_| "cannot read enrollment credential file".to_owned())?;
    if credential.len() > 4096 {
        return Err("enrollment credential file exceeds the supported size".to_owned());
    }
    let credential = credential.trim().to_owned();
    if credential.is_empty() {
        return Err("enrollment credential file is empty".to_owned());
    }
    Ok(credential)
}

#[cfg(not(target_os = "linux"))]
fn read_owner_only_credential(_path: &Path) -> Result<String, String> {
    Err("remote enrollment requires owner-only credential file support".to_owned())
}

fn validate_ca(path: &Path) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "linux")]
    {
        use std::io::Read as _;
        use std::os::unix::fs::MetadataExt;
        const MAX_CA_BYTES: u64 = 1024 * 1024;
        let file = open_trusted_regular_file(path, MAX_CA_BYTES)?;
        let metadata = file
            .metadata()
            .map_err(|_| "cannot inspect controller CA".to_owned())?;
        if metadata.uid() != 0 || metadata.mode() & 0o7222 != 0 {
            return Err("controller CA must be a root-owned non-writable regular file".to_owned());
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_CA_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read controller CA".to_owned())?;
        if bytes.len() as u64 > MAX_CA_BYTES {
            return Err("controller CA exceeds the size limit".to_owned());
        }
        reqwest::Certificate::from_pem(&bytes)
            .map_err(|_| "invalid controller CA PEM".to_owned())?;
        Ok(bytes)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("remote enrollment requires protected controller CA support".to_owned())
    }
}

#[cfg(target_os = "linux")]
fn validate_output_directory(path: &Path) -> Result<std::path::PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|_| "enrollment output directory must already exist".to_owned())?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o022 != 0
    {
        return Err(
            "enrollment output directory must be caller-owned and not group/world writable"
                .to_owned(),
        );
    }
    let canonical = std::fs::canonicalize(path)
        .map_err(|_| "cannot resolve enrollment output directory".to_owned())?;
    let mut current = Some(canonical.as_path());
    while let Some(directory) = current {
        let metadata = std::fs::metadata(directory)
            .map_err(|_| "cannot inspect enrollment output path".to_owned())?;
        let mode = metadata.mode();
        if !metadata.is_dir()
            || (metadata.uid() != 0 && metadata.uid() != rustix::process::geteuid().as_raw())
            || (mode & 0o022 != 0 && mode & 0o1000 == 0)
        {
            return Err("enrollment output path has an untrusted parent directory".to_owned());
        }
        current = directory.parent();
    }
    Ok(canonical)
}

#[cfg(target_os = "linux")]
fn prepare_enrollment_request(
    agent_id: &str,
    agent_epoch: &str,
    out_dir: &Path,
) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;

    let key_path = out_dir.join("enrollment-key.pem");
    let csr_path = out_dir.join("enrollment-request.pem");
    let key_exists = std::fs::symlink_metadata(&key_path).is_ok();
    let csr_exists = std::fs::symlink_metadata(&csr_path).is_ok();
    match (key_exists, csr_exists) {
        (true, true) => {
            let key = open_trusted_regular_file(&key_path, 64 * 1024)?;
            let key_metadata = key
                .metadata()
                .map_err(|_| "cannot inspect pending enrollment key".to_owned())?;
            if key_metadata.uid() != rustix::process::geteuid().as_raw()
                || key_metadata.mode() & 0o7077 != 0
            {
                return Err("pending enrollment key is not owner-only".to_owned());
            }
            let csr = open_trusted_regular_file(&csr_path, 128 * 1024)?;
            let csr_metadata = csr
                .metadata()
                .map_err(|_| "cannot inspect pending enrollment request".to_owned())?;
            if csr_metadata.uid() != rustix::process::geteuid().as_raw()
                || csr_metadata.mode() & 0o022 != 0
            {
                return Err("pending enrollment request has unsafe ownership or mode".to_owned());
            }
            let mut request = Vec::with_capacity(csr_metadata.len() as usize);
            use std::io::Read as _;
            csr.take(128 * 1024 + 1)
                .read_to_end(&mut request)
                .map_err(|_| "cannot read pending enrollment request".to_owned())?;
            if request.len() > 128 * 1024 {
                return Err("pending enrollment request exceeds the size limit".to_owned());
            }
            let request = String::from_utf8(request)
                .map_err(|_| "pending enrollment request is not valid UTF-8".to_owned())?;
            let expected_agent_uri = format!("urn:o3k:compute:agent:{agent_id}");
            let expected_epoch_uri = format!("urn:o3k:compute:epoch:{agent_epoch}");
            o3k_compute_agent::validate_csr_uri_sans(
                request.as_bytes(),
                &expected_agent_uri,
                &expected_epoch_uri,
            )
            .map_err(|_| {
                "pending enrollment request does not match the requested identity".to_owned()
            })?;
            Ok(request)
        }
        (false, false) => {
            let identity =
                o3k_compute_agent::types::EnrollmentIdentity::generate(agent_id, agent_epoch)
                    .map_err(|e| format!("cannot generate enrollment identity: {e}"))?;
            let csr = String::from_utf8(identity.csr_pem().to_vec())
                .map_err(|_| "generated CSR is not valid UTF-8".to_owned())?;
            identity
                .write_private_key(&key_path)
                .map_err(|e| format!("cannot persist enrollment key: {e}"))?;
            write_public(&csr_path, csr.as_bytes())?;
            Ok(csr)
        }
        _ => Err(
            "pending enrollment key and request must either both exist or both be absent"
                .to_owned(),
        ),
    }
}

#[cfg(not(target_os = "linux"))]
fn prepare_enrollment_request(
    _agent_id: &str,
    _agent_epoch: &str,
    _out_dir: &Path,
) -> Result<String, String> {
    Err("remote enrollment requires protected directory support".to_owned())
}

#[cfg(not(target_os = "linux"))]
fn validate_output_directory(_path: &Path) -> Result<std::path::PathBuf, String> {
    Err("remote enrollment requires protected directory support".to_owned())
}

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
    server_ca_file: &Path,
    vcpus: u64,
    memory_mb: u64,
    disk_gb: u64,
) -> Result<(), String> {
    let controller_url = validate_remote_controller(controller)?;
    let ca_bytes = validate_ca(server_ca_file)?;
    let credential = read_owner_only_credential(credential_file)?;
    let out_dir = validate_output_directory(out_dir)?;
    let base = controller_url.as_str().trim_end_matches('/').to_owned();
    let csr_pem = prepare_enrollment_request(agent_id, agent_epoch, &out_dir)?;

    let runtime = runtime()?;
    let (grant, certificate) = runtime.block_on(async {
        let client = enroll_client(&ca_bytes)?;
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
        // The issue request remains bound to the exact CSR accepted by init;
        // the private key never leaves this host.
        let (status, body) = post_json(
            &client,
            &format!("{base}/o3k/v1/bootstrap/issue"),
            Some(&credential),
            None,
            &issue_request_body(&grant.grant_id, &csr_pem),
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

    // The pending private key and CSR were durably persisted before init.
    // Certificate publication is no-replace and idempotent for exact replay.
    if let Err(error) = write_public(
        &out_dir.join("enrollment-cert.pem"),
        certificate.client_certificate_pem.as_bytes(),
    ) {
        let _ = std::fs::remove_file(out_dir.join("enrollment-key.pem"));
        return Err(error);
    }

    // mTLS join with the issued identity.
    let join = runtime.block_on(async {
        use zeroize::Zeroize as _;
        let mut identity_bytes = identity_bytes(&out_dir)?;
        let client_identity = reqwest::Identity::from_pem(&identity_bytes)
            .map_err(|e| format!("cannot build mTLS identity: {e}"))?;
        identity_bytes.zeroize();
        let server_certificate = reqwest::Certificate::from_pem(&ca_bytes)
            .map_err(|_| "invalid server CA".to_owned())?;
        let builder = reqwest::Client::builder()
            .identity(client_identity)
            .tls_certs_only([server_certificate])
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none());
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

fn enroll_client(server_ca: &[u8]) -> Result<reqwest::Client, String> {
    let certificate =
        reqwest::Certificate::from_pem(server_ca).map_err(|_| "invalid server CA".to_owned())?;
    reqwest::Client::builder()
        .tls_certs_only([certificate])
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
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
    let parent = std::fs::canonicalize(parent)
        .map_err(|_| "cannot resolve enrollment output directory".to_owned())?;
    let name = path
        .file_name()
        .ok_or_else(|| "output path has no file name".to_owned())?;
    #[cfg(target_os = "linux")]
    {
        write_public_at(&parent, name, bytes)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let destination = parent.join(name);
        let temporary = parent.join(format!(".enrollment-cert-{}.tmp", uuid::Uuid::new_v4()));
        #[cfg(unix)]
        let options = {
            use std::os::unix::fs::OpenOptionsExt;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true).mode(0o644);
            options
        };
        #[cfg(not(unix))]
        let options = {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            options
        };
        let result = (|| {
            let mut file = options
                .open(&temporary)
                .map_err(|_| "cannot stage enrollment certificate".to_owned())?;
            file.write_all(bytes)
                .map_err(|_| "cannot write enrollment certificate".to_owned())?;
            file.sync_all()
                .map_err(|_| "cannot persist enrollment certificate".to_owned())?;
            std::fs::hard_link(&temporary, &destination).map_err(|_| {
                "cannot publish enrollment certificate without replacement".to_owned()
            })?;
            std::fs::remove_file(&temporary)
                .map_err(|_| "cannot remove enrollment certificate staging file".to_owned())?;
            std::fs::File::open(&parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| "cannot persist enrollment output directory".to_owned())?;
            Ok(())
        })();
        let _ = std::fs::remove_file(&temporary);
        result
    }
}

#[cfg(target_os = "linux")]
fn write_public_at(parent: &Path, name: &std::ffi::OsStr, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::MetadataExt;

    let directory_fd = rustix::fs::openat2(
        rustix::fs::CWD,
        parent,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|_| "cannot securely open enrollment output directory".to_owned())?;
    let directory = std::fs::File::from(directory_fd);
    let metadata = directory
        .metadata()
        .map_err(|_| "cannot inspect enrollment output directory".to_owned())?;
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o022 != 0 {
        return Err("enrollment output directory changed after validation".to_owned());
    }
    if existing_public_matches(&directory, name, bytes)? {
        return Ok(());
    }

    let temporary = format!(".enrollment-cert-{}.tmp", uuid::Uuid::new_v4());
    let staged = rustix::fs::openat(
        &directory,
        temporary.as_str(),
        rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::EXCL
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::from_bits_truncate(0o644),
    )
    .map_err(|_| "cannot stage enrollment certificate".to_owned())?;
    let mut staged = std::fs::File::from(staged);
    let result = (|| {
        staged
            .write_all(bytes)
            .map_err(|_| "cannot write enrollment certificate".to_owned())?;
        staged
            .sync_all()
            .map_err(|_| "cannot persist enrollment certificate".to_owned())?;
        if let Err(error) = rustix::fs::linkat(
            &directory,
            temporary.as_str(),
            &directory,
            name,
            rustix::fs::AtFlags::empty(),
        ) && !existing_public_matches(&directory, name, bytes)?
        {
            return Err(format!(
                "cannot publish enrollment certificate without replacement ({error})"
            ));
        }
        rustix::fs::unlinkat(&directory, temporary.as_str(), rustix::fs::AtFlags::empty())
            .map_err(|_| "cannot remove enrollment certificate staging file".to_owned())?;
        directory
            .sync_all()
            .map_err(|_| "cannot persist enrollment output directory".to_owned())?;
        Ok(())
    })();
    let _ = rustix::fs::unlinkat(&directory, temporary.as_str(), rustix::fs::AtFlags::empty());
    result
}

#[cfg(target_os = "linux")]
fn existing_public_matches(
    directory: &std::fs::File,
    name: &std::ffi::OsStr,
    expected: &[u8],
) -> Result<bool, String> {
    use std::io::Read as _;
    let fd = match rustix::fs::openat(
        directory,
        name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(_) => return Err("cannot safely inspect existing enrollment output".to_owned()),
    };
    let file = std::fs::File::from(fd);
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect existing enrollment output".to_owned())?;
    if !metadata.file_type().is_file() || metadata.len() as usize != expected.len() {
        return Err("existing enrollment output differs from the replay".to_owned());
    }
    let mut existing = Vec::with_capacity(expected.len());
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut existing)
        .map_err(|_| "cannot read existing enrollment output".to_owned())?;
    if existing == expected {
        Ok(true)
    } else {
        Err("existing enrollment output differs from the replay".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_client_builds_in_a_fresh_process() -> Result<(), Box<dyn std::error::Error>> {
        const CHILD: &str = "O3K_TEST_ENROLLMENT_CLIENT_PROVIDER_CHILD";
        const RESULT: &str = "O3K_TEST_ENROLLMENT_CLIENT_PROVIDER_RESULT";

        if std::env::var_os(CHILD).is_some() {
            let client = enroll_client(include_bytes!(
                "../../../crates/o3k-compute-agent/tests/fixtures/ca.pem"
            ))?;
            drop(client);
            std::fs::write(
                std::env::var_os(RESULT).ok_or("missing result path")?,
                b"ok",
            )?;
            return Ok(());
        }

        let directory = tempfile::tempdir()?;
        let result = directory.path().join("provider-selected");
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "remote_enrollment_cli::tests::enrollment_client_builds_in_a_fresh_process",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(RESULT, &result)
            .output()?;
        assert!(
            output.status.success(),
            "fresh-process enrollment client construction failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(result)?, b"ok");
        Ok(())
    }

    #[test]
    fn issue_request_replays_the_original_csr() {
        let body = issue_request_body("grant-1", "exact csr bytes");
        assert_eq!(body["grant_id"], "grant-1");
        assert_eq!(body["csr_pem"], "exact csr bytes");
    }

    #[test]
    fn remote_enrollment_requires_https() {
        assert!(validate_remote_controller("https://controller.example:9443").is_ok());
        assert!(validate_remote_controller("http://controller.example:9443").is_err());
        assert!(validate_remote_controller("https://").is_err());
        assert!(validate_remote_controller("https://user@controller.example:9443").is_err());
        assert!(validate_remote_controller("https://controller.example:9443/prefix").is_err());
        assert!(
            validate_remote_controller("https://controller.example:9443/?token=secret")
                .is_err_and(|error| !error.contains("secret"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn enrollment_credential_must_be_owner_only_and_not_a_symlink()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let credential = directory.path().join("credential");
        std::fs::write(&credential, "secret\n")?;
        std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o600))?;
        assert!(matches!(
            read_owner_only_credential(&credential),
            Ok(ref value) if value == "secret"
        ));

        std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o640))?;
        assert!(read_owner_only_credential(&credential).is_err());

        std::fs::write(&credential, "s".repeat(4097))?;
        std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o600))?;
        assert!(read_owner_only_credential(&credential).is_err());

        let link = directory.path().join("credential-link");
        symlink(&credential, &link)?;
        assert!(read_owner_only_credential(&link).is_err());
        Ok(())
    }

    #[test]
    fn public_output_is_published_without_replacement() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let path = directory.path().join("certificate.pem");
        write_public(&path, b"first")?;
        assert_eq!(std::fs::read(&path)?, b"first");
        write_public(&path, b"first")?;
        assert!(write_public(&path, b"replacement").is_err());
        assert_eq!(std::fs::read(&path)?, b"first");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_enrollment_reuses_the_durable_key_and_exact_csr()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let first = prepare_enrollment_request("compute-a", "epoch-1", directory.path())?;
        let key_before = std::fs::read(directory.path().join("enrollment-key.pem"))?;
        let second = prepare_enrollment_request("compute-a", "epoch-1", directory.path())?;
        let key_after = std::fs::read(directory.path().join("enrollment-key.pem"))?;
        assert_eq!(first, second);
        assert_eq!(key_before, key_after);
        assert!(prepare_enrollment_request("compute-b", "epoch-1", directory.path()).is_err());
        assert!(prepare_enrollment_request("compute-a", "epoch-2", directory.path()).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn incomplete_pending_enrollment_is_rejected_without_network_access()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let _ = prepare_enrollment_request("compute-a", "epoch-1", directory.path())?;
        std::fs::remove_file(directory.path().join("enrollment-request.pem"))?;
        assert!(prepare_enrollment_request("compute-a", "epoch-1", directory.path()).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn output_directory_rejects_symlinks_and_group_writable_directories()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let real = directory.path().join("real");
        std::fs::create_dir(&real)?;
        let link = directory.path().join("link");
        symlink(&real, &link)?;
        assert!(validate_output_directory(&link).is_err());
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o770))?;
        assert!(validate_output_directory(&real).is_err());
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700))?;
        assert_eq!(validate_output_directory(&real)?, real.canonicalize()?);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ca_file_must_be_root_owned_non_writable_pem() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let ca = directory.path().join("controller-ca.pem");
        std::fs::write(
            &ca,
            include_bytes!("../../../crates/o3k-compute-agent/tests/fixtures/ca.pem"),
        )?;
        std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o644))?;
        // A syntactically valid PEM is still rejected when it is not installed
        // as a root-owned trust file.
        assert!(validate_ca(&ca).is_err());
        std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o666))?;
        assert!(validate_ca(&ca).is_err());
        let link = directory.path().join("ca-link.pem");
        symlink(&ca, &link)?;
        assert!(validate_ca(&link).is_err());
        Ok(())
    }
}
