use o3k_compute_agent::validate_csr_uri_sans;
use openssl::{
    asn1::Asn1Time,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{X509, X509Extension, X509NameBuilder, X509Req},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};

const MAX: usize = 1024 * 1024;

/// Root-owned transactional attempt journal. The issuer persists intent before
/// touching the CA key and persists the public result before returning it.
/// The journal contains no bearer token or private key material.
#[derive(Debug, Serialize, Deserialize)]
struct JournalEntry {
    attempt_id: String,
    grant_id: String,
    agent_id: String,
    agent_epoch: String,
    csr_sha256: String,
    ca_fingerprint_sha256: String,
    #[serde(default)]
    signing_key_id_sha256: Option<String>,
    certificate_serial: Option<String>,
    status: String,
    result: Option<Response>,
    #[serde(default)]
    installation_id: Option<String>,
    #[serde(default)]
    site_id: Option<String>,
    #[serde(default)]
    certificate_expires_at_unix_ms: Option<u64>,
    #[serde(default)]
    audit_metadata: Option<String>,
}
static JOURNAL_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
struct ProcessLock {
    _file: std::fs::File,
}
fn process_lock(path: &Path) -> Result<ProcessLock, String> {
    let lock = path.with_extension("lock");
    validate_journal_parent(path)?;
    let fd = rustix::fs::open(
        &lock,
        rustix::fs::OFlags::RDWR
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::from_raw_mode(0o600),
    )
    .map_err(|_| "issuer journal lock unavailable")?;
    let file = std::fs::File::from(fd);
    validate_journal_parent(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file
            .metadata()
            .map_err(|_| "issuer journal lock unavailable")?;
        if metadata.uid() != expected_owner_uid() || metadata.mode() & 0o077 != 0 {
            return Err("issuer journal lock ownership unsafe".into());
        }
    }
    for _ in 0..100 {
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(_) => return Ok(ProcessLock { _file: file }),
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
        }
    }
    Err("issuer journal lock timeout".into())
}

fn validate_journal_parent(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("issuer journal path is unsafe".into());
    }
    let parent = path.parent().ok_or("issuer journal unavailable")?;
    let mut current = PathBuf::from("/");
    for component in parent.components().skip(1) {
        current.push(component);
        let metadata =
            std::fs::symlink_metadata(&current).map_err(|_| "issuer journal unavailable")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = metadata.mode();
            let is_final = current == parent;
            let sticky_intermediate = !is_final && mode & 0o1000 != 0;
            let expected_uid = if is_final { expected_owner_uid() } else { 0 };
            if !metadata.file_type().is_dir()
                || metadata.uid() != expected_uid
                || (mode & 0o022 != 0 && !sticky_intermediate)
                || (is_final && mode & 0o077 != 0)
            {
                return Err("issuer journal ownership unsafe".into());
            }
        }
    }
    Ok(())
}

fn journal_path() -> PathBuf {
    std::env::var_os("O3K_ENROLLMENT_JOURNAL")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            #[cfg(test)]
            {
                static TEST_JOURNAL: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
                TEST_JOURNAL
                    .get_or_init(|| {
                        let nonce = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_nanos())
                            .unwrap_or_default();
                        let dir = PathBuf::from(format!(
                            "/tmp/o3k-enrollment-issuer-{}-{nonce}",
                            std::process::id()
                        ));
                        let _ = std::fs::create_dir_all(&dir);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let _ = std::fs::set_permissions(
                                &dir,
                                std::fs::Permissions::from_mode(0o700),
                            );
                        }
                        dir.join("journal.sqlite")
                    })
                    .clone()
            }
            #[cfg(not(test))]
            {
                PathBuf::from("/var/lib/o3k-enrollment-issuer/journal.sqlite")
            }
        })
}

fn attempt_id(grant_id: &str, csr_sha256: &str) -> String {
    hex::encode(Sha256::digest(
        format!("{grant_id}\0{csr_sha256}").as_bytes(),
    ))
}

fn configured_identity(installation: bool, _fallback: &str) -> Result<String, String> {
    #[cfg(test)]
    {
        let _ = installation;
        Ok(_fallback.to_owned())
    }
    #[cfg(all(not(test), target_os = "linux"))]
    {
        let data_dir = std::env::var_os("O3K_DATA_DIR")
            .map(PathBuf::from)
            .ok_or("issuer installation data root unavailable")?;
        let identities = o3k_store::remote_enrollment_identity(&data_dir)
            .map_err(|_| "issuer installation identity unavailable")?;
        Ok(if installation {
            identities.0
        } else {
            identities.1
        })
    }
    #[cfg(all(not(test), not(target_os = "linux")))]
    {
        let _ = installation;
        Err("issuer installation identity requires Linux support".to_owned())
    }
}

fn validate_journal_path(path: &Path) -> Result<(), String> {
    #[cfg(test)]
    {
        let _ = path;
        Ok(())
    }
    #[cfg(not(test))]
    {
        validate_journal_parent(path)?;
        let anchor = path.with_extension("identity");
        if !path.exists() {
            return Err("issuer journal identity unavailable".into());
        }
        let _identity = journal_identity(path)?;
        let state =
            std::fs::read_to_string(&anchor).map_err(|_| "issuer journal identity unavailable")?;
        if !state.lines().any(|line| line == "state=ready") {
            return Err("issuer journal identity unavailable".into());
        }
        let mut protected_files = vec![path.to_path_buf(), path.with_extension("lock")];
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = path.as_os_str().to_os_string();
            sidecar.push(suffix);
            protected_files.push(PathBuf::from(sidecar));
        }
        for (index, protected_path) in protected_files.drain(..).enumerate() {
            // SQLite may transiently unlink a sidecar while another connection
            // is committing.  The journal and lock remain strictly single-link;
            // only sidecars may be observed with zero links during that window.
            validate_protected_file_with_links(&protected_path, 0, index >= 2)
                .map_err(|e| format!("{e}:{}", protected_path.display()))?;
        }
        Ok(())
    }
}

fn validate_protected_file(path: &Path, expected_uid: u32) -> Result<(), String> {
    validate_protected_file_with_links(path, expected_uid, false)
}

fn validate_protected_file_with_links(
    path: &Path,
    expected_uid: u32,
    allow_unlinked: bool,
) -> Result<(), String> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("issuer journal metadata unavailable".into()),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !metadata.file_type().is_file()
            || metadata.uid() != expected_uid
            || metadata.mode() & 0o077 != 0
            || !valid_journal_link_count(metadata.nlink(), allow_unlinked)
        {
            return Err("issuer journal ownership unsafe".into());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn valid_journal_link_count(nlink: u64, allow_unlinked: bool) -> bool {
    nlink == 1 || (allow_unlinked && nlink == 0)
}

fn validate_existing_journal_files(path: &Path) -> Result<(), String> {
    validate_protected_file(path, expected_owner_uid())?;
    let lock_path = path.with_extension("lock");
    validate_protected_file(&lock_path, expected_owner_uid())?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        validate_protected_file_with_links(&PathBuf::from(&sidecar), expected_owner_uid(), true)?;
    }
    Ok(())
}

fn journal_identity(
    path: &Path,
) -> Result<o3k_store::enrollment_issuer_journal::JournalIdentity, String> {
    validate_journal_parent(path)?;
    let anchor = path.with_extension("identity");
    validate_protected_file(&anchor, expected_owner_uid())?;
    let text =
        std::fs::read_to_string(anchor).map_err(|_| "issuer journal identity unavailable")?;
    let expected_installation = configured_identity(true, "test-installation")?;
    let expected_site = configured_identity(false, "test-site")?;
    let lines: Vec<_> = text.lines().collect();
    if lines.len() != 5
        || lines[0] != "schema=1"
        || !matches!(lines[1], "state=initializing" | "state=ready")
        || lines[2] != format!("installation={expected_installation}")
        || lines[3] != format!("site={expected_site}")
    {
        return Err("issuer journal identity mismatch".into());
    }
    let uuid = text
        .lines()
        .find_map(|line| line.strip_prefix("journal_uuid="))
        .ok_or("issuer journal identity unavailable")?;
    if uuid.len() != 32 || !uuid.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("issuer journal identity unavailable".into());
    }
    Ok(o3k_store::enrollment_issuer_journal::JournalIdentity {
        installation_id: expected_installation,
        site_id: expected_site,
        journal_uuid: uuid.to_owned(),
    })
}

fn initialize_journal_for_issue(path: &Path) -> Result<(), String> {
    validate_journal_parent(path)?;
    let parent = path.parent().ok_or("issuer journal unavailable")?;
    let anchor = path.with_extension("identity");
    // The store adapter creates SQLite files using the host umask. Test
    // journals live in runner-owned temporary directories, so normalize
    // those files before applying the production ownership assertions below.
    // Production never takes this branch: its root-owned files must already
    // satisfy the strict checks and are rejected otherwise.
    #[cfg(all(unix, test))]
    harden_journal_database(path)?;
    let existing_anchor = match std::fs::symlink_metadata(&anchor) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return Err("issuer journal identity unavailable".into()),
    };
    if existing_anchor {
        validate_protected_file(&anchor, expected_owner_uid())?;
    }
    let database_present = match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return Err("issuer journal unavailable".into()),
    };
    if database_present {
        validate_existing_journal_files(path)?;
    }
    let state_text = if existing_anchor {
        Some(std::fs::read_to_string(&anchor).map_err(|_| "issuer journal identity unavailable")?)
    } else {
        None
    };
    if database_present && state_text.is_none() {
        return Err("issuer journal identity unavailable".into());
    }
    if let Some(text) = &state_text {
        let identity = journal_identity(path)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "issuer journal unavailable")?;
        match (
            text.contains("state=ready\n"),
            text.contains("state=initializing\n"),
        ) {
            (true, false) if database_present => {
                runtime
                    .block_on(o3k_store::enrollment_issuer_journal::read(
                        path, "", &identity,
                    ))
                    .map_err(str::to_owned)?;
                return Ok(());
            }
            (false, true) => {
                runtime
                    .block_on(o3k_store::enrollment_issuer_journal::initialize(
                        path, &identity,
                    ))
                    .map_err(str::to_owned)?;
                harden_journal_database(path)?;
                return publish_ready_anchor(&anchor, text, path);
            }
            _ => return Err("issuer journal identity unavailable".into()),
        }
    }
    if database_present {
        return Err("issuer journal identity unavailable".into());
    }
    let mut bytes = [0u8; 16];
    openssl::rand::rand_bytes(&mut bytes).map_err(|_| "issuer journal identity unavailable")?;
    let installation = configured_identity(true, "test-installation")?;
    let site = configured_identity(false, "test-site")?;
    let text = format!(
        "schema=1\nstate=initializing\ninstallation={installation}\nsite={site}\njournal_uuid={}\n",
        hex::encode(bytes)
    );
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&anchor)
        .map_err(|_| "issuer journal identity unavailable")?;
    file.write_all(text.as_bytes())
        .map_err(|_| "issuer journal identity unavailable")?;
    file.sync_all()
        .map_err(|_| "issuer journal identity unavailable")?;
    std::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "issuer journal identity unavailable")?;
    let identity = journal_identity(path)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "issuer journal unavailable")?;
    runtime
        .block_on(o3k_store::enrollment_issuer_journal::initialize(
            path, &identity,
        ))
        .map_err(str::to_owned)?;
    harden_journal_database(path)?;
    publish_ready_anchor(&anchor, &text, path)
}

#[cfg(unix)]
fn harden_opened_journal_file(file: &std::fs::File, allow_unlinked: bool) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = file.metadata().map_err(|_| "issuer journal unavailable")?;
    let valid_link_count = metadata.nlink() == 1 || (allow_unlinked && metadata.nlink() == 0);
    if !metadata.file_type().is_file()
        || !valid_link_count
        || metadata.uid() != expected_owner_uid()
    {
        return Err("issuer journal ownership unsafe".into());
    }
    // SQLite can unlink transient sidecars while an open descriptor still
    // refers to them. Keep those non-authoritative inodes private; only the
    // main database requires a stable link.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|_| "issuer journal unavailable".into())
}

#[cfg(unix)]
fn harden_journal_database(path: &Path) -> Result<(), String> {
    let candidates = std::iter::once((path.to_path_buf(), false)).chain(
        ["-wal", "-shm", "-journal"].into_iter().map(|suffix| {
            let mut value = path.as_os_str().to_os_string();
            value.push(suffix);
            (PathBuf::from(value), true)
        }),
    );
    for (candidate, allow_unlinked) in candidates {
        let fd = match rustix::fs::open(
            &candidate,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(error) if error == rustix::io::Errno::NOENT => continue,
            Err(_) => return Err("issuer journal unavailable".into()),
        };
        let file = std::fs::File::from(fd);
        harden_opened_journal_file(&file, allow_unlinked)?;
    }
    Ok(())
}

fn publish_ready_anchor(anchor: &Path, text: &str, journal: &Path) -> Result<(), String> {
    let ready = text.replace("state=initializing", "state=ready");
    let mut nonce = [0u8; 8];
    openssl::rand::rand_bytes(&mut nonce).map_err(|_| "issuer journal identity unavailable")?;
    let tmp_name = format!(
        ".{}.ready-{}",
        anchor
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .ok_or("issuer journal identity unavailable")?,
        hex::encode(nonce)
    );
    let tmp = anchor.with_file_name(tmp_name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut tmp_file = options
        .open(&tmp)
        .map_err(|_| "issuer journal identity unavailable")?;
    tmp_file
        .write_all(ready.as_bytes())
        .map_err(|_| "issuer journal identity unavailable")?;
    tmp_file
        .sync_all()
        .map_err(|_| "issuer journal identity unavailable")?;
    std::fs::rename(tmp, anchor).map_err(|_| "issuer journal identity unavailable")?;
    if let Some(parent) = journal.parent() {
        std::fs::File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|_| "issuer journal identity unavailable")?;
    }
    Ok(())
}

fn journal_read(path: &Path, id: &str) -> Result<Option<JournalEntry>, String> {
    validate_journal_path(path)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "issuer journal unavailable")?;
    let json = runtime
        .block_on(o3k_store::enrollment_issuer_journal::read(
            path,
            id,
            &journal_identity(path)?,
        ))
        .map_err(str::to_owned)?;
    validate_journal_path(path)?;
    json.map(|json| serde_json::from_str(&json).map_err(|_| "issuer journal corrupt".into()))
        .transpose()
}

fn journal_has_serial(path: &Path, serial: &str) -> Result<bool, String> {
    validate_journal_path(path)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "issuer journal unavailable")?;
    let identity = journal_identity(path)?;
    let has_serial = runtime
        .block_on(o3k_store::enrollment_issuer_journal::has_serial(
            path, serial, &identity,
        ))
        .map_err(str::to_owned)?;
    validate_journal_path(path)?;
    Ok(has_serial)
}

fn journal_append(path: &Path, entry: &JournalEntry) -> Result<(), String> {
    validate_journal_path(path)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "issuer journal unavailable")?;
    let identity = journal_identity(path)?;
    let json = serde_json::to_string(entry).map_err(|_| "issuer journal encode")?;
    runtime
        .block_on(o3k_store::enrollment_issuer_journal::append(
            path,
            &entry.attempt_id,
            entry.certificate_serial.as_deref(),
            &entry.status,
            &json,
            &identity,
        ))
        .map_err(str::to_owned)?;
    validate_journal_path(path)
}

#[cfg(all(unix, test))]
fn expected_owner_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(all(unix, not(test)))]
fn expected_owner_uid() -> u32 {
    0
}

#[derive(Clone, Deserialize)]
struct Request {
    grant_id: String,
    token: Vec<u8>,
    agent_id: String,
    agent_epoch: String,
    csr_pem: Vec<u8>,
}
#[derive(Debug, PartialEq, Serialize, Deserialize, Clone)]
struct Response {
    agent_id: String,
    agent_epoch: String,
    client_certificate_chain_pem: Vec<u8>,
    ca_certificate_pem: Vec<u8>,
    ca_fingerprint_sha256: String,
    certificate_expires_at_unix_ms: u64,
    rotation_deadline_unix_ms: u64,
}
#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

/// Root status intentionally excludes certificate and CA PEM material. The
/// issuer process can use the journal internally for exact replay, while an
/// operator status query only observes lifecycle and binding metadata.
#[derive(Serialize)]
struct StatusResponse {
    attempt_id: String,
    grant_id: String,
    installation_id: Option<String>,
    site_id: Option<String>,
    agent_id: String,
    agent_epoch: String,
    csr_sha256: String,
    ca_fingerprint_sha256: String,
    certificate_serial: Option<String>,
    status: String,
    certificate_expires_at_unix_ms: Option<u64>,
}

impl From<JournalEntry> for StatusResponse {
    fn from(entry: JournalEntry) -> Self {
        Self {
            attempt_id: entry.attempt_id,
            grant_id: entry.grant_id,
            installation_id: entry.installation_id,
            site_id: entry.site_id,
            agent_id: entry.agent_id,
            agent_epoch: entry.agent_epoch,
            csr_sha256: entry.csr_sha256,
            ca_fingerprint_sha256: entry.ca_fingerprint_sha256,
            certificate_serial: entry.certificate_serial,
            status: entry.status,
            certificate_expires_at_unix_ms: entry.certificate_expires_at_unix_ms,
        }
    }
}

fn bounded<R: Read>(stream: &mut R) -> Result<Vec<u8>, String> {
    let mut b = Vec::new();
    stream
        .take((MAX + 1) as u64)
        .read_to_end(&mut b)
        .map_err(|_| "read failed".to_owned())?;
    if b.len() > MAX {
        return Err("request too large".to_owned());
    }
    Ok(b)
}
#[cfg(target_os = "linux")]
fn peer_ok<S: std::os::fd::AsFd>(stream: &S) -> Result<(), String> {
    let uid: u32 = std::env::var("O3K_ENROLLMENT_SOCKET_UID")
        .ok()
        .and_then(|v| v.parse().ok())
        .or_else(|| {
            std::fs::read_to_string("/etc/passwd").ok().and_then(|p| {
                p.lines()
                    .find(|l| l.starts_with("o3k:"))
                    .and_then(|l| l.split(':').nth(2))
                    .and_then(|v| v.parse().ok())
            })
        })
        .ok_or("o3k socket user is not configured")?;
    let peer = rustix::net::sockopt::get_socket_peercred(stream)
        .map_err(|_| "peer credentials unavailable".to_owned())?;
    if peer.uid.as_raw() != uid {
        return Err("unauthorized peer".to_owned());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn peer_ok<S: std::os::fd::AsFd>(_stream: &S) -> Result<(), String> {
    Err("enrollment issuer peer credential validation requires Linux support".to_owned())
}
fn load_ca(dir: &Path) -> Result<Option<(PKey<Private>, X509)>, String> {
    let dir_meta = match std::fs::symlink_metadata(dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("CA directory metadata unavailable".into()),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !dir_meta.file_type().is_dir()
            || dir_meta.uid() != expected_owner_uid()
            || (dir_meta.mode() & 0o077) != 0
        {
            return Err("CA directory ownership or mode is unsafe".into());
        }
    }
    let key_path = dir.join("key.pem");
    let cert_path = dir.join("cert.pem");
    load_ca_files(&key_path, &cert_path).map(Some)
}

fn load_ca_files(key_path: &Path, cert_path: &Path) -> Result<(PKey<Private>, X509), String> {
    let key_meta = std::fs::symlink_metadata(key_path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            "CA directory is incomplete"
        } else {
            "CA key metadata unavailable"
        }
    })?;
    let cert_meta = std::fs::symlink_metadata(cert_path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            "CA directory is incomplete"
        } else {
            "CA cert metadata unavailable"
        }
    })?;
    if !key_meta.file_type().is_file() || !cert_meta.file_type().is_file() {
        return Err("CA paths are unsafe".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if key_meta.uid() != expected_owner_uid()
            || key_meta.mode() & 0o077 != 0
            || cert_meta.uid() != expected_owner_uid()
            || cert_meta.mode() & 0o022 != 0
        {
            return Err("CA file ownership or mode is unsafe".into());
        }
    }
    let key =
        PKey::private_key_from_pem(&std::fs::read(key_path).map_err(|_| "CA key unavailable")?)
            .map_err(|_| "invalid CA key")?;
    let cert = X509::from_pem(&std::fs::read(cert_path).map_err(|_| "CA cert unavailable")?)
        .map_err(|_| "invalid CA cert")?;
    if !cert.verify(&key).unwrap_or(false) {
        return Err("CA key does not match certificate".into());
    }
    Ok((key, cert))
}

fn publish_ca(dir: &Path, key: &PKey<Private>, cert: &X509) -> Result<(), String> {
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    let parent = dir.parent().ok_or("CA directory has no parent")?;
    std::fs::create_dir_all(parent).map_err(|_| "CA parent directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(parent).map_err(|_| "CA parent metadata")?;
        if !metadata.file_type().is_dir()
            || metadata.uid() != expected_owner_uid()
            || metadata.mode() & 0o022 != 0
        {
            return Err("CA parent ownership or mode is unsafe".into());
        }
    }
    let mut suffix = [0u8; 16];
    openssl::rand::rand_bytes(&mut suffix).map_err(|_| "CA temporary name")?;
    let temporary = parent.join(format!(".enrollment-ca-{}", hex::encode(suffix)));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(&temporary)
        .map_err(|_| "CA temporary directory")?;
    let write_result = (|| {
        #[cfg(unix)]
        let key_options = {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true).mode(0o600);
            options
        };
        #[cfg(not(unix))]
        let key_options = {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            options
        };
        let key_path = temporary.join("key.pem");
        let mut key_file = key_options.open(&key_path).map_err(|_| "CA key create")?;
        key_file
            .write_all(
                &key.private_key_to_pem_pkcs8()
                    .map_err(|_| "CA key encode")?,
            )
            .map_err(|_| "CA key write")?;
        key_file.sync_all().map_err(|_| "CA key sync")?;

        #[cfg(unix)]
        let cert_options = {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true).mode(0o644);
            options
        };
        #[cfg(not(unix))]
        let cert_options = {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            options
        };
        let cert_path = temporary.join("cert.pem");
        let mut cert_file = cert_options
            .open(&cert_path)
            .map_err(|_| "CA cert create")?;
        cert_file
            .write_all(&cert.to_pem().map_err(|_| "CA cert encode")?)
            .map_err(|_| "CA cert write")?;
        cert_file.sync_all().map_err(|_| "CA cert sync")?;
        std::fs::File::open(&temporary)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| "CA temporary directory sync")?;
        Ok::<(), String>(())
    })();
    if let Err(error) = write_result {
        let _ = std::fs::remove_dir_all(&temporary);
        return Err(error);
    }
    match std::fs::rename(&temporary, dir) {
        Ok(()) => {
            std::fs::File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| "CA parent directory sync")?;
            Ok(())
        }
        Err(_) if dir.exists() => {
            let _ = std::fs::remove_dir_all(&temporary);
            Ok(())
        }
        Err(_) => {
            let _ = std::fs::remove_dir_all(&temporary);
            Err("CA directory publish failed".into())
        }
    }
}

fn ensure_ca(
    dir: &Path,
    legacy_key_path: &Path,
    legacy_cert_path: &Path,
) -> Result<(PKey<Private>, X509), String> {
    if let Some(ca) = load_ca(dir)? {
        return Ok(ca);
    }
    let legacy_key = std::fs::symlink_metadata(legacy_key_path).ok();
    let legacy_cert = std::fs::symlink_metadata(legacy_cert_path).ok();
    let (key, cert) = match (legacy_key, legacy_cert) {
        (Some(_), Some(_)) => load_ca_files(legacy_key_path, legacy_cert_path)?,
        (None, None) => generate_ca()?,
        _ => return Err("legacy CA state is incomplete".into()),
    };
    publish_ca(dir, &key, &cert)?;
    load_ca(dir)?.ok_or_else(|| "published CA is unavailable".to_owned())
}

fn generate_ca() -> Result<(PKey<Private>, X509), String> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|_| "EC group")?;
    let key = PKey::from_ec_key(EcKey::generate(&group).map_err(|_| "CA key generation failed")?)
        .map_err(|_| "CA key generation failed")?;
    let mut name = X509NameBuilder::new().map_err(|_| "CA name")?;
    name.append_entry_by_text("CN", "O3K Early Access Enrollment CA")
        .map_err(|_| "CA name")?;
    let name = name.build();
    let mut b = X509::builder().map_err(|_| "CA builder")?;
    b.set_version(2).map_err(|_| "CA version")?;
    b.set_subject_name(&name).map_err(|_| "CA subject")?;
    b.set_issuer_name(&name).map_err(|_| "CA issuer")?;
    b.set_pubkey(&key).map_err(|_| "CA pubkey")?;
    #[allow(deprecated)]
    b.append_extension(
        X509Extension::new_nid(None, None, Nid::BASIC_CONSTRAINTS, "critical,CA:TRUE")
            .map_err(|_| "CA constraints")?,
    )
    .map_err(|_| "CA constraints")?;
    let before = Asn1Time::days_from_now(0).map_err(|_| "CA time")?;
    let after = Asn1Time::days_from_now(3650).map_err(|_| "CA time")?;
    b.set_not_before(&before).map_err(|_| "CA time")?;
    b.set_not_after(&after).map_err(|_| "CA time")?;
    b.sign(&key, MessageDigest::sha256())
        .map_err(|_| "CA sign")?;
    let cert = b.build();
    Ok((key, cert))
}

fn recover_previous_attempt(
    previous: JournalEntry,
    request: &Request,
    installation_id: &str,
    site_id: &str,
    ca_fingerprint_sha256: &str,
    signing_key_id_sha256: &str,
) -> Result<Response, String> {
    if previous.csr_sha256 != hex::encode(Sha256::digest(&request.csr_pem))
        || previous.grant_id != request.grant_id
        || previous.agent_id != request.agent_id
        || previous.agent_epoch != request.agent_epoch
        || previous.installation_id.as_deref() != Some(installation_id)
        || previous.site_id.as_deref() != Some(site_id)
    {
        return Err("conflicting issuer attempt".into());
    }
    // A completed result is authoritative and remains replayable across CA
    // rotation or signing-key retirement. The result was durably committed
    // before it could leave the issuer.
    if previous.status == "completed" {
        return previous
            .result
            .ok_or_else(|| "issuer journal corrupt".into());
    }
    if previous.ca_fingerprint_sha256 != ca_fingerprint_sha256
        || previous.signing_key_id_sha256.as_deref() != Some(signing_key_id_sha256)
    {
        return Err("issuer attempt outcome unresolved".into());
    }
    Err("issuer attempt outcome unresolved".into())
}

#[allow(deprecated)]
fn issue(req: Request, key: &PKey<Private>, ca: &X509) -> Result<Response, String> {
    issue_with_journal(req, key, ca, &journal_path())
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum CrashWindow {
    BeforeIntent,
    AfterIntent,
    DuringSigning,
    AfterSigningBeforeResult,
    AfterResultBeforeResponse,
}

#[cfg(test)]
thread_local! {
    static TEST_CRASH_WINDOW: std::cell::Cell<Option<CrashWindow>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn test_crash_window() -> Option<CrashWindow> {
    TEST_CRASH_WINDOW.with(std::cell::Cell::get)
}

#[cfg(test)]
fn set_test_crash_window(window: Option<CrashWindow>) {
    TEST_CRASH_WINDOW.with(|slot| slot.set(window));
}

#[allow(deprecated)]
fn issue_with_journal(
    req: Request,
    key: &PKey<Private>,
    ca: &X509,
    journal: &Path,
) -> Result<Response, String> {
    let _journal_guard = JOURNAL_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .map_err(|_| "issuer journal unavailable")?;
    let _process_guard = process_lock(journal)?;
    if req.grant_id.trim().is_empty()
        || req.token.is_empty()
        || req.agent_id.is_empty()
        || req.agent_epoch.is_empty()
    {
        return Err("incomplete request".into());
    }
    if !safe_component(&req.agent_id) || !safe_component(&req.agent_epoch) {
        return Err("invalid enrollment identity".into());
    }
    let csr = X509Req::from_pem(&req.csr_pem).map_err(|_| "invalid CSR")?;
    let subject = csr.subject_name();
    let cn = subject
        .entries_by_nid(openssl::nid::Nid::COMMONNAME)
        .next()
        .ok_or("CSR CN missing")?
        .data()
        .to_string()
        .map_err(|_| "CSR CN invalid")?;
    if cn != req.agent_id {
        return Err("CSR identity mismatch".into());
    }
    let agent_uri = format!("urn:o3k:compute:agent:{}", req.agent_id);
    let epoch_uri = format!("urn:o3k:compute:epoch:{}", req.agent_epoch);
    validate_csr_uri_sans(&req.csr_pem, &agent_uri, &epoch_uri)
        .map_err(|_| "CSR SAN identity mismatch")?;
    let pubkey = csr.public_key().map_err(|_| "CSR key")?;
    if !csr.verify(&pubkey).unwrap_or(false) {
        return Err("CSR signature invalid".into());
    }
    let csr_sha256 = hex::encode(Sha256::digest(&req.csr_pem));
    let ca_fingerprint_sha256 = hex::encode(Sha256::digest(ca.to_der().map_err(|_| "CA encode")?));
    let signing_key_id_sha256 = hex::encode(Sha256::digest(
        key.public_key_to_der()
            .map_err(|_| "signing key identity")?,
    ));
    let installation_id = configured_identity(true, "test-installation")?;
    let site_id = configured_identity(false, "test-site")?;
    if !safe_component(&installation_id) || !safe_component(&site_id) {
        return Err("issuer installation identity invalid".into());
    }
    let grant_id = req.grant_id.clone();
    let attempt = attempt_id(&grant_id, &csr_sha256);
    initialize_journal_for_issue(journal)?;
    if let Some(previous) = journal_read(journal, &attempt)? {
        return recover_previous_attempt(
            previous,
            &req,
            &installation_id,
            &site_id,
            &ca_fingerprint_sha256,
            &signing_key_id_sha256,
        );
    }
    let mut serial_bytes = [0u8; 16];
    openssl::rand::rand_bytes(&mut serial_bytes).map_err(|_| "cert serial")?;
    serial_bytes[0] &= 0x7f;
    let serial = openssl::bn::BigNum::from_slice(&serial_bytes).map_err(|_| "cert serial")?;
    let serial = serial.to_asn1_integer().map_err(|_| "cert serial")?;
    let serial_hex = hex::encode(serial.to_bn().map_err(|_| "cert serial")?.to_vec());
    if journal_has_serial(journal, &serial_hex)? {
        return Err("certificate serial collision".into());
    }
    #[cfg(test)]
    if test_crash_window() == Some(CrashWindow::BeforeIntent) {
        return Err("issuer attempt outcome unresolved".into());
    }
    journal_append(
        journal,
        &JournalEntry {
            attempt_id: attempt.clone(),
            grant_id: req.grant_id.clone(),
            agent_id: req.agent_id.clone(),
            agent_epoch: req.agent_epoch.clone(),
            csr_sha256: csr_sha256.clone(),
            ca_fingerprint_sha256: ca_fingerprint_sha256.clone(),
            certificate_serial: Some(serial_hex.clone()),
            signing_key_id_sha256: Some(signing_key_id_sha256.clone()),
            status: "intent".into(),
            result: None,
            installation_id: Some(installation_id.clone()),
            site_id: Some(site_id.clone()),
            certificate_expires_at_unix_ms: None,
            audit_metadata: Some("certificate-issuance".into()),
        },
    )?;
    #[cfg(test)]
    if test_crash_window() == Some(CrashWindow::AfterIntent) {
        return Err("issuer attempt outcome unresolved".into());
    }
    let mut b = X509::builder().map_err(|_| "cert builder")?;
    b.set_version(2).map_err(|_| "cert version")?;
    b.set_subject_name(csr.subject_name())
        .map_err(|_| "cert subject")?;
    b.set_issuer_name(ca.subject_name())
        .map_err(|_| "cert issuer")?;
    b.set_pubkey(&pubkey).map_err(|_| "cert key")?;
    b.set_serial_number(&serial).map_err(|_| "cert serial")?;
    let san = X509Extension::new_nid(
        None,
        None,
        Nid::SUBJECT_ALT_NAME,
        &format!("URI:{agent_uri},URI:{epoch_uri}"),
    )
    .map_err(|_| "cert SAN")?;
    let eku = X509Extension::new_nid(None, None, Nid::EXT_KEY_USAGE, "clientAuth")
        .map_err(|_| "cert EKU")?;
    let ku = X509Extension::new_nid(
        None,
        None,
        Nid::KEY_USAGE,
        "digitalSignature,keyEncipherment",
    )
    .map_err(|_| "cert key usage")?;
    b.append_extension(san).map_err(|_| "cert SAN")?;
    b.append_extension(eku).map_err(|_| "cert EKU")?;
    b.append_extension(ku).map_err(|_| "cert key usage")?;
    let before = Asn1Time::days_from_now(0).map_err(|_| "cert time")?;
    let after = Asn1Time::days_from_now(365).map_err(|_| "cert time")?;
    b.set_not_before(&before).map_err(|_| "cert time")?;
    b.set_not_after(&after).map_err(|_| "cert time")?;
    #[cfg(test)]
    if test_crash_window() == Some(CrashWindow::DuringSigning) {
        return Err("issuer attempt outcome unresolved".into());
    }
    b.sign(key, MessageDigest::sha256())
        .map_err(|_| "cert sign")?;
    #[cfg(test)]
    if test_crash_window() == Some(CrashWindow::AfterSigningBeforeResult) {
        return Err("issuer attempt outcome unresolved".into());
    }
    let cert = b.build();
    let ca_pem = ca.to_pem().map_err(|_| "CA encode")?;
    let ca_der = ca.to_der().map_err(|_| "CA encode")?;
    let expires = std::time::SystemTime::now()
        .checked_add(std::time::Duration::from_secs(365 * 24 * 60 * 60))
        .ok_or("cert expiry")?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "cert expiry")?
        .as_millis() as u64;
    let rotation = expires.saturating_sub(30 * 24 * 60 * 60 * 1000);
    let response = Response {
        agent_id: req.agent_id,
        agent_epoch: req.agent_epoch,
        client_certificate_chain_pem: cert.to_pem().map_err(|_| "cert encode")?,
        ca_certificate_pem: ca_pem.clone(),
        ca_fingerprint_sha256: hex::encode(Sha256::digest(&ca_der)),
        certificate_expires_at_unix_ms: expires,
        rotation_deadline_unix_ms: rotation,
    };
    journal_append(
        journal,
        &JournalEntry {
            attempt_id: attempt,
            grant_id,
            agent_id: response.agent_id.clone(),
            agent_epoch: response.agent_epoch.clone(),
            csr_sha256,
            ca_fingerprint_sha256,
            signing_key_id_sha256: Some(signing_key_id_sha256),
            certificate_serial: Some(serial_hex),
            status: "completed".into(),
            result: Some(response.clone()),
            installation_id: Some(installation_id),
            site_id: Some(site_id),
            certificate_expires_at_unix_ms: Some(expires),
            audit_metadata: Some("certificate-issuance".into()),
        },
    )?;
    #[cfg(test)]
    if test_crash_window() == Some(CrashWindow::AfterResultBeforeResponse) {
        return Err("response lost after durable result".into());
    }
    Ok(response)
}

fn safe_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
fn status_authorized(uid: u32) -> bool {
    uid == 0
}
struct IssuerPaths {
    legacy_key: PathBuf,
    legacy_cert: PathBuf,
    ca_dir: PathBuf,
}

impl IssuerPaths {
    fn from_env() -> Self {
        let legacy_key = PathBuf::from(
            std::env::var("O3K_ENROLLMENT_CA_KEY")
                .unwrap_or_else(|_| "/etc/o3k/ea/enrollment-ca-key.pem".into()),
        );
        let legacy_cert = PathBuf::from(
            std::env::var("O3K_ENROLLMENT_CA_CERT")
                .unwrap_or_else(|_| "/etc/o3k/ea/enrollment-ca.pem".into()),
        );
        let ca_dir = PathBuf::from(std::env::var("O3K_ENROLLMENT_CA_DIR").unwrap_or_else(|_| {
            legacy_key
                .parent()
                .unwrap_or_else(|| Path::new("/etc/o3k/ea"))
                .join("enrollment-ca")
                .to_string_lossy()
                .into_owned()
        }));
        Self {
            legacy_key,
            legacy_cert,
            ca_dir,
        }
    }
}

#[cfg(target_os = "linux")]
fn require_linux_operation(_operation: &str) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn require_linux_operation(operation: &str) -> Result<(), std::io::Error> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!("o3k-enrollment-issuer {operation} requires Linux host support"),
    ))
}

fn run_issuer<R: Read + std::os::fd::AsFd, W: Write>(
    args: &[String],
    paths: &IssuerPaths,
    input: &mut R,
    output: &mut W,
) -> Result<(), Box<dyn std::error::Error>> {
    let operation = args.first().map(String::as_str).unwrap_or("request");
    // Refuse before resolving the CA, inspecting the journal, or creating CA
    // directories/keys. Enrollment issuance, CA export, and status metadata
    // are Linux-only authority surfaces; non-Linux hosts must fail closed.
    require_linux_operation(operation)?;
    if operation == "--status" {
        let id = args.get(1).ok_or("missing attempt id")?;
        #[cfg(unix)]
        {
            if !status_authorized(rustix::process::geteuid().as_raw()) {
                return Err("issuer status is root-only".into());
            }
        }
        let entry = journal_read(&journal_path(), id)?.ok_or("attempt not found")?;
        serde_json::to_writer(&mut *output, &StatusResponse::from(entry))?;
        return Ok(());
    }
    let (ca_key, ca_cert) = ensure_ca(&paths.ca_dir, &paths.legacy_key, &paths.legacy_cert)
        .map_err(std::io::Error::other)?;
    if operation == "--export-ca" {
        // Installer-only mode: expose the public trust anchor so the
        // controller's compute listener can authenticate identities issued
        // by this installation-local CA. The private key remains root-only.
        output.write_all(&ca_cert.to_pem()?)?;
        return Ok(());
    }
    // systemd socket activation uses stdin/stdout for one connection (Accept=yes).
    let result = peer_ok(&*input)
        .and_then(|_| bounded(input))
        .and_then(|b| {
            serde_json::from_slice::<Request>(&b).map_err(|_| "invalid request".to_owned())
        })
        .and_then(|r| issue(r, &ca_key, &ca_cert));
    let out = match result {
        Ok(v) => serde_json::to_vec(&v)?,
        Err(e) => serde_json::to_vec(&ErrorResponse { error: e })?,
    };
    output.write_all(&out)?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let operation = args.first().map(String::as_str).unwrap_or("request");
    // Non-Linux hosts refuse before reading CA paths, locking stdio, creating
    // CA state, or servicing export/request/status modes (also enforced by
    // run_issuer for direct callers and tests).
    require_linux_operation(operation)?;
    let paths = IssuerPaths::from_env();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    run_issuer(&args, &paths, &mut input, &mut output)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use o3k_compute_agent::{
        IssuedEnrollment, types::EnrollmentIdentity, validate_issued_enrollment,
    };
    use sqlx::Connection;

    #[test]
    fn status_authorization_is_root_only() {
        assert!(status_authorized(0));
        assert!(!status_authorized(1));
        assert!(!status_authorized(u32::MAX));
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    #[test]
    fn non_linux_issuer_refuses_before_ca_creation_and_export_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = test_dir("non-linux-refusal");
        let paths = IssuerPaths {
            legacy_key: root.join("legacy-key.pem"),
            legacy_cert: root.join("legacy-cert.pem"),
            ca_dir: root.join("ca"),
        };
        let (mut input, _peer) = std::os::unix::net::UnixStream::pair()?;
        let cases = [
            vec!["--export-ca".to_owned()],
            Vec::new(),
            vec!["--status".to_owned(), "attempt-1".to_owned()],
        ];
        for args in cases {
            let mut output = Vec::new();
            let error = match run_issuer(&args, &paths, &mut input, &mut output) {
                Ok(()) => {
                    return Err(format!("non-Linux issuer {args:?} unexpectedly succeeded").into());
                }
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("requires Linux host support"),
                "non-Linux issuer must explain the Linux-only refusal: {error}"
            );
            assert!(
                output.is_empty(),
                "refused issuer operation {args:?} must not write output"
            );
            assert!(
                !paths.ca_dir.exists() && !paths.legacy_key.exists() && !paths.legacy_cert.exists(),
                "non-Linux refusal must happen before CA directory/key creation"
            );
        }
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn journal_protected_files_reject_symlinks_and_shared_modes() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = test_dir("journal-protected-files");
        let file = root.join("journal.sqlite-wal");
        std::fs::write(&file, b"wal").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        assert!(validate_protected_file(&file, uid).is_ok());

        let shared = root.join("journal.sqlite-shm");
        std::fs::write(&shared, b"shm").unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(validate_protected_file(&shared, uid).is_err());

        let hard_link = root.join("journal.sqlite-wal-link");
        std::fs::hard_link(&file, &hard_link).unwrap();
        assert!(validate_protected_file_with_links(&file, uid, true).is_err());

        let target = root.join("target");
        std::fs::write(&target, b"target").unwrap();
        let link = root.join("journal.sqlite.lock");
        symlink(&target, &link).unwrap();
        assert!(validate_protected_file(&link, uid).is_err());

        let parent_target = root.join("parent-target");
        std::fs::create_dir(&parent_target).unwrap();
        std::fs::set_permissions(&parent_target, std::fs::Permissions::from_mode(0o700)).unwrap();
        let parent_link = root.join("parent-link");
        symlink(&parent_target, &parent_link).unwrap();
        assert!(validate_journal_parent(&parent_link.join("journal.sqlite")).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn journal_hardening_allows_only_unlinked_shm_descriptors() {
        use std::os::unix::fs::MetadataExt;

        assert!(valid_journal_link_count(0, true));
        assert!(!valid_journal_link_count(0, false));
        assert!(valid_journal_link_count(1, true));
        assert!(!valid_journal_link_count(2, true));

        let root = test_dir("journal-unlinked-shm");
        let shm_path = root.join("journal.sqlite-shm");
        std::fs::write(&shm_path, b"sqlite shared memory").unwrap();
        let shm = std::fs::File::open(&shm_path).unwrap();
        std::fs::remove_file(&shm_path).unwrap();
        assert_eq!(shm.metadata().unwrap().nlink(), 0);
        harden_opened_journal_file(&shm, true).unwrap();
        assert_eq!(shm.metadata().unwrap().mode() & 0o077, 0);

        let database_path = root.join("journal.sqlite");
        std::fs::write(&database_path, b"sqlite database").unwrap();
        let database = std::fs::File::open(&database_path).unwrap();
        std::fs::remove_file(&database_path).unwrap();
        assert_eq!(database.metadata().unwrap().nlink(), 0);
        assert!(harden_opened_journal_file(&database, false).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    fn test_dir(label: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "o3k-enrollment-ca-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(&path).unwrap();
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&path).unwrap();
        path
    }

    fn write_test_anchor(path: &Path) -> o3k_store::enrollment_issuer_journal::JournalIdentity {
        let mut bytes = [0u8; 16];
        openssl::rand::rand_bytes(&mut bytes).unwrap();
        let identity = o3k_store::enrollment_issuer_journal::JournalIdentity {
            installation_id: "test-installation".into(),
            site_id: "test-site".into(),
            journal_uuid: hex::encode(bytes),
        };
        let anchor = path.with_extension("identity");
        std::fs::write(
            &anchor,
            format!(
                "schema=1\nstate=initializing\ninstallation={}\nsite={}\njournal_uuid={}\n",
                identity.installation_id, identity.site_id, identity.journal_uuid
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&anchor, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        identity
    }

    fn make_test_journal_ready(path: &Path) {
        initialize_journal_for_issue(path).unwrap();
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn journal_entry(attempt: &str, serial: &str) -> JournalEntry {
        JournalEntry {
            attempt_id: attempt.into(),
            grant_id: "grant".into(),
            agent_id: "agent".into(),
            agent_epoch: "epoch".into(),
            csr_sha256: "csr".into(),
            ca_fingerprint_sha256: "ca".into(),
            signing_key_id_sha256: Some("key".into()),
            certificate_serial: Some(serial.into()),
            status: "intent".into(),
            result: None,
            installation_id: Some("installation".into()),
            site_id: Some("site".into()),
            certificate_expires_at_unix_ms: None,
            audit_metadata: Some("test".into()),
        }
    }

    fn recovery_request(csr: &[u8]) -> Request {
        Request {
            grant_id: "grant".into(),
            token: vec![1],
            agent_id: "agent".into(),
            agent_epoch: "epoch".into(),
            csr_pem: csr.to_vec(),
        }
    }

    fn completed_entry(csr: &[u8]) -> JournalEntry {
        let mut entry = journal_entry("attempt-1", "serial-1");
        entry.csr_sha256 = hex::encode(Sha256::digest(csr));
        entry.status = "completed".into();
        entry.result = Some(Response {
            agent_id: "agent".into(),
            agent_epoch: "epoch".into(),
            client_certificate_chain_pem: b"certificate".to_vec(),
            ca_certificate_pem: b"ca".to_vec(),
            ca_fingerprint_sha256: "ca".into(),
            certificate_expires_at_unix_ms: 10,
            rotation_deadline_unix_ms: 9,
        });
        entry
    }

    fn issuer_material() -> (PKey<Private>, X509, Request) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "test CA").unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let ca = builder.build();
        let identity = EnrollmentIdentity::generate("agent-test", "epoch-test").unwrap();
        let request = Request {
            grant_id: "g".into(),
            token: vec![1],
            agent_id: identity.agent_id().into(),
            agent_epoch: identity.agent_epoch().into(),
            csr_pem: identity.csr_pem().to_vec(),
        };
        (key, ca, request)
    }

    #[test]
    fn crash_before_intent_allows_a_normal_retry() {
        let root = test_dir("crash-before-intent");
        let path = root.join("journal.sqlite");
        let (key, ca, request) = issuer_material();
        set_test_crash_window(Some(CrashWindow::BeforeIntent));
        assert!(issue_with_journal(request.clone(), &key, &ca, &path).is_err());
        let id = attempt_id("g", &hex::encode(Sha256::digest(&request.csr_pem)));
        assert!(journal_read(&path, &id).unwrap().is_none());
        set_test_crash_window(None);
        assert!(issue_with_journal(request, &key, &ca, &path).is_ok());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn crash_after_intent_never_resigns() {
        for (label, window) in [
            ("after-intent", CrashWindow::AfterIntent),
            ("during-signing", CrashWindow::DuringSigning),
            ("after-signing", CrashWindow::AfterSigningBeforeResult),
        ] {
            let root = test_dir(label);
            let path = root.join("journal.sqlite");
            let (key, ca, request) = issuer_material();
            set_test_crash_window(Some(window));
            assert!(issue_with_journal(request.clone(), &key, &ca, &path).is_err());
            let entry = journal_read(
                &path,
                &attempt_id("g", &hex::encode(Sha256::digest(&request.csr_pem))),
            )
            .unwrap()
            .unwrap();
            assert_eq!(entry.status, "intent");
            assert!(issue_with_journal(request, &key, &ca, &path).is_err());
            assert_eq!(
                journal_read(&path, &entry.attempt_id)
                    .unwrap()
                    .unwrap()
                    .status,
                "intent"
            );
            set_test_crash_window(None);
            let _ = std::fs::remove_dir_all(root);
        }
    }

    #[test]
    fn crash_after_result_replays_exact_certificate() {
        let root = test_dir("crash-after-result");
        let path = root.join("journal.sqlite");
        let (key, ca, request) = issuer_material();
        set_test_crash_window(Some(CrashWindow::AfterResultBeforeResponse));
        assert!(issue_with_journal(request.clone(), &key, &ca, &path).is_err());
        let id = attempt_id("g", &hex::encode(Sha256::digest(&request.csr_pem)));
        let saved = journal_read(&path, &id).unwrap().unwrap().result.unwrap();
        set_test_crash_window(None);
        let replay = issue_with_journal(request, &key, &ca, &path).unwrap();
        assert_eq!(saved, replay);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn concurrent_identical_requests_converge_to_one_result() {
        let root = test_dir("concurrent-identical");
        let path = root.join("journal.sqlite");
        let (key, ca, request) = issuer_material();
        let attempt = attempt_id("g", &hex::encode(Sha256::digest(&request.csr_pem)));
        let first_request = request.clone();
        let second_request = request;
        let path_one = path.clone();
        let path_two = path.clone();
        let first = std::thread::spawn(move || {
            issue_with_journal(first_request, &key, &ca, &path_one).unwrap()
        });
        // The issuer's process lock makes this safe even when the requests
        // arrive concurrently; the second caller recovers the committed row.
        let (key_two, ca_two, _) = issuer_material();
        let second = std::thread::spawn(move || {
            issue_with_journal(second_request, &key_two, &ca_two, &path_two).unwrap()
        });
        let first_response = first.join().unwrap();
        let second_response = second.join().unwrap();
        assert_eq!(first_response, second_response);
        let entry = journal_read(&path, &attempt).unwrap().unwrap();
        assert_eq!(entry.status, "completed");
        assert!(entry.certificate_serial.is_some());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn completed_attempt_replays_after_key_rotation() {
        let csr = b"csr-bytes";
        let response = recover_previous_attempt(
            completed_entry(csr),
            &recovery_request(csr),
            "installation",
            "site",
            "new-ca",
            "new-signing-key",
        )
        .unwrap();
        assert_eq!(response.client_certificate_chain_pem, b"certificate");
    }

    #[test]
    fn unresolved_attempt_fails_closed_after_key_retirement() {
        let csr = b"csr-bytes";
        let mut entry = journal_entry("attempt-1", "serial-1");
        entry.csr_sha256 = hex::encode(Sha256::digest(csr));
        let error = recover_previous_attempt(
            entry,
            &recovery_request(csr),
            "installation",
            "site",
            "retired-ca",
            "retired-signing-key",
        )
        .unwrap_err();
        assert_eq!(error, "issuer attempt outcome unresolved");
    }

    #[test]
    fn conflicting_attempt_bindings_reject_before_signing() {
        let csr = b"csr-bytes";
        let mut entry = journal_entry("attempt-1", "serial-1");
        entry.csr_sha256 = hex::encode(Sha256::digest(csr));
        entry.grant_id = "other-grant".into();
        let error = recover_previous_attempt(
            entry,
            &recovery_request(csr),
            "installation",
            "site",
            "ca",
            "key",
        )
        .unwrap_err();
        assert_eq!(error, "conflicting issuer attempt");
    }

    #[test]
    fn sqlite_journal_reserves_serials_and_rejects_duplicates() {
        let root = test_dir("journal-serial");
        let path = root.join("journal.sqlite");
        make_test_journal_ready(&path);
        journal_append(&path, &journal_entry("attempt-1", "serial-1")).unwrap();
        assert!(journal_has_serial(&path, "serial-1").unwrap());
        let mut grant_conflict = journal_entry("attempt-2", "serial-2");
        grant_conflict.grant_id = "grant".to_owned();
        assert!(journal_append(&path, &grant_conflict).is_err());
        assert!(journal_read(&path, "attempt-2").unwrap().is_none());

        let mut serial_conflict = journal_entry("attempt-3", "serial-1");
        serial_conflict.grant_id = "different-grant".to_owned();
        assert!(journal_append(&path, &serial_conflict).is_err());
        assert!(journal_read(&path, "attempt-3").unwrap().is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn sqlite_journal_preserves_unresolved_intent_for_fail_closed_recovery() {
        let root = test_dir("journal-intent");
        let path = root.join("journal.sqlite");
        make_test_journal_ready(&path);
        journal_append(&path, &journal_entry("attempt-1", "serial-1")).unwrap();
        let entry = journal_read(&path, "attempt-1").unwrap().unwrap();
        assert_eq!(entry.status, "intent");
        assert!(entry.result.is_none());
        assert_eq!(entry.certificate_serial.as_deref(), Some("serial-1"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn sqlite_journal_corruption_fails_closed() {
        let root = test_dir("journal-corrupt");
        let path = root.join("journal.sqlite");
        make_test_journal_ready(&path);
        journal_append(&path, &journal_entry("attempt-1", "serial-1")).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let options = sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(false);
            let mut conn = sqlx::SqliteConnection::connect_with(&options)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE issuer_attempts SET entry_json = 'not-json' WHERE attempt_id = 'attempt-1'",
            )
            .execute(&mut conn)
            .await
            .unwrap();
        });
        assert_eq!(
            journal_read(&path, "attempt-1").unwrap_err(),
            "issuer journal corrupt"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn sqlite_journal_missing_parent_is_unavailable() {
        let path = std::env::temp_dir()
            .join(format!("o3k-missing-{}", std::process::id()))
            .join("journal.sqlite");
        assert!(journal_read(&path, "attempt").is_err());
    }

    #[test]
    fn fresh_issuer_initialization_publishes_ready_before_issue() {
        let root = test_dir("journal-fresh-init");
        let path = root.join("journal.sqlite");
        let _lock = process_lock(&path).unwrap();
        assert!(initialize_journal_for_issue(&path).is_ok());
        assert!(path.exists());
        let anchor = std::fs::read_to_string(path.with_extension("identity")).unwrap();
        assert!(anchor.contains("state=ready\n"));
        assert!(journal_read(&path, "first-attempt").unwrap().is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn interrupted_initialization_resumes_before_and_after_database_creation() {
        let before_root = test_dir("journal-init-before-db");
        let before = before_root.join("journal.sqlite");
        write_test_anchor(&before);
        initialize_journal_for_issue(&before).unwrap();
        assert!(
            std::fs::read_to_string(before.with_extension("identity"))
                .unwrap()
                .contains("state=ready\n")
        );
        assert!(journal_read(&before, "attempt").unwrap().is_none());

        let after_root = test_dir("journal-init-after-db");
        let after = after_root.join("journal.sqlite");
        let identity = write_test_anchor(&after);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime
            .block_on(o3k_store::enrollment_issuer_journal::initialize(
                &after, &identity,
            ))
            .unwrap();
        initialize_journal_for_issue(&after).unwrap();
        assert!(
            std::fs::read_to_string(after.with_extension("identity"))
                .unwrap()
                .contains("state=ready\n")
        );
        assert!(journal_read(&after, "attempt").unwrap().is_none());
        let _ = std::fs::remove_dir_all(before_root);
        let _ = std::fs::remove_dir_all(after_root);
    }

    #[test]
    fn interrupted_initialization_with_an_attempt_is_preserved_and_not_promoted() {
        let root = test_dir("journal-init-with-attempt");
        let path = root.join("journal.sqlite");
        let identity = write_test_anchor(&path);
        let runtime = runtime();
        runtime
            .block_on(o3k_store::enrollment_issuer_journal::initialize(
                &path, &identity,
            ))
            .unwrap();
        journal_append(&path, &journal_entry("attempt-1", "serial-1")).unwrap();

        assert!(initialize_journal_for_issue(&path).is_err());
        let text = std::fs::read_to_string(path.with_extension("identity")).unwrap();
        assert!(text.contains("state=initializing\n"));
        assert_eq!(
            journal_read(&path, "attempt-1").unwrap().unwrap().status,
            "intent"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn ready_journal_loss_replacement_and_identity_reset_fail_closed() {
        let deleted_root = test_dir("journal-deleted");
        let deleted = deleted_root.join("journal.sqlite");
        make_test_journal_ready(&deleted);
        std::fs::remove_file(&deleted).unwrap();
        assert!(journal_read(&deleted, "attempt").is_err());

        let replacement_root = test_dir("journal-empty-replacement");
        let replacement = replacement_root.join("journal.sqlite");
        make_test_journal_ready(&replacement);
        std::fs::remove_file(&replacement).unwrap();
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&replacement)
            .create_if_missing(true);
        runtime()
            .block_on(async {
                sqlx::SqliteConnection::connect_with(&options)
                    .await
                    .map(|_| ())
            })
            .unwrap();
        assert!(journal_read(&replacement, "attempt").is_err());

        let reset_root = test_dir("journal-reset-identity");
        let reset = reset_root.join("journal.sqlite");
        make_test_journal_ready(&reset);
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&reset)
            .create_if_missing(false);
        runtime()
            .block_on(async {
                let mut connection = sqlx::SqliteConnection::connect_with(&options).await?;
                sqlx::query("UPDATE issuer_journal_metadata SET journal_uuid = 'reset'")
                    .execute(&mut connection)
                    .await?;
                Ok::<_, sqlx::Error>(())
            })
            .unwrap();
        assert!(journal_read(&reset, "attempt").is_err());
        let _ = std::fs::remove_dir_all(deleted_root);
        let _ = std::fs::remove_dir_all(replacement_root);
        let _ = std::fs::remove_dir_all(reset_root);
    }

    #[test]
    fn missing_anchor_and_status_reads_never_initialize_a_journal() {
        let missing_root = test_dir("journal-missing-anchor");
        let missing = missing_root.join("journal.sqlite");
        make_test_journal_ready(&missing);
        std::fs::remove_file(missing.with_extension("identity")).unwrap();
        assert!(journal_read(&missing, "attempt").is_err());

        let fresh_root = test_dir("journal-status-no-init");
        let fresh = fresh_root.join("journal.sqlite");
        assert!(journal_read(&fresh, "attempt").is_err());
        assert!(!fresh.exists());
        assert!(!fresh.with_extension("identity").exists());
        let _ = std::fs::remove_dir_all(missing_root);
        let _ = std::fs::remove_dir_all(fresh_root);
    }

    #[allow(deprecated)]
    fn csr_with_sans(sans: &[&str]) -> Vec<u8> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "agent-test").unwrap();
        let name = name.build();
        let mut request = X509Req::builder().unwrap();
        request.set_subject_name(&name).unwrap();
        request.set_pubkey(&key).unwrap();
        let mut extensions = openssl::stack::Stack::new().unwrap();
        for san in sans {
            extensions
                .push(X509Extension::new_nid(None, None, Nid::SUBJECT_ALT_NAME, san).unwrap())
                .unwrap();
        }
        request.add_extensions(&extensions).unwrap();
        request.sign(&key, MessageDigest::sha256()).unwrap();
        request.build().to_pem().unwrap()
    }

    #[test]
    fn ca_directory_publication_is_complete_idempotent_and_race_safe() {
        let root = test_dir("parallel");
        let ca_dir = root.join("enrollment-ca");
        let legacy_key = root.join("enrollment-ca-key.pem");
        let legacy_cert = root.join("enrollment-ca.pem");
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let ca_dir = ca_dir.clone();
                let legacy_key = legacy_key.clone();
                let legacy_cert = legacy_cert.clone();
                std::thread::spawn(move || {
                    let (key, cert) = ensure_ca(&ca_dir, &legacy_key, &legacy_cert).unwrap();
                    (key.public_key_to_der().unwrap(), cert.to_der().unwrap())
                })
            })
            .collect();
        let published: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert!(published.iter().all(|value| value == &published[0]));
        assert_eq!(
            load_ca(&ca_dir).unwrap().unwrap().1.to_der().unwrap(),
            published[0].1
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn legacy_ca_pair_is_imported_without_identity_change() {
        let root = test_dir("legacy");
        let ca_dir = root.join("enrollment-ca");
        let legacy_key = root.join("enrollment-ca-key.pem");
        let legacy_cert = root.join("enrollment-ca.pem");
        let (key, cert) = generate_ca().unwrap();
        std::fs::write(&legacy_key, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        std::fs::write(&legacy_cert, cert.to_pem().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&legacy_key, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(&legacy_cert, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let (imported_key, imported_cert) = ensure_ca(&ca_dir, &legacy_key, &legacy_cert).unwrap();
        assert_eq!(
            key.public_key_to_der().unwrap(),
            imported_key.public_key_to_der().unwrap()
        );
        assert_eq!(cert.to_der().unwrap(), imported_cert.to_der().unwrap());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn orphaned_incomplete_temporary_ca_does_not_poison_initialization() {
        let root = test_dir("orphan");
        std::fs::create_dir_all(&root).unwrap();
        let orphan = root.join(".enrollment-ca-interrupted");
        std::fs::create_dir(&orphan).unwrap();
        std::fs::write(orphan.join("key.pem"), b"interrupted").unwrap();
        let ca_dir = root.join("enrollment-ca");
        let (key, cert) = ensure_ca(
            &ca_dir,
            &root.join("legacy-key.pem"),
            &root.join("legacy-cert.pem"),
        )
        .unwrap();
        assert!(cert.verify(&key).unwrap());
        assert_eq!(
            load_ca(&ca_dir).unwrap().unwrap().1.to_der().unwrap(),
            cert.to_der().unwrap()
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn incomplete_published_ca_fails_closed_without_replacing_state() {
        let root = test_dir("partial");
        let ca_dir = root.join("enrollment-ca");
        std::fs::create_dir_all(&ca_dir).unwrap();
        std::fs::write(ca_dir.join("key.pem"), b"partial").unwrap();
        let result = ensure_ca(
            &ca_dir,
            &root.join("legacy-key.pem"),
            &root.join("legacy-cert.pem"),
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read(ca_dir.join("key.pem")).unwrap(), b"partial");
        assert!(!ca_dir.join("cert.pem").exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[allow(deprecated)]
    #[test]
    fn issued_certificate_passes_agent_validator() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ca_key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "test CA").unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&ca_key).unwrap();
        builder
            .append_extension(
                X509Extension::new_nid(None, None, Nid::BASIC_CONSTRAINTS, "critical,CA:TRUE")
                    .unwrap(),
            )
            .unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
        let ca = builder.build();
        let identity = EnrollmentIdentity::generate("agent-test", "epoch-test").unwrap();
        let response = issue(
            Request {
                grant_id: "g".into(),
                token: vec![1],
                agent_id: identity.agent_id().into(),
                agent_epoch: identity.agent_epoch().into(),
                csr_pem: identity.csr_pem().to_vec(),
            },
            &ca_key,
            &ca,
        )
        .unwrap();
        let issued = IssuedEnrollment {
            agent_id: response.agent_id,
            agent_epoch: response.agent_epoch,
            client_certificate_chain_pem: response.client_certificate_chain_pem,
            ca_certificate_pem: response.ca_certificate_pem,
            ca_fingerprint_sha256: response.ca_fingerprint_sha256,
            certificate_expires_at_unix_ms: response.certificate_expires_at_unix_ms,
            rotation_deadline_unix_ms: response.rotation_deadline_unix_ms,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        validate_issued_enrollment(&issued, now).unwrap();
    }

    #[test]
    fn enrollment_components_reject_extension_injection() {
        assert!(safe_component("agent-01.example"));
        assert!(!safe_component("agent,URI:DNS:evil"));
        assert!(!safe_component("epoch\nURI:DNS:evil"));
    }

    #[test]
    fn csr_san_validation_rejects_extra_names_and_identity_mismatch() {
        let agent_uri = "urn:o3k:compute:agent:agent-test";
        let epoch_uri = "urn:o3k:compute:epoch:epoch-test";
        let valid = csr_with_sans(&[&format!("URI:{agent_uri},URI:{epoch_uri}")]);
        assert!(validate_csr_uri_sans(&valid, agent_uri, epoch_uri).is_ok());

        let extra_uri = csr_with_sans(&[&format!(
            "URI:{agent_uri},URI:{epoch_uri},URI:urn:o3k:compute:agent:other"
        )]);
        assert!(validate_csr_uri_sans(&extra_uri, agent_uri, epoch_uri).is_err());

        let non_uri =
            csr_with_sans(&[&format!("URI:{agent_uri},URI:{epoch_uri},DNS:evil.example")]);
        assert!(validate_csr_uri_sans(&non_uri, agent_uri, epoch_uri).is_err());
        assert!(validate_csr_uri_sans(&valid, agent_uri, "urn:o3k:compute:epoch:other").is_err());
    }

    #[test]
    fn csr_san_validation_rejects_duplicate_san_extensions() {
        let agent_uri = "urn:o3k:compute:agent:agent-test";
        let epoch_uri = "urn:o3k:compute:epoch:epoch-test";
        let duplicate = csr_with_sans(&[&format!("URI:{agent_uri}"), &format!("URI:{epoch_uri}")]);
        assert!(validate_csr_uri_sans(&duplicate, agent_uri, epoch_uri).is_err());
    }
}
