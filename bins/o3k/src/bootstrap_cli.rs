//! Root-only Early Access initial operator bootstrap CLI (SPEC-0052 check 12).
//!
//! The CLI verifies the installation-local identity locally under the same
//! root-only checks as `o3kd`, sends only the identity binding assertion in the
//! JSON body and the bootstrap secret in the `X-O3K-Bootstrap-Secret` header,
//! writes a first-time disclosed password exclusively to a new root-owned
//! `0600` file, and prints only the redacted JSON result to stdout.

use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path};
use std::time::Duration;

use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, fchmod, fstat, fsync, open, openat, statat, unlinkat,
};
use rustix::process::geteuid;

const DEFAULT_API_BASE: &str = "http://127.0.0.1:18080/o3k/v1";
const BOOTSTRAP_PATH_SUFFIX: &str = "/bootstrap/operator";
const BOOTSTRAP_HEADER: &str = "X-O3K-Bootstrap-Secret";
const MAX_RESPONSE_BYTES: usize = 1_048_576;
const MAX_REQUEST_ID_BYTES: usize = 128;
const MAX_OPERATOR_NAME_BYTES: usize = 256;
const MAX_SECRET_BYTES: usize = 64 * 1024;

fn valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REQUEST_ID_BYTES
        && !value.bytes().any(|byte| byte <= 0x1f || byte == 0x7f)
}

fn valid_operator_name(value: &str) -> bool {
    if value.is_empty()
        || value.len() > MAX_OPERATOR_NAME_BYTES
        || value.bytes().any(|byte| byte <= 0x1f || byte == 0x7f)
    {
        return false;
    }
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let last = value.chars().next_back().unwrap_or(first);
    !first.is_whitespace() && !last.is_whitespace()
}

fn valid_header_secret(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SECRET_BYTES
        && !value
            .bytes()
            .any(|byte| byte <= 0x1f || byte == 0x7f || byte == b'\r' || byte == b'\n')
}

/// Resolves the bootstrap secret from `O3K_BOOTSTRAP_SECRET` or
/// `O3K_BOOTSTRAP_SECRET_FILE`. Empty values and control/CR/LF bytes are
/// rejected instead of being trimmed or silently ignored.
fn resolve_secret(env_value: Option<String>, env_file: Option<String>) -> Result<String, String> {
    if let Some(value) = env_value {
        if !valid_header_secret(&value) {
            return Err(
                "O3K_BOOTSTRAP_SECRET must be non-empty and contain no CR/LF or control characters"
                    .to_owned(),
            );
        }
        return Ok(value);
    }
    let path = env_file.filter(|path| !path.is_empty()).ok_or_else(|| {
        "O3K_BOOTSTRAP_SECRET or O3K_BOOTSTRAP_SECRET_FILE is required".to_owned()
    })?;
    let fd = open(
        &path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| {
        "cannot read the bootstrap secret file (must be a root-owned regular file, not a symlink)"
            .to_owned()
    })?;
    let before = validate_secret_file_posture(&fd)?;
    let mut file = std::fs::File::from(fd);
    let mut bytes = Vec::with_capacity(256);
    std::io::Read::by_ref(&mut file)
        .take((MAX_SECRET_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read the bootstrap secret file".to_owned())?;
    if bytes.len() > MAX_SECRET_BYTES {
        return Err("bootstrap secret file exceeds the supported size".to_owned());
    }
    let after = validate_secret_file_posture(&file)?;
    if before.st_dev != after.st_dev
        || before.st_ino != after.st_ino
        || before.st_size != after.st_size
        || before.st_mtime != after.st_mtime
    {
        return Err("bootstrap secret file changed while being read".to_owned());
    }
    let value = String::from_utf8(bytes)
        .map_err(|_| "bootstrap secret file is not valid UTF-8".to_owned())?;
    if !valid_header_secret(&value) {
        return Err(
            "bootstrap secret file must be non-empty and contain no CR/LF or control characters"
                .to_owned(),
        );
    }
    Ok(value)
}

fn validate_secret_file_posture(fd: &impl AsFd) -> Result<rustix::fs::Stat, String> {
    let stat = fstat(fd).map_err(|_| "cannot inspect the bootstrap secret file".to_owned())?;
    let regular =
        rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::RegularFile;
    let owner_ok = stat.st_uid == geteuid().as_raw();
    let mode_ok =
        stat.st_mode & 0o077 == 0 && stat.st_mode & 0o7000 == 0 && stat.st_mode & 0o400 != 0;
    if !regular || !owner_ok || !mode_ok || stat.st_nlink != 1 {
        return Err(
            "bootstrap secret file must be a root-owned single-link regular file without group/other access"
                .to_owned(),
        );
    }
    Ok(stat)
}

/// Retained, preflighted `--secret-out` parent directory descriptor and
/// basename. All later checks, creation, fsync, and cleanup operate relative
/// to the already-validated directory descriptor rather than re-resolving the
/// user-supplied path.
#[derive(Debug)]
struct PreflightedSecretOutput {
    directory: OwnedFd,
    file_name: OsString,
}

/// Opens the parent directory component-by-component without following
/// symlinks, validates its root ownership and non-writable group/other bits,
/// and returns the retained descriptor plus final filename.
fn open_secret_output_parent(path: &Path) -> Result<PreflightedSecretOutput, String> {
    let components: Vec<_> = path.components().collect();
    let Some(Component::Normal(file_name)) = components.last() else {
        return Err(
            "secret output path must name a file (choose a new nonexistent --secret-out path)"
                .to_owned(),
        );
    };
    let file_name = file_name.to_os_string();
    let parent_components = &components[..components.len() - 1];
    let base_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut directory = if matches!(parent_components.first(), Some(Component::RootDir)) {
        open("/", base_flags, Mode::empty())
    } else {
        open(".", base_flags, Mode::empty())
    }
    .map_err(|_| {
        "secret output parent directory is not accessible (choose a new nonexistent --secret-out path in an existing root-owned directory)"
            .to_owned()
    })?;
    for component in parent_components {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                directory = openat(
                    directory.as_fd(),
                    "..",
                    base_flags | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map_err(|_| {
                    "secret output parent directory is not accessible (choose a new nonexistent --secret-out path in an existing root-owned directory)"
                        .to_owned()
                })?;
            }
            Component::Normal(component) => {
                directory = openat(
                    directory.as_fd(),
                    *component,
                    base_flags | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map_err(|error| {
                    if matches!(
                        error,
                        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR
                    ) {
                        "secret output parent directory must not contain symlink or non-directory components; choose a new nonexistent --secret-out path in an existing root-owned directory"
                            .to_owned()
                    } else {
                        "secret output parent directory is not accessible (choose a new nonexistent --secret-out path in an existing root-owned directory)"
                            .to_owned()
                    }
                })?;
            }
            Component::Prefix(_) => {
                return Err(
                    "secret output path must be an absolute or relative local path".to_owned(),
                );
            }
        }
    }
    let stat = fstat(&directory)
        .map_err(|_| "cannot inspect the secret output parent directory".to_owned())?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err("secret output parent directory is not a directory".to_owned());
    }
    if stat.st_uid != 0 || stat.st_mode & 0o022 != 0 {
        return Err(
            "secret output parent directory must be root-owned and not group/other writable"
                .to_owned(),
        );
    }
    Ok(PreflightedSecretOutput {
        directory,
        file_name,
    })
}

/// Preflights `--secret-out` before any network/bootstrap request so an
/// obviously unusable destination cannot consume the one-time latch. The
/// parent directory is traversed component-by-component without following
/// symlinks, must be root-owned and not group/other writable, the destination
/// must not exist, and a probe in the parent verifies create + file/directory
/// fsync capability. The retained parent descriptor is returned for the later
/// dirfd-relative secret write.
fn preflight_secret_output(path: &Path) -> Result<PreflightedSecretOutput, String> {
    let output = open_secret_output_parent(path)?;
    match statat(
        output.directory.as_fd(),
        output.file_name.as_os_str(),
        AtFlags::SYMLINK_NOFOLLOW,
    ) {
        Ok(_) => {
            return Err(
                "refusing to overwrite the existing secret output path; choose a new nonexistent --secret-out path (a committed bootstrap never rediscloses its secret; recover with authenticated credential rotation or a clean rebuild)"
                    .to_owned(),
            );
        }
        Err(error) if error == rustix::io::Errno::NOENT => {}
        Err(_) => {
            return Err("cannot inspect the secret output path".to_owned());
        }
    }
    let probe_name = format!(".o3k-bootstrap-preflight-{}", uuid::Uuid::new_v4());
    let probe = openat(
        output.directory.as_fd(),
        probe_name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|_| {
        "cannot create a file in the secret output parent directory (choose a writable root-owned directory)"
            .to_owned()
    })?;
    let mut probe_file = std::fs::File::from(probe);
    let result = (|| -> Result<(), String> {
        fchmod(&probe_file, Mode::from_raw_mode(0o600))
            .map_err(|_| "cannot set secret output directory probe mode".to_owned())?;
        probe_file
            .write_all(b"")
            .map_err(|_| "cannot write in the secret output parent directory".to_owned())?;
        probe_file
            .sync_all()
            .map_err(|_| "secret output directory does not support file fsync".to_owned())?;
        Ok(())
    })();
    drop(probe_file);
    let _ = unlinkat(
        output.directory.as_fd(),
        probe_name.as_str(),
        AtFlags::empty(),
    );
    result?;
    fsync(output.directory.as_fd())
        .map_err(|_| "secret output directory does not support directory fsync".to_owned())?;
    Ok(output)
}

fn resolve_api_base(explicit: Option<&str>) -> Result<reqwest::Url, String> {
    let raw = explicit
        .map(str::to_owned)
        .or_else(|| std::env::var("O3K_API_URL").ok())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_API_BASE.to_owned());
    let url =
        reqwest::Url::parse(&raw).map_err(|_| "API URL must be a valid absolute URL".to_owned())?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("API URL must not contain credentials, query, or fragment".to_owned());
    }
    if url.host_str().is_none() {
        return Err("API URL must include a host".to_owned());
    }
    match url.scheme() {
        "http" => {
            let host = url.host_str().unwrap_or_default();
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let loopback = host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| address.is_loopback());
            if !loopback {
                return Err(
                    "plaintext HTTP is refused for non-loopback API destinations".to_owned(),
                );
            }
        }
        "https" => {}
        _ => return Err("API URL must use http:// or https://".to_owned()),
    }
    Ok(url)
}

fn bootstrap_endpoint(base: &reqwest::Url) -> Result<reqwest::Url, String> {
    let mut endpoint = base.clone();
    let base_path = endpoint.path().trim_end_matches('/');
    let path = if base_path.is_empty() {
        BOOTSTRAP_PATH_SUFFIX.to_owned()
    } else {
        format!("{base_path}{BOOTSTRAP_PATH_SUFFIX}")
    };
    endpoint.set_path(&path);
    Ok(endpoint)
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "failed to build the async runtime".to_owned())
}

async fn post_bootstrap(
    endpoint: &reqwest::Url,
    secret: &str,
    body: &serde_json::Value,
) -> Result<(u16, serde_json::Value), String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|_| "cannot build the bootstrap HTTP client".to_owned())?;
    let response = client
        .post(endpoint.clone())
        .header(BOOTSTRAP_HEADER, secret)
        .json(body)
        .send()
        .await
        .map_err(|_| "bootstrap API request failed".to_owned())?;
    let status = response.status().as_u16();
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err("bootstrap API response exceeds the bounded size".to_owned());
    }
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "cannot read the bootstrap API response".to_owned())?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err("bootstrap API response exceeds the bounded size".to_owned());
        }
        bytes.extend_from_slice(&chunk);
    }
    let parsed: Option<serde_json::Value> = serde_json::from_slice(&bytes).ok();
    if status != 200 {
        let code = parsed
            .as_ref()
            .and_then(|value| value.get("code"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        return Err(format!(
            "bootstrap operator rejected (status {status}, code {code})"
        ));
    }
    let value = parsed
        .ok_or_else(|| format!("bootstrap API returned a non-JSON body (status {status})"))?;
    Ok((status, value))
}

/// Writes the disclosed secret exactly once to a new root-owned mode-0600
/// regular file created relative to the retained preflighted parent dirfd with
/// `O_CREAT | O_EXCL | O_NOFOLLOW`, then fsyncs both the file and that
/// directory descriptor; cleanup is also dirfd-relative.
fn write_secret_exclusive(output: &PreflightedSecretOutput, secret: &str) -> Result<(), String> {
    let fd = openat(
        output.directory.as_fd(),
        output.file_name.as_os_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|error| {
        if error == rustix::io::Errno::EXIST {
            "refusing to overwrite the existing secret output path; choose a new nonexistent --secret-out path (a committed bootstrap never rediscloses its secret; recover with authenticated credential rotation or a clean rebuild)"
                .to_owned()
        } else {
            "cannot create the secret output file (choose a new nonexistent --secret-out path in a writable root-owned directory)"
                .to_owned()
        }
    })?;
    let mut file = std::fs::File::from(fd);
    let result = (|| -> Result<(), String> {
        fchmod(&file, Mode::from_raw_mode(0o600))
            .map_err(|_| "cannot set secret output file mode".to_owned())?;
        let stat = fstat(&file).map_err(|_| "cannot inspect secret output file".to_owned())?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
            || stat.st_uid != 0
            || stat.st_mode & 0o777 != 0o600
            || stat.st_nlink != 1
        {
            return Err(
                "secret output file is not a root-owned single-link mode-0600 regular file"
                    .to_owned(),
            );
        }
        file.write_all(secret.as_bytes())
            .map_err(|_| "cannot write secret output file".to_owned())?;
        file.sync_all()
            .map_err(|_| "cannot persist secret output file".to_owned())?;
        Ok(())
    })();
    drop(file);
    let result = result.and_then(|()| {
        fsync(output.directory.as_fd())
            .map_err(|_| "cannot persist secret output directory".to_owned())
    });
    if result.is_err() {
        let _ = unlinkat(
            output.directory.as_fd(),
            output.file_name.as_os_str(),
            AtFlags::empty(),
        );
    }
    result
}

fn redact_response(
    mut value: serde_json::Value,
) -> Result<(serde_json::Value, Option<String>), String> {
    let serde_json::Value::Object(object) = &mut value else {
        return Err("bootstrap API returned a malformed response".to_owned());
    };
    let secret = match object.remove("secret") {
        Some(serde_json::Value::String(secret)) if !secret.is_empty() => Some(secret),
        Some(_) => return Err("bootstrap API returned a malformed secret member".to_owned()),
        None => None,
    };
    Ok((value, secret))
}

pub fn bootstrap_operator(
    operator_name: &str,
    request_id: &str,
    secret_out: &Path,
    api_url: Option<&str>,
) -> Result<(), String> {
    if geteuid().as_raw() != 0 {
        return Err(
            "bootstrap operator is a local installation-owner operation and requires root"
                .to_owned(),
        );
    }
    if !valid_operator_name(operator_name) {
        return Err(
            "operator name must be 1..=256 UTF-8 bytes with no control characters or leading/trailing whitespace"
                .to_owned(),
        );
    }
    if !valid_request_id(request_id) {
        return Err(
            "request id must be 1..=128 UTF-8 bytes with no C0/DEL control characters".to_owned(),
        );
    }
    let installation = crate::ea_installation::verify_local_identity().map_err(|reason| {
        format!("Early Access installation identity verification failed: {reason}")
    })?;
    let secret = crate::bootstrap_cli::resolve_secret(
        std::env::var("O3K_BOOTSTRAP_SECRET").ok(),
        std::env::var("O3K_BOOTSTRAP_SECRET_FILE").ok(),
    )?;
    let endpoint = bootstrap_endpoint(&resolve_api_base(api_url)?)?;
    let preflighted_output = preflight_secret_output(secret_out)?;
    let body = serde_json::json!({
        "request_id": request_id,
        "installation_id": installation.installation_id,
        "site_id": installation.site_id,
        "operator_name": operator_name,
    });
    let (_, value) = runtime()?.block_on(post_bootstrap(&endpoint, &secret, &body))?;
    let (redacted, disclosed) = redact_response(value)?;
    if let Some(disclosed) = disclosed {
        write_secret_exclusive(&preflighted_output, &disclosed)?;
    }
    let rendered = serde_json::to_string(&redacted)
        .map_err(|_| "cannot render the redacted bootstrap result".to_owned())?;
    println!("{rendered}");
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn secret_resolution_rejects_empty_and_crlf_without_trimming() {
        assert!(resolve_secret(Some(String::new()), None).is_err());
        assert!(resolve_secret(Some("secret\r\n".to_owned()), None).is_err());
        assert!(resolve_secret(Some("secret\n".to_owned()), None).is_err());
        assert!(resolve_secret(Some("secret\x00".to_owned()), None).is_err());
        assert_eq!(
            resolve_secret(Some(" secret ".to_owned()), None).unwrap(),
            " secret "
        );
        assert!(resolve_secret(None, None).is_err());

        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        std::fs::write(&path, "file-secret\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(resolve_secret(None, Some(path.to_string_lossy().into_owned())).is_err());
        std::fs::write(&path, "").unwrap();
        assert!(resolve_secret(None, Some(path.to_string_lossy().into_owned())).is_err());
        std::fs::write(&path, "file-secret").unwrap();
        assert_eq!(
            resolve_secret(None, Some(path.to_string_lossy().into_owned())).unwrap(),
            "file-secret"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(resolve_secret(None, Some(path.to_string_lossy().into_owned())).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("secret-link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(resolve_secret(None, Some(link.to_string_lossy().into_owned())).is_err());
        assert!(resolve_secret(None, Some(dir.path().to_string_lossy().into_owned())).is_err());
    }

    #[test]
    fn request_and_operator_validation_matches_contract() {
        assert!(valid_request_id("request-1"));
        assert!(valid_request_id(&"a".repeat(128)));
        assert!(!valid_request_id(""));
        assert!(!valid_request_id(&"a".repeat(129)));
        assert!(!valid_request_id("a\nb"));
        assert!(!valid_request_id("a\x7fb"));

        assert!(valid_operator_name("Initial Operator"));
        assert!(valid_operator_name(&"a".repeat(256)));
        assert!(!valid_operator_name(""));
        assert!(!valid_operator_name(" leading"));
        assert!(!valid_operator_name("trailing\n"));
        assert!(!valid_operator_name("tab\tinside"));
        assert!(!valid_operator_name(&"a".repeat(257)));
    }

    #[test]
    fn plaintext_non_loopback_is_refused_but_loopback_and_https_are_accepted() {
        assert!(resolve_api_base(Some("http://127.0.0.1:18080/o3k/v1")).is_ok());
        assert!(resolve_api_base(Some("http://127.0.0.2/o3k/v1")).is_ok());
        assert!(resolve_api_base(Some("http://[::1]:18080/o3k/v1")).is_ok());
        assert!(resolve_api_base(Some("http://localhost:18080/o3k/v1")).is_ok());
        assert!(resolve_api_base(Some("http://10.0.0.1:18080/o3k/v1")).is_err());
        assert!(resolve_api_base(Some("http://example.test/o3k/v1")).is_err());
        assert!(resolve_api_base(Some("https://example.test/o3k/v1")).is_ok());
        assert!(resolve_api_base(Some("http://user:pass@127.0.0.1/o3k/v1")).is_err());
        assert!(resolve_api_base(Some("http://127.0.0.1/o3k/v1?x=1")).is_err());
        let endpoint =
            bootstrap_endpoint(&resolve_api_base(Some("http://127.0.0.1:18080/o3k/v1/")).unwrap())
                .unwrap();
        assert_eq!(
            endpoint.as_str(),
            "http://127.0.0.1:18080/o3k/v1/bootstrap/operator"
        );
    }

    fn require_root_owned_tempdir(dir: &std::path::Path) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        if std::fs::metadata(dir).unwrap().uid() == 0 {
            true
        } else {
            eprintln!("skipping root-only secret-output preflight test for non-root UID");
            false
        }
    }

    #[test]
    fn secret_out_is_exclusive_root_0600_and_redaction_omits_secret() {
        let dir = tempfile::tempdir().unwrap();
        if !require_root_owned_tempdir(dir.path()) {
            return;
        }
        let path = dir.path().join("operator-secret");
        let preflight = preflight_secret_output(&path).unwrap();
        write_secret_exclusive(&preflight, "one-time-secret").unwrap();
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.uid(), 0);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one-time-secret");
        assert!(write_secret_exclusive(&preflight, "second").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one-time-secret");
        assert!(preflight_secret_output(&path).is_err());
        // Nonexistent parent and non-directory parent fail before any request.
        assert!(preflight_secret_output(&dir.path().join("missing").join("out")).is_err());
        let file_parent = dir.path().join("not-a-directory");
        std::fs::write(&file_parent, b"x").unwrap();
        let error = preflight_secret_output(&file_parent.join("out")).unwrap_err();
        assert!(error.contains("parent directory"), "{error}");
        // Preflight leaves no probe files behind.
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 2, "unexpected directory entries: {names:?}");

        let (redacted, secret) = redact_response(serde_json::json!({
            "operation_id": "op",
            "secret": "one-time-secret"
        }))
        .unwrap();
        assert_eq!(secret.as_deref(), Some("one-time-secret"));
        assert!(redacted.get("secret").is_none());
        assert_eq!(redacted["operation_id"], "op");

        let (replay, secret) = redact_response(serde_json::json!({"operation_id": "op"})).unwrap();
        assert!(secret.is_none());
        assert_eq!(replay["operation_id"], "op");
    }

    #[test]
    fn secret_out_preflight_rejects_unsafe_parent_and_symlink_components() {
        use std::os::unix::fs::{PermissionsExt as _, chown, symlink};
        let dir = tempfile::tempdir().unwrap();
        if !require_root_owned_tempdir(dir.path()) {
            return;
        }
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        let safe = dir.path().join("safe");
        std::fs::create_dir(&safe).unwrap();
        std::fs::set_permissions(&safe, std::fs::Permissions::from_mode(0o750)).unwrap();
        let output = preflight_secret_output(&safe.join("out")).unwrap();
        drop(output);
        assert!(!safe.join("out").exists());

        for mode in [0o770, 0o775, 0o777] {
            let writable = dir.path().join(format!("writable-{mode:o}"));
            std::fs::create_dir(&writable).unwrap();
            std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(mode)).unwrap();
            let error = preflight_secret_output(&writable.join("out")).unwrap_err();
            assert!(
                error.contains("root-owned") && error.contains("group/other writable"),
                "{error}"
            );
            assert!(std::fs::read_dir(&writable).unwrap().next().is_none());
        }

        let foreign = dir.path().join("foreign");
        std::fs::create_dir(&foreign).unwrap();
        std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o700)).unwrap();
        chown(&foreign, Some(65534), Some(65534)).unwrap();
        let error = preflight_secret_output(&foreign.join("out")).unwrap_err();
        assert!(error.contains("root-owned"), "{error}");
        chown(&foreign, Some(0), Some(0)).unwrap();

        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.path().join("link");
        symlink(&real, &link).unwrap();
        let error = preflight_secret_output(&link.join("out")).unwrap_err();
        assert!(error.contains("symlink"), "{error}");
        assert!(std::fs::read_dir(&real).unwrap().next().is_none());

        let missing_target = dir.path().join("missing-target");
        let final_link = dir.path().join("final-link");
        symlink(&missing_target, &final_link).unwrap();
        let error = preflight_secret_output(&final_link).unwrap_err();
        assert!(error.contains("refusing to overwrite"), "{error}");
    }

    #[test]
    fn preflighted_secret_out_dirfd_prevents_parent_and_destination_replacement() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let dir = tempfile::tempdir().unwrap();
        if !require_root_owned_tempdir(dir.path()) {
            return;
        }
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        let parent = dir.path().join("original-parent");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let preflight = preflight_secret_output(&parent.join("secret")).unwrap();
        let moved = dir.path().join("moved-parent");
        std::fs::rename(&parent, &moved).unwrap();
        let attacker = dir.path().join("attacker");
        std::fs::create_dir(&attacker).unwrap();
        std::fs::set_permissions(&attacker, std::fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&attacker, &parent).unwrap();
        write_secret_exclusive(&preflight, "replacement-safe").unwrap();
        assert_eq!(
            std::fs::read_to_string(moved.join("secret")).unwrap(),
            "replacement-safe"
        );
        assert!(!attacker.join("secret").exists());

        let destination_parent = dir.path().join("destination-parent");
        std::fs::create_dir(&destination_parent).unwrap();
        std::fs::set_permissions(&destination_parent, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let destination = destination_parent.join("secret");
        let preflight_destination = preflight_secret_output(&destination).unwrap();
        std::fs::write(&destination, "victim").unwrap();
        assert!(write_secret_exclusive(&preflight_destination, "must-not-overwrite").is_err());
        assert_eq!(std::fs::read_to_string(&destination).unwrap(), "victim");
    }
}
