//! SPEC-0052 §8 check-12 Early Access real-process coverage.
//!
//! Spawns the production `o3kd` binary inside a private mount namespace with a
//! root-owned installation-local identity fixture, a canonical `/var/lib/o3k`
//! data root, `/etc/o3k` trust files, a legacy `/etc/passwd` service entry, and
//! a disposable PostgreSQL 16 database. Exercises bootstrap gates, concurrent
//! first-operator races, rollback/crash/unknown-outcome windows, replay after
//! disable, token verification fencing, native TTL bounds, governance durable
//! replay across restart, and the root-only `o3k bootstrap operator` CLI.
//!
//! Run explicitly with root and PostgreSQL:
//!
//! ```text
//! O3K_DATABASE_URL=postgresql://... cargo test -p o3kd \
//!   --test check12_ea_operator_bootstrap_process -- --ignored --nocapture
//! ```
#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use reqwest::{Client, Method, StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::{
    fs,
    net::{SocketAddr, TcpListener},
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener as TokioTcpListener, TcpStream as TokioTcpStream},
    sync::oneshot,
};

const PASSWORD: &str = "check12-ea-bootstrap-password-not-a-secret";
const SIGNING_KEY: &str = "check12-ea-token-signing-key-0123456789abcdef";
const CURSOR_KEY: &str = "check12-ea-native-cursor-signing-key-0123456789abcdef";
const BOOTSTRAP_SECRET: &str = "check12-ea-bootstrap-secret-not-a-secret";
const RELEASE_VERSION: &str = "v0.4.1-check12";
const RELEASE_SHA256: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const INSTALLATION_ID: &str = "018f1f6d-7b7a-4cc2-9c1a-529c02c89a43";
const SITE_ID: &str = "018f1f6d-7b7a-4cc2-9c1a-529c02c89a44";
const OTHER_UUID_V4: &str = "018f1f6d-7b7a-4cc2-9c1a-529c02c89a45";
const NON_V4_UUID: &str = "018f1f6d-7b7a-7cc2-9c1a-529c02c89a43";
const INSTALLATION_KEY_SEED: [u8; 32] = [0x5a; 32];
const ADMIN_PROJECT_ID: &str = "eba29e2d-53de-461d-ae91-ede7402713cb";
const NATIVE_BASE: &str = "/o3k/v1";
const GOV: &str = "/o3k/v1/operator/governance";

fn ephemeral_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral");
    let port = listener.local_addr().expect("local address").port();
    drop(listener);
    port
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .unwrap_or_else(|error| panic!("chmod {}: {error}", path.display()));
}

fn root_file(path: &Path, bytes: &[u8], mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .unwrap_or_else(|error| panic!("mkdir {}: {error}", parent.display()));
        std::os::unix::fs::chown(parent, Some(0), Some(0))
            .unwrap_or_else(|error| panic!("chown {}: {error}", parent.display()));
        set_mode(parent, 0o755);
    }
    fs::write(path, bytes).unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
    std::os::unix::fs::chown(path, Some(0), Some(0))
        .unwrap_or_else(|error| panic!("chown {}: {error}", path.display()));
    set_mode(path, mode);
}

fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn assert_canonical_uuid(value: &str) {
    assert_eq!(value.len(), 36, "UUID must be 36 characters: {value}");
    for (index, byte) in value.bytes().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            assert_eq!(byte, b'-', "UUID dash position: {value}");
        } else {
            assert!(
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
                "UUID must be canonical lowercase hex: {value}"
            );
        }
    }
}

fn strip_secret(mut value: Value) -> Value {
    value
        .as_object_mut()
        .expect("snapshot object")
        .remove("secret");
    value
}

fn assert_bootstrap_snapshot(snapshot: &Value, operator_name: &str) {
    let mut keys: Vec<&str> = snapshot
        .as_object()
        .expect("snapshot object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "credential",
            "operation_id",
            "operator_assignment",
            "principal"
        ]
    );
    assert_canonical_uuid(snapshot["operation_id"].as_str().expect("operation_id"));
    let principal = snapshot["principal"].as_object().expect("principal");
    assert_eq!(principal["domain_id"], "default");
    assert_eq!(principal["name"], operator_name);
    assert_eq!(principal["kind"], "user");
    assert_eq!(principal["enabled"], true);
    assert_canonical_uuid(principal["id"].as_str().expect("principal id"));
    let credential = snapshot["credential"].as_object().expect("credential");
    assert_eq!(credential["kind"], "password");
    assert_eq!(credential["status"], "active");
    assert_eq!(credential["disclosure_state"], "disclosure-committed");
    assert_eq!(
        credential["principal_id"], snapshot["principal"]["id"],
        "credential must bind the new principal"
    );
    assert_canonical_uuid(credential["id"].as_str().expect("credential id"));
    let assignment = snapshot["operator_assignment"]
        .as_object()
        .expect("operator assignment");
    assert_eq!(assignment["profile"], "operator-console");
    assert_eq!(assignment["enabled"], true);
    assert_eq!(
        assignment["principal_id"], snapshot["principal"]["id"],
        "assignment must bind the new principal"
    );
    assert_canonical_uuid(assignment["id"].as_str().expect("assignment id"));
}

struct PgFixture {
    admin_url: String,
    database: String,
    url: String,
}

impl PgFixture {
    async fn new() -> Self {
        let base_url = std::env::var("O3K_DATABASE_URL").expect(
            "check-12 EA real-process tests require O3K_DATABASE_URL pointing at PostgreSQL",
        );
        let parsed = url::Url::parse(&base_url).expect("parse O3K_DATABASE_URL");
        let database = format!("o3k_check12_ea_{}", uuid::Uuid::now_v7().simple());
        let mut admin = parsed.clone();
        admin.set_path("/postgres");
        let admin_url = admin.to_string();
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&admin_url)
            .await
            .expect("connect PostgreSQL admin database");
        sqlx::query(&format!("CREATE DATABASE {database}"))
            .execute(&pool)
            .await
            .expect("create disposable check-12 database");
        pool.close().await;
        let mut target = parsed;
        target.set_path(&format!("/{database}"));
        Self {
            admin_url,
            database,
            url: target.to_string(),
        }
    }

    async fn dispose(&self) {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&self.admin_url)
            .await
            .expect("connect PostgreSQL admin for disposal");
        let _ = sqlx::query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = $1 AND pid <> pg_backend_pid()",
        )
        .bind(&self.database)
        .execute(&pool)
        .await;
        sqlx::query(&format!("DROP DATABASE {} WITH (FORCE)", self.database))
            .execute(&pool)
            .await
            .expect("drop disposable check-12 database");
        pool.close().await;
    }
}

#[derive(Debug, Clone, Serialize)]
struct FixturePayload {
    format: String,
    profile: String,
    authority: String,
    backend: String,
    installation_id: String,
    site_id: String,
    release_version: String,
    release_artifact_sha256: String,
    data_root: String,
    config_root: String,
    data_root_device: u64,
    data_root_inode: u64,
    config_root_device: u64,
    config_root_inode: u64,
}

struct EaFixture {
    root: PathBuf,
    var_dir: PathBuf,
    config_dir_host: PathBuf,
    pg: PgFixture,
}

impl EaFixture {
    async fn new() -> Self {
        let pg = PgFixture::new().await;
        let root = PathBuf::from(format!("/var/lib/o3k-check12-{}", uuid::Uuid::now_v7()));
        fs::create_dir(&root).expect("create fixture root under /var/lib");
        std::os::unix::fs::chown(&root, Some(0), Some(0)).expect("chown fixture root");
        set_mode(&root, 0o755);

        let var_dir = root.join("var");
        let etc_dir = var_dir.join("etc-fixture");
        let config_dir_host = etc_dir.join("o3k");
        let share_dir = var_dir.join("share-fixture");
        let ssl_dir = etc_dir.join("ssl");
        let data_dir_host = var_dir.join("o3k");
        for dir in [&var_dir, &etc_dir, &config_dir_host, &share_dir, &ssl_dir] {
            fs::create_dir_all(dir)
                .unwrap_or_else(|error| panic!("mkdir {}: {error}", dir.display()));
            std::os::unix::fs::chown(dir, Some(0), Some(0))
                .unwrap_or_else(|error| panic!("chown {}: {error}", dir.display()));
            set_mode(dir, 0o755);
        }
        fs::create_dir(&data_dir_host).expect("create /var/lib/o3k fixture");
        std::os::unix::fs::chown(&data_dir_host, Some(0), Some(0)).expect("chown data root");
        set_mode(&data_dir_host, 0o700);

        root_file(
            &etc_dir.join("passwd"),
            b"root:x:0:0:root:/root:/bin/sh\no3k:x:900:900::/var/lib/o3k:/usr/sbin/nologin\n",
            0o644,
        );
        root_file(&etc_dir.join("group"), b"root:x:0:\no3k:x:900:\n", 0o644);
        root_file(
            &share_dir.join("release-manifest.json"),
            &serde_json::to_vec(&json!({
                "profile_id": "o3k-early-access-v1",
                "installation_security_profile": "early-access-v1",
                "installation_authority": "installation-local",
                "version": RELEASE_VERSION,
                "release_artifact_sha256": RELEASE_SHA256,
            }))
            .expect("manifest JSON"),
            0o644,
        );

        let data_meta = fs::metadata(&data_dir_host).expect("stat fixture data root");
        let config_meta = fs::metadata(&config_dir_host).expect("stat fixture config root");
        let payload = FixturePayload {
            format: "o3k-installation-identity-v1".to_owned(),
            profile: "early-access-v1".to_owned(),
            authority: "installation-local".to_owned(),
            backend: "postgresql".to_owned(),
            installation_id: INSTALLATION_ID.to_owned(),
            site_id: SITE_ID.to_owned(),
            release_version: RELEASE_VERSION.to_owned(),
            release_artifact_sha256: RELEASE_SHA256.to_owned(),
            data_root: "/var/lib/o3k".to_owned(),
            config_root: "/etc/o3k".to_owned(),
            data_root_device: data_meta.dev(),
            data_root_inode: data_meta.ino(),
            config_root_device: config_meta.dev(),
            config_root_inode: config_meta.ino(),
        };
        let signing = SigningKey::from_bytes(&INSTALLATION_KEY_SEED);
        let canonical = serde_jcs::to_vec(&payload).expect("JCS canonical payload");
        let envelope = json!({
            "payload": payload,
            "verification_key": hex::encode(signing.verifying_key().as_bytes()),
            "signature": hex::encode(signing.sign(&canonical).to_bytes()),
        });
        root_file(
            &config_dir_host.join("installation-local.key"),
            &signing.verifying_key().to_bytes(),
            0o644,
        );
        root_file(
            &config_dir_host.join("installation-identity.json"),
            &serde_json::to_vec(&envelope).expect("identity JSON"),
            0o644,
        );

        Self {
            root,
            var_dir,
            config_dir_host,
            pg,
        }
    }

    fn namespace_script(&self, command: &str) -> String {
        format!(
            "set -u; mount --make-rprivate / || exit 70; \
             mount --bind {var} /var/lib || exit 71; \
             mount --bind /etc/ssl /var/lib/etc-fixture/ssl || exit 72; \
             mount --rbind /var/lib/etc-fixture /etc || exit 73; \
             mount -t tmpfs tmpfs /usr/local/share || exit 74; \
             chmod 755 /usr/local/share || exit 74; \
             mkdir /usr/local/share/o3k || exit 74; \
             mount --bind /var/lib/share-fixture /usr/local/share/o3k || exit 75; \
             exec {command}",
            var = self.var_dir.display(),
        )
    }

    fn spawn_daemon(&self, port: u16, log_path: &Path) -> Child {
        let log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .expect("open daemon log");
        let script = self.namespace_script(&format!(
            "{} --listen-addr 127.0.0.1:{port}",
            env!("CARGO_BIN_EXE_o3kd"),
        ));
        Command::new("unshare")
            .args(["--mount", "--", "sh", "-c", &script])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("O3K_LISTEN_ADDR", format!("127.0.0.1:{port}"))
            .env("O3K_DATA_DIR", "/var/lib/o3k")
            .env("O3K_PROVIDER", "fake")
            .env("O3K_BOOTSTRAP_PASSWORD", PASSWORD)
            .env("O3K_BOOTSTRAP_SECRET", BOOTSTRAP_SECRET)
            .env("O3K_TOKEN_SIGNING_KEY", SIGNING_KEY)
            .env("O3K_NATIVE_CURSOR_HMAC_KEY", CURSOR_KEY)
            .env("O3K_LOG_FILTER", "warn")
            .env("O3K_DATABASE_BACKEND", "postgres")
            .env("O3K_DATABASE_URL", &self.pg.url)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().expect("clone log")))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("spawn namespaced o3kd")
    }

    fn run_cli_in_namespace(&self, env_vars: &[(&str, &str)], args: &[String]) -> Output {
        let binary = Path::new(env!("CARGO_BIN_EXE_o3kd")).with_file_name("o3k");
        assert!(
            binary.is_file(),
            "o3k CLI binary not built at {}; run `cargo build -p o3k --bin o3k` before targeted EA tests",
            binary.display()
        );
        let joined_args = args
            .iter()
            .map(|arg| sh_quote(arg))
            .collect::<Vec<_>>()
            .join(" ");
        let script = self.namespace_script(&format!(
            "{} {joined_args}",
            sh_quote(&binary.to_string_lossy())
        ));
        let mut command = Command::new("unshare");
        command
            .args(["--mount", "--", "sh", "-c", &script])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        for (key, value) in env_vars {
            command.env(key, value);
        }
        command.output().expect("run o3k CLI in mount namespace")
    }

    async fn pool(&self) -> PgPool {
        PgPoolOptions::new()
            .max_connections(4)
            .connect(&self.pg.url)
            .await
            .expect("connect fixture PostgreSQL database")
    }

    fn tamper_identity_signature(&self) {
        let path = self.config_dir_host.join("installation-identity.json");
        let bytes = fs::read(&path).expect("read fixture identity");
        let mut value: Value = serde_json::from_slice(&bytes).expect("identity JSON");
        value["signature"] = Value::String("0".repeat(128));
        fs::write(
            &path,
            serde_json::to_vec(&value).expect("tampered identity JSON"),
        )
        .expect("write tampered fixture identity");
        set_mode(&path, 0o644);
    }

    async fn dispose(self) {
        let _ = fs::remove_dir_all(&self.root);
        self.pg.dispose().await;
    }
}

impl Drop for EaFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

async fn wait_healthy(client: &Client, base: &str, log_path: &Path, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some(status) = child.try_wait().expect("poll o3kd") {
            let log = fs::read_to_string(log_path).unwrap_or_default();
            panic!("o3kd exited before readiness ({status}):\n{log}");
        }
        if let Ok(response) = client.get(format!("{base}/healthz")).send().await
            && response.status().is_success()
        {
            return;
        }
        if Instant::now() >= deadline {
            let log = fs::read_to_string(log_path).unwrap_or_default();
            panic!(
                "o3kd did not become healthy; log tail:\n{}",
                log.lines()
                    .rev()
                    .take(60)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn stop_gracefully(mut child: Child) {
    let _ = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait().expect("wait for o3kd") {
            assert!(status.success(), "o3kd did not shut down cleanly: {status}");
            return;
        }
        assert!(Instant::now() < deadline, "o3kd did not stop after SIGTERM");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn kill_hard(mut child: Child) {
    let _ = Command::new("kill")
        .args(["-KILL", &child.id().to_string()])
        .status();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if child.try_wait().expect("wait for killed o3kd").is_some() {
            return;
        }
        assert!(Instant::now() < deadline, "o3kd did not die after SIGKILL");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn send_json(
    client: &Client,
    method: Method,
    url: String,
    bearer: Option<&str>,
    body: Option<Value>,
) -> reqwest::Response {
    let mut request = client.request(method, url);
    if let Some(token) = bearer {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    request.send().await.expect("HTTP request")
}

async fn compat_request(
    client: &Client,
    method: Method,
    url: String,
    token: &str,
) -> reqwest::Response {
    client
        .request(method, url)
        .header("x-auth-token", token)
        .send()
        .await
        .expect("compatibility HTTP request")
}

async fn expect_problem(
    response: reqwest::Response,
    expected_status: StatusCode,
    expected_code: Option<&str>,
) -> Value {
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let text = response.text().await.expect("problem body");
    assert_eq!(status, expected_status, "problem body: {text}");
    assert!(
        content_type.starts_with("application/problem+json"),
        "expected problem+json, got {content_type:?}; body: {text}"
    );
    let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    if let Some(code) = expected_code {
        assert_eq!(value["code"], code, "problem body: {text}");
    }
    value
}

async fn expect_json(response: reqwest::Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = response.bytes().await.expect("response body");
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn post_bootstrap_http(
    client: &Client,
    base: &str,
    secret_header: Option<reqwest::header::HeaderValue>,
    body: Vec<u8>,
    correlation: &str,
) -> reqwest::Response {
    let mut request = client
        .post(format!("{base}{NATIVE_BASE}/bootstrap/operator"))
        .header("content-type", "application/json")
        .header("X-Request-Id", correlation)
        .body(body);
    if let Some(secret) = secret_header {
        request = request.header("X-O3K-Bootstrap-Secret", secret);
    }
    request.send().await.expect("bootstrap HTTP request")
}

fn bootstrap_body(request_id: &str, installation_id: &str, site_id: &str, name: &str) -> Value {
    json!({
        "request_id": request_id,
        "installation_id": installation_id,
        "site_id": site_id,
        "operator_name": name,
    })
}

async fn post_bootstrap(
    client: &Client,
    base: &str,
    secret: Option<&str>,
    body: Value,
) -> reqwest::Response {
    post_bootstrap_http(
        client,
        base,
        secret.map(|secret| reqwest::header::HeaderValue::from_str(secret).expect("secret header")),
        serde_json::to_vec(&body).expect("bootstrap body"),
        "check12-ea-bootstrap-corr",
    )
    .await
}

async fn expect_bootstrap_winner(response: reqwest::Response) -> (Value, String) {
    let status = response.status();
    let cache_control = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let text = response.text().await.expect("bootstrap body");
    assert_eq!(status, StatusCode::OK, "bootstrap response: {text}");
    assert_eq!(cache_control.as_deref(), Some("no-store"));
    let value: Value = serde_json::from_str(&text).expect("bootstrap JSON");
    let secret = value["secret"]
        .as_str()
        .expect("winning bootstrap secret")
        .to_owned();
    assert_eq!(secret.len(), 43, "secret must be 43 base64url characters");
    assert!(
        secret
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "secret must be base64url without padding"
    );
    let snapshot = strip_secret(value);
    assert_bootstrap_snapshot(&snapshot, snapshot["principal"]["name"].as_str().unwrap());
    (snapshot, secret)
}

fn jwt_claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("JWT payload segment");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url JWT payload");
    serde_json::from_slice(&bytes).expect("JWT claims JSON")
}

fn jwt_ttl_seconds(token: &str) -> i64 {
    let claims = jwt_claims(token);
    claims["expires"].as_i64().expect("expires claim")
        - claims["issued"].as_i64().expect("issued claim")
}

fn assert_native_token_schema(body: &Value) -> &str {
    let token = body["token"].as_object().expect("token object");
    let mut keys: Vec<&str> = token.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["expires_at", "id", "issued_at", "project", "user"]);
    let project = token["project"].as_object().expect("project object");
    let mut project_keys: Vec<&str> = project.keys().map(String::as_str).collect();
    project_keys.sort_unstable();
    assert_eq!(project_keys, ["domain", "id", "name"]);
    let user = token["user"].as_object().expect("user object");
    let mut user_keys: Vec<&str> = user.keys().map(String::as_str).collect();
    user_keys.sort_unstable();
    assert_eq!(user_keys, ["domain", "id", "name", "password_expires_at"]);
    token["id"].as_str().expect("token id")
}

fn assert_native_system_token_schema(body: &Value) -> &str {
    let token = body["token"].as_object().expect("token object");
    let mut keys: Vec<&str> = token.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["expires_at", "id", "issued_at", "system", "user"]);
    assert_eq!(token["system"], json!({"all": true}));
    let user = token["user"].as_object().expect("user object");
    let mut user_keys: Vec<&str> = user.keys().map(String::as_str).collect();
    user_keys.sort_unstable();
    assert_eq!(user_keys, ["domain", "id", "name", "password_expires_at"]);
    token["id"].as_str().expect("token id")
}

async fn issue_system_token(
    client: &Client,
    base: &str,
    principal_id: &str,
    secret: &str,
) -> Value {
    let response = client
        .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
        .json(&json!({
            "auth": {
                "method": "password",
                "password": {"user_id": principal_id, "password": secret},
                "scope": {"kind": "system"}
            }
        }))
        .send()
        .await
        .expect("system token exchange");
    let status = response.status();
    let cache_control = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let text = response.text().await.expect("token body");
    assert_eq!(status, StatusCode::CREATED, "system token: {text}");
    assert_eq!(cache_control.as_deref(), Some("no-store"));
    serde_json::from_str(&text).expect("system token JSON")
}

async fn scalar_count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("scalar count")
}

async fn bootstrap_state_counts(pool: &PgPool) -> (i64, i64, i64, i64, i64) {
    (
        scalar_count(pool, "SELECT COUNT(*) FROM installation_operator_bootstrap").await,
        scalar_count(
            pool,
            "SELECT COUNT(*) FROM governance_requests WHERE action = 'governance:BootstrapInitialOperator'",
        )
        .await,
        scalar_count(
            pool,
            "SELECT COUNT(*) FROM audit_events WHERE action = 'governance:BootstrapInitialOperator'",
        )
        .await,
        scalar_count(
            pool,
            "SELECT COUNT(*) FROM governance_credentials WHERE kind = 'password'",
        )
        .await,
        scalar_count(pool, "SELECT COUNT(*) FROM operator_assignments").await,
    )
}

fn http_body(raw: &[u8]) -> Vec<u8> {
    let header_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("HTTP header terminator")
        + 4;
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
    let body = &raw[header_end..];
    if headers.contains("transfer-encoding: chunked") {
        let mut decoded = Vec::new();
        let mut cursor = 0usize;
        loop {
            let line_end = body[cursor..]
                .windows(2)
                .position(|window| window == b"\r\n")
                .expect("chunk line end")
                + cursor;
            let size = usize::from_str_radix(
                std::str::from_utf8(&body[cursor..line_end])
                    .expect("chunk size utf8")
                    .trim(),
                16,
            )
            .expect("chunk size");
            cursor = line_end + 2;
            if size == 0 {
                break;
            }
            decoded.extend_from_slice(&body[cursor..cursor + size]);
            cursor += size + 2;
        }
        decoded
    } else {
        body.to_vec()
    }
}

async fn read_http_message(stream: &mut TokioTcpStream) -> Vec<u8> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await.expect("read HTTP bytes");
        if read == 0 {
            return buffer;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let header_end = position + 4;
            let headers = String::from_utf8_lossy(&buffer[..header_end]).to_ascii_lowercase();
            if let Some(length) = headers.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            }) {
                if buffer.len() >= header_end + length {
                    buffer.truncate(header_end + length);
                    return buffer;
                }
            } else if headers.contains("transfer-encoding: chunked") {
                let body = &buffer[header_end..];
                if body.windows(5).any(|window| window == b"0\r\n\r\n") {
                    return buffer;
                }
            } else {
                return buffer;
            }
        }
    }
}

// ── 1. Selected EA but unverified startup is not ready ────────────────────

#[tokio::test]
#[ignore = "requires root, unshare(1), Linux mount namespace, and O3K_DATABASE_URL PostgreSQL; run explicitly with --ignored"]
async fn check12_ea_unverified_startup_not_ready() {
    if rustix::process::geteuid().as_raw() != 0 {
        panic!("check-12 EA real-process tests require root");
    }
    let fixture = EaFixture::new().await;
    fixture.tamper_identity_signature();
    let port = ephemeral_port();
    let log_path = fixture.root.join("unverified.log");
    let mut child = fixture.spawn_daemon(port, &log_path);

    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll unverified o3kd") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "selected EA with invalid identity unexpectedly kept running"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(
        !status.success(),
        "selected EA with invalid identity must exit non-zero, got {status}"
    );
    assert!(
        std::net::TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_millis(250),
        )
        .is_err(),
        "unverified EA daemon must not bind the API listener"
    );
    let log = fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        log.contains("signature is invalid") || log.contains("Early Access"),
        "startup refusal should report the installation identity failure:\n{log}"
    );
    let pool = fixture.pool().await;
    let tables = scalar_count(
        &pool,
        "SELECT COUNT(*) FROM pg_tables WHERE schemaname = 'public'",
    )
    .await;
    assert_eq!(
        tables, 0,
        "unverified EA daemon must exit before opening canonical state"
    );
    fixture.dispose().await;
}

// ── 2. Bootstrap gates, duplicate-name pre-check, normalization, commit ──

#[tokio::test]
#[ignore = "requires root, unshare(1), Linux mount namespace, and O3K_DATABASE_URL PostgreSQL; run explicitly with --ignored"]
async fn check12_ea_bootstrap_gates_and_commit_invariants() {
    if rustix::process::geteuid().as_raw() != 0 {
        panic!("check-12 EA real-process tests require root");
    }
    let fixture = EaFixture::new().await;
    let port = ephemeral_port();
    let base = format!("http://127.0.0.1:{port}");
    let log_path = fixture.root.join("gates.log");
    let client = Client::new();
    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let pool = fixture.pool().await;

    // Secret authentication precedes body/state: missing, wrong, empty, and
    // control-bearing values are 401 even with malformed JSON.
    let auth_failures: [(&str, Option<reqwest::header::HeaderValue>); 4] = [
        ("missing", None),
        (
            "wrong",
            Some(reqwest::header::HeaderValue::from_static("wrong-secret")),
        ),
        ("empty", Some(reqwest::header::HeaderValue::from_static(""))),
        (
            "control-tab",
            Some(
                reqwest::header::HeaderValue::from_bytes(b"bad\tvalue").expect("tab header value"),
            ),
        ),
    ];
    for (name, header) in auth_failures {
        let response = post_bootstrap_http(
            &client,
            &base,
            header,
            b"{not-json".to_vec(),
            "check12-auth-failure",
        )
        .await;
        expect_problem(response, StatusCode::UNAUTHORIZED, Some("UNAUTHORIZED")).await;
        let _ = name;
    }
    assert_eq!(
        bootstrap_state_counts(&pool).await,
        (0, 0, 0, 0, 0),
        "failed bootstrap auth must not write state"
    );

    let secret_header = || Some(reqwest::header::HeaderValue::from_static(BOOTSTRAP_SECRET));
    let mut invalid_bodies: Vec<(&str, Vec<u8>)> = Vec::new();
    invalid_bodies.push(("malformed", b"{".to_vec()));
    invalid_bodies.push(("empty", Vec::new()));
    invalid_bodies.push(("array", b"[]".to_vec()));
    invalid_bodies.push((
        "duplicate-key",
        br#"{"request_id":"r","request_id":"r","installation_id":"018f1f6d-7b7a-4cc2-9c1a-529c02c89a43","site_id":"018f1f6d-7b7a-4cc2-9c1a-529c02c89a44","operator_name":"Operator"}"#.to_vec(),
    ));
    invalid_bodies.push((
        "unknown-member",
        serde_json::to_vec(&json!({
            "request_id": "r",
            "installation_id": INSTALLATION_ID,
            "site_id": SITE_ID,
            "operator_name": "Operator",
            "role": "operator"
        }))
        .unwrap(),
    ));
    invalid_bodies.push((
        "cross-field-missing",
        serde_json::to_vec(&json!({
            "request_id": "r",
            "installation_id": INSTALLATION_ID,
            "site_id": SITE_ID
        }))
        .unwrap(),
    ));
    invalid_bodies.push((
        "wrong-type",
        serde_json::to_vec(&json!({
            "request_id": "r",
            "installation_id": INSTALLATION_ID,
            "site_id": SITE_ID,
            "operator_name": 7
        }))
        .unwrap(),
    ));
    for (name, request_id, name_value) in [
        ("empty-request-id", "", "Operator"),
        ("long-request-id", "request-id-too-long", "Operator"),
        ("control-request-id", "line\nbreak", "Operator"),
        ("del-request-id", "del\u{7f}break", "Operator"),
        ("leading-space-name", "sem-leading", " Leading"),
        ("trailing-space-name", "sem-trailing", "Trailing "),
        ("control-name", "sem-control", "Line\nBreak"),
        ("long-name", "sem-long", "Operator"),
    ] {
        let request_id_value = if name == "long-request-id" {
            "x".repeat(129)
        } else {
            request_id.to_owned()
        };
        let name_value = if name == "long-name" {
            "n".repeat(257)
        } else {
            name_value.to_owned()
        };
        invalid_bodies.push((
            name,
            serde_json::to_vec(&bootstrap_body(
                &request_id_value,
                INSTALLATION_ID,
                SITE_ID,
                &name_value,
            ))
            .unwrap(),
        ));
    }
    for (name, installation_id, site_id) in [
        ("non-v4-installation", NON_V4_UUID, SITE_ID),
        ("non-uuid-site", INSTALLATION_ID, "not-a-uuid"),
    ] {
        invalid_bodies.push((
            name,
            serde_json::to_vec(&bootstrap_body(
                "sem-uuid",
                installation_id,
                site_id,
                "Operator",
            ))
            .unwrap(),
        ));
    }
    invalid_bodies.push(("oversized", vec![b' '; 1_048_577]));
    for (_name, body) in invalid_bodies {
        let response = post_bootstrap_http(
            &client,
            &base,
            secret_header(),
            body,
            "check12-invalid-body",
        )
        .await;
        expect_problem(response, StatusCode::BAD_REQUEST, Some("BAD_REQUEST")).await;
    }
    assert_eq!(
        bootstrap_state_counts(&pool).await,
        (0, 0, 0, 0, 0),
        "invalid bootstrap bodies must not write state"
    );

    // Installation/site binding mismatch is 403 before replay reads/writes.
    for (name, installation_id, site_id) in [
        ("installation-mismatch", OTHER_UUID_V4, SITE_ID),
        ("site-mismatch", INSTALLATION_ID, OTHER_UUID_V4),
    ] {
        let response = post_bootstrap(
            &client,
            &base,
            Some(BOOTSTRAP_SECRET),
            bootstrap_body(
                "binding-mismatch",
                installation_id,
                site_id,
                "Binding Operator",
            ),
        )
        .await;
        expect_problem(response, StatusCode::FORBIDDEN, Some("FORBIDDEN")).await;
        let _ = name;
    }
    assert_eq!(
        bootstrap_state_counts(&pool).await,
        (0, 0, 0, 0, 0),
        "binding mismatch must not write state"
    );

    // Duplicate canonical names (seeded admin, a bootstrap-user named row, and
    // a service-role user) are 409 with no latch/pin/audit/upsert.
    sqlx::query(
        "INSERT INTO keystone_users (id, domain_id, name, password_hash, email, enabled, created_at) \
         VALUES ('check12-duplicate-bootstrap-name', 'default', 'bootstrap-user', \
         '!o3k-non-authenticating-placeholder-v1', NULL, 1, '2026-12-18T00:00:00Z')",
    )
    .execute(&pool)
    .await
    .expect("insert duplicate bootstrap-user name row");
    sqlx::query(
        "INSERT INTO keystone_users (id, domain_id, name, password_hash, email, enabled, created_at) \
         VALUES ('check12-service-user', 'default', 'check12-service-user', \
         '!o3k-non-authenticating-placeholder-v1', NULL, 1, '2026-12-18T00:00:00Z')",
    )
    .execute(&pool)
    .await
    .expect("insert service user row");
    sqlx::query(
        "INSERT INTO keystone_role_assignments (id, user_id, project_id, role_id, created_at) \
         VALUES ('check12-service-membership', 'check12-service-user', 'service-project', 'service', '2026-12-18T00:00:00Z')",
    )
    .execute(&pool)
    .await
    .expect("insert service role assignment");
    let before_users: Vec<(String, String, i32)> = sqlx::query_as(
        "SELECT id, password_hash, enabled FROM keystone_users WHERE name IN ('admin', 'bootstrap-user', 'check12-service-user') ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("snapshot duplicate users");
    for (index, duplicate_name) in ["admin", "bootstrap-user", "check12-service-user"]
        .into_iter()
        .enumerate()
    {
        let response = post_bootstrap(
            &client,
            &base,
            Some(BOOTSTRAP_SECRET),
            bootstrap_body(
                &format!("duplicate-name-{index}"),
                INSTALLATION_ID,
                SITE_ID,
                duplicate_name,
            ),
        )
        .await;
        expect_problem(response, StatusCode::CONFLICT, Some("CONFLICT")).await;
    }
    let after_users: Vec<(String, String, i32)> = sqlx::query_as(
        "SELECT id, password_hash, enabled FROM keystone_users WHERE name IN ('admin', 'bootstrap-user', 'check12-service-user') ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("read duplicate users after refusals");
    assert_eq!(
        before_users, after_users,
        "duplicate-name attempts modified existing users"
    );
    assert_eq!(
        bootstrap_state_counts(&pool).await,
        (0, 0, 0, 0, 0),
        "duplicate-name refusal must not consume latch or write pin/audit"
    );

    // Winning commit uses accepted uppercase UUIDv4 input and normalizes it
    // before binding and fingerprinting.
    let request_id = "ea-bootstrap-commit";
    let operator_name = "EA Initial Operator";
    let winner_body = bootstrap_body(
        request_id,
        &INSTALLATION_ID.to_uppercase(),
        &SITE_ID.to_uppercase(),
        operator_name,
    );
    let response = post_bootstrap_http(
        &client,
        &base,
        secret_header(),
        serde_json::to_vec(&winner_body).unwrap(),
        "check12-ea-correlation",
    )
    .await;
    let (snapshot, secret) = expect_bootstrap_winner(response).await;
    assert_bootstrap_snapshot(&snapshot, operator_name);
    let principal_id = snapshot["principal"]["id"].as_str().unwrap().to_owned();
    let credential_id = snapshot["credential"]["id"].as_str().unwrap().to_owned();
    let assignment_id = snapshot["operator_assignment"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let operation_id = snapshot["operation_id"].as_str().unwrap().to_owned();

    // Replay with uppercase and canonical-lowercase IDs is the same
    // fingerprint and returns the secret-free creation-time snapshot.
    for replay_body in [
        winner_body.clone(),
        bootstrap_body(request_id, INSTALLATION_ID, SITE_ID, operator_name),
    ] {
        let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), replay_body).await;
        let status = response.status();
        let cache_control = response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let text = response.text().await.expect("replay body");
        assert_eq!(status, StatusCode::OK, "replay: {text}");
        assert_eq!(cache_control.as_deref(), Some("no-store"));
        let replay: Value = serde_json::from_str(&text).expect("replay JSON");
        assert!(
            replay.get("secret").is_none(),
            "replay must not disclose secret"
        );
        assert_eq!(
            replay, snapshot,
            "replay must return the stored snapshot verbatim"
        );
    }

    // Same request_id with a changed body is a conflict; key reuse after
    // commit and fresh request ids after commit are also conflicts.
    let conflict_cases = [
        bootstrap_body(request_id, INSTALLATION_ID, SITE_ID, "Different Operator"),
        bootstrap_body(
            "ea-bootstrap-fresh-key",
            INSTALLATION_ID,
            SITE_ID,
            "Second Operator",
        ),
        bootstrap_body(
            "ea-bootstrap-same-name",
            INSTALLATION_ID,
            SITE_ID,
            operator_name,
        ),
    ];
    for body in conflict_cases {
        let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body).await;
        expect_problem(response, StatusCode::CONFLICT, Some("CONFLICT")).await;
    }

    // Exactly one latch, pin, audit, credential, assignment, and new principal.
    let counts = bootstrap_state_counts(&pool).await;
    assert_eq!(counts, (1, 1, 1, 1, 1));
    let latch: (String, String, String) = sqlx::query_as(
        "SELECT installation_id, site_id, consumed_at FROM installation_operator_bootstrap",
    )
    .fetch_one(&pool)
    .await
    .expect("read latch");
    assert_eq!(latch.0, INSTALLATION_ID);
    assert_eq!(latch.1, SITE_ID);
    assert!(!latch.2.is_empty());

    let user: (String, String, String, i32, String) = sqlx::query_as(
        "SELECT id, domain_id, name, enabled, password_hash FROM keystone_users WHERE id = $1",
    )
    .bind(&principal_id)
    .fetch_one(&pool)
    .await
    .expect("read bootstrap principal");
    assert_eq!(user.0, principal_id);
    assert_eq!(user.1, "default");
    assert_eq!(user.2, operator_name);
    assert_eq!(user.3, 1);
    assert!(
        user.4.starts_with("!o3k-non-authenticating-placeholder"),
        "principal row must hold only an unusable placeholder verifier"
    );

    let credential: (String, String, String, String, String) = sqlx::query_as(
        "SELECT principal_id, kind, verifier, status, disclosure_state FROM governance_credentials WHERE id = $1",
    )
    .bind(&credential_id)
    .fetch_one(&pool)
    .await
    .expect("read credential");
    assert_eq!(credential.0, principal_id);
    assert_eq!(credential.1, "password");
    assert!(credential.2.starts_with("pbkdf2-sha256$"));
    assert!(!credential.2.contains(&secret));
    assert_ne!(credential.2, secret);
    assert_eq!(credential.3, "active");
    assert_eq!(credential.4, "disclosure-committed");

    let assignment: (String, String, bool) =
        sqlx::query_as("SELECT user_id, profile, enabled FROM operator_assignments WHERE id = $1")
            .bind(&assignment_id)
            .fetch_one(&pool)
            .await
            .expect("read operator assignment");
    assert_eq!(assignment.0, principal_id);
    assert_eq!(assignment.1, "operator-console");
    assert!(assignment.2);

    let request_row: (String, String, String, String) = sqlx::query_as(
        "SELECT action, fingerprint, operation_id, response_json FROM governance_requests WHERE request_id = $1",
    )
    .bind(request_id)
    .fetch_one(&pool)
    .await
    .expect("read bootstrap pin");
    assert_eq!(request_row.0, "governance:BootstrapInitialOperator");
    assert!(!request_row.1.is_empty());
    assert_eq!(request_row.2, operation_id);
    assert!(!request_row.3.contains("\"secret\""));
    let pinned: Value = serde_json::from_str(&request_row.3).expect("pinned snapshot JSON");
    assert_eq!(pinned, snapshot);

    #[allow(clippy::type_complexity)]
    let audit: (String, String, String, String, String, String, String, String, String, String, String, String, String) = sqlx::query_as(
        "SELECT event_id, request_id, audit_id, principal_id, principal_kind, effective_scope, service, action, resource_type, resource_id, owner_scope, operation_id, reason_category FROM audit_events WHERE action = 'governance:BootstrapInitialOperator'",
    )
    .fetch_one(&pool)
    .await
    .expect("read bootstrap audit event");
    assert_canonical_uuid(&audit.0);
    assert_eq!(audit.1, "check12-ea-correlation");
    assert_canonical_uuid(&audit.2);
    assert_eq!(audit.3, "o3k-bootstrap");
    assert_eq!(audit.4, "service");
    assert_eq!(audit.5, "system");
    assert_eq!(audit.6, "governance");
    assert_eq!(audit.7, "governance:BootstrapInitialOperator");
    assert_eq!(audit.8, "governance:governance");
    assert_eq!(audit.9, principal_id);
    assert_eq!(audit.10, "system");
    assert_eq!(audit.11, operation_id);
    let expected_reason = format!(
        "installation_id={INSTALLATION_ID};site_id={SITE_ID};credential_id={credential_id};operator_assignment_id={assignment_id}"
    );
    assert_eq!(audit.12, expected_reason);
    assert!(!audit.12.contains(&secret));
    assert!(!audit.12.contains(request_id));

    stop_gracefully(child).await;
    fixture.dispose().await;
}

// ── 3. Concurrent distinct-request_id and identical-request_id races ──────

#[tokio::test]
#[ignore = "requires root, unshare(1), Linux mount namespace, and O3K_DATABASE_URL PostgreSQL; run explicitly with --ignored"]
async fn check12_ea_concurrent_distinct_and_identical_bootstrap_races() {
    if rustix::process::geteuid().as_raw() != 0 {
        panic!("check-12 EA real-process tests require root");
    }
    const N: usize = 8;

    // Distinct request_id race: exactly one committed winner, N-1 conflicts.
    let fixture = EaFixture::new().await;
    let port = ephemeral_port();
    let base = format!("http://127.0.0.1:{port}");
    let log_path = fixture.root.join("race-distinct.log");
    let client = Client::new();
    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let pool = fixture.pool().await;

    let mut tasks = Vec::new();
    for index in 0..N {
        let client = client.clone();
        let base = base.clone();
        let body = bootstrap_body(
            &format!("race-distinct-{index}"),
            INSTALLATION_ID,
            SITE_ID,
            &format!("Race Distinct {index}"),
        );
        tasks.push(tokio::spawn(async move {
            post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body).await
        }));
    }
    let mut winners = Vec::new();
    let mut conflicts = 0usize;
    for task in tasks {
        let response = task.await.expect("race task");
        let status = response.status();
        match status {
            StatusCode::OK => {
                let (snapshot, secret) = expect_bootstrap_winner(response).await;
                winners.push((snapshot, secret));
            }
            StatusCode::CONFLICT => {
                expect_problem(response, StatusCode::CONFLICT, Some("CONFLICT")).await;
                conflicts += 1;
            }
            other => {
                let text = response.text().await.unwrap_or_default();
                panic!("unexpected concurrent bootstrap status {other}: {text}");
            }
        }
    }
    assert_eq!(
        winners.len(),
        1,
        "exactly one concurrent bootstrap must win"
    );
    assert_eq!(
        conflicts,
        N - 1,
        "all other distinct requests must conflict"
    );
    let (snapshot, secret) = &winners[0];
    assert_bootstrap_snapshot(snapshot, snapshot["principal"]["name"].as_str().unwrap());
    assert_eq!(bootstrap_state_counts(&pool).await, (1, 1, 1, 1, 1));
    let total_users = scalar_count(&pool, "SELECT COUNT(*) FROM keystone_users").await;
    assert_eq!(
        total_users, 2,
        "only the seeded admin and one winner principal may exist"
    );
    let winner_principals = scalar_count(
        &pool,
        "SELECT COUNT(*) FROM keystone_users WHERE id IN (SELECT principal_id FROM governance_credentials)",
    )
    .await;
    assert_eq!(winner_principals, 1);
    assert_ne!(secret, BOOTSTRAP_SECRET);
    drop(pool);
    stop_gracefully(child).await;
    fixture.dispose().await;

    // Identical request_id race: one commit, all concurrent callers converge
    // to secret-free replays of that single creation-time snapshot.
    let fixture = EaFixture::new().await;
    let port = ephemeral_port();
    let base = format!("http://127.0.0.1:{port}");
    let log_path = fixture.root.join("race-identical.log");
    let client = Client::new();
    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let pool = fixture.pool().await;

    let shared_body = bootstrap_body(
        "race-identical-request",
        INSTALLATION_ID,
        SITE_ID,
        "Race Identical Operator",
    );
    let mut tasks = Vec::new();
    for _ in 0..N {
        let client = client.clone();
        let base = base.clone();
        let body = shared_body.clone();
        tasks.push(tokio::spawn(async move {
            post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body).await
        }));
    }
    let mut secret_bearers = Vec::new();
    let mut snapshots = Vec::new();
    for task in tasks {
        let response = task.await.expect("identical race task");
        let status = response.status();
        match status {
            StatusCode::OK => {
                let cache_control = response
                    .headers()
                    .get("cache-control")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                let text = response.text().await.expect("race body");
                assert_eq!(cache_control.as_deref(), Some("no-store"));
                let value: Value = serde_json::from_str(&text).expect("race JSON");
                if let Some(secret) = value.get("secret").and_then(Value::as_str) {
                    assert_eq!(secret.len(), 43);
                    secret_bearers.push(secret.to_owned());
                }
                let snapshot = strip_secret(value);
                assert_bootstrap_snapshot(
                    &snapshot,
                    snapshot["principal"]["name"].as_str().unwrap(),
                );
                snapshots.push(snapshot);
            }
            StatusCode::CONFLICT => {
                expect_problem(response, StatusCode::CONFLICT, Some("CONFLICT")).await;
                panic!("identical request_id caller must converge to replay, not conflict");
            }
            other => {
                let text = response.text().await.unwrap_or_default();
                panic!("unexpected identical-race status {other}: {text}");
            }
        }
    }
    assert_eq!(
        secret_bearers.len(),
        1,
        "secret must be disclosed exactly once"
    );
    assert_eq!(snapshots.len(), N);
    assert!(snapshots.iter().all(|snapshot| snapshot == &snapshots[0]));
    assert_eq!(bootstrap_state_counts(&pool).await, (1, 1, 1, 1, 1));
    let total_users = scalar_count(&pool, "SELECT COUNT(*) FROM keystone_users").await;
    assert_eq!(total_users, 2);

    drop(pool);
    stop_gracefully(child).await;
    fixture.dispose().await;
}

// ── 4. Audit/pin rollback fault injection ─────────────────────────────────

#[tokio::test]
#[ignore = "requires root, unshare(1), Linux mount namespace, and O3K_DATABASE_URL PostgreSQL; run explicitly with --ignored"]
async fn check12_ea_rollback_fault_injection_allows_same_request_retry() {
    if rustix::process::geteuid().as_raw() != 0 {
        panic!("check-12 EA real-process tests require root");
    }
    let fixture = EaFixture::new().await;
    let port = ephemeral_port();
    let base = format!("http://127.0.0.1:{port}");
    let log_path = fixture.root.join("rollback.log");
    let client = Client::new();
    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let pool = fixture.pool().await;

    let body = bootstrap_body(
        "rollback-retry-request",
        INSTALLATION_ID,
        SITE_ID,
        "Rollback Operator",
    );
    let total_users_before = scalar_count(&pool, "SELECT COUNT(*) FROM keystone_users").await;

    // Forced audit insert failure rolls back latch, principal, credential,
    // assignment, pin, and audit, returning unobservable 503.
    sqlx::query(
        "CREATE OR REPLACE FUNCTION check12_fail_audit() RETURNS trigger AS $$ \
         BEGIN RAISE EXCEPTION 'check12 forced audit failure'; END; $$ LANGUAGE plpgsql",
    )
    .execute(&pool)
    .await
    .expect("create audit failure trigger function");
    sqlx::query(
        "CREATE TRIGGER check12_fail_audit_trigger BEFORE INSERT ON audit_events \
         FOR EACH ROW EXECUTE FUNCTION check12_fail_audit()",
    )
    .execute(&pool)
    .await
    .expect("create audit failure trigger");
    let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body.clone()).await;
    expect_problem(
        response,
        StatusCode::SERVICE_UNAVAILABLE,
        Some("NOT_AVAILABLE"),
    )
    .await;
    assert_eq!(bootstrap_state_counts(&pool).await, (0, 0, 0, 0, 0));
    assert_eq!(
        scalar_count(&pool, "SELECT COUNT(*) FROM keystone_users").await,
        total_users_before
    );
    assert_eq!(
        scalar_count(
            &pool,
            "SELECT COUNT(*) FROM keystone_users WHERE name = 'Rollback Operator'"
        )
        .await,
        0
    );
    sqlx::query("DROP TRIGGER check12_fail_audit_trigger ON audit_events")
        .execute(&pool)
        .await
        .expect("drop audit trigger");

    // Forced request-pin insert failure also rolls back everything and allows
    // the same request_id to retry cleanly.
    sqlx::query(
        "CREATE OR REPLACE FUNCTION check12_fail_pin() RETURNS trigger AS $$ \
         BEGIN RAISE EXCEPTION 'check12 forced pin failure'; END; $$ LANGUAGE plpgsql",
    )
    .execute(&pool)
    .await
    .expect("create pin failure trigger function");
    sqlx::query(
        "CREATE TRIGGER check12_fail_pin_trigger BEFORE INSERT ON governance_requests \
         FOR EACH ROW EXECUTE FUNCTION check12_fail_pin()",
    )
    .execute(&pool)
    .await
    .expect("create pin failure trigger");
    let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body.clone()).await;
    expect_problem(
        response,
        StatusCode::SERVICE_UNAVAILABLE,
        Some("NOT_AVAILABLE"),
    )
    .await;
    assert_eq!(bootstrap_state_counts(&pool).await, (0, 0, 0, 0, 0));
    assert_eq!(
        scalar_count(&pool, "SELECT COUNT(*) FROM keystone_users").await,
        total_users_before
    );
    sqlx::query("DROP TRIGGER check12_fail_pin_trigger ON governance_requests")
        .execute(&pool)
        .await
        .expect("drop pin trigger");

    // Same request_id now commits; no partial rows remain from the failed
    // attempts and the retry uses the original request identity.
    let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body).await;
    let (snapshot, _secret) = expect_bootstrap_winner(response).await;
    assert_bootstrap_snapshot(&snapshot, "Rollback Operator");
    assert_eq!(bootstrap_state_counts(&pool).await, (1, 1, 1, 1, 1));
    assert_eq!(
        scalar_count(&pool, "SELECT COUNT(*) FROM keystone_users").await,
        total_users_before + 1
    );

    stop_gracefully(child).await;
    fixture.dispose().await;
}

// ── 5. Unknown outcome and crash windows ──────────────────────────────────

#[tokio::test]
#[ignore = "requires root, unshare(1), Linux mount namespace, and O3K_DATABASE_URL PostgreSQL; run explicitly with --ignored"]
async fn check12_ea_crash_windows_before_and_after_commit() {
    if rustix::process::geteuid().as_raw() != 0 {
        panic!("check-12 EA real-process tests require root");
    }

    // Crash before commit: a blocking audit trigger holds the transaction open;
    // kill the daemon, terminate its backend, and retry the same request_id.
    let fixture = EaFixture::new().await;
    let port = ephemeral_port();
    let base = format!("http://127.0.0.1:{port}");
    let log_path = fixture.root.join("crash-before.log");
    let client = Client::new();
    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let pool = fixture.pool().await;
    let body = bootstrap_body(
        "crash-before-commit",
        INSTALLATION_ID,
        SITE_ID,
        "Crash Before Operator",
    );

    sqlx::query(
        "CREATE OR REPLACE FUNCTION check12_sleep_audit() RETURNS trigger AS $$ \
         BEGIN PERFORM pg_sleep(30); RETURN NEW; END; $$ LANGUAGE plpgsql",
    )
    .execute(&pool)
    .await
    .expect("create blocking audit trigger function");
    sqlx::query(
        "CREATE TRIGGER check12_sleep_audit_trigger BEFORE INSERT ON audit_events \
         FOR EACH ROW EXECUTE FUNCTION check12_sleep_audit()",
    )
    .execute(&pool)
    .await
    .expect("create blocking audit trigger");

    let request_task = tokio::spawn({
        let base = base.clone();
        let body = body.clone();
        async move {
            Client::new()
                .post(format!("{base}{NATIVE_BASE}/bootstrap/operator"))
                .header("content-type", "application/json")
                .header("X-Request-Id", "check12-crash-before")
                .header("X-O3K-Bootstrap-Secret", BOOTSTRAP_SECRET)
                .json(&body)
                .send()
                .await
        }
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let active = scalar_count(
            &pool,
            "SELECT COUNT(*) FROM pg_stat_activity \
             WHERE datname = current_database() \
               AND pid <> pg_backend_pid() \
               AND state = 'active' \
               AND query LIKE 'INSERT INTO audit_events%'",
        )
        .await;
        if active > 0 {
            break;
        }
        assert!(
            !request_task.is_finished(),
            "bootstrap completed despite blocking audit trigger"
        );
        assert!(
            Instant::now() < deadline,
            "bootstrap did not reach blocked audit insert"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    kill_hard(child).await;
    request_task.abort();
    let _ = request_task.await;
    // Terminate the killed daemon's sleeping backend first so its
    // uncommitted transaction releases the table/function locks before the
    // fault-injection trigger is removed.
    let _ = sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE datname = current_database() AND pid <> pg_backend_pid()",
    )
    .execute(&pool)
    .await;
    sqlx::query("DROP TRIGGER IF EXISTS check12_sleep_audit_trigger ON audit_events")
        .execute(&pool)
        .await
        .expect("drop blocking audit trigger");
    sqlx::query("DROP FUNCTION IF EXISTS check12_sleep_audit()")
        .execute(&pool)
        .await
        .expect("drop blocking audit function");
    assert_eq!(bootstrap_state_counts(&pool).await, (0, 0, 0, 0, 0));
    assert_eq!(
        scalar_count(
            &pool,
            "SELECT COUNT(*) FROM keystone_users WHERE name = 'Crash Before Operator'"
        )
        .await,
        0
    );

    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body).await;
    let (snapshot, _secret) = expect_bootstrap_winner(response).await;
    assert_bootstrap_snapshot(&snapshot, "Crash Before Operator");
    assert_eq!(bootstrap_state_counts(&pool).await, (1, 1, 1, 1, 1));
    drop(pool);
    stop_gracefully(child).await;
    fixture.dispose().await;

    // Crash after commit before response: a local proxy reads the committed
    // 200 response from o3kd but withholds it from the caller; killing the
    // daemon and restarting must replay the secret-free snapshot.
    let fixture = EaFixture::new().await;
    let port = ephemeral_port();
    let base = format!("http://127.0.0.1:{port}");
    let log_path = fixture.root.join("crash-after.log");
    let client = Client::new();
    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let pool = fixture.pool().await;

    let proxy_listener = TokioTcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind local response-withholding proxy");
    let proxy_addr = proxy_listener.local_addr().expect("proxy address");
    let upstream_addr = SocketAddr::from(([127, 0, 0, 1], port));
    let (response_tx, response_rx) = oneshot::channel::<Vec<u8>>();
    let proxy_task = tokio::spawn(async move {
        let (mut client_stream, _) = proxy_listener.accept().await.expect("accept proxy client");
        let request_bytes = read_http_message(&mut client_stream).await;
        let mut upstream = TokioTcpStream::connect(upstream_addr)
            .await
            .expect("connect proxy upstream");
        upstream
            .write_all(&request_bytes)
            .await
            .expect("forward bootstrap request");
        let response_bytes = read_http_message(&mut upstream).await;
        let _ = response_tx.send(response_bytes);
        tokio::time::sleep(Duration::from_secs(3600)).await;
    });

    let lost_request_body = bootstrap_body(
        "crash-after-commit",
        INSTALLATION_ID,
        SITE_ID,
        "Crash After Operator",
    );
    let client_task = tokio::spawn({
        let body = lost_request_body.clone();
        async move {
            Client::new()
                .post(format!(
                    "http://{proxy_addr}{NATIVE_BASE}/bootstrap/operator"
                ))
                .header("content-type", "application/json")
                .header("X-Request-Id", "check12-ea-lost-response")
                .header("X-O3K-Bootstrap-Secret", BOOTSTRAP_SECRET)
                .json(&body)
                .send()
                .await
        }
    });
    let raw_response = tokio::time::timeout(Duration::from_secs(60), response_rx)
        .await
        .expect("proxy response timeout")
        .expect("proxy captured response");
    let raw_headers = String::from_utf8_lossy(&raw_response).to_ascii_lowercase();
    assert!(
        raw_headers.starts_with("http/1.1 200") || raw_headers.starts_with("http/1.0 200"),
        "proxy upstream response was not 200"
    );
    assert!(raw_headers.contains("cache-control: no-store"));
    let committed: Value =
        serde_json::from_slice(&http_body(&raw_response)).expect("committed response JSON");
    let committed_secret = committed["secret"]
        .as_str()
        .expect("committed response must disclose secret")
        .to_owned();
    let committed_snapshot = strip_secret(committed);
    assert_bootstrap_snapshot(&committed_snapshot, "Crash After Operator");
    assert_eq!(committed_secret.len(), 43);

    kill_hard(child).await;
    client_task.abort();
    let _ = client_task.await;
    proxy_task.abort();
    let _ = proxy_task.await;
    let _ = sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE datname = current_database() AND pid <> pg_backend_pid()",
    )
    .execute(&pool)
    .await;

    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), lost_request_body).await;
    let status = response.status();
    let cache_control = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let text = response.text().await.expect("replay response");
    assert_eq!(status, StatusCode::OK, "replay: {text}");
    assert_eq!(cache_control.as_deref(), Some("no-store"));
    let replayed: Value = serde_json::from_str(&text).expect("replay JSON");
    assert!(
        replayed.get("secret").is_none(),
        "lost-response replay must not redisclose the secret"
    );
    assert_eq!(replayed, committed_snapshot);
    assert_eq!(bootstrap_state_counts(&pool).await, (1, 1, 1, 1, 1));

    drop(pool);
    stop_gracefully(child).await;
    fixture.dispose().await;
}

// ── 6. Replay after principal disable stays the creation-time snapshot ────

#[tokio::test]
#[ignore = "requires root, unshare(1), Linux mount namespace, and O3K_DATABASE_URL PostgreSQL; run explicitly with --ignored"]
async fn check12_ea_replay_after_principal_disable_stays_snapshot() {
    if rustix::process::geteuid().as_raw() != 0 {
        panic!("check-12 EA real-process tests require root");
    }
    let fixture = EaFixture::new().await;
    let port = ephemeral_port();
    let base = format!("http://127.0.0.1:{port}");
    let log_path = fixture.root.join("replay-disable.log");
    let client = Client::new();
    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let pool = fixture.pool().await;

    let body = bootstrap_body(
        "replay-after-principal-disable",
        INSTALLATION_ID,
        SITE_ID,
        "Disable Replay Operator",
    );
    let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body.clone()).await;
    let (snapshot, secret) = expect_bootstrap_winner(response).await;
    let principal_id = snapshot["principal"]["id"].as_str().unwrap().to_owned();
    let system_token_body = issue_system_token(&client, &base, &principal_id, &secret).await;
    let system_token = system_token_body["token"]["id"]
        .as_str()
        .expect("system token")
        .to_owned();

    // The issued token is valid before disable.
    let response = send_json(
        &client,
        Method::GET,
        format!("{base}{NATIVE_BASE}/identity/me"),
        Some(&system_token),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // Disable the dedicated principal through the canonical governance route.
    let (status, disabled) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/identities/actions/disable"),
            Some(&system_token),
            Some(json!({
                "request_id": "disable-bootstrap-principal",
                "kind": "principal",
                "id": principal_id
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled}");
    assert_eq!(disabled["enabled"], false);

    // Existing System token is immediately fenced off; new exchange fails.
    for path in [
        format!("{NATIVE_BASE}/identity/me"),
        format!("{GOV}/capabilities"),
    ] {
        let response = send_json(
            &client,
            Method::GET,
            format!("{base}{path}"),
            Some(&system_token),
            None,
        )
        .await;
        expect_problem(response, StatusCode::UNAUTHORIZED, Some("UNAUTHORIZED")).await;
    }
    let response = client
        .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
        .json(&json!({
            "auth": {
                "method": "password",
                "password": {"user_id": principal_id, "password": secret},
                "scope": {"kind": "system"}
            }
        }))
        .send()
        .await
        .expect("post-disable token exchange");
    expect_problem(response, StatusCode::UNAUTHORIZED, Some("UNAUTHORIZED")).await;

    // Original request replay still returns the immutable creation-time
    // snapshot, while live state remains disabled.
    for replay_after_restart in [false, true] {
        if replay_after_restart {
            stop_gracefully(child).await;
            child = fixture.spawn_daemon(port, &log_path);
            wait_healthy(&client, &base, &log_path, &mut child).await;
        }
        let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body.clone()).await;
        let status = response.status();
        let cache_control = response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let text = response.text().await.expect("disable replay body");
        assert_eq!(status, StatusCode::OK, "replay: {text}");
        assert_eq!(cache_control.as_deref(), Some("no-store"));
        let replay: Value = serde_json::from_str(&text).expect("replay JSON");
        assert!(replay.get("secret").is_none());
        assert_eq!(replay, snapshot, "replay snapshot must stay creation-time");
        assert_eq!(replay["principal"]["enabled"], true);
        assert_eq!(replay["credential"]["status"], "active");
        assert_eq!(replay["operator_assignment"]["enabled"], true);
    }

    let live_enabled: i32 = sqlx::query_scalar("SELECT enabled FROM keystone_users WHERE id = $1")
        .bind(&principal_id)
        .fetch_one(&pool)
        .await
        .expect("live principal enabled");
    assert_eq!(live_enabled, 0, "live principal must remain disabled");
    assert_eq!(bootstrap_state_counts(&pool).await, (1, 1, 1, 1, 1));
    let enabled_assignments = scalar_count(
        &pool,
        "SELECT COUNT(*) FROM operator_assignments WHERE enabled = TRUE",
    )
    .await;
    assert_eq!(enabled_assignments, 1);

    drop(pool);
    stop_gracefully(child).await;
    fixture.dispose().await;
}

// ── 7. Disabled Default domain fences path-level HTTP bearers ─────────────

#[tokio::test]
#[ignore = "requires root, unshare(1), Linux mount namespace, and O3K_DATABASE_URL PostgreSQL; run explicitly with --ignored"]
async fn check12_ea_disabled_default_domain_fences_native_governance_and_compat_bearers() {
    if rustix::process::geteuid().as_raw() != 0 {
        panic!("check-12 EA real-process tests require root");
    }
    let fixture = EaFixture::new().await;
    let port = ephemeral_port();
    let base = format!("http://127.0.0.1:{port}");
    let log_path = fixture.root.join("disabled-domain.log");
    let client = Client::new();
    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let pool = fixture.pool().await;

    let body = bootstrap_body(
        "disabled-default-domain-bootstrap",
        INSTALLATION_ID,
        SITE_ID,
        "Disabled Domain Operator",
    );
    let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body).await;
    let (snapshot, secret) = expect_bootstrap_winner(response).await;
    let principal_id = snapshot["principal"]["id"].as_str().unwrap().to_owned();
    let system_token = issue_system_token(&client, &base, &principal_id, &secret)
        .await
        .get("token")
        .and_then(|token| token.get("id"))
        .and_then(Value::as_str)
        .expect("system token")
        .to_owned();

    // Sanity: native bearer, governance, and compatibility paths all accept
    // the System bearer while the Default domain is enabled.
    for path in [
        format!("{NATIVE_BASE}/identity/me"),
        format!("{NATIVE_BASE}/operator/profile"),
        format!("{GOV}/capabilities"),
    ] {
        let response = send_json(
            &client,
            Method::GET,
            format!("{base}{path}"),
            Some(&system_token),
            None,
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "enabled domain at {path}"
        );
    }
    for (method, path) in [
        (Method::GET, "/v3/auth/projects"),
        (Method::GET, "/v3/auth/tokens"),
        (Method::HEAD, "/v3/auth/tokens"),
    ] {
        let response =
            compat_request(&client, method, format!("{base}{path}"), &system_token).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "enabled domain compatibility path {path}"
        );
    }

    // Sanity: native TokenAuth System reauthentication succeeds while the
    // Default domain and operator assignment are enabled, preserving the
    // typed System scope and configured (not EA-capped) TTL, so the
    // disabled-domain reauth assertion below is non-vacuous.
    let response = client
        .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
        .json(&json!({"auth": {"method": "token", "token": system_token}}))
        .send()
        .await
        .expect("enabled-domain system reauth");
    let status = response.status();
    let cache_control = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let text = response.text().await.expect("enabled system reauth body");
    assert_eq!(status, StatusCode::CREATED, "system reauth: {text}");
    assert_eq!(cache_control.as_deref(), Some("no-store"));
    let reauth_body: Value = serde_json::from_str(&text).expect("system reauth JSON");
    let reauth_system_token = assert_native_system_token_schema(&reauth_body).to_owned();
    assert_ne!(reauth_system_token, system_token);
    assert_eq!(
        jwt_ttl_seconds(&reauth_system_token),
        3600,
        "native TokenAuth System reauth uses configured TTL, not EA cap"
    );
    let response = send_json(
        &client,
        Method::GET,
        format!("{base}{NATIVE_BASE}/identity/me"),
        Some(&reauth_system_token),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // Disable the durable Default domain directly; each bearer path must
    // reload the durable snapshot and fence the already-issued System token.
    sqlx::query("UPDATE keystone_domains SET enabled = 0 WHERE id = 'default'")
        .execute(&pool)
        .await
        .expect("disable Default domain");
    for path in [
        format!("{NATIVE_BASE}/identity/me"),
        format!("{NATIVE_BASE}/operator/profile"),
        format!("{GOV}/capabilities"),
    ] {
        let response = send_json(
            &client,
            Method::GET,
            format!("{base}{path}"),
            Some(&system_token),
            None,
        )
        .await;
        expect_problem(response, StatusCode::UNAUTHORIZED, Some("UNAUTHORIZED")).await;
    }
    for exchange in [
        json!({
            "auth": {
                "method": "password",
                "password": {"user_id": principal_id, "password": secret},
                "scope": {"kind": "system"}
            }
        }),
        json!({"auth": {"method": "token", "token": system_token}}),
        json!({"auth": {"method": "token", "token": reauth_system_token}}),
    ] {
        let response = client
            .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
            .json(&exchange)
            .send()
            .await
            .expect("disabled-domain token exchange");
        expect_problem(response, StatusCode::UNAUTHORIZED, Some("UNAUTHORIZED")).await;
    }
    for (method, path, expected) in [
        (Method::GET, "/v3/auth/projects", StatusCode::UNAUTHORIZED),
        (Method::GET, "/v3/auth/tokens", StatusCode::NOT_FOUND),
        (Method::HEAD, "/v3/auth/tokens", StatusCode::NOT_FOUND),
        (Method::GET, "/v2/images", StatusCode::UNAUTHORIZED),
    ] {
        let response =
            compat_request(&client, method, format!("{base}{path}"), &system_token).await;
        assert_eq!(
            response.status(),
            expected,
            "disabled-domain compatibility path {path}"
        );
    }
    // Keystone token reauth issuance must fail closed for the disabled
    // Default-domain System bearer.
    let response = client
        .post(format!("{base}/v3/auth/tokens"))
        .json(&json!({
            "auth": {
                "identity": {
                    "methods": ["token"],
                    "token": {"id": system_token}
                },
                "scope": {"project": {"id": ADMIN_PROJECT_ID}}
            }
        }))
        .send()
        .await
        .expect("disabled-domain Keystone token reauth");
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "disabled-domain Keystone POST /v3/auth/tokens reauth"
    );
    assert_eq!(bootstrap_state_counts(&pool).await, (1, 1, 1, 1, 1));

    drop(pool);
    stop_gracefully(child).await;
    fixture.dispose().await;
}

// ── 8. TTL bounds, verification fencing, credential disable, restart replay ─

#[tokio::test]
#[ignore = "requires root, unshare(1), Linux mount namespace, and O3K_DATABASE_URL PostgreSQL; run explicitly with --ignored"]
async fn check12_ea_system_token_ttl_fencing_credential_disable_and_restart_replay() {
    if rustix::process::geteuid().as_raw() != 0 {
        panic!("check-12 EA real-process tests require root");
    }
    let fixture = EaFixture::new().await;
    let port = ephemeral_port();
    let base = format!("http://127.0.0.1:{port}");
    let log_path = fixture.root.join("ttl-fencing.log");
    let client = Client::new();
    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let pool = fixture.pool().await;

    let body = bootstrap_body(
        "ttl-fencing-bootstrap",
        INSTALLATION_ID,
        SITE_ID,
        "TTL Fencing Operator",
    );
    let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body.clone()).await;
    let (snapshot, secret) = expect_bootstrap_winner(response).await;
    let principal_id = snapshot["principal"]["id"].as_str().unwrap().to_owned();
    let credential_id = snapshot["credential"]["id"].as_str().unwrap().to_owned();
    let assignment_id = snapshot["operator_assignment"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Variant 1: native PasswordAuth + System scope on verified EA.
    let system_body = issue_system_token(&client, &base, &principal_id, &secret).await;
    let system_token = assert_native_system_token_schema(&system_body).to_owned();
    let system_ttl = jwt_ttl_seconds(&system_token);
    assert!(
        system_ttl > 0 && system_ttl <= 900,
        "EA System token TTL must satisfy 0 < ttl <= 900, got {system_ttl}"
    );
    assert_eq!(
        system_body["token"]["user"],
        json!({
            "id": principal_id,
            "name": "TTL Fencing Operator",
            "domain": {"id": "default", "name": "Default"},
            "password_expires_at": null
        })
    );

    let (status, context) = expect_json(
        send_json(
            &client,
            Method::GET,
            format!("{base}{NATIVE_BASE}/identity/me"),
            Some(&system_token),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{context}");
    assert_eq!(context["authenticated"], true);
    assert_eq!(context["principal_id"], principal_id);
    assert_eq!(context["principal_kind"], "user");
    assert_eq!(context["principal_name"], "TTL Fencing Operator");
    assert_eq!(context["effective_scope_id"], "system");
    assert_eq!(context["effective_scope_kind"], "system");

    let response = send_json(
        &client,
        Method::GET,
        format!("{base}{GOV}/capabilities"),
        Some(&system_token),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // Membership plus variant 2: native PasswordAuth + project_id on EA.
    let (status, membership) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/memberships"),
            Some(&system_token),
            Some(json!({
                "request_id": "ea-membership-assign",
                "principal_id": principal_id,
                "project_id": ADMIN_PROJECT_ID,
                "role_id": "member"
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{membership}");

    let response = client
        .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
        .json(&json!({
            "auth": {
                "method": "password",
                "password": {"user_id": principal_id, "password": secret},
                "project_id": ADMIN_PROJECT_ID
            }
        }))
        .send()
        .await
        .expect("EA password project exchange");
    let status = response.status();
    let cache_control = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let text = response.text().await.expect("project token body");
    assert_eq!(status, StatusCode::CREATED, "project token: {text}");
    assert_eq!(cache_control.as_deref(), Some("no-store"));
    let project_body: Value = serde_json::from_str(&text).expect("project token JSON");
    let project_token = assert_native_token_schema(&project_body).to_owned();
    let project_ttl = jwt_ttl_seconds(&project_token);
    assert!(
        project_ttl > 0 && project_ttl <= 900,
        "EA password-project TTL must satisfy 0 < ttl <= 900, got {project_ttl}"
    );
    assert_eq!(project_body["token"]["project"]["id"], ADMIN_PROJECT_ID);

    // Variant 3: governance:IssueProjectToken on EA.
    let response = send_json(
        &client,
        Method::POST,
        format!("{base}{GOV}/tokens"),
        Some(&system_token),
        Some(json!({
            "request_id": "ea-governance-issue-token",
            "principal_id": principal_id,
            "project_id": ADMIN_PROJECT_ID
        })),
    )
    .await;
    let status = response.status();
    let cache_control = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let text = response.text().await.expect("governance token body");
    assert_eq!(status, StatusCode::OK, "governance token: {text}");
    assert_eq!(cache_control.as_deref(), Some("no-store"));
    let issued: Value = serde_json::from_str(&text).expect("governance token JSON");
    assert_eq!(issued["token_type"], "Bearer");
    let issued_at = issued["issued_at"].as_u64().expect("issued_at");
    let expires_at = issued["expires_at"].as_u64().expect("expires_at");
    assert!(expires_at > issued_at && expires_at - issued_at <= 900);
    let governance_token = issued["token"].as_str().expect("governance token");
    assert_eq!(
        jwt_ttl_seconds(governance_token),
        (expires_at - issued_at) as i64
    );

    // Durable governance request replay across a real daemon restart.
    let governance_body = json!({
        "request_id": "ea-governance-replay-project",
        "name": "ea-replay-project",
        "description": "durable EA governance replay"
    });
    let (status, created_project) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/projects"),
            Some(&system_token),
            Some(governance_body.clone()),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created_project}");
    let project_id = created_project["project"]["id"]
        .as_str()
        .expect("created project id")
        .to_owned();
    let operation_id = created_project["operation_id"]
        .as_str()
        .expect("operation id")
        .to_owned();

    stop_gracefully(child).await;
    child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;

    let (status, replayed_project) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/projects"),
            Some(&system_token),
            Some(governance_body),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed_project}");
    assert_eq!(replayed_project, created_project);
    let (status, project_conflict) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/projects"),
            Some(&system_token),
            Some(json!({
                "request_id": "ea-governance-replay-project",
                "name": "different-ea-replay-project"
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{project_conflict}");
    assert_eq!(
        scalar_count(
            &pool,
            &format!("SELECT COUNT(*) FROM keystone_projects WHERE id = '{project_id}'")
        )
        .await,
        1
    );
    assert_eq!(
        scalar_count(
            &pool,
            &format!("SELECT COUNT(*) FROM audit_events WHERE operation_id = '{operation_id}'")
        )
        .await,
        1
    );

    // Disabling only the credential blocks new exchanges while the already
    // issued System token remains valid until exp.
    let (status, disabled_credential) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/credentials/{credential_id}/actions/disable"),
            Some(&system_token),
            Some(json!({"request_id": "ea-disable-credential"})),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled_credential}");
    assert_eq!(disabled_credential["credential"]["status"], "disabled");
    for path in [
        format!("{NATIVE_BASE}/identity/me"),
        format!("{GOV}/capabilities"),
    ] {
        let response = send_json(
            &client,
            Method::GET,
            format!("{base}{path}"),
            Some(&system_token),
            None,
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "credential-only disable must not revoke existing token at {path}"
        );
    }
    for exchange in [
        json!({
            "auth": {
                "method": "password",
                "password": {"user_id": principal_id, "password": secret},
                "scope": {"kind": "system"}
            }
        }),
        json!({
            "auth": {
                "method": "password",
                "password": {"user_id": principal_id, "password": secret},
                "project_id": ADMIN_PROJECT_ID
            }
        }),
    ] {
        let response = client
            .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
            .json(&exchange)
            .send()
            .await
            .expect("credential-disabled token exchange");
        expect_problem(response, StatusCode::UNAUTHORIZED, Some("UNAUTHORIZED")).await;
    }

    // Replay bootstrap after credential disable still returns the original
    // creation-time snapshot while live credential state stays disabled.
    let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body.clone()).await;
    let status = response.status();
    let text = response
        .text()
        .await
        .expect("credential-disable bootstrap replay");
    assert_eq!(status, StatusCode::OK, "{text}");
    let replay: Value = serde_json::from_str(&text).expect("replay JSON");
    assert!(replay.get("secret").is_none());
    assert_eq!(replay, snapshot);
    assert_eq!(replay["credential"]["status"], "active");

    // Removing the operator-console assignment immediately fences the issued
    // System token; bootstrap replay never reopens the latch or authority.
    let response = send_json(
        &client,
        Method::DELETE,
        format!("{base}{GOV}/operator-assignments/{assignment_id}"),
        Some(&system_token),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    for path in [
        format!("{NATIVE_BASE}/identity/me"),
        format!("{GOV}/capabilities"),
    ] {
        let response = send_json(
            &client,
            Method::GET,
            format!("{base}{path}"),
            Some(&system_token),
            None,
        )
        .await;
        expect_problem(response, StatusCode::UNAUTHORIZED, Some("UNAUTHORIZED")).await;
    }
    let response = client
        .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
        .json(&json!({
            "auth": {
                "method": "password",
                "password": {"user_id": principal_id, "password": secret},
                "scope": {"kind": "system"}
            }
        }))
        .send()
        .await
        .expect("assignment-removed token exchange");
    expect_problem(response, StatusCode::UNAUTHORIZED, Some("UNAUTHORIZED")).await;

    let response = post_bootstrap(&client, &base, Some(BOOTSTRAP_SECRET), body).await;
    let status = response.status();
    let text = response
        .text()
        .await
        .expect("assignment-disable bootstrap replay");
    assert_eq!(status, StatusCode::OK, "{text}");
    let replay: Value = serde_json::from_str(&text).expect("replay JSON");
    assert!(replay.get("secret").is_none());
    assert_eq!(replay, snapshot);
    assert_eq!(replay["operator_assignment"]["enabled"], true);

    let live_assignment = scalar_count(
        &pool,
        &format!("SELECT COUNT(*) FROM operator_assignments WHERE id = '{assignment_id}'"),
    )
    .await;
    assert_eq!(
        live_assignment, 0,
        "live operator assignment must remain removed"
    );
    let live_credential = scalar_count(
        &pool,
        &format!("SELECT COUNT(*) FROM governance_credentials WHERE id = '{credential_id}' AND status = 'disabled'"),
    )
    .await;
    assert_eq!(live_credential, 1);
    assert_eq!(bootstrap_state_counts(&pool).await, (1, 1, 1, 1, 0));

    drop(pool);
    stop_gracefully(child).await;
    fixture.dispose().await;
}

// ── 9. Root-only CLI end-to-end workflow ──────────────────────────────────

#[tokio::test]
#[ignore = "requires root, unshare(1), Linux mount namespace, and O3K_DATABASE_URL PostgreSQL; run explicitly with --ignored"]
async fn check12_ea_bootstrap_cli_root_namespace_workflow_and_overwrite_refusal() {
    if rustix::process::geteuid().as_raw() != 0 {
        panic!("check-12 EA real-process tests require root");
    }
    let fixture = EaFixture::new().await;
    let port = ephemeral_port();
    let base = format!("http://127.0.0.1:{port}");
    let log_path = fixture.root.join("cli.log");
    let client = Client::new();
    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let pool = fixture.pool().await;

    let host_temp = tempfile::tempdir().expect("host tempdir for CLI tests");
    let secret_file = host_temp.path().join("bootstrap-secret");
    root_file(&secret_file, BOOTSTRAP_SECRET.as_bytes(), 0o600);
    let secret_file_string = secret_file.to_string_lossy().into_owned();
    let cli_binary = Path::new(env!("CARGO_BIN_EXE_o3kd")).with_file_name("o3k");
    assert!(
        cli_binary.is_file(),
        "o3k CLI binary not built at {}; run `cargo build -p o3k --bin o3k` before targeted EA tests",
        cli_binary.display()
    );

    // Non-root invocation refuses before identity/network access.
    let denied = Command::new("setpriv")
        .args([
            "--reuid=65534",
            "--regid=65534",
            "--clear-groups",
            &cli_binary.to_string_lossy(),
            "bootstrap",
            "operator",
            "--operator-name",
            "Denied CLI Operator",
            "--request-id",
            "denied-cli-root",
            "--secret-out",
            &host_temp.path().join("denied-secret").to_string_lossy(),
            "--api-url",
            &format!("{base}{NATIVE_BASE}"),
        ])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .expect("run non-root o3k CLI");
    assert!(!denied.status.success(), "non-root CLI must fail closed");
    assert!(String::from_utf8_lossy(&denied.stdout).trim().is_empty());
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("requires root"),
        "non-root CLI error: {}",
        String::from_utf8_lossy(&denied.stderr)
    );

    // Plaintext HTTP to a non-loopback destination is refused before any
    // bootstrap request or secret-out creation.
    let refused_out = host_temp.path().join("non-loopback-secret");
    let refused = fixture.run_cli_in_namespace(
        &[("O3K_BOOTSTRAP_SECRET_FILE", secret_file_string.as_str())],
        &[
            "bootstrap".to_owned(),
            "operator".to_owned(),
            "--operator-name".to_owned(),
            "NonLoopback Operator".to_owned(),
            "--request-id".to_owned(),
            "cli-non-loopback-refusal".to_owned(),
            "--secret-out".to_owned(),
            refused_out.to_string_lossy().into_owned(),
            "--api-url".to_owned(),
            "http://192.0.2.1:18080/o3k/v1".to_owned(),
        ],
    );
    assert!(!refused.status.success());
    assert!(!refused_out.exists());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("plaintext HTTP is refused"),
        "non-loopback CLI error: {}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(bootstrap_state_counts(&pool).await, (0, 0, 0, 0, 0));

    // Winning CLI bootstrap: secret only in O3K_BOOTSTRAP_SECRET_FILE, disclosed
    // password only in the exclusive root-owned 0600 secret-out file, stdout
    // carries only the redacted JSON snapshot.
    let secret_out = host_temp.path().join("operator-secret");
    let args = vec![
        "bootstrap".to_owned(),
        "operator".to_owned(),
        "--operator-name".to_owned(),
        "CLI Operator".to_owned(),
        "--request-id".to_owned(),
        "cli-bootstrap-1".to_owned(),
        "--secret-out".to_owned(),
        secret_out.to_string_lossy().into_owned(),
        "--api-url".to_owned(),
        format!("{base}{NATIVE_BASE}"),
    ];
    let output = fixture.run_cli_in_namespace(
        &[("O3K_BOOTSTRAP_SECRET_FILE", secret_file_string.as_str())],
        &args,
    );
    assert!(
        output.status.success(),
        "CLI bootstrap failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout.clone()).expect("CLI stdout UTF-8");
    let stderr = String::from_utf8(output.stderr.clone()).expect("CLI stderr UTF-8");
    let printed: Value = serde_json::from_str(stdout.trim()).expect("CLI redacted JSON");
    assert!(
        printed.get("secret").is_none(),
        "CLI stdout must omit secret"
    );
    assert_bootstrap_snapshot(&printed, "CLI Operator");
    let metadata = fs::symlink_metadata(&secret_out).expect("secret-out metadata");
    assert!(metadata.file_type().is_file());
    assert_eq!(metadata.uid(), 0);
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    let disclosed_secret = fs::read_to_string(&secret_out).expect("secret-out content");
    assert_eq!(disclosed_secret.len(), 43);
    assert!(
        disclosed_secret
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    );
    assert!(!stdout.contains(&disclosed_secret));
    assert!(!stderr.contains(&disclosed_secret));
    assert!(!stdout.contains(BOOTSTRAP_SECRET));
    assert!(!stderr.contains(BOOTSTRAP_SECRET));
    let daemon_log = fs::read_to_string(&log_path).unwrap_or_default();
    assert!(!daemon_log.contains(&disclosed_secret));
    assert!(!daemon_log.contains(BOOTSTRAP_SECRET));
    let principal_id = printed["principal"]["id"]
        .as_str()
        .expect("CLI principal id")
        .to_owned();
    let token = issue_system_token(&client, &base, &principal_id, &disclosed_secret).await;
    assert!(token["token"]["id"].as_str().is_some());

    // Secret-free replay with the already-existing --secret-out is refused by
    // the pre-network preflight; the existing file is not overwritten.
    let replay_output = fixture.run_cli_in_namespace(
        &[("O3K_BOOTSTRAP_SECRET_FILE", secret_file_string.as_str())],
        &args,
    );
    assert!(
        !replay_output.status.success(),
        "existing --secret-out must be refused before replay"
    );
    assert!(
        String::from_utf8_lossy(&replay_output.stderr).contains("refusing to overwrite"),
        "replay overwrite CLI error: {}",
        String::from_utf8_lossy(&replay_output.stderr)
    );
    assert_eq!(
        fs::read_to_string(&secret_out).expect("replay does not overwrite"),
        disclosed_secret
    );
    let new_replay_out = host_temp.path().join("replay-must-not-create");
    let mut replay_new_args = args.clone();
    replay_new_args[7] = new_replay_out.to_string_lossy().into_owned();
    let replay_new_output = fixture.run_cli_in_namespace(
        &[("O3K_BOOTSTRAP_SECRET_FILE", secret_file_string.as_str())],
        &replay_new_args,
    );
    assert!(
        replay_new_output.status.success(),
        "CLI replay failed: stderr={}",
        String::from_utf8_lossy(&replay_new_output.stderr)
    );
    let replay_stdout = String::from_utf8(replay_new_output.stdout).expect("replay stdout UTF-8");
    let replay_printed: Value =
        serde_json::from_str(replay_stdout.trim()).expect("replay redacted JSON");
    assert!(replay_printed.get("secret").is_none());
    assert_eq!(replay_printed, printed);
    assert!(
        !new_replay_out.exists(),
        "secret-free replay must not create --secret-out"
    );
    assert_eq!(bootstrap_state_counts(&pool).await, (1, 1, 1, 1, 1));

    drop(pool);
    stop_gracefully(child).await;
    fixture.dispose().await;

    // Fresh fixture: preflight failures (existing path or non-directory
    // parent) happen before any network request and must not consume the latch;
    // a subsequent retry with the same request_id and a fresh path succeeds.
    let fixture = EaFixture::new().await;
    let port = ephemeral_port();
    let base = format!("http://127.0.0.1:{port}");
    let log_path = fixture.root.join("cli-overwrite.log");
    let mut child = fixture.spawn_daemon(port, &log_path);
    wait_healthy(&client, &base, &log_path, &mut child).await;
    let pool = fixture.pool().await;
    let existing = host_temp.path().join("existing-secret-out");
    root_file(&existing, b"existing-secret-content", 0o600);
    let output = fixture.run_cli_in_namespace(
        &[("O3K_BOOTSTRAP_SECRET_FILE", secret_file_string.as_str())],
        &[
            "bootstrap".to_owned(),
            "operator".to_owned(),
            "--operator-name".to_owned(),
            "CLI Overwrite".to_owned(),
            "--request-id".to_owned(),
            "cli-overwrite-refusal".to_owned(),
            "--secret-out".to_owned(),
            existing.to_string_lossy().into_owned(),
            "--api-url".to_owned(),
            format!("{base}{NATIVE_BASE}"),
        ],
    );
    assert!(
        !output.status.success(),
        "CLI must refuse to overwrite existing --secret-out"
    );
    assert!(String::from_utf8_lossy(&output.stdout).trim().is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("refusing to overwrite"),
        "overwrite CLI error: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(&existing).expect("existing secret-out unchanged"),
        "existing-secret-content"
    );
    assert_eq!(
        bootstrap_state_counts(&pool).await,
        (0, 0, 0, 0, 0),
        "preflight overwrite failure must not consume the latch"
    );

    let file_parent = host_temp.path().join("cli-non-directory-parent");
    root_file(&file_parent, b"not-a-directory", 0o600);
    let output = fixture.run_cli_in_namespace(
        &[("O3K_BOOTSTRAP_SECRET_FILE", secret_file_string.as_str())],
        &[
            "bootstrap".to_owned(),
            "operator".to_owned(),
            "--operator-name".to_owned(),
            "CLI Overwrite".to_owned(),
            "--request-id".to_owned(),
            "cli-overwrite-refusal".to_owned(),
            "--secret-out".to_owned(),
            file_parent.join("out").to_string_lossy().into_owned(),
            "--api-url".to_owned(),
            format!("{base}{NATIVE_BASE}"),
        ],
    );
    assert!(
        !output.status.success(),
        "CLI must refuse a non-directory --secret-out parent"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("parent directory"),
        "non-directory parent CLI error: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        bootstrap_state_counts(&pool).await,
        (0, 0, 0, 0, 0),
        "preflight permission/directory failure must not consume the latch"
    );

    let writable_parent = host_temp.path().join("cli-writable-parent");
    fs::create_dir(&writable_parent).expect("create writable parent");
    std::os::unix::fs::chown(&writable_parent, Some(0), Some(0))
        .expect("chown writable parent root");
    set_mode(&writable_parent, 0o777);
    let output = fixture.run_cli_in_namespace(
        &[("O3K_BOOTSTRAP_SECRET_FILE", secret_file_string.as_str())],
        &[
            "bootstrap".to_owned(),
            "operator".to_owned(),
            "--operator-name".to_owned(),
            "CLI Overwrite".to_owned(),
            "--request-id".to_owned(),
            "cli-overwrite-refusal".to_owned(),
            "--secret-out".to_owned(),
            writable_parent.join("out").to_string_lossy().into_owned(),
            "--api-url".to_owned(),
            format!("{base}{NATIVE_BASE}"),
        ],
    );
    assert!(
        !output.status.success(),
        "CLI must refuse a group/other-writable --secret-out parent"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("root-owned"),
        "writable parent CLI error: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        bootstrap_state_counts(&pool).await,
        (0, 0, 0, 0, 0),
        "group/other-writable parent preflight failure must not consume the latch"
    );

    let symlink_parent = host_temp.path().join("cli-symlink-parent");
    std::os::unix::fs::symlink(host_temp.path(), &symlink_parent).expect("create symlink parent");
    let output = fixture.run_cli_in_namespace(
        &[("O3K_BOOTSTRAP_SECRET_FILE", secret_file_string.as_str())],
        &[
            "bootstrap".to_owned(),
            "operator".to_owned(),
            "--operator-name".to_owned(),
            "CLI Overwrite".to_owned(),
            "--request-id".to_owned(),
            "cli-overwrite-refusal".to_owned(),
            "--secret-out".to_owned(),
            symlink_parent.join("out").to_string_lossy().into_owned(),
            "--api-url".to_owned(),
            format!("{base}{NATIVE_BASE}"),
        ],
    );
    assert!(
        !output.status.success(),
        "CLI must refuse a symlinked --secret-out parent component"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("symlink"),
        "symlink parent CLI error: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        bootstrap_state_counts(&pool).await,
        (0, 0, 0, 0, 0),
        "symlink parent preflight failure must not consume the latch"
    );

    let fresh_out = host_temp.path().join("fresh-secret-out");
    let output = fixture.run_cli_in_namespace(
        &[("O3K_BOOTSTRAP_SECRET_FILE", secret_file_string.as_str())],
        &[
            "bootstrap".to_owned(),
            "operator".to_owned(),
            "--operator-name".to_owned(),
            "CLI Overwrite".to_owned(),
            "--request-id".to_owned(),
            "cli-overwrite-refusal".to_owned(),
            "--secret-out".to_owned(),
            fresh_out.to_string_lossy().into_owned(),
            "--api-url".to_owned(),
            format!("{base}{NATIVE_BASE}"),
        ],
    );
    assert!(
        output.status.success(),
        "CLI retry with fresh path failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let fresh_metadata = fs::symlink_metadata(&fresh_out).expect("fresh secret-out metadata");
    assert!(fresh_metadata.file_type().is_file());
    assert_eq!(fresh_metadata.mode() & 0o777, 0o600);
    assert_eq!(bootstrap_state_counts(&pool).await, (1, 1, 1, 1, 1));

    drop(pool);
    stop_gracefully(child).await;
    fixture.dispose().await;
}
