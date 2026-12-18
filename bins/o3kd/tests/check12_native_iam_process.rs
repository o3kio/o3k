//! SPEC-0052 check-12 non-EA real-process coverage.
//!
//! Spawns the production `o3kd` binary over HTTP on SQLite and exercises the
//! strict `/identity/tokens` union, the non-EA password-System denial, the
//! non-EA bootstrap gate, all 22 shared production governance routes,
//! malformed-extractor behavior, and durable governance request replay across
//! restart.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use base64::Engine as _;
use o3k_store::IdentityRepository as _;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sqlx::Row as _;
use std::{
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::Arc,
    time::{Duration, Instant},
};

const PASSWORD: &str = "check12-bootstrap-password-not-a-secret";
const SIGNING_KEY: &str = "check12-token-signing-key-0123456789abcdef";
const CURSOR_KEY: &str = "check12-native-cursor-signing-key-0123456789abcdef";
const BOOTSTRAP_SECRET: &str = "check12-bootstrap-secret-not-a-secret";
const ADMIN_PROJECT_ID: &str = "eba29e2d-53de-461d-ae91-ede7402713cb";
const NATIVE_BASE: &str = "/o3k/v1";
const GOV: &str = "/o3k/v1/operator/governance";

fn ephemeral_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral");
    let port = listener.local_addr().expect("local address").port();
    drop(listener);
    port
}

fn spawn_o3kd(port: u16, data_dir: &Path, log_path: &Path) -> Child {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .expect("open o3kd log");
    Command::new(env!("CARGO_BIN_EXE_o3kd"))
        .args(["--listen-addr", &format!("127.0.0.1:{port}")])
        .env("O3K_LISTEN_ADDR", format!("127.0.0.1:{port}"))
        .env("O3K_DATA_DIR", data_dir)
        .env("O3K_PROVIDER", "fake")
        .env("O3K_BOOTSTRAP_PASSWORD", PASSWORD)
        .env("O3K_BOOTSTRAP_SECRET", BOOTSTRAP_SECRET)
        .env("O3K_TOKEN_SIGNING_KEY", SIGNING_KEY)
        .env("O3K_NATIVE_CURSOR_HMAC_KEY", CURSOR_KEY)
        .env("O3K_LOG_FILTER", "warn")
        .env("O3K_DATABASE_BACKEND", "sqlite")
        .env_remove("O3K_DATABASE_URL")
        .env_remove("O3K_OIDC_ISSUER")
        .env_remove("O3K_OIDC_DISCOVERY_URL")
        .env_remove("O3K_OIDC_AUDIENCE")
        .env_remove("O3K_OIDC_TRUST_ID")
        .stdout(log.try_clone().expect("clone log stdout"))
        .stderr(log)
        .spawn()
        .expect("spawn o3kd")
}

async fn wait_healthy(client: &Client, base: &str, log_path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(response) = client.get(format!("{base}/healthz")).send().await
            && response.status().is_success()
        {
            return;
        }
        if Instant::now() >= deadline {
            let log = std::fs::read_to_string(log_path).unwrap_or_default();
            panic!(
                "o3kd did not become healthy; startup log tail:\n{}",
                log.lines()
                    .rev()
                    .take(40)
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

async fn stop(child: &mut Child) {
    let _ = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().expect("wait for o3kd") {
            assert!(status.success(), "o3kd shut down unsuccessfully: {status}");
            return;
        }
        assert!(Instant::now() < deadline, "o3kd did not stop");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn jwt_ttl_seconds(token: &str) -> i64 {
    let payload = token.split('.').nth(1).expect("JWT payload segment");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url JWT payload");
    let claims: Value = serde_json::from_slice(&bytes).expect("JWT claims JSON");
    let issued = claims["issued"].as_i64().expect("issued claim");
    let expires = claims["expires"].as_i64().expect("expires claim");
    expires - issued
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

async fn expect_json(response: reqwest::Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = response.bytes().await.expect("response body");
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

fn assert_problem_json(response: &reqwest::Response) {
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(
        content_type.starts_with("application/problem+json"),
        "expected application/problem+json, got {content_type:?}"
    );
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
    assert_eq!(user["domain"], json!({"id": "default", "name": "Default"}));
    assert!(user["password_expires_at"].is_null());
    token["id"].as_str().expect("token id")
}

#[tokio::test]
async fn check12_non_ea_sqlite_real_process_matrix() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir: PathBuf = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))
            .expect("private data dir");
    }
    let log_path = temp.path().join("o3kd.log");
    let port = ephemeral_port();
    let base = format!("http://127.0.0.1:{port}");
    let client = Client::new();

    // First start seeds the canonical SQLite identity defaults, then stops so
    // the test can add the durable operator assignment needed to mint a
    // System-scoped bearer for the non-EA governance route matrix (non-EA
    // password System exchange is itself forbidden and asserted below).
    let mut child = spawn_o3kd(port, &data_dir, &log_path);
    wait_healthy(&client, &base, &log_path).await;
    stop(&mut child).await;

    let store = o3k_store::unified::O3kStore::connect_sqlite_file(&data_dir.join("o3k.sqlite"))
        .await
        .expect("open sqlite store");
    if store
        .list_operator_assignments()
        .await
        .expect("list operator assignments")
        .is_empty()
    {
        let now = "2026-12-18T00:00:00Z".to_owned();
        store
            .insert_operator_assignment(&o3k_store::OperatorAssignmentRecord {
                id: "check12-operator-assignment".to_owned(),
                user_id: "bootstrap-user".to_owned(),
                profile: "operator-console".to_owned(),
                enabled: true,
                created_at: now.clone(),
                updated_at: now,
            })
            .await
            .expect("insert operator assignment");
    }
    let identity = o3k_identity::TokenService::load(
        Arc::new(store),
        o3k_identity::Secret::new(SIGNING_KEY.to_owned()),
        Duration::from_secs(3600),
    )
    .await
    .expect("load token service");
    let (operator_token, _) = identity
        .issue_password_system(
            "bootstrap-user",
            PASSWORD,
            std::time::SystemTime::now(),
            Duration::from_secs(3600),
        )
        .await
        .expect("mint non-EA System operator token fixture");
    drop(identity);

    child = spawn_o3kd(port, &data_dir, &log_path);
    wait_healthy(&client, &base, &log_path).await;

    // ── 1. Non-EA bootstrap gate is 403 before secret/body/state. ─────────
    for (header, body) in [
        (None, "{not-json"),
        (Some("wrong-secret"), "{not-json"),
        (
            Some(BOOTSTRAP_SECRET),
            r#"{"request_id":"non-ea-bootstrap","installation_id":"018f1f6d-7b7a-4cc2-9c1a-529c02c89a43","site_id":"018f1f6d-7b7a-4cc2-9c1a-529c02c89a44","operator_name":"NonEA"}"#,
        ),
    ] {
        let mut request = client
            .post(format!("{base}{NATIVE_BASE}/bootstrap/operator"))
            .header("content-type", "application/json")
            .body(body.to_owned());
        if let Some(secret) = header {
            request = request.header("X-O3K-Bootstrap-Secret", secret);
        }
        let response = request.send().await.expect("bootstrap request");
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "header={header:?}"
        );
        assert_problem_json(&response);
    }
    // Non-EA bootstrap must not have created latch, pin, or principal state.
    let bootstrap_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM installation_operator_bootstrap")
            .fetch_one(
                &sqlx::SqlitePool::connect(&format!(
                    "sqlite://{}",
                    data_dir.join("o3k.sqlite").display()
                ))
                .await
                .expect("sqlite admin"),
            )
            .await
            .expect("count latch rows");
    assert_eq!(bootstrap_rows, 0);

    // ── 2. Strict /identity/tokens union and non-EA gates. ────────────────
    let project_scope = serde_json::json!({
        "auth": {
            "method": "password",
            "password": {"user_id": "bootstrap-user", "password": PASSWORD},
            "project_id": ADMIN_PROJECT_ID
        }
    });
    let invalid_bodies: Vec<(&str, Vec<u8>)> = vec![
        ("malformed-json", b"{".to_vec()),
        ("root-extra", br#"{"auth":{"method":"token","token":"x"},"extra":true}"#.to_vec()),
        (
            "duplicate-root-auth",
            br#"{"auth":{"method":"token","token":"x"},"auth":{"method":"token","token":"y"}}"#.to_vec(),
        ),
        (
            "duplicate-password-member",
            br#"{"auth":{"method":"password","password":{"user_id":"bootstrap-user","password":"p","password":"q"},"project_id":"eba29e2d-53de-461d-ae91-ede7402713cb"}}"#.to_vec(),
        ),
        (
            "unknown-auth-member",
            br#"{"auth":{"method":"password","password":{"user_id":"bootstrap-user","password":"p"},"project_id":"eba29e2d-53de-461d-ae91-ede7402713cb","role":"admin"}}"#.to_vec(),
        ),
        (
            "unknown-password-member",
            br#"{"auth":{"method":"password","password":{"user_id":"bootstrap-user","password":"p","domain":"default"},"project_id":"eba29e2d-53de-461d-ae91-ede7402713cb"}}"#.to_vec(),
        ),
        (
            "cross-method-password-token",
            br#"{"auth":{"method":"password","password":{"user_id":"bootstrap-user","password":"p"},"project_id":"p","token":"t"}}"#.to_vec(),
        ),
        (
            "password-neither-scope",
            br#"{"auth":{"method":"password","password":{"user_id":"bootstrap-user","password":"p"}}}"#.to_vec(),
        ),
        (
            "password-both-scope",
            br#"{"auth":{"method":"password","password":{"user_id":"bootstrap-user","password":"p"},"project_id":"p","scope":{"kind":"system"}}}"#.to_vec(),
        ),
        (
            "password-wrong-scope-kind",
            br#"{"auth":{"method":"password","password":{"user_id":"bootstrap-user","password":"p"},"scope":{"kind":"project"}}}"#.to_vec(),
        ),
        (
            "password-scope-extra",
            br#"{"auth":{"method":"password","password":{"user_id":"bootstrap-user","password":"p"},"scope":{"kind":"system","id":"system"}}}"#.to_vec(),
        ),
        (
            "password-empty-user",
            br#"{"auth":{"method":"password","password":{"user_id":"","password":"p"},"project_id":"p"}}"#.to_vec(),
        ),
        (
            "password-long-user",
            format!(
                r#"{{"auth":{{"method":"password","password":{{"user_id":"{}","password":"p"}},"project_id":"p"}}}}"#,
                "u".repeat(256)
            )
            .into_bytes(),
        ),
        (
            "password-long-secret",
            format!(
                r#"{{"auth":{{"method":"password","password":{{"user_id":"u","password":"{}"}},"project_id":"p"}}}}"#,
                "p".repeat(4097)
            )
            .into_bytes(),
        ),
        (
            "password-long-project",
            format!(
                r#"{{"auth":{{"method":"password","password":{{"user_id":"u","password":"p"}},"project_id":"{}"}}}}"#,
                "p".repeat(256)
            )
            .into_bytes(),
        ),
        (
            "token-extra-member",
            br#"{"auth":{"method":"token","token":"x","project_id":"p"}}"#.to_vec(),
        ),
        (
            "token-empty",
            br#"{"auth":{"method":"token","token":""}}"#.to_vec(),
        ),
        (
            "token-missing",
            br#"{"auth":{"method":"token"}}"#.to_vec(),
        ),
        (
            "federated-project-scope-forbidden",
            br#"{"auth":{"method":"federated","project_id":"p","federated":{"access_token":"a","scope":{"kind":"system"}}}}"#.to_vec(),
        ),
        (
            "federated-project-missing-project",
            br#"{"auth":{"method":"federated","federated":{"access_token":"a"}}}"#.to_vec(),
        ),
        (
            "federated-system-project-forbidden",
            br#"{"auth":{"method":"federated","project_id":"p","federated":{"access_token":"a","scope":{"kind":"system"}}}}"#.to_vec(),
        ),
        (
            "federated-system-wrong-scope",
            br#"{"auth":{"method":"federated","federated":{"access_token":"a","scope":{"kind":"project"}}}}"#.to_vec(),
        ),
        (
            "federated-token-too-long",
            format!(
                r#"{{"auth":{{"method":"federated","federated":{{"access_token":"{}","scope":{{"kind":"system"}}}}}}}}"#,
                "a".repeat(8193)
            )
            .into_bytes(),
        ),
        (
            "unknown-method",
            br#"{"auth":{"method":"magic","token":"x"}}"#.to_vec(),
        ),
        ("oversized-body", vec![b' '; 1_048_577]),
    ];
    for (name, body) in invalid_bodies {
        let response = client
            .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .expect("strict token request");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{name}");
        assert_problem_json(&response);
    }
    // Also assert unknown nested members on the token and federated wrappers.
    for body in [
        r#"{"auth":{"method":"token","token":{"id":"x"}}}"#,
        r#"{"auth":{"method":"federated","federated":{"access_token":"a","extra":1,"scope":{"kind":"system"}}}}"#,
        r#"{"auth":{"method":"password","password":"not-an-object","project_id":"p"}}"#,
        r#"{"auth":{"method":"password","password":{"user_id":"bootstrap-user","password":"p"},"project_id":123}}"#,
    ] {
        let response = client
            .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
            .header("content-type", "application/json")
            .body(body.to_owned())
            .send()
            .await
            .expect("strict token shape request");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
        assert_problem_json(&response);
    }

    // Non-EA password System is 403 before credential verification, even for
    // valid credentials and an enabled operator assignment.
    for body in [
        json!({
            "auth": {
                "method": "password",
                "password": {"user_id": "bootstrap-user", "password": PASSWORD},
                "scope": {"kind": "system"}
            }
        }),
        json!({
            "auth": {
                "method": "password",
                "password": {"user_id": "nobody", "password": "wrong"},
                "scope": {"kind": "system"}
            }
        }),
    ] {
        let response = client
            .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
            .json(&body)
            .send()
            .await
            .expect("non-EA password System");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_problem_json(&response);
    }

    // Valid Password+project variant: projected schema, no-store, unchanged
    // non-EA 3600-second TTL.
    let response = client
        .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
        .json(&project_scope)
        .send()
        .await
        .expect("password project token");
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let project_token_body: Value = response.json().await.expect("token json");
    let project_token = assert_native_token_schema(&project_token_body).to_owned();
    assert_eq!(
        project_token_body["token"]["project"]["id"],
        ADMIN_PROJECT_ID
    );
    assert_eq!(
        project_token_body["token"]["user"]["domain"],
        json!({"id": "default", "name": "Default"})
    );
    assert!(project_token_body["token"]["user"]["password_expires_at"].is_null());
    assert_eq!(
        jwt_ttl_seconds(&project_token),
        3600,
        "non-EA TTL unchanged"
    );

    // `project_id: "system"` is only a project string and fails closed 401.
    let response = client
        .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
        .json(&json!({
            "auth": {
                "method": "password",
                "password": {"user_id": "bootstrap-user", "password": PASSWORD},
                "project_id": "system"
            }
        }))
        .send()
        .await
        .expect("project_id system");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Valid Token variant reauthentication: projected schema, non-EA TTL
    // remains the configured 3600 seconds for native token reauthentication.
    let response = client
        .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
        .json(&json!({"auth": {"method": "token", "token": project_token}}))
        .send()
        .await
        .expect("native token reauth");
    assert_eq!(response.status(), StatusCode::CREATED);
    let reauth_body: Value = response.json().await.expect("reauth json");
    let reauth_token = assert_native_token_schema(&reauth_body).to_owned();
    assert_eq!(jwt_ttl_seconds(&reauth_token), 3600);

    // Valid federated project/system variants pass the strict union and reach
    // the issuer; with no OIDC provider configured production returns 503
    // NOT_AVAILABLE rather than a 400 union error or a 403 EA gate.
    for body in [
        json!({
            "auth": {
                "method": "federated",
                "project_id": ADMIN_PROJECT_ID,
                "federated": {"access_token": "not-configured"}
            }
        }),
        json!({
            "auth": {
                "method": "federated",
                "federated": {
                    "access_token": "not-configured",
                    "scope": {"kind": "system"}
                }
            }
        }),
    ] {
        let (status, value) = expect_json(
            client
                .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
                .json(&body)
                .send()
                .await
                .expect("federated exchange"),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{}", value);
        assert_eq!(value["code"], "NOT_AVAILABLE");
    }

    // ── 3. Governance route matrix: auth negative + extractor + dispatch. ─
    #[derive(Clone)]
    struct RouteCase {
        name: &'static str,
        method: Method,
        path: String,
        body: Option<Value>,
    }

    let credential_id_for_read = "credential-auth-matrix";
    let route_cases = vec![
        RouteCase {
            name: "GET projects",
            method: Method::GET,
            path: format!("{GOV}/projects"),
            body: None,
        },
        RouteCase {
            name: "GET projects/{id}",
            method: Method::GET,
            path: format!("{GOV}/projects/{ADMIN_PROJECT_ID}"),
            body: None,
        },
        RouteCase {
            name: "GET principals",
            method: Method::GET,
            path: format!("{GOV}/principals"),
            body: None,
        },
        RouteCase {
            name: "GET principals/{id}",
            method: Method::GET,
            path: format!("{GOV}/principals/bootstrap-user"),
            body: None,
        },
        RouteCase {
            name: "GET roles",
            method: Method::GET,
            path: format!("{GOV}/roles"),
            body: None,
        },
        RouteCase {
            name: "GET capabilities",
            method: Method::GET,
            path: format!("{GOV}/capabilities"),
            body: None,
        },
        RouteCase {
            name: "GET assignments",
            method: Method::GET,
            path: format!("{GOV}/assignments"),
            body: None,
        },
        RouteCase {
            name: "GET operator-assignments",
            method: Method::GET,
            path: format!("{GOV}/operator-assignments"),
            body: None,
        },
        RouteCase {
            name: "GET credentials/{id}",
            method: Method::GET,
            path: format!("{GOV}/credentials/{credential_id_for_read}"),
            body: None,
        },
        RouteCase {
            name: "POST projects",
            method: Method::POST,
            path: format!("{GOV}/projects"),
            body: Some(
                json!({"request_id": "denied-create-project", "name": "denied-create-project"}),
            ),
        },
        RouteCase {
            name: "POST principals",
            method: Method::POST,
            path: format!("{GOV}/principals"),
            body: Some(
                json!({"request_id": "denied-create-principal", "name": "denied-create-principal"}),
            ),
        },
        RouteCase {
            name: "POST credentials",
            method: Method::POST,
            path: format!("{GOV}/credentials"),
            body: Some(
                json!({"request_id": "denied-create-credential", "principal_id": "bootstrap-user", "kind": "password"}),
            ),
        },
        RouteCase {
            name: "POST credentials rotate",
            method: Method::POST,
            path: format!("{GOV}/credentials/placeholder/actions/rotate"),
            body: Some(json!({"request_id": "denied-rotate"})),
        },
        RouteCase {
            name: "POST credentials disable",
            method: Method::POST,
            path: format!("{GOV}/credentials/placeholder/actions/disable"),
            body: Some(json!({"request_id": "denied-disable-credential"})),
        },
        RouteCase {
            name: "POST tokens",
            method: Method::POST,
            path: format!("{GOV}/tokens"),
            body: Some(
                json!({"request_id": "denied-token", "principal_id": "bootstrap-user", "project_id": ADMIN_PROJECT_ID}),
            ),
        },
        RouteCase {
            name: "POST identities disable",
            method: Method::POST,
            path: format!("{GOV}/identities/actions/disable"),
            body: Some(
                json!({"request_id": "denied-disable-identity", "kind": "principal", "id": "bootstrap-user"}),
            ),
        },
        RouteCase {
            name: "POST memberships",
            method: Method::POST,
            path: format!("{GOV}/memberships"),
            body: Some(
                json!({"request_id": "denied-membership", "principal_id": "bootstrap-user", "project_id": ADMIN_PROJECT_ID, "role_id": "member"}),
            ),
        },
        RouteCase {
            name: "POST memberships remove",
            method: Method::POST,
            path: format!("{GOV}/memberships/actions/remove"),
            body: Some(
                json!({"request_id": "denied-membership-remove", "principal_id": "bootstrap-user", "project_id": ADMIN_PROJECT_ID, "role_id": "member"}),
            ),
        },
        RouteCase {
            name: "POST assignments",
            method: Method::POST,
            path: format!("{GOV}/assignments"),
            body: Some(
                json!({"principal_id": "bootstrap-user", "project_id": ADMIN_PROJECT_ID, "role_id": "member"}),
            ),
        },
        RouteCase {
            name: "POST operator-assignments",
            method: Method::POST,
            path: format!("{GOV}/operator-assignments"),
            body: Some(json!({"principal_id": "bootstrap-user", "profile": "operator-console"})),
        },
        RouteCase {
            name: "DELETE assignments/{id}",
            method: Method::DELETE,
            path: format!("{GOV}/assignments/placeholder"),
            body: None,
        },
        RouteCase {
            name: "DELETE operator-assignments/{id}",
            method: Method::DELETE,
            path: format!("{GOV}/operator-assignments/placeholder"),
            body: None,
        },
    ];
    assert_eq!(route_cases.len(), 22);

    for case in &route_cases {
        let url = format!("{base}{}", case.path);
        // Missing bearer -> 401 regardless of body validity.
        let response = send_json(
            &client,
            case.method.clone(),
            url.clone(),
            None,
            case.body.clone(),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{} missing bearer",
            case.name
        );

        // Invalid bearer -> 401.
        let response = send_json(
            &client,
            case.method.clone(),
            url.clone(),
            Some("not-a-valid-token"),
            case.body.clone(),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{} invalid bearer",
            case.name
        );

        // Valid project-scoped bearer -> 403 with zero mutation.
        let response = send_json(
            &client,
            case.method.clone(),
            url.clone(),
            Some(&project_token),
            case.body.clone(),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "{} project bearer",
            case.name
        );
    }

    // Native bearer routes follow the same non-operator contract: a valid
    // project-scoped bearer authenticates `/identity/me` but is denied the
    // system-scoped `/operator/profile` probe with 403.
    let response = send_json(
        &client,
        Method::GET,
        format!("{base}{NATIVE_BASE}/identity/me"),
        Some(&project_token),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = send_json(
        &client,
        Method::GET,
        format!("{base}{NATIVE_BASE}/operator/profile"),
        Some(&project_token),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_problem_json(&response);

    // The project-scoped forbidden mutation calls above must not have created
    // any project, principal, credential, or other authority.
    let (status, projects_after_denied) = expect_json(
        send_json(
            &client,
            Method::GET,
            format!("{base}{GOV}/projects"),
            Some(&operator_token),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        projects_after_denied["items"]
            .as_array()
            .expect("projects items")
            .iter()
            .all(|item| item["name"] != "denied-create-project"),
        "project-scoped forbidden request mutated state"
    );
    let (status, principals_after_denied) = expect_json(
        send_json(
            &client,
            Method::GET,
            format!("{base}{GOV}/principals"),
            Some(&operator_token),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        principals_after_denied["items"]
            .as_array()
            .expect("principals items")
            .iter()
            .all(|item| item["name"] != "denied-create-principal"),
        "project-scoped forbidden request mutated state"
    );

    // Extractor 422 on unknown/malformed body fields for every JSON mutation
    // route, with a valid System operator bearer. This is distinct from
    // route-miss/generic 422 because the same routes dispatch canonically
    // below.
    struct MalformedCase {
        name: &'static str,
        path: String,
        body: Value,
    }
    let malformed_cases = vec![
        MalformedCase {
            name: "POST projects",
            path: format!("{GOV}/projects"),
            body: json!({"request_id": "bad-1", "name": "bad", "unexpected": true}),
        },
        MalformedCase {
            name: "POST principals",
            path: format!("{GOV}/principals"),
            body: json!({"request_id": "bad-2", "name": "bad", "unexpected": true}),
        },
        MalformedCase {
            name: "POST credentials",
            path: format!("{GOV}/credentials"),
            body: json!({"request_id": "bad-3", "principal_id": "bootstrap-user", "unexpected": true}),
        },
        MalformedCase {
            name: "POST credentials rotate",
            path: format!("{GOV}/credentials/placeholder/actions/rotate"),
            body: json!({"request_id": "bad-4", "unexpected": true}),
        },
        MalformedCase {
            name: "POST credentials disable",
            path: format!("{GOV}/credentials/placeholder/actions/disable"),
            body: json!({"request_id": "bad-5", "unexpected": true}),
        },
        MalformedCase {
            name: "POST tokens",
            path: format!("{GOV}/tokens"),
            body: json!({"request_id": "bad-6", "principal_id": "bootstrap-user", "project_id": ADMIN_PROJECT_ID, "unexpected": true}),
        },
        MalformedCase {
            name: "POST identities disable",
            path: format!("{GOV}/identities/actions/disable"),
            body: json!({"request_id": "bad-7", "kind": "principal", "id": "bootstrap-user", "unexpected": true}),
        },
        MalformedCase {
            name: "POST memberships",
            path: format!("{GOV}/memberships"),
            body: json!({"request_id": "bad-8", "principal_id": "bootstrap-user", "project_id": ADMIN_PROJECT_ID, "role_id": "member", "unexpected": true}),
        },
        MalformedCase {
            name: "POST memberships remove",
            path: format!("{GOV}/memberships/actions/remove"),
            body: json!({"request_id": "bad-9", "principal_id": "bootstrap-user", "project_id": ADMIN_PROJECT_ID, "role_id": "member", "unexpected": true}),
        },
        MalformedCase {
            name: "POST assignments",
            path: format!("{GOV}/assignments"),
            body: json!({"principal_id": "bootstrap-user", "project_id": ADMIN_PROJECT_ID, "role_id": "member", "unexpected": true}),
        },
        MalformedCase {
            name: "POST operator-assignments",
            path: format!("{GOV}/operator-assignments"),
            body: json!({"principal_id": "bootstrap-user", "profile": "operator-console", "unexpected": true}),
        },
    ];
    assert_eq!(malformed_cases.len(), 11);
    for case in &malformed_cases {
        let response = send_json(
            &client,
            Method::POST,
            format!("{base}{}", case.path),
            Some(&operator_token),
            Some(case.body.clone()),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{} extractor rejection",
            case.name
        );
    }

    // Now drive all 22 operations through their canonical handlers.
    // Reads.
    let read_paths = [
        format!("{GOV}/projects"),
        format!("{GOV}/projects/{ADMIN_PROJECT_ID}"),
        format!("{GOV}/principals"),
        format!("{GOV}/principals/bootstrap-user"),
        format!("{GOV}/roles"),
        format!("{GOV}/capabilities"),
        format!("{GOV}/assignments"),
        format!("{GOV}/operator-assignments"),
    ];
    for path in &read_paths {
        let response = send_json(
            &client,
            Method::GET,
            format!("{base}{path}"),
            Some(&operator_token),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "GET {path}");
    }

    // Create project (and test replay + conflict later across restart).
    let create_project_body = json!({
        "request_id": "check12-create-project",
        "name": "check12-project",
        "description": "check12 qualification project"
    });
    let (status, create_project_response) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/projects"),
            Some(&operator_token),
            Some(create_project_body.clone()),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{create_project_response}");
    assert!(create_project_response["operation_id"].is_string());
    let project_id = create_project_response["project"]["id"]
        .as_str()
        .expect("created project id")
        .to_owned();

    // Create principal.
    let (status, create_principal_response) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/principals"),
            Some(&operator_token),
            Some(json!({
                "request_id": "check12-create-principal",
                "name": "check12-principal",
                "email": "check12@example.test"
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{create_principal_response}");
    let principal_id = create_principal_response["principal"]["id"]
        .as_str()
        .expect("created principal id")
        .to_owned();

    // Create two credentials (one for read/rotate; one for disable).
    let (status, credential_response) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/credentials"),
            Some(&operator_token),
            Some(json!({
                "request_id": "check12-create-credential",
                "principal_id": principal_id,
                "kind": "password"
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{credential_response}");
    let credential_id = credential_response["credential"]["id"]
        .as_str()
        .expect("created credential id")
        .to_owned();
    assert_eq!(credential_response["credential"]["status"], "active");
    assert_eq!(
        credential_response["credential"]["disclosure_state"],
        "disclosure-committed"
    );
    assert!(
        credential_response["secret"]
            .as_str()
            .is_some_and(|secret| !secret.is_empty()),
        "winning credential response must disclose once"
    );
    let (status, credential_read) = expect_json(
        send_json(
            &client,
            Method::GET,
            format!("{base}{GOV}/credentials/{credential_id}"),
            Some(&operator_token),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{credential_read}");
    assert!(credential_read.get("secret").is_none());

    // Create a second principal with its own credential (a principal may have
    // only one active credential; rotation is the replacement path).
    let (status, principal_two) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/principals"),
            Some(&operator_token),
            Some(json!({
                "request_id": "check12-create-principal-two",
                "name": "check12-principal-two"
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{principal_two}");
    let principal_two_id = principal_two["principal"]["id"]
        .as_str()
        .expect("second principal id")
        .to_owned();
    let (status, credential_two) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/credentials"),
            Some(&operator_token),
            Some(json!({
                "request_id": "check12-create-credential-two",
                "principal_id": principal_two_id
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{credential_two}");
    let credential_two_id = credential_two["credential"]["id"]
        .as_str()
        .expect("second credential id")
        .to_owned();

    // Rotate credential: new secret, no-store.
    let rotate_response = send_json(
        &client,
        Method::POST,
        format!("{base}{GOV}/credentials/{credential_id}/actions/rotate"),
        Some(&operator_token),
        Some(json!({"request_id": "check12-rotate-credential"})),
    )
    .await;
    assert_eq!(rotate_response.status(), StatusCode::OK);
    assert_eq!(
        rotate_response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let (_, rotated) = expect_json(rotate_response).await;
    assert!(rotated["secret"].as_str().is_some_and(|s| !s.is_empty()));
    let rotated_credential_id = rotated["credential"]["id"]
        .as_str()
        .expect("rotated credential id")
        .to_owned();

    // Disable second credential.
    let (status, disabled_credential) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/credentials/{credential_two_id}/actions/disable"),
            Some(&operator_token),
            Some(json!({"request_id": "check12-disable-credential"})),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled_credential}");
    assert_eq!(disabled_credential["credential"]["status"], "disabled");

    // Issue project token through governance (900-second bounded). Use the
    // created principal (no role yet -> token issuance may require membership,
    // so assign membership first via `assignments` then issue).
    let (status, assignment_response) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/assignments"),
            Some(&operator_token),
            Some(json!({
                "principal_id": principal_id,
                "project_id": project_id,
                "role_id": "member"
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{assignment_response}");
    let assignment_id = assignment_response["id"]
        .as_str()
        .expect("assignment id")
        .to_owned();

    let (status, issued_token) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/tokens"),
            Some(&operator_token),
            Some(json!({
                "request_id": "check12-issue-token",
                "principal_id": principal_id,
                "project_id": project_id
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{issued_token}");
    assert_eq!(issued_token["token_type"], "Bearer");
    let issued_at = issued_token["issued_at"].as_u64().expect("issued_at");
    let expires_at = issued_token["expires_at"].as_u64().expect("expires_at");
    assert!(expires_at > issued_at);
    assert!(expires_at - issued_at <= 900);
    let issued_token_value = issued_token["token"].as_str().expect("token string");
    assert!(issued_token.get("secret").is_none());
    assert_eq!(
        jwt_ttl_seconds(issued_token_value),
        (expires_at - issued_at) as i64
    );

    // Delete canonical assignment.
    let response = send_json(
        &client,
        Method::DELETE,
        format!("{base}{GOV}/assignments/{assignment_id}"),
        Some(&operator_token),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // Membership assign/remove route pair.
    let (status, membership_assigned) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/memberships"),
            Some(&operator_token),
            Some(json!({
                "request_id": "check12-membership-assign",
                "principal_id": principal_id,
                "project_id": project_id,
                "role_id": "member"
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{membership_assigned}");
    assert_eq!(membership_assigned["assignment"]["role_id"], "member");
    let (status, membership_removed) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/memberships/actions/remove"),
            Some(&operator_token),
            Some(json!({
                "request_id": "check12-membership-remove",
                "principal_id": principal_id,
                "project_id": project_id,
                "role_id": "member"
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{membership_removed}");
    assert_eq!(membership_removed["removed"], true);

    // Operator assignment create/delete route pair.
    let (status, operator_assignment) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/operator-assignments"),
            Some(&operator_token),
            Some(json!({
                "principal_id": principal_id,
                "profile": "operator-console"
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{operator_assignment}");
    let operator_assignment_id = operator_assignment["id"]
        .as_str()
        .expect("operator assignment id")
        .to_owned();
    assert_eq!(operator_assignment["profile"], "operator-console");
    let response = send_json(
        &client,
        Method::DELETE,
        format!("{base}{GOV}/operator-assignments/{operator_assignment_id}"),
        Some(&operator_token),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // Disable the created principal.
    let (status, disabled_identity) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/identities/actions/disable"),
            Some(&operator_token),
            Some(json!({
                "request_id": "check12-disable-principal",
                "kind": "principal",
                "id": principal_id
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled_identity}");
    assert_eq!(disabled_identity["enabled"], false);

    // ── 4. Governance request_id replay across daemon restart. ────────────
    stop(&mut child).await;
    child = spawn_o3kd(port, &data_dir, &log_path);
    wait_healthy(&client, &base, &log_path).await;

    // Same request_id and body returns the durable original response.
    let (status, replayed_project) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/projects"),
            Some(&operator_token),
            Some(create_project_body.clone()),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed_project}");
    assert_eq!(replayed_project, create_project_response);

    // Same request_id with a different body is a conflict.
    let (status, conflict) = expect_json(
        send_json(
            &client,
            Method::POST,
            format!("{base}{GOV}/projects"),
            Some(&operator_token),
            Some(json!({
                "request_id": "check12-create-project",
                "name": "different-project"
            })),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");

    // Exactly one project row and one audit event for the original request.
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        data_dir.join("o3k.sqlite").display()
    ))
    .await
    .expect("sqlite admin for assertions");
    let project_count: i64 = sqlx::query("SELECT COUNT(*) FROM keystone_projects WHERE id = ?")
        .bind(&project_id)
        .fetch_one(&pool)
        .await
        .expect("count project")
        .get(0);
    assert_eq!(project_count, 1);
    let duplicate_name_count: i64 =
        sqlx::query("SELECT COUNT(*) FROM keystone_projects WHERE name = 'different-project'")
            .fetch_one(&pool)
            .await
            .expect("count different project")
            .get(0);
    assert_eq!(duplicate_name_count, 0);
    let pin_count: i64 = sqlx::query(
        "SELECT COUNT(*) FROM governance_requests WHERE request_id = 'check12-create-project'",
    )
    .fetch_one(&pool)
    .await
    .expect("count pin")
    .get(0);
    assert_eq!(pin_count, 1);

    // The rotated credential id is retained in the durable response, the
    // original credential is disabled, and exactly one replacement active
    // credential exists for the principal; this also proves rotation was a
    // real canonical handler call.
    assert_ne!(rotated_credential_id, credential_id);
    let active_count: i64 = sqlx::query(
        "SELECT COUNT(*) FROM governance_credentials WHERE principal_id = ? AND status = 'active'",
    )
    .bind(&principal_id)
    .fetch_one(&pool)
    .await
    .expect("count active credentials")
    .get(0);
    assert_eq!(active_count, 1);
    let original_status: String =
        sqlx::query_scalar("SELECT status FROM governance_credentials WHERE id = ?")
            .bind(&credential_id)
            .fetch_one(&pool)
            .await
            .expect("original credential status");
    assert_eq!(original_status, "disabled");

    // ── 5. System TokenAuth reauth and assignment fencing ────────────────
    // While the operator-console assignment is enabled, native TokenAuth
    // System reauthentication succeeds, preserves the typed System scope and
    // operator projection (no project sentinel), and uses the configured
    // 3600-second TTL rather than the EA password/project cap.
    let response = client
        .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
        .json(&json!({"auth": {"method": "token", "token": operator_token}}))
        .send()
        .await
        .expect("enabled system token reauth");
    let status = response.status();
    let cache_control = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let text = response.text().await.expect("enabled system reauth body");
    assert_eq!(status, StatusCode::CREATED, "system reauth: {text}");
    assert_eq!(cache_control.as_deref(), Some("no-store"));
    let system_reauth_body: Value = serde_json::from_str(&text).expect("system reauth JSON");
    let system_reauth_token = assert_native_system_token_schema(&system_reauth_body).to_owned();
    assert_ne!(system_reauth_token, operator_token);
    assert_eq!(
        jwt_ttl_seconds(&system_reauth_token),
        3600,
        "native TokenAuth System reauth uses configured TTL"
    );
    let (status, reauth_profile) = expect_json(
        send_json(
            &client,
            Method::GET,
            format!("{base}{NATIVE_BASE}/operator/profile"),
            Some(&system_reauth_token),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reauth_profile}");
    assert_eq!(reauth_profile["profile"], "operator-console");
    assert_eq!(reauth_profile["scope"], "system");
    let (status, reauth_context) = expect_json(
        send_json(
            &client,
            Method::GET,
            format!("{base}{NATIVE_BASE}/identity/me"),
            Some(&system_reauth_token),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reauth_context}");
    assert_eq!(reauth_context["effective_scope_kind"], "system");

    // A syntactically valid System token whose durable operator-console
    // assignment is disabled or removed must be rejected as 401 (not 403 and
    // not authorized) on every governance bearer route. The project-scoped
    // bearer matrix above proved 403 for authenticated non-operators; this
    // proves durable assignment revocation invalidates the bearer itself.
    for mode in ["disabled", "removed"] {
        match mode {
            "disabled" => {
                let store =
                    o3k_store::unified::O3kStore::connect_sqlite_file(&data_dir.join("o3k.sqlite"))
                        .await
                        .expect("open sqlite store for assignment disable");
                store
                    .set_operator_assignment_enabled("check12-operator-assignment", false)
                    .await
                    .expect("disable operator assignment");
                drop(store);
            }
            "removed" => {
                sqlx::query("DELETE FROM operator_assignments WHERE id = ?")
                    .bind("check12-operator-assignment")
                    .execute(&pool)
                    .await
                    .expect("delete operator assignment");
            }
            _ => unreachable!(),
        }
        for case in &route_cases {
            let response = send_json(
                &client,
                case.method.clone(),
                format!("{base}{}", case.path),
                Some(&operator_token),
                case.body.clone(),
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{} system bearer with {mode} operator assignment",
                case.name
            );
            assert_problem_json(&response);
        }

        // Native token exchange and other native bearer routes must also load
        // the refreshed durable snapshot and fence the fenced System bearer.
        let response = client
            .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
            .json(&json!({"auth": {"method": "token", "token": operator_token}}))
            .send()
            .await
            .expect("token route system reauth");
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "token route with system bearer and {mode} operator assignment"
        );
        assert_problem_json(&response);
        for path in [
            format!("{NATIVE_BASE}/identity/me"),
            format!("{NATIVE_BASE}/operator/profile"),
        ] {
            let response = send_json(
                &client,
                Method::GET,
                format!("{base}{path}"),
                Some(&operator_token),
                None,
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{path} with system bearer and {mode} operator assignment"
            );
            assert_problem_json(&response);
        }

        // No denied mutation may have reached a handler while the System
        // bearer was fenced.
        let denied_projects: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM keystone_projects WHERE name = 'denied-create-project'",
        )
        .fetch_one(&pool)
        .await
        .expect("count denied project");
        assert_eq!(denied_projects, 0, "{mode}: denied project mutated state");
        let denied_principals: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM keystone_users WHERE name = 'denied-create-principal'",
        )
        .fetch_one(&pool)
        .await
        .expect("count denied principal");
        assert_eq!(
            denied_principals, 0,
            "{mode}: denied principal mutated state"
        );
    }

    // The bootstrap route is secret-authenticated, never bearer-authorized:
    // presenting a valid System bearer without the bootstrap secret still
    // fails closed with the non-EA 403 gate.
    let response = send_json(
        &client,
        Method::POST,
        format!("{base}{NATIVE_BASE}/bootstrap/operator"),
        Some(&operator_token),
        Some(json!({
            "request_id": "bearer-not-bootstrap-authority",
            "installation_id": "018f1f6d-7b7a-4cc2-9c1a-529c02c89a43",
            "site_id": "018f1f6d-7b7a-4cc2-9c1a-529c02c89a44",
            "operator_name": "Bearer"
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_problem_json(&response);

    // Principal disable in durable state also fences project-scoped TokenAuth
    // reauthentication and password exchanges on the token route.
    sqlx::query("UPDATE keystone_users SET enabled = 0 WHERE id = 'bootstrap-user'")
        .execute(&pool)
        .await
        .expect("disable bootstrap user");
    for body in [
        json!({"auth": {"method": "token", "token": project_token}}),
        json!({
            "auth": {
                "method": "password",
                "password": {"user_id": "bootstrap-user", "password": PASSWORD},
                "project_id": ADMIN_PROJECT_ID
            }
        }),
    ] {
        let response = client
            .post(format!("{base}{NATIVE_BASE}/identity/tokens"))
            .json(&body)
            .send()
            .await
            .expect("token route after principal disable");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_problem_json(&response);
    }

    stop(&mut child).await;
}
