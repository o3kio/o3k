//! Verification fencing for OpenStack/Keystone compatibility bearer paths.
//!
//! Every compatibility bearer path refreshes the durable identity snapshot
//! before using durable authority. Disabling a project or removing the
//! operator-console assignment must invalidate already-issued tokens on
//! `require_auth_context` (`401`), `project_auth_context` (`401`), and the
//! Keystone issuance/validate/check paths (`401` for issuance/reauth,
//! `404` for validate/check).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::Body;
use http::{Method, Request, StatusCode, header};
use o3k_api::AppState;
use o3k_identity::{
    Auth, BootstrapConfig, ExtraProjectSeed, Identity, PasswordIdentity, ProjectReference,
    ScopeRequest, Secret, StructuredScope, TokenRequest, TokenService, UserReference,
};
use o3k_store::{
    AuditEventRecord, GovernanceMutationRepository, GovernanceRequestRecord, KeystoneDomainRecord,
    OperatorAssignmentRecord, testkit::TestStore,
};
use serde_json::Value;
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use tower::ServiceExt;

const PROJECT_A: &str = "eba29e2d-53de-461d-ae91-ede7402713cb";

struct Harness {
    app: axum::Router,
    store: Arc<TestStore>,
    system_token: String,
    project_token: String,
}

fn password_project_request() -> TokenRequest {
    TokenRequest {
        auth: Auth {
            identity: Identity {
                methods: vec!["password".to_owned()],
                token: None,
                password: Some(PasswordIdentity {
                    user: UserReference {
                        id: None,
                        name: Some("admin".to_owned()),
                        domain: None,
                        password: "password".to_owned(),
                    },
                }),
            },
            scope: Some(ScopeRequest::Structured(StructuredScope {
                project: Some(ProjectReference {
                    id: None,
                    name: Some("admin".to_owned()),
                    domain: None,
                }),
            })),
        },
    }
}

fn password_project_body() -> Value {
    serde_json::json!({
        "auth": {
            "identity": {
                "methods": ["password"],
                "password": {"user": {"name": "admin", "password": "password"}}
            },
            "scope": {"project": {"name": "admin"}}
        }
    })
}

fn token_reauth_body(token: &str) -> Value {
    serde_json::json!({
        "auth": {
            "identity": {"methods": ["token"], "token": {"id": token}},
            "scope": {"project": {"id": PROJECT_A}}
        }
    })
}

async fn build_harness() -> Result<Harness, Box<dyn std::error::Error>> {
    let store = Arc::new(o3k_store::testkit::open_memory().await?);
    o3k_identity::seed_identity_defaults(
        store.as_ref(),
        &BootstrapConfig {
            catalog_endpoint: "http://127.0.0.1:18090".to_owned(),
            bootstrap_password: Secret::new("password".to_owned()),
            cinder_password: None,
            cinder_endpoint: None,
            pbkdf2_iterations: 1_000,
            extra_projects: Vec::<ExtraProjectSeed>::new(),
        },
    )
    .await?;
    store
        .insert_operator_assignment(&OperatorAssignmentRecord {
            id: "fencing-operator-assignment".to_owned(),
            user_id: "bootstrap-user".to_owned(),
            profile: "operator-console".to_owned(),
            enabled: true,
            created_at: "2026-12-18T00:00:00Z".to_owned(),
            updated_at: "2026-12-18T00:00:00Z".to_owned(),
        })
        .await?;
    let identity = TokenService::load(
        store.clone(),
        Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
        Duration::from_secs(3600),
    )
    .await?;
    let now = SystemTime::now();
    let (system_token, _) = identity
        .issue_password_system("bootstrap-user", "password", now, Duration::from_secs(900))
        .await?;
    let (project_token, _) = identity
        .issue_with_password_upgrade(&password_project_request(), now)
        .await?;
    let state = AppState::new().with_identity(identity);
    state.set_ready(true);
    Ok(Harness {
        app: o3k_api::router_with_state(state),
        store,
        system_token,
        project_token,
    })
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> StatusCode {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("x-auth-token", token);
    }
    let body = if let Some(body) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(serde_json::to_vec(&body).expect("encode body"))
    } else {
        Body::empty()
    };
    app.clone()
        .oneshot(builder.body(body).expect("build request"))
        .await
        .expect("send request")
        .status()
}

fn audit_event(tag: &str) -> AuditEventRecord {
    AuditEventRecord {
        event_id: format!("api-fence-audit-{tag}-{}", uuid::Uuid::now_v7()),
        timestamp: "2026-12-18T00:00:00Z".to_owned(),
        request_id: format!("api-fence-request-{tag}"),
        audit_id: "api-fence-audit".to_owned(),
        principal_id: "operator".to_owned(),
        principal_kind: "user".to_owned(),
        effective_scope: "system".to_owned(),
        effective_scope_kind: "system".to_owned(),
        service: "identity".to_owned(),
        action: "identity:DisableGovernanceIdentity".to_owned(),
        resource_type: Some("identity:project".to_owned()),
        resource_id: Some(PROJECT_A.to_owned()),
        owner_scope: None,
        owner_scope_kind: None,
        operation_id: None,
        outcome: "succeeded".to_owned(),
        reason_category: None,
    }
}

fn governance_request(tag: &str) -> GovernanceRequestRecord {
    GovernanceRequestRecord {
        request_id: format!("api-fence-request-{tag}"),
        action: "identity:DisableGovernanceIdentity".to_owned(),
        fingerprint: "api-fence-fingerprint".to_owned(),
        operation_id: format!("api-fence-operation-{tag}"),
        response_json: "{}".to_owned(),
        created_at: "2026-12-18T00:00:00Z".to_owned(),
    }
}

#[tokio::test]
async fn keystone_and_project_bearer_paths_fence_disabled_project()
-> Result<(), Box<dyn std::error::Error>> {
    let harness = build_harness().await?;
    let app = &harness.app;
    let project_token = harness.project_token.as_str();

    // Sanity: the project bearer works across the compatibility paths.
    assert_eq!(
        send(
            app,
            Method::GET,
            "/v3/auth/projects",
            Some(project_token),
            None
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send(
            app,
            Method::GET,
            "/v3/auth/tokens",
            Some(project_token),
            None
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send(
            app,
            Method::HEAD,
            "/v3/auth/tokens",
            Some(project_token),
            None
        )
        .await,
        StatusCode::OK
    );

    // Disable the project durably; the in-memory TokenService snapshot is not
    // updated until each bearer path reloads.
    assert!(
        harness
            .store
            .disable_governance_project_with_audit(
                PROJECT_A,
                &audit_event("project"),
                &governance_request("project"),
            )
            .await?
    );

    // Keystone issue_token (password and token reauth) -> 401; validate/check
    // -> 404; auth/projects verified -> 401; require_auth_context -> 401;
    // project_auth_context -> 401.
    for body in [password_project_body(), token_reauth_body(project_token)] {
        let status = send(app, Method::POST, "/v3/auth/tokens", None, Some(body)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        send(
            app,
            Method::GET,
            "/v3/auth/tokens",
            Some(project_token),
            None
        )
        .await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            app,
            Method::HEAD,
            "/v3/auth/tokens",
            Some(project_token),
            None
        )
        .await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            app,
            Method::GET,
            "/v3/auth/projects",
            Some(project_token),
            None
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(app, Method::GET, "/v2/images", Some(project_token), None).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            app,
            Method::GET,
            &format!("/v2.1/{PROJECT_A}/servers"),
            Some(project_token),
            None,
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

#[tokio::test]
async fn keystone_and_compatibility_paths_fence_disabled_operator_assignment()
-> Result<(), Box<dyn std::error::Error>> {
    let harness = build_harness().await?;
    let app = &harness.app;
    let system_token = harness.system_token.as_str();

    // Sanity: the System bearer verifies on compatibility paths while its
    // durable operator-console assignment is enabled.
    assert_eq!(
        send(
            app,
            Method::GET,
            "/v3/auth/projects",
            Some(system_token),
            None
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send(
            app,
            Method::GET,
            "/v3/auth/tokens",
            Some(system_token),
            None
        )
        .await,
        StatusCode::OK
    );

    harness
        .store
        .set_operator_assignment_enabled("fencing-operator-assignment", false)
        .await?;

    assert_eq!(
        send(
            app,
            Method::GET,
            "/v3/auth/projects",
            Some(system_token),
            None
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(app, Method::GET, "/v2/images", Some(system_token), None).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            app,
            Method::GET,
            "/v2.1/system/servers",
            Some(system_token),
            None,
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            app,
            Method::GET,
            "/v3/auth/tokens",
            Some(system_token),
            None
        )
        .await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            app,
            Method::HEAD,
            "/v3/auth/tokens",
            Some(system_token),
            None
        )
        .await,
        StatusCode::NOT_FOUND
    );
    // A System bearer cannot be exchanged through Keystone token reauth.
    assert_eq!(
        send(
            app,
            Method::POST,
            "/v3/auth/tokens",
            None,
            Some(token_reauth_body(system_token)),
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

#[tokio::test]
async fn keystone_and_compatibility_paths_fence_disabled_default_domain()
-> Result<(), Box<dyn std::error::Error>> {
    let harness = build_harness().await?;
    let app = &harness.app;
    let system_token = harness.system_token.as_str();

    // Sanity: the System bearer verifies on compatibility paths while the
    // Default domain is enabled.
    assert_eq!(
        send(
            app,
            Method::GET,
            "/v3/auth/projects",
            Some(system_token),
            None
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send(
            app,
            Method::GET,
            "/v3/auth/tokens",
            Some(system_token),
            None
        )
        .await,
        StatusCode::OK
    );

    harness
        .store
        .insert_keystone_domain(&KeystoneDomainRecord {
            id: "default".to_owned(),
            name: "Default".to_owned(),
            description: Some("Default domain".to_owned()),
            enabled: false,
            created_at: "2026-12-18T00:00:00Z".to_owned(),
        })
        .await?;

    assert_eq!(
        send(
            app,
            Method::GET,
            "/v3/auth/projects",
            Some(system_token),
            None
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(app, Method::GET, "/v2/images", Some(system_token), None).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            app,
            Method::GET,
            "/v2.1/system/servers",
            Some(system_token),
            None
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            app,
            Method::GET,
            "/v3/auth/tokens",
            Some(system_token),
            None
        )
        .await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            app,
            Method::HEAD,
            "/v3/auth/tokens",
            Some(system_token),
            None
        )
        .await,
        StatusCode::NOT_FOUND
    );
    // Keystone issuance/reauth must also fail closed for the disabled
    // Default-domain System bearer.
    assert_eq!(
        send(
            app,
            Method::POST,
            "/v3/auth/tokens",
            None,
            Some(token_reauth_body(system_token)),
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}
