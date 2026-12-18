//! Native identity and context endpoints.
//!
//! ADR-0173 requires:
//! ```text
//! POST /o3k/v1/identity/tokens  — native token issuance
//! GET  /o3k/v1/identity/me      — current auth context (requires bearer)
//! ```
//!
//! These are adapters over O3K IAM, not a second identity system.

use axum::{
    Json,
    extract::{Request, State, rejection::JsonRejection},
    http::{StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use o3k_kernel::{
    ActionId, AuthorizationDecision, AuthorizationRequest, OwnershipScope, ResourceTarget,
    ResourceType, ScopeId, ScopeKind,
};
use serde::Serialize;

use crate::{
    NativeApiState,
    auth::{BearerAuth, NativeAuth, NativePasswordScope, NativeTokenRequestV1, RequestId},
    error::{ErrorCode, ProblemDetails},
};

#[derive(serde::Deserialize)]
pub struct FederatedScopeDiscoveryRequest {
    pub federated: FederatedScopeCredentials,
}

#[derive(serde::Deserialize)]
pub struct FederatedScopeCredentials {
    pub access_token: String,
}

// ── POST /o3k/v1/identity/tokens ──────────────────────────────────────────

/// Native token issuance endpoint.
///
/// Validates the strict tagged-union request from a bounded raw body (mapping
/// extraction/duplicate/unknown/cross-method failures to `400`), enforces the
/// verified-EA gate for password `System` scope, and issues a schema-exact
/// token response with `Cache-Control: no-store`.
pub async fn issue_token(
    State(state): State<NativeApiState>,
    request_id: RequestId,
    request: Request,
) -> Response {
    let bytes = match axum::body::to_bytes(request.into_body(), 1_048_576).await {
        Ok(bytes) if bytes.len() <= 1_048_576 => bytes,
        _ => {
            return ProblemDetails::bad_request("invalid native credential request")
                .with_request_id(request_id.0)
                .into_response();
        }
    };
    let body = match NativeTokenRequestV1::parse_strict(&bytes) {
        Ok(body) => body,
        Err(detail) => {
            return ProblemDetails::bad_request(detail)
                .with_request_id(request_id.0)
                .into_response();
        }
    };
    // Strict EA password System gate runs before any credential verification
    // or token issuance on unverified/non-EA installations.
    if matches!(
        &body.auth,
        NativeAuth::Password {
            scope: NativePasswordScope::System,
            ..
        }
    ) && !state.installation.is_verified_early_access()
    {
        return ProblemDetails::forbidden(None)
            .with_request_id(request_id.0)
            .into_response();
    }
    let Some(ref issuer) = state.token_issuer else {
        return ProblemDetails::with_detail(ErrorCode::NotAvailable, "IAM is not configured")
            .with_request_id(request_id.0)
            .into_response();
    };

    match issuer.issue_native(&body).await {
        Ok((token, response_body)) => {
            let Some(token_body) = response_body.get("token") else {
                return ProblemDetails::internal()
                    .with_request_id(request_id.0)
                    .into_response();
            };
            let (Some(issued_at), Some(expires_at), Some(user)) = (
                token_body.get("issued_at").cloned(),
                token_body.get("expires_at").cloned(),
                token_body.get("user").cloned(),
            ) else {
                return ProblemDetails::internal()
                    .with_request_id(request_id.0)
                    .into_response();
            };
            let scope_projection = match (token_body.get("project"), token_body.get("system")) {
                (Some(project), None) => ("project", project.clone()),
                (None, Some(system)) => ("system", system.clone()),
                _ => {
                    return ProblemDetails::internal()
                        .with_request_id(request_id.0)
                        .into_response();
                }
            };
            let mut token_projection = serde_json::Map::new();
            token_projection.insert("id".to_owned(), serde_json::json!(token));
            token_projection.insert("issued_at".to_owned(), issued_at);
            token_projection.insert("expires_at".to_owned(), expires_at);
            token_projection.insert(scope_projection.0.to_owned(), scope_projection.1);
            token_projection.insert("user".to_owned(), user);
            let native_response = serde_json::json!({ "token": token_projection });
            let mut response = (StatusCode::CREATED, Json(native_response)).into_response();
            response.headers_mut().insert(
                CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            response
        }
        Err(pd) => pd.with_request_id(request_id.0).into_response(),
    }
}

/// Discovers current project scopes for one validated external identity.
pub async fn discover_federated_scopes(
    State(state): State<NativeApiState>,
    request_id: RequestId,
    body: Result<Json<FederatedScopeDiscoveryRequest>, JsonRejection>,
) -> Response {
    let Json(body) = match body {
        Ok(body) if !body.federated.access_token.is_empty() => body,
        _ => {
            return ProblemDetails::bad_request("invalid federated scope request")
                .with_request_id(request_id.0)
                .into_response();
        }
    };
    let Some(ref issuer) = state.token_issuer else {
        return ProblemDetails::with_detail(ErrorCode::NotAvailable, "IAM is not configured")
            .with_request_id(request_id.0)
            .into_response();
    };
    match issuer
        .discover_federated_scopes(&body.federated.access_token)
        .await
    {
        Ok(scopes) => Json(serde_json::json!({ "scopes": scopes })).into_response(),
        Err(error) => error.with_request_id(request_id.0).into_response(),
    }
}

// ── GET /o3k/v1/identity/me ───────────────────────────────────────────────

/// Current authentication context.
#[derive(Serialize)]
pub struct CurrentContext {
    pub authenticated: bool,
    pub principal_id: String,
    pub principal_kind: String,
    pub principal_name: String,
    pub effective_scope_id: String,
    pub effective_scope_kind: String,
}

/// Returns the current authentication context.
///
/// Requires a valid Bearer token. Missing/invalid bearer → 401.
pub async fn current_context(auth: BearerAuth, _request_id: RequestId) -> Json<CurrentContext> {
    let ctx = auth.0;
    Json(CurrentContext {
        authenticated: true,
        principal_id: ctx.principal().id().to_string(),
        principal_kind: format!("{:?}", ctx.principal().kind()).to_lowercase(),
        principal_name: ctx.principal().name().to_owned(),
        effective_scope_id: ctx.effective_scope().id().to_string(),
        effective_scope_kind: ctx.effective_scope().kind().as_str().to_owned(),
    })
}

/// Bounded operator-console probe. The route is intentionally server-
/// authorized and does not expose shell, host, or data-plane controls.
pub async fn operator_profile(
    State(state): State<NativeApiState>,
    auth: BearerAuth,
    request_id: RequestId,
) -> Response {
    let Some(authorizer) = state.authorizer.as_ref() else {
        return ProblemDetails::with_detail(
            ErrorCode::Forbidden,
            "operator authorization is not configured",
        )
        .with_request_id(request_id.0)
        .into_response();
    };
    let target = ResourceTarget::collection(
        ResourceType::new_unchecked("operator", "profile"),
        Some(OwnershipScope::new(
            ScopeId::new_unchecked("system"),
            ScopeKind::System,
            Some("System".to_owned()),
            None,
        )),
    );
    match authorizer.authorize(&AuthorizationRequest {
        auth_context: &auth.0,
        action: ActionId::new_unchecked("operator", "ReadProfile"),
        resource_target: target,
    }) {
        AuthorizationDecision::Allow => Json(serde_json::json!({
            "profile": "operator-console",
            "scope": "system",
            "principal_id": auth.0.principal().id().to_string(),
            "audit_id": auth.0.audit_id(),
        }))
        .into_response(),
        AuthorizationDecision::Deny { .. } => {
            ProblemDetails::with_detail(ErrorCode::Forbidden, "operator authorization denied")
                .with_request_id(request_id.0)
                .into_response()
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::{
        auth::NativeAuth,
        installation::{EarlyAccessInstallation, InstallationContext},
    };
    use axum::{
        body::Body,
        http::{Request as HttpRequest, header::CACHE_CONTROL},
    };
    use o3k_kernel::AuthContext;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tower::ServiceExt as _;

    struct CountingIssuer {
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl crate::auth::TokenIssuer for CountingIssuer {
        async fn issue_native(
            &self,
            _request: &NativeTokenRequestV1,
        ) -> Result<(String, serde_json::Value), ProblemDetails> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok((
                "issued-token".to_owned(),
                serde_json::json!({
                    "token": {
                        "id": "issued-token",
                        "issued_at": "2026-01-01T00:00:00Z",
                        "expires_at": "2026-01-01T00:15:00Z",
                        "methods": ["password"],
                        "user": {
                            "id": "user-1",
                            "name": "operator",
                            "domain": {"id": "default", "name": "Default"},
                            "password_expires_at": null
                        },
                        "methods": ["password"],
                        "system": {"all": true},
                        "roles": [{"id": "operator-console", "name": "operator"}],
                        "catalog": []
                    }
                }),
            ))
        }

        async fn auth_context(&self, _token: &str) -> Result<AuthContext, ProblemDetails> {
            Err(ProblemDetails::unauthorized())
        }
    }

    fn verified() -> InstallationContext {
        InstallationContext::Verified(EarlyAccessInstallation {
            format: "o3k-installation-identity-v1".to_owned(),
            profile: "early-access-v1".to_owned(),
            authority: "installation-local".to_owned(),
            installation_id: "018f1f6d-7b7a-4cc2-9c1a-529c02c89a43".to_owned(),
            site_id: "018f1f6d-7b7a-4cc2-9c1a-529c02c89a44".to_owned(),
            release_version: "0.4.1".to_owned(),
            release_artifact_sha256: "a".repeat(64),
        })
    }

    fn state(installation: InstallationContext) -> (NativeApiState, Arc<CountingIssuer>) {
        let issuer = Arc::new(CountingIssuer {
            calls: AtomicUsize::new(0),
        });
        let state = NativeApiState::new(
            None,
            crate::pagination::CursorConfig::default(),
            Some(issuer.clone() as Arc<dyn crate::auth::TokenIssuer>),
            None,
            None,
            None,
        )
        .expect("state")
        .with_installation(installation);
        (state, issuer)
    }

    fn token_request(body: &str) -> HttpRequest<Body> {
        HttpRequest::builder()
            .method("POST")
            .uri("/identity/tokens")
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .expect("request")
    }

    async fn send(state: NativeApiState, body: &str) -> Response {
        crate::router(state)
            .oneshot(token_request(body))
            .await
            .expect("response")
    }

    #[tokio::test]
    async fn password_system_scope_is_ea_gated_before_issuer_dispatch() {
        let system_body = r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"scope":{"kind":"system"}}}"#;
        for installation in [
            InstallationContext::NotEarlyAccess,
            InstallationContext::UnverifiedEarlyAccess,
        ] {
            let (state, issuer) = state(installation);
            let response = send(state, system_body).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_eq!(issuer.calls.load(Ordering::SeqCst), 0);
        }

        // Verified EA dispatches to the issuer.
        let (state, issuer) = state(verified());
        let response = send(state, system_body).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(issuer.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn malformed_and_cross_method_requests_are_400_before_issuer() {
        let invalid = [
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"p","token":"t"}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p","password":"q"},"project_id":"p"}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"}}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"p"},"auth":{}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"scope":{"kind":"project"}}}"#,
        ];
        for body in invalid {
            let (state, issuer) = state(verified());
            let response = send(state, body).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
            assert!(
                response
                    .headers()
                    .get(axum::http::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value.starts_with("application/problem+json"))
            );
            assert_eq!(issuer.calls.load(Ordering::SeqCst), 0, "{body}");
        }
    }

    #[tokio::test]
    async fn token_response_is_projected_schema_exact_and_no_store() {
        let (state, _) = state(verified());
        let response = send(
            state,
            r#"{"auth":{"method":"token","token":"token-value"}}"#,
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            response
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        let token = body["token"].as_object().expect("token object");
        let keys: Vec<&str> = token.keys().map(String::as_str).collect();
        assert_eq!(keys, ["expires_at", "id", "issued_at", "system", "user"]);
        assert_eq!(token["id"], "issued-token");
        assert_eq!(token["system"], serde_json::json!({"all": true}));
        assert_eq!(token["user"]["domain"]["name"], "Default");
        assert!(token["user"]["password_expires_at"].is_null());
    }

    #[test]
    fn native_auth_parser_accepts_only_the_strict_union() {
        let ok = NativeTokenRequestV1::parse_strict(
            br#"{"auth":{"method":"federated","federated":{"access_token":"a","scope":{"kind":"system"}}}}"#,
        )
        .expect("federated system");
        assert!(matches!(ok.auth, NativeAuth::FederatedSystem { .. }));
        assert!(
            NativeTokenRequestV1::parse_strict(
                br#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"p","project_id":"q"}}"#
            )
            .is_err()
        );
        let too_long_password = format!(
            r#"{{"auth":{{"method":"password","password":{{"user_id":"u","password":"{}"}},"project_id":"p"}}}}"#,
            "p".repeat(4097)
        );
        assert!(NativeTokenRequestV1::parse_strict(too_long_password.as_bytes()).is_err());
        let too_long_user = format!(
            r#"{{"auth":{{"method":"password","password":{{"user_id":"{}","password":"p"}},"project_id":"p"}}}}"#,
            "u".repeat(256)
        );
        assert!(NativeTokenRequestV1::parse_strict(too_long_user.as_bytes()).is_err());
    }
}
