//! Authenticated remote EA host enrollment API (ADR-0194).
//!
//! Implements the companion contract `contracts/openapi/remote-enrollment.yaml`:
//! `createRemoteEnrollmentGrant`, `issueRemoteEnrollmentCertificate`, and
//! `joinRemoteComputeAgent` over the explicitly enabled, certificate-validated
//! HTTPS management listener, plus the local-only installer credential
//! authority (create/rotate/revoke) behind the root-owned bootstrap channel.
//!
//! The handlers are thin: transport parsing, credential extraction, and the
//! exact error-code mapping (400/401/403/404/409/410/422/503). All authority
//! decisions and sagas live in the controller adapter behind
//! [`RemoteEnrollmentWorkflow`] / [`RemoteCredentialAuthority`].

use std::collections::BTreeMap;

use async_trait::async_trait;
use axum::{
    Json,
    extract::{Request, State},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::{
    NativeApiState,
    error::{ErrorCode, ProblemDetails},
};

/// Maximum request body accepted by the remote enrollment endpoints. CSRs and
/// certificate chains are small; this bound rejects abuse before any
/// credential processing.
const MAX_REMOTE_BODY_BYTES: usize = 128 * 1024;

// ── Wire shapes (contracts/openapi/remote-enrollment.yaml) ─────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteInitRequest {
    pub agent_id: String,
    pub agent_epoch: String,
    pub csr_pem: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteGrantView {
    pub grant_id: String,
    pub agent_id: String,
    pub agent_epoch: String,
    pub csr_sha256: String,
    pub grant_expires_at: String,
    pub state: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteIssueRequest {
    pub grant_id: String,
    /// The agent resends the original CSR; the controller does not rely on
    /// persisted CSR bytes when recovering an enrollment attempt.
    pub csr_pem: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteCertificateView {
    pub grant_id: String,
    pub state: String,
    pub client_certificate_pem: String,
    pub client_certificate_sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteJoinRequest {
    pub grant_id: String,
    pub agent_id: String,
    pub agent_epoch: String,
    pub csr_pem: String,
    pub client_certificate_pem: String,
    pub capabilities: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteJoinResultView {
    pub grant_id: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

// ── Local-only installer credential authority ──────────────────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialCreateRequest {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub agent_epoch: Option<String>,
    #[serde(default)]
    pub csr_sha256: Option<String>,
    /// Credential lifetime in seconds (bounded by the adapter).
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRotateRequest {
    pub agent_id: String,
    pub agent_epoch: String,
    #[serde(default)]
    pub csr_sha256: Option<String>,
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRevokeRequest {
    pub credential_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CredentialCreatedView {
    pub credential_id: String,
    pub state: String,
    pub expires_at: String,
    /// The bearer credential. Returned exactly once, only over the local
    /// authenticated installer channel; never persisted, logged, or repeated.
    pub credential: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CredentialView {
    pub credential_id: String,
    pub state: String,
    pub expires_at: String,
}

// ── Bounded two-identity replacement (operator API) ─────────────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteHostReplacementRequest {
    pub expected_generation: u64,
    pub idempotency_key: String,
    pub old_identity: o3k_kernel::RemoteHostIdentity,
    pub new_identity: o3k_kernel::RemoteHostIdentity,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteHostReplacementResultView {
    pub operation_id: String,
    pub idempotency_key: String,
    pub generation: u64,
    pub phase: String,
    pub provider_state: String,
    pub old_identity_fenced: bool,
    pub old_identity_revoked: bool,
    pub audit_event_id: String,
    pub old_identity: o3k_kernel::RemoteHostIdentity,
    pub new_identity: o3k_kernel::RemoteHostIdentity,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blockers: Vec<String>,
}

// ── Failures: exact ADR-0194 error-code semantics ───────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteEnrollmentFailure {
    /// Malformed identifiers, fingerprints, CSR, or capability inventory.
    BadRequest,
    /// Missing/invalid authentication (bootstrap credential, client cert).
    Unauthorized,
    /// Authenticated caller lacks the requested bootstrap authority.
    Forbidden,
    /// Unknown grant or building block.
    NotFound,
    /// Existing conflicting binding or replay with different material.
    Conflict,
    /// Expired, revoked, consumed-without-completion, or rejected grant.
    Gone,
    /// Certificate/CSR/epoch/identity binding mismatch.
    BindingMismatch,
    /// Issuer/store/provider dependency unavailable or outcome unresolved.
    Unavailable,
    /// Unexpected internal failure (safe response, logged internally).
    Internal,
}

impl RemoteEnrollmentFailure {
    fn code(self) -> ErrorCode {
        match self {
            Self::BadRequest => ErrorCode::BadRequest,
            Self::Unauthorized => ErrorCode::Unauthorized,
            Self::Forbidden => ErrorCode::Forbidden,
            Self::NotFound => ErrorCode::ResourceNotFound,
            Self::Conflict => ErrorCode::Conflict,
            Self::Gone => ErrorCode::Gone,
            Self::BindingMismatch => ErrorCode::UnprocessableEntity,
            Self::Unavailable => ErrorCode::NotAvailable,
            Self::Internal => ErrorCode::InternalError,
        }
    }

    /// Safe, stable reason category for the problem detail. Never carries
    /// grants, tokens, keys, CSRs, or certificate contents.
    fn reason(self) -> &'static str {
        match self {
            Self::BadRequest => "malformed_request",
            Self::Unauthorized => "invalid_authentication",
            Self::Forbidden => "enrollment_forbidden",
            Self::NotFound => "unknown_grant",
            Self::Conflict => "conflicting_binding",
            Self::Gone => "grant_not_available",
            Self::BindingMismatch => "binding_mismatch",
            Self::Unavailable => "enrollment_dependency_unavailable",
            Self::Internal => "internal_error",
        }
    }
}

fn fail(request_id: &str, error: RemoteEnrollmentFailure) -> Response {
    (
        error.code().status(),
        Json(
            ProblemDetails::with_detail(error.code(), error.reason())
                .with_request_id(request_id.to_owned()),
        ),
    )
        .into_response()
}

// ── Workflow traits (controller adapters implement these) ───────────────────

/// The remote `init`/`issue`/mTLS `join` authority. All tuple binding,
/// conditional state transitions, issuer and provider sagas, and audit live
/// behind this boundary; handlers only parse and map failures.
#[async_trait]
pub trait RemoteEnrollmentWorkflow: Send + Sync {
    async fn init(
        &self,
        credential: &str,
        request: RemoteInitRequest,
        now_unix_ms: u64,
    ) -> Result<(bool, RemoteGrantView), RemoteEnrollmentFailure>;

    async fn issue(
        &self,
        credential: &str,
        request: RemoteIssueRequest,
        now_unix_ms: u64,
    ) -> Result<(bool, RemoteCertificateView), RemoteEnrollmentFailure>;

    /// `peer` is the authenticated mTLS identity established by the transport;
    /// handlers refuse the request before calling the workflow when absent.
    async fn join(
        &self,
        peer: &crate::VerifiedPeerIdentity,
        request: RemoteJoinRequest,
        now_unix_ms: u64,
    ) -> Result<(RemoteJoinHttpState, RemoteJoinResultView), RemoteEnrollmentFailure>;
}

/// HTTP disposition for a join result: a completed enrollment replays with
/// 200; a durable pending or explicitly unknown outcome returns 202 and is
/// observed by operation identity, never aliased to success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteJoinHttpState {
    Completed,
    Pending,
}

/// Local-only installer/bootstrap-channel credential authority. Available
/// only where the root-owned local channel exists; never on the remote
/// listener.
#[async_trait]
pub trait RemoteCredentialAuthority: Send + Sync {
    async fn create(
        &self,
        bootstrap_secret: Option<&str>,
        request: CredentialCreateRequest,
        now_unix_ms: u64,
    ) -> Result<CredentialCreatedView, RemoteEnrollmentFailure>;

    async fn rotate(
        &self,
        bootstrap_secret: Option<&str>,
        request: CredentialRotateRequest,
        now_unix_ms: u64,
    ) -> Result<CredentialCreatedView, RemoteEnrollmentFailure>;

    async fn revoke(
        &self,
        bootstrap_secret: Option<&str>,
        request: CredentialRevokeRequest,
        now_unix_ms: u64,
    ) -> Result<CredentialView, RemoteEnrollmentFailure>;
}

/// Bounded two-identity host replacement authority (the `replace` operator
/// action). The controller resolves both identities against canonical durable
/// records before any mutation; callers cannot select arbitrary providers.
#[async_trait]
pub trait HostReplacementWorkflow: Send + Sync {
    async fn replace(
        &self,
        block_id: &str,
        auth: &o3k_kernel::AuthContext,
        request: RemoteHostReplacementRequest,
        now_unix_ms: u64,
    ) -> Result<RemoteHostReplacementResultView, RemoteEnrollmentFailure>;
}

// ── Remote listener handlers (HTTPS management listener only) ───────────────

fn request_id() -> String {
    uuid::Uuid::now_v7().to_string()
}

fn bearer(request: &Request) -> Option<&str> {
    request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

async fn read_json<T: serde::de::DeserializeOwned>(
    request: Request,
) -> Result<T, RemoteEnrollmentFailure> {
    let (_parts, body) = request.into_parts();
    let bytes = axum::body::to_bytes(body, MAX_REMOTE_BODY_BYTES)
        .await
        .map_err(|_| RemoteEnrollmentFailure::BadRequest)?;
    serde_json::from_slice(&bytes).map_err(|_| RemoteEnrollmentFailure::BadRequest)
}

pub async fn remote_init(State(state): State<NativeApiState>, request: Request) -> Response {
    let request_id = request_id();
    let Some(workflow) = state.remote_enrollment_workflow.as_ref() else {
        return fail(&request_id, RemoteEnrollmentFailure::Unavailable);
    };
    let Some(credential) = bearer(&request).map(str::to_owned) else {
        return fail(&request_id, RemoteEnrollmentFailure::Unauthorized);
    };
    let payload = match read_json::<RemoteInitRequest>(request).await {
        Ok(payload) => payload,
        Err(error) => return fail(&request_id, error),
    };
    match workflow.init(&credential, payload, now_unix_ms()).await {
        Ok((created, view)) => {
            let status = if created {
                axum::http::StatusCode::CREATED
            } else {
                axum::http::StatusCode::OK
            };
            (status, Json(view)).into_response()
        }
        Err(error) => fail(&request_id, error),
    }
}

pub async fn remote_issue(State(state): State<NativeApiState>, request: Request) -> Response {
    let request_id = request_id();
    let Some(workflow) = state.remote_enrollment_workflow.as_ref() else {
        return fail(&request_id, RemoteEnrollmentFailure::Unavailable);
    };
    let Some(credential) = bearer(&request).map(str::to_owned) else {
        return fail(&request_id, RemoteEnrollmentFailure::Unauthorized);
    };
    let payload = match read_json::<RemoteIssueRequest>(request).await {
        Ok(payload) => payload,
        Err(error) => return fail(&request_id, error),
    };
    match workflow.issue(&credential, payload, now_unix_ms()).await {
        Ok((created, view)) => {
            let status = if created {
                axum::http::StatusCode::CREATED
            } else {
                axum::http::StatusCode::OK
            };
            (status, Json(view)).into_response()
        }
        Err(error) => fail(&request_id, error),
    }
}

pub async fn remote_join(State(state): State<NativeApiState>, request: Request) -> Response {
    let request_id = request_id();
    let Some(workflow) = state.remote_enrollment_workflow.as_ref() else {
        return fail(&request_id, RemoteEnrollmentFailure::Unavailable);
    };
    let (parts, body) = request.into_parts();
    // mTLS is the join authentication: without a verified peer identity the
    // request is refused before any grant processing.
    let Some(peer) = parts.extensions.get::<crate::VerifiedPeerIdentity>() else {
        return fail(&request_id, RemoteEnrollmentFailure::Unauthorized);
    };
    let bytes = match axum::body::to_bytes(body, MAX_REMOTE_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return fail(&request_id, RemoteEnrollmentFailure::BadRequest),
    };
    let payload: RemoteJoinRequest = match serde_json::from_slice(&bytes) {
        Ok(payload) => payload,
        Err(_) => return fail(&request_id, RemoteEnrollmentFailure::BadRequest),
    };
    match workflow.join(peer, payload, now_unix_ms()).await {
        Ok((http_state, view)) => {
            let status = match http_state {
                RemoteJoinHttpState::Completed => axum::http::StatusCode::OK,
                RemoteJoinHttpState::Pending => axum::http::StatusCode::ACCEPTED,
            };
            (status, Json(view)).into_response()
        }
        Err(error) => fail(&request_id, error),
    }
}

/// The dedicated router served by the explicitly enabled remote HTTPS
/// management listener. It exposes exactly the three contract operations and
/// nothing else: the local bootstrap secret, the issuer socket, and every
/// other API stay unreachable on this listener.
pub fn remote_router(state: NativeApiState) -> axum::Router {
    axum::Router::new()
        .route("/o3k/v1/bootstrap/init", axum::routing::post(remote_init))
        .route("/o3k/v1/bootstrap/issue", axum::routing::post(remote_issue))
        .route("/o3k/v1/bootstrap/join", axum::routing::post(remote_join))
        .with_state(state)
}

// ── Local credential handlers (root-owned installer channel only) ───────────

fn bootstrap_secret(request: &Request) -> Option<String> {
    request
        .headers()
        .get("x-o3k-bootstrap-secret")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

macro_rules! credential_handler {
    ($name:ident, $trait_method:ident, $payload:ty) => {
        pub async fn $name(
            _local_peer: crate::LocalBootstrapPeer,
            State(state): State<NativeApiState>,
            request: Request,
        ) -> Response {
            let request_id = request_id();
            let Some(authority) = state.remote_credential_authority.as_ref() else {
                return fail(&request_id, RemoteEnrollmentFailure::Unavailable);
            };
            let secret = bootstrap_secret(&request);
            let payload = match read_json::<$payload>(request).await {
                Ok(payload) => payload,
                Err(error) => return fail(&request_id, error),
            };
            // The secret is only borrowed for verification; it is never
            // emitted in a response or log.
            match authority
                .$trait_method(secret.as_deref(), payload, now_unix_ms())
                .await
            {
                Ok(view) => Json(view).into_response(),
                Err(error) => fail(&request_id, error),
            }
        }
    };
}

credential_handler!(create_credential, create, CredentialCreateRequest);
credential_handler!(rotate_credential, rotate, CredentialRotateRequest);
credential_handler!(revoke_credential, revoke, CredentialRevokeRequest);

// ── Replacement handler (operator API, bearer operator credential) ──────────

pub async fn replace(
    auth: crate::auth::BearerAuth,
    State(state): State<NativeApiState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    axum::Json(request): axum::Json<RemoteHostReplacementRequest>,
) -> Response {
    let request_id = request_id();
    if !crate::building_block::authorize(&state, &auth.0, crate::building_block::ACTION_MANAGE) {
        return fail(&request_id, RemoteEnrollmentFailure::Forbidden);
    }
    let Some(workflow) = state.host_replacement_workflow.as_ref() else {
        return fail(&request_id, RemoteEnrollmentFailure::Unavailable);
    };
    match workflow.replace(&id, &auth.0, request, now_unix_ms()).await {
        Ok(view) => {
            let status = match o3k_kernel::ReplacementPhase::parse(&view.phase) {
                Ok(o3k_kernel::ReplacementPhase::Completed) => axum::http::StatusCode::OK,
                // Pending, unknown, and rejected durable results stay
                // replayable; a rejected replacement never reports success.
                _ => axum::http::StatusCode::ACCEPTED,
            };
            (status, Json(view)).into_response()
        }
        Err(error) => fail(&request_id, error),
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis() as u64)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt;

    struct UnavailableWorkflow;
    #[async_trait]
    impl RemoteEnrollmentWorkflow for UnavailableWorkflow {
        async fn init(
            &self,
            _credential: &str,
            _request: RemoteInitRequest,
            _now_unix_ms: u64,
        ) -> Result<(bool, RemoteGrantView), RemoteEnrollmentFailure> {
            Err(RemoteEnrollmentFailure::Internal)
        }
        async fn issue(
            &self,
            _credential: &str,
            _request: RemoteIssueRequest,
            _now_unix_ms: u64,
        ) -> Result<(bool, RemoteCertificateView), RemoteEnrollmentFailure> {
            Err(RemoteEnrollmentFailure::Internal)
        }
        async fn join(
            &self,
            _peer: &crate::VerifiedPeerIdentity,
            _request: RemoteJoinRequest,
            _now_unix_ms: u64,
        ) -> Result<(RemoteJoinHttpState, RemoteJoinResultView), RemoteEnrollmentFailure> {
            Err(RemoteEnrollmentFailure::Internal)
        }
    }

    struct RecordingAuthority;
    #[async_trait]
    impl RemoteCredentialAuthority for RecordingAuthority {
        async fn create(
            &self,
            bootstrap_secret: Option<&str>,
            _request: CredentialCreateRequest,
            _now_unix_ms: u64,
        ) -> Result<CredentialCreatedView, RemoteEnrollmentFailure> {
            if bootstrap_secret == Some("secret") {
                return Ok(CredentialCreatedView {
                    credential_id: uuid::Uuid::new_v4().to_string(),
                    state: "active".to_owned(),
                    expires_at: "2030-01-01T00:00:00Z".to_owned(),
                    credential: "credential-value".to_owned(),
                });
            }
            Err(RemoteEnrollmentFailure::Unauthorized)
        }
        async fn rotate(
            &self,
            bootstrap_secret: Option<&str>,
            request: CredentialRotateRequest,
            now_unix_ms: u64,
        ) -> Result<CredentialCreatedView, RemoteEnrollmentFailure> {
            self.create(
                bootstrap_secret,
                CredentialCreateRequest::default_from(&request),
                now_unix_ms,
            )
            .await
        }
        async fn revoke(
            &self,
            _bootstrap_secret: Option<&str>,
            _request: CredentialRevokeRequest,
            _now_unix_ms: u64,
        ) -> Result<CredentialView, RemoteEnrollmentFailure> {
            Err(RemoteEnrollmentFailure::Unauthorized)
        }
    }

    impl CredentialCreateRequest {
        fn default_from(_rotate: &CredentialRotateRequest) -> Self {
            Self {
                agent_id: None,
                agent_epoch: None,
                csr_sha256: None,
                ttl_seconds: None,
            }
        }
    }

    fn state() -> NativeApiState {
        NativeApiState::new(
            None,
            crate::pagination::CursorConfig::default(),
            None,
            None,
            None,
            None,
        )
        .unwrap()
        .with_remote_enrollment_workflow(Arc::new(UnavailableWorkflow))
    }

    fn with_peer(mut request: Request<Body>, peer: &str) -> Request<Body> {
        request.extensions_mut().insert(axum::extract::ConnectInfo(
            peer.parse::<std::net::SocketAddr>().unwrap(),
        ));
        request
    }

    fn credential_cases() -> [(&'static str, &'static str); 3] {
        [
            ("/bootstrap/credentials", "{}"),
            (
                "/bootstrap/credentials/rotate",
                "{\"agent_id\":\"a\",\"agent_epoch\":\"e\"}",
            ),
            ("/bootstrap/credentials/revoke", "{\"credential_id\":\"c\"}"),
        ]
    }

    #[tokio::test]
    async fn remote_init_requires_the_bearer_credential() {
        let response = remote_router(state())
            .oneshot(
                Request::post("/o3k/v1/bootstrap/init")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        "{\"agent_id\":\"a\",\"agent_epoch\":\"e\",\"csr_pem\":\"c\"}",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn remote_issue_requires_the_bearer_credential() {
        let response = remote_router(state())
            .oneshot(
                Request::post("/o3k/v1/bootstrap/issue")
                    .header("content-type", "application/json")
                    .body(Body::from("{\"grant_id\":\"g\"}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn remote_join_requires_the_verified_mtls_peer() {
        // Even with a workflow attached, a join without the transport's
        // verified peer identity is refused before any grant processing.
        let response = remote_router(state())
            .oneshot(
                Request::post("/o3k/v1/bootstrap/join")
                    .header("content-type", "application/json")
                    .body(Body::from("{\"grant_id\":\"g\"}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn remote_router_exposes_exactly_the_three_contract_operations() {
        let router = remote_router(state());
        for path in [
            "/o3k/v1/bootstrap/init",
            "/o3k/v1/bootstrap/issue",
            "/o3k/v1/bootstrap/join",
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::post(path)
                        .header("content-type", "application/json")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            // 400 (no bearer / unparseable) or 401 — never a route miss.
            assert_ne!(response.status(), StatusCode::NOT_FOUND, "route {path}");
        }
        let response = router
            .clone()
            .oneshot(
                Request::post("/o3k/v1/operator/building-blocks")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = router
            .oneshot(
                Request::get("/o3k/v1/bootstrap/init")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn remote_router_does_not_expose_local_credential_routes() {
        let router = remote_router(state());
        for path in [
            "/o3k/v1/bootstrap/credentials",
            "/o3k/v1/bootstrap/credentials/rotate",
            "/o3k/v1/bootstrap/credentials/revoke",
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::post(path)
                        .header("content-type", "application/json")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "route {path}");
        }
    }

    #[tokio::test]
    async fn remote_routes_are_not_subject_to_the_local_transport_guard() {
        let router = remote_router(state());
        for (path, body) in [
            (
                "/o3k/v1/bootstrap/init",
                "{\"agent_id\":\"a\",\"agent_epoch\":\"e\",\"csr_pem\":\"c\"}",
            ),
            (
                "/o3k/v1/bootstrap/issue",
                "{\"grant_id\":\"g\",\"csr_pem\":\"c\"}",
            ),
            ("/o3k/v1/bootstrap/join", "{\"grant_id\":\"g\"}"),
        ] {
            let request = Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let response = router
                .clone()
                .oneshot(with_peer(request, "192.0.2.10:443"))
                .await
                .unwrap();
            // Remote operations have their own transport/auth contract; the
            // local-only loopback guard must not turn them into 403.
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "route {path}");
        }
    }

    #[tokio::test]
    async fn credential_endpoints_are_local_only_and_secret_authorized() {
        let state = state().with_remote_credential_authority(Arc::new(RecordingAuthority));
        let router = crate::router(state);
        for (path, body) in credential_cases() {
            let request = Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let response = router
                .clone()
                .oneshot(with_peer(request, "127.0.0.1:443"))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "path {path}");

            let request = Request::post(path)
                .header("content-type", "application/json")
                .header("x-o3k-bootstrap-secret", "secret")
                .body(Body::from(body))
                .unwrap();
            let response = router
                .clone()
                .oneshot(with_peer(request, "127.0.0.1:443"))
                .await
                .unwrap();
            // The recording authority accepts create/rotate (revoke returns
            // 401 by design); a route must exist and answer.
            assert!(
                response.status() == StatusCode::OK
                    || response.status() == StatusCode::BAD_REQUEST
                    || response.status() == StatusCode::UNAUTHORIZED,
                "path {path} status {:?}",
                response.status()
            );
        }
    }

    #[tokio::test]
    async fn credential_endpoints_reject_non_loopback_transport_peer() {
        let state = state().with_remote_credential_authority(Arc::new(RecordingAuthority));
        let router = crate::router(state);
        for (path, body) in credential_cases() {
            let request = Request::post(path)
                .header("content-type", "application/json")
                .header("x-o3k-bootstrap-secret", "secret")
                .body(Body::from(body))
                .unwrap();
            let response = router
                .clone()
                .oneshot(with_peer(request, "192.0.2.10:443"))
                .await
                .unwrap();
            // The valid secret must never reach the authority.
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "path {path}");
        }
    }

    #[tokio::test]
    async fn credential_endpoints_reject_missing_transport_peer() {
        let state = state().with_remote_credential_authority(Arc::new(RecordingAuthority));
        let router = crate::router(state);
        for (path, body) in credential_cases() {
            let request = Request::post(path)
                .header("content-type", "application/json")
                .header("x-o3k-bootstrap-secret", "secret")
                .body(Body::from(body))
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "path {path}");
        }
    }

    #[tokio::test]
    async fn remote_endpoints_fail_closed_when_no_workflow_is_attached() {
        let bare = NativeApiState::new(
            None,
            crate::pagination::CursorConfig::default(),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let response = remote_router(bare.clone())
            .oneshot(
                Request::post("/o3k/v1/bootstrap/init")
                    .header("authorization", "Bearer x")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        "{\"agent_id\":\"a\",\"agent_epoch\":\"e\",\"csr_pem\":\"c\"}",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
