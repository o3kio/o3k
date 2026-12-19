//! SPEC-0052 one-time Early Access initial operator bootstrap.
//!
//! `POST /o3k/v1/bootstrap/operator` is the single supported first-operator
//! path for an installed EA controller. The handler enforces the deterministic
//! fail-closed order: retained verified installation gate, constant-time
//! bootstrap-secret authentication, strict 1 MiB JSON extraction and semantic
//! validation, installation binding, durable replay resolution, duplicate-name
//! pre-check, and one atomic database-enforced transaction.

use axum::{
    Json,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::{
    NativeApiState,
    auth::RequestId,
    error::{ErrorCode, ProblemDetails},
    governance::PrincipalView,
    governance_admin::{CredentialView, RedactedSecret, canonical_request_json},
    installation::InstallationContext,
    json_strict::parse_strict_json,
};

pub const BOOTSTRAP_ACTION: &str = "governance:BootstrapInitialOperator";
pub const BOOTSTRAP_PATH_SUFFIX: &str = "/bootstrap/operator";
pub const MAX_BOOTSTRAP_BODY_BYTES: usize = 1_048_576;
pub const BOOTSTRAP_HEADER: &str = "x-o3k-bootstrap-secret";
pub const MAX_REQUEST_ID_BYTES: usize = 128;
pub const MAX_OPERATOR_NAME_BYTES: usize = 256;
pub const OPERATOR_PROFILE: &str = "operator-console";
pub const DEFAULT_DOMAIN_ID: &str = "default";

/// Accepts hyphenated hex UUIDv4 in either case and returns the canonical
/// lowercase hyphenated form; non-v4 or non-RFC-4122 spellings are rejected.
#[must_use]
pub fn normalize_uuid_v4(value: &str) -> Option<String> {
    if !value.is_ascii() || value.len() != 36 {
        return None;
    }
    let bytes = value.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if *byte != b'-' {
                    return None;
                }
            }
            _ => {
                if !byte.is_ascii_hexdigit() {
                    return None;
                }
            }
        }
    }
    let uuid = uuid::Uuid::parse_str(value).ok()?;
    (uuid.get_version_num() == 4 && uuid.get_variant() == uuid::Variant::RFC4122)
        .then(|| uuid.hyphenated().to_string())
}

#[must_use]
pub fn valid_idempotency_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REQUEST_ID_BYTES
        && !value.bytes().any(|byte| byte <= 0x1f || byte == 0x7f)
}

#[must_use]
pub fn valid_operator_name(value: &str) -> bool {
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

/// Validated and normalized bootstrap request passed to the durable workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapOperatorRequest {
    pub request_id: String,
    pub installation_id: String,
    pub site_id: String,
    pub operator_name: String,
}

impl BootstrapOperatorRequest {
    #[must_use]
    pub fn canonical_body(&self) -> serde_json::Value {
        serde_json::json!({
            "request_id": self.request_id,
            "installation_id": self.installation_id,
            "site_id": self.site_id,
            "operator_name": self.operator_name,
        })
    }

    #[must_use]
    pub fn fingerprint(&self) -> String {
        let canonical = canonical_request_json(&self.canonical_body());
        use base64::Engine as _;
        use sha2::{Digest, Sha256};
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(canonical.as_bytes()))
    }
}

/// Creation-time response snapshot. `secret` is present only on the single
/// winning response that commits disclosure; durable replay pins omit it.
#[derive(Debug, Clone, Serialize)]
pub struct InitialOperatorBootstrapResponse {
    pub operation_id: String,
    pub principal: PrincipalView,
    pub credential: CredentialView,
    pub operator_assignment: crate::governance::OperatorAssignmentView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<RedactedSecret>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorBootstrapError {
    Conflict,
    Unavailable,
    Internal,
}

impl OperatorBootstrapError {
    fn problem(self, request_id: &str) -> Response {
        let code = match self {
            Self::Conflict => ErrorCode::Conflict,
            Self::Unavailable => ErrorCode::NotAvailable,
            Self::Internal => ErrorCode::InternalError,
        };
        ProblemDetails::new(code)
            .with_request_id(request_id.to_owned())
            .into_response()
    }
}

/// Durable workflow port for the one-time initial operator transaction.
#[async_trait::async_trait]
pub trait OperatorBootstrap: Send + Sync {
    async fn bootstrap_initial_operator(
        &self,
        request: &BootstrapOperatorRequest,
        fingerprint: &str,
        correlation_request_id: &str,
    ) -> Result<serde_json::Value, OperatorBootstrapError>;
}

fn unauthorized(request_id: &str) -> Response {
    ProblemDetails::unauthorized()
        .with_request_id(request_id.to_owned())
        .into_response()
}

fn bad_request(detail: &str, request_id: &str) -> Response {
    ProblemDetails::bad_request(detail)
        .with_request_id(request_id.to_owned())
        .into_response()
}

fn forbidden(request_id: &str) -> Response {
    ProblemDetails::forbidden(None)
        .with_request_id(request_id.to_owned())
        .into_response()
}

fn not_available(request_id: &str) -> Response {
    ProblemDetails::new(ErrorCode::NotAvailable)
        .with_request_id(request_id.to_owned())
        .into_response()
}

fn constant_time_secret_match(header: &[u8], configured: &[u8]) -> bool {
    let mut difference = header.len() ^ configured.len();
    let length = header.len().max(configured.len());
    for index in 0..length {
        let left = usize::from(header.get(index).copied().unwrap_or(0));
        let right = usize::from(configured.get(index).copied().unwrap_or(0));
        difference |= left ^ right;
    }
    difference == 0
}

fn authenticate_bootstrap_secret(state: &NativeApiState, headers: &HeaderMap) -> bool {
    let Some(configured) = state.bootstrap_secret.as_deref() else {
        return false;
    };
    let Some(value) = headers.get(BOOTSTRAP_HEADER) else {
        return false;
    };
    let Some(bytes) = value.to_str().ok().map(str::as_bytes) else {
        return false;
    };
    if bytes.is_empty()
        || bytes.len() > 4096
        || bytes.iter().any(|byte| *byte <= 0x1f || *byte == 0x7f)
    {
        return false;
    }
    !configured.is_empty() && constant_time_secret_match(bytes, configured.as_bytes())
}

fn parse_bootstrap_request(bytes: &[u8]) -> Result<BootstrapOperatorRequest, &'static str> {
    let value = parse_strict_json(bytes).map_err(|_| "invalid bootstrap request body")?;
    let serde_json::Value::Object(map) = value else {
        return Err("invalid bootstrap request body");
    };
    if map.len() != 4
        || !map.contains_key("request_id")
        || !map.contains_key("installation_id")
        || !map.contains_key("site_id")
        || !map.contains_key("operator_name")
    {
        return Err("invalid bootstrap request body");
    }
    let string = |key: &str| -> Result<String, &'static str> {
        match map.get(key) {
            Some(serde_json::Value::String(text)) => Ok(text.clone()),
            _ => Err("invalid bootstrap request body"),
        }
    };
    let request_id = string("request_id")?;
    let installation_id = string("installation_id")?;
    let site_id = string("site_id")?;
    let operator_name = string("operator_name")?;
    if !valid_idempotency_key(&request_id) {
        return Err("request_id is empty or malformed");
    }
    if !valid_operator_name(&operator_name) {
        return Err("operator_name is empty or malformed");
    }
    let installation_id =
        normalize_uuid_v4(&installation_id).ok_or("installation_id must be a canonical UUIDv4")?;
    let site_id = normalize_uuid_v4(&site_id).ok_or("site_id must be a canonical UUIDv4")?;
    if installation_id == site_id {
        return Err("installation_id and site_id must be distinct");
    }
    Ok(BootstrapOperatorRequest {
        request_id,
        installation_id,
        site_id,
        operator_name,
    })
}

pub async fn bootstrap_operator(
    State(state): State<NativeApiState>,
    request_id: RequestId,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let correlation_id = request_id.0;

    // 1. Retained verification gate. Never read body/state on refusal.
    let installation = match &state.installation {
        InstallationContext::Verified(installation) if installation.is_verified_early_access() => {
            installation
        }
        InstallationContext::UnverifiedEarlyAccess => {
            return not_available(&correlation_id);
        }
        InstallationContext::Verified(_) | InstallationContext::NotEarlyAccess => {
            return forbidden(&correlation_id);
        }
    };

    // 2. Constant-time bootstrap-secret authentication before body/replay.
    if !authenticate_bootstrap_secret(&state, &headers) {
        return unauthorized(&correlation_id);
    }

    // 3. 1 MiB bounded strict JSON extraction and semantic validation.
    let bytes = match axum::body::to_bytes(request.into_body(), MAX_BOOTSTRAP_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return bad_request("invalid bootstrap request body", &correlation_id),
    };
    if bytes.len() > MAX_BOOTSTRAP_BODY_BYTES {
        return bad_request("invalid bootstrap request body", &correlation_id);
    }
    let parsed = match parse_bootstrap_request(&bytes) {
        Ok(parsed) => parsed,
        Err(detail) => return bad_request(detail, &correlation_id),
    };

    // 4. Installation/site binding against the retained verified payload.
    if parsed.installation_id != installation.installation_id
        || parsed.site_id != installation.site_id
    {
        return forbidden(&correlation_id);
    }

    let Some(workflow) = state.operator_bootstrap.as_ref().cloned() else {
        return not_available(&correlation_id);
    };
    let fingerprint = parsed.fingerprint();
    // 5-7. Durable replay, duplicate-name pre-check, and atomic commit.
    match workflow
        .bootstrap_initial_operator(&parsed, &fingerprint, &correlation_id)
        .await
    {
        Ok(response) => {
            let mut http_response = (StatusCode::OK, Json(response)).into_response();
            http_response.headers_mut().insert(
                CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            http_response
        }
        Err(error) => error.problem(&correlation_id),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn uuid_normalization_accepts_mixed_case_and_rejects_non_v4() {
        assert_eq!(
            normalize_uuid_v4("018F1F6D-7B7A-4CC2-9C1A-529C02C89A43").as_deref(),
            Some("018f1f6d-7b7a-4cc2-9c1a-529c02c89a43")
        );
        assert_eq!(
            normalize_uuid_v4("018f1f6d-7b7a-7cc2-9c1a-529c02c89a43"),
            None
        );
        assert_eq!(normalize_uuid_v4("not-a-uuid"), None);
    }

    #[test]
    fn request_validation_rules_are_exact() {
        assert!(valid_idempotency_key("a"));
        assert!(valid_idempotency_key(&"x".repeat(128)));
        assert!(!valid_idempotency_key(""));
        assert!(!valid_idempotency_key(&"x".repeat(129)));
        assert!(!valid_idempotency_key("line\nbreak"));
        assert!(!valid_idempotency_key("del\x7f"));
        assert!(valid_operator_name("Operator One"));
        assert!(!valid_operator_name(" leading"));
        assert!(!valid_operator_name("trailing "));
        assert!(!valid_operator_name("ctrl\x01"));
        assert!(!valid_operator_name(&"x".repeat(257)));
    }

    #[test]
    fn secret_compare_is_length_and_content_sensitive() {
        assert!(constant_time_secret_match(b"secret", b"secret"));
        assert!(!constant_time_secret_match(b"secret", b"secre"));
        assert!(!constant_time_secret_match(b"secret", b"secreu"));
        // Length xor must not truncate to u8: 256 vs 512 must differ even
        // though they share the same byte prefix and 256 as u8 == 0.
        let short = vec![b'a'; 256];
        let long = vec![b'a'; 512];
        assert!(!constant_time_secret_match(&short, &long));
        assert!(!constant_time_secret_match(&long, &short));
    }

    #[test]
    fn strict_parser_rejects_duplicate_unknown_and_cross_field() {
        let valid = br#"{"request_id":"r","installation_id":"018f1f6d-7b7a-4cc2-9c1a-529c02c89a43","site_id":"018f1f6d-7b7a-4cc2-9c1a-529c02c89a44","operator_name":"Operator"}"#;
        assert!(parse_bootstrap_request(valid).is_ok());
        assert!(
            parse_bootstrap_request(
                br#"{"request_id":"r","request_id":"r","installation_id":"018f1f6d-7b7a-4cc2-9c1a-529c02c89a43","site_id":"018f1f6d-7b7a-4cc2-9c1a-529c02c89a44","operator_name":"Operator"}"#
            )
            .is_err()
        );
        assert!(
            parse_bootstrap_request(
                br#"{"request_id":"r","installation_id":"018f1f6d-7b7a-4cc2-9c1a-529c02c89a43","site_id":"018f1f6d-7b7a-4cc2-9c1a-529c02c89a44","operator_name":"Operator","role":"operator"}"#
            )
            .is_err()
        );
    }

    use axum::body::Body;
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt as _;

    const INSTALLATION_ID: &str = "018f1f6d-7b7a-4cc2-9c1a-529c02c89a43";
    const SITE_ID: &str = "018f1f6d-7b7a-4cc2-9c1a-529c02c89a44";
    const BOOTSTRAP_SECRET: &str = "test-bootstrap-secret";

    fn verified() -> InstallationContext {
        InstallationContext::Verified(crate::installation::EarlyAccessInstallation {
            format: "o3k-installation-identity-v1".to_owned(),
            profile: "early-access-v1".to_owned(),
            authority: "installation-local".to_owned(),
            installation_id: INSTALLATION_ID.to_owned(),
            site_id: SITE_ID.to_owned(),
            release_version: "0.4.1".to_owned(),
            release_artifact_sha256: "a".repeat(64),
        })
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Captured {
        request: BootstrapOperatorRequest,
        fingerprint: String,
        correlation_request_id: String,
    }

    struct FakeWorkflow {
        captured: Mutex<Vec<Captured>>,
        outcome: OperatorBootstrapErrorKind,
    }

    #[derive(Clone, Copy)]
    enum OperatorBootstrapErrorKind {
        Success,
        Conflict,
        Unavailable,
        Internal,
    }

    #[async_trait::async_trait]
    impl OperatorBootstrap for FakeWorkflow {
        async fn bootstrap_initial_operator(
            &self,
            request: &BootstrapOperatorRequest,
            fingerprint: &str,
            correlation_request_id: &str,
        ) -> Result<serde_json::Value, OperatorBootstrapError> {
            self.captured.lock().expect("capture lock").push(Captured {
                request: request.clone(),
                fingerprint: fingerprint.to_owned(),
                correlation_request_id: correlation_request_id.to_owned(),
            });
            match self.outcome {
                OperatorBootstrapErrorKind::Success => Ok(serde_json::json!({
                    "operation_id": "op-1",
                    "secret": "hidden",
                })),
                OperatorBootstrapErrorKind::Conflict => Err(OperatorBootstrapError::Conflict),
                OperatorBootstrapErrorKind::Unavailable => Err(OperatorBootstrapError::Unavailable),
                OperatorBootstrapErrorKind::Internal => Err(OperatorBootstrapError::Internal),
            }
        }
    }

    fn bootstrap_state(
        installation: InstallationContext,
        secret: Option<&str>,
        outcome: OperatorBootstrapErrorKind,
    ) -> (NativeApiState, Arc<FakeWorkflow>) {
        let workflow = Arc::new(FakeWorkflow {
            captured: Mutex::new(Vec::new()),
            outcome,
        });
        let mut state = NativeApiState::new(
            None,
            crate::pagination::CursorConfig::default(),
            None,
            None,
            None,
            None,
        )
        .expect("state")
        .with_installation(installation)
        .with_operator_bootstrap(workflow.clone());
        if let Some(secret) = secret {
            state = state.with_bootstrap_secret(secret);
        }
        (state, workflow)
    }

    fn request(body: &str, secret: Option<&str>) -> axum::http::Request<Body> {
        let mut builder = axum::http::Request::builder()
            .method("POST")
            .uri("/bootstrap/operator")
            .header("content-type", "application/json")
            .header("x-request-id", "correlation-42");
        if let Some(secret) = secret {
            builder = builder.header("x-o3k-bootstrap-secret", secret);
        }
        builder.body(Body::from(body.to_owned())).expect("request")
    }

    fn valid_body() -> String {
        serde_json::json!({
            "request_id": "body-idempotency-1",
            "installation_id": INSTALLATION_ID.to_uppercase(),
            "site_id": SITE_ID.to_uppercase(),
            "operator_name": "Operator One",
        })
        .to_string()
    }

    async fn call(state: NativeApiState, request: axum::http::Request<Body>) -> Response {
        crate::router(state)
            .oneshot(request)
            .await
            .expect("response")
    }

    async fn body_json(response: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).expect("json body")
    }

    #[tokio::test]
    async fn bootstrap_gate_order_is_fail_closed() {
        // Non-EA returns 403 before secret/body/replay checks.
        let (state, workflow) = bootstrap_state(
            InstallationContext::NotEarlyAccess,
            Some(BOOTSTRAP_SECRET),
            OperatorBootstrapErrorKind::Success,
        );
        let response = call(state, request("not-json", None)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(workflow.captured.lock().expect("lock").is_empty());

        // Selected EA but unverified returns 503 (daemon not ready).
        let (state, workflow) = bootstrap_state(
            InstallationContext::UnverifiedEarlyAccess,
            Some(BOOTSTRAP_SECRET),
            OperatorBootstrapErrorKind::Success,
        );
        let response = call(state, request("not-json", None)).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body_json(response).await["code"], "NOT_AVAILABLE");
        assert!(workflow.captured.lock().expect("lock").is_empty());

        // Verified EA but missing/wrong/control secret returns 401 before body.
        for secret in [None, Some("wrong"), Some("bad\tvalue")] {
            let (state, workflow) = bootstrap_state(
                verified(),
                Some(BOOTSTRAP_SECRET),
                OperatorBootstrapErrorKind::Success,
            );
            let response = call(state, request("not-json", secret)).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{secret:?}");
            assert_eq!(body_json(response).await["code"], "UNAUTHORIZED");
            assert!(workflow.captured.lock().expect("lock").is_empty());
        }

        // UTF-8 byte limits are semantic 400 failures, not panics.
        let (state, workflow) = bootstrap_state(
            verified(),
            Some(BOOTSTRAP_SECRET),
            OperatorBootstrapErrorKind::Success,
        );
        let response = call(state, request("{\"truncated\":", Some(BOOTSTRAP_SECRET))).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(response).await["code"], "BAD_REQUEST");
        assert!(workflow.captured.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn bootstrap_body_and_binding_validation_precedes_workflow() {
        let invalid_bodies: Vec<String> = vec![
            String::new(),
            "[]".to_owned(),
            r#"{"request_id":"r","request_id":"r","installation_id":"018f1f6d-7b7a-4cc2-9c1a-529c02c89a43","site_id":"018f1f6d-7b7a-4cc2-9c1a-529c02c89a44","operator_name":"Operator"}"#.to_owned(),
            serde_json::json!({
                "request_id": "r",
                "installation_id": INSTALLATION_ID,
                "site_id": SITE_ID,
                "operator_name": "Operator",
                "role": "operator"
            }).to_string(),
            serde_json::json!({
                "request_id": "r",
                "installation_id": INSTALLATION_ID,
                "site_id": SITE_ID,
                "operator_name": 7
            }).to_string(),
            serde_json::json!({
                "request_id": "r\n",
                "installation_id": INSTALLATION_ID,
                "site_id": SITE_ID,
                "operator_name": "Operator"
            }).to_string(),
            serde_json::json!({
                "request_id": "r",
                "installation_id": INSTALLATION_ID,
                "site_id": SITE_ID,
                "operator_name": " leading"
            }).to_string(),
            serde_json::json!({
                "request_id": "r",
                "installation_id": "018f1f6d-7b7a-7cc2-9c1a-529c02c89a43",
                "site_id": SITE_ID,
                "operator_name": "Operator"
            }).to_string(),
            serde_json::json!({
                "request_id": "r",
                "installation_id": INSTALLATION_ID,
                "site_id": INSTALLATION_ID,
                "operator_name": "Operator"
            }).to_string(),
        ];
        for body in &invalid_bodies {
            let (state, workflow) = bootstrap_state(
                verified(),
                Some(BOOTSTRAP_SECRET),
                OperatorBootstrapErrorKind::Success,
            );
            let response = call(state, request(body, Some(BOOTSTRAP_SECRET))).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(body_json(response).await["code"], "BAD_REQUEST");
            assert!(workflow.captured.lock().expect("lock").is_empty());
        }

        // Oversized body returns 400 after authentication.
        let oversized = "x".repeat(MAX_BOOTSTRAP_BODY_BYTES + 1);
        let (state, workflow) = bootstrap_state(
            verified(),
            Some(BOOTSTRAP_SECRET),
            OperatorBootstrapErrorKind::Success,
        );
        let response = call(state, request(&oversized, Some(BOOTSTRAP_SECRET))).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(workflow.captured.lock().expect("lock").is_empty());

        // Mismatched installation/site returns 403 without workflow/replay access.
        for body in [
            serde_json::json!({
                "request_id": "r",
                "installation_id": SITE_ID,
                "site_id": INSTALLATION_ID,
                "operator_name": "Operator"
            })
            .to_string(),
            serde_json::json!({
                "request_id": "r",
                "installation_id": INSTALLATION_ID,
                "site_id": "018f1f6d-7b7a-4cc2-9c1a-529c02c89a45",
                "operator_name": "Operator"
            })
            .to_string(),
        ] {
            let (state, workflow) = bootstrap_state(
                verified(),
                Some(BOOTSTRAP_SECRET),
                OperatorBootstrapErrorKind::Success,
            );
            let response = call(state, request(&body, Some(BOOTSTRAP_SECRET))).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{body}");
            assert_eq!(body_json(response).await["code"], "FORBIDDEN");
            assert!(workflow.captured.lock().expect("lock").is_empty());
        }
    }

    #[tokio::test]
    async fn bootstrap_success_normalizes_ids_and_sets_no_store() {
        let (state, workflow) = bootstrap_state(
            verified(),
            Some(BOOTSTRAP_SECRET),
            OperatorBootstrapErrorKind::Success,
        );
        let response = call(state, request(&valid_body(), Some(BOOTSTRAP_SECRET))).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        let body = body_json(response).await;
        assert_eq!(body["operation_id"], "op-1");
        let captured = workflow.captured.lock().expect("lock").clone();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].request.request_id, "body-idempotency-1");
        assert_eq!(captured[0].request.installation_id, INSTALLATION_ID);
        assert_eq!(captured[0].request.site_id, SITE_ID);
        assert_eq!(captured[0].request.operator_name, "Operator One");
        assert_eq!(captured[0].correlation_request_id, "correlation-42");
        assert_eq!(captured[0].fingerprint, captured[0].request.fingerprint());
        assert_eq!(
            captured[0].request.fingerprint(),
            "MzvvDfX4u_PGICKZhNtFT3CNhwP4G2revcYR9qqdbJI"
        );
    }

    #[tokio::test]
    async fn bootstrap_workflow_errors_map_to_problem_responses() {
        for (kind, expected_status, expected_code) in [
            (
                OperatorBootstrapErrorKind::Conflict,
                StatusCode::CONFLICT,
                "CONFLICT",
            ),
            (
                OperatorBootstrapErrorKind::Unavailable,
                StatusCode::SERVICE_UNAVAILABLE,
                "NOT_AVAILABLE",
            ),
            (
                OperatorBootstrapErrorKind::Internal,
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
            ),
        ] {
            let (state, _) = bootstrap_state(verified(), Some(BOOTSTRAP_SECRET), kind);
            let response = call(state, request(&valid_body(), Some(BOOTSTRAP_SECRET))).await;
            assert_eq!(response.status(), expected_status);
            assert_eq!(body_json(response).await["code"], expected_code);
        }
    }
}
