//! Bounded native administrative IAM workflow (SPEC-0052 check 12, SPEC-0044
//! EA qualification extension).
//!
//! This surface extends canonical O3K governance with authenticated,
//! system-scoped operator operations to provision the Early Access IAM
//! qualification identity universe: create an enabled project and principal,
//! register a principal authentication credential with at-most-once
//! application-level secret disclosure, issue EA-bounded project-scoped access tokens, assign/remove
//! membership, and disable a principal or project.
//!
//! It does not add Keystone administration routes, does not create a parallel
//! IAM store, and does not introduce immediate distributed token revocation.
//! Every mutation requires an opaque caller-supplied request identity; replay
//! semantics are durable (see `GovernanceAdmin`). Keys, error responses, and
//! audit records never carry credential secrets or bearer material.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::Engine as _;
use o3k_kernel::{
    ActionId, AuthContext, AuthorizationDecision, AuthorizationRequest, ResourceTarget,
    ResourceType,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    NativeApiState,
    auth::BearerAuth,
    error::{ErrorCode, ProblemDetails},
    governance::{AssignmentView, PrincipalView, ProjectView, valid_identifier},
};

/// The only credential kind the bounded EA qualification workflow registers.
/// Must agree with `o3k_store::governance::GOVERNANCE_CREDENTIAL_KIND_PASSWORD`.
pub const CREDENTIAL_KIND_PASSWORD: &str = "password";

/// `governance:ManageProject` — create an enabled canonical project.
pub const ACTION_MANAGE_PROJECT: &str = "ManageProject";
/// `governance:ManagePrincipal` — create an enabled canonical principal.
pub const ACTION_MANAGE_PRINCIPAL: &str = "ManagePrincipal";
/// `governance:ManageCredential` — register/rotate/disable a principal
/// authentication credential with at-most-once application-level secret
/// disclosure authorization.
pub const ACTION_MANAGE_CREDENTIAL: &str = "ManageCredential";
/// `governance:IssueProjectToken` — issue an EA-bounded project-scoped token.
pub const ACTION_ISSUE_PROJECT_TOKEN: &str = "IssueProjectToken";
/// `governance:DisableIdentity` — disable a canonical principal or project.
pub const ACTION_DISABLE_IDENTITY: &str = "DisableIdentity";
/// Membership changes remain under the canonical `governance:ManageAssignment`.
pub const ACTION_MANAGE_ASSIGNMENT: &str = "ManageAssignment";
/// Credential reads use the canonical read action.
pub const ACTION_READ: &str = "ReadGovernance";

/// EA profile access-token lifetime bound (SPEC-0052 check 12):
/// `0 < exp - iat <= 900` seconds for every token issued under this profile.
/// This bounds only access tokens; the credential lifecycle is governed by
/// its own reviewed policy.
pub const EA_ACCESS_TOKEN_TTL_MAX_SECS: u64 = 900;

const MAX_NAME_LENGTH: usize = 256;
const MAX_DESCRIPTION_LENGTH: usize = 1024;
const MAX_EMAIL_LENGTH: usize = 320;
const MAX_REQUEST_ID_LENGTH: usize = 128;

fn valid_name(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_NAME_LENGTH && !value.bytes().any(|byte| byte == 0)
}

fn valid_description(value: &str) -> bool {
    value.len() <= MAX_DESCRIPTION_LENGTH && !value.bytes().any(|byte| byte == 0)
}

fn valid_email(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_EMAIL_LENGTH
        && value
            .bytes()
            .all(|byte| !byte.is_ascii_whitespace() && byte != 0)
        && value.matches('@').count() == 1
        && !value.starts_with('@')
        && !value.ends_with('@')
}

/// A bearer secret that must never appear in logs, audit records, or any
/// durable state. Serialization to the authenticated one-time response is the
/// only intentional exposure.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct RedactedSecret(String);

impl std::fmt::Debug for RedactedSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl RedactedSecret {
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RedactedSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("<redacted>")
    }
}

// ── Request DTOs ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProjectRequest {
    pub request_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePrincipalRequest {
    pub request_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCredentialRequest {
    pub request_id: String,
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialActionRequest {
    pub request_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueProjectTokenRequest {
    pub request_id: String,
    pub principal_id: String,
    pub project_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    Principal,
    Project,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisableIdentityRequest {
    pub request_id: String,
    pub kind: IdentityKind,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipAssignRequest {
    pub request_id: String,
    pub principal_id: String,
    pub project_id: String,
    pub role_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipRemoveRequest {
    pub request_id: String,
    pub principal_id: String,
    pub project_id: String,
    pub role_id: String,
}

fn valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REQUEST_ID_LENGTH
        && !value.bytes().any(|byte| byte == 0)
}

impl CreateProjectRequest {
    fn validate(&self) -> Result<(), &'static str> {
        if !valid_request_id(&self.request_id) {
            return Err("request_id is empty or malformed");
        }
        if !valid_name(&self.name) {
            return Err("name is empty or malformed");
        }
        if self
            .domain_id
            .as_deref()
            .is_some_and(|v| !valid_identifier(v))
        {
            return Err("domain_id is malformed");
        }
        if self
            .description
            .as_deref()
            .is_some_and(|v| !valid_description(v))
        {
            return Err("description is malformed");
        }
        Ok(())
    }
}

impl CreatePrincipalRequest {
    fn validate(&self) -> Result<(), &'static str> {
        if !valid_request_id(&self.request_id) {
            return Err("request_id is empty or malformed");
        }
        if !valid_name(&self.name) {
            return Err("name is empty or malformed");
        }
        if self
            .domain_id
            .as_deref()
            .is_some_and(|v| !valid_identifier(v))
        {
            return Err("domain_id is malformed");
        }
        if self.email.as_deref().is_some_and(|v| !valid_email(v)) {
            return Err("email is malformed");
        }
        Ok(())
    }
}

impl CreateCredentialRequest {
    fn validate(&self) -> Result<(), &'static str> {
        if !valid_request_id(&self.request_id) {
            return Err("request_id is empty or malformed");
        }
        if !valid_identifier(&self.principal_id) {
            return Err("principal_id is empty or malformed");
        }
        if self
            .kind
            .as_deref()
            .is_some_and(|kind| kind != CREDENTIAL_KIND_PASSWORD)
        {
            return Err("unsupported credential kind");
        }
        Ok(())
    }
}

impl CredentialActionRequest {
    fn validate(&self) -> Result<(), &'static str> {
        if !valid_request_id(&self.request_id) {
            return Err("request_id is empty or malformed");
        }
        Ok(())
    }
}

impl IssueProjectTokenRequest {
    fn validate(&self) -> Result<(), &'static str> {
        if !valid_request_id(&self.request_id) {
            return Err("request_id is empty or malformed");
        }
        if !valid_identifier(&self.principal_id) {
            return Err("principal_id is empty or malformed");
        }
        if !valid_identifier(&self.project_id) {
            return Err("project_id is empty or malformed");
        }
        Ok(())
    }
}

impl DisableIdentityRequest {
    fn validate(&self) -> Result<(), &'static str> {
        if !valid_request_id(&self.request_id) {
            return Err("request_id is empty or malformed");
        }
        if !valid_identifier(&self.id) {
            return Err("id is empty or malformed");
        }
        Ok(())
    }
}

impl MembershipAssignRequest {
    fn validate(&self) -> Result<(), &'static str> {
        if !valid_request_id(&self.request_id) {
            return Err("request_id is empty or malformed");
        }
        if !valid_identifier(&self.principal_id) {
            return Err("principal_id is empty or malformed");
        }
        if !valid_identifier(&self.project_id) {
            return Err("project_id is empty or malformed");
        }
        if !valid_identifier(&self.role_id) {
            return Err("role_id is empty or malformed");
        }
        Ok(())
    }
}

impl MembershipRemoveRequest {
    fn validate(&self) -> Result<(), &'static str> {
        MembershipAssignRequest {
            request_id: self.request_id.clone(),
            principal_id: self.principal_id.clone(),
            project_id: self.project_id.clone(),
            role_id: self.role_id.clone(),
        }
        .validate()
    }
}

// ── Response views ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct ProjectCreatedView {
    pub operation_id: String,
    pub project: ProjectView,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrincipalCreatedView {
    pub operation_id: String,
    pub principal: PrincipalView,
}

/// Canonical credential metadata. Only the verifier reference and disclosure
/// state are representable; the recoverable secret is structurally absent.
#[derive(Debug, Clone, Serialize)]
pub struct CredentialView {
    pub id: String,
    pub principal_id: String,
    pub kind: String,
    pub status: String,
    pub disclosure_state: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CredentialCreatedView {
    pub operation_id: String,
    pub credential: CredentialView,
    /// Present exactly once, on the authenticated response that completes the
    /// one-time disclosure. Replays and durable state never carry it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<RedactedSecret>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenIssuedView {
    pub operation_id: String,
    pub token_type: String,
    pub token: String,
    /// Immutable integer issue timestamp (unix seconds).
    pub issued_at: u64,
    /// Immutable integer expiry timestamp (unix seconds). The EA profile
    /// guarantees `0 < expires_at - issued_at <= 900`.
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentityDisabledView {
    pub operation_id: String,
    pub kind: String,
    pub id: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MembershipAssignedView {
    pub operation_id: String,
    pub assignment: AssignmentView,
}

#[derive(Debug, Clone, Serialize)]
pub struct MembershipRemovedView {
    pub operation_id: String,
    pub principal_id: String,
    pub project_id: String,
    pub role_id: String,
    pub removed: bool,
}

// ── Errors ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovernanceAdminError {
    /// Durable storage or the identity service is unavailable/degraded.
    Unavailable,
    /// The referenced record does not exist (or is not visible).
    NotFound,
    /// A referenced principal/project/role is missing, disabled, or holds no
    /// membership where one is required.
    InvalidReference,
    /// The request is malformed before it reaches storage.
    InvalidRequest,
    /// The request conflicts with durable state (duplicate identity, reused
    /// request identity with different content). Responses
    /// never disclose cross-principal existence.
    Conflict,
    /// Durable state is corrupt or an internal invariant failed.
    Internal,
}

impl GovernanceAdminError {
    fn problem(self, request_id: &str) -> Response {
        let (code, detail) = match self {
            GovernanceAdminError::Unavailable => (ErrorCode::NotAvailable, None),
            GovernanceAdminError::NotFound => (ErrorCode::ResourceNotFound, None),
            GovernanceAdminError::InvalidReference => (
                ErrorCode::BadRequest,
                Some("referenced principal, project, or role is unavailable"),
            ),
            GovernanceAdminError::InvalidRequest => (ErrorCode::BadRequest, None),
            GovernanceAdminError::Conflict => (ErrorCode::Conflict, None),
            GovernanceAdminError::Internal => (ErrorCode::InternalError, None),
        };
        let problem = match detail {
            Some(detail) => ProblemDetails::with_detail(code, detail),
            None => ProblemDetails::new(code),
        };
        problem
            .with_request_id(request_id.to_owned())
            .into_response()
    }
}

// ── Request fingerprint ───────────────────────────────────────────────────

/// Canonicalizes a request body into a deterministic JSON form (sorted object
/// keys, no whitespace) for durable replay fingerprints. Requests of this
/// workflow carry no secret material; the fingerprint exists so a reused
/// request identity with different content is rejected without existence
/// disclosure.
pub fn canonical_request_json(value: &serde_json::Value) -> String {
    fn canonical(value: &serde_json::Value, out: &mut String) {
        match value {
            serde_json::Value::Null => out.push_str("null"),
            serde_json::Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
            serde_json::Value::Number(number) => out.push_str(&number.to_string()),
            serde_json::Value::String(text) => {
                out.push_str(&serde_json::to_string(text).unwrap_or_default());
            }
            serde_json::Value::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    canonical(item, out);
                }
                out.push(']');
            }
            serde_json::Value::Object(map) => {
                let mut keys = map.keys().collect::<Vec<_>>();
                keys.sort();
                out.push('{');
                for (index, key) in keys.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(key).unwrap_or_default());
                    out.push(':');
                    canonical(&map[*key], out);
                }
                out.push('}');
            }
        }
    }
    let mut out = String::new();
    canonical(value, &mut out);
    out
}

/// Deterministic fingerprint of a validated request body.
pub fn request_fingerprint(value: &serde_json::Value) -> String {
    let canonical = canonical_request_json(value);
    let digest = Sha256::digest(canonical.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

// ── Port ──────────────────────────────────────────────────────────────────

/// Bounded native administrative IAM workflow port. Implementations own
/// durable request-identity replay: an equivalent retry returns the original
/// durable result (as JSON) without repeating the mutation or a secret
/// disclosure; a reused identity with different content is a bounded conflict.
#[async_trait::async_trait]
pub trait GovernanceAdmin: Send + Sync {
    async fn create_project(
        &self,
        auth: &AuthContext,
        request: &CreateProjectRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError>;

    async fn create_principal(
        &self,
        auth: &AuthContext,
        request: &CreatePrincipalRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError>;

    /// Registers the credential and durably commits one application-level
    /// secret disclosure before returning it. Replays never contain the
    /// secret; the committed state does not assert client receipt or storage.
    async fn create_credential(
        &self,
        auth: &AuthContext,
        request: &CreateCredentialRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError>;

    async fn show_credential(&self, id: &str) -> Result<serde_json::Value, GovernanceAdminError>;

    /// Rotates the credential: the previous record is disabled and the
    /// replacement disclosure-committed exactly once in the same authenticated response.
    async fn rotate_credential(
        &self,
        auth: &AuthContext,
        id: &str,
        request: &CredentialActionRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError>;

    /// Disables the credential: new authenticated exchanges with it fail;
    /// already-issued tokens are unaffected.
    async fn disable_credential(
        &self,
        auth: &AuthContext,
        id: &str,
        request: &CredentialActionRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError>;

    /// Issues an EA-bounded project-scoped access token
    /// (`0 < exp - iat <= 900`) for an enabled principal with membership in
    /// an enabled project.
    async fn issue_project_token(
        &self,
        auth: &AuthContext,
        request: &IssueProjectTokenRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError>;

    /// Disables a canonical principal or project. Already-issued tokens for
    /// the disabled identity are rejected by validation/authorization
    /// (SPEC-0020 disabled-identity validation) after the identity snapshot
    /// refresh, in addition to new issuance.
    async fn disable_identity(
        &self,
        auth: &AuthContext,
        request: &DisableIdentityRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError>;

    async fn assign_membership(
        &self,
        auth: &AuthContext,
        request: &MembershipAssignRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError>;

    async fn remove_membership(
        &self,
        auth: &AuthContext,
        request: &MembershipRemoveRequest,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, GovernanceAdminError>;
}

// ── Handlers ──────────────────────────────────────────────────────────────

fn authorize(state: &NativeApiState, auth: &AuthContext, action: &str) -> bool {
    let Some(authorizer) = state.authorizer.as_ref() else {
        return false;
    };
    matches!(
        authorizer.authorize(&AuthorizationRequest {
            auth_context: auth,
            action: ActionId::new_unchecked("governance", action),
            resource_target: ResourceTarget::collection(
                ResourceType::new_unchecked("governance", "governance"),
                Some(auth.effective_scope().clone()),
            ),
        }),
        AuthorizationDecision::Allow
    )
}

fn unavailable() -> Response {
    ProblemDetails::new(ErrorCode::NotAvailable).into_response()
}

fn forbidden() -> Response {
    ProblemDetails::new(ErrorCode::Forbidden).into_response()
}

fn bad_request(detail: &'static str, request_id: &str) -> Response {
    ProblemDetails::with_detail(ErrorCode::BadRequest, detail)
        .with_request_id(request_id.to_owned())
        .into_response()
}

fn secret_bearing_response(value: serde_json::Value) -> Response {
    let mut response = (StatusCode::OK, Json(value)).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

pub async fn create_project(
    auth: BearerAuth,
    State(state): State<NativeApiState>,
    Json(request): Json<CreateProjectRequest>,
) -> Response {
    if !authorize(&state, &auth.0, ACTION_MANAGE_PROJECT) {
        return forbidden();
    }
    let Some(workflow) = state.governance_admin.as_ref().cloned() else {
        return unavailable();
    };
    if let Err(detail) = request.validate() {
        return bad_request(detail, auth.0.request_id());
    }
    let body = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
    match workflow.create_project(&auth.0, &request, &body).await {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(error) => error.problem(auth.0.request_id()),
    }
}

pub async fn create_principal(
    auth: BearerAuth,
    State(state): State<NativeApiState>,
    Json(request): Json<CreatePrincipalRequest>,
) -> Response {
    if !authorize(&state, &auth.0, ACTION_MANAGE_PRINCIPAL) {
        return forbidden();
    }
    let Some(workflow) = state.governance_admin.as_ref().cloned() else {
        return unavailable();
    };
    if let Err(detail) = request.validate() {
        return bad_request(detail, auth.0.request_id());
    }
    let body = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
    match workflow.create_principal(&auth.0, &request, &body).await {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(error) => error.problem(auth.0.request_id()),
    }
}

pub async fn create_credential(
    auth: BearerAuth,
    State(state): State<NativeApiState>,
    Json(request): Json<CreateCredentialRequest>,
) -> Response {
    if !authorize(&state, &auth.0, ACTION_MANAGE_CREDENTIAL) {
        return forbidden();
    }
    let Some(workflow) = state.governance_admin.as_ref().cloned() else {
        return unavailable();
    };
    if let Err(detail) = request.validate() {
        return bad_request(detail, auth.0.request_id());
    }
    let body = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
    match workflow.create_credential(&auth.0, &request, &body).await {
        Ok(value) => secret_bearing_response(value),
        Err(error) => error.problem(auth.0.request_id()),
    }
}

pub async fn show_credential(
    auth: BearerAuth,
    Path(id): Path<String>,
    State(state): State<NativeApiState>,
) -> Response {
    if !authorize(&state, &auth.0, ACTION_READ) {
        return forbidden();
    }
    let Some(workflow) = state.governance_admin.as_ref().cloned() else {
        return unavailable();
    };
    if !valid_identifier(&id) {
        return bad_request("id is empty or malformed", auth.0.request_id());
    }
    match workflow.show_credential(&id).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.problem(auth.0.request_id()),
    }
}

pub async fn rotate_credential(
    auth: BearerAuth,
    Path(id): Path<String>,
    State(state): State<NativeApiState>,
    Json(request): Json<CredentialActionRequest>,
) -> Response {
    if !authorize(&state, &auth.0, ACTION_MANAGE_CREDENTIAL) {
        return forbidden();
    }
    let Some(workflow) = state.governance_admin.as_ref().cloned() else {
        return unavailable();
    };
    if !valid_identifier(&id) {
        return bad_request("id is empty or malformed", auth.0.request_id());
    }
    if let Err(detail) = request.validate() {
        return bad_request(detail, auth.0.request_id());
    }
    let body = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
    match workflow
        .rotate_credential(&auth.0, &id, &request, &body)
        .await
    {
        Ok(value) => secret_bearing_response(value),
        Err(error) => error.problem(auth.0.request_id()),
    }
}

pub async fn disable_credential(
    auth: BearerAuth,
    Path(id): Path<String>,
    State(state): State<NativeApiState>,
    Json(request): Json<CredentialActionRequest>,
) -> Response {
    if !authorize(&state, &auth.0, ACTION_MANAGE_CREDENTIAL) {
        return forbidden();
    }
    let Some(workflow) = state.governance_admin.as_ref().cloned() else {
        return unavailable();
    };
    if !valid_identifier(&id) {
        return bad_request("id is empty or malformed", auth.0.request_id());
    }
    if let Err(detail) = request.validate() {
        return bad_request(detail, auth.0.request_id());
    }
    let body = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
    match workflow
        .disable_credential(&auth.0, &id, &request, &body)
        .await
    {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(error) => error.problem(auth.0.request_id()),
    }
}

pub async fn issue_project_token(
    auth: BearerAuth,
    State(state): State<NativeApiState>,
    Json(request): Json<IssueProjectTokenRequest>,
) -> Response {
    if !authorize(&state, &auth.0, ACTION_ISSUE_PROJECT_TOKEN) {
        return forbidden();
    }
    let Some(workflow) = state.governance_admin.as_ref().cloned() else {
        return unavailable();
    };
    if let Err(detail) = request.validate() {
        return bad_request(detail, auth.0.request_id());
    }
    let body = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
    match workflow.issue_project_token(&auth.0, &request, &body).await {
        Ok(value) => secret_bearing_response(value),
        Err(error) => error.problem(auth.0.request_id()),
    }
}

pub async fn disable_identity(
    auth: BearerAuth,
    State(state): State<NativeApiState>,
    Json(request): Json<DisableIdentityRequest>,
) -> Response {
    if !authorize(&state, &auth.0, ACTION_DISABLE_IDENTITY) {
        return forbidden();
    }
    let Some(workflow) = state.governance_admin.as_ref().cloned() else {
        return unavailable();
    };
    if let Err(detail) = request.validate() {
        return bad_request(detail, auth.0.request_id());
    }
    let body = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
    match workflow.disable_identity(&auth.0, &request, &body).await {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(error) => error.problem(auth.0.request_id()),
    }
}

pub async fn assign_membership(
    auth: BearerAuth,
    State(state): State<NativeApiState>,
    Json(request): Json<MembershipAssignRequest>,
) -> Response {
    if !authorize(&state, &auth.0, ACTION_MANAGE_ASSIGNMENT) {
        return forbidden();
    }
    let Some(workflow) = state.governance_admin.as_ref().cloned() else {
        return unavailable();
    };
    if let Err(detail) = request.validate() {
        return bad_request(detail, auth.0.request_id());
    }
    let body = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
    match workflow.assign_membership(&auth.0, &request, &body).await {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(error) => error.problem(auth.0.request_id()),
    }
}

pub async fn remove_membership(
    auth: BearerAuth,
    State(state): State<NativeApiState>,
    Json(request): Json<MembershipRemoveRequest>,
) -> Response {
    if !authorize(&state, &auth.0, ACTION_MANAGE_ASSIGNMENT) {
        return forbidden();
    }
    let Some(workflow) = state.governance_admin.as_ref().cloned() else {
        return unavailable();
    };
    if let Err(detail) = request.validate() {
        return bad_request(detail, auth.0.request_id());
    }
    let body = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
    match workflow.remove_membership(&auth.0, &request, &body).await {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(error) => error.problem(auth.0.request_id()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::{auth, error, pagination::CursorConfig};
    use o3k_kernel::{
        OwnershipScope, Principal, PrincipalId, ScopeId, ScopeKind, StaticAuthorizer, UserPrincipal,
    };
    use std::sync::Arc;

    #[derive(Clone)]
    struct TestIssuer(AuthContext);

    #[async_trait::async_trait]
    impl auth::TokenIssuer for TestIssuer {
        async fn issue_native(
            &self,
            _request: &auth::NativeTokenRequestV1,
        ) -> Result<(String, serde_json::Value), error::ProblemDetails> {
            Err(error::ProblemDetails::unauthorized())
        }

        async fn auth_context(&self, _token: &str) -> Result<AuthContext, error::ProblemDetails> {
            Ok(self.0.clone())
        }
    }

    fn context(system: bool) -> AuthContext {
        AuthContext::new(
            Principal::User(UserPrincipal::new(
                PrincipalId::new_unchecked("operator-1"),
                "operator",
                None,
            )),
            OwnershipScope::new(
                ScopeId::new_unchecked(if system { "system" } else { "project-a" }),
                if system {
                    ScopeKind::System
                } else {
                    ScopeKind::Project
                },
                None,
                None,
            ),
            vec!["operator".to_owned()],
            1,
            u64::MAX,
            "audit-test",
            "request-test",
            None,
        )
    }

    #[derive(Default)]
    struct FakeWorkflow {
        authorized_response: Option<serde_json::Value>,
    }

    #[async_trait::async_trait]
    impl GovernanceAdmin for FakeWorkflow {
        async fn create_project(
            &self,
            _auth: &AuthContext,
            request: &CreateProjectRequest,
            _body: &serde_json::Value,
        ) -> Result<serde_json::Value, GovernanceAdminError> {
            if request.name == "conflict" {
                return Err(GovernanceAdminError::Conflict);
            }
            Ok(self
                .authorized_response
                .clone()
                .unwrap_or_else(|| serde_json::json!({"operation_id": "op-1"})))
        }

        async fn create_principal(
            &self,
            _auth: &AuthContext,
            _request: &CreatePrincipalRequest,
            _body: &serde_json::Value,
        ) -> Result<serde_json::Value, GovernanceAdminError> {
            Ok(serde_json::json!({"operation_id": "op-2"}))
        }

        async fn create_credential(
            &self,
            _auth: &AuthContext,
            _request: &CreateCredentialRequest,
            _body: &serde_json::Value,
        ) -> Result<serde_json::Value, GovernanceAdminError> {
            Ok(serde_json::json!({"operation_id": "op-3"}))
        }

        async fn show_credential(
            &self,
            id: &str,
        ) -> Result<serde_json::Value, GovernanceAdminError> {
            if id == "missing" {
                return Err(GovernanceAdminError::NotFound);
            }
            Ok(serde_json::json!({
                "id": id,
                "principal_id": "user-1",
                "kind": "password",
                "status": "active",
                "disclosure_state": "disclosure-committed",
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
            }))
        }

        async fn rotate_credential(
            &self,
            _auth: &AuthContext,
            id: &str,
            _request: &CredentialActionRequest,
            _body: &serde_json::Value,
        ) -> Result<serde_json::Value, GovernanceAdminError> {
            if id == "missing" {
                return Err(GovernanceAdminError::NotFound);
            }
            Ok(serde_json::json!({"operation_id": "op-4"}))
        }

        async fn disable_credential(
            &self,
            _auth: &AuthContext,
            id: &str,
            _request: &CredentialActionRequest,
            _body: &serde_json::Value,
        ) -> Result<serde_json::Value, GovernanceAdminError> {
            if id == "missing" {
                return Err(GovernanceAdminError::NotFound);
            }
            Ok(serde_json::json!({"operation_id": "op-5"}))
        }

        async fn issue_project_token(
            &self,
            _auth: &AuthContext,
            request: &IssueProjectTokenRequest,
            _body: &serde_json::Value,
        ) -> Result<serde_json::Value, GovernanceAdminError> {
            if request.project_id == "missing" {
                return Err(GovernanceAdminError::InvalidReference);
            }
            Ok(serde_json::json!({
                "operation_id": "op-6",
                "token_type": "Bearer",
                "token": "header.payload.signature",
                "issued_at": 1_700_000_000u64,
                "expires_at": 1_700_000_900u64,
            }))
        }

        async fn disable_identity(
            &self,
            _auth: &AuthContext,
            _request: &DisableIdentityRequest,
            _body: &serde_json::Value,
        ) -> Result<serde_json::Value, GovernanceAdminError> {
            Ok(serde_json::json!({"operation_id": "op-7"}))
        }

        async fn assign_membership(
            &self,
            _auth: &AuthContext,
            request: &MembershipAssignRequest,
            _body: &serde_json::Value,
        ) -> Result<serde_json::Value, GovernanceAdminError> {
            if request.role_id == "missing" {
                return Err(GovernanceAdminError::InvalidReference);
            }
            Ok(serde_json::json!({"operation_id": "op-8"}))
        }

        async fn remove_membership(
            &self,
            _auth: &AuthContext,
            _request: &MembershipRemoveRequest,
            _body: &serde_json::Value,
        ) -> Result<serde_json::Value, GovernanceAdminError> {
            Ok(serde_json::json!({"operation_id": "op-9"}))
        }
    }

    fn app(system: bool) -> axum::Router {
        app_for_context(context(system))
    }

    /// System scope alone is not enough: the durable operator assignment is
    /// what projects the `operator` role into the system AuthContext, and the
    /// policy requires it for every governance action.
    fn app_for_context(context: AuthContext) -> axum::Router {
        let state = NativeApiState::new(
            None,
            CursorConfig::new(vec![9u8; 32]).unwrap(),
            Some(Arc::new(TestIssuer(context))),
            None,
            None,
            None,
        )
        .unwrap()
        .with_governance_admin(Arc::new(FakeWorkflow::default()))
        .with_authorizer(Arc::new(StaticAuthorizer::standard()));
        crate::router(state)
    }

    fn system_context_without_operator_role() -> AuthContext {
        AuthContext::new(
            Principal::User(UserPrincipal::new(
                PrincipalId::new_unchecked("operator-1"),
                "operator",
                None,
            )),
            OwnershipScope::new(
                ScopeId::new_unchecked("system"),
                ScopeKind::System,
                None,
                None,
            ),
            vec![],
            1,
            u64::MAX,
            "audit-test",
            "request-test",
            None,
        )
    }

    async fn post(
        app: axum::Router,
        uri: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(uri)
            .header("authorization", "Bearer test")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    async fn get(app: axum::Router, uri: &str) -> (StatusCode, serde_json::Value) {
        let request = axum::http::Request::builder()
            .uri(uri)
            .header("authorization", "Bearer test")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    #[tokio::test]
    async fn admin_mutations_require_system_operator_scope() {
        let bodies = [
            (
                "/operator/governance/projects",
                serde_json::json!({"request_id": "r-1", "name": "qualification"}),
            ),
            (
                "/operator/governance/principals",
                serde_json::json!({"request_id": "r-2", "name": "qualification-user"}),
            ),
            (
                "/operator/governance/credentials",
                serde_json::json!({"request_id": "r-3", "principal_id": "user-1"}),
            ),
            (
                "/operator/governance/tokens",
                serde_json::json!({"request_id": "r-4", "principal_id": "user-1", "project_id": "proj-1"}),
            ),
            (
                "/operator/governance/identities/actions/disable",
                serde_json::json!({"request_id": "r-5", "kind": "principal", "id": "user-1"}),
            ),
            (
                "/operator/governance/memberships",
                serde_json::json!({"request_id": "r-6", "principal_id": "user-1", "project_id": "proj-1", "role_id": "member"}),
            ),
            (
                "/operator/governance/memberships/actions/remove",
                serde_json::json!({"request_id": "r-7", "principal_id": "user-1", "project_id": "proj-1", "role_id": "member"}),
            ),
        ];
        for (uri, body) in bodies {
            let (status, _) = post(app(false), uri, body.clone()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
            let (status, _) = post(app(true), uri, body).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
        }

        for (uri, expected) in [
            ("/operator/governance/credentials/cred-1", StatusCode::OK),
            (
                "/operator/governance/credentials/missing",
                StatusCode::NOT_FOUND,
            ),
        ] {
            let (status, _) = get(app(false), uri).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
            let (status, _) = get(app(true), uri).await;
            assert_eq!(status, expected, "{uri}");
        }

        // A system-scoped caller WITHOUT the durable operator role (no enabled
        // operator-console assignment) is denied every governance action,
        // proving handler-level defense in depth independent of token
        // verification.
        let no_role_bodies = [
            (
                "/operator/governance/projects",
                serde_json::json!({"request_id": "nr-1", "name": "qualification"}),
            ),
            (
                "/operator/governance/principals",
                serde_json::json!({"request_id": "nr-2", "name": "qualification-user"}),
            ),
            (
                "/operator/governance/credentials",
                serde_json::json!({"request_id": "nr-3", "principal_id": "user-1"}),
            ),
            (
                "/operator/governance/credentials/cred-1/actions/rotate",
                serde_json::json!({"request_id": "nr-3b"}),
            ),
            (
                "/operator/governance/credentials/cred-1/actions/disable",
                serde_json::json!({"request_id": "nr-3c"}),
            ),
            (
                "/operator/governance/tokens",
                serde_json::json!({"request_id": "nr-4", "principal_id": "user-1", "project_id": "proj-1"}),
            ),
            (
                "/operator/governance/identities/actions/disable",
                serde_json::json!({"request_id": "nr-5", "kind": "principal", "id": "user-1"}),
            ),
            (
                "/operator/governance/memberships",
                serde_json::json!({"request_id": "nr-6", "principal_id": "user-1", "project_id": "proj-1", "role_id": "member"}),
            ),
            (
                "/operator/governance/memberships/actions/remove",
                serde_json::json!({"request_id": "nr-7", "principal_id": "user-1", "project_id": "proj-1", "role_id": "member"}),
            ),
        ];
        for (uri, body) in no_role_bodies {
            let (status, _) = post(
                app_for_context(system_context_without_operator_role()),
                uri,
                body,
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
        }
        let (status, _) = get(
            app_for_context(system_context_without_operator_role()),
            "/operator/governance/credentials/cred-1",
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn admin_malformed_requests_are_bounded_rejections() {
        let (status, _) = post(
            app(true),
            "/operator/governance/projects",
            serde_json::json!({"request_id": "", "name": "qualification"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = post(
            app(true),
            "/operator/governance/projects",
            serde_json::json!({"request_id": "r-1", "name": "qualification", "unexpected": true}),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let (status, _) = post(
            app(true),
            "/operator/governance/principals",
            serde_json::json!({"request_id": "r-2", "name": "user", "email": "not-an-email"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = post(
            app(true),
            "/operator/governance/credentials",
            serde_json::json!({"request_id": "r-3", "principal_id": "user-1", "kind": "api_key"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, _) = post(
            app(true),
            "/operator/governance/identities/actions/disable",
            serde_json::json!({"request_id": "r-5", "kind": "domain", "id": "default"}),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn admin_workflow_errors_are_secret_free_problem_details() {
        let (status, body) = post(
            app(true),
            "/operator/governance/projects",
            serde_json::json!({"request_id": "r-1", "name": "conflict"}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["code"], "CONFLICT");
        assert!(body.get("detail").is_none());

        let (status, body) = post(
            app(true),
            "/operator/governance/tokens",
            serde_json::json!({"request_id": "r-4", "principal_id": "user-1", "project_id": "missing"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "BAD_REQUEST");

        let (status, body) = post(
            app(true),
            "/operator/governance/memberships",
            serde_json::json!({"request_id": "r-6", "principal_id": "user-1", "project_id": "proj-1", "role_id": "missing"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!body.to_string().contains("user-1"));
    }

    #[test]
    fn secret_bearing_responses_disable_caching() {
        let response = secret_bearing_response(serde_json::json!({"secret": "one-time"}));
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
    }

    #[tokio::test]
    async fn canonical_request_json_is_deterministic() {
        let a =
            serde_json::json!({"request_id": "r-1", "name": "qualification", "domain_id": null});
        let b =
            serde_json::json!({"name": "qualification", "domain_id": null, "request_id": "r-1"});
        assert_eq!(canonical_request_json(&a), canonical_request_json(&b));
        assert_eq!(request_fingerprint(&a), request_fingerprint(&b));
        let c = serde_json::json!({"request_id": "r-1", "name": "other", "domain_id": null});
        assert_ne!(request_fingerprint(&a), request_fingerprint(&c));
    }

    #[tokio::test]
    async fn redacted_secret_never_displays_contents() {
        let secret = RedactedSecret::new("super-secret-value".to_owned());
        assert_eq!(format!("{secret}"), "<redacted>");
        assert!(!format!("{secret:?}").contains("super-secret-value"));
        assert_eq!(secret.expose(), "super-secret-value");
    }
}
