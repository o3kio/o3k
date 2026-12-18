//! Native API authentication and authorization helpers.
//!
//! Defines:
//! - `NativeTokenRequestV1` — native IAM request DTO
//! - `TokenIssuer` trait — port for token issuance/validation
//! - `BearerAuth` extractor — 401 on failure (never swallowed)

use axum::{
    extract::{FromRef, FromRequestParts},
    http::request::Parts,
    response::{IntoResponse, Response},
};
use o3k_kernel::AuthContext;
use serde::Serialize;
use uuid::Uuid;

use crate::{NativeApiState, error::ProblemDetails};

// ── Native Token Request DTO ──────────────────────────────────────────────

/// Native token request (SPEC-0030 §5, SPEC-0052 check 12).
///
/// This is the canonical native IAM request, separate from the
/// Keystone-compatible `TokenRequest`. Both map to the same O3K IAM. The wire
/// shape is a strict tagged union on `auth.method`; parsing rejects duplicate
/// JSON keys, unknown/cross-method members, and wrong types before any
/// authentication or token issuance.
#[derive(Clone)]
pub struct NativeTokenRequestV1 {
    pub auth: NativeAuth,
}

/// Strict union of the four permitted native authentication variants.
#[derive(Clone, PartialEq, Eq)]
pub enum NativeAuth {
    Password {
        credentials: NativePasswordCredentials,
        scope: NativePasswordScope,
    },
    Token {
        token: String,
    },
    FederatedProject {
        project_id: String,
        credentials: NativeFederatedCredentials,
    },
    FederatedSystem {
        credentials: NativeFederatedCredentials,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativePasswordScope {
    Project(String),
    System,
}

/// Validated native credential.  The wire DTO remains deliberately separate
/// from Keystone's request shape; callers must pass through this validator.
#[derive(Clone, PartialEq, Eq)]
pub enum NativeCredentialV1 {
    Password {
        user_id: String,
        password: String,
        system: bool,
    },
    Token {
        token: String,
    },
    Federated {
        access_token: String,
        project_id: String,
        system: bool,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub struct NativeFederatedCredentials {
    pub access_token: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct FederatedScopeDescriptor {
    pub id: String,
    pub kind: String,
    pub name: Option<String>,
    pub domain_id: Option<String>,
    pub can_request_token: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NativeFederatedScope {
    System,
}

impl std::fmt::Debug for NativeFederatedScope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("System")
    }
}

impl std::fmt::Debug for NativeTokenRequestV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeTokenRequestV1")
            .field("auth", &self.auth)
            .finish()
    }
}

impl std::fmt::Debug for NativeAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password { credentials, scope } => formatter
                .debug_struct("Password")
                .field("credentials", credentials)
                .field("scope", scope)
                .finish(),
            Self::Token { .. } => formatter
                .debug_struct("Token")
                .field("token", &"<redacted>")
                .finish(),
            Self::FederatedProject {
                project_id,
                credentials,
            } => formatter
                .debug_struct("FederatedProject")
                .field("project_id", project_id)
                .field("credentials", credentials)
                .finish(),
            Self::FederatedSystem { credentials } => formatter
                .debug_struct("FederatedSystem")
                .field("credentials", credentials)
                .finish(),
        }
    }
}

impl std::fmt::Debug for NativeFederatedCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeFederatedCredentials")
            .field("access_token", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for NativeCredentialV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password {
                user_id, system, ..
            } => formatter
                .debug_struct("Password")
                .field("user_id", user_id)
                .field("system", system)
                .field("password", &"<redacted>")
                .finish(),
            Self::Token { .. } => formatter
                .debug_struct("Token")
                .field("token", &"<redacted>")
                .finish(),
            Self::Federated {
                project_id, system, ..
            } => formatter
                .debug_struct("Federated")
                .field("project_id", project_id)
                .field("system", system)
                .field("access_token", &"<redacted>")
                .finish(),
        }
    }
}

impl NativeTokenRequestV1 {
    /// Parses and validates the strict wire request from bounded raw JSON.
    pub fn parse_strict(bytes: &[u8]) -> Result<Self, &'static str> {
        let value = crate::json_strict::parse_strict_json(bytes)
            .map_err(|_| "invalid native credential request")?;
        Self::from_value(value)
    }

    /// Validates an already-parsed JSON value against the strict union.
    pub fn from_value(value: serde_json::Value) -> Result<Self, &'static str> {
        let serde_json::Value::Object(root) = value else {
            return Err("invalid native credential request");
        };
        if root.len() != 1 || !root.contains_key("auth") {
            return Err("invalid native credential request");
        }
        let Some(serde_json::Value::Object(auth)) = root.get("auth") else {
            return Err("invalid native credential request");
        };
        let method = match auth.get("method") {
            Some(serde_json::Value::String(method)) => method.as_str(),
            _ => return Err("invalid native credential request"),
        };
        let only_members = |allowed: &[&str]| -> Result<(), &'static str> {
            if auth
                .keys()
                .all(|key| allowed.iter().any(|allowed| allowed == key))
            {
                Ok(())
            } else {
                Err("invalid native credential request")
            }
        };
        let string = |value: Option<&serde_json::Value>| -> Result<String, &'static str> {
            match value {
                Some(serde_json::Value::String(text)) => Ok(text.clone()),
                _ => Err("invalid native credential request"),
            }
        };
        let system_scope = |value: Option<&serde_json::Value>| -> Result<(), &'static str> {
            let Some(serde_json::Value::Object(scope)) = value else {
                return Err("invalid native credential request");
            };
            if scope.len() != 1
                || scope.get("kind").and_then(serde_json::Value::as_str) != Some("system")
            {
                return Err("invalid native credential request");
            }
            Ok(())
        };
        let auth = match method {
            "password" => {
                only_members(&["method", "password", "project_id", "scope"])?;
                let Some(serde_json::Value::Object(password)) = auth.get("password") else {
                    return Err("invalid native credential request");
                };
                if password.len() != 2
                    || !password.contains_key("user_id")
                    || !password.contains_key("password")
                {
                    return Err("invalid native credential request");
                }
                let user_id = string(password.get("user_id"))?;
                let password_value = string(password.get("password"))?;
                if user_id.is_empty()
                    || user_id.len() > 255
                    || password_value.is_empty()
                    || password_value.len() > 4096
                {
                    return Err("invalid native credential request");
                }
                let has_project = auth.contains_key("project_id");
                let has_scope = auth.contains_key("scope");
                if has_project == has_scope {
                    return Err("invalid native credential request");
                }
                let scope = if has_project {
                    let project_id = string(auth.get("project_id"))?;
                    if project_id.is_empty() || project_id.len() > 255 {
                        return Err("invalid native credential request");
                    }
                    NativePasswordScope::Project(project_id)
                } else {
                    system_scope(auth.get("scope"))?;
                    NativePasswordScope::System
                };
                NativeAuth::Password {
                    credentials: NativePasswordCredentials {
                        user_id,
                        password: password_value,
                    },
                    scope,
                }
            }
            "token" => {
                only_members(&["method", "token"])?;
                let token = string(auth.get("token"))?;
                if token.is_empty() {
                    return Err("invalid native credential request");
                }
                NativeAuth::Token { token }
            }
            "federated" => {
                only_members(&["method", "federated", "project_id"])?;
                let Some(serde_json::Value::Object(federated)) = auth.get("federated") else {
                    return Err("invalid native credential request");
                };
                if auth.contains_key("project_id") {
                    let project_id = string(auth.get("project_id"))?;
                    if project_id.is_empty() || project_id.len() > 255 {
                        return Err("invalid native credential request");
                    }
                    if federated.len() != 1 || !federated.contains_key("access_token") {
                        return Err("invalid native credential request");
                    }
                    let access_token = string(federated.get("access_token"))?;
                    if access_token.is_empty() || access_token.len() > 8192 {
                        return Err("invalid native credential request");
                    }
                    NativeAuth::FederatedProject {
                        project_id,
                        credentials: NativeFederatedCredentials { access_token },
                    }
                } else {
                    if federated.len() != 2
                        || !federated.contains_key("access_token")
                        || !federated.contains_key("scope")
                    {
                        return Err("invalid native credential request");
                    }
                    let access_token = string(federated.get("access_token"))?;
                    if access_token.is_empty() || access_token.len() > 8192 {
                        return Err("invalid native credential request");
                    }
                    system_scope(federated.get("scope"))?;
                    NativeAuth::FederatedSystem {
                        credentials: NativeFederatedCredentials { access_token },
                    }
                }
            }
            _ => return Err("invalid native credential request"),
        };
        Ok(Self { auth })
    }
}

impl NativeAuth {
    pub fn credential(&self) -> Result<NativeCredentialV1, &'static str> {
        match self {
            Self::Password { credentials, scope } => Ok(NativeCredentialV1::Password {
                user_id: credentials.user_id.clone(),
                password: credentials.password.clone(),
                system: matches!(scope, NativePasswordScope::System),
            }),
            Self::Token { token } => Ok(NativeCredentialV1::Token {
                token: token.clone(),
            }),
            Self::FederatedProject {
                project_id,
                credentials,
            } => Ok(NativeCredentialV1::Federated {
                access_token: credentials.access_token.clone(),
                project_id: project_id.clone(),
                system: false,
            }),
            Self::FederatedSystem { credentials } => Ok(NativeCredentialV1::Federated {
                access_token: credentials.access_token.clone(),
                project_id: String::new(),
                system: true,
            }),
        }
    }

    #[must_use]
    pub fn project_scope(&self) -> Option<&str> {
        match self {
            Self::Password {
                scope: NativePasswordScope::Project(project_id),
                ..
            } => Some(project_id),
            Self::FederatedProject { project_id, .. } => Some(project_id),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct NativePasswordCredentials {
    pub user_id: String,
    pub password: String,
}

impl std::fmt::Debug for NativePasswordCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativePasswordCredentials")
            .field("user_id", &self.user_id)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Bounded request correlation identity accepted by the native API.
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

impl RequestId {
    fn from_parts(parts: &mut Parts) -> Self {
        if let Some(existing) = parts.extensions.get::<Self>() {
            return existing.clone();
        }
        let accepted = parts
            .headers
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .filter(|value| {
                !value.is_empty()
                    && value.len() <= 128
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
            })
            .map(str::to_owned);
        let value = Self(accepted.unwrap_or_else(|| Uuid::now_v7().to_string()));
        parts.extensions.insert(value.clone());
        value
    }
}

impl<S> FromRequestParts<S> for RequestId
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self::from_parts(parts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn password(user_id: &str, password: &str, system: bool) -> NativeAuth {
        NativeAuth::Password {
            credentials: NativePasswordCredentials {
                user_id: user_id.to_owned(),
                password: password.to_owned(),
            },
            scope: if system {
                NativePasswordScope::System
            } else {
                NativePasswordScope::Project("project-a".to_owned())
            },
        }
    }

    #[test]
    fn credentials_are_strictly_discriminated() {
        assert!(matches!(
            password("u", "p", false).credential(),
            Ok(NativeCredentialV1::Password { system: false, .. })
        ));
        assert!(matches!(
            password("u", "p", true).credential(),
            Ok(NativeCredentialV1::Password { system: true, .. })
        ));
        assert!(matches!(
            NativeAuth::Token { token: "t".into() }.credential(),
            Ok(NativeCredentialV1::Token { .. })
        ));
    }

    #[test]
    fn federated_credentials_require_explicit_scope_and_method() {
        let project = NativeAuth::FederatedProject {
            project_id: "project-a".into(),
            credentials: NativeFederatedCredentials {
                access_token: "external-access-token".into(),
            },
        };
        assert!(matches!(
            project.credential(),
            Ok(NativeCredentialV1::Federated { project_id, system: false, .. })
                if project_id == "project-a"
        ));
        let system = NativeAuth::FederatedSystem {
            credentials: NativeFederatedCredentials {
                access_token: "external-access-token".into(),
            },
        };
        assert!(matches!(
            system.credential(),
            Ok(NativeCredentialV1::Federated { system: true, project_id, .. })
                if project_id.is_empty()
        ));
    }

    #[test]
    fn strict_parser_accepts_all_four_tagged_variants() {
        let valid = [
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"project-a"}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"scope":{"kind":"system"}}}"#,
            r#"{"auth":{"method":"token","token":"token-value"}}"#,
            r#"{"auth":{"method":"federated","project_id":"project-a","federated":{"access_token":"external"}}}"#,
            r#"{"auth":{"method":"federated","federated":{"access_token":"external","scope":{"kind":"system"}}}}"#,
        ];
        for body in valid {
            assert!(
                NativeTokenRequestV1::parse_strict(body.as_bytes()).is_ok(),
                "expected valid request: {body}"
            );
        }
    }

    #[test]
    fn strict_parser_rejects_duplicates_unknown_cross_method_and_types() {
        let invalid = [
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"project-a"},"auth":{}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"project-a","token":"t"}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"}}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"p","scope":{"kind":"system"}}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"p","scope":{"kind":"project"}}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"p","scope":{"kind":"system","extra":true}}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p","extra":true},"project_id":"p"}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p","password":"q"},"project_id":"p"}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u"},"project_id":"p"}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":7}}"#,
            r#"{"auth":{"method":"token","token":"t","project_id":"p"}}"#,
            r#"{"auth":{"method":"token","token":""}}"#,
            r#"{"auth":{"method":"federated","project_id":"p","federated":{"access_token":"a","scope":{"kind":"system"}}}}"#,
            r#"{"auth":{"method":"federated","project_id":"p","federated":{"access_token":"a"},"scope":{"kind":"system"}}}"#,
            r#"{"auth":{"method":"federated","federated":{"access_token":"a"}}}"#,
            r#"{"auth":{"method":"federated","federated":{"access_token":"a","scope":{"kind":"system"},"extra":true}}}"#,
            r#"{"auth":{"method":"unknown","password":{"user_id":"u","password":"p"},"project_id":"p"}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"p"},"extra":true}"#,
            r#"{"auth":[]}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"p"},""#,
        ];
        for body in invalid {
            assert!(
                NativeTokenRequestV1::parse_strict(body.as_bytes()).is_err(),
                "expected invalid request: {body}"
            );
        }
    }

    #[test]
    fn request_id_is_generated_once_and_reused() {
        let mut parts = axum::http::Request::new(()).into_parts().0;
        let first = RequestId::from_parts(&mut parts);
        let second = RequestId::from_parts(&mut parts);
        assert_eq!(first.0, second.0);
        assert!(!first.0.is_empty());
    }

    #[test]
    fn request_id_accepts_bounded_safe_value_and_rejects_unsafe() {
        let mut request = axum::http::Request::new(());
        request
            .headers_mut()
            .insert("x-request-id", HeaderValue::from_static("client-42"));
        let mut parts = request.into_parts().0;
        assert_eq!(RequestId::from_parts(&mut parts).0, "client-42");

        let mut request = axum::http::Request::new(());
        request
            .headers_mut()
            .insert("x-request-id", HeaderValue::from_static("bad value"));
        let mut parts = request.into_parts().0;
        assert_ne!(RequestId::from_parts(&mut parts).0, "bad value");
    }
}

// ── TokenIssuer trait ──────────────────────────────────────────────────────

/// Lightweight IAM port used by the native identity endpoints.
#[async_trait::async_trait]
pub trait TokenIssuer: Send + Sync {
    /// Issues a token from a native token request.
    async fn issue_native(
        &self,
        request: &NativeTokenRequestV1,
    ) -> Result<(String, serde_json::Value), ProblemDetails>;

    /// Validates a bearer token and returns the canonical AuthContext.
    async fn auth_context(&self, token: &str) -> Result<AuthContext, ProblemDetails>;

    /// Discovers public project scopes for a validated external identity.
    async fn discover_federated_scopes(
        &self,
        _access_token: &str,
    ) -> Result<Vec<FederatedScopeDescriptor>, ProblemDetails> {
        Err(ProblemDetails::with_detail(
            crate::error::ErrorCode::NotAvailable,
            "federated scope discovery is not configured",
        ))
    }
}

// ── Bearer auth extractor ──────────────────────────────────────────────────

/// Extractor that validates a bearer token and provides the canonical
/// `AuthContext`.
///
/// Missing/malformed/invalid bearer → 401 application/problem+json.
/// Never returns 200 with authenticated=false.
#[derive(Debug, Clone)]
pub struct BearerAuth(pub AuthContext);

impl<S> FromRequestParts<S> for BearerAuth
where
    S: Send + Sync,
    NativeApiState: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let request_id = RequestId::from_parts(parts);
        let header = parts
            .headers
            .get("Authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                ProblemDetails::unauthorized()
                    .with_request_id(request_id.0.clone())
                    .into_response()
            })?;

        // Missing credentials are always an authentication failure.  Check
        // this before optional service configuration to avoid leaking a 503.
        let api_state = NativeApiState::from_ref(state);
        let Some(ref issuer) = api_state.token_issuer else {
            return Err(ProblemDetails::with_detail(
                crate::error::ErrorCode::NotAvailable,
                "IAM is not configured",
            )
            .with_request_id(request_id.0.clone())
            .into_response());
        };

        let token = header.strip_prefix("Bearer ").ok_or_else(|| {
            ProblemDetails::unauthorized()
                .with_request_id(request_id.0.clone())
                .into_response()
        })?;

        let ctx = issuer.auth_context(token).await.map_err(|_| {
            ProblemDetails::unauthorized()
                .with_request_id(request_id.0.clone())
                .into_response()
        })?;

        Ok(BearerAuth(ctx.with_request_id(request_id.0)))
    }
}
