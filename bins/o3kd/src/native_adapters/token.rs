use std::sync::Arc;
use std::time::SystemTime;

use o3k_native_api::{
    auth::{NativeCredentialV1, NativeTokenRequestV1, TokenIssuer},
    error::ProblemDetails,
};

/// Adapter for issuing native API tokens through the identity service.
pub struct TokenIssuerAdapter {
    pub service: Arc<o3k_identity::TokenService>,
    pub oidc_validator: Option<Arc<o3k_identity::oidc::OidcValidator>>,
    pub installation: o3k_native_api::installation::InstallationContext,
}

impl TokenIssuerAdapter {
    #[must_use]
    pub fn with_oidc_validator(
        mut self,
        validator: Arc<o3k_identity::oidc::OidcValidator>,
    ) -> Self {
        self.oidc_validator = Some(validator);
        self
    }
}

#[async_trait::async_trait]
impl TokenIssuer for TokenIssuerAdapter {
    async fn issue_native(
        &self,
        request: &NativeTokenRequestV1,
    ) -> Result<(String, serde_json::Value), ProblemDetails> {
        let credential = request
            .auth
            .credential()
            .map_err(ProblemDetails::bad_request)?;
        let verified_ea = self.installation.is_verified_early_access();
        // The strict non-EA gate runs before any durable snapshot refresh,
        // credential verification, or token issuance.
        if matches!(
            &credential,
            NativeCredentialV1::Password { system: true, .. }
        ) && !verified_ea
        {
            return Err(ProblemDetails::forbidden(None));
        }
        // Every native authentication/reauth/discovery path refreshes the
        // durable identity snapshot before using durable authority, so a
        // removed/disabled principal, project, credential, or operator
        // assignment is fenced immediately.
        let _ = self
            .service
            .reload_from_store()
            .await
            .map_err(|_| ProblemDetails::unauthorized())?;
        if let NativeCredentialV1::Federated {
            ref access_token,
            ref project_id,
            system,
        } = credential
        {
            let validator = self.oidc_validator.as_ref().ok_or_else(|| {
                ProblemDetails::with_detail(
                    o3k_native_api::error::ErrorCode::NotAvailable,
                    "federated identity is not configured",
                )
            })?;
            let identity = validator.validate(access_token).await.map_err(|error| {
                tracing::debug!(error = %error, "federated OIDC validation failed");
                ProblemDetails::unauthorized()
            })?;
            let issued = if system {
                self.service
                    .issue_federated_system(&identity, SystemTime::now())
            } else {
                self.service
                    .issue_federated(&identity, project_id, SystemTime::now())
            };
            return match issued {
                Ok((token, response)) => serde_json::to_value(response)
                    .map(|value| (token, value))
                    .map_err(|_| ProblemDetails::internal()),
                Err(_) => Err(ProblemDetails::unauthorized()),
            };
        }
        if let NativeCredentialV1::Password {
            user_id,
            password,
            system,
        } = credential
        {
            if system {
                return match self
                    .service
                    .issue_password_system(
                        &user_id,
                        &password,
                        SystemTime::now(),
                        std::time::Duration::from_secs(900),
                    )
                    .await
                {
                    Ok((token, response)) => serde_json::to_value(response)
                        .map(|value| (token, value))
                        .map_err(|_| ProblemDetails::internal()),
                    Err(_) => Err(ProblemDetails::unauthorized()),
                };
            }
            let Some(project_id) = request.auth.project_scope() else {
                return Err(ProblemDetails::unauthorized());
            };
            let token_req = o3k_identity::TokenRequest {
                auth: o3k_identity::Auth {
                    identity: o3k_identity::Identity {
                        methods: vec!["password".to_owned()],
                        password: Some(o3k_identity::PasswordIdentity {
                            user: o3k_identity::UserReference {
                                id: Some(user_id),
                                name: None,
                                domain: None,
                                password,
                            },
                        }),
                        token: None,
                    },
                    scope: Some(o3k_identity::ScopeRequest::Structured(
                        o3k_identity::StructuredScope {
                            project: Some(o3k_identity::ProjectReference {
                                id: Some(project_id.to_owned()),
                                name: None,
                                domain: None,
                            }),
                        },
                    )),
                },
            };
            let max_ttl = verified_ea.then(|| std::time::Duration::from_secs(900));
            return match self
                .service
                .issue_with_password_upgrade_max_ttl(&token_req, SystemTime::now(), max_ttl)
                .await
            {
                Ok((token, response)) => serde_json::to_value(response)
                    .map(|value| (token, value))
                    .map_err(|_| ProblemDetails::internal()),
                Err(_) => Err(ProblemDetails::unauthorized()),
            };
        }
        let NativeCredentialV1::Token { token } = credential else {
            return Err(ProblemDetails::bad_request("invalid native credential"));
        };
        let verified = self
            .service
            .verify(&token, SystemTime::now())
            .map_err(|_| ProblemDetails::unauthorized())?;
        let project_id = match verified.scope {
            o3k_identity::TokenScope::System => {
                // System-token native TokenAuth reauthentication preserves the
                // typed System scope/operator projection at the configured TTL
                // (not the EA 900-second password/project cap). `verify` above
                // already proved the presented token is a live System token
                // under the refreshed snapshot.
                return match self
                    .service
                    .reauthenticate_system(&token, SystemTime::now())
                {
                    Ok((token, response)) => serde_json::to_value(response)
                        .map(|value| (token, value))
                        .map_err(|_| ProblemDetails::internal()),
                    Err(_) => Err(ProblemDetails::unauthorized()),
                };
            }
            o3k_identity::TokenScope::Project(project_id) => project_id,
            o3k_identity::TokenScope::Unscoped => {
                return Err(ProblemDetails::unauthorized());
            }
        };
        let token_req = o3k_identity::TokenRequest {
            auth: o3k_identity::Auth {
                identity: o3k_identity::Identity {
                    methods: vec!["token".to_owned()],
                    password: None,
                    token: Some(o3k_identity::TokenIdentity { id: token }),
                },
                scope: Some(o3k_identity::ScopeRequest::Structured(
                    o3k_identity::StructuredScope {
                        project: Some(o3k_identity::ProjectReference {
                            id: Some(project_id),
                            name: None,
                            domain: None,
                        }),
                    },
                )),
            },
        };
        match self
            .service
            .issue_with_password_upgrade(&token_req, SystemTime::now())
            .await
        {
            Ok((token, response)) => serde_json::to_value(response)
                .map(|value| (token, value))
                .map_err(|_| ProblemDetails::internal()),
            Err(_) => Err(ProblemDetails::unauthorized()),
        }
    }

    async fn auth_context(&self, token: &str) -> Result<o3k_kernel::AuthContext, ProblemDetails> {
        // Every bearer verification re-checks the refreshed durable snapshot:
        // a disabled principal or removed operator-console assignment rejects
        // an already-issued token immediately.
        self.service
            .reload_from_store()
            .await
            .map_err(|_| ProblemDetails::unauthorized())?;
        self.service
            .auth_context(token, SystemTime::now())
            .map_err(|_| ProblemDetails::unauthorized())
    }

    async fn discover_federated_scopes(
        &self,
        access_token: &str,
    ) -> Result<Vec<o3k_native_api::auth::FederatedScopeDescriptor>, ProblemDetails> {
        let validator = self.oidc_validator.as_ref().ok_or_else(|| {
            ProblemDetails::with_detail(
                o3k_native_api::error::ErrorCode::NotAvailable,
                "federated identity is not configured",
            )
        })?;
        let identity = validator.validate(access_token).await.map_err(|error| {
            tracing::debug!(error = %error, "federated OIDC validation failed");
            ProblemDetails::unauthorized()
        })?;
        self.service
            .reload_from_store()
            .await
            .map_err(|_| ProblemDetails::unauthorized())?;
        self.service
            .discover_federated_scopes(&identity)
            .map(|scopes| {
                scopes
                    .into_iter()
                    .map(|scope| o3k_native_api::auth::FederatedScopeDescriptor {
                        id: scope.id,
                        kind: scope.kind.as_str().to_owned(),
                        name: scope.name,
                        domain_id: scope.domain_id,
                        can_request_token: scope.can_request_token,
                    })
                    .collect()
            })
            .map_err(|error| {
                tracing::debug!(error = %error, "federated scope discovery failed");
                ProblemDetails::unauthorized()
            })
    }
}

// ── ServerReader ──────────────────────────────────────────────────────────
