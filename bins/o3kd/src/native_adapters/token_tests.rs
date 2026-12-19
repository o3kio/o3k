//! SPEC-0052 check-12 token-exchange, System-model, EA TTL-cap, and
//! verification-fencing tests over the real identity snapshot, token issuer
//! adapter, and durable identity store. No mock issuer repeats the code under
//! test: every assertion crosses the real identity service and store.

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod token_workflow_tests {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use o3k_identity::{
        Auth, BootstrapConfig, Identity, PasswordIdentity, Secret, TokenRequest, TokenService,
        UserReference,
    };
    use o3k_kernel::{AuthContext, OwnershipScope, Principal, PrincipalId, ScopeId, ScopeKind};
    use o3k_native_api::auth::{NativeTokenRequestV1, TokenIssuer};
    use o3k_native_api::governance_admin::{
        CreateCredentialRequest, CreatePrincipalRequest, CreateProjectRequest,
        CredentialActionRequest, DisableIdentityRequest, GovernanceAdmin, IdentityKind,
        IssueProjectTokenRequest, MembershipAssignRequest,
    };
    use o3k_native_api::installation::{EarlyAccessInstallation, InstallationContext};
    use o3k_native_api::operator_bootstrap::{
        BootstrapOperatorRequest, OperatorBootstrap, OperatorBootstrapError,
    };
    use o3k_store::O3kStore;
    use o3k_store::governance::{GovernanceMutationRepository, GovernanceReadRepository};
    use o3k_store::port::service_repos::IdentityRepository;

    use crate::native_adapters::{
        GovernanceAdminAdapter, OperatorBootstrapAdapter, TokenIssuerAdapter,
    };

    const SIGNING_KEY: &str = "a-secure-signing-key-with-at-least-32-bytes";
    const INSTALLATION_ID: &str = "018f1f6d-7b7a-4cc2-9c1a-529c02c89a43";
    const SITE_ID: &str = "018f1f6d-7b7a-4cc2-9c1a-529c02c89a44";

    fn verified_ea() -> InstallationContext {
        InstallationContext::Verified(EarlyAccessInstallation {
            format: "o3k-installation-identity-v1".to_owned(),
            profile: "early-access-v1".to_owned(),
            authority: "installation-local".to_owned(),
            installation_id: INSTALLATION_ID.to_owned(),
            site_id: SITE_ID.to_owned(),
            release_version: "v0.4.1".to_owned(),
            release_artifact_sha256: "a".repeat(64),
        })
    }

    fn operator_context() -> AuthContext {
        AuthContext::new(
            Principal::User(o3k_kernel::UserPrincipal::new(
                PrincipalId::new_unchecked("operator-1"),
                "operator",
                None,
            )),
            OwnershipScope::new(
                ScopeId::new_unchecked("system"),
                ScopeKind::System,
                Some("System".to_owned()),
                None,
            ),
            vec!["operator".to_owned()],
            1,
            u64::MAX,
            "token-test-audit",
            "token-test-request",
            None,
        )
    }

    struct Fixture {
        store: Arc<O3kStore>,
        identity: Arc<TokenService>,
        bootstrap: OperatorBootstrapAdapter,
        admin: GovernanceAdminAdapter,
        issuer: TokenIssuerAdapter,
    }

    async fn testbed(installation: InstallationContext) -> Fixture {
        let sqlite = o3k_store::testkit::open_memory()
            .await
            .expect("open in-memory store");
        let store = Arc::new(O3kStore::Sqlite(sqlite));
        o3k_identity::seed_identity_defaults(
            store.as_ref() as &dyn IdentityRepository,
            &BootstrapConfig {
                catalog_endpoint: "http://127.0.0.1:8080".to_owned(),
                bootstrap_password: Secret::new("password".to_owned()),
                cinder_password: None,
                cinder_endpoint: None,
                pbkdf2_iterations: 1_000,
                extra_projects: Vec::new(),
            },
        )
        .await
        .expect("seed identity defaults");
        let identity = Arc::new(
            TokenService::load(
                store.clone() as Arc<dyn IdentityRepository>,
                Secret::new(SIGNING_KEY.to_owned()),
                Duration::from_secs(3600),
            )
            .await
            .expect("load token service"),
        );
        let bootstrap = OperatorBootstrapAdapter {
            store: store.clone(),
            password_hash_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        };
        let admin = GovernanceAdminAdapter {
            store: store.clone(),
            identity: Some(identity.clone()),
            password_hash_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        };
        let issuer = TokenIssuerAdapter {
            service: identity.clone(),
            oidc_validator: None,
            installation,
        };
        Fixture {
            store,
            identity,
            bootstrap,
            admin,
            issuer,
        }
    }

    struct Bootstrapped {
        principal_id: String,
        credential_id: String,
        assignment_id: String,
        secret: String,
    }

    async fn bootstrap_operator(fixture: &Fixture, request_id: &str) -> Bootstrapped {
        let request = BootstrapOperatorRequest {
            request_id: request_id.to_owned(),
            installation_id: INSTALLATION_ID.to_owned(),
            site_id: SITE_ID.to_owned(),
            operator_name: "Initial Operator".to_owned(),
        };
        let response = fixture
            .bootstrap
            .bootstrap_initial_operator(&request, &request.fingerprint(), "corr-bootstrap")
            .await
            .expect("bootstrap initial operator");
        Bootstrapped {
            principal_id: response["principal"]["id"]
                .as_str()
                .expect("principal id")
                .to_owned(),
            credential_id: response["credential"]["id"]
                .as_str()
                .expect("credential id")
                .to_owned(),
            assignment_id: response["operator_assignment"]["id"]
                .as_str()
                .expect("assignment id")
                .to_owned(),
            secret: response["secret"]
                .as_str()
                .expect("one-time secret")
                .to_owned(),
        }
    }

    fn to_body<T: serde::Serialize>(request: &T) -> serde_json::Value {
        serde_json::to_value(request).expect("serialize request")
    }

    struct Member {
        project_id: String,
        principal_id: String,
        credential_id: String,
        secret: String,
    }

    async fn provision_member(fixture: &Fixture, tag: &str) -> Member {
        let project_request = CreateProjectRequest {
            request_id: format!("{tag}-project"),
            name: format!("qa-{tag}-project"),
            domain_id: None,
            description: None,
        };
        let project = fixture
            .admin
            .create_project(
                &operator_context(),
                &project_request,
                &to_body(&project_request),
            )
            .await
            .expect("create project");
        let principal_request = CreatePrincipalRequest {
            request_id: format!("{tag}-principal"),
            name: format!("qa-{tag}-user"),
            domain_id: None,
            email: None,
        };
        let principal = fixture
            .admin
            .create_principal(
                &operator_context(),
                &principal_request,
                &to_body(&principal_request),
            )
            .await
            .expect("create principal");
        let project_id = project["project"]["id"].as_str().unwrap().to_owned();
        let principal_id = principal["principal"]["id"].as_str().unwrap().to_owned();
        let credential_request = CreateCredentialRequest {
            request_id: format!("{tag}-credential"),
            principal_id: principal_id.clone(),
            kind: None,
        };
        let credential = fixture
            .admin
            .create_credential(
                &operator_context(),
                &credential_request,
                &to_body(&credential_request),
            )
            .await
            .expect("create credential");
        let credential_id = credential["credential"]["id"].as_str().unwrap().to_owned();
        let secret = credential["secret"].as_str().unwrap().to_owned();
        let membership_request = MembershipAssignRequest {
            request_id: format!("{tag}-membership"),
            principal_id: principal_id.clone(),
            project_id: project_id.clone(),
            role_id: "member".to_owned(),
        };
        fixture
            .admin
            .assign_membership(
                &operator_context(),
                &membership_request,
                &to_body(&membership_request),
            )
            .await
            .expect("assign membership");
        Member {
            project_id,
            principal_id,
            credential_id,
            secret,
        }
    }

    fn password_system_body(user_id: &str, password: &str) -> NativeTokenRequestV1 {
        let value = serde_json::json!({
            "auth": {
                "method": "password",
                "password": {"user_id": user_id, "password": password},
                "scope": {"kind": "system"}
            }
        });
        NativeTokenRequestV1::parse_strict(
            serde_json::to_vec(&value).expect("encode body").as_slice(),
        )
        .expect("strict password-system request")
    }

    fn password_project_body(
        user_id: &str,
        password: &str,
        project_id: &str,
    ) -> NativeTokenRequestV1 {
        let value = serde_json::json!({
            "auth": {
                "method": "password",
                "password": {"user_id": user_id, "password": password},
                "project_id": project_id
            }
        });
        NativeTokenRequestV1::parse_strict(
            serde_json::to_vec(&value).expect("encode body").as_slice(),
        )
        .expect("strict password-project request")
    }

    fn token_reauth_body(token: &str) -> NativeTokenRequestV1 {
        let value = serde_json::json!({
            "auth": {"method": "token", "token": token}
        });
        NativeTokenRequestV1::parse_strict(
            serde_json::to_vec(&value).expect("encode body").as_slice(),
        )
        .expect("strict token request")
    }

    fn assert_ttl(token: &str, identity: &TokenService, expected_max: u64) {
        let verified = identity
            .verify(token, SystemTime::now())
            .expect("token verifies");
        let ttl = verified.expires - verified.issued;
        assert!(ttl > 0, "TTL must be positive");
        assert!(
            ttl <= expected_max,
            "TTL {ttl} exceeds bound {expected_max}"
        );
    }

    fn governance_audit(
        tag: &str,
        action: &str,
        resource_type: &str,
        resource_id: Option<&str>,
    ) -> o3k_store::AuditEventRecord {
        o3k_store::AuditEventRecord {
            event_id: format!("token-test-audit-{tag}-{}", uuid::Uuid::now_v7()),
            timestamp: "2026-12-18T00:00:00Z".to_owned(),
            request_id: format!("token-test-request-{tag}"),
            audit_id: "token-test-audit".to_owned(),
            principal_id: "operator".to_owned(),
            principal_kind: "user".to_owned(),
            effective_scope: "system".to_owned(),
            effective_scope_kind: "system".to_owned(),
            service: "governance".to_owned(),
            action: action.to_owned(),
            resource_type: Some(resource_type.to_owned()),
            resource_id: resource_id.map(str::to_owned),
            owner_scope: None,
            owner_scope_kind: None,
            operation_id: None,
            outcome: "succeeded".to_owned(),
            reason_category: None,
        }
    }

    #[tokio::test]
    async fn system_token_reauth_preserves_typed_system_and_fences_disabled_authority() {
        let fixture = testbed(verified_ea()).await;
        let operator = bootstrap_operator(&fixture, "system-reauth").await;
        let (system_token, _) = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect("issue System token");
        let (reauth_token, response) = fixture
            .issuer
            .issue_native(&token_reauth_body(&system_token))
            .await
            .expect("enabled System TokenAuth reauthentication succeeds");
        assert_ne!(reauth_token, system_token);

        let details = &response["token"];
        assert!(details.get("id").is_none());
        assert!(details.get("project").is_none());
        assert_eq!(details["methods"], serde_json::json!(["token"]));
        assert_eq!(details["system"], serde_json::json!({"all": true}));
        assert_eq!(
            details["roles"],
            serde_json::json!([{"id": "operator-console", "name": "operator"}])
        );
        assert_eq!(details["catalog"], serde_json::json!([]));
        assert_eq!(details["user"]["id"], operator.principal_id);
        assert_eq!(
            details["user"]["domain"],
            serde_json::json!({"id": "default", "name": "Default"})
        );
        assert!(details["user"]["password_expires_at"].is_null());

        let verified = fixture
            .identity
            .verify(&reauth_token, SystemTime::now())
            .expect("reauthenticated System token verifies");
        assert_eq!(verified.method, "token");
        assert_eq!(verified.scope, o3k_identity::TokenScope::System);
        assert_eq!(
            verified.expires - verified.issued,
            3600,
            "native TokenAuth System reauth uses configured TTL, not EA cap"
        );
        let context = fixture
            .issuer
            .auth_context(&reauth_token)
            .await
            .expect("reauthenticated System bearer context");
        assert_eq!(context.effective_scope().kind(), ScopeKind::System);
        assert_eq!(context.roles(), ["operator"]);

        // A project-scoped token is not accepted by the System reauth method
        // (the project native TokenAuth path itself remains unchanged).
        let member = provision_member(&fixture, "system-reauth-project").await;
        let (project_token, _) = fixture
            .issuer
            .issue_native(&password_project_body(
                &member.principal_id,
                &member.secret,
                &member.project_id,
            ))
            .await
            .expect("issue project token");
        assert!(matches!(
            fixture
                .identity
                .reauthenticate_system(&project_token, SystemTime::now()),
            Err(o3k_identity::AuthError::Unauthorized)
        ));
        fixture
            .issuer
            .issue_native(&token_reauth_body(&project_token))
            .await
            .expect("project TokenAuth path behavior unchanged");

        // Unscoped tokens fail closed 401 on native TokenAuth.
        let unscoped_request = TokenRequest {
            auth: Auth {
                identity: Identity {
                    methods: vec!["password".to_owned()],
                    password: Some(PasswordIdentity {
                        user: UserReference {
                            id: Some(member.principal_id.clone()),
                            name: None,
                            domain: None,
                            password: member.secret.clone(),
                        },
                    }),
                    token: None,
                },
                scope: None,
            },
        };
        let (unscoped_token, _) = fixture
            .identity
            .issue_with_password_upgrade(&unscoped_request, SystemTime::now())
            .await
            .expect("issue unscoped token");
        let error = fixture
            .issuer
            .issue_native(&token_reauth_body(&unscoped_token))
            .await
            .expect_err("unscoped TokenAuth fails closed");
        assert_eq!(error.status, 401);
        assert_eq!(error.code, "UNAUTHORIZED");

        // Disabling the principal directly in durable storage (without a
        // TokenService snapshot reload) is fenced by issue_native's reload.
        let fixture = testbed(verified_ea()).await;
        let operator = bootstrap_operator(&fixture, "system-reauth-principal").await;
        let (system_token, _) = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect("issue System token");
        let mut user = fixture
            .store
            .list_keystone_users()
            .await
            .expect("list users")
            .into_iter()
            .find(|user| user.id == operator.principal_id)
            .expect("operator user");
        user.enabled = false;
        fixture
            .store
            .insert_keystone_user(&user)
            .await
            .expect("disable principal durably");
        fixture
            .identity
            .verify(&system_token, SystemTime::now())
            .expect("cached snapshot is stale before adapter reload");
        let error = fixture
            .issuer
            .issue_native(&token_reauth_body(&system_token))
            .await
            .expect_err("disabled principal fences System TokenAuth reauth");
        assert_eq!(error.status, 401);
        assert_eq!(error.code, "UNAUTHORIZED");

        // Removing the operator-console assignment durably fences reauth.
        let fixture = testbed(verified_ea()).await;
        let operator = bootstrap_operator(&fixture, "system-reauth-remove").await;
        let (system_token, _) = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect("issue System token");
        let removed = fixture
            .store
            .delete_operator_assignment_with_audit(
                &operator.assignment_id,
                &governance_audit(
                    "remove-operator-assignment",
                    "governance:ManageOperatorAssignment",
                    "governance:operator_assignment",
                    Some(&operator.assignment_id),
                ),
            )
            .await
            .expect("remove operator assignment durably");
        assert!(removed);
        fixture
            .identity
            .verify(&system_token, SystemTime::now())
            .expect("cached snapshot is stale before adapter reload");
        let error = fixture
            .issuer
            .issue_native(&token_reauth_body(&system_token))
            .await
            .expect_err("removed assignment fences System TokenAuth reauth");
        assert_eq!(error.status, 401);
        assert_eq!(error.code, "UNAUTHORIZED");

        // Disabling the Default domain durably fences reauth.
        let fixture = testbed(verified_ea()).await;
        let operator = bootstrap_operator(&fixture, "system-reauth-domain").await;
        let (system_token, _) = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect("issue System token");
        fixture
            .store
            .insert_keystone_domain(&o3k_store::KeystoneDomainRecord {
                id: "default".to_owned(),
                name: "Default".to_owned(),
                description: Some("Default domain".to_owned()),
                enabled: false,
                created_at: "2026-12-18T00:00:00Z".to_owned(),
            })
            .await
            .expect("disable Default domain durably");
        fixture
            .identity
            .verify(&system_token, SystemTime::now())
            .expect("cached snapshot is stale before adapter reload");
        let error = fixture
            .issuer
            .issue_native(&token_reauth_body(&system_token))
            .await
            .expect_err("disabled Default domain fences System TokenAuth reauth");
        assert_eq!(error.status, 401);
        assert_eq!(error.code, "UNAUTHORIZED");
    }

    #[tokio::test]
    async fn ea_password_system_token_model_and_non_enumerating_rejections() {
        let fixture = testbed(verified_ea()).await;
        let operator = bootstrap_operator(&fixture, "model-bootstrap").await;

        let (token, response) = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect("issue System token");
        assert_ttl(&token, &fixture.identity, 900);

        let details = &response["token"];
        assert!(details.get("id").is_none());
        assert!(details.get("project").is_none());
        assert_eq!(details["methods"], serde_json::json!(["password"]));
        assert_eq!(details["system"], serde_json::json!({"all": true}));
        assert_eq!(
            details["roles"],
            serde_json::json!([{"id": "operator-console", "name": "operator"}])
        );
        assert_eq!(details["catalog"], serde_json::json!([]));
        assert_eq!(details["user"]["id"], operator.principal_id);
        assert_eq!(details["user"]["name"], "Initial Operator");
        assert_eq!(
            details["user"]["domain"],
            serde_json::json!({"id": "default", "name": "Default"})
        );
        assert!(details["user"]["password_expires_at"].is_null());

        let context = fixture
            .issuer
            .auth_context(&token)
            .await
            .expect("System bearer context");
        assert!(matches!(context.principal(), Principal::User(_)));
        assert_eq!(context.principal().id().as_str(), operator.principal_id);
        assert_eq!(context.effective_scope().kind(), ScopeKind::System);
        assert_eq!(context.effective_scope().id().as_str(), "system");
        assert_eq!(context.roles(), ["operator"]);

        let verified = fixture
            .identity
            .verify(&token, SystemTime::now())
            .expect("verified token claims");
        assert_eq!(verified.method, "password");
        assert_eq!(verified.scope, o3k_identity::TokenScope::System);

        // Every missing/invalid prerequisite is the same non-enumerating 401.
        let mut failures = Vec::new();
        for request in [
            password_system_body(&operator.principal_id, "wrong-password"),
            password_system_body("unknown-principal", &operator.secret),
            password_system_body("admin", "password"),
            password_system_body("bootstrap-user", "password"),
        ] {
            let error = fixture
                .issuer
                .issue_native(&request)
                .await
                .expect_err("must reject");
            failures.push((error.status, error.code));
        }
        for (status, code) in &failures {
            assert_eq!(*status, 401);
            assert_eq!(code, "UNAUTHORIZED");
        }

        // Disabling the principal is likewise rejected by both new exchanges
        // and already-issued bearer verification.
        let disable = DisableIdentityRequest {
            request_id: "model-disable-principal".to_owned(),
            kind: IdentityKind::Principal,
            id: operator.principal_id.clone(),
        };
        fixture
            .admin
            .disable_identity(&operator_context(), &disable, &to_body(&disable))
            .await
            .expect("disable principal");
        let error = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect_err("disabled principal cannot exchange");
        assert_eq!(error.status, 401);
        assert_eq!(error.code, "UNAUTHORIZED");
        let context_error = fixture
            .issuer
            .auth_context(&token)
            .await
            .expect_err("disabled principal token is fenced");
        assert_eq!(context_error.status, 401);
    }

    #[tokio::test]
    async fn ea_password_system_gate_is_strict_for_non_ea_and_unverified() {
        for installation in [
            InstallationContext::NotEarlyAccess,
            InstallationContext::UnverifiedEarlyAccess,
        ] {
            let fixture = testbed(installation).await;
            let operator = bootstrap_operator(&fixture, "gate-bootstrap").await;
            // The profile gate is evaluated before durable snapshot reload and
            // credential verification: both a valid credential and malformed
            // credential material receive the same 403.
            for request in [
                password_system_body(&operator.principal_id, &operator.secret),
                password_system_body(&operator.principal_id, "wrong-password"),
                password_system_body("unknown-principal", &operator.secret),
            ] {
                let error = fixture
                    .issuer
                    .issue_native(&request)
                    .await
                    .expect_err("non-EA password System must fail closed");
                assert_eq!(error.status, 403);
                assert_eq!(error.code, "FORBIDDEN");
            }
        }
    }

    #[tokio::test]
    async fn token_reauth_reloads_durable_snapshot_and_fences_disabled_principal() {
        let fixture = testbed(verified_ea()).await;
        let member = provision_member(&fixture, "reauth-fence").await;
        let (project_token, _) = fixture
            .issuer
            .issue_native(&password_project_body(
                &member.principal_id,
                &member.secret,
                &member.project_id,
            ))
            .await
            .expect("issue native project token");
        // Sanity: reauthentication succeeds while the principal is enabled.
        fixture
            .issuer
            .issue_native(&token_reauth_body(&project_token))
            .await
            .expect("reauth while enabled");

        let disable = DisableIdentityRequest {
            request_id: "reauth-fence-disable".to_owned(),
            kind: IdentityKind::Principal,
            id: member.principal_id.clone(),
        };
        fixture
            .admin
            .disable_identity(&operator_context(), &disable, &to_body(&disable))
            .await
            .expect("disable principal");
        // The cached snapshot still contains the enabled principal until the
        // adapter refreshes it from the durable store; reauthentication must
        // reload inside issue_native and reject the now-disabled principal.
        let error = fixture
            .issuer
            .issue_native(&token_reauth_body(&project_token))
            .await
            .expect_err("TokenAuth reauth must reload durable snapshot and fence");
        assert_eq!(error.status, 401);
        assert_eq!(error.code, "UNAUTHORIZED");
        let context_error = fixture
            .issuer
            .auth_context(&project_token)
            .await
            .expect_err("bearer verification must also fence");
        assert_eq!(context_error.status, 401);
    }

    #[tokio::test]
    async fn ea_ttl_cap_covers_the_three_native_variants_only() {
        let fixture = testbed(verified_ea()).await;
        let operator = bootstrap_operator(&fixture, "ttl-bootstrap").await;
        let (system_token, _) = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect("issue password System");
        assert_ttl(&system_token, &fixture.identity, 900);

        let member = provision_member(&fixture, "ttl").await;
        let (project_password_token, response) = fixture
            .issuer
            .issue_native(&password_project_body(
                &member.principal_id,
                &member.secret,
                &member.project_id,
            ))
            .await
            .expect("issue native password project token");
        assert_ttl(&project_password_token, &fixture.identity, 900);
        assert_eq!(
            response["token"]["methods"],
            serde_json::json!(["password"])
        );

        let governance_request = IssueProjectTokenRequest {
            request_id: "ttl-governance-token".to_owned(),
            principal_id: member.principal_id.clone(),
            project_id: member.project_id.clone(),
        };
        let issued = fixture
            .admin
            .issue_project_token(
                &operator_context(),
                &governance_request,
                &to_body(&governance_request),
            )
            .await
            .expect("issue governance project token");
        let governance_token = issued["token"].as_str().expect("token");
        let issued_at = issued["issued_at"].as_u64().expect("issued_at");
        let expires_at = issued["expires_at"].as_u64().expect("expires_at");
        assert!(expires_at > issued_at);
        assert!(expires_at - issued_at <= 900);
        assert_ttl(governance_token, &fixture.identity, 900);

        // Native TokenAuth reauthentication is not covered by the cap.
        let (reauth_token, _) = fixture
            .issuer
            .issue_native(&token_reauth_body(&project_password_token))
            .await
            .expect("native token reauthentication");
        let reauth = fixture
            .identity
            .verify(&reauth_token, SystemTime::now())
            .expect("reauth token verifies");
        assert_eq!(reauth.expires - reauth.issued, 3600);

        // Keystone password issuance retains the configured 3600-second TTL.
        let keystone = o3k_identity::TokenRequest {
            auth: o3k_identity::Auth {
                identity: o3k_identity::Identity {
                    methods: vec!["password".to_owned()],
                    token: None,
                    password: Some(o3k_identity::PasswordIdentity {
                        user: o3k_identity::UserReference {
                            id: Some(member.principal_id.clone()),
                            name: None,
                            domain: None,
                            password: member.secret.clone(),
                        },
                    }),
                },
                scope: Some(o3k_identity::ScopeRequest::Structured(
                    o3k_identity::StructuredScope {
                        project: Some(o3k_identity::ProjectReference {
                            id: Some(member.project_id.clone()),
                            name: None,
                            domain: None,
                        }),
                    },
                )),
            },
        };
        let (keystone_token, _) = fixture
            .identity
            .issue_with_password_upgrade(&keystone, SystemTime::now())
            .await
            .expect("keystone password exchange");
        let keystone_verified = fixture
            .identity
            .verify(&keystone_token, SystemTime::now())
            .expect("keystone token verifies");
        assert_eq!(keystone_verified.expires - keystone_verified.issued, 3600);

        let _ = member.credential_id;
    }

    #[tokio::test]
    async fn non_ea_native_project_ttls_are_unchanged() {
        let fixture = testbed(InstallationContext::NotEarlyAccess).await;
        let member = provision_member(&fixture, "nonea").await;
        let (token, _) = fixture
            .issuer
            .issue_native(&password_project_body(
                &member.principal_id,
                &member.secret,
                &member.project_id,
            ))
            .await
            .expect("non-EA password project token");
        let verified = fixture
            .identity
            .verify(&token, SystemTime::now())
            .expect("token verifies");
        assert_eq!(verified.expires - verified.issued, 3600);

        let governance_request = IssueProjectTokenRequest {
            request_id: "nonea-governance-token".to_owned(),
            principal_id: member.principal_id.clone(),
            project_id: member.project_id.clone(),
        };
        let issued = fixture
            .admin
            .issue_project_token(
                &operator_context(),
                &governance_request,
                &to_body(&governance_request),
            )
            .await
            .expect("non-EA governance token");
        let issued_at = issued["issued_at"].as_u64().expect("issued_at");
        let expires_at = issued["expires_at"].as_u64().expect("expires_at");
        // Governance token issuance was already bounded to 900 seconds before
        // the EA amendment; verify the non-EA behavior did not widen.
        assert!(expires_at > issued_at);
        assert!(expires_at - issued_at <= 900);
    }

    #[tokio::test]
    async fn system_verification_fences_principal_and_assignment_but_not_credential_only_disable() {
        // Credential-only disable blocks new exchanges while the issued token
        // remains valid until its recorded expiry.
        let fixture = testbed(verified_ea()).await;
        let operator = bootstrap_operator(&fixture, "fence-cred").await;
        let (token, _) = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect("issue System token");
        let disable_credential = CredentialActionRequest {
            request_id: "fence-cred-disable".to_owned(),
        };
        fixture
            .admin
            .disable_credential(
                &operator_context(),
                &operator.credential_id,
                &disable_credential,
                &to_body(&disable_credential),
            )
            .await
            .expect("disable credential");
        let error = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect_err("disabled credential cannot exchange");
        assert_eq!(error.status, 401);
        assert_eq!(error.code, "UNAUTHORIZED");
        assert_ttl(&token, &fixture.identity, 900);
        let context = fixture
            .issuer
            .auth_context(&token)
            .await
            .expect("credential-only disable keeps issued token until exp");
        assert_eq!(context.effective_scope().kind(), ScopeKind::System);

        // Assignment disable immediately fences the already-issued token.
        let fixture = testbed(verified_ea()).await;
        let operator = bootstrap_operator(&fixture, "fence-assign").await;
        let (token, _) = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect("issue System token");
        fixture
            .store
            .set_operator_assignment_enabled(&operator.assignment_id, false)
            .await
            .expect("disable operator assignment");
        let error = fixture
            .issuer
            .auth_context(&token)
            .await
            .expect_err("assignment disable fences existing token");
        assert_eq!(error.status, 401);
        assert_eq!(error.code, "UNAUTHORIZED");
        let error = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect_err("assignment disable blocks new System exchange");
        assert_eq!(error.status, 401);

        // Principal disable fences both existing and new authority.
        let fixture = testbed(verified_ea()).await;
        let operator = bootstrap_operator(&fixture, "fence-principal").await;
        let (token, _) = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect("issue System token");
        let disable = DisableIdentityRequest {
            request_id: "fence-principal-disable".to_owned(),
            kind: IdentityKind::Principal,
            id: operator.principal_id.clone(),
        };
        fixture
            .admin
            .disable_identity(&operator_context(), &disable, &to_body(&disable))
            .await
            .expect("disable principal");
        let error = fixture
            .issuer
            .auth_context(&token)
            .await
            .expect_err("principal disable fences existing token");
        assert_eq!(error.status, 401);
        assert_eq!(error.code, "UNAUTHORIZED");
        let error = fixture
            .issuer
            .issue_native(&password_system_body(
                &operator.principal_id,
                &operator.secret,
            ))
            .await
            .expect_err("principal disable blocks new System exchange");
        assert_eq!(error.status, 401);
    }

    #[tokio::test]
    async fn bootstrap_rejection_and_duplicate_name_are_non_enumerating() {
        let fixture = testbed(verified_ea()).await;
        let first = bootstrap_operator(&fixture, "dup-bootstrap").await;
        let duplicate = BootstrapOperatorRequest {
            request_id: "dup-other-key".to_owned(),
            installation_id: INSTALLATION_ID.to_owned(),
            site_id: SITE_ID.to_owned(),
            operator_name: "Initial Operator".to_owned(),
        };
        assert!(matches!(
            fixture
                .bootstrap
                .bootstrap_initial_operator(&duplicate, &duplicate.fingerprint(), "corr-duplicate")
                .await,
            Err(OperatorBootstrapError::Conflict)
        ));
        let _ = first;

        let admin_name = BootstrapOperatorRequest {
            request_id: "dup-admin-key".to_owned(),
            installation_id: INSTALLATION_ID.to_owned(),
            site_id: SITE_ID.to_owned(),
            operator_name: "admin".to_owned(),
        };
        assert!(matches!(
            fixture
                .bootstrap
                .bootstrap_initial_operator(
                    &admin_name,
                    &admin_name.fingerprint(),
                    "corr-admin-duplicate"
                )
                .await,
            Err(OperatorBootstrapError::Conflict)
        ));

        // The strict request union rejects cross-method members before any
        // issuer dispatch; all four valid variants parse.
        let valid = [
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"p"}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"scope":{"kind":"system"}}}"#,
            r#"{"auth":{"method":"token","token":"token-value"}}"#,
            r#"{"auth":{"method":"federated","project_id":"p","federated":{"access_token":"access"}}}"#,
            r#"{"auth":{"method":"federated","federated":{"access_token":"access","scope":{"kind":"system"}}}}"#,
        ];
        for body in valid {
            assert!(
                NativeTokenRequestV1::parse_strict(body.as_bytes()).is_ok(),
                "expected valid request: {body}"
            );
        }
        let invalid = [
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"},"project_id":"p"},"scope":{"kind":"system"}}"#,
            r#"{"auth":{"method":"password","password":{"user_id":"u","password":"p"}}}"#,
            r#"{"auth":{"method":"token","token":"t","project_id":"p"}}"#,
            r#"{"auth":{"method":"federated","project_id":"p","federated":{"access_token":"a","scope":{"kind":"system"}}}}"#,
            r#"{"auth":{"method":"federated","federated":{"access_token":"a"}}}"#,
            r#"{"auth":{"method":"unknown"}}"#,
        ];
        for body in invalid {
            assert!(
                NativeTokenRequestV1::parse_strict(body.as_bytes()).is_err(),
                "expected invalid request: {body}"
            );
        }
    }

    #[tokio::test]
    async fn governance_request_retry_across_store_reopen_is_durable_and_secret_free() {
        let path = std::env::temp_dir().join(format!(
            "o3k-token-retry-{}-{}.sqlite",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let _ = std::fs::remove_file(&path);
        let sqlite = o3k_store::testkit::open_file(&path)
            .await
            .expect("open file store");
        let store = Arc::new(O3kStore::Sqlite(sqlite));
        o3k_identity::seed_identity_defaults(
            store.as_ref() as &dyn IdentityRepository,
            &BootstrapConfig {
                catalog_endpoint: "http://127.0.0.1:8080".to_owned(),
                bootstrap_password: Secret::new("password".to_owned()),
                cinder_password: None,
                cinder_endpoint: None,
                pbkdf2_iterations: 1_000,
                extra_projects: Vec::new(),
            },
        )
        .await
        .expect("seed defaults");
        let identity = Arc::new(
            TokenService::load(
                store.clone() as Arc<dyn IdentityRepository>,
                Secret::new(SIGNING_KEY.to_owned()),
                Duration::from_secs(3600),
            )
            .await
            .expect("load identity"),
        );
        let admin = GovernanceAdminAdapter {
            store: store.clone(),
            identity: Some(identity),
            password_hash_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        };
        let request = CreateProjectRequest {
            request_id: "reopen-project".to_owned(),
            name: "qa-reopen-project".to_owned(),
            domain_id: None,
            description: None,
        };
        let first = admin
            .create_project(&operator_context(), &request, &to_body(&request))
            .await
            .expect("create project");
        let projects_after_create = store
            .list_governance_projects_page(None, 100)
            .await
            .expect("list projects")
            .items;
        assert_eq!(
            projects_after_create
                .iter()
                .filter(|project| project.name == "qa-reopen-project")
                .count(),
            1
        );
        drop(admin);
        drop(store);

        // Reopen the same durable SQLite file with fresh service/adapter.
        let reopened_sqlite = o3k_store::testkit::open_file(&path)
            .await
            .expect("reopen file store");
        let reopened = Arc::new(O3kStore::Sqlite(reopened_sqlite));
        let identity = Arc::new(
            TokenService::load(
                reopened.clone() as Arc<dyn IdentityRepository>,
                Secret::new(SIGNING_KEY.to_owned()),
                Duration::from_secs(3600),
            )
            .await
            .expect("load reopened identity"),
        );
        let admin = GovernanceAdminAdapter {
            store: reopened.clone(),
            identity: Some(identity),
            password_hash_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        };
        let replay = admin
            .create_project(&operator_context(), &request, &to_body(&request))
            .await
            .expect("replay after reopen");
        assert_eq!(replay, first);
        let conflict_request = CreateProjectRequest {
            request_id: "reopen-project".to_owned(),
            name: "qa-other-project".to_owned(),
            domain_id: None,
            description: None,
        };
        assert!(matches!(
            admin
                .create_project(
                    &operator_context(),
                    &conflict_request,
                    &to_body(&conflict_request)
                )
                .await,
            Err(o3k_native_api::governance_admin::GovernanceAdminError::Conflict)
        ));
        let projects_after_replay = reopened
            .list_governance_projects_page(None, 100)
            .await
            .expect("list projects")
            .items;
        assert_eq!(projects_after_replay, projects_after_create);
        drop(admin);
        drop(reopened);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }
}
