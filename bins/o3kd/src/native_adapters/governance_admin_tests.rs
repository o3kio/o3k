//! SPEC-0052 check 12 adapter tests: the bounded native administrative IAM
//! workflow exercised against a real durable store and the real identity
//! snapshot. These tests prove the authority boundary the issue is about:
//! durable replay, at-most-once secret disclosure, TTL bounds, membership and
//! disable semantics, and secret-free audit — not mock repetitions.

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod governance_admin_workflow_tests {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use o3k_identity::{BootstrapConfig, Secret, TokenService};
    use o3k_kernel::{
        AuditQuery, AuthContext, DurableAuditRepository, OwnershipScope, Principal, PrincipalId,
        ScopeId, ScopeKind, UserPrincipal,
    };
    use o3k_native_api::governance_admin::{
        CreateCredentialRequest, CreatePrincipalRequest, CreateProjectRequest,
        CredentialActionRequest, DisableIdentityRequest, GovernanceAdmin, GovernanceAdminError,
        IdentityKind, IssueProjectTokenRequest, MembershipAssignRequest, MembershipRemoveRequest,
    };
    use o3k_store::governance::{
        GOVERNANCE_CREDENTIAL_KIND_PASSWORD, GOVERNANCE_CREDENTIAL_STATUS_ACTIVE,
        GOVERNANCE_DISCLOSURE_COMMITTED,
    };
    use o3k_store::port::service_repos::IdentityRepository;
    use o3k_store::{
        GovernanceCredentialRecord, GovernanceMutationRepository, GovernanceReadRepository,
        GovernanceRequestRecord, O3kStore,
    };

    use crate::native_adapters::GovernanceAdminAdapter;

    const SIGNING_KEY: &str = "a-secure-signing-key-with-at-least-32-bytes";

    async fn system_audit_page(store: &O3kStore) -> Vec<o3k_kernel::AuditEvent> {
        let query = AuditQuery {
            scope: OwnershipScope::new(
                ScopeId::new_unchecked("system"),
                ScopeKind::System,
                None,
                None,
            ),
            after_event_id: None,
            event_id: None,
            limit: 100,
            service: None,
            action: None,
            outcome: None,
            resource_type: None,
            resource_id: None,
            operation_id: None,
            principal_id: None,
            request_id: None,
            audit_id: None,
            from_timestamp: None,
            until_timestamp: None,
        };
        store.page(&query).await.expect("list audit events").events
    }

    fn operator_context() -> AuthContext {
        AuthContext::new(
            Principal::User(UserPrincipal::new(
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
            "audit-test",
            "request-test",
            None,
        )
    }

    async fn testbed() -> (Arc<O3kStore>, GovernanceAdminAdapter, Arc<TokenService>) {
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
        let adapter = GovernanceAdminAdapter {
            store: store.clone(),
            identity: Some(identity.clone()),
            password_hash_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
        };
        (store, adapter, identity)
    }

    fn to_body<T: serde::Serialize>(request: &T) -> serde_json::Value {
        serde_json::to_value(request).expect("serialize request")
    }

    async fn create_test_project(
        adapter: &GovernanceAdminAdapter,
        request_id: &str,
        name: &str,
    ) -> serde_json::Value {
        let request = CreateProjectRequest {
            request_id: request_id.to_owned(),
            name: name.to_owned(),
            domain_id: None,
            description: None,
        };
        adapter
            .create_project(&operator_context(), &request, &to_body(&request))
            .await
            .expect("create project")
    }

    async fn create_test_principal(
        adapter: &GovernanceAdminAdapter,
        request_id: &str,
        name: &str,
    ) -> serde_json::Value {
        let request = CreatePrincipalRequest {
            request_id: request_id.to_owned(),
            name: name.to_owned(),
            domain_id: None,
            email: None,
        };
        adapter
            .create_principal(&operator_context(), &request, &to_body(&request))
            .await
            .expect("create principal")
    }

    async fn register_credential(
        adapter: &GovernanceAdminAdapter,
        request_id: &str,
        principal_id: &str,
    ) -> serde_json::Value {
        let request = CreateCredentialRequest {
            request_id: request_id.to_owned(),
            principal_id: principal_id.to_owned(),
            kind: None,
        };
        adapter
            .create_credential(&operator_context(), &request, &to_body(&request))
            .await
            .expect("create credential")
    }

    async fn assign_membership(
        adapter: &GovernanceAdminAdapter,
        request_id: &str,
        principal_id: &str,
        project_id: &str,
    ) -> serde_json::Value {
        let request = MembershipAssignRequest {
            request_id: request_id.to_owned(),
            principal_id: principal_id.to_owned(),
            project_id: project_id.to_owned(),
            role_id: "member".to_owned(),
        };
        adapter
            .assign_membership(&operator_context(), &request, &to_body(&request))
            .await
            .expect("assign membership")
    }

    async fn issue_token(
        adapter: &GovernanceAdminAdapter,
        request_id: &str,
        principal_id: &str,
        project_id: &str,
    ) -> serde_json::Value {
        let request = IssueProjectTokenRequest {
            request_id: request_id.to_owned(),
            principal_id: principal_id.to_owned(),
            project_id: project_id.to_owned(),
        };
        adapter
            .issue_project_token(&operator_context(), &request, &to_body(&request))
            .await
            .expect("issue project token")
    }

    async fn provision_member(
        adapter: &GovernanceAdminAdapter,
        tag: &str,
    ) -> (String, String, String, String) {
        let project = create_test_project(
            adapter,
            &format!("{tag}-project"),
            &format!("qa-{tag}-project"),
        )
        .await;
        let principal = create_test_principal(
            adapter,
            &format!("{tag}-principal"),
            &format!("qa-{tag}-user"),
        )
        .await;
        let project_id = project["project"]["id"].as_str().unwrap().to_owned();
        let principal_id = principal["principal"]["id"].as_str().unwrap().to_owned();
        let credential =
            register_credential(adapter, &format!("{tag}-credential"), &principal_id).await;
        let secret = credential["secret"].as_str().unwrap().to_owned();
        let credential_id = credential["credential"]["id"].as_str().unwrap().to_owned();
        assign_membership(
            adapter,
            &format!("{tag}-assign"),
            &principal_id,
            &project_id,
        )
        .await;
        (project_id, principal_id, credential_id, secret)
    }

    #[tokio::test]
    async fn qualification_workflow_end_to_end() {
        let (_store, adapter, identity) = testbed().await;
        let (project_id, principal_id, credential_id, secret) =
            provision_member(&adapter, "e2e").await;

        // The application committed authorization for one secret-bearing
        // response; client receipt is outside this observable state.
        let credential = adapter
            .show_credential(&credential_id)
            .await
            .expect("show credential");
        assert_eq!(credential["disclosure_state"], "disclosure-committed");
        assert_eq!(credential["status"], "active");
        assert!(credential.get("secret").is_none());
        assert!(!credential.to_string().contains(&secret));

        // The registered credential authenticates against the same snapshot
        // the workflow maintains.
        let token_request = o3k_identity::TokenRequest {
            auth: o3k_identity::Auth {
                identity: o3k_identity::Identity {
                    methods: vec!["password".to_owned()],
                    token: None,
                    password: Some(o3k_identity::PasswordIdentity {
                        user: o3k_identity::UserReference {
                            id: Some(principal_id.clone()),
                            name: None,
                            domain: None,
                            password: secret.clone(),
                        },
                    }),
                },
                scope: Some(o3k_identity::ScopeRequest::Structured(
                    o3k_identity::StructuredScope {
                        project: Some(o3k_identity::ProjectReference {
                            id: Some(project_id.clone()),
                            name: None,
                            domain: None,
                        }),
                    },
                )),
            },
        };
        let now = SystemTime::now();
        let (password_token, _) = identity
            .issue(&token_request, now)
            .expect("password authentication with the registered credential");
        let context = identity
            .auth_context(&password_token, now)
            .expect("auth context for credential token");
        assert_eq!(context.effective_scope().id().as_str(), project_id);

        // Governance token issuance: immutable integer timestamps satisfy the
        // EA bound 0 < exp - iat <= 900, and the token verifies against the
        // same immutable claims.
        let issued = issue_token(&adapter, "e2e-token", &principal_id, &project_id).await;
        let issued_at = issued["issued_at"].as_u64().unwrap();
        let expires_at = issued["expires_at"].as_u64().unwrap();
        assert!(expires_at > issued_at, "exp - iat must be positive");
        assert!(
            expires_at - issued_at <= 900,
            "EA access-token bound violated: {}",
            expires_at - issued_at
        );
        let token = issued["token"].as_str().unwrap();
        let verified = identity
            .verify(token, now)
            .expect("verify governance token");
        assert_eq!(verified.issued, issued_at);
        assert_eq!(verified.expires, expires_at);
        assert_eq!(verified.method, "governance");
    }

    #[tokio::test]
    async fn equivalent_retries_return_original_results_and_key_reuse_conflicts() {
        let (store, adapter, _identity) = testbed().await;

        let request = CreateProjectRequest {
            request_id: "key-1".to_owned(),
            name: "qa-replay".to_owned(),
            domain_id: None,
            description: None,
        };
        let body = to_body(&request);
        let first = adapter
            .create_project(&operator_context(), &request, &body)
            .await
            .expect("first create");
        let replay = adapter
            .create_project(&operator_context(), &request, &body)
            .await
            .expect("equivalent replay");
        assert_eq!(first, replay);
        assert_eq!(first["operation_id"], replay["operation_id"]);

        // The same request identity with different content is a bounded
        // conflict: no existence disclosure in the error.
        let conflicting = CreateProjectRequest {
            request_id: "key-1".to_owned(),
            name: "qa-other".to_owned(),
            domain_id: None,
            description: None,
        };
        let conflict = adapter
            .create_project(&operator_context(), &conflicting, &to_body(&conflicting))
            .await;
        assert!(matches!(conflict, Err(GovernanceAdminError::Conflict)));

        // Token issuance replays return the original token while the durable
        // request record contains only the immutable claims needed to rebuild
        // it, never the bearer value itself.
        let project_id = first["project"]["id"].as_str().unwrap().to_owned();
        let principal = create_test_principal(&adapter, "key-2", "qa-replay-user").await;
        let principal_id = principal["principal"]["id"].as_str().unwrap().to_owned();
        register_credential(&adapter, "key-3", &principal_id).await;
        assign_membership(&adapter, "key-4", &principal_id, &project_id).await;
        let issue = IssueProjectTokenRequest {
            request_id: "key-5".to_owned(),
            principal_id: principal_id.clone(),
            project_id: project_id.clone(),
        };
        let issue_body = to_body(&issue);
        let auth_a = operator_context();
        let auth_b = operator_context();
        let (first_issue, concurrent_issue) = tokio::join!(
            adapter.issue_project_token(&auth_a, &issue, &issue_body),
            adapter.issue_project_token(&auth_b, &issue, &issue_body),
        );
        let first_issue = first_issue.expect("issue token");
        let concurrent_issue = concurrent_issue.expect("concurrent issue replay");
        let replay_issue = adapter
            .issue_project_token(&operator_context(), &issue, &issue_body)
            .await
            .expect("replay issue token");
        assert_eq!(first_issue, replay_issue);
        assert_eq!(first_issue["token"], replay_issue["token"]);
        assert_eq!(first_issue, concurrent_issue);
        // Request identity is bound to the complete canonical request,
        // authenticated actor, and effective scope. Each changed binding is a
        // conflict and cannot expose the stored JWT.
        let changed_body = IssueProjectTokenRequest {
            request_id: issue.request_id.clone(),
            principal_id: "different-principal".to_owned(),
            project_id: issue.project_id.clone(),
        };
        let changed_body_result = adapter
            .issue_project_token(&operator_context(), &changed_body, &to_body(&changed_body))
            .await;
        assert!(matches!(
            changed_body_result,
            Err(GovernanceAdminError::Conflict)
        ));
        let other_actor = AuthContext::new(
            Principal::User(UserPrincipal::new(
                PrincipalId::new_unchecked("operator-2"),
                "operator-2",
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
            "audit-test",
            "request-test",
            None,
        );
        let changed_actor_result = adapter
            .issue_project_token(&other_actor, &issue, &issue_body)
            .await;
        assert!(matches!(
            changed_actor_result,
            Err(GovernanceAdminError::Conflict)
        ));
        let changed_scope = AuthContext::new(
            Principal::User(UserPrincipal::new(
                PrincipalId::new_unchecked("operator-1"),
                "operator",
                None,
            )),
            OwnershipScope::new(
                ScopeId::new_unchecked("other-scope"),
                ScopeKind::Project,
                Some("Other".to_owned()),
                None,
            ),
            vec!["operator".to_owned()],
            1,
            u64::MAX,
            "audit-test",
            "request-test",
            None,
        );
        let changed_scope_result = adapter
            .issue_project_token(&changed_scope, &issue, &issue_body)
            .await;
        assert!(matches!(
            changed_scope_result,
            Err(GovernanceAdminError::Conflict)
        ));
        let stored = store
            .get_governance_request("key-5")
            .await
            .expect("read token request")
            .expect("token request is pinned");
        assert!(
            !stored
                .response_json
                .contains(first_issue["token"].as_str().unwrap())
        );
        let stored_replay: serde_json::Value =
            serde_json::from_str(&stored.response_json).expect("stored replay record JSON");
        assert_eq!(
            stored.operation_id,
            stored_replay["operation_id"]
                .as_str()
                .expect("replay operation id")
        );

        // A concurrent credential create has one secret-bearing winner. The
        // other request converges on the durable secret-free result.
        let credential_principal =
            create_test_principal(&adapter, "key-6", "qa-replay-credential-user").await;
        let credential_principal_id = credential_principal["principal"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let credential_request = CreateCredentialRequest {
            request_id: "key-7".to_owned(),
            principal_id: credential_principal_id,
            kind: None,
        };
        let credential_body = to_body(&credential_request);
        let credential_auth_a = operator_context();
        let credential_auth_b = operator_context();
        let (credential_a, credential_b) = tokio::join!(
            adapter.create_credential(&credential_auth_a, &credential_request, &credential_body,),
            adapter.create_credential(&credential_auth_b, &credential_request, &credential_body,),
        );
        let credential_a = credential_a.expect("first credential create");
        let credential_b = credential_b.expect("concurrent credential create");
        assert_eq!(
            credential_a["credential"]["id"],
            credential_b["credential"]["id"]
        );
        assert_ne!(
            credential_a.get("secret").is_some(),
            credential_b.get("secret").is_some(),
            "exactly one concurrent response carries the secret"
        );
        let credential_pin = store
            .get_governance_request("key-7")
            .await
            .expect("read credential request")
            .expect("credential request is pinned");
        assert!(!credential_pin.response_json.contains("secret"));
    }

    #[tokio::test]
    async fn duplicate_identity_creation_is_conflict_without_existence_disclosure() {
        let (_store, adapter, _identity) = testbed().await;
        create_test_project(&adapter, "dup-1", "qa-dupe").await;

        let conflicting = CreateProjectRequest {
            request_id: "dup-2".to_owned(),
            name: "qa-dupe".to_owned(),
            domain_id: None,
            description: None,
        };
        let conflict = adapter
            .create_project(&operator_context(), &conflicting, &to_body(&conflicting))
            .await;
        match conflict {
            Err(GovernanceAdminError::Conflict) => {}
            other => panic!("expected conflict, got {other:?}"),
        }

        create_test_principal(&adapter, "dup-3", "qa-dupe-user").await;
        let conflicting_user = CreatePrincipalRequest {
            request_id: "dup-4".to_owned(),
            name: "qa-dupe-user".to_owned(),
            domain_id: None,
            email: None,
        };
        let conflict = adapter
            .create_principal(
                &operator_context(),
                &conflicting_user,
                &to_body(&conflicting_user),
            )
            .await;
        assert!(matches!(conflict, Err(GovernanceAdminError::Conflict)));
    }

    #[tokio::test]
    async fn lost_response_after_disclosure_commit_requires_rotation_for_recovery() {
        let (store, adapter, identity) = testbed().await;
        let principal = create_test_principal(&adapter, "crash-1", "qa-crash-user").await;
        let principal_id = principal["principal"]["id"].as_str().unwrap().to_owned();

        // Simulate a lost response after disclosure commitment. The
        // credential and secret-free request pin survive; startup does not
        // classify an issuance as abandoned.
        let secret = o3k_identity::generate_credential_secret().expect("credential secret");
        let verifier =
            o3k_identity::PasswordHash::derive(secret.expose()).expect("derive verifier");
        let timestamp = "2026-01-01T00:00:00Z".to_owned();
        let credential = GovernanceCredentialRecord {
            id: "credential-crashed".to_owned(),
            principal_id: principal_id.clone(),
            kind: GOVERNANCE_CREDENTIAL_KIND_PASSWORD.to_owned(),
            verifier: verifier.encoded().to_owned(),
            status: GOVERNANCE_CREDENTIAL_STATUS_ACTIVE.to_owned(),
            disclosure_state: GOVERNANCE_DISCLOSURE_COMMITTED.to_owned(),
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
        };
        let pin = GovernanceRequestRecord {
            request_id: "crash-key".to_owned(),
            action: "governance:ManageCredential".to_owned(),
            fingerprint: o3k_native_api::governance_admin::request_fingerprint(
                &serde_json::json!({"request_id": "crash-key", "principal_id": principal_id}),
            ),
            operation_id: "crash-operation".to_owned(),
            response_json: serde_json::json!({
                "operation_id": "crash-operation",
                "credential": {"id": "credential-crashed", "disclosure_state": "disclosure-committed"},
            })
            .to_string(),
            created_at: timestamp.clone(),
        };
        let audit = o3k_store::AuditEventRecord {
            event_id: "crash-audit".to_owned(),
            timestamp: timestamp.clone(),
            request_id: "crash-request".to_owned(),
            audit_id: "crash-audit-id".to_owned(),
            principal_id: "operator".to_owned(),
            principal_kind: "user".to_owned(),
            effective_scope: "system".to_owned(),
            effective_scope_kind: "project".to_owned(),
            service: "governance".to_owned(),
            action: "governance:ManageCredential".to_owned(),
            resource_type: Some("governance:governance".to_owned()),
            resource_id: Some("credential-crashed".to_owned()),
            owner_scope: Some("system".to_owned()),
            owner_scope_kind: Some("project".to_owned()),
            operation_id: Some("crash-operation".to_owned()),
            outcome: "succeeded".to_owned(),
            reason_category: None,
        };
        assert!(
            store
                .create_governance_credential_with_audit(&credential, &audit, &pin)
                .await
                .expect("persist crashed create")
        );

        // Disclosure authorization is committed atomically with the durable
        // credential, so startup cannot mistake a live issuance as abandoned.
        let shown = adapter
            .show_credential("credential-crashed")
            .await
            .expect("show committed credential");
        assert_eq!(shown["disclosure_state"], "disclosure-committed");

        // An equivalent retry answers with the durable (secret-free) result.
        let replay_request = CreateCredentialRequest {
            request_id: "crash-key".to_owned(),
            principal_id: principal_id.clone(),
            kind: None,
        };
        let replay = adapter
            .create_credential(
                &operator_context(),
                &replay_request,
                &to_body(&replay_request),
            )
            .await
            .expect("secret-free replay after lost response");
        assert!(replay.get("secret").is_none());

        // Rotation is the separate, explicitly authorized recovery: a new
        // credential is disclosure-committed exactly once with its secret.
        let rotate_request = CredentialActionRequest {
            request_id: "crash-rotate".to_owned(),
        };
        let rotated = adapter
            .rotate_credential(
                &operator_context(),
                "credential-crashed",
                &rotate_request,
                &to_body(&rotate_request),
            )
            .await
            .expect("rotate committed credential");
        let new_secret = rotated["secret"]
            .as_str()
            .expect("new secret disclosure-committed");
        assert_ne!(new_secret, secret.expose());
        let new_credential_id = rotated["credential"]["id"].as_str().unwrap().to_owned();
        assert_eq!(
            rotated["credential"]["disclosure_state"],
            "disclosure-committed"
        );
        assert_eq!(rotated["credential"]["status"], "active");

        // The old credential is disabled; the new one authenticates.
        let old = adapter
            .show_credential("credential-crashed")
            .await
            .expect("old credential view");
        assert_eq!(old["status"], "disabled");
        let replacement = adapter
            .show_credential(&new_credential_id)
            .await
            .expect("replacement view");
        assert_eq!(replacement["status"], "active");

        // Snapshot convergence: the replacement authenticates, the crashed
        // secret does not.
        let project = create_test_project(&adapter, "crash-2", "qa-crash-project").await;
        let project_id = project["project"]["id"].as_str().unwrap().to_owned();
        assign_membership(&adapter, "crash-3", &principal_id, &project_id).await;
        let authenticate = |password: &str| o3k_identity::TokenRequest {
            auth: o3k_identity::Auth {
                identity: o3k_identity::Identity {
                    methods: vec!["password".to_owned()],
                    token: None,
                    password: Some(o3k_identity::PasswordIdentity {
                        user: o3k_identity::UserReference {
                            id: Some(principal_id.clone()),
                            name: None,
                            domain: None,
                            password: password.to_owned(),
                        },
                    }),
                },
                scope: Some(o3k_identity::ScopeRequest::Structured(
                    o3k_identity::StructuredScope {
                        project: Some(o3k_identity::ProjectReference {
                            id: Some(project_id.clone()),
                            name: None,
                            domain: None,
                        }),
                    },
                )),
            },
        };
        let now = SystemTime::now();
        assert!(identity.issue(&authenticate(new_secret), now).is_ok());
        assert!(identity.issue(&authenticate(secret.expose()), now).is_err());
    }

    #[tokio::test]
    async fn credential_disable_blocks_new_exchanges_but_issued_token_remains() {
        let (_store, adapter, identity) = testbed().await;
        let (project_id, principal_id, credential_id, secret) =
            provision_member(&adapter, "cdis").await;
        let issued = issue_token(&adapter, "cdis-token", &principal_id, &project_id).await;
        let token = issued["token"].as_str().unwrap().to_owned();
        let now = SystemTime::now();

        let disable_request = CredentialActionRequest {
            request_id: "cdis-disable".to_owned(),
        };
        let disabled = adapter
            .disable_credential(
                &operator_context(),
                &credential_id,
                &disable_request,
                &to_body(&disable_request),
            )
            .await
            .expect("disable credential");
        assert_eq!(disabled["credential"]["status"], "disabled");

        // New authenticated exchanges with the disabled credential fail.
        let authenticate = o3k_identity::TokenRequest {
            auth: o3k_identity::Auth {
                identity: o3k_identity::Identity {
                    methods: vec!["password".to_owned()],
                    token: None,
                    password: Some(o3k_identity::PasswordIdentity {
                        user: o3k_identity::UserReference {
                            id: Some(principal_id.clone()),
                            name: None,
                            domain: None,
                            password: secret,
                        },
                    }),
                },
                scope: Some(o3k_identity::ScopeRequest::Structured(
                    o3k_identity::StructuredScope {
                        project: Some(o3k_identity::ProjectReference {
                            id: Some(project_id.clone()),
                            name: None,
                            domain: None,
                        }),
                    },
                )),
            },
        };
        assert!(identity.issue(&authenticate, now).is_err());

        // The already-issued access token is not revoked by credential
        // disable; its authority is bounded by its recorded expiry.
        let verified = identity
            .verify(&token, now)
            .expect("issued token remains valid");
        assert!(verified.expires > verified.issued);
    }

    #[tokio::test]
    async fn principal_disable_rejects_new_and_already_issued_tokens() {
        let (_store, adapter, identity) = testbed().await;
        let (project_id, principal_id, _credential_id, _secret) =
            provision_member(&adapter, "pdis").await;
        let issued = issue_token(&adapter, "pdis-token", &principal_id, &project_id).await;
        let token = issued["token"].as_str().unwrap().to_owned();
        let now = SystemTime::now();
        assert!(identity.auth_context(&token, now).is_ok());

        let request = DisableIdentityRequest {
            request_id: "pdis-disable".to_owned(),
            kind: IdentityKind::Principal,
            id: principal_id.clone(),
        };
        let disabled = adapter
            .disable_identity(&operator_context(), &request, &to_body(&request))
            .await
            .expect("disable principal");
        assert_eq!(disabled["kind"], "principal");
        assert_eq!(disabled["enabled"], false);

        // SPEC-0020 disabled-identity validation: already-issued tokens are
        // rejected, and new issuance fails closed.
        assert!(identity.auth_context(&token, now).is_err());
        let reissue = IssueProjectTokenRequest {
            request_id: "pdis-reissue".to_owned(),
            principal_id: principal_id.clone(),
            project_id: project_id.clone(),
        };
        let conflict = adapter
            .issue_project_token(&operator_context(), &reissue, &to_body(&reissue))
            .await;
        assert!(matches!(
            conflict,
            Err(GovernanceAdminError::InvalidReference)
        ));
        let replay = IssueProjectTokenRequest {
            request_id: "pdis-token".to_owned(),
            principal_id: principal_id.clone(),
            project_id: project_id.clone(),
        };
        assert!(matches!(
            adapter
                .issue_project_token(&operator_context(), &replay, &to_body(&replay))
                .await,
            Err(GovernanceAdminError::InvalidReference)
        ));
    }

    #[tokio::test]
    async fn project_disable_rejects_new_and_already_issued_tokens() {
        let (_store, adapter, identity) = testbed().await;
        let (project_id, principal_id, _credential_id, _secret) =
            provision_member(&adapter, "jdis").await;
        let issued = issue_token(&adapter, "jdis-token", &principal_id, &project_id).await;
        let token = issued["token"].as_str().unwrap().to_owned();
        let now = SystemTime::now();
        assert!(identity.auth_context(&token, now).is_ok());

        let request = DisableIdentityRequest {
            request_id: "jdis-disable".to_owned(),
            kind: IdentityKind::Project,
            id: project_id.clone(),
        };
        adapter
            .disable_identity(&operator_context(), &request, &to_body(&request))
            .await
            .expect("disable project");

        assert!(identity.auth_context(&token, now).is_err());
        let reissue = IssueProjectTokenRequest {
            request_id: "jdis-reissue".to_owned(),
            principal_id: principal_id.clone(),
            project_id: project_id.clone(),
        };
        let conflict = adapter
            .issue_project_token(&operator_context(), &reissue, &to_body(&reissue))
            .await;
        assert!(matches!(
            conflict,
            Err(GovernanceAdminError::InvalidReference)
        ));
        let replay = IssueProjectTokenRequest {
            request_id: "jdis-token".to_owned(),
            principal_id: principal_id.clone(),
            project_id: project_id.clone(),
        };
        assert!(matches!(
            adapter
                .issue_project_token(&operator_context(), &replay, &to_body(&replay))
                .await,
            Err(GovernanceAdminError::InvalidReference)
        ));
    }

    #[tokio::test]
    async fn membership_removal_blocks_new_scope_but_existing_token_survives_until_exp() {
        let (_store, adapter, identity) = testbed().await;
        let (project_id, principal_id, _credential_id, _secret) =
            provision_member(&adapter, "mrem").await;
        let issued = issue_token(&adapter, "mrem-token", &principal_id, &project_id).await;
        let token = issued["token"].as_str().unwrap().to_owned();
        let issued_at = issued["issued_at"].as_u64().unwrap();
        let expires_at = issued["expires_at"].as_u64().unwrap();
        let now = SystemTime::now();

        let remove = MembershipRemoveRequest {
            request_id: "mrem-remove".to_owned(),
            principal_id: principal_id.clone(),
            project_id: project_id.clone(),
            role_id: "member".to_owned(),
        };
        let removed = adapter
            .remove_membership(&operator_context(), &remove, &to_body(&remove))
            .await
            .expect("remove membership");
        assert_eq!(removed["removed"], true);

        // New issuance never acquires the removed project scope.
        let reissue = IssueProjectTokenRequest {
            request_id: "mrem-reissue".to_owned(),
            principal_id,
            project_id: project_id.clone(),
        };
        let conflict = adapter
            .issue_project_token(&operator_context(), &reissue, &to_body(&reissue))
            .await;
        assert!(matches!(
            conflict,
            Err(GovernanceAdminError::InvalidReference)
        ));

        // The already-issued token keeps owner-scoped authority: validation
        // succeeds, roles are re-derived (now empty), and the bound is the
        // recorded EA-capped expiry.
        let verified = identity.verify(&token, now).expect("token remains valid");
        assert_eq!(verified.expires, expires_at);
        let details = identity.verify_details(&token, now).expect("token details");
        assert!(details.token.roles().is_empty());
        let after_expiry = UNIX_EPOCH + Duration::from_secs(expires_at + 1);
        assert!(identity.verify(&token, after_expiry).is_err());
        assert!(expires_at - issued_at <= 900);
        let _ = project_id;
    }

    #[tokio::test]
    async fn membership_assign_is_idempotent_across_keys_without_duplicate_authority() {
        let (store, adapter, _identity) = testbed().await;
        let project = create_test_project(&adapter, "mid-1", "qa-mid-project").await;
        let principal = create_test_principal(&adapter, "mid-2", "qa-mid-user").await;
        let project_id = project["project"]["id"].as_str().unwrap().to_owned();
        let principal_id = principal["principal"]["id"].as_str().unwrap().to_owned();

        let first = assign_membership(&adapter, "mid-3", &principal_id, &project_id).await;
        let second = {
            let request = MembershipAssignRequest {
                request_id: "mid-4".to_owned(),
                principal_id: principal_id.clone(),
                project_id: project_id.clone(),
                role_id: "member".to_owned(),
            };
            adapter
                .assign_membership(&operator_context(), &request, &to_body(&request))
                .await
                .expect("idempotent re-assign")
        };
        // Both keys converge on exactly one durable assignment with the same
        // canonical id, and no second authority row or audit event exists.
        assert_eq!(first["assignment"]["id"], second["assignment"]["id"]);

        // Membership remove replays its original durable result.
        let remove = MembershipRemoveRequest {
            request_id: "mid-5".to_owned(),
            principal_id: principal_id.clone(),
            project_id: project_id.clone(),
            role_id: "member".to_owned(),
        };
        let remove_body = to_body(&remove);
        let removed = adapter
            .remove_membership(&operator_context(), &remove, &remove_body)
            .await
            .expect("remove membership");
        let replay = adapter
            .remove_membership(&operator_context(), &remove, &remove_body)
            .await
            .expect("replay remove membership");
        assert_eq!(removed, replay);

        // A new remove of the absent membership is a bounded NotFound.
        let absent = MembershipRemoveRequest {
            request_id: "mid-6".to_owned(),
            principal_id,
            project_id,
            role_id: "member".to_owned(),
        };
        let missing = adapter
            .remove_membership(&operator_context(), &absent, &to_body(&absent))
            .await;
        assert!(matches!(missing, Err(GovernanceAdminError::NotFound)));

        // Audit emitted exactly one assign and one remove event.
        let events = system_audit_page(&store).await;
        let assignment_events = events
            .iter()
            .filter(|event| {
                event.action
                    == o3k_kernel::ActionId::new_unchecked("governance", "ManageAssignment")
            })
            .count();
        assert_eq!(assignment_events, 2);
    }

    #[tokio::test]
    async fn audit_trail_is_complete_and_secret_free() {
        let (store, adapter, _identity) = testbed().await;
        let (project_id, principal_id, credential_id, secret) =
            provision_member(&adapter, "aud").await;
        issue_token(&adapter, "aud-token", &principal_id, &project_id).await;
        let disable = DisableIdentityRequest {
            request_id: "aud-disable".to_owned(),
            kind: IdentityKind::Principal,
            id: principal_id.clone(),
        };
        adapter
            .disable_identity(&operator_context(), &disable, &to_body(&disable))
            .await
            .expect("disable for audit coverage");

        let events = system_audit_page(&store).await;
        let actions = events
            .iter()
            .map(|event| event.action.to_string())
            .collect::<Vec<_>>();
        for expected in [
            "governance:ManageProject",
            "governance:ManagePrincipal",
            "governance:ManageCredential",
            "governance:ManageAssignment",
            "governance:IssueProjectToken",
            "governance:DisableIdentity",
        ] {
            assert!(
                actions.contains(&expected.to_owned()),
                "missing audit action {expected}"
            );
        }
        for event in &events {
            // Every mutation carries the actor, effective system scope,
            // action, target identity, request identity, outcome, and the
            // stable operation id.
            assert_eq!(event.principal_id.to_string(), "operator-1");
            assert_eq!(event.effective_scope.id().as_str(), "system");
            assert_eq!(event.outcome, o3k_kernel::AuditOutcome::Succeeded);
            assert!(!event.request_id.is_empty());
            assert!(event.operation_id.is_some());
            assert!(event.resource_id.is_some());
        }
        // Secret-free: no audit record may contain the credential secret, and
        // the durable credential record holds only the verifier.
        let serialized = serde_json::to_string(&events).expect("serialize audit events");
        assert!(!serialized.contains(&secret));
        let credential = store
            .get_governance_credential(&credential_id)
            .await
            .expect("read credential record")
            .expect("credential record present");
        assert!(!credential.verifier.contains(&secret));
        assert!(credential.verifier.starts_with("pbkdf2-sha256$"));
    }
}
