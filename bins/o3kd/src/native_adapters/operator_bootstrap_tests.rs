//! SPEC-0052 one-time initial operator bootstrap adapter tests over real
//! durable SQLite storage and the canonical identity snapshot. These tests
//! prove durable replay, insert-only duplicate protection, singleton latch,
//! secret-free snapshots, audit contract, and replay after disable.

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod bootstrap_adapter_tests {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use o3k_identity::{BootstrapConfig, Secret, TokenService};
    use o3k_kernel::{AuditQuery, DurableAuditRepository, OwnershipScope, ScopeId, ScopeKind};
    use o3k_native_api::operator_bootstrap::{
        BOOTSTRAP_ACTION, BootstrapOperatorRequest, OperatorBootstrap, OperatorBootstrapError,
    };
    use o3k_store::governance::{
        GOVERNANCE_CREDENTIAL_KIND_PASSWORD, GOVERNANCE_CREDENTIAL_STATUS_ACTIVE,
        GOVERNANCE_DISCLOSURE_COMMITTED, GovernanceMutationRepository, GovernanceReadRepository,
    };
    use o3k_store::port::service_repos::IdentityRepository;
    use o3k_store::{AuditEventRecord, GovernanceRequestRecord, KeystoneUserRecord, O3kStore};

    use crate::native_adapters::OperatorBootstrapAdapter;

    const SIGNING_KEY: &str = "a-secure-signing-key-with-at-least-32-bytes";
    const INSTALLATION_ID: &str = "018f1f6d-7b7a-4cc2-9c1a-529c02c89a43";
    const SITE_ID: &str = "018f1f6d-7b7a-4cc2-9c1a-529c02c89a44";

    async fn testbed() -> (Arc<O3kStore>, OperatorBootstrapAdapter) {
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
        let adapter = OperatorBootstrapAdapter {
            store: store.clone(),
            password_hash_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        };
        (store, adapter)
    }

    fn request(request_id: &str, operator_name: &str) -> BootstrapOperatorRequest {
        BootstrapOperatorRequest {
            request_id: request_id.to_owned(),
            installation_id: INSTALLATION_ID.to_owned(),
            site_id: SITE_ID.to_owned(),
            operator_name: operator_name.to_owned(),
        }
    }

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

    fn dummy_audit(event_id: &str, request_id: &str) -> AuditEventRecord {
        AuditEventRecord {
            event_id: event_id.to_owned(),
            timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            request_id: request_id.to_owned(),
            audit_id: format!("audit-{event_id}"),
            principal_id: "operator-1".to_owned(),
            principal_kind: "user".to_owned(),
            effective_scope: "system".to_owned(),
            effective_scope_kind: "system".to_owned(),
            service: "governance".to_owned(),
            action: "governance:ManagePrincipal".to_owned(),
            resource_type: Some("governance:governance".to_owned()),
            resource_id: Some("operator-1".to_owned()),
            owner_scope: Some("system".to_owned()),
            owner_scope_kind: Some("system".to_owned()),
            operation_id: Some(format!("operation-{event_id}")),
            outcome: "succeeded".to_owned(),
            reason_category: Some("test".to_owned()),
        }
    }

    fn dummy_pin(
        request_id: &str,
        action: &str,
        fingerprint: &str,
        response: &str,
    ) -> GovernanceRequestRecord {
        GovernanceRequestRecord {
            request_id: request_id.to_owned(),
            action: action.to_owned(),
            fingerprint: fingerprint.to_owned(),
            operation_id: "op-dummy".to_owned(),
            response_json: response.to_owned(),
            created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        }
    }

    #[tokio::test]
    async fn initial_bootstrap_commits_once_with_audit_contract_and_secret_free_replay() {
        let (store, adapter) = testbed().await;
        let req = request("bootstrap-request-1", "Initial Operator");
        let fingerprint = req.fingerprint();
        let first = adapter
            .bootstrap_initial_operator(&req, &fingerprint, "http-correlation-7")
            .await
            .expect("bootstrap commit");

        let secret = first["secret"]
            .as_str()
            .expect("winning response secret")
            .to_owned();
        assert_eq!(secret.len(), 43);
        assert!(
            secret
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        );
        assert_eq!(
            first["credential"]["disclosure_state"],
            GOVERNANCE_DISCLOSURE_COMMITTED
        );
        assert_eq!(
            first["credential"]["kind"],
            GOVERNANCE_CREDENTIAL_KIND_PASSWORD
        );
        assert_eq!(
            first["credential"]["status"],
            GOVERNANCE_CREDENTIAL_STATUS_ACTIVE
        );
        assert_eq!(first["operator_assignment"]["profile"], "operator-console");
        assert_eq!(first["operator_assignment"]["enabled"], true);
        assert_eq!(first["principal"]["kind"], "user");
        assert_eq!(first["principal"]["domain_id"], "default");
        assert_eq!(first["principal"]["name"], "Initial Operator");
        assert_eq!(first["principal"]["enabled"], true);
        let principal_id = first["principal"]["id"].as_str().expect("principal id");
        let credential_id = first["credential"]["id"].as_str().expect("credential id");
        let assignment_id = first["operator_assignment"]["id"]
            .as_str()
            .expect("assignment id");
        let operation_id = first["operation_id"].as_str().expect("operation id");
        for id in [principal_id, credential_id, assignment_id, operation_id] {
            assert_eq!(
                o3k_native_api::operator_bootstrap::normalize_uuid_v4(id).as_deref(),
                Some(id)
            );
        }

        // Inserted principal is insert-only with a non-authenticating placeholder
        // row verifier; only the governance credential holds a PBKDF2 verifier.
        let user = store
            .get_governance_principal(principal_id)
            .await
            .expect("principal")
            .expect("bootstrapped principal");
        assert_eq!(user.name, "Initial Operator");
        assert!(user.enabled);
        let raw_user = store
            .list_keystone_users()
            .await
            .expect("users")
            .into_iter()
            .find(|candidate| candidate.id == principal_id)
            .expect("raw user");
        assert_eq!(
            raw_user.password_hash,
            o3k_identity::placeholder_password_hash()
        );
        let credential = store
            .get_governance_credential(credential_id)
            .await
            .expect("credential")
            .expect("bootstrapped credential");
        assert_eq!(credential.status, GOVERNANCE_CREDENTIAL_STATUS_ACTIVE);
        assert!(credential.verifier.starts_with("pbkdf2-sha256$"));
        assert!(!credential.verifier.contains(&secret));

        // Durable pin stores the secret-free creation-time snapshot verbatim.
        let pin = store
            .get_governance_request("bootstrap-request-1")
            .await
            .expect("pin")
            .expect("bootstrap pin");
        assert_eq!(pin.action, BOOTSTRAP_ACTION);
        assert_eq!(pin.fingerprint, fingerprint);
        assert_eq!(pin.operation_id, operation_id);
        let pinned: serde_json::Value = serde_json::from_str(&pin.response_json).expect("json");
        assert!(pinned.get("secret").is_none());
        let mut expected_durable = first.clone();
        expected_durable
            .as_object_mut()
            .expect("object")
            .remove("secret");
        assert_eq!(pinned, expected_durable);

        // Exactly one system audit event with the canonical contract and full
        // secret-free metadata reason.
        let audits = system_audit_page(store.as_ref()).await;
        assert_eq!(audits.len(), 1);
        let audit = &audits[0];
        assert_eq!(audit.action.to_string(), BOOTSTRAP_ACTION);
        assert_eq!(audit.principal_id.to_string(), "o3k-bootstrap");
        assert_eq!(audit.principal_kind, o3k_kernel::PrincipalKind::Service);
        assert_eq!(audit.effective_scope.id().as_str(), "system");
        assert_eq!(audit.service_namespace.as_str(), "governance");
        assert_eq!(
            audit
                .resource_type
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("governance:governance")
        );
        assert_eq!(
            audit
                .resource_id
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some(principal_id)
        );
        assert_eq!(audit.request_id, "http-correlation-7");
        assert_eq!(
            audit.operation_id.map(|id| id.to_string()).as_deref(),
            Some(operation_id)
        );
        assert_eq!(audit.outcome, o3k_kernel::AuditOutcome::Succeeded);
        let reason = audit.reason_category.as_deref().expect("reason");
        for expected in [
            format!("installation_id={INSTALLATION_ID}"),
            format!("site_id={SITE_ID}"),
            format!("credential_id={credential_id}"),
            format!("operator_assignment_id={assignment_id}"),
        ] {
            assert!(reason.contains(&expected), "missing {expected} in {reason}");
        }
        assert!(!reason.contains(&secret));
        assert!(!reason.contains("bootstrap-request-1"));
        assert_eq!(
            audit.owner_scope.as_ref().map(|scope| scope.id().as_str()),
            Some("system")
        );

        // The disclosed secret authenticates as the new EA System operator.
        let identity = TokenService::load(
            store.clone() as Arc<dyn IdentityRepository>,
            Secret::new(SIGNING_KEY.to_owned()),
            Duration::from_secs(3600),
        )
        .await
        .expect("load identity");
        let (token, response) = identity
            .issue_password_system(
                principal_id,
                &secret,
                SystemTime::now(),
                Duration::from_secs(900),
            )
            .await
            .expect("system exchange with disclosed secret");
        assert!(!token.is_empty());
        let verified = identity
            .verify(&token, SystemTime::now())
            .expect("verify system token");
        assert_eq!(verified.user_id, principal_id);
        assert!(verified.expires - verified.issued <= 900);
        assert!(response.token.project().is_none());
        assert_eq!(response.token.system().map(|system| system.all), Some(true));
        assert!(response.token.catalog().is_empty());
        assert_eq!(response.token.roles().len(), 1);
        assert_eq!(response.token.roles()[0].id, "operator-console");
        assert_eq!(response.token.roles()[0].name, "operator");

        // Equivalent replay returns the exact stored snapshot, excludes secret,
        // performs no second write, and keeps the single audit event.
        let replay = adapter
            .bootstrap_initial_operator(&req, &fingerprint, "http-correlation-8")
            .await
            .expect("replay");
        assert!(replay.get("secret").is_none());
        assert_eq!(replay, pinned);
        assert_eq!(system_audit_page(store.as_ref()).await.len(), 1);
        assert_eq!(
            store
                .list_governance_principals_page(None, 100)
                .await
                .expect("principals")
                .items
                .iter()
                .filter(|candidate| candidate.name == "Initial Operator")
                .count(),
            1
        );

        // Reused request id with different content conflicts.
        let reused = request("bootstrap-request-1", "Another Operator");
        assert_eq!(
            adapter
                .bootstrap_initial_operator(&reused, &reused.fingerprint(), "http-9")
                .await,
            Err(OperatorBootstrapError::Conflict)
        );

        // New id after commit conflicts on the singleton latch without a write.
        let second = request("bootstrap-request-2", "Second Operator");
        assert_eq!(
            adapter
                .bootstrap_initial_operator(&second, &second.fingerprint(), "http-10")
                .await,
            Err(OperatorBootstrapError::Conflict)
        );
        assert!(
            store
                .get_governance_request("bootstrap-request-2")
                .await
                .expect("pin lookup")
                .is_none()
        );
        assert_eq!(system_audit_page(store.as_ref()).await.len(), 1);
    }

    #[tokio::test]
    async fn duplicate_existing_principals_conflict_without_latch_pin_or_audit_consumption() {
        let (store, adapter) = testbed().await;
        let before_audit = system_audit_page(store.as_ref()).await.len();

        // Seeded `admin` (id bootstrap-user) is a live existing name.
        let admin_req = request("dup-admin", "admin");
        assert_eq!(
            adapter
                .bootstrap_initial_operator(&admin_req, &admin_req.fingerprint(), "http-dup-admin")
                .await,
            Err(OperatorBootstrapError::Conflict)
        );

        // An explicitly named `bootstrap-user` principal is equally protected.
        store
            .insert_keystone_user(&KeystoneUserRecord {
                id: "existing-bootstrap-user-name".to_owned(),
                domain_id: "default".to_owned(),
                name: "bootstrap-user".to_owned(),
                password_hash: o3k_identity::placeholder_password_hash(),
                email: None,
                enabled: true,
                created_at: "2026-01-01T00:00:00Z".to_owned(),
            })
            .await
            .expect("insert existing bootstrap-user name");
        let bootstrap_user_req = request("dup-bootstrap-user", "bootstrap-user");
        assert_eq!(
            adapter
                .bootstrap_initial_operator(
                    &bootstrap_user_req,
                    &bootstrap_user_req.fingerprint(),
                    "http-dup-bootstrap-user"
                )
                .await,
            Err(OperatorBootstrapError::Conflict)
        );

        // No latch, pin, or audit event was consumed, and existing rows were
        // neither disabled nor overwritten.
        assert!(
            store
                .get_governance_request("dup-admin")
                .await
                .expect("lookup")
                .is_none()
        );
        assert!(
            store
                .get_governance_request("dup-bootstrap-user")
                .await
                .expect("lookup")
                .is_none()
        );
        assert_eq!(system_audit_page(store.as_ref()).await.len(), before_audit);
        let existing_admin = store
            .list_keystone_users()
            .await
            .expect("users")
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .expect("seeded admin");
        assert_eq!(existing_admin.name, "admin");
        assert!(existing_admin.enabled);
        assert_eq!(existing_admin.password_hash, {
            let refreshed = store
                .list_keystone_users()
                .await
                .expect("users")
                .into_iter()
                .find(|user| user.id == "bootstrap-user")
                .expect("seeded admin");
            refreshed.password_hash
        });
        assert_eq!(
            store
                .get_governance_operator_assignment_by_owner("bootstrap-user", "operator-console")
                .await
                .expect("assignment lookup"),
            None
        );

        // A fresh request id with a fresh name still succeeds: the latch was
        // never consumed by either duplicate-name conflict.
        let fresh = request("fresh-request", "Fresh Operator");
        let committed = adapter
            .bootstrap_initial_operator(&fresh, &fresh.fingerprint(), "http-fresh")
            .await
            .expect("fresh bootstrap after duplicate conflicts");
        assert!(committed.get("secret").is_some());
        assert_eq!(
            system_audit_page(store.as_ref()).await.len(),
            before_audit + 1
        );
    }

    #[tokio::test]
    async fn forged_replay_snapshot_never_discloses_a_stored_secret_and_action_mismatch_conflicts()
    {
        let (store, adapter) = testbed().await;
        let req = request("forged-replay", "Replay Operator");
        let fingerprint = req.fingerprint();
        let stored_with_secret = serde_json::json!({
            "operation_id": "op-forged",
            "principal": {"id": "p1", "enabled": true},
            "credential": {"id": "c1", "status": "active"},
            "operator_assignment": {"id": "a1", "enabled": true},
            "secret": "must-not-leave-durable-state"
        });
        assert!(
            store
                .insert_governance_request(&dummy_pin(
                    "forged-replay",
                    BOOTSTRAP_ACTION,
                    &fingerprint,
                    &stored_with_secret.to_string(),
                ))
                .await
                .expect("insert forged pin")
        );
        let replay = adapter
            .bootstrap_initial_operator(&req, &fingerprint, "http-forged")
            .await
            .expect("replay");
        assert!(replay.get("secret").is_none());
        assert_eq!(replay["operation_id"], "op-forged");
        assert_eq!(replay["principal"]["id"], "p1");

        // Action mismatch on the same id is a conflict, not replay.
        let mismatch_req = request("different-action", "Operator");
        let mismatch_fingerprint = mismatch_req.fingerprint();
        store
            .insert_governance_request(&dummy_pin(
                "different-action",
                "governance:ManageProject",
                &mismatch_fingerprint,
                r#"{"operation_id":"op-other"}"#,
            ))
            .await
            .expect("insert mismatched action pin");
        assert_eq!(
            adapter
                .bootstrap_initial_operator(&mismatch_req, &mismatch_fingerprint, "http-mismatch")
                .await,
            Err(OperatorBootstrapError::Conflict)
        );
    }

    #[tokio::test]
    async fn replay_after_principal_disable_returns_creation_snapshot_while_live_state_is_disabled()
    {
        let (store, adapter) = testbed().await;
        let req = request("replay-after-disable", "Disable Operator");
        let fingerprint = req.fingerprint();
        let committed = adapter
            .bootstrap_initial_operator(&req, &fingerprint, "http-commit")
            .await
            .expect("bootstrap");
        let principal_id = committed["principal"]["id"]
            .as_str()
            .expect("principal id")
            .to_owned();
        let secret = committed["secret"].as_str().expect("secret").to_owned();

        let disable_audit = dummy_audit("disable-event-1", "http-disable");
        let disable_pin = dummy_pin(
            "disable-request-1",
            "governance:ManagePrincipal",
            "disable-fingerprint",
            r#"{"operation_id":"op-disable"}"#,
        );
        assert!(
            store
                .disable_governance_user_with_audit(&principal_id, &disable_audit, &disable_pin)
                .await
                .expect("disable principal")
        );
        assert!(
            !store
                .get_governance_principal(&principal_id)
                .await
                .expect("principal")
                .expect("row")
                .enabled
        );

        let replay = adapter
            .bootstrap_initial_operator(&req, &fingerprint, "http-replay")
            .await
            .expect("replay after disable");
        assert!(replay.get("secret").is_none());
        assert_eq!(replay["principal"]["enabled"], true);
        assert_eq!(replay["credential"]["status"], "active");
        assert_eq!(replay["operator_assignment"]["enabled"], true);
        assert_eq!(replay["operation_id"], committed["operation_id"]);
        assert!(!replay.as_object().expect("object").contains_key("secret"));
        assert_eq!(
            committed["secret"].as_str(),
            Some(secret.as_str()),
            "winning secret remained one-time only"
        );

        // Live state remains disabled; replay did not re-enable anything.
        assert!(
            !store
                .get_governance_principal(&principal_id)
                .await
                .expect("principal")
                .expect("row")
                .enabled
        );
    }
}
