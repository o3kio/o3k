#![allow(clippy::expect_used, clippy::unwrap_used)]

use o3k_store::governance::BootstrapInitialOperatorOutcome;
use o3k_store::{
    AuditEventRecord, CreateAssignmentOutcome, GovernanceAssignmentFilter,
    GovernanceCredentialRecord, GovernanceMutationRepository, GovernanceReadRepository,
    GovernanceReferences, GovernanceRequestRecord, IdentityRepository, KeystoneDomainRecord,
    KeystoneProjectRecord, KeystoneRoleAssignmentRecord, KeystoneRoleRecord, KeystoneUserRecord,
    OperatorAssignmentRecord, PostgresStore, StoreError,
};
use sqlx::postgres::PgPoolOptions;

const NOW: &str = "2026-01-01T00:00:00Z";

fn assignment(id: &str, user: &str, project: &str, role: &str) -> KeystoneRoleAssignmentRecord {
    KeystoneRoleAssignmentRecord {
        id: id.to_owned(),
        user_id: user.to_owned(),
        project_id: project.to_owned(),
        role_id: role.to_owned(),
        created_at: NOW.to_owned(),
    }
}

fn audit_event(tag: &str) -> AuditEventRecord {
    AuditEventRecord {
        event_id: format!("pg-gov-audit-{tag}-{}", uuid::Uuid::now_v7()),
        timestamp: NOW.to_owned(),
        request_id: "pg-gov-request".to_owned(),
        audit_id: "pg-gov-audit".to_owned(),
        principal_id: "operator".to_owned(),
        principal_kind: "user".to_owned(),
        effective_scope: "system".to_owned(),
        effective_scope_kind: "project".to_owned(),
        service: "identity".to_owned(),
        action: "identity:CreateRoleAssignment".to_owned(),
        resource_type: Some("identity:role_assignment".to_owned()),
        resource_id: None,
        owner_scope: None,
        owner_scope_kind: None,
        operation_id: None,
        outcome: "succeeded".to_owned(),
        reason_category: None,
    }
}

async fn seed(store: &PostgresStore) {
    store
        .insert_keystone_domain(&KeystoneDomainRecord {
            id: "default".to_owned(),
            name: "Default".to_owned(),
            description: None,
            enabled: true,
            created_at: NOW.to_owned(),
        })
        .await
        .unwrap();
    for i in 1..=3 {
        store
            .insert_keystone_project(&KeystoneProjectRecord {
                id: format!("gov-proj-{i}"),
                domain_id: "default".to_owned(),
                name: format!("gov-proj-{i}"),
                description: None,
                enabled: true,
                created_at: NOW.to_owned(),
            })
            .await
            .unwrap();
        store
            .insert_keystone_role(&KeystoneRoleRecord {
                id: format!("gov-role-{i}"),
                name: format!("gov-role-{i}"),
                description: None,
                created_at: NOW.to_owned(),
            })
            .await
            .unwrap();
    }
    store
        .insert_keystone_user(&KeystoneUserRecord {
            id: "gov-user".to_owned(),
            domain_id: "default".to_owned(),
            name: "gov-user".to_owned(),
            password_hash: "pbkdf2_sha256$1$test".to_owned(),
            email: None,
            enabled: true,
            created_at: NOW.to_owned(),
        })
        .await
        .unwrap();
    store
        .insert_keystone_user(&KeystoneUserRecord {
            id: "gov-user-off".to_owned(),
            domain_id: "default".to_owned(),
            name: "gov-user-off".to_owned(),
            password_hash: "pbkdf2_sha256$1$test".to_owned(),
            email: None,
            enabled: false,
            created_at: NOW.to_owned(),
        })
        .await
        .unwrap();
    store
        .insert_keystone_project(&KeystoneProjectRecord {
            id: "gov-proj-off".to_owned(),
            domain_id: "default".to_owned(),
            name: "gov-proj-off".to_owned(),
            description: None,
            enabled: false,
            created_at: NOW.to_owned(),
        })
        .await
        .unwrap();
}

async fn audit_count(store: &PostgresStore) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(store.pool())
        .await
        .unwrap()
}

struct PgBootstrapRecords {
    user: KeystoneUserRecord,
    credential: GovernanceCredentialRecord,
    assignment: OperatorAssignmentRecord,
    audit: AuditEventRecord,
    request: GovernanceRequestRecord,
}

fn pg_bootstrap_records(
    tag: &str,
    operator_name: &str,
    installation_id: &str,
    request_id: &str,
) -> PgBootstrapRecords {
    let user_id = format!("pg-bootstrap-user-{tag}");
    let credential_id = format!("pg-bootstrap-cred-{tag}");
    let assignment_id = format!("pg-bootstrap-assign-{tag}");
    PgBootstrapRecords {
        user: KeystoneUserRecord {
            id: user_id.clone(),
            domain_id: "default".to_owned(),
            name: operator_name.to_owned(),
            password_hash: "bootstrap-placeholder".to_owned(),
            email: None,
            enabled: true,
            created_at: NOW.to_owned(),
        },
        credential: GovernanceCredentialRecord {
            id: credential_id.clone(),
            principal_id: user_id.clone(),
            kind: "password".to_owned(),
            verifier: "pbkdf2-sha256$1000$salt$verifier".to_owned(),
            status: "active".to_owned(),
            disclosure_state: "disclosure-committed".to_owned(),
            created_at: NOW.to_owned(),
            updated_at: NOW.to_owned(),
        },
        assignment: OperatorAssignmentRecord {
            id: assignment_id.clone(),
            user_id: user_id.clone(),
            profile: "operator-console".to_owned(),
            enabled: true,
            created_at: NOW.to_owned(),
            updated_at: NOW.to_owned(),
        },
        audit: AuditEventRecord {
            event_id: format!("pg-bootstrap-audit-{tag}"),
            timestamp: NOW.to_owned(),
            request_id: "correlation-id".to_owned(),
            audit_id: format!("pg-bootstrap-audit-id-{tag}"),
            principal_id: "o3k-bootstrap".to_owned(),
            principal_kind: "service".to_owned(),
            effective_scope: "system".to_owned(),
            effective_scope_kind: "system".to_owned(),
            service: "governance".to_owned(),
            action: "governance:BootstrapInitialOperator".to_owned(),
            resource_type: Some("governance:governance".to_owned()),
            resource_id: Some(user_id),
            owner_scope: Some("system".to_owned()),
            owner_scope_kind: Some("system".to_owned()),
            operation_id: Some(format!("pg-bootstrap-op-{tag}")),
            outcome: "succeeded".to_owned(),
            reason_category: Some(format!(
                "installation_id={installation_id};site_id=site-pg;credential_id={credential_id};operator_assignment_id={assignment_id}"
            )),
        },
        request: GovernanceRequestRecord {
            request_id: request_id.to_owned(),
            action: "governance:BootstrapInitialOperator".to_owned(),
            fingerprint: format!("pg-fingerprint-{tag}"),
            operation_id: format!("pg-bootstrap-op-{tag}"),
            response_json: "{}".to_owned(),
            created_at: NOW.to_owned(),
        },
    }
}

async fn pg_run_bootstrap(
    store: &PostgresStore,
    installation_id: &str,
    records: &PgBootstrapRecords,
) -> Result<BootstrapInitialOperatorOutcome, StoreError> {
    store
        .bootstrap_initial_operator(
            installation_id,
            "site-pg",
            NOW,
            &records.user,
            &records.credential,
            &records.assignment,
            &records.audit,
            &records.request,
        )
        .await
}

async fn pg_table_count(store: &PostgresStore, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
        .fetch_one(store.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn postgres_bootstrap_initial_operator_concurrency_and_rollback() {
    let Some(url) = std::env::var("O3K_DATABASE_URL").ok() else {
        eprintln!("skipping PostgreSQL bootstrap concurrency: O3K_DATABASE_URL unavailable");
        return;
    };
    let parsed = url::Url::parse(&url).unwrap();
    let database = format!("o3k_bootstrap_{}", uuid::Uuid::now_v7().simple());
    let admin_url = {
        let mut admin = parsed.clone();
        admin.set_path("/postgres");
        admin.to_string()
    };
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE DATABASE {database}"))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
    let isolated_url = {
        let mut target = parsed;
        target.set_path(&format!("/{database}"));
        target.to_string()
    };
    let store = PostgresStore::connect(&isolated_url).await.unwrap();
    store
        .insert_keystone_domain(&KeystoneDomainRecord {
            id: "default".to_owned(),
            name: "Default".to_owned(),
            description: None,
            enabled: true,
            created_at: NOW.to_owned(),
        })
        .await
        .unwrap();

    // Duplicate audit event_id rolls back all rows including the latch claim.
    // This runs before any operator assignment is enabled because the
    // bootstrap transaction requires a zero-enabled-operator database.
    sqlx::query("INSERT INTO audit_events (event_id,timestamp,request_id,audit_id,principal_id,principal_kind,effective_scope,service,action,outcome) VALUES ('pg-bootstrap-existing-audit','2026-01-01T00:00:00Z','req','audit','p','user','system','s','a','succeeded')")
        .execute(store.pool())
        .await
        .unwrap();
    let mut duplicate_audit = pg_bootstrap_records(
        "rollback-audit",
        "Operator Rollback",
        "pg-install-rollback",
        "pg-request-rollback-audit",
    );
    duplicate_audit.audit.event_id = "pg-bootstrap-existing-audit".to_owned();
    assert!(matches!(
        pg_run_bootstrap(&store, "pg-install-rollback", &duplicate_audit).await,
        Err(StoreError::AuditEventConflict)
    ));
    assert_eq!(
        pg_table_count(&store, "installation_operator_bootstrap").await,
        0
    );
    assert_eq!(pg_table_count(&store, "governance_credentials").await, 0);
    assert_eq!(pg_table_count(&store, "operator_assignments").await, 0);
    assert_eq!(pg_table_count(&store, "governance_requests").await, 0);
    assert_eq!(pg_table_count(&store, "audit_events").await, 1);

    // Duplicate pin request_id rolls back all rows including the latch claim.
    sqlx::query("INSERT INTO governance_requests (request_id,action,fingerprint,operation_id,response_json,created_at) VALUES ('pg-request-seeded','seeded:action','seeded-fingerprint','seeded-op','{}','2026-01-01T00:00:00Z')")
        .execute(store.pool())
        .await
        .unwrap();
    let mut duplicate_pin = pg_bootstrap_records(
        "rollback-pin",
        "Operator Rollback Pin",
        "pg-install-rollback",
        "pg-request-seeded",
    );
    assert!(matches!(
        pg_run_bootstrap(&store, "pg-install-rollback", &duplicate_pin).await,
        Err(StoreError::IdempotencyConflict)
    ));
    assert_eq!(
        pg_table_count(&store, "installation_operator_bootstrap").await,
        0
    );
    assert_eq!(pg_table_count(&store, "governance_credentials").await, 0);
    assert_eq!(pg_table_count(&store, "operator_assignments").await, 0);
    assert_eq!(pg_table_count(&store, "governance_requests").await, 1);
    assert_eq!(pg_table_count(&store, "audit_events").await, 1);

    // Fresh audit id and pin succeed after both rollbacks.
    duplicate_pin.request = GovernanceRequestRecord {
        request_id: "pg-request-rollback-pin".to_owned(),
        ..duplicate_pin.request
    };
    duplicate_pin.audit.event_id = "pg-bootstrap-fresh-audit".to_owned();
    assert_eq!(
        pg_run_bootstrap(&store, "pg-install-rollback", &duplicate_pin)
            .await
            .unwrap(),
        BootstrapInitialOperatorOutcome::Committed
    );
    assert_eq!(
        pg_table_count(&store, "installation_operator_bootstrap").await,
        1
    );
    assert_eq!(pg_table_count(&store, "governance_credentials").await, 1);
    assert_eq!(pg_table_count(&store, "operator_assignments").await, 1);
    assert_eq!(pg_table_count(&store, "governance_requests").await, 2);
    assert_eq!(pg_table_count(&store, "audit_events").await, 2);

    // N parallel distinct-request bootstrap attempts under READ COMMITTED:
    // exactly one commits; all others observe the consumed latch/unique state.
    // Disable the already-committed operator so this second installation is
    // not rejected by the zero-enabled-operator precondition.
    sqlx::query("UPDATE operator_assignments SET enabled = FALSE")
        .execute(store.pool())
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for index in 0..8 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            let records = pg_bootstrap_records(
                &format!("race-{index}"),
                &format!("Operator Race {index}"),
                "pg-install-race",
                &format!("pg-request-race-{index}"),
            );
            pg_run_bootstrap(&store, "pg-install-race", &records).await
        }));
    }
    let mut committed = 0;
    let mut conflicts = 0;
    for task in tasks {
        match task.await.unwrap().unwrap() {
            BootstrapInitialOperatorOutcome::Committed => committed += 1,
            BootstrapInitialOperatorOutcome::Conflict => conflicts += 1,
        }
    }
    assert_eq!((committed, conflicts), (1, 7));
    assert_eq!(
        pg_table_count(&store, "installation_operator_bootstrap").await,
        2
    );
    assert_eq!(pg_table_count(&store, "governance_credentials").await, 2);
    assert_eq!(pg_table_count(&store, "operator_assignments").await, 2);
    assert_eq!(pg_table_count(&store, "audit_events").await, 3);
    assert_eq!(pg_table_count(&store, "governance_requests").await, 3);

    store.pool().close().await;
    drop_disposable_database(&admin_url, &database).await;
}

#[tokio::test]
async fn postgres_bootstrap_distinct_installation_ids_are_globally_serialized() {
    let Some(url) = std::env::var("O3K_DATABASE_URL").ok() else {
        eprintln!(
            "skipping PostgreSQL distinct-installation bootstrap race: O3K_DATABASE_URL unavailable"
        );
        return;
    };
    let parsed = url::Url::parse(&url).unwrap();
    let database = format!("o3k_bootstrap_distinct_{}", uuid::Uuid::now_v7().simple());
    let admin_url = {
        let mut admin = parsed.clone();
        admin.set_path("/postgres");
        admin.to_string()
    };
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE DATABASE {database}"))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
    let isolated_url = {
        let mut target = parsed;
        target.set_path(&format!("/{database}"));
        target.to_string()
    };
    let store = PostgresStore::connect(&isolated_url).await.unwrap();
    store
        .insert_keystone_domain(&KeystoneDomainRecord {
            id: "default".to_owned(),
            name: "Default".to_owned(),
            description: None,
            enabled: true,
            created_at: NOW.to_owned(),
        })
        .await
        .unwrap();

    // Distinct installation IDs must still serialize on the database-global
    // bootstrap lock: only one transaction may observe zero enabled operators
    // and commit; all others must roll back their latch claim and report a
    // bounded conflict rather than leaving a second enabled operator.
    let mut tasks = Vec::new();
    for index in 0..8 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            let records = pg_bootstrap_records(
                &format!("distinct-{index}"),
                &format!("Distinct Operator {index}"),
                &format!("pg-install-distinct-{index}"),
                &format!("pg-request-distinct-{index}"),
            );
            pg_run_bootstrap(&store, &format!("pg-install-distinct-{index}"), &records).await
        }));
    }
    let mut committed = 0;
    let mut conflicts = 0;
    for task in tasks {
        match task.await.unwrap().unwrap() {
            BootstrapInitialOperatorOutcome::Committed => committed += 1,
            BootstrapInitialOperatorOutcome::Conflict => conflicts += 1,
        }
    }
    assert_eq!((committed, conflicts), (1, 7));
    assert_eq!(
        pg_table_count(&store, "installation_operator_bootstrap").await,
        1
    );
    assert_eq!(pg_table_count(&store, "keystone_users").await, 1);
    assert_eq!(pg_table_count(&store, "governance_credentials").await, 1);
    assert_eq!(pg_table_count(&store, "operator_assignments").await, 1);
    assert_eq!(pg_table_count(&store, "audit_events").await, 1);
    assert_eq!(pg_table_count(&store, "governance_requests").await, 1);
    let enabled_operator_assignments: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM operator_assignments WHERE enabled = TRUE AND profile = 'operator-console'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(enabled_operator_assignments, 1);

    // A later distinct installation ID also conflicts without consuming a
    // latch row or changing the single committed authority.
    let late = pg_bootstrap_records(
        "distinct-late",
        "Distinct Operator Late",
        "pg-install-distinct-late",
        "pg-request-distinct-late",
    );
    assert_eq!(
        pg_run_bootstrap(&store, "pg-install-distinct-late", &late)
            .await
            .unwrap(),
        BootstrapInitialOperatorOutcome::Conflict
    );
    assert_eq!(
        pg_table_count(&store, "installation_operator_bootstrap").await,
        1
    );
    assert_eq!(pg_table_count(&store, "operator_assignments").await, 1);
    assert_eq!(pg_table_count(&store, "audit_events").await, 1);

    store.pool().close().await;
    drop_disposable_database(&admin_url, &database).await;
}

#[tokio::test]
async fn postgres_governance_repository_parity() {
    let Some(url) = std::env::var("O3K_DATABASE_URL").ok() else {
        eprintln!("skipping PostgreSQL governance parity: O3K_DATABASE_URL unavailable");
        return;
    };
    // Use a disposable database so concurrently running PostgreSQL integration
    // binaries cannot reset this test's schema out from under it.
    let parsed = url::Url::parse(&url).unwrap();
    let database = format!("o3k_governance_{}", uuid::Uuid::now_v7().simple());
    let admin_url = {
        let mut admin = parsed.clone();
        admin.set_path("/postgres");
        admin.to_string()
    };
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE DATABASE {database}"))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
    let isolated_url = {
        let mut target = parsed;
        target.set_path(&format!("/{database}"));
        target.to_string()
    };
    let store = PostgresStore::connect(&isolated_url).await.unwrap();
    let peer = PostgresStore::connect(&isolated_url).await.unwrap();
    seed(&store).await;

    // Bounded keyset pagination with no overlap.
    let first = store.list_governance_projects_page(None, 2).await.unwrap();
    assert_eq!(
        first
            .items
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>(),
        ["gov-proj-1", "gov-proj-2"]
    );
    assert!(first.has_more);
    assert_eq!(first.continuation_key.as_deref(), Some("gov-proj-2"));
    let second = store
        .list_governance_projects_page(first.continuation_key.as_deref(), 2)
        .await
        .unwrap();
    assert_eq!(
        second
            .items
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>(),
        ["gov-proj-3", "gov-proj-off"]
    );
    assert!(!second.has_more);
    assert!(store.list_governance_projects_page(None, 0).await.is_err());

    // Reference existence/enablement facts.
    let enabled = store
        .check_governance_references("gov-user", "gov-proj-1", "gov-role-1")
        .await
        .unwrap();
    assert_eq!(
        enabled,
        GovernanceReferences {
            principal_exists: true,
            principal_enabled: true,
            project_exists: true,
            project_enabled: true,
            role_exists: true,
        }
    );
    let disabled = store
        .check_governance_references("gov-user-off", "gov-proj-off", "missing-role")
        .await
        .unwrap();
    assert!(disabled.principal_exists && !disabled.principal_enabled);
    assert!(disabled.project_exists && !disabled.project_enabled);
    assert!(!disabled.role_exists);

    // Create once, replay converges on Existing, exactly one audit row.
    let created = store
        .create_role_assignment_with_audit(
            &assignment("pg-assign-1", "gov-user", "gov-proj-1", "gov-role-1"),
            &audit_event("create"),
        )
        .await
        .unwrap();
    assert!(matches!(created, CreateAssignmentOutcome::Created(_)));
    let replay = store
        .create_role_assignment_with_audit(
            &assignment("pg-assign-2", "gov-user", "gov-proj-1", "gov-role-1"),
            &audit_event("replay"),
        )
        .await
        .unwrap();
    assert!(
        matches!(replay, CreateAssignmentOutcome::Existing(_)),
        "replayed assignment was reported as created"
    );
    if let CreateAssignmentOutcome::Existing(existing) = replay {
        assert_eq!(existing.id, "pg-assign-1");
    }
    assert_eq!(audit_count(&store).await, 1);
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM keystone_role_assignments")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(rows, 1);

    // Filtered assignment listing and role grants.
    let filtered = store
        .list_governance_assignments_page(
            &GovernanceAssignmentFilter {
                principal_id: Some("gov-user".to_owned()),
                project_id: Some("gov-proj-1".to_owned()),
                role_id: None,
            },
            None,
            10,
        )
        .await
        .unwrap();
    assert_eq!(filtered.items.len(), 1);
    let grants = store.get_governance_role_grants("gov-user").await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].project_id, "gov-proj-1");

    // Required-audit failure rolls the assignment mutation back.
    sqlx::query(
        "CREATE FUNCTION governance_test_fail_audit() RETURNS trigger AS $$
         BEGIN RAISE EXCEPTION 'injected audit failure'; END;
         $$ LANGUAGE plpgsql",
    )
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER governance_test_fail_audit BEFORE INSERT ON audit_events
         FOR EACH ROW EXECUTE FUNCTION governance_test_fail_audit()",
    )
    .execute(store.pool())
    .await
    .unwrap();
    let failed = store
        .create_role_assignment_with_audit(
            &assignment("pg-assign-rollback", "gov-user", "gov-proj-2", "gov-role-2"),
            &audit_event("fail"),
        )
        .await;
    assert!(matches!(failed, Err(StoreError::Database(_))));
    assert_eq!(
        store
            .get_governance_assignment("pg-assign-rollback")
            .await
            .unwrap(),
        None
    );
    let failed_delete = store
        .delete_role_assignment_with_audit("pg-assign-1", &audit_event("fail-delete"))
        .await;
    assert!(matches!(failed_delete, Err(StoreError::Database(_))));
    assert!(
        store
            .get_governance_assignment("pg-assign-1")
            .await
            .unwrap()
            .is_some()
    );
    sqlx::query("DROP TRIGGER governance_test_fail_audit ON audit_events")
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("DROP FUNCTION governance_test_fail_audit()")
        .execute(store.pool())
        .await
        .unwrap();

    // Delete succeeds and is reported once.
    assert!(
        store
            .delete_role_assignment_with_audit("pg-assign-1", &audit_event("delete"))
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .get_governance_assignment("pg-assign-1")
            .await
            .unwrap(),
        None
    );
    assert!(
        !store
            .delete_role_assignment_with_audit("pg-assign-1", &audit_event("delete-absent"))
            .await
            .unwrap()
    );

    // Two independent writers of the identical assignment converge on one row.
    let race_a = assignment("pg-race-a", "gov-user", "gov-proj-3", "gov-role-3");
    let race_b = assignment("pg-race-b", "gov-user", "gov-proj-3", "gov-role-3");
    let race_a_audit = audit_event("race-a");
    let race_b_audit = audit_event("race-b");
    let (a, b) = tokio::join!(
        store.create_role_assignment_with_audit(&race_a, &race_a_audit),
        peer.create_role_assignment_with_audit(&race_b, &race_b_audit),
    );
    let a = a.unwrap();
    let b = b.unwrap();
    let created = [&a, &b]
        .iter()
        .filter(|outcome| matches!(outcome, CreateAssignmentOutcome::Created(_)))
        .count();
    let existing = [&a, &b]
        .iter()
        .filter(|outcome| matches!(outcome, CreateAssignmentOutcome::Existing(_)))
        .count();
    assert_eq!((created, existing), (1, 1), "{a:?} / {b:?}");
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM keystone_role_assignments WHERE user_id = 'gov-user' AND project_id = 'gov-proj-3'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(rows, 1);

    store.pool().close().await;
    peer.pool().close().await;
    drop_disposable_database(&admin_url, &database).await;
}

// Under nextest every test runs in its own process, so process-wide locks
// cannot serialize fixture teardown: a closed pool's server-side backend may
// still be terminating when the drop runs (SQLSTATE 55006). Terminate
// leftover backends, then force the drop with a bounded retry (mirrors
// postgres_metering.rs).
async fn drop_disposable_database(admin_url: &str, database: &str) {
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(admin_url)
        .await
        .unwrap();
    let _ = sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(database)
    .execute(&admin)
    .await;
    let mut last_error: Option<sqlx::Error> = None;
    for attempt in 0..5u64 {
        match sqlx::query(&format!("DROP DATABASE {database} WITH (FORCE)"))
            .execute(&admin)
            .await
        {
            Ok(_) => {
                admin.close().await;
                return;
            }
            Err(error) => {
                last_error = Some(error);
                tokio::time::sleep(std::time::Duration::from_millis(100 * (attempt + 1))).await;
            }
        }
    }
    admin.close().await;
    // Retries exhausted: fail the test with the final driver error.
    let drop_result: Result<(), sqlx::Error> = Err(last_error.unwrap_or_else(|| {
        sqlx::Error::Protocol("DROP DATABASE retry loop produced no error".into())
    }));
    assert!(
        drop_result.is_ok(),
        "failed to drop disposable database {database} after retries: {drop_result:?}"
    );
}
