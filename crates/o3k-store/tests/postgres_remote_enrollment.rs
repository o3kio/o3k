#![allow(clippy::expect_used, clippy::unwrap_used)]

//! PostgreSQL conformance for the ADR-0194 remote enrollment store: the
//! partial unique indexes, conditional transitions, and conflict semantics
//! must match the SQLite adapter. Skipped when O3K_DATABASE_URL is absent.

use o3k_store::{
    O3kStore, RemoteEnrollmentCredentialRecord, RemoteEnrollmentGrantRecord,
    RemoteEnrollmentRepository,
};
use sqlx::postgres::PgPoolOptions;

fn credential_record(id: &str, agent: &str, epoch: &str) -> RemoteEnrollmentCredentialRecord {
    RemoteEnrollmentCredentialRecord {
        credential_id: id.to_owned(),
        installation_id: "install-1".to_owned(),
        site_id: "site-1".to_owned(),
        verifier: "v1$aa$bb".to_owned(),
        bound_grant_id: None,
        pinned_agent_id: agent.to_owned(),
        pinned_agent_epoch: epoch.to_owned(),
        pinned_csr_sha256: String::new(),
        state: "active".to_owned(),
        created_at_unix_ms: 10,
        expires_at_unix_ms: 10_000_000,
        updated_at_unix_ms: 10,
    }
}

fn grant_record(
    id: &str,
    credential_id: &str,
    agent: &str,
    epoch: &str,
    csr: &str,
) -> RemoteEnrollmentGrantRecord {
    RemoteEnrollmentGrantRecord {
        grant_id: id.to_owned(),
        installation_id: "install-1".to_owned(),
        site_id: "site-1".to_owned(),
        credential_id: credential_id.to_owned(),
        agent_id: agent.to_owned(),
        agent_epoch: epoch.to_owned(),
        csr_sha256: csr.to_owned(),
        state: "issued".to_owned(),
        certificate_fingerprint_sha256: None,
        certificate_chain_pem: None,
        certificate_ca_pem: None,
        certificate_expires_at_unix_ms: None,
        attempt_id: None,
        issuer_error: None,
        provider_operation_id: None,
        provider_id: None,
        provider_result: None,
        rejection_reason: None,
        created_at_unix_ms: 20,
        expires_at_unix_ms: 9_000_000,
        updated_at_unix_ms: 20,
        consumed_at_unix_ms: None,
    }
}

#[tokio::test]
async fn postgres_remote_enrollment_matches_sqlite_conflict_semantics() {
    let Some(url) = std::env::var("O3K_DATABASE_URL").ok() else {
        eprintln!("skipping PostgreSQL remote enrollment test: O3K_DATABASE_URL unavailable");
        return;
    };
    let mut parsed = url::Url::parse(&url).expect("valid PostgreSQL URL");
    let database = format!("o3k_remote_enrollment_{}", uuid::Uuid::now_v7().simple());
    let mut admin_url = parsed.clone();
    admin_url.set_path("/postgres");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(admin_url.as_str())
        .await
        .expect("connect to PostgreSQL admin database");
    sqlx::query(&format!("CREATE DATABASE {database}"))
        .execute(&admin)
        .await
        .expect("create isolated remote enrollment database");
    admin.close().await;
    parsed.set_path(&format!("/{database}"));
    let isolated_url = parsed.to_string();
    let store = O3kStore::connect_postgres(&isolated_url)
        .await
        .expect("migrate isolated PostgreSQL database");

    store
        .insert_remote_credential(&credential_record("cred-1", "agent-1", "epoch-1"))
        .await
        .expect("insert credential");
    store
        .insert_remote_credential(&credential_record("cred-2", "agent-1", "epoch-1"))
        .await
        .expect("insert second credential");

    // Partial unique index: one non-terminal grant per exact tuple, even
    // between separate credentials.
    let csr = "a".repeat(64);
    store
        .insert_remote_grant(&grant_record(
            "grant-1", "cred-1", "agent-1", "epoch-1", &csr,
        ))
        .await
        .expect("insert first grant");
    let conflict = store
        .insert_remote_grant(&grant_record(
            "grant-2", "cred-2", "agent-1", "epoch-1", &csr,
        ))
        .await;
    assert!(conflict.is_err(), "duplicate active tuple must conflict");
    let mut replacement = grant_record("grant-2", "cred-2", "agent-1", "epoch-2", &"c".repeat(64));
    replacement.created_at_unix_ms = 21;
    replacement.updated_at_unix_ms = 21;
    store
        .insert_remote_grant(&replacement)
        .await
        .expect("insert newer agent grant");
    let latest = store
        .find_latest_remote_grant_for_agent("install-1", "site-1", "agent-1")
        .await
        .expect("query latest grant")
        .expect("latest grant exists");
    assert_eq!(latest.grant_id, "grant-2");
    assert!(
        store
            .find_latest_remote_grant_for_agent("install-1", "site-2", "agent-1")
            .await
            .expect("query scoped latest grant")
            .is_none()
    );

    // Conditional transitions are fenced by state and attempt identity.
    let wrong_state = store
        .complete_remote_issuance(
            "grant-1",
            "attempt-x",
            &"f".repeat(64),
            "pem",
            "ca",
            9_000,
            100,
        )
        .await;
    assert!(
        matches!(wrong_state, Err(o3k_store::StoreError::OwnershipConflict)),
        "issuance completion from the wrong state must conflict"
    );
    let attempt = uuid::Uuid::new_v4().to_string();
    store
        .begin_remote_issuance("grant-1", &attempt, 200)
        .await
        .expect("begin issuance");
    let raced = store
        .begin_remote_issuance("grant-1", &uuid::Uuid::new_v4().to_string(), 300)
        .await;
    assert!(
        matches!(raced, Err(o3k_store::StoreError::OwnershipConflict)),
        "a second issuance while unresolved must conflict, never a fresh signing"
    );
    let wrong_attempt = store
        .complete_remote_issuance(
            "grant-1",
            &uuid::Uuid::new_v4().to_string(),
            &"f".repeat(64),
            "pem",
            "ca",
            9_000,
            400,
        )
        .await;
    assert!(
        matches!(wrong_attempt, Err(o3k_store::StoreError::OwnershipConflict)),
        "attempt identity fencing must hold"
    );
    store
        .complete_remote_issuance(
            "grant-1",
            &attempt,
            &"f".repeat(64),
            "pem",
            "ca",
            9_000,
            500,
        )
        .await
        .expect("complete issuance");
    let operation = uuid::Uuid::new_v4().to_string();
    store
        .begin_remote_provider_operation("grant-1", &operation, 600)
        .await
        .expect("begin provider operation");
    store
        .mark_remote_provider_unknown("grant-1", &operation, 700)
        .await
        .expect("record unknown provider result");
    let pending = store
        .list_remote_provider_pending_grants()
        .await
        .expect("list pending grants");
    assert_eq!(
        pending
            .iter()
            .map(|grant| grant.grant_id.as_str())
            .collect::<Vec<_>>(),
        vec!["grant-1"]
    );
    assert_eq!(
        store
            .expire_remote_grants(10_000_000)
            .await
            .expect("expire terminal grants"),
        1
    );
    assert_eq!(
        store
            .get_remote_grant("grant-1")
            .await
            .expect("get pending grant")
            .expect("pending grant exists")
            .state,
        "provider_pending"
    );

    // Concurrent equivalent inserts race on the partial unique index: at most
    // one row survives per tuple.
    let mut handles = Vec::new();
    for index in 0..8 {
        let store = O3kStore::connect_postgres(&isolated_url)
            .await
            .expect("second connection");
        let csr = "b".repeat(64);
        handles.push(tokio::spawn(async move {
            store
                .insert_remote_grant(&grant_record(
                    &format!("race-{index}"),
                    "cred-1",
                    "agent-race",
                    "epoch-1",
                    &csr,
                ))
                .await
        }));
    }
    let mut succeeded = 0;
    for handle in handles {
        if handle.await.unwrap().is_ok() {
            succeeded += 1;
        }
    }
    assert_eq!(succeeded, 1, "exactly one concurrent insert survives");

    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(admin_url.as_str())
        .await
        .expect("connect to admin database for cleanup");
    // FORCE terminates the test's still-open pooled sessions; the drop runs
    // on the admin connection, never from inside the isolated database.
    sqlx::query(&format!("DROP DATABASE {database} WITH (FORCE)"))
        .execute(&admin)
        .await
        .expect("drop isolated database");
    admin.close().await;
}
