#![allow(clippy::expect_used, clippy::unwrap_used)]

use o3k_store::AgentCommandRepository;
use o3k_store::OperationRepository;
use o3k_store::ResourceRepository;
use o3k_store::{
    AgentCommandRecord, AgentCommandState, OperationRecord, OperationState, PostgresStore,
    ResourceRecord, StoreError,
};
use sqlx::{
    Connection, PgPool,
    postgres::{PgConnection, PgPoolOptions},
};
use uuid::Uuid;

fn database_url() -> String {
    std::env::var("O3K_DATABASE_URL")
        .expect("O3K_DATABASE_URL must be set for PostgreSQL agent-command conformance")
}

#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_agent_command_idempotency_recompare_matches_sqlite() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");

    let resource_id = Uuid::now_v7();
    let operation_id = Uuid::now_v7();
    store
        .insert_resource(&ResourceRecord {
            id: resource_id,
            kind: "volume".to_owned(),
            project_id: "project-a".to_owned(),
            generation: 1,
            observed_generation: 1,
            desired_state: "available".to_owned(),
            observed_state: "available".to_owned(),
            provider_id: None,
        })
        .await
        .expect("resource");
    store
        .insert_operation(&OperationRecord {
            id: operation_id,
            resource_id,
            kind: "storage:volume".to_owned(),
            state: OperationState::Pending,
            provider_operation_id: None,
            error_category: None,
            error_message: None,
        })
        .await
        .expect("operation");

    let command = AgentCommandRecord {
        command_id: "pg-command-1".to_owned(),
        idempotency_key: "pg-volume-create-1".to_owned(),
        operation_id,
        resource_id,
        agent_id: "agent-a".to_owned(),
        agent_epoch: "epoch-a".to_owned(),
        payload_fingerprint_sha256: "a".repeat(64),
        payload: b"command-payload".to_vec(),
        state: AgentCommandState::Pending,
        accepted_sequence: 0,
        last_sequence: 0,
        provider_operation_id: None,
        provider_resource_id: None,
    };

    let inserted = store
        .insert_agent_command(&command)
        .await
        .expect("insert agent command");
    assert_eq!(inserted, command);
    // An identical retry is idempotent and returns the durable record.
    let retried = store
        .insert_agent_command(&command)
        .await
        .expect("identical retry must be idempotent");
    assert_eq!(retried, command);

    // The same idempotency key with a different identity must conflict
    // decisively (StoreError::Corrupt, exactly like the SQLite backend), not
    // surface a generic ResourceAlreadyExists a caller could mistake for an
    // acknowledgement.
    let different_payload = AgentCommandRecord {
        payload_fingerprint_sha256: "b".repeat(64),
        payload: b"different-payload".to_vec(),
        ..command.clone()
    };
    let error = store
        .insert_agent_command(&different_payload)
        .await
        .expect_err("same key with a different payload must conflict");
    assert!(
        matches!(error, StoreError::Corrupt(_)),
        "unexpected error: {error:?}"
    );
    let different_command = AgentCommandRecord {
        command_id: "pg-command-2".to_owned(),
        ..different_payload
    };
    let error = store
        .insert_agent_command(&different_command)
        .await
        .expect_err("same key on a different command must conflict");
    assert!(
        matches!(error, StoreError::Corrupt(_)),
        "unexpected error: {error:?}"
    );

    // The same idempotency key cannot be rebound to another canonical
    // resource, even if that other resource and its operation both exist.
    let other_resource_id = Uuid::now_v7();
    let other_operation_id = Uuid::now_v7();
    store
        .insert_resource(&ResourceRecord {
            id: other_resource_id,
            kind: "volume".to_owned(),
            project_id: "project-a".to_owned(),
            generation: 1,
            observed_generation: 1,
            desired_state: "available".to_owned(),
            observed_state: "available".to_owned(),
            provider_id: None,
        })
        .await
        .expect("other canonical resource");
    store
        .insert_operation(&OperationRecord {
            id: other_operation_id,
            resource_id: other_resource_id,
            kind: "storage:volume".to_owned(),
            state: OperationState::Pending,
            provider_operation_id: None,
            error_category: None,
            error_message: None,
        })
        .await
        .expect("other canonical operation");
    let different_resource = AgentCommandRecord {
        command_id: "pg-command-3".to_owned(),
        operation_id: other_operation_id,
        resource_id: other_resource_id,
        ..command.clone()
    };
    let error = store
        .insert_agent_command(&different_resource)
        .await
        .expect_err("an idempotency key cannot be rebound to another resource");
    assert!(
        matches!(error, StoreError::Corrupt(_)),
        "unexpected error: {error:?}"
    );

    // Reusing a command ID for another idempotency key is a conflict, even
    // though the colliding row is found by command ID rather than key.
    let reused_command_id = AgentCommandRecord {
        idempotency_key: "pg-volume-create-2".to_owned(),
        ..command.clone()
    };
    let error = store
        .insert_agent_command(&reused_command_id)
        .await
        .expect_err("command ID collision must be classified as a conflict");
    assert!(
        matches!(error, StoreError::IdempotencyConflict),
        "unexpected error: {error:?}"
    );

    let running = store
        .update_agent_command(
            &command.command_id,
            AgentCommandState::Running,
            1,
            1,
            Some("p-op-1"),
            Some("p-res-1"),
        )
        .await
        .expect("update agent command");
    assert_eq!(running.state, AgentCommandState::Running);
    // Exact duplicate insert of the original pending identity returns the
    // current non-pending row, matching SQLite semantics.
    assert_eq!(
        store
            .insert_agent_command(&command)
            .await
            .expect("duplicate insert returns current row"),
        running
    );
    // Stale sequence is a no-op; identical same-sequence evidence is an
    // idempotent no-op; conflicting evidence at one sequence is Corrupt.
    assert_eq!(
        store
            .update_agent_command(
                &command.command_id,
                AgentCommandState::Accepted,
                0,
                0,
                None,
                None,
            )
            .await
            .expect("stale sequence no-op"),
        running
    );
    assert_eq!(
        store
            .update_agent_command(
                &command.command_id,
                AgentCommandState::Running,
                1,
                1,
                Some("p-op-1"),
                Some("p-res-1"),
            )
            .await
            .expect("same-sequence retry"),
        running
    );
    assert!(matches!(
        store
            .update_agent_command(
                &command.command_id,
                AgentCommandState::Accepted,
                1,
                1,
                Some("p-op-1"),
                Some("p-res-1"),
            )
            .await,
        Err(StoreError::Corrupt(_))
    ));
    // Provider identity conflicts and out-of-range sequences fail closed.
    assert!(matches!(
        store
            .update_agent_command(
                &command.command_id,
                AgentCommandState::Running,
                1,
                2,
                Some("p-op-other"),
                Some("p-res-1"),
            )
            .await,
        Err(StoreError::Corrupt(_))
    ));
    assert!(matches!(
        store
            .update_agent_command(
                &command.command_id,
                AgentCommandState::Running,
                1,
                u64::MAX,
                Some("p-op-1"),
                Some("p-res-1"),
            )
            .await,
        Err(StoreError::Corrupt(_))
    ));
    let overflow_command = AgentCommandRecord {
        command_id: "pg-command-overflow".to_owned(),
        idempotency_key: "pg-volume-create-overflow".to_owned(),
        accepted_sequence: u64::MAX,
        ..command.clone()
    };
    assert!(matches!(
        store.insert_agent_command(&overflow_command).await,
        Err(StoreError::Corrupt(_))
    ));

    // UnknownOutcome cannot regress to Running; terminal Succeeded cannot
    // regress to Failed.
    let unknown = store
        .update_agent_command(
            &command.command_id,
            AgentCommandState::UnknownOutcome,
            1,
            2,
            Some("p-op-1"),
            Some("p-res-1"),
        )
        .await
        .expect("unknown outcome");
    assert_eq!(unknown.state, AgentCommandState::UnknownOutcome);
    assert!(matches!(
        store
            .update_agent_command(
                &command.command_id,
                AgentCommandState::Running,
                1,
                3,
                Some("p-op-1"),
                Some("p-res-1"),
            )
            .await,
        Err(StoreError::Corrupt(_))
    ));
    let succeeded = store
        .update_agent_command(
            &command.command_id,
            AgentCommandState::Succeeded,
            1,
            3,
            Some("p-op-1"),
            Some("p-res-1"),
        )
        .await
        .expect("succeeded");
    assert_eq!(succeeded.state, AgentCommandState::Succeeded);
    assert!(matches!(
        store
            .update_agent_command(
                &command.command_id,
                AgentCommandState::Failed,
                1,
                4,
                Some("p-op-1"),
                Some("p-res-1"),
            )
            .await,
        Err(StoreError::Corrupt(_))
    ));

    // The durable row behind the idempotency key reflects the final state.
    let existing = store
        .get_agent_command_by_idempotency_key(&command.idempotency_key)
        .await
        .expect("existing durable record");
    assert_eq!(existing, succeeded);
}

/// Acquires a session-level advisory lock on the shared PostgreSQL test
/// database, held by a dedicated connection for the caller's entire test.
/// The shared `o3k-shared-test-database` key serializes every test group that
/// destructively resets the database against each other, even across separate
/// `cargo test` processes. Matches
/// `o3k_store::conformance::prepare_shared_postgres_test_database`.
async fn acquire_database_guard(url: &str) -> PgConnection {
    o3k_store::conformance::assert_destructive_postgres_test_database(url)
        .expect("destructive PostgreSQL test database must have the expected purpose");
    let mut connection = PgConnection::connect(url)
        .await
        .expect("connect to the shared PostgreSQL conformance database");
    sqlx::query("SELECT pg_advisory_lock(hashtextextended('o3k-shared-test-database', 0))")
        .execute(&mut connection)
        .await
        .expect("acquire the shared PostgreSQL test-database advisory lock");
    connection
}

async fn fresh_pool(url: &str) -> PgPool {
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(url)
        .await
        .expect("connect to PostgreSQL");
    sqlx::query("DROP SCHEMA IF EXISTS public CASCADE")
        .execute(&pool)
        .await
        .expect("drop test schema");
    sqlx::query("CREATE SCHEMA public")
        .execute(&pool)
        .await
        .expect("create test schema");
    pool
}
