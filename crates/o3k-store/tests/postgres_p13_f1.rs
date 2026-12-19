#![allow(clippy::expect_used, clippy::unwrap_used)]

use o3k_store::NetworkPlanWorkRepository;
use o3k_store::NetworkProjectionRepository;
use std::net::Ipv4Addr;
use std::{
    borrow::Cow,
    sync::{Arc, Mutex},
};

use o3k_store::{
    CanonicalAddressPoolRecord, CanonicalAddressRealmRecord, CanonicalEndpointRecord,
    CanonicalNetworkRecord, CanonicalRealmBindingRecord, FabricHostTransportIdentityRecord,
    NetworkPlanWorkRecord, NetworkPlanWorkState, O3kStore, PlacementProviderMetadata,
    PlacementProviderRecord, PlacementRepository, PortRecord, PostgresStore,
    ProviderMutationContext, StoreError, SubnetRecord,
};
use sqlx::{
    Connection, PgPool, Row,
    postgres::{PgConnection, PgPoolOptions},
};
use tracing::{
    Subscriber,
    field::{Field, Visit},
    instrument::WithSubscriber,
};
use tracing_subscriber::{Layer, layer::Context, prelude::*, registry::LookupSpan};
use uuid::Uuid;

fn database_url() -> String {
    std::env::var("O3K_DATABASE_URL")
        .expect("O3K_DATABASE_URL must be set for P13.1F1 PostgreSQL conformance")
}

#[derive(Clone, Default)]
struct PlacementEventCapture(Arc<Mutex<Vec<CapturedFields>>>);

type CapturedFields = Vec<(String, String)>;

impl<S> Layer<S> for PlacementEventCapture
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    fn on_event(&self, event: &tracing::Event<'_>, _context: Context<'_, S>) {
        if event.metadata().target() != "o3k.placement.registration" {
            return;
        }
        let mut fields = Vec::new();
        event.record(&mut PlacementEventVisitor(&mut fields));
        self.0.lock().expect("capture lock").push(fields);
    }
}

struct PlacementEventVisitor<'a>(&'a mut Vec<(String, String)>);

impl Visit for PlacementEventVisitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.push((field.name().to_owned(), format!("{value:?}")));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push((field.name().to_owned(), value.to_owned()));
    }
}

#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_f1_provider_reenrollment_rejects_stale_id_and_node_collision() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");

    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES ($1, $2, 'Unavailable', 7)",
    )
    .bind("compute-agent")
    .bind("stale-node-id")
    .execute(&pool)
    .await
    .expect("seed stale canonical provider row");

    let capture = PlacementEventCapture::default();
    let stale = store
        .register_provider("compute-agent", &[])
        .with_subscriber(tracing_subscriber::registry().with(capture.clone()))
        .await;
    assert!(matches!(
        stale,
        Err(StoreError::ProviderReferenceAlreadyExists)
    ));
    let stale_row = sqlx::query(
        "SELECT node_id, state, generation FROM placement_providers WHERE id = 'compute-agent'",
    )
    .fetch_one(&pool)
    .await
    .expect("read preserved stale provider row");
    assert_eq!(stale_row.get::<String, _>("node_id"), "stale-node-id");
    assert_eq!(stale_row.get::<String, _>("state"), "Unavailable");
    assert_eq!(stale_row.get::<i64, _>("generation"), 7);
    let diagnostic = {
        let captured = capture.0.lock().expect("capture lock");
        captured
            .iter()
            .find(|fields| {
                fields.iter().any(|(name, value)| {
                    name == "event_name" && value == "provider_registration_diagnostic"
                })
            })
            .expect("stale-id collision emits diagnostic")
            .clone()
    };
    let rows = diagnostic
        .iter()
        .find(|(name, _)| name == "existing_provider_rows")
        .map(|(_, value)| value)
        .expect("diagnostic includes canonical rows");
    assert!(rows.contains("id=compute-agent"));
    assert!(rows.contains("node_id=stale-node-id"));

    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES ($1, $2, 'Enabled', 1)",
    )
    .bind("other-provider")
    .bind("owned-node-id")
    .execute(&pool)
    .await
    .expect("seed independently owned node id");

    let err = store
        .register_provider("owned-node-id", &[])
        .await
        .expect_err("a different provider's node id must remain unique");
    assert!(matches!(err, StoreError::ProviderReferenceAlreadyExists));

    let winner = sqlx::query(
        "SELECT node_id, state, generation FROM placement_providers WHERE id = 'other-provider'",
    )
    .fetch_one(&pool)
    .await
    .expect("read the untouched winner row after the rejected collision");
    assert_eq!(winner.get::<String, _>("node_id"), "owned-node-id");
    assert_eq!(winner.get::<String, _>("state"), "Enabled");
    assert_eq!(winner.get::<i64, _>("generation"), 1);
}

#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_f1_import_rejects_provider_id_rebinding() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");
    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES ($1, $2, 'Enabled', 7)",
    )
    .bind("provider-owner")
    .bind("node-owner")
    .execute(&pool)
    .await
    .expect("seed provider owner");

    let imported = PlacementProviderRecord {
        id: "provider-owner".to_owned(),
        node_id: "foreign-node".to_owned(),
        state: "Enabled".to_owned(),
        generation: 99,
        inventories: Vec::new(),
        allocations: Vec::new(),
        parent_provider_id: None,
        traits: vec!["foreign-trait".to_owned()],
        failure_domains: Vec::new(),
        location: Some("foreign-location".to_owned()),
    };
    assert!(matches!(
        store.import_provider(&imported).await,
        Err(StoreError::ProviderReferenceAlreadyExists)
    ));
    let row =
        sqlx::query("SELECT node_id, state, generation FROM placement_providers WHERE id = $1")
            .bind("provider-owner")
            .fetch_one(&pool)
            .await
            .expect("read unchanged provider");
    assert_eq!(row.get::<String, _>("node_id"), "node-owner");
    assert_eq!(row.get::<String, _>("state"), "Enabled");
    assert_eq!(row.get::<i64, _>("generation"), 7);
}

#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_f1_import_rejects_foreign_node_id_holder() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");
    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES ($1, $2, 'Enabled', 7)",
    )
    .bind("existing-provider")
    .bind("owned-node")
    .execute(&pool)
    .await
    .expect("seed node owner");
    let imported = PlacementProviderRecord {
        id: "new-provider".to_owned(),
        node_id: "owned-node".to_owned(),
        state: "Enabled".to_owned(),
        generation: 99,
        inventories: Vec::new(),
        allocations: Vec::new(),
        parent_provider_id: None,
        traits: Vec::new(),
        failure_domains: Vec::new(),
        location: None,
    };
    assert!(matches!(
        store.import_provider(&imported).await,
        Err(StoreError::ProviderReferenceAlreadyExists)
    ));
    let row = sqlx::query(
        "SELECT id, node_id, state, generation FROM placement_providers WHERE id = 'existing-provider'",
    )
    .fetch_one(&pool)
    .await
    .expect("read preserved node owner");
    assert_eq!(row.get::<String, _>("id"), "existing-provider");
    assert_eq!(row.get::<String, _>("node_id"), "owned-node");
    assert_eq!(row.get::<i64, _>("generation"), 7);
}

/// SPEC-0052 §8 / #1241: concurrent registrations must not repair or adopt a
/// durable provider row whose node identity differs from the request.
#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_f1_concurrent_mismatched_identity_fails_closed() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");

    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES ($1, $2, 'Unavailable', 7)",
    )
    .bind("foreign-provider-id")
    .bind("compute-agent")
    .execute(&pool)
    .await
    .expect("seed the competing canonical node identity");

    let request_context = ProviderMutationContext {
        origin: "authenticated-join".to_owned(),
        site_identity: Some("site-test".to_owned()),
        installation_identity: Some("installation-test".to_owned()),
        request_id: Some("request-test\ncontrol".to_owned()),
        agent_id: Some("agent-test".to_owned()),
        agent_epoch: Some("epoch-test".to_owned()),
        bootstrap_phase: Some("agent-registration-then-provider-registration".to_owned()),
        ..Default::default()
    };
    let event_capture = PlacementEventCapture::default();
    let registration = async {
        tokio::join!(
            store.register_provider("compute-agent", &[]),
            store.register_provider_metadata_with_context(
                PlacementProviderMetadata {
                    node_id: "compute-agent",
                    inventories: &[],
                    parent_provider_id: None,
                    traits: &[],
                    failure_domains: &[],
                    location: None,
                },
                &request_context,
            )
        )
    };
    let (repair, collision) = registration
        .with_subscriber(tracing_subscriber::registry().with(event_capture.clone()))
        .await;

    assert!(matches!(
        repair,
        Err(StoreError::ProviderReferenceAlreadyExists)
    ));
    assert!(
        matches!(collision, Err(StoreError::ProviderReferenceAlreadyExists)),
        "foreign node-id collision must fail closed under concurrent registration: {collision:?}"
    );
    {
        let captured = event_capture.0.lock().expect("capture lock");
        let diagnostic = captured.iter().find(|fields| {
            fields.iter().any(|(name, value)| {
                name == "event_name" && value == "provider_registration_diagnostic"
            }) && fields
                .iter()
                .any(|(name, value)| name == "origin" && value == "authenticated-join")
        });
        let field = |name: &str| {
            diagnostic.and_then(|fields| {
                fields
                    .iter()
                    .find(|(field, _)| field == name)
                    .map(|(_, value)| value.as_str())
            })
        };
        assert!(
            diagnostic.is_some(),
            "real PostgreSQL failure emits its diagnostic"
        );
        assert_eq!(field("sqlstate"), Some("unavailable"));
        assert_eq!(field("constraint"), Some("unavailable"));
        assert_eq!(field("origin"), Some("authenticated-join"));
        assert_eq!(field("request_id"), Some("request-test�control"));
        assert_eq!(field("authenticated_agent_identity"), Some("agent-test"));
        assert_eq!(field("authenticated_agent_epoch"), Some("epoch-test"));
        assert!(field("controller_instance_id").is_some());
        assert!(field("process_id").is_some());
        assert_eq!(
            field("bootstrap_phase"),
            Some("agent-registration-then-provider-registration")
        );
        assert_eq!(field("existing_provider_rows_status"), Some("available"));
        assert!(
            field("existing_provider_rows")
                .unwrap_or_default()
                .contains("id=foreign-provider-id node_id=compute-agent")
        );
        assert!(!format!("{diagnostic:?}").contains('\n'));
        assert_eq!(field("error_kind"), Some("provider_identity_conflict"));
        assert_eq!(field("transaction_outcome"), Some("rolled_back"));
    }

    let owners = sqlx::query(
        "SELECT id, node_id, state, generation FROM placement_providers WHERE node_id = $1",
    )
    .bind("compute-agent")
    .fetch_all(&pool)
    .await
    .expect("inspect the winning node owner");
    assert_eq!(
        owners.len(),
        1,
        "exactly one foreign provider row must retain the canonical node id"
    );
    assert_eq!(owners[0].get::<String, _>("id"), "foreign-provider-id");
    assert_eq!(owners[0].get::<String, _>("node_id"), "compute-agent");
    assert_eq!(owners[0].get::<String, _>("state"), "Unavailable");
    assert_eq!(owners[0].get::<i64, _>("generation"), 7);

    let node_owners: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM placement_providers WHERE node_id = $1")
            .bind("compute-agent")
            .fetch_one(&pool)
            .await
            .expect("inspect the contested canonical node id");
    assert_eq!(
        node_owners, 1,
        "the original row must retain the canonical node id"
    );
    assert!(
        store
            .get_provider("foreign-provider-id")
            .await
            .expect("read foreign provider")
            .is_some()
    );
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM placement_providers")
        .fetch_one(&pool)
        .await
        .expect("count provider rows");
    assert_eq!(
        total, 1,
        "the failed collision must not leave a provider row behind"
    );
}

/// A primary-key collision must also fail closed when the requested provider
/// ID is already mapped to a different canonical node identity.
#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_f1_provider_id_collision_with_foreign_node_fails_closed() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");
    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES ($1, $2, 'Unavailable', 7)",
    )
    .bind("requested-node")
    .bind("foreign-node")
    .execute(&pool)
    .await
    .expect("seed foreign provider mapping");

    let registration = store.register_provider("requested-node", &[]).await;
    assert!(matches!(
        registration,
        Err(StoreError::ProviderReferenceAlreadyExists)
    ));
    let sync = store.sync_provider("requested-node", "Enabled", &[]).await;
    assert!(matches!(
        sync,
        Err(StoreError::ProviderReferenceAlreadyExists)
    ));
    let row =
        sqlx::query("SELECT node_id, state, generation FROM placement_providers WHERE id = $1")
            .bind("requested-node")
            .fetch_one(&pool)
            .await
            .expect("read unchanged provider mapping");
    assert_eq!(row.get::<String, _>("node_id"), "foreign-node");
    assert_eq!(row.get::<String, _>("state"), "Unavailable");
    assert_eq!(row.get::<i64, _>("generation"), 7);
}

/// A durable node-id owner with a different provider id is the exact unique
/// constraint collision surfaced by fresh-install registration races. The
/// canonical id must remain unchanged, and the O3kStore adapter must preserve
/// authenticated mutation context in the failure event.
#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_provider_sync_rejects_foreign_id_mapping_through_unified_adapter() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let concrete = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");
    let store = O3kStore::Postgres(concrete);
    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES ($1, $2, 'Enabled', 7)",
    )
    .bind("foreign-provider-id")
    .bind("compute-agent")
    .execute(&pool)
    .await
    .expect("seed the competing provider identity");
    assert_eq!(
        store
            .get_provider_id_by_node_id("compute-agent")
            .await
            .expect("lookup the canonical node owner"),
        Some("foreign-provider-id".to_owned())
    );

    let context = ProviderMutationContext {
        origin: "inventory-publisher".to_owned(),
        site_identity: Some("site-test".to_owned()),
        installation_identity: Some("installation-test".to_owned()),
        request_id: Some("request-race-test".to_owned()),
        agent_id: Some("compute-agent".to_owned()),
        agent_epoch: Some("epoch-test".to_owned()),
        bootstrap_phase: Some("agent-registration-then-provider-registration".to_owned()),
        ..Default::default()
    };
    let capture = PlacementEventCapture::default();
    let result = store
        .sync_provider_with_context("compute-agent", "Enabled", &[], &context)
        .with_subscriber(tracing_subscriber::registry().with(capture.clone()))
        .await;
    assert!(matches!(
        result,
        Err(StoreError::ProviderReferenceAlreadyExists)
    ));

    let row = sqlx::query(
        "SELECT id, node_id, state, generation FROM placement_providers WHERE node_id = $1",
    )
    .bind("compute-agent")
    .fetch_one(&pool)
    .await
    .expect("read unchanged owner row");
    assert_eq!(row.get::<String, _>("id"), "foreign-provider-id");
    assert_eq!(row.get::<String, _>("node_id"), "compute-agent");
    assert_eq!(row.get::<String, _>("state"), "Enabled");
    assert_eq!(row.get::<i64, _>("generation"), 7);

    let captured = capture.0.lock().expect("capture lock").clone();
    let fields = captured
        .iter()
        .find(|fields| {
            fields.iter().any(|(name, value)| {
                name == "event_name" && value == "provider_registration_diagnostic"
            })
        })
        .expect("unified adapter preserves structured failure diagnostics");
    let field = |name: &str| {
        fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    };
    assert_eq!(field("origin"), Some("inventory-publisher"));
    assert_eq!(field("site_identity"), Some("site-test"));
    assert_eq!(field("installation_identity"), Some("installation-test"));
    assert_eq!(field("request_id"), Some("request-race-test"));
    assert_eq!(field("authenticated_agent_identity"), Some("compute-agent"));
    assert_eq!(field("authenticated_agent_epoch"), Some("epoch-test"));
    assert_eq!(
        field("bootstrap_phase"),
        Some("agent-registration-then-provider-registration")
    );
    assert_eq!(field("error_kind"), Some("provider_identity_conflict"));
    assert_eq!(field("existing_provider_rows_status"), Some("available"));
    assert!(
        field("existing_provider_rows")
            .unwrap_or_default()
            .contains("foreign-provider-id")
    );
    let direct_capture = PlacementEventCapture::default();
    let direct_result = store
        .sync_provider("compute-agent", "Enabled", &[])
        .with_subscriber(tracing_subscriber::registry().with(direct_capture.clone()))
        .await;
    assert!(matches!(
        direct_result,
        Err(StoreError::ProviderReferenceAlreadyExists)
    ));
    let direct_fields = direct_capture
        .0
        .lock()
        .expect("capture lock")
        .iter()
        .find(|fields| {
            fields.iter().any(|(name, value)| {
                name == "event_name" && value == "provider_registration_diagnostic"
            })
        })
        .cloned()
        .expect("contextless conflict still has a diagnostic event");
    let direct_field = |name: &str| {
        direct_fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    };
    assert_eq!(
        direct_field("error_kind"),
        Some("provider_identity_conflict")
    );
    assert_eq!(direct_field("transaction_outcome"), Some("rolled_back"));
    assert_eq!(direct_field("site_identity"), Some("unavailable"));
}

/// A failure after provider insertion rolls the whole registration back; the
/// exact authenticated identity can then retry cleanly and retain one provider.
#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_provider_registration_retry_after_interrupted_transaction() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");
    sqlx::query(
        "ALTER TABLE placement_inventories ADD CONSTRAINT test_interrupt_registration CHECK (resource_class <> 'INJECT_FAIL')",
    )
    .execute(&pool)
    .await
    .expect("install transaction-local fault fixture");

    let failing_inventory = [o3k_store::PlacementInventoryRecord {
        resource_class: "INJECT_FAIL".to_owned(),
        total: 1,
        reserved: 0,
        allocation_ratio: 1.0,
        used: 0,
    }];
    let first = store
        .sync_provider("compute-agent", "Enabled", &failing_inventory)
        .await;
    assert!(matches!(first, Err(StoreError::Database(_))));
    let absent: Option<String> =
        sqlx::query_scalar("SELECT id FROM placement_providers WHERE node_id = $1")
            .bind("compute-agent")
            .fetch_optional(&pool)
            .await
            .expect("check that interrupted registration rolled back");
    assert!(absent.is_none());

    sqlx::query("ALTER TABLE placement_inventories DROP CONSTRAINT test_interrupt_registration")
        .execute(&pool)
        .await
        .expect("remove transaction-local fault fixture");
    let retry = store
        .sync_provider("compute-agent", "Enabled", &failing_inventory)
        .await
        .expect("same canonical identity retries after interruption");
    assert_eq!(retry.id, "compute-agent");
    assert_eq!(retry.node_id, "compute-agent");
    assert_eq!(retry.inventories.len(), 1);
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM placement_providers WHERE node_id = $1")
            .bind("compute-agent")
            .fetch_one(&pool)
            .await
            .expect("count canonical provider rows");
    assert_eq!(count, 1);
}

/// Concurrent same-node registrations converge on one durable provider row.
/// One call creates the canonical row (generation 1) and the other refreshes
/// the same idempotent identity (generation 2); both return success because
/// join re-registration is retry-safe, while exactly one durable row exists.
#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_f1_concurrent_equivalent_registration_converges() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");
    let inventories = vec![o3k_store::PlacementInventoryRecord {
        resource_class: "VCPU".to_owned(),
        total: 4,
        reserved: 0,
        allocation_ratio: 1.0,
        used: 0,
    }];
    let (left, right) = tokio::join!(
        store.register_provider("equivalent-node", &inventories),
        store.register_provider("equivalent-node", &inventories)
    );
    assert!(
        left.is_ok(),
        "first equivalent registration failed: {left:?}"
    );
    assert!(
        right.is_ok(),
        "second equivalent registration failed: {right:?}"
    );
    let (rows, generation): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(MAX(generation), 0) \
         FROM placement_providers WHERE node_id = 'equivalent-node'",
    )
    .fetch_one(&pool)
    .await
    .expect("count equivalent canonical providers");
    assert_eq!(rows, 1);
    assert_eq!(
        generation, 2,
        "exactly one initial create and one idempotent re-registration must occur"
    );
    let provider = store
        .get_provider("equivalent-node")
        .await
        .expect("read converged provider")
        .expect("converged provider exists");
    assert_eq!(provider.inventories, inventories);
}

/// Join-time registration and the inventory publisher may race on the same
/// canonical `(id, node_id)` row.  Both equivalent writes must converge even
/// when PostgreSQL reports the primary-key arbiter rather than node_id.
#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_f1_join_and_inventory_sync_converge_on_same_identity() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");
    let inventories = vec![o3k_store::PlacementInventoryRecord {
        resource_class: "VCPU".to_owned(),
        total: 4,
        reserved: 0,
        allocation_ratio: 1.0,
        used: 0,
    }];
    let (join, inventory) = tokio::join!(
        store.register_provider("racing-node", &inventories),
        store.sync_provider("racing-node", "Enabled", &inventories)
    );
    assert!(join.is_ok(), "join registration failed: {join:?}");
    assert!(inventory.is_ok(), "inventory sync failed: {inventory:?}");
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM placement_providers WHERE id = 'racing-node' AND node_id = 'racing-node'",
    )
    .fetch_one(&pool)
    .await
    .expect("count canonical provider rows");
    assert_eq!(rows, 1);
}

#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_f1_interrupted_registration_retry_is_exact_and_idempotent() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");

    // Simulate an interrupted publication after the provider row write but
    // before transaction commit. The durable transaction is rolled back.
    let mut interrupted = PgConnection::connect(&url)
        .await
        .expect("connect interrupted-registration session");
    sqlx::query("BEGIN")
        .execute(&mut interrupted)
        .await
        .expect("begin interrupted transaction");
    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES ($1, $1, 'Enabled', 1)",
    )
    .bind("interrupted-node")
    .execute(&mut interrupted)
    .await
    .expect("stage provider publication");
    sqlx::query("ROLLBACK")
        .execute(&mut interrupted)
        .await
        .expect("abort interrupted transaction");
    interrupted
        .close()
        .await
        .expect("close interrupted session");

    let retry = store
        .register_provider("interrupted-node", &[])
        .await
        .expect("exact canonical retry must succeed");
    assert_eq!(retry.id, "interrupted-node");
    assert_eq!(retry.node_id, "interrupted-node");
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM placement_providers WHERE node_id = 'interrupted-node'",
    )
    .fetch_one(&pool)
    .await
    .expect("count retried canonical provider");
    assert_eq!(rows, 1);
}

/// SPEC-0052 §8 / #1241: a registration presenting the node id of a provider
/// whose durable state is Draining or Deleted must be rejected without
/// silently re-enabling the lifecycle-held row. The pre-#1263
/// `ON CONFLICT (node_id) DO UPDATE SET state = 'Enabled'` upsert hijacked
/// the holder row and flipped it back to Enabled, so this test is fail-before
/// evidence for that regression. The current contract reports every
/// mismatched durable node/provider identity as
/// `ProviderReferenceAlreadyExists`, including lifecycle-held rows; the row
/// state and generation assertions below verify that the conflict remains
/// fail-closed and does not re-enable or otherwise mutate the holder.
#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_f1_registration_collision_preserves_draining_and_deleted_holders() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");

    for (id, node_id, state, generation) in [
        ("draining-agent", "drain-node", "Draining", 5),
        ("deleted-agent", "gone-node", "Deleted", 9),
    ] {
        sqlx::query(
            "INSERT INTO placement_providers (id, node_id, state, generation) VALUES ($1, $2, $3, $4)",
        )
        .bind(id)
        .bind(node_id)
        .bind(state)
        .bind(generation)
        .execute(&pool)
        .await
        .expect("seed lifecycle-held provider row");

        let err = store
            .register_provider(node_id, &[])
            .await
            .expect_err("a lifecycle-held node id must remain unique");
        assert!(
            matches!(err, StoreError::ProviderReferenceAlreadyExists),
            "collision against a {state} holder must surface as an identity conflict: {err:?}"
        );

        let holder =
            sqlx::query("SELECT node_id, state, generation FROM placement_providers WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("read lifecycle-held row after the rejected collision");
        assert_eq!(holder.get::<String, _>("node_id"), node_id);
        assert_eq!(holder.get::<String, _>("state"), state);
        assert_eq!(holder.get::<i64, _>("generation"), generation);
    }
}

/// Re-registration of the same canonical identity must refresh capacity
/// without reopening a Draining/Deleted lifecycle hold as Enabled. A non-held
/// Unavailable provider is reactivated to Enabled.
#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_f1_re_registration_preserves_draining_and_deleted_holds() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migrations");
    let inventories = vec![o3k_store::PlacementInventoryRecord {
        resource_class: "VCPU".to_owned(),
        total: 8,
        reserved: 0,
        allocation_ratio: 1.0,
        used: 0,
    }];

    for (node_id, seeded_state, expected_state, generation) in [
        ("draining-agent", "Draining", "Draining", 5_i64),
        ("deleted-agent", "Deleted", "Deleted", 9_i64),
        ("unavailable-agent", "Unavailable", "Enabled", 7_i64),
    ] {
        sqlx::query(
            "INSERT INTO placement_providers (id, node_id, state, generation) VALUES ($1, $1, $2, $3)",
        )
        .bind(node_id)
        .bind(seeded_state)
        .bind(generation)
        .execute(&pool)
        .await
        .expect("seed lifecycle-held provider row");

        let re_registered = store
            .register_provider(node_id, &inventories)
            .await
            .expect("same canonical identity may refresh capacity");
        assert_eq!(re_registered.id, node_id);
        assert_eq!(re_registered.node_id, node_id);
        assert_eq!(
            re_registered.state, expected_state,
            "register_provider must preserve holds and reactivate {seeded_state} to {expected_state}"
        );
        assert_eq!(re_registered.generation, (generation + 1) as u64);
        assert_eq!(re_registered.inventories, inventories);

        let metadata_registered = store
            .register_provider_metadata(node_id, &inventories, None, &[], &[], None)
            .await
            .expect("same canonical identity may refresh metadata");
        assert_eq!(metadata_registered.id, node_id);
        assert_eq!(
            metadata_registered.state, expected_state,
            "register_provider_metadata must preserve holds and reactivate {seeded_state} to {expected_state}"
        );
        assert_eq!(metadata_registered.generation, (generation + 3) as u64);
        assert_eq!(metadata_registered.inventories, inventories);

        let holder = sqlx::query("SELECT state, generation FROM placement_providers WHERE id = $1")
            .bind(node_id)
            .fetch_one(&pool)
            .await
            .expect("read lifecycle-held row after re-registration");
        assert_eq!(holder.get::<String, _>("state"), expected_state);
        assert_eq!(holder.get::<i64, _>("generation"), generation + 3);
    }

    // Fresh Unavailable rows prove the metadata and sync paths independently
    // reactivate non-held providers rather than relying on the prior update.
    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES ($1, $1, 'Unavailable', 4)",
    )
    .bind("unavailable-metadata-agent")
    .execute(&pool)
    .await
    .expect("seed Unavailable provider for metadata registration");
    let metadata_registered = store
        .register_provider_metadata(
            "unavailable-metadata-agent",
            &inventories,
            None,
            &[],
            &[],
            None,
        )
        .await
        .expect("metadata registration reactivates Unavailable provider");
    assert_eq!(metadata_registered.state, "Enabled");
    assert_eq!(metadata_registered.generation, 6);

    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES ($1, $1, 'Unavailable', 3)",
    )
    .bind("unavailable-sync-agent")
    .execute(&pool)
    .await
    .expect("seed Unavailable provider for sync");
    let synced = store
        .sync_provider("unavailable-sync-agent", "Enabled", &inventories)
        .await
        .expect("sync reactivates Unavailable provider");
    assert_eq!(synced.state, "Enabled");
    assert_eq!(synced.generation, 4);
}

/// Acquires a session-level advisory lock on the shared PostgreSQL test
/// database, held by a dedicated connection for the caller's entire test.
/// The shared `o3k-shared-test-database` key serializes every test group that
/// destructively resets the database (this file, `pp4_endpoint_lifecycle`, and
/// group C's conformance/postgres_ops helpers) against each other, even across
/// separate `cargo test` processes. Matches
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

async fn apply_legacy_migrations(pool: &PgPool) {
    let all = sqlx::migrate!("./migrations_postgres");
    let legacy = sqlx::migrate::Migrator {
        migrations: Cow::Owned(all.migrations.iter().take(9).cloned().collect()),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    legacy.run(pool).await.expect("apply legacy migrations");
}

async fn seed_legacy_state(pool: &PgPool) -> (Uuid, Uuid, Uuid, Uuid) {
    let network_a = Uuid::from_u128(0x1301);
    let network_b = Uuid::from_u128(0x1302);
    let realm_a = Uuid::from_u128(0x1311);
    let realm_b = Uuid::from_u128(0x1312);
    let endpoint_a = Uuid::from_u128(0x1321);
    let policy_a = Uuid::from_u128(0x1323);

    sqlx::query(
        "INSERT INTO network_networks (id, name, project_id, status) VALUES ($1, $2, $3, $4), ($5, $6, $7, $8)",
    )
    .bind(network_a.to_string())
    .bind("network-a")
    .bind("project-a")
    .bind("ACTIVE")
    .bind(network_b.to_string())
    .bind("network-b")
    .bind("project-b")
    .bind("ACTIVE")
    .execute(pool)
    .await
    .expect("legacy networks");

    sqlx::query(
        "INSERT INTO network_intents (id, project_id, generation, payload, status) VALUES ($1, $2, 7, $3, 'active')",
    )
    .bind(network_a.to_string())
    .bind("project-a")
    .bind(format!(r#"{{"id":"{}","project_id":"project-a","realm":{{"id":"{}"}},"policies":[{{"id":"{}","endpoint_id":"{}","direction":"Ingress","protocol":"Tcp","ports":{{"start":443,"end":443}},"source":{{"network":"198.51.100.0","prefix_len":24}},"destination":null,"action":"Deny"}}]}}"#, network_a, realm_a, policy_a, endpoint_a))
    .execute(pool)
    .await
    .expect("legacy network intent");

    sqlx::query(
        "INSERT INTO network_subnets (id, network_id, name, project_id, cidr, gateway_ip, allocation_start, allocation_end) VALUES ($1, $2, $3, $4, $5, $6, $7, $8), ($9, $10, $11, $12, $13, $14, $15, $16)",
    )
    .bind(realm_a.to_string())
    .bind(network_a.to_string())
    .bind("subnet-a")
    .bind("project-a")
    .bind("10.0.0.0/24")
    .bind("10.0.0.1")
    .bind("10.0.0.2")
    .bind("10.0.0.254")
    .bind(realm_b.to_string())
    .bind(network_b.to_string())
    .bind("subnet-b")
    .bind("project-b")
    .bind("10.0.0.0/24")
    .bind("10.0.0.1")
    .bind("10.0.0.2")
    .bind("10.0.0.254")
    .execute(pool)
    .await
    .expect("legacy subnets");

    sqlx::query(
        "INSERT INTO network_ports (id, network_id, subnet_id, project_id, name, mac_address, fixed_ip, status) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(endpoint_a.to_string())
    .bind(network_a.to_string())
    .bind(realm_a.to_string())
    .bind("project-a")
    .bind("port-a")
    .bind("02:00:00:00:13:21")
    .bind("10.0.0.10")
    .bind("ACTIVE")
    .execute(pool)
    .await
    .expect("legacy endpoint");

    (network_a, network_b, realm_a, endpoint_a)
}

#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_f1_migrates_and_reopens_canonical_network_state() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    apply_legacy_migrations(&pool).await;
    let (network_a, network_b, realm_a, endpoint_a) = seed_legacy_state(&pool).await;

    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("run canonical migration and backfill");
    let network = store
        .get_canonical_network("project-a", &network_a)
        .await
        .expect("get migrated network")
        .expect("network exists");
    assert_eq!(
        network,
        CanonicalNetworkRecord {
            id: network_a,
            project_id: "project-a".into(),
            name: "network-a".into(),
            admin_state_up: true,
            generation: 7,
            state: "active".into(),
        }
    );
    assert!(
        store
            .list_canonical_realms("project-a", &Uuid::from_u128(0x1fff))
            .await
            .expect("empty realm lookup")
            .is_empty()
    );

    let realms_a = store
        .list_canonical_realms("project-a", &network_a)
        .await
        .expect("list migrated realms");
    assert_eq!(realms_a.len(), 1);
    assert_eq!(realms_a[0].id, realm_a);
    assert_eq!(realms_a[0].network_id, network_a);
    assert_eq!(realms_a[0].project_id, "project-a");

    let pools = store
        .list_canonical_pools("project-a", &realm_a)
        .await
        .expect("list migrated pools");
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0].id, realm_a);
    assert_eq!(pools[0].realm_id, realm_a);

    let endpoints = store
        .list_canonical_endpoints("project-a", &realm_a)
        .await
        .expect("list migrated endpoints");
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].id, endpoint_a);
    assert_eq!(endpoints[0].fixed_ip.to_string(), "10.0.0.10");
    let policies = store
        .list_canonical_policies("project-a", &network_a)
        .await
        .expect("list migrated policies");
    assert_eq!(policies.len(), 1);
    assert_eq!(policies[0].id, Uuid::from_u128(0x1323));
    assert_eq!(policies[0].endpoint_id, endpoint_a);

    let overlap = store
        .list_canonical_realms("project-b", &network_b)
        .await
        .expect("list overlapping realm");
    assert_eq!(overlap.len(), 1);
    let same_ip = o3k_store::CanonicalEndpointRecord {
        id: Uuid::from_u128(0x1322),
        realm_id: overlap[0].id,
        project_id: "project-b".into(),
        fixed_ip: "10.0.0.10".parse().unwrap(),
        mac: "02:00:00:00:13:22".into(),
        generation: 1,
        state: "active".into(),
    };
    store
        .insert_canonical_endpoint(&same_ip)
        .await
        .expect("same IP in another realm");
    let duplicate = o3k_store::CanonicalEndpointRecord {
        id: Uuid::from_u128(0x1323),
        mac: "02:00:00:00:13:23".into(),
        ..same_ip.clone()
    };
    assert!(matches!(
        store.insert_canonical_endpoint(&duplicate).await,
        Err(StoreError::ResourceAlreadyExists)
    ));

    assert!(matches!(
        store
            .insert_canonical_realm(&o3k_store::CanonicalAddressRealmRecord {
                id: Uuid::from_u128(0x1331),
                network_id: network_a,
                project_id: "project-b".into(),
                prefix: "10.2.0.0/24".into(),
                overlapping_prefixes: false,
                generation: 1,
                state: "active".into(),
            })
            .await,
        Err(StoreError::OwnershipConflict)
    ));

    let reopened = PostgresStore::connect(&url).await.expect("reopen store");
    assert_eq!(
        reopened
            .get_canonical_network("project-a", &network_a)
            .await
            .expect("reopened network")
            .expect("reopened network exists")
            .generation,
        7
    );
    reopened
        .delete_canonical_realm("project-a", &realm_a)
        .await
        .expect_err("dependent pool/endpoint blocks realm deletion");
    sqlx::query("DELETE FROM canonical_network_policies WHERE endpoint_id = (SELECT id FROM canonical_endpoints WHERE realm_id = $1)")
        .bind(realm_a.to_string())
        .execute(&pool)
        .await
        .expect("remove canonical policies");
    sqlx::query("DELETE FROM canonical_endpoints WHERE realm_id = $1")
        .bind(realm_a.to_string())
        .execute(reopened.pool())
        .await
        .expect("remove test endpoint");
    sqlx::query("DELETE FROM canonical_address_pools WHERE realm_id = $1")
        .bind(realm_a.to_string())
        .execute(reopened.pool())
        .await
        .expect("remove test pool");
    reopened
        .delete_canonical_realm("project-a", &realm_a)
        .await
        .expect("remove realm");
    assert!(
        reopened
            .list_canonical_realms("project-a", &network_a)
            .await
            .expect("list after realm removal")
            .is_empty()
    );
    assert!(
        reopened
            .get_canonical_network("project-a", &network_a)
            .await
            .expect("network after realm removal")
            .is_some()
    );

    let constraints: Vec<String> = sqlx::query(
        "SELECT conname FROM pg_constraint WHERE conrelid IN ('canonical_networks'::regclass, 'canonical_address_realms'::regclass, 'canonical_address_pools'::regclass, 'canonical_endpoints'::regclass, 'canonical_realm_encapsulation_bindings'::regclass) ORDER BY conname",
    )
    .fetch_all(reopened.pool())
    .await
    .expect("inspect canonical constraints")
    .into_iter()
    .map(|row| row.get("conname"))
    .collect();
    assert!(
        constraints
            .iter()
            .any(|name| name == "canonical_networks_pkey")
    );
    assert!(
        constraints
            .iter()
            .any(|name| name == "canonical_address_realms_network_id_fkey")
    );
    assert!(
        constraints
            .iter()
            .any(|name| name == "canonical_endpoints_realm_id_fixed_ip_key")
    );
    reopened
        .clean_tables_for_testing()
        .await
        .expect("clean conformance database");
}

#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_f1_invalid_legacy_state_fails_closed() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    apply_legacy_migrations(&pool).await;
    let network = Uuid::from_u128(0x1401);
    let subnet = Uuid::from_u128(0x1411);
    sqlx::query(
        "INSERT INTO network_networks (id, name, project_id, status) VALUES ($1, 'network', 'project-a', 'ACTIVE')",
    )
    .bind(network.to_string())
    .execute(&pool)
    .await
    .expect("legacy network");
    sqlx::query(
        "INSERT INTO network_subnets (id, network_id, name, project_id, cidr, gateway_ip, allocation_start, allocation_end) VALUES ($1, $2, 'subnet', 'project-b', 'not-a-cidr', '10.0.0.1', '10.0.0.2', '10.0.0.254')",
    )
    .bind(subnet.to_string())
    .bind(network.to_string())
    .execute(&pool)
    .await
    .expect("invalid legacy subnet fixture");

    let result = PostgresStore::connect_pool(pool.clone()).await;
    assert!(matches!(result, Err(StoreError::OwnershipConflict)));
    let canonical_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM canonical_networks WHERE id = $1")
            .bind(network.to_string())
            .fetch_one(&pool)
            .await
            .expect("inspect rolled-back backfill");
    assert_eq!(canonical_count, 0);
    sqlx::query("DROP SCHEMA public CASCADE")
        .execute(&pool)
        .await
        .expect("drop invalid fixture schema");
    sqlx::query("CREATE SCHEMA public")
        .execute(&pool)
        .await
        .expect("restore public schema");
}

#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_2a_network_rename_updates_projection_and_reopens() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let network_id = Uuid::from_u128(0x13a1);

    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("migrate store");
    store
        .insert_network(&o3k_store::NetworkRecord {
            id: network_id,
            name: "before".into(),
            project_id: "project-a".into(),
            status: "ACTIVE".into(),
        })
        .await
        .expect("legacy projection");
    store
        .insert_canonical_network(&CanonicalNetworkRecord {
            id: network_id,
            project_id: "project-a".into(),
            name: "before".into(),
            admin_state_up: true,
            generation: 1,
            state: "active".into(),
        })
        .await
        .expect("canonical network");
    let realm_a = Uuid::from_u128(0x13a2);
    let realm_b = Uuid::from_u128(0x13a3);
    for (id, prefix) in [(realm_a, "198.51.100.0/24"), (realm_b, "198.51.101.0/24")] {
        store
            .insert_canonical_realm(&o3k_store::CanonicalAddressRealmRecord {
                id,
                network_id,
                project_id: "project-a".into(),
                prefix: prefix.into(),
                overlapping_prefixes: false,
                generation: 1,
                state: "active".into(),
            })
            .await
            .expect("canonical realm");
    }

    let renamed = store
        .update_canonical_network("project-a", &network_id, 1, "after", false)
        .await
        .expect("atomic canonical/projection rename");
    assert_eq!(renamed.name, "after");
    assert!(!renamed.admin_state_up);
    assert_eq!(
        store
            .get_network("project-a", &network_id)
            .await
            .unwrap()
            .unwrap()
            .name,
        "after"
    );
    assert_eq!(
        store
            .list_canonical_realms("project-a", &network_id)
            .await
            .unwrap()
            .into_iter()
            .map(|realm| realm.id)
            .collect::<Vec<_>>(),
        vec![realm_a, realm_b]
    );

    drop(store);
    let reopened = PostgresStore::connect(&url).await.expect("reopen store");
    let restored = reopened
        .get_canonical_network("project-a", &network_id)
        .await
        .expect("reopened canonical network")
        .expect("canonical network exists");
    assert_eq!(restored.name, "after");
    assert!(!restored.admin_state_up);
    assert_eq!(
        reopened
            .get_network("project-a", &network_id)
            .await
            .unwrap()
            .unwrap()
            .name,
        "after"
    );
    assert_eq!(
        reopened
            .list_canonical_realms("project-a", &network_id)
            .await
            .unwrap()
            .into_iter()
            .map(|realm| realm.id)
            .collect::<Vec<_>>(),
        vec![realm_a, realm_b]
    );
    reopened
        .clean_tables_for_testing()
        .await
        .expect("clean test database");
}

#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_2b_subnet_bundle_cardinality_and_delete_reopen() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let network_id = Uuid::from_u128(0x13b1);
    let realm_id = Uuid::from_u128(0x13b2);
    let pool_id = Uuid::from_u128(0x13b3);
    let project_id = "project-p13-2b";
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("migrate store");

    store
        .insert_network(&o3k_store::NetworkRecord {
            id: network_id,
            name: "p13-2b-network".into(),
            project_id: project_id.into(),
            status: "ACTIVE".into(),
        })
        .await
        .expect("legacy network projection");
    store
        .insert_canonical_network(&CanonicalNetworkRecord {
            id: network_id,
            project_id: project_id.into(),
            name: "p13-2b-network".into(),
            admin_state_up: true,
            generation: 1,
            state: "active".into(),
        })
        .await
        .expect("canonical network");

    let realm = CanonicalAddressRealmRecord {
        id: realm_id,
        network_id,
        project_id: project_id.into(),
        prefix: "198.51.100.0/24".into(),
        overlapping_prefixes: false,
        generation: 1,
        state: "active".into(),
    };
    let pool_record = CanonicalAddressPoolRecord {
        id: pool_id,
        realm_id,
        project_id: project_id.into(),
        prefix: "198.51.100.0/24".into(),
        gateway: Some(Ipv4Addr::new(198, 51, 100, 1)),
        first_usable: Ipv4Addr::new(198, 51, 100, 2),
        last_usable: Ipv4Addr::new(198, 51, 100, 254),
        generation: 1,
        state: "active".into(),
    };
    let subnet = SubnetRecord {
        id: realm_id,
        network_id,
        name: String::new(),
        project_id: project_id.into(),
        cidr: "198.51.100.0/24".into(),
        gateway_ip: Ipv4Addr::new(198, 51, 100, 1),
        allocation_start: Ipv4Addr::new(198, 51, 100, 2),
        allocation_end: Ipv4Addr::new(198, 51, 100, 254),
        ip_version: 4,
        enable_dhcp: true,
    };

    store
        .insert_subnet_bundle(&realm, &pool_record, &subnet)
        .await
        .expect("create subnet bundle");
    assert_eq!(
        store
            .list_canonical_realms(project_id, &network_id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .list_canonical_pools(project_id, &realm_id)
            .await
            .unwrap()
            .len(),
        1
    );

    let second = CanonicalAddressRealmRecord {
        id: Uuid::from_u128(0x13b4),
        prefix: "198.51.101.0/24".into(),
        ..realm.clone()
    };
    let second_pool = CanonicalAddressPoolRecord {
        id: Uuid::from_u128(0x13b5),
        realm_id: second.id,
        prefix: second.prefix.clone(),
        ..pool_record.clone()
    };
    let second_subnet = SubnetRecord {
        id: second.id,
        cidr: second.prefix.clone(),
        ..subnet.clone()
    };
    assert!(matches!(
        store
            .insert_subnet_bundle(&second, &second_pool, &second_subnet)
            .await,
        Err(StoreError::NetworkInUse)
    ));

    store
        .delete_subnet_bundle(project_id, &realm_id)
        .await
        .expect("delete subnet bundle");
    drop(store);
    let reopened = PostgresStore::connect(&url).await.expect("reopen store");
    assert!(
        reopened
            .get_canonical_realm(project_id, &realm_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        reopened
            .list_canonical_pools(project_id, &realm_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        reopened
            .get_canonical_network(project_id, &network_id)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_p13_2c_endpoint_port_atomic_lifecycle_and_reopen() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let network_id = Uuid::from_u128(0x13c1);
    let realm_id = Uuid::from_u128(0x13c2);
    let pool_id = Uuid::from_u128(0x13c3);
    let endpoint_id = Uuid::from_u128(0x13c4);
    let project_id = "project-p13-2c";
    let store = PostgresStore::connect_pool(pool.clone())
        .await
        .expect("migrate store");

    store
        .insert_network(&o3k_store::NetworkRecord {
            id: network_id,
            name: "p13-2c-network".into(),
            project_id: project_id.into(),
            status: "ACTIVE".into(),
        })
        .await
        .expect("legacy network projection");
    store
        .insert_canonical_network(&CanonicalNetworkRecord {
            id: network_id,
            project_id: project_id.into(),
            name: "p13-2c-network".into(),
            admin_state_up: true,
            generation: 1,
            state: "active".into(),
        })
        .await
        .expect("canonical network");
    let realm = CanonicalAddressRealmRecord {
        id: realm_id,
        network_id,
        project_id: project_id.into(),
        prefix: "198.51.102.0/24".into(),
        overlapping_prefixes: false,
        generation: 1,
        state: "active".into(),
    };
    let pool_record = CanonicalAddressPoolRecord {
        id: pool_id,
        realm_id,
        project_id: project_id.into(),
        prefix: realm.prefix.clone(),
        gateway: Some(Ipv4Addr::new(198, 51, 102, 1)),
        first_usable: Ipv4Addr::new(198, 51, 102, 2),
        last_usable: Ipv4Addr::new(198, 51, 102, 254),
        generation: 1,
        state: "active".into(),
    };
    let subnet = SubnetRecord {
        id: realm_id,
        network_id,
        name: String::new(),
        project_id: project_id.into(),
        cidr: realm.prefix.clone(),
        gateway_ip: Ipv4Addr::new(198, 51, 102, 1),
        allocation_start: Ipv4Addr::new(198, 51, 102, 2),
        allocation_end: Ipv4Addr::new(198, 51, 102, 254),
        ip_version: 4,
        enable_dhcp: false,
    };
    store
        .insert_subnet_bundle(&realm, &pool_record, &subnet)
        .await
        .expect("subnet bundle");

    let endpoint = CanonicalEndpointRecord {
        id: endpoint_id,
        realm_id,
        project_id: project_id.into(),
        fixed_ip: Ipv4Addr::new(198, 51, 102, 10),
        mac: "02:00:00:00:13:c4".into(),
        generation: 1,
        state: "active".into(),
    };
    let port = PortRecord {
        id: endpoint_id,
        network_id,
        subnet_id: Some(realm_id),
        project_id: project_id.into(),
        name: "p13-2c-port".into(),
        mac_address: endpoint.mac.clone(),
        fixed_ip: endpoint.fixed_ip,
        status: "ACTIVE".into(),
        binding_host: None,
        binding_state: None,
        binding_generation: 0,
    };
    store
        .insert_canonical_endpoint_and_port(&endpoint, &port)
        .await
        .expect("atomic endpoint and port create");
    assert_eq!(
        store
            .get_canonical_endpoint(project_id, &endpoint_id)
            .await
            .expect("endpoint read")
            .expect("endpoint exists")
            .fixed_ip,
        endpoint.fixed_ip
    );
    store
        .delete_canonical_endpoint_and_port(project_id, &endpoint_id)
        .await
        .expect("atomic endpoint and port delete");
    drop(store);

    let reopened = PostgresStore::connect(&url).await.expect("reopen store");
    assert!(
        reopened
            .get_canonical_endpoint(project_id, &endpoint_id)
            .await
            .expect("endpoint after reopen")
            .is_none()
    );
    assert!(
        reopened
            .get_port(project_id, &endpoint_id)
            .await
            .expect("projection after reopen")
            .is_none()
    );
    assert!(
        reopened
            .get_canonical_network(project_id, &network_id)
            .await
            .expect("network after reopen")
            .is_some()
    );
}

#[tokio::test]
#[ignore = "requires the configured PostgreSQL conformance database"]
async fn postgres_fabric_identity_binding_and_network_queries_reopen() {
    let url = database_url();
    let _database_guard = acquire_database_guard(&url).await;
    let pool = fresh_pool(&url).await;
    let store = PostgresStore::connect_pool(pool)
        .await
        .expect("migrate store");
    let project = "fabric-pg-proof";
    let network_id = Uuid::from_u128(0xfeed);
    let realm_id = Uuid::from_u128(0xfeee);
    let endpoint_id = Uuid::from_u128(0xfeef);
    store
        .insert_network(&o3k_store::NetworkRecord {
            id: network_id,
            name: "fabric-pg-network".into(),
            project_id: project.into(),
            status: "ACTIVE".into(),
        })
        .await
        .expect("legacy network projection");
    store
        .insert_canonical_network(&CanonicalNetworkRecord {
            id: network_id,
            project_id: project.into(),
            name: "fabric-pg-network".into(),
            admin_state_up: true,
            generation: 1,
            state: "active".into(),
        })
        .await
        .expect("canonical network");
    store
        .insert_subnet_bundle(
            &CanonicalAddressRealmRecord {
                id: realm_id,
                network_id,
                project_id: project.into(),
                prefix: "198.18.10.0/24".into(),
                overlapping_prefixes: false,
                generation: 1,
                state: "active".into(),
            },
            &CanonicalAddressPoolRecord {
                id: Uuid::from_u128(0xfef0),
                realm_id,
                project_id: project.into(),
                prefix: "198.18.10.0/24".into(),
                gateway: Some(Ipv4Addr::new(198, 18, 10, 1)),
                first_usable: Ipv4Addr::new(198, 18, 10, 2),
                last_usable: Ipv4Addr::new(198, 18, 10, 254),
                generation: 1,
                state: "active".into(),
            },
            &SubnetRecord {
                id: realm_id,
                network_id,
                name: "fabric-pg-subnet".into(),
                project_id: project.into(),
                cidr: "198.18.10.0/24".into(),
                gateway_ip: Ipv4Addr::new(198, 18, 10, 1),
                allocation_start: Ipv4Addr::new(198, 18, 10, 2),
                allocation_end: Ipv4Addr::new(198, 18, 10, 254),
                ip_version: 4,
                enable_dhcp: false,
            },
        )
        .await
        .expect("subnet bundle");
    let identity = FabricHostTransportIdentityRecord {
        host_id: "fabric-pg-host-a".into(),
        agent_id: "fabric-pg-agent-a".into(),
        public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        underlay_endpoint: "198.18.0.1:65001".into(),
        fabric_transport_ip: Ipv4Addr::new(198, 18, 0, 1),
        provider_version: "0.1.5".into(),
        fabric_generation: 1,
        underlay_mtu: 1500,
        fabric_mtu: 1440,
        administrative_state: "enabled".into(),
    };
    assert_eq!(
        store
            .upsert_fabric_host_identity(&identity, None)
            .await
            .expect("create identity"),
        identity
    );
    assert_eq!(
        store
            .get_fabric_host_identity(&identity.host_id)
            .await
            .expect("read identity"),
        Some(identity.clone())
    );
    let mut updated = identity.clone();
    updated.fabric_generation = 2;
    updated.fabric_transport_ip = Ipv4Addr::new(198, 18, 0, 2);
    updated.underlay_endpoint = "198.18.0.2:65001".into();
    store
        .upsert_fabric_host_identity(&updated, Some(1))
        .await
        .expect("generation update");
    assert!(matches!(
        store.upsert_fabric_host_identity(&identity, Some(1)).await,
        Err(StoreError::StaleGeneration)
    ));
    let mut duplicate = updated.clone();
    duplicate.host_id = "fabric-pg-host-b".into();
    duplicate.agent_id = "fabric-pg-agent-b".into();
    assert!(matches!(
        store.upsert_fabric_host_identity(&duplicate, None).await,
        Err(StoreError::ResourceAlreadyExists)
    ));
    let mut conflicting = updated.clone();
    conflicting.public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into();
    conflicting.agent_id = "fabric-pg-agent-conflict".into();
    let conflicting_result = store
        .upsert_fabric_host_identity(&conflicting, Some(2))
        .await;
    assert!(
        matches!(conflicting_result, Err(StoreError::StaleGeneration)),
        "same-generation identity conflict was not rejected as stale: {conflicting_result:?}"
    );
    store
        .insert_canonical_realm_binding(&CanonicalRealmBindingRecord {
            fabric_domain_id: "fabric-pg".into(),
            realm_id,
            provider_kind: "vxlan".into(),
            provider_segment_id: 4242,
            binding_generation: 7,
            state: "active".into(),
        })
        .await
        .expect("binding");
    let port = PortRecord {
        id: endpoint_id,
        network_id,
        subnet_id: Some(realm_id),
        project_id: project.into(),
        name: "fabric-pg-port".into(),
        mac_address: "02:00:00:fe:ef:01".into(),
        fixed_ip: Ipv4Addr::new(198, 18, 10, 10),
        status: "ACTIVE".into(),
        binding_host: Some(identity.host_id.clone()),
        binding_state: Some("bound".into()),
        binding_generation: 1,
    };
    store.insert_port(&port).await.expect("port");
    drop(store);
    let reopened = PostgresStore::connect(&url).await.expect("reopen store");
    assert_eq!(
        reopened
            .get_fabric_host_identity(&updated.host_id)
            .await
            .expect("identity after reopen"),
        Some(updated)
    );
    assert_eq!(
        reopened
            .get_canonical_realm_binding("fabric-pg", &realm_id)
            .await
            .expect("binding after reopen")
            .expect("binding")
            .binding_generation,
        7
    );
    assert_eq!(
        reopened
            .get_port(project, &endpoint_id)
            .await
            .expect("port after reopen")
            .expect("port")
            .fixed_ip,
        Ipv4Addr::new(198, 18, 10, 10)
    );
    assert_eq!(
        reopened
            .list_canonical_realms(project, &network_id)
            .await
            .expect("realms after reopen")
            .len(),
        1
    );

    let work = NetworkPlanWorkRecord {
        command_id: Uuid::from_u128(0xfef0).to_string(),
        operation_id: Uuid::from_u128(0xfef1),
        idempotency_key: "fabric-pg-work-key".into(),
        target_host_id: "fabric-pg-host-a".into(),
        target_agent_id: "fabric-pg-agent-a".into(),
        target_agent_epoch: "agent-epoch-1".into(),
        controller_id: "controller-a".into(),
        controller_epoch: "controller-epoch-1".into(),
        fencing_token: 9,
        deadline_unix_ms: 1_900_000_000_000,
        fingerprint_sha256: "f".repeat(64),
        snapshot: br#"{"bounded":"command-snapshot"}"#.to_vec(),
        state: NetworkPlanWorkState::Pending,
        revision: 0,
        outcome: None,
    };
    assert_eq!(
        reopened
            .insert_network_plan_work(&work)
            .await
            .expect("insert network plan work"),
        work
    );
    assert_eq!(
        reopened
            .insert_network_plan_work(&work)
            .await
            .expect("idempotent network plan work"),
        work
    );
    let mut conflicting_replay = work.clone();
    conflicting_replay.snapshot.push(b'!');
    assert!(matches!(
        reopened.insert_network_plan_work(&conflicting_replay).await,
        Err(StoreError::Corrupt(_))
    ));
    let mut command_collision = work.clone();
    command_collision.idempotency_key = "different-key".into();
    assert!(matches!(
        reopened.insert_network_plan_work(&command_collision).await,
        Err(StoreError::Corrupt(_))
    ));
    let running = reopened
        .update_network_plan_work(&work.command_id, 0, NetworkPlanWorkState::Running, None)
        .await
        .expect("CAS transition to running");
    assert!(matches!(
        reopened
            .update_network_plan_work(&work.command_id, 0, NetworkPlanWorkState::Succeeded, None)
            .await,
        Err(StoreError::Corrupt(_))
    ));
    let failed = reopened
        .update_network_plan_work(
            &work.command_id,
            running.revision,
            NetworkPlanWorkState::Failed,
            Some(b"known rejection"),
        )
        .await
        .expect("terminal failure transition");
    assert_eq!(failed.revision, 2);
    assert!(matches!(
        reopened
            .update_network_plan_work(
                &work.command_id,
                failed.revision,
                NetworkPlanWorkState::Pending,
                None
            )
            .await,
        Err(StoreError::Corrupt(_))
    ));
    drop(reopened);
    let after_work_restart = PostgresStore::connect(&url)
        .await
        .expect("reopen store after work persistence");
    assert_eq!(
        after_work_restart
            .get_network_plan_work(&work.command_id)
            .await
            .expect("network plan work after reopen"),
        failed
    );
    assert!(
        after_work_restart
            .list_unresolved_network_plan_work()
            .await
            .expect("unresolved network plan work")
            .is_empty()
    );
}
