//! SQLite registration-collision guarantees (#1241, SPEC-0052 §8).
//!
//! `register_provider` derives the canonical provider id from the presented
//! node id, so a *foreign* collision — one agent presenting the node id owned
//! by another provider's row — is only reachable when the durable mapping is
//! divergent (a stale node_id on an existing row). The fixtures below create
//! that divergence with raw SQL, the same convention as the PostgreSQL
//! sibling conformance test `postgres_p13_f1`.
//!
//! Registration derives the canonical provider id from the presented node id.
//! A foreign row that already owns the node is rejected as
//! `ProviderReferenceAlreadyExists`; it is never adopted or modified. These
//! tests pin that fail-closed behavior and verify that the durable owner can
//! still retry under its own canonical id.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::str::FromStr;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use o3k_store::{
    PlacementProviderMetadata, PlacementProviderRecord, PlacementRepository,
    ProviderMutationContext, SqliteStore, StoreError,
};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use tracing::{
    Subscriber,
    field::{Field, Visit},
    instrument::WithSubscriber,
};
use tracing_subscriber::{Layer, layer::Context, prelude::*, registry::LookupSpan};
use uuid::Uuid;

struct DatabaseCleanup(PathBuf);

impl Drop for DatabaseCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(self.0.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(self.0.with_extension("sqlite-shm"));
    }
}

async fn connect_store() -> Result<(SqliteStore, DatabaseCleanup, String), StoreError> {
    let path = std::env::temp_dir().join(format!("o3k-1241-collision-{}.sqlite", Uuid::now_v7()));
    let cleanup = DatabaseCleanup(path.clone());
    let url = format!("sqlite://{}", path.display());
    let store = SqliteStore::connect(&url).await?;
    Ok((store, cleanup, url))
}

/// Opens a one-off helper pool for raw fixture/verification SQL against the
/// same file, because `SqliteStore` does not expose its pool.
async fn raw_pool(url: &str) -> Result<SqlitePool, StoreError> {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::from_str(url).map_err(StoreError::Database)?)
        .await
        .map_err(StoreError::Database)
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
async fn sqlite_registration_failure_emits_bounded_backend_parity_event() -> Result<(), StoreError>
{
    let (store, _cleanup, url) = connect_store().await?;
    let raw = raw_pool(&url).await?;
    store.register_provider("provider-alpha", &[]).await?;
    sqlx::query(
        "UPDATE placement_providers SET node_id = 'shared-node' WHERE id = 'provider-alpha'",
    )
    .execute(&raw)
    .await
    .map_err(StoreError::Database)?;
    assert_eq!(
        store.get_provider_id_by_node_id("shared-node").await?,
        Some("provider-alpha".to_owned()),
        "node identity lookup must find a provider whose id differs from the node"
    );

    let context = ProviderMutationContext {
        origin: "authenticated-join".to_owned(),
        site_identity: Some("site\ncontrol".to_owned()),
        request_id: Some("request-1".to_owned()),
        agent_id: Some("agent-1".to_owned()),
        agent_epoch: Some("epoch-1".to_owned()),
        bootstrap_phase: Some("provider-registration".to_owned()),
        ..Default::default()
    };
    let capture = PlacementEventCapture::default();
    let outcome = store
        .register_provider_metadata_with_context(
            PlacementProviderMetadata {
                node_id: "shared-node",
                inventories: &[],
                parent_provider_id: None,
                traits: &[],
                failure_domains: &[],
                location: None,
            },
            &context,
        )
        .with_subscriber(tracing_subscriber::registry().with(capture.clone()))
        .await;
    assert!(matches!(
        outcome,
        Err(StoreError::ProviderReferenceAlreadyExists)
    ));

    {
        let captured = capture.0.lock().expect("capture lock");
        let diagnostic = captured.iter().find(|fields| {
            fields.iter().any(|(name, value)| {
                name == "event_name" && value == "provider_registration_diagnostic"
            })
        });
        let field = |name: &str| {
            diagnostic.and_then(|fields| {
                fields
                    .iter()
                    .find(|(field, _)| field == name)
                    .map(|(_, value)| value.as_str())
            })
        };
        assert!(diagnostic.is_some(), "SQLite failure emits its diagnostic");
        assert_eq!(field("sqlstate"), Some("unavailable"));
        assert_eq!(field("constraint"), Some("unavailable"));
        assert_eq!(field("origin"), Some("authenticated-join"));
        assert_eq!(field("site_identity"), Some("site�control"));
        assert!(field("controller_instance_id").is_some());
        assert!(field("process_id").is_some());
        assert_eq!(field("existing_provider_rows_status"), Some("available"));
        let rows = field("existing_provider_rows").expect("snapshot rows");
        assert!(rows.contains("id=provider-alpha"));
        assert!(rows.contains("node_id=shared-node"));
        assert_eq!(field("error_kind"), Some("identity_conflict"));
        assert!(!format!("{diagnostic:?}").contains('\n'));
    }
    raw.close().await;
    Ok(())
}

#[tokio::test]
async fn sqlite_provider_collision_fails_closed_and_preserves_owner() -> Result<(), StoreError> {
    let (store, _cleanup, url) = connect_store().await?;
    let raw = raw_pool(&url).await?;

    let registered = store.register_provider("provider-alpha", &[]).await?;
    assert_eq!(registered.id, "provider-alpha");
    assert_eq!(registered.node_id, "provider-alpha");
    assert_eq!(registered.state, "Enabled");
    assert_eq!(registered.generation, 1);

    // Diverge alpha's durable mapping to a node id a foreign agent will
    // present later (e.g. the host was repurposed while the control plane
    // kept the canonical row).
    sqlx::query(
        "UPDATE placement_providers SET node_id = 'shared-node', state = 'Enabled', generation = 4 \
         WHERE id = 'provider-alpha'",
    )
    .execute(&raw)
    .await
    .map_err(StoreError::Database)?;

    let collision = store.register_provider("shared-node", &[]).await;
    match collision {
        Err(err) => assert!(
            matches!(err, StoreError::ProviderReferenceAlreadyExists),
            "foreign collision must fail closed without creating a row: {err:?}"
        ),
        Ok(record) => {
            return Err(StoreError::Corrupt(format!(
                "foreign node-id registration unexpectedly succeeded: {record:?}"
            )));
        }
    }

    let owner = store
        .get_provider("provider-alpha")
        .await?
        .ok_or_else(|| StoreError::Corrupt("owner provider row vanished".to_owned()))?;
    assert_eq!(owner.id, "provider-alpha");
    assert_eq!(owner.node_id, "shared-node");
    assert_eq!(owner.state, "Enabled");
    assert_eq!(owner.generation, 4);
    assert!(
        store.get_provider("shared-node").await?.is_none(),
        "the colliding registration must not leave a provider row behind"
    );

    // The stale owner mapping is also rejected until an explicit, authoritative
    // repair restores the identity invariant; registration must not silently
    // adopt or rewrite the row.
    let re_registered = store.register_provider("provider-alpha", &[]).await;
    assert!(matches!(
        re_registered,
        Err(StoreError::ProviderReferenceAlreadyExists)
    ));

    raw.close().await;
    Ok(())
}

#[tokio::test]
async fn sqlite_provider_collision_preserves_draining_and_deleted_holders() -> Result<(), StoreError>
{
    let (store, _cleanup, url) = connect_store().await?;
    let raw = raw_pool(&url).await?;

    for (id, node_id, state, generation) in [
        ("draining-agent", "drain-node", "Draining", 5),
        ("deleted-agent", "gone-node", "Deleted", 9),
    ] {
        sqlx::query(
            "INSERT INTO placement_providers (id, node_id, state, generation) VALUES (?, ?, ?, ?)",
        )
        .bind(id)
        .bind(node_id)
        .bind(state)
        .bind(generation)
        .execute(&raw)
        .await
        .map_err(StoreError::Database)?;

        let collision = store.register_provider(node_id, &[]).await;
        match collision {
            Err(err) => assert!(
                matches!(err, StoreError::ProviderReferenceAlreadyExists),
                "collision against a {state} holder must fail closed: {err:?}"
            ),
            Ok(record) => {
                return Err(StoreError::Corrupt(format!(
                    "collision against a {state} holder unexpectedly succeeded: {record:?}"
                )));
            }
        }

        let holder = store
            .get_provider(id)
            .await?
            .ok_or_else(|| StoreError::Corrupt(format!("{id} row vanished")))?;
        assert_eq!(holder.node_id, node_id);
        assert_eq!(holder.state, state);
        assert_eq!(holder.generation, generation as u64);
    }

    raw.close().await;
    Ok(())
}

#[tokio::test]
async fn sqlite_re_registration_preserves_draining_and_deleted_holds() -> Result<(), StoreError> {
    let (store, _cleanup, url) = connect_store().await?;
    let raw = raw_pool(&url).await?;
    let inventories = vec![o3k_store::PlacementInventoryRecord {
        resource_class: "VCPU".to_owned(),
        total: 8,
        reserved: 0,
        allocation_ratio: 1.0,
        used: 0,
    }];

    for (node_id, seeded_state, expected_state, generation) in [
        ("draining-agent", "Draining", "Draining", 5_u64),
        ("deleted-agent", "Deleted", "Deleted", 9_u64),
        ("unavailable-agent", "Unavailable", "Enabled", 7_u64),
    ] {
        sqlx::query(
            "INSERT INTO placement_providers (id, node_id, state, generation) VALUES (?, ?, ?, ?)",
        )
        .bind(node_id)
        .bind(node_id)
        .bind(seeded_state)
        .bind(generation as i64)
        .execute(&raw)
        .await
        .map_err(StoreError::Database)?;

        let re_registered = store.register_provider(node_id, &inventories).await?;
        assert_eq!(re_registered.id, node_id);
        assert_eq!(re_registered.node_id, node_id);
        assert_eq!(
            re_registered.state, expected_state,
            "register_provider must preserve holds and reactivate {seeded_state} to {expected_state}"
        );
        assert_eq!(re_registered.generation, generation + 1);
        assert_eq!(re_registered.inventories, inventories);

        let metadata_registered = store
            .register_provider_metadata(node_id, &inventories, None, &[], &[], None)
            .await?;
        assert_eq!(metadata_registered.id, node_id);
        assert_eq!(
            metadata_registered.state, expected_state,
            "register_provider_metadata must preserve holds and reactivate {seeded_state} to {expected_state}"
        );
        assert_eq!(metadata_registered.generation, generation + 3);
        assert_eq!(metadata_registered.inventories, inventories);

        let holder = store
            .get_provider(node_id)
            .await?
            .ok_or_else(|| StoreError::Corrupt(format!("{node_id} row vanished")))?;
        assert_eq!(holder.state, expected_state);
        assert_eq!(holder.generation, generation + 3);
        assert_eq!(holder.inventories, inventories);
    }

    // Fresh Unavailable rows prove the metadata and sync paths independently
    // reactivate non-held providers rather than relying on the prior update.
    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES (?, ?, 'Unavailable', 4)",
    )
    .bind("unavailable-metadata-agent")
    .bind("unavailable-metadata-agent")
    .execute(&raw)
    .await
    .map_err(StoreError::Database)?;
    let metadata_registered = store
        .register_provider_metadata(
            "unavailable-metadata-agent",
            &inventories,
            None,
            &[],
            &[],
            None,
        )
        .await?;
    assert_eq!(metadata_registered.state, "Enabled");
    assert_eq!(metadata_registered.generation, 6);

    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES (?, ?, 'Unavailable', 3)",
    )
    .bind("unavailable-sync-agent")
    .bind("unavailable-sync-agent")
    .execute(&raw)
    .await
    .map_err(StoreError::Database)?;
    let synced = store
        .sync_provider("unavailable-sync-agent", "Enabled", &inventories)
        .await?;
    assert_eq!(synced.state, "Enabled");
    assert_eq!(synced.generation, 4);

    raw.close().await;
    Ok(())
}

#[tokio::test]
async fn sqlite_import_rejects_provider_id_rebinding() -> Result<(), StoreError> {
    let (store, _cleanup, url) = connect_store().await?;
    let raw = raw_pool(&url).await?;
    sqlx::query(
        "INSERT INTO placement_providers (id, node_id, state, generation) VALUES (?, ?, ?, ?)",
    )
    .bind("provider-owner")
    .bind("node-owner")
    .bind("Enabled")
    .bind(7_i64)
    .execute(&raw)
    .await
    .map_err(StoreError::Database)?;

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
    let row = store
        .get_provider("provider-owner")
        .await?
        .ok_or(StoreError::PlacementProviderNotFound)?;
    assert_eq!(row.node_id, "node-owner");
    assert_eq!(row.generation, 7);
    raw.close().await;
    Ok(())
}
