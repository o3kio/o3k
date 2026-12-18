#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::borrow::Cow;

use o3k_kernel::{
    INGEST_BUCKET_WIDTH_MS, KernelError, MeterObservation, MeteringRepository, OwnershipScope,
    ScopeId, ScopeKind, UsageGranularity, UsageQuery,
};
use o3k_store::SqliteStore;
use sqlx::sqlite::SqlitePoolOptions;

const HOUR: i64 = INGEST_BUCKET_WIDTH_MS;
const T0: i64 = 100 * HOUR;
const METER: &str = "compute:instance_seconds";

fn observation(resource: &str, quantity: u64, consuming: bool, at: i64) -> MeterObservation {
    observation_in(
        "project-a",
        ScopeKind::Project,
        resource,
        quantity,
        consuming,
        at,
    )
}

fn observation_in(
    scope: &str,
    kind: ScopeKind,
    resource: &str,
    quantity: u64,
    consuming: bool,
    at: i64,
) -> MeterObservation {
    MeterObservation {
        meter_key: METER.into(),
        scope: OwnershipScope::new(ScopeId::new_unchecked(scope), kind, None, None),
        resource_id: resource.into(),
        quantity,
        consuming,
        observed_at_ms: at,
        authority: "o3k-lifecycle".into(),
    }
}

fn query() -> UsageQuery {
    query_in("project-a", ScopeKind::Project)
}

fn query_in(scope: &str, kind: ScopeKind) -> UsageQuery {
    UsageQuery {
        scope: OwnershipScope::new(ScopeId::new_unchecked(scope), kind, None, None),
        meter_keys: vec![METER.into()],
        start_ms: T0,
        end_ms: T0 + HOUR,
        granularity: UsageGranularity::Hour,
        resource_id: None,
        evaluated_at_ms: T0 + HOUR,
    }
}

fn legacy_project_interval_id(
    meter: &str,
    scope: &str,
    resource: &str,
    observed_at_ms: i64,
) -> String {
    uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_URL,
        format!(
            "o3k:metering:interval:{}:{}:{}:{}:{}:{}:{}",
            meter.len(),
            meter,
            scope.len(),
            scope,
            resource.len(),
            resource,
            observed_at_ms
        )
        .as_bytes(),
    )
    .to_string()
}

async fn table_exists(pool: &sqlx::SqlitePool, name: &str) -> bool {
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1")
            .bind(name)
            .fetch_one(pool)
            .await
            .unwrap();
    count > 0
}

async fn index_exists(pool: &sqlx::SqlitePool, name: &str) -> bool {
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1")
            .bind(name)
            .fetch_one(pool)
            .await
            .unwrap();
    count > 0
}

#[tokio::test]
async fn sqlite_pre_metering_schema_upgrades_with_usable_metering_tables() {
    let path = std::env::temp_dir().join(format!(
        "o3k-metering-migration-{}.db",
        uuid::Uuid::now_v7().simple()
    ));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let pool = SqlitePoolOptions::new().connect(&url).await.unwrap();

    // Apply every migration before the metering one, i.e. a database created
    // before 0045_metering.sql.
    let all = sqlx::migrate!("./migrations");
    let legacy = sqlx::migrate::Migrator {
        migrations: Cow::Owned(
            all.migrations
                .iter()
                .filter(|migration| migration.version < 45)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    legacy.run(&pool).await.unwrap();
    for name in [
        "metering_authority",
        "metering_intervals",
        "metering_aggregates",
    ] {
        assert!(
            !table_exists(&pool, name).await,
            "{name} must not exist before the metering migration"
        );
    }
    pool.close().await;

    // A normal connect runs the remaining migration and the tables are usable.
    let store = SqliteStore::connect_file(&path).await.unwrap();
    store.ensure_authority(T0).await.unwrap();
    store
        .record_observation(&observation("server-1", 1, true, T0))
        .await
        .unwrap();
    store
        .record_observation(&observation("server-1", 0, false, T0 + 60_000))
        .await
        .unwrap();
    let report = store.usage(&query()).await.unwrap();
    assert_eq!(report.meters[0].total, "60.000");
    drop(store);

    let check = SqlitePoolOptions::new().connect(&url).await.unwrap();
    for name in [
        "metering_authority",
        "metering_intervals",
        "metering_aggregates",
    ] {
        assert!(
            table_exists(&check, name).await,
            "{name} must exist after the upgrade"
        );
    }
    assert!(
        index_exists(&check, "idx_metering_intervals_open_series").await,
        "the open-interval read index must exist after the upgrade"
    );
    check.close().await;

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
}

#[tokio::test]
async fn sqlite_pre_scope_kind_metering_rows_upgrade_as_project_scope() {
    let path = std::env::temp_dir().join(format!(
        "o3k-metering-scope-kinds-{}.db",
        uuid::Uuid::now_v7().simple()
    ));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let pool = SqlitePoolOptions::new().connect(&url).await.unwrap();
    let all = sqlx::migrate!("./migrations");
    let legacy = sqlx::migrate::Migrator {
        migrations: Cow::Owned(
            all.migrations
                .iter()
                .filter(|migration| migration.version < 67)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    legacy.run(&pool).await.unwrap();
    // Legacy rows have no scope_kind column; scope ids were always project
    // scope, even when literally equal to `system`.
    sqlx::query("INSERT INTO metering_authority (id, authority_started_at_ms, last_observed_at_ms) VALUES (1, ?1, ?2)")
        .bind(T0)
        .bind(T0 + HOUR)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO metering_intervals (interval_id, meter_key, scope, resource_id, quantity, started_at_ms, ended_at_ms, authority) VALUES ('legacy-open', ?1, 'system', 'legacy-server', 1, ?2, NULL, 'o3k-lifecycle')")
        .bind(METER)
        .bind(T0)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO metering_aggregates (scope, meter_key, resource_id, bucket_start_ms, bucket_width_ms, quantity_millis) VALUES ('system', ?1, 'legacy-server', ?2, ?3, ?4)")
        .bind(METER)
        .bind(T0)
        .bind(HOUR)
        .bind(1_800_000_i64)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let store = SqliteStore::connect_file(&path).await.unwrap();
    let project = store
        .usage(&query_in("system", ScopeKind::Project))
        .await
        .unwrap();
    // Closed aggregate 1800s + open interval 3600s = 5400s.
    assert_eq!(project.meters[0].total, "5400.000");
    let system = store
        .usage(&query_in("system", ScopeKind::System))
        .await
        .unwrap();
    assert_eq!(system.meters[0].total, "0.000");

    // New System-scope observations with the same scope id and resource id are
    // isolated from the upgraded project rows and can be read independently.
    store
        .record_observation(&observation_in(
            "system",
            ScopeKind::System,
            "system-server",
            1,
            true,
            T0,
        ))
        .await
        .unwrap();
    store
        .record_observation(&observation_in(
            "system",
            ScopeKind::System,
            "system-server",
            0,
            false,
            T0 + 60_000,
        ))
        .await
        .unwrap();
    let system = store
        .usage(&query_in("system", ScopeKind::System))
        .await
        .unwrap();
    assert_eq!(system.meters[0].total, "60.000");
    let project = store
        .usage(&query_in("system", ScopeKind::Project))
        .await
        .unwrap();
    assert_eq!(project.meters[0].total, "5400.000");

    // The aggregate table's new kind-aware primary key allows both kinds to
    // share every identifier except the kind itself.
    let check = SqlitePoolOptions::new().connect(&url).await.unwrap();
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM metering_aggregates WHERE scope = 'system' AND meter_key = ?1",
    )
    .bind(METER)
    .fetch_one(&check)
    .await
    .unwrap();
    assert!(rows >= 2, "project and System aggregate rows must coexist");
    check.close().await;

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
}

#[tokio::test]
async fn sqlite_pre_scope_kind_closed_interval_replay_converges() {
    let path = std::env::temp_dir().join(format!(
        "o3k-metering-legacy-replay-{}.db",
        uuid::Uuid::now_v7().simple()
    ));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let pool = SqlitePoolOptions::new().connect(&url).await.unwrap();
    let all = sqlx::migrate!("./migrations");
    let legacy = sqlx::migrate::Migrator {
        migrations: Cow::Owned(
            all.migrations
                .iter()
                .filter(|migration| migration.version < 67)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    legacy.run(&pool).await.unwrap();

    let closed_at = T0;
    let zero_at = T0 + 2 * HOUR;
    let closed_id = legacy_project_interval_id(METER, "project-a", "legacy-closed", closed_at);
    let zero_id = legacy_project_interval_id(METER, "project-a", "legacy-zero", zero_at);
    sqlx::query(
        "INSERT INTO metering_authority (id, authority_started_at_ms, last_observed_at_ms) VALUES (1, ?1, ?2)",
    )
    .bind(T0)
    .bind(T0 + 3 * HOUR)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO metering_intervals (interval_id, meter_key, scope, resource_id, quantity, started_at_ms, ended_at_ms, authority) VALUES (?1, ?2, 'project-a', 'legacy-closed', 1, ?3, ?4, 'o3k-lifecycle')",
    )
    .bind(&closed_id)
    .bind(METER)
    .bind(closed_at)
    .bind(closed_at + 60_000)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO metering_aggregates (scope, meter_key, resource_id, bucket_start_ms, bucket_width_ms, quantity_millis) VALUES ('project-a', ?1, 'legacy-closed', ?2, ?3, 60000)",
    )
    .bind(METER)
    .bind(T0)
    .bind(HOUR)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO metering_intervals (interval_id, meter_key, scope, resource_id, quantity, started_at_ms, ended_at_ms, authority) VALUES (?1, ?2, 'project-a', 'legacy-zero', 1, ?3, ?3, 'o3k-lifecycle')",
    )
    .bind(&zero_id)
    .bind(METER)
    .bind(zero_at)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let store = SqliteStore::connect_file(&path).await.unwrap();
    let range = || UsageQuery {
        scope: OwnershipScope::new(
            ScopeId::new_unchecked("project-a"),
            ScopeKind::Project,
            None,
            None,
        ),
        meter_keys: vec![METER.into()],
        start_ms: T0,
        end_ms: T0 + 3 * HOUR,
        granularity: UsageGranularity::Hour,
        resource_id: None,
        evaluated_at_ms: T0 + 3 * HOUR,
    };

    // Replaying the open of a pre-upgrade closed nonzero interval matches the
    // legacy Project row and converges instead of failing as an overlap.
    let replay_open = observation("legacy-closed", 1, true, closed_at);
    store.record_observation(&replay_open).await.unwrap();
    // Replay of the close is also an idempotent no-op.
    store
        .record_observation(&observation("legacy-closed", 0, false, closed_at + 60_000))
        .await
        .unwrap();
    // A conflicting replay fails closed rather than overwriting history.
    assert!(matches!(
        store
            .record_observation(&observation("legacy-closed", 2, true, closed_at))
            .await,
        Err(KernelError::MeteringCorrupt(_))
    ));
    // The zero-duration pre-upgrade closed row must not become a new open row.
    store
        .record_observation(&observation("legacy-zero", 1, true, zero_at))
        .await
        .unwrap();

    assert_eq!(
        store.usage(&range()).await.unwrap().meters[0].total,
        "60.000"
    );
    let check = SqlitePoolOptions::new().connect(&url).await.unwrap();
    let open: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM metering_intervals WHERE ended_at_ms IS NULL")
            .fetch_one(&check)
            .await
            .unwrap();
    assert_eq!(open, 0, "legacy replay must not open a duplicate interval");
    let intervals: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM metering_intervals")
        .fetch_one(&check)
        .await
        .unwrap();
    assert_eq!(intervals, 2, "legacy rows must not be duplicated");
    let aggregates: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM metering_aggregates")
        .fetch_one(&check)
        .await
        .unwrap();
    assert_eq!(aggregates, 1, "legacy replay must not fold twice");
    check.close().await;

    drop(store);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
}
