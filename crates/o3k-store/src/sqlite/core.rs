use super::{
    SqliteStore,
    helpers::{
        agent_command_from_row, ensure_image_overlay_identity, image_overlay_from_row,
        image_overlay_identity_matches, operation_from_row, parse_uuid, resource_from_row,
        validate_base_identity, validate_image_overlay, validate_image_overlay_identity,
        validate_image_overlay_transition,
    },
};
use async_trait::async_trait;
use chrono::Utc;
use sqlx::{
    Connection, Row, SqlitePool,
    sqlite::{
        SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePoolOptions, SqliteRow,
        SqliteSynchronous,
    },
};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{fs, path::Path, str::FromStr, sync::Arc, time::Duration};
use uuid::Uuid;

use crate::StoredIdempotencyReservation;
use crate::{
    AgentCommandRecord, AgentCommandRepository, AgentCommandState, ArtifactTransferRecord,
    ArtifactTransferRepository, ArtifactTransferUpdate, CanonicalAcceptanceOutcome,
    CanonicalOperationLifecycleUpdate, CanonicalOperationRecord, ComputeRepository, DatabaseHealth,
    IdempotencyReservation, IdempotencyReservationRequest, ImageOverlayIdentity,
    ImageOverlayOwnershipRecord, ImageOverlayRepository, ImageOverlayState, ImageOverlayUpdate,
    LifecycleTerminalization, NetworkPlanWorkRecord, NetworkPlanWorkRepository,
    NetworkPlanWorkState, ObservationUpdate, OperationRecord, OperationRepository, OperationState,
    ProviderReference, ProviderReferenceRepository, RepositoryPage, ResourceRecord,
    ResourceRepository, SQLITE_BUSY_MAX_ATTEMPTS, StoreControlRepository, StoreError,
    VolumeAttachmentRecord, WalCheckpointMode, is_sqlite_busy, restrict_sqlite_sidecars,
    validate_canonical_idempotent_operation_identity, validate_canonical_lifecycle_update,
    validate_canonical_operation_read, validate_canonical_resource_acceptance,
    validate_canonical_scoped_operation_read,
};

pub(super) async fn insert_sqlite_canonical_acceptance(
    connection: &mut sqlx::pool::PoolConnection<sqlx::Sqlite>,
    operation: &OperationRecord,
    canonical: &CanonicalOperationRecord,
    request: &IdempotencyReservationRequest,
) -> Result<(), StoreError> {
    sqlx::query("INSERT INTO operations (id,resource_id,kind,state,provider_operation_id,error_category,error_message) VALUES (?,?,?,?,?,?,?)")
        .bind(operation.id.to_string()).bind(operation.resource_id.to_string()).bind(&operation.kind)
        .bind(operation.state.as_str()).bind(&operation.provider_operation_id).bind(&operation.error_category)
        .bind(&operation.error_message).execute(&mut **connection).await.map_err(StoreError::Database)?;
    sqlx::query("INSERT INTO canonical_operation_metadata (operation_id,service,action,actor,owner_scope,resource_type,resource_id,attempt,created_at,started_at,finished_at,error,request_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(canonical.id.to_string()).bind(&canonical.service).bind(&canonical.action).bind(&canonical.actor)
        .bind(&canonical.owner_scope).bind(&canonical.resource_type).bind(&canonical.resource_id)
        .bind(i64::from(canonical.attempt)).bind(&canonical.created_at).bind(&canonical.started_at)
        .bind(&canonical.finished_at).bind(&canonical.error).bind(&canonical.request_id)
        .execute(&mut **connection).await.map_err(StoreError::Database)?;
    sqlx::query("INSERT INTO idempotency_reservations (owner_scope,action,idempotency_key,fingerprint,operation_id) VALUES (?,?,?,?,?)")
        .bind(&request.owner_scope).bind(&request.action).bind(&request.key).bind(&request.fingerprint)
        .bind(request.operation_id.to_string()).execute(&mut **connection).await.map_err(StoreError::Database)?;
    Ok(())
}

/// Rebuilds `operations` without the historical generic-resource foreign key.
///
/// SQLx 0.8.6's SQLite migrator always wraps migration SQL in a transaction,
/// including migrations prefixed with `-- no-transaction`. SQLite refuses to
/// change `foreign_keys` while a transaction is active, so this rebuild is
/// coordinated here on one acquired connection. The connection is obtained
/// before the store is exposed to callers, and `BEGIN IMMEDIATE` prevents
/// concurrent writers while the rebuild runs.
pub(super) async fn migrate_operation_resource_scope(pool: &SqlitePool) -> Result<(), StoreError> {
    let mut connection = pool.acquire().await.map_err(StoreError::Database)?;
    let has_operations: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'operations'",
    )
    .fetch_one(&mut *connection)
    .await
    .map_err(StoreError::Database)?;
    if has_operations == 0 {
        return Ok(());
    }

    let has_resource_fk: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_foreign_key_list('operations')\
         WHERE \"table\" = 'resources' AND \"from\" = 'resource_id'",
    )
    .fetch_one(&mut *connection)
    .await
    .map_err(StoreError::Database)?;

    if has_resource_fk == 0 {
        sqlx::query(
            r#"CREATE TRIGGER IF NOT EXISTS resources_delete_generic_operations
                AFTER DELETE ON resources
                BEGIN
                    DELETE FROM operations
                    WHERE resource_id = OLD.id
                      AND NOT EXISTS (
                          SELECT 1 FROM canonical_operation_metadata metadata
                          WHERE metadata.operation_id = operations.id
                            AND metadata.resource_type IN ('network:network', 'network:address_realm')
                      );
                END"#,
        )
        .execute(&mut *connection)
        .await
        .map_err(StoreError::Database)?;
        sqlx::query(
            r#"CREATE TRIGGER IF NOT EXISTS operations_validate_resource_reference
                BEFORE INSERT ON operations
                BEGIN
                    SELECT RAISE(ABORT, 'operation resource not found')
                    WHERE NOT EXISTS (SELECT 1 FROM resources WHERE id = NEW.resource_id)
                      AND NOT EXISTS (SELECT 1 FROM canonical_networks WHERE id = NEW.resource_id)
                      AND NOT EXISTS (SELECT 1 FROM canonical_address_realms WHERE id = NEW.resource_id)
                      AND NOT EXISTS (SELECT 1 FROM native_volumes WHERE id = NEW.resource_id);
                END"#,
        )
        .execute(&mut *connection)
        .await
        .map_err(StoreError::Database)?;
        return Ok(());
    }

    // This trigger references operations while the legacy table is rebuilt.
    // Drop it for the swap, then restore it after the canonical operation
    // table and its reference guard are in place.
    sqlx::query("DROP TRIGGER IF EXISTS agent_commands_validate_operation_resource")
        .execute(&mut *connection)
        .await
        .map_err(StoreError::Database)?;
    sqlx::query("DROP TRIGGER IF EXISTS agent_commands_update_validate_operation_resource")
        .execute(&mut *connection)
        .await
        .map_err(StoreError::Database)?;

    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&mut *connection)
        .await
        .map_err(StoreError::Database)?;
    let foreign_keys_off: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut *connection)
        .await
        .map_err(StoreError::Database)?;
    if foreign_keys_off != 0 {
        let _ = sqlx::query("PRAGMA foreign_keys = ON")
            .execute(&mut *connection)
            .await;
        return Err(StoreError::Corrupt(
            "SQLite foreign-key enforcement could not be disabled for operation migration"
                .to_owned(),
        ));
    }

    let rebuild = async {
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        sqlx::query(
            r#"CREATE TABLE operations_without_resource_fk (
                id TEXT PRIMARY KEY NOT NULL,
                resource_id TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'create',
                state TEXT NOT NULL,
                provider_operation_id TEXT,
                error_category TEXT,
                error_message TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )"#,
        )
        .execute(&mut *connection)
        .await
        .map_err(StoreError::Database)?;
        sqlx::query(
            r#"INSERT INTO operations_without_resource_fk
                (id, resource_id, kind, state, provider_operation_id, error_category, error_message, created_at)
                SELECT id, resource_id, kind, state, provider_operation_id, error_category, error_message, created_at
                FROM operations"#,
        )
        .execute(&mut *connection)
        .await
        .map_err(StoreError::Database)?;
        sqlx::query("DROP TABLE operations")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        sqlx::query("ALTER TABLE operations_without_resource_fk RENAME TO operations")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        sqlx::query("CREATE INDEX operations_resource_idx ON operations(resource_id)")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        sqlx::query(
            r#"CREATE TRIGGER resources_delete_generic_operations
                AFTER DELETE ON resources
                BEGIN
                    DELETE FROM operations
                    WHERE resource_id = OLD.id
                      AND NOT EXISTS (
                          SELECT 1 FROM canonical_operation_metadata metadata
                          WHERE metadata.operation_id = operations.id
                            AND metadata.resource_type IN ('network:network', 'network:address_realm')
                      );
                END"#,
        )
        .execute(&mut *connection)
        .await
        .map_err(StoreError::Database)?;
        let foreign_key_violations: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM pragma_foreign_key_check")
                .fetch_one(&mut *connection)
                .await
                .map_err(StoreError::Database)?;
        if foreign_key_violations != 0 {
            return Err(StoreError::Corrupt(
                "SQLite foreign-key check failed after operation migration".to_owned(),
            ));
        }
        let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        sqlx::query(
            r#"CREATE TRIGGER operations_validate_resource_reference
                BEFORE INSERT ON operations
                BEGIN
                    SELECT RAISE(ABORT, 'operation resource not found')
                    WHERE NOT EXISTS (SELECT 1 FROM resources WHERE id = NEW.resource_id)
                      AND NOT EXISTS (SELECT 1 FROM canonical_networks WHERE id = NEW.resource_id)
                      AND NOT EXISTS (SELECT 1 FROM canonical_address_realms WHERE id = NEW.resource_id)
                      AND NOT EXISTS (SELECT 1 FROM native_volumes WHERE id = NEW.resource_id);
                END"#,
        )
        .execute(&mut *connection)
        .await
        .map_err(StoreError::Database)?;
        sqlx::query(
            r#"CREATE TRIGGER agent_commands_validate_operation_resource
                BEFORE INSERT ON agent_commands
                BEGIN
                    SELECT RAISE(ABORT, 'agent command operation resource mismatch')
                    WHERE NOT EXISTS (
                        SELECT 1 FROM operations
                        WHERE id = NEW.operation_id AND resource_id = NEW.resource_id
                    );
                END"#,
        )
        .execute(&mut *connection)
        .await
        .map_err(StoreError::Database)?;
        sqlx::query(
            r#"CREATE TRIGGER agent_commands_update_validate_operation_resource
                BEFORE UPDATE OF operation_id, resource_id ON agent_commands
                BEGIN
                    SELECT RAISE(ABORT, 'agent command operation resource mismatch')
                    WHERE NOT EXISTS (
                        SELECT 1 FROM operations
                        WHERE id = NEW.operation_id AND resource_id = NEW.resource_id
                    );
                END"#,
        )
        .execute(&mut *connection)
        .await
        .map_err(StoreError::Database)?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return Err(StoreError::Corrupt(format!(
                "SQLite integrity check failed after operation migration: {integrity}"
            )));
        }
        sqlx::query("COMMIT")
            .execute(&mut *connection)
            .await
            .map(|_| ())
            .map_err(StoreError::Database)
    }
    .await;

    if rebuild.is_err() {
        let _ = sqlx::query("ROLLBACK").execute(&mut *connection).await;
    }
    let restore = sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut *connection)
        .await
        .map(|_| ())
        .map_err(StoreError::Database);
    match (rebuild, restore) {
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

/// Test-only entry point used by the state-inventory generator to reproduce
/// the runtime schema that `SqliteStore::connect` applies after SQLx
/// migrations (the `operations` rebuild and its triggers).
#[cfg(test)]
pub(crate) async fn apply_test_runtime_schema(pool: &SqlitePool) -> Result<(), StoreError> {
    migrate_operation_resource_scope(pool).await
}

/// Accepts the exact released pre-redesign 0037 checksum so the controlled
/// SQLite rebuild below can migrate that database before normal use. No other
/// checksum is normalized; SQLx remains the authority for all unrelated
/// migration tampering or drift.
async fn normalize_legacy_operation_migration_checksum(
    pool: &SqlitePool,
) -> Result<(), StoreError> {
    const APPROVED_LEGACY_CHECKSUM: [u8; 48] = [
        0x89, 0xe6, 0x76, 0x54, 0xcd, 0x55, 0xd6, 0xc7, 0xaf, 0xbf, 0x46, 0x1c, 0x10, 0x46, 0x82,
        0xa9, 0xda, 0x1a, 0x20, 0xee, 0x6e, 0x56, 0x40, 0x8a, 0x29, 0x37, 0x45, 0xe0, 0x3a, 0xbf,
        0x2a, 0x66, 0x73, 0x24, 0x4f, 0xc2, 0x64, 0xe6, 0x67, 0x40, 0xbb, 0x1d, 0x8e, 0xcf, 0x13,
        0x93, 0x33, 0xd6,
    ];
    let migration_table: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'",
    )
    .fetch_one(pool)
    .await
    .map_err(StoreError::Database)?;
    if migration_table == 0 {
        return Ok(());
    }
    let Some(expected) = sqlx::migrate!()
        .iter()
        .find(|migration| migration.version == 37)
    else {
        return Ok(());
    };
    let Some(recorded): Option<Vec<u8>> =
        sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = 37")
            .fetch_optional(pool)
            .await
            .map_err(StoreError::Database)?
    else {
        return Ok(());
    };
    if recorded == expected.checksum.as_ref() {
        return Ok(());
    }
    if recorded.as_slice() != APPROVED_LEGACY_CHECKSUM {
        return Ok(());
    }
    sqlx::query("UPDATE _sqlx_migrations SET checksum = ? WHERE version = 37")
        .bind(expected.checksum.as_ref())
        .execute(pool)
        .await
        .map_err(StoreError::Database)?;
    Ok(())
}

pub(super) async fn update_agent_command_once_sqlite(
    store: &SqliteStore,
    command_id: &str,
    state: AgentCommandState,
    accepted_sequence: u64,
    last_sequence: u64,
    provider_operation_id: Option<&str>,
    provider_resource_id: Option<&str>,
) -> Result<AgentCommandRecord, StoreError> {
    let _projection_guard = store.agent_command_projection_lock.lock().await;
    let mut transaction = store.pool.begin().await.map_err(StoreError::Database)?;
    let row = sqlx::query("SELECT command_id, idempotency_key, operation_id, resource_id, agent_id, agent_epoch, payload_fingerprint_sha256, payload, state, accepted_sequence, last_sequence, provider_operation_id, provider_resource_id FROM agent_commands WHERE command_id = ?")
        .bind(command_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(StoreError::Database)?
        .ok_or(StoreError::OperationNotFound)?;
    let current = agent_command_from_row(&row)?;
    let plan = match crate::domain::state::plan_agent_command_update(
        &current,
        state,
        accepted_sequence,
        last_sequence,
        provider_operation_id,
        provider_resource_id,
    )? {
        crate::domain::state::AgentCommandUpdatePlan::ReturnCurrent => {
            transaction.rollback().await.map_err(StoreError::Database)?;
            return Ok(current);
        }
        crate::domain::state::AgentCommandUpdatePlan::Update {
            state,
            accepted_sequence,
            last_sequence,
            provider_operation_id,
            provider_resource_id,
        } => (
            state,
            accepted_sequence,
            last_sequence,
            provider_operation_id,
            provider_resource_id,
        ),
    };
    let (state, accepted_sequence, last_sequence, provider_operation_id, provider_resource_id) =
        plan;
    let result = sqlx::query("UPDATE agent_commands SET state = ?, accepted_sequence = ?, last_sequence = ?, provider_operation_id = ?, provider_resource_id = ?, updated_at = CURRENT_TIMESTAMP WHERE command_id = ? AND last_sequence = ?")
        .bind(state.as_str())
        .bind(crate::domain::state::agent_command_sequence_i64(accepted_sequence)?)
        .bind(crate::domain::state::agent_command_sequence_i64(last_sequence)?)
        .bind(provider_operation_id.as_deref())
        .bind(provider_resource_id.as_deref())
        .bind(command_id)
        .bind(crate::domain::state::agent_command_sequence_i64(current.last_sequence)?)
        .execute(&mut *transaction)
        .await
        .map_err(StoreError::Database)?;
    if result.rows_affected() != 1 {
        return Err(StoreError::OperationNotFound);
    }
    transaction.commit().await.map_err(StoreError::Database)?;
    store.get_agent_command(command_id).await
}

/// Store writes start with a raw `BEGIN IMMEDIATE`, which sqlx does not track.
/// If the caller cancels a write, its connection can return to the pool inside
/// an open transaction: a `BEGIN IMMEDIATE` still waiting on the busy timeout
/// keeps running on the connection's worker and takes the writer lock after the
/// caller has gone (#1126). The release hook runs after any statement still in
/// flight on the connection, so it rolls back whatever was abandoned. A
/// connection whose transaction state cannot be confirmed is closed, not reused.
async fn release_abandoned_transaction(
    connection: &mut SqliteConnection,
) -> Result<bool, sqlx::Error> {
    let rolled_back_or_idle = match sqlx::query("ROLLBACK").execute(&mut *connection).await {
        Ok(_) => true,
        Err(sqlx::Error::Database(error)) => error.message().contains("no transaction is active"),
        Err(_) => false,
    };
    Ok(rolled_back_or_idle && !connection.is_in_transaction())
}

struct PrivateBackupStage {
    path: std::path::PathBuf,
    cleaned: bool,
}

/// Holds a database-level SQLite writer exclusion while a file-backed
/// snapshot is read.
struct BackupWriterExclusion {
    connection: sqlx::pool::PoolConnection<sqlx::Sqlite>,
}

impl BackupWriterExclusion {
    async fn acquire(pool: &SqlitePool) -> Result<Self, StoreError> {
        let mut connection = pool.acquire().await.map_err(StoreError::Database)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        Ok(Self { connection })
    }

    async fn release(mut self) -> Result<(), StoreError> {
        sqlx::query("ROLLBACK")
            .execute(&mut *self.connection)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }
}

impl PrivateBackupStage {
    fn cleanup(mut self) -> std::io::Result<()> {
        fs::remove_dir_all(&self.path)?;
        self.cleaned = true;
        Ok(())
    }
}

impl Drop for PrivateBackupStage {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn cleanup_backup_stage(
    stage: PrivateBackupStage,
    operation: Result<(), StoreError>,
    published: bool,
) -> Result<(), StoreError> {
    let operation = operation.err().map(Box::new);
    match stage.cleanup() {
        Ok(()) => operation.map_or(Ok(()), |error| Err(*error)),
        Err(source) => Err(StoreError::BackupStagingCleanup {
            published,
            operation,
            source,
        }),
    }
}

async fn verify_sqlite_snapshot(path: &Path) -> Result<(), StoreError> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .create_if_missing(false)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(StoreError::Database)?;
    let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&pool)
        .await
        .map_err(StoreError::Database)?;
    if integrity != "ok" {
        return Err(StoreError::Corrupt(
            "SQLite backup snapshot integrity check failed".to_owned(),
        ));
    }
    let foreign_key_errors = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&pool)
        .await
        .map_err(StoreError::Database)?;
    if !foreign_key_errors.is_empty() {
        return Err(StoreError::Corrupt(
            "SQLite backup snapshot foreign-key check failed".to_owned(),
        ));
    }
    let migration_table: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'",
    )
    .fetch_one(&pool)
    .await
    .map_err(StoreError::Database)?;
    if migration_table != 1 {
        return Err(StoreError::Corrupt(
            "SQLite backup snapshot is missing migration identity".to_owned(),
        ));
    }
    pool.close().await;
    Ok(())
}

impl SqliteStore {
    pub async fn connect(database_url: &str) -> Result<Self, StoreError> {
        let is_memory = database_url == "sqlite::memory:" || database_url == "sqlite://:memory:";
        let mut options =
            SqliteConnectOptions::from_str(database_url).map_err(StoreError::Database)?;
        let max_connections = if is_memory { 1 } else { 5 };

        options = options
            .create_if_missing(true)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));

        if !is_memory {
            options = options
                .journal_mode(SqliteJournalMode::Wal)
                .synchronous(SqliteSynchronous::Normal);
        }

        let pool = SqlitePoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(5))
            .after_release(move |connection, _| {
                Box::pin(async move {
                    let clean = release_abandoned_transaction(connection).await?;
                    // The in-memory store lives on its only connection;
                    // closing it would discard the whole database, so keep
                    // it after the rollback attempt even if its state could
                    // not be confirmed.
                    Ok(clean || is_memory)
                })
            })
            .connect_with(options)
            .await
            .map_err(StoreError::Database)?;

        normalize_legacy_operation_migration_checksum(&pool).await?;
        sqlx::migrate!()
            .run(&pool)
            .await
            .map_err(StoreError::Migration)?;
        migrate_operation_resource_scope(&pool).await?;

        let store = Self {
            pool,
            agent_command_projection_lock: Arc::new(tokio::sync::Mutex::new(())),
        };
        store.backfill_canonical_network_state().await?;
        store.verify_integrity().await?;
        Ok(store)
    }

    pub async fn connect_file(path: &Path) -> Result<Self, StoreError> {
        if path.as_os_str().is_empty() {
            return Err(StoreError::Database(sqlx::Error::Configuration(
                "database path cannot be empty".into(),
            )));
        }
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            #[cfg(unix)]
            let parent_existed = parent.symlink_metadata().is_ok();
            fs::create_dir_all(parent).map_err(|source| StoreError::CreateDataDirectory {
                path: parent.to_owned(),
                source,
            })?;
            // Restrict the parent directory only when O3K created it. A
            // pre-existing parent (for example /tmp in tests, or a state
            // root already provisioned by the installer) may be a shared
            // system directory or owned by another account; chmod'ing it
            // would either fail with EPERM or change foreign state. The
            // database file and its sidecars are still restricted to 0600
            // below regardless of the parent.
            #[cfg(unix)]
            if !parent_existed {
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(
                    |source| StoreError::CreateDataDirectory {
                        path: parent.to_owned(),
                        source,
                    },
                )?;
            }
        }
        #[cfg(unix)]
        if path.exists() {
            let metadata = fs::symlink_metadata(path)
                .map_err(|source| StoreError::Database(sqlx::Error::Io(source)))?;
            if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
                return Err(StoreError::Database(sqlx::Error::Configuration(
                    "database path is not a regular file".into(),
                )));
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|source| StoreError::Database(sqlx::Error::Io(source)))?;
        }
        #[cfg(unix)]
        restrict_sqlite_sidecars(path)?;
        let url = format!("sqlite://{}", path.display());
        let store = Self::connect(&url).await?;
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|source| StoreError::Database(sqlx::Error::Io(source)))?;
        #[cfg(unix)]
        restrict_sqlite_sidecars(path)?;
        Ok(store)
    }

    /// Opens an existing file-backed SQLite store for a coordinated backup.
    ///
    /// Unlike [`Self::connect_file`], this never creates directories or files,
    /// changes permissions, runs migrations, normalizes migration checksums,
    /// or performs canonical-state backfills. The caller must already hold
    /// the deployment store-access exclusion and keep it until backup
    /// publication or abort. This is not a general-purpose read-only store:
    /// `backup_to_file` needs a SQLite write transaction to exclude writers.
    pub async fn open_existing_file_for_backup(path: &Path) -> Result<Self, StoreError> {
        if path.as_os_str().is_empty() {
            return Err(StoreError::Database(sqlx::Error::Configuration(
                "database path cannot be empty".into(),
            )));
        }
        let metadata = fs::symlink_metadata(path)
            .map_err(|source| StoreError::Database(sqlx::Error::Io(source)))?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Err(StoreError::Database(sqlx::Error::Configuration(
                "backup source is not a regular file".into(),
            )));
        }

        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .acquire_timeout(Duration::from_secs(5))
            .after_release(|connection, _| {
                Box::pin(async move { release_abandoned_transaction(connection).await })
            })
            .connect_with(options)
            .await
            .map_err(StoreError::Database)?;

        Ok(Self {
            pool,
            agent_command_projection_lock: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    pub async fn journal_mode(&self) -> Result<String, StoreError> {
        let row = sqlx::query("PRAGMA journal_mode")
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        let mode: String = row.get(0);
        Ok(mode)
    }

    pub async fn checkpoint(&self, mode: WalCheckpointMode) -> Result<(), StoreError> {
        let sql = format!("PRAGMA wal_checkpoint({})", mode.as_pragma_str());
        sqlx::query(&sql)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn database_health(&self) -> Result<DatabaseHealth, StoreError> {
        let journal_mode = self.journal_mode().await?;

        let fk_row = sqlx::query("PRAGMA foreign_keys")
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        let fk_int: i64 = fk_row.get(0);
        let foreign_keys = fk_int != 0;

        let integrity_row = sqlx::query("PRAGMA quick_check")
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        let integrity_check: String = integrity_row.get(0);

        let page_count_row = sqlx::query("PRAGMA page_count")
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        let page_count: i64 = page_count_row.get(0);

        let page_size_row = sqlx::query("PRAGMA page_size")
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        let page_size: i64 = page_size_row.get(0);

        let wal_status = if journal_mode.eq_ignore_ascii_case("wal") {
            Some("active".to_owned())
        } else {
            None
        };

        let status = if foreign_keys && integrity_check.eq_ignore_ascii_case("ok") {
            "ok".to_owned()
        } else {
            "degraded".to_owned()
        };

        Ok(DatabaseHealth {
            status,
            journal_mode,
            foreign_keys,
            integrity_check,
            page_count,
            page_size,
            wal_checkpoint_status: wal_status,
        })
    }

    /// Creates and atomically publishes an integrity-checked SQLite database
    /// snapshot. A database-level writer exclusion protects the snapshot from
    /// concurrent SQLite writers, including writers in other processes for
    /// file-backed stores. The caller must still hold the deployment's
    /// exclusive backup/store exclusion and quiesce workers and cross-file
    /// state; this helper does not establish that control-plane boundary or
    /// produce a PP.6 authenticated artifact.
    pub async fn backup_to_file(&self, destination: &Path) -> Result<(), StoreError> {
        self.backup_to_file_inner(destination, std::future::ready(()))
            .await
    }

    async fn backup_to_file_inner<F>(
        &self,
        destination: &Path,
        after_writer_exclusion: F,
    ) -> Result<(), StoreError>
    where
        F: std::future::Future<Output = ()>,
    {
        if self.pool.options().get_max_connections() < 2 {
            return Err(StoreError::Database(sqlx::Error::Configuration(
                "SQLite backup requires a file-backed store pool with at least two connections"
                    .into(),
            )));
        }
        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|source| StoreError::CreateDataDirectory {
            path: parent.to_owned(),
            source,
        })?;
        let parent = fs::canonicalize(parent)
            .map_err(|source| StoreError::Database(sqlx::Error::Io(source)))?;
        let name = destination.file_name().ok_or_else(|| {
            StoreError::Database(sqlx::Error::Configuration(
                "backup destination must name a file".into(),
            ))
        })?;
        let final_path = parent.join(name);
        match fs::symlink_metadata(&final_path) {
            Ok(_) => return Err(StoreError::ResourceAlreadyExists),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::Database(sqlx::Error::Io(error))),
        }

        let stage_path = parent.join(format!(".o3k-backup-{}", Uuid::now_v7()));
        let mut stage_builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            stage_builder.mode(0o700);
        }
        stage_builder
            .create(&stage_path)
            .map_err(|source| StoreError::Database(sqlx::Error::Io(source)))?;
        let stage = PrivateBackupStage {
            path: stage_path.clone(),
            cleaned: false,
        };
        let snapshot_path = stage_path.join("database.sqlite");
        let snapshot_str = snapshot_path.to_str().ok_or_else(|| {
            StoreError::Database(sqlx::Error::Configuration(
                "backup staging path must be valid UTF-8".into(),
            ))
        })?;
        let mut published = false;
        let result = async {
            let checkpoint = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
                .fetch_one(&self.pool)
                .await
                .map_err(StoreError::Database)?;
            let busy: i64 = checkpoint.try_get(0).map_err(StoreError::Database)?;
            let wal_frames: i64 = checkpoint.try_get(1).map_err(StoreError::Database)?;
            let checkpointed_frames: i64 = checkpoint.try_get(2).map_err(StoreError::Database)?;
            if busy != 0 || (wal_frames >= 0 && wal_frames != checkpointed_frames) {
                return Err(StoreError::Corrupt(
                    "SQLite backup could not establish a complete WAL checkpoint".to_owned(),
                ));
            }
            let writer_exclusion = BackupWriterExclusion::acquire(&self.pool).await?;
            after_writer_exclusion.await;
            let snapshot_result = sqlx::query("VACUUM INTO ?")
                .bind(snapshot_str)
                .execute(&self.pool)
                .await;
            match snapshot_result {
                Ok(_) => {
                    writer_exclusion.release().await?;
                }
                Err(error) => {
                    // Returning the connection invokes the pool's rollback
                    // release hook. Preserve the snapshot failure as primary.
                    drop(writer_exclusion);
                    return Err(StoreError::Database(error));
                }
            }
            if !snapshot_path.is_file() {
                return Err(StoreError::Corrupt(
                    "SQLite VACUUM INTO did not create a regular snapshot file".to_owned(),
                ));
            }

            #[cfg(unix)]
            fs::set_permissions(&snapshot_path, fs::Permissions::from_mode(0o600))
                .map_err(|source| StoreError::Database(sqlx::Error::Io(source)))?;
            verify_sqlite_snapshot(&snapshot_path).await?;
            fs::File::open(&snapshot_path)
                .and_then(|file| file.sync_all())
                .map_err(|source| StoreError::Database(sqlx::Error::Io(source)))?;
            fs::File::open(&stage_path)
                .and_then(|directory| directory.sync_all())
                .map_err(|source| StoreError::Database(sqlx::Error::Io(source)))?;

            // link(2) is an atomic no-replace publication: an existing file
            // or symlink at the destination makes this fail without following
            // or replacing that entry.
            fs::hard_link(&snapshot_path, &final_path)
                .map_err(|source| StoreError::Database(sqlx::Error::Io(source)))?;
            published = true;
            fs::File::open(&parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|source| StoreError::Database(sqlx::Error::Io(source)))?;
            Ok(())
        }
        .await;
        let result = if published && result.is_err() {
            Err(StoreError::BackupPublicationUncertain)
        } else {
            result
        };
        cleanup_backup_stage(stage, result, published)
    }

    /// Lists all resources of one kind across projects for restart
    /// reconciliation. Callers must apply their own authorization checks
    /// before exposing the returned project-scoped records.
    pub async fn list_resources_by_kind(
        &self,
        kind: &str,
    ) -> Result<Vec<ResourceRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, kind, project_id, generation, observed_generation, desired_state, observed_state, provider_id FROM resources WHERE kind = ? ORDER BY id",
        )
        .bind(kind)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        rows.iter().map(resource_from_row).collect()
    }

    pub(super) fn volume_attachment_from_row(
        row: &SqliteRow,
    ) -> Result<VolumeAttachmentRecord, StoreError> {
        let id_str: String = row.try_get("id").map_err(StoreError::Database)?;
        let server_id_str: String = row.try_get("server_id").map_err(StoreError::Database)?;
        let volume_id_str: String = row.try_get("volume_id").map_err(StoreError::Database)?;
        let device: String = row.try_get("device").map_err(StoreError::Database)?;
        let tag: Option<String> = row.try_get("tag").map_err(StoreError::Database)?;
        let delete_on_termination_int: i32 = row
            .try_get("delete_on_termination")
            .map_err(StoreError::Database)?;
        let created_at: String = row.try_get("created_at").map_err(StoreError::Database)?;
        let status: String = row.try_get("status").map_err(StoreError::Database)?;
        let operation_id: Option<String> =
            row.try_get("operation_id").map_err(StoreError::Database)?;
        let idempotency_key: Option<String> = row
            .try_get("idempotency_key")
            .map_err(StoreError::Database)?;
        let cinder_attachment_id: Option<String> = row
            .try_get("cinder_attachment_id")
            .map_err(StoreError::Database)?;
        let connector_host: Option<String> = row
            .try_get("connector_host")
            .map_err(StoreError::Database)?;
        let connector_ip: Option<String> =
            row.try_get("connector_ip").map_err(StoreError::Database)?;
        let connector_initiator: Option<String> = row
            .try_get("connector_initiator")
            .map_err(StoreError::Database)?;
        let driver_volume_type: Option<String> = row
            .try_get("driver_volume_type")
            .map_err(StoreError::Database)?;
        let target_iqn: Option<String> = row.try_get("target_iqn").map_err(StoreError::Database)?;
        let target_portal: Option<String> =
            row.try_get("target_portal").map_err(StoreError::Database)?;
        let target_lun: Option<i64> = row.try_get("target_lun").map_err(StoreError::Database)?;
        let connection_info_digest: Option<String> = row
            .try_get("connection_info_digest")
            .map_err(StoreError::Database)?;
        let error: Option<String> = row.try_get("error").map_err(StoreError::Database)?;

        let id = Uuid::parse_str(&id_str)
            .map_err(|_| StoreError::Corrupt("invalid volume attachment id".to_owned()))?;
        let server_id = Uuid::parse_str(&server_id_str)
            .map_err(|_| StoreError::Corrupt("invalid server id".to_owned()))?;
        let volume_id = Uuid::parse_str(&volume_id_str)
            .map_err(|_| StoreError::Corrupt("invalid volume id".to_owned()))?;

        Ok(VolumeAttachmentRecord {
            id,
            server_id,
            volume_id,
            device,
            tag,
            delete_on_termination: delete_on_termination_int != 0,
            created_at,
            status,
            operation_id: operation_id
                .as_deref()
                .map(Uuid::parse_str)
                .transpose()
                .map_err(|_| StoreError::Corrupt("invalid attachment operation id".to_owned()))?,
            idempotency_key,
            cinder_attachment_id,
            connector_host,
            connector_ip,
            connector_initiator,
            driver_volume_type,
            target_iqn,
            target_portal,
            target_lun: target_lun
                .map(|value| {
                    u32::try_from(value)
                        .map_err(|_| StoreError::Corrupt("invalid attachment lun".to_owned()))
                })
                .transpose()?,
            connection_info_digest,
            error,
        })
    }

    async fn verify_integrity(&self) -> Result<(), StoreError> {
        let result: String = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        if result != "ok" {
            return Err(StoreError::Corrupt(result));
        }
        let table_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('resources', 'operations', 'provider_refs', 'keypairs', 'server_keypairs', 'agent_commands', 'operation_retry_state', 'artifact_transfers', 'image_overlay_ownership', 'volume_attachments', 'keystone_domains', 'keystone_projects', 'keystone_users', 'keystone_roles', 'keystone_role_assignments', 'keystone_services', 'keystone_endpoints', 'keystone_regions', 'image_metadata', 'network_networks', 'network_subnets', 'network_ports', 'canonical_networks', 'canonical_address_realms', 'canonical_address_pools', 'canonical_endpoints', 'canonical_network_policies', 'canonical_realm_encapsulation_bindings', 'placement_providers', 'placement_inventories', 'placement_allocations', 'placement_allocation_resources', 'placement_allocation_intents', 'placement_allocation_intent_resources', 'native_storage_backends', 'native_volumes', 'native_volume_attachments', 'native_snapshots')",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        if table_count != 38 {
            return Err(StoreError::Corrupt("required table is missing".to_owned()));
        }

        Ok(())
    }
}

impl SqliteStore {
    async fn create_or_replay_idempotent_operation(
        &self,
        operation: &OperationRecord,
        request: &IdempotencyReservationRequest,
    ) -> Result<IdempotencyReservation, StoreError> {
        if operation.id != request.operation_id {
            return Err(StoreError::Corrupt(
                "operation and idempotency identities differ".into(),
            ));
        }
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let inserted = sqlx::query("INSERT INTO operations (id, resource_id, kind, state, provider_operation_id, error_category, error_message) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(operation.id.to_string()).bind(operation.resource_id.to_string())
            .bind(&operation.kind).bind(operation.state.as_str())
            .bind(&operation.provider_operation_id).bind(&operation.error_category)
            .bind(&operation.error_message).execute(&mut *tx).await;
        let operation_inserted = match inserted {
            Ok(_) => true,
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => false,
            Err(error) => return Err(StoreError::Database(error)),
        };
        let reservation = sqlx::query("INSERT INTO idempotency_reservations (owner_scope, action, idempotency_key, fingerprint, operation_id) VALUES (?, ?, ?, ?, ?)")
            .bind(&request.owner_scope).bind(&request.action).bind(&request.key)
            .bind(&request.fingerprint).bind(request.operation_id.to_string())
            .execute(&mut *tx).await;
        let outcome = match reservation {
            Ok(_) => IdempotencyReservation::Created(request.operation_id),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                let row = sqlx::query("SELECT fingerprint, operation_id FROM idempotency_reservations WHERE owner_scope = ? AND action = ? AND idempotency_key = ?")
                    .bind(&request.owner_scope).bind(&request.action).bind(&request.key)
                    .fetch_optional(&mut *tx).await.map_err(StoreError::Database)?
                    .ok_or(StoreError::IdempotencyConflict)?;
                let fingerprint: String =
                    row.try_get("fingerprint").map_err(StoreError::Database)?;
                let id: String = row.try_get("operation_id").map_err(StoreError::Database)?;
                let existing = Uuid::parse_str(&id).map_err(StoreError::InvalidUuid)?;
                if fingerprint != request.fingerprint {
                    IdempotencyReservation::Conflict
                } else {
                    IdempotencyReservation::ExistingEquivalent(existing)
                }
            }
            Err(error) => return Err(StoreError::Database(error)),
        };
        if operation_inserted
            && (matches!(outcome, IdempotencyReservation::Conflict)
                || matches!(outcome, IdempotencyReservation::ExistingEquivalent(id) if id != operation.id))
        {
            // This transaction may have inserted the losing proposal. Remove
            // it before commit so concurrent losers cannot leave orphan rows.
            sqlx::query("DELETE FROM operations WHERE id = ?")
                .bind(operation.id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(StoreError::Database)?;
        }
        if let IdempotencyReservation::ExistingEquivalent(id) = outcome {
            let exists = sqlx::query("SELECT 1 FROM operations WHERE id = ?")
                .bind(id.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(StoreError::Database)?
                .is_some();
            if !exists {
                return Err(StoreError::Corrupt(
                    "idempotency reservation references missing operation".into(),
                ));
            }
        }
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(outcome)
    }

    async fn create_or_replay_canonical_idempotent_operation(
        &self,
        operation: &OperationRecord,
        canonical: &CanonicalOperationRecord,
        request: &IdempotencyReservationRequest,
    ) -> Result<IdempotencyReservation, StoreError> {
        if request.key.is_empty()
            || request.key.len() > IdempotencyReservationRequest::MAX_KEY_LENGTH
        {
            return Err(StoreError::Corrupt(
                "invalid idempotency key byte length".into(),
            ));
        }
        validate_canonical_idempotent_operation_identity(operation, canonical, request)?;
        let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        let outcome: Result<IdempotencyReservation, StoreError> = async {
            // Idempotency is resolved before inspecting the proposed target.
            // This preserves replay after the accepted resource is removed or
            // advances beyond the request's original precondition.
            let reservation = sqlx::query("SELECT fingerprint, operation_id FROM idempotency_reservations WHERE owner_scope = ? AND action = ? AND idempotency_key = ?")
                .bind(&request.owner_scope).bind(&request.action).bind(&request.key)
                .fetch_optional(&mut *connection).await.map_err(StoreError::Database)?;
            if let Some(reservation) = reservation {
                let fingerprint: String = reservation.try_get("fingerprint").map_err(StoreError::Database)?;
                if fingerprint != request.fingerprint {
                    return Ok(IdempotencyReservation::Conflict);
                }
                let existing = Uuid::parse_str(&reservation.try_get::<String, _>("operation_id").map_err(StoreError::Database)?)
                    .map_err(StoreError::InvalidUuid)?;
                let operation_row = sqlx::query("SELECT id, resource_id, kind, state, provider_operation_id, error_category, error_message FROM operations WHERE id = ?")
                    .bind(existing.to_string()).fetch_optional(&mut *connection).await
                    .map_err(StoreError::Database)?
                    .ok_or_else(|| StoreError::Corrupt("idempotency reservation references missing operation".into()))?;
                let existing_operation = operation_from_row(&operation_row)?;
                let metadata = sqlx::query("SELECT * FROM canonical_operation_metadata WHERE operation_id = ?")
                    .bind(existing.to_string()).fetch_optional(&mut *connection).await
                    .map_err(StoreError::Database)?
                    .ok_or_else(|| StoreError::Corrupt("idempotency reservation references operation without canonical metadata".into()))?;
                let existing_canonical = CanonicalOperationRecord {
                    id: existing,
                    service: metadata.get("service"), action: metadata.get("action"),
                    actor: metadata.get("actor"), owner_scope: metadata.get("owner_scope"),
                    resource_type: metadata.get("resource_type"), resource_id: metadata.get("resource_id"),
                    state: existing_operation.state,
                    attempt: u32::try_from(metadata.get::<i64, _>("attempt"))
                        .map_err(|_| StoreError::Corrupt("invalid operation attempt".into()))?,
                    created_at: metadata.get("created_at"), started_at: metadata.get("started_at"),
                    finished_at: metadata.get("finished_at"), error: metadata.get("error"),
                    request_id: metadata.get("request_id"),
                };
                let mut existing_request = request.clone();
                existing_request.operation_id = existing;
                validate_canonical_idempotent_operation_identity(&existing_operation, &existing_canonical, &existing_request)?;
                let winning_owner: String = sqlx::query("SELECT project_id FROM resources WHERE id = ?")
                    .bind(existing_operation.resource_id.to_string())
                    .fetch_optional(&mut *connection).await.map_err(StoreError::Database)?
                    .ok_or_else(|| StoreError::Corrupt("canonical operation references missing resource".into()))?
                    .try_get("project_id").map_err(StoreError::Database)?;
                if winning_owner != existing_canonical.owner_scope {
                    return Err(StoreError::Corrupt("canonical operation resource and owner scopes differ".into()));
                }
                return Ok(IdempotencyReservation::ExistingEquivalent(existing));
            }

            let resource_owner: String = sqlx::query("SELECT project_id FROM resources WHERE id = ?")
                .bind(operation.resource_id.to_string())
                .fetch_optional(&mut *connection).await.map_err(StoreError::Database)?
                .ok_or(StoreError::ResourceNotFound)?
                .try_get("project_id").map_err(StoreError::Database)?;
            if resource_owner != canonical.owner_scope {
                return Err(StoreError::Corrupt("operation resource does not match canonical owner".into()));
            }
            let inserted = sqlx::query("INSERT OR IGNORE INTO operations (id, resource_id, kind, state, provider_operation_id, error_category, error_message) VALUES (?, ?, ?, ?, ?, ?, ?)")
                .bind(operation.id.to_string()).bind(operation.resource_id.to_string())
                .bind(&operation.kind).bind(operation.state.as_str())
                .bind(&operation.provider_operation_id).bind(&operation.error_category)
                .bind(&operation.error_message).execute(&mut *connection).await.map_err(StoreError::Database)?;
            if inserted.rows_affected() != 1 {
                return Err(StoreError::Corrupt("cannot attach a new idempotency reservation to a pre-existing operation".into()));
            }
            sqlx::query("INSERT INTO canonical_operation_metadata (operation_id,service,action,actor,owner_scope,resource_type,resource_id,attempt,created_at,started_at,finished_at,error,request_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")
                .bind(canonical.id.to_string()).bind(&canonical.service).bind(&canonical.action)
                .bind(&canonical.actor).bind(&canonical.owner_scope).bind(&canonical.resource_type)
                .bind(&canonical.resource_id).bind(i64::from(canonical.attempt)).bind(&canonical.created_at)
                .bind(&canonical.started_at).bind(&canonical.finished_at).bind(&canonical.error)
                .bind(&canonical.request_id).execute(&mut *connection).await.map_err(StoreError::Database)?;
            sqlx::query("INSERT INTO idempotency_reservations (owner_scope, action, idempotency_key, fingerprint, operation_id) VALUES (?, ?, ?, ?, ?)")
                .bind(&request.owner_scope).bind(&request.action).bind(&request.key)
                .bind(&request.fingerprint).bind(request.operation_id.to_string())
                .execute(&mut *connection).await.map_err(StoreError::Database)?;
            Ok(IdempotencyReservation::Created(operation.id))
        }.await;
        Self::commit_or_rollback(&mut connection, outcome).await
    }

    async fn create_or_replay_canonical_resource_operation(
        &self,
        resource: &ResourceRecord,
        operation: &OperationRecord,
        canonical: &CanonicalOperationRecord,
        request: &IdempotencyReservationRequest,
        expected_placement_allocation_id: Option<&str>,
    ) -> Result<CanonicalAcceptanceOutcome, StoreError> {
        validate_canonical_resource_acceptance(resource, operation, canonical, request)?;
        let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        let outcome = async {
            if let Some(row) = sqlx::query("SELECT fingerprint, operation_id FROM idempotency_reservations WHERE owner_scope=? AND action=? AND idempotency_key=?")
                .bind(&request.owner_scope).bind(&request.action).bind(&request.key)
                .fetch_optional(&mut *connection).await.map_err(StoreError::Database)? {
                if row.get::<String, _>("fingerprint") != request.fingerprint {
                    return Ok(CanonicalAcceptanceOutcome::Conflict);
                }
                let operation_id = Uuid::parse_str(&row.get::<String, _>("operation_id")).map_err(StoreError::InvalidUuid)?;
                let durable = operation_from_row(&sqlx::query("SELECT * FROM operations WHERE id=?").bind(operation_id.to_string())
                    .fetch_one(&mut *connection).await.map_err(StoreError::Database)?)?;
                let metadata = sqlx::query("SELECT * FROM canonical_operation_metadata WHERE operation_id=?").bind(operation_id.to_string())
                    .fetch_one(&mut *connection).await.map_err(StoreError::Database)?;
                let canonical = CanonicalOperationRecord { id: operation_id, service: metadata.get("service"), action: metadata.get("action"), actor: metadata.get("actor"), owner_scope: metadata.get("owner_scope"), resource_type: metadata.get("resource_type"), resource_id: metadata.get("resource_id"), state: durable.state, attempt: u32::try_from(metadata.get::<i64,_>("attempt")).map_err(|_| StoreError::Corrupt("invalid operation attempt".into()))?, created_at: metadata.get("created_at"), started_at: metadata.get("started_at"), finished_at: metadata.get("finished_at"), error: metadata.get("error"), request_id: metadata.get("request_id") };
                let resource = resource_from_row(&sqlx::query("SELECT * FROM resources WHERE id=?").bind(durable.resource_id.to_string())
                    .fetch_one(&mut *connection).await.map_err(StoreError::Database)?)?;
                let mut replay = request.clone(); replay.operation_id = operation_id;
                validate_canonical_resource_acceptance(&resource, &durable, &canonical, &replay)?;
                return Ok(CanonicalAcceptanceOutcome::ExistingEquivalent { operation_id, resource_id: resource.id });
            }
            if let Some(allocation_id) = expected_placement_allocation_id {
                let exists = sqlx::query("SELECT 1 FROM placement_allocations WHERE id=?").bind(allocation_id)
                    .fetch_optional(&mut *connection).await.map_err(StoreError::Database)?.is_some();
                if !exists { return Err(StoreError::PlacementAllocationNotFound); }
            }
            sqlx::query("INSERT INTO resources (id,kind,project_id,generation,observed_generation,desired_state,observed_state,provider_id) VALUES (?,?,?,?,?,?,?,?)")
                .bind(resource.id.to_string()).bind(&resource.kind).bind(&resource.project_id).bind(resource.generation)
                .bind(resource.observed_generation).bind(&resource.desired_state).bind(&resource.observed_state).bind(&resource.provider_id)
                .execute(&mut *connection).await.map_err(|e| match e {
                    sqlx::Error::Database(ref db) if db.is_unique_violation() => StoreError::ResourceAlreadyExists,
                    _ => StoreError::Database(e),
                })?;
            insert_sqlite_canonical_acceptance(&mut connection, operation, canonical, request).await?;
            Ok(CanonicalAcceptanceOutcome::Created { operation_id: operation.id, resource_id: resource.id })
        }.await;
        Self::commit_or_rollback(&mut connection, outcome).await
    }

    async fn create_or_replay_canonical_lifecycle_operation(
        &self,
        operation: &OperationRecord,
        canonical: &CanonicalOperationRecord,
        request: &IdempotencyReservationRequest,
    ) -> Result<CanonicalAcceptanceOutcome, StoreError> {
        let resource = self.get_resource(operation.resource_id).await?;
        validate_canonical_resource_acceptance(&resource, operation, canonical, request)?;
        let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        let outcome = async {
            if let Some(row) = sqlx::query("SELECT fingerprint, operation_id FROM idempotency_reservations WHERE owner_scope=? AND action=? AND idempotency_key=?")
                .bind(&request.owner_scope).bind(&request.action).bind(&request.key)
                .fetch_optional(&mut *connection).await.map_err(StoreError::Database)? {
                if row.get::<String,_>("fingerprint") != request.fingerprint { return Ok(CanonicalAcceptanceOutcome::Conflict); }
                let operation_id = Uuid::parse_str(&row.get::<String,_>("operation_id")).map_err(StoreError::InvalidUuid)?;
                let durable = operation_from_row(&sqlx::query("SELECT * FROM operations WHERE id=?").bind(operation_id.to_string()).fetch_one(&mut *connection).await.map_err(StoreError::Database)?)?;
                let metadata = sqlx::query("SELECT * FROM canonical_operation_metadata WHERE operation_id=?").bind(operation_id.to_string()).fetch_one(&mut *connection).await.map_err(StoreError::Database)?;
                let existing_canonical = CanonicalOperationRecord { id: operation_id, service: metadata.get("service"), action: metadata.get("action"), actor: metadata.get("actor"), owner_scope: metadata.get("owner_scope"), resource_type: metadata.get("resource_type"), resource_id: metadata.get("resource_id"), state: durable.state, attempt: u32::try_from(metadata.get::<i64,_>("attempt")).map_err(|_| StoreError::Corrupt("invalid operation attempt".into()))?, created_at: metadata.get("created_at"), started_at: metadata.get("started_at"), finished_at: metadata.get("finished_at"), error: metadata.get("error"), request_id: metadata.get("request_id") };
                let existing_resource = resource_from_row(&sqlx::query("SELECT * FROM resources WHERE id=?").bind(durable.resource_id.to_string()).fetch_one(&mut *connection).await.map_err(StoreError::Database)?)?;
                let mut replay = request.clone(); replay.operation_id = operation_id;
                validate_canonical_resource_acceptance(&existing_resource, &durable, &existing_canonical, &replay)?;
                return Ok(CanonicalAcceptanceOutcome::ExistingEquivalent { operation_id, resource_id: durable.resource_id });
            }
            // SQLite's BEGIN IMMEDIATE above serializes new delete admission
            // with native attachment admission. Keep the conflict check and
            // canonical-operation insert in one write transaction. Existing
            // idempotent delete replays keep their cleanup seat above.
            let persisted = resource_from_row(&sqlx::query("SELECT * FROM resources WHERE id=?").bind(operation.resource_id.to_string()).fetch_one(&mut *connection).await.map_err(StoreError::Database)?)?;
            validate_canonical_resource_acceptance(&persisted, operation, canonical, request)?;
            if operation.kind == "lifecycle:delete" && persisted.observed_state != "deleted" {
                let live_attachment: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM volume_attachments WHERE server_id=? AND status <> 'detached' LIMIT 1",
                )
                .bind(operation.resource_id.to_string())
                .fetch_optional(&mut *connection)
                .await
                .map_err(StoreError::Database)?;
                if live_attachment.is_some() {
                    return Err(StoreError::VolumeAttachmentConflict);
                }
            }
            insert_sqlite_canonical_acceptance(&mut connection, operation, canonical, request).await?;
            Ok(CanonicalAcceptanceOutcome::Created { operation_id: operation.id, resource_id: operation.resource_id })
        }.await;
        Self::commit_or_rollback(&mut connection, outcome).await
    }
}

#[async_trait]
impl NetworkPlanWorkRepository for SqliteStore {
    async fn insert_network_plan_work(
        &self,
        work: &NetworkPlanWorkRecord,
    ) -> Result<NetworkPlanWorkRecord, StoreError> {
        work.validate()?;
        let result = sqlx::query("INSERT INTO network_plan_work (command_id,operation_id,idempotency_key,target_host_id,target_agent_id,target_agent_epoch,controller_id,controller_epoch,fencing_token,deadline_unix_ms,fingerprint_sha256,snapshot,state,revision,outcome) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(&work.command_id).bind(work.operation_id.to_string()).bind(&work.idempotency_key)
            .bind(&work.target_host_id).bind(&work.target_agent_id).bind(&work.target_agent_epoch)
            .bind(&work.controller_id).bind(&work.controller_epoch).bind(i64::try_from(work.fencing_token).map_err(|_| StoreError::Corrupt("fencing token overflow".into()))?)
            .bind(i64::try_from(work.deadline_unix_ms).map_err(|_| StoreError::Corrupt("deadline overflow".into()))?)
            .bind(&work.fingerprint_sha256).bind(&work.snapshot).bind(work.state.as_str()).bind(i64::try_from(work.revision).map_err(|_| StoreError::Corrupt("revision overflow".into()))?).bind(&work.outcome)
            .execute(&self.pool).await;
        match result {
            Ok(_) => self.get_network_plan_work(&work.command_id).await,
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                let existing_id =
                    sqlx::query("SELECT command_id FROM network_plan_work WHERE idempotency_key=?")
                        .bind(&work.idempotency_key)
                        .fetch_optional(&self.pool)
                        .await
                        .map_err(StoreError::Database)?
                        .map(|r| r.get::<String, _>("command_id"));
                let old = self
                    .get_network_plan_work(existing_id.as_deref().unwrap_or(&work.command_id))
                    .await?;
                if old.same_command_identity(work) {
                    Ok(old)
                } else {
                    Err(StoreError::Corrupt(
                        "network plan work idempotency conflict".into(),
                    ))
                }
            }
            Err(e) => Err(StoreError::Database(e)),
        }
    }

    async fn insert_network_plan_work_under_lease(
        &self,
        realm_work_key: &str,
        controller_id: &str,
        controller_epoch: &str,
        fencing_token: u64,
        work: &NetworkPlanWorkRecord,
    ) -> Result<NetworkPlanWorkRecord, StoreError> {
        work.validate()?;
        let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        let result = async {
            let lease = sqlx::query("SELECT owner_controller_id, owner_controller_epoch, fencing_token, lease_until > strftime('%Y-%m-%d %H:%M:%f', 'now') AS active FROM work_leases WHERE work_key=?")
                .bind(realm_work_key).fetch_optional(&mut *connection).await.map_err(StoreError::Database)?.ok_or(StoreError::Fenced)?;
            if lease.get::<String, _>("owner_controller_id") != controller_id
                || lease.get::<String, _>("owner_controller_epoch") != controller_epoch
                || u64::try_from(lease.get::<i64, _>("fencing_token")).ok() != Some(fencing_token)
            || !lease.get::<bool, _>("active") { return Err(StoreError::Fenced); }
            if let Some(existing) = sqlx::query("SELECT operation_id,idempotency_key,target_host_id,target_agent_id,target_agent_epoch,fingerprint_sha256 FROM network_plan_work WHERE command_id=?")
                .bind(&work.command_id).fetch_optional(&mut *connection).await.map_err(StoreError::Database)? {
                let same_desired = existing.get::<String, _>("operation_id") == work.operation_id.to_string()
                    && existing.get::<String, _>("idempotency_key") == work.idempotency_key
                    && existing.get::<String, _>("target_host_id") == work.target_host_id
                    && existing.get::<String, _>("target_agent_id") == work.target_agent_id
                    && existing.get::<String, _>("target_agent_epoch") == work.target_agent_epoch
                    && existing.get::<String, _>("fingerprint_sha256") == work.fingerprint_sha256;
                if same_desired { return Ok(()); }
                return Err(StoreError::Corrupt("network plan command identity conflicts with existing desired work".into()));
            }
            if work.controller_id != controller_id || work.controller_epoch != controller_epoch {
                return Err(StoreError::Fenced);
            }
            sqlx::query("INSERT INTO network_plan_work (command_id,operation_id,idempotency_key,target_host_id,target_agent_id,target_agent_epoch,controller_id,controller_epoch,fencing_token,deadline_unix_ms,fingerprint_sha256,snapshot,state,revision,outcome) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
                .bind(&work.command_id).bind(work.operation_id.to_string()).bind(&work.idempotency_key)
                .bind(&work.target_host_id).bind(&work.target_agent_id).bind(&work.target_agent_epoch)
                .bind(&work.controller_id).bind(&work.controller_epoch)
                .bind(i64::try_from(work.fencing_token).map_err(|_| StoreError::Corrupt("fencing token overflow".into()))?)
                .bind(i64::try_from(work.deadline_unix_ms).map_err(|_| StoreError::Corrupt("deadline overflow".into()))?)
                .bind(&work.fingerprint_sha256).bind(&work.snapshot).bind(work.state.as_str())
                .bind(i64::try_from(work.revision).map_err(|_| StoreError::Corrupt("revision overflow".into()))?).bind(&work.outcome)
                .execute(&mut *connection).await.map_err(|e| match e { sqlx::Error::Database(ref db) if db.is_unique_violation() => StoreError::Corrupt("network plan work identity conflicts".into()), _ => StoreError::Database(e) })?;
            Ok(())
        }.await;
        match result {
            Ok(()) => {
                sqlx::query("COMMIT")
                    .execute(&mut *connection)
                    .await
                    .map_err(StoreError::Database)?;
                drop(connection);
                self.get_network_plan_work(&work.command_id).await
            }
            Err(error) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *connection).await;
                Err(error)
            }
        }
    }

    async fn get_network_plan_work(
        &self,
        command_id: &str,
    ) -> Result<NetworkPlanWorkRecord, StoreError> {
        let row = sqlx::query("SELECT * FROM network_plan_work WHERE command_id=?")
            .bind(command_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::OperationNotFound)?;
        let u = |name: &str| -> Result<u64, StoreError> {
            u64::try_from(row.get::<i64, _>(name))
                .map_err(|_| StoreError::Corrupt(format!("negative {name}")))
        };
        Ok(NetworkPlanWorkRecord {
            command_id: row.get("command_id"),
            operation_id: Uuid::parse_str(&row.get::<String, _>("operation_id"))
                .map_err(StoreError::InvalidUuid)?,
            idempotency_key: row.get("idempotency_key"),
            target_host_id: row.get("target_host_id"),
            target_agent_id: row.get("target_agent_id"),
            target_agent_epoch: row.get("target_agent_epoch"),
            controller_id: row.get("controller_id"),
            controller_epoch: row.get("controller_epoch"),
            fencing_token: u("fencing_token")?,
            deadline_unix_ms: u("deadline_unix_ms")?,
            fingerprint_sha256: row.get("fingerprint_sha256"),
            snapshot: row.get("snapshot"),
            state: NetworkPlanWorkState::parse(&row.get::<String, _>("state"))?,
            revision: u("revision")?,
            outcome: row.get("outcome"),
        })
    }

    async fn update_network_plan_work(
        &self,
        command_id: &str,
        expected_revision: u64,
        state: NetworkPlanWorkState,
        outcome: Option<&[u8]>,
    ) -> Result<NetworkPlanWorkRecord, StoreError> {
        let expected = i64::try_from(expected_revision)
            .map_err(|_| StoreError::Corrupt("revision overflow".into()))?;
        let current = self.get_network_plan_work(command_id).await?;
        if !current.state.can_transition_to(state) {
            return Err(StoreError::Corrupt(
                "invalid network plan work transition".into(),
            ));
        }
        let result = sqlx::query("UPDATE network_plan_work SET state=?, outcome=?, revision=revision+1, updated_at=CURRENT_TIMESTAMP WHERE command_id=? AND revision=?").bind(state.as_str()).bind(outcome).bind(command_id).bind(expected).execute(&self.pool).await.map_err(StoreError::Database)?;
        if result.rows_affected() == 0 {
            return Err(StoreError::Corrupt(
                "network plan work fencing conflict".into(),
            ));
        }
        self.get_network_plan_work(command_id).await
    }

    async fn update_network_plan_work_under_lease(
        &self,
        realm_work_key: &str,
        controller_id: &str,
        controller_epoch: &str,
        fencing_token: u64,
        command_id: &str,
        expected_revision: u64,
        state: NetworkPlanWorkState,
        outcome: Option<&[u8]>,
    ) -> Result<NetworkPlanWorkRecord, StoreError> {
        let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        let result = async {
            let lease = sqlx::query("SELECT owner_controller_id, owner_controller_epoch, fencing_token, lease_until > strftime('%Y-%m-%d %H:%M:%f', 'now') AS active FROM work_leases WHERE work_key=?")
                .bind(realm_work_key).fetch_optional(&mut *connection).await.map_err(StoreError::Database)?;
            let Some(lease) = lease else { return Err(StoreError::Fenced); };
            if lease.get::<String, _>("owner_controller_id") != controller_id
                || lease.get::<String, _>("owner_controller_epoch") != controller_epoch
                || u64::try_from(lease.get::<i64, _>("fencing_token")).ok() != Some(fencing_token)
                || !lease.get::<bool, _>("active")
            { return Err(StoreError::Fenced); }
            let row = sqlx::query("SELECT state, revision FROM network_plan_work WHERE command_id=?")
                .bind(command_id).fetch_optional(&mut *connection).await.map_err(StoreError::Database)?
                .ok_or(StoreError::OperationNotFound)?;
            let current_state = NetworkPlanWorkState::parse(&row.get::<String, _>("state"))?;
            let current_revision = u64::try_from(row.get::<i64, _>("revision")).map_err(|_| StoreError::Corrupt("negative network work revision".into()))?;
            if current_revision != expected_revision || !current_state.can_transition_to(state) {
                return Err(StoreError::Corrupt("network plan work revision/state conflict".into()));
            }
            let updated = sqlx::query("UPDATE network_plan_work SET state=?, outcome=?, revision=revision+1, updated_at=CURRENT_TIMESTAMP WHERE command_id=? AND revision=?")
                .bind(state.as_str()).bind(outcome).bind(command_id).bind(i64::try_from(expected_revision).map_err(|_| StoreError::Corrupt("revision overflow".into()))?)
                .execute(&mut *connection).await.map_err(StoreError::Database)?;
            if updated.rows_affected() != 1 { return Err(StoreError::Fenced); }
            Ok(())
        }.await;
        match result {
            Ok(()) => {
                sqlx::query("COMMIT")
                    .execute(&mut *connection)
                    .await
                    .map_err(StoreError::Database)?;
                drop(connection);
                self.get_network_plan_work(command_id).await
            }
            Err(error) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *connection).await;
                Err(error)
            }
        }
    }

    async fn supersede_network_plan_work_under_lease(
        &self,
        realm_work_key: &str,
        controller_id: &str,
        controller_epoch: &str,
        fencing_token: u64,
        old_command_id: &str,
        expected_old_revision: u64,
        successor: &NetworkPlanWorkRecord,
    ) -> Result<(NetworkPlanWorkRecord, NetworkPlanWorkRecord), StoreError> {
        successor.validate()?;
        let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        let result = async {
            let lease = sqlx::query("SELECT owner_controller_id, owner_controller_epoch, fencing_token, lease_until > strftime('%Y-%m-%d %H:%M:%f', 'now') AS active FROM work_leases WHERE work_key=?")
                .bind(realm_work_key).fetch_optional(&mut *connection).await.map_err(StoreError::Database)?;
            let Some(lease) = lease else { return Err(StoreError::Fenced); };
            if lease.get::<String, _>("owner_controller_id") != controller_id
                || lease.get::<String, _>("owner_controller_epoch") != controller_epoch
                || u64::try_from(lease.get::<i64, _>("fencing_token")).ok() != Some(fencing_token)
                || !lease.get::<bool, _>("active")
            { return Err(StoreError::Fenced); }
            if successor.controller_id != controller_id || successor.controller_epoch != controller_epoch {
                return Err(StoreError::Fenced);
            }
            let old = sqlx::query("SELECT state, revision FROM network_plan_work WHERE command_id=?")
                .bind(old_command_id).fetch_optional(&mut *connection).await.map_err(StoreError::Database)?
                .ok_or(StoreError::OperationNotFound)?;
            let old_state = NetworkPlanWorkState::parse(&old.get::<String, _>("state"))?;
            let old_revision = u64::try_from(old.get::<i64, _>("revision")).map_err(|_| StoreError::Corrupt("negative network work revision".into()))?;
            if old_revision != expected_old_revision || old_state.terminal() || !old_state.can_transition_to(NetworkPlanWorkState::Failed) {
                return Err(StoreError::Corrupt("historical work cannot be superseded from current state".into()));
            }
            let outcome = serde_json::to_vec(&serde_json::json!({
                "classification": "superseded_not_admitted",
                "successor_command_id": successor.command_id,
            })).map_err(|_| StoreError::Corrupt("supersession outcome serialization failed".into()))?;
            let inserted = sqlx::query("INSERT INTO network_plan_work (command_id,operation_id,idempotency_key,target_host_id,target_agent_id,target_agent_epoch,controller_id,controller_epoch,fencing_token,deadline_unix_ms,fingerprint_sha256,snapshot,state,revision,outcome) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
                .bind(&successor.command_id).bind(successor.operation_id.to_string()).bind(&successor.idempotency_key)
                .bind(&successor.target_host_id).bind(&successor.target_agent_id).bind(&successor.target_agent_epoch)
                .bind(&successor.controller_id).bind(&successor.controller_epoch)
                .bind(i64::try_from(successor.fencing_token).map_err(|_| StoreError::Corrupt("fencing token overflow".into()))?)
                .bind(i64::try_from(successor.deadline_unix_ms).map_err(|_| StoreError::Corrupt("deadline overflow".into()))?)
                .bind(&successor.fingerprint_sha256).bind(&successor.snapshot).bind(successor.state.as_str())
                .bind(i64::try_from(successor.revision).map_err(|_| StoreError::Corrupt("revision overflow".into()))?).bind(&successor.outcome)
                .execute(&mut *connection).await.map_err(|e| match e { sqlx::Error::Database(ref db) if db.is_unique_violation() => StoreError::Corrupt("successor network work identity conflicts".into()), _ => StoreError::Database(e) })?;
            if inserted.rows_affected() != 1 { return Err(StoreError::Fenced); }
            let updated = sqlx::query("UPDATE network_plan_work SET state='failed', outcome=?, revision=revision+1, updated_at=CURRENT_TIMESTAMP WHERE command_id=? AND revision=?")
                .bind(outcome).bind(old_command_id).bind(i64::try_from(expected_old_revision).map_err(|_| StoreError::Corrupt("revision overflow".into()))?)
                .execute(&mut *connection).await.map_err(StoreError::Database)?;
            if updated.rows_affected() != 1 { return Err(StoreError::Fenced); }
            Ok(())
        }.await;
        match result {
            Ok(()) => {
                sqlx::query("COMMIT")
                    .execute(&mut *connection)
                    .await
                    .map_err(StoreError::Database)?;
                drop(connection);
                Ok((
                    self.get_network_plan_work(old_command_id).await?,
                    self.get_network_plan_work(&successor.command_id).await?,
                ))
            }
            Err(error) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *connection).await;
                Err(error)
            }
        }
    }

    async fn list_unresolved_network_plan_work(
        &self,
    ) -> Result<Vec<NetworkPlanWorkRecord>, StoreError> {
        let rows = sqlx::query("SELECT command_id FROM network_plan_work WHERE state NOT IN ('succeeded','failed') ORDER BY created_at, command_id").fetch_all(&self.pool).await.map_err(StoreError::Database)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(
                self.get_network_plan_work(&row.get::<String, _>("command_id"))
                    .await?,
            );
        }
        Ok(out)
    }
    async fn list_network_plan_work_history(
        &self,
    ) -> Result<Vec<NetworkPlanWorkRecord>, StoreError> {
        let rows =
            sqlx::query("SELECT command_id FROM network_plan_work ORDER BY created_at, command_id")
                .fetch_all(&self.pool)
                .await
                .map_err(StoreError::Database)?;
        let mut records = Vec::with_capacity(rows.len());
        for row in rows {
            records.push(
                self.get_network_plan_work(&row.get::<String, _>("command_id"))
                    .await?,
            );
        }
        Ok(records)
    }
}

#[async_trait]
impl ResourceRepository for SqliteStore {
    async fn insert_resource(&self, resource: &ResourceRecord) -> Result<(), StoreError> {
        let result = sqlx::query(
            "INSERT INTO resources (id, kind, project_id, generation, observed_generation, desired_state, observed_state, provider_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(resource.id.to_string())
        .bind(&resource.kind)
        .bind(&resource.project_id)
        .bind(resource.generation)
        .bind(resource.observed_generation)
        .bind(&resource.desired_state)
        .bind(&resource.observed_state)
        .bind(&resource.provider_id)
        .execute(&self.pool)
        .await;
        match result {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                Err(StoreError::ResourceAlreadyExists)
            }
            Err(error) => Err(StoreError::Database(error)),
        }
    }

    async fn get_resource(&self, id: Uuid) -> Result<ResourceRecord, StoreError> {
        let row = sqlx::query("SELECT id, kind, project_id, generation, observed_generation, desired_state, observed_state, provider_id FROM resources WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::ResourceNotFound)?;
        resource_from_row(&row)
    }

    async fn list_resources(
        &self,
        project_id: &str,
        kind: &str,
    ) -> Result<Vec<ResourceRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, kind, project_id, generation, observed_generation, desired_state, observed_state, provider_id FROM resources WHERE project_id = ? AND kind = ? ORDER BY id")
            .bind(project_id)
            .bind(kind)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        rows.iter().map(resource_from_row).collect()
    }

    async fn list_resources_for_reconciliation(
        &self,
        kind: &str,
    ) -> Result<Vec<ResourceRecord>, StoreError> {
        crate::ComputeRepository::list_resources_by_kind(self, kind).await
    }

    async fn list_resources_page(
        &self,
        project_id: &str,
        kind: &str,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<ResourceRecord>, StoreError> {
        let fetch_limit = crate::port::durable::bounded_fetch_limit(limit)?;
        let rows = if let Some(after_id) = after_id {
            sqlx::query("SELECT id, kind, project_id, generation, observed_generation, desired_state, observed_state, provider_id FROM resources WHERE project_id = ? AND kind = ? AND id > ? ORDER BY id LIMIT ?").bind(project_id).bind(kind).bind(after_id).bind(fetch_limit).fetch_all(&self.pool).await
        } else {
            sqlx::query("SELECT id, kind, project_id, generation, observed_generation, desired_state, observed_state, provider_id FROM resources WHERE project_id = ? AND kind = ? ORDER BY id LIMIT ?").bind(project_id).bind(kind).bind(fetch_limit).fetch_all(&self.pool).await
        }.map_err(StoreError::Database)?;
        let mut items: Vec<_> = rows
            .iter()
            .map(resource_from_row)
            .collect::<Result<_, _>>()?;
        let has_more = items.len() > limit;
        if has_more {
            items.pop();
        }
        let continuation_key = if has_more {
            items.last().map(|r| r.id.to_string())
        } else {
            None
        };
        RepositoryPage::new(items, has_more, continuation_key, limit)
    }

    async fn update_resource(
        &self,
        id: Uuid,
        expected_generation: i64,
        desired_state: &str,
        observed_state: &str,
        observed_generation: i64,
        provider_id: Option<&str>,
    ) -> Result<ResourceRecord, StoreError> {
        let result = sqlx::query("UPDATE resources SET generation = generation + 1, desired_state = ?, observed_state = ?, observed_generation = ?, provider_id = ? WHERE id = ? AND generation = ?")
            .bind(desired_state)
            .bind(observed_state)
            .bind(observed_generation)
            .bind(provider_id)
            .bind(id.to_string())
            .bind(expected_generation)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        if result.rows_affected() == 0 {
            return match self.get_resource(id).await {
                Ok(_) => Err(StoreError::StaleGeneration),
                Err(StoreError::ResourceNotFound) => Err(StoreError::ResourceNotFound),
                Err(error) => Err(error),
            };
        }
        self.get_resource(id).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn update_resource_and_complete_operation(
        &self,
        resource_id: Uuid,
        expected_generation: i64,
        desired_state: &str,
        observed_state: &str,
        observed_generation: i64,
        provider_id: Option<&str>,
        operation_id: Uuid,
        lifecycle: &CanonicalOperationLifecycleUpdate,
    ) -> Result<ResourceRecord, StoreError> {
        validate_canonical_lifecycle_update(lifecycle)?;
        let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        let outcome: Result<(), StoreError> = async {
            let updated = sqlx::query("UPDATE resources SET generation = generation + 1, desired_state = ?, observed_state = ?, observed_generation = ?, provider_id = ? WHERE id = ? AND generation = ?")
                .bind(desired_state).bind(observed_state).bind(observed_generation)
                .bind(provider_id).bind(resource_id.to_string()).bind(expected_generation)
                .execute(&mut *connection).await.map_err(StoreError::Database)?;
            if updated.rows_affected() == 0 {
                return match sqlx::query("SELECT id FROM resources WHERE id = ?")
                    .bind(resource_id.to_string()).fetch_optional(&mut *connection).await
                    .map_err(StoreError::Database)? {
                    Some(_) => Err(StoreError::StaleGeneration),
                    None => Err(StoreError::ResourceNotFound),
                };
            }
            let operation = sqlx::query("SELECT state FROM operations WHERE id = ?")
                .bind(operation_id.to_string()).fetch_optional(&mut *connection).await
                .map_err(StoreError::Database)?.ok_or(StoreError::OperationNotFound)?;
            let state: String = operation.try_get("state").map_err(StoreError::Database)?;
            if state == OperationState::Succeeded.as_str() || state == OperationState::Failed.as_str() {
                return Err(StoreError::Corrupt("operation already terminal".into()));
            }
            sqlx::query("UPDATE operations SET state = ? WHERE id = ?")
                .bind(lifecycle.state.as_str()).bind(operation_id.to_string())
                .execute(&mut *connection).await.map_err(StoreError::Database)?;
            sqlx::query("UPDATE canonical_operation_metadata SET attempt = ?, started_at = ?, finished_at = ?, error = ? WHERE operation_id = ?")
                .bind(lifecycle.attempt as i64).bind(&lifecycle.started_at).bind(&lifecycle.finished_at)
                .bind(&lifecycle.public_error).bind(operation_id.to_string())
                .execute(&mut *connection).await.map_err(StoreError::Database)?;
            Ok(())
        }.await;
        SqliteStore::commit_or_rollback(&mut connection, outcome).await?;
        drop(connection);
        self.get_resource(resource_id).await
    }

    async fn terminalize_lifecycle(
        &self,
        terminalization: &LifecycleTerminalization<'_>,
    ) -> Result<(OperationRecord, ResourceRecord), StoreError> {
        terminalization.validate()?;
        let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        let outcome: Result<(), StoreError> = async {
            let row = sqlx::query(
                "SELECT id, resource_id, kind, state, provider_operation_id, error_category, error_message FROM operations WHERE id = ?",
            )
            .bind(terminalization.operation_id.to_string())
            .fetch_optional(&mut *connection)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::OperationNotFound)?;
            let current = operation_from_row(&row)?;
            if current.resource_id != terminalization.resource_id {
                return Err(StoreError::Corrupt(
                    "lifecycle operation resource identity does not match terminalization"
                        .to_owned(),
                ));
            }
            if matches!(
                current.state,
                OperationState::Succeeded | OperationState::Failed
            ) {
                // Equivalent replay: the first terminalization committed the
                // resource projection in this same transaction, so
                // re-applying it could only double-bump the generation or
                // clobber a newer legitimate write. Fill in durable evidence
                // the first write lacked (mirroring `update_operation`'s
                // terminal replay arm) and leave the resource row untouched.
                if current
                    .provider_operation_id
                    .as_deref()
                    .is_some_and(|existing| {
                        terminalization
                            .provider_operation_id
                            .is_some_and(|incoming| incoming != existing)
                    })
                {
                    return Err(StoreError::Corrupt(
                        "terminal operation provider identity conflicts with durable state"
                            .to_owned(),
                    ));
                }
                if current.state != terminalization.terminal_state {
                    return Err(StoreError::Corrupt(
                        "terminal operation state cannot conflict with durable state".to_owned(),
                    ));
                }
                sqlx::query("UPDATE operations SET provider_operation_id = COALESCE(?, provider_operation_id), error_category = COALESCE(?, error_category), error_message = COALESCE(?, error_message) WHERE id = ?")
                    .bind(terminalization.provider_operation_id)
                    .bind(terminalization.error_category)
                    .bind(terminalization.error_message)
                    .bind(terminalization.operation_id.to_string())
                    .execute(&mut *connection)
                    .await
                    .map_err(StoreError::Database)?;
                return Ok(());
            }
            sqlx::query("UPDATE operations SET state = ?, provider_operation_id = ?, error_category = ?, error_message = ? WHERE id = ?")
                .bind(terminalization.terminal_state.as_str())
                .bind(terminalization.provider_operation_id)
                .bind(terminalization.error_category)
                .bind(terminalization.error_message)
                .bind(terminalization.operation_id.to_string())
                .execute(&mut *connection)
                .await
                .map_err(StoreError::Database)?;
            let now = Utc::now().to_rfc3339();
            sqlx::query("UPDATE canonical_operation_metadata SET started_at=COALESCE(started_at, ?), finished_at=?, error=? WHERE operation_id=?")
                .bind(Some(now.clone()))
                .bind(Some(now))
                .bind(terminalization.error_category)
                .bind(terminalization.operation_id.to_string())
                .execute(&mut *connection)
                .await
                .map_err(StoreError::Database)?;
            // The terminal resource projection is fenced on the caller's
            // expected generation: a stale writer rolls the whole
            // terminalization back, so no half-committed pair can exist
            // (issue #1041).
            let updated = sqlx::query("UPDATE resources SET generation = generation + 1, desired_state = ?, observed_state = ?, observed_generation = ?, provider_id = ? WHERE id = ? AND generation = ?")
                .bind(terminalization.desired_state)
                .bind(terminalization.observed_state)
                .bind(terminalization.observed_generation)
                .bind(terminalization.provider_id)
                .bind(terminalization.resource_id.to_string())
                .bind(terminalization.expected_generation)
                .execute(&mut *connection)
                .await
                .map_err(StoreError::Database)?;
            if updated.rows_affected() == 0 {
                return match sqlx::query("SELECT id FROM resources WHERE id = ?")
                    .bind(terminalization.resource_id.to_string())
                    .fetch_optional(&mut *connection)
                    .await
                    .map_err(StoreError::Database)?
                {
                    Some(_) => Err(StoreError::StaleGeneration),
                    None => Err(StoreError::ResourceNotFound),
                };
            }
            Ok(())
        }
        .await;
        SqliteStore::commit_or_rollback(&mut connection, outcome).await?;
        drop(connection);
        Ok((
            self.get_operation(terminalization.operation_id).await?,
            self.get_resource(terminalization.resource_id).await?,
        ))
    }

    async fn update_resource_from_observation(
        &self,
        id: Uuid,
        update: &ObservationUpdate<'_>,
    ) -> Result<ResourceRecord, StoreError> {
        // A deferred read-then-write transaction in WAL mode can fail
        // immediately with SQLITE_BUSY when a concurrent connection holds the
        // write lock: SQLite declines to invoke the busy handler when waiting
        // would deadlock a lock promotion (proven by run local-1785957445,
        // issue #487, where the observation update failed 6ms after start and
        // the resource stayed `requested` forever). BEGIN IMMEDIATE acquires
        // the write lock up front so the configured busy_timeout is honoured,
        // and the bounded retry below absorbs any residual busy window. The
        // update is transactional and idempotent (generation check plus
        // watermark dedup), so retrying a failed attempt is safe.
        let mut backoff = Duration::from_millis(10);
        for attempt in 0..SQLITE_BUSY_MAX_ATTEMPTS {
            match self.apply_observation_update(id, update).await {
                Err(StoreError::Database(error))
                    if is_sqlite_busy(&error) && attempt + 1 < SQLITE_BUSY_MAX_ATTEMPTS =>
                {
                    tokio::time::sleep(backoff).await;
                    backoff *= 2;
                }
                outcome => return outcome,
            }
        }
        unreachable!("the loop returns on the final attempt")
    }

    async fn insert_resource_and_operation(
        &self,
        resource: &ResourceRecord,
        operation: &OperationRecord,
        expected_placement_allocation_id: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut transaction = self.pool.begin().await.map_err(StoreError::Database)?;
        let insert_resource = sqlx::query("INSERT INTO resources (id, kind, project_id, generation, observed_generation, desired_state, observed_state, provider_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(resource.id.to_string())
            .bind(&resource.kind)
            .bind(&resource.project_id)
            .bind(resource.generation)
            .bind(resource.observed_generation)
            .bind(&resource.desired_state)
            .bind(&resource.observed_state)
            .bind(&resource.provider_id)
            .execute(&mut *transaction)
            .await;
        match insert_resource {
            Ok(_) => {}
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                return Err(StoreError::ResourceAlreadyExists);
            }
            Err(error) => return Err(StoreError::Database(error)),
        }
        // ASR-018: the consumer intent must not outlive its placement
        // allocation. The resource insert succeeded (or already existed), so
        // the durable create intent is only committed when the allocation it
        // references is still present. A startup orphan reconciliation may
        // have deleted it while this create was between allocation commit and
        // intent persistence; that create must fail closed instead of
        // persisting a consumer without capacity accounting.
        if let Some(allocation_id) = expected_placement_allocation_id {
            let allocation_exists: Option<String> =
                sqlx::query_scalar("SELECT id FROM placement_allocations WHERE id = ?")
                    .bind(allocation_id)
                    .fetch_optional(&mut *transaction)
                    .await
                    .map_err(StoreError::Database)?;
            if allocation_exists.is_none() {
                return Err(StoreError::PlacementAllocationNotFound);
            }
        }
        sqlx::query("INSERT INTO operations (id, resource_id, state, provider_operation_id, error_category, error_message) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(operation.id.to_string())
            .bind(operation.resource_id.to_string())
            .bind(operation.state.as_str())
            .bind(&operation.provider_operation_id)
            .bind(&operation.error_category)
            .bind(&operation.error_message)
            .execute(&mut *transaction)
            .await
            .map_err(StoreError::Database)?;
        transaction.commit().await.map_err(StoreError::Database)
    }

    async fn revive_resource_and_operation(
        &self,
        id: Uuid,
        expected_generation: i64,
        desired_state: &str,
        observed_state: &str,
        observed_generation: i64,
        provider_id: Option<&str>,
        operation: &OperationRecord,
        expected_placement_allocation_id: Option<&str>,
    ) -> Result<ResourceRecord, StoreError> {
        let mut transaction = self.pool.begin().await.map_err(StoreError::Database)?;
        let update = sqlx::query("UPDATE resources SET generation = generation + 1, desired_state = ?, observed_state = ?, observed_generation = ?, provider_id = ? WHERE id = ? AND generation = ?")
            .bind(desired_state)
            .bind(observed_state)
            .bind(observed_generation)
            .bind(provider_id)
            .bind(id.to_string())
            .bind(expected_generation)
            .execute(&mut *transaction)
            .await
            .map_err(StoreError::Database)?;
        if update.rows_affected() == 0 {
            // The generation fence must be evaluated on the SAME transaction
            // connection: the write lock is still held here, and a deferred
            // read on a second connection would hit SQLITE_BUSY instead of
            // classifying the fence miss.
            let exists: Option<String> =
                sqlx::query_scalar("SELECT id FROM resources WHERE id = ?")
                    .bind(id.to_string())
                    .fetch_optional(&mut *transaction)
                    .await
                    .map_err(StoreError::Database)?;
            return if exists.is_some() {
                Err(StoreError::StaleGeneration)
            } else {
                Err(StoreError::ResourceNotFound)
            };
        }
        // ASR-018: the revived consumer intent must not outlive its placement
        // allocation (identical to the `insert_resource_and_operation` fence).
        if let Some(allocation_id) = expected_placement_allocation_id {
            let allocation_exists: Option<String> =
                sqlx::query_scalar("SELECT id FROM placement_allocations WHERE id = ?")
                    .bind(allocation_id)
                    .fetch_optional(&mut *transaction)
                    .await
                    .map_err(StoreError::Database)?;
            if allocation_exists.is_none() {
                return Err(StoreError::PlacementAllocationNotFound);
            }
        }
        let insert = sqlx::query("INSERT INTO operations (id, resource_id, state, provider_operation_id, error_category, error_message) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(operation.id.to_string())
            .bind(operation.resource_id.to_string())
            .bind(operation.state.as_str())
            .bind(&operation.provider_operation_id)
            .bind(&operation.error_category)
            .bind(&operation.error_message)
            .execute(&mut *transaction)
            .await;
        match insert {
            Ok(_) => {}
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                return Err(StoreError::ResourceAlreadyExists);
            }
            Err(error) => return Err(StoreError::Database(error)),
        }
        transaction.commit().await.map_err(StoreError::Database)?;
        self.get_resource(id).await
    }
}

#[async_trait]
impl OperationRepository for SqliteStore {
    async fn insert_operation(&self, operation: &OperationRecord) -> Result<(), StoreError> {
        if operation.kind == "lifecycle:delete" {
            let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
            sqlx::query("BEGIN IMMEDIATE")
                .execute(&mut *connection)
                .await
                .map_err(StoreError::Database)?;
            let outcome = async {
                let resource_state: String = sqlx::query_scalar(
                    "SELECT observed_state FROM resources WHERE id=?",
                )
                .bind(operation.resource_id.to_string())
                .fetch_optional(&mut *connection)
                .await
                .map_err(StoreError::Database)?
                .ok_or(StoreError::ResourceNotFound)?;
                if resource_state == "deleted" {
                    return Err(StoreError::VolumeAttachmentConflict);
                }
                let live_attachment: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM volume_attachments WHERE server_id=? AND status <> 'detached' LIMIT 1",
                )
                .bind(operation.resource_id.to_string())
                .fetch_optional(&mut *connection)
                .await
                .map_err(StoreError::Database)?;
                if live_attachment.is_some() {
                    return Err(StoreError::VolumeAttachmentConflict);
                }
                sqlx::query("INSERT INTO operations (id, resource_id, kind, state, provider_operation_id, error_category, error_message) VALUES (?, ?, ?, ?, ?, ?, ?)")
                    .bind(operation.id.to_string())
                    .bind(operation.resource_id.to_string())
                    .bind(&operation.kind)
                    .bind(operation.state.as_str())
                    .bind(&operation.provider_operation_id)
                    .bind(&operation.error_category)
                    .bind(&operation.error_message)
                    .execute(&mut *connection)
                    .await
                    .map_err(|error| match error {
                        sqlx::Error::Database(ref database) if database.is_unique_violation() => StoreError::ResourceAlreadyExists,
                        other => StoreError::Database(other),
                    })?;
                Ok(())
            }
            .await;
            return Self::commit_or_rollback(&mut connection, outcome).await;
        }
        let result = sqlx::query("INSERT INTO operations (id, resource_id, kind, state, provider_operation_id, error_category, error_message) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(operation.id.to_string())
            .bind(operation.resource_id.to_string())
            .bind(&operation.kind)
            .bind(operation.state.as_str())
            .bind(&operation.provider_operation_id)
            .bind(&operation.error_category)
            .bind(&operation.error_message)
            .execute(&self.pool)
            .await;
        match result {
            Ok(_) => Ok(()),
            // A duplicate operation identity is the "already exists" contract
            // the lifecycle entry points match on (begin_lifecycle etc.); the
            // raw constraint error would otherwise surface as a 500 on every
            // idempotent lifecycle retry.
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                Err(StoreError::ResourceAlreadyExists)
            }
            Err(error) => Err(StoreError::Database(error)),
        }
    }

    async fn get_operation(&self, id: Uuid) -> Result<OperationRecord, StoreError> {
        let row = sqlx::query("SELECT id, resource_id, kind, state, provider_operation_id, error_category, error_message FROM operations WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::OperationNotFound)?;
        operation_from_row(&row)
    }

    async fn get_canonical_operation(
        &self,
        id: Uuid,
    ) -> Result<CanonicalOperationRecord, StoreError> {
        let row = sqlx::query("SELECT * FROM canonical_operation_metadata WHERE operation_id=?")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::OperationNotFound)?;
        let operation = self.get_operation(id).await?;
        let canonical = CanonicalOperationRecord {
            id,
            service: row.get("service"),
            action: row.get("action"),
            actor: row.get("actor"),
            owner_scope: row.get("owner_scope"),
            resource_type: row.get("resource_type"),
            resource_id: row.get("resource_id"),
            state: self.get_operation(id).await?.state,
            attempt: u32::try_from(row.get::<i64, _>("attempt"))
                .map_err(|_| StoreError::Corrupt("invalid operation attempt".into()))?,
            created_at: row.get("created_at"),
            started_at: row.get("started_at"),
            finished_at: row.get("finished_at"),
            error: row.get("error"),
            request_id: row.get("request_id"),
        };
        match canonical.resource_type.as_str() {
            "network:network" => {
                let owner = sqlx::query_scalar::<_, String>(
                    "SELECT project_id FROM canonical_networks WHERE id = ?",
                )
                .bind(operation.resource_id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(StoreError::Database)?;
                if let Some(owner) = owner {
                    if owner != canonical.owner_scope {
                        return Err(StoreError::Corrupt(
                            "canonical network operation owner differs from network owner".into(),
                        ));
                    }
                } else if sqlx::query_scalar::<_, String>(
                    "SELECT project_id FROM canonical_address_realms WHERE id = ?",
                )
                .bind(operation.resource_id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(StoreError::Database)?
                .is_some()
                {
                    return Err(StoreError::Corrupt(
                        "canonical network operation references an address realm".into(),
                    ));
                }
            }
            "network:address_realm" => {
                let owner = sqlx::query_scalar::<_, String>(
                    "SELECT project_id FROM canonical_address_realms WHERE id = ?",
                )
                .bind(operation.resource_id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(StoreError::Database)?;
                if let Some(owner) = owner {
                    if owner != canonical.owner_scope {
                        return Err(StoreError::Corrupt(
                            "canonical address realm operation owner differs from realm owner"
                                .into(),
                        ));
                    }
                } else if sqlx::query_scalar::<_, String>(
                    "SELECT project_id FROM canonical_networks WHERE id = ?",
                )
                .bind(operation.resource_id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(StoreError::Database)?
                .is_some()
                {
                    return Err(StoreError::Corrupt(
                        "canonical address realm operation references a network".into(),
                    ));
                }
            }
            _ => {}
        }
        match self.get_resource(operation.resource_id).await {
            Ok(resource) => validate_canonical_operation_read(&operation, &canonical, &resource)?,
            Err(StoreError::ResourceNotFound) => {
                validate_canonical_scoped_operation_read(&operation, &canonical)?;
            }
            Err(error) => return Err(error),
        }
        Ok(canonical)
    }

    async fn get_idempotency_reservation(
        &self,
        owner_scope: &str,
        action: &str,
        key: &str,
    ) -> Result<Option<StoredIdempotencyReservation>, StoreError> {
        let row = sqlx::query(
            "SELECT fingerprint, operation_id FROM idempotency_reservations WHERE owner_scope = ? AND action = ? AND idempotency_key = ?",
        )
        .bind(owner_scope)
        .bind(action)
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        row.map(|row| {
            let fingerprint: String = row.try_get("fingerprint").map_err(StoreError::Database)?;
            let operation_id = Uuid::parse_str(
                row.try_get::<String, _>("operation_id")
                    .map_err(StoreError::Database)?
                    .as_str(),
            )
            .map_err(StoreError::InvalidUuid)?;
            Ok(StoredIdempotencyReservation {
                fingerprint,
                operation_id,
            })
        })
        .transpose()
    }

    async fn reserve_idempotent_operation(
        &self,
        request: &IdempotencyReservationRequest,
    ) -> Result<IdempotencyReservation, StoreError> {
        let result = sqlx::query("INSERT INTO idempotency_reservations (owner_scope, action, idempotency_key, fingerprint, operation_id) VALUES (?, ?, ?, ?, ?)").bind(&request.owner_scope).bind(&request.action).bind(&request.key).bind(&request.fingerprint).bind(request.operation_id.to_string()).execute(&self.pool).await;
        match result {
            Ok(_) => Ok(IdempotencyReservation::Created(request.operation_id)),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                let row = sqlx::query("SELECT fingerprint, operation_id FROM idempotency_reservations WHERE owner_scope = ? AND action = ? AND idempotency_key = ?").bind(&request.owner_scope).bind(&request.action).bind(&request.key).fetch_optional(&self.pool).await.map_err(StoreError::Database)?.ok_or(StoreError::IdempotencyConflict)?;
                let fingerprint: String =
                    row.try_get("fingerprint").map_err(StoreError::Database)?;
                let id: String = row.try_get("operation_id").map_err(StoreError::Database)?;
                if fingerprint != request.fingerprint {
                    return Ok(IdempotencyReservation::Conflict);
                }
                Ok(IdempotencyReservation::ExistingEquivalent(
                    Uuid::parse_str(&id).map_err(StoreError::InvalidUuid)?,
                ))
            }
            Err(error) => Err(StoreError::Database(error)),
        }
    }

    async fn list_canonical_operations_page(
        &self,
        owner_scope: &str,
        after_id: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<CanonicalOperationRecord>, StoreError> {
        let limit = i64::from(limit);
        let rows = if let Some(after_id) = after_id {
            sqlx::query("SELECT m.*, o.state FROM canonical_operation_metadata m JOIN operations o ON o.id=m.operation_id WHERE m.owner_scope=? AND m.operation_id>? ORDER BY m.operation_id LIMIT ?")
                .bind(owner_scope).bind(after_id.to_string()).bind(limit).fetch_all(&self.pool).await
        } else {
            sqlx::query("SELECT m.*, o.state FROM canonical_operation_metadata m JOIN operations o ON o.id=m.operation_id WHERE m.owner_scope=? ORDER BY m.operation_id LIMIT ?")
                .bind(owner_scope).bind(limit).fetch_all(&self.pool).await
        }.map_err(StoreError::Database)?;
        rows.into_iter()
            .map(|row| {
                Ok(CanonicalOperationRecord {
                    id: Uuid::parse_str(&row.get::<String, _>("operation_id"))
                        .map_err(StoreError::InvalidUuid)?,
                    service: row.get("service"),
                    action: row.get("action"),
                    actor: row.get("actor"),
                    owner_scope: row.get("owner_scope"),
                    resource_type: row.get("resource_type"),
                    resource_id: row.get("resource_id"),
                    state: OperationState::parse(&row.get::<String, _>("state"))?,
                    attempt: u32::try_from(row.get::<i64, _>("attempt"))
                        .map_err(|_| StoreError::Corrupt("invalid operation attempt".into()))?,
                    created_at: row.get("created_at"),
                    started_at: row.get("started_at"),
                    finished_at: row.get("finished_at"),
                    error: row.get("error"),
                    request_id: row.get("request_id"),
                })
            })
            .collect()
    }

    async fn create_or_replay_idempotent_operation(
        &self,
        operation: &OperationRecord,
        request: &IdempotencyReservationRequest,
    ) -> Result<IdempotencyReservation, StoreError> {
        SqliteStore::create_or_replay_idempotent_operation(self, operation, request).await
    }

    async fn create_or_replay_canonical_idempotent_operation(
        &self,
        operation: &OperationRecord,
        canonical: &CanonicalOperationRecord,
        request: &IdempotencyReservationRequest,
    ) -> Result<IdempotencyReservation, StoreError> {
        SqliteStore::create_or_replay_canonical_idempotent_operation(
            self, operation, canonical, request,
        )
        .await
    }

    async fn create_or_replay_canonical_scoped_operation(
        &self,
        operation: &OperationRecord,
        canonical: &CanonicalOperationRecord,
        request: &IdempotencyReservationRequest,
    ) -> Result<IdempotencyReservation, StoreError> {
        if operation.id != request.operation_id {
            return Err(StoreError::Corrupt(
                "operation and idempotency identities differ".into(),
            ));
        }
        validate_canonical_idempotent_operation_identity(operation, canonical, request)?;
        let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        let result: Result<IdempotencyReservation, StoreError> = async {
            if let Some(row) = sqlx::query("SELECT fingerprint, operation_id FROM idempotency_reservations WHERE owner_scope=? AND action=? AND idempotency_key=?")
                .bind(&request.owner_scope).bind(&request.action).bind(&request.key)
                .fetch_optional(&mut *connection).await.map_err(StoreError::Database)?
            {
                let fingerprint: String = row.try_get("fingerprint").map_err(StoreError::Database)?;
                let existing = Uuid::parse_str(&row.try_get::<String, _>("operation_id").map_err(StoreError::Database)?)
                    .map_err(StoreError::InvalidUuid)?;
                if fingerprint != request.fingerprint {
                    return Ok(IdempotencyReservation::Conflict);
                }
                let op = sqlx::query("SELECT resource_id FROM operations WHERE id=?")
                    .bind(existing.to_string()).fetch_one(&mut *connection).await.map_err(StoreError::Database)?;
                let metadata = sqlx::query("SELECT owner_scope, action, resource_id FROM canonical_operation_metadata WHERE operation_id=?")
                    .bind(existing.to_string()).fetch_one(&mut *connection).await.map_err(StoreError::Database)?;
                if op.get::<String, _>("resource_id") != operation.resource_id.to_string()
                    || metadata.get::<String, _>("owner_scope") != request.owner_scope
                    || metadata.get::<String, _>("action") != request.action
                    || metadata.get::<Option<String>, _>("resource_id") != Some(operation.resource_id.to_string())
                {
                    return Err(StoreError::Corrupt("canonical scoped operation replay identity differs".into()));
                }
                return Ok(IdempotencyReservation::ExistingEquivalent(existing));
            }
            let owner_scope: Option<String> = match canonical.resource_type.as_str() {
                "network:network" => sqlx::query_scalar("SELECT project_id FROM canonical_networks WHERE id=?")
                    .bind(operation.resource_id.to_string()).fetch_optional(&mut *connection).await
                    .map_err(StoreError::Database)?,
                "network:address_realm" => sqlx::query_scalar("SELECT project_id FROM canonical_address_realms WHERE id=?")
                    .bind(operation.resource_id.to_string()).fetch_optional(&mut *connection).await
                    .map_err(StoreError::Database)?,
                _ => return Err(StoreError::Corrupt("unsupported canonical scoped resource type".into())),
            };
            if owner_scope.as_deref() != Some(canonical.owner_scope.as_str()) {
                return Err(StoreError::ResourceNotFound);
            }
            insert_sqlite_canonical_acceptance(&mut connection, operation, canonical, request).await?;
            Ok(IdempotencyReservation::Created(operation.id))
        }.await;
        Self::commit_or_rollback(&mut connection, result).await
    }

    async fn create_or_replay_canonical_resource_operation(
        &self,
        resource: &ResourceRecord,
        operation: &OperationRecord,
        canonical: &CanonicalOperationRecord,
        request: &IdempotencyReservationRequest,
        expected_placement_allocation_id: Option<&str>,
    ) -> Result<CanonicalAcceptanceOutcome, StoreError> {
        SqliteStore::create_or_replay_canonical_resource_operation(
            self,
            resource,
            operation,
            canonical,
            request,
            expected_placement_allocation_id,
        )
        .await
    }

    async fn create_or_replay_canonical_lifecycle_operation(
        &self,
        operation: &OperationRecord,
        canonical: &CanonicalOperationRecord,
        request: &IdempotencyReservationRequest,
    ) -> Result<CanonicalAcceptanceOutcome, StoreError> {
        SqliteStore::create_or_replay_canonical_lifecycle_operation(
            self, operation, canonical, request,
        )
        .await
    }

    async fn list_non_terminal_operations(&self) -> Result<Vec<OperationRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, resource_id, kind, state, provider_operation_id, error_category, error_message FROM operations WHERE state NOT IN ('succeeded', 'failed') ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        rows.iter().map(operation_from_row).collect()
    }

    async fn list_non_terminal_lifecycle_operations(
        &self,
    ) -> Result<Vec<OperationRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, resource_id, kind, state, provider_operation_id, error_category, error_message FROM operations WHERE kind LIKE 'lifecycle:%' AND state NOT IN ('succeeded', 'failed') ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        rows.iter().map(operation_from_row).collect()
    }

    async fn update_operation(
        &self,
        id: Uuid,
        state: OperationState,
        provider_operation_id: Option<&str>,
        error_category: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<OperationRecord, StoreError> {
        let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        let outcome: Result<(), StoreError> = async {
            let row = sqlx::query(
                "SELECT id, resource_id, kind, state, provider_operation_id, error_category, error_message FROM operations WHERE id = ?",
            )
            .bind(id.to_string())
            .fetch_optional(&mut *connection)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::OperationNotFound)?;
            let current = operation_from_row(&row)?;
            if matches!(
                current.state,
                OperationState::Succeeded | OperationState::Failed
            ) {
                if current
                    .provider_operation_id
                    .as_deref()
                    .is_some_and(|existing| {
                        provider_operation_id.is_some_and(|incoming| incoming != existing)
                    })
                {
                    return Err(StoreError::Corrupt(
                        "terminal operation provider identity conflicts with durable state"
                            .to_owned(),
                    ));
                }
                if current.state != state {
                    if matches!(state, OperationState::Succeeded | OperationState::Failed) {
                        return Err(StoreError::Corrupt(
                            "terminal operation state cannot conflict with durable state"
                                .to_owned(),
                        ));
                    }
                    // A stale non-terminal projection may arrive after the
                    // terminal writer. Preserve the terminal truth and let
                    // the caller continue idempotently.
                    return Ok(());
                }

                // An equivalent terminal projection may fill in durable
                // evidence that was absent from the first terminal write,
                // but it can never replace an existing provider identity.
                sqlx::query("UPDATE operations SET provider_operation_id = COALESCE(?, provider_operation_id), error_category = COALESCE(?, error_category), error_message = COALESCE(?, error_message) WHERE id = ?")
                    .bind(provider_operation_id)
                    .bind(error_category)
                    .bind(error_message)
                    .bind(id.to_string())
                    .execute(&mut *connection)
                    .await
                    .map_err(StoreError::Database)?;
                return Ok(());
            }
            sqlx::query("UPDATE operations SET state = ?, provider_operation_id = ?, error_category = ?, error_message = ? WHERE id = ?")
                .bind(state.as_str())
                // `None` intentionally clears a stale provider-operation
                // identity when retry recovery mints a new attempt. A
                // non-None value was checked above for identity consistency.
                .bind(provider_operation_id)
                .bind(error_category)
                .bind(error_message)
                .bind(id.to_string())
                .execute(&mut *connection)
                .await
                .map_err(StoreError::Database)?;
            let now = Utc::now().to_rfc3339();
            let started_at = (!matches!(state, OperationState::Pending)).then_some(now.clone());
            let finished_at = matches!(state, OperationState::Succeeded | OperationState::Failed).then_some(now);
            sqlx::query("UPDATE canonical_operation_metadata SET started_at=COALESCE(started_at, ?), finished_at=?, error=? WHERE operation_id=?")
                .bind(started_at).bind(finished_at).bind(error_category).bind(id.to_string())
                .execute(&mut *connection).await.map_err(StoreError::Database)?;
            Ok(())
        }
        .await;
        SqliteStore::commit_or_rollback(&mut connection, outcome).await?;
        drop(connection);
        self.get_operation(id).await
    }

    async fn update_canonical_operation_lifecycle(
        &self,
        id: Uuid,
        update: &CanonicalOperationLifecycleUpdate,
    ) -> Result<CanonicalOperationRecord, StoreError> {
        validate_canonical_lifecycle_update(update)?;
        let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *connection)
            .await
            .map_err(StoreError::Database)?;
        let result: Result<(), StoreError> = async {
            let operation = sqlx::query("SELECT state FROM operations WHERE id = ?")
                .bind(id.to_string()).fetch_optional(&mut *connection).await.map_err(StoreError::Database)?
                .ok_or(StoreError::OperationNotFound)?;
            let canonical = sqlx::query("SELECT operation_id FROM canonical_operation_metadata WHERE operation_id = ?")
                .bind(id.to_string()).fetch_optional(&mut *connection).await.map_err(StoreError::Database)?
                .ok_or_else(|| StoreError::Corrupt("canonical lifecycle metadata is missing".into()))?;
            let _ = canonical;
            let current_state: String = operation.try_get("state").map_err(StoreError::Database)?;
            if current_state == OperationState::Succeeded.as_str() && update.state != OperationState::Succeeded
                || current_state == OperationState::Failed.as_str() && update.state != OperationState::Failed {
                return Err(StoreError::Corrupt("terminal operation state cannot regress".into()));
            }
            sqlx::query("UPDATE operations SET state = ? WHERE id = ?")
                .bind(update.state.as_str()).bind(id.to_string()).execute(&mut *connection).await.map_err(StoreError::Database)?;
            sqlx::query("UPDATE canonical_operation_metadata SET attempt = ?, started_at = ?, finished_at = ?, error = ? WHERE operation_id = ?")
                .bind(update.attempt as i64).bind(&update.started_at).bind(&update.finished_at).bind(&update.public_error).bind(id.to_string())
                .execute(&mut *connection).await.map_err(StoreError::Database)?;
            Ok(())
        }.await;
        SqliteStore::commit_or_rollback(&mut connection, result).await?;
        drop(connection);
        self.get_canonical_operation(id).await
    }

    async fn increment_operation_retry(&self, operation_id: Uuid) -> Result<u8, StoreError> {
        let mut transaction = self.pool.begin().await.map_err(StoreError::Database)?;
        let current: Option<i64> =
            sqlx::query_scalar("SELECT attempts FROM operation_retry_state WHERE operation_id = ?")
                .bind(operation_id.to_string())
                .fetch_optional(&mut *transaction)
                .await
                .map_err(StoreError::Database)?;
        let attempts = current.unwrap_or(0).saturating_add(1);
        if current.is_some() {
            sqlx::query("UPDATE operation_retry_state SET attempts = ?, updated_at = CURRENT_TIMESTAMP WHERE operation_id = ?")
                .bind(attempts)
                .bind(operation_id.to_string())
                .execute(&mut *transaction)
                .await
                .map_err(StoreError::Database)?;
        } else {
            sqlx::query("INSERT INTO operation_retry_state (operation_id, attempts) VALUES (?, ?)")
                .bind(operation_id.to_string())
                .bind(attempts)
                .execute(&mut *transaction)
                .await
                .map_err(StoreError::Database)?;
        }
        // Synchronise canonical operation attempt when canonical metadata
        // exists; a no-op for legacy operations without metadata.
        sqlx::query("UPDATE canonical_operation_metadata SET attempt = ? WHERE operation_id = ?")
            .bind(attempts)
            .bind(operation_id.to_string())
            .execute(&mut *transaction)
            .await
            .map_err(StoreError::Database)?;

        transaction.commit().await.map_err(StoreError::Database)?;
        u8::try_from(attempts)
            .map_err(|_| StoreError::Corrupt("operation retry count exceeds limit".to_owned()))
    }
}

#[async_trait]
impl StoreControlRepository for SqliteStore {
    async fn close_for_controller_drain(&self) -> Result<(), StoreError> {
        // Synchronize with connection returns that are still in flight. A
        // returned connection's slot permit is only released after it is
        // pushed to the idle queue (sqlx 0.8.6 `PoolInner::release`), so
        // holding every live slot proves no `return_to_pool` task can
        // interleave with `Pool::close` and push a connection into an
        // already-closed pool, which would leak the connection and its
        // worker (sqlx 0.8.x checks `is_closed` only once, before the
        // yielding `after_release`/ping steps). This mirrors the
        // acquire-all-permits ordering of the sqlx 0.9 `close()` rewrite.
        let live_connections = self.pool.size();
        let mut held = Vec::with_capacity(live_connections as usize);
        for _ in 0..live_connections {
            held.push(self.pool.acquire().await.map_err(StoreError::Database)?);
        }
        // Marking the pool closed is eager (it runs when the close future is
        // created, before any await), so create it first and drop the held
        // connections right after: every subsequently dropped connection
        // takes the close path instead of the idle-queue push, and close()
        // joins those returns. Dropping before marking closed would reopen
        // the push-into-closed-pool race described above; awaiting close
        // while still holding would deadlock on our own permits.
        let close = self.pool.close();
        drop(held);
        // SQLx 0.8.x closes each SQLite connection by sending Shutdown through
        // the connection worker queue and awaiting its acknowledgement, which
        // also rolls back any transaction abandoned by a cancelled writer.
        close.await;
        // `size()` is the authoritative live-connection count and can only
        // decrease now; join it explicitly as defense in depth against sqlx
        // 0.8.x pool-close accounting defects (idle connections closed by
        // `Pool::close` release their semaphore permit twice, so close can
        // return with connections still closing).
        while self.pool.size() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        Ok(())
    }

    async fn readiness_check(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(StoreError::Database)
    }
}

#[async_trait]
impl ProviderReferenceRepository for SqliteStore {
    async fn attach_provider_reference(
        &self,
        reference: &ProviderReference,
    ) -> Result<(), StoreError> {
        let result = sqlx::query("INSERT INTO provider_refs (resource_id, provider_name, provider_resource_id) VALUES (?, ?, ?)")
            .bind(reference.resource_id.to_string())
            .bind(&reference.provider_name)
            .bind(&reference.provider_resource_id)
            .execute(&self.pool)
            .await;
        match result {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                Err(StoreError::ProviderReferenceAlreadyExists)
            }
            Err(error) => Err(StoreError::Database(error)),
        }
    }

    async fn get_provider_reference(
        &self,
        resource_id: Uuid,
        provider_name: &str,
    ) -> Result<ProviderReference, StoreError> {
        let row = sqlx::query("SELECT resource_id, provider_name, provider_resource_id FROM provider_refs WHERE resource_id = ? AND provider_name = ?")
            .bind(resource_id.to_string())
            .bind(provider_name)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::ProviderReferenceNotFound)?;
        Ok(ProviderReference {
            resource_id: parse_uuid(row.get("resource_id"))?,
            provider_name: row.get("provider_name"),
            provider_resource_id: row.get("provider_resource_id"),
        })
    }
}

#[async_trait]
impl AgentCommandRepository for SqliteStore {
    async fn insert_agent_command(
        &self,
        command: &AgentCommandRecord,
    ) -> Result<AgentCommandRecord, StoreError> {
        let result = sqlx::query(
            "INSERT INTO agent_commands (command_id, idempotency_key, operation_id, resource_id, agent_id, agent_epoch, payload_fingerprint_sha256, payload, state, accepted_sequence, last_sequence, provider_operation_id, provider_resource_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&command.command_id)
        .bind(&command.idempotency_key)
        .bind(command.operation_id.to_string())
        .bind(command.resource_id.to_string())
        .bind(&command.agent_id)
        .bind(&command.agent_epoch)
        .bind(&command.payload_fingerprint_sha256)
        .bind(&command.payload)
        .bind(command.state.as_str())
        .bind(crate::domain::state::agent_command_sequence_i64(
            command.accepted_sequence,
        )?)
        .bind(crate::domain::state::agent_command_sequence_i64(
            command.last_sequence,
        )?)
        .bind(&command.provider_operation_id)
        .bind(&command.provider_resource_id)
        .execute(&self.pool)
        .await;
        match result {
            Ok(_) => Ok(command.clone()),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                let existing = match self
                    .get_agent_command_by_idempotency_key(&command.idempotency_key)
                    .await
                {
                    Ok(existing) => existing,
                    Err(StoreError::OperationNotFound) => {
                        return match self.get_agent_command(&command.command_id).await {
                            Ok(_) => Err(StoreError::IdempotencyConflict),
                            Err(StoreError::OperationNotFound) => {
                                Err(StoreError::Database(sqlx::Error::Database(error)))
                            }
                            Err(error) => Err(error),
                        };
                    }
                    Err(error) => return Err(error),
                };
                if existing.command_id == command.command_id
                    && existing.operation_id == command.operation_id
                    && existing.resource_id == command.resource_id
                    && existing.agent_id == command.agent_id
                    && existing.agent_epoch == command.agent_epoch
                    && existing.payload_fingerprint_sha256 == command.payload_fingerprint_sha256
                    && existing.payload == command.payload
                {
                    Ok(existing)
                } else {
                    Err(StoreError::Corrupt(
                        "agent command idempotency identity conflicts with durable state"
                            .to_owned(),
                    ))
                }
            }
            Err(error) => Err(StoreError::Database(error)),
        }
    }

    async fn get_agent_command(&self, command_id: &str) -> Result<AgentCommandRecord, StoreError> {
        let row = sqlx::query("SELECT command_id, idempotency_key, operation_id, resource_id, agent_id, agent_epoch, payload_fingerprint_sha256, payload, state, accepted_sequence, last_sequence, provider_operation_id, provider_resource_id FROM agent_commands WHERE command_id = ?")
            .bind(command_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::OperationNotFound)?;
        agent_command_from_row(&row)
    }

    async fn get_agent_command_by_idempotency_key(
        &self,
        idempotency_key: &str,
    ) -> Result<AgentCommandRecord, StoreError> {
        let row = sqlx::query("SELECT command_id, idempotency_key, operation_id, resource_id, agent_id, agent_epoch, payload_fingerprint_sha256, payload, state, accepted_sequence, last_sequence, provider_operation_id, provider_resource_id FROM agent_commands WHERE idempotency_key = ?")
            .bind(idempotency_key)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::OperationNotFound)?;
        agent_command_from_row(&row)
    }

    async fn get_agent_command_by_operation(
        &self,
        operation_id: Uuid,
    ) -> Result<AgentCommandRecord, StoreError> {
        let row = sqlx::query("SELECT command_id, idempotency_key, operation_id, resource_id, agent_id, agent_epoch, payload_fingerprint_sha256, payload, state, accepted_sequence, last_sequence, provider_operation_id, provider_resource_id FROM agent_commands WHERE operation_id = ? ORDER BY created_at DESC LIMIT 1")
            .bind(operation_id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::OperationNotFound)?;
        agent_command_from_row(&row)
    }

    async fn update_agent_command(
        &self,
        command_id: &str,
        state: AgentCommandState,
        accepted_sequence: u64,
        last_sequence: u64,
        provider_operation_id: Option<&str>,
        provider_resource_id: Option<&str>,
    ) -> Result<AgentCommandRecord, StoreError> {
        let mut backoff = Duration::from_millis(10);
        for attempt in 0..SQLITE_BUSY_MAX_ATTEMPTS {
            match update_agent_command_once_sqlite(
                self,
                command_id,
                state,
                accepted_sequence,
                last_sequence,
                provider_operation_id,
                provider_resource_id,
            )
            .await
            {
                Err(StoreError::Database(error))
                    if is_sqlite_busy(&error) && attempt + 1 < SQLITE_BUSY_MAX_ATTEMPTS =>
                {
                    tokio::time::sleep(backoff).await;
                    backoff *= 2;
                }
                outcome => return outcome,
            }
        }
        unreachable!("the loop returns on the final attempt")
    }

    async fn list_recoverable_agent_commands(&self) -> Result<Vec<AgentCommandRecord>, StoreError> {
        let rows = sqlx::query("SELECT command_id, idempotency_key, operation_id, resource_id, agent_id, agent_epoch, payload_fingerprint_sha256, payload, state, accepted_sequence, last_sequence, provider_operation_id, provider_resource_id FROM agent_commands WHERE state IN ('pending', 'accepted', 'running', 'retryable', 'unknown_outcome') ORDER BY created_at ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        rows.iter().map(agent_command_from_row).collect()
    }
}

#[async_trait]
impl ArtifactTransferRepository for SqliteStore {
    async fn insert_artifact_transfer(
        &self,
        transfer: &ArtifactTransferRecord,
    ) -> Result<ArtifactTransferRecord, StoreError> {
        crate::artifact_transfer::insert(&self.pool, transfer).await
    }

    async fn get_artifact_transfer(
        &self,
        transfer_id: &str,
    ) -> Result<ArtifactTransferRecord, StoreError> {
        crate::artifact_transfer::get(&self.pool, transfer_id).await
    }

    async fn rebind_artifact_transfer_epoch(
        &self,
        transfer_id: &str,
        expected_agent_epoch: &str,
        new_agent_epoch: &str,
    ) -> Result<ArtifactTransferRecord, StoreError> {
        crate::artifact_transfer::rebind_epoch(
            &self.pool,
            transfer_id,
            expected_agent_epoch,
            new_agent_epoch,
        )
        .await
    }

    async fn update_artifact_transfer(
        &self,
        transfer_id: &str,
        expected_agent_epoch: &str,
        update: ArtifactTransferUpdate,
    ) -> Result<ArtifactTransferRecord, StoreError> {
        crate::artifact_transfer::update(&self.pool, transfer_id, expected_agent_epoch, update)
            .await
    }

    async fn list_recoverable_artifact_transfers(
        &self,
    ) -> Result<Vec<ArtifactTransferRecord>, StoreError> {
        crate::artifact_transfer::list_recoverable(&self.pool).await
    }

    async fn expire_transfers_of_terminal_operations(&self) -> Result<u64, StoreError> {
        crate::artifact_transfer::expire_transfers_of_terminal_operations(&self.pool).await
    }
}

#[async_trait]
impl ImageOverlayRepository for SqliteStore {
    async fn insert_image_overlay(
        &self,
        overlay: &ImageOverlayOwnershipRecord,
    ) -> Result<ImageOverlayOwnershipRecord, StoreError> {
        validate_image_overlay(overlay)?;
        let result = sqlx::query(
            "INSERT INTO image_overlay_ownership (overlay_id, resource_id, operation_id, command_id, agent_id, agent_epoch, base_sha256, base_format, overlay_format, state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&overlay.overlay_id)
        .bind(overlay.identity.resource_id.to_string())
        .bind(overlay.identity.operation_id.to_string())
        .bind(&overlay.identity.command_id)
        .bind(&overlay.identity.agent_id)
        .bind(&overlay.identity.agent_epoch)
        .bind(&overlay.identity.base_sha256)
        .bind(&overlay.identity.base_format)
        .bind(&overlay.identity.overlay_format)
        .bind(overlay.state.as_str())
        .bind(&overlay.created_at)
        .bind(&overlay.updated_at)
        .execute(&self.pool)
        .await;
        match result {
            Ok(_) => self.get_image_overlay(&overlay.overlay_id).await,
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                let existing = self.get_image_overlay(&overlay.overlay_id).await;
                match existing {
                    Ok(existing) if image_overlay_identity_matches(&existing, overlay) => {
                        Ok(existing)
                    }
                    Ok(_) => Err(StoreError::ImageOverlayConflict(
                        "overlay identity conflicts with durable state".to_owned(),
                    )),
                    Err(StoreError::ImageOverlayNotFound) => {
                        let identity_exists: i64 = sqlx::query_scalar(
                            "SELECT COUNT(*) FROM image_overlay_ownership WHERE resource_id = ? AND operation_id = ? AND command_id = ?",
                        )
                        .bind(overlay.identity.resource_id.to_string())
                        .bind(overlay.identity.operation_id.to_string())
                        .bind(&overlay.identity.command_id)
                        .fetch_one(&self.pool)
                        .await
                        .map_err(StoreError::Database)?;
                        if identity_exists != 0 {
                            Err(StoreError::ImageOverlayConflict(
                                "resource operation already owns an overlay".to_owned(),
                            ))
                        } else {
                            Err(StoreError::ImageOverlayNotFound)
                        }
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(StoreError::Database(error)),
        }
    }

    async fn get_image_overlay(
        &self,
        overlay_id: &str,
    ) -> Result<ImageOverlayOwnershipRecord, StoreError> {
        let row = sqlx::query(
            "SELECT overlay_id, resource_id, operation_id, command_id, agent_id, agent_epoch, base_sha256, base_format, overlay_format, state, created_at, updated_at FROM image_overlay_ownership WHERE overlay_id = ?",
        )
        .bind(overlay_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?
        .ok_or(StoreError::ImageOverlayNotFound)?;
        image_overlay_from_row(&row)
    }

    async fn update_image_overlay(
        &self,
        overlay_id: &str,
        expected_identity: &ImageOverlayIdentity,
        update: ImageOverlayUpdate,
    ) -> Result<ImageOverlayOwnershipRecord, StoreError> {
        validate_image_overlay_identity(expected_identity)?;
        let mut transaction = self.pool.begin().await.map_err(StoreError::Database)?;
        let row = sqlx::query(
            "SELECT overlay_id, resource_id, operation_id, command_id, agent_id, agent_epoch, base_sha256, base_format, overlay_format, state, created_at, updated_at FROM image_overlay_ownership WHERE overlay_id = ?",
        )
        .bind(overlay_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(StoreError::Database)?
        .ok_or(StoreError::ImageOverlayNotFound)?;
        let current = image_overlay_from_row(&row)?;
        ensure_image_overlay_identity(&current, expected_identity)?;
        validate_image_overlay_transition(current.state, update.state)?;
        if current.state == update.state {
            transaction.rollback().await.map_err(StoreError::Database)?;
            return Ok(current);
        }
        let result = sqlx::query(
            "UPDATE image_overlay_ownership SET state = ?, updated_at = CURRENT_TIMESTAMP WHERE overlay_id = ? AND resource_id = ? AND operation_id = ? AND command_id = ? AND agent_id = ? AND agent_epoch = ? AND base_sha256 = ? AND base_format = ? AND overlay_format = ? AND state = ?",
        )
        .bind(update.state.as_str())
        .bind(overlay_id)
        .bind(expected_identity.resource_id.to_string())
        .bind(expected_identity.operation_id.to_string())
        .bind(&expected_identity.command_id)
        .bind(&expected_identity.agent_id)
        .bind(&expected_identity.agent_epoch)
        .bind(&expected_identity.base_sha256)
        .bind(&expected_identity.base_format)
        .bind(&expected_identity.overlay_format)
        .bind(current.state.as_str())
        .execute(&mut *transaction)
        .await
        .map_err(StoreError::Database)?;
        if result.rows_affected() != 1 {
            return Err(StoreError::ImageOverlayConflict(
                "concurrent overlay state change".to_owned(),
            ));
        }
        transaction.commit().await.map_err(StoreError::Database)?;
        self.get_image_overlay(overlay_id).await
    }

    async fn list_image_overlays(
        &self,
        resource_id: Uuid,
    ) -> Result<Vec<ImageOverlayOwnershipRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT overlay_id, resource_id, operation_id, command_id, agent_id, agent_epoch, base_sha256, base_format, overlay_format, state, created_at, updated_at FROM image_overlay_ownership WHERE resource_id = ? ORDER BY overlay_id",
        )
        .bind(resource_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        rows.iter().map(image_overlay_from_row).collect()
    }

    async fn count_image_overlay_references(
        &self,
        base_sha256: &str,
        base_format: &str,
    ) -> Result<u64, StoreError> {
        validate_base_identity(base_sha256, base_format)?;
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM image_overlay_ownership WHERE base_sha256 = ? AND base_format = ? AND state != 'deleted'",
        )
        .bind(base_sha256)
        .bind(base_format)
        .fetch_one(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        u64::try_from(count)
            .map_err(|_| StoreError::Corrupt("negative overlay reference count".to_owned()))
    }

    async fn delete_image_overlay(
        &self,
        overlay_id: &str,
        expected_identity: &ImageOverlayIdentity,
    ) -> Result<ImageOverlayOwnershipRecord, StoreError> {
        let current = self.get_image_overlay(overlay_id).await?;
        if current.state == ImageOverlayState::Deleted {
            ensure_image_overlay_identity(&current, expected_identity)?;
            return Ok(current);
        }
        let deleting = self
            .update_image_overlay(
                overlay_id,
                expected_identity,
                ImageOverlayUpdate {
                    state: ImageOverlayState::Deleting,
                },
            )
            .await?;
        if deleting.state == ImageOverlayState::Deleted {
            return Ok(deleting);
        }
        self.update_image_overlay(
            overlay_id,
            expected_identity,
            ImageOverlayUpdate {
                state: ImageOverlayState::Deleted,
            },
        )
        .await
    }
}

// The port implementations delegate to the inherent adapter methods, which
// remain the canonical SQL bodies. Inherent methods take name-resolution
// precedence over trait methods, so `self.method(...)` inside these bodies
// resolves to the inherent implementation and does not recurse into the trait.
//
// Hazard: silent infinite recursion (stack exhaustion at runtime, not a
// compile error) is still possible in exactly two cases:
//   1. the inherent method is removed or renamed without deleting its
//      delegation below — the trait method is then the only candidate, and
//      the delegation calls itself (application code calls these methods
//      through the ports, so removal is not guaranteed to error elsewhere);
//   2. the inherent receiver changes from `&self` to `&mut self` — through
//      `&SqliteStore` only the `&self` trait method is applicable, so the
//      delegation resolves to itself.
// An argument or return-type drift, by contrast, is a compile error at the
// delegation site: once name resolution commits to the inherent method there
// is no fallback to the trait. Keep each delegation paired with its inherent
// method; the port conformance tests exercise every method and turn any
// recursion into a loud test failure, but they are the safety net, not the
// primary guard.

#[async_trait]
impl ComputeRepository for SqliteStore {
    async fn list_resources_by_kind(&self, kind: &str) -> Result<Vec<ResourceRecord>, StoreError> {
        self.list_resources_by_kind(kind).await
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod release_tests {
    use super::{
        BackupWriterExclusion, PrivateBackupStage, cleanup_backup_stage, is_sqlite_busy,
        release_abandoned_transaction,
    };
    use crate::port::durable::AgentCommandRepository;
    use crate::port::durable::OperationRepository;
    use crate::port::durable::ResourceRepository;
    use crate::{
        AgentCommandRecord, AgentCommandState, OperationRecord, OperationState, ResourceRecord,
        SqliteStore, StoreError,
    };
    use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
    use std::{fs, str::FromStr, time::Duration};

    struct TestDirectory(std::path::PathBuf);

    #[tokio::test]
    async fn agent_command_resource_cannot_drift_from_operation() {
        let store = SqliteStore::connect("sqlite::memory:")
            .await
            .expect("store");
        let resource_id = uuid::Uuid::now_v7();
        let operation_id = uuid::Uuid::now_v7();
        let command_id = format!("cmd-{}", uuid::Uuid::now_v7());
        store
            .insert_resource(&ResourceRecord {
                id: resource_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 0,
                desired_state: "active".to_owned(),
                observed_state: "building".to_owned(),
                provider_id: None,
            })
            .await
            .expect("resource");
        store
            .insert_operation(&OperationRecord {
                id: operation_id,
                resource_id,
                kind: "lifecycle:create".to_owned(),
                state: OperationState::Pending,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            })
            .await
            .expect("operation");
        store
            .insert_agent_command(&AgentCommandRecord {
                command_id: command_id.clone(),
                idempotency_key: format!("idem-{}", uuid::Uuid::now_v7()),
                operation_id,
                resource_id,
                agent_id: "agent-a".to_owned(),
                agent_epoch: "epoch-a".to_owned(),
                payload_fingerprint_sha256: "a".repeat(64),
                payload: b"command".to_vec(),
                state: AgentCommandState::Pending,
                accepted_sequence: 0,
                last_sequence: 0,
                provider_operation_id: None,
                provider_resource_id: None,
            })
            .await
            .expect("agent command");

        let error = sqlx::query("UPDATE agent_commands SET resource_id = ? WHERE command_id = ?")
            .bind(uuid::Uuid::now_v7().to_string())
            .bind(command_id)
            .execute(&store.pool)
            .await
            .expect_err("mismatched agent command update must fail");
        assert!(
            error
                .to_string()
                .contains("agent command operation resource mismatch")
        );
    }

    #[tokio::test]
    async fn operation_state_counts_include_only_non_terminal_states() {
        let store = SqliteStore::connect("sqlite::memory:")
            .await
            .expect("store");
        let resource_id = uuid::Uuid::now_v7();
        store
            .insert_resource(&ResourceRecord {
                id: resource_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 0,
                desired_state: "active".to_owned(),
                observed_state: "building".to_owned(),
                provider_id: None,
            })
            .await
            .expect("resource");
        for state in [
            OperationState::Pending,
            OperationState::Running,
            OperationState::Retryable,
            OperationState::UnknownOutcome,
            OperationState::Succeeded,
            OperationState::Failed,
        ] {
            store
                .insert_operation(&OperationRecord {
                    id: uuid::Uuid::now_v7(),
                    resource_id,
                    kind: "lifecycle:create".to_owned(),
                    state,
                    provider_operation_id: None,
                    error_category: None,
                    error_message: None,
                })
                .await
                .expect("operation");
        }
        let counts = store.operation_state_counts().await.expect("counts");
        assert_eq!(
            counts,
            vec![
                (OperationState::Pending, 1),
                (OperationState::Retryable, 1),
                (OperationState::Running, 1),
                (OperationState::UnknownOutcome, 1),
            ]
        );
    }

    impl TestDirectory {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("o3k-sqlite-lock-{}", uuid::Uuid::now_v7()));
            fs::create_dir(&path).expect("create private test directory");
            Self(path)
        }

        fn database(&self) -> std::path::PathBuf {
            self.0.join("store.sqlite")
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn release_keeps_idle_connection_and_rolls_back_open_transaction() {
        let mut connection = SqliteConnection::connect("sqlite::memory:")
            .await
            .expect("open in-memory SQLite connection");
        assert!(
            release_abandoned_transaction(&mut connection)
                .await
                .expect("release idle connection"),
            "an idle connection must be returned to the pool, not discarded"
        );

        sqlx::query("CREATE TABLE release_probe (id INTEGER)")
            .execute(&mut connection)
            .await
            .expect("create probe table");
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut connection)
            .await
            .expect("start untracked transaction");
        sqlx::query("INSERT INTO release_probe (id) VALUES (1)")
            .execute(&mut connection)
            .await
            .expect("write inside untracked transaction");
        assert!(
            release_abandoned_transaction(&mut connection)
                .await
                .expect("release connection with open transaction"),
            "a rolled-back connection is clean and may be reused"
        );
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM release_probe")
            .fetch_one(&mut connection)
            .await
            .expect("count probe rows");
        assert_eq!(rows, 0, "the abandoned write must be rolled back");
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut connection)
            .await
            .expect("a new transaction can start after release");
    }

    #[test]
    fn backup_cleanup_error_preserves_the_primary_outcome() {
        let stage = PrivateBackupStage {
            path: std::env::temp_dir()
                .join(format!("o3k-missing-backup-stage-{}", uuid::Uuid::now_v7())),
            cleaned: false,
        };
        let result = cleanup_backup_stage(stage, Err(StoreError::BackupPublicationUncertain), true);

        let error = result.expect_err("missing staging directory must fail cleanup");
        assert!(matches!(
            error,
            StoreError::BackupStagingCleanup {
                published: true,
                operation: Some(operation),
                source,
            } if matches!(*operation, StoreError::BackupPublicationUncertain)
                && source.kind() == std::io::ErrorKind::NotFound
        ));
    }

    #[tokio::test]
    async fn backup_writer_exclusion_blocks_external_sqlite_writers() {
        let directory = TestDirectory::new();
        let database = directory.database();
        let store = SqliteStore::connect_file(&database)
            .await
            .expect("open file-backed store");
        sqlx::query("CREATE TABLE backup_writer_probe (id INTEGER PRIMARY KEY)")
            .execute(&store.pool)
            .await
            .expect("create writer probe");

        let options = SqliteConnectOptions::from_str(&format!("sqlite://{}", database.display()))
            .expect("parse database URL")
            .create_if_missing(false)
            .journal_mode(super::SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_millis(100));
        let mut external_writer = SqliteConnection::connect_with(&options)
            .await
            .expect("open second SQLite connection");
        let exclusion = BackupWriterExclusion::acquire(&store.pool)
            .await
            .expect("acquire SQLite writer exclusion");

        let blocked = sqlx::query("INSERT INTO backup_writer_probe (id) VALUES (1)")
            .execute(&mut external_writer)
            .await
            .expect_err("a second connection must not write during backup exclusion");
        assert!(
            is_sqlite_busy(&blocked),
            "expected SQLite writer contention, got {blocked:?}"
        );
        exclusion
            .release()
            .await
            .expect("release SQLite writer exclusion");

        sqlx::query("INSERT INTO backup_writer_probe (id) VALUES (1)")
            .execute(&mut external_writer)
            .await
            .expect("external writer proceeds after exclusion is released");
        external_writer
            .close()
            .await
            .expect("close external writer");
        store.pool.close().await;
    }

    #[tokio::test]
    async fn backup_opener_does_not_run_migrations_or_backfills() {
        let directory = TestDirectory::new();
        let database = directory.database();
        let initial = SqliteStore::connect_file(&database)
            .await
            .expect("create migrated test store");
        let migration_rows_before: Vec<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
                .fetch_all(&initial.pool)
                .await
                .expect("read initial migration identity");
        let schema_count_before: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")
                .fetch_one(&initial.pool)
                .await
                .expect("count initial schema objects");
        initial.pool.close().await;

        let backup = SqliteStore::open_existing_file_for_backup(&database)
            .await
            .expect("open existing store without migration");
        let migration_rows_after: Vec<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
                .fetch_all(&backup.pool)
                .await
                .expect("read migration identity after backup open");
        let schema_count_after: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")
                .fetch_one(&backup.pool)
                .await
                .expect("count schema objects after backup open");
        assert_eq!(migration_rows_after, migration_rows_before);
        assert_eq!(schema_count_after, schema_count_before);

        let snapshot = directory.0.join("snapshot.sqlite");
        backup
            .backup_to_file(&snapshot)
            .await
            .expect("capture an integrity-checked SQLite snapshot");
        assert!(snapshot.is_file());
        backup.pool.close().await;
    }

    #[tokio::test]
    async fn backup_opener_rejects_missing_and_symlink_sources() {
        let directory = TestDirectory::new();
        let missing = directory.database();
        assert!(
            SqliteStore::open_existing_file_for_backup(&missing)
                .await
                .is_err()
        );

        let regular = directory.0.join("regular.sqlite");
        fs::write(&regular, b"not opened by backup source validation").expect("write source");
        let link = directory.0.join("linked.sqlite");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&regular, &link).expect("create symlink");
        #[cfg(unix)]
        assert!(
            SqliteStore::open_existing_file_for_backup(&link)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn backup_snapshot_holds_writer_exclusion_until_snapshot_finishes() {
        let directory = TestDirectory::new();
        let database = directory.database();
        let store = std::sync::Arc::new(
            SqliteStore::connect_file(&database)
                .await
                .expect("open file-backed store"),
        );
        sqlx::query("CREATE TABLE backup_writer_probe (id INTEGER PRIMARY KEY)")
            .execute(&store.pool)
            .await
            .expect("create writer probe");

        let options = SqliteConnectOptions::from_str(&format!("sqlite://{}", database.display()))
            .expect("parse database URL")
            .create_if_missing(false)
            .journal_mode(super::SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_millis(100));
        let mut external_writer = SqliteConnection::connect_with(&options)
            .await
            .expect("open second SQLite connection");
        let destination = directory.0.join("snapshot.sqlite");
        let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        let backup_store = std::sync::Arc::clone(&store);
        let backup = tokio::spawn(async move {
            backup_store
                .backup_to_file_inner(&destination, async move {
                    locked_tx.send(()).expect("notify writer fence acquired");
                    let _ = resume_rx.await;
                })
                .await
        });

        locked_rx
            .await
            .expect("backup acquired its SQLite writer exclusion");
        let blocked = sqlx::query("INSERT INTO backup_writer_probe (id) VALUES (1)")
            .execute(&mut external_writer)
            .await
            .expect_err("backup snapshot must exclude a concurrent SQLite writer");
        assert!(
            is_sqlite_busy(&blocked),
            "expected SQLite writer contention, got {blocked:?}"
        );
        assert!(
            !directory.0.join("snapshot.sqlite").exists(),
            "backup must not publish before snapshot completion"
        );

        resume_tx.send(()).expect("resume backup snapshot");
        backup
            .await
            .expect("backup task completes")
            .expect("snapshot succeeds");
        sqlx::query("INSERT INTO backup_writer_probe (id) VALUES (1)")
            .execute(&mut external_writer)
            .await
            .expect("external writer proceeds after snapshot completes");
        external_writer
            .close()
            .await
            .expect("close external writer");
        store.pool.close().await;
    }

    #[tokio::test]
    async fn cancelled_backup_releases_writer_exclusion() {
        let directory = TestDirectory::new();
        let database = directory.database();
        let store = std::sync::Arc::new(
            SqliteStore::connect_file(&database)
                .await
                .expect("open file-backed store"),
        );
        sqlx::query("CREATE TABLE backup_writer_probe (id INTEGER PRIMARY KEY)")
            .execute(&store.pool)
            .await
            .expect("create writer probe");

        let options = SqliteConnectOptions::from_str(&format!("sqlite://{}", database.display()))
            .expect("parse database URL")
            .create_if_missing(false)
            .journal_mode(super::SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_millis(500));
        let mut external_writer = SqliteConnection::connect_with(&options)
            .await
            .expect("open second SQLite connection");
        let destination = directory.0.join("cancelled-snapshot.sqlite");
        let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
        let (_resume_tx, resume_rx) = tokio::sync::oneshot::channel::<()>();
        let backup_store = std::sync::Arc::clone(&store);
        let backup_destination = destination.clone();
        let backup = tokio::spawn(async move {
            backup_store
                .backup_to_file_inner(&backup_destination, async move {
                    locked_tx.send(()).expect("notify writer fence acquired");
                    let _ = resume_rx.await;
                })
                .await
        });

        locked_rx
            .await
            .expect("backup acquired its SQLite writer exclusion");
        backup.abort();
        assert!(
            backup
                .await
                .expect_err("backup task is cancelled")
                .is_cancelled()
        );

        sqlx::query("INSERT INTO backup_writer_probe (id) VALUES (1)")
            .execute(&mut external_writer)
            .await
            .expect("cancelled backup returns the SQLite writer lock");
        assert!(!destination.exists());
        external_writer
            .close()
            .await
            .expect("close external writer");
        store.pool.close().await;
    }

    #[tokio::test]
    async fn backup_rejects_single_connection_memory_store() {
        let directory = TestDirectory::new();
        let destination = directory.0.join("memory-backup.sqlite");
        let store = SqliteStore::connect("sqlite::memory:")
            .await
            .expect("open in-memory store");

        let error = store
            .backup_to_file(&destination)
            .await
            .expect_err("in-memory store backup has no cross-connection writer fence");
        assert!(matches!(
            error,
            StoreError::Database(sqlx::Error::Configuration(_))
        ));
        assert!(!destination.exists());
        store.pool.close().await;
    }
}
