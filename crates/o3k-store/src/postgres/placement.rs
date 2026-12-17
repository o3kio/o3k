use async_trait::async_trait;
use sqlx::Row;

use crate::{
    PlacementAllocationRecord, PlacementCapacityClassRecord, PlacementCapacitySummary,
    PlacementIntentRecord, PlacementInventoryRecord, PlacementProviderRecord,
    PlacementProviderStateRecord, PlacementReconcileRecord, PlacementRepository,
    PlacementResourceRecord, StoreError,
};

use super::PostgresStore;

tokio::task_local! {
    static CONTEXT_AWARE_PROVIDER_MUTATION: bool;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProviderRegistrationDiagnostic {
    origin: String,
    node_id: String,
    provider_id: String,
    request_id: String,
    operation_id: String,
    agent_id: String,
    agent_epoch: String,
    site_identity: String,
    installation_identity: String,
    controller_instance_id: String,
}

struct ProviderRegistrationFailure<'a> {
    operation: &'static str,
    sqlstate: &'a str,
    constraint: &'a str,
    outcome: &'a str,
    error_kind: &'a str,
    bootstrap_phase: &'a str,
    rows: &'a str,
    rows_status: &'a str,
}

impl ProviderRegistrationDiagnostic {
    fn from_context(
        canonical_node_id: &str,
        requested_provider_id: &str,
        context: &crate::ProviderMutationContext,
    ) -> Self {
        let value = |field: Option<&String>, limit| {
            field
                .map(|value| bounded_log_value(value, limit))
                .unwrap_or_else(|| "unavailable".to_owned())
        };
        Self {
            origin: bounded_log_value(&context.origin, 64),
            node_id: bounded_log_value(canonical_node_id, 128),
            provider_id: bounded_log_value(requested_provider_id, 128),
            request_id: value(context.request_id.as_ref(), 128),
            operation_id: value(context.operation_id.as_ref(), 128),
            agent_id: value(context.agent_id.as_ref(), 128),
            agent_epoch: value(context.agent_epoch.as_ref(), 64),
            site_identity: value(context.site_identity.as_ref(), 128),
            installation_identity: value(context.installation_identity.as_ref(), 128),
            controller_instance_id: std::env::var("O3K_CONTROLLER_INSTANCE_ID")
                .ok()
                .map(|value| bounded_log_value(&value, 128))
                .unwrap_or_else(|| "unavailable".to_owned()),
        }
    }

    fn emit(&self, failure: ProviderRegistrationFailure<'_>) {
        tracing::event!(
            target: "o3k.placement.registration",
            tracing::Level::WARN,
            event_name = "provider_registration_diagnostic",
            operation = failure.operation,
            origin = %self.origin,
            canonical_node_id = %self.node_id,
            requested_provider_id = %self.provider_id,
            request_id = %self.request_id,
            operation_id = %self.operation_id,
            authenticated_agent_identity = %self.agent_id,
            authenticated_agent_epoch = %self.agent_epoch,
            site_identity = %self.site_identity,
            installation_identity = %self.installation_identity,
            sqlstate = failure.sqlstate,
            constraint = failure.constraint,
            transaction_outcome = failure.outcome,
            error_kind = failure.error_kind,
            bootstrap_phase = failure.bootstrap_phase,
            existing_provider_rows = failure.rows,
            existing_provider_rows_status = failure.rows_status,
            controller_instance_id = %self.controller_instance_id,
            process_id = std::process::id(),
        );
    }
}

fn bounded_log_value(value: &str, limit: usize) -> String {
    let mut output = String::new();
    for character in value.chars() {
        if output.chars().count() >= limit {
            output.push('…');
            break;
        }
        output.push(if character.is_control() {
            '�'
        } else {
            character
        });
    }
    output
}

fn provider_registration_error_fields(
    error: &sqlx::Error,
) -> (Option<String>, Option<String>, &'static str) {
    match error {
        sqlx::Error::Database(database) => (
            database.code().as_deref().map(str::to_owned),
            database.constraint().map(str::to_owned),
            "database",
        ),
        sqlx::Error::PoolTimedOut => (None, None, "pool_timeout"),
        sqlx::Error::PoolClosed => (None, None, "pool_closed"),
        sqlx::Error::Io(_) => (None, None, "io"),
        sqlx::Error::Tls(_) => (None, None, "tls"),
        sqlx::Error::Protocol(_) => (None, None, "protocol"),
        sqlx::Error::Decode(_) => (None, None, "decode"),
        sqlx::Error::WorkerCrashed => (None, None, "worker_crashed"),
        sqlx::Error::Configuration(_) => (None, None, "configuration"),
        sqlx::Error::Migrate(_) => (None, None, "migration"),
        sqlx::Error::InvalidArgument(_) => (None, None, "invalid_argument"),
        _ => (None, None, "other"),
    }
}

fn is_provider_identity_conflict(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(database)
        if database.code().as_deref() == Some("23505")
            && matches!(database.constraint(), Some("placement_providers_pkey" | "placement_providers_node_id_key")))
}

/// Emit bounded, redacted context for provider registration failures before
/// the caller can tear down the installation or controller process.  Values
/// are durable identifiers and database diagnostics only; credentials and SQL
/// bind values are never logged.
async fn log_provider_registration_failure(
    store: &PostgresStore,
    operation: &'static str,
    node_id: &str,
    error: &sqlx::Error,
) {
    if CONTEXT_AWARE_PROVIDER_MUTATION
        .try_with(|enabled| *enabled)
        .unwrap_or(false)
    {
        return;
    }
    let existing = sqlx::query(
        "SELECT id, node_id, state, generation FROM placement_providers
         WHERE id = $1 OR node_id = $1 ORDER BY id LIMIT 16",
    )
    .bind(node_id)
    .fetch_all(&store.pool)
    .await;
    let (rows, existing_provider_rows_status) = match existing {
        Ok(existing) => {
            let rows = existing
                .iter()
                .map(|row| {
                    Ok(format!(
                        "id={} node_id={} state={} generation={}",
                        bounded_log_value(&row.try_get::<String, _>("id")?, 128),
                        bounded_log_value(&row.try_get::<String, _>("node_id")?, 128),
                        bounded_log_value(&row.try_get::<String, _>("state")?, 64),
                        row.try_get::<i64, _>("generation")?
                    ))
                })
                .collect::<Result<Vec<_>, sqlx::Error>>();
            match rows {
                Ok(rows) => (rows, "available"),
                Err(_) => (Vec::new(), "row_decode_failed"),
            }
        }
        Err(query_error) => {
            let (_, _, query_error_kind) = provider_registration_error_fields(&query_error);
            (Vec::new(), query_error_kind)
        }
    };
    let (sqlstate, constraint, error_kind) = provider_registration_error_fields(error);
    tracing::warn!(
        target: "o3k.placement.registration",
        operation,
        site_identity = "unavailable",
        installation_identity = "unavailable",
        request_id = "unavailable",
        bootstrap_phase = "unavailable",
        controller_instance_id = ?std::env::var("O3K_CONTROLLER_INSTANCE_ID").ok().map(|value| bounded_log_value(&value, 128)),
        process_id = std::process::id(),
        node_id = %bounded_log_value(node_id, 128),
        sqlstate = ?sqlstate.as_deref().map(|value| bounded_log_value(value, 32)),
        constraint = ?constraint.as_deref().map(|value| bounded_log_value(value, 128)),
        error_kind,
        existing_provider_rows = ?rows,
        existing_provider_rows_status,
        "placement provider mutation failed"
    );
}

async fn log_provider_registration_failure_with_context(
    store: &PostgresStore,
    operation: &'static str,
    node_id: &str,
    context: &crate::ProviderMutationContext,
    error: &StoreError,
) {
    if CONTEXT_AWARE_PROVIDER_MUTATION
        .try_with(|enabled| *enabled)
        .unwrap_or(false)
    {
        return;
    }
    let (sqlstate, constraint, error_kind) = match error {
        StoreError::Database(database) => {
            let (sqlstate, constraint, kind) = provider_registration_error_fields(database);
            (sqlstate, constraint, kind)
        }
        StoreError::Corrupt(_) => (None, None, "corrupt_state"),
        StoreError::PlacementProviderNotFound => (None, None, "provider_not_found"),
        StoreError::ProviderReferenceAlreadyExists => (None, None, "provider_identity_conflict"),
        _ => (None, None, "store_error"),
    };
    let existing = sqlx::query(
        "SELECT id, node_id, state, generation FROM placement_providers
         WHERE id = $1 OR node_id = $1 ORDER BY id LIMIT 16",
    )
    .bind(node_id)
    .fetch_all(&store.pool)
    .await;
    let (existing, existing_provider_rows_status) = match existing {
        Ok(rows) => (rows, "available"),
        Err(query_error) => {
            let (_, _, query_error_kind) = provider_registration_error_fields(&query_error);
            (Vec::new(), query_error_kind)
        }
    };
    let rows = existing
        .iter()
        .map(|row| {
            Ok(format!(
                "id={} node_id={} state={} generation={}",
                bounded_log_value(&row.try_get::<String, _>("id")?, 128),
                bounded_log_value(&row.try_get::<String, _>("node_id")?, 128),
                bounded_log_value(&row.try_get::<String, _>("state")?, 64),
                row.try_get::<i64, _>("generation")?
            ))
        })
        .collect::<Result<Vec<_>, sqlx::Error>>();
    let (rows, existing_provider_rows_status) = match rows {
        Ok(rows) => (rows, existing_provider_rows_status),
        Err(_) => (Vec::new(), "row_decode_failed"),
    };
    // Registration derives the provider id from the canonical node id. Keep
    // this derivation explicit at the diagnostic boundary so a future caller
    // with a distinct requested provider id cannot silently mislabel it.
    let requested_provider_id = node_id;
    let diagnostic =
        ProviderRegistrationDiagnostic::from_context(node_id, requested_provider_id, context);
    diagnostic.emit(ProviderRegistrationFailure {
        operation,
        sqlstate: sqlstate.as_deref().unwrap_or("unavailable"),
        constraint: constraint.as_deref().unwrap_or("unavailable"),
        outcome: if matches!(error, StoreError::ProviderReferenceAlreadyExists) {
            "rolled_back"
        } else {
            "failed_or_unknown"
        },
        error_kind,
        bootstrap_phase: context.bootstrap_phase.as_deref().unwrap_or("unavailable"),
        rows: &rows.join(";"),
        rows_status: existing_provider_rows_status,
    });
}

/// PostgreSQL returns placement quantities as signed `BIGINT`. A negative
/// aggregate is corruption, not a valid capacity, so it fails closed.
fn pg_placement_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value)
        .map_err(|_| StoreError::Corrupt("negative placement value in durable state".to_owned()))
}

#[async_trait]
impl PlacementRepository for PostgresStore {
    async fn get_provider(
        &self,
        provider_id: &str,
    ) -> Result<Option<PlacementProviderRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, node_id, state, generation, parent_provider_id, location FROM placement_providers WHERE id = $1",
        )
        .bind(provider_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let provider = PlacementProviderRecord {
            id: row.get("id"),
            node_id: row.get("node_id"),
            state: row.get("state"),
            generation: row.get::<i64, _>("generation") as u64,
            inventories: self.load_placement_inventories(provider_id).await?,
            allocations: self.load_placement_allocations(provider_id).await?,
            parent_provider_id: row.get("parent_provider_id"),
            traits: self.load_provider_traits(provider_id).await?,
            failure_domains: self.load_provider_failure_domains(provider_id).await?,
            location: row.get("location"),
        };
        Ok(Some(provider))
    }

    async fn get_provider_id_by_node_id(
        &self,
        node_id: &str,
    ) -> Result<Option<String>, StoreError> {
        sqlx::query_scalar("SELECT id FROM placement_providers WHERE node_id = $1")
            .bind(node_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)
    }

    async fn list_providers(&self) -> Result<Vec<PlacementProviderRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, node_id, state, generation, parent_provider_id, location FROM placement_providers ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        let mut providers = Vec::new();
        for row in rows {
            let provider_id: String = row.get("id");
            let provider = PlacementProviderRecord {
                id: row.get("id"),
                node_id: row.get("node_id"),
                state: row.get("state"),
                generation: row.get::<i64, _>("generation") as u64,
                inventories: self.load_placement_inventories(&provider_id).await?,
                allocations: self.load_placement_allocations(&provider_id).await?,
                parent_provider_id: row.get("parent_provider_id"),
                traits: self.load_provider_traits(&provider_id).await?,
                failure_domains: self.load_provider_failure_domains(&provider_id).await?,
                location: row.get("location"),
            };
            providers.push(provider);
        }
        Ok(providers)
    }

    async fn list_providers_bounded(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<PlacementProviderRecord>, StoreError> {
        let limit = i64::try_from(limit)
            .map_err(|_| StoreError::Corrupt("placement page limit out of range".to_owned()))?;
        let rows = sqlx::query(
            "SELECT id, node_id, state, generation, parent_provider_id, location FROM placement_providers \
             WHERE ($1::text IS NULL OR id > $1) \
             ORDER BY id \
             LIMIT $2",
        )
        .bind(after_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        let mut providers = Vec::with_capacity(rows.len());
        for row in rows {
            let provider_id: String = row.get("id");
            let provider = PlacementProviderRecord {
                id: row.get("id"),
                node_id: row.get("node_id"),
                state: row.get("state"),
                generation: row.get::<i64, _>("generation") as u64,
                inventories: self.load_placement_inventories(&provider_id).await?,
                allocations: Vec::new(),
                parent_provider_id: row.get("parent_provider_id"),
                traits: self.load_provider_traits(&provider_id).await?,
                failure_domains: self.load_provider_failure_domains(&provider_id).await?,
                location: row.get("location"),
            };
            providers.push(provider);
        }
        Ok(providers)
    }

    async fn list_provider_states(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<PlacementProviderStateRecord>, StoreError> {
        let limit = i64::try_from(limit)
            .map_err(|_| StoreError::Corrupt("placement page limit out of range".to_owned()))?;
        let rows = sqlx::query(
            "SELECT id, state FROM placement_providers \
             WHERE ($1::text IS NULL OR id > $1) \
             ORDER BY id \
             LIMIT $2",
        )
        .bind(after_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(rows
            .iter()
            .map(|row| PlacementProviderStateRecord {
                id: row.get("id"),
                state: row.get("state"),
            })
            .collect())
    }

    async fn capacity_summary(&self, limit: usize) -> Result<PlacementCapacitySummary, StoreError> {
        let bound = i64::try_from(limit).map_err(|_| {
            StoreError::Corrupt("placement aggregate limit out of range".to_owned())
        })?;
        let rows = sqlx::query(
            "SELECT resource_class, \
                    COALESCE(SUM(FLOOR(total * allocation_ratio)::BIGINT), 0)::BIGINT AS allocatable, \
                    COALESCE(SUM(reserved), 0)::BIGINT AS reserved, \
                    COALESCE(SUM(used), 0)::BIGINT AS allocated \
             FROM placement_inventories \
             GROUP BY resource_class \
             ORDER BY resource_class \
             LIMIT $1",
        )
        .bind(bound + 1)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        if rows.len() > limit {
            return Err(StoreError::Corrupt(
                "placement resource class inventory exceeds the bounded aggregate limit".to_owned(),
            ));
        }
        let mut classes = Vec::with_capacity(rows.len());
        for row in &rows {
            classes.push(PlacementCapacityClassRecord {
                resource_class: row.get("resource_class"),
                allocatable: pg_placement_u64(row.get("allocatable"))?,
                reserved: pg_placement_u64(row.get("reserved"))?,
                allocated: pg_placement_u64(row.get("allocated"))?,
            });
        }
        let state_rows = sqlx::query(
            "SELECT state, COUNT(*) AS provider_count FROM placement_providers GROUP BY state",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        let mut summary = PlacementCapacitySummary {
            classes,
            ..PlacementCapacitySummary::default()
        };
        for row in &state_rows {
            let state: String = row.get("state");
            let count = pg_placement_u64(row.get("provider_count"))?;
            match state.as_str() {
                "Enabled" => summary.providers_enabled = count,
                "Draining" => summary.providers_draining = count,
                "Unavailable" => summary.providers_unavailable = count,
                "Deleted" => summary.providers_deleted = count,
                other => {
                    return Err(StoreError::Corrupt(format!(
                        "unknown placement provider state in durable state: {other:?}"
                    )));
                }
            }
        }
        // Providers with at least one over-allocated class (drifted/corrupt
        // durable invariant), so diagnostics can degrade capacity even when an
        // over-allocation is masked by another provider's slack.
        let over_allocated: i64 = sqlx::query_scalar(
            "SELECT COUNT(DISTINCT provider_id) FROM placement_inventories \
             WHERE used > FLOOR(total * allocation_ratio)::BIGINT - reserved",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        summary.providers_over_allocated = pg_placement_u64(over_allocated)?;
        Ok(summary)
    }

    async fn register_provider(
        &self,
        node_id: &str,
        inventories: &[PlacementInventoryRecord],
    ) -> Result<PlacementProviderRecord, StoreError> {
        let mut tx = match self.pool.begin().await {
            Ok(tx) => tx,
            Err(error) => {
                log_provider_registration_failure(self, "register_provider.begin", node_id, &error)
                    .await;
                return Err(StoreError::Database(error));
            }
        };

        let row = sqlx::query(
            "INSERT INTO placement_providers (id, node_id, state, generation)
             VALUES ($1, $1, 'Enabled', 1)
             ON CONFLICT (id) DO UPDATE
             SET state = CASE
                     WHEN placement_providers.state IN ('Draining', 'Deleted')
                          AND EXCLUDED.state = 'Enabled'
                     THEN placement_providers.state
                     ELSE EXCLUDED.state
                 END,
                 generation = placement_providers.generation + 1
             WHERE placement_providers.id = EXCLUDED.id
               AND placement_providers.node_id = EXCLUDED.node_id
             RETURNING id, node_id, state, generation",
        )
        .bind(node_id)
        .fetch_optional(&mut *tx)
        .await;
        let row = match row {
            Ok(Some(row)) => row,
            Ok(None) => {
                drop(tx);
                log_provider_registration_failure_with_context(
                    self,
                    "register_provider.identity_conflict",
                    node_id,
                    &crate::ProviderMutationContext::default(),
                    &StoreError::ProviderReferenceAlreadyExists,
                )
                .await;
                return Err(StoreError::ProviderReferenceAlreadyExists);
            }
            Err(error) => {
                drop(tx);
                if is_provider_identity_conflict(&error) {
                    log_provider_registration_failure_with_context(
                        self,
                        "register_provider.identity_conflict",
                        node_id,
                        &crate::ProviderMutationContext::default(),
                        &StoreError::ProviderReferenceAlreadyExists,
                    )
                    .await;
                    return Err(StoreError::ProviderReferenceAlreadyExists);
                }
                log_provider_registration_failure(
                    self,
                    "register_provider.insert",
                    node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };

        let id: String = row.get("id");
        for inv in inventories {
            let result = sqlx::query(
                "INSERT INTO placement_inventories (provider_id, resource_class, total, reserved, allocation_ratio, used)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (provider_id, resource_class) DO UPDATE
                 SET total = EXCLUDED.total, reserved = EXCLUDED.reserved, allocation_ratio = EXCLUDED.allocation_ratio",
            )
            .bind(&id)
            .bind(&inv.resource_class)
            .bind(inv.total as i64)
            .bind(inv.reserved as i64)
            .bind(inv.allocation_ratio)
            .bind(inv.used as i64)
            .execute(&mut *tx)
            .await;
            if let Err(error) = result {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "register_provider.inventory",
                    node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        }

        if let Err(error) = tx.commit().await {
            log_provider_registration_failure(self, "register_provider.commit", node_id, &error)
                .await;
            return Err(StoreError::Database(error));
        }
        self.get_provider(&id)
            .await?
            .ok_or(StoreError::PlacementProviderNotFound)
    }

    async fn register_provider_with_context(
        &self,
        node_id: &str,
        inventories: &[PlacementInventoryRecord],
        context: &crate::ProviderMutationContext,
    ) -> Result<PlacementProviderRecord, StoreError> {
        let result = CONTEXT_AWARE_PROVIDER_MUTATION
            .scope(true, self.register_provider(node_id, inventories))
            .await;
        if let Err(error) = &result {
            log_provider_registration_failure_with_context(
                self,
                "register_provider",
                node_id,
                context,
                error,
            )
            .await;
        }
        result
    }

    async fn register_provider_metadata(
        &self,
        node_id: &str,
        inventories: &[PlacementInventoryRecord],
        parent_provider_id: Option<&str>,
        traits: &[String],
        failure_domains: &[String],
        location: Option<&str>,
    ) -> Result<PlacementProviderRecord, StoreError> {
        if parent_provider_id == Some(node_id) || traits.iter().any(|value| value.trim().is_empty())
        {
            return Err(StoreError::Corrupt(
                "invalid placement provider metadata".to_owned(),
            ));
        }
        let mut tx = match self.pool.begin().await {
            Ok(tx) => tx,
            Err(error) => {
                log_provider_registration_failure(
                    self,
                    "register_provider_metadata.begin",
                    node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };
        let row = sqlx::query(
            "INSERT INTO placement_providers (id, node_id, state, generation)
             VALUES ($1, $1, 'Enabled', 1)
             ON CONFLICT (id) DO UPDATE
             SET state = CASE
                     WHEN placement_providers.state IN ('Draining', 'Deleted')
                          AND EXCLUDED.state = 'Enabled'
                     THEN placement_providers.state
                     ELSE EXCLUDED.state
                 END,
                 generation = placement_providers.generation + 1
             WHERE placement_providers.id = EXCLUDED.id
               AND placement_providers.node_id = EXCLUDED.node_id
             RETURNING id, generation",
        )
        .bind(node_id)
        .fetch_optional(&mut *tx)
        .await;
        let row = match row {
            Ok(Some(row)) => row,
            Ok(None) => {
                drop(tx);
                log_provider_registration_failure_with_context(
                    self,
                    "register_provider_metadata.identity_conflict",
                    node_id,
                    &crate::ProviderMutationContext::default(),
                    &StoreError::ProviderReferenceAlreadyExists,
                )
                .await;
                return Err(StoreError::ProviderReferenceAlreadyExists);
            }
            Err(error) => {
                drop(tx);
                if is_provider_identity_conflict(&error) {
                    log_provider_registration_failure_with_context(
                        self,
                        "register_provider_metadata.identity_conflict",
                        node_id,
                        &crate::ProviderMutationContext::default(),
                        &StoreError::ProviderReferenceAlreadyExists,
                    )
                    .await;
                    return Err(StoreError::ProviderReferenceAlreadyExists);
                }
                log_provider_registration_failure(
                    self,
                    "register_provider_metadata.insert",
                    node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };
        let provider_id: String = row.get("id");
        let provider_generation: i64 = row.get("generation");
        for inv in inventories {
            let result = sqlx::query(
                "INSERT INTO placement_inventories (provider_id, resource_class, total, reserved, allocation_ratio, used)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (provider_id, resource_class) DO UPDATE
                 SET total = EXCLUDED.total, reserved = EXCLUDED.reserved,
                     allocation_ratio = EXCLUDED.allocation_ratio",
            )
            .bind(&provider_id)
            .bind(&inv.resource_class)
            .bind(inv.total as i64)
            .bind(inv.reserved as i64)
            .bind(inv.allocation_ratio)
            .bind(inv.used as i64)
            .execute(&mut *tx)
            .await;
            if let Err(error) = result {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "register_provider_metadata.inventory",
                    node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        }
        if let Some(parent) = parent_provider_id {
            let exists: Option<String> =
                sqlx::query_scalar("SELECT id FROM placement_providers WHERE id = $1")
                    .bind(parent)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(StoreError::Database)?;
            if exists.is_none() {
                return Err(StoreError::PlacementProviderNotFound);
            }
        }
        // Keep hierarchy validation and the metadata write in this same
        // transaction as registration. The inventory publisher is woken by
        // agent registration and may otherwise advance the generation between
        // two independent transactions.
        let hierarchy_rows = sqlx::query(
            "SELECT id, parent_provider_id FROM placement_providers ORDER BY id FOR UPDATE",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(StoreError::Database)?;
        let mut seen = std::collections::BTreeSet::new();
        let mut cursor = parent_provider_id.map(str::to_owned);
        for _ in 0..64 {
            let Some(id) = cursor else { break };
            if !seen.insert(id.clone()) || id == provider_id {
                return Err(StoreError::Corrupt(
                    "placement provider hierarchy cycle".to_owned(),
                ));
            }
            cursor = hierarchy_rows
                .iter()
                .find(|row| row.get::<String, _>("id") == id)
                .and_then(|row| row.get::<Option<String>, _>("parent_provider_id"));
        }
        if cursor.is_some() {
            return Err(StoreError::Corrupt(
                "placement provider hierarchy exceeds depth limit".to_owned(),
            ));
        }
        let updated = sqlx::query(
            "UPDATE placement_providers
             SET parent_provider_id = $1, location = $2, generation = generation + 1
             WHERE id = $3 AND generation = $4",
        )
        .bind(parent_provider_id)
        .bind(location)
        .bind(&provider_id)
        .bind(provider_generation)
        .execute(&mut *tx)
        .await;
        let updated = match updated {
            Ok(value) => value,
            Err(error) => {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "register_provider_metadata.provider_update",
                    node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };
        if updated.rows_affected() != 1 {
            return Err(StoreError::PlacementStaleGeneration);
        }
        let result = sqlx::query("DELETE FROM placement_provider_traits WHERE provider_id = $1")
            .bind(&provider_id)
            .execute(&mut *tx)
            .await;
        if let Err(error) = result {
            drop(tx);
            log_provider_registration_failure(
                self,
                "register_provider_metadata.traits_delete",
                node_id,
                &error,
            )
            .await;
            return Err(StoreError::Database(error));
        }
        for value in traits
            .iter()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>()
        {
            let result = sqlx::query(
                "INSERT INTO placement_provider_traits(provider_id, trait) VALUES ($1, $2)",
            )
            .bind(&provider_id)
            .bind(value)
            .execute(&mut *tx)
            .await;
            if let Err(error) = result {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "register_provider_metadata.trait_insert",
                    node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        }
        let result =
            sqlx::query("DELETE FROM placement_provider_failure_domains WHERE provider_id = $1")
                .bind(&provider_id)
                .execute(&mut *tx)
                .await;
        if let Err(error) = result {
            drop(tx);
            log_provider_registration_failure(
                self,
                "register_provider_metadata.failure_domains_delete",
                node_id,
                &error,
            )
            .await;
            return Err(StoreError::Database(error));
        }
        for value in failure_domains
            .iter()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>()
        {
            let result = sqlx::query(
                "INSERT INTO placement_provider_failure_domains(provider_id, failure_domain_id) VALUES ($1, $2)",
            )
            .bind(&provider_id)
            .bind(value)
            .execute(&mut *tx)
            .await;
            if let Err(error) = result {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "register_provider_metadata.failure_domain_insert",
                    node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        }
        if let Err(error) = tx.commit().await {
            log_provider_registration_failure(
                self,
                "register_provider_metadata.commit",
                node_id,
                &error,
            )
            .await;
            return Err(StoreError::Database(error));
        }
        self.get_provider(&provider_id)
            .await?
            .ok_or(StoreError::PlacementProviderNotFound)
    }

    async fn register_provider_metadata_with_context(
        &self,
        metadata: crate::PlacementProviderMetadata<'_>,
        context: &crate::ProviderMutationContext,
    ) -> Result<PlacementProviderRecord, StoreError> {
        let result = CONTEXT_AWARE_PROVIDER_MUTATION
            .scope(
                true,
                self.register_provider_metadata(
                    metadata.node_id,
                    metadata.inventories,
                    metadata.parent_provider_id,
                    metadata.traits,
                    metadata.failure_domains,
                    metadata.location,
                ),
            )
            .await;
        if let Err(error) = &result {
            log_provider_registration_failure_with_context(
                self,
                "register_provider_metadata",
                metadata.node_id,
                context,
                error,
            )
            .await;
        }
        result
    }

    async fn update_provider_metadata(
        &self,
        provider_id: &str,
        expected_generation: u64,
        parent_provider_id: Option<&str>,
        traits: &[String],
        failure_domains: &[String],
        location: Option<&str>,
    ) -> Result<PlacementProviderRecord, StoreError> {
        let result = PostgresStore::update_provider_metadata(
            self,
            provider_id,
            expected_generation,
            parent_provider_id,
            traits,
            failure_domains,
            location,
        )
        .await;
        if let Err(error) = &result {
            let context = crate::ProviderMutationContext {
                origin: "provider-metadata-update".to_owned(),
                ..Default::default()
            };
            log_provider_registration_failure_with_context(
                self,
                "update_provider_metadata",
                provider_id,
                &context,
                error,
            )
            .await;
        }
        result
    }

    async fn sync_provider(
        &self,
        node_id: &str,
        state: &str,
        inventories: &[PlacementInventoryRecord],
    ) -> Result<PlacementProviderRecord, StoreError> {
        let mut tx = match self.pool.begin().await {
            Ok(tx) => tx,
            Err(error) => {
                log_provider_registration_failure(self, "sync_provider.begin", node_id, &error)
                    .await;
                return Err(StoreError::Database(error));
            }
        };

        let row = sqlx::query(
            "INSERT INTO placement_providers (id, node_id, state, generation)
             VALUES ($1, $1, $2, 1)
             ON CONFLICT (id) DO UPDATE
             SET state = CASE
                     WHEN placement_providers.state IN ('Draining', 'Deleted')
                          AND EXCLUDED.state = 'Enabled'
                     THEN placement_providers.state
                     ELSE EXCLUDED.state
                 END,
                 generation = placement_providers.generation + 1
             WHERE placement_providers.id = EXCLUDED.id
               AND placement_providers.node_id = EXCLUDED.node_id
             RETURNING id, node_id, state, generation",
        )
        .bind(node_id)
        .bind(state)
        .fetch_optional(&mut *tx)
        .await;
        let row = match row {
            Ok(Some(row)) => row,
            Ok(None) => {
                drop(tx);
                log_provider_registration_failure_with_context(
                    self,
                    "sync_provider.identity_conflict",
                    node_id,
                    &crate::ProviderMutationContext::default(),
                    &StoreError::ProviderReferenceAlreadyExists,
                )
                .await;
                return Err(StoreError::ProviderReferenceAlreadyExists);
            }
            Err(error) => {
                drop(tx);
                if is_provider_identity_conflict(&error) {
                    log_provider_registration_failure_with_context(
                        self,
                        "sync_provider.identity_conflict",
                        node_id,
                        &crate::ProviderMutationContext::default(),
                        &StoreError::ProviderReferenceAlreadyExists,
                    )
                    .await;
                    return Err(StoreError::ProviderReferenceAlreadyExists);
                }
                log_provider_registration_failure(self, "sync_provider.insert", node_id, &error)
                    .await;
                return Err(StoreError::Database(error));
            }
        };

        let id: String = row.get("id");
        for inv in inventories {
            let result = sqlx::query(
                "INSERT INTO placement_inventories (provider_id, resource_class, total, reserved, allocation_ratio, used)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (provider_id, resource_class) DO UPDATE
                 SET total = EXCLUDED.total, reserved = EXCLUDED.reserved, allocation_ratio = EXCLUDED.allocation_ratio",
            )
            .bind(&id)
            .bind(&inv.resource_class)
            .bind(inv.total as i64)
            .bind(inv.reserved as i64)
            .bind(inv.allocation_ratio)
            .bind(inv.used as i64)
            .execute(&mut *tx)
            .await;
            if let Err(error) = result {
                drop(tx);
                log_provider_registration_failure(self, "sync_provider.inventory", node_id, &error)
                    .await;
                return Err(StoreError::Database(error));
            }
        }

        if let Err(error) = tx.commit().await {
            log_provider_registration_failure(self, "sync_provider.commit", node_id, &error).await;
            return Err(StoreError::Database(error));
        }
        self.get_provider(&id)
            .await?
            .ok_or(StoreError::PlacementProviderNotFound)
    }

    async fn sync_provider_with_context(
        &self,
        node_id: &str,
        state: &str,
        inventories: &[PlacementInventoryRecord],
        context: &crate::ProviderMutationContext,
    ) -> Result<PlacementProviderRecord, StoreError> {
        let result = CONTEXT_AWARE_PROVIDER_MUTATION
            .scope(true, self.sync_provider(node_id, state, inventories))
            .await;
        if let Err(error) = &result {
            log_provider_registration_failure_with_context(
                self,
                "sync_provider",
                node_id,
                context,
                error,
            )
            .await;
        }
        result
    }

    async fn refresh_inventories(
        &self,
        provider_id: &str,
        expected_generation: u64,
        inventories: &[PlacementInventoryRecord],
    ) -> Result<PlacementProviderRecord, StoreError> {
        let mut tx = match self.pool.begin().await {
            Ok(tx) => tx,
            Err(error) => {
                log_provider_registration_failure(
                    self,
                    "refresh_inventories.begin",
                    provider_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };

        let res = sqlx::query(
            "UPDATE placement_providers
             SET generation = generation + 1
             WHERE id = $1 AND generation = $2",
        )
        .bind(provider_id)
        .bind(expected_generation as i64)
        .execute(&mut *tx)
        .await;
        let res = match res {
            Ok(value) => value,
            Err(error) => {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "refresh_inventories.provider_update",
                    provider_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };

        if res.rows_affected() == 0 {
            let exists = sqlx::query("SELECT 1 FROM placement_providers WHERE id = $1")
                .bind(provider_id)
                .fetch_optional(&mut *tx)
                .await;
            let exists = exists.map_err(StoreError::Database)?;
            if exists.is_none() {
                return Err(StoreError::PlacementProviderNotFound);
            }
            return Err(StoreError::PlacementStaleGeneration);
        }

        for inv in inventories {
            let result = sqlx::query(
                "INSERT INTO placement_inventories (provider_id, resource_class, total, reserved, allocation_ratio, used)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (provider_id, resource_class) DO UPDATE
                 SET total = EXCLUDED.total, reserved = EXCLUDED.reserved, allocation_ratio = EXCLUDED.allocation_ratio",
            )
            .bind(provider_id)
            .bind(&inv.resource_class)
            .bind(inv.total as i64)
            .bind(inv.reserved as i64)
            .bind(inv.allocation_ratio)
            .bind(inv.used as i64)
            .execute(&mut *tx)
            .await;
            if let Err(error) = result {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "refresh_inventories.inventory",
                    provider_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        }

        if let Err(error) = tx.commit().await {
            log_provider_registration_failure(
                self,
                "refresh_inventories.commit",
                provider_id,
                &error,
            )
            .await;
            return Err(StoreError::Database(error));
        }
        self.get_provider(provider_id)
            .await?
            .ok_or(StoreError::PlacementProviderNotFound)
    }

    async fn set_provider_state(&self, provider_id: &str, state: &str) -> Result<(), StoreError> {
        let result = async {
            let res = sqlx::query(
            "UPDATE placement_providers SET state = $1, generation = generation + 1 WHERE id = $2",
            )
            .bind(state)
            .bind(provider_id)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;

            if res.rows_affected() == 0 {
                return Err(StoreError::PlacementProviderNotFound);
            }
            Ok(())
        }
        .await;
        if let Err(error) = &result {
            let context = crate::ProviderMutationContext {
                origin: "provider-state-update".to_owned(),
                ..Default::default()
            };
            log_provider_registration_failure_with_context(
                self,
                "set_provider_state",
                provider_id,
                &context,
                error,
            )
            .await;
        }
        result
    }

    async fn commit_allocation(
        &self,
        provider_id: &str,
        expected_generation: u64,
        allocation: &PlacementAllocationRecord,
    ) -> Result<PlacementAllocationRecord, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;

        let existing_alloc_row =
            sqlx::query("SELECT provider_id, consumer_id FROM placement_allocations WHERE id = $1")
                .bind(&allocation.id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(StoreError::Database)?;
        if let Some(row) = existing_alloc_row {
            let pid: String = row.get("provider_id");
            let cid: String = row.get("consumer_id");
            let res_rows = sqlx::query("SELECT resource_class, amount FROM placement_allocation_resources WHERE allocation_id = $1 ORDER BY resource_class")
                .bind(&allocation.id)
                .fetch_all(&mut *tx)
                .await
                .map_err(StoreError::Database)?;
            let mut resources = Vec::new();
            for r in res_rows {
                resources.push(PlacementResourceRecord {
                    resource_class: r.get("resource_class"),
                    amount: r.get::<i64, _>("amount") as u64,
                });
            }
            let mut expected_resources = allocation.resources.clone();
            expected_resources.sort_by(|a, b| a.resource_class.cmp(&b.resource_class));
            if pid == provider_id
                && cid == allocation.consumer_id
                && resources == expected_resources
            {
                return Ok(allocation.clone());
            }
            return Err(StoreError::PlacementAllocationConflict);
        }

        let prov_row =
            sqlx::query("SELECT generation FROM placement_providers WHERE id = $1 FOR UPDATE")
                .bind(provider_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(StoreError::Database)?;

        let Some(prov_row) = prov_row else {
            return Err(StoreError::PlacementProviderNotFound);
        };
        let current_gen: i64 = prov_row.get("generation");
        if current_gen as u64 != expected_generation {
            return Err(StoreError::PlacementStaleGeneration);
        }

        sqlx::query(
            "INSERT INTO placement_allocations (id, provider_id, consumer_id)
             VALUES ($1, $2, $3)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&allocation.id)
        .bind(provider_id)
        .bind(&allocation.consumer_id)
        .execute(&mut *tx)
        .await
        .map_err(StoreError::Database)?;

        for res in &allocation.resources {
            sqlx::query(
                "INSERT INTO placement_allocation_resources (allocation_id, resource_class, amount)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (allocation_id, resource_class) DO UPDATE SET amount = EXCLUDED.amount",
            )
            .bind(&allocation.id)
            .bind(&res.resource_class)
            .bind(res.amount as i64)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;

            sqlx::query(
                "UPDATE placement_inventories SET used = used + $1 WHERE provider_id = $2 AND resource_class = $3",
            )
            .bind(res.amount as i64)
            .bind(provider_id)
            .bind(&res.resource_class)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        }

        sqlx::query("UPDATE placement_providers SET generation = generation + 1 WHERE id = $1")
            .bind(provider_id)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;

        tx.commit().await.map_err(StoreError::Database)?;
        Ok(allocation.clone())
    }

    async fn release_allocation(
        &self,
        provider_id: &str,
        allocation_id: &str,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;

        let provider_exists = sqlx::query("SELECT 1 FROM placement_providers WHERE id = $1")
            .bind(provider_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if provider_exists.is_none() {
            return Err(StoreError::PlacementProviderNotFound);
        }

        let res_rows = sqlx::query(
            "SELECT r.resource_class, r.amount
             FROM placement_allocation_resources r
             JOIN placement_allocations a ON a.id = r.allocation_id
             WHERE r.allocation_id = $1 AND a.provider_id = $2
             FOR UPDATE OF a",
        )
        .bind(allocation_id)
        .bind(provider_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(StoreError::Database)?;

        if res_rows.is_empty() {
            return Ok(());
        }

        for row in res_rows {
            let rc: String = row.get("resource_class");
            let amt: i64 = row.get("amount");
            sqlx::query(
                "UPDATE placement_inventories SET used = used - $1 WHERE provider_id = $2 AND resource_class = $3",
            )
            .bind(amt)
            .bind(provider_id)
            .bind(&rc)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        }

        sqlx::query("DELETE FROM placement_allocations WHERE id = $1 AND provider_id = $2")
            .bind(allocation_id)
            .bind(provider_id)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;

        sqlx::query("UPDATE placement_providers SET generation = generation + 1 WHERE id = $1")
            .bind(provider_id)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;

        tx.commit().await.map_err(StoreError::Database)?;
        Ok(())
    }

    async fn upsert_intent(
        &self,
        intent: &PlacementIntentRecord,
    ) -> Result<PlacementIntentRecord, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;

        sqlx::query(
            "INSERT INTO placement_allocation_intents (id, provider_id, consumer_id)
             VALUES ($1, $2, $3)
             ON CONFLICT (id) DO UPDATE SET provider_id = EXCLUDED.provider_id, consumer_id = EXCLUDED.consumer_id",
        )
        .bind(&intent.id)
        .bind(&intent.provider_id)
        .bind(&intent.consumer_id)
        .execute(&mut *tx)
        .await
        .map_err(StoreError::Database)?;

        sqlx::query("DELETE FROM placement_allocation_intent_resources WHERE intent_id = $1")
            .bind(&intent.id)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;

        for res in &intent.resources {
            sqlx::query(
                "INSERT INTO placement_allocation_intent_resources (intent_id, resource_class, amount)
                 VALUES ($1, $2, $3)",
            )
            .bind(&intent.id)
            .bind(&res.resource_class)
            .bind(res.amount as i64)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        }

        tx.commit().await.map_err(StoreError::Database)?;
        Ok(intent.clone())
    }

    async fn get_intent(
        &self,
        allocation_id: &str,
    ) -> Result<Option<PlacementIntentRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, provider_id, consumer_id FROM placement_allocation_intents WHERE id = $1",
        )
        .bind(allocation_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let resources = self.load_intent_resources(allocation_id).await?;
        Ok(Some(PlacementIntentRecord {
            id: row.get("id"),
            provider_id: row.get("provider_id"),
            consumer_id: row.get("consumer_id"),
            resources,
        }))
    }

    async fn list_intents(&self) -> Result<Vec<PlacementIntentRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, provider_id, consumer_id FROM placement_allocation_intents ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        let mut intents = Vec::new();
        for row in rows {
            let intent_id: String = row.get("id");
            let resources = self.load_intent_resources(&intent_id).await?;
            intents.push(PlacementIntentRecord {
                id: row.get("id"),
                provider_id: row.get("provider_id"),
                consumer_id: row.get("consumer_id"),
                resources,
            });
        }
        Ok(intents)
    }

    async fn delete_intent(&self, allocation_id: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM placement_allocation_intents WHERE id = $1")
            .bind(allocation_id)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn reconcile_consumers(
        &self,
        durable_consumer_ids: &[String],
    ) -> Result<PlacementReconcileRecord, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;

        let alloc_rows = if durable_consumer_ids.is_empty() {
            sqlx::query(
                "SELECT id, provider_id, consumer_id FROM placement_allocations ORDER BY id FOR UPDATE",
            )
                .fetch_all(&mut *tx)
                .await
                .map_err(StoreError::Database)?
        } else {
            sqlx::query(
                "SELECT id, provider_id, consumer_id FROM placement_allocations WHERE NOT (consumer_id = ANY($1)) ORDER BY id FOR UPDATE",
            )
            .bind(durable_consumer_ids)
            .fetch_all(&mut *tx)
            .await
            .map_err(StoreError::Database)?
        };

        let mut orphaned_allocations = Vec::new();
        for row in alloc_rows {
            let aid: String = row.get("id");
            let pid: String = row.get("provider_id");
            let cid: String = row.get("consumer_id");

            let res_rows = sqlx::query(
                "SELECT resource_class, amount FROM placement_allocation_resources WHERE allocation_id = $1",
            )
            .bind(&aid)
            .fetch_all(&mut *tx)
            .await
            .map_err(StoreError::Database)?;

            let mut resources = Vec::new();
            for rrow in res_rows {
                let rc: String = rrow.get("resource_class");
                let amt: i64 = rrow.get("amount");
                resources.push(PlacementResourceRecord {
                    resource_class: rc.clone(),
                    amount: amt as u64,
                });
                sqlx::query(
                    "UPDATE placement_inventories SET used = used - $1 WHERE provider_id = $2 AND resource_class = $3",
                )
                .bind(amt)
                .bind(&pid)
                .bind(&rc)
                .execute(&mut *tx)
                .await
                .map_err(StoreError::Database)?;
            }

            sqlx::query("DELETE FROM placement_allocations WHERE id = $1")
                .bind(&aid)
                .execute(&mut *tx)
                .await
                .map_err(StoreError::Database)?;

            orphaned_allocations.push(PlacementAllocationRecord {
                id: aid,
                provider_id: pid,
                consumer_id: cid,
                resources,
            });
        }

        let intent_rows = if durable_consumer_ids.is_empty() {
            sqlx::query("SELECT id, provider_id, consumer_id FROM placement_allocation_intents")
                .fetch_all(&mut *tx)
                .await
                .map_err(StoreError::Database)?
        } else {
            sqlx::query(
                "SELECT id, provider_id, consumer_id FROM placement_allocation_intents WHERE NOT (consumer_id = ANY($1))",
            )
            .bind(durable_consumer_ids)
            .fetch_all(&mut *tx)
            .await
            .map_err(StoreError::Database)?
        };

        let mut abandoned_intents = Vec::new();
        for row in intent_rows {
            let iid: String = row.get("id");
            let pid: String = row.get("provider_id");
            let cid: String = row.get("consumer_id");

            let res_rows = sqlx::query(
                "SELECT resource_class, amount FROM placement_allocation_intent_resources WHERE intent_id = $1",
            )
            .bind(&iid)
            .fetch_all(&mut *tx)
            .await
            .map_err(StoreError::Database)?;

            let mut resources = Vec::new();
            for rrow in res_rows {
                resources.push(PlacementResourceRecord {
                    resource_class: rrow.get("resource_class"),
                    amount: rrow.get::<i64, _>("amount") as u64,
                });
            }

            sqlx::query("DELETE FROM placement_allocation_intents WHERE id = $1")
                .bind(&iid)
                .execute(&mut *tx)
                .await
                .map_err(StoreError::Database)?;

            abandoned_intents.push(PlacementIntentRecord {
                id: iid,
                provider_id: pid,
                consumer_id: cid,
                resources,
            });
        }

        tx.commit().await.map_err(StoreError::Database)?;
        Ok(PlacementReconcileRecord {
            orphaned_allocations,
            abandoned_intents,
        })
    }

    async fn import_provider(&self, provider: &PlacementProviderRecord) -> Result<(), StoreError> {
        let mut tx = match self.pool.begin().await {
            Ok(tx) => tx,
            Err(error) => {
                log_provider_registration_failure(
                    self,
                    "import_provider.begin",
                    &provider.node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };

        let existing_node_id: Result<Option<String>, sqlx::Error> =
            sqlx::query_scalar("SELECT node_id FROM placement_providers WHERE id = $1 FOR UPDATE")
                .bind(&provider.id)
                .fetch_optional(&mut *tx)
                .await;
        let existing_node_id = match existing_node_id {
            Ok(value) => value,
            Err(error) => {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "import_provider.identity_lookup",
                    &provider.node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };
        if existing_node_id
            .as_deref()
            .is_some_and(|id| id != provider.node_id)
        {
            drop(tx);
            log_provider_registration_failure_with_context(
                self,
                "import_provider.identity_check",
                &provider.node_id,
                &crate::ProviderMutationContext {
                    origin: "legacy-import".to_owned(),
                    ..Default::default()
                },
                &StoreError::ProviderReferenceAlreadyExists,
            )
            .await;
            return Err(StoreError::ProviderReferenceAlreadyExists);
        }

        let inserted = sqlx::query(
            "INSERT INTO placement_providers (id, node_id, state, generation)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (id) DO UPDATE
             SET node_id = placement_providers.node_id, state = EXCLUDED.state, generation = EXCLUDED.generation
             WHERE placement_providers.node_id = EXCLUDED.node_id",
        )
        .bind(&provider.id)
        .bind(&provider.node_id)
        .bind(&provider.state)
        .bind(provider.generation as i64)
        .execute(&mut *tx)
        .await;
        let inserted = match inserted {
            Ok(result) => result,
            Err(error) => {
                drop(tx);
                if is_provider_identity_conflict(&error) {
                    log_provider_registration_failure_with_context(
                        self,
                        "import_provider.identity_conflict",
                        &provider.node_id,
                        &crate::ProviderMutationContext {
                            origin: "legacy-import".to_owned(),
                            ..Default::default()
                        },
                        &StoreError::ProviderReferenceAlreadyExists,
                    )
                    .await;
                    return Err(StoreError::ProviderReferenceAlreadyExists);
                }
                log_provider_registration_failure(
                    self,
                    "import_provider.insert",
                    &provider.node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };
        if inserted.rows_affected() != 1 {
            drop(tx);
            log_provider_registration_failure_with_context(
                self,
                "import_provider.insert",
                &provider.node_id,
                &crate::ProviderMutationContext {
                    origin: "legacy-import".to_owned(),
                    ..Default::default()
                },
                &StoreError::ProviderReferenceAlreadyExists,
            )
            .await;
            return Err(StoreError::ProviderReferenceAlreadyExists);
        }

        let updated = sqlx::query(
            "UPDATE placement_providers SET parent_provider_id = $1, location = $2 WHERE id = $3",
        )
        .bind(&provider.parent_provider_id)
        .bind(&provider.location)
        .bind(&provider.id)
        .execute(&mut *tx)
        .await;
        if let Err(error) = updated {
            drop(tx);
            log_provider_registration_failure(
                self,
                "import_provider.metadata",
                &provider.node_id,
                &error,
            )
            .await;
            return Err(StoreError::Database(error));
        }
        let result = sqlx::query("DELETE FROM placement_provider_traits WHERE provider_id = $1")
            .bind(&provider.id)
            .execute(&mut *tx)
            .await;
        if let Err(error) = result {
            drop(tx);
            log_provider_registration_failure(
                self,
                "import_provider.traits_delete",
                &provider.node_id,
                &error,
            )
            .await;
            return Err(StoreError::Database(error));
        }
        for trait_name in &provider.traits {
            let result = sqlx::query(
                "INSERT INTO placement_provider_traits(provider_id, trait) VALUES ($1, $2)",
            )
            .bind(&provider.id)
            .bind(trait_name)
            .execute(&mut *tx)
            .await;
            if let Err(error) = result {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "import_provider.trait_insert",
                    &provider.node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        }
        let result =
            sqlx::query("DELETE FROM placement_provider_failure_domains WHERE provider_id = $1")
                .bind(&provider.id)
                .execute(&mut *tx)
                .await;
        if let Err(error) = result {
            drop(tx);
            log_provider_registration_failure(
                self,
                "import_provider.failure_domains_delete",
                &provider.node_id,
                &error,
            )
            .await;
            return Err(StoreError::Database(error));
        }
        for domain in &provider.failure_domains {
            let result = sqlx::query("INSERT INTO placement_provider_failure_domains(provider_id, failure_domain_id) VALUES ($1, $2)").bind(&provider.id).bind(domain).execute(&mut *tx).await;
            if let Err(error) = result {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "import_provider.failure_domain_insert",
                    &provider.node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        }

        for inv in &provider.inventories {
            let result = sqlx::query(
                "INSERT INTO placement_inventories (provider_id, resource_class, total, reserved, allocation_ratio, used)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (provider_id, resource_class) DO UPDATE
                 SET total = EXCLUDED.total, reserved = EXCLUDED.reserved, allocation_ratio = EXCLUDED.allocation_ratio, used = EXCLUDED.used",
            )
            .bind(&provider.id)
            .bind(&inv.resource_class)
            .bind(inv.total as i64)
            .bind(inv.reserved as i64)
            .bind(inv.allocation_ratio)
            .bind(inv.used as i64)
            .execute(&mut *tx)
            .await;
            if let Err(error) = result {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "import_provider.inventory",
                    &provider.node_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        }

        if let Err(error) = tx.commit().await {
            log_provider_registration_failure(
                self,
                "import_provider.commit",
                &provider.node_id,
                &error,
            )
            .await;
            return Err(StoreError::Database(error));
        }
        Ok(())
    }

    async fn import_provider_with_context(
        &self,
        provider: &PlacementProviderRecord,
        context: &crate::ProviderMutationContext,
    ) -> Result<(), StoreError> {
        let result = CONTEXT_AWARE_PROVIDER_MUTATION
            .scope(true, self.import_provider(provider))
            .await;
        if let Err(error) = &result {
            log_provider_registration_failure_with_context(
                self,
                "import_provider",
                &provider.node_id,
                context,
                error,
            )
            .await;
        }
        result
    }
}

impl PostgresStore {
    async fn load_provider_traits(&self, provider_id: &str) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query(
            "SELECT trait FROM placement_provider_traits WHERE provider_id = $1 ORDER BY trait",
        )
        .bind(provider_id)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(rows.iter().map(|row| row.get("trait")).collect())
    }

    async fn load_provider_failure_domains(
        &self,
        provider_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query("SELECT failure_domain_id FROM placement_provider_failure_domains WHERE provider_id = $1 ORDER BY failure_domain_id")
            .bind(provider_id).fetch_all(&self.pool).await.map_err(StoreError::Database)?;
        Ok(rows
            .iter()
            .map(|row| row.get("failure_domain_id"))
            .collect())
    }

    async fn update_provider_metadata(
        &self,
        provider_id: &str,
        expected_generation: u64,
        parent_provider_id: Option<&str>,
        traits: &[String],
        failure_domains: &[String],
        location: Option<&str>,
    ) -> Result<PlacementProviderRecord, StoreError> {
        if parent_provider_id == Some(provider_id) || traits.iter().any(|v| v.trim().is_empty()) {
            return Err(StoreError::Corrupt(
                "invalid placement provider metadata".to_owned(),
            ));
        }
        let mut tx = match self.pool.begin().await {
            Ok(tx) => tx,
            Err(error) => {
                log_provider_registration_failure(
                    self,
                    "update_provider_metadata.begin",
                    provider_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };
        let current = sqlx::query_scalar::<_, i64>(
            "SELECT generation FROM placement_providers WHERE id = $1",
        )
        .bind(provider_id)
        .fetch_optional(&mut *tx)
        .await;
        let current = match current {
            Ok(value) => value,
            Err(error) => {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "update_provider_metadata.lookup",
                    provider_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };
        let Some(current) = current else {
            return Err(StoreError::PlacementProviderNotFound);
        };
        if u64::try_from(current).ok() != Some(expected_generation) {
            return Err(StoreError::PlacementStaleGeneration);
        }
        if let Some(parent) = parent_provider_id {
            let exists =
                sqlx::query_scalar::<_, String>("SELECT id FROM placement_providers WHERE id = $1")
                    .bind(parent)
                    .fetch_optional(&mut *tx)
                    .await;
            let exists = match exists {
                Ok(value) => value,
                Err(error) => {
                    drop(tx);
                    log_provider_registration_failure(
                        self,
                        "update_provider_metadata.parent_lookup",
                        provider_id,
                        &error,
                    )
                    .await;
                    return Err(StoreError::Database(error));
                }
            };
            if exists.is_none() {
                return Err(StoreError::PlacementProviderNotFound);
            }
        }
        // Lock the provider rows and validate the proposed ancestor chain in
        // the same transaction.  Without this, two writers could race to
        // install reciprocal parents and persist a cycle.
        let hierarchy_rows = sqlx::query(
            "SELECT id, parent_provider_id FROM placement_providers ORDER BY id FOR UPDATE",
        )
        .fetch_all(&mut *tx)
        .await;
        let hierarchy_rows = match hierarchy_rows {
            Ok(rows) => rows,
            Err(error) => {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "update_provider_metadata.hierarchy_lock",
                    provider_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut cursor = parent_provider_id.map(str::to_owned);
        for _ in 0..64 {
            let Some(id) = cursor else { break };
            if !seen.insert(id.clone()) || id == provider_id {
                return Err(StoreError::Corrupt(
                    "placement provider hierarchy cycle".to_owned(),
                ));
            }
            cursor = hierarchy_rows
                .iter()
                .find(|row| row.get::<String, _>("id") == id)
                .and_then(|row| row.get::<Option<String>, _>("parent_provider_id"));
        }
        if cursor.is_some() {
            return Err(StoreError::Corrupt(
                "placement provider hierarchy exceeds depth limit".to_owned(),
            ));
        }
        let updated = sqlx::query("UPDATE placement_providers SET parent_provider_id = $1, location = $2, generation = generation + 1 WHERE id = $3 AND generation = $4")
            .bind(parent_provider_id).bind(location).bind(provider_id).bind(i64::try_from(expected_generation).map_err(|_| StoreError::Corrupt("generation out of range".to_owned()))?).execute(&mut *tx).await;
        let updated = match updated {
            Ok(value) => value,
            Err(error) => {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "update_provider_metadata.provider_update",
                    provider_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        };
        if updated.rows_affected() != 1 {
            return Err(StoreError::PlacementStaleGeneration);
        }
        let result = sqlx::query("DELETE FROM placement_provider_traits WHERE provider_id = $1")
            .bind(provider_id)
            .execute(&mut *tx)
            .await;
        if let Err(error) = result {
            drop(tx);
            log_provider_registration_failure(
                self,
                "update_provider_metadata.traits_delete",
                provider_id,
                &error,
            )
            .await;
            return Err(StoreError::Database(error));
        }
        for value in traits
            .iter()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>()
        {
            let result = sqlx::query(
                "INSERT INTO placement_provider_traits(provider_id, trait) VALUES ($1, $2)",
            )
            .bind(provider_id)
            .bind(value)
            .execute(&mut *tx)
            .await;
            if let Err(error) = result {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "update_provider_metadata.trait_insert",
                    provider_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        }
        let result =
            sqlx::query("DELETE FROM placement_provider_failure_domains WHERE provider_id = $1")
                .bind(provider_id)
                .execute(&mut *tx)
                .await;
        if let Err(error) = result {
            drop(tx);
            log_provider_registration_failure(
                self,
                "update_provider_metadata.failure_domains_delete",
                provider_id,
                &error,
            )
            .await;
            return Err(StoreError::Database(error));
        }
        for value in failure_domains
            .iter()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>()
        {
            let result = sqlx::query("INSERT INTO placement_provider_failure_domains(provider_id, failure_domain_id) VALUES ($1, $2)").bind(provider_id).bind(value).execute(&mut *tx).await;
            if let Err(error) = result {
                drop(tx);
                log_provider_registration_failure(
                    self,
                    "update_provider_metadata.failure_domain_insert",
                    provider_id,
                    &error,
                )
                .await;
                return Err(StoreError::Database(error));
            }
        }
        if let Err(error) = tx.commit().await {
            log_provider_registration_failure(
                self,
                "update_provider_metadata.commit",
                provider_id,
                &error,
            )
            .await;
            return Err(StoreError::Database(error));
        }
        self.get_provider(provider_id)
            .await?
            .ok_or(StoreError::PlacementProviderNotFound)
    }
    async fn load_placement_inventories(
        &self,
        provider_id: &str,
    ) -> Result<Vec<PlacementInventoryRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT resource_class, total, reserved, allocation_ratio, used FROM placement_inventories WHERE provider_id = $1 ORDER BY resource_class",
        )
        .bind(provider_id)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        Ok(rows
            .into_iter()
            .map(|r| PlacementInventoryRecord {
                resource_class: r.get("resource_class"),
                total: r.get::<i64, _>("total") as u64,
                reserved: r.get::<i64, _>("reserved") as u64,
                allocation_ratio: r.get::<f64, _>("allocation_ratio"),
                used: r.get::<i64, _>("used") as u64,
            })
            .collect())
    }

    async fn load_placement_allocations(
        &self,
        provider_id: &str,
    ) -> Result<Vec<PlacementAllocationRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, provider_id, consumer_id FROM placement_allocations WHERE provider_id = $1 ORDER BY id",
        )
        .bind(provider_id)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        let mut allocations = Vec::new();
        for row in rows {
            let aid: String = row.get("id");
            let resources = self.load_allocation_resources(&aid).await?;
            allocations.push(PlacementAllocationRecord {
                id: aid,
                provider_id: row.get("provider_id"),
                consumer_id: row.get("consumer_id"),
                resources,
            });
        }
        Ok(allocations)
    }

    async fn load_allocation_resources(
        &self,
        allocation_id: &str,
    ) -> Result<Vec<PlacementResourceRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT resource_class, amount FROM placement_allocation_resources WHERE allocation_id = $1 ORDER BY resource_class",
        )
        .bind(allocation_id)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        Ok(rows
            .into_iter()
            .map(|r| PlacementResourceRecord {
                resource_class: r.get("resource_class"),
                amount: r.get::<i64, _>("amount") as u64,
            })
            .collect())
    }

    async fn load_intent_resources(
        &self,
        intent_id: &str,
    ) -> Result<Vec<PlacementResourceRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT resource_class, amount FROM placement_allocation_intent_resources WHERE intent_id = $1 ORDER BY resource_class",
        )
        .bind(intent_id)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        Ok(rows
            .into_iter()
            .map(|r| PlacementResourceRecord {
                resource_class: r.get("resource_class"),
                amount: r.get::<i64, _>("amount") as u64,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::{
        ProviderRegistrationDiagnostic, ProviderRegistrationFailure, bounded_log_value,
        provider_registration_error_fields,
    };
    use crate::ProviderMutationContext;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::{Layer, layer::Context, prelude::*, registry::LookupSpan};

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<String>>>);
    impl<S> Layer<S> for Capture
    where
        S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    {
        fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
            struct V(Arc<Mutex<Vec<String>>>);
            impl tracing::field::Visit for V {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0
                        .lock()
                        .unwrap()
                        .push(format!("{}={value:?}", field.name()));
                }
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    self.0
                        .lock()
                        .unwrap()
                        .push(format!("{}={value}", field.name()));
                }
            }
            event.record(&mut V(self.0.clone()));
        }
    }

    #[test]
    fn provider_registration_event_emits_complete_redacted_context() {
        let capture = Capture::default();
        let context = ProviderMutationContext {
            origin: "authenticated-join".to_owned(),
            request_id: Some("req-1".to_owned()),
            agent_id: Some("agent-1".to_owned()),
            agent_epoch: Some("epoch-1".to_owned()),
            ..Default::default()
        };
        let diagnostic =
            ProviderRegistrationDiagnostic::from_context("node-1", "provider-1", &context);
        tracing::subscriber::with_default(
            tracing_subscriber::registry().with(capture.clone()),
            || {
                diagnostic.emit(ProviderRegistrationFailure {
                    operation: "register_provider",
                    sqlstate: "23505",
                    constraint: "placement_providers_node_id_key",
                    outcome: "rolled_back",
                    error_kind: "database",
                    bootstrap_phase: "agent-registration",
                    rows: "id=node-1 node_id=node-1 state=Enabled generation=2",
                    rows_status: "available",
                });
            },
        );
        let fields = capture.0.lock().unwrap().join(" ");
        assert!(fields.contains("event_name=provider_registration_diagnostic"));
        assert!(fields.contains("sqlstate=23505"));
        assert!(fields.contains("constraint=placement_providers_node_id_key"));
        assert!(fields.contains("transaction_outcome=rolled_back"));
        assert!(fields.contains("request_id=req-1"));
        assert!(fields.contains("requested_provider_id=provider-1"));
        assert!(fields.contains("existing_provider_rows_status=available"));
        assert!(fields.contains("generation=2"));
        for secret in [
            "enrollment-token",
            "private-key",
            "authorization-header",
            "database-password",
        ] {
            assert!(!fields.contains(secret), "diagnostic leaked {secret}");
        }
    }

    #[test]
    fn provider_registration_diagnostic_value_is_bounded_and_explicit() {
        let context = ProviderMutationContext {
            origin: "authenticated-join".to_owned(),
            request_id: Some("secret-token\nrequest".to_owned()),
            ..Default::default()
        };
        let value = ProviderRegistrationDiagnostic::from_context("node", "provider", &context);
        assert_eq!(value.origin, "authenticated-join");
        assert_eq!(value.request_id, "secret-token�request");
        assert_eq!(value.agent_id, "unavailable");
    }

    #[test]
    fn provider_registration_diagnostics_bound_and_sanitize_identifiers() {
        let value = "node\nsecret-password-should-not-expand";
        let bounded = bounded_log_value(value, 8);
        assert_eq!(bounded, "node�sec…");
        assert!(!bounded.contains("password"));
        assert!(bounded.chars().count() <= 9);
    }

    #[test]
    fn provider_registration_diagnostics_do_not_copy_protocol_details() {
        let secret = "enrollment-token-or-database-password";
        let error = sqlx::Error::Protocol(secret.to_owned());

        let (sqlstate, constraint, kind) = provider_registration_error_fields(&error);
        assert_eq!(sqlstate, None);
        assert_eq!(constraint, None);
        assert_eq!(kind, "protocol");
        assert!(!format!("{sqlstate:?} {constraint:?} {kind}").contains(secret));
    }

    #[test]
    fn provider_registration_diagnostics_bound_non_database_errors() {
        let (sqlstate, constraint, kind) =
            provider_registration_error_fields(&sqlx::Error::PoolTimedOut);
        assert_eq!(sqlstate, None);
        assert_eq!(constraint, None);
        assert_eq!(kind, "pool_timeout");
    }
}
