//! SQLite persistence adapter for the O3K store.

//! This module owns the stable SqliteStore facade and assembles the
//! responsibility-oriented SQLite implementation modules.

use sqlx::SqlitePool;
use std::sync::Arc;

mod audit_store;
mod backup_inspection;
mod bootstrap;
mod building_block;
mod composition;
mod core;
mod helpers;
mod identity;
mod image;
pub mod issuer_journal;
mod metering;
mod network;
mod network_realm;
mod placement;
mod provider_reference;
mod relationship;
mod remote_enrollment;
mod topology;
mod volume_attachment;

pub(crate) use backup_inspection::{live_catalog_objects, live_tables};
#[cfg(test)]
pub(crate) use core::apply_test_runtime_schema;
pub use helpers::validate_public_key;
pub(crate) use helpers::{
    checked_generation, map_canonical_insert_error, parse_uuid, sqlite_sequence,
    validate_canonical_state, validate_ipv4_cidr, validate_network_intent_transition,
    validate_network_intent_update,
};

#[derive(Clone, Debug)]
pub struct SqliteStore {
    pub(crate) pool: SqlitePool,
    agent_command_projection_lock: Arc<tokio::sync::Mutex<()>>,
}

impl SqliteStore {
    /// Counts non-terminal durable operations grouped by bounded state.
    pub async fn operation_state_counts(
        &self,
    ) -> Result<Vec<(crate::OperationState, u64)>, crate::StoreError> {
        let rows = sqlx::query(
            "SELECT state, COUNT(*) FROM operations WHERE state NOT IN ('succeeded', 'failed') GROUP BY state ORDER BY state",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(crate::StoreError::Database)?;
        let mut counts = Vec::with_capacity(rows.len());
        for row in rows {
            use sqlx::Row as _;
            let state: String = row.try_get(0).map_err(crate::StoreError::Database)?;
            let count: i64 = row.try_get(1).map_err(crate::StoreError::Database)?;
            counts.push((
                crate::OperationState::parse(&state)?,
                u64::try_from(count).unwrap_or(0),
            ));
        }
        Ok(counts)
    }
}
