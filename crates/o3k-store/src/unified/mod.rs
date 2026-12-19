//! Unified O3K store abstraction supporting both SQLite and PostgreSQL backends.

use crate::port::durable::StoreControlRepository;
use std::path::Path;
use uuid::Uuid;

use crate::{
    DatabaseHealth, OperationState, PostgresStore, ResourceRelationshipRecord, SqliteStore,
    StoreError,
};

/// Bounded database connection-pool snapshot used by process metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorePoolMetrics {
    pub backend: &'static str,
    pub total: u32,
    pub idle: u32,
}

mod audit;
mod bootstrap;
mod building_block;
mod composition;
mod compute;
mod coordination;
mod core;
mod governance;
mod identity;
mod image;
mod metering;
mod network;
mod placement;
mod policy;
mod quota;
mod relationship;
mod remote_enrollment;
mod storage;
mod topology;
mod volume_attachment;

#[derive(Clone, Debug)]
pub enum O3kStore {
    Sqlite(SqliteStore),
    Postgres(PostgresStore),
}

impl O3kStore {
    #[must_use]
    pub fn backend_name(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "sqlite",
            Self::Postgres(_) => "postgresql",
        }
    }

    pub async fn connect_sqlite_file(path: &Path) -> Result<Self, StoreError> {
        let store = SqliteStore::connect_file(path).await?;
        Ok(Self::Sqlite(store))
    }

    pub async fn connect_sqlite_memory() -> Result<Self, StoreError> {
        let store = SqliteStore::connect("sqlite::memory:").await?;
        Ok(Self::Sqlite(store))
    }

    pub async fn connect_postgres(url: &str) -> Result<Self, StoreError> {
        let store = PostgresStore::connect(url).await?;
        Ok(Self::Postgres(store))
    }

    pub async fn database_health(&self) -> Result<DatabaseHealth, StoreError> {
        match self {
            Self::Sqlite(s) => s.database_health().await,
            Self::Postgres(s) => s.database_health().await,
        }
    }

    pub async fn readiness_check(&self) -> Result<(), StoreError> {
        match self {
            Self::Sqlite(s) => s.readiness_check().await,
            Self::Postgres(s) => s.readiness_check().await,
        }
    }

    /// Returns the current bounded pool connection counts without exposing
    /// connection strings or database identities.
    #[must_use]
    pub fn pool_metrics(&self) -> StorePoolMetrics {
        let (backend, total, idle) = match self {
            Self::Sqlite(s) => (
                "sqlite",
                s.pool.size(),
                u32::try_from(s.pool.num_idle()).unwrap_or(u32::MAX),
            ),
            Self::Postgres(s) => (
                "postgresql",
                s.pool.size(),
                u32::try_from(s.pool.num_idle()).unwrap_or(u32::MAX),
            ),
        };
        StorePoolMetrics {
            backend,
            total,
            idle: idle.min(total),
        }
    }

    /// Counts non-terminal durable operations grouped by bounded state.
    pub async fn operation_state_counts(&self) -> Result<Vec<(OperationState, u64)>, StoreError> {
        match self {
            Self::Sqlite(s) => s.operation_state_counts().await,
            Self::Postgres(s) => s.operation_state_counts().await,
        }
    }

    pub async fn reserve_relationship(
        &self,
        record: &ResourceRelationshipRecord,
    ) -> Result<ResourceRelationshipRecord, StoreError> {
        match self {
            Self::Sqlite(store) => store.reserve_relationship(record).await,
            Self::Postgres(store) => store.reserve_relationship(record).await,
        }
    }

    pub async fn get_relationship(
        &self,
        parent: Uuid,
        slot: &str,
    ) -> Result<ResourceRelationshipRecord, StoreError> {
        match self {
            Self::Sqlite(store) => store.get_relationship(parent, slot).await,
            Self::Postgres(store) => store.get_relationship(parent, slot).await,
        }
    }

    pub async fn list_relationships(
        &self,
        parent: Uuid,
    ) -> Result<Vec<ResourceRelationshipRecord>, StoreError> {
        match self {
            Self::Sqlite(store) => store.list_relationships(parent).await,
            Self::Postgres(store) => store.list_relationships(parent).await,
        }
    }

    /// Dispatch the bounded relationship page to the concrete database store.
    /// This inherent method is intentionally distinct from the repository
    /// trait adapter so trait calls cannot recurse through the adapter.
    pub async fn list_relationships_page(
        &self,
        parent: Uuid,
        after_slot: Option<&str>,
        limit: u32,
    ) -> Result<Vec<ResourceRelationshipRecord>, StoreError> {
        match self {
            Self::Sqlite(store) => {
                store
                    .list_relationships_page(parent, after_slot, limit)
                    .await
            }
            Self::Postgres(store) => {
                store
                    .list_relationships_page(parent, after_slot, limit)
                    .await
            }
        }
    }

    pub async fn bind_relationship(
        &self,
        parent: Uuid,
        slot: &str,
        child: Uuid,
        child_operation: Uuid,
    ) -> Result<ResourceRelationshipRecord, StoreError> {
        match self {
            Self::Sqlite(store) => {
                store
                    .bind_relationship(parent, slot, child, child_operation)
                    .await
            }
            Self::Postgres(store) => {
                store
                    .bind_relationship(parent, slot, child, child_operation)
                    .await
            }
        }
    }

    pub async fn set_relationship_state(
        &self,
        parent: Uuid,
        slot: &str,
        state: &str,
    ) -> Result<ResourceRelationshipRecord, StoreError> {
        match self {
            Self::Sqlite(store) => store.set_relationship_state(parent, slot, state).await,
            Self::Postgres(store) => store.set_relationship_state(parent, slot, state).await,
        }
    }
}
