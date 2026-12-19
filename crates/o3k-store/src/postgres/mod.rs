use crate::port::service_repos::CanonicalNetworkRepository;
use std::{str::FromStr, time::Duration};

use sqlx::{
    PgPool, Row,
    postgres::{PgConnectOptions, PgPoolOptions},
};

use crate::{DatabaseHealth, StoreError};

#[derive(Clone, Debug)]
pub struct PostgresStore {
    pub(crate) pool: PgPool,
}

mod audit_store;
pub mod backup;
mod bootstrap;
mod building_block;
mod composition;
mod compute;
mod core;
mod governance;
mod helpers;
mod identity;
mod image;
mod live_catalog;
mod metering;
mod network;
mod network_realm;
mod placement;
mod provider_reference;
mod quota;
mod relationship;
mod remote_enrollment;
mod topology;
mod volume_attachment;

pub(crate) use live_catalog::live_catalog_objects;

impl PostgresStore {
    /// Counts non-terminal durable operations grouped by bounded state.
    pub async fn operation_state_counts(
        &self,
    ) -> Result<Vec<(crate::OperationState, u64)>, StoreError> {
        let rows = sqlx::query(
            "SELECT state, COUNT(*) FROM operations WHERE state NOT IN ('succeeded', 'failed') GROUP BY state ORDER BY state",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        let mut counts = Vec::with_capacity(rows.len());
        for row in rows {
            use sqlx::Row as _;
            let state: String = row.try_get(0).map_err(StoreError::Database)?;
            let count: i64 = row.try_get(1).map_err(StoreError::Database)?;
            counts.push((
                crate::OperationState::parse(&state)?,
                u64::try_from(count).unwrap_or(0),
            ));
        }
        Ok(counts)
    }

    pub async fn connect(database_url: &str) -> Result<Self, StoreError> {
        let options = PgConnectOptions::from_str(database_url).map_err(StoreError::Database)?;
        let pool = PgPoolOptions::new()
            .max_connections(50)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(options)
            .await
            .map_err(StoreError::Database)?;

        let store = Self { pool };
        store.migrate().await?;
        store.backfill_canonical_network_state().await?;
        Ok(store)
    }

    pub async fn connect_pool(pool: PgPool) -> Result<Self, StoreError> {
        let store = Self { pool };
        store.migrate().await?;
        store.backfill_canonical_network_state().await?;
        Ok(store)
    }

    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::migrate!("./migrations_postgres")
            .run(&self.pool)
            .await
            .map_err(StoreError::Migration)
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn database_health(&self) -> Result<DatabaseHealth, StoreError> {
        let row = sqlx::query("SELECT version()")
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        let ver: String = row.get(0);
        Ok(DatabaseHealth {
            status: "ok".to_owned(),
            journal_mode: "postgres".to_owned(),
            foreign_keys: true,
            integrity_check: ver,
            page_count: 0,
            page_size: 0,
            wal_checkpoint_status: None,
        })
    }

    pub async fn readiness_check(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    #[doc(hidden)]
    #[cfg(not(any(test, feature = "fault-injection")))]
    pub async fn clean_tables_for_testing(&self) -> Result<(), StoreError> {
        Err(StoreError::Corrupt(
            "destructive PostgreSQL test helpers are disabled in this build; enable the \
             fault-injection feature for test or evidence builds"
                .into(),
        ))
    }

    #[doc(hidden)]
    #[cfg(any(test, feature = "fault-injection"))]
    pub async fn clean_tables_for_testing(&self) -> Result<(), StoreError> {
        let options = self.pool.connect_options();
        let database = options.get_database().unwrap_or("");
        let purpose = std::env::var("O3K_TEST_DATABASE_PURPOSE").map_err(|_| {
            StoreError::Corrupt(
                "O3K_TEST_DATABASE_PURPOSE must identify the destructive test database".into(),
            )
        })?;
        crate::conformance::assert_destructive_postgres_test_database_name(database, &purpose)
            .map_err(StoreError::Corrupt)?;
        sqlx::query(
            "TRUNCATE TABLE
                resources, operations, canonical_operation_metadata, idempotency_reservations,
                provider_refs, observation_watermarks,
                keypairs, server_keypairs, agent_commands, artifact_transfers,
                image_overlay_ownership, volume_attachments,
                federated_bindings, keystone_domains, keystone_projects, keystone_users, keystone_roles,
                keystone_role_assignments, keystone_services, keystone_endpoints, keystone_regions,
                image_metadata, network_intents, network_networks, network_subnets, network_ports,
                canonical_realm_encapsulation_bindings, canonical_endpoints, canonical_address_pools, canonical_address_realms, canonical_networks,
                network_security_group_bindings, network_security_group_rules, network_security_groups,
                placement_providers, placement_inventories, placement_allocations,
                placement_allocation_resources, placement_allocation_intents, placement_allocation_intent_resources,
                building_blocks,
                quota_limits, quota_reservations, quota_reservation_amounts,
                metering_authority, metering_intervals, metering_aggregates,
                topology_regions, topology_availability_domains, failure_domains, topology_bindings,
                controller_sessions, work_leases, network_plan_work
            CASCADE",
        )
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(())
    }
}
