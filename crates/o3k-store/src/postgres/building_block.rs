use async_trait::async_trait;
use sqlx::Row;

use super::PostgresStore;
use crate::adapter_common::building_block_row;
use crate::{BuildingBlockRecord, BuildingBlockRepository, StoreError};

building_block_row!(sqlx::postgres::PgRow);

impl PostgresStore {
    pub async fn get_building_block(
        &self,
        id: &str,
    ) -> Result<Option<BuildingBlockRecord>, StoreError> {
        sqlx::query("SELECT * FROM building_blocks WHERE block_id=$1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .as_ref()
            .map(record)
            .transpose()
    }
    pub async fn list_building_blocks(&self) -> Result<Vec<BuildingBlockRecord>, StoreError> {
        sqlx::query("SELECT * FROM building_blocks ORDER BY block_id")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .iter()
            .map(record)
            .collect()
    }
    async fn upsert_block(
        &self,
        block: &BuildingBlockRecord,
        expected: Option<u64>,
        audit: Option<&crate::AuditEventRecord>,
    ) -> Result<BuildingBlockRecord, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let current: Option<i64> = sqlx::query_scalar(
            "SELECT generation FROM building_blocks WHERE block_id=$1 FOR UPDATE",
        )
        .bind(&block.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(StoreError::Database)?;
        if current.map(|v| v as u64) != expected && !(current.is_none() && expected.is_none()) {
            return Err(StoreError::StaleGeneration);
        }
        sqlx::query("INSERT INTO building_blocks(block_id,generation,state,execution_identity,resource_provider_ids,failure_domain_id,cloud_profile_id,drain_blockers,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(block_id) DO UPDATE SET generation=EXCLUDED.generation,state=EXCLUDED.state,execution_identity=EXCLUDED.execution_identity,resource_provider_ids=EXCLUDED.resource_provider_ids,failure_domain_id=EXCLUDED.failure_domain_id,cloud_profile_id=EXCLUDED.cloud_profile_id,drain_blockers=EXCLUDED.drain_blockers,updated_at=EXCLUDED.updated_at")
            .bind(&block.id)
            .bind(i64::try_from(block.generation).map_err(|_| StoreError::Corrupt("building block generation overflow".into()))?)
            .bind(&block.state)
            .bind(&block.execution_identity)
            .bind(&block.resource_provider_ids)
            .bind(&block.failure_domain_id)
            .bind(&block.cloud_profile_id)
            .bind(&block.drain_blockers)
            .bind(&block.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if let Some(audit) = audit {
            super::audit_store::insert_audit_event_tx(&mut tx, audit).await?;
        }
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(block.clone())
    }
}

#[async_trait]
impl BuildingBlockRepository for PostgresStore {
    async fn get_building_block(
        &self,
        id: &str,
    ) -> Result<Option<BuildingBlockRecord>, StoreError> {
        self.get_building_block(id).await
    }
    async fn list_building_blocks(&self) -> Result<Vec<BuildingBlockRecord>, StoreError> {
        self.list_building_blocks().await
    }
    async fn upsert_building_block(
        &self,
        block: &BuildingBlockRecord,
        expected: Option<u64>,
    ) -> Result<BuildingBlockRecord, StoreError> {
        self.upsert_block(block, expected, None).await
    }
    async fn upsert_building_block_with_audit(
        &self,
        block: &BuildingBlockRecord,
        expected: Option<u64>,
        audit: &crate::AuditEventRecord,
    ) -> Result<BuildingBlockRecord, StoreError> {
        self.upsert_block(block, expected, Some(audit)).await
    }
}
