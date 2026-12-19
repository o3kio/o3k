use async_trait::async_trait;
use sqlx::Row;
use uuid::Uuid;

use crate::{ProviderReference, ProviderReferenceRepository, StoreError};

use super::PostgresStore;

#[async_trait]
impl ProviderReferenceRepository for PostgresStore {
    async fn attach_provider_reference(
        &self,
        reference: &ProviderReference,
    ) -> Result<(), StoreError> {
        let resource_id_str = reference.resource_id.to_string();
        let res = sqlx::query(
            "INSERT INTO provider_refs (resource_id, provider_name, provider_resource_id)
             VALUES ($1, $2, $3)",
        )
        .bind(&resource_id_str)
        .bind(&reference.provider_name)
        .bind(&reference.provider_resource_id)
        .execute(&self.pool)
        .await;

        match res {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(err)) if err.code().as_deref() == Some("23505") => {
                Err(StoreError::ProviderReferenceAlreadyExists)
            }
            Err(err) => Err(StoreError::Database(err)),
        }
    }

    async fn get_provider_reference(
        &self,
        resource_id: Uuid,
        provider_name: &str,
    ) -> Result<ProviderReference, StoreError> {
        let resource_id_str = resource_id.to_string();
        let row = sqlx::query(
            "SELECT * FROM provider_refs WHERE resource_id = $1 AND provider_name = $2",
        )
        .bind(&resource_id_str)
        .bind(provider_name)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        match row {
            Some(row) => Ok(ProviderReference {
                resource_id,
                provider_name: row.get("provider_name"),
                provider_resource_id: row.get("provider_resource_id"),
            }),
            None => Err(StoreError::ProviderReferenceNotFound),
        }
    }
}
