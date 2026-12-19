use async_trait::async_trait;
use uuid::Uuid;

use crate::{
    CanonicalAddressRealmRecord, CanonicalOperationLifecycleUpdate, CanonicalRealmBindingRecord,
    CanonicalRealmRepository, StoreError,
};

use super::SqliteStore;

#[async_trait]
impl CanonicalRealmRepository for SqliteStore {
    async fn insert_canonical_realm(
        &self,
        realm: &CanonicalAddressRealmRecord,
    ) -> Result<(), StoreError> {
        self.insert_canonical_realm(realm).await
    }
    async fn get_canonical_realm(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<CanonicalAddressRealmRecord>, StoreError> {
        self.get_canonical_realm(project_id, id).await
    }
    async fn list_canonical_realms(
        &self,
        project_id: &str,
        network_id: &Uuid,
    ) -> Result<Vec<CanonicalAddressRealmRecord>, StoreError> {
        self.list_canonical_realms(project_id, network_id).await
    }

    async fn list_active_canonical_realms(
        &self,
    ) -> Result<Vec<CanonicalAddressRealmRecord>, StoreError> {
        self.list_active_canonical_realms().await
    }

    async fn list_deleting_canonical_realms(
        &self,
    ) -> Result<Vec<CanonicalAddressRealmRecord>, StoreError> {
        self.list_deleting_canonical_realms().await
    }
    async fn begin_canonical_realm_deletion(
        &self,
        project_id: &str,
        realm_id: &Uuid,
        expected_generation: u64,
    ) -> Result<CanonicalAddressRealmRecord, StoreError> {
        self.begin_canonical_realm_deletion(project_id, realm_id, expected_generation)
            .await
    }
    async fn advance_canonical_realm_generation(
        &self,
        project_id: &str,
        realm_id: &Uuid,
        expected_generation: u64,
    ) -> Result<CanonicalAddressRealmRecord, StoreError> {
        self.advance_canonical_realm_generation(project_id, realm_id, expected_generation)
            .await
    }

    async fn finalize_realm_cleanup(
        &self,
        project_id: &str,
        realm_id: &Uuid,
        expected_generation: u64,
        operation_id: Uuid,
        lifecycle: &CanonicalOperationLifecycleUpdate,
    ) -> Result<(), StoreError> {
        self.finalize_realm_cleanup(
            project_id,
            realm_id,
            expected_generation,
            operation_id,
            lifecycle,
        )
        .await
    }
    async fn list_canonical_realm_bindings(
        &self,
        realm_id: &Uuid,
    ) -> Result<Vec<CanonicalRealmBindingRecord>, StoreError> {
        self.list_canonical_realm_bindings(realm_id).await
    }
    async fn insert_canonical_realm_binding(
        &self,
        binding: &CanonicalRealmBindingRecord,
    ) -> Result<(), StoreError> {
        self.insert_canonical_realm_binding(binding).await
    }
    async fn get_canonical_realm_binding(
        &self,
        fabric_domain_id: &str,
        realm_id: &Uuid,
    ) -> Result<Option<CanonicalRealmBindingRecord>, StoreError> {
        self.get_canonical_realm_binding(fabric_domain_id, realm_id)
            .await
    }
    async fn delete_canonical_realm_binding(
        &self,
        binding: &CanonicalRealmBindingRecord,
        expected_realm_generation: u64,
    ) -> Result<(), StoreError> {
        self.delete_canonical_realm_binding(binding, expected_realm_generation)
            .await
    }
    async fn delete_canonical_realm(
        &self,
        project_id: &str,
        realm_id: &Uuid,
    ) -> Result<(), StoreError> {
        self.delete_canonical_realm(project_id, realm_id).await
    }
}
