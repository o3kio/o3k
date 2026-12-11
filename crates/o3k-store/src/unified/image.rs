use async_trait::async_trait;
use uuid::Uuid;

use crate::{
    ImageMetadataRecord, ImagePublicationRecord, ImageReceivingRecord, ImageRepository, StoreError,
};

use super::O3kStore;

#[async_trait]
impl ImageRepository for O3kStore {
    async fn create_image_receiving(&self, r: &ImageReceivingRecord) -> Result<(), StoreError> {
        match self {
            Self::Sqlite(s) => s.create_image_receiving(r).await,
            Self::Postgres(s) => s.create_image_receiving(r).await,
        }
    }
    async fn delete_image_receiving(
        &self,
        project_id: &str,
        upload_id: &Uuid,
    ) -> Result<(), StoreError> {
        match self {
            Self::Sqlite(s) => s.delete_image_receiving(project_id, upload_id).await,
            Self::Postgres(s) => s.delete_image_receiving(project_id, upload_id).await,
        }
    }
    async fn list_image_receiving(&self) -> Result<Vec<ImageReceivingRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.list_image_receiving().await,
            Self::Postgres(s) => s.list_image_receiving().await,
        }
    }
    async fn create_image_publication(&self, p: &ImagePublicationRecord) -> Result<(), StoreError> {
        match self {
            Self::Sqlite(s) => s.create_image_publication(p).await,
            Self::Postgres(s) => s.create_image_publication(p).await,
        }
    }
    async fn get_image_publication(
        &self,
        project_id: &str,
        upload_id: &Uuid,
    ) -> Result<Option<ImagePublicationRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_image_publication(project_id, upload_id).await,
            Self::Postgres(s) => s.get_image_publication(project_id, upload_id).await,
        }
    }
    async fn list_pending_image_publications(
        &self,
    ) -> Result<Vec<ImagePublicationRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.list_pending_image_publications().await,
            Self::Postgres(s) => s.list_pending_image_publications().await,
        }
    }
    async fn transition_image_publication(
        &self,
        project_id: &str,
        upload_id: &Uuid,
        from_phase: &str,
        to_phase: &str,
    ) -> Result<(), StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.transition_image_publication(project_id, upload_id, from_phase, to_phase)
                    .await
            }
            Self::Postgres(s) => {
                s.transition_image_publication(project_id, upload_id, from_phase, to_phase)
                    .await
            }
        }
    }
    async fn insert_image(&self, image: &ImageMetadataRecord) -> Result<(), StoreError> {
        match self {
            Self::Sqlite(s) => s.insert_image(image).await,
            Self::Postgres(s) => s.insert_image(image).await,
        }
    }

    async fn list_images(&self, project_id: &str) -> Result<Vec<ImageMetadataRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.list_images(project_id).await,
            Self::Postgres(s) => s.list_images(project_id).await,
        }
    }

    async fn list_queued_images(&self) -> Result<Vec<ImageMetadataRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.list_queued_images().await,
            Self::Postgres(s) => s.list_queued_images().await,
        }
    }

    async fn list_pending_image_create_operations(&self) -> Result<Vec<String>, StoreError> {
        match self {
            Self::Sqlite(s) => s.list_pending_image_create_operations().await,
            Self::Postgres(s) => s.list_pending_image_create_operations().await,
        }
    }

    async fn get_image(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<ImageMetadataRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_image(project_id, id).await,
            Self::Postgres(s) => s.get_image(project_id, id).await,
        }
    }

    async fn activate_image(
        &self,
        project_id: &str,
        id: &Uuid,
        size: u64,
        checksum: &str,
    ) -> Result<ImageMetadataRecord, StoreError> {
        match self {
            Self::Sqlite(s) => s.activate_image(project_id, id, size, checksum).await,
            Self::Postgres(s) => s.activate_image(project_id, id, size, checksum).await,
        }
    }

    async fn delete_image(&self, project_id: &str, id: &Uuid) -> Result<(), StoreError> {
        match self {
            Self::Sqlite(s) => s.delete_image(project_id, id).await,
            Self::Postgres(s) => s.delete_image(project_id, id).await,
        }
    }
}
