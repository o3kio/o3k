use super::{SqliteStore, helpers::image_metadata_from_row};
use async_trait::async_trait;
use sqlx::Row;
use uuid::Uuid;

use crate::{
    ImageMetadataRecord, ImagePublicationRecord, ImageReceivingRecord, ImageRepository, StoreError,
};

impl SqliteStore {
    pub async fn create_image_receiving(&self, r: &ImageReceivingRecord) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO image_receiving (upload_id,image_id,project_id,temporary_path,final_path,expected_size,expected_checksum,file_device,file_inode) VALUES (?,?,?,?,?,?,?,?,?)").bind(r.upload_id.to_string()).bind(r.image_id.to_string()).bind(&r.project_id).bind(&r.temporary_path).bind(&r.final_path).bind(r.expected_size.map(|v| i64::try_from(v).unwrap_or(i64::MAX))).bind(&r.expected_checksum).bind(r.file_device.map(|v| i64::try_from(v).unwrap_or(i64::MAX))).bind(r.file_inode.map(|v| i64::try_from(v).unwrap_or(i64::MAX))).execute(&self.pool).await.map_err(StoreError::Database)?;
        Ok(())
    }
    pub async fn delete_image_receiving(
        &self,
        project_id: &str,
        upload_id: &Uuid,
    ) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM image_receiving WHERE upload_id=? AND project_id=?")
            .bind(upload_id.to_string())
            .bind(project_id)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }
    pub async fn list_image_receiving(&self) -> Result<Vec<ImageReceivingRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT upload_id,image_id,project_id,temporary_path,final_path,expected_size,expected_checksum,file_device,file_inode FROM image_receiving",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        rows.into_iter()
            .map(|row| {
                Ok(ImageReceivingRecord {
                    upload_id: Uuid::parse_str(
                        row.try_get("upload_id").map_err(StoreError::Database)?,
                    )
                    .map_err(|e| StoreError::Corrupt(e.to_string()))?,
                    image_id: Uuid::parse_str(
                        row.try_get("image_id").map_err(StoreError::Database)?,
                    )
                    .map_err(|e| StoreError::Corrupt(e.to_string()))?,
                    project_id: row.try_get("project_id").map_err(StoreError::Database)?,
                    temporary_path: row
                        .try_get("temporary_path")
                        .map_err(StoreError::Database)?,
                    final_path: row.try_get("final_path").map_err(StoreError::Database)?,
                    expected_size: row
                        .try_get::<Option<i64>, _>("expected_size")
                        .map_err(StoreError::Database)?
                        .map(|v| {
                            u64::try_from(v)
                                .map_err(|_| StoreError::Corrupt("negative receiving size".into()))
                        })
                        .transpose()?,
                    expected_checksum: row
                        .try_get("expected_checksum")
                        .map_err(StoreError::Database)?,
                    file_device: row
                        .try_get::<Option<i64>, _>("file_device")
                        .map_err(StoreError::Database)?
                        .map(|v| {
                            u64::try_from(v).map_err(|_| {
                                StoreError::Corrupt("negative receiving device".into())
                            })
                        })
                        .transpose()?,
                    file_inode: row
                        .try_get::<Option<i64>, _>("file_inode")
                        .map_err(StoreError::Database)?
                        .map(|v| {
                            u64::try_from(v).map_err(|_| {
                                StoreError::Corrupt("negative receiving device".into())
                            })
                        })
                        .transpose()?,
                })
            })
            .collect()
    }
    pub async fn create_image_publication(
        &self,
        p: &ImagePublicationRecord,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO image_publication (upload_id,image_id,project_id,temporary_path,final_path,checksum,size,quota_reservation_id,phase) VALUES (?,?,?,?,?,?,?,?,?)")
            .bind(p.upload_id.to_string()).bind(p.image_id.to_string()).bind(&p.project_id).bind(&p.temporary_path).bind(&p.final_path).bind(&p.checksum)
            .bind(i64::try_from(p.size).map_err(|_| StoreError::Corrupt("image size exceeds SQLite range".into()))?).bind(&p.quota_reservation_id).bind(&p.phase)
            .execute(&self.pool).await.map_err(StoreError::Database)?;
        Ok(())
    }
    pub async fn get_image_publication(
        &self,
        project_id: &str,
        upload_id: &Uuid,
    ) -> Result<Option<ImagePublicationRecord>, StoreError> {
        let row = sqlx::query("SELECT upload_id,image_id,project_id,temporary_path,final_path,checksum,size,quota_reservation_id,phase FROM image_publication WHERE upload_id=? AND project_id=?").bind(upload_id.to_string()).bind(project_id).fetch_optional(&self.pool).await.map_err(StoreError::Database)?;
        row.map(|r| {
            let parse = |name: &str| {
                Uuid::parse_str(
                    r.try_get::<String, _>(name)
                        .map_err(StoreError::Database)?
                        .as_str(),
                )
                .map_err(|_| StoreError::Corrupt(format!("invalid {name}")))
            };
            Ok(ImagePublicationRecord {
                upload_id: parse("upload_id")?,
                image_id: parse("image_id")?,
                project_id: r.try_get("project_id").map_err(StoreError::Database)?,
                temporary_path: r.try_get("temporary_path").map_err(StoreError::Database)?,
                final_path: r.try_get("final_path").map_err(StoreError::Database)?,
                checksum: r.try_get("checksum").map_err(StoreError::Database)?,
                size: u64::try_from(r.try_get::<i64, _>("size").map_err(StoreError::Database)?)
                    .map_err(|_| StoreError::Corrupt("negative image size".into()))?,
                quota_reservation_id: r
                    .try_get("quota_reservation_id")
                    .map_err(StoreError::Database)?,
                phase: r.try_get("phase").map_err(StoreError::Database)?,
            })
        })
        .transpose()
    }
    pub async fn list_pending_image_publications(
        &self,
    ) -> Result<Vec<ImagePublicationRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT upload_id,project_id FROM image_publication WHERE phase != 'activated'",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id = Uuid::parse_str(
                row.try_get::<String, _>("upload_id")
                    .map_err(StoreError::Database)?
                    .as_str(),
            )
            .map_err(|_| StoreError::Corrupt("invalid upload id".into()))?;
            out.push(
                self.get_image_publication(
                    &row.try_get::<String, _>("project_id")
                        .map_err(StoreError::Database)?,
                    &id,
                )
                .await?
                .ok_or_else(|| StoreError::Corrupt("publication disappeared".into()))?,
            );
        }
        Ok(out)
    }
    pub async fn transition_image_publication(
        &self,
        project_id: &str,
        upload_id: &Uuid,
        from_phase: &str,
        to_phase: &str,
    ) -> Result<(), StoreError> {
        let result = sqlx::query(
            "UPDATE image_publication SET phase=? WHERE upload_id=? AND project_id=? AND phase=?",
        )
        .bind(to_phase)
        .bind(upload_id.to_string())
        .bind(project_id)
        .bind(from_phase)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        if result.rows_affected() == 0 {
            if self
                .get_image_publication(project_id, upload_id)
                .await?
                .is_some_and(|p| p.phase == to_phase)
            {
                return Ok(());
            }
            return Err(StoreError::ImageNotFound);
        }
        Ok(())
    }
    pub async fn insert_image(&self, image: &ImageMetadataRecord) -> Result<(), StoreError> {
        let result = sqlx::query(
            "INSERT INTO image_metadata (id, name, project_id, status, visibility, container_format, disk_format, size, checksum) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(image.id.to_string())
        .bind(&image.name)
        .bind(&image.project_id)
        .bind(&image.status)
        .bind(&image.visibility)
        .bind(&image.container_format)
        .bind(&image.disk_format)
        .bind(image.size)
        .bind(&image.checksum)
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

    pub async fn list_images(
        &self,
        project_id: &str,
    ) -> Result<Vec<ImageMetadataRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, project_id, status, visibility, container_format, disk_format, size, checksum FROM image_metadata WHERE project_id = ? ORDER BY name ASC",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        rows.iter().map(image_metadata_from_row).collect()
    }

    pub async fn list_queued_images(&self) -> Result<Vec<ImageMetadataRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, project_id, status, visibility, container_format, disk_format, size, checksum FROM image_metadata WHERE status = 'queued' ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        rows.iter().map(image_metadata_from_row).collect()
    }

    pub async fn list_pending_image_create_operations(&self) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query("SELECT operation_id FROM quota_reservations WHERE state = 'pending' AND operation_id LIKE 'o3k:image:create:%'")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        rows.into_iter()
            .map(|row| row.try_get("operation_id").map_err(StoreError::Database))
            .collect()
    }

    pub async fn get_image(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<ImageMetadataRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, project_id, status, visibility, container_format, disk_format, size, checksum FROM image_metadata WHERE id = ? AND project_id = ?",
        )
        .bind(id.to_string())
        .bind(project_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        row.as_ref().map(image_metadata_from_row).transpose()
    }

    pub async fn activate_image(
        &self,
        project_id: &str,
        id: &Uuid,
        size: u64,
        checksum: &str,
    ) -> Result<ImageMetadataRecord, StoreError> {
        let size = i64::try_from(size)
            .map_err(|_| StoreError::Corrupt("image size exceeds SQLite range".to_owned()))?;
        let result = sqlx::query(
            "UPDATE image_metadata SET status = 'active', size = ?, checksum = ? WHERE id = ? AND project_id = ? AND status = 'queued'",
        )
        .bind(size)
        .bind(checksum)
        .bind(id.to_string())
        .bind(project_id)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        if result.rows_affected() == 0 {
            return match self.get_image(project_id, id).await? {
                Some(_) => Err(StoreError::ImageAlreadyActive),
                None => Err(StoreError::ImageNotFound),
            };
        }
        self.get_image(project_id, id)
            .await?
            .ok_or(StoreError::Corrupt("activated image is missing".to_owned()))
    }

    pub async fn delete_image(&self, project_id: &str, id: &Uuid) -> Result<(), StoreError> {
        let result = sqlx::query("DELETE FROM image_metadata WHERE id = ? AND project_id = ?")
            .bind(id.to_string())
            .bind(project_id)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        if result.rows_affected() == 0 {
            Err(StoreError::ImageNotFound)
        } else {
            Ok(())
        }
    }
}

#[async_trait]
impl ImageRepository for SqliteStore {
    async fn list_image_receiving(&self) -> Result<Vec<ImageReceivingRecord>, StoreError> {
        self.list_image_receiving().await
    }
    async fn create_image_receiving(&self, r: &ImageReceivingRecord) -> Result<(), StoreError> {
        self.create_image_receiving(r).await
    }
    async fn delete_image_receiving(
        &self,
        project_id: &str,
        upload_id: &Uuid,
    ) -> Result<(), StoreError> {
        self.delete_image_receiving(project_id, upload_id).await
    }
    async fn create_image_publication(&self, p: &ImagePublicationRecord) -> Result<(), StoreError> {
        self.create_image_publication(p).await
    }
    async fn get_image_publication(
        &self,
        project_id: &str,
        upload_id: &Uuid,
    ) -> Result<Option<ImagePublicationRecord>, StoreError> {
        self.get_image_publication(project_id, upload_id).await
    }
    async fn list_pending_image_publications(
        &self,
    ) -> Result<Vec<ImagePublicationRecord>, StoreError> {
        self.list_pending_image_publications().await
    }
    async fn transition_image_publication(
        &self,
        project_id: &str,
        upload_id: &Uuid,
        from_phase: &str,
        to_phase: &str,
    ) -> Result<(), StoreError> {
        self.transition_image_publication(project_id, upload_id, from_phase, to_phase)
            .await
    }
    async fn insert_image(&self, image: &ImageMetadataRecord) -> Result<(), StoreError> {
        self.insert_image(image).await
    }

    async fn list_images(&self, project_id: &str) -> Result<Vec<ImageMetadataRecord>, StoreError> {
        self.list_images(project_id).await
    }

    async fn list_queued_images(&self) -> Result<Vec<ImageMetadataRecord>, StoreError> {
        self.list_queued_images().await
    }

    async fn list_pending_image_create_operations(&self) -> Result<Vec<String>, StoreError> {
        self.list_pending_image_create_operations().await
    }

    async fn get_image(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<ImageMetadataRecord>, StoreError> {
        self.get_image(project_id, id).await
    }

    async fn activate_image(
        &self,
        project_id: &str,
        id: &Uuid,
        size: u64,
        checksum: &str,
    ) -> Result<ImageMetadataRecord, StoreError> {
        self.activate_image(project_id, id, size, checksum).await
    }

    async fn delete_image(&self, project_id: &str, id: &Uuid) -> Result<(), StoreError> {
        self.delete_image(project_id, id).await
    }
}
