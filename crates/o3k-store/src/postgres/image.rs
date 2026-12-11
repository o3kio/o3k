use async_trait::async_trait;
use sqlx::Row;
use uuid::Uuid;

use crate::{
    ImageMetadataRecord, ImagePublicationRecord, ImageReceivingRecord, ImageRepository, StoreError,
};

use super::{
    PostgresStore,
    helpers::{map_pg_error, parse_pg_image},
};

#[async_trait]
impl ImageRepository for PostgresStore {
    async fn create_image_receiving(&self, r: &ImageReceivingRecord) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO image_receiving (upload_id,image_id,project_id,temporary_path,final_path,expected_size,expected_checksum,file_device,file_inode) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)").bind(r.upload_id).bind(r.image_id).bind(&r.project_id).bind(&r.temporary_path).bind(&r.final_path).bind(r.expected_size.map(|v| i64::try_from(v).unwrap_or(i64::MAX))).bind(&r.expected_checksum).bind(r.file_device.map(|v| i64::try_from(v).unwrap_or(i64::MAX))).bind(r.file_inode.map(|v| i64::try_from(v).unwrap_or(i64::MAX))).execute(&self.pool).await.map_err(map_pg_error)?;
        Ok(())
    }
    async fn delete_image_receiving(
        &self,
        project_id: &str,
        upload_id: &Uuid,
    ) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM image_receiving WHERE upload_id=$1 AND project_id=$2")
            .bind(upload_id)
            .bind(project_id)
            .execute(&self.pool)
            .await
            .map_err(map_pg_error)?;
        Ok(())
    }
    async fn list_image_receiving(&self) -> Result<Vec<ImageReceivingRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT upload_id,image_id,project_id,temporary_path,final_path,expected_size,expected_checksum,file_device,file_inode FROM image_receiving",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_error)?;
        rows.into_iter()
            .map(|row| {
                Ok(ImageReceivingRecord {
                    upload_id: row.try_get("upload_id").map_err(map_pg_error)?,
                    image_id: row.try_get("image_id").map_err(map_pg_error)?,
                    project_id: row.try_get("project_id").map_err(map_pg_error)?,
                    temporary_path: row.try_get("temporary_path").map_err(map_pg_error)?,
                    final_path: row.try_get("final_path").map_err(map_pg_error)?,
                    expected_size: row
                        .try_get::<Option<i64>, _>("expected_size")
                        .map_err(map_pg_error)?
                        .map(|v| {
                            u64::try_from(v)
                                .map_err(|_| StoreError::Corrupt("negative receiving size".into()))
                        })
                        .transpose()?,
                    expected_checksum: row.try_get("expected_checksum").map_err(map_pg_error)?,
                    file_device: row
                        .try_get::<Option<i64>, _>("file_device")
                        .map_err(map_pg_error)?
                        .map(|v| {
                            u64::try_from(v).map_err(|_| {
                                StoreError::Corrupt("negative receiving device".into())
                            })
                        })
                        .transpose()?,
                    file_inode: row
                        .try_get::<Option<i64>, _>("file_inode")
                        .map_err(map_pg_error)?
                        .map(|v| {
                            u64::try_from(v)
                                .map_err(|_| StoreError::Corrupt("negative receiving inode".into()))
                        })
                        .transpose()?,
                })
            })
            .collect()
    }
    async fn create_image_publication(&self, p: &ImagePublicationRecord) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO image_publication (upload_id,image_id,project_id,temporary_path,final_path,checksum,size,quota_reservation_id,phase) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)").bind(p.upload_id).bind(p.image_id).bind(&p.project_id).bind(&p.temporary_path).bind(&p.final_path).bind(&p.checksum).bind(i64::try_from(p.size).map_err(|_| StoreError::Corrupt("image size exceeds PostgreSQL range".into()))?).bind(&p.quota_reservation_id).bind(&p.phase).execute(&self.pool).await.map_err(map_pg_error)?;
        Ok(())
    }
    async fn get_image_publication(
        &self,
        project_id: &str,
        upload_id: &Uuid,
    ) -> Result<Option<ImagePublicationRecord>, StoreError> {
        let row=sqlx::query("SELECT upload_id,image_id,project_id,temporary_path,final_path,checksum,size,quota_reservation_id,phase FROM image_publication WHERE upload_id=$1 AND project_id=$2").bind(upload_id).bind(project_id).fetch_optional(&self.pool).await.map_err(StoreError::Database)?;
        row.map(|r| {
            Ok(ImagePublicationRecord {
                upload_id: r.try_get("upload_id").map_err(StoreError::Database)?,
                image_id: r.try_get("image_id").map_err(StoreError::Database)?,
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
    async fn list_pending_image_publications(
        &self,
    ) -> Result<Vec<ImagePublicationRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT upload_id,project_id FROM image_publication WHERE phase != 'activated'",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let p = self
                .get_image_publication(
                    &r.try_get::<String, _>("project_id")
                        .map_err(StoreError::Database)?,
                    &r.try_get("upload_id").map_err(StoreError::Database)?,
                )
                .await?
                .ok_or_else(|| StoreError::Corrupt("publication disappeared".into()))?;
            out.push(p);
        }
        Ok(out)
    }
    async fn transition_image_publication(
        &self,
        project_id: &str,
        upload_id: &Uuid,
        from_phase: &str,
        to_phase: &str,
    ) -> Result<(), StoreError> {
        let n=sqlx::query("UPDATE image_publication SET phase=$1 WHERE upload_id=$2 AND project_id=$3 AND phase=$4").bind(to_phase).bind(upload_id).bind(project_id).bind(from_phase).execute(&self.pool).await.map_err(StoreError::Database)?.rows_affected();
        if n == 0 {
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
    async fn insert_image(&self, image: &ImageMetadataRecord) -> Result<(), StoreError> {
        let id_str = image.id.to_string();
        sqlx::query(
            "INSERT INTO image_metadata (id, name, project_id, status, visibility, container_format, disk_format, size, checksum)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&id_str)
        .bind(&image.name)
        .bind(&image.project_id)
        .bind(&image.status)
        .bind(&image.visibility)
        .bind(&image.container_format)
        .bind(&image.disk_format)
        .bind(image.size)
        .bind(&image.checksum)
        .execute(&self.pool)
        .await
        .map_err(map_pg_error)?;
        Ok(())
    }

    async fn list_images(&self, project_id: &str) -> Result<Vec<ImageMetadataRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT * FROM image_metadata
             WHERE (project_id = $1 OR visibility = 'public') AND status != 'deleted'
             ORDER BY id",
        )
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        rows.iter().map(parse_pg_image).collect()
    }

    async fn list_queued_images(&self) -> Result<Vec<ImageMetadataRecord>, StoreError> {
        let rows = sqlx::query("SELECT * FROM image_metadata WHERE status = 'queued' ORDER BY id")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        rows.iter().map(parse_pg_image).collect()
    }

    async fn list_pending_image_create_operations(&self) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query("SELECT operation_id FROM quota_reservations WHERE state = 'pending' AND operation_id LIKE 'o3k:image:create:%'")
            .fetch_all(&self.pool)
            .await
            .map_err(map_pg_error)?;
        rows.into_iter()
            .map(|row| row.try_get("operation_id").map_err(map_pg_error))
            .collect()
    }

    async fn get_image(
        &self,
        project_id: &str,
        id: &Uuid,
    ) -> Result<Option<ImageMetadataRecord>, StoreError> {
        let id_str = id.to_string();
        let row = sqlx::query(
            "SELECT * FROM image_metadata
             WHERE id = $1 AND (project_id = $2 OR visibility = 'public') AND status != 'deleted'",
        )
        .bind(&id_str)
        .bind(project_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        row.map(|r| parse_pg_image(&r)).transpose()
    }

    async fn activate_image(
        &self,
        project_id: &str,
        id: &Uuid,
        size: u64,
        checksum: &str,
    ) -> Result<ImageMetadataRecord, StoreError> {
        let id_str = id.to_string();
        let res = sqlx::query(
            "UPDATE image_metadata
             SET status = 'active', size = $1, checksum = $2
             WHERE id = $3 AND project_id = $4 AND status != 'deleted'",
        )
        .bind(size as i64)
        .bind(checksum)
        .bind(&id_str)
        .bind(project_id)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        if res.rows_affected() == 0 {
            return Err(StoreError::ImageNotFound);
        }

        self.get_image(project_id, id)
            .await?
            .ok_or(StoreError::ImageNotFound)
    }

    async fn delete_image(&self, project_id: &str, id: &Uuid) -> Result<(), StoreError> {
        let id_str = id.to_string();
        let res = sqlx::query(
            "UPDATE image_metadata
             SET status = 'deleted'
             WHERE id = $1 AND project_id = $2 AND status != 'deleted'",
        )
        .bind(&id_str)
        .bind(project_id)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        if res.rows_affected() == 0 {
            return Err(StoreError::ImageNotFound);
        }
        Ok(())
    }
}
