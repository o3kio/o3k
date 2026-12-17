use super::{SqliteStore, helpers::keypair_from_row};
use async_trait::async_trait;
use sqlx::Row;
use uuid::Uuid;

use crate::{
    FederatedBindingRecord, GovernanceCredentialRecord, IdentityRepository, KeypairRecord,
    KeypairRepository, KeystoneDomainRecord, KeystoneEndpointRecord, KeystoneProjectRecord,
    KeystoneRegionRecord, KeystoneRoleAssignmentRecord, KeystoneRoleRecord, KeystoneServiceRecord,
    KeystoneUserRecord, OperatorAssignmentRecord, StoreError, validate_public_key,
};

impl SqliteStore {
    pub async fn insert_federated_binding(
        &self,
        binding: &FederatedBindingRecord,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO federated_bindings (id, trusted_issuer_id, issuer, subject, principal_id, principal_type, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(&binding.id)
            .bind(&binding.trusted_issuer_id)
            .bind(&binding.issuer)
            .bind(&binding.subject)
            .bind(&binding.principal_id)
            .bind(&binding.principal_type)
            .bind(if binding.enabled { 1 } else { 0 })
            .bind(&binding.created_at)
            .bind(&binding.updated_at)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn find_federated_binding(
        &self,
        trusted_issuer_id: &str,
        subject: &str,
    ) -> Result<Option<FederatedBindingRecord>, StoreError> {
        let row = sqlx::query("SELECT b.id, b.trusted_issuer_id, b.issuer, b.subject, b.principal_id, b.principal_type, b.enabled, b.created_at, b.updated_at FROM federated_bindings b JOIN keystone_users u ON u.id = b.principal_id WHERE b.trusted_issuer_id = ? AND b.subject = ? AND b.enabled = 1 AND u.enabled = 1")
            .bind(trusted_issuer_id)
            .bind(subject)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(row.map(|r| FederatedBindingRecord {
            id: r.get("id"),
            trusted_issuer_id: r.get("trusted_issuer_id"),
            issuer: r.get("issuer"),
            subject: r.get("subject"),
            principal_id: r.get("principal_id"),
            principal_type: r.get("principal_type"),
            enabled: r.get::<i32, _>("enabled") != 0,
            created_at: r.get("created_at"),
            updated_at: r.get("updated_at"),
        }))
    }

    pub async fn list_federated_bindings(&self) -> Result<Vec<FederatedBindingRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, trusted_issuer_id, issuer, subject, principal_id, principal_type, enabled, created_at, updated_at FROM federated_bindings ORDER BY id ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(rows
            .into_iter()
            .map(|r| FederatedBindingRecord {
                id: r.get("id"),
                trusted_issuer_id: r.get("trusted_issuer_id"),
                issuer: r.get("issuer"),
                subject: r.get("subject"),
                principal_id: r.get("principal_id"),
                principal_type: r.get("principal_type"),
                enabled: r.get::<i32, _>("enabled") != 0,
                created_at: r.get("created_at"),
                updated_at: r.get("updated_at"),
            })
            .collect())
    }

    pub async fn set_federated_binding_enabled(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE federated_bindings SET enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
            .bind(if enabled { 1 } else { 0 }).bind(id).execute(&self.pool).await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn insert_operator_assignment(
        &self,
        assignment: &OperatorAssignmentRecord,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO operator_assignments (id, user_id, profile, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(user_id, profile) DO UPDATE SET enabled=excluded.enabled, updated_at=excluded.updated_at")
            .bind(&assignment.id).bind(&assignment.user_id).bind(&assignment.profile)
            .bind(if assignment.enabled { 1 } else { 0 }).bind(&assignment.created_at).bind(&assignment.updated_at)
            .execute(&self.pool).await.map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn list_operator_assignments(
        &self,
    ) -> Result<Vec<OperatorAssignmentRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, user_id, profile, enabled, created_at, updated_at FROM operator_assignments ORDER BY id ASC")
            .fetch_all(&self.pool).await.map_err(StoreError::Database)?;
        Ok(rows
            .into_iter()
            .map(|r| OperatorAssignmentRecord {
                id: r.get("id"),
                user_id: r.get("user_id"),
                profile: r.get("profile"),
                enabled: r.get::<i32, _>("enabled") != 0,
                created_at: r.get("created_at"),
                updated_at: r.get("updated_at"),
            })
            .collect())
    }

    pub async fn set_operator_assignment_enabled(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE operator_assignments SET enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
            .bind(if enabled { 1 } else { 0 }).bind(id).execute(&self.pool).await.map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn insert_keystone_domain(
        &self,
        domain: &KeystoneDomainRecord,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO keystone_domains (id, name, description, enabled, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, description=excluded.description, enabled=excluded.enabled")
            .bind(&domain.id)
            .bind(&domain.name)
            .bind(&domain.description)
            .bind(if domain.enabled { 1 } else { 0 })
            .bind(&domain.created_at)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn get_keystone_domain_by_name(
        &self,
        name: &str,
    ) -> Result<Option<KeystoneDomainRecord>, StoreError> {
        let row = sqlx::query("SELECT id, name, description, enabled, created_at FROM keystone_domains WHERE name = ?")
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(row.map(|r| KeystoneDomainRecord {
            id: r.get("id"),
            name: r.get("name"),
            description: r.get("description"),
            enabled: r.get::<i32, _>("enabled") != 0,
            created_at: r.get("created_at"),
        }))
    }

    pub async fn insert_keystone_project(
        &self,
        project: &KeystoneProjectRecord,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO keystone_projects (id, domain_id, name, description, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, description=excluded.description, enabled=excluded.enabled")
            .bind(&project.id)
            .bind(&project.domain_id)
            .bind(&project.name)
            .bind(&project.description)
            .bind(if project.enabled { 1 } else { 0 })
            .bind(&project.created_at)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn get_keystone_project_by_name(
        &self,
        domain_id: &str,
        name: &str,
    ) -> Result<Option<KeystoneProjectRecord>, StoreError> {
        let row = sqlx::query("SELECT id, domain_id, name, description, enabled, created_at FROM keystone_projects WHERE domain_id = ? AND name = ?")
            .bind(domain_id)
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(row.map(|r| KeystoneProjectRecord {
            id: r.get("id"),
            domain_id: r.get("domain_id"),
            name: r.get("name"),
            description: r.get("description"),
            enabled: r.get::<i32, _>("enabled") != 0,
            created_at: r.get("created_at"),
        }))
    }

    pub async fn insert_keystone_user(&self, user: &KeystoneUserRecord) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO keystone_users (id, domain_id, name, password_hash, email, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET password_hash=excluded.password_hash, enabled=excluded.enabled")
            .bind(&user.id)
            .bind(&user.domain_id)
            .bind(&user.name)
            .bind(&user.password_hash)
            .bind(&user.email)
            .bind(if user.enabled { 1 } else { 0 })
            .bind(&user.created_at)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn get_keystone_user_by_name(
        &self,
        name: &str,
    ) -> Result<Option<KeystoneUserRecord>, StoreError> {
        let row = sqlx::query("SELECT id, domain_id, name, password_hash, email, enabled, created_at FROM keystone_users WHERE name = ?")
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(row.map(|r| KeystoneUserRecord {
            id: r.get("id"),
            domain_id: r.get("domain_id"),
            name: r.get("name"),
            password_hash: r.get("password_hash"),
            email: r.get("email"),
            enabled: r.get::<i32, _>("enabled") != 0,
            created_at: r.get("created_at"),
        }))
    }

    pub async fn insert_keystone_role(&self, role: &KeystoneRoleRecord) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO keystone_roles (id, name, description, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, description=excluded.description")
            .bind(&role.id)
            .bind(&role.name)
            .bind(&role.description)
            .bind(&role.created_at)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn get_keystone_role_by_name(
        &self,
        name: &str,
    ) -> Result<Option<KeystoneRoleRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, description, created_at FROM keystone_roles WHERE name = ?",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        Ok(row.map(|r| KeystoneRoleRecord {
            id: r.get("id"),
            name: r.get("name"),
            description: r.get("description"),
            created_at: r.get("created_at"),
        }))
    }

    pub async fn insert_keystone_role_assignment(
        &self,
        assignment: &KeystoneRoleAssignmentRecord,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO keystone_role_assignments (id, user_id, project_id, role_id, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, project_id, role_id) DO NOTHING")
            .bind(&assignment.id)
            .bind(&assignment.user_id)
            .bind(&assignment.project_id)
            .bind(&assignment.role_id)
            .bind(&assignment.created_at)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn list_user_role_names(
        &self,
        user_id: &str,
        project_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query("SELECT r.name FROM keystone_roles r JOIN keystone_role_assignments ra ON r.id = ra.role_id WHERE ra.user_id = ? AND ra.project_id = ?")
            .bind(user_id)
            .bind(project_id)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(rows.into_iter().map(|r| r.get("name")).collect())
    }

    pub async fn insert_keystone_service(
        &self,
        service: &KeystoneServiceRecord,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO keystone_services (id, name, type, description, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, type=excluded.type, enabled=excluded.enabled")
            .bind(&service.id)
            .bind(&service.name)
            .bind(&service.r#type)
            .bind(&service.description)
            .bind(if service.enabled { 1 } else { 0 })
            .bind(&service.created_at)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn list_keystone_services(&self) -> Result<Vec<KeystoneServiceRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, name, type, description, enabled, created_at FROM keystone_services WHERE enabled = 1")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(rows
            .into_iter()
            .map(|r| KeystoneServiceRecord {
                id: r.get("id"),
                name: r.get("name"),
                r#type: r.get("type"),
                description: r.get("description"),
                enabled: r.get::<i32, _>("enabled") != 0,
                created_at: r.get("created_at"),
            })
            .collect())
    }

    pub async fn insert_keystone_endpoint(
        &self,
        endpoint: &KeystoneEndpointRecord,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO keystone_endpoints (id, service_id, interface, url, region, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET url=excluded.url, enabled=excluded.enabled")
            .bind(&endpoint.id)
            .bind(&endpoint.service_id)
            .bind(&endpoint.interface)
            .bind(&endpoint.url)
            .bind(&endpoint.region)
            .bind(if endpoint.enabled { 1 } else { 0 })
            .bind(&endpoint.created_at)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn list_keystone_endpoints(&self) -> Result<Vec<KeystoneEndpointRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, service_id, interface, url, region, enabled, created_at FROM keystone_endpoints WHERE enabled = 1")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(rows
            .into_iter()
            .map(|r| KeystoneEndpointRecord {
                id: r.get("id"),
                service_id: r.get("service_id"),
                interface: r.get("interface"),
                url: r.get("url"),
                region: r.get("region"),
                enabled: r.get::<i32, _>("enabled") != 0,
                created_at: r.get("created_at"),
            })
            .collect())
    }

    pub async fn list_keystone_regions(&self) -> Result<Vec<KeystoneRegionRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, description, parent_region_id, enabled, created_at FROM keystone_regions WHERE enabled = 1")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(rows
            .into_iter()
            .map(|r| KeystoneRegionRecord {
                id: r.get("id"),
                description: r.get("description"),
                parent_region_id: r.get("parent_region_id"),
                enabled: r.get::<i32, _>("enabled") != 0,
                created_at: r.get("created_at"),
            })
            .collect())
    }

    pub async fn insert_keystone_region(
        &self,
        region: &KeystoneRegionRecord,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO keystone_regions (id, description, parent_region_id, enabled, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET description=excluded.description, parent_region_id=excluded.parent_region_id, enabled=excluded.enabled")
            .bind(&region.id)
            .bind(&region.description)
            .bind(&region.parent_region_id)
            .bind(if region.enabled { 1 } else { 0 })
            .bind(&region.created_at)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    pub async fn list_keystone_domains(&self) -> Result<Vec<KeystoneDomainRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, name, description, enabled, created_at FROM keystone_domains WHERE enabled = 1")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(rows
            .into_iter()
            .map(|r| KeystoneDomainRecord {
                id: r.get("id"),
                name: r.get("name"),
                description: r.get("description"),
                enabled: r.get::<i32, _>("enabled") != 0,
                created_at: r.get("created_at"),
            })
            .collect())
    }

    pub async fn list_keystone_projects(&self) -> Result<Vec<KeystoneProjectRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, domain_id, name, description, enabled, created_at FROM keystone_projects WHERE enabled = 1")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(rows
            .into_iter()
            .map(|r| KeystoneProjectRecord {
                id: r.get("id"),
                domain_id: r.get("domain_id"),
                name: r.get("name"),
                description: r.get("description"),
                enabled: r.get::<i32, _>("enabled") != 0,
                created_at: r.get("created_at"),
            })
            .collect())
    }

    pub async fn list_keystone_users(&self) -> Result<Vec<KeystoneUserRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, domain_id, name, password_hash, email, enabled, created_at FROM keystone_users WHERE enabled = 1")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(rows
            .into_iter()
            .map(|r| KeystoneUserRecord {
                id: r.get("id"),
                domain_id: r.get("domain_id"),
                name: r.get("name"),
                password_hash: r.get("password_hash"),
                email: r.get("email"),
                enabled: r.get::<i32, _>("enabled") != 0,
                created_at: r.get("created_at"),
            })
            .collect())
    }

    pub async fn list_keystone_roles(&self) -> Result<Vec<KeystoneRoleRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, name, description, created_at FROM keystone_roles")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(rows
            .into_iter()
            .map(|r| KeystoneRoleRecord {
                id: r.get("id"),
                name: r.get("name"),
                description: r.get("description"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    pub async fn list_keystone_role_assignments(
        &self,
    ) -> Result<Vec<KeystoneRoleAssignmentRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, user_id, project_id, role_id, created_at FROM keystone_role_assignments",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(rows
            .into_iter()
            .map(|r| KeystoneRoleAssignmentRecord {
                id: r.get("id"),
                user_id: r.get("user_id"),
                project_id: r.get("project_id"),
                role_id: r.get("role_id"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    pub async fn get_keystone_user_by_id(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneUserRecord>, StoreError> {
        let row = sqlx::query("SELECT id, domain_id, name, password_hash, email, enabled, created_at FROM keystone_users WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(row.map(|r| KeystoneUserRecord {
            id: r.get("id"),
            domain_id: r.get("domain_id"),
            name: r.get("name"),
            password_hash: r.get("password_hash"),
            email: r.get("email"),
            enabled: r.get::<i32, _>("enabled") != 0,
            created_at: r.get("created_at"),
        }))
    }

    pub async fn get_keystone_project_by_id(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneProjectRecord>, StoreError> {
        let row = sqlx::query("SELECT id, domain_id, name, description, enabled, created_at FROM keystone_projects WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(row.map(|r| KeystoneProjectRecord {
            id: r.get("id"),
            domain_id: r.get("domain_id"),
            name: r.get("name"),
            description: r.get("description"),
            enabled: r.get::<i32, _>("enabled") != 0,
            created_at: r.get("created_at"),
        }))
    }

    pub async fn insert_keypair(&self, keypair: &KeypairRecord) -> Result<(), StoreError> {
        let (key_type, fingerprint, canonical) = validate_public_key(&keypair.public_key)?;
        if keypair.key_type != key_type
            || keypair.fingerprint != fingerprint
            || keypair.public_key != canonical
        {
            return Err(StoreError::InvalidKeypair(
                "keypair record is not canonical".to_owned(),
            ));
        }
        let result = sqlx::query("INSERT INTO keypairs (id, user_id, project_id, name, key_type, public_key, fingerprint, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(keypair.id.to_string()).bind(&keypair.user_id).bind(&keypair.project_id)
            .bind(&keypair.name).bind(&keypair.key_type).bind(&keypair.public_key)
            .bind(&keypair.fingerprint).bind(&keypair.created_at).execute(&self.pool).await;
        match result {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                Err(StoreError::KeypairAlreadyExists)
            }
            Err(error) => Err(StoreError::Database(error)),
        }
    }
}

impl SqliteStore {
    pub async fn list_keypairs(
        &self,
        user_id: &str,
        project_id: &str,
    ) -> Result<Vec<KeypairRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, user_id, project_id, name, key_type, public_key, fingerprint, created_at FROM keypairs WHERE user_id = ? AND project_id = ? ORDER BY name")
            .bind(user_id).bind(project_id).fetch_all(&self.pool).await.map_err(StoreError::Database)?;
        rows.iter().map(keypair_from_row).collect()
    }

    pub async fn get_keypair(
        &self,
        user_id: &str,
        project_id: &str,
        name: &str,
    ) -> Result<KeypairRecord, StoreError> {
        let row = sqlx::query("SELECT id, user_id, project_id, name, key_type, public_key, fingerprint, created_at FROM keypairs WHERE user_id = ? AND project_id = ? AND name = ?")
            .bind(user_id).bind(project_id).bind(name).fetch_optional(&self.pool).await.map_err(StoreError::Database)?
            .ok_or(StoreError::KeypairNotFound)?;
        keypair_from_row(&row)
    }

    pub async fn delete_keypair(
        &self,
        user_id: &str,
        project_id: &str,
        name: &str,
    ) -> Result<(), StoreError> {
        let mut backoff = std::time::Duration::from_millis(10);
        for attempt in 0..crate::SQLITE_BUSY_MAX_ATTEMPTS {
            let mut connection = self.pool.acquire().await.map_err(StoreError::Database)?;
            let began = sqlx::query("BEGIN IMMEDIATE")
                .execute(&mut *connection)
                .await;
            let outcome = match began {
                Ok(_) => {
                    let outcome: Result<sqlx::sqlite::SqliteQueryResult, StoreError> = async {
                        let attached: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM server_keypairs WHERE keypair_id = (SELECT id FROM keypairs WHERE user_id = ? AND project_id = ? AND name = ?)")
                            .bind(user_id).bind(project_id).bind(name).fetch_one(&mut *connection).await.map_err(StoreError::Database)?;
                        if attached > 0 {
                            return Err(StoreError::KeypairInUse);
                        }
                        let pending_reference: i64 = sqlx::query_scalar(
                            "SELECT COUNT(*) FROM resources WHERE project_id = ? AND kind = 'compute_instance' AND observed_state != 'DELETED' AND EXISTS (SELECT 1 FROM operations WHERE operations.resource_id = resources.id AND operations.kind = 'create' AND operations.state IN ('pending', 'running', 'unknown_outcome')) AND (json_extract(desired_state, '$.keypair_id') = (SELECT id FROM keypairs WHERE user_id = ? AND project_id = ? AND name = ?) OR (json_extract(desired_state, '$.keypair_id') IS NULL AND json_extract(desired_state, '$.key_name') = ?))",
                        )
                        .bind(project_id).bind(user_id).bind(project_id).bind(name).bind(name)
                        .fetch_one(&mut *connection).await.map_err(StoreError::Database)?;
                        if pending_reference > 0 {
                            return Err(StoreError::KeypairInUse);
                        }
                        sqlx::query("DELETE FROM keypairs WHERE user_id = ? AND project_id = ? AND name = ?")
                            .bind(user_id).bind(project_id).bind(name)
                            .execute(&mut *connection).await.map_err(StoreError::Database)
                    }.await;
                    SqliteStore::commit_or_rollback(&mut connection, outcome).await
                }
                Err(error) => Err(StoreError::Database(error)),
            };
            match outcome {
                Ok(result) if result.rows_affected() == 0 => {
                    return Err(StoreError::KeypairNotFound);
                }
                Ok(_) => return Ok(()),
                Err(StoreError::Database(error))
                    if crate::is_sqlite_busy(&error)
                        && attempt + 1 < crate::SQLITE_BUSY_MAX_ATTEMPTS =>
                {
                    tokio::time::sleep(backoff).await;
                    backoff *= 2;
                }
                Err(error) => return Err(error),
            }
        }
        unreachable!("the loop returns on the final attempt")
    }

    pub async fn attach_server_keypair(
        &self,
        server_id: Uuid,
        keypair_id: Uuid,
    ) -> Result<(), StoreError> {
        let mut transaction = self.pool.begin().await.map_err(StoreError::Database)?;
        let owned: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM resources JOIN keypairs ON keypairs.project_id = resources.project_id WHERE resources.id = ? AND resources.kind = 'compute_instance' AND keypairs.id = ?")
            .bind(server_id.to_string()).bind(keypair_id.to_string()).fetch_one(&mut *transaction).await.map_err(StoreError::Database)?;
        if owned != 1 {
            transaction.rollback().await.map_err(StoreError::Database)?;
            return Err(StoreError::KeypairOwnershipConflict);
        }
        sqlx::query("INSERT INTO server_keypairs (server_id, keypair_id) VALUES (?, ?)")
            .bind(server_id.to_string())
            .bind(keypair_id.to_string())
            .execute(&mut *transaction)
            .await
            .map_err(StoreError::Database)?;
        transaction.commit().await.map_err(StoreError::Database)
    }

    pub async fn detach_server_keypair(&self, server_id: Uuid) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM server_keypairs WHERE server_id = ?")
            .bind(server_id.to_string())
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(StoreError::Database)
    }

    pub async fn get_server_keypair_name(
        &self,
        server_id: Uuid,
    ) -> Result<Option<String>, StoreError> {
        sqlx::query_scalar("SELECT keypairs.name FROM server_keypairs JOIN keypairs ON keypairs.id = server_keypairs.keypair_id WHERE server_keypairs.server_id = ?")
            .bind(server_id.to_string()).fetch_optional(&self.pool).await.map_err(StoreError::Database)
    }
}

#[async_trait]
impl IdentityRepository for SqliteStore {
    async fn insert_keystone_domain(
        &self,
        domain: &KeystoneDomainRecord,
    ) -> Result<(), StoreError> {
        self.insert_keystone_domain(domain).await
    }

    async fn list_keystone_domains(&self) -> Result<Vec<KeystoneDomainRecord>, StoreError> {
        self.list_keystone_domains().await
    }

    async fn insert_keystone_project(
        &self,
        project: &KeystoneProjectRecord,
    ) -> Result<(), StoreError> {
        self.insert_keystone_project(project).await
    }

    async fn list_keystone_projects(&self) -> Result<Vec<KeystoneProjectRecord>, StoreError> {
        self.list_keystone_projects().await
    }

    async fn insert_keystone_user(&self, user: &KeystoneUserRecord) -> Result<(), StoreError> {
        self.insert_keystone_user(user).await
    }

    async fn list_keystone_users(&self) -> Result<Vec<KeystoneUserRecord>, StoreError> {
        self.list_keystone_users().await
    }

    async fn upgrade_keystone_user_password_hash(
        &self,
        user_id: &str,
        expected_hash: &str,
        replacement_hash: &str,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE keystone_users SET password_hash = ? WHERE id = ? AND password_hash = ? AND enabled = 1",
        )
        .bind(replacement_hash)
        .bind(user_id)
        .bind(expected_hash)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(result.rows_affected() == 1)
    }

    async fn upgrade_governance_credential_verifier(
        &self,
        credential_id: &str,
        expected_verifier: &str,
        replacement_verifier: &str,
        updated_at: &str,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE governance_credentials SET verifier = ?, updated_at = ? WHERE id = ? AND verifier = ? AND status = 'active'",
        )
        .bind(replacement_verifier)
        .bind(updated_at)
        .bind(credential_id)
        .bind(expected_verifier)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(result.rows_affected() == 1)
    }

    async fn insert_federated_binding(
        &self,
        binding: &FederatedBindingRecord,
    ) -> Result<(), StoreError> {
        self.insert_federated_binding(binding).await
    }

    async fn find_federated_binding(
        &self,
        trusted_issuer_id: &str,
        subject: &str,
    ) -> Result<Option<FederatedBindingRecord>, StoreError> {
        self.find_federated_binding(trusted_issuer_id, subject)
            .await
    }

    async fn list_federated_bindings(&self) -> Result<Vec<FederatedBindingRecord>, StoreError> {
        self.list_federated_bindings().await
    }

    async fn set_federated_binding_enabled(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<(), StoreError> {
        self.set_federated_binding_enabled(id, enabled).await
    }

    async fn insert_operator_assignment(
        &self,
        assignment: &OperatorAssignmentRecord,
    ) -> Result<(), StoreError> {
        self.insert_operator_assignment(assignment).await
    }
    async fn list_operator_assignments(&self) -> Result<Vec<OperatorAssignmentRecord>, StoreError> {
        self.list_operator_assignments().await
    }
    async fn set_operator_assignment_enabled(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<(), StoreError> {
        self.set_operator_assignment_enabled(id, enabled).await
    }
    async fn list_governance_credentials(
        &self,
    ) -> Result<Vec<GovernanceCredentialRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, principal_id, kind, verifier, status, disclosure_state, created_at, updated_at FROM governance_credentials ORDER BY id ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        rows.iter()
            .map(|r| {
                Ok(GovernanceCredentialRecord {
                    id: r.try_get("id").map_err(StoreError::Database)?,
                    principal_id: r.try_get("principal_id").map_err(StoreError::Database)?,
                    kind: r.try_get("kind").map_err(StoreError::Database)?,
                    verifier: r.try_get("verifier").map_err(StoreError::Database)?,
                    status: r.try_get("status").map_err(StoreError::Database)?,
                    disclosure_state: r
                        .try_get("disclosure_state")
                        .map_err(StoreError::Database)?,
                    created_at: r.try_get("created_at").map_err(StoreError::Database)?,
                    updated_at: r.try_get("updated_at").map_err(StoreError::Database)?,
                })
            })
            .collect()
    }

    async fn insert_keystone_role(&self, role: &KeystoneRoleRecord) -> Result<(), StoreError> {
        self.insert_keystone_role(role).await
    }

    async fn list_keystone_roles(&self) -> Result<Vec<KeystoneRoleRecord>, StoreError> {
        self.list_keystone_roles().await
    }

    async fn insert_keystone_role_assignment(
        &self,
        assignment: &KeystoneRoleAssignmentRecord,
    ) -> Result<(), StoreError> {
        self.insert_keystone_role_assignment(assignment).await
    }

    async fn list_keystone_role_assignments(
        &self,
    ) -> Result<Vec<KeystoneRoleAssignmentRecord>, StoreError> {
        self.list_keystone_role_assignments().await
    }

    async fn insert_keystone_service(
        &self,
        service: &KeystoneServiceRecord,
    ) -> Result<(), StoreError> {
        self.insert_keystone_service(service).await
    }

    async fn list_keystone_services(&self) -> Result<Vec<KeystoneServiceRecord>, StoreError> {
        self.list_keystone_services().await
    }

    async fn insert_keystone_endpoint(
        &self,
        endpoint: &KeystoneEndpointRecord,
    ) -> Result<(), StoreError> {
        self.insert_keystone_endpoint(endpoint).await
    }

    async fn list_keystone_endpoints(&self) -> Result<Vec<KeystoneEndpointRecord>, StoreError> {
        self.list_keystone_endpoints().await
    }

    async fn insert_keystone_region(
        &self,
        region: &KeystoneRegionRecord,
    ) -> Result<(), StoreError> {
        self.insert_keystone_region(region).await
    }

    async fn list_keystone_regions(&self) -> Result<Vec<KeystoneRegionRecord>, StoreError> {
        self.list_keystone_regions().await
    }
}

#[async_trait]
impl KeypairRepository for SqliteStore {
    async fn insert_keypair(&self, keypair: &KeypairRecord) -> Result<(), StoreError> {
        self.insert_keypair(keypair).await
    }

    async fn list_keypairs(
        &self,
        user_id: &str,
        project_id: &str,
    ) -> Result<Vec<KeypairRecord>, StoreError> {
        self.list_keypairs(user_id, project_id).await
    }

    async fn get_keypair(
        &self,
        user_id: &str,
        project_id: &str,
        name: &str,
    ) -> Result<KeypairRecord, StoreError> {
        self.get_keypair(user_id, project_id, name).await
    }

    async fn delete_keypair(
        &self,
        user_id: &str,
        project_id: &str,
        name: &str,
    ) -> Result<(), StoreError> {
        self.delete_keypair(user_id, project_id, name).await
    }

    async fn attach_server_keypair(
        &self,
        server_id: Uuid,
        keypair_id: Uuid,
    ) -> Result<(), StoreError> {
        self.attach_server_keypair(server_id, keypair_id).await
    }

    async fn detach_server_keypair(&self, server_id: Uuid) -> Result<(), StoreError> {
        self.detach_server_keypair(server_id).await
    }

    async fn get_server_keypair_name(&self, server_id: Uuid) -> Result<Option<String>, StoreError> {
        self.get_server_keypair_name(server_id).await
    }
}
