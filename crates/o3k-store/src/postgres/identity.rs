use async_trait::async_trait;
use sqlx::Row;
use uuid::Uuid;

use crate::{
    FederatedBindingRecord, GovernanceCredentialRecord, IdentityRepository, KeypairRecord,
    KeypairRepository, KeystoneDomainRecord, KeystoneEndpointRecord, KeystoneProjectRecord,
    KeystoneRegionRecord, KeystoneRoleAssignmentRecord, KeystoneRoleRecord, KeystoneServiceRecord,
    KeystoneUserRecord, OperatorAssignmentRecord, StoreError,
};

use super::{PostgresStore, helpers::parse_uuid};

#[async_trait]
impl IdentityRepository for PostgresStore {
    async fn insert_keystone_domain(
        &self,
        domain: &KeystoneDomainRecord,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO keystone_domains (id, name, description, enabled, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (name) DO UPDATE SET enabled = EXCLUDED.enabled, description = EXCLUDED.description",
        )
        .bind(&domain.id)
        .bind(&domain.name)
        .bind(&domain.description)
        .bind(if domain.enabled { 1i32 } else { 0i32 })
        .bind(&domain.created_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn list_keystone_domains(&self) -> Result<Vec<KeystoneDomainRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, name, description, enabled, created_at FROM keystone_domains ORDER BY name ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let enabled_val: i32 = r.get("enabled");
                KeystoneDomainRecord {
                    id: r.get("id"),
                    name: r.get("name"),
                    description: r.get("description"),
                    enabled: enabled_val != 0,
                    created_at: r.get("created_at"),
                }
            })
            .collect())
    }

    async fn insert_keystone_project(
        &self,
        project: &KeystoneProjectRecord,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO keystone_projects (id, domain_id, name, description, enabled, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (domain_id, name) DO UPDATE SET enabled = EXCLUDED.enabled, description = EXCLUDED.description",
        )
        .bind(&project.id)
        .bind(&project.domain_id)
        .bind(&project.name)
        .bind(&project.description)
        .bind(if project.enabled { 1i32 } else { 0i32 })
        .bind(&project.created_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn list_keystone_projects(&self) -> Result<Vec<KeystoneProjectRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, domain_id, name, description, enabled, created_at FROM keystone_projects ORDER BY name ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let enabled_val: i32 = r.get("enabled");
                KeystoneProjectRecord {
                    id: r.get("id"),
                    domain_id: r.get("domain_id"),
                    name: r.get("name"),
                    description: r.get("description"),
                    enabled: enabled_val != 0,
                    created_at: r.get("created_at"),
                }
            })
            .collect())
    }

    async fn insert_keystone_user(&self, user: &KeystoneUserRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO keystone_users (id, domain_id, name, password_hash, email, enabled, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (name) DO UPDATE
             SET password_hash = EXCLUDED.password_hash, email = EXCLUDED.email, enabled = EXCLUDED.enabled",
        )
        .bind(&user.id)
        .bind(&user.domain_id)
        .bind(&user.name)
        .bind(&user.password_hash)
        .bind(&user.email)
        .bind(if user.enabled { 1i32 } else { 0i32 })
        .bind(&user.created_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn list_keystone_users(&self) -> Result<Vec<KeystoneUserRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, domain_id, name, password_hash, email, enabled, created_at FROM keystone_users ORDER BY name ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let enabled_val: i32 = r.get("enabled");
                KeystoneUserRecord {
                    id: r.get("id"),
                    domain_id: r.get("domain_id"),
                    name: r.get("name"),
                    password_hash: r.get("password_hash"),
                    email: r.get("email"),
                    enabled: enabled_val != 0,
                    created_at: r.get("created_at"),
                }
            })
            .collect())
    }

    async fn upgrade_keystone_user_password_hash(
        &self,
        user_id: &str,
        expected_hash: &str,
        replacement_hash: &str,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE keystone_users SET password_hash = $1 WHERE id = $2 AND password_hash = $3 AND enabled = 1",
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
            "UPDATE governance_credentials SET verifier = $1, updated_at = $2 WHERE id = $3 AND verifier = $4 AND status = 'active'",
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
        sqlx::query(
            "INSERT INTO federated_bindings (id, trusted_issuer_id, issuer, subject, principal_id, principal_type, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&binding.id).bind(&binding.trusted_issuer_id).bind(&binding.issuer)
        .bind(&binding.subject).bind(&binding.principal_id).bind(&binding.principal_type)
        .bind(binding.enabled).bind(&binding.created_at).bind(&binding.updated_at)
        .execute(&self.pool).await.map_err(StoreError::Database)?;
        Ok(())
    }

    async fn find_federated_binding(
        &self,
        trusted_issuer_id: &str,
        subject: &str,
    ) -> Result<Option<FederatedBindingRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT b.id, b.trusted_issuer_id, b.issuer, b.subject, b.principal_id, b.principal_type, b.enabled, b.created_at, b.updated_at
             FROM federated_bindings b JOIN keystone_users u ON u.id = b.principal_id
             WHERE b.trusted_issuer_id = $1 AND b.subject = $2 AND b.enabled = TRUE AND u.enabled = 1",
        ).bind(trusted_issuer_id).bind(subject).fetch_optional(&self.pool).await
        .map_err(StoreError::Database)?;
        Ok(row.map(|r| FederatedBindingRecord {
            id: r.get("id"),
            trusted_issuer_id: r.get("trusted_issuer_id"),
            issuer: r.get("issuer"),
            subject: r.get("subject"),
            principal_id: r.get("principal_id"),
            principal_type: r.get("principal_type"),
            enabled: r.get("enabled"),
            created_at: r.get("created_at"),
            updated_at: r.get("updated_at"),
        }))
    }

    async fn list_federated_bindings(&self) -> Result<Vec<FederatedBindingRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, trusted_issuer_id, issuer, subject, principal_id, principal_type, enabled, created_at, updated_at
             FROM federated_bindings ORDER BY id ASC",
        )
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
                enabled: r.get("enabled"),
                created_at: r.get("created_at"),
                updated_at: r.get("updated_at"),
            })
            .collect())
    }

    async fn set_federated_binding_enabled(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE federated_bindings SET enabled = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2")
            .bind(enabled).bind(id).execute(&self.pool).await.map_err(StoreError::Database)?;
        Ok(())
    }

    async fn insert_operator_assignment(
        &self,
        assignment: &OperatorAssignmentRecord,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO operator_assignments (id, user_id, profile, enabled, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT(user_id, profile) DO UPDATE SET enabled=EXCLUDED.enabled, updated_at=EXCLUDED.updated_at")
            .bind(&assignment.id).bind(&assignment.user_id).bind(&assignment.profile).bind(assignment.enabled)
            .bind(&assignment.created_at).bind(&assignment.updated_at).execute(&self.pool).await.map_err(StoreError::Database)?;
        Ok(())
    }

    async fn list_operator_assignments(&self) -> Result<Vec<OperatorAssignmentRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, user_id, profile, enabled, created_at, updated_at FROM operator_assignments ORDER BY id ASC")
            .fetch_all(&self.pool).await.map_err(StoreError::Database)?;
        Ok(rows
            .into_iter()
            .map(|r| OperatorAssignmentRecord {
                id: r.get("id"),
                user_id: r.get("user_id"),
                profile: r.get("profile"),
                enabled: r.get("enabled"),
                created_at: r.get("created_at"),
                updated_at: r.get("updated_at"),
            })
            .collect())
    }

    async fn set_operator_assignment_enabled(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE operator_assignments SET enabled = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2")
            .bind(enabled).bind(id).execute(&self.pool).await.map_err(StoreError::Database)?;
        Ok(())
    }

    async fn list_governance_credentials(
        &self,
    ) -> Result<Vec<GovernanceCredentialRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, principal_id, kind, verifier, status, disclosure_state, created_at, updated_at FROM governance_credentials ORDER BY id ASC")
            .fetch_all(&self.pool).await.map_err(StoreError::Database)?;
        Ok(rows
            .into_iter()
            .map(|r| GovernanceCredentialRecord {
                id: r.get("id"),
                principal_id: r.get("principal_id"),
                kind: r.get("kind"),
                verifier: r.get("verifier"),
                status: r.get("status"),
                disclosure_state: r.get("disclosure_state"),
                created_at: r.get("created_at"),
                updated_at: r.get("updated_at"),
            })
            .collect())
    }

    async fn insert_keystone_role(&self, role: &KeystoneRoleRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO keystone_roles (id, name, description, created_at)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (name) DO UPDATE SET description = EXCLUDED.description",
        )
        .bind(&role.id)
        .bind(&role.name)
        .bind(&role.description)
        .bind(&role.created_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn list_keystone_roles(&self) -> Result<Vec<KeystoneRoleRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, description, created_at FROM keystone_roles ORDER BY name ASC",
        )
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

    async fn insert_keystone_role_assignment(
        &self,
        assignment: &KeystoneRoleAssignmentRecord,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO keystone_role_assignments (id, user_id, project_id, role_id, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (user_id, project_id, role_id) DO NOTHING",
        )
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

    async fn list_keystone_role_assignments(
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

    async fn insert_keystone_service(
        &self,
        service: &KeystoneServiceRecord,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO keystone_services (id, name, type, description, enabled, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (id) DO UPDATE
             SET name = EXCLUDED.name, type = EXCLUDED.type, description = EXCLUDED.description, enabled = EXCLUDED.enabled",
        )
        .bind(&service.id)
        .bind(&service.name)
        .bind(&service.r#type)
        .bind(&service.description)
        .bind(if service.enabled { 1i32 } else { 0i32 })
        .bind(&service.created_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn list_keystone_services(&self) -> Result<Vec<KeystoneServiceRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, name, type, description, enabled, created_at FROM keystone_services ORDER BY type ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let enabled_val: i32 = r.get("enabled");
                KeystoneServiceRecord {
                    id: r.get("id"),
                    name: r.get("name"),
                    r#type: r.get("type"),
                    description: r.get("description"),
                    enabled: enabled_val != 0,
                    created_at: r.get("created_at"),
                }
            })
            .collect())
    }

    async fn insert_keystone_endpoint(
        &self,
        endpoint: &KeystoneEndpointRecord,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO keystone_endpoints (id, service_id, interface, url, region, enabled, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (id) DO UPDATE
             SET service_id = EXCLUDED.service_id, interface = EXCLUDED.interface, url = EXCLUDED.url, region = EXCLUDED.region, enabled = EXCLUDED.enabled",
        )
        .bind(&endpoint.id)
        .bind(&endpoint.service_id)
        .bind(&endpoint.interface)
        .bind(&endpoint.url)
        .bind(&endpoint.region)
        .bind(if endpoint.enabled { 1i32 } else { 0i32 })
        .bind(&endpoint.created_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn list_keystone_endpoints(&self) -> Result<Vec<KeystoneEndpointRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, service_id, interface, url, region, enabled, created_at FROM keystone_endpoints ORDER BY url ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let enabled_val: i32 = r.get("enabled");
                KeystoneEndpointRecord {
                    id: r.get("id"),
                    service_id: r.get("service_id"),
                    interface: r.get("interface"),
                    url: r.get("url"),
                    region: r.get("region"),
                    enabled: enabled_val != 0,
                    created_at: r.get("created_at"),
                }
            })
            .collect())
    }

    async fn insert_keystone_region(
        &self,
        region: &KeystoneRegionRecord,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO keystone_regions (id, description, parent_region_id, enabled, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (id) DO UPDATE
             SET description = EXCLUDED.description, parent_region_id = EXCLUDED.parent_region_id, enabled = EXCLUDED.enabled",
        )
        .bind(&region.id)
        .bind(&region.description)
        .bind(&region.parent_region_id)
        .bind(if region.enabled { 1i32 } else { 0i32 })
        .bind(&region.created_at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn list_keystone_regions(&self) -> Result<Vec<KeystoneRegionRecord>, StoreError> {
        let rows = sqlx::query("SELECT id, description, parent_region_id, enabled, created_at FROM keystone_regions ORDER BY id ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let enabled_val: i32 = r.get("enabled");
                KeystoneRegionRecord {
                    id: r.get("id"),
                    description: r.get("description"),
                    parent_region_id: r.get("parent_region_id"),
                    enabled: enabled_val != 0,
                    created_at: r.get("created_at"),
                }
            })
            .collect())
    }
}

#[async_trait]
impl KeypairRepository for PostgresStore {
    async fn insert_keypair(&self, keypair: &KeypairRecord) -> Result<(), StoreError> {
        let (key_type, fingerprint, canonical) = crate::validate_public_key(&keypair.public_key)?;
        if keypair.key_type != key_type
            || keypair.fingerprint != fingerprint
            || keypair.public_key != canonical
        {
            return Err(StoreError::InvalidKeypair(
                "keypair record is not canonical".to_owned(),
            ));
        }
        let id_str = keypair.id.to_string();
        let res = sqlx::query(
            "INSERT INTO keypairs (id, user_id, project_id, name, key_type, public_key, fingerprint, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&id_str)
        .bind(&keypair.user_id)
        .bind(&keypair.project_id)
        .bind(&keypair.name)
        .bind(&keypair.key_type)
        .bind(&keypair.public_key)
        .bind(&keypair.fingerprint)
        .bind(&keypair.created_at)
        .execute(&self.pool)
        .await;

        match res {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(err)) if err.code().as_deref() == Some("23505") => {
                Err(StoreError::KeypairAlreadyExists)
            }
            Err(err) => Err(StoreError::Database(err)),
        }
    }

    async fn list_keypairs(
        &self,
        user_id: &str,
        project_id: &str,
    ) -> Result<Vec<KeypairRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT * FROM keypairs WHERE user_id = $1 AND project_id = $2 ORDER BY created_at ASC",
        )
        .bind(user_id)
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        rows.into_iter()
            .map(|r| {
                let id_str: String = r.get("id");
                Ok(KeypairRecord {
                    id: parse_uuid(&id_str)?,
                    user_id: r.get("user_id"),
                    project_id: r.get("project_id"),
                    name: r.get("name"),
                    key_type: r.get("key_type"),
                    public_key: r.get("public_key"),
                    fingerprint: r.get("fingerprint"),
                    created_at: r.get("created_at"),
                })
            })
            .collect()
    }

    async fn get_keypair(
        &self,
        user_id: &str,
        project_id: &str,
        name: &str,
    ) -> Result<KeypairRecord, StoreError> {
        let row = sqlx::query(
            "SELECT * FROM keypairs WHERE user_id = $1 AND project_id = $2 AND name = $3",
        )
        .bind(user_id)
        .bind(project_id)
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        match row {
            Some(r) => {
                let id_str: String = r.get("id");
                Ok(KeypairRecord {
                    id: parse_uuid(&id_str)?,
                    user_id: r.get("user_id"),
                    project_id: r.get("project_id"),
                    name: r.get("name"),
                    key_type: r.get("key_type"),
                    public_key: r.get("public_key"),
                    fingerprint: r.get("fingerprint"),
                    created_at: r.get("created_at"),
                })
            }
            None => Err(StoreError::KeypairNotFound),
        }
    }

    async fn delete_keypair(
        &self,
        user_id: &str,
        project_id: &str,
        name: &str,
    ) -> Result<(), StoreError> {
        let res = sqlx::query(
            "DELETE FROM keypairs WHERE user_id = $1 AND project_id = $2 AND name = $3",
        )
        .bind(user_id)
        .bind(project_id)
        .bind(name)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        if res.rows_affected() == 0 {
            return Err(StoreError::KeypairNotFound);
        }
        Ok(())
    }

    async fn attach_server_keypair(
        &self,
        server_id: Uuid,
        keypair_id: Uuid,
    ) -> Result<(), StoreError> {
        let srv_id_str = server_id.to_string();
        let key_id_str = keypair_id.to_string();
        sqlx::query(
            "INSERT INTO server_keypairs (server_id, keypair_id, created_at)
             VALUES ($1, $2, CURRENT_TIMESTAMP)
             ON CONFLICT (server_id) DO UPDATE SET keypair_id = EXCLUDED.keypair_id",
        )
        .bind(&srv_id_str)
        .bind(&key_id_str)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn detach_server_keypair(&self, server_id: Uuid) -> Result<(), StoreError> {
        let srv_id_str = server_id.to_string();
        sqlx::query("DELETE FROM server_keypairs WHERE server_id = $1")
            .bind(&srv_id_str)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn get_server_keypair_name(&self, server_id: Uuid) -> Result<Option<String>, StoreError> {
        let srv_id_str = server_id.to_string();
        let row = sqlx::query(
            "SELECT k.name FROM server_keypairs sk
             JOIN keypairs k ON sk.keypair_id = k.id
             WHERE sk.server_id = $1",
        )
        .bind(&srv_id_str)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?;

        Ok(row.map(|r| r.get("name")))
    }
}
