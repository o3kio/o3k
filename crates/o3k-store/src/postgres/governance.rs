use async_trait::async_trait;
use sqlx::Row;

use super::PostgresStore;
use crate::governance::{
    BootstrapInitialOperatorOutcome, CreateAssignmentOutcome, CreateGovernanceIdentityOutcome,
    GovernanceAssignmentFilter, GovernancePrincipalRecord, GovernanceReferences,
    GovernanceRoleGrantRecord,
};
use crate::port::durable::bounded_fetch_limit;
use crate::{
    AuditEventRecord, GovernanceCredentialRecord, GovernanceMutationRepository,
    GovernanceReadRepository, GovernanceRequestRecord, KeystoneProjectRecord,
    KeystoneRoleAssignmentRecord, KeystoneRoleRecord, KeystoneUserRecord, OperatorAssignmentRecord,
    RepositoryPage, StoreError,
};

fn project_row(r: &sqlx::postgres::PgRow) -> Result<KeystoneProjectRecord, StoreError> {
    Ok(KeystoneProjectRecord {
        id: r.try_get("id").map_err(StoreError::Database)?,
        domain_id: r.try_get("domain_id").map_err(StoreError::Database)?,
        name: r.try_get("name").map_err(StoreError::Database)?,
        description: r.try_get("description").map_err(StoreError::Database)?,
        enabled: r
            .try_get::<i32, _>("enabled")
            .map_err(StoreError::Database)?
            != 0,
        created_at: r.try_get("created_at").map_err(StoreError::Database)?,
    })
}

fn principal_row(r: &sqlx::postgres::PgRow) -> Result<GovernancePrincipalRecord, StoreError> {
    Ok(GovernancePrincipalRecord {
        id: r.try_get("id").map_err(StoreError::Database)?,
        domain_id: r.try_get("domain_id").map_err(StoreError::Database)?,
        name: r.try_get("name").map_err(StoreError::Database)?,
        email: r.try_get("email").map_err(StoreError::Database)?,
        enabled: r
            .try_get::<i32, _>("enabled")
            .map_err(StoreError::Database)?
            != 0,
        created_at: r.try_get("created_at").map_err(StoreError::Database)?,
        service: r.try_get("is_service").map_err(StoreError::Database)?,
    })
}

fn role_row(r: &sqlx::postgres::PgRow) -> Result<KeystoneRoleRecord, StoreError> {
    Ok(KeystoneRoleRecord {
        id: r.try_get("id").map_err(StoreError::Database)?,
        name: r.try_get("name").map_err(StoreError::Database)?,
        description: r.try_get("description").map_err(StoreError::Database)?,
        created_at: r.try_get("created_at").map_err(StoreError::Database)?,
    })
}

fn assignment_row(r: &sqlx::postgres::PgRow) -> Result<KeystoneRoleAssignmentRecord, StoreError> {
    Ok(KeystoneRoleAssignmentRecord {
        id: r.try_get("id").map_err(StoreError::Database)?,
        user_id: r.try_get("user_id").map_err(StoreError::Database)?,
        project_id: r.try_get("project_id").map_err(StoreError::Database)?,
        role_id: r.try_get("role_id").map_err(StoreError::Database)?,
        created_at: r.try_get("created_at").map_err(StoreError::Database)?,
    })
}

fn operator_row(r: &sqlx::postgres::PgRow) -> Result<OperatorAssignmentRecord, StoreError> {
    Ok(OperatorAssignmentRecord {
        id: r.try_get("id").map_err(StoreError::Database)?,
        user_id: r.try_get("user_id").map_err(StoreError::Database)?,
        profile: r.try_get("profile").map_err(StoreError::Database)?,
        enabled: r.try_get("enabled").map_err(StoreError::Database)?,
        created_at: r.try_get("created_at").map_err(StoreError::Database)?,
        updated_at: r.try_get("updated_at").map_err(StoreError::Database)?,
    })
}

fn credential_row(r: &sqlx::postgres::PgRow) -> Result<GovernanceCredentialRecord, StoreError> {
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
}

fn request_row(r: &sqlx::postgres::PgRow) -> Result<GovernanceRequestRecord, StoreError> {
    Ok(GovernanceRequestRecord {
        request_id: r.try_get("request_id").map_err(StoreError::Database)?,
        action: r.try_get("action").map_err(StoreError::Database)?,
        fingerprint: r.try_get("fingerprint").map_err(StoreError::Database)?,
        operation_id: r.try_get("operation_id").map_err(StoreError::Database)?,
        response_json: r.try_get("response_json").map_err(StoreError::Database)?,
        created_at: r.try_get("created_at").map_err(StoreError::Database)?,
    })
}

fn postgres_user_row(r: &sqlx::postgres::PgRow) -> Result<KeystoneUserRecord, StoreError> {
    Ok(KeystoneUserRecord {
        id: r.try_get("id").map_err(StoreError::Database)?,
        domain_id: r.try_get("domain_id").map_err(StoreError::Database)?,
        name: r.try_get("name").map_err(StoreError::Database)?,
        password_hash: r.try_get("password_hash").map_err(StoreError::Database)?,
        email: r.try_get("email").map_err(StoreError::Database)?,
        enabled: r
            .try_get::<i32, _>("enabled")
            .map_err(StoreError::Database)?
            != 0,
        created_at: r.try_get("created_at").map_err(StoreError::Database)?,
    })
}

/// Stable database-global transaction advisory lock key (`"O3KBoots"` in
/// ASCII) serializing the one-time initial operator bootstrap. The key is
/// independent of any caller-supplied installation ID so distinct
/// installations racing under `READ COMMITTED` cannot both observe zero
/// enabled operators and commit.
const BOOTSTRAP_ADVISORY_LOCK_KEY: i64 = 0x4f33_4b42_6f6f_7473;

const PROJECTS_PAGE: &str = "SELECT id, domain_id, name, description, enabled, created_at FROM keystone_projects WHERE ($1::text IS NULL OR id > $1) ORDER BY id ASC LIMIT $2";
const PRINCIPALS_PAGE: &str = "SELECT u.id, u.domain_id, u.name, u.email, u.enabled, u.created_at, EXISTS(SELECT 1 FROM keystone_role_assignments ra JOIN keystone_roles r ON r.id = ra.role_id WHERE ra.user_id = u.id AND r.name = 'service') AS is_service FROM keystone_users u WHERE ($1::text IS NULL OR u.id > $1) ORDER BY u.id ASC LIMIT $2";
const ROLES_PAGE: &str = "SELECT id, name, description, created_at FROM keystone_roles WHERE ($1::text IS NULL OR id > $1) ORDER BY id ASC LIMIT $2";
const ASSIGNMENTS_PAGE: &str = "SELECT id, user_id, project_id, role_id, created_at FROM keystone_role_assignments WHERE ($1::text IS NULL OR id > $1) AND ($2::text IS NULL OR user_id = $2) AND ($3::text IS NULL OR project_id = $3) AND ($4::text IS NULL OR role_id = $4) ORDER BY id ASC LIMIT $5";
const OPERATOR_PAGE: &str = "SELECT id, user_id, profile, enabled, created_at, updated_at FROM operator_assignments WHERE ($1::text IS NULL OR id > $1) ORDER BY id ASC LIMIT $2";

#[async_trait]
impl GovernanceReadRepository for PostgresStore {
    async fn list_governance_projects_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<KeystoneProjectRecord>, StoreError> {
        let n = bounded_fetch_limit(limit)?;
        let rows = sqlx::query(PROJECTS_PAGE)
            .bind(after_id)
            .bind(n)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        page(rows, limit, project_row)
    }

    async fn get_governance_project(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneProjectRecord>, StoreError> {
        let row = sqlx::query("SELECT id, domain_id, name, description, enabled, created_at FROM keystone_projects WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        row.as_ref().map(project_row).transpose()
    }

    async fn list_governance_principals_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<GovernancePrincipalRecord>, StoreError> {
        let n = bounded_fetch_limit(limit)?;
        let rows = sqlx::query(PRINCIPALS_PAGE)
            .bind(after_id)
            .bind(n)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        page(rows, limit, principal_row)
    }

    async fn get_governance_principal(
        &self,
        id: &str,
    ) -> Result<Option<GovernancePrincipalRecord>, StoreError> {
        let row = sqlx::query("SELECT u.id, u.domain_id, u.name, u.email, u.enabled, u.created_at, EXISTS(SELECT 1 FROM keystone_role_assignments ra JOIN keystone_roles r ON r.id = ra.role_id WHERE ra.user_id = u.id AND r.name = 'service') AS is_service FROM keystone_users u WHERE u.id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        row.as_ref().map(principal_row).transpose()
    }

    async fn list_governance_roles_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<KeystoneRoleRecord>, StoreError> {
        let n = bounded_fetch_limit(limit)?;
        let rows = sqlx::query(ROLES_PAGE)
            .bind(after_id)
            .bind(n)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        page(rows, limit, role_row)
    }

    async fn get_governance_role(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneRoleRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, description, created_at FROM keystone_roles WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        row.as_ref().map(role_row).transpose()
    }

    async fn list_governance_assignments_page(
        &self,
        filter: &GovernanceAssignmentFilter,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<KeystoneRoleAssignmentRecord>, StoreError> {
        let n = bounded_fetch_limit(limit)?;
        let rows = sqlx::query(ASSIGNMENTS_PAGE)
            .bind(after_id)
            .bind(&filter.principal_id)
            .bind(&filter.project_id)
            .bind(&filter.role_id)
            .bind(n)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        page(rows, limit, assignment_row)
    }

    async fn get_governance_assignment(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneRoleAssignmentRecord>, StoreError> {
        let row = sqlx::query("SELECT id, user_id, project_id, role_id, created_at FROM keystone_role_assignments WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        row.as_ref().map(assignment_row).transpose()
    }

    async fn get_governance_role_grants(
        &self,
        principal_id: &str,
    ) -> Result<Vec<GovernanceRoleGrantRecord>, StoreError> {
        let rows = sqlx::query("SELECT ra.project_id, r.name FROM keystone_role_assignments ra JOIN keystone_roles r ON r.id = ra.role_id WHERE ra.user_id = $1 ORDER BY ra.project_id ASC, r.name ASC")
            .bind(principal_id)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        rows.iter()
            .map(|r| {
                Ok(GovernanceRoleGrantRecord {
                    project_id: r.try_get("project_id").map_err(StoreError::Database)?,
                    role_name: r.try_get("name").map_err(StoreError::Database)?,
                })
            })
            .collect()
    }

    async fn list_governance_operator_assignments_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<OperatorAssignmentRecord>, StoreError> {
        let n = bounded_fetch_limit(limit)?;
        let rows = sqlx::query(OPERATOR_PAGE)
            .bind(after_id)
            .bind(n)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        page(rows, limit, operator_row)
    }

    async fn get_governance_operator_assignment(
        &self,
        id: &str,
    ) -> Result<Option<OperatorAssignmentRecord>, StoreError> {
        let row = sqlx::query("SELECT id, user_id, profile, enabled, created_at, updated_at FROM operator_assignments WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        row.as_ref().map(operator_row).transpose()
    }

    async fn get_governance_operator_assignment_by_owner(
        &self,
        user_id: &str,
        profile: &str,
    ) -> Result<Option<OperatorAssignmentRecord>, StoreError> {
        let row = sqlx::query("SELECT id, user_id, profile, enabled, created_at, updated_at FROM operator_assignments WHERE user_id = $1 AND profile = $2")
            .bind(user_id)
            .bind(profile)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        row.as_ref().map(operator_row).transpose()
    }

    async fn check_governance_references(
        &self,
        principal_id: &str,
        project_id: &str,
        role_id: &str,
    ) -> Result<GovernanceReferences, StoreError> {
        let row = sqlx::query("SELECT (SELECT COUNT(*) FROM keystone_users WHERE id = $1), (SELECT COUNT(*) FROM keystone_users WHERE id = $2 AND enabled = 1), (SELECT COUNT(*) FROM keystone_projects WHERE id = $3), (SELECT COUNT(*) FROM keystone_projects WHERE id = $4 AND enabled = 1), (SELECT COUNT(*) FROM keystone_roles WHERE id = $5)")
            .bind(principal_id)
            .bind(principal_id)
            .bind(project_id)
            .bind(project_id)
            .bind(role_id)
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        let principal_exists: i64 = row.try_get(0).map_err(StoreError::Database)?;
        let principal_enabled: i64 = row.try_get(1).map_err(StoreError::Database)?;
        let project_exists: i64 = row.try_get(2).map_err(StoreError::Database)?;
        let project_enabled: i64 = row.try_get(3).map_err(StoreError::Database)?;
        let role_exists: i64 = row.try_get(4).map_err(StoreError::Database)?;
        Ok(GovernanceReferences {
            principal_exists: principal_exists > 0,
            principal_enabled: principal_enabled > 0,
            project_exists: project_exists > 0,
            project_enabled: project_enabled > 0,
            role_exists: role_exists > 0,
        })
    }

    async fn get_governance_credential(
        &self,
        id: &str,
    ) -> Result<Option<GovernanceCredentialRecord>, StoreError> {
        let row = sqlx::query("SELECT id, principal_id, kind, verifier, status, disclosure_state, created_at, updated_at FROM governance_credentials WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        row.as_ref().map(credential_row).transpose()
    }

    async fn get_active_governance_credential_for_principal(
        &self,
        principal_id: &str,
    ) -> Result<Option<GovernanceCredentialRecord>, StoreError> {
        let row = sqlx::query("SELECT id, principal_id, kind, verifier, status, disclosure_state, created_at, updated_at FROM governance_credentials WHERE principal_id = $1 AND status = 'active'")
            .bind(principal_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        row.as_ref().map(credential_row).transpose()
    }

    async fn get_governance_request(
        &self,
        request_id: &str,
    ) -> Result<Option<GovernanceRequestRecord>, StoreError> {
        let row = sqlx::query("SELECT request_id, action, fingerprint, operation_id, response_json, created_at FROM governance_requests WHERE request_id = $1")
            .bind(request_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        row.as_ref().map(request_row).transpose()
    }

    async fn get_governance_assignment_by_triple(
        &self,
        user_id: &str,
        project_id: &str,
        role_id: &str,
    ) -> Result<Option<KeystoneRoleAssignmentRecord>, StoreError> {
        let row = sqlx::query("SELECT id, user_id, project_id, role_id, created_at FROM keystone_role_assignments WHERE user_id = $1 AND project_id = $2 AND role_id = $3")
            .bind(user_id)
            .bind(project_id)
            .bind(role_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        row.as_ref().map(assignment_row).transpose()
    }
    async fn governance_principal_name_exists(&self, name: &str) -> Result<bool, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM keystone_users WHERE name = $1")
            .bind(name)
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(count > 0)
    }
}

#[async_trait]
impl GovernanceMutationRepository for PostgresStore {
    async fn create_role_assignment_with_audit(
        &self,
        assignment: &KeystoneRoleAssignmentRecord,
        audit: &AuditEventRecord,
    ) -> Result<CreateAssignmentOutcome, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let inserted = sqlx::query("INSERT INTO keystone_role_assignments (id, user_id, project_id, role_id, created_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (user_id, project_id, role_id) DO NOTHING")
            .bind(&assignment.id)
            .bind(&assignment.user_id)
            .bind(&assignment.project_id)
            .bind(&assignment.role_id)
            .bind(&assignment.created_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if inserted.rows_affected() == 1 {
            insert_required_audit(&mut tx, audit).await?;
            tx.commit().await.map_err(StoreError::Database)?;
            return Ok(CreateAssignmentOutcome::Created(assignment.clone()));
        }
        tx.rollback().await.map_err(StoreError::Database)?;
        let existing = sqlx::query("SELECT id, user_id, project_id, role_id, created_at FROM keystone_role_assignments WHERE user_id = $1 AND project_id = $2 AND role_id = $3")
            .bind(&assignment.user_id)
            .bind(&assignment.project_id)
            .bind(&assignment.role_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .ok_or_else(|| {
                // The unique-constraint conflicted row vanished between the
                // rolled-back insert and this read: a create/delete race.
                // Surface a deterministic conflict so the caller retries.
                StoreError::ResourceAlreadyExists
            })?;
        Ok(CreateAssignmentOutcome::Existing(assignment_row(
            &existing,
        )?))
    }

    async fn delete_role_assignment_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let deleted = sqlx::query("DELETE FROM keystone_role_assignments WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if deleted.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(false);
        }
        insert_required_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(true)
    }

    async fn create_operator_assignment_with_audit(
        &self,
        assignment: &OperatorAssignmentRecord,
        audit: &AuditEventRecord,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let inserted = sqlx::query("INSERT INTO operator_assignments (id, user_id, profile, enabled, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (user_id, profile) DO NOTHING")
            .bind(&assignment.id)
            .bind(&assignment.user_id)
            .bind(&assignment.profile)
            .bind(assignment.enabled)
            .bind(&assignment.created_at)
            .bind(&assignment.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if inserted.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(false);
        }
        insert_required_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(true)
    }

    async fn delete_operator_assignment_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let deleted = sqlx::query("DELETE FROM operator_assignments WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if deleted.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(false);
        }
        insert_required_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(true)
    }

    async fn create_governance_project_with_audit(
        &self,
        project: &KeystoneProjectRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<CreateGovernanceIdentityOutcome<KeystoneProjectRecord>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let inserted = sqlx::query("INSERT INTO keystone_projects (id, domain_id, name, description, enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (domain_id, name) DO NOTHING")
            .bind(&project.id)
            .bind(&project.domain_id)
            .bind(&project.name)
            .bind(&project.description)
            .bind(if project.enabled { 1 } else { 0 })
            .bind(&project.created_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if inserted.rows_affected() == 1 {
            insert_required_audit(&mut tx, audit).await?;
            insert_required_request(&mut tx, request).await?;
            tx.commit().await.map_err(StoreError::Database)?;
            return Ok(CreateGovernanceIdentityOutcome::Created(project.clone()));
        }
        tx.rollback().await.map_err(StoreError::Database)?;
        let existing = sqlx::query("SELECT id, domain_id, name, description, enabled, created_at FROM keystone_projects WHERE domain_id = $1 AND name = $2")
            .bind(&project.domain_id)
            .bind(&project.name)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::ResourceAlreadyExists)?;
        Ok(CreateGovernanceIdentityOutcome::Existing(project_row(
            &existing,
        )?))
    }

    async fn create_governance_principal_with_audit(
        &self,
        user: &KeystoneUserRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<CreateGovernanceIdentityOutcome<KeystoneUserRecord>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let inserted = sqlx::query("INSERT INTO keystone_users (id, domain_id, name, password_hash, email, enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (name) DO NOTHING")
            .bind(&user.id)
            .bind(&user.domain_id)
            .bind(&user.name)
            .bind(&user.password_hash)
            .bind(&user.email)
            .bind(if user.enabled { 1 } else { 0 })
            .bind(&user.created_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if inserted.rows_affected() == 1 {
            insert_required_audit(&mut tx, audit).await?;
            insert_required_request(&mut tx, request).await?;
            tx.commit().await.map_err(StoreError::Database)?;
            return Ok(CreateGovernanceIdentityOutcome::Created(user.clone()));
        }
        tx.rollback().await.map_err(StoreError::Database)?;
        // The principal name is globally unique; report the conflicting row so
        // the caller can answer with a bounded conflict instead of disclosing
        // which identity owns it.
        let existing = sqlx::query("SELECT id, domain_id, name, password_hash, email, enabled, created_at FROM keystone_users WHERE name = $1")
            .bind(&user.name)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::ResourceAlreadyExists)?;
        Ok(CreateGovernanceIdentityOutcome::Existing(
            postgres_user_row(&existing)?,
        ))
    }

    async fn create_governance_credential_with_audit(
        &self,
        credential: &GovernanceCredentialRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let inserted = sqlx::query("INSERT INTO governance_credentials (id, principal_id, kind, verifier, status, disclosure_state, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (principal_id) WHERE status = 'active' DO NOTHING")
            .bind(&credential.id)
            .bind(&credential.principal_id)
            .bind(&credential.kind)
            .bind(&credential.verifier)
            .bind(&credential.status)
            .bind(&credential.disclosure_state)
            .bind(&credential.created_at)
            .bind(&credential.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if inserted.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(false);
        }
        insert_required_audit(&mut tx, audit).await?;
        insert_required_request(&mut tx, request).await?;
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(true)
    }

    async fn rotate_governance_credential_with_audit(
        &self,
        old_id: &str,
        replacement: &GovernanceCredentialRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
        now: &str,
    ) -> Result<Option<GovernanceCredentialRecord>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let disabled = sqlx::query(
            "UPDATE governance_credentials SET status = 'disabled', updated_at = $1 WHERE id = $2 AND status = 'active'",
        )
        .bind(now)
        .bind(old_id)
        .execute(&mut *tx)
        .await
        .map_err(StoreError::Database)?;
        if disabled.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(None);
        }
        sqlx::query("INSERT INTO governance_credentials (id, principal_id, kind, verifier, status, disclosure_state, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)")
            .bind(&replacement.id)
            .bind(&replacement.principal_id)
            .bind(&replacement.kind)
            .bind(&replacement.verifier)
            .bind(&replacement.status)
            .bind(&replacement.disclosure_state)
            .bind(&replacement.created_at)
            .bind(&replacement.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        insert_required_audit(&mut tx, audit).await?;
        insert_required_request(&mut tx, request).await?;
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(Some(replacement.clone()))
    }

    async fn disable_governance_credential_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
        now: &str,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let disabled = sqlx::query(
            "UPDATE governance_credentials SET status = 'disabled', updated_at = $1 WHERE id = $2 AND status = 'active'",
        )
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(StoreError::Database)?;
        if disabled.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(false);
        }
        insert_required_audit(&mut tx, audit).await?;
        insert_required_request(&mut tx, request).await?;
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(true)
    }

    async fn disable_governance_user_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let disabled =
            sqlx::query("UPDATE keystone_users SET enabled = 0 WHERE id = $1 AND enabled = 1")
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(StoreError::Database)?;
        if disabled.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(false);
        }
        insert_required_audit(&mut tx, audit).await?;
        insert_required_request(&mut tx, request).await?;
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(true)
    }

    async fn disable_governance_project_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let disabled =
            sqlx::query("UPDATE keystone_projects SET enabled = 0 WHERE id = $1 AND enabled = 1")
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(StoreError::Database)?;
        if disabled.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(false);
        }
        insert_required_audit(&mut tx, audit).await?;
        insert_required_request(&mut tx, request).await?;
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(true)
    }

    async fn insert_governance_request(
        &self,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError> {
        let inserted = sqlx::query("INSERT INTO governance_requests (request_id, action, fingerprint, operation_id, response_json, created_at) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (request_id) DO NOTHING")
            .bind(&request.request_id)
            .bind(&request.action)
            .bind(&request.fingerprint)
            .bind(&request.operation_id)
            .bind(&request.response_json)
            .bind(&request.created_at)
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        if inserted.rows_affected() != 1 {
            return Err(StoreError::IdempotencyConflict);
        }
        Ok(true)
    }

    async fn create_governance_assignment_with_audit(
        &self,
        assignment: &KeystoneRoleAssignmentRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<CreateAssignmentOutcome, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let inserted = sqlx::query("INSERT INTO keystone_role_assignments (id, user_id, project_id, role_id, created_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (user_id, project_id, role_id) DO NOTHING")
            .bind(&assignment.id)
            .bind(&assignment.user_id)
            .bind(&assignment.project_id)
            .bind(&assignment.role_id)
            .bind(&assignment.created_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if inserted.rows_affected() == 1 {
            insert_required_audit(&mut tx, audit).await?;
            insert_required_request(&mut tx, request).await?;
            tx.commit().await.map_err(StoreError::Database)?;
            return Ok(CreateAssignmentOutcome::Created(assignment.clone()));
        }
        // No authority changed: no audit event and no request pin (the caller
        // pins this request identity to the canonical row it learns next, so
        // the pinned response always names the durable assignment).
        tx.rollback().await.map_err(StoreError::Database)?;
        let existing = sqlx::query("SELECT id, user_id, project_id, role_id, created_at FROM keystone_role_assignments WHERE user_id = $1 AND project_id = $2 AND role_id = $3")
            .bind(&assignment.user_id)
            .bind(&assignment.project_id)
            .bind(&assignment.role_id)
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(CreateAssignmentOutcome::Existing(assignment_row(
            &existing,
        )?))
    }

    async fn delete_governance_assignment_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let deleted = sqlx::query("DELETE FROM keystone_role_assignments WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if deleted.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(false);
        }
        insert_required_audit(&mut tx, audit).await?;
        insert_required_request(&mut tx, request).await?;
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(true)
    }

    async fn record_governance_audit_request(
        &self,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        insert_required_audit(&mut tx, audit).await?;
        insert_required_request(&mut tx, request).await?;
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(())
    }

    async fn bootstrap_initial_operator(
        &self,
        installation_id: &str,
        site_id: &str,
        consumed_at: &str,
        user: &KeystoneUserRecord,
        credential: &GovernanceCredentialRecord,
        assignment: &OperatorAssignmentRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<BootstrapInitialOperatorOutcome, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        // Acquire the database-global bootstrap lock before touching the
        // latch or enabled-operator rows. The transaction-scoped advisory
        // lock is released automatically on commit, rollback, or error.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(BOOTSTRAP_ADVISORY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        let latch = sqlx::query("INSERT INTO installation_operator_bootstrap (installation_id, site_id, consumed_at) VALUES ($1, $2, $3) ON CONFLICT (installation_id) DO NOTHING")
            .bind(installation_id)
            .bind(site_id)
            .bind(consumed_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if latch.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(BootstrapInitialOperatorOutcome::Conflict);
        }
        let enabled_operators: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM operator_assignments WHERE enabled = TRUE")
                .fetch_one(&mut *tx)
                .await
                .map_err(StoreError::Database)?;
        if enabled_operators != 0 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(BootstrapInitialOperatorOutcome::Conflict);
        }
        let inserted_user = sqlx::query("INSERT INTO keystone_users (id, domain_id, name, password_hash, email, enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (name) DO NOTHING")
            .bind(&user.id)
            .bind(&user.domain_id)
            .bind(&user.name)
            .bind(&user.password_hash)
            .bind(&user.email)
            .bind(if user.enabled { 1 } else { 0 })
            .bind(&user.created_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if inserted_user.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(BootstrapInitialOperatorOutcome::Conflict);
        }
        let inserted_credential = sqlx::query("INSERT INTO governance_credentials (id, principal_id, kind, verifier, status, disclosure_state, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (principal_id) WHERE status = 'active' DO NOTHING")
            .bind(&credential.id)
            .bind(&credential.principal_id)
            .bind(&credential.kind)
            .bind(&credential.verifier)
            .bind(&credential.status)
            .bind(&credential.disclosure_state)
            .bind(&credential.created_at)
            .bind(&credential.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if inserted_credential.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(BootstrapInitialOperatorOutcome::Conflict);
        }
        let inserted_assignment = sqlx::query("INSERT INTO operator_assignments (id, user_id, profile, enabled, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (user_id, profile) DO NOTHING")
            .bind(&assignment.id)
            .bind(&assignment.user_id)
            .bind(&assignment.profile)
            .bind(assignment.enabled)
            .bind(&assignment.created_at)
            .bind(&assignment.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::Database)?;
        if inserted_assignment.rows_affected() != 1 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(BootstrapInitialOperatorOutcome::Conflict);
        }
        if let Err(error) = insert_required_audit(&mut tx, audit).await {
            let _ = tx.rollback().await;
            return Err(error);
        }
        if let Err(error) = insert_required_request(&mut tx, request).await {
            let _ = tx.rollback().await;
            return Err(error);
        }
        tx.commit().await.map_err(StoreError::Database)?;
        Ok(BootstrapInitialOperatorOutcome::Committed)
    }
}

fn page<T>(
    rows: Vec<sqlx::postgres::PgRow>,
    limit: usize,
    map: fn(&sqlx::postgres::PgRow) -> Result<T, StoreError>,
) -> Result<RepositoryPage<T>, StoreError> {
    let has_more = rows.len() > limit;
    let continuation_key = has_more.then(|| rows[limit - 1].get("id"));
    let items = rows
        .iter()
        .take(limit)
        .map(map)
        .collect::<Result<Vec<_>, _>>()?;
    RepositoryPage::new(items, has_more, continuation_key, limit)
}

async fn insert_required_audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    audit: &AuditEventRecord,
) -> Result<(), StoreError> {
    let result = sqlx::query("INSERT INTO audit_events (event_id,timestamp,request_id,audit_id,principal_id,principal_kind,effective_scope,effective_scope_kind,service,action,resource_type,resource_id,owner_scope,owner_scope_kind,operation_id,outcome,reason_category) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) ON CONFLICT (event_id) DO NOTHING")
        .bind(&audit.event_id).bind(&audit.timestamp).bind(&audit.request_id).bind(&audit.audit_id).bind(&audit.principal_id).bind(&audit.principal_kind).bind(&audit.effective_scope).bind(&audit.effective_scope_kind).bind(&audit.service).bind(&audit.action).bind(&audit.resource_type).bind(&audit.resource_id).bind(&audit.owner_scope).bind(&audit.owner_scope_kind).bind(&audit.operation_id).bind(&audit.outcome).bind(&audit.reason_category)
        .execute(&mut **tx).await.map_err(StoreError::Database)?;
    if result.rows_affected() != 1 {
        return Err(StoreError::AuditEventConflict);
    }
    Ok(())
}

/// Persists the durable request identity in the same transaction as the IAM
/// change. A conflict means a concurrent equivalent request already pinned
/// the key; the whole mutation rolls back and the caller answers from the
/// durable record instead of repeating the change.
async fn insert_required_request(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    request: &GovernanceRequestRecord,
) -> Result<(), StoreError> {
    let result = sqlx::query("INSERT INTO governance_requests (request_id,action,fingerprint,operation_id,response_json,created_at) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (request_id) DO NOTHING")
        .bind(&request.request_id).bind(&request.action).bind(&request.fingerprint).bind(&request.operation_id).bind(&request.response_json).bind(&request.created_at)
        .execute(&mut **tx).await.map_err(StoreError::Database)?;
    if result.rows_affected() != 1 {
        return Err(StoreError::IdempotencyConflict);
    }
    Ok(())
}
