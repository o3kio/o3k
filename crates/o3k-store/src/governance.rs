use async_trait::async_trait;
use sqlx::Row;

use crate::port::durable::bounded_fetch_limit;
use crate::{
    AuditEventRecord, GovernanceCredentialRecord, GovernanceRequestRecord, KeystoneProjectRecord,
    KeystoneRoleAssignmentRecord, KeystoneRoleRecord, KeystoneUserRecord, OperatorAssignmentRecord,
    RepositoryPage, SqliteStore, StoreError,
};

/// A bounded, password-free projection of a native IAM principal. The durable
/// user row also carries credentials; governance reads must never surface
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernancePrincipalRecord {
    pub id: String,
    pub domain_id: String,
    pub name: String,
    pub email: Option<String>,
    pub enabled: bool,
    pub created_at: String,
    pub service: bool,
}

/// The project/role names a principal is granted. Governance callers resolve
/// names for display; the durable assignment remains the authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceRoleGrantRecord {
    pub project_id: String,
    pub role_name: String,
}

/// Existence and enablement facts required before a governance mutation is
/// authorized. The durable store answers all five in one round trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovernanceReferences {
    pub principal_exists: bool,
    pub principal_enabled: bool,
    pub project_exists: bool,
    pub project_enabled: bool,
    pub role_exists: bool,
}

/// The outcome of an atomic assignment-plus-audit create. A replay of an
/// identical assignment is reported as `Existing` so the caller can answer
/// idempotently without a second mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateAssignmentOutcome {
    Created(KeystoneRoleAssignmentRecord),
    Existing(KeystoneRoleAssignmentRecord),
}

/// The outcome of an atomic create against a durable unique identity key
/// (project `(domain_id, name)`, principal `name`). `Existing` reports the
/// conflicting durable record so the caller can answer with a bounded,
/// existence-disclosing-free conflict instead of a second mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateGovernanceIdentityOutcome<T> {
    Created(T),
    Existing(T),
}

/// Outcome of the atomic installation-bound initial operator bootstrap
/// transaction. `Conflict` means the singleton latch was already consumed, an
/// enabled operator assignment already existed, or a durable uniqueness key
/// conflicted; the whole transaction rolled back so no partial state remains.
/// Store failures (including audit or request-pin conflicts) propagate as
/// `StoreError` after rolling back the transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapInitialOperatorOutcome {
    Committed,
    Conflict,
}

/// Credential lifecycle status values persisted in `governance_credentials`.
pub const GOVERNANCE_CREDENTIAL_STATUS_ACTIVE: &str = "active";
pub const GOVERNANCE_CREDENTIAL_STATUS_DISABLED: &str = "disabled";

/// Application-level credential state persisted in `governance_credentials`.
/// It means the application durably authorized one response to contain the
/// secret; it does not claim client receipt or durable storage. A committed
/// issuance is never replayed with its secret. Recovery after an unknown
/// response requires authenticated rotation or revocation.
pub const GOVERNANCE_DISCLOSURE_COMMITTED: &str = "disclosure-committed";

/// The only credential kind the bounded EA qualification workflow registers.
pub const GOVERNANCE_CREDENTIAL_KIND_PASSWORD: &str = "password";

/// Server-side filters for the assignment collection. Every set field is
/// pushed into SQL.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GovernanceAssignmentFilter {
    pub principal_id: Option<String>,
    pub project_id: Option<String>,
    pub role_id: Option<String>,
}

/// Bounded native IAM governance reads and existence checks.
#[async_trait]
pub trait GovernanceReadRepository: Send + Sync {
    async fn list_governance_projects_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<KeystoneProjectRecord>, StoreError>;
    async fn get_governance_project(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneProjectRecord>, StoreError>;
    async fn list_governance_principals_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<GovernancePrincipalRecord>, StoreError>;
    async fn get_governance_principal(
        &self,
        id: &str,
    ) -> Result<Option<GovernancePrincipalRecord>, StoreError>;
    async fn list_governance_roles_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<KeystoneRoleRecord>, StoreError>;
    async fn get_governance_role(&self, id: &str)
    -> Result<Option<KeystoneRoleRecord>, StoreError>;
    async fn list_governance_assignments_page(
        &self,
        filter: &GovernanceAssignmentFilter,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<KeystoneRoleAssignmentRecord>, StoreError>;
    async fn get_governance_assignment(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneRoleAssignmentRecord>, StoreError>;
    async fn get_governance_role_grants(
        &self,
        principal_id: &str,
    ) -> Result<Vec<GovernanceRoleGrantRecord>, StoreError>;
    async fn list_governance_operator_assignments_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<OperatorAssignmentRecord>, StoreError>;
    async fn get_governance_operator_assignment(
        &self,
        id: &str,
    ) -> Result<Option<OperatorAssignmentRecord>, StoreError>;
    async fn get_governance_operator_assignment_by_owner(
        &self,
        user_id: &str,
        profile: &str,
    ) -> Result<Option<OperatorAssignmentRecord>, StoreError>;
    async fn check_governance_references(
        &self,
        principal_id: &str,
        project_id: &str,
        role_id: &str,
    ) -> Result<GovernanceReferences, StoreError>;

    /// Reads one credential record (verifier + disclosure state; never a
    /// recoverable secret, which is unrepresentable here).
    async fn get_governance_credential(
        &self,
        id: &str,
    ) -> Result<Option<GovernanceCredentialRecord>, StoreError>;

    /// Reads the active credential for a principal, if any.
    async fn get_active_governance_credential_for_principal(
        &self,
        principal_id: &str,
    ) -> Result<Option<GovernanceCredentialRecord>, StoreError>;

    /// Reads a durable request-identity record for replay detection.
    async fn get_governance_request(
        &self,
        request_id: &str,
    ) -> Result<Option<GovernanceRequestRecord>, StoreError>;

    /// Resolves an assignment by its durable triple.
    async fn get_governance_assignment_by_triple(
        &self,
        user_id: &str,
        project_id: &str,
        role_id: &str,
    ) -> Result<Option<KeystoneRoleAssignmentRecord>, StoreError>;

    /// Reports whether a canonical principal with `name` already exists.
    async fn governance_principal_name_exists(&self, name: &str) -> Result<bool, StoreError>;
}

/// Atomic native IAM governance mutations with required audit/request pins.
#[async_trait]
pub trait GovernanceMutationRepository: Send + Sync {
    async fn create_role_assignment_with_audit(
        &self,
        assignment: &KeystoneRoleAssignmentRecord,
        audit: &AuditEventRecord,
    ) -> Result<CreateAssignmentOutcome, StoreError>;
    async fn delete_role_assignment_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
    ) -> Result<bool, StoreError>;
    async fn create_operator_assignment_with_audit(
        &self,
        assignment: &OperatorAssignmentRecord,
        audit: &AuditEventRecord,
    ) -> Result<bool, StoreError>;
    async fn delete_operator_assignment_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
    ) -> Result<bool, StoreError>;

    // ── SPEC-0052 check 12 bounded native administrative IAM workflow ──────
    //
    // Every mutation below commits its domain change, its required audit
    // event, and its durable request-identity record in ONE transaction, so
    // there is no observable partial authority and an equivalent retry can
    // return the original durable result without repeating the mutation.

    /// Atomically creates a canonical project. A conflicting `(domain_id,
    /// name)` is reported as `Existing` with the durable record; no audit
    /// event or request record is written for the conflict path.
    async fn create_governance_project_with_audit(
        &self,
        project: &KeystoneProjectRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<CreateGovernanceIdentityOutcome<KeystoneProjectRecord>, StoreError>;

    /// Atomically creates a canonical principal. The durable `name` key is
    /// globally unique; a conflict is reported as `Existing`.
    async fn create_governance_principal_with_audit(
        &self,
        user: &KeystoneUserRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<CreateGovernanceIdentityOutcome<KeystoneUserRecord>, StoreError>;

    /// Atomically registers a credential. The partial unique index allows at
    /// most one active credential per principal; `Ok(false)` reports that an
    /// active credential already exists (creation and rotation are serialized
    /// durably, never by a process-local lock).
    async fn create_governance_credential_with_audit(
        &self,
        credential: &GovernanceCredentialRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError>;

    /// Atomically rotates a credential: the old record is disabled and the
    /// replacement inserted in one transaction. `Ok(None)` reports that no
    /// active credential with `old_id` exists.
    async fn rotate_governance_credential_with_audit(
        &self,
        old_id: &str,
        replacement: &GovernanceCredentialRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
        now: &str,
    ) -> Result<Option<GovernanceCredentialRecord>, StoreError>;

    /// Atomically disables a credential. `Ok(false)` reports that no active
    /// credential with `id` exists.
    async fn disable_governance_credential_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
        now: &str,
    ) -> Result<bool, StoreError>;

    /// Atomically disables a canonical principal (`enabled = 1 → 0`).
    /// `Ok(false)` reports the principal is absent or already disabled.
    async fn disable_governance_user_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError>;

    /// Atomically disables a canonical project (`enabled = 1 → 0`).
    /// `Ok(false)` reports the project is absent or already disabled.
    async fn disable_governance_project_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError>;

    /// Pins a durable request identity without a domain change (the
    /// assignment-create replay path where authority already existed).
    /// `Ok(false)` reports a raced key conflict; the caller must re-read the
    /// stored record and answer with it. This insert is idempotent-convergent:
    /// it never overwrites an existing key.
    async fn insert_governance_request(
        &self,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError>;

    /// Atomically assigns membership, mirroring
    /// [`GovernanceRepository::create_role_assignment_with_audit`] while also
    /// pinning the request identity for this workflow. The audit event and
    /// request pin are written only when authority is actually created; the
    /// `Existing` path performs no write (the caller pins this request
    /// identity to the canonical row it already learned, so the pinned
    /// response always names the durable assignment).
    async fn create_governance_assignment_with_audit(
        &self,
        assignment: &KeystoneRoleAssignmentRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<CreateAssignmentOutcome, StoreError>;

    /// Atomically removes membership and pins the request identity.
    async fn delete_governance_assignment_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError>;

    /// Atomically records the required audit event and request pin for a
    /// workflow mutation with no domain-table change (EA-bounded token
    /// issuance). A request-identity conflict rolls back both inserts so the
    /// caller answers from the durable record instead of repeating the
    /// issuance.
    async fn record_governance_audit_request(
        &self,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<(), StoreError>;

    /// Atomically commits the installation-bound one-time initial operator:
    /// claims the singleton latch keyed by canonical `installation_id` with a
    /// database-enforced compare-and-swap (`INSERT ... ON CONFLICT DO
    /// NOTHING`, requiring one affected row), verifies zero enabled
    /// `operator_assignments` rows while holding the latch, then inserts the
    /// dedicated principal (insert-only), active password credential, enabled
    /// `operator-console` assignment, exactly one audit event, and the
    /// secret-free request pin. Any failure or conflict rolls back everything,
    /// including latch consumption.
    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<BootstrapInitialOperatorOutcome, StoreError>;
}

/// Compatibility aggregate for the native IAM governance read and mutation ports. It declares no methods directly; prefer the narrow sub-trait a caller needs.
pub trait GovernanceRepository:
    Send + Sync + GovernanceReadRepository + GovernanceMutationRepository
{
}

impl<T> GovernanceRepository for T where
    T: Send + Sync + GovernanceReadRepository + GovernanceMutationRepository
{
}

fn project_row(r: &sqlx::sqlite::SqliteRow) -> Result<KeystoneProjectRecord, StoreError> {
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

fn principal_row(r: &sqlx::sqlite::SqliteRow) -> Result<GovernancePrincipalRecord, StoreError> {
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
        service: r
            .try_get::<i32, _>("is_service")
            .map_err(StoreError::Database)?
            != 0,
    })
}

fn role_row(r: &sqlx::sqlite::SqliteRow) -> Result<KeystoneRoleRecord, StoreError> {
    Ok(KeystoneRoleRecord {
        id: r.try_get("id").map_err(StoreError::Database)?,
        name: r.try_get("name").map_err(StoreError::Database)?,
        description: r.try_get("description").map_err(StoreError::Database)?,
        created_at: r.try_get("created_at").map_err(StoreError::Database)?,
    })
}

fn assignment_row(r: &sqlx::sqlite::SqliteRow) -> Result<KeystoneRoleAssignmentRecord, StoreError> {
    Ok(KeystoneRoleAssignmentRecord {
        id: r.try_get("id").map_err(StoreError::Database)?,
        user_id: r.try_get("user_id").map_err(StoreError::Database)?,
        project_id: r.try_get("project_id").map_err(StoreError::Database)?,
        role_id: r.try_get("role_id").map_err(StoreError::Database)?,
        created_at: r.try_get("created_at").map_err(StoreError::Database)?,
    })
}

fn operator_row(r: &sqlx::sqlite::SqliteRow) -> Result<OperatorAssignmentRecord, StoreError> {
    Ok(OperatorAssignmentRecord {
        id: r.try_get("id").map_err(StoreError::Database)?,
        user_id: r.try_get("user_id").map_err(StoreError::Database)?,
        profile: r.try_get("profile").map_err(StoreError::Database)?,
        enabled: r
            .try_get::<i32, _>("enabled")
            .map_err(StoreError::Database)?
            != 0,
        created_at: r.try_get("created_at").map_err(StoreError::Database)?,
        updated_at: r.try_get("updated_at").map_err(StoreError::Database)?,
    })
}

fn credential_row(r: &sqlx::sqlite::SqliteRow) -> Result<GovernanceCredentialRecord, StoreError> {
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

fn request_row(r: &sqlx::sqlite::SqliteRow) -> Result<GovernanceRequestRecord, StoreError> {
    Ok(GovernanceRequestRecord {
        request_id: r.try_get("request_id").map_err(StoreError::Database)?,
        action: r.try_get("action").map_err(StoreError::Database)?,
        fingerprint: r.try_get("fingerprint").map_err(StoreError::Database)?,
        operation_id: r.try_get("operation_id").map_err(StoreError::Database)?,
        response_json: r.try_get("response_json").map_err(StoreError::Database)?,
        created_at: r.try_get("created_at").map_err(StoreError::Database)?,
    })
}

fn sqlite_user_row(r: &sqlx::sqlite::SqliteRow) -> Result<KeystoneUserRecord, StoreError> {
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

#[async_trait]
impl GovernanceReadRepository for SqliteStore {
    async fn list_governance_projects_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<KeystoneProjectRecord>, StoreError> {
        let n = bounded_fetch_limit(limit)?;
        let rows = sqlx::query("SELECT id, domain_id, name, description, enabled, created_at FROM keystone_projects WHERE (? IS NULL OR id > ?) ORDER BY id ASC LIMIT ?")
            .bind(after_id)
            .bind(after_id)
            .bind(n)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        page(rows, limit, "id", project_row)
    }

    async fn get_governance_project(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneProjectRecord>, StoreError> {
        let row = sqlx::query("SELECT id, domain_id, name, description, enabled, created_at FROM keystone_projects WHERE id = ?")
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
        let rows = sqlx::query("SELECT u.id, u.domain_id, u.name, u.email, u.enabled, u.created_at, EXISTS(SELECT 1 FROM keystone_role_assignments ra JOIN keystone_roles r ON r.id = ra.role_id WHERE ra.user_id = u.id AND r.name = 'service') AS is_service FROM keystone_users u WHERE (? IS NULL OR u.id > ?) ORDER BY u.id ASC LIMIT ?")
            .bind(after_id)
            .bind(after_id)
            .bind(n)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        page(rows, limit, "id", principal_row)
    }

    async fn get_governance_principal(
        &self,
        id: &str,
    ) -> Result<Option<GovernancePrincipalRecord>, StoreError> {
        let row = sqlx::query("SELECT u.id, u.domain_id, u.name, u.email, u.enabled, u.created_at, EXISTS(SELECT 1 FROM keystone_role_assignments ra JOIN keystone_roles r ON r.id = ra.role_id WHERE ra.user_id = u.id AND r.name = 'service') AS is_service FROM keystone_users u WHERE u.id = ?")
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
        let rows = sqlx::query("SELECT id, name, description, created_at FROM keystone_roles WHERE (? IS NULL OR id > ?) ORDER BY id ASC LIMIT ?")
            .bind(after_id)
            .bind(after_id)
            .bind(n)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        page(rows, limit, "id", role_row)
    }

    async fn get_governance_role(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneRoleRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, description, created_at FROM keystone_roles WHERE id = ?",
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
        let rows = sqlx::query("SELECT id, user_id, project_id, role_id, created_at FROM keystone_role_assignments WHERE (? IS NULL OR id > ?) AND (? IS NULL OR user_id = ?) AND (? IS NULL OR project_id = ?) AND (? IS NULL OR role_id = ?) ORDER BY id ASC LIMIT ?")
            .bind(after_id)
            .bind(after_id)
            .bind(&filter.principal_id)
            .bind(&filter.principal_id)
            .bind(&filter.project_id)
            .bind(&filter.project_id)
            .bind(&filter.role_id)
            .bind(&filter.role_id)
            .bind(n)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        page(rows, limit, "id", assignment_row)
    }

    async fn get_governance_assignment(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneRoleAssignmentRecord>, StoreError> {
        let row = sqlx::query("SELECT id, user_id, project_id, role_id, created_at FROM keystone_role_assignments WHERE id = ?")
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
        let rows = sqlx::query("SELECT ra.project_id, r.name FROM keystone_role_assignments ra JOIN keystone_roles r ON r.id = ra.role_id WHERE ra.user_id = ? ORDER BY ra.project_id ASC, r.name ASC")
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
        let rows = sqlx::query("SELECT id, user_id, profile, enabled, created_at, updated_at FROM operator_assignments WHERE (? IS NULL OR id > ?) ORDER BY id ASC LIMIT ?")
            .bind(after_id)
            .bind(after_id)
            .bind(n)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        page(rows, limit, "id", operator_row)
    }

    async fn get_governance_operator_assignment(
        &self,
        id: &str,
    ) -> Result<Option<OperatorAssignmentRecord>, StoreError> {
        let row = sqlx::query("SELECT id, user_id, profile, enabled, created_at, updated_at FROM operator_assignments WHERE id = ?")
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
        let row = sqlx::query("SELECT id, user_id, profile, enabled, created_at, updated_at FROM operator_assignments WHERE user_id = ? AND profile = ?")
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
        let row = sqlx::query("SELECT (SELECT COUNT(*) FROM keystone_users WHERE id = ?), (SELECT COUNT(*) FROM keystone_users WHERE id = ? AND enabled = 1), (SELECT COUNT(*) FROM keystone_projects WHERE id = ?), (SELECT COUNT(*) FROM keystone_projects WHERE id = ? AND enabled = 1), (SELECT COUNT(*) FROM keystone_roles WHERE id = ?)")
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
        let row = sqlx::query("SELECT id, principal_id, kind, verifier, status, disclosure_state, created_at, updated_at FROM governance_credentials WHERE id = ?")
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
        let row = sqlx::query("SELECT id, principal_id, kind, verifier, status, disclosure_state, created_at, updated_at FROM governance_credentials WHERE principal_id = ? AND status = 'active'")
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
        let row = sqlx::query("SELECT request_id, action, fingerprint, operation_id, response_json, created_at FROM governance_requests WHERE request_id = ?")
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
        let row = sqlx::query("SELECT id, user_id, project_id, role_id, created_at FROM keystone_role_assignments WHERE user_id = ? AND project_id = ? AND role_id = ?")
            .bind(user_id)
            .bind(project_id)
            .bind(role_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        row.as_ref().map(assignment_row).transpose()
    }
    async fn governance_principal_name_exists(&self, name: &str) -> Result<bool, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM keystone_users WHERE name = ?")
            .bind(name)
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        Ok(count > 0)
    }
}

#[async_trait]
impl GovernanceMutationRepository for SqliteStore {
    async fn create_role_assignment_with_audit(
        &self,
        assignment: &KeystoneRoleAssignmentRecord,
        audit: &AuditEventRecord,
    ) -> Result<CreateAssignmentOutcome, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let inserted = sqlx::query("INSERT INTO keystone_role_assignments (id, user_id, project_id, role_id, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, project_id, role_id) DO NOTHING")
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
        let existing = sqlx::query("SELECT id, user_id, project_id, role_id, created_at FROM keystone_role_assignments WHERE user_id = ? AND project_id = ? AND role_id = ?")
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
        let deleted = sqlx::query("DELETE FROM keystone_role_assignments WHERE id = ?")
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
        let inserted = sqlx::query("INSERT INTO operator_assignments (id, user_id, profile, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(user_id, profile) DO NOTHING")
            .bind(&assignment.id)
            .bind(&assignment.user_id)
            .bind(&assignment.profile)
            .bind(if assignment.enabled { 1 } else { 0 })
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
        let deleted = sqlx::query("DELETE FROM operator_assignments WHERE id = ?")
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
        let inserted = sqlx::query("INSERT INTO keystone_projects (id, domain_id, name, description, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(domain_id, name) DO NOTHING")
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
        let existing = sqlx::query("SELECT id, domain_id, name, description, enabled, created_at FROM keystone_projects WHERE domain_id = ? AND name = ?")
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
        let inserted = sqlx::query("INSERT INTO keystone_users (id, domain_id, name, password_hash, email, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(name) DO NOTHING")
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
        let existing = sqlx::query("SELECT id, domain_id, name, password_hash, email, enabled, created_at FROM keystone_users WHERE name = ?")
            .bind(&user.name)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::Database)?
            .ok_or(StoreError::ResourceAlreadyExists)?;
        Ok(CreateGovernanceIdentityOutcome::Existing(sqlite_user_row(
            &existing,
        )?))
    }

    async fn create_governance_credential_with_audit(
        &self,
        credential: &GovernanceCredentialRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(StoreError::Database)?;
        let inserted = sqlx::query("INSERT INTO governance_credentials (id, principal_id, kind, verifier, status, disclosure_state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(principal_id) WHERE status = 'active' DO NOTHING")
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
            "UPDATE governance_credentials SET status = 'disabled', updated_at = ? WHERE id = ? AND status = 'active'",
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
        sqlx::query("INSERT INTO governance_credentials (id, principal_id, kind, verifier, status, disclosure_state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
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
            "UPDATE governance_credentials SET status = 'disabled', updated_at = ? WHERE id = ? AND status = 'active'",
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
            sqlx::query("UPDATE keystone_users SET enabled = 0 WHERE id = ? AND enabled = 1")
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
            sqlx::query("UPDATE keystone_projects SET enabled = 0 WHERE id = ? AND enabled = 1")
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
        let inserted = sqlx::query("INSERT INTO governance_requests (request_id, action, fingerprint, operation_id, response_json, created_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(request_id) DO NOTHING")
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
        let inserted = sqlx::query("INSERT INTO keystone_role_assignments (id, user_id, project_id, role_id, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, project_id, role_id) DO NOTHING")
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
        let existing = sqlx::query("SELECT id, user_id, project_id, role_id, created_at FROM keystone_role_assignments WHERE user_id = ? AND project_id = ? AND role_id = ?")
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
        let deleted = sqlx::query("DELETE FROM keystone_role_assignments WHERE id = ?")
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
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(StoreError::Database)?;
        let latch = sqlx::query("INSERT INTO installation_operator_bootstrap (installation_id, site_id, consumed_at) VALUES (?, ?, ?) ON CONFLICT(installation_id) DO NOTHING")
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
            sqlx::query_scalar("SELECT COUNT(*) FROM operator_assignments WHERE enabled = 1")
                .fetch_one(&mut *tx)
                .await
                .map_err(StoreError::Database)?;
        if enabled_operators != 0 {
            tx.rollback().await.map_err(StoreError::Database)?;
            return Ok(BootstrapInitialOperatorOutcome::Conflict);
        }
        let inserted_user = sqlx::query("INSERT INTO keystone_users (id, domain_id, name, password_hash, email, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(name) DO NOTHING")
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
        let inserted_credential = sqlx::query("INSERT INTO governance_credentials (id, principal_id, kind, verifier, status, disclosure_state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(principal_id) WHERE status = 'active' DO NOTHING")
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
        let inserted_assignment = sqlx::query("INSERT INTO operator_assignments (id, user_id, profile, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(user_id, profile) DO NOTHING")
            .bind(&assignment.id)
            .bind(&assignment.user_id)
            .bind(&assignment.profile)
            .bind(if assignment.enabled { 1 } else { 0 })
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

/// Builds a validated bounded page from a look-ahead fetch. `rows` holds at
/// most `limit + 1` rows; the continuation key is the primary key of the last
/// kept row, never the look-ahead row.
fn page<T>(
    rows: Vec<sqlx::sqlite::SqliteRow>,
    limit: usize,
    key_column: &str,
    map: fn(&sqlx::sqlite::SqliteRow) -> Result<T, StoreError>,
) -> Result<RepositoryPage<T>, StoreError> {
    let has_more = rows.len() > limit;
    let continuation_key = has_more.then(|| rows[limit - 1].get(key_column));
    let items = rows
        .iter()
        .take(limit)
        .map(map)
        .collect::<Result<Vec<_>, _>>()?;
    RepositoryPage::new(items, has_more, continuation_key, limit)
}

async fn insert_required_audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    audit: &AuditEventRecord,
) -> Result<(), StoreError> {
    let result = sqlx::query("INSERT INTO audit_events (event_id,timestamp,request_id,audit_id,principal_id,principal_kind,effective_scope,effective_scope_kind,service,action,resource_type,resource_id,owner_scope,owner_scope_kind,operation_id,outcome,reason_category) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(event_id) DO NOTHING")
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
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    request: &GovernanceRequestRecord,
) -> Result<(), StoreError> {
    let result = sqlx::query("INSERT INTO governance_requests (request_id,action,fingerprint,operation_id,response_json,created_at) VALUES (?,?,?,?,?,?) ON CONFLICT(request_id) DO NOTHING")
        .bind(&request.request_id).bind(&request.action).bind(&request.fingerprint).bind(&request.operation_id).bind(&request.response_json).bind(&request.created_at)
        .execute(&mut **tx).await.map_err(StoreError::Database)?;
    if result.rows_affected() != 1 {
        return Err(StoreError::IdempotencyConflict);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::port::service_repos::IdentityRepository;
    use crate::{KeystoneDomainRecord, KeystoneUserRecord};

    const NOW: &str = "2026-01-01T00:00:00Z";

    async fn seed_domain(store: &SqliteStore) -> Result<(), StoreError> {
        store
            .insert_keystone_domain(&KeystoneDomainRecord {
                id: "default".to_owned(),
                name: "Default".to_owned(),
                description: None,
                enabled: true,
                created_at: NOW.to_owned(),
            })
            .await
    }

    async fn seed_user(store: &SqliteStore, id: &str, enabled: bool) -> Result<(), StoreError> {
        store
            .insert_keystone_user(&KeystoneUserRecord {
                id: id.to_owned(),
                domain_id: "default".to_owned(),
                name: format!("name-{id}"),
                password_hash: "pbkdf2_sha256$1$test".to_owned(),
                email: Some(format!("{id}@example.test")),
                enabled,
                created_at: NOW.to_owned(),
            })
            .await
    }

    async fn seed_project(store: &SqliteStore, id: &str, enabled: bool) -> Result<(), StoreError> {
        store
            .insert_keystone_project(&KeystoneProjectRecord {
                id: id.to_owned(),
                domain_id: "default".to_owned(),
                name: format!("name-{id}"),
                description: None,
                enabled,
                created_at: NOW.to_owned(),
            })
            .await
    }

    async fn seed_role(store: &SqliteStore, id: &str) -> Result<(), StoreError> {
        store
            .insert_keystone_role(&KeystoneRoleRecord {
                id: id.to_owned(),
                name: format!("name-{id}"),
                description: None,
                created_at: NOW.to_owned(),
            })
            .await
    }

    fn assignment(id: &str, user: &str, project: &str, role: &str) -> KeystoneRoleAssignmentRecord {
        KeystoneRoleAssignmentRecord {
            id: id.to_owned(),
            user_id: user.to_owned(),
            project_id: project.to_owned(),
            role_id: role.to_owned(),
            created_at: NOW.to_owned(),
        }
    }

    fn audit_event(tag: &str) -> AuditEventRecord {
        AuditEventRecord {
            event_id: format!("gov-audit-{tag}-{}", uuid::Uuid::now_v7()),
            timestamp: NOW.to_owned(),
            request_id: "gov-request".to_owned(),
            audit_id: "gov-audit".to_owned(),
            principal_id: "operator".to_owned(),
            principal_kind: "user".to_owned(),
            effective_scope: "system".to_owned(),
            effective_scope_kind: "project".to_owned(),
            service: "identity".to_owned(),
            action: "identity:CreateRoleAssignment".to_owned(),
            resource_type: Some("identity:role_assignment".to_owned()),
            resource_id: None,
            owner_scope: None,
            owner_scope_kind: None,
            operation_id: None,
            outcome: "succeeded".to_owned(),
            reason_category: None,
        }
    }

    async fn audit_count(store: &SqliteStore) -> Result<i64, StoreError> {
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&store.pool)
            .await
            .map_err(StoreError::Database)
    }

    #[tokio::test]
    async fn governance_collections_page_without_overlap() -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        for i in 1..=3 {
            seed_project(&store, &format!("proj-{i}"), true).await?;
            seed_role(&store, &format!("role-{i}")).await?;
        }

        let first = store.list_governance_projects_page(None, 2).await?;
        assert_eq!(
            first
                .items
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>(),
            ["proj-1", "proj-2"]
        );
        assert!(first.has_more);
        assert_eq!(first.continuation_key.as_deref(), Some("proj-2"));

        let second = store
            .list_governance_projects_page(first.continuation_key.as_deref(), 2)
            .await?;
        assert_eq!(
            second
                .items
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>(),
            ["proj-3"]
        );
        assert!(!second.has_more);
        assert_eq!(second.continuation_key, None);

        let roles = store.list_governance_roles_page(None, 2).await?;
        assert_eq!(
            roles
                .items
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            ["role-1", "role-2"]
        );
        assert!(roles.has_more);

        assert!(store.list_governance_projects_page(None, 0).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn governance_references_report_missing_and_disabled() -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        seed_user(&store, "user-on", true).await?;
        seed_user(&store, "user-off", false).await?;
        seed_project(&store, "proj-on", true).await?;
        seed_project(&store, "proj-off", false).await?;
        seed_role(&store, "role-1").await?;

        let missing = store
            .check_governance_references("missing-user", "proj-on", "role-1")
            .await?;
        assert_eq!(
            missing,
            GovernanceReferences {
                principal_exists: false,
                principal_enabled: false,
                project_exists: true,
                project_enabled: true,
                role_exists: true,
            }
        );

        let enabled = store
            .check_governance_references("user-on", "proj-on", "role-1")
            .await?;
        assert!(enabled.principal_exists && enabled.principal_enabled);
        assert!(enabled.project_exists && enabled.project_enabled);
        assert!(enabled.role_exists);

        let disabled_principal = store
            .check_governance_references("user-off", "proj-on", "role-1")
            .await?;
        assert!(disabled_principal.principal_exists);
        assert!(!disabled_principal.principal_enabled);

        let disabled_project = store
            .check_governance_references("user-on", "proj-off", "role-1")
            .await?;
        assert!(disabled_project.project_exists);
        assert!(!disabled_project.project_enabled);

        let no_role = store
            .check_governance_references("user-on", "proj-on", "missing-role")
            .await?;
        assert!(!no_role.role_exists);
        Ok(())
    }

    #[tokio::test]
    async fn governance_principal_projection_hides_credentials() -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        seed_user(&store, "user-1", true).await?;
        seed_project(&store, "proj-1", true).await?;
        store
            .insert_keystone_role(&KeystoneRoleRecord {
                id: "role-service".to_owned(),
                name: "service".to_owned(),
                description: None,
                created_at: NOW.to_owned(),
            })
            .await?;

        let plain = store
            .get_governance_principal("user-1")
            .await?
            .ok_or_else(|| StoreError::Corrupt("principal missing".to_owned()))?;
        assert!(!plain.service);
        assert_eq!(plain.email.as_deref(), Some("user-1@example.test"));

        assert_eq!(store.get_governance_principal("service-user").await?, None);

        store
            .insert_keystone_user(&KeystoneUserRecord {
                id: "service-user".to_owned(),
                domain_id: "default".to_owned(),
                name: "service-user".to_owned(),
                password_hash: "pbkdf2_sha256$1$test".to_owned(),
                email: None,
                enabled: true,
                created_at: NOW.to_owned(),
            })
            .await?;
        let service_id = "service-user".to_owned();
        store
            .create_role_assignment_with_audit(
                &assignment("svc-assign", &service_id, "proj-1", "role-service"),
                &audit_event("service"),
            )
            .await?;
        let projected = store
            .get_governance_principal(&service_id)
            .await?
            .ok_or_else(|| StoreError::Corrupt("service principal missing".to_owned()))?;
        assert!(projected.service);
        Ok(())
    }

    #[tokio::test]
    async fn governance_role_assignment_create_is_idempotent_with_required_audit()
    -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        seed_user(&store, "user-1", true).await?;
        seed_project(&store, "proj-1", true).await?;
        seed_role(&store, "role-1").await?;

        let created = store
            .create_role_assignment_with_audit(
                &assignment("assign-1", "user-1", "proj-1", "role-1"),
                &audit_event("create"),
            )
            .await?;
        assert_eq!(
            created,
            CreateAssignmentOutcome::Created(assignment("assign-1", "user-1", "proj-1", "role-1"))
        );

        // A replay with a fresh id but the same durable triple converges on the
        // original row and does not write a second audit event.
        let replay = store
            .create_role_assignment_with_audit(
                &assignment("assign-2", "user-1", "proj-1", "role-1"),
                &audit_event("replay"),
            )
            .await?;
        let existing = match replay {
            CreateAssignmentOutcome::Existing(existing) => existing,
            CreateAssignmentOutcome::Created(_) => {
                return Err(StoreError::Corrupt(
                    "replayed assignment was reported as created".to_owned(),
                ));
            }
        };
        assert_eq!(existing.id, "assign-1");
        assert_eq!(audit_count(&store).await?, 1);
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM keystone_role_assignments")
            .fetch_one(&store.pool)
            .await
            .map_err(StoreError::Database)?;
        assert_eq!(rows, 1);
        Ok(())
    }

    #[tokio::test]
    async fn governance_create_rolls_back_when_required_audit_fails() -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        seed_user(&store, "user-1", true).await?;
        seed_project(&store, "proj-1", true).await?;
        seed_role(&store, "role-1").await?;

        sqlx::query(
            "CREATE TRIGGER governance_test_fail_audit BEFORE INSERT ON audit_events
             BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END",
        )
        .execute(&store.pool)
        .await
        .map_err(StoreError::Database)?;

        let failed = store
            .create_role_assignment_with_audit(
                &assignment("assign-1", "user-1", "proj-1", "role-1"),
                &audit_event("fail"),
            )
            .await;
        assert!(matches!(failed, Err(StoreError::Database(_))));
        assert_eq!(store.get_governance_assignment("assign-1").await?, None);
        assert_eq!(audit_count(&store).await?, 0);

        sqlx::query("DROP TRIGGER governance_test_fail_audit")
            .execute(&store.pool)
            .await
            .map_err(StoreError::Database)?;
        let recovered = store
            .create_role_assignment_with_audit(
                &assignment("assign-1", "user-1", "proj-1", "role-1"),
                &audit_event("recovered"),
            )
            .await?;
        assert!(matches!(recovered, CreateAssignmentOutcome::Created(_)));
        assert_eq!(audit_count(&store).await?, 1);
        Ok(())
    }

    #[tokio::test]
    async fn governance_delete_rolls_back_when_required_audit_fails() -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        seed_user(&store, "user-1", true).await?;
        seed_project(&store, "proj-1", true).await?;
        seed_role(&store, "role-1").await?;

        let absent = store
            .delete_role_assignment_with_audit("missing", &audit_event("absent"))
            .await?;
        assert!(!absent);

        store
            .create_role_assignment_with_audit(
                &assignment("assign-1", "user-1", "proj-1", "role-1"),
                &audit_event("create"),
            )
            .await?;

        sqlx::query(
            "CREATE TRIGGER governance_test_fail_delete_audit BEFORE INSERT ON audit_events
             BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END",
        )
        .execute(&store.pool)
        .await
        .map_err(StoreError::Database)?;
        let failed = store
            .delete_role_assignment_with_audit("assign-1", &audit_event("fail-delete"))
            .await;
        assert!(matches!(failed, Err(StoreError::Database(_))));
        assert!(store.get_governance_assignment("assign-1").await?.is_some());
        assert_eq!(audit_count(&store).await?, 1);

        sqlx::query("DROP TRIGGER governance_test_fail_delete_audit")
            .execute(&store.pool)
            .await
            .map_err(StoreError::Database)?;
        let deleted = store
            .delete_role_assignment_with_audit("assign-1", &audit_event("delete"))
            .await?;
        assert!(deleted);
        assert_eq!(store.get_governance_assignment("assign-1").await?, None);
        assert_eq!(audit_count(&store).await?, 2);
        Ok(())
    }

    #[tokio::test]
    async fn governance_assignment_filter_and_role_grants() -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        seed_user(&store, "user-1", true).await?;
        seed_user(&store, "user-2", true).await?;
        seed_project(&store, "proj-1", true).await?;
        seed_project(&store, "proj-2", true).await?;
        seed_role(&store, "role-a").await?;
        seed_role(&store, "role-b").await?;

        for (id, user, project, role) in [
            ("a-1", "user-1", "proj-1", "role-a"),
            ("a-2", "user-1", "proj-2", "role-b"),
            ("a-3", "user-2", "proj-1", "role-a"),
        ] {
            store
                .create_role_assignment_with_audit(
                    &assignment(id, user, project, role),
                    &audit_event(id),
                )
                .await?;
        }

        let filter = GovernanceAssignmentFilter {
            principal_id: Some("user-1".to_owned()),
            project_id: None,
            role_id: Some("role-b".to_owned()),
        };
        let filtered = store
            .list_governance_assignments_page(&filter, None, 10)
            .await?;
        assert_eq!(
            filtered
                .items
                .iter()
                .map(|a| a.id.as_str())
                .collect::<Vec<_>>(),
            ["a-2"]
        );
        assert!(!filtered.has_more);

        let grants = store.get_governance_role_grants("user-1").await?;
        assert_eq!(
            grants,
            vec![
                GovernanceRoleGrantRecord {
                    project_id: "proj-1".to_owned(),
                    role_name: "name-role-a".to_owned(),
                },
                GovernanceRoleGrantRecord {
                    project_id: "proj-2".to_owned(),
                    role_name: "name-role-b".to_owned(),
                },
            ]
        );
        assert_eq!(store.get_governance_role_grants("user-2").await?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn governance_operator_assignment_is_mutually_audited() -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        seed_user(&store, "user-1", true).await?;

        let operator = OperatorAssignmentRecord {
            id: "operator-1".to_owned(),
            user_id: "user-1".to_owned(),
            profile: "operator".to_owned(),
            enabled: true,
            created_at: NOW.to_owned(),
            updated_at: NOW.to_owned(),
        };
        assert!(
            store
                .create_operator_assignment_with_audit(&operator, &audit_event("operator"))
                .await?
        );
        let duplicate = OperatorAssignmentRecord {
            id: "operator-2".to_owned(),
            ..operator.clone()
        };
        assert!(
            !store
                .create_operator_assignment_with_audit(&duplicate, &audit_event("operator-dup"))
                .await?
        );
        assert_eq!(
            store
                .get_governance_operator_assignment("operator-1")
                .await?,
            Some(operator)
        );
        assert_eq!(audit_count(&store).await?, 1);
        assert!(
            store
                .delete_operator_assignment_with_audit("operator-1", &audit_event("operator-del"))
                .await?
        );
        assert_eq!(
            store
                .get_governance_operator_assignment("operator-1")
                .await?,
            None
        );
        Ok(())
    }

    #[tokio::test]
    async fn governance_concurrent_identical_assignments_converge()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = std::path::PathBuf::from(format!(
            "/tmp/o3k-governance-race-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store = crate::testkit::open_file(&path).await?;
        seed_domain(&store).await?;
        seed_user(&store, "user-1", true).await?;
        seed_project(&store, "proj-1", true).await?;
        seed_role(&store, "role-1").await?;

        let first = store.clone();
        let second = store.clone();
        let task_a = tokio::spawn(async move {
            first
                .create_role_assignment_with_audit(
                    &assignment("assign-a", "user-1", "proj-1", "role-1"),
                    &audit_event("race-a"),
                )
                .await
        });
        let task_b = tokio::spawn(async move {
            second
                .create_role_assignment_with_audit(
                    &assignment("assign-b", "user-1", "proj-1", "role-1"),
                    &audit_event("race-b"),
                )
                .await
        });
        let (a, b) = tokio::join!(task_a, task_b);
        let a = a?;
        let b = b?;
        let created = [&a, &b]
            .iter()
            .filter(|outcome| matches!(outcome, Ok(CreateAssignmentOutcome::Created(_))))
            .count();
        let existing = [&a, &b]
            .iter()
            .filter(|outcome| matches!(outcome, Ok(CreateAssignmentOutcome::Existing(_))))
            .count();
        assert_eq!(
            (created, existing),
            (1, 1),
            "concurrent creates must converge to one durable row: {a:?} / {b:?}"
        );
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM keystone_role_assignments")
            .fetch_one(&store.pool)
            .await?;
        assert_eq!(rows, 1);
        assert_eq!(audit_count(&store).await?, 1);
        drop(store);
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    // ── SPEC-0052 check 12 bounded admin workflow store semantics ──────────

    fn request_record(tag: &str) -> GovernanceRequestRecord {
        GovernanceRequestRecord {
            request_id: format!("req-{tag}-{}", uuid::Uuid::now_v7()),
            action: "governance:ManageProject".to_owned(),
            fingerprint: format!("fp-{tag}"),
            operation_id: uuid::Uuid::now_v7().to_string(),
            response_json: serde_json::json!({ "operation_id": tag }).to_string(),
            created_at: NOW.to_owned(),
        }
    }

    fn credential(id: &str, principal: &str) -> GovernanceCredentialRecord {
        GovernanceCredentialRecord {
            id: id.to_owned(),
            principal_id: principal.to_owned(),
            kind: crate::governance::GOVERNANCE_CREDENTIAL_KIND_PASSWORD.to_owned(),
            verifier: "pbkdf2-sha256$1000$c2FsdA==$ZGllZXN0dWJzdGl0dXRl".to_owned(),
            status: crate::governance::GOVERNANCE_CREDENTIAL_STATUS_ACTIVE.to_owned(),
            disclosure_state: crate::governance::GOVERNANCE_DISCLOSURE_COMMITTED.to_owned(),
            created_at: NOW.to_owned(),
            updated_at: NOW.to_owned(),
        }
    }

    #[tokio::test]
    async fn governance_admin_project_create_pins_request_and_rejects_duplicates()
    -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;

        let project = KeystoneProjectRecord {
            id: "proj-new".to_owned(),
            domain_id: "default".to_owned(),
            name: "qualification".to_owned(),
            description: None,
            enabled: true,
            created_at: NOW.to_owned(),
        };
        let request = request_record("project");
        let outcome = store
            .create_governance_project_with_audit(&project, &audit_event("admin-project"), &request)
            .await?;
        assert_eq!(
            outcome,
            CreateGovernanceIdentityOutcome::Created(project.clone())
        );
        assert_eq!(audit_count(&store).await?, 1);
        assert_eq!(
            store.get_governance_request(&request.request_id).await?,
            Some(request.clone())
        );

        // A conflicting name converges on the durable row without repeating
        // the mutation, the audit, or the request pin.
        let conflicting = KeystoneProjectRecord {
            id: "proj-other".to_owned(),
            ..project.clone()
        };
        let other_request = request_record("project-dup");
        let duplicate = store
            .create_governance_project_with_audit(
                &conflicting,
                &audit_event("admin-project-dup"),
                &other_request,
            )
            .await?;
        let CreateGovernanceIdentityOutcome::Existing(existing) = duplicate else {
            return Err(StoreError::Corrupt(
                "duplicate project was reported as created".to_owned(),
            ));
        };
        assert_eq!(existing.id, "proj-new");
        assert_eq!(audit_count(&store).await?, 1);
        assert!(
            store
                .get_governance_request(&other_request.request_id)
                .await?
                .is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn governance_admin_principal_create_rejects_duplicate_names() -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;

        let user = KeystoneUserRecord {
            id: "user-new".to_owned(),
            domain_id: "default".to_owned(),
            name: "qualification-user".to_owned(),
            password_hash: "pbkdf2-sha256$1000$c2FsdA==$ZGllZXN0dWJzdGl0dXRl".to_owned(),
            email: None,
            enabled: true,
            created_at: NOW.to_owned(),
        };
        let request = request_record("principal");
        let outcome = store
            .create_governance_principal_with_audit(
                &user,
                &audit_event("admin-principal"),
                &request,
            )
            .await?;
        assert_eq!(
            outcome,
            CreateGovernanceIdentityOutcome::Created(user.clone())
        );

        let conflicting = KeystoneUserRecord {
            id: "user-other".to_owned(),
            ..user.clone()
        };
        let duplicate = store
            .create_governance_principal_with_audit(
                &conflicting,
                &audit_event("admin-principal-dup"),
                &request_record("principal-dup"),
            )
            .await?;
        let CreateGovernanceIdentityOutcome::Existing(existing) = duplicate else {
            return Err(StoreError::Corrupt(
                "duplicate principal was reported as created".to_owned(),
            ));
        };
        assert_eq!(existing.id, "user-new");
        assert_eq!(audit_count(&store).await?, 1);
        Ok(())
    }

    #[tokio::test]
    async fn governance_admin_credential_lifecycle_and_disclosure_commit() -> Result<(), StoreError>
    {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        seed_user(&store, "user-1", true).await?;

        let first = credential("cred-1", "user-1");
        assert!(
            store
                .create_governance_credential_with_audit(
                    &first,
                    &audit_event("cred-create"),
                    &request_record("cred-create"),
                )
                .await?
        );
        // The partial unique index admits at most one active credential.
        assert!(
            !store
                .create_governance_credential_with_audit(
                    &credential("cred-2", "user-1"),
                    &audit_event("cred-dup"),
                    &request_record("cred-dup"),
                )
                .await?
        );
        assert_eq!(audit_count(&store).await?, 1);
        let listed = store.list_governance_credentials().await?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "cred-1");

        assert_eq!(
            store
                .get_governance_credential("cred-1")
                .await?
                .map(|record| record.disclosure_state),
            Some(crate::governance::GOVERNANCE_DISCLOSURE_COMMITTED.to_owned())
        );

        // Rotation disables the old record and inserts the replacement in one
        // transaction; rotating a non-active credential reports None.
        let replacement = credential("cred-2", "user-1");
        let rotated = store
            .rotate_governance_credential_with_audit(
                "cred-1",
                &replacement,
                &audit_event("cred-rotate"),
                &request_record("cred-rotate"),
                NOW,
            )
            .await?;
        assert_eq!(rotated, Some(replacement.clone()));
        assert_eq!(
            store
                .get_governance_credential("cred-1")
                .await?
                .map(|record| record.status),
            Some(crate::governance::GOVERNANCE_CREDENTIAL_STATUS_DISABLED.to_owned())
        );
        assert!(
            store
                .rotate_governance_credential_with_audit(
                    "cred-1",
                    &credential("cred-3", "user-1"),
                    &audit_event("cred-rotate-missing"),
                    &request_record("cred-rotate-missing"),
                    NOW,
                )
                .await?
                .is_none()
        );

        // Disable of the active credential is audited; a second disable and a
        // create against the now-disabled principal fail closed.
        assert!(
            store
                .disable_governance_credential_with_audit(
                    "cred-2",
                    &audit_event("cred-disable"),
                    &request_record("cred-disable"),
                    NOW,
                )
                .await?
        );
        assert!(
            !store
                .disable_governance_credential_with_audit(
                    "cred-2",
                    &audit_event("cred-disable-dup"),
                    &request_record("cred-disable-dup"),
                    NOW,
                )
                .await?
        );
        assert!(
            !store
                .get_active_governance_credential_for_principal("user-1")
                .await?
                .is_some()
        );
        Ok(())
    }

    #[tokio::test]
    async fn governance_admin_identity_disable_is_audited_and_terminal() -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        seed_user(&store, "user-1", true).await?;
        seed_project(&store, "proj-1", true).await?;

        assert!(
            store
                .disable_governance_user_with_audit(
                    "user-1",
                    &audit_event("user-disable"),
                    &request_record("user-disable"),
                )
                .await?
        );
        assert!(
            !store
                .disable_governance_user_with_audit(
                    "user-1",
                    &audit_event("user-disable-dup"),
                    &request_record("user-disable-dup"),
                )
                .await?
        );
        assert!(
            !store
                .disable_governance_user_with_audit(
                    "missing-user",
                    &audit_event("user-disable-missing"),
                    &request_record("user-disable-missing"),
                )
                .await?
        );
        assert!(
            store
                .disable_governance_project_with_audit(
                    "proj-1",
                    &audit_event("project-disable"),
                    &request_record("project-disable"),
                )
                .await?
        );
        assert!(
            !store
                .disable_governance_project_with_audit(
                    "proj-1",
                    &audit_event("project-disable-dup"),
                    &request_record("project-disable-dup"),
                )
                .await?
        );
        let user = store
            .get_governance_principal("user-1")
            .await?
            .ok_or_else(|| StoreError::Corrupt("principal missing".to_owned()))?;
        assert!(!user.enabled);
        let project = store
            .get_governance_project("proj-1")
            .await?
            .ok_or_else(|| StoreError::Corrupt("project missing".to_owned()))?;
        assert!(!project.enabled);
        assert_eq!(audit_count(&store).await?, 2);
        Ok(())
    }

    #[tokio::test]
    async fn governance_admin_membership_mutations_pin_request_identity() -> Result<(), StoreError>
    {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        seed_user(&store, "user-1", true).await?;
        seed_user(&store, "user-2", true).await?;
        seed_project(&store, "proj-1", true).await?;
        seed_role(&store, "role-1").await?;

        let assign = assignment("assign-1", "user-1", "proj-1", "role-1");
        let assign_request = request_record("assign");
        let created = store
            .create_governance_assignment_with_audit(
                &assign,
                &audit_event("assign-create"),
                &assign_request,
            )
            .await?;
        assert_eq!(created, CreateAssignmentOutcome::Created(assign.clone()));
        assert_eq!(
            store
                .get_governance_request(&assign_request.request_id)
                .await?,
            Some(assign_request.clone())
        );

        // Assigning an existing triple performs no write: the caller learns
        // the canonical row and pins THIS request identity afterwards.
        let replay_request = request_record("assign-replay");
        let replayed = store
            .create_governance_assignment_with_audit(
                &assignment("assign-other", "user-1", "proj-1", "role-1"),
                &audit_event("assign-replay"),
                &replay_request,
            )
            .await?;
        let CreateAssignmentOutcome::Existing(existing) = replayed else {
            return Err(StoreError::Corrupt(
                "replayed assignment was reported as created".to_owned(),
            ));
        };
        assert_eq!(existing.id, "assign-1");
        assert!(
            store
                .get_governance_request(&replay_request.request_id)
                .await?
                .is_none()
        );
        assert_eq!(audit_count(&store).await?, 1);

        // Triple lookup + removal; the removed assignment answers NotFound.
        let found = store
            .get_governance_assignment_by_triple("user-1", "proj-1", "role-1")
            .await?;
        assert_eq!(found, Some(assign.clone()));
        let remove_request = request_record("remove");
        assert!(
            store
                .delete_governance_assignment_with_audit(
                    "assign-1",
                    &audit_event("assign-remove"),
                    &remove_request,
                )
                .await?
        );
        assert!(
            !store
                .delete_governance_assignment_with_audit(
                    "assign-1",
                    &audit_event("assign-remove-dup"),
                    &request_record("remove-dup"),
                )
                .await?
        );
        assert_eq!(audit_count(&store).await?, 2);
        Ok(())
    }

    #[tokio::test]
    async fn governance_admin_request_pins_are_never_overwritten() -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        let first = request_record("first");
        assert!(store.insert_governance_request(&first).await?);
        let conflict = store.insert_governance_request(&first).await;
        assert!(matches!(conflict, Err(StoreError::IdempotencyConflict)));
        assert_eq!(
            store.get_governance_request(&first.request_id).await?,
            Some(first)
        );
        Ok(())
    }

    struct BootstrapRecords {
        user: KeystoneUserRecord,
        credential: GovernanceCredentialRecord,
        assignment: OperatorAssignmentRecord,
        audit: AuditEventRecord,
        request: GovernanceRequestRecord,
    }

    fn bootstrap_records(
        tag: &str,
        operator_name: &str,
        installation_id: &str,
        request_id: &str,
    ) -> BootstrapRecords {
        let user_id = format!("bootstrap-user-{tag}");
        let credential_id = format!("bootstrap-cred-{tag}");
        let assignment_id = format!("bootstrap-assign-{tag}");
        let reason = format!(
            "installation_id={installation_id};site_id=site-test;credential_id={credential_id};operator_assignment_id={assignment_id}"
        );
        BootstrapRecords {
            user: KeystoneUserRecord {
                id: user_id.clone(),
                domain_id: "default".to_owned(),
                name: operator_name.to_owned(),
                password_hash: "bootstrap-placeholder".to_owned(),
                email: None,
                enabled: true,
                created_at: NOW.to_owned(),
            },
            credential: GovernanceCredentialRecord {
                id: credential_id,
                principal_id: user_id.clone(),
                kind: "password".to_owned(),
                verifier: "pbkdf2-sha256$1000$salt$verifier".to_owned(),
                status: "active".to_owned(),
                disclosure_state: "disclosure-committed".to_owned(),
                created_at: NOW.to_owned(),
                updated_at: NOW.to_owned(),
            },
            assignment: OperatorAssignmentRecord {
                id: assignment_id,
                user_id: user_id.clone(),
                profile: "operator-console".to_owned(),
                enabled: true,
                created_at: NOW.to_owned(),
                updated_at: NOW.to_owned(),
            },
            audit: AuditEventRecord {
                event_id: format!("bootstrap-audit-{tag}"),
                timestamp: NOW.to_owned(),
                request_id: "correlation-id".to_owned(),
                audit_id: format!("bootstrap-audit-id-{tag}"),
                principal_id: "o3k-bootstrap".to_owned(),
                principal_kind: "service".to_owned(),
                effective_scope: "system".to_owned(),
                effective_scope_kind: "system".to_owned(),
                service: "governance".to_owned(),
                action: "governance:BootstrapInitialOperator".to_owned(),
                resource_type: Some("governance:governance".to_owned()),
                resource_id: Some(user_id.clone()),
                owner_scope: Some("system".to_owned()),
                owner_scope_kind: Some("system".to_owned()),
                operation_id: Some(format!("bootstrap-op-{tag}")),
                outcome: "succeeded".to_owned(),
                reason_category: Some(reason),
            },
            request: GovernanceRequestRecord {
                request_id: request_id.to_owned(),
                action: "governance:BootstrapInitialOperator".to_owned(),
                fingerprint: format!("fingerprint-{tag}"),
                operation_id: format!("bootstrap-op-{tag}"),
                response_json: serde_json::json!({
                    "operation_id": format!("bootstrap-op-{tag}"),
                    "principal": {"id": user_id, "enabled": true},
                    "credential": {"id": format!("bootstrap-cred-{tag}"), "status": "active"},
                    "operator_assignment": {"id": format!("bootstrap-assign-{tag}"), "enabled": true},
                })
                .to_string(),
                created_at: NOW.to_owned(),
            },
        }
    }

    async fn bootstrap_count(store: &SqliteStore, table: &str) -> Result<i64, StoreError> {
        sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
            .fetch_one(&store.pool)
            .await
            .map_err(StoreError::Database)
    }

    async fn run_bootstrap(
        store: &SqliteStore,
        installation_id: &str,
        records: &BootstrapRecords,
    ) -> Result<BootstrapInitialOperatorOutcome, StoreError> {
        store
            .bootstrap_initial_operator(
                installation_id,
                "site-test",
                NOW,
                &records.user,
                &records.credential,
                &records.assignment,
                &records.audit,
                &records.request,
            )
            .await
    }

    #[tokio::test]
    async fn bootstrap_initial_operator_commits_atomically_and_never_reopens()
    -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        let first = bootstrap_records("first", "Operator One", "install-uuid-1", "request-1");
        assert_eq!(
            run_bootstrap(&store, "install-uuid-1", &first).await?,
            BootstrapInitialOperatorOutcome::Committed
        );
        for table in [
            "keystone_users",
            "governance_credentials",
            "operator_assignments",
            "audit_events",
            "governance_requests",
            "installation_operator_bootstrap",
        ] {
            assert_eq!(bootstrap_count(&store, table).await?, 1, "{table}");
        }
        assert_eq!(
            store.get_governance_request("request-1").await?,
            Some(first.request.clone())
        );
        let latch = sqlx::query_as::<_, (String, String, String)>(
            "SELECT installation_id, site_id, consumed_at FROM installation_operator_bootstrap",
        )
        .fetch_one(&store.pool)
        .await
        .map_err(StoreError::Database)?;
        assert_eq!(
            latch,
            (
                "install-uuid-1".to_owned(),
                "site-test".to_owned(),
                NOW.to_owned()
            )
        );
        let stored_audit = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT action, reason_category FROM audit_events",
        )
        .fetch_one(&store.pool)
        .await
        .map_err(StoreError::Database)?;
        assert_eq!(stored_audit.0, "governance:BootstrapInitialOperator");
        let reason = stored_audit.1.expect("reason metadata");
        assert!(reason.contains("installation_id=install-uuid-1"));
        assert!(reason.contains("site_id=site-test"));
        assert!(reason.contains("credential_id=bootstrap-cred-first"));
        assert!(reason.contains("operator_assignment_id=bootstrap-assign-first"));

        // A fresh request_id against the consumed latch conflicts without writes.
        let second = bootstrap_records("second", "Operator Two", "install-uuid-1", "request-2");
        assert_eq!(
            run_bootstrap(&store, "install-uuid-1", &second).await?,
            BootstrapInitialOperatorOutcome::Conflict
        );
        assert_eq!(bootstrap_count(&store, "keystone_users").await?, 1);
        assert_eq!(bootstrap_count(&store, "governance_credentials").await?, 1);
        assert_eq!(bootstrap_count(&store, "operator_assignments").await?, 1);
        assert_eq!(bootstrap_count(&store, "audit_events").await?, 1);
        assert_eq!(bootstrap_count(&store, "governance_requests").await?, 1);
        assert_eq!(store.get_governance_request("request-2").await?, None);
        Ok(())
    }

    #[tokio::test]
    async fn bootstrap_conflicts_rollback_latch_and_allow_fresh_request_id()
    -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        // Duplicate existing operator name must not consume latch or mutate user.
        seed_user(&store, "existing", true).await?;
        let mut duplicate = bootstrap_records(
            "duplicate",
            "name-existing",
            "install-uuid-2",
            "request-dup",
        );
        duplicate.user.name = "name-existing".to_owned();
        assert_eq!(
            run_bootstrap(&store, "install-uuid-2", &duplicate).await?,
            BootstrapInitialOperatorOutcome::Conflict
        );
        assert_eq!(
            bootstrap_count(&store, "installation_operator_bootstrap").await?,
            0
        );
        assert_eq!(bootstrap_count(&store, "governance_credentials").await?, 0);
        assert_eq!(bootstrap_count(&store, "operator_assignments").await?, 0);
        assert_eq!(bootstrap_count(&store, "audit_events").await?, 0);
        assert_eq!(bootstrap_count(&store, "governance_requests").await?, 0);

        // Duplicate audit event_id rolls back every row and latch claim.
        sqlx::query("INSERT INTO audit_events (event_id,timestamp,request_id,audit_id,principal_id,principal_kind,effective_scope,service,action,outcome) VALUES ('bootstrap-audit-base','2026-01-01T00:00:00Z','req','audit','p','user','system','s','a','succeeded')")
            .execute(&store.pool)
            .await
            .map_err(StoreError::Database)?;
        let mut duplicate_audit =
            bootstrap_records("audit", "Operator Audit", "install-uuid-2", "request-audit");
        duplicate_audit.audit.event_id = "bootstrap-audit-base".to_owned();
        assert!(matches!(
            run_bootstrap(&store, "install-uuid-2", &duplicate_audit).await,
            Err(StoreError::AuditEventConflict)
        ));
        assert_eq!(
            bootstrap_count(&store, "installation_operator_bootstrap").await?,
            0
        );
        assert_eq!(bootstrap_count(&store, "governance_credentials").await?, 0);
        assert_eq!(bootstrap_count(&store, "operator_assignments").await?, 0);
        assert_eq!(bootstrap_count(&store, "audit_events").await?, 1);
        assert_eq!(bootstrap_count(&store, "governance_requests").await?, 0);

        // Duplicate request_id rolls back every row and latch claim.
        let seeded_pin = request_record("request-pin");
        store.insert_governance_request(&seeded_pin).await?;
        let mut duplicate_pin =
            bootstrap_records("pin", "Operator Pin", "install-uuid-2", "request-pin");
        duplicate_pin.request = seeded_pin.clone();
        assert!(matches!(
            run_bootstrap(&store, "install-uuid-2", &duplicate_pin).await,
            Err(StoreError::IdempotencyConflict)
        ));
        assert_eq!(
            bootstrap_count(&store, "installation_operator_bootstrap").await?,
            0
        );
        assert_eq!(bootstrap_count(&store, "governance_credentials").await?, 0);
        assert_eq!(bootstrap_count(&store, "operator_assignments").await?, 0);
        assert_eq!(bootstrap_count(&store, "audit_events").await?, 1);
        assert_eq!(bootstrap_count(&store, "governance_requests").await?, 1);

        // Fresh request_id succeeds after all rollbacks.
        let fresh = bootstrap_records("fresh", "Operator Fresh", "install-uuid-2", "request-fresh");
        assert_eq!(
            run_bootstrap(&store, "install-uuid-2", &fresh).await?,
            BootstrapInitialOperatorOutcome::Committed
        );
        assert_eq!(
            bootstrap_count(&store, "installation_operator_bootstrap").await?,
            1
        );
        assert_eq!(bootstrap_count(&store, "governance_credentials").await?, 1);
        assert_eq!(bootstrap_count(&store, "operator_assignments").await?, 1);
        Ok(())
    }

    #[tokio::test]
    async fn bootstrap_requires_zero_enabled_operator_assignments_without_consuming_latch()
    -> Result<(), StoreError> {
        let store = crate::testkit::open_memory().await?;
        seed_domain(&store).await?;
        seed_user(&store, "seeded-op", true).await?;
        sqlx::query("INSERT INTO operator_assignments (id,user_id,profile,enabled,created_at,updated_at) VALUES ('pre-assign','seeded-op','operator-console',1,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")
            .execute(&store.pool)
            .await
            .map_err(StoreError::Database)?;
        let records = bootstrap_records(
            "blocked",
            "Operator Blocked",
            "install-uuid-3",
            "request-blocked",
        );
        assert_eq!(
            run_bootstrap(&store, "install-uuid-3", &records).await?,
            BootstrapInitialOperatorOutcome::Conflict
        );
        assert_eq!(
            bootstrap_count(&store, "installation_operator_bootstrap").await?,
            0
        );
        assert_eq!(bootstrap_count(&store, "governance_requests").await?, 0);

        // Disabling the pre-existing assignment unblocks bootstrap.
        sqlx::query("UPDATE operator_assignments SET enabled = 0 WHERE id = 'pre-assign'")
            .execute(&store.pool)
            .await
            .map_err(StoreError::Database)?;
        assert_eq!(
            run_bootstrap(&store, "install-uuid-3", &records).await?,
            BootstrapInitialOperatorOutcome::Committed
        );
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_sqlite_bootstrap_has_exactly_one_winner() -> Result<(), StoreError> {
        let path = std::env::temp_dir().join(format!(
            "o3k-bootstrap-race-{}.sqlite",
            uuid::Uuid::now_v7().simple()
        ));
        let store = std::sync::Arc::new(crate::testkit::open_file(&path).await?);
        seed_domain(&store).await?;
        let mut tasks = Vec::new();
        for index in 0..8 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                let records = bootstrap_records(
                    &format!("race-{index}"),
                    &format!("Operator Race {index}"),
                    "install-race",
                    &format!("request-race-{index}"),
                );
                run_bootstrap(&store, "install-race", &records).await
            }));
        }
        let mut committed = 0;
        let mut conflicts = 0;
        for task in tasks {
            match task.await.expect("task")? {
                BootstrapInitialOperatorOutcome::Committed => committed += 1,
                BootstrapInitialOperatorOutcome::Conflict => conflicts += 1,
            }
        }
        assert_eq!((committed, conflicts), (1, 7));
        assert_eq!(
            bootstrap_count(&store, "installation_operator_bootstrap").await?,
            1
        );
        assert_eq!(bootstrap_count(&store, "governance_credentials").await?, 1);
        assert_eq!(bootstrap_count(&store, "operator_assignments").await?, 1);
        assert_eq!(bootstrap_count(&store, "audit_events").await?, 1);
        assert_eq!(bootstrap_count(&store, "governance_requests").await?, 1);
        drop(store);
        let _ = std::fs::remove_file(&path);
        Ok(())
    }
}
