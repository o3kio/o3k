use async_trait::async_trait;

use super::O3kStore;
use crate::governance::{
    BootstrapInitialOperatorOutcome, CreateAssignmentOutcome, CreateGovernanceIdentityOutcome,
    GovernanceAssignmentFilter, GovernancePrincipalRecord, GovernanceReferences,
    GovernanceRoleGrantRecord,
};
use crate::{
    AuditEventRecord, GovernanceCredentialRecord, GovernanceMutationRepository,
    GovernanceReadRepository, GovernanceRequestRecord, KeystoneProjectRecord,
    KeystoneRoleAssignmentRecord, KeystoneRoleRecord, KeystoneUserRecord, OperatorAssignmentRecord,
    RepositoryPage, StoreError,
};

#[async_trait]
impl GovernanceReadRepository for O3kStore {
    async fn list_governance_projects_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<KeystoneProjectRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.list_governance_projects_page(after_id, limit).await,
            Self::Postgres(s) => s.list_governance_projects_page(after_id, limit).await,
        }
    }

    async fn get_governance_project(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneProjectRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_governance_project(id).await,
            Self::Postgres(s) => s.get_governance_project(id).await,
        }
    }

    async fn list_governance_principals_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<GovernancePrincipalRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.list_governance_principals_page(after_id, limit).await,
            Self::Postgres(s) => s.list_governance_principals_page(after_id, limit).await,
        }
    }

    async fn get_governance_principal(
        &self,
        id: &str,
    ) -> Result<Option<GovernancePrincipalRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_governance_principal(id).await,
            Self::Postgres(s) => s.get_governance_principal(id).await,
        }
    }

    async fn list_governance_roles_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<KeystoneRoleRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.list_governance_roles_page(after_id, limit).await,
            Self::Postgres(s) => s.list_governance_roles_page(after_id, limit).await,
        }
    }

    async fn get_governance_role(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneRoleRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_governance_role(id).await,
            Self::Postgres(s) => s.get_governance_role(id).await,
        }
    }

    async fn list_governance_assignments_page(
        &self,
        filter: &GovernanceAssignmentFilter,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<KeystoneRoleAssignmentRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.list_governance_assignments_page(filter, after_id, limit)
                    .await
            }
            Self::Postgres(s) => {
                s.list_governance_assignments_page(filter, after_id, limit)
                    .await
            }
        }
    }

    async fn get_governance_assignment(
        &self,
        id: &str,
    ) -> Result<Option<KeystoneRoleAssignmentRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_governance_assignment(id).await,
            Self::Postgres(s) => s.get_governance_assignment(id).await,
        }
    }

    async fn get_governance_role_grants(
        &self,
        principal_id: &str,
    ) -> Result<Vec<GovernanceRoleGrantRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_governance_role_grants(principal_id).await,
            Self::Postgres(s) => s.get_governance_role_grants(principal_id).await,
        }
    }

    async fn list_governance_operator_assignments_page(
        &self,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<RepositoryPage<OperatorAssignmentRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.list_governance_operator_assignments_page(after_id, limit)
                    .await
            }
            Self::Postgres(s) => {
                s.list_governance_operator_assignments_page(after_id, limit)
                    .await
            }
        }
    }

    async fn get_governance_operator_assignment(
        &self,
        id: &str,
    ) -> Result<Option<OperatorAssignmentRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_governance_operator_assignment(id).await,
            Self::Postgres(s) => s.get_governance_operator_assignment(id).await,
        }
    }

    async fn get_governance_operator_assignment_by_owner(
        &self,
        user_id: &str,
        profile: &str,
    ) -> Result<Option<OperatorAssignmentRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.get_governance_operator_assignment_by_owner(user_id, profile)
                    .await
            }
            Self::Postgres(s) => {
                s.get_governance_operator_assignment_by_owner(user_id, profile)
                    .await
            }
        }
    }

    async fn check_governance_references(
        &self,
        principal_id: &str,
        project_id: &str,
        role_id: &str,
    ) -> Result<GovernanceReferences, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.check_governance_references(principal_id, project_id, role_id)
                    .await
            }
            Self::Postgres(s) => {
                s.check_governance_references(principal_id, project_id, role_id)
                    .await
            }
        }
    }

    async fn get_governance_credential(
        &self,
        id: &str,
    ) -> Result<Option<GovernanceCredentialRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_governance_credential(id).await,
            Self::Postgres(s) => s.get_governance_credential(id).await,
        }
    }

    async fn get_active_governance_credential_for_principal(
        &self,
        principal_id: &str,
    ) -> Result<Option<GovernanceCredentialRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.get_active_governance_credential_for_principal(principal_id)
                    .await
            }
            Self::Postgres(s) => {
                s.get_active_governance_credential_for_principal(principal_id)
                    .await
            }
        }
    }

    async fn get_governance_request(
        &self,
        request_id: &str,
    ) -> Result<Option<GovernanceRequestRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_governance_request(request_id).await,
            Self::Postgres(s) => s.get_governance_request(request_id).await,
        }
    }

    async fn get_governance_assignment_by_triple(
        &self,
        user_id: &str,
        project_id: &str,
        role_id: &str,
    ) -> Result<Option<KeystoneRoleAssignmentRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.get_governance_assignment_by_triple(user_id, project_id, role_id)
                    .await
            }
            Self::Postgres(s) => {
                s.get_governance_assignment_by_triple(user_id, project_id, role_id)
                    .await
            }
        }
    }
    async fn governance_principal_name_exists(&self, name: &str) -> Result<bool, StoreError> {
        match self {
            Self::Sqlite(s) => s.governance_principal_name_exists(name).await,
            Self::Postgres(s) => s.governance_principal_name_exists(name).await,
        }
    }
}

#[async_trait]
impl GovernanceMutationRepository for O3kStore {
    async fn create_role_assignment_with_audit(
        &self,
        assignment: &KeystoneRoleAssignmentRecord,
        audit: &AuditEventRecord,
    ) -> Result<CreateAssignmentOutcome, StoreError> {
        match self {
            Self::Sqlite(s) => s.create_role_assignment_with_audit(assignment, audit).await,
            Self::Postgres(s) => s.create_role_assignment_with_audit(assignment, audit).await,
        }
    }

    async fn delete_role_assignment_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
    ) -> Result<bool, StoreError> {
        match self {
            Self::Sqlite(s) => s.delete_role_assignment_with_audit(id, audit).await,
            Self::Postgres(s) => s.delete_role_assignment_with_audit(id, audit).await,
        }
    }

    async fn create_operator_assignment_with_audit(
        &self,
        assignment: &OperatorAssignmentRecord,
        audit: &AuditEventRecord,
    ) -> Result<bool, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.create_operator_assignment_with_audit(assignment, audit)
                    .await
            }
            Self::Postgres(s) => {
                s.create_operator_assignment_with_audit(assignment, audit)
                    .await
            }
        }
    }

    async fn delete_operator_assignment_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
    ) -> Result<bool, StoreError> {
        match self {
            Self::Sqlite(s) => s.delete_operator_assignment_with_audit(id, audit).await,
            Self::Postgres(s) => s.delete_operator_assignment_with_audit(id, audit).await,
        }
    }

    async fn create_governance_project_with_audit(
        &self,
        project: &KeystoneProjectRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<CreateGovernanceIdentityOutcome<KeystoneProjectRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.create_governance_project_with_audit(project, audit, request)
                    .await
            }
            Self::Postgres(s) => {
                s.create_governance_project_with_audit(project, audit, request)
                    .await
            }
        }
    }

    async fn create_governance_principal_with_audit(
        &self,
        user: &KeystoneUserRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<CreateGovernanceIdentityOutcome<KeystoneUserRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.create_governance_principal_with_audit(user, audit, request)
                    .await
            }
            Self::Postgres(s) => {
                s.create_governance_principal_with_audit(user, audit, request)
                    .await
            }
        }
    }

    async fn create_governance_credential_with_audit(
        &self,
        credential: &GovernanceCredentialRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.create_governance_credential_with_audit(credential, audit, request)
                    .await
            }
            Self::Postgres(s) => {
                s.create_governance_credential_with_audit(credential, audit, request)
                    .await
            }
        }
    }

    async fn rotate_governance_credential_with_audit(
        &self,
        old_id: &str,
        replacement: &GovernanceCredentialRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
        now: &str,
    ) -> Result<Option<GovernanceCredentialRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.rotate_governance_credential_with_audit(old_id, replacement, audit, request, now)
                    .await
            }
            Self::Postgres(s) => {
                s.rotate_governance_credential_with_audit(old_id, replacement, audit, request, now)
                    .await
            }
        }
    }

    async fn disable_governance_credential_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
        now: &str,
    ) -> Result<bool, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.disable_governance_credential_with_audit(id, audit, request, now)
                    .await
            }
            Self::Postgres(s) => {
                s.disable_governance_credential_with_audit(id, audit, request, now)
                    .await
            }
        }
    }

    async fn disable_governance_user_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.disable_governance_user_with_audit(id, audit, request)
                    .await
            }
            Self::Postgres(s) => {
                s.disable_governance_user_with_audit(id, audit, request)
                    .await
            }
        }
    }

    async fn disable_governance_project_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.disable_governance_project_with_audit(id, audit, request)
                    .await
            }
            Self::Postgres(s) => {
                s.disable_governance_project_with_audit(id, audit, request)
                    .await
            }
        }
    }

    async fn insert_governance_request(
        &self,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError> {
        match self {
            Self::Sqlite(s) => s.insert_governance_request(request).await,
            Self::Postgres(s) => s.insert_governance_request(request).await,
        }
    }

    async fn create_governance_assignment_with_audit(
        &self,
        assignment: &KeystoneRoleAssignmentRecord,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<CreateAssignmentOutcome, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.create_governance_assignment_with_audit(assignment, audit, request)
                    .await
            }
            Self::Postgres(s) => {
                s.create_governance_assignment_with_audit(assignment, audit, request)
                    .await
            }
        }
    }

    async fn delete_governance_assignment_with_audit(
        &self,
        id: &str,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<bool, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.delete_governance_assignment_with_audit(id, audit, request)
                    .await
            }
            Self::Postgres(s) => {
                s.delete_governance_assignment_with_audit(id, audit, request)
                    .await
            }
        }
    }

    async fn record_governance_audit_request(
        &self,
        audit: &AuditEventRecord,
        request: &GovernanceRequestRecord,
    ) -> Result<(), StoreError> {
        match self {
            Self::Sqlite(s) => s.record_governance_audit_request(audit, request).await,
            Self::Postgres(s) => s.record_governance_audit_request(audit, request).await,
        }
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
        match self {
            Self::Sqlite(s) => {
                s.bootstrap_initial_operator(
                    installation_id,
                    site_id,
                    consumed_at,
                    user,
                    credential,
                    assignment,
                    audit,
                    request,
                )
                .await
            }
            Self::Postgres(s) => {
                s.bootstrap_initial_operator(
                    installation_id,
                    site_id,
                    consumed_at,
                    user,
                    credential,
                    assignment,
                    audit,
                    request,
                )
                .await
            }
        }
    }
}
