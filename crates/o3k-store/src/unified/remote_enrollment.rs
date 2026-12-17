use super::O3kStore;
use crate::{
    RemoteEnrollmentCredentialRecord, RemoteEnrollmentGrantRecord, RemoteEnrollmentRepository,
    RemoteHostReplacementRecord, StoreError,
};
use async_trait::async_trait;

#[async_trait]
impl RemoteEnrollmentRepository for O3kStore {
    async fn insert_remote_credential(
        &self,
        credential: &RemoteEnrollmentCredentialRecord,
    ) -> Result<(), StoreError> {
        match self {
            Self::Sqlite(s) => s.insert_remote_credential(credential).await,
            Self::Postgres(s) => s.insert_remote_credential(credential).await,
        }
    }

    async fn get_remote_credential(
        &self,
        credential_id: &str,
    ) -> Result<Option<RemoteEnrollmentCredentialRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_remote_credential(credential_id).await,
            Self::Postgres(s) => s.get_remote_credential(credential_id).await,
        }
    }

    async fn list_active_remote_credentials_for_host(
        &self,
        installation_id: &str,
        site_id: &str,
        agent_id: &str,
        agent_epoch: &str,
    ) -> Result<Vec<RemoteEnrollmentCredentialRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.list_active_remote_credentials_for_host(
                    installation_id,
                    site_id,
                    agent_id,
                    agent_epoch,
                )
                .await
            }
            Self::Postgres(s) => {
                s.list_active_remote_credentials_for_host(
                    installation_id,
                    site_id,
                    agent_id,
                    agent_epoch,
                )
                .await
            }
        }
    }

    async fn revoke_remote_credential(
        &self,
        credential_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentCredentialRecord, StoreError> {
        match self {
            Self::Sqlite(s) => s.revoke_remote_credential(credential_id, now_unix_ms).await,
            Self::Postgres(s) => s.revoke_remote_credential(credential_id, now_unix_ms).await,
        }
    }

    async fn consume_remote_credential(
        &self,
        credential_id: &str,
        grant_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentCredentialRecord, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.consume_remote_credential(credential_id, grant_id, now_unix_ms)
                    .await
            }
            Self::Postgres(s) => {
                s.consume_remote_credential(credential_id, grant_id, now_unix_ms)
                    .await
            }
        }
    }

    async fn expire_remote_credentials(&self, now_unix_ms: u64) -> Result<u64, StoreError> {
        match self {
            Self::Sqlite(s) => s.expire_remote_credentials(now_unix_ms).await,
            Self::Postgres(s) => s.expire_remote_credentials(now_unix_ms).await,
        }
    }

    async fn insert_remote_grant(
        &self,
        grant: &RemoteEnrollmentGrantRecord,
    ) -> Result<(), StoreError> {
        match self {
            Self::Sqlite(s) => s.insert_remote_grant(grant).await,
            Self::Postgres(s) => s.insert_remote_grant(grant).await,
        }
    }

    async fn get_remote_grant(
        &self,
        grant_id: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_remote_grant(grant_id).await,
            Self::Postgres(s) => s.get_remote_grant(grant_id).await,
        }
    }

    async fn find_remote_grant_by_tuple(
        &self,
        installation_id: &str,
        site_id: &str,
        agent_id: &str,
        agent_epoch: &str,
        csr_sha256: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.find_remote_grant_by_tuple(
                    installation_id,
                    site_id,
                    agent_id,
                    agent_epoch,
                    csr_sha256,
                )
                .await
            }
            Self::Postgres(s) => {
                s.find_remote_grant_by_tuple(
                    installation_id,
                    site_id,
                    agent_id,
                    agent_epoch,
                    csr_sha256,
                )
                .await
            }
        }
    }

    async fn find_remote_grant_by_credential(
        &self,
        credential_id: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.find_remote_grant_by_credential(credential_id).await,
            Self::Postgres(s) => s.find_remote_grant_by_credential(credential_id).await,
        }
    }

    async fn find_latest_remote_grant_for_agent(
        &self,
        installation_id: &str,
        site_id: &str,
        agent_id: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.find_latest_remote_grant_for_agent(installation_id, site_id, agent_id)
                    .await
            }
            Self::Postgres(s) => {
                s.find_latest_remote_grant_for_agent(installation_id, site_id, agent_id)
                    .await
            }
        }
    }

    async fn list_remote_provider_pending_grants(
        &self,
    ) -> Result<Vec<RemoteEnrollmentGrantRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.list_remote_provider_pending_grants().await,
            Self::Postgres(s) => s.list_remote_provider_pending_grants().await,
        }
    }

    async fn begin_remote_issuance(
        &self,
        grant_id: &str,
        attempt_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.begin_remote_issuance(grant_id, attempt_id, now_unix_ms)
                    .await
            }
            Self::Postgres(s) => {
                s.begin_remote_issuance(grant_id, attempt_id, now_unix_ms)
                    .await
            }
        }
    }

    async fn complete_remote_issuance(
        &self,
        grant_id: &str,
        attempt_id: &str,
        certificate_fingerprint_sha256: &str,
        certificate_chain_pem: &str,
        certificate_ca_pem: &str,
        certificate_expires_at_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.complete_remote_issuance(
                    grant_id,
                    attempt_id,
                    certificate_fingerprint_sha256,
                    certificate_chain_pem,
                    certificate_ca_pem,
                    certificate_expires_at_unix_ms,
                    now_unix_ms,
                )
                .await
            }
            Self::Postgres(s) => {
                s.complete_remote_issuance(
                    grant_id,
                    attempt_id,
                    certificate_fingerprint_sha256,
                    certificate_chain_pem,
                    certificate_ca_pem,
                    certificate_expires_at_unix_ms,
                    now_unix_ms,
                )
                .await
            }
        }
    }

    async fn fail_remote_issuance(
        &self,
        grant_id: &str,
        attempt_id: &str,
        rejected: bool,
        reason: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.fail_remote_issuance(grant_id, attempt_id, rejected, reason, now_unix_ms)
                    .await
            }
            Self::Postgres(s) => {
                s.fail_remote_issuance(grant_id, attempt_id, rejected, reason, now_unix_ms)
                    .await
            }
        }
    }

    async fn begin_remote_provider_operation(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.begin_remote_provider_operation(grant_id, provider_operation_id, now_unix_ms)
                    .await
            }
            Self::Postgres(s) => {
                s.begin_remote_provider_operation(grant_id, provider_operation_id, now_unix_ms)
                    .await
            }
        }
    }

    async fn record_remote_provider_applied(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        provider_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.record_remote_provider_applied(
                    grant_id,
                    provider_operation_id,
                    provider_id,
                    now_unix_ms,
                )
                .await
            }
            Self::Postgres(s) => {
                s.record_remote_provider_applied(
                    grant_id,
                    provider_operation_id,
                    provider_id,
                    now_unix_ms,
                )
                .await
            }
        }
    }

    async fn complete_remote_join_consumption(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.complete_remote_join_consumption(grant_id, provider_operation_id, now_unix_ms)
                    .await
            }
            Self::Postgres(s) => {
                s.complete_remote_join_consumption(grant_id, provider_operation_id, now_unix_ms)
                    .await
            }
        }
    }

    async fn reject_remote_provider_operation(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        reason: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.reject_remote_provider_operation(
                    grant_id,
                    provider_operation_id,
                    reason,
                    now_unix_ms,
                )
                .await
            }
            Self::Postgres(s) => {
                s.reject_remote_provider_operation(
                    grant_id,
                    provider_operation_id,
                    reason,
                    now_unix_ms,
                )
                .await
            }
        }
    }

    async fn mark_remote_provider_unknown(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.mark_remote_provider_unknown(grant_id, provider_operation_id, now_unix_ms)
                    .await
            }
            Self::Postgres(s) => {
                s.mark_remote_provider_unknown(grant_id, provider_operation_id, now_unix_ms)
                    .await
            }
        }
    }

    async fn revoke_remote_grant(
        &self,
        grant_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        match self {
            Self::Sqlite(s) => s.revoke_remote_grant(grant_id, now_unix_ms).await,
            Self::Postgres(s) => s.revoke_remote_grant(grant_id, now_unix_ms).await,
        }
    }

    async fn revoke_remote_grants_for_credential(
        &self,
        credential_id: &str,
        now_unix_ms: u64,
    ) -> Result<u64, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.revoke_remote_grants_for_credential(credential_id, now_unix_ms)
                    .await
            }
            Self::Postgres(s) => {
                s.revoke_remote_grants_for_credential(credential_id, now_unix_ms)
                    .await
            }
        }
    }

    async fn expire_remote_grants(&self, now_unix_ms: u64) -> Result<u64, StoreError> {
        match self {
            Self::Sqlite(s) => s.expire_remote_grants(now_unix_ms).await,
            Self::Postgres(s) => s.expire_remote_grants(now_unix_ms).await,
        }
    }

    async fn insert_remote_host_replacement(
        &self,
        replacement: &RemoteHostReplacementRecord,
    ) -> Result<(), StoreError> {
        match self {
            Self::Sqlite(s) => s.insert_remote_host_replacement(replacement).await,
            Self::Postgres(s) => s.insert_remote_host_replacement(replacement).await,
        }
    }

    async fn get_remote_host_replacement(
        &self,
        operation_id: &str,
    ) -> Result<Option<RemoteHostReplacementRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => s.get_remote_host_replacement(operation_id).await,
            Self::Postgres(s) => s.get_remote_host_replacement(operation_id).await,
        }
    }

    async fn find_remote_host_replacement_by_key(
        &self,
        block_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<RemoteHostReplacementRecord>, StoreError> {
        match self {
            Self::Sqlite(s) => {
                s.find_remote_host_replacement_by_key(block_id, idempotency_key)
                    .await
            }
            Self::Postgres(s) => {
                s.find_remote_host_replacement_by_key(block_id, idempotency_key)
                    .await
            }
        }
    }

    async fn upsert_remote_host_replacement(
        &self,
        replacement: &RemoteHostReplacementRecord,
    ) -> Result<RemoteHostReplacementRecord, StoreError> {
        match self {
            Self::Sqlite(s) => s.upsert_remote_host_replacement(replacement).await,
            Self::Postgres(s) => s.upsert_remote_host_replacement(replacement).await,
        }
    }
}
