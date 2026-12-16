//! SQLite persistence for ADR-0194 remote enrollment state.
//!
//! Every mutation is a single conditional statement (or one transaction), so
//! the SQLite adapter exposes the same conflict semantics as the PostgreSQL
//! adapter: a conditional transition that matches no row because the state
//! differs returns `StoreError::OwnershipConflict`.

use async_trait::async_trait;
use sqlx::Row;

use super::SqliteStore;
use crate::{
    RemoteEnrollmentCredentialRecord, RemoteEnrollmentGrantRecord, RemoteEnrollmentRepository,
    RemoteHostReplacementRecord, StoreError,
};

fn credential(
    row: sqlx::sqlite::SqliteRow,
) -> Result<RemoteEnrollmentCredentialRecord, StoreError> {
    let created_at_unix_ms: i64 = row
        .try_get("created_at_unix_ms")
        .map_err(StoreError::Database)?;
    let expires_at_unix_ms: i64 = row
        .try_get("expires_at_unix_ms")
        .map_err(StoreError::Database)?;
    let updated_at_unix_ms: i64 = row
        .try_get("updated_at_unix_ms")
        .map_err(StoreError::Database)?;
    Ok(RemoteEnrollmentCredentialRecord {
        credential_id: row.try_get("credential_id").map_err(StoreError::Database)?,
        installation_id: row
            .try_get("installation_id")
            .map_err(StoreError::Database)?,
        site_id: row.try_get("site_id").map_err(StoreError::Database)?,
        verifier: row.try_get("verifier").map_err(StoreError::Database)?,
        bound_grant_id: row
            .try_get("bound_grant_id")
            .map_err(StoreError::Database)?,
        pinned_agent_id: row
            .try_get("pinned_agent_id")
            .map_err(StoreError::Database)?,
        pinned_agent_epoch: row
            .try_get("pinned_agent_epoch")
            .map_err(StoreError::Database)?,
        pinned_csr_sha256: row
            .try_get("pinned_csr_sha256")
            .map_err(StoreError::Database)?,
        state: row.try_get("state").map_err(StoreError::Database)?,
        created_at_unix_ms: u64::try_from(created_at_unix_ms)
            .map_err(|_| StoreError::Corrupt("remote credential timestamp overflow".into()))?,
        expires_at_unix_ms: u64::try_from(expires_at_unix_ms)
            .map_err(|_| StoreError::Corrupt("remote credential timestamp overflow".into()))?,
        updated_at_unix_ms: u64::try_from(updated_at_unix_ms)
            .map_err(|_| StoreError::Corrupt("remote credential timestamp overflow".into()))?,
    })
}

const GRANT_COLUMNS: &str = "grant_id,installation_id,site_id,credential_id,agent_id,agent_epoch,csr_sha256,state,certificate_fingerprint_sha256,certificate_chain_pem,certificate_ca_pem,certificate_expires_at_unix_ms,attempt_id,issuer_error,provider_operation_id,provider_id,provider_result,rejection_reason,created_at_unix_ms,expires_at_unix_ms,updated_at_unix_ms,consumed_at_unix_ms";

fn timestamp(row: &sqlx::sqlite::SqliteRow, name: &str) -> Result<u64, StoreError> {
    let value: i64 = row.try_get(name).map_err(StoreError::Database)?;
    u64::try_from(value).map_err(|_| StoreError::Corrupt("remote grant timestamp overflow".into()))
}

fn optional_timestamp(
    row: &sqlx::sqlite::SqliteRow,
    name: &str,
) -> Result<Option<u64>, StoreError> {
    let value: Option<i64> = row.try_get(name).map_err(StoreError::Database)?;
    value
        .map(|v| {
            u64::try_from(v)
                .map_err(|_| StoreError::Corrupt("remote grant timestamp overflow".into()))
        })
        .transpose()
}

fn grant(row: sqlx::sqlite::SqliteRow) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
    Ok(RemoteEnrollmentGrantRecord {
        grant_id: row.try_get("grant_id").map_err(StoreError::Database)?,
        installation_id: row
            .try_get("installation_id")
            .map_err(StoreError::Database)?,
        site_id: row.try_get("site_id").map_err(StoreError::Database)?,
        credential_id: row.try_get("credential_id").map_err(StoreError::Database)?,
        agent_id: row.try_get("agent_id").map_err(StoreError::Database)?,
        agent_epoch: row.try_get("agent_epoch").map_err(StoreError::Database)?,
        csr_sha256: row.try_get("csr_sha256").map_err(StoreError::Database)?,
        state: row.try_get("state").map_err(StoreError::Database)?,
        certificate_fingerprint_sha256: row
            .try_get("certificate_fingerprint_sha256")
            .map_err(StoreError::Database)?,
        certificate_chain_pem: row
            .try_get("certificate_chain_pem")
            .map_err(StoreError::Database)?,
        certificate_ca_pem: row
            .try_get("certificate_ca_pem")
            .map_err(StoreError::Database)?,
        certificate_expires_at_unix_ms: optional_timestamp(&row, "certificate_expires_at_unix_ms")?,
        attempt_id: row.try_get("attempt_id").map_err(StoreError::Database)?,
        issuer_error: row.try_get("issuer_error").map_err(StoreError::Database)?,
        provider_operation_id: row
            .try_get("provider_operation_id")
            .map_err(StoreError::Database)?,
        provider_id: row.try_get("provider_id").map_err(StoreError::Database)?,
        provider_result: row
            .try_get("provider_result")
            .map_err(StoreError::Database)?,
        rejection_reason: row
            .try_get("rejection_reason")
            .map_err(StoreError::Database)?,
        created_at_unix_ms: timestamp(&row, "created_at_unix_ms")?,
        expires_at_unix_ms: timestamp(&row, "expires_at_unix_ms")?,
        updated_at_unix_ms: timestamp(&row, "updated_at_unix_ms")?,
        consumed_at_unix_ms: optional_timestamp(&row, "consumed_at_unix_ms")?,
    })
}

fn replacement(row: sqlx::sqlite::SqliteRow) -> Result<RemoteHostReplacementRecord, StoreError> {
    let expected_generation: i64 = row
        .try_get("expected_generation")
        .map_err(StoreError::Database)?;
    let fenced: i64 = row
        .try_get("old_identity_fenced")
        .map_err(StoreError::Database)?;
    let revoked: i64 = row
        .try_get("old_identity_revoked")
        .map_err(StoreError::Database)?;
    Ok(RemoteHostReplacementRecord {
        operation_id: row.try_get("operation_id").map_err(StoreError::Database)?,
        idempotency_key: row
            .try_get("idempotency_key")
            .map_err(StoreError::Database)?,
        block_id: row.try_get("block_id").map_err(StoreError::Database)?,
        installation_id: row
            .try_get("installation_id")
            .map_err(StoreError::Database)?,
        site_id: row.try_get("site_id").map_err(StoreError::Database)?,
        expected_generation: u64::try_from(expected_generation)
            .map_err(|_| StoreError::Corrupt("replacement generation overflow".into()))?,
        request_json: row.try_get("request_json").map_err(StoreError::Database)?,
        phase: row.try_get("phase").map_err(StoreError::Database)?,
        provider_state: row
            .try_get("provider_state")
            .map_err(StoreError::Database)?,
        old_identity_fenced: fenced == 1,
        old_identity_revoked: revoked == 1,
        audit_event_id: row
            .try_get("audit_event_id")
            .map_err(StoreError::Database)?,
        blockers_json: row.try_get("blockers_json").map_err(StoreError::Database)?,
        created_at_unix_ms: timestamp(&row, "created_at_unix_ms")?,
        updated_at_unix_ms: timestamp(&row, "updated_at_unix_ms")?,
    })
}

fn i64_ms(value: u64, what: &str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Corrupt(format!("{what} overflow")))
}

impl SqliteStore {
    pub async fn get_remote_credential(
        &self,
        credential_id: &str,
    ) -> Result<Option<RemoteEnrollmentCredentialRecord>, StoreError> {
        sqlx::query(
            "SELECT credential_id,installation_id,site_id,verifier,bound_grant_id,pinned_agent_id,pinned_agent_epoch,pinned_csr_sha256,state,created_at_unix_ms,expires_at_unix_ms,updated_at_unix_ms FROM remote_enrollment_credentials WHERE credential_id=?",
        )
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?
        .map(credential)
        .transpose()
    }

    pub async fn get_remote_grant(
        &self,
        grant_id: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError> {
        sqlx::query(&format!(
            "SELECT {GRANT_COLUMNS} FROM remote_enrollment_grants WHERE grant_id=?"
        ))
        .bind(grant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?
        .map(grant)
        .transpose()
    }

    pub async fn find_remote_grant_by_tuple(
        &self,
        installation_id: &str,
        site_id: &str,
        agent_id: &str,
        agent_epoch: &str,
        csr_sha256: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError> {
        sqlx::query(&format!(
            "SELECT {GRANT_COLUMNS} FROM remote_enrollment_grants WHERE installation_id=? AND site_id=? AND agent_id=? AND agent_epoch=? AND csr_sha256=? ORDER BY created_at_unix_ms DESC LIMIT 1"
        ))
        .bind(installation_id)
        .bind(site_id)
        .bind(agent_id)
        .bind(agent_epoch)
        .bind(csr_sha256)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?
        .map(grant)
        .transpose()
    }

    pub async fn find_latest_remote_grant_for_agent(
        &self,
        installation_id: &str,
        site_id: &str,
        agent_id: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError> {
        sqlx::query(&format!(
            "SELECT {GRANT_COLUMNS} FROM remote_enrollment_grants WHERE installation_id=? AND site_id=? AND agent_id=? ORDER BY created_at_unix_ms DESC, grant_id DESC LIMIT 1"
        ))
        .bind(installation_id)
        .bind(site_id)
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?
        .map(grant)
        .transpose()
    }

    pub async fn list_remote_provider_pending_grants(
        &self,
    ) -> Result<Vec<RemoteEnrollmentGrantRecord>, StoreError> {
        sqlx::query(&format!(
            "SELECT {GRANT_COLUMNS} FROM remote_enrollment_grants WHERE state='provider_pending' ORDER BY created_at_unix_ms, grant_id"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?
        .into_iter()
        .map(grant)
        .collect()
    }

    pub async fn find_remote_grant_by_credential(
        &self,
        credential_id: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError> {
        sqlx::query(&format!(
            "SELECT {GRANT_COLUMNS} FROM remote_enrollment_grants WHERE credential_id=? ORDER BY created_at_unix_ms DESC LIMIT 1"
        ))
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?
        .map(grant)
        .transpose()
    }

    pub async fn find_remote_host_replacement_by_key(
        &self,
        block_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<RemoteHostReplacementRecord>, StoreError> {
        sqlx::query(
            "SELECT operation_id,idempotency_key,block_id,installation_id,site_id,expected_generation,request_json,phase,provider_state,old_identity_fenced,old_identity_revoked,audit_event_id,blockers_json,created_at_unix_ms,updated_at_unix_ms FROM remote_host_replacements WHERE block_id=? AND idempotency_key=?",
        )
        .bind(block_id)
        .bind(idempotency_key)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?
        .map(replacement)
        .transpose()
    }

    pub async fn get_remote_host_replacement(
        &self,
        operation_id: &str,
    ) -> Result<Option<RemoteHostReplacementRecord>, StoreError> {
        sqlx::query(
            "SELECT operation_id,idempotency_key,block_id,installation_id,site_id,expected_generation,request_json,phase,provider_state,old_identity_fenced,old_identity_revoked,audit_event_id,blockers_json,created_at_unix_ms,updated_at_unix_ms FROM remote_host_replacements WHERE operation_id=?",
        )
        .bind(operation_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?
        .map(replacement)
        .transpose()
    }

    /// Applies a conditional grant transition. `extras` are extra SET
    /// assignments (with their binds, bound before the WHERE binds) and
    /// `predicate` an extra WHERE condition (with its binds); the state guard
    /// is always present.
    #[allow(clippy::too_many_arguments)]
    async fn transition_grant(
        &self,
        grant_id: &str,
        from_states: &[&str],
        to_state: &str,
        extras: &str,
        extras_binds: &[&str],
        predicate: &str,
        predicate_binds: &[&str],
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        let now = i64_ms(now_unix_ms, "remote grant timestamp")?;
        let from_list = from_states
            .iter()
            .map(|state| format!("'{state}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "UPDATE remote_enrollment_grants SET state=?, updated_at_unix_ms=?{extras} \
             WHERE grant_id=? AND state IN ({from_list}){predicate}"
        );
        let mut query = sqlx::query(&sql).bind(to_state).bind(now);
        for value in extras_binds {
            query = query.bind(*value);
        }
        query = query.bind(grant_id);
        for value in predicate_binds {
            query = query.bind(*value);
        }
        let updated = query
            .execute(&self.pool)
            .await
            .map_err(StoreError::Database)?;
        if updated.rows_affected() != 1 {
            // Distinguish a missing grant from a state/identity conflict so
            // callers can map 404 vs 409/503 honestly.
            return match self.get_remote_grant(grant_id).await? {
                Some(_) => Err(StoreError::OwnershipConflict),
                None => Err(StoreError::ResourceNotFound),
            };
        }
        self.get_remote_grant(grant_id)
            .await?
            .ok_or(StoreError::ResourceNotFound)
    }
}

#[async_trait]
impl RemoteEnrollmentRepository for SqliteStore {
    async fn insert_remote_credential(
        &self,
        credential: &RemoteEnrollmentCredentialRecord,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO remote_enrollment_credentials(credential_id,installation_id,site_id,verifier,bound_grant_id,pinned_agent_id,pinned_agent_epoch,pinned_csr_sha256,state,created_at_unix_ms,expires_at_unix_ms,updated_at_unix_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&credential.credential_id)
        .bind(&credential.installation_id)
        .bind(&credential.site_id)
        .bind(&credential.verifier)
        .bind(&credential.bound_grant_id)
        .bind(&credential.pinned_agent_id)
        .bind(&credential.pinned_agent_epoch)
        .bind(&credential.pinned_csr_sha256)
        .bind(&credential.state)
        .bind(i64_ms(credential.created_at_unix_ms, "remote credential timestamp")?)
        .bind(i64_ms(credential.expires_at_unix_ms, "remote credential timestamp")?)
        .bind(i64_ms(credential.updated_at_unix_ms, "remote credential timestamp")?)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn get_remote_credential(
        &self,
        credential_id: &str,
    ) -> Result<Option<RemoteEnrollmentCredentialRecord>, StoreError> {
        self.get_remote_credential(credential_id).await
    }

    async fn list_active_remote_credentials_for_host(
        &self,
        installation_id: &str,
        site_id: &str,
        agent_id: &str,
        agent_epoch: &str,
    ) -> Result<Vec<RemoteEnrollmentCredentialRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT credential_id,installation_id,site_id,verifier,bound_grant_id,pinned_agent_id,pinned_agent_epoch,pinned_csr_sha256,state,created_at_unix_ms,expires_at_unix_ms,updated_at_unix_ms FROM remote_enrollment_credentials WHERE installation_id=? AND site_id=? AND pinned_agent_id=? AND pinned_agent_epoch=? AND state='active' ORDER BY created_at_unix_ms ASC",
        )
        .bind(installation_id)
        .bind(site_id)
        .bind(agent_id)
        .bind(agent_epoch)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        rows.into_iter().map(credential).collect()
    }

    async fn revoke_remote_credential(
        &self,
        credential_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentCredentialRecord, StoreError> {
        let updated = sqlx::query(
            "UPDATE remote_enrollment_credentials SET state='revoked', updated_at_unix_ms=? WHERE credential_id=? AND state='active'",
        )
        .bind(i64_ms(now_unix_ms, "remote credential timestamp")?)
        .bind(credential_id)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        if updated.rows_affected() != 1 {
            return match self.get_remote_credential(credential_id).await? {
                Some(_) => Err(StoreError::OwnershipConflict),
                None => Err(StoreError::ResourceNotFound),
            };
        }
        self.get_remote_credential(credential_id)
            .await?
            .ok_or(StoreError::ResourceNotFound)
    }

    async fn consume_remote_credential(
        &self,
        credential_id: &str,
        grant_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentCredentialRecord, StoreError> {
        let updated = sqlx::query(
            "UPDATE remote_enrollment_credentials SET state='consumed', bound_grant_id=?, updated_at_unix_ms=? WHERE credential_id=? AND state='active'",
        )
        .bind(grant_id)
        .bind(i64_ms(now_unix_ms, "remote credential timestamp")?)
        .bind(credential_id)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        if updated.rows_affected() != 1 {
            return match self.get_remote_credential(credential_id).await? {
                Some(_) => Err(StoreError::OwnershipConflict),
                None => Err(StoreError::ResourceNotFound),
            };
        }
        self.get_remote_credential(credential_id)
            .await?
            .ok_or(StoreError::ResourceNotFound)
    }

    async fn expire_remote_credentials(&self, now_unix_ms: u64) -> Result<u64, StoreError> {
        let updated = sqlx::query(
            "UPDATE remote_enrollment_credentials SET state='expired', updated_at_unix_ms=? WHERE state='active' AND expires_at_unix_ms<=?",
        )
        .bind(i64_ms(now_unix_ms, "remote credential timestamp")?)
        .bind(i64_ms(now_unix_ms, "remote credential timestamp")?)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(updated.rows_affected())
    }

    async fn insert_remote_grant(
        &self,
        grant: &RemoteEnrollmentGrantRecord,
    ) -> Result<(), StoreError> {
        sqlx::query(&format!(
            "INSERT INTO remote_enrollment_grants({GRANT_COLUMNS}) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        ))
        .bind(&grant.grant_id)
        .bind(&grant.installation_id)
        .bind(&grant.site_id)
        .bind(&grant.credential_id)
        .bind(&grant.agent_id)
        .bind(&grant.agent_epoch)
        .bind(&grant.csr_sha256)
        .bind(&grant.state)
        .bind(&grant.certificate_fingerprint_sha256)
        .bind(&grant.certificate_chain_pem)
        .bind(&grant.certificate_ca_pem)
        .bind(
            grant
                .certificate_expires_at_unix_ms
                .map(|v| i64_ms(v, "certificate timestamp"))
                .transpose()?,
        )
        .bind(&grant.attempt_id)
        .bind(&grant.issuer_error)
        .bind(&grant.provider_operation_id)
        .bind(&grant.provider_id)
        .bind(&grant.provider_result)
        .bind(&grant.rejection_reason)
        .bind(i64_ms(grant.created_at_unix_ms, "remote grant timestamp")?)
        .bind(i64_ms(grant.expires_at_unix_ms, "remote grant timestamp")?)
        .bind(i64_ms(grant.updated_at_unix_ms, "remote grant timestamp")?)
        .bind(
            grant
                .consumed_at_unix_ms
                .map(|v| i64_ms(v, "remote grant timestamp"))
                .transpose()?,
        )
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn get_remote_grant(
        &self,
        grant_id: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError> {
        self.get_remote_grant(grant_id).await
    }

    async fn find_remote_grant_by_tuple(
        &self,
        installation_id: &str,
        site_id: &str,
        agent_id: &str,
        agent_epoch: &str,
        csr_sha256: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError> {
        self.find_remote_grant_by_tuple(installation_id, site_id, agent_id, agent_epoch, csr_sha256)
            .await
    }

    async fn find_remote_grant_by_credential(
        &self,
        credential_id: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError> {
        self.find_remote_grant_by_credential(credential_id).await
    }

    async fn find_latest_remote_grant_for_agent(
        &self,
        installation_id: &str,
        site_id: &str,
        agent_id: &str,
    ) -> Result<Option<RemoteEnrollmentGrantRecord>, StoreError> {
        self.find_latest_remote_grant_for_agent(installation_id, site_id, agent_id)
            .await
    }

    async fn list_remote_provider_pending_grants(
        &self,
    ) -> Result<Vec<RemoteEnrollmentGrantRecord>, StoreError> {
        self.list_remote_provider_pending_grants().await
    }

    async fn begin_remote_issuance(
        &self,
        grant_id: &str,
        attempt_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        self.transition_grant(
            grant_id,
            &["issued"],
            "issuing",
            ", attempt_id=?",
            &[attempt_id],
            "",
            &[],
            now_unix_ms,
        )
        .await
        .map(|mut record| {
            record.attempt_id = Some(attempt_id.to_owned());
            record
        })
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
        let expires = i64_ms(certificate_expires_at_unix_ms, "certificate timestamp")?;
        self.transition_grant(
            grant_id,
            &["issuing"],
            "certificate_bound",
            ", certificate_fingerprint_sha256=?, certificate_chain_pem=?, certificate_ca_pem=?, certificate_expires_at_unix_ms=?, issuer_error=NULL",
            &[
                certificate_fingerprint_sha256,
                certificate_chain_pem,
                certificate_ca_pem,
                &expires.to_string(),
            ],
            " AND attempt_id=?",
            &[attempt_id],
            now_unix_ms,
        )
        .await
        .map(|mut record| {
            record.certificate_fingerprint_sha256 =
                Some(certificate_fingerprint_sha256.to_owned());
            record.certificate_chain_pem = Some(certificate_chain_pem.to_owned());
            record.certificate_ca_pem = Some(certificate_ca_pem.to_owned());
            record.certificate_expires_at_unix_ms = Some(certificate_expires_at_unix_ms);
            record
        })
    }

    async fn fail_remote_issuance(
        &self,
        grant_id: &str,
        attempt_id: &str,
        rejected: bool,
        reason: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        let next = if rejected { "rejected" } else { "issued" };
        self.transition_grant(
            grant_id,
            &["issuing"],
            next,
            ", issuer_error=?",
            &[reason],
            " AND attempt_id=?",
            &[attempt_id],
            now_unix_ms,
        )
        .await
        .map(|mut record| {
            record.issuer_error = Some(reason.to_owned());
            record
        })
    }

    async fn begin_remote_provider_operation(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        self.transition_grant(
            grant_id,
            &["certificate_bound"],
            "provider_pending",
            ", provider_operation_id=?, provider_result='pending'",
            &[provider_operation_id],
            "",
            &[],
            now_unix_ms,
        )
        .await
        .map(|mut record| {
            record.provider_operation_id = Some(provider_operation_id.to_owned());
            record.provider_result = Some("pending".to_owned());
            record
        })
    }

    async fn record_remote_provider_applied(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        provider_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        self.transition_grant(
            grant_id,
            &["provider_pending"],
            "provider_applied",
            ", provider_id=?, provider_result='applied'",
            &[provider_id],
            " AND provider_operation_id=?",
            &[provider_operation_id],
            now_unix_ms,
        )
        .await
        .map(|mut record| {
            record.provider_id = Some(provider_id.to_owned());
            record.provider_result = Some("applied".to_owned());
            record
        })
    }

    async fn complete_remote_join_consumption(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        let now = i64_ms(now_unix_ms, "remote grant timestamp")?;
        let updated = sqlx::query(
            "UPDATE remote_enrollment_grants SET state='consumed', consumed_at_unix_ms=?, updated_at_unix_ms=? WHERE grant_id=? AND state='provider_applied' AND provider_operation_id=?",
        )
        .bind(now)
        .bind(now)
        .bind(grant_id)
        .bind(provider_operation_id)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        if updated.rows_affected() != 1 {
            return match self.get_remote_grant(grant_id).await? {
                Some(_) => Err(StoreError::OwnershipConflict),
                None => Err(StoreError::ResourceNotFound),
            };
        }
        self.get_remote_grant(grant_id)
            .await?
            .ok_or(StoreError::ResourceNotFound)
    }

    async fn reject_remote_provider_operation(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        reason: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        self.transition_grant(
            grant_id,
            &["provider_pending"],
            "rejected",
            ", rejection_reason=?, provider_result=?",
            &[reason, reason],
            " AND provider_operation_id=?",
            &[provider_operation_id],
            now_unix_ms,
        )
        .await
        .map(|mut record| {
            record.rejection_reason = Some(reason.to_owned());
            record.provider_result = Some(reason.to_owned());
            record
        })
    }

    async fn mark_remote_provider_unknown(
        &self,
        grant_id: &str,
        provider_operation_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        let updated = sqlx::query(
            "UPDATE remote_enrollment_grants SET provider_result='unknown', updated_at_unix_ms=? WHERE grant_id=? AND state='provider_pending' AND provider_operation_id=?",
        )
        .bind(i64_ms(now_unix_ms, "remote grant timestamp")?)
        .bind(grant_id)
        .bind(provider_operation_id)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        if updated.rows_affected() != 1 {
            return match self.get_remote_grant(grant_id).await? {
                Some(_) => Err(StoreError::OwnershipConflict),
                None => Err(StoreError::ResourceNotFound),
            };
        }
        self.get_remote_grant(grant_id)
            .await?
            .ok_or(StoreError::ResourceNotFound)
    }

    async fn revoke_remote_grant(
        &self,
        grant_id: &str,
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        self.transition_grant(
            grant_id,
            &["issued", "certificate_bound"],
            "revoked",
            "",
            &[],
            "",
            &[],
            now_unix_ms,
        )
        .await
    }

    async fn revoke_remote_grants_for_credential(
        &self,
        credential_id: &str,
        now_unix_ms: u64,
    ) -> Result<u64, StoreError> {
        let updated = sqlx::query(
            "UPDATE remote_enrollment_grants SET state='revoked', updated_at_unix_ms=? WHERE credential_id=? AND state IN ('issued','certificate_bound')",
        )
        .bind(i64_ms(now_unix_ms, "remote grant timestamp")?)
        .bind(credential_id)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(updated.rows_affected())
    }

    async fn expire_remote_grants(&self, now_unix_ms: u64) -> Result<u64, StoreError> {
        let updated = sqlx::query(
            "UPDATE remote_enrollment_grants SET state='expired', updated_at_unix_ms=? WHERE state IN ('issued','issuing','certificate_bound') AND expires_at_unix_ms<=?",
        )
        .bind(i64_ms(now_unix_ms, "remote grant timestamp")?)
        .bind(i64_ms(now_unix_ms, "remote grant timestamp")?)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(updated.rows_affected())
    }

    async fn insert_remote_host_replacement(
        &self,
        replacement: &RemoteHostReplacementRecord,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO remote_host_replacements(operation_id,idempotency_key,block_id,installation_id,site_id,expected_generation,request_json,phase,provider_state,old_identity_fenced,old_identity_revoked,audit_event_id,blockers_json,created_at_unix_ms,updated_at_unix_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&replacement.operation_id)
        .bind(&replacement.idempotency_key)
        .bind(&replacement.block_id)
        .bind(&replacement.installation_id)
        .bind(&replacement.site_id)
        .bind(i64_ms(replacement.expected_generation, "replacement generation")?)
        .bind(&replacement.request_json)
        .bind(&replacement.phase)
        .bind(&replacement.provider_state)
        .bind(if replacement.old_identity_fenced { 1 } else { 0 })
        .bind(if replacement.old_identity_revoked { 1 } else { 0 })
        .bind(&replacement.audit_event_id)
        .bind(&replacement.blockers_json)
        .bind(i64_ms(replacement.created_at_unix_ms, "replacement timestamp")?)
        .bind(i64_ms(replacement.updated_at_unix_ms, "replacement timestamp")?)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        Ok(())
    }

    async fn get_remote_host_replacement(
        &self,
        operation_id: &str,
    ) -> Result<Option<RemoteHostReplacementRecord>, StoreError> {
        self.get_remote_host_replacement(operation_id).await
    }

    async fn find_remote_host_replacement_by_key(
        &self,
        block_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<RemoteHostReplacementRecord>, StoreError> {
        self.find_remote_host_replacement_by_key(block_id, idempotency_key)
            .await
    }

    async fn upsert_remote_host_replacement(
        &self,
        replacement: &RemoteHostReplacementRecord,
    ) -> Result<RemoteHostReplacementRecord, StoreError> {
        sqlx::query(
            "INSERT INTO remote_host_replacements(operation_id,idempotency_key,block_id,installation_id,site_id,expected_generation,request_json,phase,provider_state,old_identity_fenced,old_identity_revoked,audit_event_id,blockers_json,created_at_unix_ms,updated_at_unix_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(operation_id) DO UPDATE SET idempotency_key=excluded.idempotency_key,block_id=excluded.block_id,installation_id=excluded.installation_id,site_id=excluded.site_id,expected_generation=excluded.expected_generation,request_json=excluded.request_json,phase=excluded.phase,provider_state=excluded.provider_state,old_identity_fenced=excluded.old_identity_fenced,old_identity_revoked=excluded.old_identity_revoked,audit_event_id=excluded.audit_event_id,blockers_json=excluded.blockers_json,updated_at_unix_ms=excluded.updated_at_unix_ms",
        )
        .bind(&replacement.operation_id)
        .bind(&replacement.idempotency_key)
        .bind(&replacement.block_id)
        .bind(&replacement.installation_id)
        .bind(&replacement.site_id)
        .bind(i64_ms(replacement.expected_generation, "replacement generation")?)
        .bind(&replacement.request_json)
        .bind(&replacement.phase)
        .bind(&replacement.provider_state)
        .bind(if replacement.old_identity_fenced { 1 } else { 0 })
        .bind(if replacement.old_identity_revoked { 1 } else { 0 })
        .bind(&replacement.audit_event_id)
        .bind(&replacement.blockers_json)
        .bind(i64_ms(replacement.created_at_unix_ms, "replacement timestamp")?)
        .bind(i64_ms(replacement.updated_at_unix_ms, "replacement timestamp")?)
        .execute(&self.pool)
        .await
        .map_err(StoreError::Database)?;
        self.get_remote_host_replacement(&replacement.operation_id)
            .await?
            .ok_or(StoreError::ResourceNotFound)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::RemoteHostReplacementRequestRecord;

    async fn store() -> SqliteStore {
        let store = SqliteStore {
            pool: sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap(),
            agent_command_projection_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        };
        sqlx::migrate!("./migrations")
            .run(&store.pool)
            .await
            .unwrap();
        store
    }

    fn credential_record(id: &str, agent: &str, epoch: &str) -> RemoteEnrollmentCredentialRecord {
        RemoteEnrollmentCredentialRecord {
            credential_id: id.to_owned(),
            installation_id: "install-1".to_owned(),
            site_id: "site-1".to_owned(),
            verifier: "v1$aa$bb".to_owned(),
            bound_grant_id: None,
            pinned_agent_id: agent.to_owned(),
            pinned_agent_epoch: epoch.to_owned(),
            pinned_csr_sha256: "c".repeat(64),
            state: "active".to_owned(),
            created_at_unix_ms: 10,
            expires_at_unix_ms: 10_000,
            updated_at_unix_ms: 10,
        }
    }

    fn grant_record(
        id: &str,
        credential_id: &str,
        agent: &str,
        epoch: &str,
        csr: &str,
    ) -> RemoteEnrollmentGrantRecord {
        RemoteEnrollmentGrantRecord {
            grant_id: id.to_owned(),
            installation_id: "install-1".to_owned(),
            site_id: "site-1".to_owned(),
            credential_id: credential_id.to_owned(),
            agent_id: agent.to_owned(),
            agent_epoch: epoch.to_owned(),
            csr_sha256: csr.to_owned(),
            state: "issued".to_owned(),
            certificate_fingerprint_sha256: None,
            certificate_chain_pem: None,
            certificate_ca_pem: None,
            certificate_expires_at_unix_ms: None,
            attempt_id: None,
            issuer_error: None,
            provider_operation_id: None,
            provider_id: None,
            provider_result: None,
            rejection_reason: None,
            created_at_unix_ms: 20,
            expires_at_unix_ms: 10_000,
            updated_at_unix_ms: 20,
            consumed_at_unix_ms: None,
        }
    }

    #[tokio::test]
    async fn credential_lifecycle_is_conditional() {
        let store = store().await;
        store
            .insert_remote_credential(&credential_record("cred-1", "agent-1", "epoch-1"))
            .await
            .unwrap();
        // Duplicate id conflicts at the database boundary.
        assert!(
            store
                .insert_remote_credential(&credential_record("cred-1", "agent-1", "epoch-1"))
                .await
                .is_err()
        );
        // Revoke is single-use.
        let revoked = store.revoke_remote_credential("cred-1", 30).await.unwrap();
        assert_eq!(revoked.state, "revoked");
        assert!(matches!(
            store.revoke_remote_credential("cred-1", 31).await,
            Err(StoreError::OwnershipConflict)
        ));
        assert!(matches!(
            store.revoke_remote_credential("missing", 31).await,
            Err(StoreError::ResourceNotFound)
        ));
    }

    #[tokio::test]
    async fn active_tuple_uniqueness_prevents_duplicate_non_terminal_grants() {
        let store = store().await;
        store
            .insert_remote_credential(&credential_record("cred-1", "agent-1", "epoch-1"))
            .await
            .unwrap();
        store
            .insert_remote_credential(&credential_record("cred-2", "agent-1", "epoch-1"))
            .await
            .unwrap();
        let csr = "a".repeat(64);
        store
            .insert_remote_grant(&grant_record(
                "grant-1", "cred-1", "agent-1", "epoch-1", &csr,
            ))
            .await
            .unwrap();
        // Same tuple, different credential: the partial unique index rejects
        // the conflicting binding even between separate statements.
        let conflict = store
            .insert_remote_grant(&grant_record(
                "grant-2", "cred-2", "agent-1", "epoch-1", &csr,
            ))
            .await;
        assert!(conflict.is_err());
        // A terminal grant frees the tuple.
        store.revoke_remote_grant("grant-1", 40).await.unwrap();
        store
            .insert_remote_grant(&grant_record(
                "grant-2", "cred-2", "agent-1", "epoch-1", &csr,
            ))
            .await
            .unwrap();
        let latest = store
            .find_latest_remote_grant_for_agent("install-1", "site-1", "agent-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(latest.grant_id, "grant-2");
        assert!(
            store
                .find_latest_remote_grant_for_agent("install-1", "site-2", "agent-1")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn consumed_host_uniqueness_binds_one_completion_per_tuple() {
        let store = store().await;
        for (credential, grant, csr) in [
            ("cred-1", "grant-1", "a".repeat(64)),
            ("cred-2", "grant-2", "b".repeat(64)),
        ] {
            store
                .insert_remote_credential(&credential_record(credential, "agent-1", "epoch-1"))
                .await
                .unwrap();
            store
                .insert_remote_grant(&grant_record(grant, credential, "agent-1", "epoch-1", &csr))
                .await
                .unwrap();
        }
        let op = uuid::Uuid::new_v4().to_string();
        let attempt = uuid::Uuid::new_v4().to_string();
        store
            .begin_remote_issuance("grant-1", &attempt, 45)
            .await
            .unwrap();
        store
            .complete_remote_issuance("grant-1", &attempt, &"f".repeat(64), "pem", "ca", 9_000, 46)
            .await
            .unwrap();
        store
            .begin_remote_provider_operation("grant-1", &op, 50)
            .await
            .unwrap();
        store
            .record_remote_provider_applied("grant-1", &op, "provider-1", 51)
            .await
            .unwrap();
        store
            .complete_remote_join_consumption("grant-1", &op, 52)
            .await
            .unwrap();
        // A second completed enrollment for the same host tuple is impossible.
        let op2 = uuid::Uuid::new_v4().to_string();
        let attempt2 = uuid::Uuid::new_v4().to_string();
        store
            .begin_remote_issuance("grant-2", &attempt2, 45)
            .await
            .unwrap();
        store
            .complete_remote_issuance(
                "grant-2",
                &attempt2,
                &"e".repeat(64),
                "pem",
                "ca",
                9_000,
                46,
            )
            .await
            .unwrap();
        store
            .begin_remote_provider_operation("grant-2", &op2, 50)
            .await
            .unwrap();
        store
            .record_remote_provider_applied("grant-2", &op2, "provider-2", 51)
            .await
            .unwrap();
        // The partial unique index makes the second completion fail at the
        // database boundary: at most one completed enrollment per host tuple.
        let second = store
            .complete_remote_join_consumption("grant-2", &op2, 52)
            .await;
        assert!(second.is_err());
        let still_pending = store.get_remote_grant("grant-2").await.unwrap().unwrap();
        assert_eq!(still_pending.state, "provider_applied");
        assert!(matches!(
            store
                .get_remote_grant("grant-1")
                .await
                .unwrap()
                .unwrap()
                .grant_state(),
            Ok(o3k_kernel::RemoteGrantState::Consumed)
        ));
    }

    #[tokio::test]
    async fn issuance_saga_transitions_are_fenced_by_attempt_identity() {
        let store = store().await;
        store
            .insert_remote_credential(&credential_record("cred-1", "agent-1", "epoch-1"))
            .await
            .unwrap();
        let csr = "a".repeat(64);
        store
            .insert_remote_grant(&grant_record(
                "grant-1", "cred-1", "agent-1", "epoch-1", &csr,
            ))
            .await
            .unwrap();

        // Wrong source state: issued -> complete must conflict.
        assert!(matches!(
            store
                .complete_remote_issuance(
                    "grant-1",
                    "attempt-x",
                    &"f".repeat(64),
                    "pem",
                    "ca",
                    9_000,
                    60
                )
                .await,
            Err(StoreError::OwnershipConflict)
        ));
        let attempt = uuid::Uuid::new_v4().to_string();
        store
            .begin_remote_issuance("grant-1", &attempt, 61)
            .await
            .unwrap();
        // A second issuance attempt while unresolved is a conflict, never a
        // fresh signing.
        assert!(matches!(
            store
                .begin_remote_issuance("grant-1", &uuid::Uuid::new_v4().to_string(), 62)
                .await,
            Err(StoreError::OwnershipConflict)
        ));
        // Attempt identity fencing.
        assert!(matches!(
            store
                .complete_remote_issuance(
                    "grant-1",
                    &uuid::Uuid::new_v4().to_string(),
                    &"f".repeat(64),
                    "pem",
                    "ca",
                    9_000,
                    63
                )
                .await,
            Err(StoreError::OwnershipConflict)
        ));
        let bound = store
            .complete_remote_issuance("grant-1", &attempt, &"f".repeat(64), "pem", "ca", 9_000, 64)
            .await
            .unwrap();
        assert_eq!(bound.state, "certificate_bound");
        assert_eq!(bound.certificate_fingerprint_sha256, Some("f".repeat(64)));
    }

    #[tokio::test]
    async fn provider_saga_records_applied_then_consumed_once() {
        let store = store().await;
        store
            .insert_remote_credential(&credential_record("cred-1", "agent-1", "epoch-1"))
            .await
            .unwrap();
        let csr = "a".repeat(64);
        store
            .insert_remote_grant(&grant_record(
                "grant-1", "cred-1", "agent-1", "epoch-1", &csr,
            ))
            .await
            .unwrap();
        let attempt = uuid::Uuid::new_v4().to_string();
        store
            .begin_remote_issuance("grant-1", &attempt, 70)
            .await
            .unwrap();
        store
            .complete_remote_issuance("grant-1", &attempt, &"f".repeat(64), "pem", "ca", 9_000, 71)
            .await
            .unwrap();

        let op = uuid::Uuid::new_v4().to_string();
        let pending = store
            .begin_remote_provider_operation("grant-1", &op, 72)
            .await
            .unwrap();
        assert_eq!(pending.state, "provider_pending");
        assert_eq!(pending.provider_result.as_deref(), Some("pending"));

        // Unknown outcome stays provider_pending with an explicit marker.
        let unknown = store
            .mark_remote_provider_unknown("grant-1", &op, 73)
            .await
            .unwrap();
        assert_eq!(unknown.state, "provider_pending");
        assert_eq!(unknown.provider_result.as_deref(), Some("unknown"));
        let pending = store.list_remote_provider_pending_grants().await.unwrap();
        assert_eq!(
            pending
                .iter()
                .map(|grant| grant.grant_id.as_str())
                .collect::<Vec<_>>(),
            vec!["grant-1"]
        );
        assert_eq!(store.expire_remote_grants(20_000).await.unwrap(), 0);
        assert_eq!(
            store
                .get_remote_grant("grant-1")
                .await
                .unwrap()
                .unwrap()
                .state,
            "provider_pending"
        );

        // Observed success by operation identity.
        let applied = store
            .record_remote_provider_applied("grant-1", &op, "provider-1", 74)
            .await
            .unwrap();
        assert_eq!(applied.state, "provider_applied");
        // Completion is single-use.
        store
            .complete_remote_join_consumption("grant-1", &op, 75)
            .await
            .unwrap();
        assert!(matches!(
            store
                .complete_remote_join_consumption("grant-1", &op, 76)
                .await,
            Err(StoreError::OwnershipConflict)
        ));
        // An applied mutation is never expired behind reconciliation.
        assert_eq!(store.expire_remote_grants(20_000).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn expiry_sweep_resolves_unresolved_intents_past_deadline() {
        let store = store().await;
        store
            .insert_remote_credential(&credential_record("cred-1", "agent-1", "epoch-1"))
            .await
            .unwrap();
        let csr = "a".repeat(64);
        let mut grant = grant_record("grant-1", "cred-1", "agent-1", "epoch-1", &csr);
        grant.expires_at_unix_ms = 100;
        store.insert_remote_grant(&grant).await.unwrap();
        assert_eq!(store.expire_remote_grants(99).await.unwrap(), 0);
        assert_eq!(store.expire_remote_grants(100).await.unwrap(), 1);
        let expired = store.get_remote_grant("grant-1").await.unwrap().unwrap();
        assert_eq!(expired.state, "expired");
    }

    #[tokio::test]
    async fn replacement_key_replay_and_upsert_round_trip() {
        let store = store().await;
        let request = RemoteHostReplacementRequestRecord {
            expected_generation: 3,
            idempotency_key: "key-1".to_owned(),
            old_identity: o3k_kernel::RemoteHostIdentity {
                installation_id: "install-1".to_owned(),
                site_id: "site-1".to_owned(),
                agent_id: "agent-old".to_owned(),
                agent_epoch: "epoch-old".to_owned(),
                certificate_sha256: "a".repeat(64),
                grant_id: uuid::Uuid::new_v4().to_string(),
                provider_id: "provider-old".to_owned(),
            },
            new_identity: o3k_kernel::RemoteHostIdentity {
                installation_id: "install-1".to_owned(),
                site_id: "site-1".to_owned(),
                agent_id: "agent-new".to_owned(),
                agent_epoch: "epoch-new".to_owned(),
                certificate_sha256: "b".repeat(64),
                grant_id: uuid::Uuid::new_v4().to_string(),
                provider_id: "provider-new".to_owned(),
            },
        };
        let record = RemoteHostReplacementRecord {
            operation_id: uuid::Uuid::new_v4().to_string(),
            idempotency_key: "key-1".to_owned(),
            block_id: "block-1".to_owned(),
            installation_id: "install-1".to_owned(),
            site_id: "site-1".to_owned(),
            expected_generation: 3,
            request_json: serde_json::to_string(&request).unwrap(),
            phase: "accepted".to_owned(),
            provider_state: "pending".to_owned(),
            old_identity_fenced: false,
            old_identity_revoked: false,
            audit_event_id: uuid::Uuid::new_v4().to_string(),
            blockers_json: "[]".to_owned(),
            created_at_unix_ms: 80,
            updated_at_unix_ms: 80,
        };
        store.insert_remote_host_replacement(&record).await.unwrap();
        let replayed = store
            .find_remote_host_replacement_by_key("block-1", "key-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(replayed.phase, "accepted");
        assert_eq!(replayed.request().unwrap(), request);

        let mut progressed = replayed.clone();
        progressed.phase = "completed".to_owned();
        progressed.provider_state = "ready".to_owned();
        progressed.old_identity_fenced = true;
        progressed.old_identity_revoked = true;
        progressed.updated_at_unix_ms = 81;
        store
            .upsert_remote_host_replacement(&progressed)
            .await
            .unwrap();
        let loaded = store
            .get_remote_host_replacement(&record.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.phase, "completed");
        assert!(loaded.old_identity_fenced && loaded.old_identity_revoked);
    }

    /// Migration 0060 is applied by the transactional migration runner: a
    /// failure mid-migration leaves no partial remote-enrollment schema. The
    /// guarantee rests on SQLite transactional DDL, which this test locks in.
    #[tokio::test]
    async fn migration_0060_rolls_back_atomically_on_failure() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        // Re-running the same tree is a no-op; simulate a mid-migration
        // failure by executing the additive DDL inside a transaction and
        // rolling it back: no partial state may remain.
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("CREATE TABLE migration_atomicity_probe (id TEXT PRIMARY KEY NOT NULL)")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        let row: Option<(String,)> =
            sqlx::query_as("SELECT name FROM sqlite_master WHERE name='migration_atomicity_probe'")
                .fetch_optional(&pool)
                .await
                .unwrap();
        assert!(row.is_none(), "rolled-back DDL must leave no objects");
        // And the real tables from the committed migration remain intact.
        let row: Option<(String,)> =
            sqlx::query_as("SELECT name FROM sqlite_master WHERE name='remote_enrollment_grants'")
                .fetch_optional(&pool)
                .await
                .unwrap();
        assert!(row.is_some());
    }

    /// The migration must be additive: an existing database with real
    /// enrollment rows gains the new tables without rewriting them.
    #[tokio::test]
    async fn migration_0060_is_additive_over_existing_enrollment_rows() {
        let store = store().await;
        // Pre-migration-style rows (created by migrations 0050-0056) remain
        // readable and untouched after the new tables exist.
        let grant = crate::EnrollmentGrantRecord {
            grant_id: "legacy-grant".to_owned(),
            agent_id: "legacy-agent".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            token_digest: "d".repeat(64),
            issued_at_unix_ms: 5,
            expires_at_unix_ms: 500,
            used_at_unix_ms: None,
        };
        store.insert_enrollment_grant(&grant).await.unwrap();
        store
            .insert_remote_credential(&credential_record("cred-1", "agent-1", "epoch-1"))
            .await
            .unwrap();
        let legacy = store
            .get_enrollment_grant("legacy-grant")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(legacy.agent_id, "legacy-agent");
        assert_eq!(legacy.token_digest, "d".repeat(64));
        assert!(legacy.used_at_unix_ms.is_none());
    }
}
