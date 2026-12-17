//! PostgreSQL persistence for ADR-0194 remote enrollment state.
//!
//! The statement shapes mirror the SQLite adapter one-to-one so both
//! backends expose equivalent conditional-transition conflict semantics;
//! PostgreSQL uniqueness and transaction isolation for these tables are part
//! of the store conformance tests.

use async_trait::async_trait;
use sqlx::Row;

use super::PostgresStore;
use crate::{
    RemoteEnrollmentCredentialRecord, RemoteEnrollmentGrantRecord, RemoteEnrollmentRepository,
    RemoteHostReplacementRecord, StoreError,
};

fn credential(row: sqlx::postgres::PgRow) -> Result<RemoteEnrollmentCredentialRecord, StoreError> {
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

fn timestamp(row: &sqlx::postgres::PgRow, name: &str) -> Result<u64, StoreError> {
    let value: i64 = row.try_get(name).map_err(StoreError::Database)?;
    u64::try_from(value).map_err(|_| StoreError::Corrupt("remote grant timestamp overflow".into()))
}

fn optional_timestamp(row: &sqlx::postgres::PgRow, name: &str) -> Result<Option<u64>, StoreError> {
    let value: Option<i64> = row.try_get(name).map_err(StoreError::Database)?;
    value
        .map(|v| {
            u64::try_from(v)
                .map_err(|_| StoreError::Corrupt("remote grant timestamp overflow".into()))
        })
        .transpose()
}

fn grant(row: sqlx::postgres::PgRow) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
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

fn replacement(row: sqlx::postgres::PgRow) -> Result<RemoteHostReplacementRecord, StoreError> {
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

/// Heterogeneous bind for conditional-transition SET assignments.
/// PostgreSQL is strictly typed (unlike SQLite), so numeric assignments must
/// be bound as integers, not text.
enum ExtrasBind<'a> {
    Text(&'a str),
    Integer(i64),
}

const CREDENTIAL_COLUMNS: &str = "credential_id,installation_id,site_id,verifier,bound_grant_id,pinned_agent_id,pinned_agent_epoch,pinned_csr_sha256,state,created_at_unix_ms,expires_at_unix_ms,updated_at_unix_ms";

const REPLACEMENT_COLUMNS: &str = "operation_id,idempotency_key,block_id,installation_id,site_id,expected_generation,request_json,phase,provider_state,old_identity_fenced,old_identity_revoked,audit_event_id,blockers_json,created_at_unix_ms,updated_at_unix_ms";

impl PostgresStore {
    pub async fn get_remote_credential(
        &self,
        credential_id: &str,
    ) -> Result<Option<RemoteEnrollmentCredentialRecord>, StoreError> {
        sqlx::query(&format!(
            "SELECT {CREDENTIAL_COLUMNS} FROM remote_enrollment_credentials WHERE credential_id=$1"
        ))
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
            "SELECT {GRANT_COLUMNS} FROM remote_enrollment_grants WHERE grant_id=$1"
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
            "SELECT {GRANT_COLUMNS} FROM remote_enrollment_grants WHERE installation_id=$1 AND site_id=$2 AND agent_id=$3 AND agent_epoch=$4 AND csr_sha256=$5 ORDER BY created_at_unix_ms DESC LIMIT 1"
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
            "SELECT {GRANT_COLUMNS} FROM remote_enrollment_grants WHERE installation_id=$1 AND site_id=$2 AND agent_id=$3 ORDER BY created_at_unix_ms DESC, grant_id DESC LIMIT 1"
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
            "SELECT {GRANT_COLUMNS} FROM remote_enrollment_grants WHERE credential_id=$1 ORDER BY created_at_unix_ms DESC LIMIT 1"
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
        sqlx::query(&format!(
            "SELECT {REPLACEMENT_COLUMNS} FROM remote_host_replacements WHERE block_id=$1 AND idempotency_key=$2"
        ))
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
        sqlx::query(&format!(
            "SELECT {REPLACEMENT_COLUMNS} FROM remote_host_replacements WHERE operation_id=$1"
        ))
        .bind(operation_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::Database)?
        .map(replacement)
        .transpose()
    }

    /// Applies a conditional grant transition; see the SQLite adapter for the
    /// shared semantics. `extras` and `predicate` use `?` placeholders, which
    /// are rewritten to `$n` in bind order: state `$1`, updated_at `$2`,
    /// extras, grant id, then predicate parameters.
    #[allow(clippy::too_many_arguments)]
    async fn transition_grant(
        &self,
        grant_id: &str,
        from_states: &[&str],
        to_state: &str,
        extras: &str,
        extras_binds: &[ExtrasBind<'_>],
        predicate: &str,
        predicate_binds: &[&str],
        now_unix_ms: u64,
    ) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
        let now = i64_ms(now_unix_ms, "remote grant timestamp")?;
        // Rewrite each '?' to the next bind number.
        fn number_placeholders(sql: &str, next: &mut usize) -> String {
            let mut out = String::with_capacity(sql.len() + 8);
            for ch in sql.chars() {
                if ch == '?' {
                    out.push('$');
                    out.push_str(&next.to_string());
                    *next += 1;
                } else {
                    out.push(ch);
                }
            }
            out
        }
        let mut next_param = 3usize;
        let extras_sql = number_placeholders(extras, &mut next_param);
        let grant_param = next_param;
        next_param += 1;
        let predicate_sql = number_placeholders(predicate, &mut next_param);
        let from_list = from_states
            .iter()
            .map(|state| format!("'{state}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "UPDATE remote_enrollment_grants SET state=$1, updated_at_unix_ms=$2{extras_sql} \
             WHERE grant_id=${grant_param} AND state IN ({from_list}){predicate_sql}"
        );
        if std::env::var_os("O3K_DEBUG_TRANSITIONS").is_some() {
            eprintln!("DEBUG transition sql: {sql}");
        }
        let mut query = sqlx::query(&sql).bind(to_state).bind(now);
        for value in extras_binds {
            query = match value {
                ExtrasBind::Text(text) => query.bind(*text),
                ExtrasBind::Integer(number) => query.bind(*number),
            };
        }
        query = query.bind(grant_id);
        for value in predicate_binds {
            query = query.bind(*value);
        }
        let updated = query.execute(&self.pool).await.map_err(|error| {
            if std::env::var_os("O3K_DEBUG_TRANSITIONS").is_some() {
                eprintln!("DEBUG transition execute error: {error}");
            }
            StoreError::Database(error)
        })?;
        if std::env::var_os("O3K_DEBUG_TRANSITIONS").is_some() {
            eprintln!(
                "DEBUG transition rows_affected={} for grant {grant_id}",
                updated.rows_affected()
            );
        }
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
}

#[async_trait]
impl RemoteEnrollmentRepository for PostgresStore {
    async fn insert_remote_credential(
        &self,
        credential: &RemoteEnrollmentCredentialRecord,
    ) -> Result<(), StoreError> {
        sqlx::query(&format!(
            "INSERT INTO remote_enrollment_credentials({CREDENTIAL_COLUMNS}) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)"
        ))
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
        let rows = sqlx::query(&format!(
            "SELECT {CREDENTIAL_COLUMNS} FROM remote_enrollment_credentials WHERE installation_id=$1 AND site_id=$2 AND pinned_agent_id=$3 AND pinned_agent_epoch=$4 AND state='active' ORDER BY created_at_unix_ms ASC"
        ))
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
            "UPDATE remote_enrollment_credentials SET state='revoked', updated_at_unix_ms=$1 WHERE credential_id=$2 AND state='active'",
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
            "UPDATE remote_enrollment_credentials SET state='consumed', bound_grant_id=$1, updated_at_unix_ms=$2 WHERE credential_id=$3 AND state='active'",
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
            "UPDATE remote_enrollment_credentials SET state='expired', updated_at_unix_ms=$1 WHERE state='active' AND expires_at_unix_ms<=$2",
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
            "INSERT INTO remote_enrollment_grants({GRANT_COLUMNS}) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)"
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
            &[ExtrasBind::Text(attempt_id)],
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
                ExtrasBind::Text(certificate_fingerprint_sha256),
                ExtrasBind::Text(certificate_chain_pem),
                ExtrasBind::Text(certificate_ca_pem),
                ExtrasBind::Integer(expires),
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
            &[ExtrasBind::Text(reason)],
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
            &[ExtrasBind::Text(provider_operation_id)],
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
            &[ExtrasBind::Text(provider_id)],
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
            "UPDATE remote_enrollment_grants SET state='consumed', consumed_at_unix_ms=$1, updated_at_unix_ms=$2 WHERE grant_id=$3 AND state='provider_applied' AND provider_operation_id=$4",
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
            &[ExtrasBind::Text(reason), ExtrasBind::Text(reason)],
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
            "UPDATE remote_enrollment_grants SET provider_result='unknown', updated_at_unix_ms=$1 WHERE grant_id=$2 AND state='provider_pending' AND provider_operation_id=$3",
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
            "UPDATE remote_enrollment_grants SET state='revoked', updated_at_unix_ms=$1 WHERE credential_id=$2 AND state IN ('issued','certificate_bound')",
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
            "UPDATE remote_enrollment_grants SET state='expired', updated_at_unix_ms=$1 WHERE state IN ('issued','issuing','certificate_bound') AND expires_at_unix_ms<=$2",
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
            "INSERT INTO remote_host_replacements(operation_id,idempotency_key,block_id,installation_id,site_id,expected_generation,request_json,phase,provider_state,old_identity_fenced,old_identity_revoked,audit_event_id,blockers_json,created_at_unix_ms,updated_at_unix_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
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
            "INSERT INTO remote_host_replacements(operation_id,idempotency_key,block_id,installation_id,site_id,expected_generation,request_json,phase,provider_state,old_identity_fenced,old_identity_revoked,audit_event_id,blockers_json,created_at_unix_ms,updated_at_unix_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) ON CONFLICT(operation_id) DO UPDATE SET idempotency_key=EXCLUDED.idempotency_key,block_id=EXCLUDED.block_id,installation_id=EXCLUDED.installation_id,site_id=EXCLUDED.site_id,expected_generation=EXCLUDED.expected_generation,request_json=EXCLUDED.request_json,phase=EXCLUDED.phase,provider_state=EXCLUDED.provider_state,old_identity_fenced=EXCLUDED.old_identity_fenced,old_identity_revoked=EXCLUDED.old_identity_revoked,audit_event_id=EXCLUDED.audit_event_id,blockers_json=EXCLUDED.blockers_json,updated_at_unix_ms=EXCLUDED.updated_at_unix_ms",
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
