//! Dialect-independent persistence helpers shared by the SQLite and
//! PostgreSQL adapters.
//!
//! SQL dialect differences (placeholders, locking clauses, error codes, and
//! transaction/connection types) stay in `sqlite/` and `postgres/`. Row
//! mapping, state validation, deterministic metering identity, and topology
//! wire decoding are identical across adapters and live here so both
//! backends cannot drift.
//!
//! SQLx row types decode through backend-specific `Database` implementations,
//! so identical row-mapping functions are generated once by the macros below
//! for each concrete adapter row type instead of being copy-pasted per
//! backend.

use std::collections::BTreeMap;

use o3k_kernel::metering::UsageAccumulator;
use o3k_kernel::{
    BindingTargetKind, FailureDomainClass, KernelError, MeterObservation, MeterUsage, UsageBucket,
    UsageQuery, UsageStatus, format_quantity_millis, meter_definition,
};

use crate::StoreError;

/// Generates the cloud-profile row mapper for one SQLx row type.
macro_rules! cloud_profile_row {
    ($row:ty) => {
        fn cloud_profile_record(row: &$row) -> Result<CloudProfileRecord, StoreError> {
            Ok(CloudProfileRecord {
                profile_id: row.try_get("profile_id").map_err(StoreError::Database)?,
                generation: row
                    .try_get::<i64, _>("generation")
                    .map_err(StoreError::Database)?
                    .try_into()
                    .map_err(|_| StoreError::Corrupt("invalid cloud profile generation".into()))?,
                payload: row.try_get("payload").map_err(StoreError::Database)?,
                updated_at: row.try_get("updated_at").map_err(StoreError::Database)?,
            })
        }
    };
}
pub(crate) use cloud_profile_row;

/// Generates the building-block row mapper for one SQLx row type.
macro_rules! building_block_row {
    ($row:ty) => {
        fn record(row: &$row) -> Result<BuildingBlockRecord, StoreError> {
            Ok(BuildingBlockRecord {
                id: row.try_get("block_id").map_err(StoreError::Database)?,
                generation: row
                    .try_get::<i64, _>("generation")
                    .map_err(StoreError::Database)?
                    .try_into()
                    .map_err(|_| StoreError::Corrupt("invalid building block generation".into()))?,
                state: row.try_get("state").map_err(StoreError::Database)?,
                execution_identity: row
                    .try_get("execution_identity")
                    .map_err(StoreError::Database)?,
                resource_provider_ids: row
                    .try_get("resource_provider_ids")
                    .map_err(StoreError::Database)?,
                failure_domain_id: row
                    .try_get("failure_domain_id")
                    .map_err(StoreError::Database)?,
                cloud_profile_id: row
                    .try_get("cloud_profile_id")
                    .map_err(StoreError::Database)?,
                drain_blockers: row
                    .try_get("drain_blockers")
                    .map_err(StoreError::Database)?,
                updated_at: row.try_get("updated_at").map_err(StoreError::Database)?,
            })
        }
    };
}
pub(crate) use building_block_row;

/// Generates the audit-event row mapper for one SQLx row type.
macro_rules! audit_event_row {
    ($row:ty) => {
        pub(crate) fn row(r: &$row) -> Result<AuditEventRecord, StoreError> {
            Ok(AuditEventRecord {
                event_id: r.try_get("event_id").map_err(StoreError::Database)?,
                timestamp: r.try_get("timestamp").map_err(StoreError::Database)?,
                request_id: r.try_get("request_id").map_err(StoreError::Database)?,
                audit_id: r.try_get("audit_id").map_err(StoreError::Database)?,
                principal_id: r.try_get("principal_id").map_err(StoreError::Database)?,
                principal_kind: r.try_get("principal_kind").map_err(StoreError::Database)?,
                effective_scope: r.try_get("effective_scope").map_err(StoreError::Database)?,
                effective_scope_kind: r
                    .try_get("effective_scope_kind")
                    .map_err(StoreError::Database)?,
                service: r.try_get("service").map_err(StoreError::Database)?,
                action: r.try_get("action").map_err(StoreError::Database)?,
                resource_type: r.try_get("resource_type").map_err(StoreError::Database)?,
                resource_id: r.try_get("resource_id").map_err(StoreError::Database)?,
                owner_scope: r.try_get("owner_scope").map_err(StoreError::Database)?,
                owner_scope_kind: r
                    .try_get("owner_scope_kind")
                    .map_err(StoreError::Database)?,
                operation_id: r.try_get("operation_id").map_err(StoreError::Database)?,
                outcome: r.try_get("outcome").map_err(StoreError::Database)?,
                reason_category: r.try_get("reason_category").map_err(StoreError::Database)?,
            })
        }
    };
}
pub(crate) use audit_event_row;

/// Generates the bootstrap row mappers for one SQLx row type.
macro_rules! bootstrap_rows {
    ($row:ty) => {
        fn state(row: $row) -> Result<BootstrapStateRecord, StoreError> {
            Ok(BootstrapStateRecord {
                state_id: row.try_get("state_id").map_err(StoreError::Database)?,
                generation: row
                    .try_get::<i64, _>("generation")
                    .map_err(StoreError::Database)?
                    .try_into()
                    .map_err(|_| StoreError::Corrupt("bootstrap generation overflow".into()))?,
                phase: row.try_get("phase").map_err(StoreError::Database)?,
                cloud_identity_id: row
                    .try_get("cloud_identity_id")
                    .map_err(StoreError::Database)?,
                cloud_profile_id: row
                    .try_get("cloud_profile_id")
                    .map_err(StoreError::Database)?,
                enrolled_agents: row
                    .try_get("enrolled_agents")
                    .map_err(StoreError::Database)?,
                enrolled_agent_epochs: row
                    .try_get("enrolled_agent_epochs")
                    .map_err(StoreError::Database)?,
                revoked_agents: row
                    .try_get("revoked_agents")
                    .map_err(StoreError::Database)?,
                updated_at: row.try_get("updated_at").map_err(StoreError::Database)?,
            })
        }

        fn grant(row: $row) -> Result<EnrollmentGrantRecord, StoreError> {
            Ok(EnrollmentGrantRecord {
                grant_id: row.try_get("grant_id").map_err(StoreError::Database)?,
                agent_id: row.try_get("agent_id").map_err(StoreError::Database)?,
                agent_epoch: row.try_get("agent_epoch").map_err(StoreError::Database)?,
                token_digest: row.try_get("token_digest").map_err(StoreError::Database)?,
                issued_at_unix_ms: row
                    .try_get::<i64, _>("issued_at_unix_ms")
                    .map_err(StoreError::Database)?
                    .try_into()
                    .map_err(|_| StoreError::Corrupt("grant timestamp overflow".into()))?,
                expires_at_unix_ms: row
                    .try_get::<i64, _>("expires_at_unix_ms")
                    .map_err(StoreError::Database)?
                    .try_into()
                    .map_err(|_| StoreError::Corrupt("grant timestamp overflow".into()))?,
                used_at_unix_ms: row
                    .try_get::<Option<i64>, _>("used_at_unix_ms")
                    .map_err(StoreError::Database)?
                    .map(|v| {
                        v.try_into()
                            .map_err(|_| StoreError::Corrupt("grant timestamp overflow".into()))
                    })
                    .transpose()?,
            })
        }

        fn enrollment_result(row: $row) -> Result<EnrollmentResultRecord, StoreError> {
            let timestamp = |name| -> Result<u64, StoreError> {
                row.try_get::<i64, _>(name)
                    .map_err(StoreError::Database)?
                    .try_into()
                    .map_err(|_| StoreError::Corrupt("enrollment result timestamp overflow".into()))
            };
            Ok(EnrollmentResultRecord {
                grant_id: row.try_get("grant_id").map_err(StoreError::Database)?,
                agent_id: row.try_get("agent_id").map_err(StoreError::Database)?,
                agent_epoch: row.try_get("agent_epoch").map_err(StoreError::Database)?,
                token_digest: row.try_get("token_digest").map_err(StoreError::Database)?,
                csr_sha256: row.try_get("csr_sha256").map_err(StoreError::Database)?,
                certificate_fingerprint_sha256: row
                    .try_get("certificate_fingerprint_sha256")
                    .map_err(StoreError::Database)?,
                client_certificate_chain_pem: row
                    .try_get("client_certificate_chain_pem")
                    .map_err(StoreError::Database)?,
                ca_certificate_pem: row
                    .try_get("ca_certificate_pem")
                    .map_err(StoreError::Database)?,
                ca_fingerprint_sha256: row
                    .try_get("ca_fingerprint_sha256")
                    .map_err(StoreError::Database)?,
                certificate_expires_at_unix_ms: timestamp("certificate_expires_at_unix_ms")?,
                rotation_deadline_unix_ms: timestamp("rotation_deadline_unix_ms")?,
                issued_at_unix_ms: timestamp("issued_at_unix_ms")?,
                registered_at_unix_ms: row
                    .try_get::<Option<i64>, _>("registered_at_unix_ms")
                    .map_err(StoreError::Database)?
                    .map(|v| {
                        v.try_into().map_err(|_| {
                            StoreError::Corrupt("enrollment result timestamp overflow".into())
                        })
                    })
                    .transpose()?,
            })
        }
    };
}
pub(crate) use bootstrap_rows;

/// Shared column list for remote-enrollment grants.
pub(crate) const REMOTE_GRANT_COLUMNS: &str = "grant_id,installation_id,site_id,credential_id,agent_id,agent_epoch,csr_sha256,state,certificate_fingerprint_sha256,certificate_chain_pem,certificate_ca_pem,certificate_expires_at_unix_ms,attempt_id,issuer_error,provider_operation_id,provider_id,provider_result,rejection_reason,created_at_unix_ms,expires_at_unix_ms,updated_at_unix_ms,consumed_at_unix_ms";

/// Generates the remote-enrollment row helpers for one SQLx row type.
macro_rules! remote_enrollment_rows {
    ($row:ty) => {
        fn credential(row: $row) -> Result<RemoteEnrollmentCredentialRecord, StoreError> {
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
                created_at_unix_ms: u64::try_from(created_at_unix_ms).map_err(|_| {
                    StoreError::Corrupt("remote credential timestamp overflow".into())
                })?,
                expires_at_unix_ms: u64::try_from(expires_at_unix_ms).map_err(|_| {
                    StoreError::Corrupt("remote credential timestamp overflow".into())
                })?,
                updated_at_unix_ms: u64::try_from(updated_at_unix_ms).map_err(|_| {
                    StoreError::Corrupt("remote credential timestamp overflow".into())
                })?,
            })
        }

        fn timestamp(row: &$row, name: &str) -> Result<u64, StoreError> {
            let value: i64 = row.try_get(name).map_err(StoreError::Database)?;
            u64::try_from(value)
                .map_err(|_| StoreError::Corrupt("remote grant timestamp overflow".into()))
        }

        fn optional_timestamp(row: &$row, name: &str) -> Result<Option<u64>, StoreError> {
            let value: Option<i64> = row.try_get(name).map_err(StoreError::Database)?;
            value
                .map(|v| {
                    u64::try_from(v)
                        .map_err(|_| StoreError::Corrupt("remote grant timestamp overflow".into()))
                })
                .transpose()
        }

        fn grant(row: $row) -> Result<RemoteEnrollmentGrantRecord, StoreError> {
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
                certificate_expires_at_unix_ms: optional_timestamp(
                    &row,
                    "certificate_expires_at_unix_ms",
                )?,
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

        fn replacement(row: $row) -> Result<RemoteHostReplacementRecord, StoreError> {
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
    };
}
pub(crate) use remote_enrollment_rows;

/// Generates the topology binding row mapper for one SQLx row type.
macro_rules! topology_binding_row {
    ($row:ty) => {
        fn parse_binding_row(row: &$row) -> Result<TopologyBinding, KernelError> {
            let raw_kind: String = row.try_get("target_kind").map_err(store_err)?;
            Ok(TopologyBinding {
                failure_domain: row.try_get("failure_domain_id").map_err(store_err)?,
                target: o3k_kernel::BindingTarget {
                    kind: parse_kind(&raw_kind)?,
                    id: row.try_get("target_id").map_err(store_err)?,
                },
            })
        }
    };
}
pub(crate) use topology_binding_row;

/// Maps one stored metering observation to its deterministic interval id.
pub(crate) fn metering_interval_id(observation: &MeterObservation) -> String {
    uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_URL,
        format!(
            "o3k:metering:interval:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            observation.meter_key.len(),
            observation.meter_key,
            observation.scope.kind().as_str().len(),
            observation.scope.kind().as_str(),
            observation.scope.id().as_str().len(),
            observation.scope.id().as_str(),
            observation.resource_id.len(),
            observation.resource_id,
            observation.observed_at_ms
        )
        .as_bytes(),
    )
    .to_string()
}

/// Pre-scope-kind deterministic interval identity kept for pre-migration rows.
pub(crate) fn metering_legacy_project_interval_id(
    observation: &MeterObservation,
) -> Option<String> {
    if observation.scope.kind() != o3k_kernel::ScopeKind::Project {
        return None;
    }
    Some(
        uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_URL,
            format!(
                "o3k:metering:interval:{}:{}:{}:{}:{}:{}:{}",
                observation.meter_key.len(),
                observation.meter_key,
                observation.scope.id().as_str().len(),
                observation.scope.id().as_str(),
                observation.resource_id.len(),
                observation.resource_id,
                observation.observed_at_ms
            )
            .as_bytes(),
        )
        .to_string(),
    )
}

/// Completeness of the requested period relative to O3K metering authority.
pub(crate) fn metering_usage_status(
    authority_started_at_ms: Option<i64>,
    start_ms: i64,
    end_ms: i64,
    evaluated_at_ms: i64,
) -> UsageStatus {
    match authority_started_at_ms {
        None => UsageStatus::Unavailable,
        Some(authority) => {
            if end_ms <= authority {
                UsageStatus::Unavailable
            } else if start_ms < authority || end_ms > evaluated_at_ms {
                UsageStatus::Partial
            } else {
                UsageStatus::Complete
            }
        }
    }
}

/// Assembles one meter's bounded response from a bounded accumulator.
pub(crate) fn metering_meter_usage(
    meter_key: String,
    query: &UsageQuery,
    status: UsageStatus,
    accumulator: UsageAccumulator,
) -> Result<MeterUsage, KernelError> {
    let unit = meter_definition(&meter_key)
        .map(|definition| definition.unit)
        .ok_or_else(|| KernelError::MeteringCorrupt("meter definition disappeared".into()))?;
    if status == UsageStatus::Unavailable {
        return Ok(MeterUsage {
            meter_key,
            unit,
            granularity: query.granularity,
            status,
            buckets: Vec::new(),
            total: format_quantity_millis(0),
        });
    }
    let mut total: i128 = 0;
    let mut buckets = Vec::new();
    for (bucket_start_ms, value) in accumulator.into_buckets() {
        if bucket_start_ms < query.start_ms || bucket_start_ms >= query.end_ms {
            continue;
        }
        total = total
            .checked_add(value)
            .ok_or_else(|| KernelError::MeteringCorrupt("metering usage overflow".into()))?;
        buckets.push(UsageBucket {
            bucket_start_ms,
            bucket_width_ms: query.granularity.width_ms(),
            quantity: format_quantity_millis(value),
        });
    }
    Ok(MeterUsage {
        meter_key,
        unit,
        granularity: query.granularity,
        status,
        buckets,
        total: format_quantity_millis(total),
    })
}

/// Maps any store/driver failure to a secret-free metering-unavailable error.
pub(crate) fn metering_store_err(error: impl std::fmt::Display) -> KernelError {
    KernelError::MeteringUnavailable(error.to_string())
}

/// Maps any store/driver failure to a secret-free topology-unavailable error.
pub(crate) fn topology_store_err(error: impl std::fmt::Display) -> KernelError {
    KernelError::TopologyUnavailable(error.to_string())
}

/// Builds the conflict error used for durable-topology invariant violations.
pub(crate) fn topology_conflict(reason: impl Into<String>) -> KernelError {
    KernelError::TopologyCorrupt(reason.into())
}

/// Stable kebab-case class name; identical to the serde wire representation.
pub(crate) fn topology_class_wire(class: FailureDomainClass) -> &'static str {
    class.as_str()
}

/// Stable kebab-case target-kind name; identical to the serde wire representation.
pub(crate) fn topology_kind_wire(kind: BindingTargetKind) -> &'static str {
    kind.as_str()
}

/// Parses a stored class value back through serde, failing closed as corruption.
pub(crate) fn topology_parse_class(raw: &str) -> Result<FailureDomainClass, KernelError> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned()))
        .map_err(|_| topology_conflict(format!("unknown failure-domain class '{raw}'")))
}

/// Parses a stored target-kind value back through serde, failing closed as corruption.
pub(crate) fn topology_parse_kind(raw: &str) -> Result<BindingTargetKind, KernelError> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned()))
        .map_err(|_| topology_conflict(format!("unknown binding target kind '{raw}'")))
}

/// Maps a required topology audit-write failure to a topology-fatal error.
pub(crate) fn topology_audit_error(error: StoreError) -> KernelError {
    match error {
        StoreError::AuditEventConflict => KernelError::AuditConflict,
        StoreError::Database(error) => KernelError::TopologyUnavailable(error.to_string()),
        other => KernelError::TopologyCorrupt(other.to_string()),
    }
}

pub(crate) fn topology_now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub(crate) fn topology_generation_i64(generation: u64) -> Result<i64, KernelError> {
    i64::try_from(generation)
        .map_err(|_| topology_conflict("failure domain generation exceeds the storable range"))
}

pub(crate) fn topology_metadata_json(
    metadata: &BTreeMap<String, String>,
) -> Result<String, KernelError> {
    serde_json::to_string(metadata).map_err(|error| {
        topology_conflict(format!(
            "failure domain metadata is not serializable: {error}"
        ))
    })
}

/// Validates a new durable network-intent record.
pub(crate) fn validate_network_intent(
    intent: &crate::NetworkIntentRecord,
) -> Result<(), StoreError> {
    if intent.project_id.is_empty() {
        return Err(StoreError::Corrupt(
            "network intent has empty project".to_owned(),
        ));
    }
    validate_network_intent_update(&intent.project_id, &intent.payload, &intent.status)?;
    if intent.generation == 0 {
        return Err(StoreError::Corrupt(
            "network intent generation must be positive".to_owned(),
        ));
    }
    Ok(())
}

/// Validates the mutable network-intent fields.
pub(crate) fn validate_network_intent_update(
    project_id: &str,
    payload: &str,
    status: &str,
) -> Result<(), StoreError> {
    if project_id.is_empty() || payload.is_empty() {
        return Err(StoreError::Corrupt(
            "network intent has empty required field".to_owned(),
        ));
    }
    if !matches!(status, "requested" | "active" | "deleting" | "error") {
        return Err(StoreError::Corrupt(
            "network intent has invalid lifecycle status".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a network-intent lifecycle transition.
pub(crate) fn validate_network_intent_transition(
    current: &str,
    next: &str,
) -> Result<(), StoreError> {
    let valid = current == next
        || matches!(
            (current, next),
            ("requested", "active" | "deleting" | "error")
                | ("active", "deleting" | "error")
                | ("deleting", "error")
        );
    if valid {
        Ok(())
    } else {
        Err(StoreError::Corrupt(
            "network intent lifecycle transition is invalid".to_owned(),
        ))
    }
}

/// Parses and validates a canonical `/prefix` IPv4 allocation prefix.
pub(crate) fn network_parse_ipv4_prefix(value: &str) -> Result<(u32, u8), StoreError> {
    let (address, length) = value
        .split_once('/')
        .ok_or_else(|| StoreError::Corrupt("network prefix is missing length".to_owned()))?;
    let address = address
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| StoreError::Corrupt("network prefix has invalid address".to_owned()))?;
    let prefix_len = length
        .parse::<u8>()
        .map_err(|_| StoreError::Corrupt("network prefix has invalid length".to_owned()))?;
    if !(1..=30).contains(&prefix_len) {
        return Err(StoreError::Corrupt(
            "network allocation prefix must leave usable addresses".to_owned(),
        ));
    }
    let mask = u32::MAX << (32 - prefix_len);
    let network = u32::from(address) & mask;
    if network != u32::from(address) {
        return Err(StoreError::Corrupt(
            "network prefix is not canonical".to_owned(),
        ));
    }
    Ok((network, prefix_len))
}

/// First and last usable host addresses of an allocation prefix.
pub(crate) fn network_allocation_bounds(network: u32, prefix_len: u8) -> (u32, u32) {
    let size = 1u32 << (32 - prefix_len);
    (network + 1, network + size - 2)
}
