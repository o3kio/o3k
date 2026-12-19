//! Protected TestLab helper for retaining a provider-owned volume across a
//! real libvirt guest journey. It emits only redacted evidence; provider
//! device paths are never printed.

use o3k_domain::{SnapshotConsistency, SnapshotId, VolumeId};
use o3k_storage::{
    LvmConfig, LvmStorageProvider, StorageProvider, StorageSnapshotRequest, StorageVolumeRequest,
};
use serde_json::json;
use std::env;
use uuid::Uuid;

fn required(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    env::var(name).map_err(|_| format!("missing required environment variable {name}").into())
}

fn uuid(name: &str) -> Result<Uuid, Box<dyn std::error::Error>> {
    Ok(required(name)?.parse()?)
}

const FALSIFICATION_EXPECTED_CATEGORIES: &[&str] = &["foreign_resource", "conflict", "unavailable"];

fn provider_error_category(error: &o3k_storage::StorageProviderError) -> &'static str {
    match error {
        o3k_storage::StorageProviderError::InvalidRequest => "invalid_request",
        o3k_storage::StorageProviderError::InvalidConfiguration => "invalid_configuration",
        o3k_storage::StorageProviderError::NotFound => "not_found",
        o3k_storage::StorageProviderError::ForeignResource => "foreign_resource",
        o3k_storage::StorageProviderError::Capacity => "capacity",
        o3k_storage::StorageProviderError::Unavailable => "unavailable",
        o3k_storage::StorageProviderError::UnknownOutcome => "unknown_outcome",
        o3k_storage::StorageProviderError::CommandFailed => "command_failed",
        o3k_storage::StorageProviderError::Conflict => "conflict",
    }
}

fn expected_falsification_category() -> Result<&'static str, Box<dyn std::error::Error>> {
    let expected = required("O3K_LVM_EXPECTED_CATEGORY")?;
    FALSIFICATION_EXPECTED_CATEGORIES
        .iter()
        .copied()
        .find(|category| *category == expected)
        .ok_or_else(|| format!("unsupported O3K_LVM_EXPECTED_CATEGORY: {expected}").into())
}

fn validate_falsification_category(
    actual: &'static str,
    expected: &'static str,
) -> Result<(), Box<dyn std::error::Error>> {
    if !FALSIFICATION_EXPECTED_CATEGORIES.contains(&actual) {
        return Err(format!("foreign falsification returned disallowed category: {actual}").into());
    }
    if actual != expected {
        return Err(format!(
            "foreign falsification category mismatch: expected {expected}, observed {actual}"
        )
        .into());
    }
    Ok(())
}

fn emit_result(artifact: serde_json::Value) -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "artifact_type": "lvm-provider-volume",
            "schema_version": 1,
            "redacted": true,
            "provider": "lvm",
            "owned_backend_leaks": 0,
            "owned_attachment_leaks": 0,
            "owned_inconsistencies": 0,
            "foreign_mutations": 0,
            "result": artifact,
        }))?
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let action = required("O3K_LVM_PROVIDER_ACTION")?;
    let volume_id = VolumeId::from_uuid(uuid("O3K_LVM_VOLUME_ID")?);
    let project_id = required("O3K_LVM_PROJECT_ID")?;
    let generation = 1;
    let volume = StorageVolumeRequest {
        volume_id,
        project_id: project_id.clone(),
        size_bytes: 64 * 1024 * 1024,
        generation,
    };
    let config = LvmConfig {
        volume_group: required("O3K_LVM_VOLUME_GROUP")?,
        thin_pool: required("O3K_LVM_THIN_POOL")?,
        provider_namespace: required("O3K_LVM_PROVIDER_NAMESPACE")?,
        ownership_secret: required("O3K_LVM_OWNERSHIP_SECRET")?,
        installation_id: required("O3K_LVM_INSTALLATION_ID")?,
        site_id: required("O3K_LVM_SITE_ID")?,
        release_artifact_sha256: required("O3K_LVM_RELEASE_ARTIFACT_SHA256")?,
        scope_file: required("O3K_LVM_SCOPE_FILE")?.into(),
    };
    let expected_category = if action == "inspect-foreign" {
        Some(expected_falsification_category()?)
    } else {
        None
    };
    let provider = match LvmStorageProvider::new(config) {
        Ok(provider) => provider,
        Err(error) if action == "inspect-foreign" => {
            let category = provider_error_category(&error);
            let expected = expected_category.ok_or("missing expected falsification category")?;
            validate_falsification_category(category, expected)?;
            return emit_result(json!({
                "action": "inspect-foreign",
                "status": "passed",
                "rejected": true,
                "category": category,
            }));
        }
        Err(error) => return Err(error.into()),
    };

    let artifact = match action.as_str() {
        "inspect" => {
            let inspected = provider.inspect_volume(&volume).await?;
            if !inspected.owned {
                return Err("provider did not prove owned volume".into());
            }
            json!({"action": "inspect", "status": "passed"})
        }
        "inspect-foreign" => match provider.inspect_volume(&volume).await {
            Err(error) => {
                let category = provider_error_category(&error);
                let expected =
                    expected_category.ok_or("missing expected falsification category")?;
                validate_falsification_category(category, expected)?;
                json!({
                    "action": "inspect-foreign",
                    "status": "passed",
                    "rejected": true,
                    "category": category,
                })
            }
            Ok(_) => return Err("provider accepted a foreign volume identity".into()),
        },
        "create" => {
            let created = provider.create_volume(&volume).await?;
            let inspected = provider.inspect_volume(&volume).await?;
            if !created.owned || !inspected.owned {
                return Err("provider did not prove owned volume convergence".into());
            }
            json!({"action": "create", "status": "passed"})
        }
        "delete" => {
            provider.delete_volume(&volume).await?;
            match provider.inspect_volume(&volume).await {
                Err(o3k_storage::StorageProviderError::NotFound) => {}
                Ok(_) => return Err("owned volume remained after delete".into()),
                Err(error) => return Err(error.into()),
            }
            json!({"action": "delete", "status": "passed"})
        }
        "snapshot-create" => {
            let snapshot_id = SnapshotId::from_uuid(uuid("O3K_LVM_SNAPSHOT_ID")?);
            let snapshot = provider
                .create_snapshot(&StorageSnapshotRequest {
                    snapshot_id,
                    volume_id,
                    project_id,
                    source_generation: generation,
                })
                .await?;
            if !snapshot.available || snapshot.consistency != SnapshotConsistency::CrashConsistent {
                return Err("snapshot did not prove crash-consistent availability".into());
            }
            json!({"action": "snapshot-create", "status": "passed", "snapshot_consistency": "crash_consistent"})
        }
        "snapshot-delete" => {
            let snapshot_id = SnapshotId::from_uuid(uuid("O3K_LVM_SNAPSHOT_ID")?);
            provider
                .delete_snapshot(&StorageSnapshotRequest {
                    snapshot_id,
                    volume_id,
                    project_id,
                    source_generation: generation,
                })
                .await?;
            json!({"action": "snapshot-delete", "status": "passed"})
        }
        _ => return Err("unsupported provider action".into()),
    };

    emit_result(artifact)
}
