//! Unified Conformance Test Suite for O3K Repositories.
//!
//! Every test in this suite is fully backend-agnostic and executes identical
//! assertions against both `SqliteStore` and `PostgresStore`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::Arc;
use uuid::Uuid;

/// Acquires a session-level advisory lock on the shared PostgreSQL test
/// database, held by the provided connection for as long as the caller keeps
/// it open. Lives in the persistence crate (the approved SQL boundary) so the
/// o3kd endpoint-lifecycle harness and the o3k-store PostgreSQL test suites
/// serialize against each other across separate `cargo test` processes without
/// embedding raw SQL outside this boundary. Test-harness-only; no-op for any
/// non-PostgreSQL caller.
pub async fn acquire_shared_postgres_test_database_lock(
    connection: &mut sqlx::postgres::PgConnection,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_lock(hashtextextended('o3k-shared-test-database', 0))")
        .execute(connection)
        .await
        .map(|_| ())
}

/// Validate a database before any destructive PostgreSQL test operation.
///
/// The environment-policy guard is compiled only for tests and evidence builds
/// that explicitly enable `fault-injection`. Release/default builds fail
/// closed and contain neither the guard env name nor destructive behavior.
#[cfg(any(test, feature = "fault-injection"))]
pub fn assert_destructive_postgres_test_database(database_url: &str) -> Result<(), String> {
    let options: sqlx::postgres::PgConnectOptions = database_url
        .parse()
        .map_err(|error| format!("invalid PostgreSQL test URL: {error}"))?;
    let purpose = std::env::var("O3K_TEST_DATABASE_PURPOSE").map_err(|_| {
        "O3K_TEST_DATABASE_PURPOSE must identify the destructive test database".to_owned()
    })?;
    assert_destructive_postgres_test_database_name(options.get_database().unwrap_or(""), &purpose)
}

#[cfg(not(any(test, feature = "fault-injection")))]
pub fn assert_destructive_postgres_test_database(_database_url: &str) -> Result<(), String> {
    Err(
        "destructive PostgreSQL test helpers are disabled in this build; enable the \
         fault-injection feature for test or evidence builds"
            .to_owned(),
    )
}

pub fn assert_destructive_postgres_test_database_name(
    database: &str,
    purpose: &str,
) -> Result<(), String> {
    let expected_prefix = match purpose {
        "workspace" => "o3k_workspace_test_",
        "endpoint" => "o3k_endpoint_test_",
        "p13" => "o3k_p13_test_",
        _ => {
            return Err(format!(
                "unsupported destructive PostgreSQL test purpose {purpose:?}"
            ));
        }
    };
    if !database.starts_with(expected_prefix) || database.len() == expected_prefix.len() {
        return Err(format!(
            "refusing destructive PostgreSQL {purpose} reset for database {database:?}"
        ));
    }
    Ok(())
}

use crate::{
    AgentCommandRecord, AgentCommandState, ArtifactTransferRecord, ArtifactTransferState,
    ArtifactTransferUpdate, CanonicalAddressPoolRecord, CanonicalAddressRealmRecord,
    CanonicalNetworkRecord, CanonicalOperationLifecycleUpdate, CanonicalOperationRecord,
    ComputeRepository, ControllerEpoch, ControllerId, ControllerSession, ControllerState,
    CoordinationRepository, DurableStore, FabricHostTransportIdentityRecord, GovernanceRepository,
    IdempotencyReservationRequest, IdentityRepository, ImageMetadataRecord, ImageOverlayIdentity,
    ImageOverlayOwnershipRecord, ImageOverlayState, ImageOverlayUpdate, ImagePublicationRecord,
    ImageRepository, KeypairRecord, KeypairRepository, KeystoneDomainRecord,
    KeystoneEndpointRecord, KeystoneProjectRecord, KeystoneRegionRecord,
    KeystoneRoleAssignmentRecord, KeystoneRoleRecord, KeystoneServiceRecord, KeystoneUserRecord,
    LeaseAcquireOutcome, LifecycleTerminalization, NetworkIntentRecord, NetworkPlanWorkRecord,
    NetworkPlanWorkState, NetworkRecord, NetworkRepository, ObservationUpdate, OperationRecord,
    OperationState, PlacementAllocationRecord, PlacementIntentRecord, PlacementInventoryRecord,
    PlacementRepository, PlacementResourceRecord, PortRecord, ProviderReference, ResourceRecord,
    StorageRepository, StoreError, SubnetRecord, VolumeAttachmentRecord,
    VolumeAttachmentRepository, VolumeRecord, quota::QuotaRepository,
};
use o3k_kernel::{
    LimitKey, LimitValue, OwnershipScope, ReservationState, ResourceAmount, ScopeId, ScopeKind,
};

pub trait StoreUnderTest:
    DurableStore
    + IdentityRepository
    + GovernanceRepository
    + KeypairRepository
    + VolumeAttachmentRepository
    + StorageRepository
    + ImageRepository
    + NetworkRepository
    + PlacementRepository
    + QuotaRepository
    + ComputeRepository
    + CoordinationRepository
    + Send
    + Sync
    + 'static
{
}

impl<T> StoreUnderTest for T where
    T: DurableStore
        + IdentityRepository
        + GovernanceRepository
        + KeypairRepository
        + VolumeAttachmentRepository
        + StorageRepository
        + ImageRepository
        + NetworkRepository
        + PlacementRepository
        + QuotaRepository
        + ComputeRepository
        + CoordinationRepository
        + Send
        + Sync
        + 'static
{
}

pub async fn run_all_conformance_tests<S: StoreUnderTest>(store: Arc<S>) {
    test_durable_store_resources(store.clone()).await;
    test_network_plan_work_durability(store.clone()).await;
    test_network_plan_work_realm_fencing(store.clone()).await;
    test_list_resources_by_kind_includes_deleted_tombstones(store.clone()).await;
    test_durable_store_operations(store.clone()).await;
    test_durable_store_lifecycle_terminalization(store.clone()).await;
    test_network_repository_realm_cleanup_finalization(store.clone()).await;
    test_durable_store_provider_references(store.clone()).await;
    test_durable_store_agent_commands(store.clone()).await;
    test_durable_store_artifact_transfers(store.clone()).await;
    test_durable_store_image_overlays(store.clone()).await;
    test_identity_repository(store.clone()).await;
    crate::run_identity_repository_conformance(store.as_ref())
        .await
        .expect("identity repository conformance");
    test_keypair_repository(store.clone()).await;
    test_volume_attachment_repository(store.clone()).await;
    test_image_repository(store.clone()).await;
    test_network_repository(store.clone()).await;
    test_placement_repository(store.clone()).await;
    test_quota_repository(store.clone()).await;
    test_coordination_repository(store.clone()).await;
    test_concurrent_finite_quota_limit_1(store.clone()).await;
    test_concurrent_placement_allocation_fencing(store.clone()).await;
    test_duplicate_port_ip_mac_conflict(store.clone()).await;
    test_operation_state_monotonicity(store.clone()).await;
}

pub async fn test_network_plan_work_durability<S: StoreUnderTest>(store: Arc<S>) {
    let command_id = Uuid::now_v7().to_string();
    let work = NetworkPlanWorkRecord {
        command_id: command_id.clone(),
        operation_id: Uuid::now_v7(),
        idempotency_key: format!("network-plan:{command_id}"),
        target_host_id: "host-a".to_owned(),
        target_agent_id: "agent-a".to_owned(),
        target_agent_epoch: "epoch-a".to_owned(),
        controller_id: "controller-a".to_owned(),
        controller_epoch: "epoch-a".to_owned(),
        fencing_token: 4,
        deadline_unix_ms: 1,
        fingerprint_sha256: "test-fingerprint".to_owned(),
        snapshot: b"historical-command".to_vec(),
        state: NetworkPlanWorkState::Pending,
        revision: 0,
        outcome: None,
    };
    assert_eq!(store.insert_network_plan_work(&work).await.unwrap(), work);
    assert_eq!(store.insert_network_plan_work(&work).await.unwrap(), work);
    let running = store
        .update_network_plan_work(&command_id, 0, NetworkPlanWorkState::Running, None)
        .await
        .unwrap();
    let unresolved = store.list_unresolved_network_plan_work().await.unwrap();
    assert!(unresolved.iter().any(|item| item == &running));
    let unknown = store
        .update_network_plan_work(
            &command_id,
            running.revision,
            NetworkPlanWorkState::UnknownOutcome,
            Some(b"observation_required"),
        )
        .await
        .unwrap();
    assert_eq!(
        store.get_network_plan_work(&command_id).await.unwrap(),
        unknown
    );
    let terminal = store
        .update_network_plan_work(
            &command_id,
            unknown.revision,
            NetworkPlanWorkState::Succeeded,
            Some(b"observed_succeeded"),
        )
        .await
        .unwrap();
    assert!(terminal.state.terminal());
    assert!(
        store
            .list_unresolved_network_plan_work()
            .await
            .unwrap()
            .iter()
            .all(|item| item.command_id != command_id)
    );
}

pub async fn test_network_plan_work_realm_fencing<S: StoreUnderTest>(store: Arc<S>) {
    use std::time::Duration;
    let realm_key = format!("fabric-realm:{}", Uuid::now_v7());
    let owner = ControllerId::new(format!("controller-{}", Uuid::now_v7()));
    let epoch = ControllerEpoch::new("epoch-a");
    let lease = match store
        .acquire_work_lease(
            &realm_key,
            "fabric_reconciliation",
            &owner,
            &epoch,
            Duration::from_secs(30),
        )
        .await
        .unwrap()
    {
        LeaseAcquireOutcome::Acquired { lease } => lease,
        LeaseAcquireOutcome::Busy { .. } => panic!("fresh realm lease must be acquirable"),
    };
    let work = |command_id: String, idempotency_key: String| NetworkPlanWorkRecord {
        command_id,
        operation_id: Uuid::now_v7(),
        idempotency_key,
        target_host_id: "host-a".into(),
        target_agent_id: "agent-a".into(),
        target_agent_epoch: "agent-epoch-a".into(),
        controller_id: owner.0.clone(),
        controller_epoch: epoch.0.clone(),
        fencing_token: 4,
        deadline_unix_ms: 100,
        fingerprint_sha256: "e".repeat(64),
        snapshot: b"opaque-command".to_vec(),
        state: NetworkPlanWorkState::Pending,
        revision: 0,
        outcome: None,
    };
    let old = work(
        Uuid::now_v7().to_string(),
        format!("old:{}", Uuid::now_v7()),
    );
    let successor = work(
        Uuid::now_v7().to_string(),
        format!("next:{}", Uuid::now_v7()),
    );
    store.insert_network_plan_work(&old).await.unwrap();

    let mut controller_takeover_replay = old.clone();
    controller_takeover_replay.controller_id = "controller-successor".into();
    controller_takeover_replay.controller_epoch = "epoch-successor".into();
    controller_takeover_replay.fencing_token = lease.fencing_token;
    controller_takeover_replay.deadline_unix_ms += 60_000;
    controller_takeover_replay.snapshot = b"fresh execution envelope".to_vec();
    let replayed = store
        .insert_network_plan_work_under_lease(
            &realm_key,
            &owner.0,
            &epoch.0,
            lease.fencing_token,
            &controller_takeover_replay,
        )
        .await
        .unwrap();
    assert_eq!(
        replayed, old,
        "equivalent desired work reuses its durable row across controller takeover"
    );

    assert!(matches!(
        store
            .update_network_plan_work_under_lease(
                &realm_key,
                &owner.0,
                &epoch.0,
                lease.fencing_token + 1,
                &old.command_id,
                0,
                NetworkPlanWorkState::Failed,
                Some(b"stale"),
            )
            .await,
        Err(StoreError::Fenced)
    ));

    // A conflicting successor identity must roll back the whole transaction:
    // the historical row remains unresolved and no partial supersession is
    // visible after the failed insert.
    store.insert_network_plan_work(&successor).await.unwrap();
    let conflicting = work(
        successor.command_id.clone(),
        format!("conflict:{}", Uuid::now_v7()),
    );
    assert!(
        store
            .supersede_network_plan_work_under_lease(
                &realm_key,
                &owner.0,
                &epoch.0,
                lease.fencing_token,
                &old.command_id,
                0,
                &conflicting,
            )
            .await
            .is_err()
    );
    assert_eq!(
        store
            .get_network_plan_work(&old.command_id)
            .await
            .unwrap()
            .state,
        NetworkPlanWorkState::Pending
    );

    let successor = work(
        Uuid::now_v7().to_string(),
        format!("next:{}", Uuid::now_v7()),
    );
    let (historical, current) = store
        .supersede_network_plan_work_under_lease(
            &realm_key,
            &owner.0,
            &epoch.0,
            lease.fencing_token,
            &old.command_id,
            0,
            &successor,
        )
        .await
        .unwrap();
    assert_eq!(historical.state, NetworkPlanWorkState::Failed);
    assert_eq!(current.state, NetworkPlanWorkState::Pending);
    let outcome: serde_json::Value =
        serde_json::from_slice(historical.outcome.as_deref().unwrap()).unwrap();
    assert_eq!(outcome["classification"], "superseded_not_admitted");
    assert_eq!(outcome["successor_command_id"], successor.command_id);
    let running = store
        .update_network_plan_work_under_lease(
            &realm_key,
            &owner.0,
            &epoch.0,
            lease.fencing_token,
            &successor.command_id,
            0,
            NetworkPlanWorkState::Running,
            None,
        )
        .await
        .unwrap();
    assert_eq!(running.state, NetworkPlanWorkState::Running);

    let other = ControllerId::new(format!("controller-{}", Uuid::now_v7()));
    assert!(
        store
            .relinquish_work_lease_preserving_fence(&realm_key, &owner, &epoch, lease.fencing_token)
            .await
            .unwrap()
    );
    assert!(matches!(
        store
            .update_network_plan_work_under_lease(
                &realm_key,
                &owner.0,
                &epoch.0,
                lease.fencing_token,
                &successor.command_id,
                running.revision,
                NetworkPlanWorkState::Succeeded,
                Some(b"stale-owner"),
            )
            .await,
        Err(StoreError::Fenced)
    ));
    let takeover = match store
        .acquire_work_lease(
            &realm_key,
            "fabric_reconciliation",
            &other,
            &ControllerEpoch::new("epoch-b"),
            Duration::from_secs(30),
        )
        .await
        .unwrap()
    {
        LeaseAcquireOutcome::Acquired { lease } => lease,
        LeaseAcquireOutcome::Busy { .. } => panic!("relinquished realm lease must be acquirable"),
    };
    assert!(takeover.fencing_token > lease.fencing_token);
    let succeeded = store
        .update_network_plan_work_under_lease(
            &realm_key,
            &other.0,
            "epoch-b",
            takeover.fencing_token,
            &successor.command_id,
            running.revision,
            NetworkPlanWorkState::Succeeded,
            Some(b"current-owner"),
        )
        .await
        .unwrap();
    assert_eq!(succeeded.state, NetworkPlanWorkState::Succeeded);
    let mut restarted_replay = successor.clone();
    restarted_replay.controller_id = other.0.clone();
    restarted_replay.controller_epoch = "epoch-b".into();
    restarted_replay.fencing_token = takeover.fencing_token;
    restarted_replay.deadline_unix_ms += 60_000;
    restarted_replay.snapshot = b"fresh controller envelope".to_vec();
    let replayed = store
        .insert_network_plan_work_under_lease(
            &realm_key,
            &other.0,
            "epoch-b",
            takeover.fencing_token,
            &restarted_replay,
        )
        .await
        .unwrap();
    assert_eq!(replayed.state, NetworkPlanWorkState::Succeeded);
}

pub async fn test_durable_store_resources<S: StoreUnderTest>(store: Arc<S>) {
    let res_id = Uuid::now_v7();
    let proj = format!("proj-{}", Uuid::now_v7());

    let record = ResourceRecord {
        id: res_id,
        kind: "compute_instance".to_owned(),
        project_id: proj.clone(),
        generation: 1,
        observed_generation: 0,
        desired_state: "active".to_owned(),
        observed_state: "building".to_owned(),
        provider_id: None,
    };

    store
        .insert_resource(&record)
        .await
        .expect("insert_resource");

    // Duplicate insert should fail with ResourceAlreadyExists
    let duplicate_err = store.insert_resource(&record).await.unwrap_err();
    assert!(matches!(duplicate_err, StoreError::ResourceAlreadyExists));

    // Get resource
    let fetched = store.get_resource(res_id).await.expect("get_resource");
    assert_eq!(fetched.id, res_id);
    assert_eq!(fetched.generation, 1);
    assert_eq!(fetched.desired_state, "active");
    assert_eq!(fetched.observed_state, "building");

    // List resources
    let list = store
        .list_resources(&proj, "compute_instance")
        .await
        .expect("list_resources");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, res_id);

    // Stale generation update
    let stale_err = store
        .update_resource(res_id, 999, "active", "active", 1, Some("prov-1"))
        .await
        .unwrap_err();
    assert!(matches!(stale_err, StoreError::StaleGeneration));

    // Valid update
    let updated = store
        .update_resource(res_id, 1, "active", "active", 1, Some("prov-1"))
        .await
        .expect("update_resource");
    assert_eq!(updated.generation, 2);
    assert_eq!(updated.observed_state, "active");
    assert_eq!(updated.provider_id.as_deref(), Some("prov-1"));

    // Observation update
    let obs = ObservationUpdate {
        expected_generation: 2,
        desired_state: "active",
        observed_state: "active",
        observed_generation: 2,
        provider_id: Some("prov-1"),
        agent_epoch: "epoch-1",
        observation_sequence: 10,
    };
    let obs_updated = store
        .update_resource_from_observation(res_id, &obs)
        .await
        .expect("update_resource_from_observation");
    assert_eq!(obs_updated.generation, 3);

    // Replaying older observation sequence is a no-op (doesn't fail, returns current)
    let obs_replay = ObservationUpdate {
        expected_generation: 3,
        desired_state: "active",
        observed_state: "active",
        observed_generation: 2,
        provider_id: Some("prov-1"),
        agent_epoch: "epoch-1",
        observation_sequence: 9,
    };
    let replay_res = store
        .update_resource_from_observation(res_id, &obs_replay)
        .await
        .expect("replay observation update");
    assert_eq!(replay_res.generation, 3);
}

/// `list_resources_by_kind` is the restart/repair scan: it must return every
/// resource of a kind across all projects, including `DELETED` tombstones.
/// A backend that filters terminal records here silently hides them from the
/// repair paths that reconcile tombstones, so this pins both adapters to the
/// same set for the same durable state.
pub async fn test_list_resources_by_kind_includes_deleted_tombstones<S: StoreUnderTest>(
    store: Arc<S>,
) {
    let live_id = Uuid::now_v7();
    let deleted_id = Uuid::now_v7();
    let other_kind_id = Uuid::now_v7();
    let proj_a = format!("proj-{}", Uuid::now_v7());
    let proj_b = format!("proj-{}", Uuid::now_v7());

    let record = |id: Uuid, kind: &str, project_id: &str, observed_state: &str| ResourceRecord {
        id,
        kind: kind.to_owned(),
        project_id: project_id.to_owned(),
        generation: 1,
        observed_generation: 1,
        desired_state: "{}".to_owned(),
        observed_state: observed_state.to_owned(),
        provider_id: None,
    };

    store
        .insert_resource(&record(live_id, "compute_instance", &proj_a, "ACTIVE"))
        .await
        .expect("insert live resource");
    store
        .insert_resource(&record(deleted_id, "compute_instance", &proj_b, "DELETED"))
        .await
        .expect("insert deleted tombstone");
    store
        .insert_resource(&record(other_kind_id, "volume", &proj_a, "DELETED"))
        .await
        .expect("insert other-kind resource");

    let listed = store
        .list_resources_by_kind("compute_instance")
        .await
        .expect("list_resources_by_kind");
    let ids: Vec<Uuid> = listed.iter().map(|resource| resource.id).collect();
    assert!(
        ids.contains(&live_id),
        "list_resources_by_kind must return live resources"
    );
    assert!(
        ids.contains(&deleted_id),
        "list_resources_by_kind must return DELETED tombstones: the repair scan \
         reconciles exactly the terminal records a terminal-state filter would hide"
    );
    assert!(
        !ids.contains(&other_kind_id),
        "list_resources_by_kind must be scoped to the requested kind"
    );
    let deleted = listed
        .iter()
        .find(|resource| resource.id == deleted_id)
        .expect("deleted tombstone present");
    assert_eq!(deleted.observed_state, "DELETED");
    assert_eq!(
        deleted.project_id, proj_b,
        "the scan spans projects; callers apply their own authorization scope"
    );

    // The documented ordering is by resource id, so the two adapters agree.
    let mut expected = ids.clone();
    expected.sort();
    assert_eq!(
        ids, expected,
        "list_resources_by_kind must be ordered by id"
    );
}

pub async fn test_durable_store_operations<S: StoreUnderTest>(store: Arc<S>) {
    let res_id = Uuid::now_v7();
    let proj = format!("proj-{}", Uuid::now_v7());

    let res = ResourceRecord {
        id: res_id,
        kind: "compute_instance".to_owned(),
        project_id: proj,
        generation: 1,
        observed_generation: 0,
        desired_state: "active".to_owned(),
        observed_state: "building".to_owned(),
        provider_id: None,
    };
    store.insert_resource(&res).await.expect("insert_resource");

    let op_id = Uuid::now_v7();
    let op = OperationRecord {
        id: op_id,
        resource_id: res_id,
        kind: "lifecycle:create".to_owned(),
        state: OperationState::Pending,
        provider_operation_id: None,
        error_category: None,
        error_message: None,
    };
    store.insert_operation(&op).await.expect("insert_operation");

    // Native volume rows are canonical resources. A storage workflow must be
    // able to persist its operation without inventing a generic-resource row.
    let volume_id = Uuid::now_v7();
    store
        .insert_volume(&VolumeRecord {
            volume: o3k_domain::Volume {
                id: o3k_domain::VolumeId::from_uuid(volume_id),
                project_id: format!("proj-{}", Uuid::now_v7()),
                name: "conformance-volume".to_owned(),
                description: String::new(),
                metadata: Default::default(),
                availability_zone: None,
                size_bytes: 1024 * 1024,
                volume_type: "lvmdriver-1".to_owned(),
                backend_id: "local".to_owned(),
                execution_scope: o3k_domain::StorageExecutionScope::Host("local".to_owned()),
                state: o3k_domain::VolumeState::Requested,
                generation: 1,
                operation_id: None,
                provider_reference: None,
            },
            created_at: "2026-01-01T00:00:00Z".to_owned(),
        })
        .await
        .expect("insert canonical volume");
    let volume_operation_id = Uuid::now_v7();
    store
        .insert_operation(&OperationRecord {
            id: volume_operation_id,
            resource_id: volume_id,
            kind: "storage:volume".to_owned(),
            state: OperationState::Pending,
            provider_operation_id: None,
            error_category: None,
            error_message: None,
        })
        .await
        .expect("canonical volume operation reference");
    assert_eq!(
        store
            .get_operation(volume_operation_id)
            .await
            .unwrap()
            .resource_id,
        volume_id
    );
    store
        .insert_agent_command(&AgentCommandRecord {
            command_id: Uuid::now_v7().to_string(),
            idempotency_key: Uuid::now_v7().to_string(),
            operation_id: volume_operation_id,
            resource_id: volume_id,
            agent_id: "volume-agent".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            payload_fingerprint_sha256: "a".repeat(64),
            payload: b"canonical volume command".to_vec(),
            state: AgentCommandState::Pending,
            accepted_sequence: 0,
            last_sequence: 0,
            provider_operation_id: None,
            provider_resource_id: None,
        })
        .await
        .expect("canonical volume agent command reference");

    let mismatched_command = store
        .insert_agent_command(&AgentCommandRecord {
            command_id: Uuid::now_v7().to_string(),
            idempotency_key: Uuid::now_v7().to_string(),
            operation_id: volume_operation_id,
            resource_id: Uuid::now_v7(),
            agent_id: "volume-agent".to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            payload_fingerprint_sha256: "b".repeat(64),
            payload: b"mismatched volume command".to_vec(),
            state: AgentCommandState::Pending,
            accepted_sequence: 0,
            last_sequence: 0,
            provider_operation_id: None,
            provider_resource_id: None,
        })
        .await;
    assert!(mismatched_command.is_err());

    let missing_resource_error = store
        .insert_operation(&OperationRecord {
            id: Uuid::now_v7(),
            resource_id: Uuid::now_v7(),
            kind: "storage:volume".to_owned(),
            state: OperationState::Pending,
            provider_operation_id: None,
            error_category: None,
            error_message: None,
        })
        .await;
    assert!(missing_resource_error.is_err());

    let fetched = store.get_operation(op_id).await.expect("get_operation");
    assert_eq!(fetched.id, op_id);
    assert_eq!(fetched.state, OperationState::Pending);

    // Non-terminal list
    let non_terminal = store
        .list_non_terminal_lifecycle_operations()
        .await
        .expect("list_non_terminal_lifecycle_operations");
    assert!(non_terminal.iter().any(|o| o.id == op_id));

    // Update to running
    store
        .update_operation(
            op_id,
            OperationState::Running,
            Some("prov-op-1"),
            None,
            None,
        )
        .await
        .expect("update_operation running");

    // Retry count increment
    let retry = store
        .increment_operation_retry(op_id)
        .await
        .expect("increment_operation_retry");
    assert_eq!(retry, 1);

    // Update to terminal succeeded
    store
        .update_operation(
            op_id,
            OperationState::Succeeded,
            Some("prov-op-1"),
            None,
            None,
        )
        .await
        .expect("update_operation succeeded");

    // Terminal operation should no longer be in non-terminal list
    let non_terminal_after = store
        .list_non_terminal_lifecycle_operations()
        .await
        .expect("list_non_terminal_lifecycle_operations");
    assert!(!non_terminal_after.iter().any(|o| o.id == op_id));
}

/// Issue #1041: lifecycle terminalization must commit the operation row and
/// the resource terminal projection in ONE transaction, reject stale writers
/// without committing anything, and converge (not double-apply) under
/// equivalent replay and concurrency. Both adapters must behave identically.
pub async fn test_durable_store_lifecycle_terminalization<S: StoreUnderTest>(store: Arc<S>) {
    // ── Fixture A: a canonical delete operation with canonical metadata ──
    let res_a = Uuid::now_v7();
    let proj_a = format!("proj-{}", Uuid::now_v7());
    store
        .insert_resource(&ResourceRecord {
            id: res_a,
            kind: "compute_instance".to_owned(),
            project_id: proj_a.clone(),
            generation: 1,
            observed_generation: 0,
            desired_state: "active".to_owned(),
            observed_state: "ACTIVE".to_owned(),
            provider_id: Some("prov-res-a".to_owned()),
        })
        .await
        .expect("insert resource A");
    let op_a = Uuid::now_v7();
    let request_a = IdempotencyReservationRequest::from_semantics(
        proj_a.clone(),
        "compute:DeleteServer",
        format!("terminalization-{op_a}"),
        "compute:server",
        None,
        &serde_json::json!({ "name": "terminalization-a" }),
        op_a,
    )
    .expect("idempotency request A");
    let canonical_a = CanonicalOperationRecord {
        id: op_a,
        service: "compute".to_owned(),
        action: "compute:DeleteServer".to_owned(),
        actor: "user-a".to_owned(),
        owner_scope: proj_a.clone(),
        resource_type: "compute:server".to_owned(),
        resource_id: Some(res_a.to_string()),
        state: OperationState::Pending,
        attempt: 0,
        created_at: "2026-09-23T00:00:00Z".to_owned(),
        started_at: None,
        finished_at: None,
        error: None,
        request_id: Some(format!("request-{op_a}")),
    };
    store
        .create_or_replay_canonical_lifecycle_operation(
            &OperationRecord {
                id: op_a,
                resource_id: res_a,
                kind: "lifecycle:delete".to_owned(),
                state: OperationState::Pending,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            },
            &canonical_a,
            &request_a,
        )
        .await
        .expect("create canonical lifecycle operation A");

    // ── 1. Atomic terminalization: one call commits the terminal pair ──
    let terminalization_a = LifecycleTerminalization {
        operation_id: op_a,
        terminal_state: OperationState::Succeeded,
        provider_operation_id: Some("prov-op-a"),
        error_category: None,
        error_message: None,
        resource_id: res_a,
        expected_generation: 1,
        desired_state: "active",
        observed_state: "DELETED",
        observed_generation: 1,
        provider_id: Some("prov-res-a"),
    };
    let (op, resource) = store
        .terminalize_lifecycle(&terminalization_a)
        .await
        .expect("terminalize A");
    // Operation and resource identity are preserved on the returned rows.
    assert_eq!(op.id, op_a);
    assert_eq!(op.resource_id, res_a);
    assert_eq!(op.state, OperationState::Succeeded);
    assert_eq!(op.provider_operation_id.as_deref(), Some("prov-op-a"));
    assert_eq!(resource.id, res_a);
    assert_eq!(resource.generation, 2, "exactly one generation advance");
    assert_eq!(resource.observed_state, "DELETED");
    assert_eq!(resource.observed_generation, 1);
    assert_eq!(resource.provider_id.as_deref(), Some("prov-res-a"));
    // `update_operation` parity: the canonical metadata records the finish in
    // the same transaction.
    let canonical_after = store
        .get_canonical_operation(op_a)
        .await
        .expect("canonical metadata after terminalization");
    assert!(
        canonical_after.finished_at.is_some(),
        "terminalization must finish the canonical metadata exactly like update_operation"
    );
    // The #1041 invariant: no observable state has exactly one half terminal.
    let terminal_pair = matches!(op.state, OperationState::Succeeded | OperationState::Failed)
        && resource.observed_state == "DELETED";
    assert!(
        terminal_pair,
        "operation and resource must be terminal together, got op={:?} resource={:?}",
        op.state, resource.observed_state
    );

    // ── 2. Equivalent replay: no error, no double application ──
    let (op_replay, resource_replay) = store
        .terminalize_lifecycle(&terminalization_a)
        .await
        .expect("replay terminalization A");
    assert_eq!(op_replay.state, OperationState::Succeeded);
    assert_eq!(
        resource_replay.generation, 2,
        "replay must not bump the generation again"
    );
    assert_eq!(resource_replay.observed_state, "DELETED");
    assert_eq!(resource_replay.observed_generation, 1);

    // ── 3. A conflicting terminal state is rejected; nothing is rewritten ──
    let conflict = store
        .terminalize_lifecycle(&LifecycleTerminalization {
            terminal_state: OperationState::Failed,
            error_category: Some("terminal"),
            error_message: Some("late failure evidence"),
            ..terminalization_a.clone()
        })
        .await
        .expect_err("a conflicting terminal state must be rejected");
    assert!(matches!(conflict, StoreError::Corrupt(_)), "{conflict:?}");
    let resource_after_conflict = store
        .get_resource(res_a)
        .await
        .expect("resource A after conflict");
    assert_eq!(resource_after_conflict.generation, 2);
    assert_eq!(resource_after_conflict.observed_state, "DELETED");
    let op_after_conflict = store
        .get_operation(op_a)
        .await
        .expect("operation A after conflict");
    assert_eq!(
        op_after_conflict.state,
        OperationState::Succeeded,
        "a rejected conflict must not rewrite the terminal operation"
    );
    assert_eq!(op_after_conflict.error_category, None);

    // ── 4. A conflicting provider identity is rejected ──
    let identity_conflict = store
        .terminalize_lifecycle(&LifecycleTerminalization {
            provider_operation_id: Some("prov-op-other"),
            ..terminalization_a.clone()
        })
        .await
        .expect_err("a conflicting provider identity must be rejected");
    assert!(
        matches!(identity_conflict, StoreError::Corrupt(_)),
        "{identity_conflict:?}"
    );

    // ── 5. A stale replay cannot clobber a newer legitimate write ──
    // (the revive/recreate shape: the resource moved on after the
    // terminalization; replaying the old terminalization must converge
    // without restoring the terminal projection over the newer intent).
    let advanced = store
        .update_resource(res_a, 2, "active", "ACTIVE", 2, Some("prov-res-a"))
        .await
        .expect("advance resource A");
    assert_eq!(advanced.generation, 3);
    let (op_stale, resource_stale) = store
        .terminalize_lifecycle(&terminalization_a)
        .await
        .expect("stale replay still converges without error");
    assert_eq!(op_stale.state, OperationState::Succeeded);
    assert_eq!(
        resource_stale.generation, 3,
        "replay must not clobber the newer write"
    );
    assert_eq!(resource_stale.observed_state, "ACTIVE");

    // ── 6. Stale generation rejection rolls back the WHOLE terminalization ──
    let res_b = Uuid::now_v7();
    let proj_b = format!("proj-{}", Uuid::now_v7());
    store
        .insert_resource(&ResourceRecord {
            id: res_b,
            kind: "compute_instance".to_owned(),
            project_id: proj_b,
            generation: 1,
            observed_generation: 0,
            desired_state: "active".to_owned(),
            observed_state: "ACTIVE".to_owned(),
            provider_id: Some("prov-res-b".to_owned()),
        })
        .await
        .expect("insert resource B");
    let op_b = Uuid::now_v7();
    store
        .insert_operation(&OperationRecord {
            id: op_b,
            resource_id: res_b,
            kind: "lifecycle:delete".to_owned(),
            state: OperationState::Running,
            provider_operation_id: Some("prov-op-b".to_owned()),
            error_category: None,
            error_message: None,
        })
        .await
        .expect("insert operation B");
    let mismatched_resource = store
        .terminalize_lifecycle(&LifecycleTerminalization {
            operation_id: op_b,
            terminal_state: OperationState::Succeeded,
            provider_operation_id: Some("prov-op-b"),
            error_category: None,
            error_message: None,
            // Operation B belongs to resource B. Supplying resource A must
            // not let one transaction terminalize B while projecting A.
            resource_id: res_a,
            expected_generation: 3,
            desired_state: "active",
            observed_state: "DELETED",
            observed_generation: 3,
            provider_id: Some("prov-res-a"),
        })
        .await
        .expect_err("operation/resource identity mismatch must be rejected");
    assert!(
        matches!(mismatched_resource, StoreError::Corrupt(_)),
        "{mismatched_resource:?}"
    );
    assert_eq!(
        store
            .get_operation(op_b)
            .await
            .expect("operation B after identity mismatch")
            .state,
        OperationState::Running,
        "identity mismatch must leave the operation non-terminal"
    );
    let res_a_after_mismatch = store
        .get_resource(res_a)
        .await
        .expect("resource A after identity mismatch");
    assert_eq!(res_a_after_mismatch.generation, 3);
    assert_eq!(res_a_after_mismatch.observed_state, "ACTIVE");

    let stale = store
        .terminalize_lifecycle(&LifecycleTerminalization {
            operation_id: op_b,
            terminal_state: OperationState::Succeeded,
            provider_operation_id: Some("prov-op-b"),
            error_category: None,
            error_message: None,
            resource_id: res_b,
            expected_generation: 999,
            desired_state: "active",
            observed_state: "DELETED",
            observed_generation: 999,
            provider_id: Some("prov-res-b"),
        })
        .await
        .expect_err("stale generation must be rejected");
    assert!(matches!(stale, StoreError::StaleGeneration), "{stale:?}");
    // The crash boundary: the rejected terminalization committed nothing —
    // the operation is NOT terminal and the resource projection is untouched,
    // so no half-committed pair exists and the operation stays re-drivable.
    let op_b_after = store
        .get_operation(op_b)
        .await
        .expect("operation B after stale rejection");
    assert_eq!(
        op_b_after.state,
        OperationState::Running,
        "a rejected terminalization must leave the operation non-terminal"
    );
    assert_eq!(
        op_b_after.provider_operation_id.as_deref(),
        Some("prov-op-b")
    );
    let res_b_after = store
        .get_resource(res_b)
        .await
        .expect("resource B after stale rejection");
    assert_eq!(res_b_after.generation, 1);
    assert_eq!(res_b_after.observed_state, "ACTIVE");
    let non_terminal_b = store
        .list_non_terminal_lifecycle_operations()
        .await
        .expect("non-terminal lifecycle operations");
    assert!(
        non_terminal_b.iter().any(|o| o.id == op_b),
        "the non-terminal operation must remain listed for re-drive"
    );

    // ── 7. Concurrent equivalent terminalizations converge exactly once ──
    let res_c = Uuid::now_v7();
    let proj_c = format!("proj-{}", Uuid::now_v7());
    store
        .insert_resource(&ResourceRecord {
            id: res_c,
            kind: "compute_instance".to_owned(),
            project_id: proj_c.clone(),
            generation: 1,
            observed_generation: 0,
            desired_state: "active".to_owned(),
            observed_state: "ACTIVE".to_owned(),
            provider_id: Some("prov-res-c".to_owned()),
        })
        .await
        .expect("insert resource C");
    let op_c = Uuid::now_v7();
    store
        .insert_operation(&OperationRecord {
            id: op_c,
            resource_id: res_c,
            kind: "lifecycle:delete".to_owned(),
            state: OperationState::Pending,
            provider_operation_id: None,
            error_category: None,
            error_message: None,
        })
        .await
        .expect("insert operation C");
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store
                .terminalize_lifecycle(&LifecycleTerminalization {
                    operation_id: op_c,
                    terminal_state: OperationState::Succeeded,
                    provider_operation_id: Some("prov-op-c"),
                    error_category: None,
                    error_message: None,
                    resource_id: res_c,
                    expected_generation: 1,
                    desired_state: "active",
                    observed_state: "DELETED",
                    observed_generation: 1,
                    provider_id: Some("prov-res-c"),
                })
                .await
        }));
    }
    for task in tasks {
        let (op, resource) = task
            .await
            .expect("join concurrent terminalization")
            .expect("concurrent equivalent terminalization converges");
        assert_eq!(op.id, op_c);
        assert_eq!(resource.id, res_c);
    }
    let op_c_final = store
        .get_operation(op_c)
        .await
        .expect("operation C after concurrency");
    assert_eq!(op_c_final.state, OperationState::Succeeded);
    let res_c_final = store
        .get_resource(res_c)
        .await
        .expect("resource C after concurrency");
    assert_eq!(
        res_c_final.generation, 2,
        "exactly one of the concurrent terminalizations may apply"
    );
    assert_eq!(res_c_final.observed_state, "DELETED");
    assert_eq!(res_c_final.observed_generation, 1);

    // ── 8. Tombstone semantics: DELETED resources remain listed ──
    let listed = store
        .list_resources(&proj_a, "compute_instance")
        .await
        .expect("list_resources");
    assert!(
        listed.iter().any(|r| r.id == res_a),
        "the terminal resource must remain visible to list_resources"
    );
    let listed_c = store
        .list_resources(&proj_c, "compute_instance")
        .await
        .expect("list_resources C");
    assert!(
        listed_c
            .iter()
            .any(|r| r.id == res_c && r.observed_state == "DELETED"),
        "the DELETED tombstone must remain visible to list_resources"
    );
    let by_kind = store
        .list_resources_by_kind("compute_instance")
        .await
        .expect("list_resources_by_kind");
    assert!(
        by_kind
            .iter()
            .any(|r| r.id == res_c && r.observed_state == "DELETED"),
        "the DELETED tombstone must remain visible to repair scans"
    );
}

/// Issue #1047: realm cleanup finalization must commit the guarded realm
/// DELETE, the terminal `resources` projection, and the canonical operation's
/// terminal update in ONE transaction. Both adapters must behave identically:
/// a rejected finalization commits nothing (the crash boundary), equivalent
/// replay neither errors nor re-applies, and a conflicting terminal state is
/// rejected without rewriting durable state.
pub async fn test_network_repository_realm_cleanup_finalization<S: StoreUnderTest>(store: Arc<S>) {
    // ── Fixture: canonical network + native realm with a resource projection
    // plus the deterministic realm-delete operation and metadata the network
    // service accepts before any provider mutation. ──
    let proj = format!("proj-{}", Uuid::now_v7());
    let network = CanonicalNetworkRecord {
        id: Uuid::now_v7(),
        project_id: proj.clone(),
        name: "realm-finalization".to_owned(),
        admin_state_up: true,
        generation: 1,
        state: "active".to_owned(),
    };
    store
        .insert_canonical_network(&network)
        .await
        .expect("insert canonical network");
    let realm = CanonicalAddressRealmRecord {
        id: Uuid::now_v7(),
        network_id: network.id,
        project_id: proj.clone(),
        prefix: "10.90.0.0/24".to_owned(),
        overlapping_prefixes: false,
        generation: 1,
        state: "active".to_owned(),
    };
    store
        .insert_canonical_realm(&realm)
        .await
        .expect("insert canonical realm");
    store
        .insert_resource(&ResourceRecord {
            id: realm.id,
            kind: "network:address_realm".to_owned(),
            project_id: proj.clone(),
            generation: 1,
            observed_generation: 1,
            desired_state: "active".to_owned(),
            observed_state: "active".to_owned(),
            provider_id: None,
        })
        .await
        .expect("insert realm projection");
    let operation_id = Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("o3k:network:realm-delete:{proj}:{}", realm.id).as_bytes(),
    );
    let request = IdempotencyReservationRequest::from_semantics(
        proj.clone(),
        "network:DeleteRealm",
        format!("canonical:realm-delete:{}", realm.id),
        "network:address_realm",
        Some(&realm.id.to_string()),
        &serde_json::json!({ "realm_id": realm.id }),
        operation_id,
    )
    .expect("idempotency request");
    store
        .create_or_replay_canonical_scoped_operation(
            &OperationRecord {
                id: operation_id,
                resource_id: realm.id,
                kind: "lifecycle:realm-delete".to_owned(),
                state: OperationState::Pending,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            },
            &CanonicalOperationRecord {
                id: operation_id,
                service: "network".to_owned(),
                action: "network:DeleteRealm".to_owned(),
                actor: "o3k:network-service".to_owned(),
                owner_scope: proj.clone(),
                resource_type: "network:address_realm".to_owned(),
                resource_id: Some(realm.id.to_string()),
                state: OperationState::Pending,
                attempt: 0,
                created_at: "2026-11-10T00:00:00Z".to_owned(),
                started_at: None,
                finished_at: None,
                error: None,
                request_id: None,
            },
            &request,
        )
        .await
        .expect("create realm-delete operation");
    let deleting = store
        .begin_canonical_realm_deletion(&proj, &realm.id, 1)
        .await
        .expect("begin realm deletion");
    assert_eq!(deleting.state, "deleting");
    let projection = store
        .update_resource(
            realm.id,
            1,
            "deleting",
            "deleting",
            i64::try_from(deleting.generation).expect("deleting generation"),
            None,
        )
        .await
        .expect("mark projection deleting");
    assert_eq!(projection.generation, 2);
    let running = CanonicalOperationLifecycleUpdate::new(
        o3k_kernel::OperationState::Running,
        1,
        Some("2026-11-10T00:00:01Z".to_owned()),
        None,
        None,
    )
    .expect("running lifecycle");
    store
        .update_canonical_operation_lifecycle(operation_id, &running)
        .await
        .expect("mark operation running");
    let succeeded = || {
        CanonicalOperationLifecycleUpdate::new(
            o3k_kernel::OperationState::Succeeded,
            2,
            Some("2026-11-10T00:00:01Z".to_owned()),
            Some("2026-11-10T00:00:02Z".to_owned()),
            None,
        )
        .expect("succeeded lifecycle")
    };

    // ── 1. Dependent race: a pool appears before finalization; the guarded
    // realm DELETE fails and the WHOLE transaction commits nothing. ──
    let pool = CanonicalAddressPoolRecord {
        id: Uuid::now_v7(),
        realm_id: realm.id,
        project_id: proj.clone(),
        prefix: "10.90.0.0/26".to_owned(),
        gateway: None,
        first_usable: "10.90.0.1".parse().expect("first usable"),
        last_usable: "10.90.0.62".parse().expect("last usable"),
        generation: 1,
        state: "active".to_owned(),
    };
    store
        .insert_canonical_pool(&pool)
        .await
        .expect("insert blocking pool");
    let blocked = store
        .finalize_realm_cleanup(
            &proj,
            &realm.id,
            deleting.generation,
            operation_id,
            &succeeded(),
        )
        .await
        .expect_err("a dependent pool must block finalization");
    assert!(matches!(blocked, StoreError::NetworkInUse), "{blocked:?}");
    let realm_after_block = store
        .get_canonical_realm(&proj, &realm.id)
        .await
        .expect("realm after blocked finalization")
        .expect("realm must survive a failed finalization");
    assert_eq!(realm_after_block.state, "deleting");
    assert_eq!(
        store
            .get_canonical_operation(operation_id)
            .await
            .expect("operation after blocked finalization")
            .state,
        OperationState::Running,
        "a rejected finalization must leave the operation non-terminal"
    );
    let projection_after_block = store
        .get_resource(realm.id)
        .await
        .expect("projection after blocked finalization");
    assert_eq!(projection_after_block.generation, 2);
    assert_eq!(projection_after_block.desired_state, "deleting");
    assert_eq!(projection_after_block.observed_state, "deleting");
    store
        .delete_canonical_pool(&proj, &pool.id)
        .await
        .expect("remove blocking pool");

    // ── 2. Atomic finalization: one call commits the terminal triple ──
    store
        .finalize_realm_cleanup(
            &proj,
            &realm.id,
            deleting.generation,
            operation_id,
            &succeeded(),
        )
        .await
        .expect("finalize realm cleanup");
    assert!(
        store
            .get_canonical_realm(&proj, &realm.id)
            .await
            .expect("realm after finalization")
            .is_none(),
        "the realm row must be deleted"
    );
    let canonical_after = store
        .get_canonical_operation(operation_id)
        .await
        .expect("canonical operation after finalization");
    assert_eq!(canonical_after.state, OperationState::Succeeded);
    assert!(
        canonical_after.finished_at.is_some(),
        "finalization must finish the canonical metadata exactly like update_canonical_operation_lifecycle"
    );
    let projection_after = store
        .get_resource(realm.id)
        .await
        .expect("projection after finalization");
    assert_eq!(
        projection_after.generation, 3,
        "exactly one generation advance"
    );
    assert_eq!(projection_after.desired_state, "deleted");
    assert_eq!(projection_after.observed_state, "deleted");
    assert_eq!(projection_after.observed_generation, 2);

    // ── 3. Equivalent replay: no error, no double application ──
    store
        .finalize_realm_cleanup(
            &proj,
            &realm.id,
            deleting.generation,
            operation_id,
            &succeeded(),
        )
        .await
        .expect("replay finalization");
    let projection_replay = store
        .get_resource(realm.id)
        .await
        .expect("projection after replay");
    assert_eq!(
        projection_replay.generation, 3,
        "replay must not bump the projection generation again"
    );
    assert_eq!(projection_replay.observed_state, "deleted");

    // ── 4. A conflicting terminal state is rejected; nothing is rewritten ──
    let conflicting = CanonicalOperationLifecycleUpdate::new(
        o3k_kernel::OperationState::Failed,
        3,
        Some("2026-11-10T00:00:01Z".to_owned()),
        Some("2026-11-10T00:00:03Z".to_owned()),
        Some("late failure evidence".to_owned()),
    )
    .expect("conflicting lifecycle");
    let conflict = store
        .finalize_realm_cleanup(
            &proj,
            &realm.id,
            deleting.generation,
            operation_id,
            &conflicting,
        )
        .await
        .expect_err("a conflicting terminal state must be rejected");
    assert!(matches!(conflict, StoreError::Corrupt(_)), "{conflict:?}");
    assert_eq!(
        store
            .get_canonical_operation(operation_id)
            .await
            .expect("operation after conflict")
            .state,
        OperationState::Succeeded,
        "a rejected conflict must not rewrite the terminal operation"
    );
    assert_eq!(
        store
            .get_resource(realm.id)
            .await
            .expect("projection after conflict")
            .generation,
        3
    );

    // ── 5. Missing operation: nothing commits, the realm stays re-drivable ──
    let realm_b = CanonicalAddressRealmRecord {
        id: Uuid::now_v7(),
        network_id: network.id,
        project_id: proj.clone(),
        prefix: "10.91.0.0/24".to_owned(),
        overlapping_prefixes: false,
        generation: 1,
        state: "active".to_owned(),
    };
    store
        .insert_canonical_realm(&realm_b)
        .await
        .expect("insert canonical realm B");
    let deleting_b = store
        .begin_canonical_realm_deletion(&proj, &realm_b.id, 1)
        .await
        .expect("begin realm B deletion");
    let missing_op = Uuid::now_v7();
    let missing = store
        .finalize_realm_cleanup(
            &proj,
            &realm_b.id,
            deleting_b.generation,
            missing_op,
            &succeeded(),
        )
        .await
        .expect_err("an unknown operation must be rejected");
    assert!(
        matches!(missing, StoreError::OperationNotFound),
        "{missing:?}"
    );
    let realm_b_after = store
        .get_canonical_realm(&proj, &realm_b.id)
        .await
        .expect("realm B after missing operation")
        .expect("realm B must survive");
    assert_eq!(realm_b_after.state, "deleting");

    // ── 6. A stale projection generation rolls the WHOLE finalization back ──
    store
        .insert_resource(&ResourceRecord {
            id: realm_b.id,
            kind: "network:address_realm".to_owned(),
            project_id: proj.clone(),
            generation: 1,
            observed_generation: 1,
            desired_state: "active".to_owned(),
            observed_state: "active".to_owned(),
            provider_id: None,
        })
        .await
        .expect("insert stale realm B projection");
    let operation_b = Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("o3k:network:realm-delete:{proj}:{}", realm_b.id).as_bytes(),
    );
    let request_b = IdempotencyReservationRequest::from_semantics(
        proj.clone(),
        "network:DeleteRealm",
        format!("canonical:realm-delete:{}", realm_b.id),
        "network:address_realm",
        Some(&realm_b.id.to_string()),
        &serde_json::json!({ "realm_id": realm_b.id }),
        operation_b,
    )
    .expect("idempotency request B");
    store
        .create_or_replay_canonical_scoped_operation(
            &OperationRecord {
                id: operation_b,
                resource_id: realm_b.id,
                kind: "lifecycle:realm-delete".to_owned(),
                state: OperationState::Pending,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            },
            &CanonicalOperationRecord {
                id: operation_b,
                service: "network".to_owned(),
                action: "network:DeleteRealm".to_owned(),
                actor: "o3k:network-service".to_owned(),
                owner_scope: proj.clone(),
                resource_type: "network:address_realm".to_owned(),
                resource_id: Some(realm_b.id.to_string()),
                state: OperationState::Pending,
                attempt: 0,
                created_at: "2026-11-10T00:00:00Z".to_owned(),
                started_at: None,
                finished_at: None,
                error: None,
                request_id: None,
            },
            &request_b,
        )
        .await
        .expect("create realm B operation");
    let stale_projection = store
        .finalize_realm_cleanup(
            &proj,
            &realm_b.id,
            deleting_b.generation,
            operation_b,
            &succeeded(),
        )
        .await
        .expect_err("a stale projection generation must be rejected");
    assert!(
        matches!(stale_projection, StoreError::StaleGeneration),
        "{stale_projection:?}"
    );
    let realm_b_stale_after = store
        .get_canonical_realm(&proj, &realm_b.id)
        .await
        .expect("realm B after stale rejection")
        .expect("realm B must survive a stale rejection");
    assert_eq!(realm_b_stale_after.state, "deleting");
    assert_eq!(
        store
            .get_resource(realm_b.id)
            .await
            .expect("stale projection after rejection")
            .observed_state,
        "active",
        "a stale rejection must not rewrite the projection"
    );
    assert_eq!(
        store
            .get_canonical_operation(operation_b)
            .await
            .expect("operation B after stale rejection")
            .state,
        OperationState::Pending,
        "a stale rejection must leave the operation non-terminal"
    );

    // ── 7. Finalization without a projection succeeds (Neutron-subnet shape) ──
    let realm_c = CanonicalAddressRealmRecord {
        id: Uuid::now_v7(),
        network_id: network.id,
        project_id: proj.clone(),
        prefix: "10.92.0.0/24".to_owned(),
        overlapping_prefixes: false,
        generation: 1,
        state: "active".to_owned(),
    };
    store
        .insert_canonical_realm(&realm_c)
        .await
        .expect("insert canonical realm C");
    let operation_c = Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("o3k:network:realm-delete:{proj}:{}", realm_c.id).as_bytes(),
    );
    let deleting_c = store
        .begin_canonical_realm_deletion(&proj, &realm_c.id, 1)
        .await
        .expect("begin realm C deletion");
    let request_c = IdempotencyReservationRequest::from_semantics(
        proj.clone(),
        "network:DeleteRealm",
        format!("canonical:realm-delete:{}", realm_c.id),
        "network:address_realm",
        Some(&realm_c.id.to_string()),
        &serde_json::json!({ "realm_id": realm_c.id }),
        operation_c,
    )
    .expect("idempotency request C");
    store
        .create_or_replay_canonical_scoped_operation(
            &OperationRecord {
                id: operation_c,
                resource_id: realm_c.id,
                kind: "lifecycle:realm-delete".to_owned(),
                state: OperationState::Pending,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            },
            &CanonicalOperationRecord {
                id: operation_c,
                service: "network".to_owned(),
                action: "network:DeleteRealm".to_owned(),
                actor: "o3k:network-service".to_owned(),
                owner_scope: proj.clone(),
                resource_type: "network:address_realm".to_owned(),
                resource_id: Some(realm_c.id.to_string()),
                state: OperationState::Pending,
                attempt: 0,
                created_at: "2026-11-10T00:00:00Z".to_owned(),
                started_at: None,
                finished_at: None,
                error: None,
                request_id: None,
            },
            &request_c,
        )
        .await
        .expect("create realm C operation");
    store
        .finalize_realm_cleanup(
            &proj,
            &realm_c.id,
            deleting_c.generation,
            operation_c,
            &succeeded(),
        )
        .await
        .expect("finalize without a projection");
    assert!(
        store
            .get_canonical_realm(&proj, &realm_c.id)
            .await
            .expect("realm C after finalization")
            .is_none()
    );
    assert_eq!(
        store
            .get_canonical_operation(operation_c)
            .await
            .expect("operation C after finalization")
            .state,
        OperationState::Succeeded
    );
    assert!(
        matches!(
            store.get_resource(realm_c.id).await,
            Err(StoreError::ResourceNotFound)
        ),
        "no tombstone row may be created for a realm without a projection"
    );
}

pub async fn test_durable_store_provider_references<S: StoreUnderTest>(store: Arc<S>) {
    let res_id = Uuid::now_v7();
    let proj = format!("proj-{}", Uuid::now_v7());

    let res = ResourceRecord {
        id: res_id,
        kind: "compute_instance".to_owned(),
        project_id: proj,
        generation: 1,
        observed_generation: 0,
        desired_state: "active".to_owned(),
        observed_state: "building".to_owned(),
        provider_id: None,
    };
    store.insert_resource(&res).await.expect("insert_resource");

    let pref = ProviderReference {
        resource_id: res_id,
        provider_name: "libvirt".to_owned(),
        provider_resource_id: "domain-uuid-12345".to_owned(),
    };

    store
        .attach_provider_reference(&pref)
        .await
        .expect("attach_provider_reference");

    // Duplicate provider reference fails with ProviderReferenceAlreadyExists
    let dup_err = store.attach_provider_reference(&pref).await.unwrap_err();
    assert!(matches!(
        dup_err,
        StoreError::ProviderReferenceAlreadyExists
    ));

    let fetched = store
        .get_provider_reference(res_id, "libvirt")
        .await
        .expect("get_provider_reference");
    assert_eq!(fetched.provider_resource_id, "domain-uuid-12345");
}

pub async fn test_durable_store_agent_commands<S: StoreUnderTest>(store: Arc<S>) {
    let res_id = Uuid::now_v7();
    let proj = format!("proj-{}", Uuid::now_v7());

    let res = ResourceRecord {
        id: res_id,
        kind: "compute_instance".to_owned(),
        project_id: proj,
        generation: 1,
        observed_generation: 0,
        desired_state: "active".to_owned(),
        observed_state: "building".to_owned(),
        provider_id: None,
    };
    store.insert_resource(&res).await.expect("insert_resource");

    let op_id = Uuid::now_v7();
    let op = OperationRecord {
        id: op_id,
        resource_id: res_id,
        kind: "lifecycle:create".to_owned(),
        state: OperationState::Pending,
        provider_operation_id: None,
        error_category: None,
        error_message: None,
    };
    store.insert_operation(&op).await.expect("insert_operation");

    let cmd_id = format!("cmd-{}", Uuid::now_v7());
    let idemp_key = format!("idemp-{}", Uuid::now_v7());

    let cmd = AgentCommandRecord {
        command_id: cmd_id.clone(),
        idempotency_key: idemp_key.clone(),
        operation_id: op_id,
        resource_id: res_id,
        agent_id: "agent-1".to_owned(),
        agent_epoch: "epoch-1".to_owned(),
        payload_fingerprint_sha256:
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        payload: vec![1, 2, 3, 4],
        state: AgentCommandState::Pending,
        accepted_sequence: 0,
        last_sequence: 0,
        provider_operation_id: None,
        provider_resource_id: None,
    };

    let inserted = store
        .insert_agent_command(&cmd)
        .await
        .expect("insert_agent_command");
    assert_eq!(inserted, cmd);
    // Exact duplicate insert is idempotent and returns the durable record.
    assert_eq!(
        store
            .insert_agent_command(&cmd)
            .await
            .expect("duplicate insert_agent_command"),
        cmd
    );
    // Same idempotency key with conflicting identity data is a typed corrupt
    // conflict rather than a silent replay.
    let conflicting_payload = AgentCommandRecord {
        payload_fingerprint_sha256: "f".repeat(64),
        payload: b"different-command".to_vec(),
        ..cmd.clone()
    };
    assert!(matches!(
        store.insert_agent_command(&conflicting_payload).await,
        Err(StoreError::Corrupt(_))
    ));
    // Reusing a command id under another idempotency key is an idempotency
    // conflict, not a resource-exists acknowledgement.
    let reused_command_id = AgentCommandRecord {
        idempotency_key: format!("idemp-other-{}", Uuid::now_v7()),
        ..cmd.clone()
    };
    assert!(matches!(
        store.insert_agent_command(&reused_command_id).await,
        Err(StoreError::IdempotencyConflict)
    ));
    // Out-of-range sequences must fail closed rather than truncate to i64.
    let overflow_command = AgentCommandRecord {
        command_id: format!("cmd-overflow-{}", Uuid::now_v7()),
        idempotency_key: format!("idemp-overflow-{}", Uuid::now_v7()),
        accepted_sequence: u64::MAX,
        ..cmd.clone()
    };
    assert!(matches!(
        store.insert_agent_command(&overflow_command).await,
        Err(StoreError::Corrupt(_))
    ));

    let by_id = store
        .get_agent_command(&cmd_id)
        .await
        .expect("get_agent_command");
    assert_eq!(by_id.idempotency_key, idemp_key);

    let by_idemp = store
        .get_agent_command_by_idempotency_key(&idemp_key)
        .await
        .expect("get_agent_command_by_idempotency_key");
    assert_eq!(by_idemp.command_id, cmd_id);

    let by_op = store
        .get_agent_command_by_operation(op_id)
        .await
        .expect("get_agent_command_by_operation");
    assert_eq!(by_op.command_id, cmd_id);

    let running = store
        .update_agent_command(
            &cmd_id,
            AgentCommandState::Running,
            1,
            1,
            Some("p-op-1"),
            Some("p-res-1"),
        )
        .await
        .expect("update_agent_command");
    assert_eq!(running.state, AgentCommandState::Running);
    // An exact duplicate insert of the original pending command identity must
    // return the current non-pending row, not reset its durable progress.
    assert_eq!(
        store
            .insert_agent_command(&cmd)
            .await
            .expect("duplicate insert returns current row"),
        running
    );

    // Stale sequence returns the durable row unchanged.
    let stale = store
        .update_agent_command(&cmd_id, AgentCommandState::Accepted, 0, 0, None, None)
        .await
        .expect("stale sequence is a no-op");
    assert_eq!(stale, running);
    // Same sequence with identical evidence is an idempotent no-op.
    assert_eq!(
        store
            .update_agent_command(
                &cmd_id,
                AgentCommandState::Running,
                1,
                1,
                Some("p-op-1"),
                Some("p-res-1"),
            )
            .await
            .expect("same-sequence retry"),
        running
    );
    // Same sequence with conflicting evidence is corrupt.
    assert!(matches!(
        store
            .update_agent_command(
                &cmd_id,
                AgentCommandState::Accepted,
                1,
                1,
                Some("p-op-1"),
                Some("p-res-1"),
            )
            .await,
        Err(StoreError::Corrupt(_))
    ));
    // Provider identity cannot be rewritten after it was recorded.
    assert!(matches!(
        store
            .update_agent_command(
                &cmd_id,
                AgentCommandState::Running,
                1,
                2,
                Some("p-op-other"),
                Some("p-res-1"),
            )
            .await,
        Err(StoreError::Corrupt(_))
    ));
    // Out-of-range sequence input must not wrap or truncate.
    assert!(matches!(
        store
            .update_agent_command(
                &cmd_id,
                AgentCommandState::Running,
                1,
                u64::MAX,
                Some("p-op-1"),
                Some("p-res-1"),
            )
            .await,
        Err(StoreError::Corrupt(_))
    ));

    let rec = store
        .list_recoverable_agent_commands()
        .await
        .expect("list_recoverable_agent_commands");
    assert!(rec.iter().any(|c| c.command_id == cmd_id));

    let unknown = store
        .update_agent_command(
            &cmd_id,
            AgentCommandState::UnknownOutcome,
            1,
            2,
            Some("p-op-1"),
            Some("p-res-1"),
        )
        .await
        .expect("unknown outcome");
    assert_eq!(unknown.state, AgentCommandState::UnknownOutcome);
    assert!(matches!(
        store
            .update_agent_command(
                &cmd_id,
                AgentCommandState::Running,
                1,
                3,
                Some("p-op-1"),
                Some("p-res-1"),
            )
            .await,
        Err(StoreError::Corrupt(_))
    ));
    let succeeded = store
        .update_agent_command(
            &cmd_id,
            AgentCommandState::Succeeded,
            1,
            3,
            Some("p-op-1"),
            Some("p-res-1"),
        )
        .await
        .expect("succeeded");
    assert_eq!(succeeded.state, AgentCommandState::Succeeded);
    assert_eq!(
        store
            .get_agent_command(&cmd_id)
            .await
            .expect("durable command after range failure"),
        succeeded
    );
    assert!(matches!(
        store
            .update_agent_command(
                &cmd_id,
                AgentCommandState::Failed,
                1,
                4,
                Some("p-op-1"),
                Some("p-res-1"),
            )
            .await,
        Err(StoreError::Corrupt(_))
    ));
}

pub async fn test_durable_store_artifact_transfers<S: StoreUnderTest>(store: Arc<S>) {
    let res_id = Uuid::now_v7();
    let proj = format!("proj-{}", Uuid::now_v7());

    let res = ResourceRecord {
        id: res_id,
        kind: "compute_instance".to_owned(),
        project_id: proj,
        generation: 1,
        observed_generation: 0,
        desired_state: "active".to_owned(),
        observed_state: "building".to_owned(),
        provider_id: None,
    };
    store.insert_resource(&res).await.expect("insert_resource");

    let op_id = Uuid::now_v7();
    let op = OperationRecord {
        id: op_id,
        resource_id: res_id,
        kind: "lifecycle:create".to_owned(),
        state: OperationState::Pending,
        provider_operation_id: None,
        error_category: None,
        error_message: None,
    };
    store.insert_operation(&op).await.expect("insert_operation");

    let cmd_id = format!("cmd-{}", Uuid::now_v7());
    let idemp_key = format!("idemp-{}", Uuid::now_v7());
    let cmd = AgentCommandRecord {
        command_id: cmd_id.clone(),
        idempotency_key: idemp_key,
        operation_id: op_id,
        resource_id: res_id,
        agent_id: "agent-1".to_owned(),
        agent_epoch: "epoch-1".to_owned(),
        payload_fingerprint_sha256:
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        payload: vec![1, 2, 3, 4],
        state: AgentCommandState::Pending,
        accepted_sequence: 0,
        last_sequence: 0,
        provider_operation_id: None,
        provider_resource_id: None,
    };
    store
        .insert_agent_command(&cmd)
        .await
        .expect("insert_agent_command");

    let transfer_id = format!("tx-{}", Uuid::now_v7());
    let transfer = ArtifactTransferRecord {
        transfer_id: transfer_id.clone(),
        command_id: cmd_id,
        operation_id: op_id,
        resource_id: res_id,
        agent_id: "agent-1".to_owned(),
        agent_epoch: "epoch-1".to_owned(),
        artifact_id: "art-1".to_owned(),
        artifact_kind: "image".to_owned(),
        sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        size_bytes: 1024,
        expires_at_unix_ms: 1893456000000,
        format: "qcow2".to_owned(),
        chunk_size_bytes: 512,
        chunk_count: 2,
        state: ArtifactTransferState::Offered,
        contiguous_bytes: 0,
        next_chunk_index: 0,
        retry_count: 0,
        created_at: String::new(),
        updated_at: String::new(),
    };

    store
        .insert_artifact_transfer(&transfer)
        .await
        .expect("insert_artifact_transfer");

    let fetched = store
        .get_artifact_transfer(&transfer_id)
        .await
        .expect("get_artifact_transfer");
    assert_eq!(fetched.state, ArtifactTransferState::Offered);

    // Update transfer
    let update = ArtifactTransferUpdate {
        state: ArtifactTransferState::Receiving,
        contiguous_bytes: 512,
        next_chunk_index: 1,
        retry_count: 0,
    };
    let updated = store
        .update_artifact_transfer(&transfer_id, "epoch-1", update)
        .await
        .expect("update_artifact_transfer");
    assert_eq!(updated.state, ArtifactTransferState::Receiving);
    assert_eq!(updated.contiguous_bytes, 512);

    // List recoverable
    let recoverable = store
        .list_recoverable_artifact_transfers()
        .await
        .expect("list_recoverable_artifact_transfers");
    assert!(recoverable.iter().any(|t| t.transfer_id == transfer_id));

    // Terminalize the operation and expire transfers
    store
        .update_operation(op_id, OperationState::Succeeded, None, None, None)
        .await
        .expect("update_operation to succeeded");

    let expired_count = store
        .expire_transfers_of_terminal_operations()
        .await
        .expect("expire_transfers_of_terminal_operations");
    assert!(expired_count >= 1);

    let expired_tx = store
        .get_artifact_transfer(&transfer_id)
        .await
        .expect("get_artifact_transfer expired");
    assert_eq!(expired_tx.state, ArtifactTransferState::Expired);
}

pub async fn test_durable_store_image_overlays<S: StoreUnderTest>(store: Arc<S>) {
    let res_id = Uuid::now_v7();
    let proj = format!("proj-{}", Uuid::now_v7());

    let res = ResourceRecord {
        id: res_id,
        kind: "compute_instance".to_owned(),
        project_id: proj,
        generation: 1,
        observed_generation: 0,
        desired_state: "active".to_owned(),
        observed_state: "building".to_owned(),
        provider_id: None,
    };
    store.insert_resource(&res).await.expect("insert_resource");

    let op_id = Uuid::now_v7();
    let op = OperationRecord {
        id: op_id,
        resource_id: res_id,
        kind: "lifecycle:create".to_owned(),
        state: OperationState::Pending,
        provider_operation_id: None,
        error_category: None,
        error_message: None,
    };
    store.insert_operation(&op).await.expect("insert_operation");

    let overlay_id = format!("ovl-{}", Uuid::now_v7());
    let identity = ImageOverlayIdentity {
        resource_id: res_id,
        operation_id: op_id,
        command_id: format!("cmd-{}", Uuid::now_v7()),
        agent_id: "agent-1".to_owned(),
        agent_epoch: "epoch-1".to_owned(),
        base_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        base_format: "qcow2".to_owned(),
        overlay_format: "qcow2".to_owned(),
    };

    let overlay = ImageOverlayOwnershipRecord {
        overlay_id: overlay_id.clone(),
        identity: identity.clone(),
        state: ImageOverlayState::Materializing,
        created_at: String::new(),
        updated_at: String::new(),
    };

    store
        .insert_image_overlay(&overlay)
        .await
        .expect("insert_image_overlay");

    let fetched = store
        .get_image_overlay(&overlay_id)
        .await
        .expect("get_image_overlay");
    assert_eq!(fetched.state, ImageOverlayState::Materializing);

    let count = store
        .count_image_overlay_references(&identity.base_sha256, &identity.base_format)
        .await
        .expect("count_image_overlay_references");
    assert_eq!(count, 1);

    let list = store
        .list_image_overlays(res_id)
        .await
        .expect("list_image_overlays");
    assert_eq!(list.len(), 1);

    store
        .update_image_overlay(
            &overlay_id,
            &identity,
            ImageOverlayUpdate {
                state: ImageOverlayState::Ready,
            },
        )
        .await
        .expect("update_image_overlay to ready");

    let ready_fetched = store
        .get_image_overlay(&overlay_id)
        .await
        .expect("get ready");
    assert_eq!(ready_fetched.state, ImageOverlayState::Ready);

    let deleted = store
        .delete_image_overlay(&overlay_id, &identity)
        .await
        .expect("delete_image_overlay");
    assert_eq!(deleted.state, ImageOverlayState::Deleted);

    let get_deleted = store
        .get_image_overlay(&overlay_id)
        .await
        .expect("get deleted");
    assert_eq!(get_deleted.state, ImageOverlayState::Deleted);
}

pub async fn test_identity_repository<S: StoreUnderTest>(store: Arc<S>) {
    let domain_id = format!("dom-{}", Uuid::now_v7());
    let domain = KeystoneDomainRecord {
        id: domain_id.clone(),
        name: format!("domain-{}", Uuid::now_v7()),
        description: Some("Test Domain".to_owned()),
        enabled: true,
        created_at: "2026-08-17T00:00:00Z".to_owned(),
    };
    store
        .insert_keystone_domain(&domain)
        .await
        .expect("insert_keystone_domain");
    let domains = store
        .list_keystone_domains()
        .await
        .expect("list_keystone_domains");
    assert!(domains.iter().any(|d| d.id == domain_id));

    let proj_id = format!("proj-{}", Uuid::now_v7());
    let project = KeystoneProjectRecord {
        id: proj_id.clone(),
        domain_id: domain_id.clone(),
        name: format!("proj-{}", Uuid::now_v7()),
        description: Some("Test Project".to_owned()),
        enabled: true,
        created_at: "2026-08-17T00:00:00Z".to_owned(),
    };
    store
        .insert_keystone_project(&project)
        .await
        .expect("insert_keystone_project");
    let projects = store
        .list_keystone_projects()
        .await
        .expect("list_keystone_projects");
    assert!(projects.iter().any(|p| p.id == proj_id));

    let user_id = format!("usr-{}", Uuid::now_v7());
    let user = KeystoneUserRecord {
        id: user_id.clone(),
        domain_id,
        name: format!("user-{}", Uuid::now_v7()),
        password_hash: "hash".to_owned(),
        email: Some("user@test.local".to_owned()),
        enabled: true,
        created_at: "2026-08-17T00:00:00Z".to_owned(),
    };
    store
        .insert_keystone_user(&user)
        .await
        .expect("insert_keystone_user");
    let users = store
        .list_keystone_users()
        .await
        .expect("list_keystone_users");
    assert!(users.iter().any(|u| u.id == user_id));

    let role_id = format!("role-{}", Uuid::now_v7());
    let role = KeystoneRoleRecord {
        id: role_id.clone(),
        name: format!("role-{}", Uuid::now_v7()),
        description: Some("Admin Role".to_owned()),
        created_at: "2026-08-17T00:00:00Z".to_owned(),
    };
    store
        .insert_keystone_role(&role)
        .await
        .expect("insert_keystone_role");
    let roles = store
        .list_keystone_roles()
        .await
        .expect("list_keystone_roles");
    assert!(roles.iter().any(|r| r.id == role_id));

    let assignment = KeystoneRoleAssignmentRecord {
        id: format!("ra-{}", Uuid::now_v7()),
        user_id,
        project_id: proj_id,
        role_id,
        created_at: "2026-08-17T00:00:00Z".to_owned(),
    };
    store
        .insert_keystone_role_assignment(&assignment)
        .await
        .expect("insert_keystone_role_assignment");
    let assignments = store
        .list_keystone_role_assignments()
        .await
        .expect("list_keystone_role_assignments");
    assert!(assignments.iter().any(|a| a.id == assignment.id));

    let service_id = format!("srv-{}", Uuid::now_v7());
    let service = KeystoneServiceRecord {
        id: service_id.clone(),
        name: "compute".to_owned(),
        r#type: "compute".to_owned(),
        description: Some("Nova Compute Service".to_owned()),
        enabled: true,
        created_at: "2026-08-17T00:00:00Z".to_owned(),
    };
    store
        .insert_keystone_service(&service)
        .await
        .expect("insert_keystone_service");
    let services = store
        .list_keystone_services()
        .await
        .expect("list_keystone_services");
    assert!(services.iter().any(|s| s.id == service_id));

    let ep_id = format!("ep-{}", Uuid::now_v7());
    let endpoint = KeystoneEndpointRecord {
        id: ep_id.clone(),
        service_id,
        interface: "public".to_owned(),
        url: "http://127.0.0.1:8774/v2.1".to_owned(),
        region: "RegionOne".to_owned(),
        enabled: true,
        created_at: "2026-08-17T00:00:00Z".to_owned(),
    };
    store
        .insert_keystone_endpoint(&endpoint)
        .await
        .expect("insert_keystone_endpoint");
    let endpoints = store
        .list_keystone_endpoints()
        .await
        .expect("list_keystone_endpoints");
    assert!(endpoints.iter().any(|e| e.id == ep_id));

    let reg_id = format!("reg-{}", Uuid::now_v7());
    let region = KeystoneRegionRecord {
        id: reg_id.clone(),
        description: Some("Primary Region".to_owned()),
        parent_region_id: None,
        enabled: true,
        created_at: "2026-08-17T00:00:00Z".to_owned(),
    };
    store
        .insert_keystone_region(&region)
        .await
        .expect("insert_keystone_region");
    let regions = store
        .list_keystone_regions()
        .await
        .expect("list_keystone_regions");
    assert!(regions.iter().any(|r| r.id == reg_id));
}

pub async fn test_keypair_repository<S: StoreUnderTest>(store: Arc<S>) {
    let keypair_id = Uuid::now_v7();
    let user_id = format!("usr-{}", Uuid::now_v7());
    let proj_id = format!("proj-{}", Uuid::now_v7());
    let name = "my-key";

    let blob = [
        0, 0, 0, 11, b's', b's', b'h', b'-', b'e', b'd', b'2', b'5', b'5', b'1', b'9', 0, 0, 0, 32,
    ]
    .into_iter()
    .chain([9_u8; 32])
    .collect::<Vec<_>>();
    let (key_type, fingerprint, canonical) = crate::validate_public_key(&format!(
        "ssh-ed25519 {}",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &blob)
    ))
    .expect("validate test key");

    let kp = KeypairRecord {
        id: keypair_id,
        user_id: user_id.clone(),
        project_id: proj_id.clone(),
        name: name.to_owned(),
        key_type,
        public_key: canonical,
        fingerprint,
        created_at: "2026-08-17T00:00:00Z".to_owned(),
    };

    store.insert_keypair(&kp).await.expect("insert_keypair");

    let list = store
        .list_keypairs(&user_id, &proj_id)
        .await
        .expect("list_keypairs");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, keypair_id);

    let fetched = store
        .get_keypair(&user_id, &proj_id, name)
        .await
        .expect("get_keypair");
    assert_eq!(fetched.id, keypair_id);

    // Server keypair attachment
    let server_id = Uuid::now_v7();
    let srv_res = ResourceRecord {
        id: server_id,
        kind: "compute_instance".to_owned(),
        project_id: proj_id.clone(),
        generation: 1,
        observed_generation: 0,
        desired_state: r#"{"status":"active"}"#.to_owned(),
        observed_state: "active".to_owned(),
        provider_id: None,
    };
    store
        .insert_resource(&srv_res)
        .await
        .expect("insert srv for keypair");

    store
        .attach_server_keypair(server_id, keypair_id)
        .await
        .expect("attach_server_keypair");
    let attached_name = store
        .get_server_keypair_name(server_id)
        .await
        .expect("get_server_keypair_name");
    assert_eq!(attached_name.as_deref(), Some(name));

    store
        .detach_server_keypair(server_id)
        .await
        .expect("detach_server_keypair");
    let detached_name = store
        .get_server_keypair_name(server_id)
        .await
        .expect("get detached");
    assert!(detached_name.is_none());

    store
        .delete_keypair(&user_id, &proj_id, name)
        .await
        .expect("delete_keypair");
    let del_err = store
        .get_keypair(&user_id, &proj_id, name)
        .await
        .unwrap_err();
    assert!(matches!(del_err, StoreError::KeypairNotFound));
}

pub async fn test_volume_attachment_repository<S: StoreUnderTest>(store: Arc<S>) {
    let server_id = Uuid::now_v7();
    let proj_id = format!("proj-{}", Uuid::now_v7());

    let srv_res = ResourceRecord {
        id: server_id,
        kind: "compute_instance".to_owned(),
        project_id: proj_id,
        generation: 1,
        observed_generation: 0,
        desired_state: "active".to_owned(),
        observed_state: "active".to_owned(),
        provider_id: None,
    };
    store
        .insert_resource(&srv_res)
        .await
        .expect("insert srv for vol attachment");

    let att_id = Uuid::now_v7();
    let vol_id = Uuid::now_v7();

    let record = VolumeAttachmentRecord {
        id: att_id,
        server_id,
        volume_id: vol_id,
        device: "/dev/vdb".to_owned(),
        tag: Some("vol-tag-1".to_owned()),
        delete_on_termination: false,
        created_at: "2026-08-17T00:00:00Z".to_owned(),
        status: "validated".to_owned(),
        operation_id: None,
        idempotency_key: Some(format!("idemp-{}", Uuid::now_v7())),
        cinder_attachment_id: None,
        connector_host: None,
        connector_ip: None,
        connector_initiator: None,
        driver_volume_type: None,
        target_iqn: None,
        target_portal: None,
        target_lun: None,
        connection_info_digest: None,
        error: None,
    };

    store
        .insert_volume_attachment(&record)
        .await
        .expect("insert_volume_attachment");

    let by_id = store
        .get_volume_attachment_by_id(att_id)
        .await
        .expect("get by id")
        .expect("some");
    assert_eq!(by_id.volume_id, vol_id);

    let by_vol = store
        .get_volume_attachment_by_volume(vol_id)
        .await
        .expect("get by vol")
        .expect("some");
    assert_eq!(by_vol.id, att_id);

    let by_srv_vol = store
        .get_volume_attachment_by_volume_for_server(vol_id, server_id)
        .await
        .expect("get by srv vol")
        .expect("some");
    assert_eq!(by_srv_vol.id, att_id);

    let list = store
        .list_volume_attachments(server_id)
        .await
        .expect("list_volume_attachments");
    assert_eq!(list.len(), 1);

    // Update phase
    let phase_updated = store
        .update_volume_attachment_phase(att_id, "attaching", None)
        .await
        .expect("update_volume_attachment_phase");
    assert_eq!(phase_updated.status, "attaching");

    // Update outcome
    let outcome_updated = store
        .update_volume_attachment_outcome(
            att_id,
            "attached",
            Some("cinder-att-1"),
            Some("node-1"),
            Some("10.0.0.1"),
            Some("iqn.initiator"),
            Some("iscsi"),
            Some("iqn.target"),
            Some("10.0.0.2:3260"),
            Some(1),
            Some("digest-123"),
            Some("/dev/vdb"),
        )
        .await
        .expect("update_volume_attachment_outcome");
    assert_eq!(outcome_updated.status, "attached");
    assert_eq!(
        outcome_updated.cinder_attachment_id.as_deref(),
        Some("cinder-att-1")
    );

    store
        .delete_volume_attachment(server_id, att_id)
        .await
        .expect("delete_volume_attachment");
    let after_del = store
        .get_volume_attachment_by_id(att_id)
        .await
        .expect("get after del");
    assert!(after_del.is_none());
}

pub async fn test_image_repository<S: StoreUnderTest>(store: Arc<S>) {
    let img_id = Uuid::now_v7();
    let proj = format!("proj-{}", Uuid::now_v7());

    let img = ImageMetadataRecord {
        id: img_id,
        name: "ubuntu-24.04".to_owned(),
        project_id: proj.clone(),
        status: "queued".to_owned(),
        visibility: "private".to_owned(),
        container_format: "bare".to_owned(),
        disk_format: "qcow2".to_owned(),
        size: None,
        checksum: None,
    };

    store.insert_image(&img).await.expect("insert_image");

    let list = store.list_images(&proj).await.expect("list_images");
    assert!(list.iter().any(|i| i.id == img_id));

    let fetched = store
        .get_image(&proj, &img_id)
        .await
        .expect("get_image")
        .expect("some");
    assert_eq!(fetched.status, "queued");

    let activated = store
        .activate_image(&proj, &img_id, 2_000_000_000, "checksum-abc")
        .await
        .expect("activate_image");
    assert_eq!(activated.status, "active");
    assert_eq!(activated.size, Some(2_000_000_000));

    store
        .delete_image(&proj, &img_id)
        .await
        .expect("delete_image");
    let after_del = store
        .get_image(&proj, &img_id)
        .await
        .expect("get after delete");
    assert!(after_del.is_none());

    // Publication intents are project-bound and use managed relative paths.
    // The store records ownership and phase only; filesystem cleanup belongs
    // to the image service after it verifies this exact record.
    let upload_id = Uuid::now_v7();
    let publication = ImagePublicationRecord {
        upload_id,
        image_id: Uuid::now_v7(),
        project_id: proj.clone(),
        temporary_path: format!(".upload-{upload_id}"),
        final_path: format!("images/{upload_id}"),
        checksum: "sha256:abc".to_owned(),
        size: 2_000_000_000,
        quota_reservation_id: format!("quota-{upload_id}"),
        phase: "prepared".to_owned(),
    };
    store
        .create_image_publication(&publication)
        .await
        .expect("create image publication");
    assert_eq!(
        store
            .get_image_publication(&proj, &upload_id)
            .await
            .expect("get image publication")
            .expect("publication exists"),
        publication
    );
    assert_eq!(
        store
            .list_pending_image_publications()
            .await
            .expect("list pending publications")
            .iter()
            .filter(|item| item.upload_id == upload_id)
            .count(),
        1
    );
    store
        .transition_image_publication(&proj, &upload_id, "prepared", "renamed")
        .await
        .expect("prepared to renamed");
    // Replaying the same transition is safe.
    store
        .transition_image_publication(&proj, &upload_id, "renamed", "renamed")
        .await
        .expect("idempotent renamed transition");
    store
        .transition_image_publication(&proj, &upload_id, "renamed", "activated")
        .await
        .expect("renamed to activated");
    assert!(
        store
            .list_pending_image_publications()
            .await
            .expect("list after activation")
            .iter()
            .all(|item| item.upload_id != upload_id)
    );
    assert!(matches!(
        store
            .transition_image_publication(&proj, &upload_id, "prepared", "renamed")
            .await,
        Err(StoreError::ImageNotFound)
    ));
    assert!(
        store
            .get_image_publication("other-project", &upload_id)
            .await
            .expect("cross-project lookup")
            .is_none()
    );
}

pub async fn test_network_repository<S: StoreUnderTest>(store: Arc<S>) {
    let fabric_host = FabricHostTransportIdentityRecord {
        host_id: format!("fabric-host-{}", Uuid::now_v7()),
        agent_id: format!("fabric-agent-{}", Uuid::now_v7()),
        public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        underlay_endpoint: "198.18.0.1:65001".to_owned(),
        fabric_transport_ip: Ipv4Addr::new(198, 18, 0, 1),
        provider_version: "0.1.5".to_owned(),
        fabric_generation: 1,
        underlay_mtu: 1500,
        fabric_mtu: 1440,
        administrative_state: "enabled".to_owned(),
    };
    assert_eq!(
        store
            .upsert_fabric_host_identity(&fabric_host, None)
            .await
            .expect("enroll Fabric host"),
        fabric_host
    );
    assert_eq!(
        store
            .get_fabric_host_identity(&fabric_host.host_id)
            .await
            .expect("read Fabric host identity"),
        Some(fabric_host.clone())
    );
    assert_eq!(
        store
            .upsert_fabric_host_identity(&fabric_host, Some(1))
            .await
            .expect("idempotent Fabric host enrollment"),
        fabric_host
    );
    let mut duplicate_transport = fabric_host.clone();
    duplicate_transport.host_id.push_str("-duplicate");
    duplicate_transport.agent_id.push_str("-duplicate");
    assert!(matches!(
        store
            .upsert_fabric_host_identity(&duplicate_transport, None)
            .await,
        Err(StoreError::ResourceAlreadyExists)
    ));

    let proj = format!("proj-{}", Uuid::now_v7());
    let other_proj = format!("proj-{}", Uuid::now_v7());

    // Startup recovery must enumerate canonical active realms independently
    // of generic ResourceRecord mirrors.
    let canonical_network_id = Uuid::now_v7();
    store
        .insert_canonical_network(&CanonicalNetworkRecord {
            id: canonical_network_id,
            project_id: proj.clone(),
            name: "fabric-recovery-network".to_owned(),
            admin_state_up: true,
            generation: 1,
            state: "active".to_owned(),
        })
        .await
        .expect("insert canonical recovery network");
    let active_realm_id = Uuid::now_v7();
    store
        .insert_canonical_realm(&CanonicalAddressRealmRecord {
            id: active_realm_id,
            network_id: canonical_network_id,
            project_id: proj.clone(),
            prefix: "203.0.113.0/24".to_owned(),
            overlapping_prefixes: false,
            generation: 1,
            state: "active".to_owned(),
        })
        .await
        .expect("insert canonical recovery realm");
    let inactive_realm_id = Uuid::now_v7();
    store
        .insert_canonical_realm(&CanonicalAddressRealmRecord {
            id: inactive_realm_id,
            network_id: canonical_network_id,
            project_id: proj.clone(),
            prefix: "203.0.114.0/24".to_owned(),
            overlapping_prefixes: false,
            generation: 1,
            state: "deleted".to_owned(),
        })
        .await
        .expect("insert inactive canonical recovery realm");
    let recovery_realms = store
        .list_active_canonical_realms()
        .await
        .expect("enumerate canonical recovery realms");
    assert!(
        recovery_realms
            .iter()
            .any(|realm| realm.id == active_realm_id)
    );
    assert!(
        !recovery_realms
            .iter()
            .any(|realm| realm.id == inactive_realm_id)
    );

    let realm_id = Uuid::now_v7();
    let endpoint_id = Uuid::now_v7();
    let operation_id = format!("p9-address-op-{}", Uuid::now_v7());
    let allocation = store
        .allocate_network_address(
            &realm_id,
            &proj,
            &endpoint_id,
            &operation_id,
            "192.0.2.0/30",
        )
        .await
        .expect("allocate_network_address");
    assert_eq!(allocation.address, Ipv4Addr::new(192, 0, 2, 1));
    let retry = store
        .allocate_network_address(
            &realm_id,
            &proj,
            &endpoint_id,
            &operation_id,
            "192.0.2.0/30",
        )
        .await
        .expect("idempotent address allocation");
    assert_eq!(retry, allocation);
    assert!(matches!(
        store
            .allocate_network_address(
                &realm_id,
                &other_proj,
                &Uuid::now_v7(),
                &operation_id,
                "192.0.2.0/30",
            )
            .await,
        Err(StoreError::NetworkAddressConflict)
    ));
    store
        .release_network_address(&proj, &endpoint_id)
        .await
        .expect("release_network_address");
    let concurrent_realm = Uuid::now_v7();
    let concurrent_endpoint_a = Uuid::now_v7();
    let concurrent_endpoint_b = Uuid::now_v7();
    let concurrent_operation_a = format!("p9-address-op-a-{}", Uuid::now_v7());
    let concurrent_operation_b = format!("p9-address-op-b-{}", Uuid::now_v7());
    let (first, second) = tokio::join!(
        store.allocate_network_address(
            &concurrent_realm,
            &proj,
            &concurrent_endpoint_a,
            &concurrent_operation_a,
            "198.51.100.0/29",
        ),
        store.allocate_network_address(
            &concurrent_realm,
            &proj,
            &concurrent_endpoint_b,
            &concurrent_operation_b,
            "198.51.100.0/29",
        )
    );
    let first = first.expect("first concurrent allocation");
    let second = second.expect("second concurrent allocation");
    assert_ne!(first.address, second.address);

    let intent = NetworkIntentRecord {
        id: Uuid::now_v7(),
        project_id: proj.clone(),
        generation: 1,
        payload: r#"{"id":"p9-intent","generation":1}"#.to_owned(),
        plan_fingerprint_sha256: Some("abc123".to_owned()),
        status: "requested".to_owned(),
    };
    let mut invalid_insert_intent = intent.clone();
    invalid_insert_intent.id = Uuid::now_v7();
    invalid_insert_intent.status = "invalid-status".to_owned();
    assert!(matches!(
        store.insert_network_intent(&invalid_insert_intent).await,
        Err(StoreError::Corrupt(_))
    ));
    store
        .insert_network_intent(&intent)
        .await
        .expect("insert_network_intent");
    store
        .insert_network_intent(&intent)
        .await
        .expect("idempotent network intent retry");
    let mut conflicting_intent = intent.clone();
    conflicting_intent.payload = r#"{"id":"p9-intent","generation":99}"#.to_owned();
    assert!(matches!(
        store.insert_network_intent(&conflicting_intent).await,
        Err(StoreError::ResourceAlreadyExists)
    ));
    assert!(
        store
            .get_network_intent(&other_proj, &intent.id)
            .await
            .expect("cross-project intent lookup")
            .is_none()
    );
    let updated_intent = store
        .update_network_intent(
            &proj,
            &intent.id,
            1,
            r#"{"id":"p9-intent","generation":2}"#,
            Some("def456"),
            "active",
        )
        .await
        .expect("update_network_intent");
    assert_eq!(updated_intent.generation, 2);
    assert_eq!(updated_intent.status, "active");
    assert!(matches!(
        store
            .update_network_intent(&proj, &intent.id, 2, "invalid-status", None, "bogus")
            .await,
        Err(StoreError::Corrupt(_))
    ));
    assert!(matches!(
        store
            .update_network_intent(&proj, &intent.id, 2, "backwards", None, "requested")
            .await,
        Err(StoreError::Corrupt(_))
    ));
    assert!(matches!(
        store
            .update_network_intent(&proj, &intent.id, 1, "stale", None, "error")
            .await,
        Err(StoreError::StaleGeneration)
    ));
    assert_eq!(store.list_network_intents(&proj).await.unwrap().len(), 1);

    let net_id = Uuid::now_v7();

    let net = NetworkRecord {
        id: net_id,
        name: "private-net".to_owned(),
        project_id: proj.clone(),
        status: "active".to_owned(),
    };
    store.insert_network(&net).await.expect("insert_network");

    let sub_id = Uuid::now_v7();
    let sub = SubnetRecord {
        id: sub_id,
        network_id: net_id,
        name: "private-subnet".to_owned(),
        project_id: proj.clone(),
        cidr: "192.168.1.0/24".to_owned(),
        gateway_ip: Ipv4Addr::from_str("192.168.1.1").unwrap(),
        allocation_start: Ipv4Addr::from_str("192.168.1.10").unwrap(),
        allocation_end: Ipv4Addr::from_str("192.168.1.200").unwrap(),
        ip_version: 4,
        enable_dhcp: true,
    };
    store.insert_subnet(&sub).await.expect("insert_subnet");

    let port_id = Uuid::now_v7();
    let port = PortRecord {
        id: port_id,
        network_id: net_id,
        subnet_id: Some(sub_id),
        project_id: proj.clone(),
        name: "port-1".to_owned(),
        mac_address: format!(
            "fa:16:3e:{:02x}:{:02x}:{:02x}",
            (sub_id.as_bytes()[0]),
            (sub_id.as_bytes()[1]),
            (sub_id.as_bytes()[2])
        ),
        fixed_ip: Ipv4Addr::from_str("192.168.1.50").unwrap(),
        status: "DOWN".to_owned(),
        binding_host: None,
        binding_state: None,
        binding_generation: 0,
    };
    store.insert_port(&port).await.expect("insert_port");

    let fetched_port = store
        .get_port(&proj, &port_id)
        .await
        .expect("get_port")
        .expect("some");
    assert_eq!(fetched_port.fixed_ip.to_string(), "192.168.1.50");

    let updated_port = store
        .update_port_binding(&proj, &port_id, Some("compute-node-1"), Some("bound"))
        .await
        .expect("update_port_binding");
    assert_eq!(updated_port.binding_host.as_deref(), Some("compute-node-1"));
    assert_eq!(updated_port.binding_state.as_deref(), Some("bound"));
    let unbound_port = store
        .update_port_binding(&proj, &port_id, None, Some("down"))
        .await
        .expect("clear_port_binding");
    assert_eq!(unbound_port.binding_host, None);
    assert_eq!(unbound_port.binding_state.as_deref(), Some("down"));
    assert!(unbound_port.binding_generation > updated_port.binding_generation);

    // Subnet deletion fails when in-use
    let in_use_sub = store.delete_subnet(&proj, &sub_id).await.unwrap_err();
    assert!(matches!(in_use_sub, StoreError::NetworkInUse));

    store
        .delete_port(&proj, &port_id)
        .await
        .expect("delete_port");
    store
        .delete_subnet(&proj, &sub_id)
        .await
        .expect("delete_subnet");
    store
        .delete_network(&proj, &net_id)
        .await
        .expect("delete_network");
}

pub async fn test_placement_repository<S: StoreUnderTest>(store: Arc<S>) {
    let node_id = format!("node-{}", Uuid::now_v7());

    let inventories = vec![
        PlacementInventoryRecord {
            resource_class: "VCPU".to_owned(),
            total: 32,
            reserved: 0,
            allocation_ratio: 1.0,
            used: 0,
        },
        PlacementInventoryRecord {
            resource_class: "MEMORY_MB".to_owned(),
            total: 65536,
            reserved: 1024,
            allocation_ratio: 1.0,
            used: 0,
        },
    ];

    let provider = store
        .register_provider(&node_id, &inventories)
        .await
        .expect("register_provider");
    assert_eq!(provider.generation, 1);
    assert_eq!(provider.inventories.len(), 2);

    let prov_id = provider.id.clone();

    // Commit allocation
    let alloc_id = format!("alloc-{}", Uuid::now_v7());
    let consumer_id = format!("consumer-{}", Uuid::now_v7());

    let alloc = PlacementAllocationRecord {
        id: alloc_id.clone(),
        provider_id: prov_id.clone(),
        consumer_id: consumer_id.clone(),
        resources: vec![
            PlacementResourceRecord {
                resource_class: "MEMORY_MB".to_owned(),
                amount: 8192,
            },
            PlacementResourceRecord {
                resource_class: "VCPU".to_owned(),
                amount: 4,
            },
        ],
    };

    let committed = store
        .commit_allocation(&prov_id, 1, &alloc)
        .await
        .expect("commit_allocation");
    assert_eq!(committed.id, alloc_id);

    // Idempotent commit of the same allocation succeeds
    let re_committed = store
        .commit_allocation(&prov_id, 1, &alloc)
        .await
        .expect("idempotent commit_allocation");
    assert_eq!(re_committed.id, alloc_id);

    // Commit of a new allocation with stale generation 1 fails (provider generation is now 2)
    let alloc2 = PlacementAllocationRecord {
        id: format!("alloc-{}", Uuid::now_v7()),
        provider_id: prov_id.clone(),
        consumer_id: format!("consumer-{}", Uuid::now_v7()),
        resources: vec![PlacementResourceRecord {
            resource_class: "VCPU".to_owned(),
            amount: 1,
        }],
    };
    let stale_alloc = store
        .commit_allocation(&prov_id, 1, &alloc2)
        .await
        .unwrap_err();
    assert!(matches!(stale_alloc, StoreError::PlacementStaleGeneration));

    // Release allocation
    store
        .release_allocation(&prov_id, &alloc_id)
        .await
        .expect("release_allocation");

    // Concurrent release/reconciliation retries must apply the durable
    // decrement once. PostgreSQL transactions may otherwise both read the
    // same allocation resources before either deletes the allocation row.
    let release_provider = store
        .register_provider(
            &format!("node-release-race-{}", Uuid::now_v7()),
            &inventories,
        )
        .await
        .expect("register concurrent release provider");
    for round in 0..16 {
        let allocation_id = format!("release-race-{round}-{}", Uuid::now_v7());
        let current = store
            .get_provider(&release_provider.id)
            .await
            .expect("read concurrent release provider")
            .expect("concurrent release provider exists");
        let allocation = PlacementAllocationRecord {
            id: allocation_id.clone(),
            provider_id: release_provider.id.clone(),
            consumer_id: format!("release-race-consumer-{round}-{}", Uuid::now_v7()),
            resources: vec![PlacementResourceRecord {
                resource_class: "VCPU".to_owned(),
                amount: 1,
            }],
        };
        store
            .commit_allocation(&release_provider.id, current.generation, &allocation)
            .await
            .expect("commit concurrent release allocation");

        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut releasers = tokio::task::JoinSet::new();
        for worker in 0..8 {
            let store = store.clone();
            let provider_id = release_provider.id.clone();
            let allocation_id = allocation_id.clone();
            let barrier = barrier.clone();
            releasers.spawn(async move {
                barrier.wait().await;
                if worker % 2 == 0 {
                    store.release_allocation(&provider_id, &allocation_id).await
                } else {
                    store.reconcile_consumers(&[]).await.map(|_| ())
                }
            });
        }
        while let Some(result) = releasers.join_next().await {
            result
                .expect("concurrent release task")
                .expect("concurrent release succeeds");
        }
        let after = store
            .get_provider(&release_provider.id)
            .await
            .expect("read provider after concurrent release")
            .expect("concurrent release provider remains");
        let vcpu = after
            .inventories
            .iter()
            .find(|inventory| inventory.resource_class == "VCPU")
            .expect("VCPU inventory remains");
        assert_eq!(
            vcpu.used, 0,
            "concurrent release round {round} decremented placement usage more than once"
        );
    }

    // Upsert and get intent
    let intent_id = format!("intent-{}", Uuid::now_v7());
    let intent = PlacementIntentRecord {
        id: intent_id.clone(),
        provider_id: prov_id.clone(),
        consumer_id: consumer_id.clone(),
        resources: vec![PlacementResourceRecord {
            resource_class: "VCPU".to_owned(),
            amount: 2,
        }],
    };

    store.upsert_intent(&intent).await.expect("upsert_intent");
    let fetched_intent = store
        .get_intent(&intent_id)
        .await
        .expect("get_intent")
        .expect("some");
    assert_eq!(fetched_intent.id, intent_id);

    // Reconcile consumers
    let reconcile = store
        .reconcile_consumers(&[])
        .await
        .expect("reconcile_consumers");
    assert!(
        reconcile
            .abandoned_intents
            .iter()
            .any(|i| i.id == intent_id)
    );
}

pub async fn test_quota_repository<S: StoreUnderTest>(store: Arc<S>) {
    let proj_id = format!("proj-{}", Uuid::now_v7());
    let scope = OwnershipScope::new(
        ScopeId::new_unchecked(proj_id.clone()),
        ScopeKind::Project,
        None,
        None,
    );

    let key_servers = LimitKey::new("compute", "servers").unwrap();
    let key_vcpus = LimitKey::new("compute", "vcpus").unwrap();

    // Default is unlimited
    let initial_limit = store
        .get_limit(&scope, &key_servers)
        .await
        .expect("get_limit default");
    assert_eq!(initial_limit, LimitValue::Unlimited);

    // Set finite limit
    store
        .set_limit(&scope, &key_servers, LimitValue::Maximum(2))
        .await
        .expect("set_limit 2");
    store
        .set_limit(&scope, &key_vcpus, LimitValue::Maximum(8))
        .await
        .expect("set_limit 8");

    let limit_servers = store
        .get_limit(&scope, &key_servers)
        .await
        .expect("get_limit servers");
    assert_eq!(limit_servers, LimitValue::Maximum(2));

    // Reservation 1: request 1 server, 4 vcpus (succeeds)
    let op1 = format!("op-{}", Uuid::now_v7());
    let req1 = vec![
        ResourceAmount::new(key_servers.clone(), 1),
        ResourceAmount::new(key_vcpus.clone(), 4),
    ];
    let res1 = store
        .reserve_quota(&scope, &op1, &req1)
        .await
        .expect("reserve_quota 1");
    assert_eq!(res1.state, ReservationState::Pending);

    // Idempotent retry of reservation 1 succeeds
    let res1_retry = store
        .reserve_quota(&scope, &op1, &req1)
        .await
        .expect("reserve_quota 1 retry");
    assert_eq!(res1_retry.id, res1.id);

    // Check usage
    let usage_servers = store
        .get_usage(&scope, &key_servers)
        .await
        .expect("get_usage servers");
    assert_eq!(usage_servers.in_use, 0);
    assert_eq!(usage_servers.reserved, 1);

    // Reservation 2: request 2 servers (exceeds limit 2 because 1 + 2 > 2) -> QuotaExceeded
    let op2 = format!("op-{}", Uuid::now_v7());
    let req2 = vec![ResourceAmount::new(key_servers.clone(), 2)];
    let quota_err = store.reserve_quota(&scope, &op2, &req2).await.unwrap_err();
    assert!(matches!(quota_err, StoreError::QuotaExceeded { .. }));

    // Commit reservation 1
    store
        .commit_reservation(&res1.id)
        .await
        .expect("commit_reservation");
    let committed_res = store
        .get_reservation_for_operation(&op1)
        .await
        .expect("get op1")
        .expect("some");
    assert_eq!(committed_res.state, ReservationState::Committed);

    // Release reservation 1
    store
        .release_reservation(&res1.id)
        .await
        .expect("release_reservation");
    let released_res = store
        .get_reservation_for_operation(&op1)
        .await
        .expect("get op1")
        .expect("some");
    assert_eq!(released_res.state, ReservationState::Released);

    // Re-reserving an already released operation fails with conflict
    let released_err = store.reserve_quota(&scope, &op1, &req1).await.unwrap_err();
    assert!(matches!(released_err, StoreError::ReservationConflict(_)));
}

pub async fn test_concurrent_finite_quota_limit_1<S: StoreUnderTest>(store: Arc<S>) {
    let proj = format!("proj-race-{}", Uuid::now_v7());
    let scope = OwnershipScope::new(ScopeId::new_unchecked(proj), ScopeKind::Project, None, None);
    let key = LimitKey::compute_servers();

    store
        .set_limit(&scope, &key, LimitValue::Maximum(1))
        .await
        .expect("set_limit 1");

    let num_tasks = 10;
    let mut handles = Vec::new();
    for _ in 0..num_tasks {
        let store = store.clone();
        let scope = scope.clone();
        let key = key.clone();
        let op_id = format!("op-race-{}", Uuid::now_v7());
        handles.push(tokio::spawn(async move {
            let req = vec![ResourceAmount::new(key, 1)];
            store.reserve_quota(&scope, &op_id, &req).await
        }));
    }

    let mut successes = 0;
    let mut quota_exceeded = 0;
    for handle in handles {
        match handle.await.expect("join handle") {
            Ok(_) => successes += 1,
            Err(StoreError::QuotaExceeded { .. }) => quota_exceeded += 1,
            Err(other) => panic!("unexpected error during quota race: {other:?}"),
        }
    }

    assert_eq!(
        successes, 1,
        "Exactly 1 reservation must succeed with limit=1 under race"
    );
    assert_eq!(
        quota_exceeded,
        num_tasks - 1,
        "All other concurrent requests must fail with QuotaExceeded"
    );
}

pub async fn test_concurrent_placement_allocation_fencing<S: StoreUnderTest>(store: Arc<S>) {
    let node_id = format!("node-race-{}", Uuid::now_v7());
    let inventories = vec![PlacementInventoryRecord {
        resource_class: "VCPU".to_owned(),
        total: 4,
        reserved: 0,
        allocation_ratio: 1.0,
        used: 0,
    }];
    let provider = store
        .register_provider(&node_id, &inventories)
        .await
        .expect("register_provider");

    let initial_gen = provider.generation;

    // Concurrently try to commit 2 allocations using the exact same generation
    let alloc1 = PlacementAllocationRecord {
        id: format!("alloc1-{}", Uuid::now_v7()),
        consumer_id: format!("consumer1-{}", Uuid::now_v7()),
        provider_id: provider.id.clone(),
        resources: vec![PlacementResourceRecord {
            resource_class: "VCPU".to_owned(),
            amount: 1,
        }],
    };
    let alloc2 = PlacementAllocationRecord {
        id: format!("alloc2-{}", Uuid::now_v7()),
        consumer_id: format!("consumer2-{}", Uuid::now_v7()),
        provider_id: provider.id.clone(),
        resources: vec![PlacementResourceRecord {
            resource_class: "VCPU".to_owned(),
            amount: 1,
        }],
    };

    let store1 = store.clone();
    let prov_id1 = provider.id.clone();
    let alloc1_clone = alloc1.clone();
    let h1 = tokio::spawn(async move {
        store1
            .commit_allocation(&prov_id1, initial_gen, &alloc1_clone)
            .await
    });

    let store2 = store.clone();
    let prov_id2 = provider.id.clone();
    let alloc2_clone = alloc2.clone();
    let h2 = tokio::spawn(async move {
        store2
            .commit_allocation(&prov_id2, initial_gen, &alloc2_clone)
            .await
    });

    let res1 = h1.await.expect("join h1");
    let res2 = h2.await.expect("join h2");

    let outcomes = [res1, res2];
    let successes = outcomes.iter().filter(|r| r.is_ok()).count();
    let conflicts = outcomes
        .iter()
        .filter(|r| matches!(r, Err(StoreError::PlacementStaleGeneration)))
        .count();

    assert_eq!(
        successes, 1,
        "Exactly 1 allocation must succeed for a given provider generation"
    );
    assert_eq!(
        conflicts, 1,
        "The concurrent competing allocation must fail with PlacementStaleGeneration"
    );

    // Stale generation attempt must fail with PlacementStaleGeneration
    let stale_alloc = PlacementAllocationRecord {
        id: format!("alloc-stale-{}", Uuid::now_v7()),
        consumer_id: format!("consumer-stale-{}", Uuid::now_v7()),
        provider_id: provider.id.clone(),
        resources: vec![PlacementResourceRecord {
            resource_class: "VCPU".to_owned(),
            amount: 1,
        }],
    };
    let stale_res = store.commit_allocation(&provider.id, 0, &stale_alloc).await;
    assert!(
        matches!(stale_res, Err(StoreError::PlacementStaleGeneration)),
        "Stale provider generation must be rejected"
    );
}

pub async fn test_duplicate_port_ip_mac_conflict<S: StoreUnderTest>(store: Arc<S>) {
    let proj = format!("proj-net-{}", Uuid::now_v7());
    let net_id = Uuid::now_v7();
    let net = NetworkRecord {
        id: net_id,
        project_id: proj.clone(),
        name: "test-net".to_owned(),
        status: "ACTIVE".to_owned(),
    };
    store.insert_network(&net).await.expect("insert_network");

    let subnet_id = Uuid::now_v7();
    let subnet = SubnetRecord {
        id: subnet_id,
        network_id: net_id,
        project_id: proj.clone(),
        name: "test-subnet".to_owned(),
        cidr: "192.168.1.0/24".to_owned(),
        gateway_ip: Ipv4Addr::from_str("192.168.1.1").unwrap(),
        allocation_start: Ipv4Addr::from_str("192.168.1.10").unwrap(),
        allocation_end: Ipv4Addr::from_str("192.168.1.200").unwrap(),
        ip_version: 4,
        enable_dhcp: true,
    };
    store.insert_subnet(&subnet).await.expect("insert_subnet");

    let port1_id = Uuid::now_v7();
    let port1 = PortRecord {
        id: port1_id,
        network_id: net_id,
        subnet_id: Some(subnet_id),
        project_id: proj.clone(),
        name: "port-1".to_owned(),
        fixed_ip: Ipv4Addr::from_str("192.168.1.50").unwrap(),
        mac_address: "fa:16:3e:00:11:22".to_owned(),
        binding_host: None,
        binding_state: None,
        binding_generation: 0,
        status: "ACTIVE".to_owned(),
    };
    store.insert_port(&port1).await.expect("insert port 1");

    // Insert port with duplicate IP
    let port2_id = Uuid::now_v7();
    let port2_dup_ip = PortRecord {
        id: port2_id,
        network_id: net_id,
        subnet_id: Some(subnet_id),
        project_id: proj.clone(),
        name: "port-2".to_owned(),
        fixed_ip: Ipv4Addr::from_str("192.168.1.50").unwrap(),
        mac_address: "fa:16:3e:00:11:33".to_owned(),
        binding_host: None,
        binding_state: None,
        binding_generation: 0,
        status: "ACTIVE".to_owned(),
    };
    let dup_ip_err = store.insert_port(&port2_dup_ip).await;
    assert!(
        dup_ip_err.is_err(),
        "Duplicate fixed IP on subnet must be rejected"
    );

    // Insert port with duplicate MAC
    let port3_id = Uuid::now_v7();
    let port3_dup_mac = PortRecord {
        id: port3_id,
        network_id: net_id,
        subnet_id: Some(subnet_id),
        project_id: proj.clone(),
        name: "port-3".to_owned(),
        fixed_ip: Ipv4Addr::from_str("192.168.1.51").unwrap(),
        mac_address: "fa:16:3e:00:11:22".to_owned(),
        binding_host: None,
        binding_state: None,
        binding_generation: 0,
        status: "ACTIVE".to_owned(),
    };
    let dup_mac_err = store.insert_port(&port3_dup_mac).await;
    assert!(
        dup_mac_err.is_err(),
        "Duplicate MAC address must be rejected"
    );
}

pub async fn test_operation_state_monotonicity<S: StoreUnderTest>(store: Arc<S>) {
    let res_id = Uuid::now_v7();
    let proj = format!("proj-{}", Uuid::now_v7());
    let res = ResourceRecord {
        id: res_id,
        kind: "compute_instance".to_owned(),
        project_id: proj,
        generation: 1,
        observed_generation: 0,
        desired_state: "active".to_owned(),
        observed_state: "building".to_owned(),
        provider_id: None,
    };
    store.insert_resource(&res).await.expect("insert_resource");

    let op_id = Uuid::now_v7();
    let op = OperationRecord {
        id: op_id,
        resource_id: res_id,
        kind: "lifecycle:create".to_owned(),
        state: OperationState::Succeeded,
        provider_operation_id: Some("prov-op-1".to_owned()),
        error_category: None,
        error_message: None,
    };
    store.insert_operation(&op).await.expect("insert_operation");

    // Attempting to regress terminal Succeeded state fails
    let regress_res = store
        .update_operation(
            op_id,
            OperationState::Running,
            Some("prov-op-2"),
            None,
            None,
        )
        .await;
    assert!(
        regress_res.is_err(),
        "Updating terminal Succeeded operation to Running must fail"
    );
}

pub async fn test_coordination_repository<S: StoreUnderTest>(store: Arc<S>) {
    let ctrl1 = ControllerId::new(format!("ctrl-{}", Uuid::now_v7()));
    let epoch1 = ControllerEpoch::new(format!("epoch-{}", Uuid::now_v7()));
    let ctrl2 = ControllerId::new(format!("ctrl-{}", Uuid::now_v7()));
    let epoch2 = ControllerEpoch::new(format!("epoch-{}", Uuid::now_v7()));

    // 1. Register controller session
    let session = ControllerSession {
        controller_id: ctrl1.clone(),
        controller_epoch: epoch1.clone(),
        started_at: String::new(),
        heartbeat_at: String::new(),
        lease_until: String::new(),
        software_version: "0.4.0-alpha.1".to_owned(),
        source_commit: "HEAD".to_owned(),
        state: ControllerState::Active,
    };
    store
        .register_controller_session(&session, std::time::Duration::from_secs(30))
        .await
        .expect("register_controller_session");

    let sessions = store
        .list_active_controller_sessions()
        .await
        .expect("list_active_controller_sessions");
    assert!(
        sessions
            .iter()
            .any(|s| s.controller_id == ctrl1 && s.controller_epoch == epoch1),
        "registered session must be in active sessions list"
    );

    // Heartbeat
    let hb = store
        .heartbeat_controller_session(&ctrl1, &epoch1, std::time::Duration::from_secs(30))
        .await
        .expect("heartbeat");
    assert!(hb, "heartbeat on active session must succeed");

    // 2. Initial work lease acquisition
    let work_key = format!("op:{}", Uuid::now_v7());
    let outcome = store
        .acquire_work_lease(
            &work_key,
            "operation",
            &ctrl1,
            &epoch1,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("acquire_work_lease");

    let lease = match outcome {
        LeaseAcquireOutcome::Acquired { lease } => {
            assert_eq!(lease.work_key, work_key);
            assert_eq!(lease.owner_controller_id, ctrl1);
            assert_eq!(lease.owner_controller_epoch, epoch1);
            assert_eq!(lease.fencing_token, 1);
            lease
        }
        LeaseAcquireOutcome::Busy { .. } => panic!("first acquire must succeed"),
    };

    // Inspect
    let inspected = store
        .inspect_work_lease(&work_key)
        .await
        .expect("inspect_work_lease")
        .expect("lease must exist");
    assert_eq!(inspected, lease);

    // 3. Same owner re-acquisition preserves fencing token
    let reacquired = store
        .acquire_work_lease(
            &work_key,
            "operation",
            &ctrl1,
            &epoch1,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("reacquire_work_lease");
    match reacquired {
        LeaseAcquireOutcome::Acquired { lease: re_lease } => {
            assert_eq!(
                re_lease.fencing_token, 1,
                "re-acquisition by same owner must not bump fencing token"
            );
        }
        _ => panic!("same owner reacquire must succeed"),
    }

    // 4. Renewal by owner
    let renewed = store
        .renew_work_lease(
            &work_key,
            &ctrl1,
            &epoch1,
            1,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("renew_work_lease");
    assert!(renewed, "valid renewal must return true");

    // Renewal with stale fencing token fails
    let stale_renew = store
        .renew_work_lease(
            &work_key,
            &ctrl1,
            &epoch1,
            99,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("stale renew");
    assert!(!stale_renew, "stale fencing token renewal must fail");

    // 5. Competing controller sees Busy
    let busy_outcome = store
        .acquire_work_lease(
            &work_key,
            "operation",
            &ctrl2,
            &epoch2,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("competing acquire");
    match busy_outcome {
        LeaseAcquireOutcome::Busy {
            owner_controller_id,
            owner_controller_epoch,
            fencing_token,
            lease_created_at,
            lease_until,
        } => {
            assert_eq!(owner_controller_id, ctrl1);
            assert_eq!(owner_controller_epoch, epoch1);
            assert_eq!(fencing_token, 1);
            assert!(!lease_created_at.trim().is_empty());
            assert!(!lease_until.trim().is_empty());
        }
        _ => panic!("competing controller must see Busy on active lease"),
    }

    // 6. Expired lease takeover atomically increments fencing token
    let expire_key = format!("op-expire:{}", Uuid::now_v7());
    let exp_outcome1 = store
        .acquire_work_lease(
            &expire_key,
            "operation",
            &ctrl1,
            &epoch1,
            std::time::Duration::from_millis(500),
        )
        .await
        .expect("acquire expire lease");
    match exp_outcome1 {
        LeaseAcquireOutcome::Acquired { lease } => {
            assert_eq!(lease.fencing_token, 1);
        }
        _ => panic!("acquire expire lease must succeed"),
    }

    // Wait for expiration
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;

    // Takeover by ctrl2
    let exp_outcome2 = store
        .acquire_work_lease(
            &expire_key,
            "operation",
            &ctrl2,
            &epoch2,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("takeover expired lease");
    match exp_outcome2 {
        LeaseAcquireOutcome::Acquired { lease } => {
            assert_eq!(lease.owner_controller_id, ctrl2);
            assert_eq!(
                lease.fencing_token, 2,
                "takeover must increment fencing token (1 -> 2)"
            );
        }
        _ => panic!("takeover on expired lease must succeed"),
    }

    // Old owner ctrl1 tries to renew with old fence 1 -> rejected!
    let old_renew = store
        .renew_work_lease(
            &expire_key,
            &ctrl1,
            &epoch1,
            1,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("old renew");
    assert!(!old_renew, "old owner must be fenced after takeover");

    // Old owner ctrl1 tries to release with old fence 1 -> rejected!
    let old_release = store
        .release_work_lease(&expire_key, &ctrl1, &epoch1, 1)
        .await
        .expect("old release");
    assert!(!old_release, "old owner release must be rejected");

    // Current owner ctrl2 releases cleanly
    let new_release = store
        .release_work_lease(&expire_key, &ctrl2, &epoch2, 2)
        .await
        .expect("new release");
    assert!(new_release, "current owner release must succeed");

    let after_release = store
        .inspect_work_lease(&expire_key)
        .await
        .expect("inspect after release");
    assert!(after_release.is_none(), "released lease must be removed");

    // Reacquisition after release must not reset the fencing generation. The
    // active lease row is removable, but its authority history is durable.
    let released_key = format!("op-release-reacquire:{}", Uuid::now_v7());
    let first = store
        .acquire_work_lease(
            &released_key,
            "operation",
            &ctrl1,
            &epoch1,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("initial release/reacquire lease");
    let first_token = match first {
        LeaseAcquireOutcome::Acquired { lease } => lease.fencing_token,
        LeaseAcquireOutcome::Busy { .. } => panic!("initial lease must succeed"),
    };
    assert_eq!(first_token, 1);
    assert!(
        store
            .release_work_lease(&released_key, &ctrl1, &epoch1, first_token)
            .await
            .expect("release lease")
    );
    let second = store
        .acquire_work_lease(
            &released_key,
            "operation",
            &ctrl2,
            &epoch2,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("reacquire released lease");
    match second {
        LeaseAcquireOutcome::Acquired { lease } => {
            assert_eq!(lease.fencing_token, 2);
        }
        LeaseAcquireOutcome::Busy { .. } => panic!("reacquire must succeed"),
    }

    // Graceful relinquish keeps the active row's fencing generation, so a
    // clean A -> B -> C handoff is strictly monotonic too.
    let handoff_key = format!("op-clean-handoff:{}", Uuid::now_v7());
    let handoff_a = match store
        .acquire_work_lease(
            &handoff_key,
            "fabric_reconciliation",
            &ctrl1,
            &epoch1,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("acquire clean handoff A")
    {
        LeaseAcquireOutcome::Acquired { lease } => lease,
        LeaseAcquireOutcome::Busy { .. } => panic!("first handoff lease must succeed"),
    };
    assert_eq!(handoff_a.fencing_token, 1);
    assert!(
        store
            .relinquish_work_lease_preserving_fence(
                &handoff_key,
                &ctrl1,
                &epoch1,
                handoff_a.fencing_token,
            )
            .await
            .expect("relinquish A")
    );
    let handoff_b = match store
        .acquire_work_lease(
            &handoff_key,
            "fabric_reconciliation",
            &ctrl2,
            &epoch2,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("acquire clean handoff B")
    {
        LeaseAcquireOutcome::Acquired { lease } => lease,
        LeaseAcquireOutcome::Busy { .. } => panic!("relinquished B lease must be acquirable"),
    };
    assert_eq!(handoff_b.fencing_token, 2);
    assert!(
        store
            .relinquish_work_lease_preserving_fence(
                &handoff_key,
                &ctrl2,
                &epoch2,
                handoff_b.fencing_token,
            )
            .await
            .expect("relinquish B")
    );
    let handoff_c = match store
        .acquire_work_lease(
            &handoff_key,
            "fabric_reconciliation",
            &ctrl1,
            &epoch1,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("acquire clean handoff C")
    {
        LeaseAcquireOutcome::Acquired { lease } => lease,
        LeaseAcquireOutcome::Busy { .. } => panic!("relinquished C lease must be acquirable"),
    };
    assert_eq!(handoff_c.fencing_token, 3);

    // Expiry also fences the same controller identity. An owner cannot renew
    // an already-expired generation merely by reusing its ID and epoch.
    let expired_same_owner_key = format!("op-expired-same-owner:{}", Uuid::now_v7());
    let first_same_owner = store
        .acquire_work_lease(
            &expired_same_owner_key,
            "operation",
            &ctrl1,
            &epoch1,
            std::time::Duration::from_millis(500),
        )
        .await
        .expect("acquire short same-owner lease");
    assert!(
        matches!(first_same_owner, LeaseAcquireOutcome::Acquired { lease } if lease.fencing_token == 1)
    );
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let same_owner_after_expiry = store
        .acquire_work_lease(
            &expired_same_owner_key,
            "operation",
            &ctrl1,
            &epoch1,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("same owner reacquires only with a new fence");
    assert!(
        matches!(same_owner_after_expiry, LeaseAcquireOutcome::Acquired { lease } if lease.fencing_token == 2)
    );

    // 7. Drain controller session
    let drain_res = store
        .drain_controller_session(&ctrl1, &epoch1)
        .await
        .expect("drain_controller_session");
    assert!(drain_res, "drain session must succeed");

    let sessions_after_drain = store
        .list_active_controller_sessions()
        .await
        .expect("list active sessions after drain");
    assert!(
        !sessions_after_drain
            .iter()
            .any(|s| s.controller_id == ctrl1 && s.controller_epoch == epoch1),
        "drained session must not appear in active sessions list"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::port::durable::NetworkPlanWorkRepository;
    use crate::port::durable::OperationRepository;
    use crate::port::durable::ResourceRepository;
    use crate::{PostgresStore, SqliteStore};
    use sqlx::{Connection, postgres::PgConnection};

    async fn prepare_shared_postgres_test_database(database_url: &str) -> Option<PgConnection> {
        super::assert_destructive_postgres_test_database(database_url)
            .expect("destructive PostgreSQL test database must have the expected purpose");
        let mut connection = PgConnection::connect(database_url).await.ok()?;
        super::acquire_shared_postgres_test_database_lock(&mut connection)
            .await
            .ok()?;
        sqlx::query("DROP SCHEMA IF EXISTS public CASCADE")
            .execute(&mut connection)
            .await
            .ok()?;
        sqlx::query("CREATE SCHEMA public")
            .execute(&mut connection)
            .await
            .ok()?;
        Some(connection)
    }

    #[test]
    fn destructive_database_guard_rejects_campaign_and_accepts_distinct_test_purposes() {
        let campaign = "o3k_pp5_s5_990924025";
        let workspace = "o3k_workspace_test_990924025";
        let endpoint = "o3k_endpoint_test_990924025";
        assert_ne!(campaign, workspace);
        assert_ne!(campaign, endpoint);
        assert_ne!(workspace, endpoint);
        assert!(
            super::assert_destructive_postgres_test_database_name(campaign, "workspace").is_err()
        );
        assert!(
            super::assert_destructive_postgres_test_database_name(workspace, "workspace").is_ok()
        );
        assert!(
            super::assert_destructive_postgres_test_database_name(endpoint, "endpoint").is_ok()
        );
        assert!(
            super::assert_destructive_postgres_test_database_name(workspace, "endpoint").is_err()
        );
    }

    #[tokio::test]
    async fn test_sqlite_conformance() {
        let store = Arc::new(SqliteStore::connect("sqlite::memory:").await.unwrap());
        run_all_conformance_tests(store).await;
    }

    #[tokio::test]
    async fn test_postgres_conformance() {
        // A configured backend is a requirement, not a hint. The whole point of
        // this arm is to prove the PostgreSQL adapter, so an unreachable
        // server must fail the suite when the backend was explicitly
        // configured — otherwise `cargo test -p o3k-store` passes without ever
        // exercising PostgreSQL. Only the unconfigured local default may skip.
        let Some(db_url) = std::env::var("O3K_DATABASE_URL").ok() else {
            eprintln!("Skipping test_postgres_conformance: O3K_DATABASE_URL unavailable");
            return;
        };
        let Some(_database_guard) = prepare_shared_postgres_test_database(&db_url).await else {
            panic!(
                "O3K_DATABASE_URL is configured but the PostgreSQL conformance database \
                 could not be prepared; the PostgreSQL adapter is unproven"
            );
        };
        let store = PostgresStore::connect(&db_url)
            .await
            .expect("connect to Postgres");
        store
            .clean_tables_for_testing()
            .await
            .expect("clean tables");
        run_all_conformance_tests(Arc::new(store)).await;
    }

    /// Process-restart shape for the terminalization pair (issue #1041):
    /// terminalize, drop every in-memory handle, reopen the same durable
    /// file, and prove the terminal state is stable and an equivalent replay
    /// stays a no-op. A restarted control plane must see exactly what the
    /// crashed one committed — both halves or neither.
    #[tokio::test]
    async fn test_sqlite_lifecycle_terminalization_survives_store_reopen() {
        let path = std::env::temp_dir().join(format!(
            "o3k-terminalization-reopen-{}-{}.sqlite",
            std::process::id(),
            Uuid::now_v7()
        ));
        let _ = std::fs::remove_file(&path);
        let store = crate::testkit::open_file(&path).await.unwrap();
        let res_id = Uuid::now_v7();
        let proj = format!("proj-{}", Uuid::now_v7());
        store
            .insert_resource(&ResourceRecord {
                id: res_id,
                kind: "compute_instance".to_owned(),
                project_id: proj,
                generation: 1,
                observed_generation: 0,
                desired_state: "active".to_owned(),
                observed_state: "ACTIVE".to_owned(),
                provider_id: Some("prov-res".to_owned()),
            })
            .await
            .unwrap();
        let op_id = Uuid::now_v7();
        store
            .insert_operation(&OperationRecord {
                id: op_id,
                resource_id: res_id,
                kind: "lifecycle:delete".to_owned(),
                state: OperationState::Pending,
                provider_operation_id: None,
                error_category: None,
                error_message: None,
            })
            .await
            .unwrap();
        let terminalization = LifecycleTerminalization {
            operation_id: op_id,
            terminal_state: OperationState::Succeeded,
            provider_operation_id: Some("prov-op"),
            error_category: None,
            error_message: None,
            resource_id: res_id,
            expected_generation: 1,
            desired_state: "active",
            observed_state: "DELETED",
            observed_generation: 1,
            provider_id: Some("prov-res"),
        };
        store
            .terminalize_lifecycle(&terminalization)
            .await
            .expect("terminalize before reopen");
        drop(store);

        // The process restarts: only the durable file survives.
        let reopened = crate::testkit::open_file(&path).await.unwrap();
        let (op, resource) = reopened
            .terminalize_lifecycle(&terminalization)
            .await
            .expect("replay after reopen");
        assert_eq!(op.id, op_id);
        assert_eq!(op.state, OperationState::Succeeded);
        assert_eq!(resource.id, res_id);
        assert_eq!(
            resource.generation, 2,
            "replay after restart must not re-apply"
        );
        assert_eq!(resource.observed_state, "DELETED");
        assert_eq!(resource.observed_generation, 1);
        let _ = std::fs::remove_file(&path);
    }

    /// PostgreSQL lane for the issue-#1041 terminalization semantics: real
    /// concurrency against a real server, proving the atomic pair, the
    /// exactly-once application, and the stale-write rollback hold under the
    /// production engine's locking, not only SQLite's.
    ///
    /// Fails closed: a requested PostgreSQL regression with `O3K_DATABASE_URL`
    /// unset or the host unreachable panics rather than silently skipping
    /// (the `pp4_endpoint_lifecycle` PostgreSQL pattern).
    #[tokio::test]
    #[ignore = "requires O3K_DATABASE_URL (PostgreSQL)"]
    async fn test_postgres_lifecycle_terminalization_regression() {
        let db_url = std::env::var("O3K_DATABASE_URL").unwrap_or_else(|_| {
            panic!("O3K_DATABASE_URL must be set to run the PostgreSQL terminalization regression")
        });
        let Some(_database_guard) = prepare_shared_postgres_test_database(&db_url).await else {
            panic!(
                "O3K_DATABASE_URL is configured but the PostgreSQL conformance database \
                 could not be prepared; the PostgreSQL terminalization regression is unproven"
            );
        };
        let store = PostgresStore::connect(&db_url)
            .await
            .expect("connect to the configured PostgreSQL conformance database");
        store
            .clean_tables_for_testing()
            .await
            .expect("clean the PostgreSQL conformance tables at test start");
        test_durable_store_lifecycle_terminalization(Arc::new(store)).await;
    }

    #[tokio::test]
    async fn sqlite_network_plan_work_is_idempotent_cas_and_reopenable() {
        use crate::{NetworkPlanWorkRecord, NetworkPlanWorkState};
        let path =
            std::env::temp_dir().join(format!("o3k-network-plan-work-{}.db", Uuid::new_v4()));
        let work = NetworkPlanWorkRecord {
            command_id: Uuid::new_v4().to_string(),
            operation_id: Uuid::new_v4(),
            idempotency_key: "work-key".into(),
            target_host_id: "host-a".into(),
            target_agent_id: "agent-a".into(),
            target_agent_epoch: "epoch-1".into(),
            controller_id: "controller".into(),
            controller_epoch: "epoch-c".into(),
            fencing_token: 7,
            deadline_unix_ms: 9_000,
            fingerprint_sha256: "fp".into(),
            snapshot: br#"{"command":"opaque"}"#.to_vec(),
            state: NetworkPlanWorkState::Pending,
            revision: 0,
            outcome: None,
        };
        let store = SqliteStore::connect_file(&path).await.unwrap();
        let mut invalid_initial = work.clone();
        invalid_initial.revision = 1;
        assert!(invalid_initial.validate().is_err());
        assert!(
            store
                .insert_network_plan_work(&invalid_initial)
                .await
                .is_err()
        );
        assert_eq!(store.insert_network_plan_work(&work).await.unwrap(), work);
        assert_eq!(store.insert_network_plan_work(&work).await.unwrap(), work);
        let mut conflicting_replay = work.clone();
        conflicting_replay.snapshot.push(b'!');
        assert!(matches!(
            store.insert_network_plan_work(&conflicting_replay).await,
            Err(crate::StoreError::Corrupt(_))
        ));
        assert!(!NetworkPlanWorkState::Succeeded.can_transition_to(NetworkPlanWorkState::Running));
        assert!(NetworkPlanWorkState::Pending.can_transition_to(NetworkPlanWorkState::Pending));
        let updated = store
            .update_network_plan_work(
                &work.command_id,
                0,
                NetworkPlanWorkState::UnknownOutcome,
                Some(b"observed"),
            )
            .await
            .unwrap();
        assert_eq!(updated.revision, 1);
        assert!(
            store
                .update_network_plan_work(
                    &work.command_id,
                    0,
                    NetworkPlanWorkState::Succeeded,
                    None
                )
                .await
                .is_err()
        );
        let terminal = store
            .update_network_plan_work(
                &work.command_id,
                1,
                NetworkPlanWorkState::Succeeded,
                Some(b"done"),
            )
            .await
            .unwrap();
        assert!(
            store
                .update_network_plan_work(
                    &work.command_id,
                    terminal.revision,
                    NetworkPlanWorkState::Retryable,
                    None,
                )
                .await
                .is_err()
        );
        drop(store);
        let reopened = SqliteStore::connect_file(&path).await.unwrap();
        assert_eq!(
            reopened
                .get_network_plan_work(&work.command_id)
                .await
                .unwrap(),
            terminal
        );
        assert_eq!(
            reopened
                .list_unresolved_network_plan_work()
                .await
                .unwrap()
                .len(),
            0
        );
        let _ = std::fs::remove_file(path);
    }
}
