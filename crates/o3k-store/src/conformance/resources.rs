#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use uuid::Uuid;

use crate::ResourceRecord;

use super::StoreUnderTest;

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
