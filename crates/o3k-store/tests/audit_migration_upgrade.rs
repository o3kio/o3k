#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::borrow::Cow;

use o3k_kernel::{AuditQuery, DurableAuditRepository, OwnershipScope, ScopeId, ScopeKind};
use o3k_store::{AuditEventRecord, AuditRepository, O3kStore, SqliteStore};
use sqlx::sqlite::SqlitePoolOptions;

fn event(id: &str, scope: &str, kind: &str) -> AuditEventRecord {
    AuditEventRecord {
        event_id: id.into(),
        timestamp: format!("2026-01-01T00:00:{id}Z"),
        request_id: format!("request-{id}"),
        audit_id: format!("audit-{id}"),
        principal_id: "principal-a".into(),
        principal_kind: "user".into(),
        effective_scope: scope.into(),
        effective_scope_kind: kind.into(),
        service: "compute".into(),
        action: "compute:read".into(),
        resource_type: Some("compute:server".into()),
        resource_id: Some(format!("resource-{id}")),
        owner_scope: Some(scope.into()),
        owner_scope_kind: Some(kind.into()),
        operation_id: None,
        outcome: "succeeded".into(),
        reason_category: Some("ok".into()),
    }
}

fn query(scope: &str, kind: ScopeKind) -> AuditQuery {
    AuditQuery {
        scope: OwnershipScope::new(ScopeId::new_unchecked(scope), kind, None, None),
        after_event_id: None,
        event_id: None,
        limit: 10,
        service: None,
        action: None,
        outcome: None,
        resource_type: None,
        resource_id: None,
        operation_id: None,
        principal_id: None,
        request_id: None,
        audit_id: None,
        from_timestamp: None,
        until_timestamp: None,
    }
}

#[tokio::test]
async fn sqlite_pre_audit_schema_upgrades_without_losing_existing_state() {
    let path =
        std::env::temp_dir().join(format!("o3k-audit-migration-{}.db", uuid::Uuid::now_v7()));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let pool = SqlitePoolOptions::new().connect(&url).await.unwrap();
    let all = sqlx::migrate!("./migrations");
    let legacy = sqlx::migrate::Migrator {
        migrations: Cow::Owned(
            all.migrations
                .iter()
                .filter(|migration| migration.version < 66)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    legacy.run(&pool).await.unwrap();
    sqlx::query("INSERT INTO resources (id,kind,project_id,generation,observed_generation,desired_state,observed_state) VALUES ('migration-resource','compute:server','project-a',1,0,'ACTIVE','UNKNOWN')")
        .execute(&pool).await.unwrap();
    // A row written before scope-kind persistence existed. Its scope id is
    // literally `system`, which must upgrade as project scope, never System.
    sqlx::query("INSERT INTO audit_events (event_id,timestamp,request_id,audit_id,principal_id,principal_kind,effective_scope,service,action,resource_type,resource_id,owner_scope,operation_id,outcome,reason_category) VALUES ('legacy-event','2026-01-01T00:00:01Z','request-legacy','audit-legacy','principal-a','user','system','compute','compute:read','compute:server','resource-legacy','system',NULL,'succeeded','ok')")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let store = SqliteStore::connect_file(&path).await.unwrap();
    let legacy_row = store
        .get_audit_event("system", "legacy-event")
        .await
        .unwrap();
    assert_eq!(legacy_row.effective_scope_kind, "project");
    assert_eq!(legacy_row.owner_scope, Some("system".into()));
    // Owner kind was not persisted before this migration; the unified reader
    // reconstructs it as project when absent.
    assert_eq!(legacy_row.owner_scope_kind, None);

    let project_event = event("migration-event", "project-a", "project");
    store.insert_audit_event(&project_event).await.unwrap();
    assert_eq!(
        store
            .get_audit_event("project-a", "migration-event")
            .await
            .unwrap(),
        project_event
    );

    // Typed System-scope event with the same scope id (`system`) coexists
    // without colliding with the upgraded project-scoped legacy row.
    let system_event = event("system-event", "system", "system");
    store.insert_audit_event(&system_event).await.unwrap();
    let unified = O3kStore::Sqlite(store.clone());
    let project_page = unified
        .page(&query("system", ScopeKind::Project))
        .await
        .unwrap();
    assert_eq!(
        project_page
            .events
            .iter()
            .map(|event| event.event_id.as_str())
            .collect::<Vec<_>>(),
        ["legacy-event"]
    );
    assert_eq!(
        project_page.events[0].effective_scope.kind(),
        ScopeKind::Project
    );
    assert_eq!(
        project_page.events[0]
            .owner_scope
            .as_ref()
            .map(|scope| scope.kind()),
        Some(ScopeKind::Project)
    );
    let system_page = unified
        .page(&query("system", ScopeKind::System))
        .await
        .unwrap();
    assert_eq!(
        system_page
            .events
            .iter()
            .map(|event| event.event_id.as_str())
            .collect::<Vec<_>>(),
        ["system-event"]
    );
    assert_eq!(
        system_page.events[0].effective_scope.kind(),
        ScopeKind::System
    );
    drop(unified);
    drop(store);

    let reopened = SqliteStore::connect_file(&path).await.unwrap();
    assert!(
        reopened
            .get_audit_event("project-a", "migration-event")
            .await
            .is_ok()
    );
    assert_eq!(
        reopened
            .get_audit_event("system", "legacy-event")
            .await
            .unwrap()
            .effective_scope_kind,
        "project"
    );
    assert!(matches!(
        reopened.get_audit_event("system", "system-event").await,
        Err(o3k_store::StoreError::ResourceNotFound)
    ));
    let _ = std::fs::remove_file(path);
}
