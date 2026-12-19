//! Real-process tenant role authorization regression for issue #1352.
//!
//! Starts a real `o3kd` subprocess over a durable store, seeds three
//! independent project principals with only the bounded `reader`, `member`,
//! or `admin` role, and exercises the OpenStack-compatible Nova endpoints over
//! real password-authenticated tokens:
//!
//! * `reader` can read flavors/keypairs but cannot mutate them;
//! * `member` can mutate tenant resources (keypair import/delete) but cannot
//!   create or delete administrative catalog flavors;
//! * `admin` can create and delete flavors and still reads through the bounded
//!   role hierarchy;
//! * a project literally identified as `system` remains project scope and
//!   cannot authorize the system-only operator diagnostics route.
#![cfg(unix)]
#![allow(clippy::expect_used, clippy::panic)]

use o3k_store::CanonicalNetworkRepository;
use o3k_store::CanonicalRealmRepository;
use o3k_store::ResourceRepository;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use o3k_kernel::{
    LimitKey, LimitValue, MeterObservation, MeteringRepository, OwnershipScope, ScopeId, ScopeKind,
};
use o3k_store::{
    AuditEventRecord, CanonicalAddressRealmRecord, CanonicalNetworkRecord, IdentityRepository,
    O3kStore, QuotaRepository, ResourceRecord, StorageRepository, VolumeRecord,
};
use serde_json::{Value, json};
use uuid::Uuid;

const BOOTSTRAP_PASSWORD: &str = "tenant-role-process-bootstrap-password";
const SIGNING_KEY: &str = "tenant-role-process-signing-key-0123456789abcdef";
const PROJECT_ID: &str = "role-test-project";
const USER_PASSWORD: &str = "tenant-role-process-user-password";
const PUBLIC_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBJuQvak7YBzsbN71EyvJnDK8pODWM1Ox/3wO3tT8Adj tenant-role-test";

type Error = Box<dyn std::error::Error + Send + Sync>;

struct ProcessGuard {
    child: Option<Child>,
    log_path: PathBuf,
}

impl ProcessGuard {
    fn spawn(
        root: &Path,
        address: std::net::SocketAddr,
        db_path: &Path,
        testlab_flavors: bool,
    ) -> Result<Self, Error> {
        let log_path = root.join("o3kd.log");
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_o3kd"));
        command
            .args([
                "--provider",
                "fake",
                "--listen-addr",
                &address.to_string(),
                "--data-dir",
                root.to_str().ok_or("non-utf8 data dir")?,
                "--log-filter",
                "info",
            ])
            .env("O3K_BOOTSTRAP_PASSWORD", BOOTSTRAP_PASSWORD)
            .env("O3K_TOKEN_SIGNING_KEY", SIGNING_KEY)
            .env("O3K_DATABASE_ID", format!("sqlite:{}", db_path.display()))
            .stdout(Stdio::from(log_file.try_clone()?))
            .stderr(Stdio::from(log_file))
            .env_remove("O3K_TESTLAB_BOOTSTRAP_FLAVORS");
        if testlab_flavors {
            command.env("O3K_TESTLAB_BOOTSTRAP_FLAVORS", "enabled");
        }
        Ok(Self {
            child: Some(command.spawn()?),
            log_path,
        })
    }

    fn child_mut(&mut self) -> Result<&mut Child, Error> {
        self.child
            .as_mut()
            .ok_or_else(|| "o3kd process guard already disarmed".into())
    }

    async fn wait_healthy(&mut self, address: std::net::SocketAddr) -> Result<(), Error> {
        let client = reqwest::Client::new();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = self.child_mut()?.try_wait()? {
                return Err(format!("o3kd exited during startup: {status}").into());
            }
            if let Ok(response) = client.get(format!("http://{address}/healthz")).send().await
                && response.status().is_success()
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                let tail = std::fs::read(&self.log_path)
                    .map(|bytes| {
                        let start = bytes.len().saturating_sub(8192);
                        String::from_utf8_lossy(&bytes[start..]).into_owned()
                    })
                    .unwrap_or_else(|_| "<o3kd log unreadable>".to_owned());
                return Err(format!("o3kd did not become healthy; log tail:\n{tail}").into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn stop(&mut self) -> Result<(), Error> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    return Err(format!("o3kd did not exit cleanly on SIGTERM: {status}").into());
                }
                return Ok(());
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("o3kd did not stop after SIGTERM".into());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if matches!(child.try_wait(), Ok(Some(_))) {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

async fn seed_role_principals(db_path: &Path) -> Result<(), Error> {
    let store = O3kStore::connect_sqlite_file(db_path).await?;
    let now = chrono::Utc::now().to_rfc3339();
    let password_hash =
        o3k_identity::PasswordHash::derive_with_iterations_for_testing(USER_PASSWORD, 1_000)?
            .encoded()
            .to_owned();
    for (id, name) in [
        ("role-reader", "role-reader"),
        ("role-member", "role-member"),
        ("role-admin", "role-admin"),
        ("role-service", "role-service"),
    ] {
        store
            .insert_keystone_user(&o3k_store::KeystoneUserRecord {
                id: id.to_owned(),
                domain_id: "default".to_owned(),
                name: name.to_owned(),
                password_hash: password_hash.clone(),
                email: None,
                enabled: true,
                created_at: now.clone(),
            })
            .await?;
    }
    for (id, name) in [(PROJECT_ID, "role-test-project"), ("system", "system")] {
        store
            .insert_keystone_project(&o3k_store::KeystoneProjectRecord {
                id: id.to_owned(),
                domain_id: "default".to_owned(),
                name: name.to_owned(),
                description: Some("tenant role process fixture".to_owned()),
                enabled: true,
                created_at: now.clone(),
            })
            .await?;
    }
    for (id, user_id, project_id, role_id) in [
        (
            "assignment-role-reader",
            "role-reader",
            PROJECT_ID,
            "reader",
        ),
        (
            "assignment-role-member",
            "role-member",
            PROJECT_ID,
            "member",
        ),
        ("assignment-role-admin", "role-admin", PROJECT_ID, "admin"),
        (
            "assignment-role-member-system",
            "role-member",
            "system",
            "member",
        ),
        (
            "assignment-role-service-system",
            "role-service",
            "system",
            "service",
        ),
    ] {
        store
            .insert_keystone_role_assignment(&o3k_store::KeystoneRoleAssignmentRecord {
                id: id.to_owned(),
                user_id: user_id.to_owned(),
                project_id: project_id.to_owned(),
                role_id: role_id.to_owned(),
                created_at: now.clone(),
            })
            .await?;
    }
    Ok(())
}

async fn seed_system_operator_token(db_path: &Path) -> Result<String, Error> {
    let store = O3kStore::connect_sqlite_file(db_path).await?;
    let now = chrono::Utc::now().to_rfc3339();
    let trusted_issuer_id = "tenant-role-operator-issuer".to_owned();
    let issuer = "https://idp.tenant-role.example.test".to_owned();
    let subject = "tenant-role-system-operator".to_owned();
    store
        .insert_federated_binding(&o3k_store::FederatedBindingRecord {
            id: "tenant-role-operator-binding".to_owned(),
            trusted_issuer_id: trusted_issuer_id.clone(),
            issuer: issuer.clone(),
            subject: subject.clone(),
            principal_id: "bootstrap-user".to_owned(),
            principal_type: "user".to_owned(),
            enabled: true,
            created_at: now.clone(),
            updated_at: now.clone(),
        })
        .await?;
    store
        .insert_operator_assignment(&o3k_store::OperatorAssignmentRecord {
            id: "tenant-role-system-operator-assignment".to_owned(),
            user_id: "bootstrap-user".to_owned(),
            profile: "operator-console".to_owned(),
            enabled: true,
            created_at: now.clone(),
            updated_at: now,
        })
        .await?;
    let repository: std::sync::Arc<dyn IdentityRepository> = std::sync::Arc::new(store);
    let identity_service = o3k_identity::TokenService::load(
        repository,
        o3k_identity::Secret::new(SIGNING_KEY.to_owned()),
        Duration::from_secs(60 * 60),
    )
    .await?;
    let identity = o3k_identity::oidc::ValidatedExternalIdentity {
        trusted_issuer_id,
        issuer,
        subject,
        expires_at: u64::MAX,
    };
    let (minted, response) =
        identity_service.issue_federated_system(&identity, std::time::SystemTime::now())?;
    if response.token.system().is_none() || response.token.project().is_some() {
        return Err("system operator fixture did not mint a typed system token".into());
    }
    Ok(minted)
}

struct SeededScopeResources {
    project_system: (Uuid, Uuid, Uuid),
    role_test_project: (Uuid, Uuid, Uuid),
    foreign_flavor_id: Uuid,
    meter_base_ms: i64,
}

async fn seed_project_resources(
    store: &O3kStore,
    project_id: &str,
    name: &str,
) -> Result<(Uuid, Uuid, Uuid), Error> {
    let server_id = Uuid::now_v7();
    let create_intent = o3k_provider::CreateInstanceRequest {
        operation_id: Uuid::now_v7(),
        o3k_server_id: server_id,
        project_id: project_id.to_owned(),
        name: format!("{name}-server"),
        vcpus: 1,
        memory_mib: 512,
        flavor_id: Uuid::from_u128(1).to_string(),
        disk_gib: 10,
        image_id: Some("image-a".to_owned()),
        key_name: None,
        keypair_id: None,
        network_ids: Vec::new(),
        placement_provider_id: None,
        placement_allocation_id: None,
        config_drive: None,
        idempotency_key: format!("create:{server_id}"),
    };
    store
        .insert_resource(&ResourceRecord {
            id: server_id,
            kind: "compute_instance".to_owned(),
            project_id: project_id.to_owned(),
            generation: 1,
            observed_generation: 1,
            desired_state: serde_json::to_string(&create_intent)?,
            observed_state: "ACTIVE".to_owned(),
            provider_id: None,
        })
        .await?;

    let volume_id = Uuid::now_v7();
    store
        .insert_resource(&ResourceRecord {
            id: volume_id,
            kind: "volume".to_owned(),
            project_id: project_id.to_owned(),
            generation: 1,
            observed_generation: 1,
            desired_state: "{}".to_owned(),
            observed_state: "available".to_owned(),
            provider_id: None,
        })
        .await?;
    store
        .insert_volume(&VolumeRecord {
            volume: o3k_domain::Volume {
                id: o3k_domain::VolumeId::from_uuid(volume_id),
                project_id: project_id.to_owned(),
                name: format!("{name}-volume"),
                description: String::new(),
                metadata: Default::default(),
                availability_zone: None,
                size_bytes: 1024 * 1024,
                volume_type: "lvm".to_owned(),
                backend_id: "local".to_owned(),
                execution_scope: o3k_domain::StorageExecutionScope::Host("local".to_owned()),
                state: o3k_domain::VolumeState::Available,
                generation: 1,
                operation_id: None,
                provider_reference: None,
            },
            created_at: "2026-09-11T00:00:00.000".to_owned(),
        })
        .await?;

    let network_id = Uuid::now_v7();
    let realm_id = Uuid::now_v7();
    store
        .insert_canonical_network(&CanonicalNetworkRecord {
            id: network_id,
            project_id: project_id.to_owned(),
            name: format!("{name}-network"),
            admin_state_up: true,
            generation: 1,
            state: "active".to_owned(),
        })
        .await?;
    store
        .insert_canonical_realm(&CanonicalAddressRealmRecord {
            id: realm_id,
            network_id,
            project_id: project_id.to_owned(),
            prefix: "10.90.0.0/24".to_owned(),
            overlapping_prefixes: false,
            generation: 1,
            state: "active".to_owned(),
        })
        .await?;

    Ok((server_id, volume_id, realm_id))
}

async fn seed_native_scope_fixtures(db_path: &Path) -> Result<SeededScopeResources, Error> {
    let store = O3kStore::connect_sqlite_file(db_path).await?;
    let project_system = seed_project_resources(&store, "system", "system-project").await?;
    let role_test_project = seed_project_resources(&store, PROJECT_ID, "role-test-project").await?;

    // A flavor owned by the project literally named "system", used to prove
    // foreign-resource concealment without depending on TestLab bootstrap.
    let foreign_flavor_id = Uuid::now_v7();
    store
        .insert_resource(&ResourceRecord {
            id: foreign_flavor_id,
            kind: "compute_flavor".to_owned(),
            project_id: "system".to_owned(),
            generation: 1,
            observed_generation: 1,
            desired_state: json!({
                "id": foreign_flavor_id,
                "name": "foreign-system-flavor",
                "vcpus": 1,
                "ram_mib": 512,
                "disk_gib": 5
            })
            .to_string(),
            observed_state: "ACTIVE".to_owned(),
            provider_id: None,
        })
        .await?;

    // Audit rows for the same scope identifier under different kinds.
    let project_audit_id = "audit-project-system";
    let system_audit_id = "audit-system-scope";
    for (event_id, scope_kind, action, resource_id, timestamp) in [
        (
            project_audit_id,
            "project",
            "compute:CreateServer",
            Some(project_system.0.to_string()),
            "2026-09-11T00:00:01Z",
        ),
        (
            system_audit_id,
            "system",
            "governance:ManageProject",
            None,
            "2026-09-11T00:00:02Z",
        ),
    ] {
        store
            .insert_audit_event(&AuditEventRecord {
                event_id: event_id.to_owned(),
                timestamp: timestamp.to_owned(),
                request_id: format!("request-{event_id}"),
                audit_id: format!("audit-{event_id}"),
                principal_id: "fixture-principal".to_owned(),
                principal_kind: "user".to_owned(),
                effective_scope: "system".to_owned(),
                effective_scope_kind: scope_kind.to_owned(),
                service: action
                    .split_once(':')
                    .map_or("core", |(ns, _)| ns)
                    .to_owned(),
                action: action.to_owned(),
                resource_type: resource_id.as_ref().map(|_| "compute:server".to_owned()),
                resource_id,
                owner_scope: Some("system".to_owned()),
                owner_scope_kind: Some(scope_kind.to_owned()),
                operation_id: None,
                outcome: "succeeded".to_owned(),
                reason_category: None,
            })
            .await?;
    }

    // Quota limits are separately keyed by kind too. The project owns one
    // live server; the System scope must not aggregate it as in-use usage.
    let project_scope = OwnershipScope::project(ScopeId::new_unchecked("system"), None, None);
    let system_scope = OwnershipScope::new(
        ScopeId::new_unchecked("system"),
        ScopeKind::System,
        None,
        None,
    );
    store
        .set_limit(
            &project_scope,
            &LimitKey::compute_servers(),
            LimitValue::Maximum(5),
        )
        .await?;
    store
        .set_limit(
            &system_scope,
            &LimitKey::compute_servers(),
            LimitValue::Maximum(7),
        )
        .await?;

    // Closed meter intervals for the same scope ID and resource ID under
    // different kinds: 60s for project "system", 120s for System scope.
    let now = chrono::Utc::now().timestamp_millis();
    const HOUR_MS: i64 = 3_600_000;
    let base = now - (now % HOUR_MS) - HOUR_MS;
    // The bootstrap process anchors metering authority at its own startup
    // instant before any observations exist. Reset that empty authority anchor
    // so this fixture can install deterministic closed intervals in the
    // preceding UTC hour.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display())).await?;
    sqlx::query("DELETE FROM metering_authority")
        .execute(&pool)
        .await?;
    pool.close().await;
    store.ensure_authority(base).await?;
    for (scope, close_offset) in [(&project_scope, 60_000), (&system_scope, 120_000)] {
        for (at, quantity, consuming) in [(base, 1, true), (base + close_offset, 0, false)] {
            store
                .record_observation(&MeterObservation {
                    meter_key: "compute:instance_seconds".to_owned(),
                    scope: scope.clone(),
                    resource_id: "shared-server".to_owned(),
                    quantity,
                    consuming,
                    observed_at_ms: at,
                    authority: "o3k-lifecycle".to_owned(),
                })
                .await?;
        }
    }
    Ok(SeededScopeResources {
        project_system,
        role_test_project,
        foreign_flavor_id,
        meter_base_ms: base,
    })
}

async fn login(
    client: &reqwest::Client,
    address: std::net::SocketAddr,
    user: &str,
    password: &str,
    project: &str,
) -> Result<(reqwest::StatusCode, Option<String>, Value), Error> {
    let response = client
        .post(format!("http://{address}/v3/auth/tokens"))
        .json(&json!({
            "auth": {
                "identity": {
                    "methods": ["password"],
                    "password": {"user": {"name": user, "password": password}}
                },
                "scope": {"project": {"name": project}}
            }
        }))
        .send()
        .await?;
    let status = response.status();
    let token = response
        .headers()
        .get("x-subject-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body: Value = response.json().await.unwrap_or(Value::Null);
    Ok((status, token, body))
}

async fn scoped_token(
    client: &reqwest::Client,
    address: std::net::SocketAddr,
    user: &str,
    project: &str,
) -> Result<(String, Value), Error> {
    let (status, token, body) = login(client, address, user, USER_PASSWORD, project).await?;
    if status != reqwest::StatusCode::CREATED {
        return Err(format!("login failed for {user}/{project}: {status}: {body}").into());
    }
    let token = token.ok_or("login response omitted x-subject-token")?;
    Ok((token, body))
}

async fn request(
    client: &reqwest::Client,
    address: std::net::SocketAddr,
    method: reqwest::Method,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> Result<(reqwest::StatusCode, Value), Error> {
    let mut builder = client
        .request(method, format!("http://{address}{path}"))
        .header("x-auth-token", token)
        .header("authorization", format!("Bearer {token}"));
    if let Some(body) = body {
        builder = builder.json(&body);
    }
    let response = builder.send().await?;
    let status = response.status();
    let value: Value = response.json().await.unwrap_or(Value::Null);
    Ok((status, value))
}

fn free_address() -> Result<std::net::SocketAddr, Error> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?)
}

#[tokio::test]
async fn tenant_roles_gate_flavor_catalog_and_project_sentinel_is_not_system() -> Result<(), Error>
{
    let root = tempfile::tempdir()?;
    let db_path = root.path().join("o3k.sqlite");
    let address = free_address()?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;

    // First process seeds the canonical bootstrap identity universe.
    let mut bootstrap = ProcessGuard::spawn(root.path(), address, &db_path, false)?;
    bootstrap.wait_healthy(address).await?;
    bootstrap.stop().await?;
    seed_role_principals(&db_path).await?;
    let native_fixtures = seed_native_scope_fixtures(&db_path).await?;
    let system_token = seed_system_operator_token(&db_path).await?;

    // Second process loads the role fixtures through the real durable snapshot.
    let mut daemon = ProcessGuard::spawn(root.path(), address, &db_path, true)?;
    daemon.wait_healthy(address).await?;

    let (reader_token, _) =
        scoped_token(&client, address, "role-reader", "role-test-project").await?;
    let (member_token, _) =
        scoped_token(&client, address, "role-member", "role-test-project").await?;
    let (admin_token, _) =
        scoped_token(&client, address, "role-admin", "role-test-project").await?;

    // Reader and admin-derived reads succeed; the TestLab catalog is present
    // only because this fixture daemon explicitly enabled testlab_bootstrap_flavors.
    for token in [&reader_token, &member_token, &admin_token] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            &format!("/v2.1/{PROJECT_ID}/flavors"),
            token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::OK, "{body}");
        assert_eq!(body["flavors"].as_array().map(Vec::len), Some(2), "{body}");
    }

    // Member and reader cannot create administrative catalog flavors.
    for token in [&reader_token, &member_token] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::POST,
            &format!("/v2.1/{PROJECT_ID}/flavors"),
            token,
            Some(
                json!({"flavor": {"name": "forbidden-flavor", "vcpus": 1, "ram": 512, "disk": 5}}),
            ),
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    }

    // Tenant admin can create and delete a flavor.
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::POST,
        &format!("/v2.1/{PROJECT_ID}/flavors"),
        &admin_token,
        Some(json!({"flavor": {"name": "admin-flavor", "vcpus": 1, "ram": 512, "disk": 5}})),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{body}");
    let flavor_id = body["flavor"]["id"]
        .as_str()
        .ok_or("created flavor response omitted id")?
        .to_owned();
    let missing_flavor_id = Uuid::nil().to_string();
    let foreign_flavor_id = native_fixtures.foreign_flavor_id.to_string();
    let bootstrap_flavor_id = Uuid::from_u128(1).to_string();

    // Reader can show existing flavors and their empty extra_specs bounded
    // projection; missing and foreign IDs are concealed as 404 only after the
    // caller's role has been authorized.
    for id in [flavor_id.as_str(), bootstrap_flavor_id.as_str()] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            &format!("/v2.1/{PROJECT_ID}/flavors/{id}"),
            &reader_token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::OK, "{body}");
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            &format!("/v2.1/{PROJECT_ID}/flavors/{id}/os-extra_specs"),
            &reader_token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    }
    for id in [missing_flavor_id.as_str(), foreign_flavor_id.as_str()] {
        for suffix in ["", "/os-extra_specs"] {
            let (status, body) = request(
                &client,
                address,
                reqwest::Method::GET,
                &format!("/v2.1/{PROJECT_ID}/flavors/{id}{suffix}"),
                &reader_token,
                None,
            )
            .await?;
            assert_eq!(
                status,
                reqwest::StatusCode::NOT_FOUND,
                "{id}{suffix}: {body}"
            );
        }
    }

    // Role authorization precedes target lookup: reader/member denial is 403
    // for existing, missing, and foreign flavor IDs alike, while an authorized
    // tenant admin lookup of missing/foreign IDs is 404.
    for token in [&reader_token, &member_token] {
        for id in [
            flavor_id.as_str(),
            missing_flavor_id.as_str(),
            foreign_flavor_id.as_str(),
        ] {
            let (status, body) = request(
                &client,
                address,
                reqwest::Method::DELETE,
                &format!("/v2.1/{PROJECT_ID}/flavors/{id}"),
                token,
                None,
            )
            .await?;
            assert_eq!(
                status,
                reqwest::StatusCode::FORBIDDEN,
                "unauthorized flavor delete must not succeed: {body}"
            );
        }
    }
    for id in [missing_flavor_id.as_str(), foreign_flavor_id.as_str()] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::DELETE,
            &format!("/v2.1/{PROJECT_ID}/flavors/{id}"),
            &admin_token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::NOT_FOUND, "{id}: {body}");
    }
    // A mismatched project path is concealed before service authorization.
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        &format!("/v2.1/system/flavors/{flavor_id}"),
        &reader_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND, "{body}");

    let (status, body) = request(
        &client,
        address,
        reqwest::Method::DELETE,
        &format!("/v2.1/{PROJECT_ID}/flavors/{flavor_id}"),
        &admin_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT, "{body}");

    // Member can mutate tenant resources while reader cannot.
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        &format!("/v2.1/{PROJECT_ID}/os-keypairs"),
        &reader_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::POST,
        &format!("/v2.1/{PROJECT_ID}/os-keypairs"),
        &reader_token,
        Some(json!({"keypair": {"name": "reader-key", "public_key": PUBLIC_KEY}})),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::POST,
        &format!("/v2.1/{PROJECT_ID}/os-keypairs"),
        &member_token,
        Some(json!({"keypair": {"name": "member-key", "public_key": PUBLIC_KEY}})),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::DELETE,
        &format!("/v2.1/{PROJECT_ID}/os-keypairs/member-key"),
        &member_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT, "{body}");

    // A real project named/id'd "system" produces an ordinary project-scoped
    // token and never system operator authority. It remains usable on project
    // compatibility routes for that project.
    let (system_project_token, body) =
        scoped_token(&client, address, "role-member", "system").await?;
    assert_eq!(body["token"]["project"]["id"], "system", "{body}");
    assert!(body["token"].get("system").is_none(), "{body}");
    assert!(
        body["token"]["roles"]
            .as_array()
            .is_some_and(|roles| roles.iter().any(|role| role["name"] == "member")),
        "{body}"
    );
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        "/v2.1/system/flavors",
        &system_project_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        "/o3k/v1/operator/diagnostics/providers?limit=1",
        &system_project_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");

    // A real typed System token is accepted only by System-scoped authority.
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        "/o3k/v1/operator/diagnostics/providers?limit=1",
        &system_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");

    // Project compatibility routes reject a System-scope token. Compute
    // conceals the mismatch as 404 like a foreign project; network/image
    // routes return 403; native tenant collections fail closed with 403.
    let project_flavors_path = format!("/v2.1/{PROJECT_ID}/flavors");
    for path in ["/v2.1/system/flavors", project_flavors_path.as_str()] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            path,
            &system_token,
            None,
        )
        .await?;
        assert_eq!(
            status,
            reqwest::StatusCode::NOT_FOUND,
            "compute project route {path} accepted a System token: {body}"
        );
    }
    for path in ["/v2.0/networks", "/v2/images"] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            path,
            &system_token,
            None,
        )
        .await?;
        assert_eq!(
            status,
            reqwest::StatusCode::FORBIDDEN,
            "project route {path} accepted a System token: {body}"
        );
    }
    for path in [
        "/o3k/v1/compute/servers?limit=1",
        "/o3k/v1/network/networks?limit=1",
    ] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            path,
            &system_token,
            None,
        )
        .await?;
        assert_eq!(
            status,
            reqwest::StatusCode::FORBIDDEN,
            "native tenant route {path} accepted a System token: {body}"
        );
    }

    daemon.stop().await?;
    Ok(())
}

#[tokio::test]
async fn native_scope_kind_isolation_process() -> Result<(), Error> {
    let root = tempfile::tempdir()?;
    let db_path = root.path().join("o3k.sqlite");
    let address = free_address()?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;

    // First process seeds the canonical bootstrap identity universe.
    let mut bootstrap = ProcessGuard::spawn(root.path(), address, &db_path, false)?;
    bootstrap.wait_healthy(address).await?;
    bootstrap.stop().await?;
    seed_role_principals(&db_path).await?;
    let fixtures = seed_native_scope_fixtures(&db_path).await?;
    let system_token = seed_system_operator_token(&db_path).await?;

    // Second process loads the typed-scope fixtures from the durable snapshot.
    let mut daemon = ProcessGuard::spawn(root.path(), address, &db_path, true)?;
    daemon.wait_healthy(address).await?;

    let (project_system_token, token_body) =
        scoped_token(&client, address, "role-member", "system").await?;
    assert_eq!(
        token_body["token"]["project"]["id"], "system",
        "{token_body}"
    );
    assert!(token_body["token"].get("system").is_none(), "{token_body}");
    let (foreign_project_token, _) =
        scoped_token(&client, address, "role-member", PROJECT_ID).await?;
    let (service_role_token, _) = scoped_token(&client, address, "role-service", "system").await?;

    let (server_id, volume_id, realm_id) = fixtures.project_system;
    let (foreign_server_id, foreign_volume_id, foreign_realm_id) = fixtures.role_test_project;
    let missing_id = Uuid::nil().to_string();

    // Legitimate project "system" access over both dedicated show routes and
    // generic collection routes.
    for (path, expected_id) in [
        (format!("/o3k/v1/compute/servers/{server_id}"), server_id),
        (format!("/o3k/v1/volume/volumes/{volume_id}"), volume_id),
        (
            format!("/o3k/v1/network/address-realms/{realm_id}"),
            realm_id,
        ),
    ] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            &path,
            &project_system_token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::OK, "{path}: {body}");
        assert_eq!(
            body["metadata"]["id"],
            expected_id.to_string(),
            "{path}: {body}"
        );
        assert_eq!(body["metadata"]["owner_scope"], "system", "{path}: {body}");
    }
    // Compute collections are Ready under the fake-provider profile. The
    // volume collection requires a configured native storage executor before
    // the volume controller is Ready, so this process profile verifies volume
    // isolation through the dedicated show route above.
    let collection_path = "/o3k/v1/compute/servers?limit=10";
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        collection_path,
        &project_system_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{collection_path}: {body}");
    let items = body["items"].as_array().ok_or("collection items")?;
    assert_eq!(items.len(), 1, "{collection_path}: {body}");
    assert_eq!(
        items[0]["kind"], "compute:server",
        "{collection_path}: {body}"
    );
    assert_eq!(
        items[0]["metadata"]["id"],
        server_id.to_string(),
        "{collection_path}: {body}"
    );
    assert_eq!(
        items[0]["metadata"]["owner_scope"], "system",
        "{collection_path}: {body}"
    );

    // Missing and foreign-project resources remain concealed as 404 for an
    // authorized project "system" caller.
    for path in [
        format!("/o3k/v1/compute/servers/{missing_id}"),
        format!("/o3k/v1/volume/volumes/{missing_id}"),
        format!("/o3k/v1/network/address-realms/{missing_id}"),
        format!("/o3k/v1/compute/servers/{foreign_server_id}"),
        format!("/o3k/v1/volume/volumes/{foreign_volume_id}"),
        format!("/o3k/v1/network/address-realms/{foreign_realm_id}"),
    ] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            &path,
            &project_system_token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::NOT_FOUND, "{path}: {body}");
    }
    // The project-scoped caller in another project cannot read project
    // "system" resources either.
    for path in [
        format!("/o3k/v1/compute/servers/{server_id}"),
        format!("/o3k/v1/volume/volumes/{volume_id}"),
        format!("/o3k/v1/network/address-realms/{realm_id}"),
    ] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            &path,
            &foreign_project_token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::NOT_FOUND, "{path}: {body}");
    }

    // Role denial must not be masked as 404 on dedicated show routes: a
    // project-scoped service role does not satisfy tenant reader actions.
    for path in [
        format!("/o3k/v1/compute/servers/{server_id}"),
        format!("/o3k/v1/volume/volumes/{volume_id}"),
        format!("/o3k/v1/network/address-realms/{realm_id}"),
        "/o3k/v1/compute/servers?limit=10".to_owned(),
    ] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            &path,
            &service_role_token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{path}: {body}");
    }

    // A typed System token is rejected by the tenant descriptor scope gate on
    // both show and collection routes, never treated as a project "system".
    for path in [
        format!("/o3k/v1/compute/servers/{server_id}"),
        format!("/o3k/v1/volume/volumes/{volume_id}"),
        format!("/o3k/v1/network/address-realms/{realm_id}"),
        "/o3k/v1/compute/servers?limit=10".to_owned(),
    ] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            &path,
            &system_token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{path}: {body}");
    }

    // Audit events are isolated by durable scope kind in both directions.
    let audit_filter = "?principal_id=fixture-principal&limit=50";
    let (status, project_audit_page) = request(
        &client,
        address,
        reqwest::Method::GET,
        &format!("/o3k/v1/audit{audit_filter}"),
        &project_system_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{project_audit_page}");
    let project_events = project_audit_page["items"]
        .as_array()
        .ok_or("project audit items")?;
    assert_eq!(project_events.len(), 1, "{project_audit_page}");
    assert_eq!(project_events[0]["event_id"], "audit-project-system");
    assert_eq!(project_events[0]["effective_scope"]["kind"], "project");
    assert_eq!(project_events[0]["effective_scope"]["id"], "system");
    assert_eq!(project_events[0]["owner_scope"]["kind"], "project");

    let (status, system_audit_page) = request(
        &client,
        address,
        reqwest::Method::GET,
        &format!("/o3k/v1/audit{audit_filter}"),
        &system_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{system_audit_page}");
    let system_events = system_audit_page["items"]
        .as_array()
        .ok_or("system audit items")?;
    assert_eq!(system_events.len(), 1, "{system_audit_page}");
    assert_eq!(system_events[0]["event_id"], "audit-system-scope");
    assert_eq!(system_events[0]["effective_scope"]["kind"], "system");
    assert_eq!(system_events[0]["effective_scope"]["id"], "system");
    assert_eq!(system_events[0]["owner_scope"]["kind"], "system");

    for (token, visible, hidden) in [
        (
            &project_system_token,
            "audit-project-system",
            "audit-system-scope",
        ),
        (&system_token, "audit-system-scope", "audit-project-system"),
    ] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            &format!("/o3k/v1/audit/{visible}"),
            token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::OK, "{visible}: {body}");
        assert_eq!(body["event_id"], visible);
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            &format!("/o3k/v1/audit/{hidden}"),
            token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::NOT_FOUND, "{hidden}: {body}");
    }
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        &format!("/o3k/v1/audit{audit_filter}"),
        &service_role_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");

    // Quota usage distinguishes project "system" from System scope.
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        "/o3k/v1/quota",
        &project_system_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["scope"]["id"], "system", "{body}");
    assert_eq!(body["scope"]["kind"], "project", "{body}");
    let item = body["items"]
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .find(|item| item["namespace"] == "compute" && item["key"] == "servers")
        })
        .ok_or("project compute servers quota")?;
    assert_eq!(item["scope"], "project", "{body}");
    assert_eq!(item["limit"]["kind"], "maximum", "{body}");
    assert_eq!(item["limit"]["value"], 5, "{body}");
    assert_eq!(item["usage"], 1, "{body}");

    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        "/o3k/v1/quota",
        &system_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["scope"]["id"], "system", "{body}");
    assert_eq!(body["scope"]["kind"], "system", "{body}");
    let item = body["items"]
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .find(|item| item["namespace"] == "compute" && item["key"] == "servers")
        })
        .ok_or("system compute servers quota")?;
    assert_eq!(item["scope"], "system", "{body}");
    assert_eq!(item["limit"]["kind"], "maximum", "{body}");
    assert_eq!(item["limit"]["value"], 7, "{body}");
    assert_eq!(item["usage"], 0, "{body}");

    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        "/o3k/v1/quota",
        &service_role_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");

    // Metering usage distinguishes project "system" from System scope and
    // exposes the disambiguating scope_kind on the wire.
    const HOUR_MS: i64 = 3_600_000;
    let start = chrono::DateTime::from_timestamp_millis(fixtures.meter_base_ms)
        .ok_or("representable meter start")?
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let end = chrono::DateTime::from_timestamp_millis(fixtures.meter_base_ms + HOUR_MS)
        .ok_or("representable meter end")?
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let base_usage =
        format!("/o3k/v1/metering/usage?meter=compute:instance_seconds&start={start}&end={end}");

    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        &base_usage,
        &project_system_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body[0]["scope"], "system", "{body}");
    assert_eq!(body[0]["scope_kind"], "project", "{body}");
    assert_eq!(body[0]["total"], "60.000", "{body}");

    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        &base_usage,
        &system_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body[0]["scope"], "system", "{body}");
    assert_eq!(body[0]["scope_kind"], "system", "{body}");
    assert_eq!(body[0]["total"], "120.000", "{body}");

    for (kind, expected_total) in [("project", "60.000"), ("system", "120.000")] {
        let uri = format!("{base_usage}&scope=system&scope_kind={kind}");
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            &uri,
            &system_token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::OK, "{kind}: {body}");
        assert_eq!(body[0]["scope"], "system", "{kind}: {body}");
        assert_eq!(body[0]["scope_kind"], kind, "{kind}: {body}");
        assert_eq!(body[0]["total"], expected_total, "{kind}: {body}");
    }
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        &format!("{base_usage}&scope=system&scope_kind=system"),
        &project_system_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    for uri in [
        format!("{base_usage}&scope_kind=project"),
        format!("{base_usage}&scope=system&scope_kind=tenant"),
    ] {
        let (status, body) = request(
            &client,
            address,
            reqwest::Method::GET,
            &uri,
            &project_system_token,
            None,
        )
        .await?;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{uri}: {body}");
    }

    daemon.stop().await?;
    Ok(())
}

#[tokio::test]
async fn production_bootstrap_has_empty_flavor_catalog_until_admin_creates_flavor()
-> Result<(), Error> {
    let root = tempfile::tempdir()?;
    let db_path = root.path().join("o3k.sqlite");
    let address = free_address()?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;

    // Normal production-profile authentication bootstrap, with no explicit
    // TestLab flavor opt-in.
    let mut daemon = ProcessGuard::spawn(root.path(), address, &db_path, false)?;
    daemon.wait_healthy(address).await?;

    let (status, token, auth_body) =
        login(&client, address, "admin", BOOTSTRAP_PASSWORD, "admin").await?;
    if status != reqwest::StatusCode::CREATED {
        return Err(format!("bootstrap admin login failed: {status}: {auth_body}").into());
    }
    let admin_token = token.ok_or("bootstrap admin login response omitted x-subject-token")?;
    let project_id = auth_body["token"]["project"]["id"]
        .as_str()
        .ok_or("admin login response omitted project id")?;
    let flavors_path = format!("/v2.1/{project_id}/flavors");
    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        &flavors_path,
        &admin_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["flavors"].as_array().map(Vec::len), Some(0), "{body}");

    let (status, body) = request(
        &client,
        address,
        reqwest::Method::POST,
        &flavors_path,
        &admin_token,
        Some(json!({"flavor": {"name": "campaign-flavor", "vcpus": 1, "ram": 512, "disk": 5}})),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{body}");
    assert_eq!(body["flavor"]["name"], "campaign-flavor", "{body}");

    let (status, body) = request(
        &client,
        address,
        reqwest::Method::GET,
        &flavors_path,
        &admin_token,
        None,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["flavors"].as_array().map(Vec::len), Some(1), "{body}");
    assert_eq!(body["flavors"][0]["name"], "campaign-flavor", "{body}");

    daemon.stop().await?;
    Ok(())
}
