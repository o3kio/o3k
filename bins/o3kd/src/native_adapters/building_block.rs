use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use o3k_kernel::{
    AuthContext, BuildingBlock, BuildingBlockState, DrainBlocker, DrainBlockerKind,
    LocationRegistry, PrincipalKind,
};
use o3k_native_api::building_block::{BuildingBlockReader, BuildingBlockView, CapacityDimension};
use o3k_placement::{PlacementLedger, ProviderState};
use o3k_provider::AgentNodeRegistry;
use o3k_store::{
    AuditEventRecord, BootstrapRepository, BuildingBlockRecord, ComputeRepository, O3kStore,
};

pub struct BuildingBlockAdapter {
    pub store: Arc<O3kStore>,
    pub placement: PlacementLedger,
    pub agents: Arc<dyn AgentNodeRegistry>,
    pub locations: LocationRegistry,
    pub lifecycle_lock: Arc<tokio::sync::Mutex<()>>,
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

impl BuildingBlockAdapter {
    async fn persist_revocation(&self, agent_id: &str) -> Result<(), String> {
        let Some(mut state) = self
            .store
            .get_bootstrap_state("default")
            .await
            .map_err(|error| error.to_string())?
        else {
            return Err("bootstrap state is missing".to_owned());
        };
        let mut revoked: BTreeMap<String, bool> = serde_json::from_str(&state.revoked_agents)
            .map_err(|_| "bootstrap revocation state is corrupt".to_owned())?;
        revoked.insert(agent_id.to_owned(), true);
        state.revoked_agents =
            serde_json::to_string(&revoked).map_err(|error| error.to_string())?;
        self.store
            .upsert_bootstrap_state(&state)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    /// Project lifecycle gates into Placement, which remains the scheduling
    /// authority. The projection must be durable before a drain races with a
    /// new create.
    async fn project_provider_state(
        &self,
        block: &BuildingBlock,
        state: ProviderState,
    ) -> Result<(), String> {
        for provider_id in &block.resource_provider_ids {
            self.placement
                .set_state(provider_id, state)
                .await
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    fn resource_matches_provider_ids(
        kind: &str,
        resource: &o3k_store::ResourceRecord,
        ids: &BTreeSet<&str>,
    ) -> Result<bool, String> {
        if kind == "compute_instance" {
            // Placement lives in the durable create intent and names the
            // BuildingBlock's resource provider. The execution provider
            // identity may still be unset while terminal lifecycle
            // projection is converging.
            let intent = serde_json::from_str::<o3k_provider::CreateInstanceRequest>(
                &resource.desired_state,
            )
            .map_err(|error| format!("invalid compute instance desired state: {error}"))?;
            return Ok(intent
                .placement_provider_id
                .is_some_and(|provider_id| ids.contains(provider_id.as_str())));
        }

        Ok(resource
            .provider_id
            .as_deref()
            .is_some_and(|provider_id| ids.contains(provider_id)))
    }

    async fn view(&self, mut block: BuildingBlock) -> Result<BuildingBlockView, String> {
        // References are part of the durable BuildingBlock identity.  Validate
        // them on every projection as well as on enrollment so a provider,
        // topology, profile, or execution identity change cannot turn an
        // invalid record into an apparently schedulable view.
        self.validate_references(&block).await?;
        let providers = self
            .placement
            .providers()
            .await
            .map_err(|e| e.to_string())?;
        let ids: BTreeSet<&str> = block
            .resource_provider_ids
            .iter()
            .map(String::as_str)
            .collect();
        let mut capabilities = BTreeSet::new();
        let mut dimensions: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for provider in providers.iter().filter(|p| ids.contains(p.id.as_str())) {
            capabilities.extend(provider.traits.iter().cloned());
            for (name, inventory) in &provider.inventories {
                let total = inventory.total;
                let available = inventory.available();
                let entry = dimensions.entry(name.clone()).or_default();
                entry.0 = entry.0.saturating_add(total);
                entry.1 = entry.1.saturating_add(available);
            }
        }
        let agent_available = self
            .agents
            .snapshot(&block.execution_identity)
            .await
            .map(|s| {
                for flag in s.capabilities.flags.iter().filter(|f| f.supported) {
                    capabilities.insert(flag.name.clone());
                }
                matches!(s.availability, o3k_provider::AgentAvailability::Available)
            });
        let capacity = dimensions
            .into_iter()
            .map(|(resource, (total, available))| CapacityDimension {
                resource,
                total,
                available,
            })
            .collect();
        // The durable drain_blockers are a drain-time snapshot. A Draining
        // block's resident workloads may reach terminal DELETED after the
        // transition stored its blockers, so the read projection re-derives
        // current truth instead of serving that stale snapshot (issue #1042).
        // The stored record is left untouched; Ready/Unavailable blocks have
        // empty blockers by construction and need no re-derivation.
        if block.state == BuildingBlockState::Draining {
            block.drain_blockers = self.derived_blockers(&block).await?;
        }
        Ok(BuildingBlockView {
            block,
            capabilities: capabilities.into_iter().collect(),
            capacity,
            agent_available,
        })
    }

    fn audit(&self, block: &BuildingBlock, auth: &AuthContext, action: &str) -> AuditEventRecord {
        AuditEventRecord {
            event_id: format!("building-block:{}:{}", block.id, block.generation),
            timestamp: now(),
            request_id: auth.request_id().to_owned(),
            audit_id: auth.audit_id().to_owned(),
            principal_id: auth.principal().id().to_string(),
            principal_kind: match auth.principal().kind() {
                PrincipalKind::User => "user",
                PrincipalKind::Service => "service",
            }
            .to_owned(),
            effective_scope: auth.effective_scope().id().as_str().to_owned(),
            effective_scope_kind: auth.effective_scope().kind().as_str().to_owned(),
            service: "building_block".to_owned(),
            action: format!("building_block:{action}"),
            resource_type: Some("building_block:building_block".to_owned()),
            resource_id: Some(block.id.clone()),
            owner_scope: None,
            owner_scope_kind: None,
            operation_id: None,
            outcome: "succeeded".to_owned(),
            reason_category: None,
        }
    }

    async fn validate_references(&self, block: &BuildingBlock) -> Result<(), String> {
        block.validate().map_err(|e| e.to_string())?;
        let providers = self
            .placement
            .providers()
            .await
            .map_err(|e| e.to_string())?;
        let known: BTreeSet<&str> = providers.iter().map(|p| p.id.as_str()).collect();
        if block
            .resource_provider_ids
            .iter()
            .any(|id| !known.contains(id.as_str()))
        {
            return Err("unknown resource provider".into());
        }
        if let Some(fd) = &block.failure_domain_id
            && !self.locations.contains_failure_domain(fd)
        {
            return Err("unknown failure domain".into());
        }
        if let Some(profile) = &block.cloud_profile_id
            && self
                .store
                .get_cloud_profile(profile)
                .await
                .map_err(|e| e.to_string())?
                .is_none()
        {
            return Err("unknown cloud profile".into());
        }
        if self
            .agents
            .snapshot(&block.execution_identity)
            .await
            .is_none()
        {
            return Err("unknown execution identity".into());
        }
        Ok(())
    }

    async fn derived_blockers(&self, block: &BuildingBlock) -> Result<Vec<DrainBlocker>, String> {
        let ids: BTreeSet<&str> = block
            .resource_provider_ids
            .iter()
            .map(String::as_str)
            .collect();
        let mut counts = [0u64; 3];
        for kind in [
            "compute_instance",
            "volume",
            "storage_volume",
            "attachment",
            "volume_attachment",
        ] {
            for resource in self
                .store
                .list_resources_by_kind(kind)
                .await
                .map_err(|e| e.to_string())?
            {
                // Retained terminal tombstones (issue #89) are audit state,
                // not resident capacity: a terminally DELETED workload,
                // volume, or attachment must not count as a drain blocker
                // (issue #1042). The store deliberately returns tombstones;
                // the terminal filter lives with the caller's semantics.
                if resource.observed_state == "DELETED" {
                    continue;
                }
                if Self::resource_matches_provider_ids(kind, &resource, &ids)? {
                    let index = if kind == "compute_instance" {
                        0
                    } else if kind.contains("attachment") {
                        2
                    } else {
                        1
                    };
                    counts[index] = counts[index].saturating_add(1);
                }
            }
        }
        Ok([
            DrainBlockerKind::Workload,
            DrainBlockerKind::LocalStorage,
            DrainBlockerKind::Attachment,
        ]
        .into_iter()
        .enumerate()
        .filter_map(|(i, kind)| {
            (counts[i] > 0).then_some(DrainBlocker {
                kind,
                count: counts[i],
            })
        })
        .collect())
    }

    /// Apply a building-block transition when the caller already holds
    /// `lifecycle_lock`. Bootstrap join shares that lock across enrollment and
    /// readiness publication, so it must not call the lock-taking trait entry
    /// point recursively.
    pub(super) async fn transition_durable_locked(
        &self,
        id: &str,
        target: BuildingBlockState,
        expected_generation: u64,
        auth: &AuthContext,
    ) -> Result<BuildingBlock, String> {
        let current = self
            .store
            .get_building_block(id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "building block not found".to_owned())?;
        let old = current.block().map_err(|e| e.to_string())?;
        if old.generation != expected_generation {
            return Err("stale generation".into());
        }
        let blockers = if matches!(
            target,
            BuildingBlockState::Draining | BuildingBlockState::Removed
        ) {
            self.derived_blockers(&old).await?
        } else {
            Vec::new()
        };
        let next = old
            .transition(target, blockers)
            .map_err(|e| e.to_string())?;
        let record = BuildingBlockRecord::from_block(&next, now()).map_err(|e| e.to_string())?;
        let projected_state = match target {
            BuildingBlockState::Enrolling => Some(ProviderState::Unavailable),
            BuildingBlockState::Ready => None,
            BuildingBlockState::Unavailable | BuildingBlockState::Failed => {
                Some(ProviderState::Unavailable)
            }
            BuildingBlockState::Draining => Some(ProviderState::Draining),
            BuildingBlockState::Removed => Some(ProviderState::Deleted),
        };
        if let Some(state) = projected_state {
            self.project_provider_state(&old, state).await?;
        }
        if target == BuildingBlockState::Removed {
            self.persist_revocation(&old.execution_identity).await?;
            let agents = self.agents.clone();
            let identity = old.execution_identity.clone();
            tokio::spawn(async move {
                agents.revoke_agent_identity(&identity).await;
            })
            .await
            .map_err(|error| format!("agent revocation task failed: {error}"))?;
        }
        self.store
            .upsert_building_block_with_audit(
                &record,
                Some(old.generation),
                &self.audit(&next, auth, "ManageBuildingBlock"),
            )
            .await
            .map_err(|e| e.to_string())?;
        if target == BuildingBlockState::Ready {
            self.project_provider_state(&next, ProviderState::Enabled)
                .await?;
        }
        Ok(next)
    }

    pub(super) async fn transition_locked(
        &self,
        id: &str,
        target: BuildingBlockState,
        expected_generation: u64,
        auth: &AuthContext,
    ) -> Result<BuildingBlockView, String> {
        let next = self
            .transition_durable_locked(id, target, expected_generation, auth)
            .await?;
        self.view(next).await
    }
}

#[async_trait::async_trait]
impl BuildingBlockReader for BuildingBlockAdapter {
    async fn get(&self, id: &str) -> Result<Option<BuildingBlockView>, String> {
        let Some(record) = self
            .store
            .get_building_block(id)
            .await
            .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        let block = record.block().map_err(|e| e.to_string())?;
        Ok(Some(self.view(block).await?))
    }

    async fn list(&self) -> Result<Vec<BuildingBlockView>, String> {
        let records = self
            .store
            .list_building_blocks()
            .await
            .map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(records.len());
        for record in records {
            let block = record.block().map_err(|e| e.to_string())?;
            // Removed is a terminal tombstone, not a live management object:
            // the operator list must not present it as schedulable topology
            // (the P15.7 remove/rejoin/replace journey asserts absence after
            // a canonical remove). The durable record stays for audit.
            if block.state == BuildingBlockState::Removed {
                continue;
            }
            out.push(self.view(block).await?);
        }
        Ok(out)
    }

    async fn enroll(
        &self,
        block: BuildingBlock,
        auth: &AuthContext,
    ) -> Result<BuildingBlockView, String> {
        self.validate_references(&block).await?;
        let record = BuildingBlockRecord::from_block(&block, now()).map_err(|e| e.to_string())?;
        let existing = self
            .store
            .get_building_block(&block.id)
            .await
            .map_err(|e| e.to_string())?;
        if let Some(old) = existing {
            let old_block = old.block().map_err(|e| e.to_string())?;
            if old_block == block {
                return self.view(block).await;
            }
            return Err("building block already exists".into());
        }
        self.store
            .upsert_building_block_with_audit(
                &record,
                None,
                &self.audit(&block, auth, "EnrollBuildingBlock"),
            )
            .await
            .map_err(|e| e.to_string())?;
        self.view(block).await
    }

    async fn transition(
        &self,
        id: &str,
        target: BuildingBlockState,
        expected_generation: u64,
        _blockers: Vec<DrainBlocker>,
        auth: &AuthContext,
    ) -> Result<BuildingBlockView, String> {
        let _lifecycle_guard = self.lifecycle_lock.lock().await;
        let _ = _blockers;
        self.transition_locked(id, target, expected_generation, auth)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::BuildingBlockAdapter;
    use o3k_kernel::{AuthContext, OwnershipScope, Principal, PrincipalId, ServicePrincipal};
    use o3k_native_api::building_block::BuildingBlockReader;
    use o3k_provider::{
        AgentAdministrativeState, AgentAvailability, AgentCapabilities, AgentEpochLease,
        AgentEvent, AgentNodeRegistry, AgentNodeSnapshot,
    };
    use o3k_store::ResourceRepository;
    use o3k_store::{BootstrapRepository, BootstrapStateRecord, ResourceRecord};
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::sync::Arc;
    use uuid::Uuid;

    struct FakeAgents {
        snapshots: HashMap<String, AgentNodeSnapshot>,
        revoked: std::sync::Mutex<Vec<String>>,
        revoke_started: Option<Arc<tokio::sync::Notify>>,
        revoke_release: Option<Arc<tokio::sync::Notify>>,
    }

    #[async_trait::async_trait]
    impl AgentNodeRegistry for FakeAgents {
        async fn all(&self) -> Vec<AgentNodeSnapshot> {
            self.snapshots.values().cloned().collect()
        }
        async fn snapshot(&self, agent_id: &str) -> Option<AgentNodeSnapshot> {
            self.snapshots.get(agent_id).cloned()
        }
        async fn lease_current_epoch(
            &self,
            _agent_id: &str,
            _agent_epoch: &str,
        ) -> Option<Box<dyn AgentEpochLease>> {
            None
        }
        fn subscribe_events(&self) -> tokio::sync::broadcast::Receiver<AgentEvent> {
            tokio::sync::broadcast::channel(1).1
        }
        async fn revoke_agent_identity(&self, agent_id: &str) {
            if let Some(started) = &self.revoke_started {
                started.notify_one();
            }
            if let Some(release) = &self.revoke_release {
                release.notified().await;
            }
            if let Ok(mut revoked) = self.revoked.lock() {
                revoked.push(agent_id.to_owned());
            }
        }
    }

    fn snapshot(agent_id: &str) -> AgentNodeSnapshot {
        AgentNodeSnapshot {
            agent_id: agent_id.to_owned(),
            host_id: agent_id.to_owned(),
            agent_epoch: "epoch-1".to_owned(),
            availability: AgentAvailability::Available,
            administrative_state: AgentAdministrativeState::Enabled,
            capabilities: AgentCapabilities {
                agent_provider_name: "test".to_owned(),
                agent_provider_version: "1".to_owned(),
                max_vcpus: 8,
                max_memory_mib: 8192,
                max_disk_gb: 100,
                lifecycle_actions: vec![],
                console_log: false,
                flags: vec![],
            },
        }
    }

    fn operator_context() -> AuthContext {
        AuthContext::new(
            Principal::Service(ServicePrincipal::new(
                PrincipalId::new_unchecked("o3k-test"),
                "o3k-test",
                "cloud-kernel",
            )),
            OwnershipScope::project(
                o3k_kernel::ScopeId::new_unchecked("admin"),
                Some("admin".into()),
                Some("default".into()),
            ),
            vec!["admin".into(), "operator".into()],
            0,
            u64::MAX,
            "building-block-test",
            Uuid::now_v7().to_string(),
            None,
        )
    }

    async fn test_adapter() -> Result<
        (std::sync::Arc<o3k_store::O3kStore>, BuildingBlockAdapter),
        Box<dyn std::error::Error>,
    > {
        let store = Arc::new(o3k_store::O3kStore::connect_sqlite_memory().await?);
        initialize_bootstrap_state(&store).await?;
        let placement = o3k_placement::PlacementLedger::open(
            std::env::temp_dir().join(format!("o3k-bb-drain-{}", Uuid::now_v7())),
            store.clone(),
        )
        .await?;
        placement
            .register_provider(
                "agent-a",
                BTreeMap::from([(
                    "VCPU".to_owned(),
                    o3k_placement::Inventory {
                        total: 4,
                        reserved: 0,
                        allocation_ratio: 1.0,
                        used: 0,
                    },
                )]),
            )
            .await?;
        let adapter = BuildingBlockAdapter {
            store: store.clone(),
            placement,
            agents: Arc::new(FakeAgents {
                snapshots: HashMap::from([("agent-a".to_owned(), snapshot("agent-a"))]),
                revoked: std::sync::Mutex::new(Vec::new()),
                revoke_started: None,
                revoke_release: None,
            }),
            locations: o3k_kernel::LocationRegistry::default(),
            lifecycle_lock: Arc::new(tokio::sync::Mutex::new(())),
        };
        let auth = operator_context();
        adapter
            .enroll(
                o3k_kernel::BuildingBlock::enrolling(
                    "block-a",
                    "agent-a",
                    vec!["agent-a".to_owned()],
                    None,
                    None,
                )?,
                &auth,
            )
            .await?;
        adapter
            .transition(
                "block-a",
                o3k_kernel::BuildingBlockState::Ready,
                1,
                vec![],
                &auth,
            )
            .await?;
        Ok((store, adapter))
    }

    async fn initialize_bootstrap_state(
        store: &o3k_store::O3kStore,
    ) -> Result<(), Box<dyn std::error::Error>> {
        store
            .upsert_bootstrap_state(&BootstrapStateRecord {
                state_id: "default".to_owned(),
                generation: 1,
                phase: "initialized".to_owned(),
                cloud_identity_id: "cloud-default".to_owned(),
                cloud_profile_id: "default".to_owned(),
                enrolled_agents: "{}".to_owned(),
                enrolled_agent_epochs: "{}".to_owned(),
                revoked_agents: "{}".to_owned(),
                updated_at: chrono::Utc::now().to_rfc3339(),
            })
            .await?;
        Ok(())
    }

    fn drain_workload_blockers(view: &o3k_native_api::building_block::BuildingBlockView) -> u64 {
        view.block
            .drain_blockers
            .iter()
            .filter(|blocker| blocker.kind == o3k_kernel::DrainBlockerKind::Workload)
            .map(|blocker| blocker.count)
            .sum()
    }

    #[tokio::test]
    async fn deleted_tombstones_are_not_resident_drain_blockers()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, adapter) = test_adapter().await?;
        let auth = operator_context();
        // Retained terminal tombstones naming this block's provider: a
        // terminally DELETED server (create intent preserved), volume, and
        // attachment must not read as resident capacity (issue #1042).
        for (kind, desired_state, provider_id) in [
            (
                "compute_instance",
                serde_json::json!({
                    "operation_id": Uuid::new_v4(),
                    "o3k_server_id": Uuid::new_v4(),
                    "name": "workload-a",
                    "vcpus": 1,
                    "memory_mib": 512,
                    "idempotency_key": "create-workload-a",
                    "placement_provider_id": "agent-a",
                })
                .to_string(),
                None,
            ),
            ("volume", "{}".to_owned(), Some("agent-a")),
            ("attachment", "{}".to_owned(), Some("agent-a")),
        ] {
            store
                .insert_resource(&ResourceRecord {
                    id: Uuid::new_v4(),
                    kind: kind.to_owned(),
                    project_id: "project-a".to_owned(),
                    generation: 2,
                    observed_generation: 1,
                    desired_state,
                    observed_state: "DELETED".to_owned(),
                    provider_id: provider_id.map(str::to_owned),
                })
                .await?;
        }

        let draining = adapter
            .transition(
                "block-a",
                o3k_kernel::BuildingBlockState::Draining,
                2,
                vec![],
                &auth,
            )
            .await?;
        assert!(
            draining.block.drain_blockers.is_empty(),
            "terminal tombstones must not project drain blockers: {:?}",
            draining.block.drain_blockers
        );
        // Removal after the workloads reached terminal DELETED must succeed;
        // before the fix the tombstones falsely raised DrainBlocked.
        adapter
            .transition(
                "block-a",
                o3k_kernel::BuildingBlockState::Removed,
                draining.block.generation,
                vec![],
                &auth,
            )
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn live_resources_remain_honest_drain_blockers() -> Result<(), Box<dyn std::error::Error>>
    {
        let (store, adapter) = test_adapter().await?;
        let auth = operator_context();
        store
            .insert_resource(&ResourceRecord {
                id: Uuid::new_v4(),
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: serde_json::json!({
                    "operation_id": Uuid::new_v4(),
                    "o3k_server_id": Uuid::new_v4(),
                    "name": "workload-live",
                    "vcpus": 1,
                    "memory_mib": 512,
                    "idempotency_key": "create-workload-live",
                    "placement_provider_id": "agent-a",
                })
                .to_string(),
                observed_state: "ACTIVE".to_owned(),
                provider_id: None,
            })
            .await?;

        let draining = adapter
            .transition(
                "block-a",
                o3k_kernel::BuildingBlockState::Draining,
                2,
                vec![],
                &auth,
            )
            .await?;
        assert_eq!(drain_workload_blockers(&draining), 1);
        assert!(
            adapter
                .transition(
                    "block-a",
                    o3k_kernel::BuildingBlockState::Removed,
                    draining.block.generation,
                    vec![],
                    &auth,
                )
                .await
                .is_err(),
            "a live resident workload must keep removal drain-blocked"
        );
        Ok(())
    }

    #[tokio::test]
    async fn deleted_workload_leaves_draining_blocker_projection()
    -> Result<(), Box<dyn std::error::Error>> {
        let (store, adapter) = test_adapter().await?;
        let auth = operator_context();
        let desired_state = serde_json::json!({
            "operation_id": Uuid::new_v4(),
            "o3k_server_id": Uuid::new_v4(),
            "name": "workload-drain",
            "vcpus": 1,
            "memory_mib": 512,
            "idempotency_key": "create-workload-drain",
            "placement_provider_id": "agent-a",
        })
        .to_string();
        let resource_id = Uuid::new_v4();
        store
            .insert_resource(&ResourceRecord {
                id: resource_id,
                kind: "compute_instance".to_owned(),
                project_id: "project-a".to_owned(),
                generation: 1,
                observed_generation: 1,
                desired_state: desired_state.clone(),
                observed_state: "ACTIVE".to_owned(),
                provider_id: None,
            })
            .await?;

        let draining = adapter
            .transition(
                "block-a",
                o3k_kernel::BuildingBlockState::Draining,
                2,
                vec![],
                &auth,
            )
            .await?;
        assert_eq!(drain_workload_blockers(&draining), 1);
        // The durable record legitimately captured the drain-time blocker...
        let stored = store
            .get_building_block("block-a")
            .await?
            .ok_or("block-a missing")?
            .block()?;
        assert_eq!(
            stored
                .drain_blockers
                .iter()
                .filter(|blocker| blocker.kind == o3k_kernel::DrainBlockerKind::Workload)
                .map(|blocker| blocker.count)
                .sum::<u64>(),
            1
        );

        // ...but once the resident workload reaches terminal DELETED, the
        // read projection must not keep serving that drain-time snapshot
        // (issue #1042): GET must reflect current truth.
        store
            .update_resource(resource_id, 1, &desired_state, "DELETED", 1, None)
            .await?;
        let viewed = adapter
            .get("block-a")
            .await?
            .ok_or("block-a view missing")?;
        assert_eq!(
            drain_workload_blockers(&viewed),
            0,
            "a DELETED workload must leave the Draining block's projected drain \
             blockers: {:?}",
            viewed.block.drain_blockers
        );
        Ok(())
    }

    #[tokio::test]
    async fn removed_block_leaves_operator_list_but_stays_durable()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(o3k_store::O3kStore::connect_sqlite_memory().await?);
        initialize_bootstrap_state(&store).await?;
        let placement = o3k_placement::PlacementLedger::open(
            std::env::temp_dir().join(format!("o3k-bb-list-{}", Uuid::now_v7())),
            store.clone(),
        )
        .await?;
        for agent in ["agent-a", "agent-b"] {
            placement
                .register_provider(
                    agent,
                    BTreeMap::from([(
                        "VCPU".to_owned(),
                        o3k_placement::Inventory {
                            total: 4,
                            reserved: 0,
                            allocation_ratio: 1.0,
                            used: 0,
                        },
                    )]),
                )
                .await?;
        }
        let agents = FakeAgents {
            snapshots: HashMap::from([
                ("agent-a".to_owned(), snapshot("agent-a")),
                ("agent-b".to_owned(), snapshot("agent-b")),
            ]),
            revoked: std::sync::Mutex::new(Vec::new()),
            revoke_started: None,
            revoke_release: None,
        };
        let agents = Arc::new(agents);
        let adapter = BuildingBlockAdapter {
            store: store.clone(),
            placement,
            agents: agents.clone(),
            locations: o3k_kernel::LocationRegistry::default(),
            lifecycle_lock: Arc::new(tokio::sync::Mutex::new(())),
        };
        let auth = operator_context();

        let block_a = o3k_kernel::BuildingBlock::enrolling(
            "block-a",
            "agent-a",
            vec!["agent-a".to_owned()],
            None,
            None,
        )?;
        let block_b = o3k_kernel::BuildingBlock::enrolling(
            "block-b",
            "agent-b",
            vec!["agent-b".to_owned()],
            None,
            None,
        )?;
        adapter.enroll(block_a, &auth).await?;
        adapter.enroll(block_b, &auth).await?;
        let ready = adapter
            .transition(
                "block-a",
                o3k_kernel::BuildingBlockState::Ready,
                1,
                vec![],
                &auth,
            )
            .await?;
        adapter
            .transition(
                "block-a",
                o3k_kernel::BuildingBlockState::Draining,
                ready.block.generation,
                vec![],
                &auth,
            )
            .await?;
        let draining = store
            .get_building_block("block-a")
            .await?
            .ok_or("block-a missing")?
            .block()?;
        adapter
            .transition(
                "block-a",
                o3k_kernel::BuildingBlockState::Removed,
                draining.generation,
                vec![],
                &auth,
            )
            .await?;

        let bootstrap = store
            .get_bootstrap_state("default")
            .await?
            .ok_or("bootstrap state missing after host removal")?;
        let revoked: BTreeMap<String, bool> = serde_json::from_str(&bootstrap.revoked_agents)?;
        assert_eq!(revoked.get("agent-a"), Some(&true));
        let live_revocations = agents
            .revoked
            .lock()
            .map_err(|_| "revocation test lock poisoned")?
            .clone();
        assert_eq!(live_revocations, vec!["agent-a"]);

        // The durable tombstone stays for audit...
        let tombstone = store
            .get_building_block("block-a")
            .await?
            .ok_or("removed block-a tombstone missing")?
            .block()?;
        assert_eq!(tombstone.state, o3k_kernel::BuildingBlockState::Removed);
        // ...but the operator list must present only live management objects.
        let listed: BTreeSet<String> = adapter
            .list()
            .await?
            .into_iter()
            .map(|view| view.block.id)
            .collect();
        assert_eq!(listed, BTreeSet::from(["block-b".to_owned()]));
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_removal_still_completes_live_agent_fence()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(o3k_store::O3kStore::connect_sqlite_memory().await?);
        initialize_bootstrap_state(&store).await?;
        let placement = o3k_placement::PlacementLedger::open(
            std::env::temp_dir().join(format!("o3k-bb-cancel-{}", Uuid::now_v7())),
            store.clone(),
        )
        .await?;
        placement
            .register_provider(
                "agent-a",
                BTreeMap::from([(
                    "VCPU".to_owned(),
                    o3k_placement::Inventory {
                        total: 4,
                        reserved: 0,
                        allocation_ratio: 1.0,
                        used: 0,
                    },
                )]),
            )
            .await?;
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let agents = Arc::new(FakeAgents {
            snapshots: HashMap::from([("agent-a".to_owned(), snapshot("agent-a"))]),
            revoked: std::sync::Mutex::new(Vec::new()),
            revoke_started: Some(started.clone()),
            revoke_release: Some(release.clone()),
        });
        let adapter = BuildingBlockAdapter {
            store: store.clone(),
            placement,
            agents: agents.clone(),
            locations: o3k_kernel::LocationRegistry::default(),
            lifecycle_lock: Arc::new(tokio::sync::Mutex::new(())),
        };
        let auth = operator_context();
        adapter
            .enroll(
                o3k_kernel::BuildingBlock::enrolling(
                    "block-a",
                    "agent-a",
                    vec!["agent-a".to_owned()],
                    None,
                    None,
                )?,
                &auth,
            )
            .await?;
        let ready = adapter
            .transition(
                "block-a",
                o3k_kernel::BuildingBlockState::Ready,
                1,
                vec![],
                &auth,
            )
            .await?;
        adapter
            .transition(
                "block-a",
                o3k_kernel::BuildingBlockState::Draining,
                ready.block.generation,
                vec![],
                &auth,
            )
            .await?;
        let draining = store
            .get_building_block("block-a")
            .await?
            .ok_or("block-a missing after drain")?
            .block()?;
        let removal = tokio::spawn({
            let adapter = adapter;
            async move {
                adapter
                    .transition(
                        "block-a",
                        o3k_kernel::BuildingBlockState::Removed,
                        draining.generation,
                        vec![],
                        &auth,
                    )
                    .await
            }
        });
        started.notified().await;
        removal.abort();
        release.notify_one();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let bootstrap = store
            .get_bootstrap_state("default")
            .await?
            .ok_or("bootstrap state missing after cancellation")?;
        let revoked: BTreeMap<String, bool> = serde_json::from_str(&bootstrap.revoked_agents)?;
        assert_eq!(revoked.get("agent-a"), Some(&true));
        let live_revocations = agents
            .revoked
            .lock()
            .map_err(|_| "revocation test lock poisoned")?;
        assert_eq!(live_revocations.as_slice(), ["agent-a"]);
        Ok(())
    }

    #[test]
    fn compute_blocker_matches_before_provider_identity_projection() {
        let resource = ResourceRecord {
            id: Uuid::new_v4(),
            kind: "compute_instance".to_owned(),
            project_id: "project-a".to_owned(),
            generation: 1,
            observed_generation: 1,
            desired_state: serde_json::json!({
                "operation_id": Uuid::new_v4(),
                "o3k_server_id": Uuid::new_v4(),
                "name": "workload-a",
                "vcpus": 1,
                "memory_mib": 512,
                "idempotency_key": "create-workload-a",
                "placement_provider_id": "agent-a",
            })
            .to_string(),
            observed_state: "ACTIVE".to_owned(),
            provider_id: None,
        };

        let block_provider_ids = BTreeSet::from(["agent-a"]);
        assert!(matches!(
            BuildingBlockAdapter::resource_matches_provider_ids(
                "compute_instance",
                &resource,
                &block_provider_ids,
            ),
            Ok(true)
        ));
    }

    #[test]
    fn malformed_compute_intent_fails_closed_for_drain_blockers() {
        let resource = ResourceRecord {
            id: Uuid::new_v4(),
            kind: "compute_instance".to_owned(),
            project_id: "project-a".to_owned(),
            generation: 1,
            observed_generation: 1,
            desired_state: "not-json".to_owned(),
            observed_state: "ACTIVE".to_owned(),
            provider_id: None,
        };

        let result = BuildingBlockAdapter::resource_matches_provider_ids(
            "compute_instance",
            &resource,
            &BTreeSet::from(["agent-a"]),
        );
        assert!(result.is_err());
    }
}
