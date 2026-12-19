use super::{
    NetworkLeaseTaskRegistry, RealmPlanAttempt, RealmReconciliationLease,
    execution_command_id_for_agent_epoch, latest_realm_host_work, realm_host_may_still_own,
    recovery_successor_parent,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tracing;
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct FabricRealmReconciler {
    pub(crate) network: o3k_network::NetworkService,
    pub(crate) coordination: Arc<dyn o3k_store::CoordinationRepository>,
    pub(crate) durable: Arc<dyn o3k_store::DurableStore>,
    pub(crate) registry: Arc<dyn o3k_provider::AgentNodeRegistry>,
    pub(crate) dispatcher: Arc<dyn o3k_network::NetworkPlanDispatcher>,
    pub(crate) controller: o3k_network::NetworkControllerLease,
    pub(crate) fabric_domain_id: Uuid,
    pub(crate) network_external_realm_id: Option<Uuid>,
    pub(crate) public_allocator: Option<Arc<o3k_network::PublicAddressAllocator>>,
    pub(crate) reconciliation_locks:
        Arc<std::sync::Mutex<BTreeMap<Uuid, std::sync::Weak<tokio::sync::Mutex<()>>>>>,
    pub(crate) lease_tasks: NetworkLeaseTaskRegistry,
}

fn fabric_identity(
    identity: &o3k_store::FabricHostTransportIdentityRecord,
) -> o3k_domain::FabricHostIdentity {
    o3k_domain::FabricHostIdentity {
        host_id: identity.host_id.clone(),
        public_key: identity.public_key.clone(),
        underlay_endpoint: identity.underlay_endpoint.clone(),
        fabric_transport_ip: identity.fabric_transport_ip,
        provider_version: identity.provider_version.clone(),
        fabric_generation: identity.fabric_generation,
        underlay_mtu: identity.underlay_mtu,
        fabric_mtu: identity.fabric_mtu,
    }
}

impl FabricRealmReconciler {
    async fn current_compute_for_host(
        &self,
        host_id: &str,
    ) -> Result<o3k_provider::AgentNodeSnapshot, String> {
        if !o3k_provider::is_valid_host_id(host_id) {
            return Err("stable host ID is malformed".to_owned());
        }
        let matches = self.registry.snapshots_for_host(host_id).await;
        let [snapshot] = matches.as_slice() else {
            return Err(if matches.is_empty() {
                format!("stable host {host_id} has no current compute agent")
            } else {
                format!("multiple current compute agents claim stable host {host_id}")
            });
        };
        if snapshot.host_id != host_id
            || snapshot.availability != o3k_provider::AgentAvailability::Available
            || snapshot.administrative_state == o3k_provider::AgentAdministrativeState::Disabled
        {
            return Err(format!(
                "compute representation for host {host_id} is stale or unavailable"
            ));
        }
        Ok(snapshot.clone())
    }

    pub(super) fn local_realm_lock(&self, realm_id: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .reconciliation_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(&realm_id).and_then(std::sync::Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(realm_id, Arc::downgrade(&lock));
        lock
    }

    /// Confirms that the compute placement identity has a unique, current
    /// stable-host mapping. The returned host ID is the only identity written
    /// into Fabric binding state; compute ID/epoch remain in the VM command.
    pub(crate) async fn validate_compute_placement(
        &self,
        selected: &o3k_provider::AgentNodeSnapshot,
    ) -> Result<String, String> {
        if !o3k_provider::is_valid_host_id(&selected.host_id) {
            return Err("selected compute agent has no valid stable host identity".to_owned());
        }
        let current = self.current_compute_for_host(&selected.host_id).await?;
        if current.agent_id != selected.agent_id
            || current.agent_epoch != selected.agent_epoch
            || current.host_id != selected.host_id
            || current.administrative_state != o3k_provider::AgentAdministrativeState::Enabled
        {
            return Err(format!(
                "selected compute host identity or epoch is stale/ineligible (selected agent={} host={} epoch={}; current agent={} host={} epoch={} state={:?})",
                selected.agent_id,
                selected.host_id,
                selected.agent_epoch,
                current.agent_id,
                current.host_id,
                current.agent_epoch,
                current.administrative_state
            ));
        }
        let identities = self
            .network
            .list_fabric_host_transport_identities()
            .await
            .map_err(|error| error.to_string())?;
        let matches = identities
            .iter()
            .filter(|identity| identity.host_id == selected.host_id)
            .collect::<Vec<_>>();
        let [identity] = matches.as_slice() else {
            return Err(
                "selected stable host has missing or ambiguous Fabric enrollment".to_owned(),
            );
        };
        if identity.administrative_state != "enabled" {
            return Err("selected stable host is not enabled for Fabric".to_owned());
        }
        if self
            .dispatcher
            .target_for_host(&selected.host_id)
            .await
            .map_err(|error| error.to_string())?
            .is_none()
        {
            return Err("selected stable host has no network-agent control target".to_owned());
        }
        Ok(selected.host_id.clone())
    }

    /// Recovers durable command history independently of active endpoint
    /// discovery. This is required for remove commands belonging to a realm
    /// whose final endpoint has already been deleted canonically.
    async fn observe_realm_history(&self, realm_id: Uuid) -> Result<(), String> {
        let local_lock = self.local_realm_lock(realm_id);
        let _local_guard = local_lock.lock().await;
        let mut lease = RealmReconciliationLease::acquire(
            self.lease_tasks.clone(),
            self.coordination.clone(),
            &self.controller,
            realm_id,
        )
        .await?;
        let result = self
            .observe_realm_history_under_lease(realm_id, &lease)
            .await;
        let release = lease.relinquish().await;
        match (result, release) {
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    async fn observe_realm_history_under_lease(
        &self,
        realm_id: Uuid,
        lease: &RealmReconciliationLease,
    ) -> Result<(), String> {
        let not_found = self.observe_unresolved_realm_work(realm_id, lease).await?;
        for record in not_found {
            let historical: o3k_network::NetworkPlanCommand =
                serde_json::from_slice(&record.snapshot).map_err(|_| {
                    format!(
                        "historical command {} has a corrupt snapshot",
                        record.command_id
                    )
                })?;
            if historical.action != o3k_network::NetworkPlanAction::Remove {
                return Err(format!(
                    "historical apply {} awaits current canonical realm derivation",
                    record.command_id
                ));
            }
            let realms = self
                .network
                .list_active_realms_for_reconciliation()
                .await
                .map_err(|error| error.to_string())?;
            let still_populated = if let Some(realm) = realms.iter().find(|r| r.id == realm_id) {
                self.network
                    .list_canonical_endpoints_for_project(&realm.project_id, realm_id)
                    .await
                    .map_err(|error| error.to_string())?
                    .iter()
                    .any(|endpoint| endpoint.state == "active")
            } else {
                false
            };
            if still_populated {
                return Err(format!(
                    "historical remove {} conflicts with current populated realm state",
                    record.command_id
                ));
            }
            let target = self
                .dispatcher
                .target_for_host(&record.target_host_id)
                .await
                .map_err(|error| error.to_string())?
                .ok_or_else(|| {
                    format!(
                        "network-agent target for host {} is unavailable",
                        record.target_host_id
                    )
                })?;
            if target.agent_id != record.target_agent_id {
                return Err(format!(
                    "historical command {} belongs to a different network-agent identity",
                    record.command_id
                ));
            }
            let deadline = super::unix_time_millis().saturating_add(30_000);
            let status = if recovery_successor_parent(&record).is_some() {
                let mut successor = historical;
                successor.target.agent_epoch = target.agent_epoch;
                successor.deadline_unix_ms = deadline;
                successor.plan.deadline_unix_ms = deadline;
                self.dispatcher
                    .dispatch_existing_successor(successor, record.command_id.clone())
                    .await
            } else {
                let mut successor = historical;
                successor.target = target;
                successor.controller = self.controller.clone();
                successor.operation_id = Uuid::new_v5(
                    &successor.operation_id,
                    format!("recovery-remove:{}", successor.plan.fingerprint_sha256).as_bytes(),
                );
                successor.command_id = Uuid::new_v5(
                    &Uuid::parse_str(&record.command_id)
                        .map_err(|_| "bad historical command ID")?,
                    b"superseding-removal",
                );
                successor.idempotency_key = format!("{}:recovery", successor.idempotency_key);
                successor.deadline_unix_ms = deadline;
                successor.plan.operation_id = successor.operation_id;
                successor.plan.deadline_unix_ms = deadline;
                if let Some(fabric) = successor.plan.fabric.take() {
                    successor.plan = successor
                        .plan
                        .with_fabric(fabric)
                        .map_err(|error| error.to_string())?;
                }
                self.dispatcher
                    .dispatch_superseding(successor, record.command_id.clone(), record.revision)
                    .await
            }
            .map_err(|error| error.to_string())?;
            lease.assert_current().await?;
            if status != o3k_network::NetworkPlanStatus::Succeeded {
                return Err(format!(
                    "successor cleanup for historical command {} is not observed successful",
                    record.command_id
                ));
            }
        }
        Ok(())
    }

    /// Completes the supported subnet deletion workflow. Durable plan
    /// snapshots identify every host that may still own this Realm; provider
    /// observations prove absence before the canonical VNI binding is
    /// released. Runtime observations never expand the cleanup target set.
    pub(crate) async fn delete_subnet_for_project(
        &self,
        project_id: &str,
        realm_id: Uuid,
    ) -> Result<(), String> {
        let local_lock = self.local_realm_lock(realm_id);
        let _local_guard = local_lock.lock().await;
        let mut lease = RealmReconciliationLease::acquire(
            self.lease_tasks.clone(),
            self.coordination.clone(),
            &self.controller,
            realm_id,
        )
        .await?;
        let result = async {
            // Atomically reject remaining canonical dependents and fence the
            // Realm before inspecting/removing provider state. If historical
            // endpoint cleanup is still running or ambiguous, the durable
            // deleting state blocks new attachments and startup recovery can
            // resume this same operation.
            self.network
                .begin_canonical_realm_deletion_for_project(project_id, realm_id)
                .await
                .map_err(|error| format!("cannot begin AddressRealm deletion: {error}"))?;
            lease.assert_current().await?;
            self.observe_realm_history_under_lease(realm_id, &lease)
                .await?;

            let realm = self
                .network
                .get_canonical_realm_for_project(project_id, realm_id)
                .await
                .map_err(|error| format!("cannot read deleting AddressRealm: {error}"))?;
            if realm.state != "deleting" {
                return Err("AddressRealm did not enter deleting state".to_owned());
            }
            let bindings = self
                .network
                .list_realm_bindings_for_reconciliation(realm_id)
                .await
                .map_err(|error| error.to_string())?;
            let history = self
                .durable
                .list_network_plan_work_history()
                .await
                .map_err(|error| format!("cannot load durable Fabric cleanup history: {error}"))?;
            let by_host = latest_realm_host_work(history, realm_id)?;

            // A bound v3 Realm must have durable host plan history. With no
            // binding there is no current VNI to release, but any retained
            // host snapshots are still observed before finalization.
            if !bindings.is_empty() && by_host.is_empty() {
                return Err("bound AddressRealm has no durable provider cleanup targets".to_owned());
            }
            for binding in &bindings {
                if binding.state != "active" && binding.state != "deleting" {
                    return Err("AddressRealm encapsulation binding is not current".to_owned());
                }
            }

            let enrolled = self
                .network
                .list_fabric_host_transport_identities()
                .await
                .map_err(|error| error.to_string())?;
            for (host_id, latest) in by_host {
                if !realm_host_may_still_own(&latest) {
                    continue;
                }
                lease.assert_current().await?;
                // Prefer an already-issued removal command; otherwise use a
                // durable Apply snapshot as the exact ownership identity from
                // which to derive a new idempotent Remove command.
                // Realm generation establishes host-plan order: an older
                // successful Remove may have been followed by a later Apply.
                let selected = latest.record;
                let mut historical = latest.command;
                let fabric = historical
                    .plan
                    .fabric
                    .as_ref()
                    .ok_or_else(|| "durable cleanup plan lacks Fabric identity".to_owned())?;
                if fabric.realm_id != realm_id || fabric.local_host != host_id {
                    return Err("durable cleanup plan does not match its host target".to_owned());
                }
                if !bindings.is_empty()
                    && !bindings.iter().any(|binding| {
                        fabric.encapsulation.fabric_domain_id.to_string()
                            == binding.fabric_domain_id
                            && fabric.encapsulation.realm_id == binding.realm_id
                            && fabric.encapsulation.provider_segment_id
                                == u32::try_from(binding.provider_segment_id).unwrap_or_default()
                            && fabric.encapsulation.binding_generation == binding.binding_generation
                    })
                {
                    return Err("durable plan does not match the current VNI binding".to_owned());
                }
                let identity = enrolled
                    .iter()
                    .find(|identity| identity.host_id == host_id)
                    .ok_or_else(|| {
                        format!("cleanup target {host_id} has no current Fabric identity")
                    })?;
                if identity.administrative_state != "enabled"
                    || identity.fabric_generation != fabric.local_fabric_generation
                {
                    return Err(format!(
                        "cleanup target {host_id} has stale or disabled Fabric identity"
                    ));
                }
                let target = self
                    .dispatcher
                    .target_for_host(&host_id)
                    .await
                    .map_err(|error| error.to_string())?
                    .ok_or_else(|| format!("cleanup host {host_id} has no network-agent target"))?;
                if target.agent_id != selected.target_agent_id {
                    return Err(format!(
                        "cleanup history for {host_id} belongs to a different network agent"
                    ));
                }

                let realm_delete_key = format!(
                    "fabric-realm-delete:{realm_id}:{host_id}:{}",
                    realm.generation
                );
                // The dispatcher scopes execution identity to the enrolled
                // agent epoch. Compare the durable command identity, rather
                // than its pre-dispatch semantic key, so a completed Realm
                // REMOVE is observed and reused after retry/restart.
                let execution_realm_delete_key = format!(
                    "{realm_delete_key}:agent-epoch:{}",
                    selected.target_agent_epoch
                );
                let is_current_realm_remove = historical.action
                    == o3k_network::NetworkPlanAction::Remove
                    && historical.idempotency_key == execution_realm_delete_key;
                if historical.action == o3k_network::NetworkPlanAction::Remove {
                    let command_id = Uuid::parse_str(&selected.command_id)
                        .map_err(|_| "durable cleanup command ID is malformed")?;
                    let history_status = self
                        .dispatcher
                        .observe_command(&host_id, target.clone(), command_id)
                        .await
                        .map_err(|error| format!("provider removal observation failed: {error}"))?;
                    match history_status {
                        Some(o3k_network::NetworkPlanStatus::Succeeded)
                            if is_current_realm_remove =>
                        {
                            continue;
                        }
                        Some(o3k_network::NetworkPlanStatus::Succeeded) => {
                            // This may be an endpoint-level REMOVE from the
                            // final port deletion. Its successful observation
                            // does not prove the host's realm bridge/VXLAN and
                            // shared provider state are absent; issue the
                            // generation-specific Realm removal below.
                        }
                        Some(o3k_network::NetworkPlanStatus::Applying)
                        | Some(o3k_network::NetworkPlanStatus::Unknown) => {
                            return Err(format!(
                                "provider removal on {host_id} is not proven absent"
                            ));
                        }
                        None => {
                            // not_found proves only that this historical
                            // command was not admitted. A fresh Remove below
                            // is safe and uses the same accepted plan identity.
                        }
                        Some(o3k_network::NetworkPlanStatus::Accepted) => {
                            return Err(format!("provider removal on {host_id} is still running"));
                        }
                    }
                }

                let deadline = super::unix_time_millis().saturating_add(30_000);
                let operation_id = Uuid::new_v5(
                    &realm_id,
                    format!("realm-delete:{}:{}", realm.generation, host_id).as_bytes(),
                );
                historical.action = o3k_network::NetworkPlanAction::Remove;
                historical.target = target;
                historical.controller = self.controller.clone();
                historical.operation_id = operation_id;
                historical.command_id = Uuid::new_v5(
                    &operation_id,
                    format!("remove:{}:{}", host_id, historical.plan.fingerprint_sha256).as_bytes(),
                );
                historical.idempotency_key = realm_delete_key;
                historical.deadline_unix_ms = deadline;
                historical.plan.operation_id = operation_id;
                historical.plan.plan_id = operation_id;
                historical.plan.deadline_unix_ms = deadline;
                if let Some(fabric) = historical.plan.fabric.take() {
                    historical.plan = historical
                        .plan
                        .with_fabric(fabric)
                        .map_err(|error| error.to_string())?;
                }
                lease.assert_current().await?;
                let status = self
                    .dispatcher
                    .dispatch(historical.clone())
                    .await
                    .map_err(|error| format!("provider Remove dispatch failed: {error}"))?;
                if status != o3k_network::NetworkPlanStatus::Succeeded {
                    return Err(format!("provider Remove on {host_id} is not successful"));
                }
                lease.assert_current().await?;
                let execution_command_id = execution_command_id_for_agent_epoch(
                    historical.command_id,
                    &historical.target.agent_epoch,
                );
                let final_observation = self
                    .dispatcher
                    .observe_command(&host_id, historical.target, execution_command_id)
                    .await
                    .map_err(|error| format!("provider absence observation failed: {error}"))?;
                match final_observation {
                    Some(o3k_network::NetworkPlanStatus::Succeeded) => {}
                    _ => return Err(format!("provider absence on {host_id} is not proven")),
                }
            }

            let observations = bindings
                .into_iter()
                .map(o3k_network::RealmCleanupObservation::Absent)
                .collect();
            match self
                .network
                .observe_canonical_realm_cleanup_for_project(project_id, realm_id, observations)
                .await
                .map_err(|error| format!("cannot finalize AddressRealm cleanup: {error}"))?
            {
                o3k_network::RealmCleanupProgress::Removed { .. } => {}
                o3k_network::RealmCleanupProgress::Deleting { .. }
                | o3k_network::RealmCleanupProgress::AwaitingObservation { .. } => {
                    return Err(
                        "provider absence was not accepted for AddressRealm cleanup".to_owned()
                    );
                }
            }
            self.network
                .delete_subnet_for_project(project_id, realm_id)
                .await
                .map_err(|error| format!("cannot remove compatibility subnet metadata: {error}"))?;
            lease.assert_current().await?;
            Ok(())
        }
        .await;
        let release = lease.relinquish().await;
        match (result, release) {
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    pub(crate) async fn reconcile_realm(
        &self,
        project_id: &str,
        network_id: Uuid,
        operation_id: Uuid,
        deadline_unix_ms: u64,
    ) -> Result<(), String> {
        self.reconcile_realm_internal(project_id, network_id, operation_id, deadline_unix_ms, None)
            .await
    }

    pub(crate) async fn reconcile_realm_after_unbind(
        &self,
        project_id: &str,
        network_id: Uuid,
        operation_id: Uuid,
        deadline_unix_ms: u64,
        departing_host_id: &str,
    ) -> Result<(), String> {
        self.reconcile_realm_internal(
            project_id,
            network_id,
            operation_id,
            deadline_unix_ms,
            Some(departing_host_id),
        )
        .await
    }

    /// Reconstructs the complete desired realm directory from canonical
    /// endpoints plus accepted port bindings, then sends one host-local v3
    /// plan to each current participating agent.
    async fn reconcile_realm_internal(
        &self,
        project_id: &str,
        network_id: Uuid,
        _operation_id: Uuid,
        deadline_unix_ms: u64,
        _departing_host_id: Option<&str>,
    ) -> Result<(), String> {
        let realms = self
            .network
            .list_canonical_realms_for_project(project_id, network_id)
            .await
            .map_err(|error| error.to_string())?
            .into_iter()
            .filter(|realm| realm.state == "active")
            .collect::<Vec<_>>();
        let [realm_record] = realms.as_slice() else {
            return Err(
                "Fabric v3 requires exactly one active AddressRealm per network".to_owned(),
            );
        };
        let local_lock = self.local_realm_lock(realm_record.id);
        let _local_guard = local_lock.lock().await;
        let mut _realm_lease = RealmReconciliationLease::acquire(
            self.lease_tasks.clone(),
            self.coordination.clone(),
            &self.controller,
            realm_record.id,
        )
        .await?;
        let result = async {
            let not_found = self
                .observe_unresolved_realm_work(realm_record.id, &_realm_lease)
                .await?;
            let (prefix_address, prefix_len) = realm_record
                .prefix
                .split_once('/')
                .ok_or_else(|| "canonical AddressRealm prefix is malformed".to_owned())?;
            let prefix = o3k_domain::Ipv4Prefix::new(
                prefix_address
                    .parse()
                    .map_err(|_| "canonical AddressRealm IPv4 prefix is malformed")?,
                prefix_len
                    .parse()
                    .map_err(|_| "canonical AddressRealm prefix length is malformed")?,
            )
            .ok_or_else(|| "canonical AddressRealm prefix is invalid".to_owned())?;
            let realm = o3k_domain::AddressRealm {
                id: realm_record.id,
                network_id,
                project_id: project_id.to_owned(),
                prefix,
                overlapping_prefixes: realm_record.overlapping_prefixes,
            };
            let endpoints = self
                .network
                .list_canonical_endpoints_for_project(project_id, realm.id)
                .await
                .map_err(|error| error.to_string())?;
            let identities = self
                .network
                .list_fabric_host_transport_identities()
                .await
                .map_err(|error| error.to_string())?;
            let mut transport_by_host = BTreeMap::new();
            for identity in identities {
                if !o3k_provider::is_valid_host_id(&identity.host_id)
                    || transport_by_host
                        .insert(identity.host_id.clone(), identity)
                        .is_some()
                {
                    return Err(
                        "Fabric host identities have an invalid or duplicate host ID".to_owned(),
                    );
                }
            }
            let mut locations = Vec::new();
            let mut participants_by_host = BTreeMap::new();
            let mut selected_ports = BTreeMap::new();
            for endpoint in endpoints
                .into_iter()
                .filter(|endpoint| endpoint.state == "active")
            {
                let port = self
                    .network
                    .get_port_for_project(project_id, endpoint.id)
                    .await
                    .map_err(|error| error.to_string())?;
                let Some(host_id) = port.binding_host.as_deref() else {
                    continue;
                };
                if port.binding_state.as_deref() == Some("down") {
                    continue;
                }
                if port.binding_generation == 0 {
                    return Err("selected Fabric endpoint lacks placement generation".to_owned());
                }
                let _compute = self.current_compute_for_host(host_id).await?;
                let identity = transport_by_host
                    .get(host_id)
                    .ok_or_else(|| "selected endpoint host lacks Fabric enrollment".to_owned())?;
                if identity.administrative_state != "enabled" {
                    return Err(
                        "selected endpoint host is disabled or draining for Fabric".to_owned()
                    );
                }
                let fabric_identity = fabric_identity(identity);
                match participants_by_host.get(&fabric_identity.host_id) {
                    Some(existing) if existing != &fabric_identity => {
                        return Err("conflicting Fabric identities resolve to one host".to_owned());
                    }
                    Some(_) => {}
                    None => {
                        participants_by_host
                            .insert(fabric_identity.host_id.clone(), fabric_identity);
                    }
                }
                locations.push(o3k_domain::EndpointLocation {
                    endpoint_id: endpoint.id,
                    project_id: endpoint.project_id,
                    realm_id: endpoint.realm_id,
                    fixed_ip: endpoint.fixed_ip,
                    mac: endpoint.mac,
                    selected_host: host_id.to_owned(),
                    endpoint_generation: endpoint.generation,
                    placement_generation: port.binding_generation,
                });
                selected_ports.insert(endpoint.id, port);
            }
            let mut participants = participants_by_host.values().cloned().collect::<Vec<_>>();
            participants.sort_by(|left, right| left.host_id.cmp(&right.host_id));
            let selected_subnets = selected_ports
                .values()
                .map(|port| {
                    port.subnet_id
                        .ok_or_else(|| "Fabric endpoint has no subnet".to_owned())
                })
                .collect::<Result<BTreeSet<_>, _>>()?;
            if selected_subnets.len() > 1 {
                return Err("Fabric AddressRealm endpoints do not resolve to one subnet".to_owned());
            }
            let realm_subnet = if let Some(subnet_id) = selected_subnets.iter().next() {
                let subnet = self
                    .network
                    .get_subnet_for_project(project_id, *subnet_id)
                    .await
                    .map_err(|error| error.to_string())?;
                if subnet.network_id != network_id
                    || subnet.gateway_ip == prefix.network
                    || !prefix.contains(subnet.gateway_ip)
                {
                    return Err(
                        "Fabric subnet configuration conflicts with its AddressRealm".to_owned(),
                    );
                }
                Some(subnet)
            } else {
                None
            };
            let binding = self
                .network
                .ensure_vxlan_realm_binding(self.fabric_domain_id, realm_record)
                .await
                .map_err(|error| error.to_string())?;
            let mut all_policies = self
                .network
                .list_policies_for_project(project_id, network_id)
                .await
                .map_err(|error| error.to_string())?;
            all_policies.sort_by_key(|policy| policy.id);
            locations.sort_by_key(|endpoint| endpoint.endpoint_id);
            let mut policy_defaults = BTreeMap::new();
            for endpoint in &locations {
                policy_defaults.insert(
                    endpoint.endpoint_id,
                    self.network
                        .policy_defaults_for_endpoint(project_id, endpoint.endpoint_id)
                        .await
                        .map_err(|error| error.to_string())?,
                );
            }
            let mut semantic_identity = format!(
                "realm:{}:{}:binding:{:?}:{}:{}:dhcp:{:?}:action:{}",
                realm.id,
                realm_record.generation,
                binding.provider_kind,
                binding.provider_segment_id,
                binding.binding_generation,
                realm_subnet.as_ref().map(|subnet| (
                    subnet.enable_dhcp,
                    subnet.gateway_ip,
                    subnet.cidr.as_str(),
                )),
                if participants.is_empty() {
                    "remove"
                } else {
                    "apply"
                }
            );
            for endpoint in &locations {
                semantic_identity.push_str(&format!(
                    "|endpoint:{}:{}:{}:{}:{}:{}:{}",
                    endpoint.endpoint_id,
                    endpoint.project_id,
                    endpoint.fixed_ip,
                    endpoint.mac,
                    endpoint.selected_host,
                    endpoint.endpoint_generation,
                    endpoint.placement_generation
                ));
            }
            for participant in &participants {
                semantic_identity.push_str(&format!(
                    "|host:{}:{}:{}:{}:{}:{}",
                    participant.host_id,
                    participant.fabric_generation,
                    participant.fabric_transport_ip,
                    participant.public_key,
                    participant.underlay_endpoint,
                    participant.fabric_mtu
                ));
            }
            for policy in &all_policies {
                semantic_identity.push_str(&format!(
                    "|policy:{}:{}:{:?}:{:?}:{:?}:{:?}:{:?}",
                    policy.id,
                    policy.endpoint_id,
                    policy.direction,
                    policy.protocol,
                    policy.ports,
                    policy.source,
                    policy.destination
                ));
            }
            for (endpoint_id, defaults) in &policy_defaults {
                semantic_identity.push_str(&format!("|policy-default:{endpoint_id}:{defaults:?}"));
            }
            let operation_id = Uuid::new_v5(&realm.id, semantic_identity.as_bytes());
            let history = self
                .durable
                .list_network_plan_work_history()
                .await
                .map_err(|error| format!("cannot load durable Realm host history: {error}"))?;
            let latest_by_host = latest_realm_host_work(history, realm.id)?;
            let retiring_hosts = latest_by_host
                .iter()
                .filter(|(host_id, work)| {
                    !participants_by_host.contains_key(*host_id) && realm_host_may_still_own(work)
                })
                .map(|(host_id, work)| (host_id.clone(), work))
                .collect::<Vec<_>>();
            let directory = o3k_domain::RealmEndpointDirectory::build(
                &realm,
                locations.clone(),
                &[],
                realm_record.generation,
            )
            .map_err(|error| error.to_string())?;
            let realm_generations = BTreeMap::from([(realm.id, realm_record.generation)]);

            // Durable history, rather than an unbind callback argument, owns
            // retiring-host discovery. Dispatch all retirements first so a
            // leaving DHCP authority is observed absent before survivors can
            // select a replacement.
            for (host_id, latest) in retiring_hosts {
                _realm_lease.assert_current().await?;
                let historical_fabric = latest
                    .command
                    .plan
                    .fabric
                    .as_ref()
                    .ok_or_else(|| "historical host plan lacks Fabric identity".to_owned())?;
                let identity_record = transport_by_host.get(&host_id).ok_or_else(|| {
                    format!("retiring host {host_id} has no current Fabric enrollment")
                })?;
                if identity_record.fabric_generation != historical_fabric.local_fabric_generation {
                    return Err(format!(
                        "retiring host {host_id} has a stale Fabric generation"
                    ));
                }
                if historical_fabric.encapsulation.fabric_domain_id != self.fabric_domain_id
                    || historical_fabric.encapsulation.realm_id != realm.id
                    || historical_fabric.encapsulation.provider_segment_id
                        != binding.provider_segment_id
                    || historical_fabric.encapsulation.binding_generation
                        != binding.binding_generation
                {
                    return Err(format!(
                        "retiring host {host_id} history conflicts with the current Realm VNI binding"
                    ));
                }
                let identity = fabric_identity(identity_record);
                let tenant_mtu = identity.fabric_mtu.checked_sub(50).ok_or_else(|| {
                    "retiring Fabric host MTU is below the tenant minimum".to_owned()
                })?;
                let mut remove_participants = participants.clone();
                remove_participants.push(identity.clone());
                remove_participants.sort_by(|left, right| left.host_id.cmp(&right.host_id));
                let fabric = directory
                    .compile_fabric_plan(
                        &identity,
                        &remove_participants,
                        tenant_mtu,
                        &binding,
                    )
                    .map_err(|error| error.to_string())?;
                let plan = o3k_network::NodeNetworkPlan {
                    schema_version: o3k_network::NODE_NETWORK_PLAN_SCHEMA_VERSION,
                    plan_id: Uuid::new_v5(
                        &operation_id,
                        format!("fabric-realm-remove:{}:{}", realm.id, identity.host_id).as_bytes(),
                    ),
                    node_id: identity.host_id.clone(),
                    operation_id,
                    deadline_unix_ms,
                    resource_generations: realm_generations.clone(),
                    intents: Vec::new(),
                    fabric: None,
                    gateway: None,
                    fingerprint_sha256: String::new(),
                }
                .with_fabric(fabric)
                .map_err(|error| error.to_string())?;
                let target = self
                    .dispatcher
                    .target_for_host(&host_id)
                    .await
                    .map_err(|error| error.to_string())?
                    .ok_or_else(|| format!("retiring host {host_id} has no network-agent target"))?;
                if target.agent_id != latest.record.target_agent_id {
                    return Err(format!("retiring host {host_id} network-agent identity changed"));
                }
                self.dispatch_realm_plan(
                    (&target, &host_id),
                    plan,
                    o3k_network::NetworkPlanAction::Remove,
                    RealmPlanAttempt {
                        operation_id,
                        deadline_unix_ms,
                        lease: &_realm_lease,
                        historical: not_found.iter().find(|record| {
                            record.target_host_id == host_id
                                && record.target_agent_id == target.agent_id
                        }),
                    },
                )
                .await?;
            }
            if participants.is_empty() {
                if latest_by_host.is_empty() {
                    return Err("Fabric realm has no participants or durable provider history".to_owned());
                }
                return Ok(());
            }
            let realm_subnet = realm_subnet
                .ok_or_else(|| "active Fabric endpoints have no subnet DHCP settings".to_owned())?;
            let plan_set = o3k_network::compile_fabric_realm_plans(
                &realm,
                locations,
                &participants,
                &binding,
                realm_record.generation,
                operation_id,
                deadline_unix_ms,
            )
            .map_err(|error| error.to_string())?;
            let external_realm = if let Some(external_network_id) = self.network_external_realm_id {
                let external_realms = self
                    .network
                    .list_canonical_realms_for_project(project_id, external_network_id)
                    .await
                    .map_err(|error| error.to_string())?
                    .into_iter()
                    .filter(|realm| realm.state == "active")
                    .collect::<Vec<_>>();
                match external_realms.as_slice() {
                    [realm] => Some(realm.id),
                    _ => {
                        return Err(
                            "configured external AddressRealm is missing or ambiguous".to_owned()
                        );
                    }
                }
            } else {
                None
            };
            for (host_id, mut plan) in plan_set.plans {
                let local_endpoints = plan_set
                    .directory
                    .entries
                    .iter()
                    .filter(|entry| entry.selected_host == host_id)
                    .collect::<Vec<_>>();
                for endpoint in local_endpoints {
                    let port = selected_ports.get(&endpoint.endpoint_id).ok_or_else(|| {
                        "local Fabric endpoint lost its placement record".to_owned()
                    })?;
                    let subnet_id = port
                        .subnet_id
                        .ok_or_else(|| "Fabric endpoint has no subnet".to_owned())?;
                    let subnet = self
                        .network
                        .get_subnet_for_project(project_id, subnet_id)
                        .await
                        .map_err(|error| error.to_string())?;
                    let policies = all_policies
                        .iter()
                        .filter(|policy| policy.endpoint_id == endpoint.endpoint_id)
                        .cloned()
                        .collect();
                    let defaults = policy_defaults
                        .get(&endpoint.endpoint_id)
                        .cloned()
                        .ok_or_else(|| {
                            "local Fabric endpoint policy defaults disappeared".to_owned()
                        })?;
                    let public_address = if let Some(allocator) = self.public_allocator.as_ref()
                    {
                        allocator
                            .list_async(project_id)
                            .await
                            .map_err(|error| error.to_string())?
                            .into_iter()
                            .find(|allocation| {
                                allocation.endpoint_id == Some(endpoint.endpoint_id)
                            })
                            .map(|allocation| allocation.public_address)
                    } else {
                        None
                    };
                    let attachment = o3k_network::compile_attachment_plan_with_defaults(
                        o3k_network::AttachmentPlanInput {
                            endpoint_id: endpoint.endpoint_id,
                            realm_id: realm.id,
                            project_id,
                            mac: &endpoint.mac,
                            fixed_ip: endpoint.fixed_ip,
                            subnet_cidr: &subnet.cidr,
                            node_id: &host_id,
                            operation_id,
                            deadline_unix_ms,
                            public_address,
                            external_realm_id: external_realm,
                            policies,
                        },
                        defaults,
                    )
                    .map_err(|error| error.to_string())?;
                    plan.intents.extend(attachment.intents);
                }
                let fabric = plan
                    .fabric
                    .take()
                    .ok_or_else(|| "compiled realm plan has no Fabric payload".to_owned())?;
                let fabric = o3k_domain::NamespacedRoutedFabricPlan {
                    dhcp: Some(o3k_domain::FabricDhcpIntent {
                        enabled: realm_subnet.enable_dhcp,
                        gateway: realm_subnet.gateway_ip,
                    }),
                    ..fabric
                };
                plan = plan
                    .with_fabric(fabric)
                    .map_err(|error| error.to_string())?;
                let _compute = self.current_compute_for_host(&host_id).await?;
                _realm_lease.assert_current().await?;
                let target = self
                    .dispatcher
                    .target_for_host(&host_id)
                    .await
                    .map_err(|error| error.to_string())?
                    .ok_or_else(|| format!("host {host_id} has no network-agent control target"))?;
                let historical = not_found.iter().find(|record| {
                    record.target_host_id == host_id && record.target_agent_id == target.agent_id
                });
                self.dispatch_realm_plan(
                    (&target, &host_id),
                    plan,
                    o3k_network::NetworkPlanAction::Apply,
                    RealmPlanAttempt {
                        operation_id,
                        deadline_unix_ms,
                        lease: &_realm_lease,
                        historical,
                    },
                )
                .await?;
                _realm_lease.assert_current().await?;
            }
            Ok(())
        }
        .await;
        let release = _realm_lease.relinquish().await;
        match (result, release) {
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    async fn observe_unresolved_realm_work(
        &self,
        realm_id: Uuid,
        realm_lease: &RealmReconciliationLease,
    ) -> Result<Vec<o3k_store::NetworkPlanWorkRecord>, String> {
        let mut not_found = Vec::new();
        for record in self
            .durable
            .list_unresolved_network_plan_work()
            .await
            .map_err(|error| error.to_string())?
        {
            let command: o3k_network::NetworkPlanCommand = serde_json::from_slice(&record.snapshot)
                .map_err(|_| {
                    format!(
                        "unresolved network command {} has a corrupt snapshot",
                        record.command_id
                    )
                })?;
            if !command
                .plan
                .fabric
                .as_ref()
                .is_some_and(|fabric| fabric.realm_id == realm_id)
            {
                continue;
            }
            let command_id = Uuid::parse_str(&record.command_id)
                .map_err(|_| "unresolved network command ID is malformed".to_owned())?;
            if command.command_id != command_id
                || command.target.agent_id != record.target_agent_id
                || command.plan.node_id != record.target_host_id
            {
                return Err(format!(
                    "unresolved network command {} target does not match its durable work row",
                    record.command_id
                ));
            }
            let target = self
                .dispatcher
                .target_for_host(&record.target_host_id)
                .await
                .map_err(|error| error.to_string())?
                .ok_or_else(|| format!("target host {} is not enrolled", record.target_host_id))?;
            if target.agent_id != record.target_agent_id {
                return Err(format!(
                    "historical network-agent identity for host {} is no longer current",
                    record.target_host_id
                ));
            }
            realm_lease.assert_current().await?;
            let status = self
                .dispatcher
                .observe_command(&record.target_host_id, target, command_id)
                .await
                .map_err(|error| error.to_string())?;
            realm_lease.assert_current().await?;
            let next = match status {
                Some(o3k_network::NetworkPlanStatus::Succeeded) => {
                    o3k_store::NetworkPlanWorkState::Succeeded
                }
                Some(o3k_network::NetworkPlanStatus::Unknown) => {
                    o3k_store::NetworkPlanWorkState::UnknownOutcome
                }
                Some(o3k_network::NetworkPlanStatus::Applying) => continue,
                None => {
                    not_found.push(record.clone());
                    continue;
                }
                Some(_) => return Err("invalid historical command observation".to_owned()),
            };
            let outcome: &[u8] = match status {
                Some(o3k_network::NetworkPlanStatus::Succeeded) => b"observed_succeeded",
                Some(o3k_network::NetworkPlanStatus::Unknown) => b"observation_unknown",
                Some(o3k_network::NetworkPlanStatus::Applying) => unreachable!(),
                None => unreachable!("not-found work returns before transition"),
                Some(_) => unreachable!(),
            };
            if record.state != next {
                realm_lease.assert_current().await?;
                self.durable
                    .update_network_plan_work_under_lease(
                        &realm_lease.work_key,
                        &realm_lease.controller_id.0,
                        &realm_lease.controller_epoch.0,
                        realm_lease.fencing_token,
                        &record.command_id,
                        record.revision,
                        next,
                        Some(outcome),
                    )
                    .await
                    .map_err(|error| error.to_string())?;
                realm_lease.assert_current().await?;
            }
            if status == Some(o3k_network::NetworkPlanStatus::Unknown) {
                return Err(format!(
                    "historical command {} remains unknown",
                    record.command_id
                ));
            }
        }
        Ok(not_found)
    }

    async fn dispatch_realm_plan(
        &self,
        target: (&o3k_network::NetworkAgentIdentity, &str),
        plan: o3k_network::NodeNetworkPlan,
        action: o3k_network::NetworkPlanAction,
        attempt: RealmPlanAttempt<'_>,
    ) -> Result<(), String> {
        let RealmPlanAttempt {
            operation_id,
            deadline_unix_ms,
            lease: realm_lease,
            historical,
        } = attempt;
        let (agent, host_id) = target;
        if plan.node_id != host_id
            || plan
                .fabric
                .as_ref()
                .is_none_or(|fabric| fabric.local_host != host_id)
        {
            return Err("Fabric plan host does not match its dispatch target".to_owned());
        }
        if agent.agent_id.trim().is_empty() || agent.agent_epoch.trim().is_empty() {
            return Err("Fabric plan target has an invalid network-agent identity".to_owned());
        }
        let realm_id = plan
            .fabric
            .as_ref()
            .map(|fabric| fabric.realm_id)
            .ok_or_else(|| "missing Fabric plan".to_owned())?;
        let generation = plan
            .fabric
            .as_ref()
            .map(|fabric| fabric.directory_generation)
            .unwrap_or_default();
        let action_key = match action {
            o3k_network::NetworkPlanAction::Apply => "apply",
            o3k_network::NetworkPlanAction::Remove => "remove",
        };
        let command_id = Uuid::new_v5(
            &operation_id,
            format!("fabric-realm-command:{action_key}:{realm_id}:{host_id}:{generation}")
                .as_bytes(),
        );
        // Check realm ownership after resolving/locking the target agent and
        // immediately before crossing into the agent's durable admission
        // boundary. Durable work transitions are transactionally fenced by
        // the same realm lease in NetworkAgentDispatcher.
        realm_lease.assert_current().await?;
        let command = o3k_network::NetworkPlanCommand {
            command_id,
            operation_id,
            idempotency_key: format!(
                "fabric-realm:{action_key}:{realm_id}:{host_id}:{generation}:{operation_id}"
            ),
            action,
            target: agent.clone(),
            controller: self.controller.clone(),
            deadline_unix_ms,
            plan,
        };
        let status = if let Some(historical) = historical {
            if recovery_successor_parent(historical).is_some() {
                let mut successor: o3k_network::NetworkPlanCommand =
                    serde_json::from_slice(&historical.snapshot)
                        .map_err(|_| "durable recovery successor snapshot is corrupt")?;
                if successor.action != action
                    || successor.plan.fingerprint_sha256 != command.plan.fingerprint_sha256
                {
                    return Err(
                        "durable recovery successor differs from current canonical plan".to_owned(),
                    );
                }
                successor.target = command.target.clone();
                successor.deadline_unix_ms = deadline_unix_ms;
                successor.plan.deadline_unix_ms = deadline_unix_ms;
                self.dispatcher
                    .dispatch_existing_successor(successor, historical.command_id.clone())
                    .await
            } else {
                self.dispatcher
                    .dispatch_superseding(
                        command,
                        historical.command_id.clone(),
                        historical.revision,
                    )
                    .await
            }
        } else {
            self.dispatcher.dispatch(command).await
        }
        .map_err(|error| error.to_string())?;
        realm_lease.assert_current().await?;
        if status != o3k_network::NetworkPlanStatus::Succeeded {
            return Err("Fabric realm plan outcome is not observed successful".to_owned());
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl crate::native_adapters::resource::RealmDeletionWorkflow for FabricRealmReconciler {
    async fn delete_subnet(&self, project_id: &str, realm_id: Uuid) -> Result<(), String> {
        self.delete_subnet_for_project(project_id, realm_id).await
    }
}

#[async_trait::async_trait]
impl o3k_api::RealmDeletionWorkflow for FabricRealmReconciler {
    async fn delete_subnet(&self, project_id: &str, realm_id: Uuid) -> Result<(), String> {
        self.delete_subnet_for_project(project_id, realm_id).await
    }
}

/// Replays durable history as observation only, then rediscovers active
/// canonical realms through the same reconciler used by endpoint lifecycle.
/// Registration notifications wake the scan; the bounded interval also
/// retries transiently unavailable agents and observes enrollment generation
/// changes that arrive through durable configuration reload.
pub(crate) fn spawn_fabric_recovery(
    reconciler: Arc<FabricRealmReconciler>,
    durable: Arc<dyn o3k_store::DurableStore>,
    registration_notify: Arc<tokio::sync::Notify>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut retry = tokio::time::interval(std::time::Duration::from_secs(15));
        retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the interval's immediate first tick; scans below run now,
        // then on either a wake event or the bounded retry cadence.
        retry.tick().await;
        loop {
            recover_fabric_state(&reconciler, durable.as_ref()).await;
            tokio::select! {
                _ = registration_notify.notified() => {},
                _ = retry.tick() => {},
            }
        }
    })
}

pub(super) async fn recover_fabric_state(
    reconciler: &FabricRealmReconciler,
    durable: &dyn o3k_store::DurableStore,
) {
    let unresolved = match durable.list_unresolved_network_plan_work().await {
        Ok(work) => {
            let mut realm_ids = BTreeSet::new();
            for record in work {
                let command = match serde_json::from_slice::<o3k_network::NetworkPlanCommand>(
                    &record.snapshot,
                ) {
                    Ok(command) => command,
                    Err(_) => {
                        tracing::error!(command_id = %record.command_id, "unresolved network command snapshot is corrupt; preserving fail-closed state");
                        return;
                    }
                };
                if let Some(fabric) = command.plan.fabric.as_ref() {
                    realm_ids.insert(fabric.realm_id);
                }
            }
            realm_ids
        }
        Err(error) => {
            tracing::error!(%error, "cannot list unresolved Fabric work; skipping realm mutation this cycle");
            return;
        }
    };

    // Historical work is authoritative even when the last canonical
    // endpoint has disappeared and active-realm discovery therefore has
    // nothing to return. Observe it first; an ambiguous/not-found command
    // remains fail-closed in observe_unresolved_realm_work.
    for realm_id in unresolved {
        if let Err(error) = reconciler.observe_realm_history(realm_id).await {
            tracing::warn!(realm_id = %realm_id, %error, "historical Fabric work remains unresolved");
        }
    }

    let deleting_realms = match reconciler
        .network
        .list_deleting_realms_for_reconciliation()
        .await
    {
        Ok(realms) => realms,
        Err(error) => {
            tracing::error!(%error, "cannot discover AddressRealms awaiting provider cleanup");
            return;
        }
    };
    for realm in deleting_realms {
        if let Err(error) = reconciler
            .delete_subnet_for_project(&realm.project_id, realm.id)
            .await
        {
            tracing::warn!(realm_id = %realm.id, %error, "AddressRealm deletion remains pending provider observation");
        }
    }

    let realms = match reconciler
        .network
        .list_active_realms_for_reconciliation()
        .await
    {
        Ok(realms) => realms,
        Err(error) => {
            tracing::error!(%error, "cannot discover canonical active AddressRealms");
            return;
        }
    };
    for realm in realms {
        let realm_id = realm.id;
        let endpoints = match reconciler
            .network
            .list_canonical_endpoints_for_project(&realm.project_id, realm.id)
            .await
        {
            Ok(endpoints) => endpoints,
            Err(error) => {
                tracing::warn!(realm_id = %realm_id, %error, "cannot read canonical realm endpoints");
                continue;
            }
        };
        if !endpoints.iter().any(|endpoint| endpoint.state == "active") {
            continue;
        }
        let mut identity = format!("realm:{}:{}", realm.id, realm.generation);
        let mut endpoint_state = Vec::new();
        for endpoint in endpoints
            .iter()
            .filter(|endpoint| endpoint.state == "active")
        {
            let Ok(port) = reconciler
                .network
                .get_port_for_project(&realm.project_id, endpoint.id)
                .await
            else {
                endpoint_state.push(format!(
                    "{}:{}:unavailable",
                    endpoint.id, endpoint.generation
                ));
                continue;
            };
            endpoint_state.push(format!(
                "{}:{}:{}:{}:{}",
                endpoint.id,
                endpoint.generation,
                port.binding_host.as_deref().unwrap_or("unbound"),
                port.binding_generation,
                port.binding_state.as_deref().unwrap_or("unset")
            ));
        }
        endpoint_state.sort();
        identity.push_str(&format!("|{}", endpoint_state.join("|")));
        if let Ok(hosts) = reconciler
            .network
            .list_fabric_host_transport_identities()
            .await
        {
            let mut host_state = hosts
                .into_iter()
                .filter(|host| {
                    endpoint_state
                        .iter()
                        .any(|entry| entry.contains(&host.agent_id))
                })
                .map(|host| format!("{}:{}", host.host_id, host.fabric_generation))
                .collect::<Vec<_>>();
            host_state.sort();
            identity.push_str(&format!("|hosts:{}", host_state.join("|")));
        }
        let operation_id = Uuid::new_v5(&realm.id, identity.as_bytes());
        if let Err(error) = reconciler
            .reconcile_realm(
                &realm.project_id,
                realm.network_id,
                operation_id,
                crate::composition::unix_time_millis().saturating_add(30_000),
            )
            .await
        {
            tracing::warn!(realm_id = %realm_id, %error, "Fabric realm startup reconciliation did not converge");
        }
    }
}
