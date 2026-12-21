//! O3K public API adapter crate root: the public surface (`AppState`,
//! `router`, `router_with_state`), router composition, and version/health
//! discovery. Protocol adapters live in the sibling modules (`identity`,
//! `image`, `network`, `compute`, `placement`, `volume_attachment`), shared
//! helpers in `auth` (token validation) and `error` (error envelopes), and
//! the router-wide microversion negotiation in `middleware`. Axum
//! routing/extractors and OpenStack JSON wire models stay in this crate.
//!
//! Note: this crate also hosts the native API routes (o3k-native-api) when
//! `AppState.native_api` is configured. This is a pragmatic composition
//! choice: both the OpenStack and native adapters are northbound protocol
//! adapters over the same canonical application services, and sharing the
//! axum Router/state type avoids a complex nested-routing layer. The
//! architectural intent (sibling adapters) is unchanged — see ADR-0173 §13.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    Json, Router,
    extract::{FromRef, Request, State},
    http::{HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use o3k_compute::ComputeService;
use o3k_compute_agent::NodeRegistry;
use o3k_console::ConsoleService;
use o3k_identity::TokenService;
use o3k_image::ImageService;
use o3k_native_api::NativeApiState;
use o3k_network::NetworkService;
use o3k_network::PublicAddressAllocator;
use serde::Serialize;

mod auth;
mod backup_admission;
mod compute;
mod error;
mod identity;
mod image;
mod middleware;
mod network;
mod pagination;
mod placement;
mod volume;
mod volume_attachment;

#[cfg(feature = "test-diagnostics")]
#[doc(hidden)]
pub use compute::ComputeErrorDiagnostic;

pub use volume::{
    VOLUME_ALLOCATION_METER, observe_volume_allocation, observe_volume_open_if_consuming,
    recover_native_volumes, repair_volume_metering, volume_state_consumes,
};

#[doc(hidden)]
pub use backup_admission::{BackupAdmissionError, BackupExclusion};
pub use network::recover_l3_gateway_operations;

use crate::{
    compute::{
        create_flavor, create_keypair, create_server, delete_flavor, delete_keypair, delete_server,
        list_flavor_extra_specs, list_flavors, list_keypairs, list_servers, server_action,
        show_flavor, show_keypair, show_server, show_server_metadata, update_server,
    },
    identity::{
        check_token, issue_token, list_auth_projects, list_projects, list_user_projects,
        validate_token,
    },
    image::{create_image, delete_image, download_image, list_images, show_image, upload_image},
    middleware::{compatibility_trace_middleware, microversion_middleware},
    network::{
        add_router_interface, create_floating_ip, create_network, create_network_policy,
        create_port, create_router, create_security_group, create_security_group_rule,
        create_subnet, delete_floating_ip, delete_network, delete_network_policy, delete_port,
        delete_router, delete_security_group, delete_security_group_rule, delete_subnet,
        list_extensions, list_floating_ips, list_network_policies, list_networks, list_ports,
        list_routers, list_security_group_rules, list_security_groups, list_subnets,
        remove_router_interface, show_floating_ip, show_network, show_network_policy, show_port,
        show_router, show_security_group, show_security_group_rule, show_subnet,
        update_floating_ip, update_network, update_network_policy, update_port, update_router,
        update_security_group, update_subnet,
    },
    placement::placement_discovery,
    volume_attachment::{
        attach_volume, delete_volume_attachment, list_volume_attachments, show_volume_attachment,
    },
};

/// The public console request and the agent observation must share one
/// bounded budget.  The protected real-host harness allows fifteen seconds
/// for a console query, so the API must not expire the agent dispatch sooner.
pub const CONSOLE_AGENT_DISPATCH_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
}

/// Builds the default router: `AppState::new()` marked ready immediately and
/// passed to [`router_with_state`]. Intended for tests and standalone runs.
pub fn router() -> Router {
    let state = AppState::new();
    state.set_ready(true);
    router_with_state(state)
}

/// Composition-root state for the O3K API router: the optional service
/// instances (identity, image, network, compute, console, agent registry)
/// that the protocol adapters dispatch to, plus independent runtime and
/// bootstrap readiness gates.
#[derive(Clone)]
pub struct AppState {
    /// Readiness is the conjunction of independent runtime and bootstrap
    /// gates.  Keeping the inputs separate prevents a bootstrap transition
    /// from accidentally resurrecting readiness after a control/runtime
    /// failure.
    runtime_ready: Arc<AtomicBool>,
    bootstrap_ready: Arc<AtomicBool>,
    identity: Option<Arc<TokenService>>,
    image: Option<Arc<ImageService>>,
    network: Option<Arc<NetworkService>>,
    realm_deletion_workflow: Option<Arc<dyn RealmDeletionWorkflow>>,
    public_allocator: Option<Arc<PublicAddressAllocator>>,
    network_external_realm_id: Option<uuid::Uuid>,
    network_dispatcher: Option<Arc<dyn o3k_network::NetworkPlanDispatcher>>,
    network_controller: Option<o3k_network::NetworkControllerLease>,
    network_agent: Option<o3k_network::NetworkAgentIdentity>,
    /// Serializes canonical network mutations with their provider-plan
    /// dispatch.  A RouterInterface removal can otherwise snapshot a port
    /// while a concurrent port delete is already removing that endpoint,
    /// allowing a stale Apply to arrive after the Remove.
    network_mutation_lock: Arc<tokio::sync::Mutex<()>>,
    network_gateway_realization: bool,
    compute: Option<Arc<ComputeService>>,
    console: Option<Arc<ConsoleService>>,
    agent_registry: Option<NodeRegistry>,
    volume_attachments_enabled: bool,
    storage_store: Option<Arc<dyn o3k_store::StorageRepository>>,
    storage_provider: Option<Arc<dyn o3k_storage::StorageProvider>>,
    native_attachment_workflow: Option<Arc<dyn NativeAttachmentWorkflow>>,
    native_volume_workflow: Option<Arc<dyn NativeVolumeWorkflow>>,
    native_api: Option<NativeApiState>,
    /// Optional metering projection used by canonical volume recovery. Volume
    /// create/delete already observe through the native adapter; startup
    /// recovery completes deletes that a crash interrupted, so it must close
    /// the same allocation interval instead of leaking an open one.
    metering_observer: Option<Arc<dyn o3k_kernel::LifecycleMeteringObserver>>,
    backup_admission: backup_admission::BackupAdmission,
    /// Optional bounded process metrics registry. When `None`, HTTP metrics
    /// are not recorded and requests behave identically to before.
    metrics: Option<Arc<o3k_metrics::Metrics>>,
}

impl Default for AppState {
    /// The default deployment activates host-side L3Gateway realization;
    /// the bounded TestLab flat profile turns it off explicitly.
    fn default() -> Self {
        Self {
            runtime_ready: Arc::default(),
            bootstrap_ready: Arc::new(AtomicBool::new(true)),
            identity: None,
            image: None,
            network: None,
            realm_deletion_workflow: None,
            public_allocator: None,
            network_external_realm_id: None,
            network_dispatcher: None,
            network_controller: None,
            network_agent: None,
            network_mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
            network_gateway_realization: true,
            compute: None,
            console: None,
            agent_registry: None,
            volume_attachments_enabled: false,
            storage_store: None,
            storage_provider: None,
            native_attachment_workflow: None,
            native_volume_workflow: None,
            native_api: None,
            metering_observer: None,
            backup_admission: backup_admission::BackupAdmission::default(),
            metrics: None,
        }
    }
}

/// Typed classification of a native attachment detach failure for callers
/// that need to decide between a bounded inline retry, deferring to durable
/// storage reconciliation, or failing the current request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeAttachmentFailureClass {
    /// Failed before the durable `Detaching` transition from transient fence
    /// or store contention; safe to retry under a fresh fence and the same
    /// deterministic command identity.
    RetryablePreTransition,
    /// The durable outcome is unknown or in flight; reconciliation must
    /// observe it before any further mutation.
    InFlightUnknown,
    /// Decisive failure; do not retry or treat as success.
    Deterministic,
}

/// Typed failure payload returned by [`NativeAttachmentWorkflow::detach_classified`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeAttachmentFailure {
    class: NativeAttachmentFailureClass,
    message: String,
}

impl NativeAttachmentFailure {
    #[must_use]
    pub fn new(class: NativeAttachmentFailureClass, message: String) -> Self {
        Self { class, message }
    }

    #[must_use]
    pub fn deterministic(message: String) -> Self {
        Self::new(NativeAttachmentFailureClass::Deterministic, message)
    }

    #[must_use]
    pub const fn class(&self) -> NativeAttachmentFailureClass {
        self.class
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    #[must_use]
    pub fn into_message(self) -> String {
        self.message
    }
}

impl std::fmt::Display for NativeAttachmentFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for NativeAttachmentFailure {}

/// Durable native VolumeAttachment orchestration supplied by the composition
/// root. The protocol adapter owns authorization and wire responses; this
/// boundary owns replayable storage/compute execution and restart recovery.
#[async_trait]
pub trait NativeAttachmentWorkflow: Send + Sync {
    async fn attach(&self, attachment_id: uuid::Uuid) -> Result<(), String>;
    async fn detach(&self, attachment_id: uuid::Uuid) -> Result<(), String>;
    /// Detach once and preserve the typed failure classification. The default
    /// keeps older implementations compatible while conservatively treating
    /// their opaque error strings as deterministic (never skipped/retried).
    async fn detach_classified(
        &self,
        attachment_id: uuid::Uuid,
    ) -> Result<(), NativeAttachmentFailure> {
        self.detach(attachment_id)
            .await
            .map_err(NativeAttachmentFailure::deterministic)
    }
    async fn recover(&self) -> Result<(), String>;
}

/// Durable native volume execution supplied by the composition root.
#[async_trait]
pub trait NativeVolumeWorkflow: Send + Sync {
    async fn create(&self, volume_id: uuid::Uuid) -> Result<(), String>;
    async fn delete(&self, project_id: &str, volume_id: uuid::Uuid) -> Result<(), String>;
    async fn recover(&self) -> Result<(), String>;
}

/// Provider-aware AddressRealm cleanup supplied by the O3K composition root.
/// The Neutron-compatible API remains the client entry point, while canonical
/// network services stay independent of provider transports.
#[async_trait]
pub trait RealmDeletionWorkflow: Send + Sync {
    async fn delete_subnet(&self, project_id: &str, realm_id: uuid::Uuid) -> Result<(), String>;
}

impl FromRef<AppState> for NativeApiState {
    fn from_ref(state: &AppState) -> Self {
        state.native_api.clone().unwrap_or_default()
    }
}

impl AppState {
    /// Creates an empty state with no services configured and readiness unset.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks the router ready (or not) for `/readyz` reporting.
    ///
    /// This compatibility helper updates both gates.  Composition roots
    /// should use [`Self::set_runtime_ready`] and [`Self::set_bootstrap_ready`]
    /// independently so unrelated components cannot overwrite one another.
    pub fn set_ready(&self, ready: bool) {
        self.set_runtime_ready(ready);
        self.set_bootstrap_ready(ready);
    }

    /// Publishes the runtime/control/provider readiness input.
    pub fn set_runtime_ready(&self, ready: bool) {
        self.runtime_ready.store(ready, Ordering::Release);
    }

    /// Publishes the canonical bootstrap readiness input.
    pub fn set_bootstrap_ready(&self, ready: bool) {
        self.bootstrap_ready.store(ready, Ordering::Release);
    }

    /// Acquires exclusive admission against API router requests for a bounded
    /// backup operation. This drains in-flight API handlers and rejects new
    /// requests, but does not quiesce background workers or database sessions.
    ///
    /// This is a hidden composition hook for `o3kd`, not a supported consumer
    /// API or public O3K protocol operation.
    #[doc(hidden)]
    pub async fn begin_backup_exclusion(
        &self,
        timeout: Duration,
    ) -> Result<BackupExclusion, BackupAdmissionError> {
        self.backup_admission.begin_exclusive(timeout).await
    }

    /// Configures the Keystone-compatible token service.
    #[must_use]
    pub fn with_identity(mut self, service: TokenService) -> Self {
        self.identity = Some(Arc::new(service));
        self
    }

    /// Configures the Glance-compatible image service.
    #[must_use]
    pub fn with_image(mut self, service: ImageService) -> Self {
        self.image = Some(Arc::new(service));
        self
    }

    /// Configures the Neutron-compatible network service.
    #[must_use]
    pub fn with_network(mut self, service: NetworkService) -> Self {
        self.network = Some(Arc::new(service));
        self
    }

    /// Configures provider-aware cleanup for Neutron subnet deletion.
    #[must_use]
    pub fn with_realm_deletion_workflow(
        mut self,
        workflow: Arc<dyn RealmDeletionWorkflow>,
    ) -> Self {
        self.realm_deletion_workflow = Some(workflow);
        self
    }

    #[must_use]
    pub fn with_public_allocator(mut self, allocator: PublicAddressAllocator) -> Self {
        self.public_allocator = Some(Arc::new(allocator));
        self
    }

    #[must_use]
    pub fn with_network_external_realm(mut self, realm_id: uuid::Uuid) -> Self {
        self.network_external_realm_id = Some(realm_id);
        self
    }

    #[must_use]
    pub fn with_network_dispatcher(
        mut self,
        dispatcher: Arc<dyn o3k_network::NetworkPlanDispatcher>,
        controller: o3k_network::NetworkControllerLease,
    ) -> Self {
        self.network_dispatcher = Some(dispatcher);
        self.network_controller = Some(controller);
        self
    }

    /// Configures the explicitly selected host-local network executor. This
    /// identity is used only when the network executor is intentionally
    /// separate from the compute-agent registry; the dispatcher still proves
    /// liveness and fencing over the authenticated network-agent transport.
    #[must_use]
    pub fn with_network_agent_identity(mut self, agent: o3k_network::NetworkAgentIdentity) -> Self {
        self.network_agent = Some(agent);
        self
    }

    /// Activates or deactivates host-side L3Gateway realization for this
    /// deployment (`O3K_NETWORK_GATEWAY_REALIZATION`). When it is disabled,
    /// the compiled canonical gateway execution snapshot is not attached to
    /// dispatched endpoint plans and gateway snapshot dispatch is skipped;
    /// the routed Route/Egress intents still flow.
    #[must_use]
    pub fn with_network_gateway_realization(mut self, enabled: bool) -> Self {
        self.network_gateway_realization = enabled;
        self
    }

    /// Reports whether host-side L3Gateway realization is activated for this
    /// deployment.
    #[must_use]
    pub fn network_gateway_realization_enabled(&self) -> bool {
        self.network_gateway_realization
    }

    /// Configures the Nova-compatible compute service.
    #[must_use]
    pub fn with_compute(mut self, service: ComputeService) -> Self {
        self.compute = Some(Arc::new(service));
        self
    }

    /// Configures the console service used for serial-console output.
    #[must_use]
    pub fn with_console(mut self, service: ConsoleService) -> Self {
        self.console = Some(Arc::new(service));
        self
    }

    /// Configures the compute-agent node registry used for agent dispatch.
    #[must_use]
    pub fn with_agent_registry(mut self, registry: NodeRegistry) -> Self {
        self.agent_registry = Some(registry);
        self
    }

    /// Enables the external-Cinder Nova attachment surface for an explicitly
    /// configured hosted-service profile. The native ephemeral-root profile
    /// leaves this disabled, so attachment routes are not publicly registered.
    #[must_use]
    pub fn with_volume_attachments_enabled(mut self, enabled: bool) -> Self {
        self.volume_attachments_enabled = enabled;
        self
    }

    /// Configures the canonical native storage repository used by the
    /// bounded Cinder projection.  The compatibility adapter never stores a
    /// second volume authority.
    #[must_use]
    pub fn with_storage_store<S>(mut self, store: Arc<S>) -> Self
    where
        S: o3k_store::StorageRepository + 'static,
    {
        self.storage_store = Some(store);
        self
    }

    /// Configures the optional native storage execution provider.  Provider
    /// observations update canonical state; they never replace it.
    #[must_use]
    pub fn with_storage_provider(
        mut self,
        provider: Arc<dyn o3k_storage::StorageProvider>,
    ) -> Self {
        self.storage_provider = Some(provider);
        self
    }

    #[must_use]
    pub fn with_native_attachment_workflow(
        mut self,
        workflow: Arc<dyn NativeAttachmentWorkflow>,
    ) -> Self {
        self.native_attachment_workflow = Some(workflow);
        self
    }

    #[must_use]
    pub fn with_native_volume_workflow(mut self, workflow: Arc<dyn NativeVolumeWorkflow>) -> Self {
        self.native_volume_workflow = Some(workflow);
        self
    }

    /// Configures the native O3K API (ADR-0173/SPEC-0030) discovery and
    /// resource endpoints under `/o3k/v1`.
    #[must_use]
    pub fn with_native_api(mut self, state: NativeApiState) -> Self {
        self.native_api = Some(state);
        self
    }

    /// Installs the metering projection used by canonical volume recovery.
    #[must_use]
    pub fn with_metering_observer(
        mut self,
        observer: Arc<dyn o3k_kernel::LifecycleMeteringObserver>,
    ) -> Self {
        self.metering_observer = Some(observer);
        self
    }

    /// Installs the shared bounded process metrics registry used by the HTTP
    /// request middleware.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<o3k_metrics::Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Reports whether the router is ready (`/readyz` returns 200 when true).
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.runtime_ready.load(Ordering::Acquire) && self.bootstrap_ready.load(Ordering::Acquire)
    }
}

/// Builds the O3K API router from the given composition-root state.
///
/// Route registration is the single source of public API truth: paths,
/// method bindings, and layer order (microversion negotiation middleware,
/// then the image upload body-size limit) must not change without a
/// compatibility record update.
pub fn router_with_state(state: AppState) -> Router {
    let admission_state = state.clone();
    // Disable Axum's default body limit only for binary image transfer. The
    // image metadata JSON endpoint retains the normal bounded extractor limit.
    let image_transfer_routes = Router::new()
        .route(
            "/v2/images/{id}/file",
            get(download_image).put(upload_image),
        )
        .route_layer(axum::extract::DefaultBodyLimit::disable());
    let mut router = Router::new()
        .route("/", get(keystone_root))
        .route("/v3", get(keystone_v3))
        .route(
            "/v3/{project_id}/volumes",
            get(volume::list).post(volume::create),
        )
        .route(
            "/v3/{project_id}/volumes/{id}",
            get(volume::show).put(volume::update).delete(volume::delete),
        )
        .route("/v2.1", get(nova_v2_1_version))
        .route("/v2.1/", get(nova_v2_1_version))
        .route("/placement", get(placement_discovery))
        .route("/placement/", get(placement_discovery))
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
        .route(
            "/v3/auth/tokens",
            post(issue_token).get(validate_token).head(check_token),
        )
        .route("/v3/auth/projects", get(list_auth_projects))
        .route("/v3/projects", get(list_projects))
        .route("/v3/users/{user_id}/projects", get(list_user_projects))
        .route("/v2/images", get(list_images).post(create_image))
        .route("/v2/images/{id}", get(show_image).delete(delete_image))
        .merge(image_transfer_routes)
        .route("/v2.0/extensions", get(list_extensions))
        .route("/v2.0/networks", get(list_networks).post(create_network))
        .route(
            "/v2.0/networks/{id}",
            get(show_network).put(update_network).delete(delete_network),
        )
        .route("/v2.0/subnets", get(list_subnets).post(create_subnet))
        .route(
            "/v2.0/subnets/{id}",
            get(show_subnet).put(update_subnet).delete(delete_subnet),
        )
        .route("/v2.0/ports", get(list_ports).post(create_port))
        .route(
            "/v2.0/ports/{id}",
            get(show_port).put(update_port).delete(delete_port),
        )
        .route(
            "/v2.0/security-groups",
            get(list_security_groups).post(create_security_group),
        )
        .route(
            "/v2.0/security-groups/{id}",
            get(show_security_group)
                .put(update_security_group)
                .delete(delete_security_group),
        )
        .route(
            "/v2.0/security-group-rules",
            get(list_security_group_rules).post(create_security_group_rule),
        )
        .route(
            "/v2.0/security-group-rules/{id}",
            get(show_security_group_rule).delete(delete_security_group_rule),
        )
        .route(
            "/v2.0/network-policies",
            get(list_network_policies).post(create_network_policy),
        )
        .route(
            "/v2.0/network-policies/{id}",
            get(show_network_policy)
                .put(update_network_policy)
                .delete(delete_network_policy),
        )
        .route("/v2.0/routers", get(list_routers).post(create_router))
        .route(
            "/v2.0/routers/{id}",
            get(show_router).put(update_router).delete(delete_router),
        )
        .route(
            "/v2.0/routers/{id}/add_router_interface",
            put(add_router_interface),
        )
        .route(
            "/v2.0/routers/{id}/remove_router_interface",
            put(remove_router_interface),
        )
        .route(
            "/v2.0/floatingips",
            get(list_floating_ips).post(create_floating_ip),
        )
        .route(
            "/v2.0/floatingips/{id}",
            get(show_floating_ip)
                .put(update_floating_ip)
                .delete(delete_floating_ip),
        )
        .route(
            "/v2.1/{project_id}/flavors",
            get(list_flavors).post(create_flavor),
        )
        .route("/v2.1/{project_id}/flavors/detail", get(list_flavors))
        .route(
            "/v2.1/{project_id}/flavors/{id}",
            get(show_flavor).delete(delete_flavor),
        )
        .route(
            "/v2.1/{project_id}/flavors/{id}/os-extra_specs",
            get(list_flavor_extra_specs),
        )
        .route(
            "/v2.1/{project_id}/os-keypairs",
            get(list_keypairs).post(create_keypair),
        )
        .route(
            "/v2.1/{project_id}/os-keypairs/{name}",
            get(show_keypair).delete(delete_keypair),
        )
        .route(
            "/v2.1/{project_id}/servers",
            get(list_servers).post(create_server),
        )
        .route("/v2.1/{project_id}/servers/detail", get(list_servers))
        .route(
            "/v2.1/{project_id}/servers/{id}/metadata",
            get(show_server_metadata),
        )
        .route(
            "/v2.1/{project_id}/servers/{id}",
            get(show_server).put(update_server).delete(delete_server),
        )
        .route(
            "/v2.1/{project_id}/servers/{id}/action",
            post(server_action),
        );
    if state.volume_attachments_enabled {
        router = router
            .route(
                "/v2.1/{project_id}/servers/{server_id}/os-volume_attachments",
                get(list_volume_attachments).post(attach_volume),
            )
            .route(
                "/v2.1/{project_id}/servers/{server_id}/os-volume_attachments/{attachment_id}",
                get(show_volume_attachment).delete(delete_volume_attachment),
            );
    }
    // Native API routes mounted at /o3k/v1/... (ADR-0173/SPEC-0030). Keep
    // these bindings in the composition root so handlers can extract the
    // normalized NativeApiState through AppState::FromRef.
    if state.native_api.is_some() {
        router = router
            .route("/o3k/v1", get(o3k_native_api::api_root))
            .route("/o3k/v1/services", get(o3k_native_api::discover_services))
            .route(
                "/o3k/v1/resource-types",
                get(o3k_native_api::discover_resource_types),
            )
            .route(
                "/o3k/v1/resource-schemas/{namespace}/{collection}/{version}",
                get(o3k_native_api::discover_resource_schema),
            )
            .route("/o3k/v1/regions", get(o3k_native_api::discover_regions))
            .route(
                "/o3k/v1/regions/{region}",
                put(o3k_native_api::topology::declare_region)
                    .delete(o3k_native_api::topology::remove_region),
            )
            .route(
                "/o3k/v1/regions/{region}/availability-domains/{az}",
                put(o3k_native_api::topology::declare_availability_domain)
                    .delete(o3k_native_api::topology::remove_availability_domain),
            )
            .route(
                "/o3k/v1/topology/failure-domains",
                get(o3k_native_api::topology::list_failure_domains)
                    .post(o3k_native_api::topology::create_failure_domain),
            )
            .route(
                "/o3k/v1/topology/failure-domains/{id}",
                get(o3k_native_api::topology::show_failure_domain)
                    .put(o3k_native_api::topology::update_failure_domain)
                    .delete(o3k_native_api::topology::delete_failure_domain),
            )
            .route(
                "/o3k/v1/topology/failure-domains/{id}/bindings",
                get(o3k_native_api::topology::list_bindings),
            )
            .route(
                "/o3k/v1/topology/failure-domains/{id}/bindings/{kind}/{target}",
                put(o3k_native_api::topology::bind).delete(o3k_native_api::topology::unbind),
            )
            .route(
                "/o3k/v1/identity/tokens",
                post(o3k_native_api::identity::issue_token),
            )
            .route(
                "/o3k/v1/bootstrap/init",
                post(o3k_native_api::bootstrap::init),
            )
            .route(
                "/o3k/v1/bootstrap/join",
                post(o3k_native_api::bootstrap::join),
            )
            .route(
                "/o3k/v1/bootstrap/credentials",
                post(o3k_native_api::remote_enrollment::create_credential),
            )
            .route(
                "/o3k/v1/bootstrap/credentials/rotate",
                post(o3k_native_api::remote_enrollment::rotate_credential),
            )
            .route(
                "/o3k/v1/bootstrap/credentials/revoke",
                post(o3k_native_api::remote_enrollment::revoke_credential),
            )
            .route(
                "/o3k/v1/identity/scopes",
                post(o3k_native_api::identity::discover_federated_scopes),
            )
            .route(
                "/o3k/v1/identity/me",
                get(o3k_native_api::identity::current_context),
            )
            .route(
                "/o3k/v1/operator/profile",
                get(o3k_native_api::identity::operator_profile),
            )
            .route(
                "/o3k/v1/operator/building-blocks",
                get(o3k_native_api::building_block::list)
                    .post(o3k_native_api::building_block::enroll),
            )
            .route(
                "/o3k/v1/operator/building-blocks/{id}",
                get(o3k_native_api::building_block::show),
            )
            .route(
                "/o3k/v1/operator/building-blocks/{id}/actions/replace",
                post(o3k_native_api::remote_enrollment::replace),
            )
            .route(
                "/o3k/v1/operator/building-blocks/{id}/actions/{action_name}",
                post(o3k_native_api::building_block::action),
            )
            .route(
                "/o3k/v1/compute/servers",
                get(o3k_native_api::resource::list_compute)
                    .post(o3k_native_api::resource::create_compute),
            )
            .route(
                "/o3k/v1/compute/servers/{id}",
                get(o3k_native_api::compute::show_server)
                    .put(o3k_native_api::resource::update_compute)
                    .delete(o3k_native_api::resource::delete_fixed),
            )
            .route(
                "/o3k/v1/volume/volumes",
                get(o3k_native_api::resource::list_volume)
                    .post(o3k_native_api::resource::create_volume),
            )
            .route(
                "/o3k/v1/volume/volumes/{id}",
                get(o3k_native_api::volume::show_volume)
                    .delete(o3k_native_api::resource::delete_volume),
            )
            .route(
                "/o3k/v1/network/address-realms/{id}",
                get(o3k_native_api::network::show_address_realm),
            )
            .route(
                "/o3k/v1/operations",
                get(o3k_native_api::operation::list_operations),
            )
            .route(
                "/o3k/v1/operations/{id}",
                get(o3k_native_api::operation::show_operation),
            );
        router = router.route("/o3k/v1/audit", get(o3k_native_api::audit::list_audit));
        router = router.route("/o3k/v1/audit/{id}", get(o3k_native_api::audit::show_audit));
        router = router
            .route("/o3k/v1/quota", get(o3k_native_api::quota::list))
            .route(
                "/o3k/v1/quota/{namespace}/{dimension}",
                get(o3k_native_api::quota::show),
            )
            .route(
                "/o3k/v1/operator/quotas/{project}",
                get(o3k_native_api::quota::operator_list),
            )
            .route(
                "/o3k/v1/operator/quotas/{project}/{namespace}/{dimension}",
                put(o3k_native_api::quota::set).delete(o3k_native_api::quota::clear),
            );
        router = o3k_native_api::mount_operator_governance_routes(router, "/o3k/v1");
        router = router
            .route(
                "/o3k/v1/operator/diagnostics",
                get(o3k_native_api::diagnostics::summary),
            )
            .route(
                "/o3k/v1/operator/diagnostics/database",
                get(o3k_native_api::diagnostics::database),
            )
            .route(
                "/o3k/v1/operator/diagnostics/services",
                get(o3k_native_api::diagnostics::services),
            )
            .route(
                "/o3k/v1/operator/diagnostics/providers",
                get(o3k_native_api::diagnostics::providers),
            )
            .route(
                "/o3k/v1/operator/diagnostics/capacity",
                get(o3k_native_api::diagnostics::capacity),
            )
            .route(
                "/o3k/v1/metering/definitions",
                get(o3k_native_api::metering::definitions),
            )
            .route(
                "/o3k/v1/metering/usage",
                get(o3k_native_api::metering::usage),
            );
        router = router
            .route(
                "/o3k/v1/{namespace}/{collection}",
                get(o3k_native_api::resource::list).post(o3k_native_api::resource::create),
            )
            .route(
                "/o3k/v1/{namespace}/{collection}/{id}",
                get(o3k_native_api::resource::show)
                    .put(o3k_native_api::resource::update)
                    .delete(o3k_native_api::resource::delete),
            );
        router = router.route(
            "/o3k/v1/{namespace}/{collection}/{id}/relationships",
            get(o3k_native_api::resource::relationships),
        );
        router = router.route(
            "/o3k/v1/{namespace}/{collection}/{id}/actions/{action_name}",
            post(o3k_native_api::resource::action),
        );
    }
    let metrics_state = state.clone();
    router
        .layer(axum::middleware::from_fn_with_state(
            admission_state,
            backup_admission_middleware,
        ))
        .layer(axum::middleware::from_fn(compatibility_trace_middleware))
        .layer(axum::middleware::from_fn(microversion_middleware))
        .layer(axum::middleware::from_fn_with_state(
            metrics_state,
            http_metrics_middleware,
        ))
        .with_state(state)
}

fn bounded_method(method: &axum::http::Method) -> &'static str {
    match *method {
        axum::http::Method::GET => "GET",
        axum::http::Method::POST => "POST",
        axum::http::Method::PUT => "PUT",
        axum::http::Method::DELETE => "DELETE",
        axum::http::Method::HEAD => "HEAD",
        axum::http::Method::PATCH => "PATCH",
        axum::http::Method::OPTIONS => "OPTIONS",
        _ => "OTHER",
    }
}

/// Records bounded HTTP request count and duration using only the matched
/// route template, fixed method vocabulary, and numeric status code. Raw URI
/// paths, query strings, headers, project IDs, and resource IDs never become
/// labels.
async fn http_metrics_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(metrics) = state.metrics.clone() else {
        return next.run(request).await;
    };
    let method = bounded_method(request.method());
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |path| path.as_str().to_owned());
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    let status = response.status().as_u16().to_string();
    metrics.record_http_request("o3kd", method, &route, &status, started.elapsed());
    response
}

async fn backup_admission_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    // Keep liveness available so supervisors do not restart a healthy process
    // just because backup admission is temporarily closed. Readiness remains
    // gated and therefore reports unavailable while the controller is draining.
    if request.uri().path() == "/healthz"
        && matches!(
            *request.method(),
            axum::http::Method::GET | axum::http::Method::HEAD
        )
    {
        return next.run(request).await;
    }

    let Some(_permit) = state.backup_admission.enter_request().await else {
        let mut response = StatusCode::SERVICE_UNAVAILABLE.into_response();
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            HeaderValue::from_static("1"),
        );
        return response;
    };
    next.run(request).await
}

async fn health() -> impl IntoResponse {
    Json(HealthResponse { status: "ok" })
}

fn keystone_version(endpoint: &str) -> serde_json::Value {
    serde_json::json!({
        "id": "v3",
        "status": "stable",
        "updated": "2024-01-01T00:00:00Z",
        "links": [{"rel": "self", "href": format!("{endpoint}/v3")}],
        "media-types": [{"base": "application/json", "type": "application/vnd.openstack.identity-v3+json"}]
    })
}

fn identity_endpoint(state: &AppState) -> String {
    state.identity.as_ref().map_or_else(
        || "http://127.0.0.1:8080".to_owned(),
        |service| service.catalog_endpoint().to_owned(),
    )
}

async fn keystone_root(State(state): State<AppState>) -> impl IntoResponse {
    (
        StatusCode::MULTIPLE_CHOICES,
        Json(
            serde_json::json!({"versions": {"values": [keystone_version(&identity_endpoint(&state))]}}),
        ),
    )
}

async fn keystone_v3(State(state): State<AppState>) -> impl IntoResponse {
    Json(serde_json::json!({"version": keystone_version(&identity_endpoint(&state))}))
}

async fn nova_v2_1_version() -> impl IntoResponse {
    Json(serde_json::json!({
        "version": {
            "id": "v2.1",
            "status": "CURRENT",
            "version": "2.1",
            "min_version": "2.1",
            "updated": "2013-07-23T00:00:00Z",
            "links": [
                {
                    "rel": "self",
                    "href": "/v2.1/"
                }
            ]
        }
    }))
}

async fn ready(State(state): State<AppState>) -> impl IntoResponse {
    if state.is_ready() {
        (StatusCode::OK, Json(HealthResponse { status: "ready" }))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(HealthResponse {
                status: "not_ready",
            }),
        )
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod backup_admission_tests {
    use super::{AppState, BackupAdmissionError, router_with_state};
    use axum::{body::Body, http::Request};
    use std::time::Duration;
    use tower::ServiceExt;

    #[tokio::test]
    async fn exclusive_backup_admission_keeps_liveness_and_rejects_other_requests() {
        let state = AppState::new();
        let router = router_with_state(state.clone());
        let exclusion = state
            .begin_backup_exclusion(Duration::from_secs(1))
            .await
            .expect("acquire API request exclusion");

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("serve request");
        assert_eq!(response.status(), axum::http::StatusCode::OK);

        let response = router
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("serve readiness request");
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            response
                .headers()
                .get("retry-after")
                .expect("retry-after header is present"),
            "1"
        );

        drop(exclusion);
        let response = router_with_state(state)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("serve request after release");
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn backup_admission_times_out_when_an_api_request_does_not_drain() {
        let state = AppState::new();
        let permit = state
            .backup_admission
            .enter_request()
            .await
            .expect("admit request");

        let result = state
            .begin_backup_exclusion(Duration::from_millis(10))
            .await;
        assert!(matches!(result, Err(BackupAdmissionError::DrainTimeout)));
        assert!(state.backup_admission.enter_request().await.is_some());

        drop(permit);
        assert!(
            state
                .begin_backup_exclusion(Duration::from_secs(1))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn http_metrics_use_route_templates_and_never_raw_paths_or_secrets() {
        let metrics = std::sync::Arc::new(o3k_metrics::Metrics::new());
        let state = AppState::new().with_metrics(metrics.clone());
        let router = router_with_state(state);
        let secret = "super-secret-token-value";

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .header("authorization", format!("Bearer {secret}"))
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("serve health request");
        assert_eq!(response.status(), axum::http::StatusCode::OK);

        let raw_path = format!("/not-a-route/project-secret-123/{secret}");
        let response = router
            .oneshot(
                Request::builder()
                    .uri(&raw_path)
                    .header("authorization", format!("Bearer {secret}"))
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("serve unmatched request");
        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);

        let rendered = metrics.render();
        assert!(
            rendered.contains(
                "o3k_http_requests_total{method=\"GET\",route=\"/healthz\",service=\"o3kd\",status=\"200\"} 1"
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                "o3k_http_requests_total{method=\"GET\",route=\"unmatched\",service=\"o3kd\",status=\"404\"} 1"
            ),
            "{rendered}"
        );
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains("project-secret-123"));
        assert!(!rendered.contains("/not-a-route/project-secret-123"));
    }

    #[tokio::test]
    async fn cancelled_backup_admission_reopens_api_requests() {
        let state = std::sync::Arc::new(AppState::new());
        let permit = state
            .backup_admission
            .enter_request()
            .await
            .expect("admit request");
        let task_state = std::sync::Arc::clone(&state);
        let task = tokio::spawn(async move {
            task_state
                .begin_backup_exclusion(Duration::from_secs(60))
                .await
        });

        while !state.backup_admission.is_active() {
            tokio::task::yield_now().await;
        }
        task.abort();
        assert!(matches!(task.await, Err(error) if error.is_cancelled()));
        assert!(!state.backup_admission.is_active());
        drop(permit);
        assert!(
            state
                .begin_backup_exclusion(Duration::from_secs(1))
                .await
                .is_ok()
        );
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod local_bootstrap_transport_tests {
    use super::{AppState, router_with_state};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use o3k_native_api::{
        NativeApiState,
        bootstrap::{
            BootstrapFailure, BootstrapWorkflow, InitRequest, InitResponse, JoinRequest,
            JoinResponse,
        },
        installation::InstallationContext,
        remote_enrollment::{
            CredentialCreateRequest, CredentialCreatedView, CredentialRevokeRequest,
            CredentialRotateRequest, CredentialView, RemoteCredentialAuthority,
            RemoteEnrollmentFailure,
        },
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tower::ServiceExt;

    #[derive(Default)]
    struct RecordingBootstrap(AtomicBool);

    #[async_trait::async_trait]
    impl BootstrapWorkflow for RecordingBootstrap {
        async fn init(
            &self,
            _request: InitRequest,
            _bootstrap_secret: Option<&str>,
        ) -> Result<InitResponse, BootstrapFailure> {
            self.0.store(true, Ordering::SeqCst);
            Err(BootstrapFailure::Internal)
        }

        async fn join(&self, _request: JoinRequest) -> Result<JoinResponse, BootstrapFailure> {
            self.0.store(true, Ordering::SeqCst);
            Err(BootstrapFailure::Internal)
        }
    }

    #[derive(Default)]
    struct RecordingCredentials(AtomicBool);

    #[async_trait::async_trait]
    impl RemoteCredentialAuthority for RecordingCredentials {
        async fn create(
            &self,
            _bootstrap_secret: Option<&str>,
            _request: CredentialCreateRequest,
            _now_unix_ms: u64,
        ) -> Result<CredentialCreatedView, RemoteEnrollmentFailure> {
            self.0.store(true, Ordering::SeqCst);
            Err(RemoteEnrollmentFailure::Internal)
        }

        async fn rotate(
            &self,
            _bootstrap_secret: Option<&str>,
            _request: CredentialRotateRequest,
            _now_unix_ms: u64,
        ) -> Result<CredentialCreatedView, RemoteEnrollmentFailure> {
            self.0.store(true, Ordering::SeqCst);
            Err(RemoteEnrollmentFailure::Internal)
        }

        async fn revoke(
            &self,
            _bootstrap_secret: Option<&str>,
            _request: CredentialRevokeRequest,
            _now_unix_ms: u64,
        ) -> Result<CredentialView, RemoteEnrollmentFailure> {
            self.0.store(true, Ordering::SeqCst);
            Err(RemoteEnrollmentFailure::Internal)
        }
    }

    struct Fixture {
        router: axum::Router,
        bootstrap_called: Arc<RecordingBootstrap>,
        credentials_called: Arc<RecordingCredentials>,
    }

    fn fixture() -> Fixture {
        let bootstrap_called = Arc::new(RecordingBootstrap::default());
        let credentials_called = Arc::new(RecordingCredentials::default());
        let native = NativeApiState::new(
            None,
            o3k_native_api::pagination::CursorConfig::default(),
            None,
            None,
            None,
            None,
        )
        .expect("native state")
        .with_bootstrap_workflow(bootstrap_called.clone())
        .with_remote_credential_authority(credentials_called.clone())
        .with_installation(InstallationContext::UnverifiedEarlyAccess);
        Fixture {
            router: router_with_state(AppState::new().with_native_api(native)),
            bootstrap_called,
            credentials_called,
        }
    }

    fn with_peer(mut request: Request<Body>, peer: &str) -> Request<Body> {
        request.extensions_mut().insert(axum::extract::ConnectInfo(
            peer.parse::<std::net::SocketAddr>()
                .expect("valid test peer"),
        ));
        request
    }

    fn local_requests() -> [(&'static str, &'static str); 5] {
        [
            ("/o3k/v1/bootstrap/init", "{}"),
            (
                "/o3k/v1/bootstrap/join",
                "{\"agent_id\":\"a\",\"agent_epoch\":\"e\",\"certificate\":\"c\"}",
            ),
            ("/o3k/v1/bootstrap/credentials", "{}"),
            (
                "/o3k/v1/bootstrap/credentials/rotate",
                "{\"agent_id\":\"a\",\"agent_epoch\":\"e\"}",
            ),
            (
                "/o3k/v1/bootstrap/credentials/revoke",
                "{\"credential_id\":\"c\"}",
            ),
        ]
    }

    #[tokio::test]
    async fn production_router_rejects_non_loopback_local_bootstrap_and_credentials() {
        let fixture = fixture();
        for (path, body) in local_requests() {
            let request = Request::post(path)
                .header("content-type", "application/json")
                .header("x-o3k-bootstrap-secret", "secret")
                .body(Body::from(body))
                .expect("request");
            let response = fixture
                .router
                .clone()
                .oneshot(with_peer(request, "192.0.2.10:443"))
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "path {path}");
        }
        assert!(!fixture.bootstrap_called.0.load(Ordering::SeqCst));
        assert!(!fixture.credentials_called.0.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn production_router_rejects_missing_local_transport_peer() {
        let fixture = fixture();
        for (path, body) in local_requests() {
            let request = Request::post(path)
                .header("content-type", "application/json")
                .header("x-o3k-bootstrap-secret", "secret")
                .body(Body::from(body))
                .expect("request");
            let response = fixture
                .router
                .clone()
                .oneshot(request)
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "path {path}");
        }
        assert!(!fixture.bootstrap_called.0.load(Ordering::SeqCst));
        assert!(!fixture.credentials_called.0.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn bootstrap_operator_is_not_caught_by_the_local_transport_guard() {
        let fixture = fixture();
        let request = Request::post("/o3k/v1/bootstrap/operator")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .expect("request");
        let response = fixture
            .router
            .oneshot(with_peer(request, "192.0.2.10:443"))
            .await
            .expect("response");
        // The operator route reaches its own installation gate (503 for an
        // unverified EA context) rather than the local-channel guard (403).
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
