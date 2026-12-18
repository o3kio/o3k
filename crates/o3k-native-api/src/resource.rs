//! Generic native resource application boundary.
//!
//! This module deliberately contains no provider or controller types.  Native
//! adapters resolve a validated descriptor and hand the request to this port;
//! the implementation below the port owns canonical resources, operations and
//! idempotency.
#![allow(clippy::items_after_test_module)]

use std::{collections::HashMap, sync::Arc};

use crate::pagination::ResourceQuery;
use crate::{
    NativeApiState,
    auth::BearerAuth,
    error::{ErrorCode, ProblemDetails},
};
use async_trait::async_trait;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use o3k_kernel::{
    ActionId, AuthContext, AuthorizationDecision, AuthorizationRequest, ResourceScope,
    ResourceTarget, ResourceType, ScopeKind,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LifecycleOperation {
    Create,
    Delete,
    List,
    Show,
    Update,
}

#[derive(Debug, Clone)]
pub struct ResourceDescriptor {
    pub resource_type: ResourceType,
    pub collection: String,
    pub schema_version: String,
    pub scope: o3k_kernel::ResourceScope,
    pub lifecycle_actions: HashMap<LifecycleOperation, ActionId>,
    pub actions: HashMap<String, ActionId>,
    pub owning_service: String,
    pub ownership: o3k_kernel::ServiceOwnership,
    pub ready: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescriptorError {
    EmptyCollection,
    DuplicateCollection,
    ReservedCollection,
    MissingAction(LifecycleOperation),
    InvalidAction,
    InvalidOperation,
}

#[derive(Debug, Clone, Default)]
pub struct ResourceDispatcher {
    descriptors: HashMap<(String, String), ResourceDescriptor>,
    lifecycle_registry: Option<Arc<std::sync::RwLock<o3k_kernel::ManifestRegistry>>>,
}

impl ResourceDispatcher {
    /// Builds the dispatch index from the canonical manifest registry. This
    /// index is derived state and is never independently registered by API
    /// callers.
    pub fn from_manifest_registry(
        manifests: &o3k_kernel::ManifestRegistry,
    ) -> Result<Self, DescriptorError> {
        Self::from_shared_manifest_registry(Arc::new(std::sync::RwLock::new(manifests.clone())))
    }

    /// Builds the dispatch index while retaining the shared lifecycle state.
    /// Descriptor metadata is static, but readiness is resolved from the
    /// registry for every discovery and mutation request.
    pub fn from_shared_manifest_registry(
        lifecycle_registry: Arc<std::sync::RwLock<o3k_kernel::ManifestRegistry>>,
    ) -> Result<Self, DescriptorError> {
        let mut index = Self::default();
        let manifests = lifecycle_registry
            .read()
            .map_err(|_| DescriptorError::InvalidOperation)?;
        for manifest in manifests.all() {
            let ready = manifests.is_executable(&manifest.service_id);
            for resource in &manifest.resource_types {
                let mut lifecycle_actions = HashMap::new();
                let mut actions = HashMap::new();
                for (operation, action) in &resource.operations {
                    match operation.as_str() {
                        "list" => {
                            lifecycle_actions.insert(LifecycleOperation::List, action.clone());
                        }
                        "show" => {
                            lifecycle_actions.insert(LifecycleOperation::Show, action.clone());
                        }
                        "create" => {
                            lifecycle_actions.insert(LifecycleOperation::Create, action.clone());
                        }
                        "delete" => {
                            lifecycle_actions.insert(LifecycleOperation::Delete, action.clone());
                        }
                        "update" => {
                            lifecycle_actions.insert(LifecycleOperation::Update, action.clone());
                        }
                        name if !name.trim().is_empty() => {
                            actions.insert(name.to_owned(), action.clone());
                        }
                        _ => return Err(DescriptorError::InvalidOperation),
                    }
                }
                index.register(ResourceDescriptor {
                    resource_type: resource.resource_type.clone(),
                    collection: resource
                        .collection
                        .clone()
                        .unwrap_or_else(|| resource.resource_type.name().to_owned()),
                    schema_version: resource.schema_version.clone(),
                    scope: resource.scope,
                    lifecycle_actions,
                    actions,
                    owning_service: manifest.service_id.clone(),
                    ownership: manifest.ownership,
                    ready,
                })?;
            }
        }
        drop(manifests);
        index.lifecycle_registry = Some(lifecycle_registry);
        Ok(index)
    }

    fn register(&mut self, descriptor: ResourceDescriptor) -> Result<(), DescriptorError> {
        if descriptor.collection.trim().is_empty() {
            return Err(DescriptorError::EmptyCollection);
        }
        if ["services", "resource-types", "identity", "operations"]
            .contains(&descriptor.collection.as_str())
        {
            return Err(DescriptorError::ReservedCollection);
        }
        for action in descriptor.lifecycle_actions.values() {
            if action.namespace() != descriptor.resource_type.namespace() {
                return Err(DescriptorError::InvalidAction);
            }
        }
        for action in descriptor.actions.values() {
            if action.namespace() != descriptor.resource_type.namespace() {
                return Err(DescriptorError::InvalidAction);
            }
        }
        let key = (
            descriptor.resource_type.namespace().to_owned(),
            descriptor.collection.clone(),
        );
        if self.descriptors.insert(key, descriptor).is_some() {
            return Err(DescriptorError::DuplicateCollection);
        }
        Ok(())
    }

    #[must_use]
    pub fn resolve(&self, namespace: &str, collection: &str) -> Option<&ResourceDescriptor> {
        self.descriptors
            .get(&(namespace.to_owned(), collection.to_owned()))
    }

    #[must_use]
    pub fn resolve_resource_type(
        &self,
        resource_type: &ResourceType,
    ) -> Option<&ResourceDescriptor> {
        self.descriptors
            .values()
            .find(|descriptor| descriptor.resource_type == *resource_type)
    }
    pub fn all(&self) -> impl Iterator<Item = &ResourceDescriptor> {
        self.descriptors.values()
    }

    pub(crate) fn is_ready(&self, descriptor: &ResourceDescriptor) -> bool {
        // A descriptor is derived startup metadata, not a readiness source.
        // If the live registry is unavailable, fail closed rather than serving
        // stale `ready=true` captured during construction.
        let Some(registry) = &self.lifecycle_registry else {
            return false;
        };
        registry
            .read()
            .ok()
            .and_then(|registry| {
                registry
                    .controller(&descriptor.owning_service)
                    .map(|c| c.state)
            })
            .is_some_and(|state| state == o3k_kernel::controller::ControllerState::Ready)
    }

    /// Resolve an authoritative lifecycle action from the manifest-derived
    /// descriptor. Callers must not construct action names from resource
    /// names; an undeclared lifecycle operation is unsupported.
    #[must_use]
    pub fn lifecycle_action(
        &self,
        namespace: &str,
        collection: &str,
        operation: LifecycleOperation,
    ) -> Option<&ActionId> {
        self.resolve(namespace, collection)
            .and_then(|descriptor| descriptor.lifecycle_actions.get(&operation))
    }

    #[must_use]
    pub fn action(&self, namespace: &str, collection: &str, name: &str) -> Option<&ActionId> {
        self.resolve(namespace, collection)
            .and_then(|d| d.actions.get(name))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRequest {
    pub api_version: Option<String>,
    pub kind: Option<String>,
    #[serde(default)]
    pub spec: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRequest {
    pub api_version: Option<String>,
    pub kind: Option<String>,
    #[serde(default)]
    pub spec: serde_json::Value,
}

/// A create request after the resource-specific public contract has been
/// checked.  Applications never receive an unvalidated wire `Value`.
#[derive(Debug, Clone)]
pub struct ValidatedCreateRequest {
    pub api_version: Option<String>,
    pub kind: Option<String>,
    pub spec: crate::resource_contract::ValidatedSpec,
}

/// An update request after resource-contract validation. Applications never
/// receive an unvalidated wire value.
#[derive(Debug, Clone)]
pub struct ValidatedUpdateRequest {
    pub api_version: Option<String>,
    pub kind: Option<String>,
    pub spec: crate::resource_contract::ValidatedSpec,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRequest {
    #[serde(default = "empty_action_input")]
    pub input: serde_json::Value,
}

fn empty_action_input() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceApplicationError {
    Unauthorized,
    Forbidden,
    NotFound,
    UnsupportedOperation,
    Conflict,
    PreconditionConflict,
    IdempotencyConflict,
    Validation,
    NotReady,
    Retryable,
    Internal,
}

#[derive(Debug, Clone, Serialize)]
pub struct MutationResult {
    pub operation_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelationshipView {
    pub slot: String,
    pub resource_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    pub ownership: String,
    pub state: String,
    pub parent_operation_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_operation_id: Option<String>,
}

#[async_trait]
pub trait ResourceApplication: Send + Sync {
    /// Runtime capability authority used by discovery.  A manifest declaration
    /// alone is insufficient: adapters must explicitly prove bounded support.
    fn supports_collection(&self, _descriptor: &ResourceDescriptor) -> bool {
        false
    }

    async fn create(
        &self,
        descriptor: &ResourceDescriptor,
        auth: &AuthContext,
        request: ValidatedCreateRequest,
        idempotency_key: Option<&str>,
    ) -> Result<MutationResult, ResourceApplicationError>;
    async fn delete(
        &self,
        descriptor: &ResourceDescriptor,
        auth: &AuthContext,
        id: &str,
        idempotency_key: Option<&str>,
        expected_generation: Option<i64>,
    ) -> Result<MutationResult, ResourceApplicationError>;
    async fn update(
        &self,
        descriptor: &ResourceDescriptor,
        auth: &AuthContext,
        id: &str,
        request: ValidatedUpdateRequest,
        idempotency_key: Option<&str>,
        expected_generation: i64,
    ) -> Result<MutationResult, ResourceApplicationError> {
        let _ = (
            descriptor,
            auth,
            id,
            request,
            idempotency_key,
            expected_generation,
        );
        Err(ResourceApplicationError::UnsupportedOperation)
    }
    async fn action(
        &self,
        descriptor: &ResourceDescriptor,
        auth: &AuthContext,
        id: &str,
        action: ActionId,
        request: ActionRequest,
        idempotency_key: &str,
    ) -> Result<MutationResult, ResourceApplicationError> {
        let _ = (descriptor, auth, id, action, request, idempotency_key);
        Err(ResourceApplicationError::UnsupportedOperation)
    }
    async fn list_page(
        &self,
        descriptor: &ResourceDescriptor,
        auth: &AuthContext,
        query: &ResourceQuery,
        cursors: &crate::pagination::CursorConfig,
    ) -> Result<crate::pagination::ResourcePage<serde_json::Value>, ResourceApplicationError>;
    async fn show(
        &self,
        descriptor: &ResourceDescriptor,
        auth: &AuthContext,
        id: &str,
    ) -> Result<serde_json::Value, ResourceApplicationError>;
    async fn relationships(
        &self,
        descriptor: &ResourceDescriptor,
        auth: &AuthContext,
        id: &str,
        query: &ResourceQuery,
        cursors: &crate::pagination::CursorConfig,
    ) -> Result<crate::pagination::ResourcePage<RelationshipView>, ResourceApplicationError> {
        // Relationships describe topology only and never grant authorization.
        let _ = (descriptor, auth, id, query, cursors);
        Err(ResourceApplicationError::UnsupportedOperation)
    }
}

/// Canonical native attachment orchestration supplied by the composition
/// root. The resource application persists the intent and delegates the
/// provider crossing to this restartable workflow.
#[async_trait]
pub trait VolumeAttachmentWorkflow: Send + Sync {
    async fn attach(&self, attachment_id: uuid::Uuid) -> Result<(), String>;
    async fn detach(&self, attachment_id: uuid::Uuid) -> Result<(), String>;
}

pub type SharedResourceApplication = Arc<dyn ResourceApplication>;

fn application_problem(error: ResourceApplicationError) -> Response {
    let code = match error {
        ResourceApplicationError::Unauthorized => ErrorCode::Unauthorized,
        ResourceApplicationError::Forbidden => ErrorCode::Forbidden,
        ResourceApplicationError::NotFound => ErrorCode::ResourceNotFound,
        ResourceApplicationError::UnsupportedOperation => ErrorCode::UnsupportedOperation,
        ResourceApplicationError::Conflict
        | ResourceApplicationError::PreconditionConflict
        | ResourceApplicationError::IdempotencyConflict => ErrorCode::Conflict,
        ResourceApplicationError::Validation => ErrorCode::BadRequest,
        ResourceApplicationError::NotReady => ErrorCode::NotAvailable,
        ResourceApplicationError::Retryable | ResourceApplicationError::Internal => {
            ErrorCode::InternalError
        }
    };
    ProblemDetails::new(code).into_response()
}

fn declared_action(
    descriptor: &ResourceDescriptor,
    operation: LifecycleOperation,
) -> Result<&ActionId, ErrorCode> {
    descriptor
        .lifecycle_actions
        .get(&operation)
        .ok_or(ErrorCode::UnsupportedOperation)
}

fn declared_named_action(
    descriptor: &ResourceDescriptor,
    name: &str,
) -> Result<ActionId, ErrorCode> {
    descriptor
        .actions
        .iter()
        .find(|(declared, action)| declared.as_str() == name || action.action() == name)
        .map(|(_, action)| action.clone())
        .ok_or(ErrorCode::UnsupportedOperation)
}

fn idempotency_key(headers: &HeaderMap) -> Result<Option<&str>, ErrorCode> {
    let Some(value) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| ErrorCode::BadRequest)?;
    if value.is_empty() || value.len() > 128 {
        return Err(ErrorCode::BadRequest);
    }
    Ok(Some(value))
}

fn ready_for_mutation(
    dispatcher: &ResourceDispatcher,
    descriptor: &ResourceDescriptor,
) -> Result<(), ErrorCode> {
    if dispatcher.is_ready(descriptor) {
        Ok(())
    } else {
        Err(ErrorCode::NotAvailable)
    }
}

pub(crate) fn scope_permits_descriptor(
    scope_kind: ScopeKind,
    descriptor_scope: ResourceScope,
) -> bool {
    match descriptor_scope {
        ResourceScope::Tenant => scope_kind == ScopeKind::Project,
        ResourceScope::System => scope_kind == ScopeKind::System,
        ResourceScope::Mixed => matches!(scope_kind, ScopeKind::Project | ScopeKind::System),
    }
}

fn authorize(
    state: &NativeApiState,
    descriptor: &ResourceDescriptor,
    action: &ActionId,
    auth: &AuthContext,
    id: Option<&str>,
) -> Result<(), ErrorCode> {
    let Some(authorizer) = state.authorizer.as_ref() else {
        return Err(ErrorCode::Forbidden);
    };
    if !scope_permits_descriptor(auth.effective_scope().kind(), descriptor.scope) {
        return Err(ErrorCode::Forbidden);
    }
    let target = match id {
        Some(id) => ResourceTarget::instance(
            descriptor.resource_type.clone(),
            o3k_kernel::ResourceId::new_unchecked(id),
            Some(auth.effective_scope().clone()),
        ),
        None => ResourceTarget::collection(
            descriptor.resource_type.clone(),
            Some(auth.effective_scope().clone()),
        ),
    };
    match authorizer.authorize(&AuthorizationRequest {
        auth_context: auth,
        action: action.clone(),
        resource_target: target,
    }) {
        AuthorizationDecision::Allow => Ok(()),
        AuthorizationDecision::Deny { .. } => Err(ErrorCode::Forbidden),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::items_after_test_module)]
mod tests {
    use super::*;

    fn descriptor(namespace: &str, name: &str, collection: &str) -> ResourceDescriptor {
        let mut lifecycle_actions = HashMap::new();
        for (operation, action) in [
            (LifecycleOperation::Create, "Create"),
            (LifecycleOperation::Delete, "Delete"),
            (LifecycleOperation::List, "List"),
            (LifecycleOperation::Show, "Show"),
        ] {
            lifecycle_actions.insert(operation, ActionId::new_unchecked(namespace, action));
        }
        ResourceDescriptor {
            resource_type: ResourceType::new_unchecked(namespace, name),
            collection: collection.into(),
            schema_version: "v1".into(),
            scope: o3k_kernel::ResourceScope::Tenant,
            lifecycle_actions,
            actions: HashMap::new(),
            owning_service: namespace.into(),
            ownership: o3k_kernel::ServiceOwnership::O3kImplemented,
            ready: true,
        }
    }

    fn test_auth_context(scope_id: &str, kind: ScopeKind, roles: &[&str]) -> AuthContext {
        AuthContext::new(
            o3k_kernel::Principal::User(o3k_kernel::UserPrincipal::new(
                o3k_kernel::PrincipalId::new_unchecked("test-user"),
                "test-user",
                Some("default".to_owned()),
            )),
            o3k_kernel::OwnershipScope::new(
                o3k_kernel::ScopeId::new_unchecked(scope_id),
                kind,
                None,
                None,
            ),
            roles.iter().map(|role| (*role).to_owned()).collect(),
            1,
            u64::MAX,
            "audit-native-scope",
            "request-native-scope",
            None,
        )
    }

    #[test]
    fn resource_scope_requires_matching_typed_caller_scope_kind() {
        let state = NativeApiState::new(
            None,
            crate::pagination::CursorConfig::default(),
            None,
            None,
            None,
            None,
        )
        .unwrap()
        .with_authorizer(Arc::new(o3k_kernel::StaticAuthorizer::standard()));
        let action = ActionId::new_unchecked("compute", "ListServers");
        let project_reader = test_auth_context("project-a", ScopeKind::Project, &["reader"]);
        let system_operator = test_auth_context("system", ScopeKind::System, &["operator"]);
        let domain_reader = test_auth_context("default", ScopeKind::Domain, &["reader"]);

        let mut tenant = descriptor("compute", "server", "servers");
        tenant.scope = ResourceScope::Tenant;
        assert_eq!(
            authorize(&state, &tenant, &action, &project_reader, None),
            Ok(())
        );
        assert_eq!(
            authorize(&state, &tenant, &action, &system_operator, None),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            authorize(&state, &tenant, &action, &domain_reader, None),
            Err(ErrorCode::Forbidden)
        );

        let mut system = descriptor("compute", "server", "servers");
        system.scope = ResourceScope::System;
        assert_eq!(
            authorize(&state, &system, &action, &project_reader, None),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            authorize(&state, &system, &action, &system_operator, None),
            Ok(())
        );
        assert_eq!(
            authorize(&state, &system, &action, &domain_reader, None),
            Err(ErrorCode::Forbidden)
        );

        let mut mixed = descriptor("compute", "server", "servers");
        mixed.scope = ResourceScope::Mixed;
        assert_eq!(
            authorize(&state, &mixed, &action, &project_reader, None),
            Ok(())
        );
        assert_eq!(
            authorize(&state, &mixed, &action, &system_operator, None),
            Ok(())
        );
        assert_eq!(
            authorize(&state, &mixed, &action, &domain_reader, None),
            Err(ErrorCode::Forbidden)
        );
    }

    #[test]
    fn different_resource_types_share_one_registry_resolution_path() {
        let mut registry = ResourceDispatcher::default();
        registry
            .register(descriptor("compute", "server", "servers"))
            .unwrap();
        registry
            .register(descriptor("network", "endpoint", "endpoints"))
            .unwrap();
        assert_eq!(
            registry
                .resolve("compute", "servers")
                .unwrap()
                .resource_type
                .name(),
            "server"
        );
        assert_eq!(
            registry
                .resolve("network", "endpoints")
                .unwrap()
                .resource_type
                .name(),
            "endpoint"
        );
        assert!(registry.resolve("unknown", "servers").is_none());
    }

    #[test]
    fn lifecycle_actions_are_descriptor_authoritative() {
        let mut registry = ResourceDispatcher::default();
        let mut value = descriptor("network", "network_intent", "network-intents");
        value.lifecycle_actions.remove(&LifecycleOperation::Delete);
        registry.register(value).unwrap();
        assert_eq!(
            registry
                .lifecycle_action("network", "network-intents", LifecycleOperation::Create)
                .map(ToString::to_string),
            Some("network:Create".to_owned())
        );
        assert!(
            registry
                .lifecycle_action("network", "network-intents", LifecycleOperation::Delete)
                .is_none()
        );
    }

    #[test]
    fn registry_rejects_reserved_and_ambiguous_collections() {
        let mut registry = ResourceDispatcher::default();
        assert_eq!(
            registry.register(descriptor("compute", "server", "operations")),
            Err(DescriptorError::ReservedCollection)
        );
        registry
            .register(descriptor("compute", "server", "servers"))
            .unwrap();
        assert_eq!(
            registry.register(descriptor("compute", "flavor", "servers")),
            Err(DescriptorError::DuplicateCollection)
        );
    }

    #[test]
    fn registry_allows_partial_lifecycle_actions() {
        let mut registry = ResourceDispatcher::default();
        let mut d = descriptor("compute", "server", "servers");
        d.lifecycle_actions.remove(&LifecycleOperation::Delete);
        assert!(registry.register(d).is_ok());
    }

    #[test]
    fn mutation_readiness_tracks_shared_lifecycle_transition() {
        let mut manifests = o3k_kernel::ManifestRegistry::new();
        manifests.seed_core().unwrap();
        manifests
            .register_in_process_controller("compute", true, None)
            .unwrap();
        let shared = Arc::new(std::sync::RwLock::new(manifests));
        let dispatcher = ResourceDispatcher::from_shared_manifest_registry(shared.clone()).unwrap();
        let descriptor = dispatcher.resolve("compute", "servers").unwrap();

        assert_eq!(ready_for_mutation(&dispatcher, descriptor), Ok(()));

        shared
            .write()
            .unwrap()
            .update_controller_health(
                "compute",
                o3k_kernel::controller::ControllerHealth {
                    healthy: false,
                    detail: Some("provider unavailable".to_owned()),
                    protocol_version: o3k_kernel::controller::ProtocolVersion::V1,
                },
            )
            .unwrap();

        assert_eq!(
            ready_for_mutation(&dispatcher, descriptor),
            Err(ErrorCode::NotAvailable)
        );
    }
}

/// POST /{namespace}/{collection}/{id}/actions/{action_name}
///
/// Executes a manifest-declared domain action through a canonical Operation.
/// The request body is the envelope `{"input": <domain action input>}`.
/// The `input` value is the domain action input as defined by the published
/// `https://o3k.io/schemas/native-action-input/v1` schema
/// (`contracts/native-action-input-v1.schema.json`), carrying cross-cutting
/// action metadata such as an operator `reason`; the owning domain validates
/// it.
pub async fn action(
    auth: BearerAuth,
    headers: HeaderMap,
    Path((namespace, collection, id, action_name)): Path<(String, String, String, String)>,
    State(state): State<NativeApiState>,
    Json(request): Json<ActionRequest>,
) -> Response {
    if let Some(reason) = request
        .input
        .as_object()
        .and_then(|input| input.get("reason"))
        .and_then(serde_json::Value::as_str)
        && reason.len() > 256
    {
        return ProblemDetails::new(ErrorCode::BadRequest).into_response();
    }
    let Some(descriptor) = state.resource_index.resolve(&namespace, &collection) else {
        return ProblemDetails::new(ErrorCode::ResourceNotFound).into_response();
    };
    let action = match declared_named_action(descriptor, &action_name) {
        Ok(action) => action,
        Err(error) => return ProblemDetails::new(error).into_response(),
    };
    if let Err(error) = authorize(&state, descriptor, &action, &auth.0, Some(&id)) {
        return ProblemDetails::new(error).into_response();
    }
    if let Err(error) = ready_for_mutation(&state.resource_index, descriptor) {
        return ProblemDetails::new(error).into_response();
    }
    let Some(application) = state.resource_application else {
        return ProblemDetails::new(ErrorCode::NotAvailable).into_response();
    };
    let key = match idempotency_key(&headers) {
        Ok(Some(key)) => key,
        Ok(None) => return ProblemDetails::new(ErrorCode::BadRequest).into_response(),
        Err(error) => return ProblemDetails::new(error).into_response(),
    };
    match application
        .action(descriptor, &auth.0, &id, action, request, key)
        .await
    {
        Ok(result) if result.complete => (StatusCode::OK, Json(result)).into_response(),
        Ok(result) => (StatusCode::ACCEPTED, Json(result)).into_response(),
        Err(error) => application_problem(error),
    }
}

pub async fn create(
    auth: BearerAuth,
    headers: HeaderMap,
    Path((namespace, collection)): Path<(String, String)>,
    State(state): State<NativeApiState>,
    Json(request): Json<CreateRequest>,
) -> Response {
    create_for(
        auth,
        headers,
        namespace,
        collection,
        State(state),
        Json(request),
    )
    .await
}

pub async fn update(
    auth: BearerAuth,
    headers: HeaderMap,
    Path((namespace, collection, id)): Path<(String, String, String)>,
    State(state): State<NativeApiState>,
    Json(request): Json<UpdateRequest>,
) -> Response {
    update_for(
        auth,
        headers,
        namespace,
        collection,
        id,
        State(state),
        Json(request),
    )
    .await
}

/// Concrete routes must bind their canonical descriptor explicitly. They do
/// not derive namespace/collection from the request URI.
pub async fn update_compute(
    auth: BearerAuth,
    headers: HeaderMap,
    Path(id): Path<String>,
    State(state): State<NativeApiState>,
    Json(request): Json<UpdateRequest>,
) -> Response {
    update_for(
        auth,
        headers,
        "compute".to_owned(),
        "servers".to_owned(),
        id,
        State(state),
        Json(request),
    )
    .await
}

async fn update_for(
    auth: BearerAuth,
    headers: HeaderMap,
    namespace: String,
    collection: String,
    id: String,
    State(state): State<NativeApiState>,
    Json(request): Json<UpdateRequest>,
) -> Response {
    let Some(descriptor) = state.resource_index.resolve(&namespace, &collection) else {
        return ProblemDetails::new(ErrorCode::ResourceNotFound).into_response();
    };
    let action = match declared_action(descriptor, LifecycleOperation::Update) {
        Ok(action) => action,
        Err(error) => return ProblemDetails::new(error).into_response(),
    };
    if let Err(response) = authorize(&state, descriptor, action, &auth.0, Some(&id)) {
        return ProblemDetails::new(response).into_response();
    }
    if let Err(response) = ready_for_mutation(&state.resource_index, descriptor) {
        return ProblemDetails::new(response).into_response();
    }
    if let Some(kind) = request.kind.as_deref()
        && kind != descriptor.resource_type.to_string()
    {
        return ProblemDetails::with_detail(
            ErrorCode::BadRequest,
            "kind does not match route resource type",
        )
        .into_response();
    }
    let Some(application) = state.resource_application else {
        return ProblemDetails::new(ErrorCode::NotAvailable).into_response();
    };
    let key = match idempotency_key(&headers) {
        Ok(Some(key)) => Some(key),
        Ok(None) => return ProblemDetails::new(ErrorCode::BadRequest).into_response(),
        Err(error) => return ProblemDetails::new(error).into_response(),
    };
    let expected_generation = match headers
        .get("if-match")
        .and_then(|value| value.to_str().ok())
    {
        Some(value) => match value
            .strip_prefix("generation-")
            .and_then(|v| v.parse::<i64>().ok())
        {
            Some(generation) if generation > 0 => generation,
            _ => return ProblemDetails::new(ErrorCode::BadRequest).into_response(),
        },
        None => return ProblemDetails::new(ErrorCode::BadRequest).into_response(),
    };
    let spec = match crate::resource_contract::ContractKind::for_resource(
        &descriptor.resource_type.to_string(),
        &descriptor.schema_version,
    ) {
        Some(kind) => match kind.validate_update(request.spec) {
            Ok(spec) => spec,
            Err(_) => return ProblemDetails::new(ErrorCode::BadRequest).into_response(),
        },
        None => return ProblemDetails::new(ErrorCode::UnsupportedOperation).into_response(),
    };
    match application
        .update(
            descriptor,
            &auth.0,
            &id,
            ValidatedUpdateRequest {
                api_version: request.api_version,
                kind: request.kind,
                spec,
            },
            key,
            expected_generation,
        )
        .await
    {
        Ok(result) if result.complete => (StatusCode::OK, Json(result)).into_response(),
        Ok(result) => (StatusCode::ACCEPTED, Json(result)).into_response(),
        Err(error) => application_problem(error),
    }
}

/// Concrete routes must bind their canonical descriptor explicitly. They do
/// not derive namespace/collection from the request URI.
pub async fn create_compute(
    auth: BearerAuth,
    headers: HeaderMap,
    State(state): State<NativeApiState>,
    Json(request): Json<CreateRequest>,
) -> Response {
    create_for(
        auth,
        headers,
        "compute".to_owned(),
        "servers".to_owned(),
        State(state),
        Json(request),
    )
    .await
}

pub async fn create_volume(
    auth: BearerAuth,
    headers: HeaderMap,
    State(state): State<NativeApiState>,
    Json(request): Json<CreateRequest>,
) -> Response {
    create_for(
        auth,
        headers,
        "volume".to_owned(),
        "volumes".to_owned(),
        State(state),
        Json(request),
    )
    .await
}

async fn create_for(
    auth: BearerAuth,
    headers: HeaderMap,
    namespace: String,
    collection: String,
    State(state): State<NativeApiState>,
    Json(request): Json<CreateRequest>,
) -> Response {
    let Some(descriptor) = state.resource_index.resolve(&namespace, &collection) else {
        return ProblemDetails::with_detail(ErrorCode::ResourceNotFound, "resource type not found")
            .into_response();
    };
    let action = match declared_action(descriptor, LifecycleOperation::Create) {
        Ok(action) => action,
        Err(error) => return ProblemDetails::new(error).into_response(),
    };
    if let Err(response) = authorize(&state, descriptor, action, &auth.0, None) {
        return ProblemDetails::new(response).into_response();
    }
    if let Err(response) = ready_for_mutation(&state.resource_index, descriptor) {
        return ProblemDetails::new(response).into_response();
    }
    if let Some(kind) = request.kind.as_deref()
        && kind != descriptor.resource_type.to_string()
    {
        return ProblemDetails::with_detail(
            ErrorCode::BadRequest,
            "kind does not match route resource type",
        )
        .into_response();
    }
    let Some(application) = state.resource_application else {
        return ProblemDetails::with_detail(
            ErrorCode::NotAvailable,
            "resource application is not configured",
        )
        .into_response();
    };
    let resource_type = descriptor.resource_type.to_string();
    let contract = crate::resource_contract::ContractKind::for_resource(
        &resource_type,
        &descriptor.schema_version,
    );
    let key = match idempotency_key(&headers) {
        Ok(key) => key,
        Err(error) => return ProblemDetails::new(error).into_response(),
    };
    let spec = match contract {
        Some(contract) => match contract.validate(request.spec) {
            Ok(spec) => spec,
            Err(_) => {
                return ProblemDetails::with_detail(
                    ErrorCode::BadRequest,
                    "resource spec violates its published contract",
                )
                .into_response();
            }
        },
        // External controllers own their request contracts and validate at
        // their controller boundary; native built-in resources never take
        // this branch.
        None if descriptor.ownership == o3k_kernel::ServiceOwnership::ExternalController => {
            crate::resource_contract::ValidatedSpec::from_external_contract(request.spec)
        }
        None => {
            return ProblemDetails::with_detail(
                ErrorCode::NotAvailable,
                "resource create contract is not available",
            )
            .into_response();
        }
    };
    let validated = ValidatedCreateRequest {
        api_version: request.api_version,
        kind: request.kind,
        spec,
    };
    match application
        .create(descriptor, &auth.0, validated, key)
        .await
    {
        Ok(result) if result.complete => (StatusCode::CREATED, Json(result)).into_response(),
        Ok(result) => (StatusCode::ACCEPTED, Json(result)).into_response(),
        Err(error) => application_problem(error),
    }
}

pub async fn delete(
    auth: BearerAuth,
    headers: HeaderMap,
    Path((namespace, collection, id)): Path<(String, String, String)>,
    State(state): State<NativeApiState>,
) -> Response {
    delete_for(auth, headers, namespace, collection, id, State(state)).await
}

/// DELETE handler for concrete native collection routes. Concrete routes
/// retain their specialized GET representations, while mutations use the
/// same manifest-derived application path as the generic route.
pub async fn delete_fixed(
    auth: BearerAuth,
    headers: HeaderMap,
    Path(id): Path<String>,
    State(state): State<NativeApiState>,
) -> Response {
    delete_for(
        auth,
        headers,
        "compute".to_owned(),
        "servers".to_owned(),
        id,
        State(state),
    )
    .await
}

pub async fn delete_volume(
    auth: BearerAuth,
    headers: HeaderMap,
    Path(id): Path<String>,
    State(state): State<NativeApiState>,
) -> Response {
    delete_for(
        auth,
        headers,
        "volume".to_owned(),
        "volumes".to_owned(),
        id,
        State(state),
    )
    .await
}

async fn delete_for(
    auth: BearerAuth,
    headers: HeaderMap,
    namespace: String,
    collection: String,
    id: String,
    State(state): State<NativeApiState>,
) -> Response {
    let Some(descriptor) = state.resource_index.resolve(&namespace, &collection) else {
        return ProblemDetails::with_detail(ErrorCode::ResourceNotFound, "resource type not found")
            .into_response();
    };
    let action = match declared_action(descriptor, LifecycleOperation::Delete) {
        Ok(action) => action,
        Err(error) => return ProblemDetails::new(error).into_response(),
    };
    if let Err(response) = authorize(&state, descriptor, action, &auth.0, Some(&id)) {
        return ProblemDetails::new(response).into_response();
    }
    if let Err(response) = ready_for_mutation(&state.resource_index, descriptor) {
        return ProblemDetails::new(response).into_response();
    }
    let Some(application) = state.resource_application else {
        return ProblemDetails::with_detail(
            ErrorCode::NotAvailable,
            "resource application is not configured",
        )
        .into_response();
    };
    let key = match idempotency_key(&headers) {
        Ok(key) => key,
        Err(error) => return ProblemDetails::new(error).into_response(),
    };
    // v1 uses one explicit, versioned precondition form for lifecycle
    // mutations: `If-Match: generation-N`.  Ownership is authorized before
    // the application evaluates this value, so a foreign resource cannot
    // disclose its generation.
    let expected_generation = match headers.get("if-match") {
        None => None,
        Some(value) => match value.to_str().ok().and_then(|value| {
            value
                .strip_prefix("generation-")
                .and_then(|generation| generation.parse::<i64>().ok())
        }) {
            Some(generation) if generation >= 0 => Some(generation),
            _ => return ProblemDetails::new(ErrorCode::BadRequest).into_response(),
        },
    };
    match application
        .delete(descriptor, &auth.0, &id, key, expected_generation)
        .await
    {
        Ok(result) if result.complete => StatusCode::NO_CONTENT.into_response(),
        Ok(result) => (StatusCode::ACCEPTED, Json(result)).into_response(),
        Err(error) => application_problem(error),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
}

pub async fn list(
    auth: BearerAuth,
    Path((namespace, collection)): Path<(String, String)>,
    State(state): State<NativeApiState>,
    Query(query): Query<ListQuery>,
) -> Response {
    let Some(descriptor) = state.resource_index.resolve(&namespace, &collection) else {
        return ProblemDetails::new(ErrorCode::ResourceNotFound).into_response();
    };
    let action = match declared_action(descriptor, LifecycleOperation::List) {
        Ok(action) => action,
        Err(error) => return ProblemDetails::new(error).into_response(),
    };
    if !state.resource_index.is_ready(descriptor) {
        return ProblemDetails::new(ErrorCode::NotAvailable).into_response();
    }
    if let Err(response) = authorize(&state, descriptor, action, &auth.0, None) {
        return ProblemDetails::new(response).into_response();
    }
    let Some(application) = state.resource_application else {
        return ProblemDetails::new(ErrorCode::NotAvailable).into_response();
    };
    if !application.supports_collection(descriptor) {
        return ProblemDetails::new(ErrorCode::UnsupportedOperation).into_response();
    }
    if !state.cursor_config.is_available() {
        return ProblemDetails::new(ErrorCode::NotAvailable).into_response();
    }
    let scope = auth.0.effective_scope().id().to_string();
    let resource_type = descriptor.resource_type.to_string();
    let resource_query = match state.cursor_config.validate_query(
        query.limit.as_deref(),
        query.cursor.as_deref(),
        &scope,
        &resource_type,
    ) {
        Ok(query) => query,
        Err(crate::pagination::QueryValidationError::InvalidLimit) => {
            return ProblemDetails::new(ErrorCode::BadRequest).into_response();
        }
        Err(_) => return ProblemDetails::new(ErrorCode::InvalidCursor).into_response(),
    };
    match application
        .list_page(descriptor, &auth.0, &resource_query, &state.cursor_config)
        .await
    {
        Ok(page) => (StatusCode::OK, Json(page)).into_response(),
        Err(error) => application_problem(error),
    }
}

/// Fixed collection routes use these adapters so the shared list handler
/// receives the canonical namespace/collection path parameters.
pub async fn list_compute(
    auth: BearerAuth,
    State(state): State<NativeApiState>,
    Query(query): Query<ListQuery>,
) -> Response {
    list(
        auth,
        Path(("compute".to_owned(), "servers".to_owned())),
        State(state),
        Query(query),
    )
    .await
}

pub async fn list_volume(
    auth: BearerAuth,
    State(state): State<NativeApiState>,
    Query(query): Query<ListQuery>,
) -> Response {
    list(
        auth,
        Path(("volume".to_owned(), "volumes".to_owned())),
        State(state),
        Query(query),
    )
    .await
}

pub async fn show(
    auth: BearerAuth,
    Path((namespace, collection, id)): Path<(String, String, String)>,
    State(state): State<NativeApiState>,
) -> Response {
    let Some(descriptor) = state.resource_index.resolve(&namespace, &collection) else {
        return ProblemDetails::new(ErrorCode::ResourceNotFound).into_response();
    };
    let action = match declared_action(descriptor, LifecycleOperation::Show) {
        Ok(action) => action,
        Err(error) => return ProblemDetails::new(error).into_response(),
    };
    if !state.resource_index.is_ready(descriptor) {
        return ProblemDetails::new(ErrorCode::NotAvailable).into_response();
    }
    if let Err(response) = authorize(&state, descriptor, action, &auth.0, Some(&id)) {
        return ProblemDetails::new(response).into_response();
    }
    let Some(application) = state.resource_application else {
        return ProblemDetails::new(ErrorCode::NotAvailable).into_response();
    };
    match application.show(descriptor, &auth.0, &id).await {
        Ok(resource) => (StatusCode::OK, Json(resource)).into_response(),
        Err(error) => application_problem(error),
    }
}

pub async fn relationships(
    auth: BearerAuth,
    Path((namespace, collection, id)): Path<(String, String, String)>,
    Query(query): Query<ListQuery>,
    State(state): State<NativeApiState>,
) -> Response {
    let Some(descriptor) = state.resource_index.resolve(&namespace, &collection) else {
        return ProblemDetails::new(ErrorCode::ResourceNotFound).into_response();
    };
    let action = match declared_action(descriptor, LifecycleOperation::Show) {
        Ok(action) => action,
        Err(error) => return ProblemDetails::new(error).into_response(),
    };
    if let Err(response) = authorize(&state, descriptor, action, &auth.0, Some(&id)) {
        return ProblemDetails::new(response).into_response();
    }
    let Some(application) = state.resource_application else {
        return ProblemDetails::new(ErrorCode::NotAvailable).into_response();
    };
    if !state.cursor_config.is_available() {
        return ProblemDetails::new(ErrorCode::NotAvailable).into_response();
    }
    let scope = auth.0.effective_scope().id().to_string();
    // Relationship cursors are bound to the canonical parent resource type
    // and id, rather than route spelling, so aliases cannot cross-contaminate.
    let cursor_resource = format!("relationship:{}:{}", descriptor.resource_type, id);
    let resource_query = match state.cursor_config.validate_query(
        query.limit.as_deref(),
        query.cursor.as_deref(),
        &scope,
        &cursor_resource,
    ) {
        Ok(query) => query,
        Err(_) => return ProblemDetails::new(ErrorCode::BadRequest).into_response(),
    };
    match application
        .relationships(
            descriptor,
            &auth.0,
            &id,
            &resource_query,
            &state.cursor_config,
        )
        .await
    {
        Ok(page) => (StatusCode::OK, Json(page)).into_response(),
        Err(error) => application_problem(error),
    }
}
