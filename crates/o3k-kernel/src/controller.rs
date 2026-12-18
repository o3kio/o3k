//! Controller protocol contract — the interface between O3K Cloud Kernel and
//! external/resource controllers.
//!
//! ADR-0174 / SPEC-0031 define the controller model. This module provides the
//! minimal Rust contract types: the `Controller` trait, session/registration
//! types, and protocol version negotiation.
//!
//! Architectural rules:
//! - The Cloud Kernel calls into the controller through this interface.
//! - Controllers have authenticated service identity distinct from tenant users.
//! - Delegated work preserves original actor and scope.
//! - The protocol is language-neutral (gRPC/protobuf direction); this Rust
//!   interface is the canonical runtime contract for in-process and SDK usage.
//!
//! Implementation note: the gRPC transport layer is intentionally deferred.
//! This module defines the logical contract only.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::action::ActionId;
use crate::principal::ServicePrincipal;
use crate::resource::{ResourceId, ResourceType};
use crate::scope::OwnershipScope;

pub const MAX_DIAGNOSTIC_BYTES: usize = 4096;
pub const MAX_DEADLINE_MS: u64 = 300_000;

/// Controller protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtocolVersion {
    pub const V1: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

    /// Creates a new protocol version.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Returns true if this version is compatible with the given supported range.
    #[must_use]
    pub fn is_compatible(&self, supported: &ProtocolVersion) -> bool {
        self.major == supported.major && self.minor <= supported.minor
    }

    /// Select the highest version both peers explicitly support.
    #[must_use]
    pub fn negotiate(local: &[Self], remote: &[Self]) -> Option<Self> {
        local
            .iter()
            .filter(|candidate| {
                remote
                    .iter()
                    .any(|peer| peer.major == candidate.major && peer.minor >= candidate.minor)
            })
            .max_by_key(|candidate| (candidate.major, candidate.minor))
            .copied()
    }
}

impl std::fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Controller session identity — authenticates one controller instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerSession {
    pub service_id: String,
    pub namespace: String,
    pub service_principal: ServicePrincipal,
    pub session_id: Uuid,
    pub session_generation: u64,
    /// Negotiated protocol version.
    pub protocol_version: ProtocolVersion,
    pub manifest_digest: String,
    pub manifest_generation: u64,
    /// RFC3339 session start time.
    pub started_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationContext {
    pub request_id: Uuid,
    pub operation_id: Uuid,
    pub action: ActionId,
    pub service_id: String,
    pub owner_scope: OwnershipScope,
    pub session_id: Uuid,
    pub session_generation: u64,
    pub deadline_unix_ms: u64,
    pub replay_identity: String,
    pub audit_correlation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceReference {
    pub resource_type: ResourceType,
    pub resource_id: ResourceId,
    pub generation: i64,
}

/// Durable parent/child ownership metadata used by composing services. The
/// kernel models only generic relationship authority; service-specific slot
/// names and workflow semantics remain outside the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRelationship {
    pub parent: ResourceReference,
    pub child: ResourceReference,
    pub relationship: String,
    pub ownership: RelationshipOwnership,
    pub parent_operation_id: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipOwnership {
    Exclusive,
    Referenced,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSnapshot {
    pub reference: ResourceReference,
    pub desired_spec: serde_json::Value,
    pub known_status: Option<serde_json::Value>,
    pub owner_scope: OwnershipScope,
}

/// Reconcile request — sent by the control plane to a controller for a
/// specific resource operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileRequest {
    pub context: OperationContext,
    pub resource: ResourceSnapshot,
    pub delegation: Option<DelegationContext>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserveRequest {
    pub context: OperationContext,
    pub resource: ResourceReference,
    pub owner_scope: OwnershipScope,
    pub delegation: Option<DelegationContext>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRequest {
    pub context: OperationContext,
    pub resource: ResourceReference,
    pub owner_scope: OwnershipScope,
    pub delegation: Option<DelegationContext>,
}

/// Delegation context — preserves original actor and scope when a service
/// performs work on behalf of a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationContext {
    pub credential_id: Uuid,
    /// Original user principal identity.
    pub original_actor: String,
    /// Role names carried from the authenticated parent request so delegated
    /// cross-service work preserves the original actor's tenant role input.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Original ownership/security scope.
    pub original_scope: OwnershipScope,
    /// Calling service principal identity.
    pub calling_service: ServicePrincipal,
    pub recipient_service: ServicePrincipal,
    /// Parent action that triggered the delegation.
    pub parent_action: ActionId,
    /// Allowed delegated action.
    pub delegated_action: ActionId,
    /// Request correlation ID.
    pub resource: ResourceReference,
    pub operation_id: Uuid,
    pub request_id: Uuid,
    pub audit_correlation: String,
    pub session_id: Uuid,
    pub session_generation: u64,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub key_id: String,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCategory {
    InvalidRequest,
    Unauthorized,
    Forbidden,
    Conflict,
    StaleGeneration,
    NotFound,
    NotReady,
    Retryable,
    NonRetryable,
    UnknownOutcome,
    Incompatible,
    StaleSession,
    ReplayConflict,
    DelegationInvalid,
    ResourceExhausted,
    DeadlineExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerFailure {
    pub category: FailureCategory,
    pub diagnostic: String,
}

impl ControllerFailure {
    #[must_use]
    pub fn new(category: FailureCategory, diagnostic: impl Into<String>) -> Self {
        let diagnostic = bounded_utf8(diagnostic.into(), MAX_DIAGNOSTIC_BYTES);
        Self {
            category,
            diagnostic,
        }
    }
}

/// Bound externally visible diagnostics by UTF-8 bytes without splitting a
/// code point. This is deliberately centralized because diagnostics cross the
/// protobuf boundary and are attacker-controlled at that boundary.
pub fn bounded_utf8(mut value: String, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub resource: ResourceReference,
    pub exists: bool,
    pub observed_revision: Option<String>,
    pub status: Option<serde_json::Value>,
    pub diagnostics: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserveOutcome {
    pub observation: Option<Observation>,
    pub failure: Option<ControllerFailure>,
}

/// Outcome of a controller reconcile operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReconcileOutcome {
    /// Resource is now in the desired state.
    Succeeded { observation: Option<Observation> },
    /// Controller has accepted the work but it is not yet complete.
    Accepted { observation: Option<Observation> },
    /// Operation failed but may be retried.
    Retryable { failure: ControllerFailure },
    /// Operation terminally failed.
    Failed { failure: ControllerFailure },
    /// Outcome is unknown (timeout, lost connection).
    Unknown { failure: ControllerFailure },
}

/// Controller health state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerHealth {
    /// Whether the controller is healthy and can accept work.
    pub healthy: bool,
    /// Human-readable detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Protocol version the controller supports.
    pub protocol_version: ProtocolVersion,
}

/// Controller capability summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerCapabilities {
    /// Supported protocol version range.
    pub protocol_version: ProtocolVersion,
    /// Resource types this controller can reconcile.
    pub resource_types: Vec<String>,
    /// Actions this controller can perform.
    pub actions: Vec<String>,
}

/// The controller interface — the canonical contract between O3K Cloud Kernel
/// and an external resource controller.
///
/// This trait is the Rust-side representation. The production transport is
/// gRPC/protobuf (deferred); this trait exists for in-process testing and
/// as the normative architecture contract.
#[async_trait::async_trait]
pub trait Controller: Send + Sync {
    /// Health check.
    async fn health(&self) -> ControllerHealth;
    /// Capability advertisement.
    async fn capabilities(&self) -> ControllerCapabilities;
    /// Reconcile a resource to its desired state.
    async fn reconcile(&self, request: ReconcileRequest) -> ReconcileOutcome;
    /// Observe a resource (read-only, no side effects).
    async fn observe(&self, request: ObserveRequest) -> ObserveOutcome;
    /// Delete a resource.
    async fn delete(&self, request: DeleteRequest) -> ReconcileOutcome;
}

// ── Registration ───────────────────────────────────────────────────────────

/// The life cycle state of a registered controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControllerState {
    /// Service declared but controller not yet registered.
    Declared,
    /// Controller session active and healthy.
    Ready,
    /// Controller reports healthy but not ready for work.
    NotReady,
    /// Controller protocol or manifest version is incompatible.
    Incompatible,
    /// Operator-disabled.
    Disabled,
}

impl std::fmt::Display for ControllerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Stable wire values — must match the serde rename_all and the
        // SPEC-0031 lifecycle contract.
        match self {
            Self::Declared => write!(f, "declared"),
            Self::Ready => write!(f, "ready"),
            Self::NotReady => write!(f, "not_ready"),
            Self::Incompatible => write!(f, "incompatible"),
            Self::Disabled => write!(f, "disabled"),
        }
    }
}

/// A registered controller binding, linking a service manifest to an
/// authenticated controller session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerRegistration {
    /// Service ID this controller is registered for.
    pub service_id: String,
    /// Service namespace.
    pub namespace: String,
    /// Current controller session, if registered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<ControllerSession>,
    /// Current lifecycle state.
    pub state: ControllerState,
    /// Last known health.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<ControllerHealth>,
}

impl ControllerRegistration {
    /// Creates a new declared registration.
    #[must_use]
    pub fn declared(service_id: impl Into<String>, namespace: impl Into<String>) -> Self {
        Self {
            service_id: service_id.into(),
            namespace: namespace.into(),
            session: None,
            state: ControllerState::Declared,
            health: None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn protocol_version_compatibility() {
        let v1 = ProtocolVersion::V1;
        assert!(v1.is_compatible(&ProtocolVersion::V1));
        assert!(ProtocolVersion::new(1, 0).is_compatible(&ProtocolVersion::new(1, 5)));
        assert!(!ProtocolVersion::new(2, 0).is_compatible(&ProtocolVersion::V1));
    }

    #[test]
    fn reconcile_outcome_serialization() {
        let outcome = ReconcileOutcome::Succeeded { observation: None };
        #[allow(clippy::unwrap_used)]
        let json = serde_json::to_string(&outcome).unwrap();
        assert_eq!(json, r#"{"status":"succeeded","observation":null}"#);
    }

    #[test]
    fn controller_registration_declared() {
        let reg = ControllerRegistration::declared("database-example", "database");
        assert_eq!(reg.state, ControllerState::Declared);
        assert!(reg.session.is_none());
    }

    #[test]
    fn diagnostic_bound_never_splits_utf8() {
        let output = bounded_utf8("🙂🙂🙂".to_string(), 5);
        assert!(output.len() <= 5);
        assert_eq!(output, "🙂");
        assert_eq!(
            ControllerFailure::new(FailureCategory::InvalidRequest, "🙂🙂🙂").diagnostic,
            "🙂🙂🙂"
        );
    }
}
