use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::{
    action::ActionId,
    auth_context::AuthContext,
    error::KernelError,
    principal::PrincipalKind,
    resource::{ResourceTarget, ResourceType},
    scope::ScopeKind,
};

/// Authorization request presented to the Cloud Kernel authorizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest<'a> {
    pub auth_context: &'a AuthContext,
    pub action: ActionId,
    pub resource_target: ResourceTarget,
}

/// Stable reason for authorization decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    Allowed,
    UnknownAction,
    UnknownResourceType,
    ScopeMismatch,
    MissingOwnership,
    UnsupportedPrincipal,
    UnauthorizedRole,
    ExpiredContext,
}

/// The result of evaluating an authorization request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum AuthorizationDecision {
    Allow,
    Deny { reason: DecisionReason },
}

impl AuthorizationDecision {
    /// Helper to check if the decision is `Allow`.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }

    /// Returns the decision reason.
    #[must_use]
    pub fn reason(&self) -> &DecisionReason {
        match self {
            Self::Allow => &DecisionReason::Allowed,
            Self::Deny { reason } => reason,
        }
    }
}

/// Service-neutral authorization port.
pub trait Authorizer: Send + Sync {
    /// Evaluates an authorization request against the current system clock.
    ///
    /// A clock before the UNIX epoch fails closed with `ExpiredContext` rather
    /// than being treated as timestamp zero.
    fn authorize(&self, request: &AuthorizationRequest<'_>) -> AuthorizationDecision {
        authorize_with_unix_seconds(self, request, current_unix_seconds())
    }

    /// Evaluates an authorization request at a caller-supplied UNIX timestamp in seconds.
    ///
    /// Expiry is enforced before policy lookup so an expired context cannot be
    /// accepted by any action, including one that happens to be unknown.
    fn authorize_at(
        &self,
        request: &AuthorizationRequest<'_>,
        now_unix_seconds: u64,
    ) -> AuthorizationDecision;

    /// Returns the canonical action policies known to this authorizer.
    ///
    /// System/operator governance clients use this to reason about
    /// authorization without inferring permissions from role display names.
    /// Authorizers that do not expose a static inventory return an empty list.
    fn capabilities(&self) -> Vec<ActionPolicy> {
        Vec::new()
    }
}

fn unix_seconds_from_system_time(now: std::time::SystemTime) -> Option<u64> {
    now.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
}

fn current_unix_seconds() -> Option<u64> {
    unix_seconds_from_system_time(std::time::SystemTime::now())
}

fn authorize_with_unix_seconds<A: Authorizer + ?Sized>(
    authorizer: &A,
    request: &AuthorizationRequest<'_>,
    now_unix_seconds: Option<u64>,
) -> AuthorizationDecision {
    match now_unix_seconds {
        Some(now_unix_seconds) => authorizer.authorize_at(request, now_unix_seconds),
        None => AuthorizationDecision::Deny {
            reason: DecisionReason::ExpiredContext,
        },
    }
}

/// Declarative requirement on the caller's effective ownership/security scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeRequirement {
    /// Any authenticated effective scope is accepted.
    Any,
    /// The effective scope kind must match exactly.
    Exact(ScopeKind),
}

impl ScopeRequirement {
    /// Returns whether the given effective scope kind satisfies this requirement.
    #[must_use]
    pub fn allows(self, kind: ScopeKind) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(required) => kind == required,
        }
    }

    /// Returns whether this requirement admits only System scope.
    #[must_use]
    pub fn is_system_only(self) -> bool {
        matches!(self, Self::Exact(ScopeKind::System))
    }
}

/// Narrow typed ownership-check exemption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnershipExemption {
    /// Ownership is not required when the effective scope has `scope` kind and
    /// the caller carries `role`.
    WhenScopeHasRole { scope: ScopeKind, role: String },
}

impl OwnershipExemption {
    fn applies(&self, auth_context: &AuthContext) -> bool {
        match self {
            Self::WhenScopeHasRole { scope, role } => {
                auth_context.effective_scope().kind() == *scope && auth_context.has_role(role)
            }
        }
    }
}

/// Static policy definition for an action in the authorization inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionPolicy {
    pub action: ActionId,
    pub expected_resource_type: ResourceType,
    pub accepted_principals: Vec<PrincipalKind>,
    pub require_ownership: bool,
    /// Optional narrowly typed exemption from `require_ownership`.
    pub ownership_exemption: Option<OwnershipExemption>,
    /// Required effective scope class for this action.
    pub required_scope: ScopeRequirement,
    /// Roles evaluated as part of the scope gate. Missing roles deny with
    /// `ScopeMismatch`, preserving the combined system-scope/operator gate
    /// used by administration actions.
    pub scope_gated_roles: Vec<String>,
    /// Roles evaluated after scope and ownership. Missing roles deny with
    /// `UnauthorizedRole`.
    pub required_roles: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct StandardOwnershipExemption {
    scope: ScopeKind,
    role: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct StandardActionSpec {
    namespace: &'static str,
    action: &'static str,
    resource_namespace: &'static str,
    resource_name: &'static str,
    accepted_principals: &'static [PrincipalKind],
    require_ownership: bool,
    ownership_exemption: Option<StandardOwnershipExemption>,
    required_scope: ScopeRequirement,
    scope_gated_roles: &'static [&'static str],
    required_roles: &'static [&'static str],
}

impl StandardActionSpec {
    const fn with_ownership_exemption(mut self, scope: ScopeKind, role: &'static str) -> Self {
        self.ownership_exemption = Some(StandardOwnershipExemption { scope, role });
        self
    }
}

const USER: &[PrincipalKind] = &[PrincipalKind::User];
const SERVICE: &[PrincipalKind] = &[PrincipalKind::Service];
const USER_SERVICE: &[PrincipalKind] = &[PrincipalKind::User, PrincipalKind::Service];
const READER: &[&str] = &["reader"];
const MEMBER: &[&str] = &["member"];
const ADMIN: &[&str] = &["admin"];
const OPERATOR: &[&str] = &["operator"];
const ANY_SCOPE: ScopeRequirement = ScopeRequirement::Any;
const SYSTEM_SCOPE: ScopeRequirement = ScopeRequirement::Exact(ScopeKind::System);

#[allow(clippy::too_many_arguments)]
const fn act(
    namespace: &'static str,
    action: &'static str,
    resource_namespace: &'static str,
    resource_name: &'static str,
    accepted_principals: &'static [PrincipalKind],
    require_ownership: bool,
    required_scope: ScopeRequirement,
    scope_gated_roles: &'static [&'static str],
    required_roles: &'static [&'static str],
) -> StandardActionSpec {
    StandardActionSpec {
        namespace,
        action,
        resource_namespace,
        resource_name,
        accepted_principals,
        require_ownership,
        ownership_exemption: None,
        required_scope,
        scope_gated_roles,
        required_roles,
    }
}

/// Declarative registration guard for namespaces reserved to System authority.
///
/// A policy registered into one of these namespaces without an explicit
/// System-only scope requirement is defaulted to `ScopeRequirement::Exact(System)`
/// rather than being allowed to weaken the namespace to project scope. An
/// explicit non-System requirement is rejected. The guard lives at registration
/// time so `authorize_at` never compares action or namespace literals.
#[derive(Debug, Clone, Copy)]
struct SystemNamespaceRule {
    namespace: &'static str,
    exempt_actions: &'static [&'static str],
    default_scope_gated_roles: &'static [&'static str],
}

const SYSTEM_NAMESPACE_RULES: &[SystemNamespaceRule] = &[
    SystemNamespaceRule {
        namespace: "governance",
        exempt_actions: &[],
        default_scope_gated_roles: &[],
    },
    SystemNamespaceRule {
        namespace: "composition",
        exempt_actions: &[],
        default_scope_gated_roles: &[],
    },
    SystemNamespaceRule {
        namespace: "building_block",
        exempt_actions: &["EnrollBuildingBlock"],
        default_scope_gated_roles: OPERATOR,
    },
    SystemNamespaceRule {
        namespace: "topology",
        exempt_actions: &["ReadTopology"],
        default_scope_gated_roles: &[],
    },
];

/// Canonical built-in TestLab action inventory.
///
/// `StaticAuthorizer::standard` builds this table without fallible parsing;
/// `StaticAuthorizer::try_standard` and the unit tests validate that every
/// action and resource identifier is canonical and that registration accepts
/// the complete table. Keep this table as the single declarative source of
/// standard policy data.
#[rustfmt::skip]
const STANDARD_ACTION_SPECS: &[StandardActionSpec] = &[
    act("audit", "ReadAudit", "audit", "event", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("building_block", "EnrollBuildingBlock", "building_block", "building_block", SERVICE, false, ANY_SCOPE, &[], &[]),
    act("building_block", "ManageBuildingBlock", "building_block", "building_block", USER_SERVICE, false, SYSTEM_SCOPE, OPERATOR, &[]),
    act("building_block", "ReadBuildingBlock", "building_block", "building_block", USER_SERVICE, false, SYSTEM_SCOPE, OPERATOR, &[]),
    act("composition", "ManageCloudProfile", "composition", "cloud_profile", USER_SERVICE, false, SYSTEM_SCOPE, OPERATOR, &[]),
    act("composition", "ReadCloudProfile", "composition", "cloud_profile", USER_SERVICE, false, SYSTEM_SCOPE, &[], &[]),
    act("compute", "CreateFlavor", "compute", "flavor", USER_SERVICE, true, ANY_SCOPE, &[], ADMIN),
    act("compute", "CreateServer", "compute", "server", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("compute", "DeleteFlavor", "compute", "flavor", USER_SERVICE, true, ANY_SCOPE, &[], ADMIN),
    act("compute", "DeleteKeypair", "compute", "keypair", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("compute", "DeleteServer", "compute", "server", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("compute", "ImportKeypair", "compute", "keypair", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("compute", "ListFlavors", "compute", "flavor", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("compute", "ListKeypairs", "compute", "keypair", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("compute", "ListServers", "compute", "server", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("compute", "ReadConsole", "compute", "server", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("compute", "ReadFlavor", "compute", "flavor", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("compute", "ReadKeypair", "compute", "keypair", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("compute", "ReadServer", "compute", "server", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("compute", "RebootServer", "compute", "server", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("compute", "StartServer", "compute", "server", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("compute", "StopServer", "compute", "server", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("compute", "UpdateServer", "compute", "server", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("governance", "DisableIdentity", "governance", "governance", USER, false, SYSTEM_SCOPE, &[], OPERATOR),
    act("governance", "IssueProjectToken", "governance", "governance", USER, false, SYSTEM_SCOPE, &[], OPERATOR),
    act("governance", "ManageAssignment", "governance", "governance", USER, false, SYSTEM_SCOPE, &[], OPERATOR),
    act("governance", "ManageCredential", "governance", "governance", USER, false, SYSTEM_SCOPE, &[], OPERATOR),
    act("governance", "ManageOperatorAssignment", "governance", "governance", USER, false, SYSTEM_SCOPE, &[], OPERATOR),
    act("governance", "ManagePrincipal", "governance", "governance", USER, false, SYSTEM_SCOPE, &[], OPERATOR),
    act("governance", "ManageProject", "governance", "governance", USER, false, SYSTEM_SCOPE, &[], OPERATOR),
    act("governance", "ReadGovernance", "governance", "governance", USER, false, SYSTEM_SCOPE, &[], OPERATOR),
    act("identity", "IssueToken", "identity", "token", USER_SERVICE, false, ANY_SCOPE, &[], &[]),
    act("identity", "RevokeToken", "identity", "token", USER_SERVICE, false, ANY_SCOPE, &[], &[]),
    act("identity", "ValidateToken", "identity", "token", USER_SERVICE, false, ANY_SCOPE, &[], &[]),
    act("image", "CreateImage", "image", "image", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("image", "DeleteImage", "image", "image", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("image", "DownloadImage", "image", "image", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("image", "ListImages", "image", "image", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("image", "ReadImage", "image", "image", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("image", "UploadImage", "image", "image", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("metering", "ReadDefinitions", "metering", "definitions", USER, false, ANY_SCOPE, &[], &[]),
    act("metering", "ReadUsage", "metering", "usage", USER, true, ANY_SCOPE, &[], READER),
    act("metering", "ReadUsageAll", "metering", "usage", USER, false, SYSTEM_SCOPE, &[], OPERATOR),
    act("network", "AllocateAddress", "network", "floating_ip", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "CreateAddressPool", "network", "address_pool", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "CreateAddressRealm", "network", "address_realm", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "CreateEndpoint", "network", "endpoint", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "CreateNetwork", "network", "network", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "CreatePort", "network", "port", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "CreateRouter", "network", "router", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "CreateRouterInterface", "network", "router_interface", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "CreateSecurityGroup", "network", "security_group", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "CreateSecurityGroupRule", "network", "security_group_rule", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "CreateSubnet", "network", "subnet", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "DeleteAddressPool", "network", "address_pool", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "DeleteAddressRealm", "network", "address_realm", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "DeleteEndpoint", "network", "endpoint", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "DeleteNetwork", "network", "network", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "DeletePort", "network", "port", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "DeleteRouter", "network", "router", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "DeleteRouterInterface", "network", "router_interface", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "DeleteSecurityGroup", "network", "security_group", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "DeleteSecurityGroupRule", "network", "security_group_rule", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "DeleteSubnet", "network", "subnet", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "ListAddressAllocations", "network", "floating_ip", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ListAddressPools", "network", "address_pool", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ListAddressRealms", "network", "address_realm", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ListEndpoints", "network", "endpoint", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ListExtensions", "network", "extension", USER_SERVICE, false, ANY_SCOPE, &[], READER),
    act("network", "ListNetworks", "network", "network", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ListPorts", "network", "port", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ListRouterInterfaces", "network", "router_interface", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ListRouters", "network", "router", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ListSecurityGroupRules", "network", "security_group_rule", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ListSecurityGroups", "network", "security_group", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ListSubnets", "network", "subnet", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ReadAddressAllocation", "network", "floating_ip", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ReadAddressPool", "network", "address_pool", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ReadAddressRealm", "network", "address_realm", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ReadEndpoint", "network", "endpoint", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ReadNetwork", "network", "network", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ReadPort", "network", "port", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ReadRouter", "network", "router", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ReadRouterInterface", "network", "router_interface", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ReadSecurityGroup", "network", "security_group", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ReadSecurityGroupRule", "network", "security_group_rule", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ReadSubnet", "network", "subnet", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("network", "ReleaseAddress", "network", "floating_ip", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "UpdateNetwork", "network", "network", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("network", "UpdateSubnet", "network", "subnet", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("operation", "ReadOperation", "operation", "operation", USER_SERVICE, false, ANY_SCOPE, &[], READER),
    act("operator", "ReadDiagnostics", "operator", "diagnostics", USER, false, SYSTEM_SCOPE, &[], OPERATOR),
    act("operator", "ReadProfile", "operator", "profile", USER, false, SYSTEM_SCOPE, &[], OPERATOR),
    act("quota", "ManageQuota", "quota", "quota", USER_SERVICE, false, SYSTEM_SCOPE, OPERATOR, &[]),
    act("quota", "ReadQuota", "quota", "quota", USER_SERVICE, true, ANY_SCOPE, &[], READER).with_ownership_exemption(ScopeKind::System, "operator"),
    act("topology", "ManageTopology", "topology", "failure_domain", USER_SERVICE, false, SYSTEM_SCOPE, OPERATOR, &[]),
    act("topology", "ReadTopology", "topology", "failure_domain", USER_SERVICE, false, ANY_SCOPE, &[], &[]),
    act("volume", "AttachVolume", "volume", "volume_attachment", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("volume", "CreateVolume", "volume", "volume", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("volume", "DeleteVolume", "volume", "volume", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("volume", "DetachVolume", "volume", "volume_attachment", USER_SERVICE, true, ANY_SCOPE, &[], MEMBER),
    act("volume", "ListVolumeAttachments", "volume", "volume_attachment", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("volume", "ListVolumes", "volume", "volume", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("volume", "ReadVolume", "volume", "volume", USER_SERVICE, true, ANY_SCOPE, &[], READER),
    act("volume", "ReadVolumeAttachment", "volume", "volume_attachment", USER_SERVICE, true, ANY_SCOPE, &[], READER),
];

/// Default Cloud Kernel static authorizer implementing fail-closed policy evaluation.
#[derive(Debug, Clone)]
pub struct StaticAuthorizer {
    policies: HashMap<ActionId, ActionPolicy>,
}

impl Default for StaticAuthorizer {
    fn default() -> Self {
        Self::standard()
    }
}

impl StaticAuthorizer {
    /// Creates an authorizer with the standard built-in TestLab action inventory.
    ///
    /// This construction is intentionally infallible and inserts the
    /// compile-time [`STANDARD_ACTION_SPECS`] table without validation. It is
    /// test-enforced by `standard_inventory_is_valid_and_complete`, which
    /// validates the same table through [`Self::try_standard`] and asserts
    /// that its capability inventory equals this constructor's output.
    #[must_use]
    pub fn standard() -> Self {
        let mut authorizer = Self::empty();
        for spec in STANDARD_ACTION_SPECS {
            let policy = action_policy_from_spec_unchecked(*spec);
            authorizer.policies.insert(policy.action.clone(), policy);
        }
        authorizer
    }

    /// Creates the standard inventory with validated construction.
    ///
    /// Unlike [`Self::standard`], this validates every standard action and
    /// resource identifier and runs registration policy checks. It exists so
    /// construction cannot silently skip malformed entries.
    pub fn try_standard() -> Result<Self, KernelError> {
        let mut authorizer = Self::empty();
        for spec in STANDARD_ACTION_SPECS {
            let policy = action_policy_from_spec(*spec)?;
            authorizer.register(policy)?;
        }
        Ok(authorizer)
    }

    /// Creates an empty static authorizer (will deny all actions until policies are added).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            policies: HashMap::new(),
        }
    }

    /// Registers and validates a policy for an action.
    ///
    /// Malformed action/resource identifiers fail loudly with an error instead
    /// of being silently dropped. Reserved system namespaces are normalized to
    /// System-only scope or rejected if they attempt to weaken it.
    pub fn register(&mut self, mut policy: ActionPolicy) -> Result<(), KernelError> {
        validate_policy(&mut policy)?;
        self.policies.insert(policy.action.clone(), policy);
        Ok(())
    }

    fn evaluate(&self, request: &AuthorizationRequest<'_>) -> AuthorizationDecision {
        // 1. Look up policy for the requested action
        let Some(policy) = self.policies.get(&request.action) else {
            return AuthorizationDecision::Deny {
                reason: DecisionReason::UnknownAction,
            };
        };

        // 2. Validate resource type matches policy
        if request.resource_target.resource_type() != &policy.expected_resource_type {
            return AuthorizationDecision::Deny {
                reason: DecisionReason::UnknownResourceType,
            };
        }

        // 3. Validate principal kind is supported
        let principal_kind = request.auth_context.principal().kind();
        if !policy.accepted_principals.contains(&principal_kind) {
            return AuthorizationDecision::Deny {
                reason: DecisionReason::UnsupportedPrincipal,
            };
        }

        // 4. Validate declarative scope requirement and scope-gated roles
        let scope_kind = request.auth_context.effective_scope().kind();
        if !policy.required_scope.allows(scope_kind)
            || !policy
                .scope_gated_roles
                .iter()
                .all(|role| request.auth_context.has_role(role))
        {
            return AuthorizationDecision::Deny {
                reason: DecisionReason::ScopeMismatch,
            };
        }

        // 5. Validate ownership if required, unless a typed exemption applies
        if policy.require_ownership {
            let exempt = policy
                .ownership_exemption
                .as_ref()
                .is_some_and(|exemption| exemption.applies(request.auth_context));
            if !exempt {
                let caller_scope = request.auth_context.effective_scope();
                match request.resource_target.owner_scope() {
                    Some(target_scope) => {
                        if target_scope.id() != caller_scope.id()
                            || target_scope.kind() != caller_scope.kind()
                        {
                            return AuthorizationDecision::Deny {
                                reason: DecisionReason::ScopeMismatch,
                            };
                        }
                    }
                    None => {
                        return AuthorizationDecision::Deny {
                            reason: DecisionReason::MissingOwnership,
                        };
                    }
                }
            }
        }

        // 6. Validate required roles if any
        for required_role in &policy.required_roles {
            if !request.auth_context.satisfies_role(required_role) {
                return AuthorizationDecision::Deny {
                    reason: DecisionReason::UnauthorizedRole,
                };
            }
        }

        AuthorizationDecision::Allow
    }
}

fn action_policy_from_spec(spec: StandardActionSpec) -> Result<ActionPolicy, KernelError> {
    let action = ActionId::new(spec.namespace, spec.action)?;
    let expected_resource_type = ResourceType::new(spec.resource_namespace, spec.resource_name)?;
    let ownership_exemption =
        spec.ownership_exemption
            .map(|exemption| OwnershipExemption::WhenScopeHasRole {
                scope: exemption.scope,
                role: exemption.role.to_owned(),
            });
    Ok(ActionPolicy {
        action,
        expected_resource_type,
        accepted_principals: spec.accepted_principals.to_vec(),
        require_ownership: spec.require_ownership,
        ownership_exemption,
        required_scope: spec.required_scope,
        scope_gated_roles: spec
            .scope_gated_roles
            .iter()
            .map(|role| (*role).to_owned())
            .collect(),
        required_roles: spec
            .required_roles
            .iter()
            .map(|role| (*role).to_owned())
            .collect(),
    })
}

fn action_policy_from_spec_unchecked(spec: StandardActionSpec) -> ActionPolicy {
    let action = ActionId::new_unchecked(spec.namespace, spec.action);
    let expected_resource_type =
        ResourceType::new_unchecked(spec.resource_namespace, spec.resource_name);
    let ownership_exemption =
        spec.ownership_exemption
            .map(|exemption| OwnershipExemption::WhenScopeHasRole {
                scope: exemption.scope,
                role: exemption.role.to_owned(),
            });
    ActionPolicy {
        action,
        expected_resource_type,
        accepted_principals: spec.accepted_principals.to_vec(),
        require_ownership: spec.require_ownership,
        ownership_exemption,
        required_scope: spec.required_scope,
        scope_gated_roles: spec
            .scope_gated_roles
            .iter()
            .map(|role| (*role).to_owned())
            .collect(),
        required_roles: spec
            .required_roles
            .iter()
            .map(|role| (*role).to_owned())
            .collect(),
    }
}

fn validate_policy(policy: &mut ActionPolicy) -> Result<(), KernelError> {
    let canonical_action = ActionId::new(policy.action.namespace(), policy.action.action())?;
    if canonical_action != policy.action {
        return Err(KernelError::InvalidActionId(format!(
            "action id {:?} is not canonical",
            policy.action.as_str()
        )));
    }
    let canonical_resource_type = ResourceType::new(
        policy.expected_resource_type.namespace(),
        policy.expected_resource_type.name(),
    )?;
    if canonical_resource_type != policy.expected_resource_type {
        return Err(KernelError::InvalidResourceType(format!(
            "resource type {:?} is not canonical",
            policy.expected_resource_type
        )));
    }

    if let Some(rule) = SYSTEM_NAMESPACE_RULES.iter().find(|rule| {
        rule.namespace == policy.action.namespace()
            && !rule.exempt_actions.contains(&policy.action.action())
    }) {
        match policy.required_scope {
            ScopeRequirement::Any => {
                policy.required_scope = ScopeRequirement::Exact(ScopeKind::System);
            }
            ScopeRequirement::Exact(ScopeKind::System) => {}
            other => {
                return Err(KernelError::InvalidAuthorizationPolicy(format!(
                    "action {} in reserved system namespace {} cannot require {other:?}",
                    policy.action, rule.namespace
                )));
            }
        }
        for role in rule.default_scope_gated_roles {
            let role = (*role).to_owned();
            if !policy.scope_gated_roles.contains(&role) {
                policy.scope_gated_roles.push(role);
            }
        }
    }

    Ok(())
}

impl Authorizer for StaticAuthorizer {
    fn authorize_at(
        &self,
        request: &AuthorizationRequest<'_>,
        now_unix_seconds: u64,
    ) -> AuthorizationDecision {
        if now_unix_seconds >= request.auth_context.expires_at() {
            return AuthorizationDecision::Deny {
                reason: DecisionReason::ExpiredContext,
            };
        }
        self.evaluate(request)
    }

    fn capabilities(&self) -> Vec<ActionPolicy> {
        let mut policies: Vec<ActionPolicy> = self.policies.values().cloned().collect();
        policies.sort_by_key(|policy| policy.action.as_str());
        policies
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        principal::{Principal, PrincipalId, ServicePrincipal, UserPrincipal},
        scope::{OwnershipScope, ScopeId},
    };
    const ISSUED_AT: u64 = 1_700_000_000;
    const EXPIRES_AT: u64 = 4_102_444_800;
    const NOW: u64 = 1_700_000_100;
    const OWN_SCOPE: &str = "scope-own";
    const FOREIGN_SCOPE: &str = "scope-foreign";

    fn matrix_user_context(project_id: &str) -> AuthContext {
        let user = UserPrincipal::new(
            PrincipalId::new_unchecked("usr-1"),
            "test-user",
            Some("default".to_owned()),
        );
        let scope = OwnershipScope::project(
            ScopeId::new_unchecked(project_id),
            Some("test-project".to_owned()),
            Some("default".to_owned()),
        );
        AuthContext::new(
            Principal::User(user),
            scope,
            vec!["member".to_owned()],
            ISSUED_AT,
            EXPIRES_AT,
            "audit-matrix",
            "req-matrix",
            None,
        )
    }

    fn matrix_system_context(roles: Vec<String>) -> AuthContext {
        let user = UserPrincipal::new(PrincipalId::new_unchecked("usr-1"), "test-user", None);
        let scope = OwnershipScope::new(
            ScopeId::new_unchecked("system"),
            ScopeKind::System,
            Some("System".to_owned()),
            None,
        );
        AuthContext::new(
            Principal::User(user),
            scope,
            roles,
            ISSUED_AT,
            EXPIRES_AT,
            "audit-matrix",
            "req-matrix",
            None,
        )
    }

    #[test]
    fn expired_context_is_denied_at_or_after_expiry_and_allowed_before() -> Result<(), KernelError>
    {
        let authorizer = StaticAuthorizer::standard();
        let ctx = AuthContext::new(
            Principal::User(UserPrincipal::new(
                PrincipalId::new_unchecked("usr-1"),
                "test-user",
                None,
            )),
            OwnershipScope::project(ScopeId::new_unchecked("proj-1"), None, None),
            vec!["member".to_owned()],
            100,
            200,
            "audit-expiry",
            "req-expiry",
            None,
        );
        let request = AuthorizationRequest {
            auth_context: &ctx,
            action: ActionId::new("identity", "IssueToken")?,
            resource_target: ResourceTarget::collection(
                ResourceType::new("identity", "token")?,
                None,
            ),
        };
        assert_eq!(
            authorizer.authorize_at(&request, 199),
            AuthorizationDecision::Allow
        );
        assert_eq!(
            authorizer.authorize_at(&request, 200),
            AuthorizationDecision::Deny {
                reason: DecisionReason::ExpiredContext,
            }
        );
        assert_eq!(
            authorizer.authorize_at(&request, 201),
            AuthorizationDecision::Deny {
                reason: DecisionReason::ExpiredContext,
            }
        );
        assert_eq!(
            authorizer.authorize_at(&request, u64::MAX),
            AuthorizationDecision::Deny {
                reason: DecisionReason::ExpiredContext,
            }
        );
        Ok(())
    }

    #[test]
    fn expired_context_is_checked_before_policy_lookup() -> Result<(), KernelError> {
        let authorizer = StaticAuthorizer::empty();
        let ctx = AuthContext::new(
            Principal::User(UserPrincipal::new(
                PrincipalId::new_unchecked("usr-1"),
                "test-user",
                None,
            )),
            OwnershipScope::project(ScopeId::new_unchecked("proj-1"), None, None),
            vec![],
            10,
            10,
            "audit-expiry",
            "req-expiry",
            None,
        );
        let request = AuthorizationRequest {
            auth_context: &ctx,
            action: ActionId::new("compute", "UnknownAction")?,
            resource_target: ResourceTarget::collection(
                ResourceType::new("compute", "server")?,
                None,
            ),
        };
        assert_eq!(
            authorizer.authorize_at(&request, 10),
            AuthorizationDecision::Deny {
                reason: DecisionReason::ExpiredContext,
            }
        );
        Ok(())
    }

    #[test]
    fn default_authorize_uses_system_clock_for_expiry() -> Result<(), KernelError> {
        let authorizer = StaticAuthorizer::standard();
        let target = ResourceTarget::collection(ResourceType::new("identity", "token")?, None);
        let expired = AuthContext::new(
            Principal::User(UserPrincipal::new(
                PrincipalId::new_unchecked("usr-1"),
                "test-user",
                None,
            )),
            OwnershipScope::project(ScopeId::new_unchecked("proj-1"), None, None),
            vec![],
            1,
            1,
            "audit-expiry",
            "req-expiry",
            None,
        );
        let request = AuthorizationRequest {
            auth_context: &expired,
            action: ActionId::new("identity", "IssueToken")?,
            resource_target: target.clone(),
        };
        assert_eq!(
            authorizer.authorize(&request),
            AuthorizationDecision::Deny {
                reason: DecisionReason::ExpiredContext,
            }
        );
        let valid = AuthContext::new(
            expired.principal().clone(),
            expired.effective_scope().clone(),
            vec![],
            1,
            u64::MAX,
            "audit-valid",
            "req-valid",
            None,
        );
        let request = AuthorizationRequest {
            auth_context: &valid,
            action: ActionId::new("identity", "IssueToken")?,
            resource_target: target,
        };
        assert_eq!(authorizer.authorize(&request), AuthorizationDecision::Allow);
        Ok(())
    }

    #[test]
    fn pre_epoch_clock_fails_closed_with_expired_context() -> Result<(), KernelError> {
        let authorizer = StaticAuthorizer::standard();
        let ctx = AuthContext::new(
            Principal::User(UserPrincipal::new(
                PrincipalId::new_unchecked("usr-1"),
                "test-user",
                None,
            )),
            OwnershipScope::project(ScopeId::new_unchecked("proj-1"), None, None),
            vec![],
            0,
            u64::MAX,
            "audit-pre-epoch",
            "req-pre-epoch",
            None,
        );
        let request = AuthorizationRequest {
            auth_context: &ctx,
            action: ActionId::new("identity", "IssueToken")?,
            resource_target: ResourceTarget::collection(
                ResourceType::new("identity", "token")?,
                None,
            ),
        };
        let pre_epoch = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
        assert_eq!(unix_seconds_from_system_time(pre_epoch), None);
        assert_eq!(
            unix_seconds_from_system_time(std::time::UNIX_EPOCH),
            Some(0)
        );
        assert_eq!(
            authorize_with_unix_seconds(
                &authorizer,
                &request,
                unix_seconds_from_system_time(pre_epoch),
            ),
            AuthorizationDecision::Deny {
                reason: DecisionReason::ExpiredContext,
            }
        );
        assert_eq!(
            authorize_with_unix_seconds(&authorizer, &request, Some(0)),
            AuthorizationDecision::Allow
        );
        Ok(())
    }

    #[test]
    fn standard_inventory_is_valid_and_complete() -> Result<(), KernelError> {
        let authorizer = StaticAuthorizer::try_standard()?;
        let capabilities = authorizer.capabilities();
        assert_eq!(STANDARD_ACTION_SPECS.len(), 105);
        assert_eq!(capabilities.len(), STANDARD_ACTION_SPECS.len());
        let mut action_ids = std::collections::HashSet::new();
        for policy in &capabilities {
            let canonical_action =
                ActionId::new(policy.action.namespace(), policy.action.action())?;
            assert_eq!(canonical_action, policy.action);
            let canonical_resource_type = ResourceType::new(
                policy.expected_resource_type.namespace(),
                policy.expected_resource_type.name(),
            )?;
            assert_eq!(canonical_resource_type, policy.expected_resource_type);
            assert!(action_ids.insert(policy.action.as_str()));
        }
        assert_eq!(action_ids.len(), 105);
        assert_eq!(
            capabilities
                .iter()
                .filter(|policy| policy.required_scope.is_system_only())
                .count(),
            17
        );
        assert_eq!(
            capabilities
                .iter()
                .filter(|policy| !policy.scope_gated_roles.is_empty())
                .count(),
            5
        );
        assert_eq!(
            capabilities
                .iter()
                .filter(|policy| policy.ownership_exemption.is_some())
                .count(),
            1
        );
        assert_eq!(
            capabilities
                .iter()
                .filter(|policy| !policy.required_roles.is_empty())
                .count(),
            93
        );
        assert_eq!(StaticAuthorizer::standard().capabilities(), capabilities);
        Ok(())
    }

    fn role_context(scope: OwnershipScope, roles: &[&str]) -> AuthContext {
        AuthContext::new(
            Principal::User(UserPrincipal::new(
                PrincipalId::new_unchecked("usr-role"),
                "test-role-user",
                Some("default".to_owned()),
            )),
            scope,
            roles.iter().map(|role| (*role).to_owned()).collect(),
            ISSUED_AT,
            EXPIRES_AT,
            "audit-role",
            "req-role",
            None,
        )
    }

    fn decision_for(
        authorizer: &StaticAuthorizer,
        context: &AuthContext,
        namespace: &str,
        action: &str,
        resource_namespace: &str,
        resource: &str,
        owner: &str,
    ) -> Result<AuthorizationDecision, KernelError> {
        let request = AuthorizationRequest {
            auth_context: context,
            action: ActionId::new(namespace, action)?,
            resource_target: ResourceTarget::collection(
                ResourceType::new(resource_namespace, resource)?,
                Some(if owner == "system" {
                    OwnershipScope::new(
                        ScopeId::new_unchecked("system"),
                        ScopeKind::System,
                        Some("System".to_owned()),
                        None,
                    )
                } else {
                    OwnershipScope::project(ScopeId::new_unchecked(owner), None, None)
                }),
            ),
        };
        Ok(authorizer.authorize_at(&request, NOW))
    }

    #[test]
    fn tenant_role_hierarchy_is_bounded_and_applies_to_required_roles() -> Result<(), KernelError> {
        let project = OwnershipScope::project(
            ScopeId::new_unchecked(OWN_SCOPE),
            Some("test-project".to_owned()),
            Some("default".to_owned()),
        );
        let reader = role_context(project.clone(), &["reader"]);
        let member = role_context(project.clone(), &["member"]);
        let admin = role_context(project.clone(), &["admin"]);
        let operator = role_context(project, &["operator"]);

        assert!(reader.satisfies_role("reader"));
        assert!(!reader.satisfies_role("member"));
        assert!(!reader.satisfies_role("admin"));
        assert!(member.satisfies_role("reader"));
        assert!(member.satisfies_role("member"));
        assert!(!member.satisfies_role("admin"));
        assert!(admin.satisfies_role("reader"));
        assert!(admin.satisfies_role("member"));
        assert!(admin.satisfies_role("admin"));
        assert!(!operator.satisfies_role("reader"));
        assert!(!operator.satisfies_role("member"));
        assert!(!operator.satisfies_role("admin"));

        let system_operator = matrix_system_context(vec!["operator".to_owned()]);
        assert!(system_operator.satisfies_role("reader"));
        assert!(system_operator.satisfies_role("member"));
        assert!(system_operator.satisfies_role("admin"));
        Ok(())
    }

    #[test]
    fn reader_only_principal_can_read_but_cannot_mutate() -> Result<(), KernelError> {
        let authorizer = StaticAuthorizer::standard();
        let reader = role_context(
            OwnershipScope::project(
                ScopeId::new_unchecked(OWN_SCOPE),
                Some("test-project".to_owned()),
                Some("default".to_owned()),
            ),
            &["reader"],
        );
        for (namespace, action, resource_namespace, resource) in [
            ("compute", "ListServers", "compute", "server"),
            ("compute", "ReadFlavor", "compute", "flavor"),
            ("image", "ListImages", "image", "image"),
            ("network", "ListNetworks", "network", "network"),
            ("network", "ReadSubnet", "network", "subnet"),
            ("volume", "ListVolumes", "volume", "volume"),
            ("metering", "ReadUsage", "metering", "usage"),
            ("quota", "ReadQuota", "quota", "quota"),
        ] {
            assert_eq!(
                decision_for(
                    &authorizer,
                    &reader,
                    namespace,
                    action,
                    resource_namespace,
                    resource,
                    OWN_SCOPE,
                )?,
                AuthorizationDecision::Allow,
                "reader should be allowed {namespace}:{action}"
            );
        }
        for (namespace, action, resource_namespace, resource) in [
            ("compute", "CreateServer", "compute", "server"),
            ("compute", "CreateFlavor", "compute", "flavor"),
            ("image", "UploadImage", "image", "image"),
            ("network", "DeleteNetwork", "network", "network"),
            ("volume", "DeleteVolume", "volume", "volume"),
        ] {
            assert_eq!(
                decision_for(
                    &authorizer,
                    &reader,
                    namespace,
                    action,
                    resource_namespace,
                    resource,
                    OWN_SCOPE,
                )?,
                AuthorizationDecision::Deny {
                    reason: DecisionReason::UnauthorizedRole,
                },
                "reader must not mutate {namespace}:{action}"
            );
        }
        Ok(())
    }

    #[test]
    fn member_mutates_tenant_resources_but_cannot_manage_flavors() -> Result<(), KernelError> {
        let authorizer = StaticAuthorizer::standard();
        let member = role_context(
            OwnershipScope::project(
                ScopeId::new_unchecked(OWN_SCOPE),
                Some("test-project".to_owned()),
                Some("default".to_owned()),
            ),
            &["member"],
        );
        for (namespace, action, resource_namespace, resource) in [
            ("compute", "CreateServer", "compute", "server"),
            ("compute", "DeleteKeypair", "compute", "keypair"),
            ("image", "UploadImage", "image", "image"),
            ("network", "DeleteNetwork", "network", "network"),
            ("volume", "DeleteVolume", "volume", "volume"),
            ("compute", "ListServers", "compute", "server"),
        ] {
            assert_eq!(
                decision_for(
                    &authorizer,
                    &member,
                    namespace,
                    action,
                    resource_namespace,
                    resource,
                    OWN_SCOPE,
                )?,
                AuthorizationDecision::Allow,
                "member should be allowed {namespace}:{action}"
            );
        }
        for (action, resource) in [("CreateFlavor", "flavor"), ("DeleteFlavor", "flavor")] {
            assert_eq!(
                decision_for(
                    &authorizer,
                    &member,
                    "compute",
                    action,
                    "compute",
                    resource,
                    OWN_SCOPE,
                )?,
                AuthorizationDecision::Deny {
                    reason: DecisionReason::UnauthorizedRole,
                },
                "member must not manage flavors via {action}"
            );
        }
        Ok(())
    }

    #[test]
    fn tenant_admin_can_manage_flavors_and_implies_member_and_reader() -> Result<(), KernelError> {
        let authorizer = StaticAuthorizer::standard();
        let admin = role_context(
            OwnershipScope::project(
                ScopeId::new_unchecked(OWN_SCOPE),
                Some("test-project".to_owned()),
                Some("default".to_owned()),
            ),
            &["admin"],
        );
        for (namespace, action, resource_namespace, resource) in [
            ("compute", "CreateFlavor", "compute", "flavor"),
            ("compute", "DeleteFlavor", "compute", "flavor"),
            ("compute", "CreateServer", "compute", "server"),
            ("compute", "ListServers", "compute", "server"),
            ("network", "DeleteNetwork", "network", "network"),
            ("volume", "ReadVolume", "volume", "volume"),
        ] {
            assert_eq!(
                decision_for(
                    &authorizer,
                    &admin,
                    namespace,
                    action,
                    resource_namespace,
                    resource,
                    OWN_SCOPE,
                )?,
                AuthorizationDecision::Allow,
                "admin should be allowed {namespace}:{action}"
            );
        }
        Ok(())
    }

    #[test]
    fn project_operator_role_does_not_grant_tenant_roles() -> Result<(), KernelError> {
        let authorizer = StaticAuthorizer::standard();
        let project_operator = role_context(
            OwnershipScope::project(
                ScopeId::new_unchecked(OWN_SCOPE),
                Some("test-project".to_owned()),
                Some("default".to_owned()),
            ),
            &["operator"],
        );
        for (namespace, action, resource_namespace, resource) in [
            ("compute", "ListServers", "compute", "server"),
            ("compute", "CreateServer", "compute", "server"),
            ("network", "ListNetworks", "network", "network"),
        ] {
            assert_eq!(
                decision_for(
                    &authorizer,
                    &project_operator,
                    namespace,
                    action,
                    resource_namespace,
                    resource,
                    OWN_SCOPE,
                )?,
                AuthorizationDecision::Deny {
                    reason: DecisionReason::UnauthorizedRole,
                },
                "project-scope operator must not satisfy {namespace}:{action}"
            );
        }
        Ok(())
    }

    #[test]
    fn system_operator_satisfies_tenant_roles_only_with_scope_and_ownership_gates()
    -> Result<(), KernelError> {
        let authorizer = StaticAuthorizer::standard();
        let system_operator = matrix_system_context(vec!["operator".to_owned()]);
        assert_eq!(
            decision_for(
                &authorizer,
                &system_operator,
                "quota",
                "ReadQuota",
                "quota",
                "quota",
                "system",
            )?,
            AuthorizationDecision::Allow
        );
        assert_eq!(
            decision_for(
                &authorizer,
                &system_operator,
                "compute",
                "ListServers",
                "compute",
                "server",
                OWN_SCOPE,
            )?,
            AuthorizationDecision::Deny {
                reason: DecisionReason::ScopeMismatch,
            }
        );
        Ok(())
    }

    #[test]
    fn invalid_policy_identifiers_are_rejected() -> Result<(), KernelError> {
        let mut authorizer = StaticAuthorizer::empty();
        let invalid_action = ActionId::new_unchecked("", "Broken");
        assert!(
            authorizer
                .register(ActionPolicy {
                    action: invalid_action,
                    expected_resource_type: ResourceType::new("compute", "server")?,
                    accepted_principals: vec![PrincipalKind::User],
                    require_ownership: false,
                    ownership_exemption: None,
                    required_scope: ScopeRequirement::Any,
                    scope_gated_roles: vec![],
                    required_roles: vec![],
                })
                .is_err()
        );
        let non_canonical_action = ActionId::new_unchecked("Compute", "ReadServer");
        assert!(
            authorizer
                .register(ActionPolicy {
                    action: non_canonical_action,
                    expected_resource_type: ResourceType::new("compute", "server")?,
                    accepted_principals: vec![PrincipalKind::User],
                    require_ownership: false,
                    ownership_exemption: None,
                    required_scope: ScopeRequirement::Any,
                    scope_gated_roles: vec![],
                    required_roles: vec![],
                })
                .is_err()
        );
        let invalid_resource = ResourceType::new_unchecked("", "server");
        assert!(
            authorizer
                .register(ActionPolicy {
                    action: ActionId::new("compute", "ReadServer")?,
                    expected_resource_type: invalid_resource,
                    accepted_principals: vec![PrincipalKind::User],
                    require_ownership: false,
                    ownership_exemption: None,
                    required_scope: ScopeRequirement::Any,
                    scope_gated_roles: vec![],
                    required_roles: vec![],
                })
                .is_err()
        );
        let non_canonical_resource = ResourceType::new_unchecked("Compute", "Server");
        assert!(
            authorizer
                .register(ActionPolicy {
                    action: ActionId::new("compute", "ReadServer")?,
                    expected_resource_type: non_canonical_resource,
                    accepted_principals: vec![PrincipalKind::User],
                    require_ownership: false,
                    ownership_exemption: None,
                    required_scope: ScopeRequirement::Any,
                    scope_gated_roles: vec![],
                    required_roles: vec![],
                })
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn reserved_system_namespaces_default_missing_scope_to_system() -> Result<(), KernelError> {
        for (namespace, action, resource_name) in [
            ("governance", "FutureAdminAction", "governance"),
            ("topology", "ManageFutureAction", "failure_domain"),
        ] {
            let mut authorizer = StaticAuthorizer::standard();
            authorizer.register(ActionPolicy {
                action: ActionId::new(namespace, action)?,
                expected_resource_type: ResourceType::new(namespace, resource_name)?,
                accepted_principals: vec![PrincipalKind::User],
                require_ownership: false,
                ownership_exemption: None,
                required_scope: ScopeRequirement::Any,
                scope_gated_roles: vec![],
                required_roles: vec!["operator".to_owned()],
            })?;
            let normalized = authorizer
                .capabilities()
                .into_iter()
                .find(|policy| {
                    policy.action.namespace() == namespace && policy.action.action() == action
                })
                .ok_or_else(|| {
                    KernelError::InvalidAuthorizationPolicy("registered policy disappeared".into())
                })?;
            assert_eq!(
                normalized.required_scope,
                ScopeRequirement::Exact(ScopeKind::System)
            );
            let target = ResourceTarget::collection(
                ResourceType::new(namespace, resource_name)?,
                Some(OwnershipScope::project(
                    ScopeId::new_unchecked("proj-1"),
                    None,
                    None,
                )),
            );
            let mut project = matrix_user_context("proj-1");
            project = AuthContext::new(
                project.principal().clone(),
                project.effective_scope().clone(),
                vec!["operator".to_owned()],
                ISSUED_AT,
                EXPIRES_AT,
                "audit-reserved",
                "req-reserved",
                None,
            );
            let request = AuthorizationRequest {
                auth_context: &project,
                action: ActionId::new(namespace, action)?,
                resource_target: target.clone(),
            };
            assert_eq!(
                authorizer.authorize_at(&request, NOW),
                AuthorizationDecision::Deny {
                    reason: DecisionReason::ScopeMismatch,
                }
            );
            let system = matrix_system_context(vec!["operator".to_owned()]);
            let request = AuthorizationRequest {
                auth_context: &system,
                action: ActionId::new(namespace, action)?,
                resource_target: target,
            };
            assert_eq!(
                authorizer.authorize_at(&request, NOW),
                AuthorizationDecision::Allow
            );
        }
        Ok(())
    }

    #[test]
    fn reserved_system_namespaces_reject_explicit_project_scope() -> Result<(), KernelError> {
        for (namespace, action, resource_name) in [
            ("governance", "FutureAdminAction", "governance"),
            ("topology", "ManageFutureAction", "failure_domain"),
        ] {
            let mut authorizer = StaticAuthorizer::empty();
            let result = authorizer.register(ActionPolicy {
                action: ActionId::new(namespace, action)?,
                expected_resource_type: ResourceType::new(namespace, resource_name)?,
                accepted_principals: vec![PrincipalKind::User],
                require_ownership: false,
                ownership_exemption: None,
                required_scope: ScopeRequirement::Exact(ScopeKind::Project),
                scope_gated_roles: vec![],
                required_roles: vec!["operator".to_owned()],
            });
            assert!(matches!(
                result,
                Err(KernelError::InvalidAuthorizationPolicy(_))
            ));
        }
        Ok(())
    }

    #[derive(Debug, Deserialize)]
    struct MatrixContextSpec {
        principal: String,
        scope_kind: String,
        roles: String,
        owner: String,
    }

    #[derive(Debug, Deserialize)]
    struct MatrixPolicyRecord {
        action: String,
        resource_type: String,
        decisions: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    struct MatrixFixture {
        schema_version: u32,
        now_unix_seconds: u64,
        context_order: Vec<MatrixContextSpec>,
        policies: Vec<MatrixPolicyRecord>,
    }

    fn build_matrix_context(spec: &MatrixContextSpec) -> Result<AuthContext, KernelError> {
        let roles = match spec.roles.as_str() {
            "none" => vec![],
            "reader" => vec!["reader".to_owned()],
            "member" => vec!["member".to_owned()],
            "admin" => vec!["admin".to_owned()],
            "operator" => vec!["operator".to_owned()],
            other => {
                return Err(KernelError::InvalidIdentifier(format!(
                    "unknown roles {other}"
                )));
            }
        };
        let (scope_id, kind, name) = match spec.scope_kind.as_str() {
            "project" => (
                ScopeId::new_unchecked(OWN_SCOPE),
                ScopeKind::Project,
                Some("test-project".to_owned()),
            ),
            "system" => (
                ScopeId::new_unchecked("system"),
                ScopeKind::System,
                Some("System".to_owned()),
            ),
            other => {
                return Err(KernelError::InvalidIdentifier(format!(
                    "unknown scope_kind {other}"
                )));
            }
        };
        let scope = OwnershipScope::new(scope_id, kind, name, None);
        match spec.principal.as_str() {
            "user" => Ok(AuthContext::new(
                Principal::User(UserPrincipal::new(
                    PrincipalId::new_unchecked("usr-1"),
                    "test-user",
                    Some("default".to_owned()),
                )),
                scope,
                roles,
                ISSUED_AT,
                EXPIRES_AT,
                "audit-matrix",
                "req-matrix",
                None,
            )),
            "service" => {
                let service = ServicePrincipal::new(
                    PrincipalId::new_unchecked("svc-1"),
                    "cinder",
                    "volumev3",
                );
                Ok(AuthContext::new(
                    Principal::Service(service.clone()),
                    scope,
                    roles,
                    ISSUED_AT,
                    EXPIRES_AT,
                    "audit-matrix",
                    "req-matrix",
                    Some(service),
                ))
            }
            other => Err(KernelError::InvalidIdentifier(format!(
                "unknown principal {other}"
            ))),
        }
    }

    fn build_matrix_target(
        resource_type: ResourceType,
        spec: &MatrixContextSpec,
    ) -> Result<ResourceTarget, KernelError> {
        let owner = match spec.owner.as_str() {
            "own" => match spec.scope_kind.as_str() {
                "project" => Some(OwnershipScope::project(
                    ScopeId::new_unchecked(OWN_SCOPE),
                    None,
                    None,
                )),
                "system" => Some(OwnershipScope::new(
                    ScopeId::new_unchecked("system"),
                    ScopeKind::System,
                    Some("System".to_owned()),
                    None,
                )),
                other => {
                    return Err(KernelError::InvalidIdentifier(format!(
                        "unknown scope_kind {other}"
                    )));
                }
            },
            "foreign" => Some(OwnershipScope::project(
                ScopeId::new_unchecked(FOREIGN_SCOPE),
                None,
                None,
            )),
            "missing" => None,
            other => {
                return Err(KernelError::InvalidIdentifier(format!(
                    "unknown owner {other}"
                )));
            }
        };
        Ok(ResourceTarget::collection(resource_type, owner))
    }

    fn encode_decision(decision: &AuthorizationDecision) -> String {
        match decision {
            AuthorizationDecision::Allow => "allow".to_owned(),
            AuthorizationDecision::Deny { reason } => {
                let reason = match reason {
                    DecisionReason::Allowed => "allowed",
                    DecisionReason::UnknownAction => "unknown_action",
                    DecisionReason::UnknownResourceType => "unknown_resource_type",
                    DecisionReason::ScopeMismatch => "scope_mismatch",
                    DecisionReason::MissingOwnership => "missing_ownership",
                    DecisionReason::UnsupportedPrincipal => "unsupported_principal",
                    DecisionReason::UnauthorizedRole => "unauthorized_role",
                    DecisionReason::ExpiredContext => "expired_context",
                };
                format!("deny:{reason}")
            }
        }
    }

    #[test]
    fn static_authorizer_matches_pre_refactor_decision_matrix()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture: MatrixFixture = serde_json::from_str(include_str!(
            "../tests/fixtures/authorization_decision_matrix.json"
        ))?;
        assert_eq!(fixture.schema_version, 1);
        let fixture_contexts: std::collections::BTreeSet<_> = fixture
            .context_order
            .iter()
            .map(|spec| {
                (
                    spec.principal.as_str(),
                    spec.scope_kind.as_str(),
                    spec.roles.as_str(),
                    spec.owner.as_str(),
                )
            })
            .collect();
        let expected_contexts: std::collections::BTreeSet<_> = ["user", "service"]
            .into_iter()
            .flat_map(|principal| {
                ["project", "system"]
                    .into_iter()
                    .flat_map(move |scope_kind| {
                        ["none", "reader", "member", "admin", "operator"]
                            .into_iter()
                            .flat_map(move |roles| {
                                ["own", "foreign", "missing"]
                                    .into_iter()
                                    .map(move |owner| (principal, scope_kind, roles, owner))
                            })
                    })
            })
            .collect();
        assert_eq!(fixture.context_order.len(), expected_contexts.len());
        assert_eq!(fixture_contexts, expected_contexts);
        let authorizer = StaticAuthorizer::standard();
        let mut capabilities = authorizer.capabilities();
        capabilities.sort_by_key(|policy| policy.action.as_str());
        assert_eq!(capabilities.len(), fixture.policies.len());
        for (policy, expected) in capabilities.iter().zip(&fixture.policies) {
            assert_eq!(policy.action.as_str(), expected.action);
            assert_eq!(
                policy.expected_resource_type.to_string(),
                expected.resource_type
            );
            assert_eq!(expected.decisions.len(), fixture.context_order.len());
            for (spec, expected_decision) in fixture.context_order.iter().zip(&expected.decisions) {
                let auth_context = build_matrix_context(spec)?;
                let resource_target =
                    build_matrix_target(policy.expected_resource_type.clone(), spec)?;
                let request = AuthorizationRequest {
                    auth_context: &auth_context,
                    action: policy.action.clone(),
                    resource_target,
                };
                let actual =
                    encode_decision(&authorizer.authorize_at(&request, fixture.now_unix_seconds));
                assert_eq!(
                    &actual, expected_decision,
                    "action={} principal={} scope_kind={} roles={} owner={}",
                    expected.action, spec.principal, spec.scope_kind, spec.roles, spec.owner
                );
            }
        }
        Ok(())
    }
}
