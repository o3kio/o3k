use std::{
    fmt,
    num::NonZeroU32,
    sync::{Arc, RwLock, RwLockReadGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, Mac};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header as JwtHeader, Validation, decode, decode_header,
    encode,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub mod oidc;

use o3k_kernel::{
    AuthContext, OwnershipScope, Principal, PrincipalId, ScopeId, ScopeKind, ServicePrincipal,
    UserPrincipal,
};
use o3k_store::{FederatedBindingRecord, IdentityRepository, OperatorAssignmentRecord, StoreError};

type HmacSha256 = Hmac<Sha256>;

/// A value that must never be logged or formatted with its contents.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

#[derive(Deserialize)]
pub struct TokenRequest {
    pub auth: Auth,
}

#[derive(Deserialize)]
pub struct Auth {
    pub identity: Identity,
    pub scope: Option<ScopeRequest>,
}

#[derive(Deserialize)]
pub struct Identity {
    pub methods: Vec<String>,
    pub password: Option<PasswordIdentity>,
    pub token: Option<TokenIdentity>,
}

#[derive(Deserialize)]
pub struct TokenIdentity {
    pub id: String,
}

#[derive(Deserialize)]
pub struct PasswordIdentity {
    pub user: UserReference,
}

#[derive(Deserialize)]
pub struct UserReference {
    pub id: Option<String>,
    pub name: Option<String>,
    pub domain: Option<DomainReference>,
    pub password: String,
}

#[derive(Deserialize)]
pub struct DomainReference {
    pub id: Option<String>,
    pub name: Option<String>,
}

/// Keystone `auth.scope` accepts two wire shapes: the `"unscoped"` keyword and
/// a structured object. Untagged parsing keeps an unknown string or object
/// shape a bounded rejection instead of silently degrading to unscoped.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum ScopeRequest {
    Keyword(ScopeKeyword),
    Structured(StructuredScope),
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScopeKeyword {
    Unscoped,
}

#[derive(Deserialize)]
pub struct StructuredScope {
    pub project: Option<ProjectReference>,
}

impl ScopeRequest {
    /// The requested project reference, or `None` when the request is
    /// unscoped (no `scope`, the `"unscoped"` keyword, or an object without a
    /// `project`).
    #[must_use]
    pub fn project(&self) -> Option<&ProjectReference> {
        match self {
            Self::Keyword(ScopeKeyword::Unscoped) => None,
            Self::Structured(scope) => scope.project.as_ref(),
        }
    }
}

#[derive(Deserialize)]
pub struct ProjectReference {
    pub id: Option<String>,
    pub name: Option<String>,
    pub domain: Option<DomainReference>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub token: TokenDetails,
}

/// The authorization projection of a token. An unscoped token carries no
/// project, roles, or catalog keys at all; modelling it as an untagged enum
/// makes fabricated empty authorization unrepresentable.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum TokenAuthorization {
    Unscoped {},
    Project {
        project: ProjectDetails,
        roles: Vec<RoleDetails>,
        catalog: Vec<ServiceDetails>,
    },
    System {
        system: SystemScopeDetails,
        roles: Vec<RoleDetails>,
        catalog: Vec<ServiceDetails>,
    },
}

/// Keystone projection of a system-scoped token.
#[derive(Debug, Serialize)]
pub struct SystemScopeDetails {
    pub all: bool,
}

#[derive(Debug, Serialize)]
pub struct TokenDetails {
    pub expires_at: String,
    pub issued_at: String,
    pub methods: Vec<String>,
    pub user: UserDetails,
    #[serde(flatten)]
    pub authorization: TokenAuthorization,
}

impl TokenDetails {
    #[must_use]
    pub fn project(&self) -> Option<&ProjectDetails> {
        match &self.authorization {
            TokenAuthorization::Unscoped {} | TokenAuthorization::System { .. } => None,
            TokenAuthorization::Project { project, .. } => Some(project),
        }
    }

    #[must_use]
    pub fn system(&self) -> Option<&SystemScopeDetails> {
        match &self.authorization {
            TokenAuthorization::System { system, .. } => Some(system),
            TokenAuthorization::Unscoped {} | TokenAuthorization::Project { .. } => None,
        }
    }

    #[must_use]
    pub fn roles(&self) -> &[RoleDetails] {
        match &self.authorization {
            TokenAuthorization::Unscoped {} => &[],
            TokenAuthorization::Project { roles, .. }
            | TokenAuthorization::System { roles, .. } => roles,
        }
    }

    #[must_use]
    pub fn catalog(&self) -> &[ServiceDetails] {
        match &self.authorization {
            TokenAuthorization::Unscoped {} => &[],
            TokenAuthorization::Project { catalog, .. }
            | TokenAuthorization::System { catalog, .. } => catalog,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ProjectDetails {
    pub id: String,
    pub name: String,
    pub domain: DomainDetails,
}

#[derive(Debug, Serialize)]
pub struct UserDetails {
    pub id: String,
    pub name: String,
    pub domain: DomainDetails,
    pub password_expires_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DomainDetails {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct RoleDetails {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct ServiceDetails {
    pub name: String,
    #[serde(rename = "type")]
    pub service_type: String,
    pub id: String,
    pub endpoints: Vec<EndpointDetails>,
}

#[derive(Debug, Serialize)]
pub struct EndpointDetails {
    pub url: String,
    pub interface: String,
    pub region: String,
    pub region_id: String,
}

/// Durable domain models for identity resources loaded from the store. IDs are
/// stable and independent from display names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotDomain {
    pub id: String,
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotProject {
    pub id: String,
    pub domain_id: String,
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotUser {
    pub id: String,
    pub domain_id: String,
    pub name: String,
    pub password_hash: PasswordHash,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRole {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotAssignment {
    pub user_id: String,
    pub project_id: String,
    pub role_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotFederatedBinding {
    pub trusted_issuer_id: String,
    pub issuer: String,
    pub subject: String,
    pub principal_id: String,
    pub principal_type: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotOperatorAssignment {
    pub user_id: String,
    pub profile: String,
    pub enabled: bool,
}

/// A governance-registered native administrative authentication credential.
/// The snapshot carries only the verifier and lifecycle flags; the
/// recoverable secret never exists in durable or in-memory snapshot state
/// beyond the one-time authenticated response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCredential {
    pub id: String,
    pub principal_id: String,
    pub kind: String,
    pub verifier: PasswordHash,
    pub enabled: bool,
}

/// Public-safe projection of an effective O3K assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscoverableScope {
    pub id: String,
    pub kind: ScopeKind,
    pub name: Option<String>,
    pub domain_id: Option<String>,
    pub can_request_token: bool,
}

/// Authorization result consumed by the federated token-exchange slice.
/// It contains no external or native credential material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedScopeAuthorization {
    pub principal_id: String,
    pub scope: OwnershipScope,
    pub roles: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedSystemAuthorization {
    pub principal_id: String,
    pub profile: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotService {
    pub id: String,
    pub name: String,
    pub service_type: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotEndpoint {
    pub id: String,
    pub service_id: String,
    pub url: String,
    pub interface: String,
    pub region: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRegion {
    pub id: String,
    pub enabled: bool,
}

/// Immutable identity universe loaded from the durable store. `TokenService`
/// authenticates and validates against this snapshot and replaces it from the
/// durable records via [`TokenService::reload`]; identity state also survives a
/// control-plane restart.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentitySnapshot {
    pub domains: Vec<SnapshotDomain>,
    pub projects: Vec<SnapshotProject>,
    pub users: Vec<SnapshotUser>,
    pub roles: Vec<SnapshotRole>,
    pub assignments: Vec<SnapshotAssignment>,
    pub federated_bindings: Vec<SnapshotFederatedBinding>,
    pub operator_assignments: Vec<SnapshotOperatorAssignment>,
    pub credentials: Vec<SnapshotCredential>,
    pub services: Vec<SnapshotService>,
    pub endpoints: Vec<SnapshotEndpoint>,
    pub regions: Vec<SnapshotRegion>,
}

impl IdentitySnapshot {
    fn user_by_id(&self, id: &str) -> Option<&SnapshotUser> {
        self.users.iter().find(|user| user.id == id)
    }

    fn user_by_name(&self, domain_id: &str, name: &str) -> Option<&SnapshotUser> {
        self.users
            .iter()
            .find(|user| user.domain_id == domain_id && user.name == name)
    }

    fn project_by_id(&self, id: &str) -> Option<&SnapshotProject> {
        self.projects.iter().find(|project| project.id == id)
    }

    fn project_by_name(&self, domain_id: &str, name: &str) -> Option<&SnapshotProject> {
        self.projects
            .iter()
            .find(|project| project.domain_id == domain_id && project.name == name)
    }

    fn domain_by_id(&self, id: &str) -> Option<&SnapshotDomain> {
        self.domains.iter().find(|domain| domain.id == id)
    }

    fn domain_by_name(&self, name: &str) -> Option<&SnapshotDomain> {
        self.domains.iter().find(|domain| domain.name == name)
    }

    fn role_names_for(&self, user_id: &str, project_id: &str) -> Vec<(String, String)> {
        let mut roles: Vec<(String, String)> = self
            .assignments
            .iter()
            .filter(|assignment| {
                assignment.user_id == user_id && assignment.project_id == project_id
            })
            .filter_map(|assignment| {
                self.roles
                    .iter()
                    .find(|role| role.id == assignment.role_id)
                    .map(|role| (role.id.clone(), role.name.clone()))
            })
            .collect();
        roles.sort();
        roles.dedup();
        roles
    }

    /// Projects this user may scope a token into: enabled projects in an
    /// enabled domain where the durable role assignments grant at least one
    /// role. Derived from the snapshot only, never from a compiled-in list.
    #[must_use]
    pub fn authorized_projects_for(&self, user_id: &str) -> Vec<SnapshotProject> {
        let mut projects: Vec<SnapshotProject> = self
            .projects
            .iter()
            .filter(|project| {
                project.enabled
                    && self
                        .domain_by_id(&project.domain_id)
                        .is_some_and(|domain| domain.enabled)
                    && !self.role_names_for(user_id, &project.id).is_empty()
            })
            .cloned()
            .collect();
        projects.sort_by(|left, right| left.id.cmp(&right.id));
        projects
    }

    fn federated_binding_for(
        &self,
        identity: &oidc::ValidatedExternalIdentity,
    ) -> Option<&SnapshotFederatedBinding> {
        self.federated_bindings.iter().find(|binding| {
            binding.enabled
                && binding.principal_type == "user"
                && binding.trusted_issuer_id == identity.trusted_issuer_id
                && binding.issuer == identity.issuer
                && binding.subject == identity.subject
        })
    }

    fn operator_assignment_for(
        &self,
        user_id: &str,
        profile: &str,
    ) -> Option<&SnapshotOperatorAssignment> {
        self.operator_assignments.iter().find(|assignment| {
            assignment.enabled && assignment.user_id == user_id && assignment.profile == profile
        })
    }

    /// Enabled governance-registered credential verifiers for a principal.
    /// Password authentication accepts any of these in addition to the
    /// canonical user-row verifier, so disabling or rotating a credential is
    /// effective after the next snapshot reload without touching the user row.
    fn enabled_credentials_for(&self, principal_id: &str) -> Vec<&SnapshotCredential> {
        self.credentials
            .iter()
            .filter(|credential| {
                credential.enabled
                    && credential.kind == "password"
                    && credential.principal_id == principal_id
            })
            .collect()
    }
}

/// PBKDF2-HMAC-SHA256 password hash stored as a self-describing string:
/// `pbkdf2-sha256$<iterations>$<salt_b64>$<dk_b64>`.
///
/// Verifiers are derived and compared with `ring`'s PBKDF2 implementation. The
/// legacy self-describing format is preserved so existing hashes remain
/// verifiable; successful logins through a durable auth boundary transparently
/// upgrade weak legacy verifiers to the current parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordHash {
    encoded: Secret,
}

impl PasswordHash {
    /// Production PBKDF2-HMAC-SHA256 iteration count (OWASP 2023+ minimum for
    /// PBKDF2-HMAC-SHA256), recorded in every encoded verifier.
    pub const ITERATIONS: u32 = 600_000;
    const SALT_LEN: usize = 16;
    const DK_LEN: usize = 32;
    /// Non-authenticating sentinel stored on governance-created user rows.
    /// It is deliberately outside the PBKDF2 encoding namespace and is never
    /// accepted by [`PasswordHash::parsed`] or [`PasswordHash::verify`].
    const PLACEHOLDER_SENTINEL: &str = "!o3k-non-authenticating-placeholder-v1";

    pub fn derive(password: &str) -> Result<Self, AuthError> {
        Self::derive_with_iterations(password, Self::ITERATIONS)
    }

    /// Derives a hash with an explicit iteration count. Tests and constrained
    /// environments may use lower counts; the encoded hash records the count
    /// actually used.
    pub fn derive_with_iterations_for_testing(
        password: &str,
        iterations: u32,
    ) -> Result<Self, AuthError> {
        Self::derive_with_iterations(password, iterations)
    }

    fn derive_with_iterations(password: &str, iterations: u32) -> Result<Self, AuthError> {
        if iterations < 1 {
            return Err(AuthError::InvalidRequest);
        }
        let mut salt = vec![0u8; Self::SALT_LEN];
        SystemRandom::new()
            .fill(&mut salt)
            .map_err(|_| AuthError::InvalidRequest)?;
        Ok(Self {
            encoded: Secret::new(Self::encode(password.as_bytes(), &salt, iterations)?),
        })
    }

    fn encode(password: &[u8], salt: &[u8], iterations: u32) -> Result<String, AuthError> {
        let derived = pbkdf2_sha256(password, salt, iterations, Self::DK_LEN)?;
        Ok(format!(
            "pbkdf2-sha256${iterations}${}${}",
            BASE64.encode(salt),
            BASE64.encode(derived)
        ))
    }

    pub fn encoded(&self) -> &str {
        self.encoded.expose()
    }

    fn parsed(&self) -> Option<(u32, Vec<u8>, Vec<u8>)> {
        if self.is_placeholder() {
            return None;
        }
        let parts: Vec<&str> = self.encoded.expose().split('$').collect();
        if parts.len() != 4 || parts[0] != "pbkdf2-sha256" {
            return None;
        }
        let iterations = parts[1].parse::<u32>().ok()?;
        if iterations < 1 {
            return None;
        }
        let salt = BASE64.decode(parts[2]).ok()?;
        let expected = BASE64.decode(parts[3]).ok()?;
        if salt.is_empty() || expected.is_empty() {
            return None;
        }
        Some((iterations, salt, expected))
    }

    /// Whether this verifier is the explicit non-authenticating placeholder
    /// sentinel. Callers can use this to avoid scheduling pointless PBKDF2 work;
    /// it never authorizes a password authentication.
    #[must_use]
    pub fn is_placeholder(&self) -> bool {
        self.encoded.expose() == Self::PLACEHOLDER_SENTINEL
    }

    /// Whether this verifier has a well-formed PBKDF2 encoding that could
    /// actually match a password. Placeholder and malformed values fail closed.
    fn is_verifiable(&self) -> bool {
        !self.is_placeholder() && self.parsed().is_some()
    }

    /// Whether this is a random placeholder verifier written by the
    /// pre-sentinel governance principal path. That path encoded three UUID v4
    /// byte arrays (one salt, two concatenated into the digest) at production
    /// iteration count. Real PBKDF2 verifiers are indistinguishable from a
    /// random 32-byte digest without the password, so callers only use this
    /// structural match to avoid a pointless extra verification when the
    /// principal has governance-registered credentials; it never authorizes
    /// authentication and never substitutes for credential verification.
    /// A genuine production verifier that coincidentally matches this shape
    /// while the principal has governance credentials is suppressed and its
    /// password login fails closed rather than bypassing credential checks.
    fn is_legacy_governance_placeholder(&self) -> bool {
        let Some((iterations, salt, expected)) = self.parsed() else {
            return false;
        };
        if iterations != Self::ITERATIONS
            || salt.len() != Self::SALT_LEN
            || expected.len() != Self::DK_LEN
        {
            return false;
        }
        Self::uuid_v4_like(&salt)
            && Self::uuid_v4_like(&expected[..16])
            && Self::uuid_v4_like(&expected[16..])
    }

    fn uuid_v4_like(bytes: &[u8]) -> bool {
        bytes.len() == 16 && bytes[6] >> 4 == 4 && bytes[8] & 0xc0 == 0x80
    }

    pub fn verify(&self, password: &str) -> bool {
        if self.is_placeholder() {
            return false;
        }
        let Some((iterations, salt, expected)) = self.parsed() else {
            return false;
        };
        let Some(iterations) = NonZeroU32::new(iterations) else {
            return false;
        };
        ring::pbkdf2::verify(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            iterations,
            &salt,
            password.as_bytes(),
            &expected,
        )
        .is_ok()
    }

    /// Whether a successfully verified verifier should be re-derived with the
    /// current production parameters. Never weakens an explicitly stronger
    /// configured verifier.
    fn needs_upgrade(&self) -> bool {
        self.parsed().is_some_and(|(iterations, salt, expected)| {
            iterations < Self::ITERATIONS
                || (iterations == Self::ITERATIONS
                    && (salt.len() < Self::SALT_LEN || expected.len() != Self::DK_LEN))
        })
    }
}

impl fmt::Display for PasswordHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

/// PKCS#5 PBKDF2 with HMAC-SHA256 PRF (RFC 8018), delegated to `ring`.
fn pbkdf2_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Result<Vec<u8>, AuthError> {
    if dk_len == 0 {
        return Err(AuthError::InvalidRequest);
    }
    let iterations = NonZeroU32::new(iterations).ok_or(AuthError::InvalidRequest)?;
    let mut out = vec![0u8; dk_len];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        password,
        &mut out,
    );
    Ok(out)
}

/// Generates a new high-entropy credential secret for the bounded native
/// administrative workflow (SPEC-0052 check 12). The value is produced from
/// 32 operating-system CSPRNG bytes encoded as 43-character base64url, is
/// returned to the operator exactly once over the authenticated response, and
/// is never persisted: only its PBKDF2 verifier is durable.
pub fn generate_credential_secret() -> Result<Secret, AuthError> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| AuthError::InvalidRequest)?;
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    bytes.fill(0);
    Ok(Secret::new(encoded))
}

/// Builds the non-authenticating placeholder verifier stored on user rows
/// created by the governance workflow. It is a distinct sentinel outside the
/// PBKDF2 encoding namespace, so parsing and verification fail closed without
/// running PBKDF2. Authentication for such principals runs exclusively through
/// their governance-registered credential.
#[must_use]
pub fn placeholder_password_hash() -> String {
    PasswordHash::PLACEHOLDER_SENTINEL.to_owned()
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("invalid authentication request")]
    InvalidRequest,
    #[error("authentication failed")]
    Unauthorized,
    #[error("token is invalid")]
    InvalidToken,
    #[error("token has expired")]
    ExpiredToken,
    #[error("token signing key must be at least 32 bytes")]
    WeakSigningKey,
    #[error("identity state is not available")]
    IdentityUnavailable,
}

/// Configuration for the deterministic TestLab bootstrap identity universe.
#[derive(Debug, Clone)]
pub struct BootstrapConfig {
    /// Public base URL advertised in the durable service catalog.
    pub catalog_endpoint: String,
    /// Bootstrap administrator password.
    pub bootstrap_password: Secret,
    /// Cinder service-user password. When absent, the Cinder service user is
    /// not created.
    pub cinder_password: Option<Secret>,
    /// External Cinder API base URL. When present, a durable `volumev3`
    /// service and endpoint are registered.
    pub cinder_endpoint: Option<String>,
    /// PBKDF2 iteration count. Zero selects the production default.
    pub pbkdf2_iterations: u32,
    /// Optional additional isolated project/user pairs seeded alongside the
    /// bootstrap universe. Intentionally empty by default: the hosted-service
    /// protected runner sets this to prove cross-tenant isolation with a
    /// second fully independent project. Not an identity administration API.
    pub extra_projects: Vec<ExtraProjectSeed>,
}

/// A fully independent project with exactly one user and role assignments
/// inside that project. The seed is idempotent like the rest of the bootstrap
/// universe, and passwords are never logged.
#[derive(Debug, Clone)]
pub struct ExtraProjectSeed {
    /// Durable project UUID (also used as the URL path project).
    pub project_id: String,
    /// Human project name.
    pub project_name: String,
    /// Durable user UUID.
    pub user_id: String,
    /// Human user name.
    pub user_name: String,
    /// User password.
    pub password: Secret,
}

/// Seeds the durable identity universe required by the hosted-service profile.
/// Idempotent: existing records are updated from configuration, assignments and
/// roles are inserted when missing. Passwords and secrets are never logged.
pub async fn seed_identity_defaults(
    store: &dyn IdentityRepository,
    config: &BootstrapConfig,
) -> Result<(), StoreError> {
    seed_identity_defaults_in_region(store, config, "RegionOne").await
}

/// Seeds the durable identity universe with an explicit canonical catalog
/// region.
///
/// The catalog region is the OpenStack compatibility projection of canonical
/// O3K topology (see the composition root and ADR-0181/ADR-0184). Callers that
/// have canonical topology configured pass the projected region; callers
/// without topology keep the historical `RegionOne` default via
/// [`seed_identity_defaults`].
///
/// PBKDF2 work runs on Tokio's blocking pool. When an existing seeded row's
/// verifier already matches the configured password at the requested (or a
/// stronger) iteration count, the existing verifier is reused instead of
/// re-deriving a fresh salt on every restart.
pub async fn seed_identity_defaults_in_region(
    store: &dyn IdentityRepository,
    config: &BootstrapConfig,
    catalog_region: &str,
) -> Result<(), StoreError> {
    let now = now_rfc3339();
    let default_domain = "default".to_owned();
    let existing_users = store.list_keystone_users().await?;
    let find_existing_user = |id: &str, name: &str| {
        existing_users
            .iter()
            .find(|user| user.id == id || (user.name == name && user.domain_id == default_domain))
    };

    store
        .insert_keystone_domain(&o3k_store::KeystoneDomainRecord {
            id: default_domain.clone(),
            name: "Default".to_owned(),
            description: Some("Default domain".to_owned()),
            enabled: true,
            created_at: now.clone(),
        })
        .await?;

    store
        .insert_keystone_project(&o3k_store::KeystoneProjectRecord {
            id: "eba29e2d-53de-461d-ae91-ede7402713cb".to_owned(),
            domain_id: default_domain.clone(),
            name: "admin".to_owned(),
            description: Some("TestLab bootstrap project".to_owned()),
            enabled: true,
            created_at: now.clone(),
        })
        .await?;
    store
        .insert_keystone_project(&o3k_store::KeystoneProjectRecord {
            id: "service-project".to_owned(),
            domain_id: default_domain.clone(),
            name: "service".to_owned(),
            description: Some("Service project for hosted services".to_owned()),
            enabled: true,
            created_at: now.clone(),
        })
        .await?;

    let iterations = if config.pbkdf2_iterations == 0 {
        PasswordHash::ITERATIONS
    } else {
        config.pbkdf2_iterations
    };
    let admin_hash = seeded_password_hash(
        find_existing_user("bootstrap-user", "admin"),
        config.bootstrap_password.expose(),
        iterations,
    )
    .await
    .map_err(store_auth_error)?;
    store
        .insert_keystone_user(&o3k_store::KeystoneUserRecord {
            id: "bootstrap-user".to_owned(),
            domain_id: default_domain.clone(),
            name: "admin".to_owned(),
            password_hash: admin_hash.encoded().to_owned(),
            email: None,
            enabled: true,
            created_at: now.clone(),
        })
        .await?;

    if let Some(cinder_password) = &config.cinder_password {
        let cinder_hash = seeded_password_hash(
            find_existing_user("cinder", "cinder"),
            cinder_password.expose(),
            iterations,
        )
        .await
        .map_err(store_auth_error)?;
        store
            .insert_keystone_user(&o3k_store::KeystoneUserRecord {
                id: "cinder".to_owned(),
                domain_id: default_domain.clone(),
                name: "cinder".to_owned(),
                password_hash: cinder_hash.encoded().to_owned(),
                email: None,
                enabled: true,
                created_at: now.clone(),
            })
            .await?;
    }

    for seed in &config.extra_projects {
        store
            .insert_keystone_project(&o3k_store::KeystoneProjectRecord {
                id: seed.project_id.clone(),
                domain_id: default_domain.clone(),
                name: seed.project_name.clone(),
                description: Some("Isolated hosted-service test project".to_owned()),
                enabled: true,
                created_at: now.clone(),
            })
            .await?;
        let user_hash = seeded_password_hash(
            find_existing_user(&seed.user_id, &seed.user_name),
            seed.password.expose(),
            iterations,
        )
        .await
        .map_err(store_auth_error)?;
        store
            .insert_keystone_user(&o3k_store::KeystoneUserRecord {
                id: seed.user_id.clone(),
                domain_id: default_domain.clone(),
                name: seed.user_name.clone(),
                password_hash: user_hash.encoded().to_owned(),
                email: None,
                enabled: true,
                created_at: now.clone(),
            })
            .await?;
    }

    for (id, name) in [
        ("admin", "admin"),
        ("member", "member"),
        ("reader", "reader"),
        ("service", "service"),
    ] {
        store
            .insert_keystone_role(&o3k_store::KeystoneRoleRecord {
                id: id.to_owned(),
                name: name.to_owned(),
                description: Some(format!("{name} role")),
                created_at: now.clone(),
            })
            .await?;
    }

    let mut assignments = vec![
        (
            "bootstrap-user",
            "eba29e2d-53de-461d-ae91-ede7402713cb",
            "admin",
        ),
        (
            "bootstrap-user",
            "eba29e2d-53de-461d-ae91-ede7402713cb",
            "member",
        ),
    ];
    if config.cinder_password.is_some() {
        assignments.extend([
            ("cinder", "service-project", "service"),
            ("cinder", "service-project", "admin"),
            ("cinder", "eba29e2d-53de-461d-ae91-ede7402713cb", "admin"),
            ("cinder", "eba29e2d-53de-461d-ae91-ede7402713cb", "service"),
        ]);
    }
    for seed in &config.extra_projects {
        assignments.extend([
            (seed.user_id.as_str(), seed.project_id.as_str(), "admin"),
            (seed.user_id.as_str(), seed.project_id.as_str(), "member"),
        ]);
        // The hosted-service profile's Cinder client acts in the caller's
        // project with the service identity's token, so the service user
        // must be assigned there exactly as it is in the bootstrap project.
        // Without this, Cinder rejects the service-scoped call for the
        // isolated tenant (Malformed request url) and the tenant cannot use
        // the hosted profile at all.
        if config.cinder_password.is_some() {
            assignments.extend([
                ("cinder", seed.project_id.as_str(), "admin"),
                ("cinder", seed.project_id.as_str(), "service"),
            ]);
        }
    }
    for (index, (user_id, project_id, role_id)) in assignments.into_iter().enumerate() {
        store
            .insert_keystone_role_assignment(&o3k_store::KeystoneRoleAssignmentRecord {
                id: format!("assignment-{index}"),
                user_id: user_id.to_owned(),
                project_id: project_id.to_owned(),
                role_id: role_id.to_owned(),
                created_at: now.clone(),
            })
            .await?;
    }

    store
        .insert_keystone_region(&o3k_store::KeystoneRegionRecord {
            id: catalog_region.to_owned(),
            description: Some("Default region".to_owned()),
            parent_region_id: None,
            enabled: true,
            created_at: now.clone(),
        })
        .await?;

    let base = config.catalog_endpoint.trim_end_matches('/').to_owned();
    let cinder_url = config
        .cinder_endpoint
        .as_deref()
        .map(|endpoint| endpoint.trim_end_matches('/').to_owned());

    let mut services: Vec<(&str, &str, &str, String)> = vec![
        ("identity", "identity", "identity", format!("{base}/v3")),
        // The standard Gophercloud image client appends `/v2/` to the
        // catalog service root when constructing its ResourceBase.
        ("image", "image", "image", format!("{base}/")),
        // The pinned Gophercloud NewNetworkV2 client appends `/v2.0/` to
        // this catalog service root when constructing ResourceBase.
        ("network", "network", "network", format!("{base}/")),
        (
            "compute",
            "compute",
            "compute",
            format!("{base}/v2.1/{{project_id}}"),
        ),
        (
            "placement",
            "placement",
            "placement",
            format!("{base}/placement"),
        ),
    ];
    if let Some(cinder_url) = &cinder_url {
        services.push((
            "cinder",
            "cinder",
            "volumev3",
            format!("{cinder_url}/v3/{{project_id}}"),
        ));
    }

    for (id, name, service_type, url) in services {
        store
            .insert_keystone_service(&o3k_store::KeystoneServiceRecord {
                id: id.to_owned(),
                name: name.to_owned(),
                r#type: service_type.to_owned(),
                description: Some(format!("{name} service")),
                enabled: true,
                created_at: now.clone(),
            })
            .await?;
        // Keystone advertises each endpoint under the public, internal, and
        // admin interfaces pointing at the same URL for a single-node control
        // plane. Cinder's keystonemiddleware (keystoneauth1) negotiates the
        // catalog by interface and raises EndpointNotFound when the requested
        // interface (default internal) is absent, so all three are required.
        for interface in ["public", "internal", "admin"] {
            store
                .insert_keystone_endpoint(&o3k_store::KeystoneEndpointRecord {
                    id: format!("endpoint-{id}-{interface}"),
                    service_id: id.to_owned(),
                    interface: interface.to_owned(),
                    url: url.clone(),
                    region: catalog_region.to_owned(),
                    enabled: true,
                    created_at: now.clone(),
                })
                .await?;
        }
    }

    Ok(())
}

fn store_auth_error(_: AuthError) -> StoreError {
    StoreError::Corrupt("password hashing failed".to_owned())
}

async fn run_pbkdf2_task_once<F, R>(task: F) -> Result<R, AuthError>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|_| AuthError::IdentityUnavailable)
}

async fn seeded_password_hash(
    existing: Option<&o3k_store::KeystoneUserRecord>,
    password: &str,
    iterations: u32,
) -> Result<PasswordHash, AuthError> {
    if let Some(existing) = existing {
        let current = PasswordHash::from_encoded(existing.password_hash.clone());
        let full_parameters =
            current
                .parsed()
                .is_some_and(|(existing_iterations, salt, expected)| {
                    existing_iterations >= iterations
                        && salt.len() == PasswordHash::SALT_LEN
                        && expected.len() == PasswordHash::DK_LEN
                });
        let production_parameters_current =
            iterations < PasswordHash::ITERATIONS || !current.needs_upgrade();
        if full_parameters && production_parameters_current {
            let password = password.to_owned();
            let verifier = current.clone();
            let matches = run_pbkdf2_task_once(move || verifier.verify(&password)).await?;
            if matches {
                return Ok(current);
            }
        }
    }
    let password = password.to_owned();
    run_pbkdf2_task_once(move || PasswordHash::derive_with_iterations(&password, iterations))
        .await?
}

fn now_rfc3339() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    format_time(seconds).unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

enum PasswordUpgradeSource {
    UserRow,
    Credential(String),
}

struct PendingPasswordUpgrade {
    user_id: String,
    source: PasswordUpgradeSource,
    current_verifier: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PasswordUpgradeOutcome {
    Upgraded,
    Stale,
    Failed,
}

struct PasswordVerificationCandidates {
    user_hash: Option<PasswordHash>,
    credentials: Vec<(String, PasswordHash)>,
}

/// Maximum concurrent PBKDF2 verifications/derivations admitted per
/// `TokenService`. Bounds CPU-heavy blocking work without blocking Tokio
/// workers or serializing unrelated requests.
const PBKDF2_CONCURRENCY: usize = 4;

#[derive(Clone)]
pub struct TokenService {
    snapshot: Arc<RwLock<IdentitySnapshot>>,
    signing_key: Secret,
    /// Previously active signing keys accepted for verification only. New
    /// tokens are always signed with `signing_key`.
    verification_keys: Vec<Secret>,
    store: Option<Arc<dyn IdentityRepository>>,
    token_ttl: Duration,
    catalog_endpoint: String,
    registry: Option<o3k_kernel::KernelRegistry>,
    canonical_registry: Option<std::sync::Arc<std::sync::RwLock<o3k_kernel::ManifestRegistry>>>,
    /// Serializes snapshot reloads so a reload triggered by an earlier durable
    /// commit can never overwrite one triggered by a later commit.
    reload_lock: Arc<tokio::sync::Mutex<()>>,
    /// Serializes password-verifier upgrades so a stale login cannot repeatedly
    /// derive a replacement verifier after another login already upgraded it.
    /// This is deliberately distinct from `reload_lock`, which is never held
    /// across PBKDF2 work.
    password_upgrade_lock: Arc<tokio::sync::Mutex<()>>,
    /// Bounds CPU-heavy PBKDF2 work admitted for this identity service.
    pbkdf2_slots: Arc<tokio::sync::Semaphore>,
}

impl TokenService {
    /// Loads the durable identity snapshot from the store. The snapshot is
    /// authoritative for authentication, roles, and the catalog until it is
    /// replaced by [`TokenService::reload`].
    pub async fn load(
        store: Arc<dyn IdentityRepository>,
        signing_key: Secret,
        token_ttl: Duration,
    ) -> Result<Self, AuthError> {
        Self::load_with_verification_keys(store, signing_key, Vec::new(), token_ttl).await
    }

    /// Loads the durable snapshot with an active signing key plus previously
    /// active keys retained for verification. Tokens signed by the active key
    /// carry its `kid`; unexpired tokens carrying a configured verification
    /// key's `kid` remain accepted so keys can be rotated without invalidating
    /// in-flight credentials.
    pub async fn load_with_verification_keys(
        store: Arc<dyn IdentityRepository>,
        signing_key: Secret,
        verification_keys: Vec<Secret>,
        token_ttl: Duration,
    ) -> Result<Self, AuthError> {
        let snapshot = load_snapshot(store.as_ref()).await?;
        Self::build(
            snapshot,
            signing_key,
            verification_keys,
            token_ttl,
            Some(store),
        )
    }

    /// Builds a token service from an explicit identity snapshot. Used by
    /// tests and by the store-backed constructor.
    pub fn from_snapshot(
        snapshot: IdentitySnapshot,
        signing_key: Secret,
        token_ttl: Duration,
    ) -> Result<Self, AuthError> {
        Self::from_snapshot_with_verification_keys(snapshot, signing_key, Vec::new(), token_ttl)
    }

    /// Builds a token service from an explicit snapshot with additional
    /// verification-only keys for rotation.
    pub fn from_snapshot_with_verification_keys(
        snapshot: IdentitySnapshot,
        signing_key: Secret,
        verification_keys: Vec<Secret>,
        token_ttl: Duration,
    ) -> Result<Self, AuthError> {
        Self::build(snapshot, signing_key, verification_keys, token_ttl, None)
    }

    fn build(
        snapshot: IdentitySnapshot,
        signing_key: Secret,
        verification_keys: Vec<Secret>,
        token_ttl: Duration,
        store: Option<Arc<dyn IdentityRepository>>,
    ) -> Result<Self, AuthError> {
        if signing_key.expose().len() < 32 {
            return Err(AuthError::WeakSigningKey);
        }
        let active_key_id = signing_key_id(&signing_key);
        let mut accepted_keys: Vec<Secret> = Vec::new();
        for key in verification_keys {
            if key.expose().len() < 32 {
                return Err(AuthError::WeakSigningKey);
            }
            let key_id = signing_key_id(&key);
            if key_id == active_key_id
                || accepted_keys
                    .iter()
                    .any(|existing| signing_key_id(existing) == key_id)
            {
                continue;
            }
            accepted_keys.push(key);
        }
        if token_ttl.is_zero() {
            return Err(AuthError::InvalidRequest);
        }
        if snapshot.domains.is_empty() {
            return Err(AuthError::IdentityUnavailable);
        }
        let catalog_endpoint = snapshot
            .endpoints
            .iter()
            .find_map(|ep| {
                let is_identity = snapshot
                    .services
                    .iter()
                    .any(|s| s.id == ep.service_id && s.service_type == "identity");
                if is_identity || ep.service_id == "identity" {
                    if let Some(pos) = ep.url.find("/v3") {
                        Some(ep.url[..pos].to_owned())
                    } else if let Some(pos) = ep.url.find("/v2") {
                        Some(ep.url[..pos].to_owned())
                    } else {
                        Some(ep.url.trim_end_matches('/').to_owned())
                    }
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
        Ok(Self {
            snapshot: Arc::new(RwLock::new(snapshot)),
            signing_key,
            verification_keys: accepted_keys,
            store,
            token_ttl,
            catalog_endpoint,
            registry: None,
            canonical_registry: None,
            reload_lock: Arc::new(tokio::sync::Mutex::new(())),
            password_upgrade_lock: Arc::new(tokio::sync::Mutex::new(())),
            pbkdf2_slots: Arc::new(tokio::sync::Semaphore::new(PBKDF2_CONCURRENCY)),
        })
    }

    async fn run_pbkdf2_blocking<F, R>(&self, task: F) -> Result<R, AuthError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let permit = self
            .pbkdf2_slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            task()
        })
        .await
        .map_err(|_| AuthError::IdentityUnavailable)
    }

    /// Set the public base URL advertised in discovery responses.
    #[must_use]
    pub fn with_catalog_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.catalog_endpoint = endpoint.into().trim_end_matches('/').to_owned();
        self
    }

    /// Set the canonical Cloud Kernel registry used to project the service catalog.
    #[must_use]
    pub fn with_registry(mut self, registry: o3k_kernel::KernelRegistry) -> Self {
        self.registry = Some(registry);
        self
    }

    /// Uses the canonical runtime service authority for compatibility
    /// projection.  The handle is shared with native discovery and diagnostics
    /// so lifecycle changes are reflected consistently in all views.
    #[must_use]
    pub fn with_manifest_registry(
        mut self,
        registry: std::sync::Arc<std::sync::RwLock<o3k_kernel::ManifestRegistry>>,
    ) -> Self {
        self.canonical_registry = Some(registry);
        self
    }

    #[must_use]
    pub fn catalog_endpoint(&self) -> &str {
        &self.catalog_endpoint
    }

    pub fn snapshot(&self) -> RwLockReadGuard<'_, IdentitySnapshot> {
        self.snapshot_guard()
    }

    fn snapshot_guard(&self) -> RwLockReadGuard<'_, IdentitySnapshot> {
        self.snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Reloads the canonical identity snapshot from durable storage. This makes
    /// governance mutations (role assignments, operator assignments) visible to
    /// subsequent token issuance without a process restart. Already-issued
    /// tokens keep their original lifetime; their effective authorization is
    /// re-derived from the fresh snapshot on the next verification/refresh.
    ///
    /// The load+swap is serialized so a reload triggered by an earlier durable
    /// commit can never overwrite one triggered by a later commit: the last
    /// writer always loaded the most recent durable state.
    pub async fn reload(&self, store: Arc<dyn IdentityRepository>) -> Result<(), AuthError> {
        let _reload_guard = self.reload_lock.lock().await;
        let snapshot = load_snapshot(store.as_ref()).await?;
        if snapshot.domains.is_empty() {
            return Err(AuthError::IdentityUnavailable);
        }
        *self
            .snapshot
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = snapshot;
        Ok(())
    }

    /// Reloads from the store this service was constructed with. A snapshot-
    /// only service has no durable authority to refresh and is a no-op.
    pub async fn reload_from_store(&self) -> Result<(), AuthError> {
        let Some(store) = self.store.clone() else {
            return Ok(());
        };
        self.reload(store).await
    }

    /// The configured token lifetime before any profile-specific cap.
    #[must_use]
    pub fn configured_token_ttl(&self) -> Duration {
        self.token_ttl
    }

    fn user_is_service(snapshot: &IdentitySnapshot, user_id: &str) -> bool {
        snapshot.assignments.iter().any(|assignment| {
            assignment.user_id == user_id
                && snapshot
                    .roles
                    .iter()
                    .find(|role| role.id == assignment.role_id)
                    .is_some_and(|role| role.name == "service")
        })
    }

    /// Returns only enabled project scopes currently assigned to the
    /// canonical principal bound to `identity`. Domain and system scopes are
    /// intentionally absent until their authorization semantics are proven.
    pub fn discover_federated_scopes(
        &self,
        identity: &oidc::ValidatedExternalIdentity,
    ) -> Result<Vec<DiscoverableScope>, AuthError> {
        let snapshot = self.snapshot_guard();
        let binding = snapshot
            .federated_binding_for(identity)
            .ok_or(AuthError::Unauthorized)?;
        let user = snapshot
            .user_by_id(&binding.principal_id)
            .filter(|user| user.enabled)
            .ok_or(AuthError::Unauthorized)?;

        let mut scopes: Vec<DiscoverableScope> = snapshot
            .projects
            .iter()
            .filter(|project| {
                project.enabled
                    && snapshot
                        .domain_by_id(&project.domain_id)
                        .is_some_and(|domain| domain.enabled)
                    && !snapshot.role_names_for(&user.id, &project.id).is_empty()
            })
            .map(|project| DiscoverableScope {
                id: project.id.clone(),
                kind: ScopeKind::Project,
                name: Some(project.name.clone()),
                domain_id: Some(project.domain_id.clone()),
                can_request_token: true,
            })
            .collect();
        scopes.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(scopes)
    }

    /// Projects the durable role assignments of `user_id` into the public
    /// projects the user is authorized to scope a token into. Used by
    /// `GET /v3/auth/projects`; never derived from a compiled-in list.
    #[must_use]
    pub fn authorized_projects(&self, user_id: &str) -> Vec<SnapshotProject> {
        self.snapshot_guard().authorized_projects_for(user_id)
    }

    /// Re-evaluates a requested project scope against the current snapshot.
    /// The previous token/AuthContext is never used as authorization input.
    pub fn authorize_federated_scope(
        &self,
        identity: &oidc::ValidatedExternalIdentity,
        requested_scope_id: &str,
    ) -> Result<FederatedScopeAuthorization, AuthError> {
        let snapshot = self.snapshot_guard();
        let binding = snapshot
            .federated_binding_for(identity)
            .ok_or(AuthError::Unauthorized)?;
        let user = snapshot
            .user_by_id(&binding.principal_id)
            .filter(|user| user.enabled)
            .ok_or(AuthError::Unauthorized)?;
        let project = snapshot
            .project_by_id(requested_scope_id)
            .filter(|project| project.enabled)
            .ok_or(AuthError::Unauthorized)?;
        let domain = snapshot
            .domain_by_id(&project.domain_id)
            .filter(|domain| domain.enabled)
            .ok_or(AuthError::Unauthorized)?;
        let roles = snapshot.role_names_for(&user.id, &project.id);
        if roles.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        let scope_id = ScopeId::new(&project.id).map_err(|_| AuthError::Unauthorized)?;
        Ok(FederatedScopeAuthorization {
            principal_id: user.id.clone(),
            scope: OwnershipScope::project(
                scope_id,
                Some(project.name.clone()),
                Some(domain.id.clone()),
            ),
            roles,
        })
    }

    pub fn issue(
        &self,
        request: &TokenRequest,
        now: SystemTime,
    ) -> Result<(String, TokenResponse), AuthError> {
        self.issue_inner(request, now)
            .map(|(token, response, _)| (token, response))
    }

    /// Issues a token and, when password authentication succeeds against a
    /// weaker legacy verifier on a store-backed service, transparently
    /// re-derives and persists the verifier at the current production
    /// parameters. The upgrade is best-effort and never denies an otherwise
    /// valid login; failed upgrades leave the existing verifier unchanged.
    ///
    /// PBKDF2 verification and derivation run on Tokio's blocking pool with
    /// bounded concurrency. Snapshot read locks and the reload lock are never
    /// held across PBKDF2 work.
    pub async fn issue_with_password_upgrade(
        &self,
        request: &TokenRequest,
        now: SystemTime,
    ) -> Result<(String, TokenResponse), AuthError> {
        self.issue_with_password_upgrade_max_ttl(request, now, None)
            .await
    }

    /// Password exchange with an optional profile cap on a project-scoped
    /// access token (`min(configured_ttl, max_ttl)`). Token reauthentication
    /// and unscoped exchanges are never bounded by this cap.
    pub async fn issue_with_password_upgrade_max_ttl(
        &self,
        request: &TokenRequest,
        now: SystemTime,
        max_ttl: Option<Duration>,
    ) -> Result<(String, TokenResponse), AuthError> {
        let methods: Vec<&str> = request
            .auth
            .identity
            .methods
            .iter()
            .map(String::as_str)
            .collect();
        if methods.as_slice() != ["password"] {
            let (token, response, _) = self.issue_inner(request, now)?;
            return Ok((token, response));
        }
        let password_identity = request
            .auth
            .identity
            .password
            .as_ref()
            .ok_or(AuthError::InvalidRequest)?;
        let user = self.resolve_user(&password_identity.user)?;
        if !user.enabled {
            return Err(AuthError::Unauthorized);
        }
        let password = password_identity.user.password.clone();
        let pending_upgrade = self.authenticate_password_async(&user, &password).await?;
        let (token, response) = match request.auth.scope.as_ref().and_then(ScopeRequest::project) {
            Some(project_ref) => {
                let project = self.resolve_project(project_ref)?;
                if !project.enabled {
                    return Err(AuthError::Unauthorized);
                }
                let roles = self.snapshot_guard().role_names_for(&user.id, &project.id);
                if roles.is_empty() {
                    return Err(AuthError::Unauthorized);
                }
                let ttl = max_ttl.map_or(self.token_ttl, |cap| self.token_ttl.min(cap));
                self.issue_with_scope_and_ttl(
                    &user.id,
                    TokenScope::Project(project.id.clone()),
                    &roles,
                    "password",
                    None,
                    now,
                    ttl,
                )?
            }
            None => self.issue_unscoped(&user.id, "password", None, now)?,
        };
        if let (Some(pending), Some(store)) = (pending_upgrade, self.store.clone()) {
            self.persist_password_upgrade(store, pending, &password)
                .await;
        }
        Ok((token, response))
    }

    /// EA profile password `System` exchange. The caller performs the
    /// installation-profile gate; this method enforces the canonical identity
    /// prerequisites and emits the bounded system token model.
    pub async fn issue_password_system(
        &self,
        user_id: &str,
        password: &str,
        now: SystemTime,
        max_ttl: Duration,
    ) -> Result<(String, TokenResponse), AuthError> {
        let user = {
            let snapshot = self.snapshot_guard();
            let domain = snapshot
                .domain_by_name("Default")
                .or_else(|| snapshot.domain_by_id("default"))
                .filter(|domain| domain.enabled)
                .ok_or(AuthError::Unauthorized)?;
            let user = snapshot
                .user_by_id(user_id)
                .filter(|user| user.enabled && user.domain_id == domain.id)
                .cloned()
                .ok_or(AuthError::Unauthorized)?;
            if Self::user_is_service(&snapshot, &user.id)
                || snapshot
                    .operator_assignment_for(&user.id, "operator-console")
                    .is_none()
            {
                return Err(AuthError::Unauthorized);
            }
            user
        };
        let pending_upgrade = self.authenticate_password_async(&user, password).await?;
        let (token, response) = self.issue_with_scope_and_ttl(
            &user.id,
            TokenScope::System,
            &[("operator-console".to_owned(), "operator".to_owned())],
            "password",
            None,
            now,
            self.token_ttl.min(max_ttl),
        )?;
        if let (Some(pending), Some(store)) = (pending_upgrade, self.store.clone()) {
            self.persist_password_upgrade(store, pending, password)
                .await;
        }
        Ok((token, response))
    }

    /// Native `TokenAuth` reauthentication for a typed `System` token.
    ///
    /// Re-verifies the presented token under the current durable snapshot
    /// (enabled principal, enabled `Default` domain, enabled
    /// `operator-console` assignment), requires the typed `TokenScope::System`
    /// scope, and issues a fresh typed `System` token with method `token`,
    /// the canonical `operator` role projection, and the configured TTL.
    /// Native `TokenAuth` reauthentication is explicitly not bounded by the
    /// EA 900-second password/project cap. Project and unscoped tokens fail
    /// closed here; project `TokenAuth` reauthentication continues through
    /// the canonical Keystone-compatible token exchange path.
    pub fn reauthenticate_system(
        &self,
        token: &str,
        now: SystemTime,
    ) -> Result<(String, TokenResponse), AuthError> {
        let verified = self.verify(token, now)?;
        if verified.scope != TokenScope::System {
            return Err(AuthError::Unauthorized);
        }
        self.issue_with_scope(
            &verified.user_id,
            TokenScope::System,
            &[("operator-console".to_owned(), "operator".to_owned())],
            "token",
            None,
            now,
        )
    }

    fn issue_inner(
        &self,
        request: &TokenRequest,
        now: SystemTime,
    ) -> Result<(String, TokenResponse, Option<PendingPasswordUpgrade>), AuthError> {
        let (user_id, pending_upgrade) = match request
            .auth
            .identity
            .methods
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["password"] => {
                let user_ref = &request
                    .auth
                    .identity
                    .password
                    .as_ref()
                    .ok_or(AuthError::InvalidRequest)?
                    .user;
                let user = self.resolve_user(user_ref)?;
                if !user.enabled {
                    return Err(AuthError::Unauthorized);
                }
                // The user-row verifier remains valid for the canonical
                // bootstrap identity. Governance-registered credentials
                // (SPEC-0052 check 12) are additional verifiers: disabling or
                // rotating one removes it from the snapshot, so new
                // authenticated exchanges with that credential fail here.
                let pending_upgrade = self.authenticate_password(&user, &user_ref.password)?;
                (user.id.clone(), pending_upgrade)
            }
            // Keystone token re-authentication: a valid presented token is
            // exchanged for a freshly issued token (used by Cinder's Nova
            // client and service_auth, which re-authenticate with the
            // caller's token).
            ["token"] => {
                let token_id = &request
                    .auth
                    .identity
                    .token
                    .as_ref()
                    .ok_or(AuthError::InvalidRequest)?
                    .id;
                let verified = self.verify(token_id, now)?;
                let snapshot = self.snapshot_guard();
                let user = snapshot
                    .user_by_id(&verified.user_id)
                    .ok_or(AuthError::InvalidToken)?;
                if !user.enabled {
                    return Err(AuthError::Unauthorized);
                }
                (user.id.clone(), None)
            }
            _ => return Err(AuthError::InvalidRequest),
        };

        let (token, response) =
            self.issue_for_authenticated_user(&user_id, request.auth.scope.as_ref(), now)?;
        Ok((token, response, pending_upgrade))
    }

    fn issue_for_authenticated_user(
        &self,
        user_id: &str,
        scope: Option<&ScopeRequest>,
        now: SystemTime,
    ) -> Result<(String, TokenResponse), AuthError> {
        let issued = match scope.and_then(ScopeRequest::project) {
            None => self.issue_unscoped(user_id, "password", None, now)?,
            Some(project_ref) => {
                let project = self.resolve_project(project_ref)?;
                if !project.enabled {
                    return Err(AuthError::Unauthorized);
                }

                let roles = self.snapshot_guard().role_names_for(user_id, &project.id);
                if roles.is_empty() {
                    // Cross-project scoping fails closed before any token is issued.
                    return Err(AuthError::Unauthorized);
                }

                self.issue_scoped(user_id, &project.id, &roles, "password", None, now)?
            }
        };
        Ok(issued)
    }

    /// Captures the verifiers that may authenticate `user` under a short
    /// snapshot read lock, then releases the guard before any PBKDF2 work.
    fn password_verification_candidates(
        &self,
        user: &SnapshotUser,
    ) -> PasswordVerificationCandidates {
        let snapshot = self.snapshot_guard();
        let has_governance_credential = snapshot
            .credentials
            .iter()
            .any(|credential| credential.principal_id == user.id);
        let legacy_governance_placeholder =
            has_governance_credential && user.password_hash.is_legacy_governance_placeholder();
        let credentials = snapshot
            .enabled_credentials_for(&user.id)
            .into_iter()
            .filter(|credential| credential.verifier.is_verifiable())
            .map(|credential| (credential.id.clone(), credential.verifier.clone()))
            .collect();
        PasswordVerificationCandidates {
            user_hash: (user.password_hash.is_verifiable() && !legacy_governance_placeholder)
                .then(|| user.password_hash.clone()),
            credentials,
        }
    }

    fn pending_password_upgrade(
        user_id: &str,
        source: PasswordUpgradeSource,
        verifier: &PasswordHash,
    ) -> Option<PendingPasswordUpgrade> {
        verifier.needs_upgrade().then(|| PendingPasswordUpgrade {
            user_id: user_id.to_owned(),
            source,
            current_verifier: verifier.encoded().to_owned(),
        })
    }

    fn authenticate_password(
        &self,
        user: &SnapshotUser,
        password: &str,
    ) -> Result<Option<PendingPasswordUpgrade>, AuthError> {
        let candidates = self.password_verification_candidates(user);
        if let Some(verifier) = candidates.user_hash.as_ref()
            && verifier.verify(password)
        {
            return Ok(Self::pending_password_upgrade(
                &user.id,
                PasswordUpgradeSource::UserRow,
                verifier,
            ));
        }
        for (credential_id, verifier) in &candidates.credentials {
            if verifier.verify(password) {
                return Ok(Self::pending_password_upgrade(
                    &user.id,
                    PasswordUpgradeSource::Credential(credential_id.clone()),
                    verifier,
                ));
            }
        }
        Err(AuthError::Unauthorized)
    }

    async fn authenticate_password_async(
        &self,
        user: &SnapshotUser,
        password: &str,
    ) -> Result<Option<PendingPasswordUpgrade>, AuthError> {
        let candidates = self.password_verification_candidates(user);
        if candidates.user_hash.is_none() && candidates.credentials.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        let user_id = user.id.clone();
        let password = password.to_owned();
        let matched = self
            .run_pbkdf2_blocking(move || {
                if let Some(verifier) = candidates.user_hash.as_ref()
                    && verifier.verify(&password)
                {
                    return Some((PasswordUpgradeSource::UserRow, verifier.clone()));
                }
                for (credential_id, verifier) in &candidates.credentials {
                    if verifier.verify(&password) {
                        return Some((
                            PasswordUpgradeSource::Credential(credential_id.clone()),
                            verifier.clone(),
                        ));
                    }
                }
                None
            })
            .await?;
        let Some((source, verifier)) = matched else {
            return Err(AuthError::Unauthorized);
        };
        Ok(Self::pending_password_upgrade(&user_id, source, &verifier))
    }

    fn password_upgrade_is_current(&self, pending: &PendingPasswordUpgrade) -> bool {
        let snapshot = self.snapshot_guard();
        match &pending.source {
            PasswordUpgradeSource::UserRow => snapshot
                .users
                .iter()
                .find(|user| user.id == pending.user_id)
                .is_some_and(|user| {
                    user.enabled && user.password_hash.encoded() == pending.current_verifier
                }),
            PasswordUpgradeSource::Credential(credential_id) => snapshot
                .credentials
                .iter()
                .find(|credential| {
                    credential.id == *credential_id && credential.principal_id == pending.user_id
                })
                .is_some_and(|credential| {
                    credential.enabled && credential.verifier.encoded() == pending.current_verifier
                }),
        }
    }

    async fn persist_password_upgrade(
        &self,
        store: Arc<dyn IdentityRepository>,
        pending: PendingPasswordUpgrade,
        password: &str,
    ) -> PasswordUpgradeOutcome {
        let outcome = {
            let _upgrade_guard = self.password_upgrade_lock.lock().await;
            self.persist_password_upgrade_locked(store.as_ref(), pending, password)
                .await
        };
        if outcome == PasswordUpgradeOutcome::Stale {
            // Another replica may already have won the durable CAS while this
            // snapshot still holds the legacy verifier. Refresh so later
            // logins verify the winner instead of repeating PBKDF2 and a doomed
            // CAS. All upgrade/reload locks are released before reloading.
            if self.reload(store).await.is_err() {
                tracing::warn!("stale password verifier snapshot refresh failed");
            }
        }
        outcome
    }

    async fn persist_password_upgrade_locked(
        &self,
        store: &dyn IdentityRepository,
        pending: PendingPasswordUpgrade,
        password: &str,
    ) -> PasswordUpgradeOutcome {
        // After waiting for another upgrade, re-check the current snapshot
        // under the reload lock before deriving anything. A stale login whose
        // verifier was already replaced must not spend PBKDF2 work or issue a
        // doomed compare-and-swap.
        {
            let _reload_guard = self.reload_lock.lock().await;
            if !self.password_upgrade_is_current(&pending) {
                return PasswordUpgradeOutcome::Stale;
            }
        }

        let password = password.to_owned();
        let replacement = match self
            .run_pbkdf2_blocking(move || PasswordHash::derive(&password))
            .await
        {
            Ok(Ok(replacement)) => replacement,
            _ => {
                tracing::warn!("legacy password verifier upgrade skipped");
                return PasswordUpgradeOutcome::Failed;
            }
        };
        let replacement_encoded = replacement.encoded().to_owned();
        let updated_at = now_rfc3339();
        let _reload_guard = self.reload_lock.lock().await;
        if !self.password_upgrade_is_current(&pending) {
            return PasswordUpgradeOutcome::Stale;
        }
        let updated = match &pending.source {
            PasswordUpgradeSource::UserRow => {
                store
                    .upgrade_keystone_user_password_hash(
                        &pending.user_id,
                        &pending.current_verifier,
                        &replacement_encoded,
                    )
                    .await
            }
            PasswordUpgradeSource::Credential(credential_id) => {
                store
                    .upgrade_governance_credential_verifier(
                        credential_id,
                        &pending.current_verifier,
                        &replacement_encoded,
                        &updated_at,
                    )
                    .await
            }
        };
        match updated {
            Ok(true) => {
                let mut snapshot = self
                    .snapshot
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match &pending.source {
                    PasswordUpgradeSource::UserRow => {
                        if let Some(user) = snapshot
                            .users
                            .iter_mut()
                            .find(|user| user.id == pending.user_id)
                            && user.password_hash.encoded() == pending.current_verifier
                        {
                            user.password_hash = replacement;
                        }
                    }
                    PasswordUpgradeSource::Credential(credential_id) => {
                        if let Some(credential) = snapshot
                            .credentials
                            .iter_mut()
                            .find(|credential| credential.id == *credential_id)
                            && credential.verifier.encoded() == pending.current_verifier
                        {
                            credential.verifier = replacement;
                        }
                    }
                }
                PasswordUpgradeOutcome::Upgraded
            }
            Ok(false) => PasswordUpgradeOutcome::Stale,
            Err(_) => {
                tracing::warn!(
                    "legacy password verifier upgrade failed: durable store unavailable"
                );
                PasswordUpgradeOutcome::Failed
            }
        }
    }

    /// Exchanges a validated external identity for the existing native scoped
    /// token model. Raw external credentials are handled by the OIDC adapter;
    /// IAM receives only safe identity claims and the validated expiry.
    pub fn issue_federated(
        &self,
        identity: &oidc::ValidatedExternalIdentity,
        requested_scope_id: &str,
        now: SystemTime,
    ) -> Result<(String, TokenResponse), AuthError> {
        let authorized = self.authorize_federated_scope(identity, requested_scope_id)?;
        self.issue_scoped(
            &authorized.principal_id,
            requested_scope_id,
            &authorized.roles,
            "federated",
            Some(identity.expires_at),
            now,
        )
    }

    /// Issues the bounded system-scoped operator profile. The profile is
    /// selected by server policy; callers cannot choose an arbitrary role or
    /// convert a project assignment into system access.
    pub fn issue_federated_system(
        &self,
        identity: &oidc::ValidatedExternalIdentity,
        now: SystemTime,
    ) -> Result<(String, TokenResponse), AuthError> {
        let authorized = self.authorize_federated_system(identity)?;
        self.issue_with_scope(
            &authorized.principal_id,
            TokenScope::System,
            &[("operator-console".to_owned(), "operator".to_owned())],
            "federated",
            Some(identity.expires_at),
            now,
        )
    }

    pub fn authorize_federated_system(
        &self,
        identity: &oidc::ValidatedExternalIdentity,
    ) -> Result<FederatedSystemAuthorization, AuthError> {
        let snapshot = self.snapshot_guard();
        let binding = snapshot
            .federated_binding_for(identity)
            .ok_or(AuthError::Unauthorized)?;
        let domain = snapshot
            .domain_by_name("Default")
            .or_else(|| snapshot.domain_by_id("default"))
            .filter(|domain| domain.enabled)
            .ok_or(AuthError::Unauthorized)?;
        let user = snapshot
            .user_by_id(&binding.principal_id)
            .filter(|user| user.enabled && user.domain_id == domain.id)
            .ok_or(AuthError::Unauthorized)?;
        snapshot
            .operator_assignment_for(&user.id, "operator-console")
            .ok_or(AuthError::Unauthorized)?;
        Ok(FederatedSystemAuthorization {
            principal_id: user.id.clone(),
            profile: "operator-console".to_owned(),
        })
    }

    /// Issues a project-scoped access token through the bounded native
    /// administrative workflow (SPEC-0052 check 12 `governance:IssueProjectToken`).
    ///
    /// This path does not authenticate a credential: the caller is the
    /// system-scoped operator authorized by the governance action policy. The
    /// target principal and project must still exist and be enabled in the
    /// durable snapshot, and the principal must hold at least one role
    /// assignment in the project, so the issued token never fabricates scope.
    ///
    /// The EA profile caps the token lifetime: the effective TTL is
    /// `min(configured_ttl, max_ttl)`, so `0 < exp - iat <= max_ttl` holds for
    /// the immutable integer claims. `max_ttl` does not affect the credential
    /// lifecycle, which is governed by its own reviewed policy.
    pub fn issue_project_token(
        &self,
        user_id: &str,
        project_id: &str,
        now: SystemTime,
        max_ttl: Duration,
    ) -> Result<(String, TokenResponse), AuthError> {
        let replay = self.prepare_project_token_replay_record(user_id, project_id, now, max_ttl)?;
        let token = self.replay_project_token(&replay, now)?;
        let response = self.verify_details(&token, now)?;
        Ok((token, response))
    }

    /// Validates the canonical identity state and reserves immutable claims
    /// without signing a bearer token. Callers persist these claims before
    /// reconstructing the token so request-identity races converge exactly.
    pub fn prepare_project_token_replay_record(
        &self,
        user_id: &str,
        project_id: &str,
        now: SystemTime,
        max_ttl: Duration,
    ) -> Result<ProjectTokenReplayRecord, AuthError> {
        self.prepare_project_token_replay_record_with_binding(user_id, project_id, now, max_ttl, "")
    }

    pub fn prepare_project_token_replay_record_with_binding(
        &self,
        user_id: &str,
        project_id: &str,
        now: SystemTime,
        max_ttl: Duration,
        request_binding: &str,
    ) -> Result<ProjectTokenReplayRecord, AuthError> {
        let roles = {
            let snapshot = self.snapshot_guard();
            let user = snapshot
                .user_by_id(user_id)
                .filter(|user| user.enabled)
                .ok_or(AuthError::Unauthorized)?;
            snapshot
                .domain_by_id(&user.domain_id)
                .filter(|domain| domain.enabled)
                .ok_or(AuthError::Unauthorized)?;
            let project = snapshot
                .project_by_id(project_id)
                .filter(|project| project.enabled)
                .ok_or(AuthError::Unauthorized)?;
            snapshot
                .domain_by_id(&project.domain_id)
                .filter(|domain| domain.enabled)
                .ok_or(AuthError::Unauthorized)?;
            let roles = snapshot.role_names_for(user_id, project_id);
            if roles.is_empty() {
                return Err(AuthError::Unauthorized);
            }
            roles
        };
        let effective_ttl = self.token_ttl.min(max_ttl);
        if effective_ttl.is_zero() {
            return Err(AuthError::InvalidRequest);
        }
        let issued = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::InvalidRequest)?
            .as_secs();
        let expires = issued
            .checked_add(effective_ttl.as_secs())
            .ok_or(AuthError::InvalidRequest)?;
        if roles.is_empty() || expires <= issued {
            return Err(AuthError::Unauthorized);
        }
        let mut record = ProjectTokenReplayRecord {
            user_id: user_id.to_owned(),
            project_id: project_id.to_owned(),
            token_id: Uuid::now_v7().to_string(),
            issued,
            expires,
            signing_key_id: self.project_token_signing_key_id(),
            request_binding: request_binding.to_owned(),
            proof: String::new(),
        };
        record.proof = self.project_token_replay_proof(&record)?;
        Ok(record)
    }

    /// Reconstructs an already-issued governance token from its immutable
    /// claims. The caller must only use claims pinned by the durable
    /// governance request record; this exists so the replay record need not
    /// retain a raw bearer token at rest.
    pub fn replay_project_token(
        &self,
        record: &ProjectTokenReplayRecord,
        now: SystemTime,
    ) -> Result<String, AuthError> {
        self.replay_project_token_with_binding(record, now, "")
    }

    pub fn replay_project_token_with_binding(
        &self,
        record: &ProjectTokenReplayRecord,
        now: SystemTime,
        expected_binding: &str,
    ) -> Result<String, AuthError> {
        self.replay_project_token_with_binding_and_max_ttl(
            record,
            now,
            expected_binding,
            Duration::from_secs(900),
        )
    }

    /// Reconstructs a pinned governance token while enforcing the caller's
    /// profile-specific maximum lifetime. EA callers pass 900 seconds;
    /// non-EA callers pass the configured lifetime so existing semantics are
    /// unchanged.
    pub fn replay_project_token_with_binding_and_max_ttl(
        &self,
        record: &ProjectTokenReplayRecord,
        now: SystemTime,
        expected_binding: &str,
        max_ttl: Duration,
    ) -> Result<String, AuthError> {
        let now_secs = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::InvalidRequest)?
            .as_secs();
        if record.token_id.is_empty()
            || record.expires <= record.issued
            || record.expires - record.issued > max_ttl.as_secs()
            || now_secs >= record.expires
            || record.signing_key_id != self.project_token_signing_key_id()
            || record.request_binding != expected_binding
            || record.proof != self.project_token_replay_proof(record)?
        {
            return Err(AuthError::InvalidRequest);
        }
        // Replay is an exact reconstruction of the original token, but it
        // must still pass the canonical identity liveness boundary.  This
        // prevents a durable idempotency record from bypassing the normal
        // disabled-principal/project rejection semantics.
        {
            let snapshot = self.snapshot_guard();
            let user = snapshot
                .user_by_id(&record.user_id)
                .filter(|user| user.enabled)
                .ok_or(AuthError::Unauthorized)?;
            let user_domain = snapshot
                .domain_by_id(&user.domain_id)
                .filter(|domain| domain.enabled)
                .ok_or(AuthError::Unauthorized)?;
            let project = snapshot
                .project_by_id(&record.project_id)
                .filter(|project| project.enabled)
                .ok_or(AuthError::Unauthorized)?;
            let project_domain = snapshot
                .domain_by_id(&project.domain_id)
                .filter(|domain| domain.enabled)
                .ok_or(AuthError::Unauthorized)?;
            let _ = (user_domain, project_domain);
        }
        self.encode_token(&Claims {
            sub: record.user_id.clone(),
            scope: Some(ClaimScope::Project),
            project: Some(record.project_id.clone()),
            issued: record.issued,
            expires: record.expires,
            token_id: record.token_id.clone(),
            method: "governance".to_owned(),
        })
    }

    /// Extracts an integrity-sealed replay record from a currently valid
    /// governance token. The record contains no bearer token and can be
    /// persisted for an idempotent retry.
    pub fn project_token_replay_record(
        &self,
        token: &str,
        now: SystemTime,
    ) -> Result<ProjectTokenReplayRecord, AuthError> {
        let verified = self.verify(token, now)?;
        if verified.method != "governance" {
            return Err(AuthError::InvalidRequest);
        }
        let header = decode_header(token).map_err(|_| AuthError::InvalidRequest)?;
        let active_key_id = self.project_token_signing_key_id();
        if header.kid.as_deref() != Some(active_key_id.as_str()) {
            // Replay reconstructs the original token byte-for-byte under the
            // active signing key; tokens accepted only via a retired
            // verification key fail closed instead of minting a replacement.
            return Err(AuthError::InvalidRequest);
        }
        let TokenScope::Project(project_id) = verified.scope else {
            return Err(AuthError::InvalidRequest);
        };
        let mut record = ProjectTokenReplayRecord {
            user_id: verified.user_id,
            project_id,
            token_id: verified.token_id,
            issued: verified.issued,
            expires: verified.expires,
            signing_key_id: self.project_token_signing_key_id(),
            request_binding: String::new(),
            proof: String::new(),
        };
        record.proof = self.project_token_replay_proof(&record)?;
        Ok(record)
    }

    fn project_token_replay_proof(
        &self,
        record: &ProjectTokenReplayRecord,
    ) -> Result<String, AuthError> {
        let material = serde_json::to_vec(&(
            "o3k-identity-project-token-replay-v1",
            &record.user_id,
            &record.project_id,
            &record.token_id,
            record.issued,
            record.expires,
            &record.signing_key_id,
            &record.request_binding,
        ))
        .map_err(|_| AuthError::InvalidRequest)?;
        sign(&self.signing_key, &material)
    }

    fn project_token_signing_key_id(&self) -> String {
        signing_key_id(&self.signing_key)
    }

    fn encode_token(&self, claims: &Claims) -> Result<String, AuthError> {
        let token = encode(
            &jwt_header(&self.signing_key),
            claims,
            &EncodingKey::from_secret(self.signing_key.expose().as_bytes()),
        )
        .map_err(|_| AuthError::InvalidRequest)?;
        if token.len() > MAX_TOKEN_LEN {
            return Err(AuthError::InvalidRequest);
        }
        Ok(token)
    }

    fn signing_key_for_kid(&self, kid: &str) -> Option<&Secret> {
        if signing_key_id(&self.signing_key) == kid {
            return Some(&self.signing_key);
        }
        self.verification_keys
            .iter()
            .find(|key| signing_key_id(key) == kid)
    }

    fn issue_scoped(
        &self,
        user_id: &str,
        project_id: &str,
        roles: &[(String, String)],
        method: &str,
        external_expires_at: Option<u64>,
        now: SystemTime,
    ) -> Result<(String, TokenResponse), AuthError> {
        self.issue_with_scope(
            user_id,
            TokenScope::Project(project_id.to_owned()),
            roles,
            method,
            external_expires_at,
            now,
        )
    }

    /// Issues an unscoped token. An unscoped token authenticates the subject
    /// user but authorizes no O3K operation; it carries no project, roles, or
    /// catalog, and no role assignment is required to obtain one.
    fn issue_unscoped(
        &self,
        user_id: &str,
        method: &str,
        external_expires_at: Option<u64>,
        now: SystemTime,
    ) -> Result<(String, TokenResponse), AuthError> {
        self.issue_with_scope(
            user_id,
            TokenScope::Unscoped,
            &[],
            method,
            external_expires_at,
            now,
        )
    }

    fn issue_with_scope(
        &self,
        user_id: &str,
        scope: TokenScope,
        roles: &[(String, String)],
        method: &str,
        external_expires_at: Option<u64>,
        now: SystemTime,
    ) -> Result<(String, TokenResponse), AuthError> {
        self.issue_with_scope_and_ttl(
            user_id,
            scope,
            roles,
            method,
            external_expires_at,
            now,
            self.token_ttl,
        )
    }

    // The bounded-issuance split keeps the call sites readable; the grouped
    // TTL parameter is deliberate (EA profile cap vs configured TTL).
    #[allow(clippy::too_many_arguments)]
    fn issue_with_scope_and_ttl(
        &self,
        user_id: &str,
        scope: TokenScope,
        roles: &[(String, String)],
        method: &str,
        external_expires_at: Option<u64>,
        now: SystemTime,
        ttl: Duration,
    ) -> Result<(String, TokenResponse), AuthError> {
        let issued = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::InvalidRequest)?
            .as_secs();
        if external_expires_at.is_some_and(|expires| expires <= issued) {
            return Err(AuthError::Unauthorized);
        }
        let expires = issued
            .saturating_add(ttl.as_secs())
            .min(external_expires_at.unwrap_or(u64::MAX));
        if expires <= issued {
            return Err(AuthError::Unauthorized);
        }
        let token_id = Uuid::now_v7().to_string();
        let (claim_scope, project) = match &scope {
            TokenScope::Unscoped => (ClaimScope::Unscoped, None),
            TokenScope::Project(project_id) => (ClaimScope::Project, Some(project_id.clone())),
            TokenScope::System => (ClaimScope::System, None),
        };
        let token = self.encode_token(&Claims {
            sub: user_id.to_owned(),
            scope: Some(claim_scope),
            project,
            issued,
            expires,
            token_id,
            method: method.to_owned(),
        })?;
        let issued_at = format_time(issued)?;
        let expires_at = format_time(expires)?;
        Ok((
            token,
            TokenResponse {
                token: self.details(user_id, &scope, roles, method, issued_at, expires_at)?,
            },
        ))
    }

    pub fn verify(&self, token: &str, now: SystemTime) -> Result<VerifiedToken, AuthError> {
        if token.is_empty() || token.len() > MAX_TOKEN_LEN {
            return Err(AuthError::InvalidToken);
        }
        let header = decode_header(token).map_err(|_| AuthError::InvalidToken)?;
        if header.alg != Algorithm::HS256 || header.typ.as_deref() != Some("JWT") {
            return Err(AuthError::InvalidToken);
        }
        let Some(kid) = header.kid.as_deref() else {
            return Err(AuthError::InvalidToken);
        };
        let Some(key) = self.signing_key_for_kid(kid) else {
            return Err(AuthError::InvalidToken);
        };
        let claims = decode::<Claims>(
            token,
            &DecodingKey::from_secret(key.expose().as_bytes()),
            &jwt_validation(),
        )
        .map_err(|_| AuthError::InvalidToken)?
        .claims;

        let now = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::InvalidToken)?
            .as_secs();
        if now >= claims.expires {
            return Err(AuthError::ExpiredToken);
        }

        // Validation is fail-closed against the durable identity universe:
        // the subject user must still exist and be enabled, a project-scoped
        // token additionally requires its durable project to exist and be
        // enabled, and a typed system token requires the durable
        // operator-console assignment. The literal string "system" in the
        // project/scope position is never inferred as system authority.
        let snapshot = self.snapshot_guard();
        let user = snapshot
            .user_by_id(&claims.sub)
            .filter(|user| user.enabled)
            .ok_or(AuthError::InvalidToken)?;
        let scope = match (claims.scope, claims.project.as_deref()) {
            (Some(ClaimScope::Unscoped), None) | (None, None) => TokenScope::Unscoped,
            (Some(ClaimScope::System), None) => {
                let default_domain = snapshot
                    .domain_by_name("Default")
                    .or_else(|| snapshot.domain_by_id("default"))
                    .filter(|domain| domain.enabled && user.domain_id == domain.id);
                if default_domain.is_none()
                    || snapshot
                        .operator_assignment_for(&user.id, "operator-console")
                        .is_none()
                {
                    return Err(AuthError::InvalidToken);
                }
                TokenScope::System
            }
            (Some(ClaimScope::Project), Some(project_id)) | (None, Some(project_id)) => {
                if snapshot
                    .project_by_id(project_id)
                    .filter(|project| project.enabled)
                    .is_none()
                {
                    return Err(AuthError::InvalidToken);
                }
                TokenScope::Project(project_id.to_owned())
            }
            _ => return Err(AuthError::InvalidToken),
        };

        Ok(VerifiedToken {
            token_id: claims.token_id,
            user_id: claims.sub,
            scope,
            issued: claims.issued,
            expires: claims.expires,
            method: claims.method,
        })
    }

    pub fn verify_details(&self, token: &str, now: SystemTime) -> Result<TokenResponse, AuthError> {
        let verified = self.verify(token, now)?;
        let roles = match &verified.scope {
            TokenScope::Unscoped => Vec::new(),
            TokenScope::System => {
                vec![("operator-console".to_owned(), "operator".to_owned())]
            }
            TokenScope::Project(project_id) => self
                .snapshot_guard()
                .role_names_for(&verified.user_id, project_id),
        };
        let issued_at = format_time(verified.issued)?;
        let expires_at = format_time(verified.expires)?;
        Ok(TokenResponse {
            token: self.details(
                &verified.user_id,
                &verified.scope,
                &roles,
                &verified.method,
                issued_at,
                expires_at,
            )?,
        })
    }

    pub fn auth_context(&self, token: &str, now: SystemTime) -> Result<AuthContext, AuthError> {
        let verified = self.verify(token, now)?;
        let project_id = match &verified.scope {
            TokenScope::Unscoped => {
                // An unscoped token authenticates a principal but never
                // authorizes an operation: it has no project, role, or
                // ownership scope.
                return Err(AuthError::Unauthorized);
            }
            TokenScope::System => {
                let snapshot = self.snapshot_guard();
                let user = snapshot
                    .user_by_id(&verified.user_id)
                    .ok_or(AuthError::InvalidToken)?;
                let principal_id =
                    PrincipalId::new(&user.id).map_err(|_| AuthError::InvalidToken)?;
                // The durable operator-console assignment is enforced by
                // `verify` above; the `operator` role here is the canonical
                // projection that system-scoped policies match on. The real
                // gate is the System scope, so do not remove the verify-side
                // assignment check and assume this role string alone
                // authorizes system actions.
                return Ok(AuthContext::new(
                    Principal::User(UserPrincipal::new(
                        principal_id,
                        &user.name,
                        Some(user.domain_id.clone()),
                    )),
                    OwnershipScope::new(
                        ScopeId::new_unchecked("system"),
                        ScopeKind::System,
                        Some("System".to_owned()),
                        None,
                    ),
                    vec!["operator".to_owned()],
                    verified.issued,
                    verified.expires,
                    Uuid::now_v7().to_string(),
                    Uuid::now_v7().to_string(),
                    None,
                ));
            }
            TokenScope::Project(project_id) => project_id,
        };
        let snapshot = self.snapshot_guard();
        let user = snapshot
            .user_by_id(&verified.user_id)
            .ok_or(AuthError::InvalidToken)?;
        let project = snapshot
            .project_by_id(project_id)
            .ok_or(AuthError::InvalidToken)?;
        let domain = snapshot
            .domain_by_id(&project.domain_id)
            .ok_or(AuthError::InvalidToken)?;
        let role_names: Vec<String> = snapshot
            .role_names_for(&user.id, &project.id)
            .into_iter()
            .map(|(_id, name)| name)
            .collect();
        let principal_id = PrincipalId::new(&user.id).map_err(|_| AuthError::InvalidToken)?;
        let is_service = role_names.iter().any(|role| role == "service");
        let principal = if is_service {
            Principal::Service(ServicePrincipal::new(principal_id, &user.name, "service"))
        } else {
            Principal::User(UserPrincipal::new(
                principal_id,
                &user.name,
                Some(domain.id.clone()),
            ))
        };
        let scope_id = ScopeId::new(&project.id).map_err(|_| AuthError::InvalidToken)?;
        let scope = OwnershipScope::project(
            scope_id,
            Some(project.name.clone()),
            Some(domain.id.clone()),
        );
        let request_id = Uuid::now_v7().to_string();
        let audit_id = Uuid::now_v7().to_string();
        let service_principal = if is_service {
            Some(ServicePrincipal::new(
                PrincipalId::new(&user.id).map_err(|_| AuthError::InvalidToken)?,
                &user.name,
                "service",
            ))
        } else {
            None
        };
        Ok(AuthContext::new(
            principal,
            scope,
            role_names,
            verified.issued,
            verified.expires,
            audit_id,
            request_id,
            service_principal,
        ))
    }

    fn resolve_domain(
        &self,
        reference: Option<&DomainReference>,
    ) -> Result<SnapshotDomain, AuthError> {
        let snapshot = self.snapshot_guard();
        let Some(reference) = reference else {
            return snapshot
                .domain_by_name("Default")
                .or_else(|| snapshot.domain_by_id("default"))
                .cloned()
                .ok_or(AuthError::Unauthorized);
        };
        match (&reference.id, &reference.name) {
            (Some(id), None) => snapshot
                .domain_by_id(id)
                .cloned()
                .ok_or(AuthError::Unauthorized),
            (None, Some(name)) => snapshot
                .domain_by_name(name)
                .cloned()
                .ok_or(AuthError::Unauthorized),
            (Some(id), Some(name)) => snapshot
                .domain_by_id(id)
                .filter(|domain| domain.name == *name)
                .cloned()
                .ok_or(AuthError::Unauthorized),
            (None, None) => Err(AuthError::Unauthorized),
        }
    }

    fn resolve_user(&self, reference: &UserReference) -> Result<SnapshotUser, AuthError> {
        let domain = self.resolve_domain(reference.domain.as_ref())?;
        let snapshot = self.snapshot_guard();
        let user = match (&reference.id, &reference.name) {
            (Some(id), None) => snapshot.user_by_id(id),
            (None, Some(name)) => snapshot.user_by_name(domain.id.as_str(), name),
            (Some(id), Some(name)) => snapshot
                .user_by_id(id)
                .filter(|user| user.name == *name && user.domain_id == domain.id),
            (None, None) => None,
        };
        user.cloned()
            .ok_or(AuthError::Unauthorized)
            .and_then(|user| {
                if user.domain_id == domain.id {
                    Ok(user)
                } else {
                    Err(AuthError::Unauthorized)
                }
            })
    }

    fn resolve_project(&self, reference: &ProjectReference) -> Result<SnapshotProject, AuthError> {
        let domain = self.resolve_domain(reference.domain.as_ref())?;
        let snapshot = self.snapshot_guard();
        let project = match (&reference.id, &reference.name) {
            (Some(id), None) => snapshot.project_by_id(id),
            (None, Some(name)) => snapshot.project_by_name(domain.id.as_str(), name),
            (Some(id), Some(name)) => snapshot
                .project_by_id(id)
                .filter(|project| project.name == *name && project.domain_id == domain.id),
            (None, None) => None,
        };
        project
            .cloned()
            .ok_or(AuthError::Unauthorized)
            .and_then(|project| {
                if project.domain_id == domain.id {
                    Ok(project)
                } else {
                    Err(AuthError::Unauthorized)
                }
            })
    }

    fn details(
        &self,
        user_id: &str,
        scope: &TokenScope,
        roles: &[(String, String)],
        method: &str,
        issued_at: String,
        expires_at: String,
    ) -> Result<TokenDetails, AuthError> {
        let (user, user_domain) = {
            let snapshot = self.snapshot_guard();
            let user = snapshot
                .user_by_id(user_id)
                .cloned()
                .ok_or(AuthError::InvalidToken)?;
            let user_domain = snapshot.domain_by_id(&user.domain_id).map_or_else(
                || DomainDetails {
                    id: user.domain_id.clone(),
                    name: user.domain_id.clone(),
                },
                |domain| DomainDetails {
                    id: domain.id.clone(),
                    name: domain.name.clone(),
                },
            );
            (user, user_domain)
        };
        let mut role_details: Vec<RoleDetails> = roles
            .iter()
            .map(|(id, name)| RoleDetails {
                id: id.clone(),
                name: name.clone(),
            })
            .collect();
        match scope {
            TokenScope::Unscoped => Ok(TokenDetails {
                expires_at,
                issued_at,
                methods: vec![method.to_owned()],
                user: UserDetails {
                    id: user.id,
                    name: user.name,
                    domain: user_domain,
                    password_expires_at: None,
                },
                authorization: TokenAuthorization::Unscoped {},
            }),
            TokenScope::System => {
                role_details.sort_by(|left, right| left.name.cmp(&right.name));
                Ok(TokenDetails {
                    expires_at,
                    issued_at,
                    methods: vec![method.to_owned()],
                    user: UserDetails {
                        id: user.id,
                        name: user.name,
                        domain: user_domain,
                        password_expires_at: None,
                    },
                    authorization: TokenAuthorization::System {
                        system: SystemScopeDetails { all: true },
                        roles: role_details,
                        catalog: Vec::new(),
                    },
                })
            }
            TokenScope::Project(project_id) => {
                let project = self
                    .snapshot_guard()
                    .project_by_id(project_id)
                    .cloned()
                    .ok_or(AuthError::InvalidToken)?;
                let project_domain = self
                    .snapshot_guard()
                    .domain_by_id(&project.domain_id)
                    .cloned()
                    .ok_or(AuthError::InvalidToken)?;
                role_details.sort_by(|left, right| left.name.cmp(&right.name));
                Ok(TokenDetails {
                    expires_at,
                    issued_at,
                    methods: vec![method.to_owned()],
                    user: UserDetails {
                        id: user.id,
                        name: user.name,
                        domain: user_domain,
                        password_expires_at: None,
                    },
                    authorization: TokenAuthorization::Project {
                        project: ProjectDetails {
                            id: project.id.clone(),
                            name: project.name.clone(),
                            domain: DomainDetails {
                                id: project_domain.id.clone(),
                                name: project_domain.name.clone(),
                            },
                        },
                        roles: role_details,
                        catalog: self.catalog(project_id),
                    },
                })
            }
        }
    }

    /// Builds the service catalog projected from the canonical Cloud Kernel registry.
    /// URLs are validated configuration and never derived from request
    /// headers. The `{project_id}` placeholder is substituted per token scope.
    fn catalog(&self, project_id: &str) -> Vec<ServiceDetails> {
        let snapshot = self.snapshot_guard();
        let cinder_url = snapshot
            .endpoints
            .iter()
            .find(|ep| ep.service_id == "cinder")
            .map(|ep| ep.url.replace("/{project_id}", "").replace("/v3", ""));

        let registry = self.registry.clone().unwrap_or_else(|| {
            o3k_kernel::KernelRegistry::standard(&self.catalog_endpoint, cinder_url.as_deref())
        });
        let registry = self
            .canonical_registry
            .as_ref()
            .map(|canonical| registry.clone().with_canonical_registry(canonical.clone()))
            .unwrap_or(registry);

        let enabled_services: std::collections::HashSet<&str> = snapshot
            .services
            .iter()
            .filter(|s| s.enabled)
            .map(|s| s.id.as_str())
            .collect();

        let projected = registry.project_keystone_catalog(project_id);
        // Once the canonical runtime authority is bound, its lifecycle and
        // projection linkage are the sole catalog gate.  The identity
        // snapshot's historical service table is retained only for isolated
        // compatibility construction where no runtime authority is present;
        // it must not be able to disagree with live service state.
        let canonical_bound = self.canonical_registry.is_some();
        projected
            .into_iter()
            .filter(|svc| {
                canonical_bound
                    || enabled_services.is_empty()
                    || enabled_services.contains(svc.id.as_str())
            })
            .map(|svc| ServiceDetails {
                name: svc.name,
                service_type: svc.service_type,
                id: svc.id,
                endpoints: svc
                    .endpoints
                    .into_iter()
                    .map(|ep| EndpointDetails {
                        url: ep.url,
                        interface: ep.interface,
                        region: ep.region,
                        region_id: ep.region_id,
                    })
                    .collect(),
            })
            .collect()
    }
}

/// The authorization scope carried by a verified token. Unscoped tokens are
/// authenticatable but never authorize an O3K operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenScope {
    Unscoped,
    Project(String),
    System,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    pub token_id: String,
    pub user_id: String,
    pub scope: TokenScope,
    pub issued: u64,
    pub expires: u64,
    pub method: String,
}

/// Integrity-sealed metadata for replaying a previously issued governance
/// token without persisting its bearer value. Fields stay private so callers
/// cannot construct arbitrary claims; deserialized values are verified before
/// use by `TokenService::replay_project_token`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectTokenReplayRecord {
    user_id: String,
    project_id: String,
    token_id: String,
    issued: u64,
    expires: u64,
    signing_key_id: String,
    #[serde(default)]
    request_binding: String,
    proof: String,
}

impl ProjectTokenReplayRecord {
    #[must_use]
    pub fn issued_at(&self) -> u64 {
        self.issued
    }

    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.expires
    }

    #[must_use]
    pub fn request_binding(&self) -> &str {
        &self.request_binding
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ClaimScope {
    Unscoped,
    Project,
    System,
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    /// Explicit token scope discriminator. Legacy tokens without this claim
    /// are interpreted from the presence of `project`; the literal project id
    /// `"system"` is never upgraded to system scope.
    #[serde(default)]
    scope: Option<ClaimScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project: Option<String>,
    issued: u64,
    expires: u64,
    token_id: String,
    #[serde(default = "default_token_method")]
    method: String,
}

fn default_token_method() -> String {
    "password".to_owned()
}

const MAX_TOKEN_LEN: usize = 4096;

fn signing_key_id(key: &Secret) -> String {
    let digest = Sha256::digest(key.expose().as_bytes());
    format!("sha256:{}", URL_SAFE_NO_PAD.encode(digest))
}

fn jwt_header(key: &Secret) -> JwtHeader {
    let mut header = JwtHeader::new(Algorithm::HS256);
    header.typ = Some("JWT".to_owned());
    header.kid = Some(signing_key_id(key));
    header
}

fn jwt_validation() -> Validation {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.required_spec_claims.clear();
    validation.leeway = 0;
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.algorithms = vec![Algorithm::HS256];
    validation
}

fn sign(key: &Secret, input: &[u8]) -> Result<String, AuthError> {
    let mut mac =
        HmacSha256::new_from_slice(key.expose().as_bytes()).map_err(|_| AuthError::InvalidToken)?;
    mac.update(input);
    Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

fn format_time(seconds: u64) -> Result<String, AuthError> {
    let days = seconds / 86_400;
    let day_seconds = seconds % 86_400;
    let (year, month, day) = civil_date(days)?;
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

// Howard Hinnant's proleptic Gregorian calendar conversion, adapted for
// non-negative Unix timestamps. This keeps token formatting on the standard
// library and avoids pulling a date parser into the authentication boundary.
fn civil_date(days_since_epoch: u64) -> Result<(i64, u64, u64), AuthError> {
    let days = i64::try_from(days_since_epoch).map_err(|_| AuthError::InvalidRequest)?;
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    let year = year + if month <= 2 { 1 } else { 0 };
    Ok((
        year,
        u64::try_from(month).map_err(|_| AuthError::InvalidRequest)?,
        u64::try_from(day).map_err(|_| AuthError::InvalidRequest)?,
    ))
}

async fn load_snapshot(store: &dyn IdentityRepository) -> Result<IdentitySnapshot, AuthError> {
    let map_error = |_: StoreError| AuthError::IdentityUnavailable;
    let domains = store
        .list_keystone_domains()
        .await
        .map_err(map_error)?
        .into_iter()
        .map(|record| SnapshotDomain {
            id: record.id,
            name: record.name,
            enabled: record.enabled,
        })
        .collect();
    let projects = store
        .list_keystone_projects()
        .await
        .map_err(map_error)?
        .into_iter()
        .map(|record| SnapshotProject {
            id: record.id,
            domain_id: record.domain_id,
            name: record.name,
            enabled: record.enabled,
        })
        .collect();
    let users = store
        .list_keystone_users()
        .await
        .map_err(map_error)?
        .into_iter()
        .map(|record| SnapshotUser {
            id: record.id,
            domain_id: record.domain_id,
            name: record.name,
            password_hash: PasswordHash::from_encoded(record.password_hash),
            enabled: record.enabled,
        })
        .collect();
    let roles = store
        .list_keystone_roles()
        .await
        .map_err(map_error)?
        .into_iter()
        .map(|record| SnapshotRole {
            id: record.id,
            name: record.name,
        })
        .collect();
    let assignments = store
        .list_keystone_role_assignments()
        .await
        .map_err(map_error)?
        .into_iter()
        .map(|record| SnapshotAssignment {
            user_id: record.user_id,
            project_id: record.project_id,
            role_id: record.role_id,
        })
        .collect();
    let federated_bindings = store
        .list_federated_bindings()
        .await
        .map_err(map_error)?
        .into_iter()
        .map(|record: FederatedBindingRecord| SnapshotFederatedBinding {
            trusted_issuer_id: record.trusted_issuer_id,
            issuer: record.issuer,
            subject: record.subject,
            principal_id: record.principal_id,
            principal_type: record.principal_type,
            enabled: record.enabled,
        })
        .collect();
    let operator_assignments = store
        .list_operator_assignments()
        .await
        .map_err(map_error)?
        .into_iter()
        .map(
            |record: OperatorAssignmentRecord| SnapshotOperatorAssignment {
                user_id: record.user_id,
                profile: record.profile,
                enabled: record.enabled,
            },
        )
        .collect();
    let credentials = store
        .list_governance_credentials()
        .await
        .map_err(map_error)?
        .into_iter()
        .map(
            |record: o3k_store::GovernanceCredentialRecord| SnapshotCredential {
                id: record.id,
                principal_id: record.principal_id,
                kind: record.kind,
                verifier: PasswordHash::from_encoded(record.verifier),
                enabled: record.status == "active",
            },
        )
        .collect();
    let services = store
        .list_keystone_services()
        .await
        .map_err(map_error)?
        .into_iter()
        .map(|record| SnapshotService {
            id: record.id,
            name: record.name,
            service_type: record.r#type,
            enabled: record.enabled,
        })
        .collect();
    let endpoints = store
        .list_keystone_endpoints()
        .await
        .map_err(map_error)?
        .into_iter()
        .map(|record| SnapshotEndpoint {
            id: record.id,
            service_id: record.service_id,
            url: record.url,
            interface: record.interface,
            region: record.region,
            enabled: record.enabled,
        })
        .collect();
    let regions = store
        .list_keystone_regions()
        .await
        .map_err(map_error)?
        .into_iter()
        .map(|record| SnapshotRegion {
            id: record.id,
            enabled: record.enabled,
        })
        .collect();
    Ok(IdentitySnapshot {
        domains,
        projects,
        users,
        roles,
        assignments,
        federated_bindings,
        operator_assignments,
        credentials,
        services,
        endpoints,
        regions,
    })
}

impl PasswordHash {
    /// Parses a previously encoded hash without re-deriving it.
    fn from_encoded(encoded: String) -> Self {
        Self {
            encoded: Secret::new(encoded),
        }
    }
}

/// Shared test construction helpers for identity-backed integration tests.
pub mod testkit {
    use super::*;

    /// Builds a token service against a fresh in-memory durable store seeded
    /// with the deterministic bootstrap universe. Bootstrap and Cinder
    /// passwords are both `password`; the Cinder endpoint is the default
    /// 8776 port.
    pub async fn test_service(catalog_endpoint: &str) -> Result<TokenService, AuthError> {
        test_service_with_projects(catalog_endpoint, Vec::new()).await
    }

    /// Test-only identity service with explicitly seeded tenant users.
    pub async fn test_service_with_projects(
        catalog_endpoint: &str,
        extra_projects: Vec<ExtraProjectSeed>,
    ) -> Result<TokenService, AuthError> {
        let store = Arc::new(
            o3k_store::testkit::open_memory()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?,
        );
        seed_identity_defaults(
            store.as_ref(),
            &BootstrapConfig {
                catalog_endpoint: catalog_endpoint.to_owned(),
                bootstrap_password: Secret::new("password".to_owned()),
                cinder_password: Some(Secret::new("password".to_owned())),
                cinder_endpoint: Some("http://127.0.0.1:8776".to_owned()),
                pbkdf2_iterations: 1_000,
                extra_projects,
            },
        )
        .await
        .map_err(|_| AuthError::IdentityUnavailable)?;
        TokenService::load(
            store,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )
        .await
        .map(|svc| svc.with_catalog_endpoint(catalog_endpoint))
    }

    /// Test-only identity service seeded with the deterministic bootstrap
    /// universe plus a user that holds no role assignment on any project.
    /// Used to prove an authorization-filtered project listing answers with an
    /// empty set for an identity that can reach no project, instead of falling
    /// back to the stored project universe.
    pub async fn test_service_with_unassigned_user(
        catalog_endpoint: &str,
        user_id: &str,
        user_name: &str,
        password: &str,
    ) -> Result<TokenService, AuthError> {
        let store = Arc::new(
            o3k_store::testkit::open_memory()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?,
        );
        seed_identity_defaults(
            store.as_ref(),
            &BootstrapConfig {
                catalog_endpoint: catalog_endpoint.to_owned(),
                bootstrap_password: Secret::new("password".to_owned()),
                cinder_password: Some(Secret::new("password".to_owned())),
                cinder_endpoint: Some("http://127.0.0.1:8776".to_owned()),
                pbkdf2_iterations: 1_000,
                extra_projects: Vec::new(),
            },
        )
        .await
        .map_err(|_| AuthError::IdentityUnavailable)?;
        let hash = PasswordHash::derive_with_iterations(password, 1_000)
            .map_err(|_| AuthError::IdentityUnavailable)?;
        store
            .insert_keystone_user(&o3k_store::KeystoneUserRecord {
                id: user_id.to_owned(),
                domain_id: "default".to_owned(),
                name: user_name.to_owned(),
                password_hash: hash.encoded().to_owned(),
                email: None,
                enabled: true,
                created_at: now_rfc3339(),
            })
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        TokenService::load(
            store,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )
        .await
        .map(|svc| svc.with_catalog_endpoint(catalog_endpoint))
    }

    /// A password authentication request for the bootstrap administrator in
    /// the bootstrap project.
    pub fn admin_request(password: &str) -> TokenRequest {
        TokenRequest {
            auth: Auth {
                identity: Identity {
                    methods: vec!["password".to_owned()],
                    token: None,
                    password: Some(PasswordIdentity {
                        user: UserReference {
                            id: None,
                            name: Some("admin".to_owned()),
                            domain: None,
                            password: password.to_owned(),
                        },
                    }),
                },
                scope: Some(ScopeRequest::Structured(StructuredScope {
                    project: Some(ProjectReference {
                        id: None,
                        name: Some("admin".to_owned()),
                        domain: None,
                    }),
                })),
            },
        }
    }

    /// A token re-authentication request exchanging an existing token for a
    /// freshly issued one (Keystone `methods: ["token"]`; used by Cinder's
    /// Nova client and service_auth).
    pub fn token_request(token: &str) -> TokenRequest {
        TokenRequest {
            auth: Auth {
                identity: Identity {
                    methods: vec!["token".to_owned()],
                    token: Some(TokenIdentity {
                        id: token.to_owned(),
                    }),
                    password: None,
                },
                scope: Some(ScopeRequest::Structured(StructuredScope {
                    project: Some(ProjectReference {
                        id: None,
                        name: Some("admin".to_owned()),
                        domain: None,
                    }),
                })),
            },
        }
    }

    /// A password authentication request for the Cinder service user scoped
    /// to the bootstrap project.
    pub fn cinder_service_request(password: &str) -> TokenRequest {
        TokenRequest {
            auth: Auth {
                identity: Identity {
                    methods: vec!["password".to_owned()],
                    token: None,
                    password: Some(PasswordIdentity {
                        user: UserReference {
                            id: None,
                            name: Some("cinder".to_owned()),
                            domain: None,
                            password: password.to_owned(),
                        },
                    }),
                },
                scope: Some(ScopeRequest::Structured(StructuredScope {
                    project: Some(ProjectReference {
                        id: None,
                        name: Some("admin".to_owned()),
                        domain: None,
                    }),
                })),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use o3k_kernel::{PrincipalKind, ScopeKind};

    fn service_with_snapshot() -> Result<TokenService, AuthError> {
        let mut snapshot = IdentitySnapshot {
            domains: vec![SnapshotDomain {
                id: "default".to_owned(),
                name: "Default".to_owned(),
                enabled: true,
            }],
            projects: vec![
                SnapshotProject {
                    id: "eba29e2d-53de-461d-ae91-ede7402713cb".to_owned(),
                    domain_id: "default".to_owned(),
                    name: "admin".to_owned(),
                    enabled: true,
                },
                SnapshotProject {
                    id: "service-project".to_owned(),
                    domain_id: "default".to_owned(),
                    name: "service".to_owned(),
                    enabled: true,
                },
                SnapshotProject {
                    id: "other-project".to_owned(),
                    domain_id: "default".to_owned(),
                    name: "other".to_owned(),
                    enabled: true,
                },
            ],
            users: vec![
                SnapshotUser {
                    id: "bootstrap-user".to_owned(),
                    domain_id: "default".to_owned(),
                    name: "admin".to_owned(),
                    password_hash: PasswordHash::derive_with_iterations_for_testing(
                        "password", 1_000,
                    )?,
                    enabled: true,
                },
                SnapshotUser {
                    id: "cinder".to_owned(),
                    domain_id: "default".to_owned(),
                    name: "cinder".to_owned(),
                    password_hash: PasswordHash::derive_with_iterations_for_testing(
                        "password", 1_000,
                    )?,
                    enabled: true,
                },
                SnapshotUser {
                    id: "disabled-user".to_owned(),
                    domain_id: "default".to_owned(),
                    name: "disabled".to_owned(),
                    password_hash: PasswordHash::derive_with_iterations_for_testing(
                        "password", 1_000,
                    )?,
                    enabled: false,
                },
            ],
            roles: vec![
                SnapshotRole {
                    id: "admin".to_owned(),
                    name: "admin".to_owned(),
                },
                SnapshotRole {
                    id: "member".to_owned(),
                    name: "member".to_owned(),
                },
                SnapshotRole {
                    id: "reader".to_owned(),
                    name: "reader".to_owned(),
                },
                SnapshotRole {
                    id: "service".to_owned(),
                    name: "service".to_owned(),
                },
            ],
            assignments: vec![
                SnapshotAssignment {
                    user_id: "bootstrap-user".to_owned(),
                    project_id: "eba29e2d-53de-461d-ae91-ede7402713cb".to_owned(),
                    role_id: "admin".to_owned(),
                },
                SnapshotAssignment {
                    user_id: "bootstrap-user".to_owned(),
                    project_id: "eba29e2d-53de-461d-ae91-ede7402713cb".to_owned(),
                    role_id: "member".to_owned(),
                },
                SnapshotAssignment {
                    user_id: "cinder".to_owned(),
                    project_id: "service-project".to_owned(),
                    role_id: "service".to_owned(),
                },
                SnapshotAssignment {
                    user_id: "cinder".to_owned(),
                    project_id: "eba29e2d-53de-461d-ae91-ede7402713cb".to_owned(),
                    role_id: "service".to_owned(),
                },
            ],
            federated_bindings: vec![SnapshotFederatedBinding {
                trusted_issuer_id: "issuer-a".to_owned(),
                issuer: "https://idp.example.test".to_owned(),
                subject: "alice".to_owned(),
                principal_id: "bootstrap-user".to_owned(),
                principal_type: "user".to_owned(),
                enabled: true,
            }],
            operator_assignments: vec![SnapshotOperatorAssignment {
                user_id: "bootstrap-user".to_owned(),
                profile: "operator-console".to_owned(),
                enabled: true,
            }],
            credentials: Vec::new(),
            services: vec![
                SnapshotService {
                    id: "identity".to_owned(),
                    name: "identity".to_owned(),
                    service_type: "identity".to_owned(),
                    enabled: true,
                },
                SnapshotService {
                    id: "cinder".to_owned(),
                    name: "cinder".to_owned(),
                    service_type: "volumev3".to_owned(),
                    enabled: true,
                },
            ],
            endpoints: vec![
                SnapshotEndpoint {
                    id: "endpoint-identity".to_owned(),
                    service_id: "identity".to_owned(),
                    url: "http://127.0.0.1:8080/v3".to_owned(),
                    interface: "public".to_owned(),
                    region: "RegionOne".to_owned(),
                    enabled: true,
                },
                SnapshotEndpoint {
                    id: "endpoint-cinder".to_owned(),
                    service_id: "cinder".to_owned(),
                    url: "http://127.0.0.1:8776/v3/{project_id}".to_owned(),
                    interface: "public".to_owned(),
                    region: "RegionOne".to_owned(),
                    enabled: true,
                },
            ],
            regions: vec![SnapshotRegion {
                id: "RegionOne".to_owned(),
                enabled: true,
            }],
        };
        // Deterministic ordering is required for response comparisons.
        snapshot.services.sort_by(|a, b| a.id.cmp(&b.id));
        snapshot.endpoints.sort_by(|a, b| a.id.cmp(&b.id));
        TokenService::from_snapshot(
            snapshot,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )
    }

    fn admin_request() -> TokenRequest {
        testkit::admin_request("password")
    }

    fn alice_identity() -> oidc::ValidatedExternalIdentity {
        oidc::ValidatedExternalIdentity {
            trusted_issuer_id: "issuer-a".to_owned(),
            issuer: "https://idp.example.test".to_owned(),
            subject: "alice".to_owned(),
            expires_at: u64::MAX,
        }
    }

    #[test]
    fn federated_scope_discovery_is_principal_specific_and_id_based() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let alice_scopes = service.discover_federated_scopes(&alice_identity())?;
        assert_eq!(alice_scopes.len(), 1);
        assert_eq!(alice_scopes[0].id, "eba29e2d-53de-461d-ae91-ede7402713cb");
        assert_eq!(alice_scopes[0].kind, ScopeKind::Project);
        assert!(alice_scopes[0].can_request_token);

        let mut bob = service.snapshot().clone();
        bob.projects.push(SnapshotProject {
            id: "project-b".to_owned(),
            domain_id: "default".to_owned(),
            name: "admin".to_owned(),
            enabled: true,
        });
        bob.users.push(SnapshotUser {
            id: "bob".to_owned(),
            domain_id: "default".to_owned(),
            name: "Bob".to_owned(),
            password_hash: PasswordHash::derive_with_iterations_for_testing("unused", 1_000)?,
            enabled: true,
        });
        bob.assignments.push(SnapshotAssignment {
            user_id: "bob".to_owned(),
            project_id: "project-b".to_owned(),
            role_id: "member".to_owned(),
        });
        bob.federated_bindings.push(SnapshotFederatedBinding {
            trusted_issuer_id: "issuer-a".to_owned(),
            issuer: "https://idp.example.test".to_owned(),
            subject: "bob".to_owned(),
            principal_id: "bob".to_owned(),
            principal_type: "user".to_owned(),
            enabled: true,
        });
        let bob_service = TokenService::from_snapshot(
            bob,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        let bob_scopes =
            bob_service.discover_federated_scopes(&oidc::ValidatedExternalIdentity {
                trusted_issuer_id: "issuer-a".to_owned(),
                issuer: "https://idp.example.test".to_owned(),
                subject: "bob".to_owned(),
                expires_at: u64::MAX,
            })?;
        assert_eq!(
            bob_scopes
                .iter()
                .map(|scope| scope.id.as_str())
                .collect::<Vec<_>>(),
            ["project-b"]
        );
        assert_eq!(bob_scopes[0].name.as_deref(), Some("admin"));
        assert!(
            bob_service
                .authorize_federated_scope(&alice_identity(), "project-b")
                .is_err()
        );
        assert!(
            bob_service
                .authorize_federated_scope(&alice_identity(), "missing-project")
                .is_err()
        );
        assert!(
            alice_scopes
                .iter()
                .all(|scope| scope.kind != ScopeKind::Domain && scope.kind != ScopeKind::System)
        );
        Ok(())
    }

    #[test]
    fn federated_rescoping_rechecks_disabled_and_removed_assignments() -> Result<(), AuthError> {
        let mut snapshot = service_with_snapshot()?.snapshot().clone();
        let project_id = "eba29e2d-53de-461d-ae91-ede7402713cb";
        let identity = alice_identity();
        let Some(project) = snapshot
            .projects
            .iter_mut()
            .find(|project| project.id == project_id)
        else {
            return Err(AuthError::InvalidRequest);
        };
        project.enabled = false;
        let disabled = TokenService::from_snapshot(
            snapshot.clone(),
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        assert!(disabled.discover_federated_scopes(&identity)?.is_empty());
        assert!(matches!(
            disabled.authorize_federated_scope(&identity, project_id),
            Err(AuthError::Unauthorized)
        ));

        snapshot
            .projects
            .iter_mut()
            .find(|project| project.id == project_id)
            .ok_or(AuthError::InvalidRequest)?
            .enabled = true;
        snapshot
            .assignments
            .retain(|assignment| assignment.project_id != project_id);
        let stale = TokenService::from_snapshot(
            snapshot,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        assert!(stale.discover_federated_scopes(&identity)?.is_empty());
        assert!(matches!(
            stale.authorize_federated_scope(&identity, project_id),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    #[test]
    fn federated_exchange_issues_native_context_with_external_lifetime() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let mut identity = alice_identity();
        identity.expires_at = 1_200;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let project_id = "eba29e2d-53de-461d-ae91-ede7402713cb";
        let (token, response) = service.issue_federated(&identity, project_id, now)?;
        let verified = service.verify(&token, now)?;
        assert_eq!(verified.user_id, "bootstrap-user");
        assert_eq!(verified.scope, TokenScope::Project(project_id.to_owned()));
        assert_eq!(verified.expires, 1_200);
        assert_eq!(verified.method, "federated");
        assert_eq!(response.token.methods, ["federated"]);
        let context = service.auth_context(&token, now)?;
        assert_eq!(context.principal().id().as_str(), "bootstrap-user");
        assert_eq!(context.effective_scope().id().as_str(), project_id);
        assert_eq!(context.expires_at(), 1_200);

        identity.expires_at = 1_000;
        assert!(matches!(
            service.issue_federated(&identity, project_id, now),
            Err(AuthError::Unauthorized)
        ));
        assert!(matches!(
            service.issue_federated(&alice_identity(), "missing-project", now),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    #[test]
    fn federated_system_exchange_requires_explicit_operator_assignment() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let mut identity = alice_identity();
        identity.expires_at = 1_200;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, response) = service.issue_federated_system(&identity, now)?;
        let verified = service.verify(&token, now)?;
        assert_eq!(verified.user_id, "bootstrap-user");
        assert_eq!(verified.scope, TokenScope::System);
        assert_eq!(verified.expires, 1_200);
        assert!(response.token.project().is_none());
        assert_eq!(response.token.system().map(|system| system.all), Some(true));
        assert_eq!(
            response
                .token
                .roles()
                .iter()
                .map(|role| role.name.as_str())
                .collect::<Vec<_>>(),
            ["operator"]
        );
        assert_eq!(response.token.user.domain.id, "default");
        assert_eq!(response.token.user.domain.name, "Default");
        assert!(response.token.catalog().is_empty());

        let context = service.auth_context(&token, now)?;
        assert_eq!(context.principal().id().as_str(), "bootstrap-user");
        assert_eq!(context.principal().kind(), PrincipalKind::User);
        assert_eq!(context.effective_scope().kind(), ScopeKind::System);
        assert_eq!(context.effective_scope().id().as_str(), "system");
        assert_eq!(context.roles(), &["operator"]);

        let mut no_operator = service.snapshot().clone();
        no_operator.operator_assignments.clear();
        let no_operator = TokenService::from_snapshot(
            no_operator,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        assert!(matches!(
            no_operator.issue_federated_system(&identity, now),
            Err(AuthError::Unauthorized)
        ));

        let mut service_binding = service.snapshot().clone();
        service_binding.federated_bindings[0].principal_id = "cinder".to_owned();
        service_binding.federated_bindings[0].principal_type = "service".to_owned();
        service_binding
            .operator_assignments
            .push(SnapshotOperatorAssignment {
                user_id: "cinder".to_owned(),
                profile: "operator-console".to_owned(),
                enabled: true,
            });
        let service_binding = TokenService::from_snapshot(
            service_binding,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        assert!(matches!(
            service_binding.issue_federated_system(&identity, now),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn disabled_default_domain_rejects_system_password_and_federated_operator_auth()
    -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = service
            .issue_password_system("bootstrap-user", "password", now, Duration::from_secs(900))
            .await?;
        assert_eq!(service.verify(&token, now)?.user_id, "bootstrap-user");
        let (reauth_token, reauth_response) = service.reauthenticate_system(&token, now)?;
        let reauth_verified = service.verify(&reauth_token, now)?;
        assert_eq!(reauth_verified.scope, TokenScope::System);
        assert_eq!(reauth_verified.method, "token");
        assert!(reauth_response.token.project().is_none());
        assert_eq!(
            reauth_response.token.system().map(|system| system.all),
            Some(true)
        );
        assert_eq!(
            reauth_response
                .token
                .roles()
                .iter()
                .map(|role| role.name.as_str())
                .collect::<Vec<_>>(),
            ["operator"]
        );

        let mut snapshot = service.snapshot().clone();
        snapshot
            .domains
            .iter_mut()
            .find(|domain| domain.id == "default")
            .ok_or(AuthError::InvalidRequest)?
            .enabled = false;
        let disabled = TokenService::from_snapshot(
            snapshot,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        assert!(matches!(
            disabled.verify(&token, now),
            Err(AuthError::InvalidToken)
        ));
        assert!(matches!(
            disabled.reauthenticate_system(&token, now),
            Err(AuthError::InvalidToken)
        ));
        assert!(matches!(
            disabled
                .issue_password_system("bootstrap-user", "password", now, Duration::from_secs(900),)
                .await,
            Err(AuthError::Unauthorized)
        ));
        assert!(matches!(
            disabled.authorize_federated_system(&alice_identity()),
            Err(AuthError::Unauthorized)
        ));
        assert!(matches!(
            disabled.issue_federated_system(&alice_identity(), now),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    fn admin_scoped_request(project_name: &str) -> TokenRequest {
        TokenRequest {
            auth: Auth {
                identity: Identity {
                    methods: vec!["password".to_owned()],
                    token: None,
                    password: Some(PasswordIdentity {
                        user: UserReference {
                            id: None,
                            name: Some("admin".to_owned()),
                            domain: None,
                            password: "password".to_owned(),
                        },
                    }),
                },
                scope: Some(ScopeRequest::Structured(StructuredScope {
                    project: Some(ProjectReference {
                        id: None,
                        name: Some(project_name.to_owned()),
                        domain: None,
                    }),
                })),
            },
        }
    }

    #[test]
    fn password_scope_issues_and_verifies_token() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, response) = service.issue(&admin_request(), now)?;
        assert!(token.split('.').count() == 3);
        assert_eq!(
            response.token.project().map(|project| project.id.as_str()),
            Some("eba29e2d-53de-461d-ae91-ede7402713cb")
        );
        assert_eq!(response.token.user.id, "bootstrap-user");
        assert_eq!(service.verify(&token, now)?.user_id, "bootstrap-user");
        Ok(())
    }

    fn unscoped_password_request(user_name: &str, password: &str) -> TokenRequest {
        TokenRequest {
            auth: Auth {
                identity: Identity {
                    methods: vec!["password".to_owned()],
                    token: None,
                    password: Some(PasswordIdentity {
                        user: UserReference {
                            id: None,
                            name: Some(user_name.to_owned()),
                            domain: None,
                            password: password.to_owned(),
                        },
                    }),
                },
                scope: None,
            },
        }
    }

    fn claims_of(token: &str) -> Result<serde_json::Value, AuthError> {
        let payload = token.split('.').nth(1).ok_or(AuthError::InvalidToken)?;
        let decoded = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| AuthError::InvalidToken)?;
        serde_json::from_slice(&decoded).map_err(|_| AuthError::InvalidToken)
    }

    #[test]
    fn scope_wire_shapes_parse_bounded() -> Result<(), AuthError> {
        let bare = r#"{"auth":{"identity":{"methods":["password"],"password":{"user":{"name":"admin","password":"password"}}}}}"#;
        let keyword = r#"{"auth":{"identity":{"methods":["password"],"password":{"user":{"name":"admin","password":"password"}}},"scope":"unscoped"}}"#;
        let empty_object = r#"{"auth":{"identity":{"methods":["password"],"password":{"user":{"name":"admin","password":"password"}}},"scope":{}}}"#;
        let project = r#"{"auth":{"identity":{"methods":["password"],"password":{"user":{"name":"admin","password":"password"}}},"scope":{"project":{"name":"admin"}}}}"#;
        let unsupported_keyword = r#"{"auth":{"identity":{"methods":["password"],"password":{"user":{"name":"admin","password":"password"}}},"scope":"domain"}}"#;

        for body in [bare, keyword, empty_object] {
            let request: TokenRequest =
                serde_json::from_str(body).map_err(|_| AuthError::InvalidRequest)?;
            assert!(
                request
                    .auth
                    .scope
                    .as_ref()
                    .and_then(ScopeRequest::project)
                    .is_none(),
                "{body} must parse as an unscoped request"
            );
        }
        let request: TokenRequest =
            serde_json::from_str(project).map_err(|_| AuthError::InvalidRequest)?;
        assert!(
            request
                .auth
                .scope
                .as_ref()
                .and_then(ScopeRequest::project)
                .is_some()
        );
        assert!(serde_json::from_str::<TokenRequest>(unsupported_keyword).is_err());
        Ok(())
    }

    #[test]
    fn unscoped_password_issue_and_verify_round_trip() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, response) =
            service.issue(&unscoped_password_request("admin", "password"), now)?;
        let verified = service.verify(&token, now)?;
        assert_eq!(verified.user_id, "bootstrap-user");
        assert_eq!(verified.scope, TokenScope::Unscoped);
        assert_eq!(response.token.user.id, "bootstrap-user");
        assert_eq!(response.token.methods, ["password"]);
        assert!(response.token.project().is_none());
        assert!(response.token.roles().is_empty());
        assert!(response.token.catalog().is_empty());
        Ok(())
    }

    #[test]
    fn unscoped_password_auth_requires_no_role_assignment() -> Result<(), AuthError> {
        let mut snapshot = service_with_snapshot()?.snapshot().clone();
        snapshot.users.push(SnapshotUser {
            id: "roleless-user".to_owned(),
            domain_id: "default".to_owned(),
            name: "roleless".to_owned(),
            password_hash: PasswordHash::derive_with_iterations_for_testing("password", 1_000)?,
            enabled: true,
        });
        let service = TokenService::from_snapshot(
            snapshot,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = service.issue(&unscoped_password_request("roleless", "password"), now)?;
        assert_eq!(service.verify(&token, now)?.user_id, "roleless-user");
        assert!(service.authorized_projects("roleless-user").is_empty());
        Ok(())
    }

    #[test]
    fn unscoped_token_auth_context_is_unauthorized() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = service.issue(&unscoped_password_request("admin", "password"), now)?;
        assert_eq!(
            service.auth_context(&token, now),
            Err(AuthError::Unauthorized)
        );
        Ok(())
    }

    #[test]
    fn unscoped_claims_omit_project_key() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = service.issue(&unscoped_password_request("admin", "password"), now)?;
        let claims = claims_of(&token)?;
        assert_eq!(claims["sub"], "bootstrap-user");
        assert_eq!(claims["scope"], "unscoped");
        assert!(claims.get("project").is_none());
        let body = serde_json::to_value(TokenResponse {
            token: service.verify_details(&token, now)?.token,
        })
        .map_err(|_| AuthError::InvalidRequest)?;
        for absent in ["project", "roles", "catalog"] {
            assert!(
                body["token"].get(absent).is_none(),
                "unscoped token body must not contain {absent}: {body}"
            );
        }
        Ok(())
    }

    #[test]
    fn scoped_claims_still_carry_project_key() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = service.issue(&admin_request(), now)?;
        let claims = claims_of(&token)?;
        assert_eq!(claims["scope"], "project");
        assert_eq!(claims["project"], "eba29e2d-53de-461d-ae91-ede7402713cb");
        let verified = service.verify(&token, now)?;
        assert_eq!(
            verified.scope,
            TokenScope::Project("eba29e2d-53de-461d-ae91-ede7402713cb".to_owned())
        );
        Ok(())
    }

    #[test]
    fn project_scoped_system_project_is_never_system_authority() -> Result<(), AuthError> {
        let mut snapshot = service_with_snapshot()?.snapshot().clone();
        snapshot.projects.push(SnapshotProject {
            id: "system".to_owned(),
            domain_id: "default".to_owned(),
            name: "system".to_owned(),
            enabled: true,
        });
        snapshot.assignments.push(SnapshotAssignment {
            user_id: "bootstrap-user".to_owned(),
            project_id: "system".to_owned(),
            role_id: "admin".to_owned(),
        });
        let service = TokenService::from_snapshot(
            snapshot,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let request: TokenRequest = serde_json::from_value(serde_json::json!({
            "auth": {
                "identity": {
                    "methods": ["password"],
                    "password": {"user": {"name": "admin", "password": "password"}}
                },
                "scope": {"project": {"name": "system"}}
            }
        }))
        .map_err(|_| AuthError::InvalidRequest)?;
        let (token, response) = service.issue(&request, now)?;
        let verified = service.verify(&token, now)?;
        assert_eq!(verified.scope, TokenScope::Project("system".to_owned()));
        assert_eq!(
            response.token.project().map(|project| project.id.as_str()),
            Some("system")
        );
        assert!(response.token.system().is_none());
        let context = service.auth_context(&token, now)?;
        assert_eq!(context.effective_scope().kind(), ScopeKind::Project);
        assert_eq!(context.effective_scope().id().as_str(), "system");
        assert!(!context.has_role("operator"));
        assert_eq!(context.roles(), &["admin".to_owned()]);

        // Legacy tokens that predate the explicit scope claim carry only a
        // project id. The literal `"system"` project id remains an ordinary
        // project even when a durable operator assignment also exists.
        let legacy = service.encode_token(&Claims {
            sub: "bootstrap-user".to_owned(),
            scope: None,
            project: Some("system".to_owned()),
            issued: 1_000,
            expires: 4_600,
            token_id: "legacy-system-project".to_owned(),
            method: "password".to_owned(),
        })?;
        let legacy_verified = service.verify(&legacy, now)?;
        assert_eq!(
            legacy_verified.scope,
            TokenScope::Project("system".to_owned())
        );
        let legacy_context = service.auth_context(&legacy, now)?;
        assert_eq!(legacy_context.effective_scope().kind(), ScopeKind::Project);
        assert!(!legacy_context.has_role("operator"));

        // Removing the durable project row rejects the project-scoped token
        // instead of falling back to system sentinel behavior.
        let mut without_project = service.snapshot().clone();
        without_project
            .projects
            .retain(|project| project.id != "system");
        let without_project = TokenService::from_snapshot(
            without_project,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        assert_eq!(
            without_project.verify(&token, now),
            Err(AuthError::InvalidToken)
        );
        assert_eq!(
            without_project.verify(&legacy, now),
            Err(AuthError::InvalidToken)
        );
        Ok(())
    }

    #[test]
    fn explicit_claim_scope_mismatches_and_unknown_scope_fail_closed() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let project_id = "eba29e2d-53de-461d-ae91-ede7402713cb";
        let malformed = [
            Claims {
                sub: "bootstrap-user".to_owned(),
                scope: Some(ClaimScope::System),
                project: Some(project_id.to_owned()),
                issued: 1_000,
                expires: 4_600,
                token_id: "system-with-project".to_owned(),
                method: "federated".to_owned(),
            },
            Claims {
                sub: "bootstrap-user".to_owned(),
                scope: Some(ClaimScope::Project),
                project: None,
                issued: 1_000,
                expires: 4_600,
                token_id: "project-without-project".to_owned(),
                method: "password".to_owned(),
            },
            Claims {
                sub: "bootstrap-user".to_owned(),
                scope: Some(ClaimScope::Unscoped),
                project: Some(project_id.to_owned()),
                issued: 1_000,
                expires: 4_600,
                token_id: "unscoped-with-project".to_owned(),
                method: "password".to_owned(),
            },
        ];
        for claims in malformed {
            let token = service.encode_token(&claims)?;
            assert_eq!(
                service.verify(&token, now),
                Err(AuthError::InvalidToken),
                "malformed claims should fail closed: {claims:?}"
            );
        }
        let unknown_scope = Claims {
            sub: "bootstrap-user".to_owned(),
            scope: None,
            project: Some(project_id.to_owned()),
            issued: 1_000,
            expires: 4_600,
            token_id: "unknown-scope".to_owned(),
            method: "password".to_owned(),
        };
        let mut payload =
            serde_json::to_value(&unknown_scope).map_err(|_| AuthError::InvalidRequest)?;
        payload["scope"] = serde_json::Value::String("domain".to_owned());
        let active_key = service.signing_key.clone();
        let token = encode(
            &jwt_header(&active_key),
            &payload,
            &EncodingKey::from_secret(active_key.expose().as_bytes()),
        )
        .map_err(|_| AuthError::InvalidRequest)?;
        assert_eq!(service.verify(&token, now), Err(AuthError::InvalidToken));
        Ok(())
    }

    #[test]
    fn unscoped_token_requires_an_enabled_user() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = service.issue(&unscoped_password_request("admin", "password"), now)?;

        let mut snapshot = service.snapshot().clone();
        snapshot
            .users
            .iter_mut()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::InvalidRequest)?
            .enabled = false;
        let disabled = TokenService::from_snapshot(
            snapshot,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        assert_eq!(disabled.verify(&token, now), Err(AuthError::InvalidToken));
        Ok(())
    }

    #[test]
    fn authorized_projects_follow_role_assignments() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let projects = service.authorized_projects("bootstrap-user");
        assert_eq!(
            projects
                .iter()
                .map(|project| project.id.as_str())
                .collect::<Vec<_>>(),
            ["eba29e2d-53de-461d-ae91-ede7402713cb"]
        );
        assert_eq!(projects[0].name, "admin");
        assert_eq!(projects[0].domain_id, "default");
        assert!(projects[0].enabled);
        // The Cinder service identity's projects never leak into another user.
        assert_eq!(
            service
                .authorized_projects("cinder")
                .iter()
                .map(|project| project.id.as_str())
                .collect::<Vec<_>>(),
            ["eba29e2d-53de-461d-ae91-ede7402713cb", "service-project"]
        );
        Ok(())
    }

    #[test]
    fn token_reauthentication_issues_a_fresh_token() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (presented, _) = service.issue(&admin_request(), now)?;
        let (reissued, response) = service.issue(&testkit::token_request(&presented), now)?;
        assert_ne!(reissued, presented);
        assert_eq!(response.token.user.id, "bootstrap-user");
        assert_eq!(
            response.token.project().map(|project| project.id.as_str()),
            Some("eba29e2d-53de-461d-ae91-ede7402713cb")
        );
        // The freshly issued token is valid and carries the same identity.
        assert_eq!(service.verify(&reissued, now)?.user_id, "bootstrap-user");
        Ok(())
    }

    #[test]
    fn token_reauthentication_rejects_invalid_tokens() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        assert!(matches!(
            service.issue(&testkit::token_request("not-a-real-token"), now),
            Err(AuthError::InvalidToken)
        ));
        // A missing token identity is an invalid request.
        let malformed = TokenRequest {
            auth: Auth {
                identity: Identity {
                    methods: vec!["token".to_owned()],
                    token: None,
                    password: None,
                },
                scope: Some(ScopeRequest::Structured(StructuredScope {
                    project: Some(ProjectReference {
                        id: None,
                        name: Some("admin".to_owned()),
                        domain: None,
                    }),
                })),
            },
        };
        assert!(matches!(
            service.issue(&malformed, now),
            Err(AuthError::InvalidRequest)
        ));
        Ok(())
    }

    #[test]
    fn catalog_is_generated_from_durable_endpoint_records() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (_, response) = service.issue(&admin_request(), now)?;
        let urls: Vec<(String, String)> = response
            .token
            .catalog()
            .iter()
            .map(|item| (item.service_type.clone(), item.endpoints[0].url.clone()))
            .collect();
        assert_eq!(
            urls,
            vec![
                ("identity".to_owned(), "http://127.0.0.1:8080/v3".to_owned()),
                (
                    "volumev3".to_owned(),
                    "http://127.0.0.1:8776/v3/eba29e2d-53de-461d-ae91-ede7402713cb".to_owned()
                ),
            ]
        );
        Ok(())
    }

    #[test]
    fn canonical_catalog_enumerates_projections_and_gates_unavailable_cinder()
    -> Result<(), AuthError> {
        let mut canonical = o3k_kernel::ManifestRegistry::new();
        canonical
            .register_external_service(
                "database",
                "database",
                o3k_kernel::ServiceLifecycleState::Ready,
            )
            .map_err(|_| AuthError::InvalidRequest)?;
        canonical
            .register_external_service(
                "cinder",
                "cinder",
                o3k_kernel::ServiceLifecycleState::NotReady,
            )
            .map_err(|_| AuthError::InvalidRequest)?;
        for (service_id, service_type, url) in [
            (
                "database",
                "database",
                "http://127.0.0.1/database/{project_id}",
            ),
            (
                "cinder",
                "volumev3",
                "http://127.0.0.1:8776/v3/{project_id}",
            ),
        ] {
            canonical
                .register_projection(o3k_kernel::OpenStackCompatibilityProjection {
                    service_id: service_id.to_owned(),
                    service_type: service_type.to_owned(),
                    service_name: Some(service_id.to_owned()),
                    enabled: true,
                    api_surfaces: vec![],
                    endpoints: vec![o3k_kernel::OpenStackEndpointTemplate {
                        interface: "public".to_owned(),
                        region: "RegionOne".to_owned(),
                        url_template: url.to_owned(),
                        enabled: true,
                    }],
                    capabilities: vec![],
                    evidence_profile: None,
                })
                .map_err(|_| AuthError::InvalidRequest)?;
        }
        let service = service_with_snapshot()?
            .with_manifest_registry(std::sync::Arc::new(std::sync::RwLock::new(canonical)));
        let (_, response) =
            service.issue(&admin_request(), UNIX_EPOCH + Duration::from_secs(1_000))?;
        assert!(
            response
                .token
                .catalog()
                .iter()
                .any(|entry| entry.service_type == "database")
        );
        assert!(
            !response
                .token
                .catalog()
                .iter()
                .any(|entry| entry.service_type == "volumev3")
        );
        Ok(())
    }

    #[tokio::test]
    async fn catalog_advertises_identity_under_all_interfaces() -> Result<(), AuthError> {
        // Cinder's keystonemiddleware (keystoneauth1) negotiates the catalog by
        // interface and defaults to internal; if it is absent it raises
        // EndpointNotFound and every Cinder API request fails with HTTP 500.
        // This validates the production seed path (seed_identity_defaults),
        // which must advertise public, internal, and admin interfaces.
        let service = testkit::test_service("http://127.0.0.1:8080").await?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (_, response) = service.issue(&admin_request(), now)?;
        let identity = response
            .token
            .catalog()
            .iter()
            .find(|item| item.service_type == "identity")
            .ok_or(AuthError::InvalidToken)?;
        let interfaces: Vec<&str> = identity
            .endpoints
            .iter()
            .map(|endpoint| endpoint.interface.as_str())
            .collect();
        for required in ["public", "internal", "admin"] {
            assert!(
                interfaces.contains(&required),
                "identity catalog must advertise the {required} interface; got {interfaces:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn disabled_user_cannot_authenticate() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let request = TokenRequest {
            auth: Auth {
                identity: Identity {
                    methods: vec!["password".to_owned()],
                    token: None,
                    password: Some(PasswordIdentity {
                        user: UserReference {
                            id: None,
                            name: Some("disabled".to_owned()),
                            domain: None,
                            password: "password".to_owned(),
                        },
                    }),
                },
                scope: Some(ScopeRequest::Structured(StructuredScope {
                    project: Some(ProjectReference {
                        id: None,
                        name: Some("admin".to_owned()),
                        domain: None,
                    }),
                })),
            },
        };
        assert!(matches!(
            service.issue(&request, UNIX_EPOCH),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    #[test]
    fn invalid_password_is_not_accepted() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        assert!(matches!(
            service.issue(
                &TokenRequest {
                    auth: Auth {
                        identity: Identity {
                            methods: vec!["password".to_owned()],
                            token: None,
                            password: Some(PasswordIdentity {
                                user: UserReference {
                                    id: None,
                                    name: Some("admin".to_owned()),
                                    domain: None,
                                    password: "wrong".to_owned(),
                                },
                            }),
                        },
                        scope: Some(ScopeRequest::Structured(StructuredScope {
                            project: Some(ProjectReference {
                                id: None,
                                name: Some("admin".to_owned()),
                                domain: None,
                            }),
                        })),
                    },
                },
                UNIX_EPOCH,
            ),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    #[test]
    fn cross_project_scoping_fails_closed() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        // The bootstrap user has no role in the "other" project.
        assert!(matches!(
            service.issue(&admin_scoped_request("other"), UNIX_EPOCH),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    #[test]
    fn expired_token_is_rejected() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = service.issue(&admin_request(), now)?;
        assert_eq!(
            service.verify(&token, now + Duration::from_secs(3600)),
            Err(AuthError::ExpiredToken)
        );
        Ok(())
    }

    #[test]
    fn malformed_and_tampered_tokens_are_rejected() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = service.issue(&admin_request(), now)?;
        assert_eq!(
            service.verify("not-a-token", now),
            Err(AuthError::InvalidToken)
        );
        let mut parts: Vec<&str> = token.split('.').collect();
        parts[1] = "tampered";
        assert_eq!(
            service.verify(&parts.join("."), now),
            Err(AuthError::InvalidToken)
        );
        let mut tampered_signature: Vec<&str> = token.split('.').collect();
        tampered_signature[2] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            service.verify(&tampered_signature.join("."), now),
            Err(AuthError::InvalidToken)
        );
        Ok(())
    }

    #[test]
    fn issued_tokens_are_hs256_jwt_with_signing_key_kid() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = service.issue(&admin_request(), now)?;
        let header = decode_header(&token).map_err(|_| AuthError::InvalidToken)?;
        assert_eq!(header.alg, Algorithm::HS256);
        assert_eq!(header.typ.as_deref(), Some("JWT"));
        let expected_kid = signing_key_id(&service.signing_key);
        assert_eq!(header.kid.as_deref(), Some(expected_kid.as_str()));
        assert!(expected_kid.starts_with("sha256:"));
        assert!(!expected_kid.contains(service.signing_key.expose()));
        assert_eq!(service.verify(&token, now)?.user_id, "bootstrap-user");
        Ok(())
    }

    #[test]
    fn jwt_rejects_none_wrong_alg_missing_or_wrong_kid_and_wrong_key() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let claims = Claims {
            sub: "bootstrap-user".to_owned(),
            scope: Some(ClaimScope::Project),
            project: Some("eba29e2d-53de-461d-ae91-ede7402713cb".to_owned()),
            issued: 1_000,
            expires: 4_600,
            token_id: "test-token-id".to_owned(),
            method: "password".to_owned(),
        };
        let payload = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims).map_err(|_| AuthError::InvalidRequest)?);

        // alg:none is never accepted, even with a structurally valid payload.
        let none_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        assert_eq!(
            service.verify(&format!("{none_header}.{payload}."), now),
            Err(AuthError::InvalidToken)
        );

        let active_key = service.signing_key.clone();
        let active_kid = signing_key_id(&active_key);

        // Wrong HMAC algorithm.
        let mut hs384 = JwtHeader::new(Algorithm::HS384);
        hs384.typ = Some("JWT".to_owned());
        hs384.kid = Some(active_kid.clone());
        let wrong_alg = encode(
            &hs384,
            &claims,
            &EncodingKey::from_secret(active_key.expose().as_bytes()),
        )
        .map_err(|_| AuthError::InvalidRequest)?;
        assert_eq!(
            service.verify(&wrong_alg, now),
            Err(AuthError::InvalidToken)
        );

        // Missing kid.
        let mut missing_kid = JwtHeader::new(Algorithm::HS256);
        missing_kid.typ = Some("JWT".to_owned());
        let token = encode(
            &missing_kid,
            &claims,
            &EncodingKey::from_secret(active_key.expose().as_bytes()),
        )
        .map_err(|_| AuthError::InvalidRequest)?;
        assert_eq!(service.verify(&token, now), Err(AuthError::InvalidToken));

        // Wrong kid signed by the active key.
        let mut wrong_kid = JwtHeader::new(Algorithm::HS256);
        wrong_kid.typ = Some("JWT".to_owned());
        wrong_kid.kid = Some("sha256:not-the-active-key".to_owned());
        let token = encode(
            &wrong_kid,
            &claims,
            &EncodingKey::from_secret(active_key.expose().as_bytes()),
        )
        .map_err(|_| AuthError::InvalidRequest)?;
        assert_eq!(service.verify(&token, now), Err(AuthError::InvalidToken));

        // Active kid claimed, but signed by a different key.
        let wrong_key = Secret::new("a-different-signing-key-with-at-least-32-bytes".to_owned());
        let token = encode(
            &jwt_header(&active_key),
            &claims,
            &EncodingKey::from_secret(wrong_key.expose().as_bytes()),
        )
        .map_err(|_| AuthError::InvalidRequest)?;
        assert_eq!(service.verify(&token, now), Err(AuthError::InvalidToken));

        // Oversized values are rejected before signature parsing.
        let mut oversized_claims = claims;
        oversized_claims.token_id = "x".repeat(MAX_TOKEN_LEN);
        let oversized = encode(
            &jwt_header(&active_key),
            &oversized_claims,
            &EncodingKey::from_secret(active_key.expose().as_bytes()),
        )
        .map_err(|_| AuthError::InvalidRequest)?;
        assert!(oversized.len() > MAX_TOKEN_LEN);
        assert_eq!(
            service.verify(&oversized, now),
            Err(AuthError::InvalidToken)
        );
        Ok(())
    }

    #[test]
    fn signing_key_rotation_accepts_previous_key_and_signs_with_active_key() -> Result<(), AuthError>
    {
        let snapshot = service_with_snapshot()?.snapshot().clone();
        let old_key = Secret::new("old-signing-key-material-with-at-least-32-bytes".to_owned());
        let new_key = Secret::new("new-signing-key-material-with-at-least-32-bytes".to_owned());
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let old_service = TokenService::from_snapshot(
            snapshot.clone(),
            old_key.clone(),
            Duration::from_secs(3600),
        )?;
        let (old_token, _) = old_service.issue(&admin_request(), now)?;
        let old_header = decode_header(&old_token).map_err(|_| AuthError::InvalidToken)?;
        assert_eq!(
            old_header.kid.as_deref(),
            Some(signing_key_id(&old_key).as_str())
        );

        let rotated = TokenService::from_snapshot_with_verification_keys(
            snapshot.clone(),
            new_key.clone(),
            vec![old_key.clone()],
            Duration::from_secs(3600),
        )?;
        assert_eq!(rotated.verify(&old_token, now)?.user_id, "bootstrap-user");
        assert_eq!(
            rotated.verify(&old_token, now + Duration::from_secs(3600)),
            Err(AuthError::ExpiredToken)
        );

        let (new_token, _) = rotated.issue(&admin_request(), now)?;
        let new_header = decode_header(&new_token).map_err(|_| AuthError::InvalidToken)?;
        assert_eq!(
            new_header.kid.as_deref(),
            Some(signing_key_id(&new_key).as_str())
        );
        assert_eq!(rotated.verify(&new_token, now)?.user_id, "bootstrap-user");
        assert_eq!(
            old_service.verify(&new_token, now),
            Err(AuthError::InvalidToken)
        );

        // Retiring the previous key removes acceptance of old tokens.
        let only_new = TokenService::from_snapshot(
            snapshot.clone(),
            new_key.clone(),
            Duration::from_secs(3600),
        )?;
        assert_eq!(
            only_new.verify(&old_token, now),
            Err(AuthError::InvalidToken)
        );

        // Every configured verification key must meet the same minimum
        // strength as the active signing key.
        assert!(matches!(
            TokenService::from_snapshot_with_verification_keys(
                snapshot,
                new_key,
                vec![Secret::new("short".to_owned())],
                Duration::from_secs(3600),
            ),
            Err(AuthError::WeakSigningKey)
        ));
        Ok(())
    }

    #[test]
    fn service_user_authentication_and_separation() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, response) = service.issue(&testkit::cinder_service_request("password"), now)?;
        assert_eq!(response.token.user.id, "cinder");
        assert_eq!(
            response.token.project().map(|project| project.id.as_str()),
            Some("eba29e2d-53de-461d-ae91-ede7402713cb")
        );
        let context = service.auth_context(&token, now)?;
        assert_eq!(context.principal().kind(), PrincipalKind::Service);
        assert_eq!(context.principal().id().as_str(), "cinder");
        assert_eq!(
            context.effective_scope().id().as_str(),
            "eba29e2d-53de-461d-ae91-ede7402713cb"
        );
        assert!(context.has_role("service"));
        assert!(!context.has_role("admin"));
        assert_eq!(context.issued_at(), 1000);
        assert!(!context.audit_id().is_empty());
        assert!(!context.request_id().is_empty());
        Ok(())
    }

    #[test]
    fn user_token_is_not_a_service_token() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = service.issue(&admin_request(), now)?;
        let context = service.auth_context(&token, now)?;
        assert_eq!(context.principal().kind(), PrincipalKind::User);
        assert_eq!(context.principal().id().as_str(), "bootstrap-user");
        assert_eq!(
            context.effective_scope().id().as_str(),
            "eba29e2d-53de-461d-ae91-ede7402713cb"
        );
        assert!(context.has_role("admin"));
        assert_eq!(context.issued_at(), 1000);
        assert!(!context.audit_id().is_empty());
        assert!(!context.request_id().is_empty());
        Ok(())
    }

    #[test]
    fn keystone_token_mapping_to_kernel_auth_context() -> Result<(), AuthError> {
        let service = service_with_snapshot()?;
        let now = UNIX_EPOCH + Duration::from_secs(2_000);
        let (token_str, response) = service.issue(&admin_request(), now)?;

        let auth_ctx = service.auth_context(&token_str, now)?;

        // 1. User Principal
        assert_eq!(auth_ctx.principal().kind(), PrincipalKind::User);
        assert_eq!(auth_ctx.principal().id().as_str(), &response.token.user.id);
        assert_eq!(auth_ctx.principal().name(), &response.token.user.name);

        // 2. Ownership Scope
        let project_id = response
            .token
            .project()
            .map(|project| project.id.as_str())
            .ok_or(AuthError::InvalidToken)?;
        assert_eq!(auth_ctx.effective_scope().id().as_str(), project_id);
        assert_eq!(auth_ctx.effective_scope().kind(), ScopeKind::Project);

        // 3. Roles
        assert!(auth_ctx.has_role("admin"));

        // 4. Timestamps & Audit
        assert_eq!(auth_ctx.issued_at(), 2000);
        assert_eq!(auth_ctx.expires_at(), 2000 + 3600);
        assert!(!auth_ctx.audit_id().is_empty());
        assert!(!auth_ctx.request_id().is_empty());

        // 5. No raw token stored
        let serialized = serde_json::to_string(&auth_ctx).map_err(|_| AuthError::InvalidRequest)?;
        assert!(!serialized.contains(&token_str));

        Ok(())
    }

    #[test]
    fn secret_and_password_hash_display_are_redacted() -> Result<(), AuthError> {
        let hash = PasswordHash::derive_with_iterations_for_testing("hunter2-password", 1_000)?;
        assert!(!format!("{hash:?}").contains("hunter2"));
        assert!(!format!("{hash}").contains("hunter2"));
        assert!(format!("{hash:?}").contains("redacted"));
        let secret = Secret::new("super-secret".to_owned());
        assert!(!format!("{secret:?}").contains("super-secret"));
        assert!(!format!("{secret}").contains("super-secret"));
        Ok(())
    }

    #[test]
    fn password_hash_round_trip_and_wrong_password() -> Result<(), AuthError> {
        assert_eq!(PasswordHash::ITERATIONS, 600_000);
        let hash = PasswordHash::derive("correct-password")?;
        assert!(hash.encoded().starts_with("pbkdf2-sha256$600000$"));
        assert!(!hash.needs_upgrade());
        assert!(hash.verify("correct-password"));
        assert!(!hash.verify("wrong-password"));
        Ok(())
    }

    #[test]
    fn legacy_pbkdf2_verifier_is_accepted_and_marked_for_upgrade() -> Result<(), AuthError> {
        let legacy = PasswordHash::from_encoded(
            "pbkdf2-sha256$1000$bGVnYWN5LXNhbHQtMTZieQ==$6JBt6kyQIREf/D6/nRbPwLzV57VQQM0oXMxo2dY/cdk="
                .to_owned(),
        );
        assert!(legacy.verify("legacy-password"));
        assert!(!legacy.verify("wrong-password"));
        assert_eq!(
            legacy.encoded(),
            "pbkdf2-sha256$1000$bGVnYWN5LXNhbHQtMTZieQ==$6JBt6kyQIREf/D6/nRbPwLzV57VQQM0oXMxo2dY/cdk="
        );
        assert!(legacy.needs_upgrade());

        let low = PasswordHash::derive_with_iterations_for_testing("low", 1_000)?;
        assert!(low.verify("low"));
        assert!(low.encoded().starts_with("pbkdf2-sha256$1000$"));
        assert!(low.needs_upgrade());

        // A verifier configured with stronger parameters is not downgraded.
        let strong = PasswordHash::from_encoded(format!(
            "pbkdf2-sha256$700000${}${}",
            BASE64.encode([1u8; PasswordHash::SALT_LEN]),
            BASE64.encode([2u8; PasswordHash::DK_LEN]),
        ));
        assert!(!strong.needs_upgrade());
        Ok(())
    }

    #[test]
    fn placeholder_password_hash_is_a_fail_closed_non_verifier() -> Result<(), AuthError> {
        let encoded = placeholder_password_hash();
        assert!(encoded.starts_with('!'));
        assert!(!encoded.starts_with("pbkdf2-sha256$"));
        let placeholder = PasswordHash::from_encoded(encoded.clone());
        assert!(placeholder.is_placeholder());
        assert!(!placeholder.is_verifiable());
        assert!(placeholder.parsed().is_none());
        assert!(!placeholder.needs_upgrade());
        assert!(!placeholder.verify(""));
        assert!(!placeholder.verify(&encoded));
        assert!(!placeholder.verify("password"));
        Ok(())
    }

    #[test]
    fn pbkdf2_sha256_matches_rfc6070_vector() -> Result<(), AuthError> {
        // PBKDF2-HMAC-SHA256 vector: password "password", salt "salt",
        // 1 iteration, dkLen 32 (cross-checked with hashlib.pbkdf2_hmac).
        let derived = pbkdf2_sha256(b"password", b"salt", 1, 32)?;
        let expected: Vec<u8> = vec![
            0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4,
            0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c,
            0xb7, 0x0b, 0xe1, 0x7b,
        ];
        assert_eq!(derived, expected);
        Ok(())
    }

    #[tokio::test]
    async fn successful_password_login_upgrades_legacy_verifier_durably() -> Result<(), AuthError> {
        let store = Arc::new(
            o3k_store::testkit::open_memory()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?,
        );
        seed_identity_defaults(
            store.as_ref(),
            &BootstrapConfig {
                catalog_endpoint: "http://127.0.0.1:8080".to_owned(),
                bootstrap_password: Secret::new("password".to_owned()),
                cinder_password: None,
                cinder_endpoint: None,
                pbkdf2_iterations: 1_000,
                extra_projects: Vec::new(),
            },
        )
        .await
        .map_err(|_| AuthError::IdentityUnavailable)?;
        let service = TokenService::load(
            store.clone(),
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )
        .await?;
        let initial = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash;
        assert!(initial.starts_with("pbkdf2-sha256$1000$"));

        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        // Failed login must not rewrite the durable verifier.
        assert!(matches!(
            service
                .issue_with_password_upgrade(&testkit::admin_request("wrong-password"), now)
                .await,
            Err(AuthError::Unauthorized)
        ));
        let after_failed = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash;
        assert_eq!(initial, after_failed);

        let (token, _) = service
            .issue_with_password_upgrade(&admin_request(), now)
            .await?;
        assert_eq!(service.verify(&token, now)?.user_id, "bootstrap-user");
        let upgraded = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash;
        assert!(upgraded.starts_with("pbkdf2-sha256$600000$"));
        assert_ne!(initial, upgraded);
        assert!(PasswordHash::from_encoded(upgraded.clone()).verify("password"));
        let snapshot_hash = service
            .snapshot()
            .users
            .iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash
            .encoded()
            .to_owned();
        assert_eq!(snapshot_hash, upgraded);

        // A second login succeeds against the upgraded snapshot verifier and
        // leaves the durable hash unchanged.
        let (second, _) = service
            .issue_with_password_upgrade(&admin_request(), now)
            .await?;
        assert!(service.verify(&second, now).is_ok());
        let after_second = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash;
        assert_eq!(upgraded, after_second);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_stale_password_upgrade_has_one_winner() -> Result<(), AuthError> {
        let store = Arc::new(
            o3k_store::testkit::open_memory()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?,
        );
        seed_identity_defaults(
            store.as_ref(),
            &BootstrapConfig {
                catalog_endpoint: "http://127.0.0.1:8080".to_owned(),
                bootstrap_password: Secret::new("password".to_owned()),
                cinder_password: None,
                cinder_endpoint: None,
                pbkdf2_iterations: 1_000,
                extra_projects: Vec::new(),
            },
        )
        .await
        .map_err(|_| AuthError::IdentityUnavailable)?;
        let service = TokenService::load(
            store.clone(),
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )
        .await?;
        let initial = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash;
        assert!(initial.starts_with("pbkdf2-sha256$1000$"));
        let pending = || PendingPasswordUpgrade {
            user_id: "bootstrap-user".to_owned(),
            source: PasswordUpgradeSource::UserRow,
            current_verifier: initial.clone(),
        };
        let identity_store: Arc<dyn IdentityRepository> = store.clone();
        let (left, right) = tokio::join!(
            service.persist_password_upgrade(identity_store.clone(), pending(), "password"),
            service.persist_password_upgrade(identity_store.clone(), pending(), "password"),
        );
        assert_eq!(
            usize::from(left == PasswordUpgradeOutcome::Upgraded)
                + usize::from(right == PasswordUpgradeOutcome::Upgraded),
            1
        );
        assert_eq!(
            usize::from(left == PasswordUpgradeOutcome::Stale)
                + usize::from(right == PasswordUpgradeOutcome::Stale),
            1
        );
        let upgraded = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash;
        assert!(upgraded.starts_with("pbkdf2-sha256$600000$"));
        assert!(PasswordHash::from_encoded(upgraded.clone()).verify("password"));
        assert_eq!(
            service
                .snapshot()
                .users
                .iter()
                .find(|user| user.id == "bootstrap-user")
                .ok_or(AuthError::IdentityUnavailable)?
                .password_hash
                .encoded()
                .to_owned(),
            upgraded
        );
        assert_eq!(
            service
                .persist_password_upgrade(identity_store, pending(), "password")
                .await,
            PasswordUpgradeOutcome::Stale
        );
        let after_stale = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash;
        assert_eq!(after_stale, upgraded);
        Ok(())
    }

    #[tokio::test]
    async fn reseeding_identity_defaults_reuses_unchanged_password_verifiers()
    -> Result<(), AuthError> {
        let store = Arc::new(
            o3k_store::testkit::open_memory()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?,
        );
        let config = BootstrapConfig {
            catalog_endpoint: "http://127.0.0.1:8080".to_owned(),
            bootstrap_password: Secret::new("password".to_owned()),
            cinder_password: Some(Secret::new("cinder-password".to_owned())),
            cinder_endpoint: None,
            pbkdf2_iterations: 1_000,
            extra_projects: Vec::new(),
        };
        seed_identity_defaults(store.as_ref(), &config)
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        let first_users = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        seed_identity_defaults(store.as_ref(), &config)
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        let second_users = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        assert_eq!(first_users, second_users);

        let mut changed = config;
        changed.bootstrap_password = Secret::new("changed-password".to_owned());
        seed_identity_defaults(store.as_ref(), &changed)
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        let changed_admin = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash;
        let changed_admin = PasswordHash::from_encoded(changed_admin);
        assert!(changed_admin.verify("changed-password"));
        assert!(!changed_admin.verify("password"));
        Ok(())
    }

    #[derive(Clone, Default)]
    struct LogCapture(Arc<std::sync::Mutex<Vec<String>>>);

    impl<S> tracing_subscriber::Layer<S> for LogCapture
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            struct Visitor(Arc<std::sync::Mutex<Vec<String>>>);
            impl tracing::field::Visit for Visitor {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(format!("{}={value:?}", field.name()));
                }

                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    self.0
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(format!("{}={value}", field.name()));
                }
            }
            event.record(&mut Visitor(self.0.clone()));
        }
    }

    struct FailingReloadStore {
        inner: Arc<dyn IdentityRepository>,
        fail_user_loads: std::sync::atomic::AtomicBool,
    }

    impl FailingReloadStore {
        fn set_fail_user_loads(&self, fail: bool) {
            self.fail_user_loads
                .store(fail, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl IdentityRepository for FailingReloadStore {
        async fn insert_keystone_domain(
            &self,
            domain: &o3k_store::KeystoneDomainRecord,
        ) -> Result<(), StoreError> {
            self.inner.insert_keystone_domain(domain).await
        }

        async fn list_keystone_domains(
            &self,
        ) -> Result<Vec<o3k_store::KeystoneDomainRecord>, StoreError> {
            self.inner.list_keystone_domains().await
        }

        async fn insert_keystone_project(
            &self,
            project: &o3k_store::KeystoneProjectRecord,
        ) -> Result<(), StoreError> {
            self.inner.insert_keystone_project(project).await
        }

        async fn list_keystone_projects(
            &self,
        ) -> Result<Vec<o3k_store::KeystoneProjectRecord>, StoreError> {
            self.inner.list_keystone_projects().await
        }

        async fn insert_keystone_user(
            &self,
            user: &o3k_store::KeystoneUserRecord,
        ) -> Result<(), StoreError> {
            self.inner.insert_keystone_user(user).await
        }

        async fn list_keystone_users(
            &self,
        ) -> Result<Vec<o3k_store::KeystoneUserRecord>, StoreError> {
            if self
                .fail_user_loads
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(StoreError::Corrupt(
                    "injected identity snapshot load failure".to_owned(),
                ));
            }
            self.inner.list_keystone_users().await
        }

        async fn upgrade_keystone_user_password_hash(
            &self,
            user_id: &str,
            expected_hash: &str,
            replacement_hash: &str,
        ) -> Result<bool, StoreError> {
            self.inner
                .upgrade_keystone_user_password_hash(user_id, expected_hash, replacement_hash)
                .await
        }

        async fn upgrade_governance_credential_verifier(
            &self,
            credential_id: &str,
            expected_verifier: &str,
            replacement_verifier: &str,
            updated_at: &str,
        ) -> Result<bool, StoreError> {
            self.inner
                .upgrade_governance_credential_verifier(
                    credential_id,
                    expected_verifier,
                    replacement_verifier,
                    updated_at,
                )
                .await
        }

        async fn insert_federated_binding(
            &self,
            binding: &FederatedBindingRecord,
        ) -> Result<(), StoreError> {
            self.inner.insert_federated_binding(binding).await
        }

        async fn find_federated_binding(
            &self,
            trusted_issuer_id: &str,
            subject: &str,
        ) -> Result<Option<FederatedBindingRecord>, StoreError> {
            self.inner
                .find_federated_binding(trusted_issuer_id, subject)
                .await
        }

        async fn list_federated_bindings(&self) -> Result<Vec<FederatedBindingRecord>, StoreError> {
            self.inner.list_federated_bindings().await
        }

        async fn set_federated_binding_enabled(
            &self,
            id: &str,
            enabled: bool,
        ) -> Result<(), StoreError> {
            self.inner.set_federated_binding_enabled(id, enabled).await
        }

        async fn insert_operator_assignment(
            &self,
            assignment: &OperatorAssignmentRecord,
        ) -> Result<(), StoreError> {
            self.inner.insert_operator_assignment(assignment).await
        }

        async fn list_operator_assignments(
            &self,
        ) -> Result<Vec<OperatorAssignmentRecord>, StoreError> {
            self.inner.list_operator_assignments().await
        }

        async fn set_operator_assignment_enabled(
            &self,
            id: &str,
            enabled: bool,
        ) -> Result<(), StoreError> {
            self.inner
                .set_operator_assignment_enabled(id, enabled)
                .await
        }

        async fn list_governance_credentials(
            &self,
        ) -> Result<Vec<o3k_store::GovernanceCredentialRecord>, StoreError> {
            self.inner.list_governance_credentials().await
        }

        async fn insert_keystone_role(
            &self,
            role: &o3k_store::KeystoneRoleRecord,
        ) -> Result<(), StoreError> {
            self.inner.insert_keystone_role(role).await
        }

        async fn list_keystone_roles(
            &self,
        ) -> Result<Vec<o3k_store::KeystoneRoleRecord>, StoreError> {
            self.inner.list_keystone_roles().await
        }

        async fn insert_keystone_role_assignment(
            &self,
            assignment: &o3k_store::KeystoneRoleAssignmentRecord,
        ) -> Result<(), StoreError> {
            self.inner.insert_keystone_role_assignment(assignment).await
        }

        async fn list_keystone_role_assignments(
            &self,
        ) -> Result<Vec<o3k_store::KeystoneRoleAssignmentRecord>, StoreError> {
            self.inner.list_keystone_role_assignments().await
        }

        async fn insert_keystone_service(
            &self,
            service: &o3k_store::KeystoneServiceRecord,
        ) -> Result<(), StoreError> {
            self.inner.insert_keystone_service(service).await
        }

        async fn list_keystone_services(
            &self,
        ) -> Result<Vec<o3k_store::KeystoneServiceRecord>, StoreError> {
            self.inner.list_keystone_services().await
        }

        async fn insert_keystone_endpoint(
            &self,
            endpoint: &o3k_store::KeystoneEndpointRecord,
        ) -> Result<(), StoreError> {
            self.inner.insert_keystone_endpoint(endpoint).await
        }

        async fn list_keystone_endpoints(
            &self,
        ) -> Result<Vec<o3k_store::KeystoneEndpointRecord>, StoreError> {
            self.inner.list_keystone_endpoints().await
        }

        async fn insert_keystone_region(
            &self,
            region: &o3k_store::KeystoneRegionRecord,
        ) -> Result<(), StoreError> {
            self.inner.insert_keystone_region(region).await
        }

        async fn list_keystone_regions(
            &self,
        ) -> Result<Vec<o3k_store::KeystoneRegionRecord>, StoreError> {
            self.inner.list_keystone_regions().await
        }
    }

    #[tokio::test]
    async fn stale_replica_reloads_after_losing_verifier_cas() -> Result<(), AuthError> {
        let store = Arc::new(
            o3k_store::testkit::open_memory()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?,
        );
        seed_identity_defaults(
            store.as_ref(),
            &BootstrapConfig {
                catalog_endpoint: "http://127.0.0.1:8080".to_owned(),
                bootstrap_password: Secret::new("password".to_owned()),
                cinder_password: None,
                cinder_endpoint: None,
                pbkdf2_iterations: 1_000,
                extra_projects: Vec::new(),
            },
        )
        .await
        .map_err(|_| AuthError::IdentityUnavailable)?;
        let service = TokenService::load(
            store.clone(),
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )
        .await?;
        let initial = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash;
        let winner = PasswordHash::derive("password")?;
        assert!(
            store
                .upgrade_keystone_user_password_hash("bootstrap-user", &initial, winner.encoded(),)
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?
        );
        // This replica has not observed the other writer yet.
        assert_eq!(
            service
                .snapshot()
                .users
                .iter()
                .find(|user| user.id == "bootstrap-user")
                .ok_or(AuthError::IdentityUnavailable)?
                .password_hash
                .encoded(),
            initial
        );

        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = service
            .issue_with_password_upgrade(&admin_request(), now)
            .await?;
        assert_eq!(service.verify(&token, now)?.user_id, "bootstrap-user");

        let durable = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash;
        assert_eq!(durable, winner.encoded());
        // Losing the CAS must refresh the stale snapshot from durable state.
        assert_eq!(
            service
                .snapshot()
                .users
                .iter()
                .find(|user| user.id == "bootstrap-user")
                .ok_or(AuthError::IdentityUnavailable)?
                .password_hash
                .encoded(),
            winner.encoded()
        );

        // Subsequent login verifies the refreshed production verifier with no
        // pending legacy upgrade and leaves both durable state and snapshot
        // unchanged.
        let (second, _) = service
            .issue_with_password_upgrade(&admin_request(), now)
            .await?;
        assert_eq!(service.verify(&second, now)?.user_id, "bootstrap-user");
        assert_eq!(
            store
                .list_keystone_users()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?
                .into_iter()
                .find(|user| user.id == "bootstrap-user")
                .ok_or(AuthError::IdentityUnavailable)?
                .password_hash,
            winner.encoded()
        );
        assert_eq!(
            service
                .snapshot()
                .users
                .iter()
                .find(|user| user.id == "bootstrap-user")
                .ok_or(AuthError::IdentityUnavailable)?
                .password_hash
                .encoded(),
            winner.encoded()
        );
        Ok(())
    }

    #[tokio::test]
    async fn failed_stale_reload_leaves_authentication_fail_safe() -> Result<(), AuthError> {
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::prelude::*;

        const PASSWORD: &str = "fail-safe-secret-password";
        let capture = LogCapture::default();
        let subscriber = tracing_subscriber::registry().with(capture.clone());
        let outcome: Result<(), AuthError> = async {
            let inner: Arc<dyn IdentityRepository> = Arc::new(
                o3k_store::testkit::open_memory()
                    .await
                    .map_err(|_| AuthError::IdentityUnavailable)?,
            );
            seed_identity_defaults(
                inner.as_ref(),
                &BootstrapConfig {
                    catalog_endpoint: "http://127.0.0.1:8080".to_owned(),
                    bootstrap_password: Secret::new(PASSWORD.to_owned()),
                    cinder_password: None,
                    cinder_endpoint: None,
                    pbkdf2_iterations: 1_000,
                    extra_projects: Vec::new(),
                },
            )
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
            let failing = Arc::new(FailingReloadStore {
                inner: inner.clone(),
                fail_user_loads: std::sync::atomic::AtomicBool::new(false),
            });
            let service_store: Arc<dyn IdentityRepository> = failing.clone();
            let service = TokenService::load(
                service_store.clone(),
                Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
                Duration::from_secs(3600),
            )
            .await?;
            let initial = inner
                .list_keystone_users()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?
                .into_iter()
                .find(|user| user.id == "bootstrap-user")
                .ok_or(AuthError::IdentityUnavailable)?
                .password_hash;
            let winner = PasswordHash::derive(PASSWORD)?;
            assert!(
                inner
                    .upgrade_keystone_user_password_hash(
                        "bootstrap-user",
                        &initial,
                        winner.encoded()
                    )
                    .await
                    .map_err(|_| AuthError::IdentityUnavailable)?
            );
            let pending = PendingPasswordUpgrade {
                user_id: "bootstrap-user".to_owned(),
                source: PasswordUpgradeSource::UserRow,
                current_verifier: initial.clone(),
            };
            let snapshot_hash = |service: &TokenService| -> Result<String, AuthError> {
                service
                    .snapshot()
                    .users
                    .iter()
                    .find(|user| user.id == "bootstrap-user")
                    .map(|user| user.password_hash.encoded().to_owned())
                    .ok_or(AuthError::IdentityUnavailable)
            };
            assert_eq!(snapshot_hash(&service)?, initial);

            failing.set_fail_user_loads(true);
            assert_eq!(
                service
                    .persist_password_upgrade(service_store.clone(), pending, PASSWORD)
                    .await,
                PasswordUpgradeOutcome::Stale
            );
            assert_eq!(
                snapshot_hash(&service)?,
                initial,
                "failed reload must leave the existing snapshot untouched"
            );

            let now = UNIX_EPOCH + Duration::from_secs(1_000);
            let request = testkit::admin_request(PASSWORD);
            let (token, _) = service.issue_with_password_upgrade(&request, now).await?;
            assert_eq!(service.verify(&token, now)?.user_id, "bootstrap-user");
            assert_eq!(snapshot_hash(&service)?, initial);
            let durable = inner
                .list_keystone_users()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?
                .into_iter()
                .find(|user| user.id == "bootstrap-user")
                .ok_or(AuthError::IdentityUnavailable)?
                .password_hash;
            assert_eq!(durable, winner.encoded());

            // Once reload succeeds, a later login refreshes the stale snapshot
            // so subsequent logins verify the winning production verifier
            // without repeating the doomed upgrade.
            failing.set_fail_user_loads(false);
            let (second, _) = service.issue_with_password_upgrade(&request, now).await?;
            assert_eq!(service.verify(&second, now)?.user_id, "bootstrap-user");
            assert_eq!(snapshot_hash(&service)?, winner.encoded());
            let (third, _) = service.issue_with_password_upgrade(&request, now).await?;
            assert_eq!(service.verify(&third, now)?.user_id, "bootstrap-user");
            assert_eq!(snapshot_hash(&service)?, winner.encoded());
            let durable_after = inner
                .list_keystone_users()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?
                .into_iter()
                .find(|user| user.id == "bootstrap-user")
                .ok_or(AuthError::IdentityUnavailable)?
                .password_hash;
            assert_eq!(durable_after, winner.encoded());
            Ok(())
        }
        .with_subscriber(subscriber)
        .await;
        outcome?;

        let logs = capture
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .join("\n");
        assert!(logs.contains("stale password verifier snapshot refresh failed"));
        assert!(!logs.contains(PASSWORD));
        assert!(!logs.contains("pbkdf2-sha256$"));
        Ok(())
    }

    #[tokio::test]
    async fn seeding_rederives_verifier_with_malformed_production_parameters()
    -> Result<(), AuthError> {
        let store = Arc::new(
            o3k_store::testkit::open_memory()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?,
        );
        let initial_config = BootstrapConfig {
            catalog_endpoint: "http://127.0.0.1:8080".to_owned(),
            bootstrap_password: Secret::new("password".to_owned()),
            cinder_password: None,
            cinder_endpoint: None,
            pbkdf2_iterations: 1_000,
            extra_projects: Vec::new(),
        };
        seed_identity_defaults(store.as_ref(), &initial_config)
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        let production_config = BootstrapConfig {
            pbkdf2_iterations: 0,
            ..initial_config
        };

        let mut existing = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?;

        // A verifier with a valid digest over a too-short salt would verify
        // the configured password but must still be re-derived to full
        // production salt/digest parameters.
        let short_salt =
            PasswordHash::encode(b"password", &[0x11, 0x22], PasswordHash::ITERATIONS)?;
        assert!(PasswordHash::from_encoded(short_salt.clone()).verify("password"));
        existing.password_hash = short_salt.clone();
        store
            .insert_keystone_user(&existing)
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        seed_identity_defaults(store.as_ref(), &production_config)
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        let reseeded = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash;
        assert_ne!(reseeded, short_salt);
        let parsed = PasswordHash::from_encoded(reseeded.clone());
        assert!(parsed.parsed().is_some_and(|(iterations, salt, expected)| {
            iterations == PasswordHash::ITERATIONS
                && salt.len() == PasswordHash::SALT_LEN
                && expected.len() == PasswordHash::DK_LEN
        }));
        assert!(parsed.verify("password"));
        // A well-formed production verifier is reused on the next seed.
        seed_identity_defaults(store.as_ref(), &production_config)
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        assert_eq!(
            store
                .list_keystone_users()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?
                .into_iter()
                .find(|user| user.id == "bootstrap-user")
                .ok_or(AuthError::IdentityUnavailable)?
                .password_hash,
            reseeded
        );

        // A malformed short digest at production iterations is also replaced.
        let short_digest = format!(
            "pbkdf2-sha256${}${}${}",
            PasswordHash::ITERATIONS,
            BASE64.encode([0x22u8; PasswordHash::SALT_LEN]),
            BASE64.encode([0x33u8; 8])
        );
        existing.password_hash = short_digest.clone();
        store
            .insert_keystone_user(&existing)
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        seed_identity_defaults(store.as_ref(), &production_config)
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        let reseeded = store
            .list_keystone_users()
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .into_iter()
            .find(|user| user.id == "bootstrap-user")
            .ok_or(AuthError::IdentityUnavailable)?
            .password_hash;
        assert_ne!(reseeded, short_digest);
        let parsed = PasswordHash::from_encoded(reseeded);
        assert!(parsed.parsed().is_some_and(|(iterations, salt, expected)| {
            iterations == PasswordHash::ITERATIONS
                && salt.len() == PasswordHash::SALT_LEN
                && expected.len() == PasswordHash::DK_LEN
        }));
        assert!(parsed.verify("password"));
        Ok(())
    }

    #[tokio::test]
    async fn endpoint_records_survive_reload_from_store() -> Result<(), AuthError> {
        let store = Arc::new(
            o3k_store::testkit::open_memory()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?,
        );
        seed_identity_defaults(
            store.as_ref(),
            &BootstrapConfig {
                catalog_endpoint: "http://127.0.0.1:18080".to_owned(),
                bootstrap_password: Secret::new("password".to_owned()),
                cinder_password: Some(Secret::new("password".to_owned())),
                cinder_endpoint: Some("http://127.0.0.1:8776".to_owned()),
                pbkdf2_iterations: 1_000,
                extra_projects: Vec::new(),
            },
        )
        .await
        .map_err(|_| AuthError::IdentityUnavailable)?;

        store
            .insert_federated_binding(&FederatedBindingRecord {
                id: "restart-binding".to_owned(),
                trusted_issuer_id: "issuer-a".to_owned(),
                issuer: "https://idp.example.test".to_owned(),
                subject: "alice".to_owned(),
                principal_id: "bootstrap-user".to_owned(),
                principal_type: "user".to_owned(),
                enabled: true,
                created_at: "2026-09-06T00:00:00Z".to_owned(),
                updated_at: "2026-09-06T00:00:00Z".to_owned(),
            })
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;

        let first = TokenService::load(
            store.clone(),
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )
        .await?;
        assert_eq!(
            first
                .discover_federated_scopes(&alice_identity())?
                .iter()
                .map(|scope| scope.id.as_str())
                .collect::<Vec<_>>(),
            ["eba29e2d-53de-461d-ae91-ede7402713cb"]
        );
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = first.issue(&testkit::admin_request("password"), now)?;

        // Simulate restart: a fresh service loads the durable records again.
        let reloaded = TokenService::load(
            store,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )
        .await?;
        assert_eq!(reloaded.snapshot().services.len(), 6);
        assert_eq!(reloaded.snapshot().users.len(), 2);
        assert!(reloaded.snapshot().endpoints.iter().any(|endpoint| {
            endpoint.service_id == "cinder"
                && endpoint.url == "http://127.0.0.1:8776/v3/{project_id}"
        }));
        // A token issued before restart validates after reload.
        let verified = reloaded.verify(&token, now)?;
        assert_eq!(verified.user_id, "bootstrap-user");
        assert_eq!(
            reloaded
                .discover_federated_scopes(&alice_identity())?
                .iter()
                .map(|scope| scope.id.as_str())
                .collect::<Vec<_>>(),
            ["eba29e2d-53de-461d-ae91-ede7402713cb"]
        );
        Ok(())
    }

    #[test]
    fn weak_signing_key_is_rejected() -> Result<(), AuthError> {
        let snapshot = IdentitySnapshot {
            domains: vec![SnapshotDomain {
                id: "default".to_owned(),
                name: "Default".to_owned(),
                enabled: true,
            }],
            ..Default::default()
        };
        assert!(matches!(
            TokenService::from_snapshot(
                snapshot,
                Secret::new("short".to_owned()),
                Duration::from_secs(3600),
            ),
            Err(AuthError::WeakSigningKey)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn extra_project_seed_assigns_the_cinder_service_identity() -> Result<(), AuthError> {
        let store = Arc::new(
            o3k_store::testkit::open_memory()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?,
        );
        let project_b = "8d1f3c4a-5b6e-4f2a-9c3d-1e2f3a4b5c6d";
        seed_identity_defaults(
            store.as_ref(),
            &BootstrapConfig {
                catalog_endpoint: "http://127.0.0.1:18080".to_owned(),
                bootstrap_password: Secret::new("password".to_owned()),
                cinder_password: Some(Secret::new("password".to_owned())),
                cinder_endpoint: Some("http://127.0.0.1:8776".to_owned()),
                pbkdf2_iterations: 1_000,
                extra_projects: vec![ExtraProjectSeed {
                    project_id: project_b.to_owned(),
                    project_name: "tenant-b".to_owned(),
                    user_id: "a7c2e9d1-4f3b-4c8e-9d2a-3b4c5d6e7f8a".to_owned(),
                    user_name: "tenant-b-user".to_owned(),
                    password: Secret::new("tenant-b-password".to_owned()),
                }],
            },
        )
        .await
        .map_err(|_| AuthError::IdentityUnavailable)?;

        // The isolated tenant's own user holds admin+member there.
        let tenant_roles = store
            .list_user_role_names("a7c2e9d1-4f3b-4c8e-9d2a-3b4c5d6e7f8a", project_b)
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        assert!(tenant_roles.contains(&"admin".to_owned()));
        assert!(tenant_roles.contains(&"member".to_owned()));
        assert!(!tenant_roles.contains(&"service".to_owned()));

        // The hosted-profile Cinder service identity must be able to act in
        // the isolated project (the client scopes its service token to the
        // caller's project); without these assignments real Cinder rejects
        // the service call with Malformed request url.
        let service_roles = store
            .list_user_role_names("cinder", project_b)
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        assert!(service_roles.contains(&"admin".to_owned()));
        assert!(service_roles.contains(&"service".to_owned()));
        Ok(())
    }

    async fn reloadable_service() -> Result<(Arc<dyn IdentityRepository>, TokenService), AuthError>
    {
        let store: Arc<dyn IdentityRepository> = Arc::new(
            o3k_store::testkit::open_memory()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?,
        );
        seed_identity_defaults(
            store.as_ref(),
            &BootstrapConfig {
                catalog_endpoint: "http://127.0.0.1:18080".to_owned(),
                bootstrap_password: Secret::new("password".to_owned()),
                cinder_password: None,
                cinder_endpoint: None,
                pbkdf2_iterations: 1_000,
                extra_projects: Vec::new(),
            },
        )
        .await
        .map_err(|_| AuthError::IdentityUnavailable)?;
        store
            .insert_federated_binding(&FederatedBindingRecord {
                id: "reload-binding".to_owned(),
                trusted_issuer_id: "issuer-a".to_owned(),
                issuer: "https://idp.example.test".to_owned(),
                subject: "alice".to_owned(),
                principal_id: "bootstrap-user".to_owned(),
                principal_type: "user".to_owned(),
                enabled: true,
                created_at: "2026-09-06T00:00:00Z".to_owned(),
                updated_at: "2026-09-06T00:00:00Z".to_owned(),
            })
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        let service = TokenService::load(
            store.clone(),
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )
        .await?;
        Ok((store, service))
    }

    #[tokio::test]
    async fn reload_picks_up_new_role_assignment() -> Result<(), AuthError> {
        let (store, service) = reloadable_service().await?;
        let identity = alice_identity();
        let before = service.discover_federated_scopes(&identity)?;
        assert!(before.iter().all(|scope| scope.id != "service-project"));

        store
            .insert_keystone_role_assignment(&o3k_store::KeystoneRoleAssignmentRecord {
                id: "assignment-governance-1".to_owned(),
                user_id: "bootstrap-user".to_owned(),
                project_id: "service-project".to_owned(),
                role_id: "member".to_owned(),
                created_at: "2026-09-06T00:00:00Z".to_owned(),
            })
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;

        service.reload(store.clone()).await?;
        let after = service.discover_federated_scopes(&identity)?;
        assert!(after.iter().any(|scope| scope.id == "service-project"));
        Ok(())
    }

    #[tokio::test]
    async fn reload_picks_up_removed_operator_assignment() -> Result<(), AuthError> {
        let (store, service) = reloadable_service().await?;
        let identity = alice_identity();
        assert!(service.authorize_federated_system(&identity).is_err());

        store
            .insert_operator_assignment(&OperatorAssignmentRecord {
                id: "operator-governance-1".to_owned(),
                user_id: "bootstrap-user".to_owned(),
                profile: "operator-console".to_owned(),
                enabled: true,
                created_at: "2026-09-06T00:00:00Z".to_owned(),
                updated_at: "2026-09-06T00:00:00Z".to_owned(),
            })
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        service.reload(store.clone()).await?;
        assert!(service.authorize_federated_system(&identity).is_ok());

        store
            .set_operator_assignment_enabled("operator-governance-1", false)
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        service.reload(store.clone()).await?;
        assert!(service.authorize_federated_system(&identity).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn reload_preserves_existing_token_verification() -> Result<(), AuthError> {
        let (store, service) = reloadable_service().await?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) = service.issue(&admin_request(), now)?;

        store
            .insert_keystone_role_assignment(&o3k_store::KeystoneRoleAssignmentRecord {
                id: "assignment-governance-2".to_owned(),
                user_id: "bootstrap-user".to_owned(),
                project_id: "service-project".to_owned(),
                role_id: "member".to_owned(),
                created_at: "2026-09-06T00:00:00Z".to_owned(),
            })
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        service.reload(store.clone()).await?;

        let verified = service.verify(&token, now)?;
        assert_eq!(verified.user_id, "bootstrap-user");
        assert_eq!(
            verified.scope,
            TokenScope::Project("eba29e2d-53de-461d-ae91-ede7402713cb".to_owned())
        );
        Ok(())
    }

    // ── SPEC-0052 check 12: governance credential auth + bounded issuance ──

    fn service_with_governance_credential(
        credential_enabled: bool,
    ) -> Result<TokenService, AuthError> {
        service_with_governance_credential_and_user_hash(
            credential_enabled,
            PasswordHash::from_encoded(placeholder_password_hash()),
        )
    }

    fn service_with_governance_credential_and_user_hash(
        credential_enabled: bool,
        user_password_hash: PasswordHash,
    ) -> Result<TokenService, AuthError> {
        let mut snapshot = service_with_snapshot()?.snapshot().clone();
        snapshot.users.push(SnapshotUser {
            id: "qualification-user".to_owned(),
            domain_id: "default".to_owned(),
            name: "qualification".to_owned(),
            password_hash: user_password_hash,
            enabled: true,
        });
        snapshot.projects.push(SnapshotProject {
            id: "qualification-project".to_owned(),
            domain_id: "default".to_owned(),
            name: "qualification".to_owned(),
            enabled: true,
        });
        snapshot.assignments.push(SnapshotAssignment {
            user_id: "qualification-user".to_owned(),
            project_id: "qualification-project".to_owned(),
            role_id: "member".to_owned(),
        });
        snapshot.credentials.push(SnapshotCredential {
            id: "credential-1".to_owned(),
            principal_id: "qualification-user".to_owned(),
            kind: "password".to_owned(),
            verifier: PasswordHash::derive_with_iterations_for_testing("credential-secret", 1_000)?,
            enabled: credential_enabled,
        });
        TokenService::from_snapshot(
            snapshot,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )
    }

    fn qualification_password_request(password: &str) -> TokenRequest {
        TokenRequest {
            auth: Auth {
                identity: Identity {
                    methods: vec!["password".to_owned()],
                    token: None,
                    password: Some(PasswordIdentity {
                        user: UserReference {
                            id: Some("qualification-user".to_owned()),
                            name: None,
                            domain: None,
                            password: password.to_owned(),
                        },
                    }),
                },
                scope: Some(ScopeRequest::Structured(StructuredScope {
                    project: Some(ProjectReference {
                        id: Some("qualification-project".to_owned()),
                        name: None,
                        domain: None,
                    }),
                })),
            },
        }
    }

    #[test]
    fn governance_credential_authenticates_and_disable_blocks_new_exchanges()
    -> Result<(), AuthError> {
        let service = service_with_governance_credential(true)?;
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) =
            service.issue(&qualification_password_request("credential-secret"), now)?;
        let verified = service.verify(&token, now)?;
        assert_eq!(verified.user_id, "qualification-user");
        assert_eq!(
            verified.scope,
            TokenScope::Project("qualification-project".to_owned())
        );

        // A wrong secret is rejected even though the user-row verifier also
        // does not match it. The placeholder sentinel itself is never accepted
        // as a password either (no authentication bypass).
        assert!(matches!(
            service.issue(&qualification_password_request("wrong"), now),
            Err(AuthError::Unauthorized)
        ));
        let placeholder = placeholder_password_hash();
        assert!(matches!(
            service.issue(&qualification_password_request(&placeholder), now),
            Err(AuthError::Unauthorized)
        ));

        // Disabling the credential (snapshot reload semantics) rejects newly
        // authenticated exchanges with that credential.
        let disabled = service_with_governance_credential(false)?;
        assert!(matches!(
            disabled.issue(&qualification_password_request("credential-secret"), now),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    fn legacy_governance_placeholder_hash() -> String {
        let mut salt = Vec::with_capacity(16);
        salt.extend_from_slice(Uuid::new_v4().as_bytes());
        let mut digest = Vec::with_capacity(32);
        digest.extend_from_slice(Uuid::new_v4().as_bytes());
        digest.extend_from_slice(Uuid::new_v4().as_bytes());
        format!(
            "pbkdf2-sha256${}${}${}",
            PasswordHash::ITERATIONS,
            BASE64.encode(salt),
            BASE64.encode(digest)
        )
    }

    #[tokio::test]
    async fn legacy_governance_placeholder_row_is_skipped_safely() -> Result<(), AuthError> {
        let legacy_placeholder = legacy_governance_placeholder_hash();
        let legacy_hash = PasswordHash::from_encoded(legacy_placeholder.clone());
        assert!(legacy_hash.is_legacy_governance_placeholder());
        assert!(
            !PasswordHash::from_encoded(placeholder_password_hash())
                .is_legacy_governance_placeholder()
        );
        let service = service_with_governance_credential_and_user_hash(true, legacy_hash)?;
        let user = service.resolve_user(&UserReference {
            id: Some("qualification-user".to_owned()),
            name: None,
            domain: None,
            password: String::new(),
        })?;
        let candidates = service.password_verification_candidates(&user);
        assert!(
            candidates.user_hash.is_none(),
            "legacy random placeholder user row must not be scheduled for PBKDF2"
        );
        assert_eq!(candidates.credentials.len(), 1);

        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (token, _) =
            service.issue(&qualification_password_request("credential-secret"), now)?;
        assert_eq!(service.verify(&token, now)?.user_id, "qualification-user");
        let (async_token, _) = service
            .issue_with_password_upgrade(&qualification_password_request("credential-secret"), now)
            .await?;
        assert_eq!(
            service.verify(&async_token, now)?.user_id,
            "qualification-user"
        );
        assert!(matches!(
            service.issue(&qualification_password_request("wrong"), now),
            Err(AuthError::Unauthorized)
        ));
        assert!(matches!(
            service.issue(&qualification_password_request(&legacy_placeholder), now),
            Err(AuthError::Unauthorized)
        ));

        // A disabled governance credential must not fall back to the legacy
        // placeholder user row or treat the placeholder as a password.
        let disabled = service_with_governance_credential_and_user_hash(
            false,
            PasswordHash::from_encoded(legacy_placeholder),
        )?;
        assert!(matches!(
            disabled.issue(&qualification_password_request("credential-secret"), now),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    const SHAPE_COLLISION_PASSWORD: &str = "shape-collision-password";
    // Production-strength PBKDF2-HMAC-SHA256 verifier whose UUID-v4-shaped salt
    // and digest make it match the legacy governance placeholder heuristic.
    const SHAPE_COLLISION_VERIFIER: &str = "pbkdf2-sha256$600000$AAAWFxEiRneImaq7zN3u/w==$WtJIKXmxT5WCSXZL4oVpyb/4X8HBwUk1hlZj4GRhFTo=";

    #[tokio::test]
    async fn uuid_shaped_production_verifier_fails_closed_with_governance_records()
    -> Result<(), AuthError> {
        let shape_hash = PasswordHash::from_encoded(SHAPE_COLLISION_VERIFIER.to_owned());
        let (iterations, salt, digest) = shape_hash.parsed().ok_or(AuthError::InvalidRequest)?;
        assert_eq!(iterations, PasswordHash::ITERATIONS);
        assert_eq!(salt.len(), PasswordHash::SALT_LEN);
        assert_eq!(digest.len(), PasswordHash::DK_LEN);
        assert!(PasswordHash::uuid_v4_like(&salt));
        assert!(PasswordHash::uuid_v4_like(&digest[..16]));
        assert!(PasswordHash::uuid_v4_like(&digest[16..]));
        assert!(shape_hash.is_verifiable());
        assert!(!shape_hash.is_placeholder());
        assert!(!shape_hash.needs_upgrade());
        assert!(shape_hash.is_legacy_governance_placeholder());
        assert!(shape_hash.verify(SHAPE_COLLISION_PASSWORD));
        assert!(!shape_hash.verify("wrong-password"));

        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let with_credential =
            service_with_governance_credential_and_user_hash(true, shape_hash.clone())?;
        let mut user_only_snapshot = with_credential.snapshot().clone();
        user_only_snapshot.credentials.clear();
        let user_only = TokenService::from_snapshot(
            user_only_snapshot,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        let user = user_only.resolve_user(&UserReference {
            id: Some("qualification-user".to_owned()),
            name: None,
            domain: None,
            password: String::new(),
        })?;
        assert!(
            user_only
                .password_verification_candidates(&user)
                .user_hash
                .is_some()
        );
        let (user_token, _) = user_only.issue(
            &qualification_password_request(SHAPE_COLLISION_PASSWORD),
            now,
        )?;
        assert_eq!(
            user_only.verify(&user_token, now)?.user_id,
            "qualification-user"
        );

        let user = with_credential.resolve_user(&UserReference {
            id: Some("qualification-user".to_owned()),
            name: None,
            domain: None,
            password: String::new(),
        })?;
        let candidates = with_credential.password_verification_candidates(&user);
        assert!(
            candidates.user_hash.is_none(),
            "shape-colliding genuine verifier is suppressed when governance records exist"
        );
        assert_eq!(candidates.credentials.len(), 1);
        assert!(matches!(
            with_credential.issue(
                &qualification_password_request(SHAPE_COLLISION_PASSWORD),
                now
            ),
            Err(AuthError::Unauthorized)
        ));
        assert!(matches!(
            with_credential
                .issue_with_password_upgrade(
                    &qualification_password_request(SHAPE_COLLISION_PASSWORD),
                    now
                )
                .await,
            Err(AuthError::Unauthorized)
        ));
        assert!(matches!(
            with_credential.issue(&qualification_password_request("wrong-password"), now),
            Err(AuthError::Unauthorized)
        ));
        let (credential_token, _) =
            with_credential.issue(&qualification_password_request("credential-secret"), now)?;
        assert_eq!(
            with_credential.verify(&credential_token, now)?.user_id,
            "qualification-user"
        );

        let disabled = service_with_governance_credential_and_user_hash(false, shape_hash)?;
        let user = disabled.resolve_user(&UserReference {
            id: Some("qualification-user".to_owned()),
            name: None,
            domain: None,
            password: String::new(),
        })?;
        assert!(
            disabled
                .password_verification_candidates(&user)
                .user_hash
                .is_none()
        );
        assert!(matches!(
            disabled.issue(
                &qualification_password_request(SHAPE_COLLISION_PASSWORD),
                now
            ),
            Err(AuthError::Unauthorized)
        ));
        assert!(matches!(
            disabled.issue(&qualification_password_request("credential-secret"), now),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    #[test]
    fn real_user_password_still_authenticates_with_governance_credential() -> Result<(), AuthError>
    {
        let real_hash =
            PasswordHash::derive_with_iterations_for_testing("real-user-password", 1_000)?;
        let service = service_with_governance_credential_and_user_hash(true, real_hash)?;
        let user = service.resolve_user(&UserReference {
            id: Some("qualification-user".to_owned()),
            name: None,
            domain: None,
            password: String::new(),
        })?;
        assert!(
            service
                .password_verification_candidates(&user)
                .user_hash
                .is_some()
        );
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let (user_token, _) =
            service.issue(&qualification_password_request("real-user-password"), now)?;
        assert_eq!(
            service.verify(&user_token, now)?.user_id,
            "qualification-user"
        );
        let (credential_token, _) =
            service.issue(&qualification_password_request("credential-secret"), now)?;
        assert_eq!(
            service.verify(&credential_token, now)?.user_id,
            "qualification-user"
        );
        assert!(matches!(
            service.issue(&qualification_password_request("wrong"), now),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    #[test]
    fn governance_project_token_is_bounded_and_fail_closed() -> Result<(), AuthError> {
        let service = service_with_governance_credential(true)?;
        let now = UNIX_EPOCH + Duration::from_secs(10_000);

        // EA profile bound: 0 < exp - iat <= 900 even though the configured
        // token TTL is one hour.
        let (token, response) = service.issue_project_token(
            "qualification-user",
            "qualification-project",
            now,
            Duration::from_secs(900),
        )?;
        let verified = service.verify(&token, now)?;
        let replay_record = service.project_token_replay_record(&token, now)?;
        assert!(matches!(
            service.verify(&replay_record.proof, now),
            Err(AuthError::InvalidToken)
        ));
        assert!(verified.expires > verified.issued);
        assert!(
            verified.expires - verified.issued <= 900,
            "EA access-token bound violated: {} - {} = {}",
            verified.expires,
            verified.issued,
            verified.expires - verified.issued
        );
        assert_eq!(verified.method, "governance");
        let replayed = service.replay_project_token(&replay_record, now)?;
        assert!(replayed == token, "replayed claims must reproduce the JWT");
        let bound = service.prepare_project_token_replay_record_with_binding(
            "qualification-user",
            "qualification-project",
            now,
            Duration::from_secs(900),
            "[\"request-1\",\"fingerprint-1\",\"operation-1\"]",
        )?;
        let bound_token = service.replay_project_token_with_binding(
            &bound,
            now,
            "[\"request-1\",\"fingerprint-1\",\"operation-1\"]",
        )?;
        let bound_retry = service.replay_project_token_with_binding(
            &bound,
            now,
            "[\"request-1\",\"fingerprint-1\",\"operation-1\"]",
        )?;
        assert!(
            bound_retry == bound_token,
            "bound retries must reproduce the same JWT"
        );
        assert!(
            bound_token != replayed,
            "separate issuances must retain distinct token IDs"
        );
        assert!(matches!(
            service.replay_project_token_with_binding(
                &bound,
                now,
                "[\"request-2\",\"fingerprint-1\",\"operation-1\"]"
            ),
            Err(AuthError::InvalidRequest)
        ));
        let mut swapped = bound.clone();
        swapped.request_binding = "[\"request-1\",\"fingerprint-2\",\"operation-1\"]".to_owned();
        assert!(matches!(
            service.replay_project_token_with_binding(
                &swapped,
                now,
                "[\"request-1\",\"fingerprint-2\",\"operation-1\"]"
            ),
            Err(AuthError::InvalidRequest)
        ));
        assert_eq!(service.verify(&replayed, now)?.token_id, verified.token_id);
        let mut tampered = replay_record.clone();
        tampered.project_id = "other-project".to_owned();
        assert!(matches!(
            service.replay_project_token(&tampered, now),
            Err(AuthError::InvalidRequest)
        ));
        assert!(matches!(
            service.replay_project_token(&replay_record, UNIX_EPOCH + Duration::from_secs(10_901)),
            Err(AuthError::InvalidRequest)
        ));
        let retired_key = TokenService::from_snapshot(
            service.snapshot().clone(),
            Secret::new("a-different-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(900),
        )?;
        assert!(matches!(
            retired_key.replay_project_token(&replay_record, now),
            Err(AuthError::InvalidRequest)
        ));
        let rotated = TokenService::from_snapshot_with_verification_keys(
            service.snapshot().clone(),
            Secret::new("a-new-active-signing-key-with-at-least-32-bytes".to_owned()),
            vec![service.signing_key.clone()],
            Duration::from_secs(900),
        )?;
        assert_eq!(rotated.verify(&token, now)?.user_id, "qualification-user");
        assert!(matches!(
            rotated.project_token_replay_record(&token, now),
            Err(AuthError::InvalidRequest)
        ));
        assert!(matches!(
            rotated.replay_project_token(&replay_record, now),
            Err(AuthError::InvalidRequest)
        ));
        let (new_active_token, _) = rotated.issue_project_token(
            "qualification-user",
            "qualification-project",
            now,
            Duration::from_secs(900),
        )?;
        assert!(
            rotated
                .project_token_replay_record(&new_active_token, now)
                .is_ok()
        );
        assert!(rotated.verify(&new_active_token, now).is_ok());
        assert_eq!(
            response.token.project().map(|project| project.id.as_str()),
            Some("qualification-project")
        );

        // A shorter configured TTL wins (still within the EA bound).
        let short_ttl = TokenService::from_snapshot(
            service.snapshot().clone(),
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(300),
        )?;
        let (short, _) = short_ttl.issue_project_token(
            "qualification-user",
            "qualification-project",
            now,
            Duration::from_secs(900),
        )?;
        let short_verified = short_ttl.verify(&short, now)?;
        assert_eq!(short_verified.expires - short_verified.issued, 300);

        // A zero cap is a bounded rejection.
        assert!(matches!(
            service.issue_project_token(
                "qualification-user",
                "qualification-project",
                now,
                Duration::ZERO,
            ),
            Err(AuthError::InvalidRequest)
        ));

        // No membership, disabled principal, and disabled project fail closed.
        assert!(matches!(
            service.issue_project_token(
                "cinder",
                "qualification-project",
                now,
                Duration::from_secs(900)
            ),
            Err(AuthError::Unauthorized)
        ));
        let mut disabled_user = service.snapshot().clone();
        disabled_user
            .users
            .iter_mut()
            .find(|user| user.id == "qualification-user")
            .ok_or(AuthError::InvalidRequest)?
            .enabled = false;
        let disabled_user_service = TokenService::from_snapshot(
            disabled_user,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        assert!(matches!(
            disabled_user_service.issue_project_token(
                "qualification-user",
                "qualification-project",
                now,
                Duration::from_secs(900),
            ),
            Err(AuthError::Unauthorized)
        ));
        let mut disabled_project = service.snapshot().clone();
        disabled_project
            .projects
            .iter_mut()
            .find(|project| project.id == "qualification-project")
            .ok_or(AuthError::InvalidRequest)?
            .enabled = false;
        let disabled_project_service = TokenService::from_snapshot(
            disabled_project,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        assert!(matches!(
            disabled_project_service.issue_project_token(
                "qualification-user",
                "qualification-project",
                now,
                Duration::from_secs(900),
            ),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    #[test]
    fn disabled_identity_rejects_already_issued_tokens() -> Result<(), AuthError> {
        // SPEC-0020 disabled-identity validation: disabling the principal or
        // the project rejects validation/authorization of already-issued
        // tokens, separately from membership removal.
        let service = service_with_governance_credential(true)?;
        let now = UNIX_EPOCH + Duration::from_secs(20_000);
        let (token, _) = service.issue_project_token(
            "qualification-user",
            "qualification-project",
            now,
            Duration::from_secs(900),
        )?;
        let replay_record = service.project_token_replay_record(&token, now)?;
        assert!(service.verify(&token, now).is_ok());

        let mut disabled_user = service.snapshot().clone();
        disabled_user
            .users
            .iter_mut()
            .find(|user| user.id == "qualification-user")
            .ok_or(AuthError::InvalidRequest)?
            .enabled = false;
        let user_service = TokenService::from_snapshot(
            disabled_user,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        assert!(matches!(
            user_service.verify(&token, now),
            Err(AuthError::InvalidToken)
        ));
        assert!(matches!(
            user_service.replay_project_token(&replay_record, now),
            Err(AuthError::Unauthorized)
        ));

        let mut disabled_project = service.snapshot().clone();
        disabled_project
            .projects
            .iter_mut()
            .find(|project| project.id == "qualification-project")
            .ok_or(AuthError::InvalidRequest)?
            .enabled = false;
        let project_service = TokenService::from_snapshot(
            disabled_project,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;
        assert!(matches!(
            project_service.verify(&token, now),
            Err(AuthError::InvalidToken)
        ));
        assert!(matches!(
            project_service.replay_project_token(&replay_record, now),
            Err(AuthError::Unauthorized)
        ));
        Ok(())
    }

    #[test]
    fn membership_removal_keeps_owner_scoped_authority_until_expiry() -> Result<(), AuthError> {
        // SPEC-0044 existing-token semantics: removing the last membership
        // prevents new scoped issuance immediately, while an already-issued
        // token is bounded only by its (EA-capped) expiry.
        let service = service_with_governance_credential(true)?;
        let now = UNIX_EPOCH + Duration::from_secs(30_000);
        let (token, _) = service.issue_project_token(
            "qualification-user",
            "qualification-project",
            now,
            Duration::from_secs(900),
        )?;

        let mut removed = service.snapshot().clone();
        removed
            .assignments
            .retain(|assignment| assignment.user_id != "qualification-user");
        let removed_service = TokenService::from_snapshot(
            removed,
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )?;

        // New issuance no longer acquires the project scope.
        assert!(matches!(
            removed_service.issue_project_token(
                "qualification-user",
                "qualification-project",
                now,
                Duration::from_secs(900),
            ),
            Err(AuthError::Unauthorized)
        ));
        // Role re-derivation drops the membership roles...
        let details = removed_service.verify_details(&token, now)?;
        assert!(details.token.roles().is_empty());
        // ...while the token itself stays valid until its recorded expiry.
        let verified = removed_service.verify(&token, now)?;
        let now_secs = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::InvalidRequest)?
            .as_secs();
        assert_eq!(verified.expires, now_secs + 900);
        assert!(matches!(
            removed_service.verify(&token, UNIX_EPOCH + Duration::from_secs(30_000 + 901)),
            Err(AuthError::ExpiredToken)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn reload_picks_up_credential_disable() -> Result<(), AuthError> {
        use o3k_store::governance::{
            GOVERNANCE_CREDENTIAL_KIND_PASSWORD, GOVERNANCE_CREDENTIAL_STATUS_ACTIVE,
            GOVERNANCE_DISCLOSURE_COMMITTED, GovernanceMutationRepository,
            GovernanceReadRepository,
        };
        let store = Arc::new(
            o3k_store::testkit::open_memory()
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?,
        );
        seed_identity_defaults(
            store.as_ref(),
            &BootstrapConfig {
                catalog_endpoint: "http://127.0.0.1:8080".to_owned(),
                bootstrap_password: Secret::new("password".to_owned()),
                cinder_password: None,
                cinder_endpoint: None,
                pbkdf2_iterations: 1_000,
                extra_projects: Vec::new(),
            },
        )
        .await
        .map_err(|_| AuthError::IdentityUnavailable)?;
        store
            .insert_keystone_user(&o3k_store::KeystoneUserRecord {
                id: "qualification-user".to_owned(),
                domain_id: "default".to_owned(),
                name: "qualification".to_owned(),
                password_hash: PasswordHash::derive_with_iterations("placeholder", 1_000)
                    .map_err(|_| AuthError::IdentityUnavailable)?
                    .encoded()
                    .to_owned(),
                email: None,
                enabled: true,
                created_at: now_rfc3339(),
            })
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        store
            .insert_keystone_project(&o3k_store::KeystoneProjectRecord {
                id: "qualification-project".to_owned(),
                domain_id: "default".to_owned(),
                name: "qualification".to_owned(),
                description: None,
                enabled: true,
                created_at: now_rfc3339(),
            })
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        store
            .insert_keystone_role_assignment(&o3k_store::KeystoneRoleAssignmentRecord {
                id: "assignment-qualification-1".to_owned(),
                user_id: "qualification-user".to_owned(),
                project_id: "qualification-project".to_owned(),
                role_id: "member".to_owned(),
                created_at: now_rfc3339(),
            })
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?;
        let verifier = PasswordHash::derive_with_iterations("credential-secret", 1_000)
            .map_err(|_| AuthError::IdentityUnavailable)?;
        let service = TokenService::load(
            store.clone(),
            Secret::new("a-secure-signing-key-with-at-least-32-bytes".to_owned()),
            Duration::from_secs(3600),
        )
        .await?;
        let now = SystemTime::now();
        assert!(matches!(
            service.issue(&qualification_password_request("credential-secret"), now),
            Err(AuthError::Unauthorized)
        ));

        // Register the already disclosure-committed credential atomically with
        // its audit event and request pin, reload, and authenticate.
        let timestamp = now_rfc3339();
        let audit = |tag: &str| o3k_store::AuditEventRecord {
            event_id: format!("credential-audit-{tag}"),
            timestamp: timestamp.clone(),
            request_id: format!("credential-request-{tag}"),
            audit_id: format!("credential-audit-id-{tag}"),
            principal_id: "operator".to_owned(),
            principal_kind: "user".to_owned(),
            effective_scope: "system".to_owned(),
            effective_scope_kind: "project".to_owned(),
            service: "governance".to_owned(),
            action: "governance:ManageCredential".to_owned(),
            resource_type: Some("governance:governance".to_owned()),
            resource_id: Some("credential-1".to_owned()),
            owner_scope: Some("system".to_owned()),
            owner_scope_kind: Some("project".to_owned()),
            operation_id: Some(format!("credential-operation-{tag}")),
            outcome: "succeeded".to_owned(),
            reason_category: None,
        };
        let request = |tag: &str| o3k_store::GovernanceRequestRecord {
            request_id: format!("credential-request-{tag}"),
            action: "governance:ManageCredential".to_owned(),
            fingerprint: format!("credential-fingerprint-{tag}"),
            operation_id: format!("credential-operation-{tag}"),
            response_json: "{}".to_owned(),
            created_at: timestamp.clone(),
        };
        let credential = o3k_store::GovernanceCredentialRecord {
            id: "credential-1".to_owned(),
            principal_id: "qualification-user".to_owned(),
            kind: GOVERNANCE_CREDENTIAL_KIND_PASSWORD.to_owned(),
            verifier: verifier.encoded().to_owned(),
            status: GOVERNANCE_CREDENTIAL_STATUS_ACTIVE.to_owned(),
            disclosure_state: GOVERNANCE_DISCLOSURE_COMMITTED.to_owned(),
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
        };
        assert!(
            store
                .create_governance_credential_with_audit(
                    &credential,
                    &audit("create"),
                    &request("create"),
                )
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?
        );
        service.reload(store.clone()).await?;
        let (token, _) = service
            .issue_with_password_upgrade(&qualification_password_request("credential-secret"), now)
            .await?;
        assert!(service.verify(&token, now).is_ok());
        let upgraded_credential = store
            .get_governance_credential("credential-1")
            .await
            .map_err(|_| AuthError::IdentityUnavailable)?
            .ok_or(AuthError::IdentityUnavailable)?;
        assert_eq!(
            upgraded_credential.disclosure_state,
            GOVERNANCE_DISCLOSURE_COMMITTED
        );
        assert!(
            upgraded_credential
                .verifier
                .starts_with("pbkdf2-sha256$600000$")
        );
        assert_eq!(
            service.snapshot().credentials[0]
                .verifier
                .encoded()
                .to_owned(),
            upgraded_credential.verifier
        );

        // Disabling the credential plus reload blocks new exchanges, while the
        // already-issued token is unaffected (credential disable does not
        // revoke issued tokens).
        assert!(
            store
                .disable_governance_credential_with_audit(
                    "credential-1",
                    &audit("disable"),
                    &request("disable"),
                    &timestamp,
                )
                .await
                .map_err(|_| AuthError::IdentityUnavailable)?
        );
        service.reload(store.clone()).await?;
        assert!(matches!(
            service.issue(&qualification_password_request("credential-secret"), now),
            Err(AuthError::Unauthorized)
        ));
        assert!(service.verify(&token, now).is_ok());
        Ok(())
    }
}
