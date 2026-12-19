//! Public repository trait re-exports kept in one module so the crate root
//! stays within the frozen module production-line budget.

pub use crate::governance::{
    CreateAssignmentOutcome, GovernanceAssignmentFilter, GovernanceMutationRepository,
    GovernancePrincipalRecord, GovernanceReadRepository, GovernanceReferences,
    GovernanceRepository, GovernanceRoleGrantRecord,
};
pub use crate::port::durable::{
    AgentCommandRepository, ArtifactTransferRepository, DurableStore, ImageOverlayRepository,
    NetworkPlanWorkRepository, OperationRepository, ProviderReferenceRepository,
    RelationshipRepository, RepositoryPage, ResourceRelationshipRecord, ResourceRepository,
    StoreControlRepository,
};
pub use crate::port::service_repos::{
    AuditRepository, BootstrapRepository, BuildingBlockRepository, CanonicalEndpointRepository,
    CanonicalL3GatewayRepository, CanonicalNetworkRepository, CanonicalRealmRepository,
    CompositionRepository, ComputeRepository, FabricHostIdentityRepository, IdentityRepository,
    ImageRepository, KeypairRepository, NetworkIntentRepository, NetworkProjectionRepository,
    NetworkRepository, PlacementRepository, RemoteEnrollmentRepository, SecurityGroupRepository,
    VolumeAttachmentRepository,
};
