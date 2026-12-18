use uuid::Uuid;

use super::error::StoreError;
use super::records::AgentCommandRecord;

/// Maps the durable lifecycle to the provider-neutral kernel vocabulary.
/// Provider-only fields remain on `OperationRecord` and never cross this
/// boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationState {
    Pending,
    Running,
    Succeeded,
    Retryable,
    UnknownOutcome,
    Failed,
}

impl From<OperationState> for o3k_kernel::OperationState {
    fn from(state: OperationState) -> Self {
        match state {
            OperationState::Pending => Self::Pending,
            OperationState::Running => Self::Running,
            OperationState::Succeeded => Self::Succeeded,
            OperationState::Retryable => Self::Retryable,
            OperationState::UnknownOutcome => Self::UnknownOutcome,
            OperationState::Failed => Self::Failed,
        }
    }
}

impl From<o3k_kernel::OperationState> for OperationState {
    fn from(state: o3k_kernel::OperationState) -> Self {
        match state {
            o3k_kernel::OperationState::Pending => Self::Pending,
            o3k_kernel::OperationState::Running => Self::Running,
            o3k_kernel::OperationState::Succeeded => Self::Succeeded,
            o3k_kernel::OperationState::Retryable => Self::Retryable,
            o3k_kernel::OperationState::UnknownOutcome => Self::UnknownOutcome,
            o3k_kernel::OperationState::Failed => Self::Failed,
        }
    }
}

impl OperationState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Retryable => "retryable",
            Self::UnknownOutcome => "unknown_outcome",
            Self::Failed => "failed",
        }
    }

    pub(crate) fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "pending" => Ok(Self::Pending),
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "retryable" => Ok(Self::Retryable),
            "unknown_outcome" => Ok(Self::UnknownOutcome),
            "failed" => Ok(Self::Failed),
            _ => Err(StoreError::Corrupt(format!(
                "unknown operation state `{value}`"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageOverlayState {
    Pending,
    Materializing,
    Ready,
    Deleting,
    Deleted,
    Failed,
}

impl ImageOverlayState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Materializing => "materializing",
            Self::Ready => "ready",
            Self::Deleting => "deleting",
            Self::Deleted => "deleted",
            Self::Failed => "failed",
        }
    }

    pub(crate) fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "pending" => Ok(Self::Pending),
            "materializing" => Ok(Self::Materializing),
            "ready" => Ok(Self::Ready),
            "deleting" => Ok(Self::Deleting),
            "deleted" => Ok(Self::Deleted),
            "failed" => Ok(Self::Failed),
            _ => Err(StoreError::Corrupt(format!(
                "unknown image overlay state `{value}`"
            ))),
        }
    }

    pub(crate) fn is_terminal(self) -> bool {
        matches!(self, Self::Deleted)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentCommandState {
    Pending,
    Accepted,
    Running,
    Succeeded,
    Retryable,
    UnknownOutcome,
    Failed,
}

impl AgentCommandState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Retryable => "retryable",
            Self::UnknownOutcome => "unknown_outcome",
            Self::Failed => "failed",
        }
    }

    pub(crate) fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "pending" => Ok(Self::Pending),
            "accepted" => Ok(Self::Accepted),
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "retryable" => Ok(Self::Retryable),
            "unknown_outcome" => Ok(Self::UnknownOutcome),
            "failed" => Ok(Self::Failed),
            _ => Err(StoreError::Corrupt(format!(
                "unknown agent command state `{value}`"
            ))),
        }
    }
}

pub(crate) fn agent_command_sequence_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| {
        StoreError::Corrupt("agent command sequence exceeds durable store range".to_owned())
    })
}

pub(crate) enum AgentCommandUpdatePlan {
    ReturnCurrent,
    Update {
        state: AgentCommandState,
        accepted_sequence: u64,
        last_sequence: u64,
        provider_operation_id: Option<String>,
        provider_resource_id: Option<String>,
    },
}

/// Shared validation and monotonicity rules for updating a durable agent
/// command. Both SQLite and PostgreSQL must apply the exact same checks so a
/// concurrent or replayed update can never regress terminal/unknown state,
/// rewrite provider identity, or truncate an out-of-range sequence.
pub(crate) fn plan_agent_command_update(
    current: &AgentCommandRecord,
    state: AgentCommandState,
    accepted_sequence: u64,
    last_sequence: u64,
    provider_operation_id: Option<&str>,
    provider_resource_id: Option<&str>,
) -> Result<AgentCommandUpdatePlan, StoreError> {
    let _ = agent_command_sequence_i64(accepted_sequence)?;
    let _ = agent_command_sequence_i64(last_sequence)?;
    if last_sequence < current.last_sequence {
        return Ok(AgentCommandUpdatePlan::ReturnCurrent);
    }
    if last_sequence == current.last_sequence {
        if current.state == state
            && current.accepted_sequence == accepted_sequence
            && provider_operation_id
                .is_none_or(|value| current.provider_operation_id.as_deref() == Some(value))
            && provider_resource_id
                .is_none_or(|value| current.provider_resource_id.as_deref() == Some(value))
        {
            return Ok(AgentCommandUpdatePlan::ReturnCurrent);
        }
        return Err(StoreError::Corrupt(
            "conflicting agent command evidence at one sequence".to_owned(),
        ));
    }
    if matches!(
        current.state,
        AgentCommandState::Succeeded | AgentCommandState::Failed
    ) && current.state != state
    {
        return Err(StoreError::Corrupt(
            "terminal agent command state cannot regress".to_owned(),
        ));
    }
    if current.state == AgentCommandState::UnknownOutcome
        && matches!(
            state,
            AgentCommandState::Accepted | AgentCommandState::Running
        )
    {
        return Err(StoreError::Corrupt(
            "unknown-outcome agent command cannot regress to in-flight".to_owned(),
        ));
    }
    if provider_operation_id.is_some_and(|value| {
        current
            .provider_operation_id
            .as_deref()
            .is_some_and(|existing| existing != value)
    }) || provider_resource_id.is_some_and(|value| {
        current
            .provider_resource_id
            .as_deref()
            .is_some_and(|existing| existing != value)
    }) {
        return Err(StoreError::Corrupt(
            "agent command provider identity conflicts with durable state".to_owned(),
        ));
    }
    Ok(AgentCommandUpdatePlan::Update {
        state,
        accepted_sequence: accepted_sequence.max(current.accepted_sequence),
        last_sequence,
        provider_operation_id: provider_operation_id
            .or(current.provider_operation_id.as_deref())
            .map(str::to_owned),
        provider_resource_id: provider_resource_id
            .or(current.provider_resource_id.as_deref())
            .map(str::to_owned),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalCheckpointMode {
    Passive,
    Full,
    Restart,
    Truncate,
}

impl WalCheckpointMode {
    #[must_use]
    pub fn as_pragma_str(&self) -> &'static str {
        match self {
            Self::Passive => "PASSIVE",
            Self::Full => "FULL",
            Self::Restart => "RESTART",
            Self::Truncate => "TRUNCATE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyReservation {
    Created(Uuid),
    ExistingEquivalent(Uuid),
    Conflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalAcceptanceOutcome {
    Created {
        operation_id: Uuid,
        resource_id: Uuid,
    },
    ExistingEquivalent {
        operation_id: Uuid,
        resource_id: Uuid,
    },
    Conflict,
}
