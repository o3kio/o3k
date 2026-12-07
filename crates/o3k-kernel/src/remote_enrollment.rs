//! Authenticated remote EA host enrollment domain (ADR-0194).
//!
//! Typed lifecycle contracts for the per-attempt bootstrap credential, the
//! tuple-bound enrollment grant, and the bounded two-identity host
//! replacement. This module is deliberately transport- and store-free: HTTP
//! shapes live in `o3k-native-api`, persistence in `o3k-store`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Durable states of a remote enrollment grant (ADR-0194). Transitions are
/// validated by [`RemoteGrantState::transition`]; every store mutation is a
/// conditional transition on the current state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteGrantState {
    Issued,
    Issuing,
    CertificateBound,
    ProviderPending,
    ProviderApplied,
    Consumed,
    Expired,
    Revoked,
    Rejected,
}

impl RemoteGrantState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::Issuing => "issuing",
            Self::CertificateBound => "certificate_bound",
            Self::ProviderPending => "provider_pending",
            Self::ProviderApplied => "provider_applied",
            Self::Consumed => "consumed",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(value: &str) -> Result<Self, RemoteEnrollmentError> {
        match value {
            "issued" => Ok(Self::Issued),
            "issuing" => Ok(Self::Issuing),
            "certificate_bound" => Ok(Self::CertificateBound),
            "provider_pending" => Ok(Self::ProviderPending),
            "provider_applied" => Ok(Self::ProviderApplied),
            "consumed" => Ok(Self::Consumed),
            "expired" => Ok(Self::Expired),
            "revoked" => Ok(Self::Revoked),
            "rejected" => Ok(Self::Rejected),
            _ => Err(RemoteEnrollmentError::InvalidState(value.to_owned())),
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Consumed | Self::Expired | Self::Revoked | Self::Rejected
        )
    }

    /// Validated conditional transition. Returns the target when allowed.
    /// Provider-mutation states preserve an already-durable operation intent:
    /// an applied provider mutation is never described as rolled back.
    pub fn transition(self, next: Self) -> Result<Self, RemoteEnrollmentError> {
        let allowed = match (self, next) {
            // Issuance saga: failure before durable binding returns to issued;
            // a binding error rejects; expiry/revocation can interrupt.
            (Self::Issued, Self::Issuing | Self::Expired | Self::Revoked | Self::Rejected)
            // An unresolved issuer outcome is never retried as a fresh
            // signing: it resolves to certificate_bound, returns to issued on
            // an observed failure, or is rejected/expired.
            | (Self::Issuing, Self::CertificateBound | Self::Issued | Self::Rejected | Self::Expired | Self::Revoked)
            // Join saga: certificate binding commits before any provider call.
            | (Self::CertificateBound, Self::ProviderPending | Self::Expired | Self::Revoked | Self::Rejected)
            // Provider outcome observed by operation identity.
            | (Self::ProviderPending, Self::ProviderApplied | Self::Consumed | Self::Rejected | Self::Expired)
            // Completion is recorded once, after the applied mutation.
            | (Self::ProviderApplied, Self::Consumed | Self::Expired)
            | (Self::Consumed, Self::Consumed) => true,
            _ => false,
        };
        if !allowed {
            return Err(RemoteEnrollmentError::InvalidTransition {
                from: self,
                to: next,
            });
        }
        Ok(next)
    }
}

/// Durable states of a per-attempt bootstrap credential (verifier only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteCredentialState {
    Active,
    Revoked,
    Consumed,
    Expired,
}

impl RemoteCredentialState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Consumed => "consumed",
            Self::Expired => "expired",
        }
    }

    pub fn parse(value: &str) -> Result<Self, RemoteEnrollmentError> {
        match value {
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            "consumed" => Ok(Self::Consumed),
            "expired" => Ok(Self::Expired),
            _ => Err(RemoteEnrollmentError::InvalidState(value.to_owned())),
        }
    }

    /// Revocation immediately denies later `init`/`issue`.
    pub fn transition(self, next: Self) -> Result<Self, RemoteEnrollmentError> {
        let allowed = matches!(
            (self, next),
            (Self::Active, Self::Revoked | Self::Consumed | Self::Expired)
                | (Self::Consumed, Self::Consumed)
        );
        if !allowed {
            return Err(RemoteEnrollmentError::InvalidCredentialTransition {
                from: self,
                to: next,
            });
        }
        Ok(next)
    }
}

/// Phases of a durable two-identity replacement operation (ADR-0194).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplacementPhase {
    Accepted,
    Fencing,
    OldRemoved,
    ProviderPending,
    ProviderApplied,
    Completed,
    Rejected,
    Unknown,
}

impl ReplacementPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Fencing => "fencing",
            Self::OldRemoved => "old_removed",
            Self::ProviderPending => "provider_pending",
            Self::ProviderApplied => "provider_applied",
            Self::Completed => "completed",
            Self::Rejected => "rejected",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Result<Self, RemoteEnrollmentError> {
        match value {
            "accepted" => Ok(Self::Accepted),
            "fencing" => Ok(Self::Fencing),
            "old_removed" => Ok(Self::OldRemoved),
            "provider_pending" => Ok(Self::ProviderPending),
            "provider_applied" => Ok(Self::ProviderApplied),
            "completed" => Ok(Self::Completed),
            "rejected" => Ok(Self::Rejected),
            "unknown" => Ok(Self::Unknown),
            _ => Err(RemoteEnrollmentError::InvalidState(value.to_owned())),
        }
    }
}

/// Exact durable identity binding for one enrolled host (ADR-0194).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHostIdentity {
    pub installation_id: String,
    pub site_id: String,
    pub agent_id: String,
    pub agent_epoch: String,
    pub certificate_sha256: String,
    pub grant_id: String,
    pub provider_id: String,
}

impl RemoteHostIdentity {
    pub fn validate(&self) -> Result<(), RemoteEnrollmentError> {
        for (kind, value, max) in [
            ("installation id", &self.installation_id, 128),
            ("site id", &self.site_id, 128),
            ("agent id", &self.agent_id, 128),
            ("agent epoch", &self.agent_epoch, 256),
            ("provider id", &self.provider_id, 128),
        ] {
            validate_component(kind, value, max)?;
        }
        validate_sha256("certificate fingerprint", &self.certificate_sha256)?;
        if uuid::Uuid::parse_str(&self.grant_id).is_err() {
            return Err(RemoteEnrollmentError::InvalidIdentity(
                "grant id is not a UUID",
            ));
        }
        Ok(())
    }
}

fn validate_component(
    kind: &'static str,
    value: &str,
    max: usize,
) -> Result<(), RemoteEnrollmentError> {
    if value.is_empty() || value.len() > max || value != value.trim() {
        return Err(RemoteEnrollmentError::InvalidIdentity(kind));
    }
    Ok(())
}

pub fn validate_sha256(kind: &'static str, value: &str) -> Result<(), RemoteEnrollmentError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RemoteEnrollmentError::InvalidIdentity(kind));
    }
    Ok(())
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RemoteEnrollmentError {
    #[error("durable grant state is invalid: {0}")]
    InvalidState(String),
    #[error("invalid grant transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: RemoteGrantState,
        to: RemoteGrantState,
    },
    #[error("invalid credential transition from {from:?} to {to:?}")]
    InvalidCredentialTransition {
        from: RemoteCredentialState,
        to: RemoteCredentialState,
    },
    #[error("identity binding is invalid: {0}")]
    InvalidIdentity(&'static str),
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn grant_state_machine_enforces_advertised_saga() {
        // Happy path.
        let mut state = RemoteGrantState::Issued;
        for next in [
            RemoteGrantState::Issuing,
            RemoteGrantState::CertificateBound,
            RemoteGrantState::ProviderPending,
            RemoteGrantState::ProviderApplied,
            RemoteGrantState::Consumed,
        ] {
            state = state.transition(next).unwrap_or_else(|error| {
                panic!("transition {state:?} -> {next:?} must be valid: {error}")
            });
        }
        // Terminal states accept no further mutation.
        for terminal in [
            RemoteGrantState::Consumed,
            RemoteGrantState::Expired,
            RemoteGrantState::Revoked,
            RemoteGrantState::Rejected,
        ] {
            assert!(terminal.transition(RemoteGrantState::Issued).is_err());
            assert!(terminal.is_terminal());
        }
        assert!(!RemoteGrantState::Issued.is_terminal());
    }

    #[test]
    fn interrupted_issuance_never_jumps_to_fresh_signing() {
        // issuing -> provider_pending is impossible: a certificate binding
        // must be observed first.
        assert!(
            RemoteGrantState::Issuing
                .transition(RemoteGrantState::ProviderPending)
                .is_err()
        );
        // observed failure returns to issued; binding error rejects.
        assert_eq!(
            RemoteGrantState::Issuing.transition(RemoteGrantState::Issued),
            Ok(RemoteGrantState::Issued)
        );
        assert_eq!(
            RemoteGrantState::Issuing.transition(RemoteGrantState::Rejected),
            Ok(RemoteGrantState::Rejected)
        );
        // a consumed grant cannot be reissued or revoked backwards.
        assert!(
            RemoteGrantState::Consumed
                .transition(RemoteGrantState::Issued)
                .is_err()
        );
    }

    #[test]
    fn revocation_preserves_durable_provider_operation() {
        // provider_pending must be observed (applied/rejected), not revoked:
        // an applied mutation is never described as rolled back.
        assert!(
            RemoteGrantState::ProviderPending
                .transition(RemoteGrantState::Revoked)
                .is_err()
        );
        assert_eq!(
            RemoteGrantState::CertificateBound.transition(RemoteGrantState::Revoked),
            Ok(RemoteGrantState::Revoked)
        );
    }

    #[test]
    fn credential_revocation_is_terminal_and_denies_use() {
        assert_eq!(
            RemoteCredentialState::Active.transition(RemoteCredentialState::Revoked),
            Ok(RemoteCredentialState::Revoked)
        );
        assert!(
            RemoteCredentialState::Revoked
                .transition(RemoteCredentialState::Active)
                .is_err()
        );
        assert!(
            RemoteCredentialState::Consumed
                .transition(RemoteCredentialState::Revoked)
                .is_err()
        );
    }

    #[test]
    fn identity_binding_validation_rejects_malformed_values() {
        let valid = RemoteHostIdentity {
            installation_id: "install-1".into(),
            site_id: "site-1".into(),
            agent_id: "agent-1".into(),
            agent_epoch: "epoch-1".into(),
            certificate_sha256: "a".repeat(64),
            grant_id: uuid::Uuid::new_v4().to_string(),
            provider_id: "provider-1".into(),
        };
        assert!(valid.validate().is_ok());

        let mut bad = valid.clone();
        bad.certificate_sha256 = "not-hex".into();
        assert!(bad.validate().is_err());

        let mut bad = valid.clone();
        bad.grant_id = "not-a-uuid".into();
        assert!(bad.validate().is_err());

        let mut bad = valid;
        bad.agent_epoch = " padded".into();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn state_parsing_round_trips() {
        for state in [
            RemoteGrantState::Issued,
            RemoteGrantState::Issuing,
            RemoteGrantState::CertificateBound,
            RemoteGrantState::ProviderPending,
            RemoteGrantState::ProviderApplied,
            RemoteGrantState::Consumed,
            RemoteGrantState::Expired,
            RemoteGrantState::Revoked,
            RemoteGrantState::Rejected,
        ] {
            assert_eq!(RemoteGrantState::parse(state.as_str()), Ok(state));
        }
        assert!(RemoteGrantState::parse("bogus").is_err());
        assert_eq!(
            RemoteCredentialState::parse("active"),
            Ok(RemoteCredentialState::Active)
        );
        assert_eq!(
            ReplacementPhase::parse("old_removed"),
            Ok(ReplacementPhase::OldRemoved)
        );
    }
}
