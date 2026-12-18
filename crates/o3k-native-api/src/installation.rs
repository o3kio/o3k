//! Retained Early Access installation identity context.
//!
//! The daemon verifies `/etc/o3k/installation-identity.json` once at startup
//! before serving API requests. Request handlers only read this immutable
//! retained value; they never re-resolve identity from request data or a
//! per-request filesystem/environment lookup.

use serde::{Deserialize, Serialize};

/// Verified EA installation payload retained in `NativeApiState`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlyAccessInstallation {
    pub format: String,
    pub profile: String,
    pub authority: String,
    pub installation_id: String,
    pub site_id: String,
    pub release_version: String,
    pub release_artifact_sha256: String,
}

impl EarlyAccessInstallation {
    #[must_use]
    pub fn is_verified_early_access(&self) -> bool {
        self.format == "o3k-installation-identity-v1"
            && self.profile == "early-access-v1"
            && self.authority == "installation-local"
            && crate::operator_bootstrap::normalize_uuid_v4(&self.installation_id)
                .is_some_and(|id| id == self.installation_id)
            && crate::operator_bootstrap::normalize_uuid_v4(&self.site_id)
                .is_some_and(|id| id == self.site_id)
            && self.installation_id != self.site_id
    }
}

/// Startup installation context retained in native API state.
///
/// `NotEarlyAccess` means the installed selector is absent/legacy/C1/TestLab.
/// `UnverifiedEarlyAccess` means EA was selected but startup could not verify a
/// safe identity; the daemon is not ready for bootstrap/system-password work.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum InstallationContext {
    #[default]
    NotEarlyAccess,
    UnverifiedEarlyAccess,
    Verified(EarlyAccessInstallation),
}

impl InstallationContext {
    #[must_use]
    pub fn verified_early_access(&self) -> Option<&EarlyAccessInstallation> {
        match self {
            Self::Verified(installation) if installation.is_verified_early_access() => {
                Some(installation)
            }
            _ => None,
        }
    }

    #[must_use]
    pub fn is_verified_early_access(&self) -> bool {
        self.verified_early_access().is_some()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn installation(installation_id: &str, site_id: &str) -> EarlyAccessInstallation {
        EarlyAccessInstallation {
            format: "o3k-installation-identity-v1".to_owned(),
            profile: "early-access-v1".to_owned(),
            authority: "installation-local".to_owned(),
            installation_id: installation_id.to_owned(),
            site_id: site_id.to_owned(),
            release_version: "v0.4.1".to_owned(),
            release_artifact_sha256: "a".repeat(64),
        }
    }

    #[test]
    fn verified_identity_rejects_equal_installation_and_site_ids() {
        let distinct = installation(
            "018f1f6d-7b7a-4cc2-9c1a-529c02c89a43",
            "018f1f6d-7b7a-4cc2-9c1a-529c02c89a44",
        );
        assert!(distinct.is_verified_early_access());
        let equal = installation(
            "018f1f6d-7b7a-4cc2-9c1a-529c02c89a43",
            "018f1f6d-7b7a-4cc2-9c1a-529c02c89a43",
        );
        assert!(!equal.is_verified_early_access());
        assert!(
            InstallationContext::Verified(equal)
                .verified_early_access()
                .is_none()
        );
    }
}
