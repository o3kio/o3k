//! Early Access installation admission.
//!
//! The EA profile is selected by the authenticated release manifest and a
//! root-owned installation identity written by the installer. This module is
//! intentionally separate from C1: an EA identity never satisfies or
//! weakens the recovery-qualified selector.

use ed25519_dalek::SigningKey;
use serde::{
    Deserialize, Serialize,
    de::{MapAccess, Visitor},
};
use std::{
    collections::BTreeMap,
    fmt, fs,
    io::Write,
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
};

use rustix::{
    fs::{
        AtFlags, Mode, OFlags, RenameFlags, fchmod, open, openat, renameat_with, statat, unlinkat,
    },
    process::geteuid,
};

pub const EA_IDENTITY_PATH: &str = "/etc/o3k/installation-identity.json";
const EA_KEY_PATH: &str = "/etc/o3k/installation-local.key";
const C1_POLICY_PATH: &str = "/etc/o3k/installation-policy.json";
const C1_TRUST_PATH: &str = "/etc/o3k/recovery-trust.json";

struct UniqueManifest(BTreeMap<String, serde_json::Value>);

impl<'de> Deserialize<'de> for UniqueManifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ManifestVisitor;
        impl<'de> Visitor<'de> for ManifestVisitor {
            type Value = UniqueManifest;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object with unique manifest keys")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut values = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
                    if values.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate manifest key"));
                    }
                }
                Ok(UniqueManifest(values))
            }
        }
        deserializer.deserialize_map(ManifestVisitor)
    }
}

fn publication_temp_name(name: &str) -> String {
    format!("{name}.tmp-{}", uuid::Uuid::new_v4())
}

fn publish_new_file(
    directory: &fs::File,
    name: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<(), &'static str> {
    let temporary = publication_temp_name(name);
    let result = (|| {
        let fd = openat(
            directory.as_fd(),
            temporary.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|_| "cannot create installation-local trust staging file")?;
        let mut file = fs::File::from(fd);
        fchmod(file.as_fd(), Mode::from_raw_mode(mode))
            .map_err(|_| "cannot set installation-local trust file mode")?;
        let metadata = file
            .metadata()
            .map_err(|_| "cannot inspect installation-local trust staging file")?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o7777 != mode
            || metadata.nlink() != 1
        {
            return Err("installation-local trust staging file is unsafe");
        }
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| "cannot persist installation-local trust staging file")?;
        renameat_with(
            directory.as_fd(),
            temporary.as_str(),
            directory.as_fd(),
            name,
            RenameFlags::NOREPLACE,
        )
        .map_err(|_| "cannot safely publish installation-local trust file")?;
        directory
            .sync_all()
            .map_err(|_| "cannot persist installation-local trust directory")?;
        let published = statat(directory.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| "cannot verify published installation-local trust file")?;
        if published.st_dev != metadata.dev() || published.st_ino != metadata.ino() {
            return Err("published installation-local trust file changed identity");
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = unlinkat(directory.as_fd(), temporary.as_str(), AtFlags::empty());
    }
    result
}

fn service_uid() -> Result<u32, &'static str> {
    let passwd_path = Path::new("/etc/passwd");
    let metadata = fs::symlink_metadata(passwd_path)
        .map_err(|_| "Early Access service identity cannot be observed")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
    {
        return Err("Early Access service identity database is unsafe");
    }
    let contents = fs::read_to_string(passwd_path)
        .map_err(|_| "Early Access service identity cannot be read")?;
    let mut matches = contents.lines().filter_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == "o3k")
            .then(|| fields.nth(1)?.parse::<u32>().ok())
            .flatten()
    });
    let uid = matches
        .next()
        .ok_or("Early Access service identity is missing")?;
    if matches.next().is_some() {
        return Err("Early Access service identity is ambiguous");
    }
    Ok(uid)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Selector {
    Legacy,
    C1,
    EarlyAccess,
}

type IdentityPayload = o3k_storage::InstallationIdentityPayload;
#[cfg(test)]
type IdentityEnvelope = o3k_storage::InstallationIdentityEnvelope;

/// Retained verified installation identity payload. Only the fields needed by
/// runtime authority decisions are exposed; filesystem bindings and signature
/// material remain internal verification inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedInstallation {
    pub format: String,
    pub profile: String,
    pub authority: String,
    pub installation_id: String,
    pub site_id: String,
    pub release_version: String,
    pub release_artifact_sha256: String,
}

impl From<&IdentityPayload> for VerifiedInstallation {
    fn from(payload: &IdentityPayload) -> Self {
        Self {
            format: payload.format.clone(),
            profile: payload.profile.clone(),
            authority: payload.authority.clone(),
            installation_id: payload.installation_id.clone(),
            site_id: payload.site_id.clone(),
            release_version: payload.release_version.clone(),
            release_artifact_sha256: payload.release_artifact_sha256.clone(),
        }
    }
}

/// Validate authenticated release selection and the durable, root-owned EA
/// identity before an installed control-plane process opens state or listens.
pub fn verify_startup(
    data_root: &Path,
    expected_backend: Option<&str>,
) -> Result<bool, &'static str> {
    verify_startup_identity(data_root, expected_backend).map(|verified| verified.is_some())
}

/// Verifies the installed selector and, when Early Access is selected, returns
/// the retained verified installation identity payload. `Ok(None)` means EA is
/// not selected (TestLab/legacy/C1 selector); `Err` means EA was selected but
/// the installation identity or trust boundary could not be verified.
pub fn verify_startup_identity(
    data_root: &Path,
    expected_backend: Option<&str>,
) -> Result<Option<VerifiedInstallation>, &'static str> {
    let manifest_path = Path::new("/usr/local/share/o3k/release-manifest.json");
    let manifest = match crate::upgrade::release_identity::read_fixed_installed_release_manifest() {
        Ok(bytes) => bytes,
        Err(_) => {
            return match fs::symlink_metadata(manifest_path) {
                Ok(_) => Err("installed release manifest is unsafe or unavailable"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err("installed release manifest cannot be observed"),
            };
        }
    };
    let (object, selector) = selector_from_manifest(&manifest)?;
    match selector {
        Selector::Legacy | Selector::C1 => return Ok(None),
        Selector::EarlyAccess => {}
    }

    // Any C1 artifact, even malformed or partial state, blocks EA admission.
    for path in [
        Path::new(C1_POLICY_PATH),
        Path::new(C1_TRUST_PATH),
        Path::new("/var/lib/o3k-recovery"),
        Path::new("/var/lib/o3k-recovery-state"),
    ] {
        match fs::symlink_metadata(path) {
            Ok(_) => return Err("C1 or recovery state blocks Early Access admission"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("C1 or recovery state cannot be safely observed"),
        }
    }

    let identity = read_identity(Path::new(EA_IDENTITY_PATH), Path::new(EA_KEY_PATH))?;
    verify_private_key_posture()?;
    let payload = &identity.payload;
    if payload.format != "o3k-installation-identity-v1"
        || payload.profile != "early-access-v1"
        || payload.authority != "installation-local"
        || payload.backend != "postgresql"
        || expected_backend.is_some_and(|backend| backend != payload.backend)
        || payload.data_root != data_root.to_string_lossy()
        || payload.config_root != "/etc/o3k"
    {
        return Err("Early Access installation identity does not match runtime configuration");
    }
    if object.get("version").and_then(|v| v.as_str()) != Some(payload.release_version.as_str())
        || object
            .get("release_artifact_sha256")
            .and_then(|v| v.as_str())
            != Some(payload.release_artifact_sha256.as_str())
    {
        return Err("Early Access installation identity does not match authenticated release");
    }
    let data_metadata =
        fs::symlink_metadata(data_root).map_err(|_| "Early Access state root is unavailable")?;
    let o3k_uid = service_uid()?;
    let config_metadata =
        fs::symlink_metadata("/etc/o3k").map_err(|_| "Early Access config root is unavailable")?;
    if data_metadata.file_type().is_symlink()
        || !data_metadata.is_dir()
        || (data_metadata.uid() != 0 && data_metadata.uid() != o3k_uid)
        || data_metadata.mode() & 0o022 != 0
        || config_metadata.file_type().is_symlink()
        || !config_metadata.is_dir()
        || config_metadata.uid() != 0
        || config_metadata.mode() & 0o022 != 0
        || payload.data_root_device != data_metadata.dev()
        || payload.data_root_inode != data_metadata.ino()
        || payload.config_root_device != config_metadata.dev()
        || payload.config_root_inode != config_metadata.ino()
    {
        return Err("Early Access installation directory binding changed");
    }
    if !is_uuid_v4(&payload.installation_id)
        || !is_uuid_v4(&payload.site_id)
        || payload.installation_id == payload.site_id
    {
        return Err("Early Access installation identity is malformed");
    }
    Ok(Some(VerifiedInstallation::from(payload)))
}

/// Root-only local verification used by the installation-owner operator CLI.
/// Performs the same full startup identity verification as `o3kd`.
pub fn verify_local_identity() -> Result<VerifiedInstallation, &'static str> {
    if geteuid().as_raw() != 0 {
        return Err("Early Access operator bootstrap requires root");
    }
    verify_startup_identity(Path::new("/var/lib/o3k"), Some("postgresql"))?
        .ok_or("Early Access installation identity is not selected")
}

fn selector_from_manifest(
    bytes: &[u8],
) -> Result<(serde_json::Map<String, serde_json::Value>, Selector), &'static str> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let UniqueManifest(values) = UniqueManifest::deserialize(&mut deserializer)
        .map_err(|_| "installed release manifest is malformed")?;
    deserializer
        .end()
        .map_err(|_| "installed release manifest is malformed")?;
    let object = serde_json::Map::from_iter(values);
    let has_c1 = [
        "installation_policy_format",
        "installation_policy_path",
        "installation_policy_authority",
        "installation_policy_v2_authority",
    ]
    .iter()
    .any(|key| object.contains_key(*key));
    let has_ea_selector = object.contains_key("installation_security_profile")
        || object.contains_key("installation_authority");
    if has_c1 && has_ea_selector {
        return Err("release manifest contains conflicting installation authorities");
    }
    if has_c1 {
        return Ok((object, Selector::C1));
    }
    if !has_ea_selector {
        return Ok((object, Selector::Legacy));
    }
    if object
        .get("installation_security_profile")
        .and_then(|v| v.as_str())
        != Some("early-access-v1")
        || object
            .get("installation_authority")
            .and_then(|v| v.as_str())
            != Some("installation-local")
        || object.get("profile_id").and_then(|v| v.as_str()) != Some("o3k-early-access-v1")
    {
        return Err("release manifest installation profile or authority is unsupported");
    }
    Ok((object, Selector::EarlyAccess))
}

fn map_identity_error(error: o3k_storage::InstallationIdentityError) -> &'static str {
    match error {
        o3k_storage::InstallationIdentityError::Unavailable => {
            "Early Access installation identity is unavailable"
        }
        o3k_storage::InstallationIdentityError::Unsafe => {
            "Early Access installation identity is unsafe"
        }
        o3k_storage::InstallationIdentityError::Malformed => {
            "Early Access installation identity is malformed"
        }
        o3k_storage::InstallationIdentityError::SignatureInvalid => {
            "Early Access installation identity signature is invalid"
        }
    }
}

fn read_identity(
    path: &Path,
    trust_anchor: &Path,
) -> Result<o3k_storage::InstallationIdentity, &'static str> {
    o3k_storage::load_installation_identity(path, trust_anchor).map_err(map_identity_error)
}

fn verify_private_key_posture() -> Result<(), &'static str> {
    o3k_storage::read_controlled_file(
        Path::new(EA_KEY_PATH),
        o3k_storage::TRUST_ANCHOR_POSTURE,
        32,
        32,
    )
    .map(|_| ())
    .map_err(|error| match error {
        o3k_storage::SafeFileError::Unavailable => {
            "Early Access installation-local trust key is unavailable"
        }
        o3k_storage::SafeFileError::Unsafe => "Early Access installation-local trust key is unsafe",
    })
}

#[cfg(test)]
fn verify_envelope(
    envelope: &IdentityEnvelope,
    anchor_public_key: &[u8; 32],
) -> Result<(), &'static str> {
    o3k_storage::envelope_verification(envelope, anchor_public_key).map_err(|error| match error {
        o3k_storage::InstallationIdentityError::SignatureInvalid => {
            "Early Access installation identity signature is invalid"
        }
        o3k_storage::InstallationIdentityError::Unavailable
        | o3k_storage::InstallationIdentityError::Unsafe
        | o3k_storage::InstallationIdentityError::Malformed => {
            "Early Access installation identity is malformed"
        }
    })
}

/// Create the signed installation-local identity for an authenticated EA
/// release. Call only after installer preflight and before service startup.
pub fn provision(data_root: &Path) -> Result<(), &'static str> {
    if geteuid().as_raw() != 0 {
        return Err("Early Access installation trust provisioning requires root");
    }
    let manifest = crate::upgrade::release_identity::read_fixed_installed_release_manifest()
        .map_err(|_| "authenticated Early Access release manifest is unavailable")?;
    let (_, selector) = selector_from_manifest(&manifest)?;
    if selector != Selector::EarlyAccess {
        return Err("installation-local trust requires an authenticated Early Access release");
    }
    for path in [
        Path::new(C1_POLICY_PATH),
        Path::new(C1_TRUST_PATH),
        Path::new("/var/lib/o3k-recovery"),
        Path::new("/var/lib/o3k-recovery-state"),
        Path::new(EA_IDENTITY_PATH),
        Path::new(EA_KEY_PATH),
    ] {
        match fs::symlink_metadata(path) {
            Ok(_) => {
                return Err("existing installation or trust state blocks fresh EA provisioning");
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("installation trust state cannot be safely observed"),
        }
    }
    let data =
        fs::symlink_metadata(data_root).map_err(|_| "Early Access state root is unavailable")?;
    let config =
        fs::symlink_metadata("/etc/o3k").map_err(|_| "Early Access config root is unavailable")?;
    if data_root != Path::new("/var/lib/o3k")
        || data.file_type().is_symlink()
        || !data.is_dir()
        || data.uid() != 0
        || data.mode() & 0o022 != 0
        || config.file_type().is_symlink()
        || !config.is_dir()
        || config.uid() != 0
        || config.mode() & 0o022 != 0
    {
        return Err("Early Access installation directories are unsafe");
    }
    let config_fd = open(
        "/etc/o3k",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| "Early Access config root is unavailable")?;
    let config_directory = fs::File::from(config_fd);
    let opened_config = config_directory
        .metadata()
        .map_err(|_| "Early Access config root is unsafe")?;
    if opened_config.dev() != config.dev() || opened_config.ino() != config.ino() {
        return Err("Early Access config root changed during provisioning");
    }
    let manifest_value: serde_json::Value = serde_json::from_slice(&manifest)
        .map_err(|_| "authenticated Early Access release manifest is malformed")?;
    let version = manifest_value
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or("authenticated Early Access release version is missing")?;
    let digest = manifest_value
        .get("release_artifact_sha256")
        .and_then(|v| v.as_str())
        .filter(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
        .ok_or("authenticated Early Access release digest is missing")?;
    let mut seed = [0u8; 32];
    openssl::rand::rand_bytes(&mut seed).map_err(|_| "cannot generate installation-local trust")?;
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    let payload = IdentityPayload {
        format: o3k_storage::INSTALLATION_IDENTITY_SCHEMA.into(),
        profile: o3k_storage::INSTALLATION_IDENTITY_PROFILE.into(),
        authority: o3k_storage::INSTALLATION_IDENTITY_AUTHORITY.into(),
        backend: o3k_storage::INSTALLATION_IDENTITY_BACKEND.into(),
        installation_id: uuid::Uuid::new_v4().to_string(),
        site_id: uuid::Uuid::new_v4().to_string(),
        release_version: version.into(),
        release_artifact_sha256: digest.into(),
        data_root: data_root.display().to_string(),
        config_root: "/etc/o3k".into(),
        data_root_device: data.dev(),
        data_root_inode: data.ino(),
        config_root_device: config.dev(),
        config_root_inode: config.ino(),
    };
    let envelope = o3k_storage::sign_envelope(payload, &key)
        .map_err(|_| "Early Access installation identity cannot be canonicalized")?;
    let serialized = serde_json::to_vec(&envelope)
        .map_err(|_| "Early Access installation identity cannot be serialized")?;
    let public_key_bytes = key.verifying_key().to_bytes();
    // The trust anchor is the raw 32-byte public verification key; the signing
    // seed exists only in process memory and is discarded here.
    drop(key);
    let key_result = publish_new_file(
        &config_directory,
        "installation-local.key",
        &public_key_bytes,
        0o644,
    );
    key_result?;
    let write_result = publish_new_file(
        &config_directory,
        "installation-identity.json",
        &serialized,
        0o644,
    );
    if write_result.is_err() {
        let _ = unlinkat(
            config_directory.as_fd(),
            "installation-local.key",
            AtFlags::empty(),
        );
        let _ = config_directory.sync_all();
    }
    write_result
}

fn is_canonical_uuid_v4(uuid: uuid::Uuid) -> bool {
    uuid.get_version_num() == 4 && uuid.get_variant() == uuid::Variant::RFC4122
}

fn is_uuid_v4(value: &str) -> bool {
    uuid::Uuid::parse_str(value)
        .is_ok_and(|uuid| is_canonical_uuid_v4(uuid) && uuid.hyphenated().to_string() == value)
}

/// Accepts hyphenated hex UUIDv4 in either case and returns canonical
/// lowercase hyphenated form; non-v4 or non-RFC-4122 values are rejected.
pub fn normalize_uuid_v4(value: &str) -> Option<String> {
    if !value.is_ascii() || value.len() != 36 {
        return None;
    }
    let bytes = value.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if *byte != b'-' {
                    return None;
                }
            }
            _ => {
                if !byte.is_ascii_hexdigit() {
                    return None;
                }
            }
        }
    }
    let uuid = uuid::Uuid::parse_str(value).ok()?;
    is_canonical_uuid_v4(uuid).then(|| uuid.hyphenated().to_string())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_release_manifest_keys_fail_closed() {
        let manifest = br#"{"profile_id":"o3k-early-access-v1","profile_id":"legacy","installation_security_profile":"early-access-v1","installation_authority":"installation-local"}"#;
        assert!(selector_from_manifest(manifest).is_err());
    }

    #[test]
    fn uuid_requires_canonical_spelling() {
        assert!(is_uuid_v4("018f1f6d-7b7a-4cc2-9c1a-529c02c89a43"));
        assert!(!is_uuid_v4("NOT-A-UUID"));
        assert!(!is_uuid_v4("018F1F6D-7B7A-4CC2-9C1A-529C02C89A43"));
        assert_eq!(
            normalize_uuid_v4("018F1F6D-7B7A-4CC2-9C1A-529C02C89A43").as_deref(),
            Some("018f1f6d-7b7a-4cc2-9c1a-529c02c89a43")
        );
        assert_eq!(
            normalize_uuid_v4("018f1f6d-7b7a-7cc2-9c1a-529c02c89a43"),
            None
        );
    }

    #[test]
    fn release_selector_is_explicit_and_exclusive() {
        let ea = br#"{"profile_id":"o3k-early-access-v1","installation_security_profile":"early-access-v1","installation_authority":"installation-local"}"#;
        assert_eq!(
            selector_from_manifest(ea).map(|(_, selector)| selector),
            Ok(Selector::EarlyAccess)
        );
        let c1 = br#"{"installation_policy_authority":{}}"#;
        assert_eq!(
            selector_from_manifest(c1).map(|(_, selector)| selector),
            Ok(Selector::C1)
        );
        let legacy = br#"{"profile_id":"o3k-small-edge-v1"}"#;
        assert_eq!(
            selector_from_manifest(legacy).map(|(_, selector)| selector),
            Ok(Selector::Legacy)
        );
        let conflict = br#"{"profile_id":"o3k-early-access-v1","installation_security_profile":"early-access-v1","installation_authority":"installation-local","installation_policy_authority":{}}"#;
        assert_eq!(
            selector_from_manifest(conflict).err(),
            Some("release manifest contains conflicting installation authorities")
        );
        let partial = br#"{"profile_id":"o3k-early-access-v1","installation_security_profile":"early-access-v1"}"#;
        assert_eq!(
            selector_from_manifest(partial).err(),
            Some("release manifest installation profile or authority is unsupported")
        );
    }

    #[test]
    fn local_identity_signature_authenticates_bound_payload() {
        let key = SigningKey::from_bytes(&[93; 32]);
        let payload = IdentityPayload {
            format: o3k_storage::INSTALLATION_IDENTITY_SCHEMA.into(),
            profile: o3k_storage::INSTALLATION_IDENTITY_PROFILE.into(),
            authority: o3k_storage::INSTALLATION_IDENTITY_AUTHORITY.into(),
            backend: o3k_storage::INSTALLATION_IDENTITY_BACKEND.into(),
            installation_id: "018f1f6d-7b7a-4cc2-9c1a-529c02c89a43".into(),
            site_id: "018f1f6d-7b7a-4cc2-9c1a-529c02c89a44".into(),
            release_version: "v0.4.1".into(),
            release_artifact_sha256: "a".repeat(64),
            data_root: "/var/lib/o3k".into(),
            config_root: "/etc/o3k".into(),
            data_root_device: 1,
            data_root_inode: 2,
            config_root_device: 1,
            config_root_inode: 3,
        };
        let envelope = o3k_storage::sign_envelope(payload, &key).expect("sign identity");
        let anchor = *key.verifying_key().as_bytes();
        assert_eq!(verify_envelope(&envelope, &anchor), Ok(()));
        let mut changed = envelope.clone();
        changed.payload.site_id = "018f1f6d-7b7a-4cc2-9c1a-529c02c89a45".into();
        assert_eq!(
            verify_envelope(&changed, &anchor),
            Err("Early Access installation identity signature is invalid")
        );
        let mut wrong_anchor = anchor;
        wrong_anchor[0] ^= 1;
        assert_eq!(
            verify_envelope(&envelope, &wrong_anchor),
            Err("Early Access installation identity signature is invalid")
        );
    }

    #[test]
    fn publication_temp_names_stay_adjacent_to_the_final_name() {
        let first = publication_temp_name("installation-identity.json");
        let second = publication_temp_name("installation-identity.json");
        assert_ne!(first, second);
        let suffix = first
            .strip_prefix("installation-identity.json.tmp-")
            .expect("publication temp keeps final basename prefix");
        assert!(!suffix.starts_with('.'));
        assert!(is_uuid_v4(suffix));
        assert_eq!(
            uuid::Uuid::parse_str(suffix)
                .expect("publication temp suffix is a UUID")
                .get_version_num(),
            4
        );
    }

    #[test]
    fn postgres_url_uses_the_local_socket_without_a_password() {
        let options = "postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k"
            .parse::<sqlx::postgres::PgConnectOptions>();
        assert!(options.is_ok());
    }
}
