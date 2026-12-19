//! Strict Early Access installation identity and trust-anchor handling.
//!
//! The trust anchor is a raw 32-byte Ed25519 public key file. The identity
//! envelope is a canonical JSON object signed over the JCS encoding of its
//! exact 14-field payload. All file reads are directory-relative, bounded,
//! no-symlink reads with parent-chain, pre/post inode, and path-snapshot
//! verification.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rustix::fs::{AtFlags, Mode, OFlags, fstat, open, openat, statat};
use serde::{
    Deserialize, Serialize,
    de::{MapAccess, SeqAccess, Visitor},
};
use std::{
    fmt,
    fs::File,
    io::Read,
    os::fd::AsFd,
    path::{Component, Path},
};

pub const INSTALLATION_IDENTITY_SCHEMA: &str = "o3k-installation-identity-v1";
pub const INSTALLATION_IDENTITY_PROFILE: &str = "early-access-v1";
pub const INSTALLATION_IDENTITY_AUTHORITY: &str = "installation-local";
pub const INSTALLATION_IDENTITY_BACKEND: &str = "postgresql";
pub const INSTALLATION_IDENTITY_FILE_NAME: &str = "installation-identity.json";
pub const INSTALLATION_TRUST_KEY_FILE_NAME: &str = "installation-local.key";
pub const MAX_INSTALLATION_IDENTITY_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlledFilePosture {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

pub const IDENTITY_POSTURE: ControlledFilePosture = ControlledFilePosture {
    uid: 0,
    gid: 0,
    mode: 0o644,
};
pub const TRUST_ANCHOR_POSTURE: ControlledFilePosture = ControlledFilePosture {
    uid: 0,
    gid: 0,
    mode: 0o644,
};
pub const OWNERSHIP_KEY_POSTURE: ControlledFilePosture = ControlledFilePosture {
    uid: 0,
    gid: 0,
    mode: 0o600,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeFileError {
    Unavailable,
    Unsafe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallationIdentityError {
    Unavailable,
    Unsafe,
    Malformed,
    SignatureInvalid,
}

impl fmt::Display for InstallationIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "installation identity or trust anchor is unavailable",
            Self::Unsafe => "installation identity or trust anchor posture is unsafe",
            Self::Malformed => "installation identity or trust anchor is malformed",
            Self::SignatureInvalid => "installation identity signature is invalid",
        })
    }
}

impl std::error::Error for InstallationIdentityError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationIdentityPayload {
    pub format: String,
    pub profile: String,
    pub authority: String,
    pub backend: String,
    pub installation_id: String,
    pub site_id: String,
    pub release_version: String,
    pub release_artifact_sha256: String,
    pub data_root: String,
    pub config_root: String,
    pub data_root_device: u64,
    pub data_root_inode: u64,
    pub config_root_device: u64,
    pub config_root_inode: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationIdentityEnvelope {
    pub payload: InstallationIdentityPayload,
    pub verification_key: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallationIdentity {
    pub payload: InstallationIdentityPayload,
    pub verification_key_bytes: [u8; 32],
}

struct UniqueJson(serde_json::Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueJson;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueJson(serde_json::Value::Bool(value)))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueJson(serde_json::Value::Number(value.into())))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueJson(serde_json::Value::Number(value.into())))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                serde_json::Number::from_f64(value)
                    .map(|number| UniqueJson(serde_json::Value::Number(number)))
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueJson(serde_json::Value::String(value.to_owned())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(UniqueJson(serde_json::Value::String(value)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson(serde_json::Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson(serde_json::Value::Null))
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                UniqueJson::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut values = Vec::new();
                while let Some(value) = sequence.next_element::<UniqueJson>()? {
                    values.push(value.0);
                }
                Ok(UniqueJson(serde_json::Value::Array(values)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut values = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(serde::de::Error::custom("duplicate JSON object key"));
                    }
                    let value = map.next_value::<UniqueJson>()?;
                    values.insert(key, value.0);
                }
                Ok(UniqueJson(serde_json::Value::Object(values)))
            }
        }
        deserializer.deserialize_any(UniqueVisitor)
    }
}

fn strict_lower_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return None;
    }
    let bytes = hex::decode(value).ok()?;
    bytes.try_into().ok()
}

pub fn is_safe_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn is_canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|uuid| uuid.to_string() == value)
}

pub fn is_lower_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn is_safe_absolute_path(value: &str) -> bool {
    value.len() >= 2
        && value.len() <= 512
        && value.starts_with('/')
        && !value.ends_with('/')
        && !value.contains("//")
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        && value
            .split('/')
            .skip(1)
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

pub fn validate_payload(
    payload: &InstallationIdentityPayload,
) -> Result<(), InstallationIdentityError> {
    if payload.format != INSTALLATION_IDENTITY_SCHEMA
        || payload.profile != INSTALLATION_IDENTITY_PROFILE
        || payload.authority != INSTALLATION_IDENTITY_AUTHORITY
        || payload.backend != INSTALLATION_IDENTITY_BACKEND
    {
        return Err(InstallationIdentityError::Malformed);
    }
    if !is_canonical_uuid(&payload.installation_id)
        || !is_canonical_uuid(&payload.site_id)
        || !is_lower_hex_digest(&payload.release_artifact_sha256)
        || payload.release_version.is_empty()
        || payload.release_version.len() > 128
        || !payload.release_version.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-' | b':')
        })
        || !is_safe_absolute_path(&payload.data_root)
        || !is_safe_absolute_path(&payload.config_root)
    {
        return Err(InstallationIdentityError::Malformed);
    }
    Ok(())
}

pub fn envelope_verification(
    envelope: &InstallationIdentityEnvelope,
    anchor_public_key: &[u8; 32],
) -> Result<(), InstallationIdentityError> {
    validate_payload(&envelope.payload)?;
    let embedded_key = strict_lower_hex::<32>(&envelope.verification_key)
        .ok_or(InstallationIdentityError::Malformed)?;
    if &embedded_key != anchor_public_key {
        return Err(InstallationIdentityError::SignatureInvalid);
    }
    let signature_bytes =
        strict_lower_hex::<64>(&envelope.signature).ok_or(InstallationIdentityError::Malformed)?;
    let verifying_key = VerifyingKey::from_bytes(&embedded_key)
        .map_err(|_| InstallationIdentityError::Malformed)?;
    let signature = Signature::from_bytes(&signature_bytes);
    let canonical =
        serde_jcs::to_vec(&envelope.payload).map_err(|_| InstallationIdentityError::Malformed)?;
    verifying_key
        .verify(&canonical, &signature)
        .map_err(|_| InstallationIdentityError::SignatureInvalid)
}

pub fn parse_and_verify_envelope(
    bytes: &[u8],
    anchor_public_key: &[u8; 32],
) -> Result<InstallationIdentityEnvelope, InstallationIdentityError> {
    if bytes.len() < 2 || bytes.len() > MAX_INSTALLATION_IDENTITY_BYTES {
        return Err(InstallationIdentityError::Malformed);
    }
    let unique: UniqueJson =
        serde_json::from_slice(bytes).map_err(|_| InstallationIdentityError::Malformed)?;
    let envelope: InstallationIdentityEnvelope =
        serde_json::from_value(unique.0).map_err(|_| InstallationIdentityError::Malformed)?;
    envelope_verification(&envelope, anchor_public_key)?;
    Ok(envelope)
}

pub fn identity_signing_bytes(
    payload: &InstallationIdentityPayload,
) -> Result<Vec<u8>, InstallationIdentityError> {
    serde_jcs::to_vec(payload).map_err(|_| InstallationIdentityError::Malformed)
}

pub fn sign_envelope(
    payload: InstallationIdentityPayload,
    signing_key: &SigningKey,
) -> Result<InstallationIdentityEnvelope, InstallationIdentityError> {
    validate_payload(&payload)?;
    let bytes = identity_signing_bytes(&payload)?;
    let signature = signing_key.sign(&bytes);
    Ok(InstallationIdentityEnvelope {
        payload,
        verification_key: hex::encode(signing_key.verifying_key().as_bytes()),
        signature: hex::encode(signature.to_bytes()),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileSnapshot {
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    size: u64,
    nlink: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl FileSnapshot {
    #[allow(clippy::unnecessary_cast)]
    fn from_stat(stat: &rustix::fs::Stat) -> Self {
        Self {
            dev: stat.st_dev as u64,
            ino: stat.st_ino as u64,
            uid: stat.st_uid as u32,
            gid: stat.st_gid as u32,
            mode: stat.st_mode as u32,
            size: stat.st_size as u64,
            nlink: stat.st_nlink as u64,
            mtime: stat.st_mtime as i64,
            mtime_nsec: stat.st_mtime_nsec as i64,
            ctime: stat.st_ctime as i64,
            ctime_nsec: stat.st_ctime_nsec as i64,
        }
    }
}

struct ParentChain {
    directory: File,
    name: String,
    chain: Vec<FileSnapshot>,
}

fn parent_chain(path: &Path) -> Result<ParentChain, SafeFileError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(SafeFileError::Unsafe);
    }
    let parent = path.parent().ok_or(SafeFileError::Unsafe)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .ok_or(SafeFileError::Unsafe)?
        .to_owned();
    let open_dir = |path: &Path| {
        open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| SafeFileError::Unavailable)
    };
    let root = open_dir(Path::new("/"))?;
    let mut directory = File::from(root);
    let validate_directory = |file: &File| -> Result<FileSnapshot, SafeFileError> {
        let stat = fstat(file.as_fd()).map_err(|_| SafeFileError::Unavailable)?;
        if stat.st_mode & 0o170000 != 0o040000 {
            return Err(SafeFileError::Unsafe);
        }
        if stat.st_uid != 0 || stat.st_mode & 0o022 != 0 {
            return Err(SafeFileError::Unsafe);
        }
        Ok(FileSnapshot::from_stat(&stat))
    };
    let mut chain = vec![validate_directory(&directory)?];
    for component in parent.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(part) => {
                let next_fd = openat(
                    directory.as_fd(),
                    part,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map_err(|error| {
                    if error == rustix::io::Errno::LOOP || error == rustix::io::Errno::NOTDIR {
                        SafeFileError::Unsafe
                    } else {
                        SafeFileError::Unavailable
                    }
                })?;
                let next = File::from(next_fd);
                chain.push(validate_directory(&next)?);
                directory = next;
            }
            _ => return Err(SafeFileError::Unsafe),
        }
    }
    Ok(ParentChain {
        directory,
        name,
        chain,
    })
}

fn validate_file_snapshot(
    snapshot: FileSnapshot,
    posture: ControlledFilePosture,
    min_len: usize,
    max_len: usize,
) -> Result<(), SafeFileError> {
    if snapshot.mode & 0o170000 != 0o100000
        || snapshot.nlink != 1
        || snapshot.uid != posture.uid
        || snapshot.gid != posture.gid
        || snapshot.mode & 0o7777 != posture.mode
        || snapshot.size < min_len as u64
        || snapshot.size > max_len as u64
    {
        return Err(SafeFileError::Unsafe);
    }
    Ok(())
}

/// Bounded, directory-relative, no-symlink read of a root-controlled file.
///
/// The complete parent chain is opened as directories without following
/// symlinks and checked for root ownership and non-group/world-writability.
/// The final file is opened relative to the held parent descriptor and checked
/// for exact posture, link count, size bounds, and pre/post/path snapshot
/// equality around the read. After the read the parent chain is re-opened and
/// compared so an ancestor swap, replacement, or mode change also fails closed.
pub fn read_controlled_file(
    path: &Path,
    posture: ControlledFilePosture,
    min_len: usize,
    max_len: usize,
) -> Result<Vec<u8>, SafeFileError> {
    let parent = parent_chain(path)?;
    let path_before_stat = statat(
        parent.directory.as_fd(),
        parent.name.as_str(),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|error| {
        if error == rustix::io::Errno::LOOP {
            SafeFileError::Unsafe
        } else {
            SafeFileError::Unavailable
        }
    })?;
    if path_before_stat.st_mode & 0o170000 == 0o120000 {
        return Err(SafeFileError::Unsafe);
    }
    let path_before = FileSnapshot::from_stat(&path_before_stat);
    validate_file_snapshot(path_before, posture, min_len, max_len)?;
    let fd = openat(
        parent.directory.as_fd(),
        parent.name.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| {
        if error == rustix::io::Errno::LOOP {
            SafeFileError::Unsafe
        } else {
            SafeFileError::Unavailable
        }
    })?;
    let before_stat = fstat(fd.as_fd()).map_err(|_| SafeFileError::Unavailable)?;
    let before = FileSnapshot::from_stat(&before_stat);
    validate_file_snapshot(before, posture, min_len, max_len)?;
    if before != path_before {
        return Err(SafeFileError::Unsafe);
    }
    let mut file = File::from(fd);
    let mut bytes = Vec::with_capacity(before.size as usize);
    file.by_ref()
        .take((max_len + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| SafeFileError::Unavailable)?;
    let path_after_stat = statat(
        parent.directory.as_fd(),
        parent.name.as_str(),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|_| SafeFileError::Unsafe)?;
    let path_after = FileSnapshot::from_stat(&path_after_stat);
    let after_stat = fstat(file.as_fd()).map_err(|_| SafeFileError::Unavailable)?;
    let after = FileSnapshot::from_stat(&after_stat);
    if bytes.len() != before.size as usize
        || bytes.len() > max_len
        || path_after != before
        || after != before
    {
        return Err(SafeFileError::Unsafe);
    }
    let revalidated = parent_chain(path).map_err(|_| SafeFileError::Unsafe)?;
    if revalidated.chain != parent.chain || revalidated.name != parent.name {
        return Err(SafeFileError::Unsafe);
    }
    Ok(bytes)
}

pub fn load_installation_identity(
    identity_path: &Path,
    trust_anchor_path: &Path,
) -> Result<InstallationIdentity, InstallationIdentityError> {
    let anchor_bytes = read_controlled_file(trust_anchor_path, TRUST_ANCHOR_POSTURE, 32, 32)
        .map_err(|error| match error {
            SafeFileError::Unavailable => InstallationIdentityError::Unavailable,
            SafeFileError::Unsafe => InstallationIdentityError::Unsafe,
        })?;
    let anchor: [u8; 32] = anchor_bytes
        .try_into()
        .map_err(|_| InstallationIdentityError::Unsafe)?;
    let identity_bytes = read_controlled_file(
        identity_path,
        IDENTITY_POSTURE,
        2,
        MAX_INSTALLATION_IDENTITY_BYTES,
    )
    .map_err(|error| match error {
        SafeFileError::Unavailable => InstallationIdentityError::Unavailable,
        SafeFileError::Unsafe => InstallationIdentityError::Unsafe,
    })?;
    let envelope = parse_and_verify_envelope(&identity_bytes, &anchor)?;
    Ok(InstallationIdentity {
        payload: envelope.payload,
        verification_key_bytes: anchor,
    })
}

/// Read and validate the raw 64-character lowercase ownership key with no
/// newline or surrounding whitespace.
pub fn load_ownership_key(path: &Path) -> Result<String, SafeFileError> {
    let bytes = read_controlled_file(path, OWNERSHIP_KEY_POSTURE, 64, 64)?;
    let secret = std::str::from_utf8(&bytes).map_err(|_| SafeFileError::Unsafe)?;
    if !is_lower_hex_digest(secret) {
        return Err(SafeFileError::Unsafe);
    }
    Ok(secret.to_owned())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn payload() -> InstallationIdentityPayload {
        InstallationIdentityPayload {
            format: INSTALLATION_IDENTITY_SCHEMA.into(),
            profile: INSTALLATION_IDENTITY_PROFILE.into(),
            authority: INSTALLATION_IDENTITY_AUTHORITY.into(),
            backend: INSTALLATION_IDENTITY_BACKEND.into(),
            installation_id: "018f1f6d-7b7a-7cc2-9c1a-529c02c89a43".into(),
            site_id: "018f1f6d-7b7a-7cc2-9c1a-529c02c89a44".into(),
            release_version: "v0.4.1".into(),
            release_artifact_sha256: "a".repeat(64),
            data_root: "/var/lib/o3k".into(),
            config_root: "/etc/o3k".into(),
            data_root_device: 1,
            data_root_inode: 2,
            config_root_device: 1,
            config_root_inode: 3,
        }
    }

    #[test]
    fn envelope_requires_anchor_bound_signature_and_exact_fields() {
        let key = SigningKey::from_bytes(&[93; 32]);
        let envelope = sign_envelope(payload(), &key).expect("sign");
        let anchor = *key.verifying_key().as_bytes();
        let bytes = serde_json::to_vec(&envelope).expect("serialize");
        assert_eq!(
            parse_and_verify_envelope(&bytes, &anchor).map(|value| value.payload),
            Ok(payload())
        );
        let mut other_anchor = anchor;
        other_anchor[0] ^= 1;
        assert_eq!(
            parse_and_verify_envelope(&bytes, &other_anchor),
            Err(InstallationIdentityError::SignatureInvalid)
        );
        let duplicate = String::from_utf8(bytes.clone()).expect("utf8").replacen(
            "\"format\":",
            "\"format\":\"o3k-installation-identity-v1\",\"format\":",
            1,
        );
        assert_eq!(
            parse_and_verify_envelope(duplicate.as_bytes(), &anchor),
            Err(InstallationIdentityError::Malformed)
        );
        let mut changed = envelope.clone();
        changed.payload.site_id = "018f1f6d-7b7a-7cc2-9c1a-529c02c89a45".into();
        assert_eq!(
            parse_and_verify_envelope(&serde_json::to_vec(&changed).expect("serialize"), &anchor),
            Err(InstallationIdentityError::SignatureInvalid)
        );
        let unsigned: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert!(unsigned.get("installation_id").is_none());
    }
}
