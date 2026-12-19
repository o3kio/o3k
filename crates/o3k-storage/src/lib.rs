//! Bounded native storage execution providers.
//!
//! This crate is an execution boundary, not a source of O3K authority. It
//! never allocates public IDs, authorizes projects, or persists canonical
//! tenant resources. Provider-native handles returned by this crate are
//! transient execution observations and must not be copied into
//! `VolumeAttachment` state.

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use o3k_domain::{
    AttachmentAccessMode, SnapshotConsistency, SnapshotId, StorageCapabilities,
    StorageCommandEnvelope, StorageObservation, StorageOperationState, StorageProviderReference,
    VolumeAttachmentId, VolumeId,
};
use serde::{
    Deserialize, Serialize,
    de::{MapAccess, SeqAccess, Visitor},
};
use sha2::{Digest, Sha256};
use std::process::Command;
use std::{
    fmt,
    fs::File,
    io::Read,
    os::fd::AsFd,
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

mod installation_identity;
pub use installation_identity::{
    ControlledFilePosture, IDENTITY_POSTURE, INSTALLATION_IDENTITY_AUTHORITY,
    INSTALLATION_IDENTITY_BACKEND, INSTALLATION_IDENTITY_FILE_NAME, INSTALLATION_IDENTITY_PROFILE,
    INSTALLATION_IDENTITY_SCHEMA, INSTALLATION_TRUST_KEY_FILE_NAME, InstallationIdentity,
    InstallationIdentityEnvelope, InstallationIdentityError, InstallationIdentityPayload,
    MAX_INSTALLATION_IDENTITY_BYTES, OWNERSHIP_KEY_POSTURE, SafeFileError, TRUST_ANCHOR_POSTURE,
    envelope_verification, identity_signing_bytes, is_lower_hex_digest, is_safe_identifier,
    load_installation_identity, load_ownership_key, parse_and_verify_envelope,
    read_controlled_file, sign_envelope, validate_payload,
};

pub fn storage_payload_fingerprint<T: Serialize>(payload: &T) -> Result<String, serde_json::Error> {
    let bytes = serde_json::to_vec(payload)?;
    Ok(Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Budget the controller grants one storage command envelope. Bounded so a
/// hung provider call cannot hold the workflow forever, while comfortably
/// above the storage fence renewal cadence (5s renewal, 15s lease TTL) and
/// any single LVM command, so a legitimate command is never truncated.
pub const STORAGE_COMMAND_DEADLINE: std::time::Duration = std::time::Duration::from_secs(300);

/// Render `now + budget` in the fixed RFC 3339 UTC shape (`YYYY-MM-DDTHH:MM:SSZ`)
/// the command envelope carries. Returns `None` when the arithmetic exceeds
/// the supported range so callers fail closed instead of emitting a malformed
/// deadline.
pub fn storage_command_deadline(now: SystemTime, budget: std::time::Duration) -> Option<String> {
    let end = now.checked_add(budget)?.duration_since(UNIX_EPOCH).ok()?;
    format_unix_seconds_rfc3339(end.as_secs())
}

/// Whether a command envelope deadline is a well-formed RFC 3339 UTC stamp
/// in the fixed shape the controller emits. Distinct from expiry: a malformed
/// deadline is a decisive protocol violation, while a well-formed past
/// deadline is an unknown outcome.
pub fn storage_command_deadline_is_valid(deadline: &str) -> bool {
    parse_rfc3339_utc(deadline).is_some()
}

/// Remaining time until a command envelope deadline. Returns `None` when the
/// deadline is malformed or already in the past, so the executor can fail the
/// command closed as an unknown outcome instead of executing stale work.
pub fn storage_command_deadline_remaining(
    deadline: &str,
    now: SystemTime,
) -> Option<std::time::Duration> {
    let target = std::time::Duration::from_secs(parse_rfc3339_utc(deadline)?);
    let current = now.duration_since(UNIX_EPOCH).ok()?;
    target.checked_sub(current)
}

fn format_unix_seconds_rfc3339(seconds: u64) -> Option<String> {
    const MAX_UNIX_SECONDS: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z
    if seconds > MAX_UNIX_SECONDS {
        return None;
    }
    let days = (seconds / 86_400) as i64;
    let mut remainder = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = remainder / 3_600;
    remainder %= 3_600;
    let minute = remainder / 60;
    let second = remainder % 60;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Howard Hinnant's well-known civil-calendar algorithm: days since
/// 1970-01-01 to (year, month, day).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let month_prime = i64::from(month) + 9;
    let day_of_year = (153 * (month_prime % 12) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

/// Parse the fixed RFC 3339 UTC shape (`YYYY-MM-DDTHH:MM:SSZ`) into seconds
/// since the Unix epoch. Returns `None` for any other shape or an invalid
/// calendar value so deadline handling fails closed.
fn parse_rfc3339_utc(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return None;
    }
    let year = fixed_digits(bytes, 0, 4)?;
    let month = fixed_digits(bytes, 5, 2)?;
    let day = fixed_digits(bytes, 8, 2)?;
    let hour = fixed_digits(bytes, 11, 2)?;
    let minute = fixed_digits(bytes, 14, 2)?;
    let second = fixed_digits(bytes, 17, 2)?;
    if !(1..=12).contains(&month) {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        _ => 28,
    };
    if day == 0 || day > days_in_month || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(i64::from(year), month, day);
    if days < 0 {
        return None;
    }
    Some(
        days as u64 * 86_400 + u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second),
    )
}

fn fixed_digits(bytes: &[u8], start: usize, len: usize) -> Option<u32> {
    let mut value = 0u32;
    for digit in bytes.iter().skip(start).take(len) {
        let digit = digit.checked_sub(b'0')?;
        if digit > 9 {
            return None;
        }
        value = value * 10 + u32::from(digit);
    }
    Some(value)
}

/// Durable local acceptance journal used by the storage executor boundary.
/// The controller remains authoritative; this journal only fences replay and
/// records executor outcomes before a process restart can lose them.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalRecord {
    envelope: StorageCommandEnvelope,
    observation: StorageObservation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalSnapshot {
    format_version: u16,
    controller_epoch: u64,
    #[serde(default)]
    fencing_token: u64,
    records: Vec<JournalRecord>,
}

#[derive(Debug, Error)]
pub enum StorageJournalError {
    #[error("storage journal I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("storage journal encoding failed: {0}")]
    Encoding(#[from] serde_json::Error),
    #[error("storage command conflicts with an existing idempotency record")]
    Conflict,
    #[error("storage journal record was not found")]
    NotFound,
    #[error("storage command is stale for the executor")]
    Stale,
    #[error("storage journal commit is visible but directory durability is uncertain: {0}")]
    DurabilityUncertain(#[source] std::io::Error),
}

#[derive(Debug)]
pub struct StorageJournal {
    path: std::path::PathBuf,
    records: std::sync::Mutex<Vec<JournalRecord>>,
    controller_epoch: std::sync::Mutex<u64>,
    fencing_token: std::sync::Mutex<u64>,
}

impl StorageJournal {
    pub fn open(path: impl Into<std::path::PathBuf>) -> Result<Self, StorageJournalError> {
        let path = path.into();
        let journal = Self {
            path,
            records: std::sync::Mutex::new(Vec::new()),
            controller_epoch: std::sync::Mutex::new(0),
            fencing_token: std::sync::Mutex::new(0),
        };
        let _lock = acquire_journal_lock(&journal_lock_path(&journal.path))?;
        journal.reload_locked()?;
        Ok(journal)
    }

    pub fn accept(
        &self,
        envelope: StorageCommandEnvelope,
        agent_id: &str,
        agent_epoch: &str,
    ) -> Result<StorageObservation, StorageJournalError> {
        let _lock = acquire_journal_lock(&journal_lock_path(&self.path))?;
        self.reload_locked()?;
        envelope
            .validate()
            .map_err(|_| StorageJournalError::Stale)?;
        if envelope.target_agent_id != agent_id || envelope.target_agent_epoch != agent_epoch {
            return Err(StorageJournalError::Stale);
        }
        if envelope.fencing_token == 0 {
            return Err(StorageJournalError::Stale);
        }
        let mut records = self
            .records
            .lock()
            .map_err(|_| StorageJournalError::Conflict)?;
        let mut current_epoch = self
            .controller_epoch
            .lock()
            .map_err(|_| StorageJournalError::Conflict)?;
        let mut current_token = self
            .fencing_token
            .lock()
            .map_err(|_| StorageJournalError::Conflict)?;
        // ControllerEpoch identifies the process session, but is not the
        // takeover fence.  Durable WorkLease fencing_token is authoritative;
        // a restarted controller may present a new session epoch.
        // Reject stale-fence replays before the idempotency fast path. A
        // replaced controller must not revive an old command by reusing its
        // key.
        if *current_token != 0 && envelope.fencing_token < *current_token {
            return Err(StorageJournalError::Stale);
        }
        if let Some(existing) = records
            .iter()
            .find(|record| record.envelope.idempotency_key == envelope.idempotency_key)
        {
            return if existing.envelope == envelope {
                Ok(existing.observation.clone())
            } else {
                Err(StorageJournalError::Conflict)
            };
        }
        let observation = StorageObservation {
            agent_id: agent_id.to_owned(),
            agent_epoch: agent_epoch.to_owned(),
            resource_id: envelope.resource_id.clone(),
            provider_resource_id: None,
            operation_id: envelope.operation_id,
            resource_generation: envelope.resource_generation,
            observation_sequence: 1,
            observed_at: acceptance_time(),
            operation_state: StorageOperationState::Accepted,
            resource_state: "accepted".to_owned(),
            error_category: None,
            redacted_message: None,
            device_path: None,
        };
        let next_controller_epoch = envelope.controller_epoch;
        let next_fencing_token = envelope.fencing_token;
        let mut candidate = records.clone();
        candidate.push(JournalRecord {
            envelope,
            observation: observation.clone(),
        });
        match persist_journal(
            &self.path,
            next_controller_epoch,
            next_fencing_token,
            &candidate,
        ) {
            Ok(()) => {}
            Err(error @ StorageJournalError::DurabilityUncertain(_)) => {
                *records = candidate;
                drop(records);
                *current_epoch = next_controller_epoch;
                *current_token = next_fencing_token;
                return Err(error);
            }
            Err(error) => return Err(error),
        }
        *records = candidate;
        *current_epoch = next_controller_epoch;
        *current_token = next_fencing_token;
        Ok(observation)
    }

    pub fn get(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<StorageObservation>, StorageJournalError> {
        let _lock = acquire_journal_lock(&journal_lock_path(&self.path))?;
        self.reload_locked()?;
        let records = self
            .records
            .lock()
            .map_err(|_| StorageJournalError::Conflict)?;
        Ok(records
            .iter()
            .find(|record| record.envelope.idempotency_key == idempotency_key)
            .map(|record| record.observation.clone()))
    }

    pub fn get_envelope(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<StorageCommandEnvelope>, StorageJournalError> {
        let _lock = acquire_journal_lock(&journal_lock_path(&self.path))?;
        self.reload_locked()?;
        let records = self
            .records
            .lock()
            .map_err(|_| StorageJournalError::Conflict)?;
        Ok(records
            .iter()
            .find(|r| r.envelope.idempotency_key == idempotency_key)
            .map(|r| r.envelope.clone()))
    }

    /// Persist an executor observation after the bounded provider has run.
    /// The caller must retain the envelope identity and monotonically advance
    /// the observation sequence; the journal never invents controller state.
    pub fn record_observation(
        &self,
        idempotency_key: &str,
        observation: StorageObservation,
    ) -> Result<(), StorageJournalError> {
        let _lock = acquire_journal_lock(&journal_lock_path(&self.path))?;
        self.reload_locked()?;
        observation
            .validate()
            .map_err(|_| StorageJournalError::Conflict)?;
        let mut records = self
            .records
            .lock()
            .map_err(|_| StorageJournalError::Conflict)?;
        let record = records
            .iter_mut()
            .find(|record| record.envelope.idempotency_key == idempotency_key)
            .ok_or(StorageJournalError::NotFound)?;
        if observation.agent_id != record.observation.agent_id
            || observation.agent_epoch != record.observation.agent_epoch
            || observation.operation_id != record.observation.operation_id
            || observation.resource_generation != record.observation.resource_generation
            || observation.observation_sequence <= record.observation.observation_sequence
            || observation.resource_id != record.envelope.resource_id
        {
            return Err(StorageJournalError::Conflict);
        }
        let mut candidate = records.clone();
        let index = candidate
            .iter()
            .position(|item| item.envelope.idempotency_key == idempotency_key)
            .ok_or(StorageJournalError::NotFound)?;
        candidate[index].observation = observation;
        let epoch = *self
            .controller_epoch
            .lock()
            .map_err(|_| StorageJournalError::Conflict)?;
        let token = *self
            .fencing_token
            .lock()
            .map_err(|_| StorageJournalError::Conflict)?;
        match persist_journal(&self.path, epoch, token, &candidate) {
            Ok(()) => {}
            Err(error @ StorageJournalError::DurabilityUncertain(_)) => {
                *records = candidate;
                return Err(error);
            }
            Err(error) => return Err(error),
        }
        *records = candidate;
        Ok(())
    }

    fn reload_locked(&self) -> Result<(), StorageJournalError> {
        if !self.path.exists() {
            return Ok(());
        }
        let bytes = std::fs::read(&self.path)?;
        let (epoch, token, records, migrated) =
            match serde_json::from_slice::<JournalSnapshot>(&bytes) {
                Ok(snapshot) if snapshot.format_version == 1 => (
                    snapshot.controller_epoch,
                    snapshot.fencing_token,
                    snapshot.records,
                    false,
                ),
                Ok(_) => return Err(StorageJournalError::Conflict),
                Err(_) => (
                    0,
                    0,
                    serde_json::from_slice::<Vec<JournalRecord>>(&bytes)?,
                    true,
                ),
            };
        if migrated {
            match persist_journal(&self.path, epoch, token, &records) {
                Ok(()) => {}
                Err(StorageJournalError::DurabilityUncertain(error)) => {
                    *self
                        .records
                        .lock()
                        .map_err(|_| StorageJournalError::Conflict)? = records;
                    *self
                        .controller_epoch
                        .lock()
                        .map_err(|_| StorageJournalError::Conflict)? = epoch;
                    *self
                        .fencing_token
                        .lock()
                        .map_err(|_| StorageJournalError::Conflict)? = token;
                    return Err(StorageJournalError::DurabilityUncertain(error));
                }
                Err(error) => return Err(error),
            }
        }
        *self
            .records
            .lock()
            .map_err(|_| StorageJournalError::Conflict)? = records;
        *self
            .controller_epoch
            .lock()
            .map_err(|_| StorageJournalError::Conflict)? = epoch;
        *self
            .fencing_token
            .lock()
            .map_err(|_| StorageJournalError::Conflict)? = token;
        Ok(())
    }
}

fn journal_lock_path(path: &std::path::Path) -> std::path::PathBuf {
    path.parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join(format!(
            ".{}.lock",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("journal")
        ))
}

fn persist_journal(
    path: &std::path::Path,
    controller_epoch: u64,
    fencing_token: u64,
    records: &[JournalRecord],
) -> Result<(), StorageJournalError> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("journal has no parent"))?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".journal-{}.tmp", uuid::Uuid::new_v4()));
    let bytes = serde_json::to_vec(&JournalSnapshot {
        format_version: 1,
        controller_epoch,
        fencing_token,
        records: records.to_vec(),
    })?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    std::io::Write::write_all(&mut file, &bytes)?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)?;
    if let Err(error) = std::fs::File::open(parent).and_then(|directory| directory.sync_all()) {
        return Err(StorageJournalError::DurabilityUncertain(error));
    }
    Ok(())
}

struct JournalLock {
    _file: std::fs::File,
}
fn acquire_journal_lock(path: &std::path::Path) -> Result<JournalLock, StorageJournalError> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
        .map_err(std::io::Error::from)?;
    Ok(JournalLock { _file: file })
}

fn acceptance_time() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis());
    format!("unix-ms:{millis}")
}

mod ceph;
#[cfg(all(test, unix))]
mod command_drain_tests;

#[cfg(test)]
#[allow(clippy::expect_used)]
mod command_allowlist_tests {
    use super::*;

    #[tokio::test]
    async fn system_runner_rejects_non_lvm_programs_before_spawn() {
        let runner = SystemLvmCommandRunner::default();
        let result = runner
            .run("sh", &["-c".to_owned(), "touch /tmp/o3k-escape".to_owned()])
            .await;
        assert!(matches!(result, Err(LvmCommandError::Failed)));
    }

    #[tokio::test]
    async fn system_runner_rejects_path_prefixed_lvm_names() {
        let runner = SystemLvmCommandRunner::default();
        for program in ["/tmp/vgs", "./lvcreate", "../lvremove"] {
            let result = runner.run(program, &[]).await;
            assert!(matches!(result, Err(LvmCommandError::Failed)), "{program}");
        }
    }

    #[tokio::test]
    async fn system_runner_uses_trusted_absolute_path_for_allowed_name() {
        let runner = SystemLvmCommandRunner::default();
        // The command is allowed by name, but the process is always launched
        // from /usr/sbin rather than resolved through PATH. An invalid option
        // proves the real binary was reached without mutating any VG.
        let result = runner
            .run("vgs", &["--o3k-invalid-option".to_owned()])
            .await;
        assert!(
            result.as_ref().is_ok_and(|output| output.status != 0),
            "trusted vgs should spawn and reject the deliberately invalid option"
        );
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod journal_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn envelope(key: &str, fingerprint: &str) -> StorageCommandEnvelope {
        StorageCommandEnvelope {
            protocol_version: 1,
            command_id: uuid::Uuid::new_v4(),
            operation_id: uuid::Uuid::new_v4(),
            idempotency_key: key.to_owned(),
            resource_id: "volume-1".to_owned(),
            resource_generation: 1,
            project_id: "project-1".to_owned(),
            controller_epoch: 1,
            fencing_token: 1,
            target_agent_id: "storage-a".to_owned(),
            target_agent_epoch: "7".into(),
            deadline: "2099-01-01T00:00:00Z".to_owned(),
            trace_id: "trace-1".to_owned(),
            action: o3k_domain::StorageAction::CreateVolume,
            canonical_payload_fingerprint: fingerprint.to_owned(),
        }
    }

    fn path() -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("o3k-storage-journal-{nanos}.json"))
    }

    #[test]
    fn acceptance_replays_after_restart_and_rejects_conflicts() {
        let journal_path = path();
        let command = envelope("op-1", &"a".repeat(64));
        let accepted = StorageJournal::open(&journal_path)
            .expect("journal opens")
            .accept(command.clone(), "storage-a", "7")
            .expect("command accepted");
        let journal = StorageJournal::open(&journal_path).expect("journal reloads");
        assert_eq!(journal.get("op-1").expect("lookup"), Some(accepted.clone()));
        assert_eq!(
            journal.accept(command, "storage-a", "7").expect("replay"),
            accepted
        );
        assert!(matches!(
            journal.accept(envelope("op-1", &"b".repeat(64)), "storage-a", "7"),
            Err(StorageJournalError::Conflict)
        ));
        let _ = std::fs::remove_file(journal_path);
    }

    #[test]
    fn stale_agent_epoch_is_rejected() {
        let journal_path = path();
        let result = StorageJournal::open(&journal_path)
            .expect("journal opens")
            .accept(envelope("op-2", &"c".repeat(64)), "storage-a", "8");
        assert!(matches!(result, Err(StorageJournalError::Stale)));
        let _ = std::fs::remove_file(journal_path);
    }

    #[test]
    fn fencing_token_rejects_stale_and_accepts_takeover() {
        let journal_path = path();
        let journal = StorageJournal::open(&journal_path).expect("open");
        journal
            .accept(envelope("fence-a", &"a".repeat(64)), "storage-a", "7")
            .expect("initial token");
        let mut stale = envelope("fence-b", &"b".repeat(64));
        stale.fencing_token = 0;
        assert!(matches!(
            journal.accept(stale, "storage-a", "7"),
            Err(StorageJournalError::Stale)
        ));
        let mut successor = envelope("fence-b", &"b".repeat(64));
        successor.fencing_token = 2;
        successor.controller_epoch = 99;
        journal
            .accept(successor, "storage-a", "7")
            .expect("higher token takeover");
        drop(journal);
        let journal = StorageJournal::open(&journal_path).expect("reopen after takeover");
        let mut old_duplicate = envelope("fence-a", &"a".repeat(64));
        old_duplicate.fencing_token = 1;
        assert!(matches!(
            journal.accept(old_duplicate, "storage-a", "7"),
            Err(StorageJournalError::Stale)
        ));
        let _ = std::fs::remove_file(journal_path);
    }

    #[test]
    fn terminal_observation_is_durable_and_sequence_fenced() {
        let journal_path = path();
        let command = envelope("op-3", &"d".repeat(64));
        let journal = StorageJournal::open(&journal_path).expect("journal opens");
        let accepted = journal.accept(command, "storage-a", "7").expect("accepted");
        let mut terminal = accepted.clone();
        terminal.observation_sequence = 2;
        terminal.operation_state = StorageOperationState::Succeeded;
        terminal.resource_state = "available".to_owned();
        journal
            .record_observation("op-3", terminal.clone())
            .expect("recorded");
        assert_eq!(
            StorageJournal::open(&journal_path)
                .expect("reload")
                .get("op-3")
                .expect("lookup"),
            Some(terminal)
        );
        let _ = std::fs::remove_file(journal_path);
    }

    #[test]
    fn independent_instances_preserve_overlapping_updates() {
        let journal_path = path();
        let first = StorageJournal::open(&journal_path).expect("journal");
        let second = StorageJournal::open(&journal_path).expect("journal");
        first
            .accept(envelope("op-a", &"e".repeat(64)), "storage-a", "7")
            .expect("first");
        second
            .accept(envelope("op-b", &"f".repeat(64)), "storage-a", "7")
            .expect("second");
        let reloaded = StorageJournal::open(&journal_path).expect("reload");
        assert!(reloaded.get("op-a").expect("lookup").is_some());
        assert!(reloaded.get("op-b").expect("lookup").is_some());
        let _ = std::fs::remove_file(journal_path);
    }

    #[test]
    fn legacy_record_vector_is_migrated_before_mutation() {
        let journal_path = path();
        let command = envelope("legacy-op", &"a".repeat(64));
        let old = JournalRecord {
            envelope: command.clone(),
            observation: StorageObservation {
                agent_id: "storage-a".to_owned(),
                agent_epoch: "7".into(),
                resource_id: command.resource_id.clone(),
                provider_resource_id: None,
                operation_id: command.operation_id,
                resource_generation: command.resource_generation,
                observation_sequence: 1,
                observed_at: acceptance_time(),
                operation_state: StorageOperationState::Accepted,
                resource_state: "accepted".to_owned(),
                error_category: None,
                redacted_message: None,
                device_path: None,
            },
        };
        std::fs::write(
            &journal_path,
            serde_json::to_vec(&vec![old]).expect("encode legacy"),
        )
        .expect("write legacy journal");

        let journal = StorageJournal::open(&journal_path).expect("migrate legacy on open");
        assert!(
            journal
                .get("legacy-op")
                .expect("read legacy record")
                .is_some()
        );
        journal
            .accept(envelope("new-op", &"b".repeat(64)), "storage-a", "7")
            .expect("mutation succeeds after migration");
        let migrated: JournalSnapshot =
            serde_json::from_slice(&std::fs::read(&journal_path).expect("read migrated"))
                .expect("snapshot format");
        assert_eq!(migrated.format_version, 1);
        assert_eq!(migrated.records.len(), 2);
        let _ = std::fs::remove_file(&journal_path);
    }

    #[test]
    fn reads_refresh_records_written_by_another_journal_instance() {
        let journal_path = path();
        let first = StorageJournal::open(&journal_path).expect("first journal");
        let second = StorageJournal::open(&journal_path).expect("second journal");
        first
            .accept(
                envelope("cross-instance", &"c".repeat(64)),
                "storage-a",
                "7",
            )
            .expect("accept command");
        assert!(second.get("cross-instance").expect("fresh read").is_some());
        let _ = std::fs::remove_file(&journal_path);
    }
}

pub use ceph::{
    CephCommandError, CephCommandOutput, CephCommandRunner, CephRbdConfig, CephRbdStorageProvider,
    SystemCephCommandRunner,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageVolumeRequest {
    pub volume_id: VolumeId,
    pub project_id: String,
    pub size_bytes: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageSnapshotRequest {
    pub snapshot_id: SnapshotId,
    pub volume_id: VolumeId,
    pub project_id: String,
    pub source_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageAttachmentRequest {
    pub attachment_id: VolumeAttachmentId,
    pub volume_id: VolumeId,
    pub project_id: String,
    pub volume_generation: u64,
    /// Typed compute-instance identity.  This is the durable O3K server UUID
    /// and the only value that may cross onto the storage command wire;
    /// host/agent symbolic names are never parsed into it.
    pub server_id: uuid::Uuid,
    /// Opaque host/agent label for provider-side host bookkeeping.  Never
    /// parse this into an identity.
    pub host_id: String,
    pub access_mode: AttachmentAccessMode,
    /// Durable attachment deletion policy bound into the wire payload and
    /// its fingerprint.
    pub delete_on_termination: bool,
}
#[derive(Debug, Clone)]
pub struct StorageExecutionContext {
    pub envelope: o3k_domain::StorageCommandEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageVolumeObservation {
    pub provider_reference: StorageProviderReference,
    pub size_bytes: u64,
    pub owned: bool,
    pub available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedAttachment {
    pub provider_reference: StorageProviderReference,
    /// Provider-native device identity. This is execution-only and must never
    /// be persisted in canonical VolumeAttachment state or public APIs.
    device_path: String,
    pub attachment_id: VolumeAttachmentId,
    pub volume_id: VolumeId,
}

impl PreparedAttachment {
    /// Construct a transient provider/compute hand-off. The value is kept
    /// execution-only; callers must not persist or serialize `device_path` in
    /// canonical state or public responses.
    pub fn from_provider(
        provider_reference: StorageProviderReference,
        device_path: String,
        attachment_id: VolumeAttachmentId,
        volume_id: VolumeId,
    ) -> Result<Self, StorageProviderError> {
        if device_path.is_empty() || device_path.len() > 512 || device_path.contains('\0') {
            return Err(StorageProviderError::InvalidRequest);
        }
        Ok(Self {
            provider_reference,
            device_path,
            attachment_id,
            volume_id,
        })
    }

    #[must_use]
    pub fn device_path(&self) -> &str {
        &self.device_path
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageAttachmentObservation {
    pub attachment_id: VolumeAttachmentId,
    pub volume_id: VolumeId,
    pub host_id: String,
    pub attached: bool,
    pub provider_reference: StorageProviderReference,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageSnapshotObservation {
    pub provider_reference: StorageProviderReference,
    pub consistency: SnapshotConsistency,
    pub available: bool,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StorageProviderError {
    #[error("invalid storage request")]
    InvalidRequest,
    #[error("configured storage scope is invalid")]
    InvalidConfiguration,
    #[error("storage resource was not found")]
    NotFound,
    #[error("storage resource is not owned by O3K")]
    ForeignResource,
    #[error("storage capacity is unavailable")]
    Capacity,
    #[error("storage command was unavailable")]
    Unavailable,
    #[error("storage mutation outcome is unknown")]
    UnknownOutcome,
    #[error("storage command failed")]
    CommandFailed,
    #[error("storage resource conflicts with an existing owned resource")]
    Conflict,
}

impl StorageProviderError {
    #[must_use]
    pub const fn is_unknown_outcome(&self) -> bool {
        matches!(self, Self::UnknownOutcome | Self::Unavailable)
    }
}

#[async_trait]
pub trait StorageProvider: Send + Sync {
    async fn capabilities(&self) -> Result<StorageCapabilities, StorageProviderError>;
    async fn create_volume(
        &self,
        request: &StorageVolumeRequest,
    ) -> Result<StorageVolumeObservation, StorageProviderError>;
    async fn inspect_volume(
        &self,
        request: &StorageVolumeRequest,
    ) -> Result<StorageVolumeObservation, StorageProviderError>;
    async fn delete_volume(
        &self,
        request: &StorageVolumeRequest,
    ) -> Result<(), StorageProviderError>;
    /// Context-bound volume mutation hooks.  Durable controller workflows use
    /// these hooks so command identity, idempotency and fencing come from the
    /// persisted envelope rather than being synthesized by a provider.
    async fn create_volume_with_context(
        &self,
        request: &StorageVolumeRequest,
        _context: &StorageExecutionContext,
    ) -> Result<StorageVolumeObservation, StorageProviderError> {
        self.create_volume(request).await
    }
    async fn inspect_volume_with_context(
        &self,
        request: &StorageVolumeRequest,
        _context: &StorageExecutionContext,
    ) -> Result<StorageVolumeObservation, StorageProviderError> {
        self.inspect_volume(request).await
    }
    async fn delete_volume_with_context(
        &self,
        request: &StorageVolumeRequest,
        _context: &StorageExecutionContext,
    ) -> Result<(), StorageProviderError> {
        self.delete_volume(request).await
    }
    async fn prepare_attachment(
        &self,
        request: &StorageAttachmentRequest,
    ) -> Result<PreparedAttachment, StorageProviderError>;
    async fn prepare_attachment_with_context(
        &self,
        request: &StorageAttachmentRequest,
        _context: &StorageExecutionContext,
    ) -> Result<PreparedAttachment, StorageProviderError> {
        self.prepare_attachment(request).await
    }
    /// Observe the bounded storage-side attachment state without retrying a
    /// mutation. A controller uses this after an unknown outcome before it
    /// may issue another command.
    async fn inspect_attachment(
        &self,
        request: &StorageAttachmentRequest,
    ) -> Result<StorageAttachmentObservation, StorageProviderError>;
    async fn terminate_attachment(
        &self,
        request: &StorageAttachmentRequest,
    ) -> Result<StorageAttachmentObservation, StorageProviderError>;
    async fn terminate_attachment_with_context(
        &self,
        request: &StorageAttachmentRequest,
        _context: &StorageExecutionContext,
    ) -> Result<StorageAttachmentObservation, StorageProviderError> {
        self.terminate_attachment(request).await
    }
    async fn create_snapshot(
        &self,
        request: &StorageSnapshotRequest,
    ) -> Result<StorageSnapshotObservation, StorageProviderError>;
    async fn delete_snapshot(
        &self,
        request: &StorageSnapshotRequest,
    ) -> Result<(), StorageProviderError>;
}

/// Minimal stateful provider for composition/recovery tests.  It models the
/// same observe-after-mutation contract as a real provider without touching
/// host storage.
pub mod testkit {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use uuid::Uuid;

    #[derive(Default)]
    pub struct InMemoryStorageProvider {
        volumes: Mutex<BTreeMap<Uuid, StorageVolumeObservation>>,
    }

    #[async_trait]
    impl StorageProvider for InMemoryStorageProvider {
        async fn capabilities(&self) -> Result<StorageCapabilities, StorageProviderError> {
            Ok(StorageCapabilities {
                create_volume: true,
                snapshots: false,
                attachment: false,
                capacity_bytes: u64::MAX,
                allocated_bytes: 0,
                allocation_unit_bytes: 1,
            })
        }

        async fn create_volume(
            &self,
            request: &StorageVolumeRequest,
        ) -> Result<StorageVolumeObservation, StorageProviderError> {
            let observation = StorageVolumeObservation {
                provider_reference: StorageProviderReference {
                    provider: "test".to_owned(),
                    resource_id: request.volume_id.to_string(),
                },
                size_bytes: request.size_bytes,
                owned: true,
                available: true,
            };
            self.volumes
                .lock()
                .map_err(|_| StorageProviderError::CommandFailed)?
                .insert(request.volume_id.as_uuid(), observation.clone());
            Ok(observation)
        }

        async fn inspect_volume(
            &self,
            request: &StorageVolumeRequest,
        ) -> Result<StorageVolumeObservation, StorageProviderError> {
            self.volumes
                .lock()
                .map_err(|_| StorageProviderError::CommandFailed)?
                .get(&request.volume_id.as_uuid())
                .cloned()
                .ok_or(StorageProviderError::NotFound)
        }

        async fn delete_volume(
            &self,
            request: &StorageVolumeRequest,
        ) -> Result<(), StorageProviderError> {
            self.volumes
                .lock()
                .map_err(|_| StorageProviderError::CommandFailed)?
                .remove(&request.volume_id.as_uuid())
                .map(|_| ())
                .ok_or(StorageProviderError::NotFound)
        }

        async fn prepare_attachment(
            &self,
            request: &StorageAttachmentRequest,
        ) -> Result<PreparedAttachment, StorageProviderError> {
            PreparedAttachment::from_provider(
                StorageProviderReference {
                    provider: "test".to_owned(),
                    resource_id: request.volume_id.to_string(),
                },
                "/dev/test".to_owned(),
                request.attachment_id,
                request.volume_id,
            )
        }

        async fn inspect_attachment(
            &self,
            request: &StorageAttachmentRequest,
        ) -> Result<StorageAttachmentObservation, StorageProviderError> {
            Ok(StorageAttachmentObservation {
                attachment_id: request.attachment_id,
                volume_id: request.volume_id,
                host_id: request.host_id.clone(),
                attached: false,
                provider_reference: StorageProviderReference {
                    provider: "test".to_owned(),
                    resource_id: request.volume_id.to_string(),
                },
            })
        }

        async fn terminate_attachment(
            &self,
            request: &StorageAttachmentRequest,
        ) -> Result<StorageAttachmentObservation, StorageProviderError> {
            self.inspect_attachment(request).await
        }

        async fn create_snapshot(
            &self,
            _request: &StorageSnapshotRequest,
        ) -> Result<StorageSnapshotObservation, StorageProviderError> {
            Err(StorageProviderError::InvalidRequest)
        }

        async fn delete_snapshot(
            &self,
            _request: &StorageSnapshotRequest,
        ) -> Result<(), StorageProviderError> {
            Err(StorageProviderError::InvalidRequest)
        }
    }
}

pub const STORAGE_SCOPE_SCHEMA: &str = "o3k-storage-scope-v1";
pub const STORAGE_SCOPE_FILE_NAME: &str = "o3k-storage-scope-v1.json";
const MAX_SCOPE_RECORD_BYTES: usize = 16 * 1024;
const PVS_PROBE_ARGS: &[&str] = &[
    "--readonly",
    "--reportformat",
    "json",
    "--units",
    "b",
    "--nosuffix",
    "--options",
    "pv_name,pv_uuid,vg_name",
];
const VGS_PROBE_ARGS: &[&str] = &[
    "--readonly",
    "--reportformat",
    "json",
    "--units",
    "b",
    "--nosuffix",
    "--options",
    "vg_name,vg_uuid,vg_size,vg_free,vg_tags",
];
const LVS_PROBE_ARGS: &[&str] = &[
    "--readonly",
    "--reportformat",
    "json",
    "--units",
    "b",
    "--nosuffix",
    "--options",
    "lv_name,lv_uuid,lv_size,lv_tags,lv_attr,vg_name",
];

fn is_lvm_native_uuid(value: &str) -> bool {
    const GROUPS: [usize; 7] = [6, 4, 4, 4, 4, 4, 6];
    let mut parts = value.split('-');
    for length in GROUPS {
        let Some(part) = parts.next() else {
            return false;
        };
        if part.len() != length
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'!' | b'#'))
        {
            return false;
        }
    }
    parts.next().is_none()
}

fn is_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn is_safe_device_path(value: &str) -> bool {
    value.starts_with("/dev/")
        && value.len() > 5
        && value.len() <= 256
        && !value[5..].contains('/')
        && !value.contains("..")
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b'.' | b'-' | b'+' | b':')
        })
}

fn is_safe_sysfs_path(value: &str) -> bool {
    value.starts_with("/sys/")
        && value.len() > 5
        && value.len() <= 512
        && !value.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
        && Path::new(value)
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
}

fn is_safe_marker(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LvmScopeDevice {
    pub path: String,
    pub dev_t: String,
    pub sysfs_path: String,
    pub identity_kind: String,
    pub identity_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LvmScopePv {
    pub name: String,
    pub uuid: String,
    pub vg_uuid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LvmScopeVolumeGroup {
    pub name: String,
    pub uuid: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub pv_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LvmScopeThinPool {
    pub name: String,
    pub uuid: String,
    pub vg_uuid: String,
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LvmScopeMarkers {
    pub storage_scope: String,
    pub pool_scope: String,
    pub transaction_tag: String,
    pub installation_tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LvmScopeMembership {
    pub sole_pv: bool,
    pub sole_thin_pool: bool,
}

/// Non-secret installer-to-provider scope projection (`o3k-storage-scope-v1`).
/// Tags are corroborating only; this durable record binds the authenticated
/// installation/site, release artifact, canonical device, native LVM object
/// UUIDs/names/types, sole-membership relations, and O3K markers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LvmScopeRecord {
    pub schema: String,
    pub transaction_id: String,
    pub installation_id: String,
    pub site_id: String,
    pub release_artifact_sha256: String,
    pub device: LvmScopeDevice,
    pub pv: LvmScopePv,
    pub volume_group: LvmScopeVolumeGroup,
    pub thin_pool: LvmScopeThinPool,
    pub markers: LvmScopeMarkers,
    pub membership: LvmScopeMembership,
}

impl LvmScopeRecord {
    fn validate_structure(&self) -> Result<(), StorageProviderError> {
        if self.schema != STORAGE_SCOPE_SCHEMA
            || !is_hex_digest(&self.transaction_id)
            || !is_safe_identifier(&self.installation_id)
            || !is_safe_identifier(&self.site_id)
            || !is_hex_digest(&self.release_artifact_sha256)
        {
            return Err(StorageProviderError::ForeignResource);
        }
        if !is_safe_device_path(&self.device.path) {
            return Err(StorageProviderError::ForeignResource);
        }
        let (major, minor) = self
            .device
            .dev_t
            .split_once(':')
            .ok_or(StorageProviderError::ForeignResource)?;
        if major.is_empty()
            || minor.is_empty()
            || !major.bytes().all(|b| b.is_ascii_digit())
            || !minor.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(StorageProviderError::ForeignResource);
        }
        if !is_safe_sysfs_path(&self.device.sysfs_path) {
            return Err(StorageProviderError::ForeignResource);
        }
        if !matches!(self.device.identity_kind.as_str(), "ID_SERIAL" | "ID_WWN")
            || self.device.identity_value.is_empty()
            || self.device.identity_value.len() > 256
            || self
                .device
                .identity_value
                .bytes()
                .any(|b| !(0x21..=0x7e).contains(&b))
        {
            return Err(StorageProviderError::ForeignResource);
        }
        if self.pv.name != self.device.path
            || !is_lvm_native_uuid(&self.pv.uuid)
            || !is_lvm_native_uuid(&self.pv.vg_uuid)
            || !is_lvm_native_uuid(&self.volume_group.uuid)
            || !is_lvm_native_uuid(&self.thin_pool.uuid)
            || self.volume_group.kind != "vg"
            || self.volume_group.pv_count != 1
            || self.thin_pool.kind != "thin-pool"
            || self.pv.vg_uuid != self.volume_group.uuid
            || self.thin_pool.vg_uuid != self.volume_group.uuid
            || !is_safe_identifier(&self.volume_group.name)
            || !is_safe_identifier(&self.thin_pool.name)
            || self.volume_group.name == self.thin_pool.name
            || !self.membership.sole_pv
            || !self.membership.sole_thin_pool
        {
            return Err(StorageProviderError::ForeignResource);
        }
        if !is_safe_marker(&self.markers.storage_scope, "o3k_storage_")
            || !is_safe_marker(&self.markers.pool_scope, "o3k_pool_")
            || !is_safe_marker(&self.markers.transaction_tag, "o3k_tx_")
            || !is_safe_marker(&self.markers.installation_tag, "o3k_inst_")
        {
            return Err(StorageProviderError::ForeignResource);
        }
        Ok(())
    }
}

/// Strict JSON value that rejects duplicate object keys at every nesting level.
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

fn parse_scope_record_bytes(bytes: &[u8]) -> Result<LvmScopeRecord, StorageProviderError> {
    if bytes.is_empty() || bytes.len() > MAX_SCOPE_RECORD_BYTES {
        return Err(StorageProviderError::ForeignResource);
    }
    let unique: UniqueJson =
        serde_json::from_slice(bytes).map_err(|_| StorageProviderError::ForeignResource)?;
    let record: LvmScopeRecord =
        serde_json::from_value(unique.0).map_err(|_| StorageProviderError::ForeignResource)?;
    record.validate_structure()?;
    Ok(record)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParentChainEntry {
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
}

struct ScopeParent {
    directory: File,
    name: String,
    chain: Vec<ParentChainEntry>,
}

#[allow(clippy::unnecessary_cast)]
fn open_scope_parent(path: &Path) -> Result<ScopeParent, StorageProviderError> {
    use rustix::fs::{Mode, OFlags, fstat, open, openat};
    use std::os::fd::AsFd;

    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(StorageProviderError::ForeignResource);
    }
    let parent = path.parent().ok_or(StorageProviderError::ForeignResource)?;
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty() && !value.contains('/'))
        .ok_or(StorageProviderError::ForeignResource)?
        .to_owned();
    let root = open(
        Path::new("/"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| StorageProviderError::Unavailable)?;
    let mut directory = File::from(root);
    let validate_directory = |file: &File| -> Result<ParentChainEntry, StorageProviderError> {
        let stat = fstat(file.as_fd()).map_err(|_| StorageProviderError::Unavailable)?;
        if stat.st_mode & 0o170000 != 0o040000 {
            return Err(StorageProviderError::ForeignResource);
        }
        let owner_ok = {
            #[cfg(test)]
            {
                stat.st_uid == 0 || stat.st_uid == rustix::process::geteuid().as_raw()
            }
            #[cfg(not(test))]
            {
                stat.st_uid == 0
            }
        };
        if !owner_ok || stat.st_mode & 0o022 != 0 {
            return Err(StorageProviderError::ForeignResource);
        }
        Ok(ParentChainEntry {
            dev: stat.st_dev as u64,
            ino: stat.st_ino as u64,
            uid: stat.st_uid as u32,
            gid: stat.st_gid as u32,
            mode: stat.st_mode as u32,
        })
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
                    if error == rustix::io::Errno::LOOP {
                        StorageProviderError::ForeignResource
                    } else {
                        StorageProviderError::Unavailable
                    }
                })?;
                let next = File::from(next_fd);
                chain.push(validate_directory(&next)?);
                directory = next;
            }
            _ => return Err(StorageProviderError::ForeignResource),
        }
    }
    Ok(ScopeParent {
        directory,
        name,
        chain,
    })
}

fn configured_o3k_group_id() -> Result<u32, StorageProviderError> {
    let groups =
        std::fs::read_to_string("/etc/group").map_err(|_| StorageProviderError::Unavailable)?;
    let mut matches = groups.lines().filter_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == "o3k")
            .then(|| fields.nth(1)?.parse::<u32>().ok())
            .flatten()
    });
    let gid = matches
        .next()
        .ok_or(StorageProviderError::ForeignResource)?;
    if matches.next().is_some() {
        return Err(StorageProviderError::ForeignResource);
    }
    Ok(gid)
}

fn read_small_regular_file(
    path: &Path,
    max_bytes: usize,
    require_root_owner: bool,
    allow_zero_size_virtual: bool,
) -> Result<Vec<u8>, StorageProviderError> {
    use rustix::fs::{Mode, OFlags, fstat, open};
    use std::os::fd::AsFd;
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| StorageProviderError::Unavailable)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(StorageProviderError::ForeignResource);
    }
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| {
        if error == rustix::io::Errno::LOOP {
            StorageProviderError::ForeignResource
        } else {
            StorageProviderError::Unavailable
        }
    })?;
    let before_stat = fstat(fd.as_fd()).map_err(|_| StorageProviderError::Unavailable)?;
    let before = ScopeFileSnapshot::from_stat(&before_stat);
    if before.mode & 0o170000 != 0o100000
        || before.nlink != 1
        || before.size > max_bytes as u64
        || (require_root_owner && before.uid != 0)
        || before.mode & 0o022 != 0
    {
        return Err(StorageProviderError::ForeignResource);
    }
    let mut file = File::from(fd);
    let mut bytes = Vec::with_capacity(before.size as usize);
    file.by_ref()
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| StorageProviderError::Unavailable)?;
    let after_stat = fstat(file.as_fd()).map_err(|_| StorageProviderError::Unavailable)?;
    let after = ScopeFileSnapshot::from_stat(&after_stat);
    let size_matches = bytes.len() == before.size as usize
        || (allow_zero_size_virtual && before.size == 0 && bytes.len() <= max_bytes);
    if !size_matches || bytes.len() > max_bytes || after != before {
        return Err(StorageProviderError::ForeignResource);
    }
    Ok(bytes)
}

fn swap_uses_device(path: &Path) -> Result<bool, StorageProviderError> {
    let bytes = read_small_regular_file(Path::new("/proc/swaps"), 1024 * 1024, false, true)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| StorageProviderError::ForeignResource)?;
    for (index, line) in text.lines().enumerate() {
        if index == 0 {
            if !line.starts_with("Filename") {
                return Err(StorageProviderError::ForeignResource);
            }
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 5 {
            return Err(StorageProviderError::ForeignResource);
        }
        if Path::new(fields[0]) == path {
            return Ok(true);
        }
    }
    Ok(false)
}

fn valid_udev_field(value: &str, allow_space: bool) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 256
        && bytes
            .iter()
            .all(|byte| (0x21..=0x7e).contains(byte) || (allow_space && *byte == b' '))
}

fn validate_udev_identity_record(
    data: &[u8],
    identity_kind: &str,
    identity_value: &str,
) -> Result<(), StorageProviderError> {
    let text = std::str::from_utf8(data).map_err(|_| StorageProviderError::ForeignResource)?;
    let mut serial: Option<&str> = None;
    let mut wwn: Option<&str> = None;
    let mut line_count = 0usize;
    for line in text.split('\n') {
        if line.is_empty() {
            continue;
        }
        line_count += 1;
        if line.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Err(StorageProviderError::ForeignResource);
        }
        let Some((prefix, rest)) = line.split_once(':') else {
            return Err(StorageProviderError::ForeignResource);
        };
        if !matches!(prefix, "S" | "I" | "G" | "Q" | "V" | "E") || rest.is_empty() {
            return Err(StorageProviderError::ForeignResource);
        }
        if prefix == "E" {
            let Some((key, value)) = rest.split_once('=') else {
                return Err(StorageProviderError::ForeignResource);
            };
            if !valid_udev_field(key, false) || !valid_udev_field(value, true) {
                return Err(StorageProviderError::ForeignResource);
            }
            match key {
                "ID_SERIAL" => {
                    if serial.is_some() {
                        return Err(StorageProviderError::ForeignResource);
                    }
                    serial = Some(value);
                }
                "ID_WWN" => {
                    if wwn.is_some() {
                        return Err(StorageProviderError::ForeignResource);
                    }
                    wwn = Some(value);
                }
                _ => {}
            }
        }
    }
    if line_count == 0 {
        return Err(StorageProviderError::ForeignResource);
    }
    let selected = match identity_kind {
        "ID_SERIAL" => serial,
        "ID_WWN" => wwn,
        _ => return Err(StorageProviderError::ForeignResource),
    };
    if selected != Some(identity_value) {
        return Err(StorageProviderError::ForeignResource);
    }
    Ok(())
}

fn verify_live_device(device: &LvmScopeDevice) -> Result<(), StorageProviderError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let path = Path::new(&device.path);
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| StorageProviderError::Unavailable)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_block_device() {
        return Err(StorageProviderError::ForeignResource);
    }
    let canonical = std::fs::canonicalize(path).map_err(|_| StorageProviderError::Unavailable)?;
    if canonical != path {
        return Err(StorageProviderError::ForeignResource);
    }
    let rdev = metadata.rdev();
    let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff);
    let minor = (rdev & 0xff) | ((rdev >> 12) & !0xff);
    if device.dev_t != format!("{major}:{minor}") {
        return Err(StorageProviderError::ForeignResource);
    }
    let expected_sysfs = std::fs::canonicalize(format!("/sys/dev/block/{major}:{minor}"))
        .map_err(|_| StorageProviderError::Unavailable)?;
    if expected_sysfs != Path::new(&device.sysfs_path) {
        return Err(StorageProviderError::ForeignResource);
    }
    if swap_uses_device(path)? {
        return Err(StorageProviderError::ForeignResource);
    }
    let udev_path = format!("/run/udev/data/b{major}:{minor}");
    let udev = read_small_regular_file(Path::new(&udev_path), 1024 * 1024, true, false)?;
    validate_udev_identity_record(&udev, &device.identity_kind, &device.identity_value)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScopeFileSnapshot {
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

impl ScopeFileSnapshot {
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

fn validate_scope_file_posture(snapshot: ScopeFileSnapshot) -> Result<(), StorageProviderError> {
    if snapshot.mode & 0o170000 != 0o100000
        || snapshot.nlink != 1
        || snapshot.size < 2
        || snapshot.size > MAX_SCOPE_RECORD_BYTES as u64
        || snapshot.mode & 0o777 != 0o640
    {
        return Err(StorageProviderError::ForeignResource);
    }
    let owner_ok = if cfg!(test) {
        snapshot.uid == 0 || snapshot.uid == rustix::process::geteuid().as_raw()
    } else {
        snapshot.uid == 0
    };
    if !owner_ok {
        return Err(StorageProviderError::ForeignResource);
    }
    let group_ok = if cfg!(test) {
        let expected = configured_o3k_group_id().unwrap_or(0);
        snapshot.gid == expected || snapshot.gid == rustix::process::getegid().as_raw()
    } else {
        snapshot.gid == configured_o3k_group_id()?
    };
    if !group_ok {
        return Err(StorageProviderError::ForeignResource);
    }
    Ok(())
}

fn bounded_scope_read_consistent(
    before: ScopeFileSnapshot,
    after: ScopeFileSnapshot,
    bytes_len: usize,
) -> bool {
    before.size == bytes_len as u64 && bytes_len <= MAX_SCOPE_RECORD_BYTES && before == after
}

/// Read and structurally validate one installer-published
/// `o3k-storage-scope-v1` projection without reading the root-only ownership
/// key. The provider uses the same loader at startup and re-validates marker
/// binding against its configured ownership secret before any inspect or
/// mutation; this entry point exposes the installed-account projection read
/// boundary for regression tests.
pub fn load_storage_scope_projection(path: &Path) -> Result<LvmScopeRecord, StorageProviderError> {
    load_scope_record(path)
}

fn load_scope_record(path: &Path) -> Result<LvmScopeRecord, StorageProviderError> {
    load_scope_record_inner(path, || {})
}

fn load_scope_record_inner<F: FnOnce()>(
    path: &Path,
    after_read: F,
) -> Result<LvmScopeRecord, StorageProviderError> {
    use rustix::fs::{AtFlags, Mode, OFlags, fstat, openat, statat};

    let parent = open_scope_parent(path)?;
    let path_before_stat = statat(
        parent.directory.as_fd(),
        parent.name.as_str(),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|error| {
        if error == rustix::io::Errno::LOOP {
            StorageProviderError::ForeignResource
        } else {
            StorageProviderError::Unavailable
        }
    })?;
    if path_before_stat.st_mode & 0o170000 == 0o120000 {
        return Err(StorageProviderError::ForeignResource);
    }
    let path_before = ScopeFileSnapshot::from_stat(&path_before_stat);
    validate_scope_file_posture(path_before)?;
    let fd = openat(
        parent.directory.as_fd(),
        parent.name.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| {
        if error == rustix::io::Errno::LOOP {
            StorageProviderError::ForeignResource
        } else {
            StorageProviderError::Unavailable
        }
    })?;
    let before_stat = fstat(fd.as_fd()).map_err(|_| StorageProviderError::Unavailable)?;
    let before = ScopeFileSnapshot::from_stat(&before_stat);
    validate_scope_file_posture(before)?;
    if before != path_before {
        return Err(StorageProviderError::ForeignResource);
    }
    let mut file = File::from(fd);
    let mut bytes = Vec::with_capacity(before.size as usize);
    file.by_ref()
        .take((MAX_SCOPE_RECORD_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| StorageProviderError::Unavailable)?;
    after_read();
    let path_after_stat = statat(
        parent.directory.as_fd(),
        parent.name.as_str(),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|_| StorageProviderError::ForeignResource)?;
    let path_after = ScopeFileSnapshot::from_stat(&path_after_stat);
    let after_stat = fstat(file.as_fd()).map_err(|_| StorageProviderError::Unavailable)?;
    let after = ScopeFileSnapshot::from_stat(&after_stat);
    if !bounded_scope_read_consistent(before, after, bytes.len()) || path_after != before {
        return Err(StorageProviderError::ForeignResource);
    }
    // Re-open the parent chain through the path to detect an ancestor swap or
    // permission change while the held descriptor was used for the read.
    let revalidated = open_scope_parent(path).map_err(|_| StorageProviderError::ForeignResource)?;
    if revalidated.chain != parent.chain || revalidated.name != parent.name {
        return Err(StorageProviderError::ForeignResource);
    }
    parse_scope_record_bytes(&bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LvmConfig {
    pub volume_group: String,
    pub thin_pool: String,
    pub provider_namespace: String,
    /// Installation-local secret used to authenticate backend ownership tags.
    /// Public namespace/project/resource values alone are never sufficient.
    pub ownership_secret: String,
    pub installation_id: String,
    /// Canonical installation site bound into the authenticated installation
    /// identity and checked against the installer-published scope projection.
    pub site_id: String,
    /// Exact release artifact digest from the authenticated installation
    /// identity, matched to the scope projection.
    pub release_artifact_sha256: String,
    /// Path of the non-secret `o3k-storage-scope-v1` projection. This is
    /// derived from the existing root-owned installation configuration handoff
    /// path; it is not an independent authority channel.
    pub scope_file: PathBuf,
}

impl LvmConfig {
    pub fn validate(&self) -> Result<(), StorageProviderError> {
        for value in [
            &self.volume_group,
            &self.thin_pool,
            &self.provider_namespace,
            &self.installation_id,
        ] {
            if value.is_empty()
                || value.len() > 128
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
            {
                return Err(StorageProviderError::InvalidConfiguration);
            }
        }
        if !is_hex_digest(&self.ownership_secret)
            || !is_safe_identifier(&self.site_id)
            || !is_hex_digest(&self.release_artifact_sha256)
            || !self.scope_file.is_absolute()
            || self
                .scope_file
                .components()
                .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        {
            return Err(StorageProviderError::InvalidConfiguration);
        }
        if self.volume_group == self.thin_pool {
            return Err(StorageProviderError::InvalidConfiguration);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LvmCommandOutput {
    pub status: i32,
    pub stdout: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LvmCommandError {
    #[error("command unavailable")]
    Unavailable,
    #[error("command timed out")]
    Timeout,
    #[error("command failed")]
    Failed,
}

#[async_trait]
pub trait LvmCommandRunner: Send + Sync {
    async fn run(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<LvmCommandOutput, LvmCommandError>;
}

type OwnedLvmCommand = Arc<tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>;

#[derive(Debug, Default)]
struct LvmCommandTasks {
    tasks: std::sync::Mutex<Vec<OwnedLvmCommand>>,
    closed: std::sync::atomic::AtomicBool,
    failed: std::sync::atomic::AtomicBool,
}

#[derive(Debug, Default, Clone)]
pub struct SystemLvmCommandRunner {
    owned: Arc<LvmCommandTasks>,
    #[cfg(test)]
    test_program: Option<String>,
}

impl SystemLvmCommandRunner {
    #[cfg(test)]
    fn for_test_program(program: &str) -> Self {
        Self {
            owned: Arc::new(LvmCommandTasks::default()),
            test_program: Some(program.to_owned()),
        }
    }

    /// Close command admission and await every submitted subprocess. Commands
    /// are never aborted here: cancellation of their caller cannot make a
    /// still-running storage mutation disappear from the drain predicate.
    pub async fn drain(&self, timeout: std::time::Duration) -> Result<(), LvmCommandError> {
        use std::sync::atomic::Ordering;
        if self.owned.failed.swap(true, Ordering::AcqRel) {
            return Err(LvmCommandError::Failed);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let tasks = {
            let tasks = self
                .owned
                .tasks
                .lock()
                .map_err(|_| LvmCommandError::Failed)?;
            self.owned.closed.store(true, Ordering::Release);
            tasks.clone()
        };
        for task in tasks {
            let mut slot = tokio::time::timeout_at(deadline, task.lock())
                .await
                .map_err(|_| LvmCommandError::Failed)?;
            if let Some(task) = slot.as_mut() {
                let result = tokio::time::timeout_at(deadline, task)
                    .await
                    .map_err(|_| LvmCommandError::Failed)?;
                slot.take();
                result.map_err(|_| LvmCommandError::Failed)?;
            }
        }
        self.owned
            .tasks
            .lock()
            .map_err(|_| LvmCommandError::Failed)?
            .clear();
        self.owned.failed.store(false, Ordering::Release);
        Ok(())
    }
}

#[async_trait]
impl LvmCommandRunner for SystemLvmCommandRunner {
    async fn run(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<LvmCommandOutput, LvmCommandError> {
        // The system runner is intended for the dedicated storage executor.
        // Keep the executable surface closed even if a future provider call
        // accidentally forwards an attacker-controlled program name.
        let trusted_program = match program {
            "pvs" => "/usr/sbin/pvs",
            "vgs" => "/usr/sbin/vgs",
            "lvs" => "/usr/sbin/lvs",
            "lvcreate" => "/usr/sbin/lvcreate",
            "lvremove" => "/usr/sbin/lvremove",
            "lvchange" => "/usr/sbin/lvchange",
            // Reject path-prefixed names as well as arbitrary executables. The
            // fixed absolute paths below prevent PATH shadowing by the service
            // environment or a writable working directory.
            #[cfg(test)]
            _ if self.test_program.as_deref() == Some(program) => program,
            _ => return Err(LvmCommandError::Failed),
        };
        #[cfg(test)]
        let trusted_program = self.test_program.as_deref().unwrap_or(trusted_program);
        use std::sync::atomic::Ordering;
        let program = trusted_program.to_owned();
        let args = args.to_vec();
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (sender, receiver) = tokio::sync::oneshot::channel();
        {
            let mut tasks = self
                .owned
                .tasks
                .lock()
                .map_err(|_| LvmCommandError::Failed)?;
            if self.owned.closed.load(Ordering::Acquire) {
                return Err(LvmCommandError::Unavailable);
            }
            tasks.retain(|slot| {
                let Ok(mut slot) = slot.try_lock() else {
                    return true;
                };
                let Some(task) = slot.as_mut() else {
                    return false;
                };
                if !task.is_finished() {
                    return true;
                }
                let mut context = std::task::Context::from_waker(std::task::Waker::noop());
                match std::future::Future::poll(std::pin::Pin::new(task), &mut context) {
                    std::task::Poll::Ready(result) => {
                        slot.take();
                        if result.is_err() {
                            self.owned.failed.store(true, Ordering::Release);
                        }
                        false
                    }
                    std::task::Poll::Pending => true,
                }
            });
            let task_cancelled = Arc::clone(&cancelled);
            let task = tokio::spawn(async move {
                // Dropping this task future (abort or runtime shutdown) signals
                // the blocking host-command supervisor to kill and reap the
                // child process group. An aborted outer caller does not abort
                // this owned task, so drain still observes the subprocess.
                struct CancelOnDrop(Arc<std::sync::atomic::AtomicBool>);
                impl Drop for CancelOnDrop {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::Release);
                    }
                }
                let _cancel_on_drop = CancelOnDrop(task_cancelled);
                let blocking_cancelled = Arc::clone(&cancelled);
                let result = tokio::task::spawn_blocking(move || {
                    o3k_host_command::run_cancellable(
                        Command::new(program).args(args),
                        o3k_host_command::CommandLimits::new(
                            std::time::Duration::from_secs(30),
                            1024 * 1024,
                        ),
                        &blocking_cancelled,
                    )
                })
                .await
                .map_err(|_| LvmCommandError::Failed)
                .and_then(|result| match result {
                    Ok(output) => Ok(LvmCommandOutput {
                        status: output.status.code().unwrap_or(1),
                        stdout: String::from_utf8(output.stdout)
                            .map_err(|_| LvmCommandError::Failed)?,
                    }),
                    Err(error) if error.is_timeout() => Err(LvmCommandError::Timeout),
                    Err(error)
                        if error.kind() == o3k_host_command::BoundedCommandErrorKind::Spawn =>
                    {
                        Err(LvmCommandError::Unavailable)
                    }
                    Err(_) => Err(LvmCommandError::Failed),
                });
                let _ = sender.send(result);
            });
            tasks.push(Arc::new(tokio::sync::Mutex::new(Some(task))));
        }
        receiver.await.map_err(|_| LvmCommandError::Failed)?
    }
}

#[derive(Clone)]
pub struct LvmStorageProvider<R = SystemLvmCommandRunner> {
    config: LvmConfig,
    scope: LvmScopeRecord,
    verify_host_device: bool,
    runner: Arc<R>,
}

impl<R> fmt::Debug for LvmStorageProvider<R> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LvmStorageProvider")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl LvmStorageProvider<SystemLvmCommandRunner> {
    pub async fn drain_owned_commands(
        &self,
        timeout: std::time::Duration,
    ) -> Result<(), LvmCommandError> {
        self.runner.drain(timeout).await
    }

    pub fn new(config: LvmConfig) -> Result<Self, StorageProviderError> {
        Self::with_runner(config, SystemLvmCommandRunner::default())
    }
}

impl<R: LvmCommandRunner> LvmStorageProvider<R> {
    /// Construct a provider by reading the installer-published scope
    /// projection once at startup. A restart/reconnect constructs a fresh
    /// provider and therefore re-reads and re-validates the record.
    pub fn with_runner(config: LvmConfig, runner: R) -> Result<Self, StorageProviderError> {
        config.validate()?;
        let scope = load_scope_record(&config.scope_file)?;
        let provider = Self {
            config,
            scope,
            verify_host_device: true,
            runner: Arc::new(runner),
        };
        provider.validate_scope_binding(&provider.scope)?;
        Ok(provider)
    }

    /// Construct a provider from an already parsed projection. This is a
    /// composition/test seam for callers that obtained the projection from
    /// the validated scope loader or an authenticated fixture; unlike
    /// [`LvmStorageProvider::new`] it does not re-open the projection file or
    /// verify the live host block device. It is compiled only for crate unit
    /// tests or the explicit `test-support` feature. Production executables
    /// must use [`LvmStorageProvider::new`] /
    /// [`LvmStorageProvider::with_runner`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_runner_and_scope(
        config: LvmConfig,
        scope: LvmScopeRecord,
        runner: R,
    ) -> Result<Self, StorageProviderError> {
        config.validate()?;
        let provider = Self {
            config,
            scope: scope.clone(),
            verify_host_device: false,
            runner: Arc::new(runner),
        };
        provider.validate_scope_binding(&scope)?;
        Ok(provider)
    }

    #[must_use]
    pub fn config(&self) -> &LvmConfig {
        &self.config
    }

    #[must_use]
    pub fn scope_record(&self) -> &LvmScopeRecord {
        &self.scope
    }

    fn validate_scope_binding(&self, scope: &LvmScopeRecord) -> Result<(), StorageProviderError> {
        scope.validate_structure()?;
        let mut digest = Sha256::new();
        digest.update(scope.installation_id.as_bytes());
        let installation_digest = digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        if scope.installation_id != self.config.installation_id
            || scope.site_id != self.config.site_id
            || scope.release_artifact_sha256 != self.config.release_artifact_sha256
            || scope.volume_group.name != self.config.volume_group
            || scope.thin_pool.name != self.config.thin_pool
            || scope.markers.transaction_tag != format!("o3k_tx_{}", scope.transaction_id)
            || scope.markers.installation_tag != format!("o3k_inst_{installation_digest}")
            || scope.markers.storage_scope != self.scope_marker("storage")?
            || scope.markers.pool_scope != self.scope_marker("pool")?
        {
            return Err(StorageProviderError::ForeignResource);
        }
        Ok(())
    }

    fn run_args(&self, args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }

    async fn command(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<LvmCommandOutput, StorageProviderError>
    where
        R: LvmCommandRunner + Sync,
    {
        self.runner
            .run(program, args)
            .await
            .map_err(|error| match error {
                LvmCommandError::Unavailable => StorageProviderError::Unavailable,
                LvmCommandError::Timeout => StorageProviderError::UnknownOutcome,
                LvmCommandError::Failed => StorageProviderError::CommandFailed,
            })
    }

    async fn checked_command(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<LvmCommandOutput, StorageProviderError>
    where
        R: LvmCommandRunner + Sync,
    {
        let output = self.command(program, args).await?;
        if output.status != 0 {
            return Err(StorageProviderError::CommandFailed);
        }
        Ok(output)
    }

    fn lv_name(&self, id: VolumeId) -> String {
        format!("o3k-v-{}", id.as_uuid().simple())
    }

    fn snapshot_name(&self, id: SnapshotId) -> String {
        format!("o3k-s-{}", id.as_uuid().simple())
    }

    fn ownership_mac(&self, parts: &[&[u8]]) -> Result<String, StorageProviderError> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.config.ownership_secret.as_bytes())
            .map_err(|_| StorageProviderError::InvalidConfiguration)?;
        mac.update(self.config.installation_id.as_bytes());
        mac.update(&[0]);
        for part in parts {
            mac.update(part);
            mac.update(&[0]);
        }
        Ok(mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }

    fn marker(
        &self,
        volume_id: VolumeId,
        project_id: &str,
        generation: u64,
    ) -> Result<String, StorageProviderError> {
        let generation = generation.to_be_bytes();
        let hex = self.ownership_mac(&[
            self.config.provider_namespace.as_bytes(),
            volume_id.as_uuid().as_bytes(),
            project_id.as_bytes(),
            &generation,
        ])?;
        Ok(format!("o3k_owner_{hex}"))
    }

    /// Volume ownership is stable across canonical lifecycle revisions. The
    /// generation is a durable fencing value for the control plane, not part
    /// of the provider object's ownership identity; otherwise an Available
    /// volume could no longer be inspected or deleted after its canonical
    /// generation advanced from the create revision.
    fn volume_marker(
        &self,
        volume_id: VolumeId,
        project_id: &str,
    ) -> Result<String, StorageProviderError> {
        let hex = self.ownership_mac(&[
            self.config.provider_namespace.as_bytes(),
            volume_id.as_uuid().as_bytes(),
            project_id.as_bytes(),
        ])?;
        Ok(format!("o3k_volume_owner_{hex}"))
    }

    fn scope_marker(&self, kind: &str) -> Result<String, StorageProviderError> {
        let hex =
            self.ownership_mac(&[self.config.provider_namespace.as_bytes(), kind.as_bytes()])?;
        Ok(format!("o3k_{kind}_{hex}"))
    }

    async fn verify_scope(&self) -> Result<LvmVg, StorageProviderError>
    where
        R: LvmCommandRunner + Sync,
    {
        let scope = &self.scope;
        if self.verify_host_device {
            verify_live_device(&scope.device)?;
        }
        let pv_output = self
            .checked_command("pvs", &self.run_args(PVS_PROBE_ARGS))
            .await?;
        let pvs = parse_pvs(&pv_output.stdout)?;
        let device_matches = pvs
            .iter()
            .filter(|entry| entry.pv_name == scope.device.path)
            .collect::<Vec<_>>();
        let uuid_matches = pvs
            .iter()
            .filter(|entry| entry.pv_uuid == scope.pv.uuid)
            .collect::<Vec<_>>();
        if device_matches.len() != 1 || uuid_matches.len() != 1 {
            return Err(StorageProviderError::ForeignResource);
        }
        let pv = device_matches[0];
        if pv.pv_uuid != scope.pv.uuid
            || pv.vg_name.as_deref() != Some(scope.volume_group.name.as_str())
        {
            return Err(StorageProviderError::ForeignResource);
        }
        let vg_members = pvs
            .iter()
            .filter(|entry| entry.vg_name.as_deref() == Some(scope.volume_group.name.as_str()))
            .collect::<Vec<_>>();
        if vg_members.len() != 1
            || vg_members[0].pv_uuid != scope.pv.uuid
            || !scope.membership.sole_pv
        {
            return Err(StorageProviderError::ForeignResource);
        }

        let vg_output = self
            .checked_command("vgs", &self.run_args(VGS_PROBE_ARGS))
            .await?;
        let matching_volume_groups = parse_vgs(&vg_output.stdout)?
            .into_iter()
            .filter(|entry| entry.vg_name == scope.volume_group.name)
            .collect::<Vec<_>>();
        if matching_volume_groups.len() != 1 {
            return Err(StorageProviderError::ForeignResource);
        }
        let volume_group = matching_volume_groups
            .into_iter()
            .next()
            .ok_or(StorageProviderError::ForeignResource)?;
        let expected_vg_tags = [
            scope.markers.storage_scope.as_str(),
            scope.markers.transaction_tag.as_str(),
            scope.markers.installation_tag.as_str(),
        ];
        if volume_group.vg_uuid != scope.volume_group.uuid
            || volume_group.tags.len() != expected_vg_tags.len()
            || expected_vg_tags.iter().any(|expected| {
                volume_group
                    .tags
                    .iter()
                    .filter(|tag| *tag == *expected)
                    .count()
                    != 1
            })
            || volume_group
                .tags
                .iter()
                .any(|tag| !expected_vg_tags.contains(&tag.as_str()))
        {
            return Err(StorageProviderError::ForeignResource);
        }

        let lv_output = self
            .checked_command("lvs", &self.run_args(LVS_PROBE_ARGS))
            .await?;
        let lvs = parse_lvs(&lv_output.stdout)?;
        let matching_thin_pools = lvs
            .iter()
            .filter(|entry| {
                entry.lv_name == scope.thin_pool.name && entry.vg_name == scope.volume_group.name
            })
            .collect::<Vec<_>>();
        let thin_pools = lvs
            .iter()
            .filter(|entry| {
                entry.vg_name == scope.volume_group.name && entry.lv_attr.starts_with('t')
            })
            .collect::<Vec<_>>();
        if matching_thin_pools.len() != 1
            || thin_pools.len() != 1
            || !scope.membership.sole_thin_pool
        {
            return Err(StorageProviderError::ForeignResource);
        }
        let thin_pool = matching_thin_pools[0];
        let expected_pool_tags = [
            scope.markers.pool_scope.as_str(),
            scope.markers.transaction_tag.as_str(),
            scope.markers.installation_tag.as_str(),
        ];
        if thin_pool.lv_uuid != scope.thin_pool.uuid
            || !thin_pool.lv_attr.starts_with('t')
            || thin_pool.tags.len() != expected_pool_tags.len()
            || expected_pool_tags.iter().any(|expected| {
                thin_pool
                    .tags
                    .iter()
                    .filter(|tag| *tag == *expected)
                    .count()
                    != 1
            })
            || thin_pool
                .tags
                .iter()
                .any(|tag| !expected_pool_tags.contains(&tag.as_str()))
        {
            return Err(StorageProviderError::ForeignResource);
        }
        Ok(volume_group)
    }

    async fn owned_lv(
        &self,
        volume_id: VolumeId,
        project_id: &str,
        _generation: u64,
    ) -> Result<LvmLv, StorageProviderError>
    where
        R: LvmCommandRunner + Sync,
    {
        self.verify_scope().await?;
        let output = self
            .checked_command(
                "lvs",
                &self.run_args(&[
                    "--reportformat",
                    "json",
                    "--units",
                    "b",
                    "--nosuffix",
                    "--options",
                    "lv_name,lv_uuid,lv_size,lv_tags,lv_attr,vg_name",
                    "--select",
                    "lv_name!~^o3k-s-",
                ]),
            )
            .await?;
        let marker = self.volume_marker(volume_id, project_id)?;
        let entries = parse_lvs(&output.stdout)?;
        let expected_name = self.lv_name(volume_id);
        let expected_name_present = entries.iter().any(|entry| {
            entry.vg_name == self.config.volume_group && entry.lv_name == expected_name
        });
        let matches = entries
            .into_iter()
            .filter(|entry| {
                entry.vg_name == self.config.volume_group
                    && entry.tags.iter().any(|tag| tag == &marker)
            })
            .collect::<Vec<_>>();
        if matches.len() > 1 {
            return Err(StorageProviderError::Conflict);
        }
        let Some(entry) = matches.into_iter().next() else {
            if expected_name_present {
                return Err(StorageProviderError::ForeignResource);
            }
            return Err(StorageProviderError::NotFound);
        };
        if entry
            .tags
            .iter()
            .any(|tag| tag.starts_with("o3k_owner_") || tag.starts_with("o3k_volume_owner_"))
            && entry
                .tags
                .iter()
                .filter(|tag| tag.starts_with("o3k_owner_") || tag.starts_with("o3k_volume_owner_"))
                .count()
                != 1
        {
            return Err(StorageProviderError::Conflict);
        }
        if entry.lv_name != expected_name {
            return Err(StorageProviderError::ForeignResource);
        }
        Ok(entry)
    }

    fn validate_volume_request(request: &StorageVolumeRequest) -> Result<(), StorageProviderError> {
        if request.project_id.is_empty()
            || request.project_id.len() > 256
            || request.size_bytes == 0
            || request.generation == 0
        {
            return Err(StorageProviderError::InvalidRequest);
        }
        Ok(())
    }
}

#[async_trait]
impl<R> StorageProvider for LvmStorageProvider<R>
where
    R: LvmCommandRunner + Sync,
{
    async fn capabilities(&self) -> Result<StorageCapabilities, StorageProviderError> {
        let entry = self.verify_scope().await?;
        Ok(StorageCapabilities {
            create_volume: true,
            snapshots: true,
            attachment: true,
            capacity_bytes: entry.size_bytes,
            allocated_bytes: entry.size_bytes.saturating_sub(entry.free_bytes),
            allocation_unit_bytes: 4096,
        })
    }

    async fn create_volume(
        &self,
        request: &StorageVolumeRequest,
    ) -> Result<StorageVolumeObservation, StorageProviderError> {
        Self::validate_volume_request(request)?;
        match self.inspect_volume(request).await {
            Ok(observation) => return Ok(observation),
            Err(StorageProviderError::NotFound) => {}
            Err(error) => return Err(error),
        }
        let marker = self.volume_marker(request.volume_id, &request.project_id)?;
        let name = self.lv_name(request.volume_id);
        let size = format!("{}B", request.size_bytes);
        self.verify_scope().await?;
        self.checked_command(
            "lvcreate",
            &self.run_args(&[
                "--type",
                "thin",
                "--name",
                &name,
                "--virtualsize",
                &size,
                "--addtag",
                &marker,
                &format!("{}/{}", self.config.volume_group, self.config.thin_pool),
            ]),
        )
        .await?;
        self.inspect_volume(request).await
    }

    async fn inspect_volume(
        &self,
        request: &StorageVolumeRequest,
    ) -> Result<StorageVolumeObservation, StorageProviderError> {
        Self::validate_volume_request(request)?;
        let entry = self
            .owned_lv(request.volume_id, &request.project_id, request.generation)
            .await?;
        Ok(StorageVolumeObservation {
            provider_reference: StorageProviderReference {
                provider: "lvm".to_owned(),
                resource_id: entry.lv_name,
            },
            size_bytes: entry.lv_size,
            owned: true,
            available: true,
        })
    }

    async fn delete_volume(
        &self,
        request: &StorageVolumeRequest,
    ) -> Result<(), StorageProviderError> {
        Self::validate_volume_request(request)?;
        let name = self
            .owned_lv(request.volume_id, &request.project_id, request.generation)
            .await?
            .lv_name;
        self.verify_scope().await?;
        self.checked_command(
            "lvremove",
            &self.run_args(&["--yes", &format!("{}/{}", self.config.volume_group, name)]),
        )
        .await?;
        Ok(())
    }

    async fn prepare_attachment(
        &self,
        request: &StorageAttachmentRequest,
    ) -> Result<PreparedAttachment, StorageProviderError> {
        if request.project_id.is_empty() || request.host_id.is_empty() {
            return Err(StorageProviderError::InvalidRequest);
        }
        if request.volume_generation == 0 {
            return Err(StorageProviderError::InvalidRequest);
        }
        let name = self
            .owned_lv(
                request.volume_id,
                &request.project_id,
                request.volume_generation,
            )
            .await?
            .lv_name;
        Ok(PreparedAttachment {
            provider_reference: StorageProviderReference {
                provider: "lvm".to_owned(),
                resource_id: name.clone(),
            },
            device_path: format!("/dev/{}/{}", self.config.volume_group, name),
            attachment_id: request.attachment_id,
            volume_id: request.volume_id,
        })
    }

    async fn terminate_attachment(
        &self,
        request: &StorageAttachmentRequest,
    ) -> Result<StorageAttachmentObservation, StorageProviderError> {
        let prepared = self.prepare_attachment(request).await?;
        Ok(StorageAttachmentObservation {
            attachment_id: request.attachment_id,
            volume_id: request.volume_id,
            host_id: request.host_id.clone(),
            attached: false,
            provider_reference: prepared.provider_reference,
        })
    }

    async fn inspect_attachment(
        &self,
        request: &StorageAttachmentRequest,
    ) -> Result<StorageAttachmentObservation, StorageProviderError> {
        let prepared = self.prepare_attachment(request).await?;
        Ok(StorageAttachmentObservation {
            attachment_id: request.attachment_id,
            volume_id: request.volume_id,
            host_id: request.host_id.clone(),
            // LVM preparation is intentionally stateless at the storage
            // boundary; libvirt/compute owns the live attach observation.
            attached: false,
            provider_reference: prepared.provider_reference,
        })
    }

    async fn create_snapshot(
        &self,
        request: &StorageSnapshotRequest,
    ) -> Result<StorageSnapshotObservation, StorageProviderError> {
        if request.project_id.is_empty() || request.source_generation == 0 {
            return Err(StorageProviderError::InvalidRequest);
        }
        let source = self
            .owned_lv(
                request.volume_id,
                &request.project_id,
                request.source_generation,
            )
            .await?
            .lv_name;
        let name = self.snapshot_name(request.snapshot_id);
        let marker = self.marker(
            request.volume_id,
            &request.project_id,
            request.source_generation,
        )?;
        self.verify_scope().await?;
        self.checked_command(
            "lvcreate",
            &self.run_args(&[
                "--snapshot",
                "--name",
                &name,
                "--addtag",
                &marker,
                &format!("{}/{}", self.config.volume_group, source),
            ]),
        )
        .await?;
        Ok(StorageSnapshotObservation {
            provider_reference: StorageProviderReference {
                provider: "lvm".to_owned(),
                resource_id: name,
            },
            consistency: SnapshotConsistency::CrashConsistent,
            available: true,
        })
    }

    async fn delete_snapshot(
        &self,
        request: &StorageSnapshotRequest,
    ) -> Result<(), StorageProviderError> {
        if request.project_id.is_empty() || request.source_generation == 0 {
            return Err(StorageProviderError::InvalidRequest);
        }
        self.verify_scope().await?;
        let output = self
            .checked_command(
                "lvs",
                &self.run_args(&[
                    "--reportformat",
                    "json",
                    "--units",
                    "b",
                    "--nosuffix",
                    "--options",
                    "lv_name,lv_uuid,lv_size,lv_tags,lv_attr,vg_name",
                    "--select",
                    "lv_name!~^o3k-v-",
                ]),
            )
            .await?;
        let marker = self.marker(
            request.volume_id,
            &request.project_id,
            request.source_generation,
        )?;
        let name = self.snapshot_name(request.snapshot_id);
        let entries = parse_lvs(&output.stdout)?;
        let expected_name_present = entries
            .iter()
            .any(|entry| entry.vg_name == self.config.volume_group && entry.lv_name == name);
        let matches = entries
            .into_iter()
            .filter(|entry| {
                entry.vg_name == self.config.volume_group
                    && entry.lv_name == name
                    && entry.tags.iter().any(|tag| tag == &marker)
            })
            .collect::<Vec<_>>();
        if matches.len() > 1 {
            return Err(StorageProviderError::Conflict);
        }
        let Some(entry) = matches.into_iter().next() else {
            return if expected_name_present {
                Err(StorageProviderError::ForeignResource)
            } else {
                Err(StorageProviderError::NotFound)
            };
        };
        if entry
            .tags
            .iter()
            .filter(|tag| tag.starts_with("o3k_owner_") || tag.starts_with("o3k_volume_owner_"))
            .count()
            != 1
        {
            return Err(StorageProviderError::Conflict);
        }
        self.verify_scope().await?;
        self.checked_command(
            "lvremove",
            &self.run_args(&["--yes", &format!("{}/{}", self.config.volume_group, name)]),
        )
        .await?;
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LvmReport<T> {
    report: Vec<T>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LvmLvRows<T> {
    lv: Option<Vec<T>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LvmVgRows<T> {
    vg: Option<Vec<T>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LvmPvRows<T> {
    pv: Option<Vec<T>>,
}

fn parse_lvm_report<T, R>(
    payload: &str,
    rows: impl FnOnce(R) -> Option<Vec<T>>,
) -> Result<Vec<T>, StorageProviderError>
where
    T: serde::de::DeserializeOwned,
    R: serde::de::DeserializeOwned,
{
    if payload.is_empty() || payload.len() > 4 * 1024 * 1024 {
        return Err(StorageProviderError::CommandFailed);
    }
    // LVM report output is JSON too: duplicate keys, extra fields, multiple
    // report objects, or trailing data are malformed/ambiguous and must not be
    // mistaken for a single observed object.
    let unique: UniqueJson =
        serde_json::from_str(payload).map_err(|_| StorageProviderError::CommandFailed)?;
    let report: LvmReport<R> =
        serde_json::from_value(unique.0).map_err(|_| StorageProviderError::CommandFailed)?;
    if report.report.len() != 1 {
        return Err(StorageProviderError::CommandFailed);
    }
    Ok(report
        .report
        .into_iter()
        .next()
        .and_then(rows)
        .unwrap_or_default())
}

#[derive(Debug, Clone)]
struct LvmLv {
    lv_name: String,
    lv_uuid: String,
    lv_size: u64,
    tags: Vec<String>,
    vg_name: String,
    lv_attr: String,
}

#[derive(Debug, Clone)]
struct LvmVg {
    vg_name: String,
    vg_uuid: String,
    size_bytes: u64,
    free_bytes: u64,
    tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LvmPv {
    pv_name: String,
    pv_uuid: String,
    vg_name: Option<String>,
}

fn parse_lvs(payload: &str) -> Result<Vec<LvmLv>, StorageProviderError> {
    parse_lvm_report::<LvmLvJson, LvmLvRows<LvmLvJson>>(payload, |report| report.lv)?
        .into_iter()
        .map(|row| {
            Ok(LvmLv {
                lv_name: row.lv_name,
                lv_uuid: row.lv_uuid,
                lv_size: parse_bytes(&row.lv_size)?,
                tags: split_lvm_tags(&row.lv_tags)?,
                vg_name: row.vg_name,
                lv_attr: row.lv_attr,
            })
        })
        .collect()
}

fn parse_vgs(payload: &str) -> Result<Vec<LvmVg>, StorageProviderError> {
    parse_lvm_report::<LvmVgJson, LvmVgRows<LvmVgJson>>(payload, |report| report.vg)?
        .into_iter()
        .map(|row| {
            Ok(LvmVg {
                vg_name: row.vg_name,
                vg_uuid: row.vg_uuid,
                size_bytes: parse_bytes(&row.vg_size)?,
                free_bytes: parse_bytes(&row.vg_free)?,
                tags: split_lvm_tags(&row.vg_tags)?,
            })
        })
        .collect()
}

fn parse_pvs(payload: &str) -> Result<Vec<LvmPv>, StorageProviderError> {
    Ok(
        parse_lvm_report::<LvmPvJson, LvmPvRows<LvmPvJson>>(payload, |report| report.pv)?
            .into_iter()
            .map(|row| LvmPv {
                pv_name: row.pv_name,
                pv_uuid: row.pv_uuid,
                vg_name: (!row.vg_name.is_empty()).then_some(row.vg_name),
            })
            .collect(),
    )
}

fn split_lvm_tags(tags: &str) -> Result<Vec<String>, StorageProviderError> {
    if tags.is_empty() {
        return Ok(Vec::new());
    }
    if tags.len() > 16 * 1024 {
        return Err(StorageProviderError::CommandFailed);
    }
    let mut result = Vec::new();
    for tag in tags.split(',') {
        if tag.is_empty()
            || tag.len() > 1024
            || tag
                .bytes()
                .any(|byte| !(0x21..=0x7e).contains(&byte) || byte == b',')
        {
            return Err(StorageProviderError::CommandFailed);
        }
        result.push(tag.to_owned());
    }
    Ok(result)
}

fn parse_bytes(value: &str) -> Result<u64, StorageProviderError> {
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(StorageProviderError::CommandFailed);
    }
    value
        .parse::<u64>()
        .map_err(|_| StorageProviderError::CommandFailed)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LvmLvJson {
    lv_name: String,
    lv_uuid: String,
    lv_size: String,
    lv_tags: String,
    lv_attr: String,
    vg_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LvmVgJson {
    vg_name: String,
    vg_uuid: String,
    vg_size: String,
    vg_free: String,
    vg_tags: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LvmPvJson {
    pv_name: String,
    pv_uuid: String,
    vg_name: String,
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use uuid::Uuid;

    const PV_UUID: &str = "pv0001-0002-0003-0004-0005-0006-000007";
    const VG_UUID: &str = "vg0001-0002-0003-0004-0005-0006-000007";
    const POOL_UUID: &str = "po0001-0002-0003-0004-0005-0006-000007";
    const LV_UUID: &str = "lv0001-0002-0003-0004-0005-0006-000007";
    const RELEASE_DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TRANSACTION_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[derive(Default)]
    struct FakeRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        output: Mutex<Option<LvmCommandOutput>>,
    }

    #[async_trait]
    impl LvmCommandRunner for FakeRunner {
        async fn run(
            &self,
            program: &str,
            args: &[String],
        ) -> Result<LvmCommandOutput, LvmCommandError> {
            self.calls
                .lock()
                .map_err(|_| LvmCommandError::Failed)?
                .push((program.to_owned(), args.to_vec()));
            self.output
                .lock()
                .map_err(|_| LvmCommandError::Failed)?
                .clone()
                .ok_or(LvmCommandError::Failed)
        }
    }

    /// One expected provider call and its canned response. Entries are
    /// consumed strictly in order; `assert_consumed` fails the test when the
    /// provider issued fewer calls than scripted, so a validation change that
    /// skips an ownership probe cannot pass silently.
    struct ScriptedResponse {
        program: &'static str,
        args: Vec<String>,
        response: Result<LvmCommandOutput, LvmCommandError>,
    }

    #[derive(Default)]
    struct ScriptedRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        script: Mutex<VecDeque<ScriptedResponse>>,
    }

    impl ScriptedRunner {
        fn assert_consumed(&self) {
            assert!(
                self.script
                    .lock()
                    .map(|script| script.is_empty())
                    .unwrap_or(false),
                "the provider must consume every scripted command in order"
            );
        }
    }

    #[async_trait]
    impl LvmCommandRunner for ScriptedRunner {
        async fn run(
            &self,
            program: &str,
            args: &[String],
        ) -> Result<LvmCommandOutput, LvmCommandError> {
            self.calls
                .lock()
                .map_err(|_| LvmCommandError::Failed)?
                .push((program.to_owned(), args.to_vec()));
            let expected = self
                .script
                .lock()
                .map_err(|_| LvmCommandError::Failed)?
                .pop_front()
                .ok_or(LvmCommandError::Failed)?;
            assert_eq!(program, expected.program, "unexpected provider program");
            assert_eq!(
                args,
                expected.args.as_slice(),
                "unexpected provider arguments"
            );
            expected.response
        }
    }

    const LVS_SELECT_ARGS: &[&str] = &[
        "--reportformat",
        "json",
        "--units",
        "b",
        "--nosuffix",
        "--options",
        "lv_name,lv_uuid,lv_size,lv_tags,lv_attr,vg_name",
        "--select",
        "lv_name!~^o3k-s-",
    ];

    fn scripted_args(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }

    fn ok_json(body: String) -> Result<LvmCommandOutput, LvmCommandError> {
        Ok(LvmCommandOutput {
            status: 0,
            stdout: body,
        })
    }

    fn config_mac(configuration: &LvmConfig, parts: &[&[u8]]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(configuration.ownership_secret.as_bytes())
            .expect("test secret");
        mac.update(configuration.installation_id.as_bytes());
        mac.update(&[0]);
        for part in parts {
            mac.update(part);
            mac.update(&[0]);
        }
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn storage_scope_marker(configuration: &LvmConfig) -> String {
        format!(
            "o3k_storage_{}",
            config_mac(
                configuration,
                &[configuration.provider_namespace.as_bytes(), b"storage"]
            )
        )
    }

    fn pool_scope_marker(configuration: &LvmConfig) -> String {
        format!(
            "o3k_pool_{}",
            config_mac(
                configuration,
                &[configuration.provider_namespace.as_bytes(), b"pool"]
            )
        )
    }

    fn installation_tag(configuration: &LvmConfig) -> String {
        let digest = Sha256::digest(configuration.installation_id.as_bytes());
        format!(
            "o3k_inst_{}",
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
    }

    fn transaction_tag() -> String {
        format!("o3k_tx_{TRANSACTION_ID}")
    }

    fn valid_scope(configuration: &LvmConfig) -> LvmScopeRecord {
        LvmScopeRecord {
            schema: STORAGE_SCOPE_SCHEMA.to_owned(),
            transaction_id: TRANSACTION_ID.to_owned(),
            installation_id: configuration.installation_id.clone(),
            site_id: configuration.site_id.clone(),
            release_artifact_sha256: configuration.release_artifact_sha256.clone(),
            device: LvmScopeDevice {
                path: "/dev/vdb".to_owned(),
                dev_t: "8:16".to_owned(),
                sysfs_path: "/sys/devices/pci0000:00/0000:00:02.0/virtio0/block/vdb".to_owned(),
                identity_kind: "ID_SERIAL".to_owned(),
                identity_value: "TESTDISK0001".to_owned(),
            },
            pv: LvmScopePv {
                name: "/dev/vdb".to_owned(),
                uuid: PV_UUID.to_owned(),
                vg_uuid: VG_UUID.to_owned(),
            },
            volume_group: LvmScopeVolumeGroup {
                name: configuration.volume_group.clone(),
                uuid: VG_UUID.to_owned(),
                kind: "vg".to_owned(),
                pv_count: 1,
            },
            thin_pool: LvmScopeThinPool {
                name: configuration.thin_pool.clone(),
                uuid: POOL_UUID.to_owned(),
                vg_uuid: VG_UUID.to_owned(),
                kind: "thin-pool".to_owned(),
            },
            markers: LvmScopeMarkers {
                storage_scope: storage_scope_marker(configuration),
                pool_scope: pool_scope_marker(configuration),
                transaction_tag: transaction_tag(),
                installation_tag: installation_tag(configuration),
            },
            membership: LvmScopeMembership {
                sole_pv: true,
                sole_thin_pool: true,
            },
        }
    }

    fn pvs_entry(device: &str, uuid: &str, vg: &str) -> String {
        format!(r#"{{"pv_name":"{device}","pv_uuid":"{uuid}","vg_name":"{vg}"}}"#)
    }

    fn pvs_report(entries: &[String]) -> String {
        format!(r#"{{"report":[{{"pv":[{}]}}]}}"#, entries.join(","))
    }

    fn vgs_entry(name: &str, uuid: &str, tags: &str) -> String {
        format!(
            r#"{{"vg_name":"{name}","vg_uuid":"{uuid}","vg_size":"10000","vg_free":"4000","vg_tags":"{tags}"}}"#
        )
    }

    fn lv_entry(name: &str, uuid: &str, tags: &str, attr: &str) -> String {
        format!(
            r#"{{"lv_name":"{name}","lv_uuid":"{uuid}","lv_size":"4096","lv_tags":"{tags}","lv_attr":"{attr}","vg_name":"o3k-test-vg"}}"#
        )
    }

    fn lvs_report(entries: &[String]) -> String {
        format!(r#"{{"report":[{{"lv":[{}]}}]}}"#, entries.join(","))
    }

    fn vg_tags_default() -> String {
        let configuration = config();
        format!(
            "{},{},{}",
            storage_scope_marker(&configuration),
            transaction_tag(),
            installation_tag(&configuration)
        )
    }

    fn pool_tags_default() -> String {
        let configuration = config();
        format!(
            "{},{},{}",
            pool_scope_marker(&configuration),
            transaction_tag(),
            installation_tag(&configuration)
        )
    }

    fn pvs_check() -> ScriptedResponse {
        ScriptedResponse {
            program: "pvs",
            args: scripted_args(PVS_PROBE_ARGS),
            response: ok_json(pvs_report(&[pvs_entry("/dev/vdb", PV_UUID, "o3k-test-vg")])),
        }
    }

    fn vgs_check() -> ScriptedResponse {
        ScriptedResponse {
            program: "vgs",
            args: scripted_args(VGS_PROBE_ARGS),
            response: ok_json(format!(
                r#"{{"report":[{{"vg":[{}]}}]}}"#,
                vgs_entry("o3k-test-vg", VG_UUID, &vg_tags_default())
            )),
        }
    }

    fn lvs_check() -> ScriptedResponse {
        ScriptedResponse {
            program: "lvs",
            args: scripted_args(LVS_PROBE_ARGS),
            response: ok_json(lvs_report(&[lv_entry(
                "o3k-thin",
                POOL_UUID,
                &pool_tags_default(),
                "twi-aotz--",
            )])),
        }
    }

    fn valid_scope_checks() -> Vec<ScriptedResponse> {
        vec![pvs_check(), vgs_check(), lvs_check()]
    }

    fn owned_lv_select(entries: Vec<String>) -> ScriptedResponse {
        ScriptedResponse {
            program: "lvs",
            args: scripted_args(LVS_SELECT_ARGS),
            response: ok_json(lvs_report(&entries)),
        }
    }

    fn scripted_provider(script: Vec<ScriptedResponse>) -> LvmStorageProvider<ScriptedRunner> {
        scripted_provider_with_config(config(), script)
    }

    fn scripted_provider_with_config(
        configuration: LvmConfig,
        script: Vec<ScriptedResponse>,
    ) -> LvmStorageProvider<ScriptedRunner> {
        let scope = valid_scope(&configuration);
        LvmStorageProvider::with_runner_and_scope(
            configuration,
            scope,
            ScriptedRunner {
                calls: Mutex::new(Vec::new()),
                script: Mutex::new(script.into_iter().collect()),
            },
        )
        .expect("valid config and scope")
    }

    fn must_marker(result: Result<String, StorageProviderError>) -> String {
        match result {
            Ok(value) => value,
            Err(_) => unreachable!("test configuration must produce a marker"),
        }
    }

    fn config() -> LvmConfig {
        LvmConfig {
            volume_group: "o3k-test-vg".to_owned(),
            thin_pool: "o3k-thin".to_owned(),
            provider_namespace: "testlab".to_owned(),
            ownership_secret: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_owned(),
            installation_id: "test-installation".to_owned(),
            site_id: "test-site".to_owned(),
            release_artifact_sha256: RELEASE_DIGEST.to_owned(),
            scope_file: PathBuf::from("/etc/o3k/storage/o3k-storage-scope-v1.json"),
        }
    }

    fn volume() -> StorageVolumeRequest {
        StorageVolumeRequest {
            volume_id: VolumeId::from_uuid(Uuid::from_u128(7)),
            project_id: "project-a".to_owned(),
            size_bytes: 4096,
            generation: 1,
        }
    }

    #[test]
    fn config_rejects_unsafe_or_ambiguous_scope() {
        assert!(
            LvmConfig {
                volume_group: "/dev/vg".to_owned(),
                ..config()
            }
            .validate()
            .is_err()
        );
        assert!(
            LvmConfig {
                thin_pool: "o3k-test-vg".to_owned(),
                ..config()
            }
            .validate()
            .is_err()
        );
        assert!(
            LvmConfig {
                site_id: "bad site".to_owned(),
                ..config()
            }
            .validate()
            .is_err()
        );
        assert!(
            LvmConfig {
                release_artifact_sha256: "not-a-digest".to_owned(),
                ..config()
            }
            .validate()
            .is_err()
        );
        assert!(
            LvmConfig {
                scope_file: PathBuf::from("relative/scope.json"),
                ..config()
            }
            .validate()
            .is_err()
        );
        assert!(
            LvmConfig {
                scope_file: PathBuf::from("/etc/o3k/../scope.json"),
                ..config()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn provider_markers_bind_the_right_identity() {
        let configuration = config();
        let scope = valid_scope(&configuration);
        let provider =
            LvmStorageProvider::with_runner_and_scope(configuration, scope, FakeRunner::default())
                .expect("valid config");
        assert_ne!(
            provider.volume_marker(volume().volume_id, "project-a"),
            provider.volume_marker(volume().volume_id, "project-b")
        );
        assert_ne!(
            provider.marker(volume().volume_id, "project-a", 1),
            provider.marker(volume().volume_id, "project-a", 2)
        );
        assert_eq!(
            provider.volume_marker(volume().volume_id, "project-a"),
            provider.volume_marker(volume().volume_id, "project-a")
        );
    }

    #[test]
    fn parsers_accept_bounded_lvm_json() {
        let lvs = format!(
            r#"{{"report":[{{"lv":[{}]}}]}}"#,
            r#"{"lv_name":"o3k-v-1","lv_uuid":"lv0001-0002-0003-0004-0005-0006-000007","lv_size":"4096","lv_tags":"o3k_owner_ab,o3k_other","lv_attr":"Vwi-a-tz--","vg_name":"o3k-test-vg"}"#
        );
        assert_eq!(parse_lvs(&lvs).expect("lvs")[0].tags.len(), 2);
        let vgs = format!(
            r#"{{"report":[{{"vg":[{}]}}]}}"#,
            r#"{"vg_name":"o3k-test-vg","vg_uuid":"vg0001-0002-0003-0004-0005-0006-000007","vg_size":"10000","vg_free":"4000","vg_tags":""}"#
        );
        assert_eq!(parse_vgs(&vgs).expect("vgs")[0].free_bytes, 4000);
        let pvs = pvs_report(&[pvs_entry("/dev/vdb", PV_UUID, "o3k-test-vg")]);
        assert_eq!(parse_pvs(&pvs).expect("pvs")[0].pv_uuid, PV_UUID);
    }

    #[test]
    fn scope_record_accepts_valid_native_projection_and_rejects_forgery() {
        let configuration = config();
        let scope = valid_scope(&configuration);
        let bytes = serde_json::to_vec(&scope).expect("serialize scope");
        assert_eq!(
            parse_scope_record_bytes(&bytes).expect("valid scope"),
            scope
        );

        // Duplicate keys at any nesting level are rejected.
        let json = String::from_utf8(bytes.clone()).expect("utf8 json");
        let duplicate = json.replace(
            r#""schema":"o3k-storage-scope-v1""#,
            r#""schema":"o3k-storage-scope-v1","schema":"o3k-storage-scope-v1""#,
        );
        assert_eq!(
            parse_scope_record_bytes(duplicate.as_bytes()),
            Err(StorageProviderError::ForeignResource)
        );
        // Unknown fields are rejected.
        let unknown = json.replacen('{', r#"{"unexpected":true,"#, 1);
        assert_eq!(
            parse_scope_record_bytes(unknown.as_bytes()),
            Err(StorageProviderError::ForeignResource)
        );
        // Missing fields, malformed JSON, and oversized/empty input fail.
        let missing = json.replace(r#","site_id":"test-site""#, "");
        assert_eq!(
            parse_scope_record_bytes(missing.as_bytes()),
            Err(StorageProviderError::ForeignResource)
        );
        assert_eq!(
            parse_scope_record_bytes(b"{"),
            Err(StorageProviderError::ForeignResource)
        );
        assert_eq!(
            parse_scope_record_bytes(&[]),
            Err(StorageProviderError::ForeignResource)
        );
        assert_eq!(
            parse_scope_record_bytes(&vec![b' '; MAX_SCOPE_RECORD_BYTES + 1]),
            Err(StorageProviderError::ForeignResource)
        );

        // RFC-4122 UUID syntax, whitespace, and alternate separators are not
        // valid native LVM identifiers.
        let mut bad_uuid = scope.clone();
        bad_uuid.pv.uuid = "11111111-1111-4111-8111-111111111111".to_owned();
        assert_eq!(
            bad_uuid.validate_structure(),
            Err(StorageProviderError::ForeignResource)
        );
        let mut bad_uuid_case = scope.clone();
        bad_uuid_case.volume_group.uuid = "VG0001-0002-0003-0004-0005-0006-000007".to_owned();
        bad_uuid_case.pv.vg_uuid = bad_uuid_case.volume_group.uuid.clone();
        bad_uuid_case.thin_pool.vg_uuid = bad_uuid_case.volume_group.uuid.clone();
        // Uppercase is not normalized away; it is a different live UUID and
        // must match exactly when observed.
        assert_eq!(bad_uuid_case.validate_structure(), Ok(()));
        let mut bad_separator = scope.clone();
        bad_separator.pv.uuid = PV_UUID.replace('-', "_");
        assert_eq!(
            bad_separator.validate_structure(),
            Err(StorageProviderError::ForeignResource)
        );

        // Forged or non-canonical device/sysfs bindings fail closed.
        let mut bad_device = scope.clone();
        bad_device.device.path = "/dev/../vdb".to_owned();
        bad_device.pv.name = "/dev/../vdb".to_owned();
        assert_eq!(
            bad_device.validate_structure(),
            Err(StorageProviderError::ForeignResource)
        );
        let mut bad_sysfs = scope.clone();
        bad_sysfs.device.sysfs_path = "/sys/../dev/block/8:16".to_owned();
        assert_eq!(
            bad_sysfs.validate_structure(),
            Err(StorageProviderError::ForeignResource)
        );
        let mut bad_identity = scope.clone();
        bad_identity.device.identity_kind = "ID_MODEL".to_owned();
        assert_eq!(
            bad_identity.validate_structure(),
            Err(StorageProviderError::ForeignResource)
        );

        // Marker syntax must be canonical O3K prefix + 64 hex digits.
        let mut forged_marker = scope.clone();
        forged_marker.markers.storage_scope = "o3k_storage_public".to_owned();
        assert_eq!(
            forged_marker.validate_structure(),
            Err(StorageProviderError::ForeignResource)
        );
        // Conflicting membership flags fail closed.
        let mut ambiguous_membership = scope.clone();
        ambiguous_membership.membership.sole_pv = false;
        assert_eq!(
            ambiguous_membership.validate_structure(),
            Err(StorageProviderError::ForeignResource)
        );
    }

    #[test]
    fn scope_binding_rejects_identity_marker_and_name_mismatches() {
        let configuration = config();
        let scope = valid_scope(&configuration);
        let cases: Vec<(&str, LvmScopeRecord)> = vec![
            ("installation", {
                let mut value = scope.clone();
                value.installation_id = "foreign-installation".to_owned();
                value
            }),
            ("site", {
                let mut value = scope.clone();
                value.site_id = "foreign-site".to_owned();
                value
            }),
            ("artifact", {
                let mut value = scope.clone();
                value.release_artifact_sha256 = "c".repeat(64);
                value
            }),
            ("storage-marker", {
                let mut value = scope.clone();
                value.markers.storage_scope = format!("o3k_storage_{}", "1".repeat(64));
                value
            }),
            ("pool-marker", {
                let mut value = scope.clone();
                value.markers.pool_scope = format!("o3k_pool_{}", "2".repeat(64));
                value
            }),
            ("transaction-marker", {
                let mut value = scope.clone();
                value.markers.transaction_tag = format!("o3k_tx_{}", "3".repeat(64));
                value
            }),
            ("installation-marker", {
                let mut value = scope.clone();
                value.markers.installation_tag = format!("o3k_inst_{}", "4".repeat(64));
                value
            }),
            ("volume-group-name", {
                let mut value = scope.clone();
                value.volume_group.name = "foreign-vg".to_owned();
                value
            }),
            ("thin-pool-name", {
                let mut value = scope.clone();
                value.thin_pool.name = "foreign-pool".to_owned();
                value
            }),
            ("pv-membership", {
                let mut value = scope.clone();
                value.pv.vg_uuid = "aa0001-0002-0003-0004-0005-0006-000007".to_owned();
                value
            }),
            ("pool-membership", {
                let mut value = scope.clone();
                value.thin_pool.vg_uuid = "aa0001-0002-0003-0004-0005-0006-000007".to_owned();
                value
            }),
        ];
        for (name, bad_scope) in cases {
            let result = LvmStorageProvider::with_runner_and_scope(
                config(),
                bad_scope,
                ScriptedRunner::default(),
            );
            assert_eq!(
                result.err(),
                Some(StorageProviderError::ForeignResource),
                "scope mismatch case {name} must fail closed"
            );
        }
    }

    #[test]
    fn scope_loader_rejects_writable_parent_chain() {
        let result = open_scope_parent(Path::new(
            "/tmp/o3k-scope-loader-test/storage/o3k-storage-scope-v1.json",
        ))
        .map(|_| ());
        assert_eq!(result, Err(StorageProviderError::ForeignResource));
        assert_eq!(
            open_scope_parent(Path::new("relative/scope.json")).map(|_| ()),
            Err(StorageProviderError::ForeignResource)
        );
        assert_eq!(
            open_scope_parent(Path::new("/etc/o3k/../scope.json")).map(|_| ()),
            Err(StorageProviderError::ForeignResource)
        );
    }

    #[test]
    fn bounded_scope_read_rejects_replacement_and_size_changes() {
        let before = ScopeFileSnapshot {
            dev: 1,
            ino: 2,
            uid: 0,
            gid: 986,
            mode: 0o100640,
            size: 512,
            nlink: 1,
            mtime: 10,
            mtime_nsec: 20,
            ctime: 30,
            ctime_nsec: 40,
        };
        assert!(bounded_scope_read_consistent(before, before, 512));
        // A short read, oversized read, or any pre/post metadata change
        // (device/inode replacement, owner/group/mode change, owner rewrite,
        // timestamp change, size mismatch, hard link) fails closed.
        assert!(!bounded_scope_read_consistent(before, before, 511));
        assert!(!bounded_scope_read_consistent(before, before, 513));
        assert!(!bounded_scope_read_consistent(
            before,
            before,
            MAX_SCOPE_RECORD_BYTES + 1
        ));
        let mutations: Vec<ScopeFileSnapshot> = vec![
            ScopeFileSnapshot { dev: 9, ..before },
            ScopeFileSnapshot { ino: 9, ..before },
            ScopeFileSnapshot {
                uid: 65534,
                ..before
            },
            ScopeFileSnapshot { gid: 0, ..before },
            ScopeFileSnapshot {
                mode: 0o100644,
                ..before
            },
            ScopeFileSnapshot {
                size: 513,
                ..before
            },
            ScopeFileSnapshot { nlink: 2, ..before },
            ScopeFileSnapshot {
                mtime: 11,
                ..before
            },
            ScopeFileSnapshot {
                mtime_nsec: 21,
                ..before
            },
            ScopeFileSnapshot {
                ctime: 31,
                ..before
            },
            ScopeFileSnapshot {
                ctime_nsec: 41,
                ..before
            },
        ];
        for after in mutations {
            assert!(!bounded_scope_read_consistent(before, after, 512));
        }
    }

    struct SafeLoaderFixture {
        base: PathBuf,
        path: PathBuf,
    }

    impl Drop for SafeLoaderFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn safe_loader_fixture() -> SafeLoaderFixture {
        use std::os::unix::fs::PermissionsExt;
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let base = PathBuf::from(format!(
            "/run/o3k-scope-loader-unit-{}-{suffix}",
            std::process::id()
        ));
        if rustix::process::geteuid().as_raw() == 0 {
            std::fs::create_dir(&base).expect("create root-owned loader fixture");
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755))
                .expect("fixture mode");
        } else {
            let uid = rustix::process::geteuid().as_raw().to_string();
            let gid = rustix::process::getegid().as_raw().to_string();
            let status = std::process::Command::new("sudo")
                .args(["-n", "install", "-d", "-m", "0755", "-o", &uid, "-g", &gid])
                .arg(&base)
                .status()
                .expect("sudo install loader fixture");
            assert!(status.success(), "sudo install loader fixture failed");
        }
        let config = base.join("config");
        let storage = config.join("storage");
        std::fs::create_dir_all(&storage).expect("create loader fixture dirs");
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755))
            .expect("config mode");
        std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o755))
            .expect("storage mode");
        let path = storage.join("o3k-storage-scope-v1.json");
        SafeLoaderFixture { base, path }
    }

    fn write_scope_fixture(path: &Path, bytes: &[u8]) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, bytes).expect("write scope fixture");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640))
            .expect("scope fixture mode");
    }

    #[test]
    fn scope_loader_detects_replacement_and_size_change_during_bounded_read() {
        let fixture = safe_loader_fixture();
        let scope = valid_scope(&config());
        let valid = serde_json::to_vec(&scope).expect("serialize scope");
        write_scope_fixture(&fixture.path, &valid);
        assert_eq!(
            load_scope_record(&fixture.path).expect("valid fixture"),
            scope
        );

        // Size change on the opened inode during the bounded read.
        let path = fixture.path.clone();
        let grown = vec![b'x'; valid.len() + 8];
        let result = load_scope_record_inner(&path, || {
            std::fs::write(&path, &grown).expect("rewrite scope during read");
        });
        assert_eq!(
            result,
            Err(StorageProviderError::ForeignResource),
            "size change during bounded read must fail closed"
        );

        // Atomic path replacement during the read (different inode).
        write_scope_fixture(&fixture.path, &valid);
        let replacement = fixture.path.with_file_name("replacement.json");
        write_scope_fixture(&replacement, &valid);
        let result = load_scope_record_inner(&fixture.path, || {
            std::fs::rename(&replacement, &fixture.path).expect("replace scope path during read");
        });
        assert_eq!(
            result,
            Err(StorageProviderError::ForeignResource),
            "file replacement during bounded read must fail closed"
        );

        // Symlink replacement during the read.
        write_scope_fixture(&fixture.path, &valid);
        let target = fixture.path.with_file_name("target.json");
        write_scope_fixture(&target, &valid);
        let result = load_scope_record_inner(&fixture.path, || {
            std::fs::remove_file(&fixture.path).expect("unlink scope during read");
            std::os::unix::fs::symlink(&target, &fixture.path).expect("symlink scope during read");
        });
        assert_eq!(
            result,
            Err(StorageProviderError::ForeignResource),
            "symlink replacement during bounded read must fail closed"
        );

        // Parent directory becoming group-writable during the read.
        std::fs::remove_file(&fixture.path).expect("remove symlink scope");
        write_scope_fixture(&fixture.path, &valid);
        let storage = fixture.path.parent().expect("storage parent").to_path_buf();
        let result = load_scope_record_inner(&fixture.path, || {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o775))
                .expect("writable parent during read");
        });
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o755))
            .expect("restore parent mode");
        assert_eq!(
            result,
            Err(StorageProviderError::ForeignResource),
            "writable parent during bounded read must fail closed"
        );
    }

    #[test]
    fn scope_loader_maps_failure_categories_strictly() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = safe_loader_fixture();
        let scope = valid_scope(&config());
        let valid = serde_json::to_vec(&scope).expect("serialize scope");

        // Missing scope record is Unavailable, never ForeignResource.
        assert_eq!(
            load_scope_record(&fixture.path),
            Err(StorageProviderError::Unavailable)
        );

        // Unsafe file posture or schema failures are ForeignResource.
        write_scope_fixture(&fixture.path, &valid);
        std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o600))
            .expect("wrong mode");
        assert_eq!(
            load_scope_record(&fixture.path),
            Err(StorageProviderError::ForeignResource),
            "wrong scope mode"
        );

        write_scope_fixture(&fixture.path, &valid);
        let hardlink = fixture.path.with_file_name("scope-hardlink.json");
        std::fs::hard_link(&fixture.path, &hardlink).expect("hardlink scope");
        assert_eq!(
            load_scope_record(&fixture.path),
            Err(StorageProviderError::ForeignResource),
            "hardlinked scope"
        );
        std::fs::remove_file(&hardlink).expect("remove hardlink");

        let target = fixture.path.with_file_name("scope-target.json");
        write_scope_fixture(&target, &valid);
        std::fs::remove_file(&fixture.path).expect("remove scope before symlink");
        std::os::unix::fs::symlink(&target, &fixture.path).expect("symlink scope");
        assert_eq!(
            load_scope_record(&fixture.path),
            Err(StorageProviderError::ForeignResource),
            "symlinked scope"
        );
        std::fs::remove_file(&fixture.path).expect("remove symlink");
        std::fs::remove_file(&target).expect("remove target");

        write_scope_fixture(&fixture.path, b"{malformed");
        assert_eq!(
            load_scope_record(&fixture.path),
            Err(StorageProviderError::ForeignResource),
            "malformed scope JSON"
        );

        write_scope_fixture(&fixture.path, &valid);
        let storage = fixture.path.parent().expect("storage parent").to_path_buf();
        std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o775))
            .expect("writable storage parent");
        assert_eq!(
            load_scope_record(&fixture.path),
            Err(StorageProviderError::ForeignResource),
            "writable parent"
        );
        std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o755))
            .expect("restore storage parent");
        assert_eq!(
            load_scope_record(&fixture.path).expect("restored valid scope"),
            scope
        );
    }

    #[test]
    fn command_deadline_round_trips_and_detects_expiry() {
        let now = SystemTime::now();
        let deadline =
            storage_command_deadline(now, std::time::Duration::from_secs(60)).expect("deadline");
        assert_eq!(deadline.len(), 20);
        assert!(storage_command_deadline_is_valid(&deadline));
        let remaining = storage_command_deadline_remaining(&deadline, now).expect("remaining time");
        assert!(remaining <= std::time::Duration::from_secs(60));
        assert!(remaining > std::time::Duration::from_secs(59));
        assert!(
            storage_command_deadline_remaining(
                &deadline,
                now + std::time::Duration::from_secs(120)
            )
            .is_none(),
            "a past deadline must not yield remaining time"
        );
    }

    #[test]
    fn command_deadline_helpers_fail_closed_on_malformed_values() {
        for bad in [
            "",
            "not-a-date",
            "2099-01-01 00:00:00",
            "2099-01-01T00:00:00+00:00",
            "2099-13-01T00:00:00Z",
            "2099-01-32T00:00:00Z",
            "2099-01-01T24:00:00Z",
        ] {
            assert!(!storage_command_deadline_is_valid(bad), "{bad:?}");
            assert!(
                storage_command_deadline_remaining(bad, SystemTime::now()).is_none(),
                "{bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn create_command_uses_thin_pool_and_ownership_marker() {
        let output = r#"{"report":[{"lv":[{"lv_name":"o3k-v-00000000000000000000000000000007","lv_uuid":"lv0001-0002-0003-0004-0005-0006-000007","lv_size":"4096","lv_tags":"o3k_owner_8a1d0b1c3ef2edc9a6c0f2da22d50ee1d3f4fb5b8f2f13b3b7d1e07a4a5b4c9d","lv_attr":"Vwi-a-tz--","vg_name":"o3k-test-vg"}]}]}"#;
        let runner = FakeRunner {
            calls: Mutex::new(Vec::new()),
            output: Mutex::new(Some(LvmCommandOutput {
                status: 0,
                stdout: output.to_owned(),
            })),
        };
        let scope = valid_scope(&config());
        let provider = LvmStorageProvider::with_runner_and_scope(config(), scope, runner)
            .expect("valid config");
        // The fake output is deliberately not used as ownership evidence here;
        // this test only ensures invalid fixture markers fail closed.
        assert!(provider.create_volume(&volume()).await.is_err());
    }

    #[tokio::test]
    async fn scope_vg_without_storage_tag_is_foreign() {
        let configuration = config();
        let provider = scripted_provider(vec![
            pvs_check(),
            ScriptedResponse {
                program: "vgs",
                args: scripted_args(VGS_PROBE_ARGS),
                response: ok_json(format!(
                    r#"{{"report":[{{"vg":[{}]}}]}}"#,
                    vgs_entry("o3k-test-vg", VG_UUID, "foreign_tag,other")
                )),
            },
        ]);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("a VG without the storage scope tag must be foreign");

        assert_eq!(error, StorageProviderError::ForeignResource);
        provider.runner.assert_consumed();
        assert_eq!(
            storage_scope_marker(&configuration),
            storage_scope_marker(&config())
        );
    }

    #[tokio::test]
    async fn create_volume_rejects_foreign_scope_without_lvcreate() {
        let provider = scripted_provider(vec![
            pvs_check(),
            ScriptedResponse {
                program: "vgs",
                args: scripted_args(VGS_PROBE_ARGS),
                response: ok_json(format!(
                    r#"{{"report":[{{"vg":[{}]}}]}}"#,
                    vgs_entry("o3k-test-vg", VG_UUID, "foreign_tag,other")
                )),
            },
        ]);

        let error = provider
            .create_volume(&volume())
            .await
            .expect_err("foreign scope must reject creation");

        assert_eq!(error, StorageProviderError::ForeignResource);
        // lvcreate is not scripted, so ScriptedRunner would fail the call if
        // the provider attempted any mutation after scope rejection.
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn duplicate_configured_volume_groups_are_foreign() {
        let provider = scripted_provider(vec![
            pvs_check(),
            ScriptedResponse {
                program: "vgs",
                args: scripted_args(VGS_PROBE_ARGS),
                response: ok_json(format!(
                    r#"{{"report":[{{"vg":[{},{}]}}]}}"#,
                    vgs_entry("o3k-test-vg", VG_UUID, &vg_tags_default()),
                    vgs_entry("o3k-test-vg", VG_UUID, &vg_tags_default())
                )),
            },
        ]);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("duplicate configured VGs must fail closed");

        assert_eq!(error, StorageProviderError::ForeignResource);
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn thin_pool_without_pool_tag_is_foreign() {
        let provider = scripted_provider(vec![
            pvs_check(),
            vgs_check(),
            ScriptedResponse {
                program: "lvs",
                args: scripted_args(LVS_PROBE_ARGS),
                response: ok_json(lvs_report(&[lv_entry(
                    "o3k-thin",
                    POOL_UUID,
                    "unrelated_tag",
                    "twi-aotz--",
                )])),
            },
        ]);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("a thin pool without the pool scope tag must be foreign");

        assert_eq!(error, StorageProviderError::ForeignResource);
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn duplicate_configured_thin_pools_are_foreign() {
        let pool = lv_entry("o3k-thin", POOL_UUID, &pool_tags_default(), "twi-aotz--");
        let provider = scripted_provider(vec![
            pvs_check(),
            vgs_check(),
            ScriptedResponse {
                program: "lvs",
                args: scripted_args(LVS_PROBE_ARGS),
                response: ok_json(lvs_report(&[pool.clone(), pool])),
            },
        ]);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("duplicate configured thin pools must fail closed");

        assert_eq!(error, StorageProviderError::ForeignResource);
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn thin_pool_with_non_thin_lv_attr_is_foreign() {
        let provider = scripted_provider(vec![
            pvs_check(),
            vgs_check(),
            ScriptedResponse {
                program: "lvs",
                args: scripted_args(LVS_PROBE_ARGS),
                response: ok_json(lvs_report(&[lv_entry(
                    "o3k-thin",
                    POOL_UUID,
                    &pool_tags_default(),
                    "Vwi-aotz--",
                )])),
            },
        ]);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("a non-thin-pool lv_attr must be foreign");

        assert_eq!(error, StorageProviderError::ForeignResource);
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn wrong_pv_vg_thin_pool_identity_and_membership_are_foreign() {
        let foreign_pv_uuid = "zz0001-0002-0003-0004-0005-0006-000007";
        let foreign_vg_uuid = "aa0001-0002-0003-0004-0005-0006-000007";
        let foreign_pool_uuid = "pp0001-0002-0003-0004-0005-0006-000007";
        let extra_pv = pvs_entry(
            "/dev/vdc",
            "cc0001-0002-0003-0004-0005-0006-000007",
            "o3k-test-vg",
        );
        let extra_pool = lv_entry(
            "foreign-thin",
            "ff0001-0002-0003-0004-0005-0006-000007",
            &pool_tags_default(),
            "twi-aotz--",
        );
        let cases: Vec<(&str, Vec<ScriptedResponse>)> = vec![
            (
                "pv-uuid-mismatch",
                vec![ScriptedResponse {
                    program: "pvs",
                    args: scripted_args(PVS_PROBE_ARGS),
                    response: ok_json(pvs_report(&[pvs_entry(
                        "/dev/vdb",
                        foreign_pv_uuid,
                        "o3k-test-vg",
                    )])),
                }],
            ),
            (
                "duplicate-device-pv",
                vec![ScriptedResponse {
                    program: "pvs",
                    args: scripted_args(PVS_PROBE_ARGS),
                    response: ok_json(pvs_report(&[
                        pvs_entry("/dev/vdb", PV_UUID, "o3k-test-vg"),
                        pvs_entry("/dev/vdb", PV_UUID, "o3k-test-vg"),
                    ])),
                }],
            ),
            (
                "extra-vg-member",
                vec![ScriptedResponse {
                    program: "pvs",
                    args: scripted_args(PVS_PROBE_ARGS),
                    response: ok_json(pvs_report(&[
                        pvs_entry("/dev/vdb", PV_UUID, "o3k-test-vg"),
                        extra_pv.clone(),
                    ])),
                }],
            ),
            (
                "vg-uuid-mismatch",
                vec![
                    pvs_check(),
                    ScriptedResponse {
                        program: "vgs",
                        args: scripted_args(VGS_PROBE_ARGS),
                        response: ok_json(format!(
                            r#"{{"report":[{{"vg":[{}]}}]}}"#,
                            vgs_entry("o3k-test-vg", foreign_vg_uuid, &vg_tags_default())
                        )),
                    },
                ],
            ),
            (
                "pool-uuid-mismatch",
                vec![
                    pvs_check(),
                    vgs_check(),
                    ScriptedResponse {
                        program: "lvs",
                        args: scripted_args(LVS_PROBE_ARGS),
                        response: ok_json(lvs_report(&[lv_entry(
                            "o3k-thin",
                            foreign_pool_uuid,
                            &pool_tags_default(),
                            "twi-aotz--",
                        )])),
                    },
                ],
            ),
            (
                "extra-thin-pool",
                vec![
                    pvs_check(),
                    vgs_check(),
                    ScriptedResponse {
                        program: "lvs",
                        args: scripted_args(LVS_PROBE_ARGS),
                        response: ok_json(lvs_report(&[
                            lv_entry("o3k-thin", POOL_UUID, &pool_tags_default(), "twi-aotz--"),
                            extra_pool,
                        ])),
                    },
                ],
            ),
            (
                "missing-expected-thin-pool",
                vec![
                    pvs_check(),
                    vgs_check(),
                    ScriptedResponse {
                        program: "lvs",
                        args: scripted_args(LVS_PROBE_ARGS),
                        response: ok_json(lvs_report(&[lv_entry(
                            "foreign-thin",
                            POOL_UUID,
                            &pool_tags_default(),
                            "twi-aotz--",
                        )])),
                    },
                ],
            ),
            (
                "forged-transaction-tag",
                vec![
                    pvs_check(),
                    ScriptedResponse {
                        program: "vgs",
                        args: scripted_args(VGS_PROBE_ARGS),
                        response: ok_json(format!(
                            r#"{{"report":[{{"vg":[{}]}}]}}"#,
                            vgs_entry(
                                "o3k-test-vg",
                                VG_UUID,
                                &format!(
                                    "{},{},{},{}",
                                    storage_scope_marker(&config()),
                                    transaction_tag(),
                                    format_args!("o3k_tx_{}", "9".repeat(64)),
                                    installation_tag(&config())
                                )
                            )
                        )),
                    },
                ],
            ),
            (
                "forged-installation-tag",
                vec![
                    pvs_check(),
                    vgs_check(),
                    ScriptedResponse {
                        program: "lvs",
                        args: scripted_args(LVS_PROBE_ARGS),
                        response: ok_json(lvs_report(&[lv_entry(
                            "o3k-thin",
                            POOL_UUID,
                            &format!(
                                "{},{},{},{}",
                                pool_scope_marker(&config()),
                                transaction_tag(),
                                format_args!("o3k_inst_{}", "8".repeat(64)),
                                installation_tag(&config())
                            ),
                            "twi-aotz--",
                        )])),
                    },
                ],
            ),
        ];
        for (name, script) in cases {
            let provider = scripted_provider(script);
            let error = provider
                .inspect_volume(&volume())
                .await
                .expect_err("scope mismatch must fail closed");
            assert_eq!(
                error,
                StorageProviderError::ForeignResource,
                "scope mismatch case {name}"
            );
            provider.runner.assert_consumed();
        }
    }

    #[tokio::test]
    async fn owned_lv_with_valid_marker_but_wrong_name_is_foreign() {
        let markers = scripted_provider(Vec::new());
        let marker = must_marker(markers.volume_marker(volume().volume_id, "project-a"));
        let mut script = valid_scope_checks();
        script.push(owned_lv_select(vec![lv_entry(
            "not-an-o3k-volume",
            LV_UUID,
            &marker,
            "Vwi-aotz--",
        )]));
        let provider = scripted_provider(script);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("a marker on a non o3k-v- name must be foreign");

        assert_eq!(error, StorageProviderError::ForeignResource);
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn duplicate_volume_markers_conflict() {
        let markers = scripted_provider(Vec::new());
        let marker = must_marker(markers.volume_marker(volume().volume_id, "project-a"));
        let mut script = valid_scope_checks();
        script.push(owned_lv_select(vec![
            lv_entry("o3k-v-dup-a", LV_UUID, &marker, "Vwi-aotz--"),
            lv_entry("o3k-v-dup-b", POOL_UUID, &marker, "Vwi-aotz--"),
        ]));
        let provider = scripted_provider(script);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("duplicate ownership markers must conflict");

        assert_eq!(error, StorageProviderError::Conflict);
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn conflicting_owner_tags_are_foreign() {
        let markers = scripted_provider(Vec::new());
        let marker = must_marker(markers.volume_marker(volume().volume_id, "project-a"));
        let mut script = valid_scope_checks();
        script.push(owned_lv_select(vec![lv_entry(
            "o3k-v-00000000000000000000000000000007",
            LV_UUID,
            &format!("{marker},o3k_volume_owner_conflict"),
            "Vwi-aotz--",
        )]));
        let provider = scripted_provider(script);
        assert_eq!(
            provider.inspect_volume(&volume()).await,
            Err(StorageProviderError::Conflict)
        );
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn another_project_marker_is_foreign() {
        let markers = scripted_provider(Vec::new());
        let mut script = valid_scope_checks();
        script.push(owned_lv_select(vec![lv_entry(
            "o3k-v-00000000000000000000000000000007",
            LV_UUID,
            &must_marker(markers.volume_marker(volume().volume_id, "project-b")),
            "Vwi-aotz--",
        )]));
        let provider = scripted_provider(script);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("another project's marker must not resolve this volume");

        assert_eq!(error, StorageProviderError::ForeignResource);
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn forged_public_namespace_marker_is_not_owned() {
        let markers = scripted_provider(Vec::new());
        let mut public_digest = Sha256::new();
        public_digest.update(markers.config.provider_namespace.as_bytes());
        public_digest.update([0]);
        public_digest.update(volume().volume_id.as_uuid().as_bytes());
        public_digest.update([0]);
        public_digest.update(volume().project_id.as_bytes());
        let public_marker = format!(
            "o3k_volume_owner_{}",
            public_digest
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        let mut script = valid_scope_checks();
        script.push(owned_lv_select(vec![lv_entry(
            "o3k-v-00000000000000000000000000000007",
            LV_UUID,
            &public_marker,
            "Vwi-aotz--",
        )]));
        let provider = scripted_provider(script);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("public deterministic marker must not prove ownership");
        assert_eq!(error, StorageProviderError::ForeignResource);
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn forged_marker_delete_never_issues_lvremove() {
        let markers = scripted_provider(Vec::new());
        let forged_marker = format!("o3k_volume_owner_{}", "f".repeat(64));
        let mut script = valid_scope_checks();
        script.push(owned_lv_select(vec![lv_entry(
            "o3k-v-00000000000000000000000000000007",
            LV_UUID,
            &forged_marker,
            "Vwi-aotz--",
        )]));
        let provider = scripted_provider(script);
        // Any lvremove call would panic in ScriptedRunner because it is not
        // scripted; the result must be a read-only fail-closed rejection.
        let error = provider
            .delete_volume(&volume())
            .await
            .expect_err("forged marker must not authorize deletion");
        assert_eq!(error, StorageProviderError::ForeignResource);
        assert!(
            markers
                .volume_marker(volume().volume_id, "project-a")
                .map(|marker| marker != forged_marker)
                .unwrap_or(false)
        );
        provider.runner.assert_consumed();
    }

    #[test]
    fn installation_identity_changes_every_ownership_marker() {
        let first_config = config();
        let first_scope = valid_scope(&first_config);
        let first = LvmStorageProvider::with_runner_and_scope(
            first_config,
            first_scope,
            ScriptedRunner {
                calls: Mutex::new(Vec::new()),
                script: Mutex::new(VecDeque::new()),
            },
        )
        .expect("valid config");
        let mut foreign_config = config();
        foreign_config.installation_id = "foreign-installation".to_owned();
        let foreign_scope = valid_scope(&foreign_config);
        let foreign = LvmStorageProvider::with_runner_and_scope(
            foreign_config,
            foreign_scope,
            ScriptedRunner {
                calls: Mutex::new(Vec::new()),
                script: Mutex::new(VecDeque::new()),
            },
        )
        .expect("valid config");
        assert_ne!(
            first.volume_marker(volume().volume_id, "project-a"),
            foreign.volume_marker(volume().volume_id, "project-a")
        );
        assert_ne!(
            must_marker(first.scope_marker("storage")),
            must_marker(foreign.scope_marker("storage"))
        );
        assert_eq!(
            must_marker(first.volume_marker(volume().volume_id, "project-a")),
            "o3k_volume_owner_fff6710da295d68a608f0a8322c1f3794a8aae978751171364ef95415c076188"
        );
        assert_eq!(
            must_marker(first.scope_marker("storage")),
            "o3k_storage_9526ce2fd7c2f45cf9f1b5b30d125893ccf62ae80b0093934fde2503b8a6be06"
        );
    }
}
