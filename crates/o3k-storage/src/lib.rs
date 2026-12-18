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
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::process::Command;
use std::{
    fmt,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LvmConfig {
    pub volume_group: String,
    pub thin_pool: String,
    pub provider_namespace: String,
    /// Installation-local secret used to authenticate backend ownership tags.
    /// Public namespace/project/resource values alone are never sufficient.
    pub ownership_secret: String,
    pub installation_id: String,
}

impl LvmConfig {
    pub fn validate(&self) -> Result<(), StorageProviderError> {
        for value in [
            &self.volume_group,
            &self.thin_pool,
            &self.provider_namespace,
            &self.ownership_secret,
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
    pub fn with_runner(config: LvmConfig, runner: R) -> Result<Self, StorageProviderError> {
        config.validate()?;
        Ok(Self {
            config,
            runner: Arc::new(runner),
        })
    }

    #[must_use]
    pub fn config(&self) -> &LvmConfig {
        &self.config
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
        let output = self
            .checked_command(
                "vgs",
                &self.run_args(&[
                    "--reportformat",
                    "json",
                    "--units",
                    "b",
                    "--nosuffix",
                    "--options",
                    "vg_name,vg_size,vg_free,vg_tags",
                ]),
            )
            .await?;
        let storage_scope = self.scope_marker("storage")?;
        let matching_volume_groups = parse_vgs(&output.stdout)?
            .into_iter()
            .filter(|entry| entry.vg_name == self.config.volume_group)
            .collect::<Vec<_>>();
        if matching_volume_groups.len() != 1 {
            return Err(StorageProviderError::ForeignResource);
        }
        let volume_group = matching_volume_groups
            .into_iter()
            .next()
            .ok_or(StorageProviderError::ForeignResource)?;
        if !volume_group.tags.iter().any(|tag| tag == &storage_scope) {
            return Err(StorageProviderError::ForeignResource);
        }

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
                    "lv_name,lv_size,lv_tags,lv_attr,vg_name",
                ]),
            )
            .await?;
        let pool_scope = self.scope_marker("pool")?;
        let matching_thin_pools = parse_lvs(&output.stdout)?
            .into_iter()
            .filter(|entry| {
                entry.lv_name == self.config.thin_pool && entry.vg_name == self.config.volume_group
            })
            .collect::<Vec<_>>();
        if matching_thin_pools.len() != 1 {
            return Err(StorageProviderError::ForeignResource);
        }
        let thin_pool = matching_thin_pools
            .into_iter()
            .next()
            .ok_or(StorageProviderError::ForeignResource)?;
        if !thin_pool.lv_attr.starts_with('t')
            || !thin_pool.tags.iter().any(|tag| tag == &pool_scope)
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
                    "lv_name,lv_size,lv_tags,lv_attr,vg_name",
                    "--select",
                    "lv_name!~^o3k-s-",
                ]),
            )
            .await?;
        let marker = self.volume_marker(volume_id, project_id)?;
        let entries = parse_lvs(&output.stdout)?;
        let expected_name = self.lv_name(volume_id);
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
                    "lv_name,lv_size,lv_tags,lv_attr,vg_name",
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
        let owned = parse_lvs(&output.stdout)?.into_iter().any(|entry| {
            entry.lv_name == name
                && entry.vg_name == self.config.volume_group
                && entry.tags.iter().any(|tag| tag == &marker)
        });
        if !owned {
            return Err(StorageProviderError::NotFound);
        }
        self.checked_command(
            "lvremove",
            &self.run_args(&["--yes", &format!("{}/{}", self.config.volume_group, name)]),
        )
        .await?;
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct LvmReport<T> {
    report: Vec<T>,
}

#[derive(Debug, Deserialize)]
struct LvmRows<T> {
    lv: Option<Vec<T>>,
    vg: Option<Vec<T>>,
}

#[derive(Debug, Clone)]
struct LvmLv {
    lv_name: String,
    lv_size: u64,
    tags: Vec<String>,
    vg_name: String,
    lv_attr: String,
}

#[derive(Debug, Clone)]
struct LvmVg {
    vg_name: String,
    size_bytes: u64,
    free_bytes: u64,
    tags: Vec<String>,
}

fn parse_lvs(payload: &str) -> Result<Vec<LvmLv>, StorageProviderError> {
    let report: LvmReport<LvmRows<LvmLvJson>> =
        serde_json::from_str(payload).map_err(|_| StorageProviderError::CommandFailed)?;
    report
        .report
        .into_iter()
        .flat_map(|row| row.lv.unwrap_or_default())
        .map(|row| {
            Ok(LvmLv {
                lv_name: row.lv_name,
                lv_size: parse_bytes(&row.lv_size)?,
                tags: row
                    .lv_tags
                    .split(',')
                    .filter(|tag| !tag.is_empty())
                    .map(ToOwned::to_owned)
                    .collect(),
                vg_name: row.vg_name,
                lv_attr: row.lv_attr,
            })
        })
        .collect::<Result<Vec<_>, StorageProviderError>>()
}

fn parse_vgs(payload: &str) -> Result<Vec<LvmVg>, StorageProviderError> {
    let report: LvmReport<LvmRows<LvmVgJson>> =
        serde_json::from_str(payload).map_err(|_| StorageProviderError::CommandFailed)?;
    report
        .report
        .into_iter()
        .flat_map(|row| row.vg.unwrap_or_default())
        .map(|row| {
            Ok(LvmVg {
                vg_name: row.vg_name,
                size_bytes: parse_bytes(&row.vg_size)?,
                free_bytes: parse_bytes(&row.vg_free)?,
                tags: row
                    .vg_tags
                    .split(',')
                    .filter(|tag| !tag.is_empty())
                    .map(ToOwned::to_owned)
                    .collect(),
            })
        })
        .collect()
}

fn parse_bytes(value: &str) -> Result<u64, StorageProviderError> {
    let number = value
        .parse::<f64>()
        .map_err(|_| StorageProviderError::CommandFailed)?;
    if !number.is_finite() || number < 0.0 || number > u64::MAX as f64 {
        return Err(StorageProviderError::CommandFailed);
    }
    Ok(number as u64)
}

#[derive(Debug, Deserialize)]
struct LvmLvJson {
    lv_name: String,
    lv_size: String,
    #[serde(default)]
    lv_tags: String,
    #[serde(default)]
    lv_attr: String,
    vg_name: String,
}

#[derive(Debug, Deserialize)]
struct LvmVgJson {
    vg_name: String,
    vg_size: String,
    vg_free: String,
    #[serde(default)]
    vg_tags: String,
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use uuid::Uuid;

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

    const VGS_ARGS: &[&str] = &[
        "--reportformat",
        "json",
        "--units",
        "b",
        "--nosuffix",
        "--options",
        "vg_name,vg_size,vg_free,vg_tags",
    ];
    const LVS_ARGS: &[&str] = &[
        "--reportformat",
        "json",
        "--units",
        "b",
        "--nosuffix",
        "--options",
        "lv_name,lv_size,lv_tags,lv_attr,vg_name",
    ];
    const LVS_SELECT_ARGS: &[&str] = &[
        "--reportformat",
        "json",
        "--units",
        "b",
        "--nosuffix",
        "--options",
        "lv_name,lv_size,lv_tags,lv_attr,vg_name",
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

    fn vgs_report(tags: &str) -> String {
        format!(
            r#"{{"report":[{{"vg":[{{"vg_name":"o3k-test-vg","vg_size":"10000","vg_free":"4000","vg_tags":"{tags}"}}]}}]}}"#
        )
    }

    fn lv_entry(name: &str, tags: &str, attr: &str) -> String {
        format!(
            r#"{{"lv_name":"{name}","lv_size":"4096","lv_tags":"{tags}","lv_attr":"{attr}","vg_name":"o3k-test-vg"}}"#
        )
    }

    fn lvs_report(entries: &[String]) -> String {
        format!(r#"{{"report":[{{"lv":[{}]}}]}}"#, entries.join(","))
    }

    fn scripted_provider(script: Vec<ScriptedResponse>) -> LvmStorageProvider<ScriptedRunner> {
        LvmStorageProvider::with_runner(
            config(),
            ScriptedRunner {
                calls: Mutex::new(Vec::new()),
                script: Mutex::new(script.into_iter().collect()),
            },
        )
        .expect("valid config")
    }

    fn must_marker(result: Result<String, StorageProviderError>) -> String {
        match result {
            Ok(value) => value,
            Err(_) => unreachable!("test configuration must produce a marker"),
        }
    }

    /// A `verify_scope` that passes: VG carries the storage scope tag and the
    /// thin pool carries the pool tag with a thin-pool `lv_attr`.
    fn valid_scope_entries(provider: &LvmStorageProvider<ScriptedRunner>) -> Vec<String> {
        vec![lv_entry(
            "o3k-thin",
            &must_marker(provider.scope_marker("pool")),
            "twi-aotz--",
        )]
    }

    fn vgs_with_storage_tag(provider: &LvmStorageProvider<ScriptedRunner>) -> ScriptedResponse {
        ScriptedResponse {
            program: "vgs",
            args: scripted_args(VGS_ARGS),
            response: ok_json(vgs_report(&must_marker(provider.scope_marker("storage")))),
        }
    }

    fn thin_pool_check(entries: Vec<String>) -> ScriptedResponse {
        ScriptedResponse {
            program: "lvs",
            args: scripted_args(LVS_ARGS),
            response: ok_json(lvs_report(&entries)),
        }
    }

    fn owned_lv_select(entries: Vec<String>) -> ScriptedResponse {
        ScriptedResponse {
            program: "lvs",
            args: scripted_args(LVS_SELECT_ARGS),
            response: ok_json(lvs_report(&entries)),
        }
    }

    fn config() -> LvmConfig {
        LvmConfig {
            volume_group: "o3k-test-vg".to_owned(),
            thin_pool: "o3k-thin".to_owned(),
            provider_namespace: "testlab".to_owned(),
            ownership_secret: "test-secret".to_owned(),
            installation_id: "test-installation".to_owned(),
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
    }

    #[test]
    fn provider_markers_bind_the_right_identity() {
        let provider =
            LvmStorageProvider::with_runner(config(), FakeRunner::default()).expect("valid config");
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
        let lvs = r#"{"report":[{"lv":[{"lv_name":"o3k-v-1","lv_size":"4096","lv_tags":"o3k_owner_ab,o3k_other","vg_name":"o3k-test-vg"}]}]}"#;
        assert_eq!(parse_lvs(lvs).expect("lvs")[0].tags.len(), 2);
        let vgs =
            r#"{"report":[{"vg":[{"vg_name":"o3k-test-vg","vg_size":"10000","vg_free":"4000"}]}]}"#;
        assert_eq!(parse_vgs(vgs).expect("vgs")[0].free_bytes, 4000);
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
        let output = r#"{"report":[{"lv":[{"lv_name":"o3k-v-00000000000000000000000000000007","lv_size":"4096","lv_tags":"o3k_owner_8a1d0b1c3ef2edc9a6c0f2da22d50ee1d3f4fb5b8f2f13b3b7d1e07a4a5b4c9d","vg_name":"o3k-test-vg"}]}]}"#;
        let runner = FakeRunner {
            calls: Mutex::new(Vec::new()),
            output: Mutex::new(Some(LvmCommandOutput {
                status: 0,
                stdout: output.to_owned(),
            })),
        };
        let provider = LvmStorageProvider::with_runner(config(), runner).expect("valid config");
        // The fake output is deliberately not used as ownership evidence here;
        // this test only ensures invalid fixture markers fail closed.
        assert!(provider.create_volume(&volume()).await.is_err());
    }

    #[tokio::test]
    async fn scope_vg_without_storage_tag_is_foreign() {
        let provider = scripted_provider(vec![ScriptedResponse {
            program: "vgs",
            args: scripted_args(VGS_ARGS),
            response: ok_json(vgs_report("foreign_tag,other")),
        }]);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("a VG without the storage scope tag must be foreign");

        assert_eq!(error, StorageProviderError::ForeignResource);
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn duplicate_configured_volume_groups_are_foreign() {
        let markers = scripted_provider(Vec::new());
        let storage_scope = must_marker(markers.scope_marker("storage"));
        let duplicate_vgs = format!(
            r#"{{"report":[{{"vg":[{{"vg_name":"o3k-test-vg","vg_size":"10000","vg_free":"4000","vg_tags":"{storage_scope}"}},{{"vg_name":"o3k-test-vg","vg_size":"10000","vg_free":"4000","vg_tags":"{storage_scope}"}}]}}]}}"#
        );
        let provider = scripted_provider(vec![ScriptedResponse {
            program: "vgs",
            args: scripted_args(VGS_ARGS),
            response: ok_json(duplicate_vgs),
        }]);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("duplicate configured VGs must fail closed");

        assert_eq!(error, StorageProviderError::ForeignResource);
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn thin_pool_without_pool_tag_is_foreign() {
        // Markers are pure functions of the provider config; a throwaway
        // provider computes them without touching the scripted runner.
        let markers = scripted_provider(Vec::new());
        let provider = scripted_provider(vec![
            vgs_with_storage_tag(&markers),
            thin_pool_check(vec![lv_entry("o3k-thin", "unrelated_tag", "twi-aotz--")]),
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
        let markers = scripted_provider(Vec::new());
        let pool = lv_entry(
            "o3k-thin",
            &must_marker(markers.scope_marker("pool")),
            "twi-aotz--",
        );
        let provider = scripted_provider(vec![
            vgs_with_storage_tag(&markers),
            thin_pool_check(vec![pool.clone(), pool]),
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
        let markers = scripted_provider(Vec::new());
        let provider = scripted_provider(vec![
            vgs_with_storage_tag(&markers),
            thin_pool_check(vec![lv_entry(
                "o3k-thin",
                &must_marker(markers.scope_marker("pool")),
                "Vwi-aotz--",
            )]),
        ]);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("a non-thin-pool lv_attr must be foreign");

        assert_eq!(error, StorageProviderError::ForeignResource);
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn owned_lv_with_valid_marker_but_wrong_name_is_foreign() {
        let markers = scripted_provider(Vec::new());
        let provider = scripted_provider(vec![
            vgs_with_storage_tag(&markers),
            thin_pool_check(valid_scope_entries(&markers)),
            owned_lv_select(vec![lv_entry(
                "not-an-o3k-volume",
                &must_marker(markers.volume_marker(volume().volume_id, "project-a")),
                "Vwi-aotz--",
            )]),
        ]);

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
        let provider = scripted_provider(vec![
            vgs_with_storage_tag(&markers),
            thin_pool_check(valid_scope_entries(&markers)),
            owned_lv_select(vec![
                lv_entry("o3k-v-dup-a", &marker, "Vwi-aotz--"),
                lv_entry("o3k-v-dup-b", &marker, "Vwi-aotz--"),
            ]),
        ]);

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
        let provider = scripted_provider(vec![
            vgs_with_storage_tag(&markers),
            thin_pool_check(valid_scope_entries(&markers)),
            owned_lv_select(vec![lv_entry(
                "o3k-v-00000000000000000000000000000007",
                &format!("{marker},o3k_volume_owner_conflict"),
                "Vwi-aotz--",
            )]),
        ]);
        assert_eq!(
            provider.inspect_volume(&volume()).await,
            Err(StorageProviderError::Conflict)
        );
        provider.runner.assert_consumed();
    }

    #[tokio::test]
    async fn another_project_marker_is_not_found() {
        let markers = scripted_provider(Vec::new());
        let provider = scripted_provider(vec![
            vgs_with_storage_tag(&markers),
            thin_pool_check(valid_scope_entries(&markers)),
            owned_lv_select(vec![lv_entry(
                "o3k-v-00000000000000000000000000000007",
                &must_marker(markers.volume_marker(volume().volume_id, "project-b")),
                "Vwi-aotz--",
            )]),
        ]);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("another project's marker must not resolve this volume");

        assert_eq!(error, StorageProviderError::NotFound);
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
        let provider = scripted_provider(vec![
            vgs_with_storage_tag(&markers),
            thin_pool_check(valid_scope_entries(&markers)),
            owned_lv_select(vec![lv_entry(
                "o3k-v-00000000000000000000000000000007",
                &public_marker,
                "Vwi-aotz--",
            )]),
        ]);

        let error = provider
            .inspect_volume(&volume())
            .await
            .expect_err("public deterministic marker must not prove ownership");
        assert_eq!(error, StorageProviderError::NotFound);
        provider.runner.assert_consumed();
    }

    #[test]
    fn installation_identity_changes_every_ownership_marker() {
        let first = LvmStorageProvider::with_runner(
            config(),
            ScriptedRunner {
                calls: Mutex::new(Vec::new()),
                script: Mutex::new(VecDeque::new()),
            },
        )
        .expect("valid config");
        let mut foreign_config = config();
        foreign_config.installation_id = "foreign-installation".to_owned();
        let foreign = LvmStorageProvider::with_runner(
            foreign_config,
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
            "o3k_volume_owner_1098fbb51a6f62025f9022b49ea3cd36c39468a7b45273ebc7c88953850509c2"
        );
        assert_eq!(
            must_marker(first.scope_marker("storage")),
            "o3k_storage_6662ae62cc4ee7869250669f8912d13ef1a867b6e2f80d18e04329f446731d90"
        );
    }
}
