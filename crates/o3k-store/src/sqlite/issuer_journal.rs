//! Durable local certificate issuer journal persistence.
//!
//! This is separate from the tenant database: the root-owned issuer process
//! uses it to reserve serials and persist exact certificate results before
//! returning them to the controller. An external identity anchor and matching
//! database metadata distinguish first initialization from journal loss.

use sqlx::{Connection, Row};
use std::path::Path;

const JOURNAL_SCHEMA_VERSION: i64 = 1;
const JOURNAL_APPLICATION_ID: i64 = 0x4f33_4b31;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalIdentity {
    pub installation_id: String,
    pub site_id: String,
    pub journal_uuid: String,
}

async fn connect(
    path: &Path,
    identity: &JournalIdentity,
) -> Result<sqlx::SqliteConnection, &'static str> {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .synchronous(sqlx::sqlite::SqliteSynchronous::Full);
    let mut connection = sqlx::SqliteConnection::connect_with(&options)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut connection)
        .await
        .map_err(|_| "issuer journal corrupt")?;
    let application_id: i64 = sqlx::query_scalar("PRAGMA application_id")
        .fetch_one(&mut connection)
        .await
        .map_err(|_| "issuer journal corrupt")?;
    if version != JOURNAL_SCHEMA_VERSION || application_id != JOURNAL_APPLICATION_ID {
        return Err("issuer journal identity unavailable");
    }
    let metadata_exists: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'issuer_journal_metadata'",
    )
    .fetch_optional(&mut connection)
    .await
    .map_err(|_| "issuer journal corrupt")?;
    if metadata_exists.is_none() {
        return Err("issuer journal identity unavailable");
    }
    let row = sqlx::query(
        "SELECT installation_id, site_id, journal_uuid, schema_version FROM issuer_journal_metadata WHERE singleton = 1",
    )
    .fetch_optional(&mut connection)
    .await
    .map_err(|_| "issuer journal corrupt")?
    .ok_or("issuer journal identity unavailable")?;
    let stored = JournalIdentity {
        installation_id: row
            .try_get("installation_id")
            .map_err(|_| "issuer journal corrupt")?,
        site_id: row
            .try_get("site_id")
            .map_err(|_| "issuer journal corrupt")?,
        journal_uuid: row
            .try_get("journal_uuid")
            .map_err(|_| "issuer journal corrupt")?,
    };
    let schema_version: i64 = row
        .try_get("schema_version")
        .map_err(|_| "issuer journal corrupt")?;
    if stored != *identity || schema_version != JOURNAL_SCHEMA_VERSION {
        return Err("issuer journal identity mismatch");
    }
    let attempts_exists: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'issuer_attempts'",
    )
    .fetch_optional(&mut connection)
    .await
    .map_err(|_| "issuer journal corrupt")?;
    if attempts_exists.is_none() {
        return Err("issuer journal identity unavailable");
    }
    Ok(connection)
}

/// Creates the journal database for a newly anchored issuer state directory,
/// or verifies an interrupted initialization. The caller owns the external
/// anchor state machine and may promote `initializing` to `ready` only after
/// this succeeds. An initialized journal is resumable only while it contains
/// no attempts; partial or conflicting state fails closed.
pub async fn initialize(path: &Path, identity: &JournalIdentity) -> Result<(), &'static str> {
    if path.exists() {
        let mut connection = connect(path, identity).await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issuer_attempts")
            .fetch_one(&mut connection)
            .await
            .map_err(|_| "issuer journal corrupt")?;
        return if count == 0 {
            Ok(())
        } else {
            Err("issuer journal initialization unresolved")
        };
    }
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .synchronous(sqlx::sqlite::SqliteSynchronous::Full);
    let mut connection = sqlx::SqliteConnection::connect_with(&options)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    let mut transaction = connection
        .begin()
        .await
        .map_err(|_| "issuer journal unavailable")?;
    sqlx::query("PRAGMA user_version = 1")
        .execute(&mut *transaction)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    sqlx::query(&format!("PRAGMA application_id = {JOURNAL_APPLICATION_ID}"))
        .execute(&mut *transaction)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    sqlx::query("CREATE TABLE issuer_journal_metadata (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), installation_id TEXT NOT NULL, site_id TEXT NOT NULL, journal_uuid TEXT NOT NULL, schema_version INTEGER NOT NULL)")
        .execute(&mut *transaction)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    sqlx::query("INSERT INTO issuer_journal_metadata (singleton, installation_id, site_id, journal_uuid, schema_version) VALUES (1, ?, ?, ?, 1)")
        .bind(&identity.installation_id)
        .bind(&identity.site_id)
        .bind(&identity.journal_uuid)
        .execute(&mut *transaction)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    sqlx::query("CREATE TABLE issuer_attempts (attempt_id TEXT PRIMARY KEY, grant_id TEXT NOT NULL UNIQUE, serial TEXT UNIQUE, status TEXT NOT NULL, entry_json TEXT NOT NULL)")
        .execute(&mut *transaction)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    transaction
        .commit()
        .await
        .map_err(|_| "issuer journal unavailable")
}

pub async fn read(
    path: &Path,
    attempt_id: &str,
    identity: &JournalIdentity,
) -> Result<Option<String>, &'static str> {
    let mut connection = connect(path, identity).await?;
    let row = sqlx::query("SELECT entry_json FROM issuer_attempts WHERE attempt_id = ?")
        .bind(attempt_id)
        .fetch_optional(&mut connection)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    row.map(|row| {
        row.try_get("entry_json")
            .map_err(|_| "issuer journal corrupt")
    })
    .transpose()
}

pub async fn has_serial(
    path: &Path,
    serial: &str,
    identity: &JournalIdentity,
) -> Result<bool, &'static str> {
    let mut connection = connect(path, identity).await?;
    let row = sqlx::query("SELECT 1 FROM issuer_attempts WHERE serial = ?")
        .bind(serial)
        .fetch_optional(&mut connection)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    Ok(row.is_some())
}

pub async fn append(
    path: &Path,
    attempt_id: &str,
    serial: Option<&str>,
    status: &str,
    entry_json: &str,
    identity: &JournalIdentity,
) -> Result<(), &'static str> {
    let mut connection = connect(path, identity).await?;
    let mut transaction = connection
        .begin()
        .await
        .map_err(|_| "issuer journal unavailable")?;
    let grant_id = serde_json::from_str::<serde_json::Value>(entry_json)
        .ok()
        .and_then(|v| {
            v.get("grant_id")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .ok_or("issuer journal corrupt")?;
    let result = sqlx::query("INSERT INTO issuer_attempts (attempt_id, grant_id, serial, status, entry_json) VALUES (?, ?, ?, ?, ?) ON CONFLICT(attempt_id) DO UPDATE SET serial=excluded.serial, status=excluded.status, entry_json=excluded.entry_json WHERE issuer_attempts.grant_id=excluded.grant_id AND issuer_attempts.serial IS excluded.serial")
        .bind(attempt_id)
        .bind(grant_id)
        .bind(serial)
        .bind(status)
        .bind(entry_json)
        .execute(&mut *transaction)
        .await
        .map_err(|_| "issuer journal conflict or unavailable")?;
    if result.rows_affected() != 1 {
        return Err("issuer journal binding conflict");
    }
    transaction
        .commit()
        .await
        .map_err(|_| "issuer journal unavailable")
}
