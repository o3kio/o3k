//! Durable local certificate issuer journal persistence.
//!
//! This is separate from the tenant database: the root-owned issuer process
//! uses it to reserve serials and persist exact certificate results before
//! returning them to the controller.

use sqlx::{Connection, Row};
use std::path::Path;

fn anchor_uuid(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path.with_extension("identity")).ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix("journal_uuid=").map(str::to_owned))
}

async fn connect(path: &Path) -> Result<sqlx::SqliteConnection, &'static str> {
    const JOURNAL_APPLICATION_ID: i64 = 0x4f334b31;
    let existed = path.exists();
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .synchronous(sqlx::sqlite::SqliteSynchronous::Full);
    let mut connection = sqlx::SqliteConnection::connect_with(&options)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut connection)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    let application_id: i64 = sqlx::query_scalar("PRAGMA application_id")
        .fetch_one(&mut connection)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    let anchor = anchor_uuid(path);
    if path.exists() && path.with_extension("identity").exists() && anchor.is_none() {
        return Err("issuer journal identity unavailable");
    }
    if existed {
        if version != 1 || application_id != JOURNAL_APPLICATION_ID {
            return Err("issuer journal identity unavailable");
        }
    } else {
        sqlx::query("PRAGMA user_version = 1")
            .execute(&mut connection)
            .await
            .map_err(|_| "issuer journal unavailable")?;
        sqlx::query(&format!("PRAGMA application_id = {JOURNAL_APPLICATION_ID}"))
            .execute(&mut connection)
            .await
            .map_err(|_| "issuer journal unavailable")?;
    }
    sqlx::query("CREATE TABLE IF NOT EXISTS issuer_attempts (attempt_id TEXT PRIMARY KEY, grant_id TEXT NOT NULL, serial TEXT UNIQUE, status TEXT NOT NULL, entry_json TEXT NOT NULL)")
        .execute(&mut connection)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    // Migrate journals created before immutable grant binding was introduced.
    let _ = sqlx::query("ALTER TABLE issuer_attempts ADD COLUMN grant_id TEXT")
        .execute(&mut connection)
        .await;
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS issuer_attempts_grant_id ON issuer_attempts(grant_id)",
    )
    .execute(&mut connection)
    .await
    .map_err(|_| "issuer journal unavailable")?;
    if let Some(uuid) = anchor {
        if existed {
            let present: Option<String> = sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type='table' AND name='issuer_journal_metadata'")
                .fetch_optional(&mut connection).await.map_err(|_| "issuer journal unavailable")?;
            if present.is_none() {
                return Err("issuer journal identity unavailable");
            }
        }
        sqlx::query("CREATE TABLE IF NOT EXISTS issuer_journal_metadata (journal_uuid TEXT PRIMARY KEY NOT NULL, schema_version INTEGER NOT NULL)")
            .execute(&mut connection).await.map_err(|_| "issuer journal unavailable")?;
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT journal_uuid, schema_version FROM issuer_journal_metadata LIMIT 1",
        )
        .fetch_optional(&mut connection)
        .await
        .map_err(|_| "issuer journal unavailable")?;
        match row {
            Some((existing, 1)) if existing == uuid => {}
            Some(_) => return Err("issuer journal identity mismatch"),
            None => sqlx::query(
                "INSERT INTO issuer_journal_metadata (journal_uuid, schema_version) VALUES (?, 1)",
            )
            .bind(uuid)
            .execute(&mut connection)
            .await
            .map_err(|_| "issuer journal unavailable")?,
        }
    }
    Ok(connection)
}

pub async fn read(path: &Path, attempt_id: &str) -> Result<Option<String>, &'static str> {
    let mut connection = connect(path).await?;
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

pub async fn has_serial(path: &Path, serial: &str) -> Result<bool, &'static str> {
    let mut connection = connect(path).await?;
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
) -> Result<(), &'static str> {
    let mut connection = connect(path).await?;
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
    sqlx::query("INSERT INTO issuer_attempts (attempt_id, grant_id, serial, status, entry_json) VALUES (?, ?, ?, ?, ?) ON CONFLICT(attempt_id) DO UPDATE SET serial=excluded.serial, status=excluded.status, entry_json=excluded.entry_json")
        .bind(attempt_id)
        .bind(grant_id)
        .bind(serial)
        .bind(status)
        .bind(entry_json)
        .execute(&mut *transaction)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    transaction
        .commit()
        .await
        .map_err(|_| "issuer journal unavailable")
}
