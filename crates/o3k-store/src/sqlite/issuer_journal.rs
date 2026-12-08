//! Durable local certificate issuer journal persistence.
//!
//! This is separate from the tenant database: the root-owned issuer process
//! uses it to reserve serials and persist exact certificate results before
//! returning them to the controller.

use sqlx::{Connection, Row};
use std::path::Path;

async fn connect(path: &Path) -> Result<sqlx::SqliteConnection, &'static str> {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .synchronous(sqlx::sqlite::SqliteSynchronous::Full);
    let mut connection = sqlx::SqliteConnection::connect_with(&options)
        .await
        .map_err(|_| "issuer journal unavailable")?;
    sqlx::query("CREATE TABLE IF NOT EXISTS issuer_attempts (attempt_id TEXT PRIMARY KEY, serial TEXT UNIQUE, status TEXT NOT NULL, entry_json TEXT NOT NULL)")
        .execute(&mut connection)
        .await
        .map_err(|_| "issuer journal unavailable")?;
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
    sqlx::query("INSERT INTO issuer_attempts (attempt_id, serial, status, entry_json) VALUES (?, ?, ?, ?) ON CONFLICT(attempt_id) DO UPDATE SET serial=excluded.serial, status=excluded.status, entry_json=excluded.entry_json")
        .bind(attempt_id)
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
