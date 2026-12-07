//! PP.6 maintenance-entry quarantine evidence for `o3k doctor`.

#![allow(clippy::expect_used, clippy::panic)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

struct RootFixture(PathBuf);

impl RootFixture {
    fn new() -> std::io::Result<Self> {
        if rustix::process::geteuid().as_raw() != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "requires root to provision the protected recovery fixture",
            ));
        }
        let path = PathBuf::from(format!(
            "/var/lib/o3k-pp6-doctor-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        Ok(Self(path))
    }

    fn chown(path: &std::path::Path, uid: u32, gid: u32) -> std::io::Result<()> {
        let status = Command::new("chown")
            .arg(format!("{uid}:{gid}"))
            .arg(path)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other("could not set fixture owner"))
        }
    }
}

fn write_doctor_profile(
    config_dir: &std::path::Path,
    data_dir: &std::path::Path,
    backend: &str,
) -> std::io::Result<()> {
    let mut profile = serde_json::json!({
        "format": "o3k-doctor-profile-v1",
        "database_backend": backend,
        "data_dir": data_dir,
        "listen_addr": "127.0.0.1:8080"
    });
    if backend == "postgres" {
        profile["database_url"] =
            serde_json::json!("postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k");
    }
    fs::write(
        config_dir.join("doctor-profile.json"),
        serde_json::to_vec(&profile).map_err(std::io::Error::other)?,
    )?;
    fs::set_permissions(
        config_dir.join("doctor-profile.json"),
        fs::Permissions::from_mode(0o640),
    )?;
    let (_, gid) = o3k_identity()?;
    RootFixture::chown(&config_dir.join("doctor-profile.json"), 0, gid)
}

impl Drop for RootFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn o3k_identity() -> std::io::Result<(u32, u32)> {
    let passwd = fs::read_to_string("/etc/passwd")?;
    for line in passwd.lines() {
        let fields = line.split(':').collect::<Vec<_>>();
        if fields.first() == Some(&"o3k") && fields.len() >= 4 {
            let uid = fields[2]
                .parse()
                .map_err(|_| std::io::Error::other("invalid o3k uid"))?;
            let gid = fields[3]
                .parse()
                .map_err(|_| std::io::Error::other("invalid o3k gid"))?;
            if uid == 0 || gid == 0 {
                return Err(std::io::Error::other("o3k must be an unprivileged account"));
            }
            return Ok((uid, gid));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "o3k service account is unavailable",
    ))
}

#[test]
#[ignore = "requires root and a local ext4 recovery fixture; run explicitly with --ignored"]
fn doctor_quarantines_before_canonical_database_checks() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = RootFixture::new()?;
    let (uid, gid) = o3k_identity()?;
    let data_dir = fixture.0.join("data");
    let config_dir = fixture.0.join("config");
    let prefix_config = fixture.0.join("prefix/etc/o3k");
    let recovery_dir = fixture.0.join("recovery");
    fs::create_dir(&data_dir)?;
    fs::create_dir(&config_dir)?;
    fs::create_dir_all(&prefix_config)?;
    fs::create_dir(&recovery_dir)?;
    fs::write(
        config_dir.join("o3kd.env"),
        b"O3K_DATABASE_BACKEND=postgres\nO3K_DATABASE_URL=postgresql://o3k@127.0.0.1:1/o3k\n",
    )?;
    write_doctor_profile(&config_dir, &data_dir, "postgres")?;
    RootFixture::chown(&data_dir, uid, gid)?;
    RootFixture::chown(&recovery_dir, uid, gid)?;
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&recovery_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(fixture.0.join("prefix"), fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(
        fixture.0.join("prefix/etc"),
        fs::Permissions::from_mode(0o755),
    )?;
    fs::set_permissions(&prefix_config, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o755))?;

    let restore_config = prefix_config.join("restore.json");
    fs::write(
        &restore_config,
        serde_json::to_vec(&serde_json::json!({
            "format": "o3k-restore-preflight-v1",
            "backend": "postgres",
            "target_directory": data_dir,
            "recovery_directory": recovery_dir,
        }))?,
    )?;
    RootFixture::chown(&restore_config, 0, gid)?;
    fs::set_permissions(&restore_config, fs::Permissions::from_mode(0o640))?;

    let journal = recovery_dir.join("restore-journal.json");
    fs::write(&journal, b"quarantine-evidence")?;
    RootFixture::chown(&journal, uid, gid)?;
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600))?;

    let mut command = Command::new("/usr/bin/setpriv");
    command.args([
        "--reuid",
        &uid.to_string(),
        "--regid",
        &gid.to_string(),
        "--clear-groups",
        "--",
        env!("CARGO_BIN_EXE_o3k"),
    ]);
    command
        .args(["doctor", "--json"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("O3K_DATA_DIR", &data_dir)
        .env("O3K_DATABASE_BACKEND", "postgres")
        .env("O3K_DATABASE_URL", "postgres://o3k@127.0.0.1:1/o3k")
        .env("O3K_DOCTOR_DATA_DIR", &data_dir)
        .env("O3K_DOCTOR_CONFIG_DIR", &config_dir)
        .env("O3K_INSTALL_PREFIX", fixture.0.join("prefix"));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    assert_denied(run_bounded(&mut command)?, "recovery quarantine")?;

    // The following lifetime-guard checks exercise SQLite, which uses the
    // local StoreAccessLock. PostgreSQL doctor intentionally does not use this
    // SQLite-only lock, so switch the fixture profile after the recovery
    // quarantine assertion above.
    fs::remove_file(&journal)?;
    fs::write(
        config_dir.join("o3kd.env"),
        b"O3K_DATABASE_BACKEND=sqlite\n",
    )?;
    write_doctor_profile(&config_dir, &data_dir, "sqlite")?;
    command
        .env("O3K_DATABASE_BACKEND", "sqlite")
        .env_remove("O3K_DATABASE_URL");

    // Empty recovery metadata cannot bypass an absent or busy lifetime guard.
    assert_denied(run_bounded(&mut command)?, "store-access lock unavailable")?;
    let lock_path = data_dir.join(".o3k-store.lock");
    assert!(
        !lock_path.exists(),
        "doctor created missing installation state"
    );
    fs::write(&lock_path, b"")?;
    RootFixture::chown(&lock_path, uid, gid)?;
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600))?;
    let directory = rustix::fs::open(
        &data_dir,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    rustix::fs::flock(
        &directory,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )?;
    assert_denied(run_bounded(&mut command)?, "store-access lock unavailable")?;
    rustix::fs::flock(&directory, rustix::fs::FlockOperation::Unlock)?;

    // A running diagnostic owns the guard until process termination.
    let mut child = command.spawn()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let observation = (|| -> std::io::Result<bool> {
        loop {
            match rustix::fs::flock(
                &directory,
                rustix::fs::FlockOperation::NonBlockingLockExclusive,
            ) {
                Err(rustix::io::Errno::WOULDBLOCK) => return Ok(true),
                Err(error) => return Err(error.into()),
                Ok(()) => rustix::fs::flock(&directory, rustix::fs::FlockOperation::Unlock)?,
            }
            if child.try_wait()?.is_some() || Instant::now() >= deadline {
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(10));
        }
    })();
    let _ = child.kill();
    child.wait_with_output()?;
    let observed_lock = observation?;
    assert!(
        observed_lock,
        "doctor did not retain its store-access guard"
    );
    rustix::fs::flock(
        &directory,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )?;
    Ok(())
}

#[test]
#[ignore = "requires root, setpriv(1), the o3k service account, and a source-built o3k binary"]
fn doctor_fails_closed_for_missing_unreadable_and_malformed_profile_projection()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = RootFixture::new()?;
    let (uid, gid) = o3k_identity()?;
    let config_dir = fixture.0.join("config");
    fs::create_dir(&config_dir)?;
    fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o755))?;
    let config = config_dir.join("doctor-profile.json");
    let data_dir = fixture.0.join("data");
    let prefix_dir = fixture.0.join("prefix");
    for case in [
        "unreadable",
        "wrong group",
        "wrong owner",
        "malformed",
        "missing",
        "symlink",
        "unknown field",
        "duplicate key",
        "credential-bearing URL",
    ] {
        write_doctor_profile(&config_dir, &data_dir, "postgres")?;
        match case {
            "unreadable" => fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?,
            "wrong group" => RootFixture::chown(&config, 0, 0)?,
            "wrong owner" => RootFixture::chown(&config, uid, gid)?,
            "malformed" => fs::write(&config, b"{")?,
            "missing" => fs::remove_file(&config)?,
            "symlink" => {
                let target = config_dir.join("valid-profile");
                fs::rename(&config, &target)?;
                std::os::unix::fs::symlink(target, &config)?;
            }
            "duplicate key" | "unknown field" => {
                let original = fs::read_to_string(&config)?;
                let field = if case == "duplicate key" {
                    "database_backend"
                } else {
                    "unknown"
                };
                fs::write(
                    &config,
                    original.replacen('{', &format!(r#"{{"{field}":"postgres","#), 1),
                )?;
            }
            "credential-bearing URL" => {
                let original = fs::read_to_string(&config)?;
                fs::write(
                    &config,
                    original.replace("postgresql://o3k@", "postgresql://o3k:secret@"),
                )?;
            }
            _ => unreachable!(),
        }
        let output = run_doctor_as_o3k(uid, gid, &config_dir, &data_dir, &prefix_dir)?;
        assert_profile_unavailable(case, &output)?;
        if case != "missing" {
            fs::remove_file(&config)?;
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires root, setpriv(1), the o3k service account, and a source-built o3k binary"]
fn doctor_accepts_valid_profile_config_as_o3k_service_account()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = RootFixture::new()?;
    let (uid, gid) = o3k_identity()?;
    let config_dir = fixture.0.join("config");
    fs::create_dir(&config_dir)?;
    fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o755))?;
    let protected_env = config_dir.join("o3kd.env");
    fs::write(
        &protected_env,
        b"O3K_DATABASE_BACKEND=postgres\nO3K_DATABASE_URL=postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k\nO3K_PROVIDER=agent\n",
    )?;
    fs::set_permissions(&protected_env, fs::Permissions::from_mode(0o600))?;
    let data_dir = fixture.0.join("data");
    write_doctor_profile(&config_dir, &data_dir, "sqlite")?;
    fs::create_dir(&data_dir)?;
    RootFixture::chown(&data_dir, uid, gid)?;
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700))?;
    let lock_path = data_dir.join(".o3k-store.lock");
    fs::write(&lock_path, b"")?;
    RootFixture::chown(&lock_path, uid, gid)?;
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600))?;
    let directory = rustix::fs::open(
        &data_dir,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    rustix::fs::flock(
        &directory,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )?;

    for (actor_uid, actor_gid) in [(0, 0), (uid, gid)] {
        let output = run_doctor_as_o3k(
            actor_uid,
            actor_gid,
            &config_dir,
            &data_dir,
            &fixture.0.join("prefix"),
        )?;
        assert_denied(output, "store-access lock unavailable")?;
    }
    Ok(())
}

fn run_doctor_as_o3k(
    uid: u32,
    gid: u32,
    config_dir: &std::path::Path,
    data_dir: &std::path::Path,
    prefix_dir: &std::path::Path,
) -> std::io::Result<Output> {
    let mut command = Command::new("/usr/bin/setpriv");
    command
        .args([
            "--reuid",
            &uid.to_string(),
            "--regid",
            &gid.to_string(),
            "--clear-groups",
            "--",
            env!("CARGO_BIN_EXE_o3k"),
            "doctor",
            "--json",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("O3K_DOCTOR_CONFIG_DIR", config_dir)
        .env("O3K_DOCTOR_DATA_DIR", data_dir)
        .env("O3K_DOCTOR_REQUIRE_INSTALLED_PROFILE", "1")
        .env("O3K_DOCTOR_PREFIX", prefix_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    run_bounded(&mut command)
}

fn assert_profile_unavailable(
    name: &str,
    output: &Output,
) -> Result<(), Box<dyn std::error::Error>> {
    let stdout = String::from_utf8(output.stdout.clone())?;
    assert!(!output.status.success(), "{name}: doctor must fail closed");
    assert!(
        stdout.contains("database profile configuration unavailable"),
        "{name}: expected a safe configuration diagnostic: {stdout}"
    );
    assert!(
        !stdout.to_ascii_lowercase().contains("sqlite"),
        "{name}: doctor must not identify the profile as SQLite: {stdout}"
    );
    assert!(
        !stdout.contains("secret") && !String::from_utf8_lossy(&output.stderr).contains("secret"),
        "{name}: doctor must not expose credential material: {stdout}"
    );
    Ok(())
}

fn run_bounded(command: &mut Command) -> std::io::Result<Output> {
    let mut child = command.spawn()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output(),
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output()?;
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "doctor did not fail closed promptly (status={:?}, stdout={}, stderr={})",
                    output.status.code(),
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                ),
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn assert_denied(output: Output, reason: &str) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["overall_status"], "unhealthy");
    let checks = report["checks"].as_array().expect("checks array");
    assert_eq!(checks.len(), 1, "doctor ran checks despite quarantine");
    assert_eq!(checks[0]["id"], "database.accessible");
    assert_eq!(checks[0]["status"], "FAIL");
    assert!(
        checks[0]["summary"]
            .as_str()
            .expect("summary")
            .contains(reason)
    );
    Ok(())
}
