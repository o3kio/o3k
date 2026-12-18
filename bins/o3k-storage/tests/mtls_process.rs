#![allow(clippy::expect_used, clippy::unwrap_used)]

use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use o3k_controller_protocol::storage::{
    StorageCommand, storage_executor_client::StorageExecutorClient,
};
use o3k_domain::{
    StorageAction, StorageCommandEnvelope, StorageCommandPayload, StorageObservation,
    StorageOperationState, StorageVolumeCommandPayload, VolumeId,
};
use o3k_storage::{StorageJournal, storage_payload_fingerprint};
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::TcpListener,
    os::unix::fs::{MetadataExt, PermissionsExt},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use uuid::Uuid;

fn run(root: &Path, args: &[&str]) {
    let status = Command::new("openssl")
        .args(args)
        .current_dir(root)
        .status()
        .expect("openssl");
    assert!(status.success(), "openssl command failed: {args:?}");
}

fn certs() -> (TempDir, String) {
    let root = tempfile::tempdir().unwrap();
    run(root.path(), &["genrsa", "-out", "ca-key.pem", "2048"]);
    run(
        root.path(),
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            "ca-key.pem",
            "-out",
            "ca.pem",
            "-days",
            "1",
            "-subj",
            "/CN=o3k-test-ca",
        ],
    );
    run(root.path(), &["genrsa", "-out", "server-key.pem", "2048"]);
    run(
        root.path(),
        &[
            "req",
            "-new",
            "-key",
            "server-key.pem",
            "-out",
            "server.csr",
            "-subj",
            "/CN=localhost",
        ],
    );
    fs::write(
        root.path().join("server.ext"),
        "subjectAltName=DNS:localhost\n",
    )
    .unwrap();
    run(
        root.path(),
        &[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca-key.pem",
            "-CAcreateserial",
            "-out",
            "server.pem",
            "-days",
            "1",
            "-extfile",
            "server.ext",
        ],
    );
    run(root.path(), &["genrsa", "-out", "client-key.pem", "2048"]);
    run(
        root.path(),
        &[
            "req",
            "-new",
            "-key",
            "client-key.pem",
            "-out",
            "client.csr",
            "-subj",
            "/CN=controller",
        ],
    );
    fs::write(
        root.path().join("client.ext"),
        "subjectAltName=URI:spiffe://o3k/controller\n",
    )
    .unwrap();
    run(
        root.path(),
        &[
            "x509",
            "-req",
            "-in",
            "client.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca-key.pem",
            "-CAcreateserial",
            "-out",
            "client.pem",
            "-days",
            "1",
            "-extfile",
            "client.ext",
        ],
    );
    run(root.path(), &["genrsa", "-out", "foreign-key.pem", "2048"]);
    run(
        root.path(),
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            "foreign-key.pem",
            "-out",
            "foreign-ca.pem",
            "-days",
            "1",
            "-subj",
            "/CN=foreign-ca",
        ],
    );
    run(
        root.path(),
        &[
            "req",
            "-new",
            "-key",
            "foreign-key.pem",
            "-out",
            "foreign.csr",
            "-subj",
            "/CN=controller",
        ],
    );
    run(
        root.path(),
        &[
            "x509",
            "-req",
            "-in",
            "foreign.csr",
            "-CA",
            "foreign-ca.pem",
            "-CAkey",
            "foreign-key.pem",
            "-CAcreateserial",
            "-out",
            "foreign.pem",
            "-days",
            "1",
            "-extfile",
            "client.ext",
        ],
    );
    (root, "spiffe://o3k/controller".into())
}

const TEST_INSTALLATION_ID: &str = "00000000-0000-4000-8000-000000000001";
const TEST_SITE_ID: &str = "00000000-0000-4000-8000-000000000002";
const TEST_RELEASE_DIGEST: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TEST_OWNERSHIP_SECRET: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TEST_PV_UUID: &str = "pv0001-0002-0003-0004-0005-0006-000007";
const TEST_VG_UUID: &str = "vg0001-0002-0003-0004-0005-0006-000007";
const TEST_POOL_UUID: &str = "po0001-0002-0003-0004-0005-0006-000007";
const TEST_TRANSACTION_ID: &str =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct SecureDir(PathBuf);

impl Drop for SecureDir {
    fn drop(&mut self) {
        let _ = Command::new("sudo")
            .args(["-n", "rm", "-rf", "--"])
            .arg(&self.0)
            .status();
    }
}

fn root_command(program: &str, args: &[&str]) {
    let status = if fs::metadata("/proc/self").unwrap().uid() == 0 {
        Command::new(program).args(args).status()
    } else {
        Command::new("sudo")
            .args(["-n", program])
            .args(args)
            .status()
    }
    .expect("privileged helper command");
    assert!(status.success(), "{program} {args:?} failed");
}

fn secure_dir() -> SecureDir {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = PathBuf::from(format!(
        "/run/o3k-storage-test-{}-{suffix}",
        std::process::id()
    ));
    if fs::metadata("/proc/self").unwrap().uid() == 0 {
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        root_command("chown", &["root:root", path.to_str().unwrap()]);
    } else {
        root_command(
            "install",
            &[
                "-d",
                "-m",
                "0700",
                "-o",
                "root",
                "-g",
                "root",
                path.to_str().unwrap(),
            ],
        );
    }
    SecureDir(path)
}

fn install_root_file(source: &Path, destination: &Path, mode: &str, group: &str) {
    if fs::metadata("/proc/self").unwrap().uid() == 0 {
        fs::copy(source, destination).unwrap();
        let metadata = fs::metadata(destination).unwrap();
        let mut permissions = metadata.permissions();
        permissions.set_mode(u32::from_str_radix(mode, 8).unwrap());
        fs::set_permissions(destination, permissions).unwrap();
        root_command(
            "chown",
            &[&format!("root:{group}"), destination.to_str().unwrap()],
        );
    } else {
        root_command(
            "install",
            &[
                "-m",
                mode,
                "-o",
                "root",
                "-g",
                group,
                source.to_str().unwrap(),
                destination.to_str().unwrap(),
            ],
        );
    }
}

fn scope_marker(kind: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(TEST_OWNERSHIP_SECRET.as_bytes()).expect("test key");
    mac.update(TEST_INSTALLATION_ID.as_bytes());
    mac.update(&[0]);
    mac.update(b"o3k");
    mac.update(&[0]);
    mac.update(kind.as_bytes());
    mac.update(&[0]);
    let hex = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("o3k_{kind}_{hex}")
}

fn ensure_o3k_group() {
    // The installed provider projection posture is root:o3k 0640. CI runners
    // do not pre-provision the installed service group, so create it
    // idempotently before staging the fixture.
    let status = if fs::metadata("/proc/self").unwrap().uid() == 0 {
        Command::new("sh")
            .args([
                "-c",
                "getent group o3k >/dev/null 2>&1 || groupadd --system o3k",
            ])
            .status()
    } else {
        Command::new("sudo")
            .args([
                "-n",
                "sh",
                "-c",
                "getent group o3k >/dev/null 2>&1 || groupadd --system o3k",
            ])
            .status()
    }
    .expect("ensure o3k group");
    assert!(status.success(), "ensure o3k group failed");
}

fn storage_identity(certs_root: &Path) -> (SecureDir, PathBuf, PathBuf) {
    ensure_o3k_group();
    let secure = secure_dir();
    let staging = certs_root.join("staging");
    fs::create_dir_all(&staging).unwrap();

    let key = secure.0.join("ownership.key");
    let staged_key = staging.join("ownership.key");
    fs::write(&staged_key, TEST_OWNERSHIP_SECRET).unwrap();
    install_root_file(&staged_key, &key, "0600", "root");

    let payload = serde_json::json!({
        "format": "o3k-installation-identity-v1",
        "profile": "early-access-v1",
        "authority": "installation-local",
        "backend": "postgresql",
        "installation_id": TEST_INSTALLATION_ID,
        "site_id": TEST_SITE_ID,
        "release_version": "v0.4.1",
        "release_artifact_sha256": TEST_RELEASE_DIGEST,
        "data_root": "/var/lib/o3k",
        "config_root": "/etc/o3k",
        "data_root_device": 1,
        "data_root_inode": 2,
        "config_root_device": 1,
        "config_root_inode": 3,
    });
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let canonical = serde_jcs::to_vec(&payload).unwrap();
    let signature = signing_key.sign(&canonical);
    let envelope = serde_json::json!({
        "payload": payload,
        "verification_key": hex::encode(signing_key.verifying_key().to_bytes()),
        "signature": hex::encode(signature.to_bytes()),
    });
    let installation = secure.0.join("installation-identity.json");
    let staged_installation = staging.join("installation-identity.json");
    fs::write(&staged_installation, serde_json::to_vec(&envelope).unwrap()).unwrap();
    install_root_file(&staged_installation, &installation, "0644", "root");
    let trust_anchor = secure.0.join("installation-local.key");
    let staged_trust_anchor = staging.join("installation-local.key");
    fs::write(&staged_trust_anchor, signing_key.verifying_key().to_bytes()).unwrap();
    install_root_file(&staged_trust_anchor, &trust_anchor, "0644", "root");

    let installation_tag = format!(
        "o3k_inst_{}",
        Sha256::digest(TEST_INSTALLATION_ID.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let scope = serde_json::json!({
        "schema": "o3k-storage-scope-v1",
        "transaction_id": TEST_TRANSACTION_ID,
        "installation_id": TEST_INSTALLATION_ID,
        "site_id": TEST_SITE_ID,
        "release_artifact_sha256": TEST_RELEASE_DIGEST,
        "device": {
            "path": "/dev/vdb",
            "dev_t": "8:16",
            "sysfs_path": "/sys/devices/pci0000:00/0000:00:02.0/virtio0/block/vdb",
            "identity_kind": "ID_SERIAL",
            "identity_value": "TESTDISK0001",
        },
        "pv": {"name": "/dev/vdb", "uuid": TEST_PV_UUID, "vg_uuid": TEST_VG_UUID},
        "volume_group": {
            "name": "test-vg",
            "uuid": TEST_VG_UUID,
            "type": "vg",
            "pv_count": 1,
        },
        "thin_pool": {
            "name": "test-pool",
            "uuid": TEST_POOL_UUID,
            "vg_uuid": TEST_VG_UUID,
            "type": "thin-pool",
        },
        "markers": {
            "storage_scope": scope_marker("storage"),
            "pool_scope": scope_marker("pool"),
            "transaction_tag": format!("o3k_tx_{TEST_TRANSACTION_ID}"),
            "installation_tag": installation_tag,
        },
        "membership": {"sole_pv": true, "sole_thin_pool": true},
    });
    let scope_file = secure.0.join("o3k-storage-scope-v1.json");
    let staged_scope = staging.join("o3k-storage-scope-v1.json");
    fs::write(&staged_scope, serde_json::to_vec(&scope).unwrap()).unwrap();
    install_root_file(&staged_scope, &scope_file, "0640", "o3k");
    (secure, key, installation)
}

fn storage_executor_command(
    binary: &str,
    root: &Path,
    port: u16,
    journal: &Path,
    ownership_key: &Path,
    installation_id: &Path,
) -> Command {
    let mut command = Command::new("sudo");
    command
        .process_group(0)
        .arg("-n")
        .arg("env")
        .arg(format!("O3K_STORAGE_LISTEN=127.0.0.1:{port}"))
        .arg(format!("O3K_STORAGE_JOURNAL={}", journal.display()))
        .arg("O3K_STORAGE_AGENT_ID=agent-a")
        .arg("O3K_STORAGE_AGENT_EPOCH=epoch-a")
        .arg("O3K_STORAGE_VOLUME_GROUP=test-vg")
        .arg("O3K_STORAGE_THIN_POOL=test-pool")
        .arg(format!(
            "O3K_STORAGE_OWNERSHIP_KEY_FILE={}",
            ownership_key.display()
        ))
        .arg(format!(
            "O3K_STORAGE_INSTALLATION_ID_FILE={}",
            installation_id.display()
        ))
        .arg("O3K_STORAGE_CONTROLLER_IDENTITY=spiffe://o3k/controller")
        .arg(format!(
            "O3K_STORAGE_TLS_CERT={}",
            root.join("server.pem").display()
        ))
        .arg(format!(
            "O3K_STORAGE_TLS_KEY={}",
            root.join("server-key.pem").display()
        ))
        .arg(format!(
            "O3K_STORAGE_TLS_CLIENT_CA={}",
            root.join("ca.pem").display()
        ))
        .arg(binary);
    command
}

fn stop_executor(child: &mut std::process::Child) {
    let process_group = format!("-{}", child.id());
    let status = Command::new("sudo")
        .args(["-n", "kill", "-TERM", "--"])
        .arg(&process_group)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("sudo terminate executor process group");
    let mut exited = false;
    for _ in 0..80 {
        if child
            .try_wait()
            .expect("probe executor after termination")
            .is_some()
        {
            exited = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if !exited {
        let _kill_status = Command::new("sudo")
            .args(["-n", "kill", "-KILL", "--"])
            .arg(&process_group)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("sudo kill executor process group after termination timeout");
        child
            .wait()
            .expect("wait for executor after process-group kill");
    }
    if !status.success() {
        let probe = Command::new("sudo")
            .args(["-n", "kill", "-0", "--"])
            .arg(&process_group)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("sudo probe executor process group after termination race");
        assert!(
            !probe.success(),
            "executor process group remained after failed termination"
        );
        return;
    }
    let mut group_remains = true;
    for _ in 0..20 {
        let status = Command::new("sudo")
            .args(["-n", "kill", "-0", "--"])
            .arg(&process_group)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("sudo probe executor process group");
        if !status.success() {
            group_remains = false;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !group_remains,
        "executor process group remained after termination"
    );
}

async fn wait_for_executor(
    child: &mut std::process::Child,
    root: &Path,
    port: u16,
) -> Result<(), String> {
    let mut last_probe = String::from("no probe completed");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        if let Some(status) = child.try_wait().expect("probe executor startup") {
            return Err(format!(
                "storage executor exited before listening on {port}: {status}"
            ));
        }
        let probe = tokio::time::timeout(
            remaining.min(Duration::from_millis(100)),
            connect(port, tls(root, true, false)),
        )
        .await;
        last_probe = match probe {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(error)) => error.to_string(),
            Err(_) => "TLS readiness probe timed out after 100ms".to_owned(),
        };
        tokio::time::sleep_until(std::cmp::min(
            deadline,
            tokio::time::Instant::now() + Duration::from_millis(50),
        ))
        .await;
    }
    stop_executor(child);
    Err(format!(
        "storage executor did not listen on 127.0.0.1:{port} within 6 seconds; \
         last readiness probe: {last_probe}"
    ))
}

fn tls(root: &Path, with_client: bool, foreign: bool) -> ClientTlsConfig {
    let cert = if foreign { "foreign.pem" } else { "client.pem" };
    let key = if foreign {
        "foreign-key.pem"
    } else {
        "client-key.pem"
    };
    let mut config = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(
            fs::read(root.join("ca.pem")).unwrap(),
        ))
        .domain_name("localhost");
    if with_client {
        config = config.identity(Identity::from_pem(
            fs::read(root.join(cert)).unwrap(),
            fs::read(root.join(key)).unwrap(),
        ));
    }
    config
}

async fn connect(
    port: u16,
    config: ClientTlsConfig,
) -> Result<StorageExecutorClient<Channel>, tonic::transport::Error> {
    Endpoint::from_shared(format!("https://localhost:{port}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(1))
        .tls_config(config)
        .unwrap()
        .connect()
        .await
        .map(StorageExecutorClient::new)
}

fn valid_command(
    key: &str,
    size_bytes: u64,
    fencing_token: u64,
) -> (StorageCommandEnvelope, StorageCommandPayload, VolumeId) {
    let volume_id = VolumeId::new();
    let payload = StorageCommandPayload::Volume(StorageVolumeCommandPayload {
        volume_id,
        project_id: "project-a".into(),
        size_bytes,
        generation: 1,
    });
    let envelope = StorageCommandEnvelope {
        protocol_version: 1,
        command_id: Uuid::new_v4(),
        operation_id: Uuid::new_v4(),
        idempotency_key: key.into(),
        resource_id: volume_id.to_string(),
        resource_generation: 1,
        project_id: "project-a".into(),
        controller_epoch: fencing_token,
        fencing_token,
        target_agent_id: "agent-a".into(),
        target_agent_epoch: "epoch-a".into(),
        deadline: "2099-01-01T00:00:00Z".into(),
        trace_id: Uuid::new_v4().to_string(),
        action: StorageAction::CreateVolume,
        canonical_payload_fingerprint: storage_payload_fingerprint(&payload).unwrap(),
    };
    (envelope, payload, volume_id)
}

#[tokio::test]
async fn process_executor_enforces_ca_signed_client_certificates() {
    let (root, _) = certs();
    let (_secure, ownership_key, installation_id) = storage_identity(root.path());
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let binary = env!("CARGO_BIN_EXE_o3k-storage-bin");
    let journal = root.path().join("journal.json");
    let mut child = storage_executor_command(
        binary,
        root.path(),
        port,
        &journal,
        &ownership_key,
        &installation_id,
    )
    .spawn()
    .unwrap();
    let readiness = wait_for_executor(&mut child, root.path(), port).await;
    assert!(
        readiness.is_ok(),
        "executor readiness failed: {readiness:?}"
    );

    let mut no_cert = connect(port, tls(root.path(), false, false))
        .await
        .expect("TLS connection may complete before RPC peer-cert validation");
    assert!(
        no_cert
            .execute(StorageCommand {
                envelope_json: vec![],
                payload_json: vec![],
            })
            .await
            .is_err()
    );
    let mut foreign = connect(port, tls(root.path(), true, true))
        .await
        .expect("TLS connection may complete before identity validation");
    assert!(
        foreign
            .execute(StorageCommand {
                envelope_json: vec![],
                payload_json: vec![],
            })
            .await
            .is_err()
    );
    let mut client = connect(port, tls(root.path(), true, false))
        .await
        .expect("CA-signed client accepted");
    let result = client
        .execute(StorageCommand {
            envelope_json: vec![],
            payload_json: vec![],
        })
        .await;
    assert!(
        result.is_err(),
        "malformed command must be rejected after TLS authentication"
    );
    stop_executor(&mut child);
}

#[tokio::test]
async fn process_executor_replays_succeeded_command_without_remutation() {
    let (root, _) = certs();
    let (_secure, ownership_key, installation_id) = storage_identity(root.path());
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let journal_path = root.path().join("journal.json");
    let (envelope, payload, _) = valid_command("succeeded-replay-key", 4096, 1);
    let journal = StorageJournal::open(&journal_path).unwrap();
    let mut recorded = journal
        .accept(envelope.clone(), "agent-a", "epoch-a")
        .unwrap();
    recorded.observation_sequence = 2;
    recorded.operation_state = StorageOperationState::Succeeded;
    recorded.resource_state = "available".into();
    recorded.provider_resource_id = Some("sentinel-succeeded-provider-resource".into());
    recorded.device_path = Some("/dev/sentinel-volume".into());
    journal
        .record_observation(&envelope.idempotency_key, recorded.clone())
        .unwrap();
    drop(journal);
    let journal_before = fs::read(&journal_path).unwrap();

    let binary = env!("CARGO_BIN_EXE_o3k-storage-bin");
    let mut child = storage_executor_command(
        binary,
        root.path(),
        port,
        &journal_path,
        &ownership_key,
        &installation_id,
    )
    .spawn()
    .unwrap();
    let readiness = wait_for_executor(&mut child, root.path(), port).await;
    assert!(
        readiness.is_ok(),
        "executor readiness failed: {readiness:?}"
    );
    let mut client = connect(port, tls(root.path(), true, false)).await.unwrap();
    let request = StorageCommand {
        envelope_json: serde_json::to_vec(&envelope).unwrap(),
        payload_json: serde_json::to_vec(&payload).unwrap(),
    };
    for replay in 1..=2 {
        let response = client.execute(request.clone()).await;
        assert!(
            response.is_ok(),
            "replay {replay} failed: {:?}",
            response.as_ref().err()
        );
        let response = response.expect("replay execute succeeded").into_inner();
        assert!(
            response.error.is_empty(),
            "replay {replay} returned an error: {}",
            response.error
        );
        let returned: StorageObservation = serde_json::from_slice(
            &response
                .observation
                .expect("replay response has an observation")
                .observation_json,
        )
        .unwrap();
        assert_eq!(
            returned, recorded,
            "replay {replay} must return the recorded terminal observation verbatim"
        );
        assert_eq!(returned.operation_state, StorageOperationState::Succeeded);
        assert_eq!(returned.observation_sequence, 2);
        assert_eq!(
            returned.provider_resource_id.as_deref(),
            Some("sentinel-succeeded-provider-resource"),
            "the responder must not execute the provider action against test-vg"
        );
    }
    assert_eq!(
        fs::read(&journal_path).unwrap(),
        journal_before,
        "replaying a terminal command must not rewrite the durable journal"
    );
    stop_executor(&mut child);
}

#[tokio::test]
async fn process_executor_rejects_conflicting_and_stale_duplicate_commands() {
    let (root, _) = certs();
    let (_secure, ownership_key, installation_id) = storage_identity(root.path());
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let journal_path = root.path().join("journal.json");
    let (original, payload, volume_id) = valid_command("duplicate-key", 4096, 1);
    let journal = StorageJournal::open(&journal_path).unwrap();
    journal
        .accept(original.clone(), "agent-a", "epoch-a")
        .unwrap();
    let (takeover, _, _) = valid_command("takeover-key", 4096, 2);
    journal.accept(takeover, "agent-a", "epoch-a").unwrap();
    drop(journal);

    let binary = env!("CARGO_BIN_EXE_o3k-storage-bin");
    let mut child = storage_executor_command(
        binary,
        root.path(),
        port,
        &journal_path,
        &ownership_key,
        &installation_id,
    )
    .spawn()
    .unwrap();
    let readiness = wait_for_executor(&mut child, root.path(), port).await;
    assert!(
        readiness.is_ok(),
        "executor readiness failed: {readiness:?}"
    );
    let mut client = connect(port, tls(root.path(), true, false)).await.unwrap();
    let original_request = StorageCommand {
        envelope_json: serde_json::to_vec(&original).unwrap(),
        payload_json: serde_json::to_vec(&payload).unwrap(),
    };
    let stale = client.execute(original_request).await.unwrap_err();
    assert_eq!(stale.code(), tonic::Code::FailedPrecondition);

    let changed_payload = StorageCommandPayload::Volume(StorageVolumeCommandPayload {
        volume_id,
        project_id: "project-a".into(),
        size_bytes: 8192,
        generation: 1,
    });
    let (mut changed, _, _) = valid_command("duplicate-key", 8192, 2);
    changed.resource_id = original.resource_id.clone();
    changed.command_id = original.command_id;
    changed.operation_id = original.operation_id;
    changed.canonical_payload_fingerprint = storage_payload_fingerprint(&changed_payload).unwrap();
    let conflict = client
        .execute(StorageCommand {
            envelope_json: serde_json::to_vec(&changed).unwrap(),
            payload_json: serde_json::to_vec(&changed_payload).unwrap(),
        })
        .await
        .unwrap_err();
    assert_eq!(conflict.code(), tonic::Code::FailedPrecondition);
    stop_executor(&mut child);
}
