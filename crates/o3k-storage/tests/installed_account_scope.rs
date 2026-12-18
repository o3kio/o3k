#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use o3k_domain::VolumeId;
use o3k_storage::{
    INSTALLATION_IDENTITY_AUTHORITY, INSTALLATION_IDENTITY_BACKEND, INSTALLATION_IDENTITY_PROFILE,
    INSTALLATION_IDENTITY_SCHEMA, InstallationIdentityPayload, LvmCommandError, LvmCommandOutput,
    LvmCommandRunner, LvmConfig, LvmStorageProvider, StorageProvider, StorageProviderError,
    StorageVolumeRequest, load_installation_identity, load_storage_scope_projection, sign_envelope,
};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const INSTALLATION_ID: &str = "018f1f6d-7b7a-7cc2-9c1a-529c02c89a41";
const SITE_ID: &str = "018f1f6d-7b7a-7cc2-9c1a-529c02c89a42";
const ARTIFACT_SHA256: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OWNERSHIP_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const NAMESPACE: &str = "o3k";
const VG: &str = "o3k-installed-vg";
const POOL: &str = "o3k-installed-pool";
const PV_UUID: &str = "pv0001-0002-0003-0004-0005-0006-000007";
const VG_UUID: &str = "vg0001-0002-0003-0004-0005-0006-000007";
const POOL_UUID: &str = "po0001-0002-0003-0004-0005-0006-000007";
const LV_UUID: &str = "lv0001-0002-0003-0004-0005-0006-000007";
const TRANSACTION_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PROJECT_ID: &str = "installed-account-project";
const VOLUME_UUID: &str = "00000000-0000-4000-8000-000000000009";

fn type_suffix() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

fn is_root() -> bool {
    fs::metadata("/proc/self")
        .expect("read /proc/self metadata")
        .uid()
        == 0
}

fn root_command(program: &str, args: &[&str]) {
    let status = if is_root() {
        Command::new(program).args(args).status()
    } else {
        Command::new("sudo")
            .args(["-n", program])
            .args(args)
            .status()
    }
    .expect("run privileged test helper");
    assert!(status.success(), "{program} {args:?} failed");
}

fn output_line(program: &str, args: &[&str]) -> String {
    let output = Command::new(program)
        .args(args)
        .output()
        .expect("run test helper");
    assert!(
        output.status.success(),
        "{program} {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("utf8 helper output")
        .trim()
        .to_owned()
}

fn ensure_o3k_principal() -> (u32, u32) {
    let script = "getent group o3k >/dev/null 2>&1 || groupadd --system o3k 2>/dev/null || true; \
                  getent passwd o3k >/dev/null 2>&1 || useradd --system --gid o3k \
                  --home-dir /var/lib/o3k --shell /usr/sbin/nologin o3k 2>/dev/null || true";
    root_command("sh", &["-c", script]);
    let uid = output_line("id", &["-u", "o3k"])
        .parse::<u32>()
        .expect("numeric o3k uid");
    let gid = output_line("id", &["-g", "o3k"])
        .parse::<u32>()
        .expect("numeric o3k gid");
    assert_ne!(uid, 0, "the o3k service account must not be root");
    (uid, gid)
}

fn hex_digest(parts: &[&[u8]]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(OWNERSHIP_SECRET.as_bytes()).expect("test key");
    mac.update(INSTALLATION_ID.as_bytes());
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

fn scope_marker(kind: &str) -> String {
    format!(
        "o3k_{kind}_{}",
        hex_digest(&[NAMESPACE.as_bytes(), kind.as_bytes()])
    )
}

fn installation_tag() -> String {
    format!(
        "o3k_inst_{}",
        Sha256::digest(INSTALLATION_ID.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

fn volume_marker() -> String {
    let volume = VolumeId::from_uuid(Uuid::parse_str(VOLUME_UUID).expect("volume uuid"));
    format!(
        "o3k_volume_owner_{}",
        hex_digest(&[
            NAMESPACE.as_bytes(),
            volume.as_uuid().as_bytes(),
            PROJECT_ID.as_bytes(),
        ])
    )
}

fn volume_name() -> String {
    let volume = VolumeId::from_uuid(Uuid::parse_str(VOLUME_UUID).expect("volume uuid"));
    format!("o3k-v-{}", volume.as_uuid().simple())
}

fn valid_scope_bytes() -> Vec<u8> {
    let record = serde_json::json!({
        "schema": "o3k-storage-scope-v1",
        "transaction_id": TRANSACTION_ID,
        "installation_id": INSTALLATION_ID,
        "site_id": SITE_ID,
        "release_artifact_sha256": ARTIFACT_SHA256,
        "device": {
            "path": "/dev/vdb",
            "dev_t": "8:16",
            "sysfs_path": "/sys/devices/pci0000:00/0000:00:02.0/virtio0/block/vdb",
            "identity_kind": "ID_SERIAL",
            "identity_value": "INSTALLEDDISK0001",
        },
        "pv": {"name": "/dev/vdb", "uuid": PV_UUID, "vg_uuid": VG_UUID},
        "volume_group": {
            "name": VG,
            "uuid": VG_UUID,
            "type": "vg",
            "pv_count": 1,
        },
        "thin_pool": {
            "name": POOL,
            "uuid": POOL_UUID,
            "vg_uuid": VG_UUID,
            "type": "thin-pool",
        },
        "markers": {
            "storage_scope": scope_marker("storage"),
            "pool_scope": scope_marker("pool"),
            "transaction_tag": format!("o3k_tx_{TRANSACTION_ID}"),
            "installation_tag": installation_tag(),
        },
        "membership": {"sole_pv": true, "sole_thin_pool": true},
    });
    serde_json::to_vec(&record).expect("serialize scope")
}

struct FakeState {
    created: bool,
    mutations: Vec<String>,
}

#[derive(Clone)]
struct FakeRunner {
    state: Arc<Mutex<FakeState>>,
    vg_tags: String,
    pool_tags: String,
    volume_marker: String,
    volume_name: String,
}

impl FakeRunner {
    fn new() -> Self {
        let transaction_tag = format!("o3k_tx_{TRANSACTION_ID}");
        let installation = installation_tag();
        Self {
            state: Arc::new(Mutex::new(FakeState {
                created: false,
                mutations: Vec::new(),
            })),
            vg_tags: format!(
                "{},{transaction_tag},{installation}",
                scope_marker("storage")
            ),
            pool_tags: format!("{},{transaction_tag},{installation}", scope_marker("pool")),
            volume_marker: volume_marker(),
            volume_name: volume_name(),
        }
    }
}

#[async_trait]
impl LvmCommandRunner for FakeRunner {
    async fn run(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<LvmCommandOutput, LvmCommandError> {
        let ok = |stdout: String| Ok(LvmCommandOutput { status: 0, stdout });
        match program {
            "pvs" => {
                let report = serde_json::json!({
                    "report": [{
                        "pv": [{
                            "pv_name": "/dev/vdb",
                            "pv_uuid": PV_UUID,
                            "vg_name": VG,
                        }],
                    }],
                });
                ok(report.to_string())
            }
            "vgs" => {
                let report = serde_json::json!({
                    "report": [{
                        "vg": [{
                            "vg_name": VG,
                            "vg_uuid": VG_UUID,
                            "vg_size": "10000",
                            "vg_free": "4000",
                            "vg_tags": self.vg_tags,
                        }],
                    }],
                });
                ok(report.to_string())
            }
            "lvs" => {
                let created = self
                    .state
                    .lock()
                    .map_err(|_| LvmCommandError::Failed)?
                    .created;
                let mut rows = vec![serde_json::json!({
                    "lv_name": POOL,
                    "lv_uuid": POOL_UUID,
                    "lv_size": "4096",
                    "lv_tags": self.pool_tags,
                    "lv_attr": "twi-aotz--",
                    "vg_name": VG,
                })];
                if created {
                    rows.push(serde_json::json!({
                        "lv_name": self.volume_name,
                        "lv_uuid": LV_UUID,
                        "lv_size": "67108864",
                        "lv_tags": self.volume_marker,
                        "lv_attr": "Vwi-a-tz--",
                        "vg_name": VG,
                    }));
                }
                let report = serde_json::json!({"report": [{"lv": rows}]});
                ok(report.to_string())
            }
            "lvcreate" => {
                if !args.windows(2).any(|pair| pair == ["--type", "thin"]) {
                    return Err(LvmCommandError::Failed);
                }
                if !args.iter().any(|arg| arg == &self.volume_marker) {
                    return Err(LvmCommandError::Failed);
                }
                let mut state = self.state.lock().map_err(|_| LvmCommandError::Failed)?;
                state.created = true;
                state.mutations.push("lvcreate".to_owned());
                ok(String::new())
            }
            "lvremove" => {
                let expected = format!("{VG}/{}", self.volume_name);
                if !args.iter().any(|arg| arg == &expected) {
                    return Err(LvmCommandError::Failed);
                }
                let mut state = self.state.lock().map_err(|_| LvmCommandError::Failed)?;
                if !state.created {
                    return Err(LvmCommandError::Failed);
                }
                state.created = false;
                state.mutations.push("lvremove".to_owned());
                ok(String::new())
            }
            _ => Err(LvmCommandError::Failed),
        }
    }
}

fn worker_env(mode: &str, scope_path: &Path, expected_uid: u32) -> Vec<(String, String)> {
    vec![
        ("O3K_SCOPE_WORKER_MODE".to_owned(), mode.to_owned()),
        (
            "O3K_SCOPE_PATH".to_owned(),
            scope_path.display().to_string(),
        ),
        (
            "O3K_SCOPE_KEY_PATH".to_owned(),
            scope_path
                .with_file_name("ownership.key")
                .display()
                .to_string(),
        ),
        (
            "O3K_SCOPE_CREDENTIAL_PATH".to_owned(),
            scope_path
                .with_file_name("controller-client-key.pem")
                .display()
                .to_string(),
        ),
        ("O3K_SCOPE_EXPECT_UID".to_owned(), expected_uid.to_string()),
        (
            "O3K_SCOPE_INSTALLATION_ID".to_owned(),
            INSTALLATION_ID.to_owned(),
        ),
        ("O3K_SCOPE_SITE_ID".to_owned(), SITE_ID.to_owned()),
        ("O3K_SCOPE_ARTIFACT".to_owned(), ARTIFACT_SHA256.to_owned()),
        ("O3K_SCOPE_SECRET".to_owned(), OWNERSHIP_SECRET.to_owned()),
        ("O3K_SCOPE_VG".to_owned(), VG.to_owned()),
        ("O3K_SCOPE_POOL".to_owned(), POOL.to_owned()),
        ("O3K_SCOPE_NAMESPACE".to_owned(), NAMESPACE.to_owned()),
        (
            "O3K_SCOPE_IDENTITY_PATH".to_owned(),
            scope_path
                .parent()
                .expect("storage parent")
                .parent()
                .expect("config parent")
                .join("installation-identity.json")
                .display()
                .to_string(),
        ),
        (
            "O3K_SCOPE_ANCHOR_PATH".to_owned(),
            scope_path
                .parent()
                .expect("storage parent")
                .parent()
                .expect("config parent")
                .join("installation-local.key")
                .display()
                .to_string(),
        ),
    ]
}

#[test]
fn installed_account_scope_worker() {
    let mode = match env::var("O3K_SCOPE_WORKER_MODE") {
        Ok(mode) => mode,
        Err(_) => return,
    };
    let scope_path = PathBuf::from(env::var("O3K_SCOPE_PATH").expect("worker scope path"));
    let key_path = PathBuf::from(env::var("O3K_SCOPE_KEY_PATH").expect("worker key path"));
    let credential_path =
        PathBuf::from(env::var("O3K_SCOPE_CREDENTIAL_PATH").expect("worker credential path"));
    let expected_uid = env::var("O3K_SCOPE_EXPECT_UID")
        .expect("worker expected uid")
        .parse::<u32>()
        .expect("numeric expected uid");

    let euid = fs::metadata("/proc/self").expect("proc self").uid();
    assert_eq!(euid, expected_uid, "worker must run as the o3k account");
    assert_ne!(euid, 0, "worker must not run as root");
    let status = fs::read_to_string("/proc/self/status").expect("proc self status");
    assert!(
        status.lines().any(|line| line == "NoNewPrivs:\t1"),
        "installed-account worker must run with no_new_privs"
    );
    let capabilities = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:\t"))
        .expect("CapEff in /proc/self/status")
        .trim();
    assert_eq!(
        capabilities, "0000000000000000",
        "installed-account worker must not hold effective capabilities"
    );

    for (label, path) in [
        ("ownership key", &key_path),
        ("credential key", &credential_path),
    ] {
        let error = fs::File::open(path)
            .err()
            .unwrap_or_else(|| panic!("o3k account must not read the protected {label}"));
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{label} denial must be EACCES"
        );
    }

    let loaded = load_storage_scope_projection(&scope_path);
    if mode != "ok" {
        assert!(
            loaded.is_err(),
            "o3k account accepted an invalid scope projection in mode {mode}"
        );
        return;
    }
    let identity_path = PathBuf::from(env::var("O3K_SCOPE_IDENTITY_PATH").expect("identity path"));
    let anchor_path = PathBuf::from(env::var("O3K_SCOPE_ANCHOR_PATH").expect("anchor path"));
    let identity = load_installation_identity(&identity_path, &anchor_path)
        .expect("o3k account must verify the signed installation identity");
    assert_eq!(identity.payload.installation_id, INSTALLATION_ID);
    assert_eq!(identity.payload.site_id, SITE_ID);
    assert_eq!(identity.payload.release_artifact_sha256, ARTIFACT_SHA256);
    let scope = loaded.expect("o3k account must load and validate the valid projection");
    let reloaded = load_storage_scope_projection(&scope_path)
        .expect("installed-account scope reload must be idempotent");
    assert_eq!(reloaded, scope);
    assert_eq!(scope.installation_id, INSTALLATION_ID);
    assert_eq!(scope.site_id, SITE_ID);
    assert_eq!(scope.release_artifact_sha256, ARTIFACT_SHA256);
    assert_eq!(scope.volume_group.name, VG);
    assert_eq!(scope.thin_pool.name, POOL);

    let config = LvmConfig {
        volume_group: env::var("O3K_SCOPE_VG").expect("vg env"),
        thin_pool: env::var("O3K_SCOPE_POOL").expect("pool env"),
        provider_namespace: env::var("O3K_SCOPE_NAMESPACE").expect("namespace env"),
        ownership_secret: env::var("O3K_SCOPE_SECRET").expect("secret env"),
        installation_id: env::var("O3K_SCOPE_INSTALLATION_ID").expect("installation env"),
        site_id: env::var("O3K_SCOPE_SITE_ID").expect("site env"),
        release_artifact_sha256: env::var("O3K_SCOPE_ARTIFACT").expect("artifact env"),
        scope_file: scope_path.clone(),
    };

    // Startup enters the real scope loader and binding validation as o3k.
    let startup = LvmStorageProvider::with_runner(config.clone(), FakeRunner::new())
        .expect("provider startup must not require privilege expansion");
    let restarted = LvmStorageProvider::with_runner(config.clone(), FakeRunner::new())
        .expect("repeated provider startup must be idempotent");
    assert_eq!(startup.scope_record(), &scope);
    assert_eq!(restarted.scope_record(), &scope);

    // Admission verification, inspection, and mutation run with a command
    // boundary fake as the same unprivileged account; no root read or switch
    // is performed anywhere in this process.
    let runner = FakeRunner::new();
    let provider = LvmStorageProvider::with_runner_and_scope(config, scope, runner.clone())
        .expect("scope admission must not require privilege expansion");
    let volume_id = VolumeId::from_uuid(Uuid::parse_str(VOLUME_UUID).expect("volume uuid"));
    let request = StorageVolumeRequest {
        volume_id,
        project_id: PROJECT_ID.to_owned(),
        size_bytes: 64 * 1024 * 1024,
        generation: 1,
    };
    let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
    runtime.block_on(async {
        let capabilities = provider
            .capabilities()
            .await
            .expect("scope verification must succeed as o3k");
        assert_eq!(capabilities.capacity_bytes, 10000);
        assert_eq!(
            provider.inspect_volume(&request).await.err(),
            Some(StorageProviderError::NotFound)
        );
        let created = provider
            .create_volume(&request)
            .await
            .expect("mutation must succeed as o3k through the command boundary");
        assert!(created.owned);
        let inspected = provider
            .inspect_volume(&request)
            .await
            .expect("inspection must succeed as o3k");
        assert!(inspected.owned);
        provider
            .delete_volume(&request)
            .await
            .expect("delete must succeed as o3k through the command boundary");
        assert_eq!(
            provider.inspect_volume(&request).await.err(),
            Some(StorageProviderError::NotFound)
        );
    });
    let state = runner.state.lock().expect("fake runner state");
    assert_eq!(state.mutations, vec!["lvcreate", "lvremove"]);
    assert_eq!(
        fs::metadata("/proc/self").expect("proc self").uid(),
        expected_uid,
        "worker must remain as o3k after provider operations"
    );
}

struct Fixture {
    base: PathBuf,
    worker_dir: PathBuf,
    storage: PathBuf,
    scope_path: PathBuf,
    worker: PathBuf,
    staging: PathBuf,
    uid: u32,
    gid: u32,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.staging);
        for path in [&self.base, &self.worker_dir] {
            if is_root() {
                let _ = fs::remove_dir_all(path);
            } else {
                let _ = Command::new("sudo")
                    .args(["-n", "rm", "-rf", "--"])
                    .arg(path)
                    .status();
            }
        }
    }
}

impl Fixture {
    fn new() -> Self {
        let (uid, gid) = ensure_o3k_principal();
        let suffix = type_suffix();
        let base = PathBuf::from(format!(
            "/run/o3k-installed-account-{}-{suffix}",
            std::process::id()
        ));
        let etc = base.join("etc");
        let config = etc.join("o3k");
        let storage = config.join("storage");
        let worker_dir = PathBuf::from(format!(
            "/tmp/o3k-installed-account-bin-{}-{suffix}",
            std::process::id()
        ));
        let staging = env::temp_dir().join(format!(
            "o3k-installed-account-stage-{}-{suffix}",
            std::process::id()
        ));
        fs::create_dir(&staging).expect("create staging dir");
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700)).expect("staging mode");
        let base_s = base.display().to_string();
        let etc_s = etc.display().to_string();
        let config_s = config.display().to_string();
        root_command(
            "install",
            &[
                "-d", "-m", "0755", "-o", "root", "-g", "root", &base_s, &etc_s, &config_s,
            ],
        );
        root_command(
            "install",
            &[
                "-d",
                "-m",
                "0755",
                "-o",
                "root",
                "-g",
                "root",
                &worker_dir.display().to_string(),
            ],
        );
        let storage_s = storage.display().to_string();
        root_command(
            "install",
            &["-d", "-m", "0750", "-o", "root", "-g", "o3k", &storage_s],
        );
        let worker = worker_dir.join("worker");
        let current = env::current_exe().expect("current test binary");
        let worker_s = worker.display().to_string();
        root_command(
            "install",
            &[
                "-m",
                "0755",
                "-o",
                "root",
                "-g",
                "root",
                &current.display().to_string(),
                &worker_s,
            ],
        );
        let fixture = Self {
            base,
            worker_dir,
            storage: storage.clone(),
            scope_path: storage.join("o3k-storage-scope-v1.json"),
            worker,
            staging,
            uid,
            gid,
        };
        fixture.write_root_file(
            &storage.join("ownership.key"),
            OWNERSHIP_SECRET.as_bytes(),
            "0600",
            "root",
            "root",
        );
        fixture.write_root_file(
            &storage.join("controller-client-key.pem"),
            b"protected-client-key-material\n",
            "0600",
            "root",
            "root",
        );
        let signing_key = SigningKey::from_bytes(&[17; 32]);
        let identity = sign_envelope(
            InstallationIdentityPayload {
                format: INSTALLATION_IDENTITY_SCHEMA.to_owned(),
                profile: INSTALLATION_IDENTITY_PROFILE.to_owned(),
                authority: INSTALLATION_IDENTITY_AUTHORITY.to_owned(),
                backend: INSTALLATION_IDENTITY_BACKEND.to_owned(),
                installation_id: INSTALLATION_ID.to_owned(),
                site_id: SITE_ID.to_owned(),
                release_version: "v0.4.1".to_owned(),
                release_artifact_sha256: ARTIFACT_SHA256.to_owned(),
                data_root: "/var/lib/o3k".to_owned(),
                config_root: "/etc/o3k".to_owned(),
                data_root_device: 1,
                data_root_inode: 2,
                config_root_device: 1,
                config_root_inode: 3,
            },
            &signing_key,
        )
        .expect("sign installed-account identity");
        fixture.write_root_file(
            &config.join("installation-local.key"),
            signing_key.verifying_key().as_bytes(),
            "0644",
            "root",
            "root",
        );
        fixture.write_root_file(
            &config.join("installation-identity.json"),
            &serde_json::to_vec(&identity).expect("serialize identity"),
            "0644",
            "root",
            "root",
        );
        fixture.install_scope(&valid_scope_bytes(), "0640", "root", "o3k");
        fixture
    }

    fn write_root_file(&self, dest: &Path, bytes: &[u8], mode: &str, owner: &str, group: &str) {
        let staged = self.staging.join(format!("staged-{}", type_suffix()));
        fs::write(&staged, bytes).expect("write staging file");
        root_command(
            "install",
            &[
                "-m",
                mode,
                "-o",
                owner,
                "-g",
                group,
                &staged.display().to_string(),
                &dest.display().to_string(),
            ],
        );
        fs::remove_file(&staged).expect("remove staging file");
    }

    fn install_scope(&self, bytes: &[u8], mode: &str, owner: &str, group: &str) {
        self.remove_scope();
        self.write_root_file(&self.scope_path, bytes, mode, owner, group);
    }

    fn remove_scope(&self) {
        root_command("rm", &["-rf", "--", &self.scope_path.display().to_string()]);
    }

    fn run_worker(&self, mode: &str, label: &str) {
        let envs = worker_env(mode, &self.scope_path, self.uid);
        let setpriv_args = [
            format!("--reuid={}", self.uid),
            format!("--regid={}", self.gid),
            "--clear-groups".to_owned(),
            "--no-new-privs".to_owned(),
            "--".to_owned(),
            self.worker.display().to_string(),
            "--exact".to_owned(),
            "installed_account_scope_worker".to_owned(),
            "--nocapture".to_owned(),
        ];
        let output = if is_root() {
            Command::new("setpriv")
                .args(&setpriv_args)
                .envs(envs)
                .current_dir("/")
                .output()
        } else {
            let mut command = Command::new("sudo");
            command.arg("-n").arg("env");
            for (key, value) in &envs {
                command.arg(format!("{key}={value}"));
            }
            command
                .arg("setpriv")
                .args(&setpriv_args)
                .current_dir("/")
                .output()
        }
        .expect("run installed-account worker");
        assert!(
            output.status.success(),
            "installed-account worker failed for {label}: status={:?}\nstdout={}\nstderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn installed_account_scope_projection_regression() {
    let fixture = Fixture::new();

    // The o3k account reads and validates the projection, cannot read root-only
    // ownership/credential material, and runs provider startup, admission,
    // inspection, and mutation with no privilege expansion.
    fixture.run_worker("ok", "valid projection");

    // Root-only projection and root-only containing directory are rejected.
    fixture.install_scope(&valid_scope_bytes(), "0600", "root", "root");
    fixture.run_worker("error", "root-only projection");
    fixture.install_scope(&valid_scope_bytes(), "0640", "root", "o3k");
    root_command("chmod", &["0700", &fixture.storage.display().to_string()]);
    fixture.run_worker("error", "root-only storage directory");
    root_command("chmod", &["0750", &fixture.storage.display().to_string()]);

    // Malformed, duplicated, unknown-field, and oversized projections fail.
    let original_scope = String::from_utf8(valid_scope_bytes()).expect("utf8 scope");
    let duplicate_key_scope = original_scope.replacen(
        "\"schema\":\"o3k-storage-scope-v1\"",
        "\"schema\":\"o3k-storage-scope-v1\",\"schema\":\"o3k-storage-scope-v1\"",
        1,
    );
    assert_ne!(duplicate_key_scope, original_scope);
    let unknown_field_scope = original_scope.replacen('{', "{\"unexpected\":true,", 1);
    assert_ne!(unknown_field_scope, original_scope);
    for (label, bytes) in [
        ("malformed projection", b"{not-json}".to_vec()),
        ("duplicate-key projection", duplicate_key_scope.into_bytes()),
        ("unknown-field projection", unknown_field_scope.into_bytes()),
        ("oversized projection", vec![b'x'; 16 * 1024 + 1]),
    ] {
        fixture.install_scope(&bytes, "0640", "root", "o3k");
        fixture.run_worker("error", label);
    }

    // Wrong ownership, mode, group, and hard-linked projections fail closed.
    fixture.install_scope(&valid_scope_bytes(), "0640", "root", "root");
    fixture.run_worker("error", "wrong projection group");
    fixture.install_scope(&valid_scope_bytes(), "0640", "o3k", "o3k");
    fixture.run_worker("error", "non-root projection owner");
    fixture.install_scope(&valid_scope_bytes(), "0660", "root", "o3k");
    fixture.run_worker("error", "writable projection mode");
    fixture.install_scope(&valid_scope_bytes(), "0640", "root", "o3k");
    let hardlink = fixture.storage.join("scope-hardlink");
    root_command(
        "ln",
        &[
            &fixture.scope_path.display().to_string(),
            &hardlink.display().to_string(),
        ],
    );
    fixture.run_worker("error", "hard-linked projection");
    root_command("rm", &["-f", "--", &hardlink.display().to_string()]);

    // Symlink replacement of the projection itself and of a parent component.
    let target = fixture.storage.join("valid-target.json");
    fixture.write_root_file(&target, &valid_scope_bytes(), "0640", "root", "o3k");
    fixture.remove_scope();
    root_command(
        "ln",
        &[
            "-s",
            &target.display().to_string(),
            &fixture.scope_path.display().to_string(),
        ],
    );
    fixture.run_worker("error", "symlinked projection");
    fixture.install_scope(&valid_scope_bytes(), "0640", "root", "o3k");
    let storage_real = fixture.storage.with_file_name("storage-real");
    let storage_s = fixture.storage.display().to_string();
    let storage_real_s = storage_real.display().to_string();
    root_command("mv", &["--", &storage_s, &storage_real_s]);
    root_command("ln", &["-s", "storage-real", &storage_s]);
    fixture.run_worker("error", "symlinked storage parent");
    root_command("rm", &["-f", "--", &storage_s]);
    root_command("mv", &["--", &storage_real_s, &storage_s]);

    // Group/world-writable parent directories are rejected.
    root_command("chmod", &["0770", &fixture.storage.display().to_string()]);
    fixture.run_worker("error", "group-writable storage parent");
    root_command("chmod", &["0750", &fixture.storage.display().to_string()]);
    let config_dir = fixture.storage.parent().expect("config dir");
    root_command("chmod", &["0777", &config_dir.display().to_string()]);
    fixture.run_worker("error", "world-writable config parent");
    root_command("chmod", &["0755", &config_dir.display().to_string()]);

    // Restored valid posture still works as the same o3k account.
    fixture.install_scope(&valid_scope_bytes(), "0640", "root", "o3k");
    fixture.run_worker("ok", "restored valid projection");
}
