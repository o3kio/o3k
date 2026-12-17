//! Resolved execution context for a doctor run plus the three trait-based
//! seams (process execution, HTTP, database) that make every check
//! deterministically testable without root or shell shims.

use crate::db::{
    AllocationRow, EpochRow, InstanceRow, InventoryRow, MigrationCounts, PortRow, ProviderRow,
    WorkLeaseRow,
};
use async_trait::async_trait;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Default O3K data directory when `/etc/o3k/o3kd.env` does not declare one.
pub const DEFAULT_DATA_DIR: &str = "/var/lib/o3k";
/// Default O3K configuration directory.
pub const DEFAULT_CONFIG_DIR: &str = "/etc/o3k";
/// Default control-plane listen address (mirrors `o3k-config`).
pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8080";
/// Default compute-agent health address (mirrors `bins/o3k-compute`).
pub const DEFAULT_COMPUTE_HEALTH_ADDR: &str = "127.0.0.1:9100";
/// Installed, non-secret profile handoff consumed by the unprivileged doctor.
pub const DOCTOR_PROFILE_FILE: &str = "doctor-profile.json";

/// Outcome of a `systemctl is-active <unit>` probe. `NotFound` means the
/// unit does not exist (systemctl exit 4) or the systemctl binary is
/// missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitState {
    Active,
    Inactive,
    Failed,
    NotFound,
    Unknown,
}

/// Minimal HTTP response captured by the HTTP seam. The body is JSON text in
/// practice; it must never be logged or printed except for extracting the
/// specific fields a check needs.
#[derive(Debug, Clone, Default)]
pub struct HttpResponse {
    pub status: u16,
    /// Header names stored lowercase for lookup.
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpResponse {
    /// Case-insensitive lookup of a captured response header.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Process-execution seam: every host command doctor needs goes through this
/// trait so tests can drive classifications deterministically.
#[async_trait]
pub trait Exec: Send + Sync {
    /// Runs `systemctl is-active <unit>` with a bounded timeout.
    async fn systemctl_is_active(&self, unit: &str) -> UnitState;
    /// Runs `virsh -c qemu:///system uri`, optionally as `sudo -u <user> --`.
    async fn virsh_uri(&self, user: Option<&str>) -> Result<String, String>;
    /// Runs `virsh -c qemu:///system list --all --name`; non-empty lines.
    async fn virsh_list_names(&self) -> Result<Vec<String>, String>;
    /// Runs `ip -o link show`; returns interface names.
    async fn ip_link_names(&self) -> Result<Vec<String>, String>;
    /// Runs `df -Pk <path>`; returns available KiB on the second row.
    async fn df_avail_kib(&self, path: &Path) -> Result<u64, String>;
    /// Whether `/proc/<pid>` describes a live (non-zombie) process.
    fn proc_alive(&self, pid: u32) -> bool;
    /// The process command line from `/proc/<pid>/cmdline`, lossy-decoded.
    fn proc_cmdline(&self, pid: u32) -> Option<String>;
    /// The kernel start-time (clock ticks, `/proc/<pid>/stat` field 22) as a
    /// decimal string, mirroring `o3k-dhcp::process_starttime`.
    fn proc_start_time_ticks(&self, pid: u32) -> Option<String>;
    /// Reads a whole UTF-8 text file.
    fn read_file(&self, path: &Path) -> Result<String, String>;
    /// Lists the names of the entries of a directory (files only, in
    /// lexical order). A missing directory is an empty list.
    fn read_dir_names(&self, path: &Path) -> Result<Vec<String>, String>;
    /// Whether a path is a regular file (not a directory, symlink, or device).
    fn is_regular_file(&self, path: &Path) -> bool;
    /// Whether a path is a character device (used for `/dev/kvm`).
    fn is_char_device(&self, path: &Path) -> bool;
    /// Whether a path is a directory.
    fn is_dir(&self, path: &Path) -> bool;
    /// Permission bits (`mode & 0o7777`) of a path.
    fn file_mode(&self, path: &Path) -> Result<u32, String>;
    /// Lowercase hex SHA-256 of a file's bytes.
    fn sha256_file(&self, path: &Path) -> Result<String, String>;
}

/// HTTP seam: only plain `http://` GET/POST with a JSON body are needed.
#[async_trait]
pub trait HttpClient: Send + Sync {
    /// Performs an HTTP/1.1 GET with a bounded connect/read/write timeout.
    async fn get(&self, url: &str) -> Result<HttpResponse, String>;
    /// Performs an HTTP GET with one bounded caller-supplied header.
    async fn get_with_header(
        &self,
        url: &str,
        header: Option<(&str, &str)>,
    ) -> Result<HttpResponse, String> {
        let _ = header;
        self.get(url).await
    }
    /// Performs an HTTP/1.1 POST with `Content-Type: application/json`.
    async fn post_json(&self, url: &str, body: &str) -> Result<HttpResponse, String>;
    async fn post_json_with_header(
        &self,
        url: &str,
        body: &str,
        header: Option<(&str, &str)>,
    ) -> Result<HttpResponse, String> {
        let _ = header;
        self.post_json(url, body).await
    }
    async fn delete(&self, url: &str) -> Result<HttpResponse, String>;
    async fn post_json_with_idempotency(
        &self,
        url: &str,
        body: &str,
        key: Option<&str>,
    ) -> Result<HttpResponse, String> {
        let _ = key;
        self.post_json(url, body).await
    }
    async fn delete_with_idempotency(
        &self,
        url: &str,
        key: Option<&str>,
    ) -> Result<HttpResponse, String> {
        let _ = key;
        self.delete(url).await
    }
}

/// Database seam: strictly read-only access to the configured store. Every
/// method takes the database path so a single seam instance serves any data
/// directory; PostgreSQL-specific probes also receive the configured URL.
#[async_trait]
pub trait DoctorDb: Send + Sync {
    /// `PRAGMA journal_mode` as a scalar.
    async fn pragma_journal_mode(&self, path: &Path) -> Result<String, String>;
    /// `PRAGMA quick_check` as a scalar (healthy databases return `ok`).
    async fn pragma_quick_check(&self, path: &Path) -> Result<String, String>;
    /// All rows of `placement_providers`.
    async fn placement_providers(&self, path: &Path) -> Result<Vec<ProviderRow>, String>;
    /// All rows of `placement_inventories`.
    async fn placement_inventories(&self, path: &Path) -> Result<Vec<InventoryRow>, String>;
    /// Summed allocation amounts per (provider, resource class) for the live
    /// compute consumers (mirrors `o3k-store::reconcile_consumers` read-only).
    async fn live_allocation_resources(&self, path: &Path) -> Result<Vec<AllocationRow>, String>;
    /// Latest persisted `agent_epoch` per durable source
    /// (`observation_watermarks`, `agent_commands` per agent).
    async fn latest_epochs(&self, path: &Path) -> Result<Vec<EpochRow>, String>;
    /// Compute instances (`resources` rows of kind `compute_instance`) with
    /// their display name extracted from the durable desired state.
    async fn compute_instances(&self, path: &Path) -> Result<Vec<InstanceRow>, String>;
    /// Compute instances from the configured backend. The default preserves
    /// the SQLite seam used by existing fakes and callers.
    async fn compute_instances_backend(
        &self,
        path: &Path,
        use_postgres: bool,
        postgres_url: Option<&str>,
    ) -> Result<Vec<InstanceRow>, String> {
        let _ = (use_postgres, postgres_url);
        self.compute_instances(path).await
    }
    /// All rows of `network_ports`.
    async fn network_ports(&self, path: &Path) -> Result<Vec<PortRow>, String>;
    /// A read-only `SELECT 1` against the configured PostgreSQL store.
    async fn postgres_reachable(&self, url: &str) -> Result<(), String>;
    /// Successful and failed rows in PostgreSQL `_sqlx_migrations`.
    async fn postgres_migration_counts(&self, url: &str) -> Result<MigrationCounts, String>;
    /// Count of currently active controller sessions in the durable authority.
    async fn active_controller_sessions(
        &self,
        path: &Path,
        use_postgres: bool,
        postgres_url: Option<&str>,
    ) -> Result<u64, String>;
    /// Currently unexpired work leases and their fencing tokens.
    async fn active_work_leases(
        &self,
        path: &Path,
        use_postgres: bool,
        postgres_url: Option<&str>,
    ) -> Result<Vec<WorkLeaseRow>, String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeploymentMode {
    #[default]
    Systemd,
    Kubernetes,
}

/// Resolved doctor context: paths, addresses, in-memory environment maps,
/// and the three seams. The environment maps are kept in memory only and
/// must never be printed or serialized.
pub struct Context {
    pub data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub listen_addr: String,
    pub compute_health_addr: String,
    pub compute_data_dir: PathBuf,
    pub deployment_mode: DeploymentMode,
    /// Root where `bins/o3k-compute` opens its `DhcpService`
    /// (`<compute_data_dir>/dhcp`).
    pub dhcp_root: PathBuf,
    /// Root where `bins/o3k-compute` persists `ownership.json`
    /// (`<compute_data_dir>/network`).
    pub network_root: PathBuf,
    /// True for the installed libvirt profile (`O3K_PROVIDER=agent` in
    /// `o3kd.env` or a systemd `o3k-compute.service` unit file).
    pub libvirt_profile: bool,
    /// Whether doctor runs with the effective root uid.
    pub is_root: bool,
    /// Installation prefix candidates, preferred order.
    pub prefix_candidates: Vec<PathBuf>,
    pub tls_dir: PathBuf,
    /// Parsed `/etc/o3k/o3kd.env` (kept in memory only).
    pub o3kd_env: BTreeMap<String, String>,
    /// True when the control-plane database profile is missing, inaccessible,
    /// non-regular, or malformed.
    pub o3kd_env_read_error: bool,
    /// True when the installer-managed non-secret doctor projection could
    /// not be read, validated, or admitted under its ownership contract.
    pub doctor_profile_read_error: bool,
    /// Parsed `/etc/o3k/o3k-compute.env` (kept in memory only).
    pub compute_env: BTreeMap<String, String>,
    pub exec: Arc<dyn Exec>,
    pub http: Arc<dyn HttpClient>,
    pub db: Arc<dyn DoctorDb>,
}

impl Context {
    /// Resolves the context from the installed configuration files. A missing,
    /// inaccessible, non-regular, or malformed control-plane file is recorded
    /// so doctor can fail closed instead of inferring a different database
    /// profile.
    ///
    /// Testing/sandbox overrides (read from the process environment, not
    /// user-facing flags): `O3K_DOCTOR_CONFIG_DIR`, `O3K_DOCTOR_DATA_DIR`,
    /// and `O3K_DOCTOR_PREFIX` redirect doctor at a disposable sandbox so
    /// process tests and acceptance fixtures never touch real state.
    #[must_use]
    pub fn load(exec: Arc<dyn Exec>, http: Arc<dyn HttpClient>, db: Arc<dyn DoctorDb>) -> Self {
        let installed_binary = std::env::current_exe().is_ok_and(|path| {
            path.file_name().and_then(|name| name.to_str()) == Some("o3k")
                && matches!(
                    path.parent().and_then(Path::parent),
                    Some(parent) if parent == Path::new("/usr/local") || parent == Path::new("/usr")
                )
        });
        let config_dir = if installed_binary {
            PathBuf::from(DEFAULT_CONFIG_DIR)
        } else {
            path_override("O3K_DOCTOR_CONFIG_DIR")
                .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_DIR))
        };
        let profile_is_installed = config_dir == Path::new(DEFAULT_CONFIG_DIR)
            || std::env::var("O3K_DOCTOR_REQUIRE_INSTALLED_PROFILE").as_deref() == Ok("1");
        let (doctor_profile, doctor_profile_read_error) =
            read_doctor_profile(&config_dir.join(DOCTOR_PROFILE_FILE), profile_is_installed)
                .map_or((None, true), |profile| (Some(profile), false));
        let o3kd_env_path = config_dir.join("o3kd.env");
        let (mut o3kd_env, o3kd_env_read_error) = if profile_is_installed {
            (BTreeMap::new(), false)
        } else {
            let config_is_regular_file = std::fs::symlink_metadata(&o3kd_env_path)
                .is_ok_and(|metadata| metadata.file_type().is_file());
            match std::fs::read_to_string(&o3kd_env_path) {
                Ok(contents) if config_is_regular_file && valid_env_contents(&contents) => {
                    (parse_env_contents(&contents), false)
                }
                Ok(_) | Err(_) => (BTreeMap::new(), true),
            }
        };
        for (key, val) in std::env::vars() {
            if key.starts_with("O3K_")
                && !matches!(
                    key.as_str(),
                    "O3K_DATABASE_BACKEND"
                        | "O3K_DATABASE_URL"
                        | "O3K_DATA_DIR"
                        | "O3K_LISTEN_ADDR"
                        | "O3K_PROVIDER"
                        | "O3K_COMPUTE_HEALTH_ADDR"
                        | "O3K_COMPUTE_DATA_DIR"
                )
            {
                o3kd_env.insert(key, val);
            }
        }
        if let Some(profile) = &doctor_profile {
            apply_doctor_profile(&mut o3kd_env, profile);
        }
        let compute_env = if profile_is_installed {
            BTreeMap::new()
        } else {
            parse_env_file(&config_dir.join("o3k-compute.env"))
        };
        let deployment_mode = if std::env::var("O3K_DEPLOYMENT_MODE")
            .map(|v| v.to_ascii_lowercase())
            .as_deref()
            == Ok("kubernetes")
            || std::env::var("O3K_DEPLOYMENT_PROFILE")
                .map(|v| v.to_ascii_lowercase())
                .as_deref()
                == Ok("kubernetes")
            || o3kd_env
                .get("O3K_DEPLOYMENT_MODE")
                .map(|v| v.to_ascii_lowercase())
                .as_deref()
                == Some("kubernetes")
            || o3kd_env
                .get("O3K_DEPLOYMENT_PROFILE")
                .map(|v| v.to_ascii_lowercase())
                .as_deref()
                == Some("kubernetes")
            || std::env::var("KUBERNETES_SERVICE_HOST").is_ok()
        {
            DeploymentMode::Kubernetes
        } else {
            DeploymentMode::Systemd
        };
        let data_dir = if profile_is_installed {
            PathBuf::from(
                doctor_profile
                    .as_ref()
                    .map(|profile| profile.data_dir.as_str())
                    .unwrap_or(DEFAULT_DATA_DIR),
            )
        } else {
            path_override("O3K_DOCTOR_DATA_DIR").unwrap_or_else(|| {
                PathBuf::from(
                    o3kd_env
                        .get("O3K_DATA_DIR")
                        .map(String::as_str)
                        .unwrap_or(DEFAULT_DATA_DIR),
                )
            })
        };
        let listen_addr = o3kd_env
            .get("O3K_LISTEN_ADDR")
            .cloned()
            .unwrap_or_else(|| DEFAULT_LISTEN_ADDR.to_owned());
        let compute_health_addr = doctor_profile
            .as_ref()
            .and_then(|profile| profile.compute_health_addr.clone())
            .or_else(|| compute_env.get("O3K_COMPUTE_HEALTH_ADDR").cloned())
            .unwrap_or_else(|| DEFAULT_COMPUTE_HEALTH_ADDR.to_owned());
        let compute_data_dir = doctor_profile
            .as_ref()
            .and_then(|profile| profile.compute_data_dir.as_deref())
            .map(PathBuf::from)
            .or_else(|| compute_env.get("O3K_COMPUTE_DATA_DIR").map(PathBuf::from))
            .unwrap_or_else(|| data_dir.join("compute"));
        let libvirt_profile = if profile_is_installed {
            doctor_profile
                .as_ref()
                .and_then(|profile| profile.provider.as_deref())
                == Some("agent")
        } else {
            o3kd_env.get("O3K_PROVIDER").map(String::as_str) == Some("agent")
                || Path::new("/etc/systemd/system/o3k-compute.service").is_file()
        };
        let prefix_candidates = path_override("O3K_DOCTOR_PREFIX")
            .map(|prefix| vec![prefix])
            .unwrap_or_else(|| vec![PathBuf::from("/usr/local"), PathBuf::from("/usr")]);
        Self {
            data_dir,
            config_dir: config_dir.clone(),
            listen_addr,
            compute_health_addr,
            dhcp_root: compute_data_dir.join("dhcp"),
            network_root: compute_data_dir.join("network"),
            compute_data_dir,
            deployment_mode,
            libvirt_profile,
            is_root: current_euid() == 0,
            prefix_candidates,
            tls_dir: config_dir.join("tls"),
            o3kd_env,
            o3kd_env_read_error,
            doctor_profile_read_error,
            compute_env,
            exec,
            http,
            db,
        }
    }

    /// True when running in Kubernetes deployment mode.
    #[must_use]
    pub fn is_kubernetes(&self) -> bool {
        self.deployment_mode == DeploymentMode::Kubernetes
    }

    /// Path of the control-plane SQLite database.
    #[must_use]
    pub fn database_path(&self) -> PathBuf {
        self.data_dir.join("o3k.sqlite")
    }

    /// Database backend configured in o3kd.env (`sqlite` or `postgres`).
    #[must_use]
    pub fn database_backend(&self) -> &str {
        self.o3kd_env
            .get("O3K_DATABASE_BACKEND")
            .map(String::as_str)
            .unwrap_or("sqlite")
    }

    /// True when PostgreSQL database backend is configured.
    #[must_use]
    pub fn is_postgres(&self) -> bool {
        let backend = self.database_backend();
        backend.eq_ignore_ascii_case("postgres") || backend.eq_ignore_ascii_case("postgresql")
    }

    /// Configured PostgreSQL URL, kept out of diagnostics output.
    #[must_use]
    pub fn database_url(&self) -> Option<&str> {
        self.o3kd_env.get("O3K_DATABASE_URL").map(String::as_str)
    }

    /// Path of the network ownership manifest.
    #[must_use]
    pub fn ownership_path(&self) -> PathBuf {
        self.network_root.join("ownership.json")
    }

    /// Path of the DHCP durable state (bindings live in `state.json`).
    #[must_use]
    pub fn dhcp_state_path(&self) -> PathBuf {
        self.dhcp_root.join("state.json")
    }

    /// Path of the admin OpenRC client credentials.
    #[must_use]
    pub fn admin_openrc_path(&self) -> PathBuf {
        self.config_dir.join("admin-openrc")
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DoctorProfile {
    format: String,
    database_backend: String,
    #[serde(default, deserialize_with = "deserialize_optional_string")]
    database_url: Option<String>,
    data_dir: String,
    listen_addr: String,
    #[serde(default, deserialize_with = "deserialize_optional_string")]
    provider: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_string")]
    compute_data_dir: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_string")]
    compute_health_addr: Option<String>,
    /// Comma-separated non-secret `agent-id=fingerprint` values.  The
    /// installer publishes this projection so service-account doctor checks
    /// can validate TLS identity without reading root-only daemon config.
    #[serde(default, deserialize_with = "deserialize_optional_string")]
    authorized_agents: Option<String>,
}

fn deserialize_optional_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

/// Makes the validated installer projection authoritative for every field it
/// owns. Optional projection fields clear stale protected-environment values.
fn apply_doctor_profile(env: &mut BTreeMap<String, String>, profile: &DoctorProfile) {
    for key in [
        "O3K_DATABASE_BACKEND",
        "O3K_DATABASE_URL",
        "O3K_DATA_DIR",
        "O3K_LISTEN_ADDR",
        "O3K_PROVIDER",
        "O3K_COMPUTE_DATA_DIR",
        "O3K_COMPUTE_HEALTH_ADDR",
        "O3K_COMPUTE_AUTHORIZED_AGENTS",
    ] {
        env.remove(key);
    }
    env.insert(
        "O3K_DATABASE_BACKEND".to_owned(),
        profile.database_backend.clone(),
    );
    if let Some(url) = &profile.database_url {
        env.insert("O3K_DATABASE_URL".to_owned(), url.clone());
    }
    env.insert("O3K_DATA_DIR".to_owned(), profile.data_dir.clone());
    env.insert("O3K_LISTEN_ADDR".to_owned(), profile.listen_addr.clone());
    if let Some(provider) = &profile.provider {
        env.insert("O3K_PROVIDER".to_owned(), provider.clone());
    }
    if let Some(authorized_agents) = &profile.authorized_agents {
        env.insert(
            "O3K_COMPUTE_AUTHORIZED_AGENTS".to_owned(),
            authorized_agents.clone(),
        );
    }
}

/// Reads the installer's non-secret profile handoff. Installed files must be
/// root-owned, non-symlink regular files with the exact service-readable mode; test
/// sandboxes retain the same type/mode/schema checks without requiring root.
#[allow(clippy::useless_conversion)]
fn read_doctor_profile(path: &Path, installed: bool) -> Result<DoctorProfile, ()> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    let before = std::fs::symlink_metadata(path).map_err(|_| ())?;
    validate_profile_parent_chain(path, installed)?;
    let mode_allowed = if installed {
        before.mode() & 0o7777 == 0o640
    } else {
        matches!(before.mode() & 0o7777, 0o600 | 0o640)
    };
    if !before.file_type().is_file()
        || !mode_allowed
        || (installed && (before.uid() != 0 || Some(before.gid()) != o3k_group_id()))
        || before.len() > 16 * 1024
    {
        return Err(());
    }
    let descriptor = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| ())?;
    let descriptor_stat = rustix::fs::fstat(&descriptor).map_err(|_| ())?;
    if rustix::fs::FileType::from_raw_mode(descriptor_stat.st_mode)
        != rustix::fs::FileType::RegularFile
        || i128::from(descriptor_stat.st_dev) != i128::from(before.dev())
        || i128::from(descriptor_stat.st_ino) != i128::from(before.ino())
        || descriptor_stat.st_uid != before.uid()
        || descriptor_stat.st_gid != before.gid()
        || u32::from(descriptor_stat.st_mode) != before.mode()
        || descriptor_stat.st_size as u64 != before.len()
    {
        return Err(());
    }
    let mut contents = Vec::new();
    std::io::Read::by_ref(&mut std::fs::File::from(descriptor))
        .take(16 * 1024 + 1)
        .read_to_end(&mut contents)
        .map_err(|_| ())?;
    if contents.len() > 16 * 1024 {
        return Err(());
    }
    let after = std::fs::symlink_metadata(path).map_err(|_| ())?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.uid() != after.uid()
        || before.gid() != after.gid()
        || before.mode() != after.mode()
        || contents.len() as u64 != after.len()
    {
        return Err(());
    }
    let profile: DoctorProfile = serde_json::from_slice(&contents).map_err(|_| ())?;
    if profile.format != "o3k-doctor-profile-v1"
        || !matches!(profile.database_backend.as_str(), "sqlite" | "postgres")
        || !is_safe_absolute_path(&profile.data_dir)
        || !is_safe_address(&profile.listen_addr)
        || profile
            .provider
            .as_deref()
            .is_some_and(|value| value != "agent")
        || profile
            .compute_data_dir
            .as_deref()
            .is_some_and(|value| !is_safe_absolute_path(value))
        || profile
            .compute_health_addr
            .as_deref()
            .is_some_and(|value| !is_safe_address(value))
        || profile
            .authorized_agents
            .as_deref()
            .is_some_and(|value| !is_safe_authorized_agents(value))
    {
        return Err(());
    }
    match (
        profile.database_backend.as_str(),
        profile.database_url.as_deref(),
    ) {
        ("sqlite", None) => {}
        ("postgres", Some("postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k")) => {}
        _ => return Err(()),
    }
    match (
        profile.provider.as_deref(),
        profile.compute_data_dir.as_deref(),
        profile.compute_health_addr.as_deref(),
    ) {
        (Some("agent"), Some(_), Some(_)) | (None, None, None) => {}
        _ => return Err(()),
    }
    if profile.provider.as_deref() != Some("agent") && profile.authorized_agents.is_some() {
        return Err(());
    }
    Ok(profile)
}

fn is_safe_authorized_agents(value: &str) -> bool {
    !value.is_empty()
        && value.split(',').all(|entry| {
            let Some((agent_id, fingerprint)) = entry.split_once('=') else {
                return false;
            };
            !agent_id.is_empty()
                && agent_id.len() <= 63
                && agent_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                && fingerprint.len() == 64
                && fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

fn validate_profile_parent_chain(path: &Path, installed: bool) -> Result<(), ()> {
    use std::os::unix::fs::MetadataExt;

    if !installed {
        return Ok(());
    }
    let mut current = path.parent().ok_or(())?;
    loop {
        let metadata = std::fs::symlink_metadata(current).map_err(|_| ())?;
        if !metadata.file_type().is_dir()
            || metadata.mode() & 0o022 != 0
            || (installed && metadata.uid() != 0)
        {
            return Err(());
        }
        if current == Path::new("/") {
            break;
        }
        current = current.parent().ok_or(())?;
    }
    Ok(())
}

fn o3k_group_id() -> Option<u32> {
    std::fs::read_to_string("/etc/group")
        .ok()?
        .lines()
        .find_map(|line| {
            let mut fields = line.split(':');
            (fields.next()? == "o3k")
                .then(|| fields.nth(1)?.parse().ok())
                .flatten()
        })
}

fn is_safe_absolute_path(value: &str) -> bool {
    let path = Path::new(value);
    path.is_absolute()
        && !value.contains(['\n', '\r', '\0'])
        && path
            .components()
            .all(|component| !matches!(component, std::path::Component::ParentDir))
}

fn is_safe_address(value: &str) -> bool {
    value.len() <= 255 && value.parse::<std::net::SocketAddr>().is_ok()
}

/// Reads a testing/sandbox path override. Empty values are ignored; this is
/// the only way doctor can be redirected at a disposable sandbox.
#[must_use]
fn path_override(key: &str) -> Option<PathBuf> {
    match std::env::var(key) {
        Ok(value) if !value.trim().is_empty() => Some(PathBuf::from(value)),
        _ => None,
    }
}

/// Effective uid reported by the portable `geteuid(2)` process identity query.
/// Only a zero effective uid marks root; the function does not read Linux
/// `/proc`.
#[must_use]
pub fn current_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Leniently parses a `KEY=VALUE` shell environment file. Missing files and
/// unparsable lines are ignored; matching single/double quotes around a
/// value are stripped. Values are never logged.
#[must_use]
pub fn parse_env_file(path: &Path) -> BTreeMap<String, String> {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    parse_env_contents(&contents)
}

/// Leniently parses `KEY=VALUE` lines (optionally prefixed with `export `)
/// from already-read text. Unparsable lines are ignored; matching
/// single/double quotes around a value are stripped. Values are never logged.
#[must_use]
pub fn parse_env_contents(contents: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let mut value = value.trim().to_owned();
        if key.is_empty() {
            continue;
        }
        if value.len() >= 2 {
            let bytes = value.as_bytes();
            let (first, last) = (bytes[0], bytes[value.len() - 1]);
            if (first == b'\'' && last == b'\'') || (first == b'"' && last == b'"') {
                value = value[1..value.len() - 1].to_owned();
            }
        }
        map.insert(key.to_owned(), value);
    }
    map
}

/// Installed control-plane configuration is security-sensitive profile input.
/// Unlike the general-purpose parser above, doctor must reject malformed or
/// ambiguous files instead of silently falling back to SQLite defaults.
fn valid_env_contents(contents: &str) -> bool {
    let mut keys = std::collections::BTreeSet::new();
    let mut database_backend = None;
    let mut database_url = None;
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, raw_value)) = line.split_once('=') else {
            return false;
        };
        let key = key.trim();
        if key.is_empty()
            || !key.bytes().enumerate().all(|(index, byte)| {
                byte == b'_'
                    || byte.is_ascii_alphanumeric() && (index > 0 || !byte.is_ascii_digit())
            })
            || raw_value.contains('\0')
        {
            return false;
        }
        if matches!(key, "O3K_DATABASE_BACKEND" | "O3K_DATABASE_URL") && !keys.insert(key) {
            return false;
        }
        let value = raw_value.trim();
        if value.starts_with(['\'', '"'])
            && (value.len() < 2 || value.as_bytes()[0] != value.as_bytes()[value.len() - 1])
        {
            return false;
        }
        let unquoted = value
            .strip_prefix('\'')
            .and_then(|value| value.strip_suffix('\''))
            .or_else(|| {
                value
                    .strip_prefix('"')
                    .and_then(|value| value.strip_suffix('"'))
            })
            .unwrap_or(value);
        match key {
            "O3K_DATABASE_BACKEND" => database_backend = Some(unquoted.to_ascii_lowercase()),
            "O3K_DATABASE_URL" => database_url = Some(unquoted.to_owned()),
            _ => {}
        }
    }
    match (database_backend.as_deref(), database_url.as_deref()) {
        (Some("postgres" | "postgresql"), Some(url)) => {
            url.starts_with("postgres://") || url.starts_with("postgresql://")
        }
        (Some("postgres" | "postgresql"), None) => false,
        (Some("sqlite"), Some(url)) => {
            !url.starts_with("postgres://") && !url.starts_with("postgresql://")
        }
        (Some("sqlite"), None) => true,
        (Some(_), _) | (None, _) => false,
    }
}

/// Strips newlines and bounds the length of an error message so it stays a
/// short, single-line sanitized description suitable for output.
#[must_use]
pub fn sanitize_error(message: &str) -> String {
    let single_line = message.replace(['\r', '\n'], " ");
    if single_line.len() <= 200 {
        single_line
    } else {
        let mut truncated = single_line.chars().take(197).collect::<String>();
        truncated.push_str("...");
        truncated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployment_mode_default_is_systemd() {
        assert_eq!(DeploymentMode::default(), DeploymentMode::Systemd);
    }

    #[test]
    fn parse_env_contents_handles_exports_quotes_comments() {
        let text = r#"
            # comment
            export O3K_KEY_1="value1"
            O3K_KEY_2='value2'
            O3K_KEY_3=value3
            export EMPTY_VAL=
            INVALID_LINE
        "#;
        let map = parse_env_contents(text);
        assert_eq!(map.get("O3K_KEY_1").map(String::as_str), Some("value1"));
        assert_eq!(map.get("O3K_KEY_2").map(String::as_str), Some("value2"));
        assert_eq!(map.get("O3K_KEY_3").map(String::as_str), Some("value3"));
        assert_eq!(map.get("EMPTY_VAL").map(String::as_str), Some(""));
    }

    #[test]
    fn doctor_profile_config_validation_rejects_malformed_and_accepts_explicit_profiles() {
        assert!(valid_env_contents(
            "O3K_DATABASE_BACKEND=postgres\nO3K_DATABASE_URL=postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k\n"
        ));
        assert!(valid_env_contents("O3K_DATABASE_BACKEND=sqlite\n"));
        assert!(!valid_env_contents("O3K_DATABASE_BACKEND=postgres\n"));
        assert!(!valid_env_contents(
            "O3K_DATABASE_BACKEND=sqlite\nO3K_DATABASE_URL=postgresql://o3k@localhost/o3k\n"
        ));
        assert!(!valid_env_contents("O3K_DATABASE_BACKEND='postgres\n"));
        assert!(!valid_env_contents(
            "O3K_DATABASE_BACKEND=postgres\nO3K_DATABASE_BACKEND=sqlite\n"
        ));
    }

    #[test]
    fn doctor_projection_requires_explicit_safe_profile_and_exact_mode()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let path = directory.path().join(DOCTOR_PROFILE_FILE);
        let write_profile = |contents: &[u8], mode: u32| -> std::io::Result<()> {
            std::fs::write(&path, contents)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
        };
        let valid = br#"{"format":"o3k-doctor-profile-v1","database_backend":"postgres","database_url":"postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k","data_dir":"/var/lib/o3k","listen_addr":"127.0.0.1:18080","provider":"agent","compute_data_dir":"/var/lib/o3k/compute","compute_health_addr":"127.0.0.1:9100"}"#;
        write_profile(valid, 0o640)?;
        assert!(read_doctor_profile(&path, false).is_ok());

        write_profile(valid, 0o600)?;
        assert!(read_doctor_profile(&path, false).is_ok());

        write_profile(
            br#"{"format":"o3k-doctor-profile-v1","database_backend":"sqlite","data_dir":"/var/lib/o3k","listen_addr":"127.0.0.1:8080","compute_data_dir":"/var/lib/o3k/compute"}"#,
            0o640,
        )?;
        assert!(read_doctor_profile(&path, false).is_err());

        write_profile(valid, 0o644)?;
        assert!(read_doctor_profile(&path, false).is_err());
        write_profile(
            br#"{"format":"o3k-doctor-profile-v1","database_backend":"sqlite","data_dir":"/var/lib/o3k","listen_addr":"http://user@127.0.0.1:8080/path"}"#,
            0o640,
        )?;
        assert!(read_doctor_profile(&path, false).is_err());
        write_profile(b"{malformed", 0o640)?;
        assert!(read_doctor_profile(&path, false).is_err());
        write_profile(
            br#"{"format":"o3k-doctor-profile-v1","database_backend":"postgres","database_url":"postgresql://o3k:secret@localhost/o3k","data_dir":"/var/lib/o3k","listen_addr":"127.0.0.1:18080"}"#,
            0o640,
        )?;
        assert!(read_doctor_profile(&path, false).is_err());
        write_profile(
            br#"{"format":"o3k-doctor-profile-v1","database_backend":"sqlite","database_url":"postgresql://o3k@%2Fvar%2Frun%2Fpostgresql/o3k","data_dir":"/var/lib/o3k","listen_addr":"127.0.0.1:8080"}"#,
            0o640,
        )?;
        assert!(read_doctor_profile(&path, false).is_err());
        write_profile(
            br#"{"format":"o3k-doctor-profile-v1","database_backend":"sqlite","database_url":null,"data_dir":"/var/lib/o3k","listen_addr":"127.0.0.1:8080"}"#,
            0o640,
        )?;
        assert!(read_doctor_profile(&path, false).is_err());
        write_profile(
            br#"{"format":"o3k-doctor-profile-v1","format":"o3k-doctor-profile-v1","database_backend":"sqlite","data_dir":"/var/lib/o3k","listen_addr":"127.0.0.1:8080"}"#,
            0o640,
        )?;
        assert!(read_doctor_profile(&path, false).is_err());
        std::fs::remove_file(&path)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(directory.path().join("absent"), &path)?;
        assert!(read_doctor_profile(&path, false).is_err());
        Ok(())
    }

    #[test]
    fn doctor_projection_clears_stale_optional_environment_fields() {
        let mut env = BTreeMap::from([
            ("O3K_DATABASE_BACKEND".to_owned(), "postgres".to_owned()),
            ("O3K_DATABASE_URL".to_owned(), "secret".to_owned()),
            ("O3K_DATA_DIR".to_owned(), "/old".to_owned()),
            ("O3K_LISTEN_ADDR".to_owned(), "127.0.0.1:9".to_owned()),
            ("O3K_PROVIDER".to_owned(), "agent".to_owned()),
            ("O3K_COMPUTE_DATA_DIR".to_owned(), "/old/compute".to_owned()),
            (
                "O3K_COMPUTE_HEALTH_ADDR".to_owned(),
                "127.0.0.1:9".to_owned(),
            ),
            (
                "O3K_COMPUTE_AUTHORIZED_AGENTS".to_owned(),
                "old-agent=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_owned(),
            ),
        ]);
        let profile = DoctorProfile {
            format: "o3k-doctor-profile-v1".to_owned(),
            database_backend: "sqlite".to_owned(),
            database_url: None,
            data_dir: "/var/lib/o3k".to_owned(),
            listen_addr: "127.0.0.1:8080".to_owned(),
            provider: None,
            compute_data_dir: None,
            compute_health_addr: None,
            authorized_agents: None,
        };
        apply_doctor_profile(&mut env, &profile);
        assert_eq!(
            env.get("O3K_DATABASE_BACKEND").map(String::as_str),
            Some("sqlite")
        );
        assert_eq!(
            env.get("O3K_DATA_DIR").map(String::as_str),
            Some("/var/lib/o3k")
        );
        assert!(!env.contains_key("O3K_DATABASE_URL"));
        assert!(!env.contains_key("O3K_PROVIDER"));
        assert!(!env.contains_key("O3K_COMPUTE_DATA_DIR"));
        assert!(!env.contains_key("O3K_COMPUTE_HEALTH_ADDR"));
        assert!(!env.contains_key("O3K_COMPUTE_AUTHORIZED_AGENTS"));
    }

    #[test]
    fn doctor_projection_accepts_only_public_agent_identity_pairs() {
        assert!(is_safe_authorized_agents(
            "compute-agent=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
        assert!(is_safe_authorized_agents(
            "compute-agent=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,edge_1=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        ));
        for invalid in [
            "",
            "compute-agent",
            "compute-agent=short",
            "compute-agent=gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
            "compute agent=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "compute-agent=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,",
        ] {
            assert!(!is_safe_authorized_agents(invalid), "accepted {invalid:?}");
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_current_euid_matches_rustix_effective_uid() {
        let real_uid = rustix::process::getuid().as_raw();
        let effective_uid = rustix::process::geteuid().as_raw();
        let reported_uid = current_euid();
        assert_eq!(
            reported_uid, effective_uid,
            "current_euid must report the effective uid (real {real_uid}, effective {effective_uid})"
        );
        if real_uid != effective_uid {
            assert_ne!(
                reported_uid, real_uid,
                "current_euid must not fall back to the real uid"
            );
        }
        // Root gating consumes this helper, so the effective identity used by
        // callers must agree with the same predicate.
        assert_eq!(
            reported_uid == 0,
            effective_uid == 0,
            "root gating must follow the effective uid"
        );
    }

    #[test]
    fn sanitize_error_truncates_long_strings_and_strips_newlines() {
        let msg = "line1\nline2\rline3";
        assert_eq!(sanitize_error(msg), "line1 line2 line3");

        let long = "a".repeat(300);
        let sanitized = sanitize_error(&long);
        assert_eq!(sanitized.len(), 200);
        assert!(sanitized.ends_with("..."));
    }
}
