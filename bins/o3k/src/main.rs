use clap::{Parser, Subcommand};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use o3k::upgrade::engine::{UpgradeArgs, UpgradeOutcome, run_rollback, run_upgrade};
use o3k::upgrade::output::{UpgradeJson, UpgradeStatus};
use o3k::upgrade::runner::SystemUpgradeIo;
use o3k::{Context, ReleaseVersion, SqlxDoctorDb, SystemExec, SystemHttpClient, native_cli};

mod health;

#[derive(Parser)]
#[command(name = "o3k", version, about = "O3K operator and cloud-user CLI", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run read-only installation diagnostics
    Doctor {
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Query the running control plane without taking the offline doctor lock
    Health {
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Print the binary and installed release versions
    Version,
    /// Initialize authenticated C1 recovery metadata during installation
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    InstallationProvision {
        #[arg(long)]
        policy: std::path::PathBuf,
        #[arg(long)]
        state: std::path::PathBuf,
        #[arg(long)]
        trust: std::path::PathBuf,
        /// new-install (default) or legacy-migration with the thorough
        /// legacy-evidence absence check
        #[arg(long, default_value = "new-install")]
        mode: String,
    },
    /// Create installation-local trust for a fresh authenticated EA install
    /// (root-only; never creates C1 recovery authority)
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    InstallationLocalProvision {
        #[arg(long)]
        data_root: Option<std::path::PathBuf>,
    },
    /// Verify the existing installation-local identity (root-only installer check)
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    InstallationLocalVerify {
        #[arg(long)]
        data_root: Option<std::path::PathBuf>,
    },
    /// Create per-installation recovery directories and emit the unsigned,
    /// non-secret provisioning descriptor for the offline signer (root-only)
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    RecoveryProvisionPrepare {
        #[arg(long)]
        data_root: Option<std::path::PathBuf>,
        #[arg(long, default_value = "sqlite")]
        backend: String,
    },
    /// Install a root-signed, monotonic recovery revocation update
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    RecoveryTrustUpdate {
        #[arg(long)]
        policy: std::path::PathBuf,
        #[arg(long)]
        trust: std::path::PathBuf,
    },
    /// Persist an offline journal-authority-signed recovery designation
    /// before any target mutation (root-only; never opens the store)
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    RecoveryDesignate {
        #[arg(long)]
        state: std::path::PathBuf,
    },
    /// Persist an offline journal-authority-signed RELEASED disposition
    /// (root-only; fails closed until accepted terminal evidence exists)
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    RecoveryRelease {
        #[arg(long)]
        state: std::path::PathBuf,
    },
    /// Persist a C1.1 authenticated installation-policy/trust re-anchor and
    /// journal checkpoint (root-only installer operation; grants no
    /// activation, never clears quarantine, and accepts no new CLI authority)
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    RecoveryReanchor {
        #[arg(long)]
        reanchor: std::path::PathBuf,
        #[arg(long)]
        checkpoint: Option<std::path::PathBuf>,
        #[arg(long)]
        policy: std::path::PathBuf,
        #[arg(long)]
        trust: std::path::PathBuf,
        #[arg(long)]
        revalidation: Option<std::path::PathBuf>,
        #[arg(long)]
        custody_record: Option<std::path::PathBuf>,
    },
    /// Publish an offline-signed v1-to-v2 installation-policy migration
    /// (root-only; no signing authority or restore-target mutation)
    #[cfg(all(target_os = "linux", feature = "a10-process-test-hooks"))]
    #[command(hide = true)]
    RecoveryMigrateV2 {
        #[arg(long)]
        policy: std::path::PathBuf,
        #[arg(long)]
        event: std::path::PathBuf,
        #[arg(long)]
        manifest: std::path::PathBuf,
        #[arg(long)]
        artifact: std::path::PathBuf,
        #[arg(long)]
        release_digests: std::path::PathBuf,
        #[arg(long)]
        release_signature: std::path::PathBuf,
        #[arg(long)]
        source_manifest: std::path::PathBuf,
        #[arg(long)]
        source_release_digests: std::path::PathBuf,
        #[arg(long)]
        source_release_signature: std::path::PathBuf,
    },
    /// Upgrade the installation
    Upgrade {
        /// Target release version (e.g. v0.4.0)
        #[arg(long)]
        to: Option<String>,
        /// Check preflight only (no mutation)
        #[arg(long)]
        check: bool,
        /// Skip confirmation prompts
        #[arg(short, long)]
        yes: bool,
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Restore the previous release
    Rollback {
        /// Skip confirmation prompts
        #[arg(short, long)]
        yes: bool,
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Native API service operations
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Native API resource-type operations
    ResourceType {
        #[command(subcommand)]
        action: ResourceTypeAction,
    },
    /// Native API generic resource operations
    Resource {
        #[command(subcommand)]
        action: ResourceAction,
    },
    /// Initialize the canonical Cloud Kernel and selected CloudProfile.
    Init {
        #[arg(long)]
        profile_id: Option<String>,
        #[arg(long)]
        agent_id: Option<String>,
    },
    /// Enroll a prepared execution host with a single-use bootstrap grant.
    Join {
        /// Enrollment token. Prefer O3K_ENROLLMENT_TOKEN_FILE on shared hosts:
        /// a token passed on argv is visible in /proc/<pid>/cmdline.
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        agent_id: String,
        #[arg(long)]
        agent_epoch: String,
        #[arg(long)]
        certificate: std::path::PathBuf,
        /// Loopback TLS endpoint reached through an authenticated SSH tunnel.
        #[arg(long)]
        enrollment_endpoint: Option<String>,
        /// Installation-local CA used to authenticate the enrollment listener.
        #[arg(long)]
        enrollment_ca: Option<std::path::PathBuf>,
        /// Host-local private key output path (created mode 0600).
        #[arg(long)]
        private_key: Option<std::path::PathBuf>,
        #[arg(long)]
        region: Option<String>,
        #[arg(long)]
        availability_domain: Option<String>,
        #[arg(long)]
        failure_domain_id: Option<String>,
        #[arg(long, default_value_t = 0)]
        vcpus: u64,
        #[arg(long, default_value_t = 0)]
        memory_mb: u64,
        #[arg(long, default_value_t = 0)]
        disk_gb: u64,
    },
    /// One-time Early Access initial operator bootstrap (root-only, local)
    #[cfg(target_os = "linux")]
    Bootstrap {
        #[command(subcommand)]
        action: BootstrapAction,
    },
    /// ADR-0194 remote enrollment credential authority (root-only, local).
    EnrollmentCredential {
        #[command(subcommand)]
        action: EnrollmentCredentialAction,
    },
    /// ADR-0194 remote enrollment: init/issue over validated HTTPS and mTLS
    /// join from the target host, erasing the credential after success.
    EnrollRemote {
        /// Controller management endpoint (https://host:9443); an https
        /// configuration never falls back to plaintext.
        #[arg(long)]
        controller: String,
        /// Mode-0600 file holding the per-attempt bootstrap credential.
        #[arg(long)]
        credential_file: std::path::PathBuf,
        #[arg(long)]
        agent_id: String,
        #[arg(long)]
        agent_epoch: String,
        /// Existing caller-owned directory receiving the enrollment identity.
        #[arg(long)]
        out_dir: std::path::PathBuf,
        /// PEM CA pinning the controller's TLS server certificate (required).
        #[arg(long)]
        server_ca_file: std::path::PathBuf,
        #[arg(long, default_value_t = 1)]
        vcpus: u64,
        #[arg(long, default_value_t = 1024)]
        memory_mb: u64,
        #[arg(long, default_value_t = 10)]
        disk_gb: u64,
    },
    /// Signed backup artifacts (PP.6): capture and stage an encrypted artifact,
    /// then publish it after detached offline Ed25519 signing and verification
    #[cfg(target_os = "linux")]
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
    /// Validate an authenticated artifact and an explicitly selected fresh target
    #[cfg(target_os = "linux")]
    Restore {
        #[command(subcommand)]
        command: RestoreCommand,
    },
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
enum BootstrapAction {
    /// Bootstrap the one-time Early Access installation operator
    Operator {
        /// Display name for the new dedicated operator principal
        #[arg(long)]
        operator_name: String,
        /// Explicit idempotency key retained across unknown-outcome retries
        #[arg(long)]
        request_id: String,
        /// New root-owned mode-0600 file that receives the disclosed password
        #[arg(long)]
        secret_out: std::path::PathBuf,
        /// Native API base URL (default: O3K_API_URL or loopback default)
        #[arg(long)]
        api_url: Option<String>,
    },
}

#[derive(Subcommand)]
enum EnrollmentCredentialAction {
    /// Create a per-attempt installation-scoped bootstrap credential and
    /// write it once to an explicitly selected mode-0600 file (root-only).
    Create {
        #[arg(long)]
        agent_id: Option<String>,
        #[arg(long)]
        agent_epoch: Option<String>,
        /// Optional pin to one exact CSR fingerprint.
        #[arg(long)]
        csr_sha256: Option<String>,
        #[arg(long)]
        ttl_seconds: Option<u64>,
        /// Mode-0600 output file receiving the credential.
        #[arg(long)]
        out: std::path::PathBuf,
        #[arg(long)]
        api_url: Option<String>,
    },
    /// Revoke every outstanding credential for the host tuple and issue a new
    /// one through the same operator authority (root-only).
    Rotate {
        #[arg(long)]
        agent_id: String,
        #[arg(long)]
        agent_epoch: String,
        #[arg(long)]
        csr_sha256: Option<String>,
        #[arg(long)]
        ttl_seconds: Option<u64>,
        #[arg(long)]
        out: std::path::PathBuf,
        #[arg(long)]
        api_url: Option<String>,
    },
    /// Revoke one credential; later init/issue with it is denied and its
    /// pre-provider grants become revoked (root-only).
    Revoke {
        #[arg(long)]
        credential_id: String,
        #[arg(long)]
        api_url: Option<String>,
    },
}

#[derive(Subcommand)]
enum BackupCommand {
    /// Capture an authenticated backup artifact. The command holds the
    /// exclusive store lock and interrupt marker while it waits (in-process,
    /// bounded) for the custodian to place signing-response.json, then
    /// publishes the signed artifact. Re-run the same operation id only to
    /// recover after a crash (offline custody)
    Create {
        /// Absolute destination directory for the backup artifact
        #[arg(long)]
        destination: std::path::PathBuf,
        /// Durable identity of this backup operation
        #[arg(long)]
        operation_id: uuid::Uuid,
    },
    /// Verify an authenticated backup artifact against the installed release
    Verify {
        /// Absolute path to the authenticated backup artifact
        #[arg(long)]
        artifact: std::path::PathBuf,
    },
}

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
enum RestoreCommand {
    /// Non-destructive fresh-host recovery preflight; never authorizes activation
    Preflight {
        #[arg(long)]
        artifact: std::path::PathBuf,
        #[arg(long)]
        target: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
enum ServiceAction {
    /// List registered services
    List,
    /// Show service details
    Show { id: String },
}

#[derive(Subcommand)]
enum ResourceTypeAction {
    /// List known resource types
    List,
}

#[derive(Subcommand)]
enum ResourceAction {
    /// List resources of a type (namespace:type)
    List { resource_type: String },
    /// Show a specific resource
    Show { resource_type: String, id: String },
    /// Create a resource from a JSON file
    Create {
        resource_type: String,
        file: std::path::PathBuf,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Delete a resource
    Delete {
        resource_type: String,
        id: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

fn main() -> ExitCode {
    dispatch(Cli::parse())
}

#[cfg(not(target_os = "linux"))]
enum NonLinuxOperatorCommand {
    Doctor { json: bool },
    Upgrade,
    Rollback,
    EnrollmentCredential,
}

#[cfg(not(target_os = "linux"))]
impl NonLinuxOperatorCommand {
    fn name(&self) -> &'static str {
        match self {
            Self::Doctor { .. } => "doctor",
            Self::Upgrade => "upgrade",
            Self::Rollback => "rollback",
            Self::EnrollmentCredential => "enrollment-credential",
        }
    }

    fn refuse(self) -> ExitCode {
        let reason = deny_non_linux_operator(self.name())
            .err()
            .unwrap_or_else(|| format!("{} requires Linux host support", self.name()));
        match self {
            Self::Doctor { json } => doctor_access_denied(json, &reason),
            Self::Upgrade => {
                eprintln!("o3k upgrade: {reason}");
                ExitCode::from(1)
            }
            Self::Rollback => {
                eprintln!("o3k rollback: {reason}");
                ExitCode::from(1)
            }
            Self::EnrollmentCredential => handle_result(Err(reason)),
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn non_linux_operator_command(cli: &Cli) -> Option<NonLinuxOperatorCommand> {
    match &cli.command {
        Commands::Doctor { json } => Some(NonLinuxOperatorCommand::Doctor { json: *json }),
        Commands::Upgrade { .. } => Some(NonLinuxOperatorCommand::Upgrade),
        Commands::Rollback { .. } => Some(NonLinuxOperatorCommand::Rollback),
        Commands::EnrollmentCredential { .. } => {
            Some(NonLinuxOperatorCommand::EnrollmentCredential)
        }
        _ => None,
    }
}

fn dispatch(cli: Cli) -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    if let Some(operator) = non_linux_operator_command(&cli) {
        return operator.refuse();
    }

    match cli.command {
        Commands::Doctor { json } => run_doctor(json),
        Commands::Health { json } => health::run(json),
        Commands::Version => run_version(),
        #[cfg(target_os = "linux")]
        Commands::InstallationProvision {
            policy,
            state,
            trust,
            mode,
        } => {
            if !require_non_ea_recovery_profile("installation provisioning") {
                return ExitCode::from(1);
            }
            // This root-only installer command publishes the first
            // authenticated selector. The selector cannot be required before
            // its signed inputs have been verified and provisioned.
            let Some(mode) = o3k::recovery_provision::ProvisionMode::parse(&mode) else {
                eprintln!("invalid installation provision mode: {mode}");
                return ExitCode::from(2);
            };
            match o3k::recovery_provision::provision_with_mode(&policy, &state, &trust, mode) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("installation provisioning failed: {error}");
                    ExitCode::from(1)
                }
            }
        }
        #[cfg(target_os = "linux")]
        Commands::InstallationLocalProvision { data_root } => {
            let data_root = data_root.unwrap_or_else(|| Path::new("/var/lib/o3k").to_path_buf());
            match o3k::ea_installation::provision(&data_root) {
                Ok(()) => ExitCode::SUCCESS,
                Err(reason) => {
                    eprintln!("Early Access installation trust provisioning failed: {reason}");
                    ExitCode::from(1)
                }
            }
        }
        #[cfg(target_os = "linux")]
        Commands::InstallationLocalVerify { data_root } => {
            let data_root = data_root.unwrap_or_else(|| Path::new("/var/lib/o3k").to_path_buf());
            match o3k::ea_installation::verify_startup(&data_root, Some("postgresql")) {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => {
                    eprintln!("Early Access installation identity is not selected");
                    ExitCode::from(1)
                }
                Err(reason) => {
                    eprintln!("Early Access installation identity verification failed: {reason}");
                    ExitCode::from(1)
                }
            }
        }
        #[cfg(target_os = "linux")]
        Commands::RecoveryProvisionPrepare { data_root, backend } => {
            if !require_non_ea_recovery_profile("recovery provisioning") {
                return ExitCode::from(1);
            }
            // This is the root-only first-install bootstrap that creates the
            // protected selector paths themselves. Requiring an installed
            // selector here makes a C1 release impossible to provision: the
            // selector cannot exist until this command has created its bound
            // directories. `prepare` authenticates the installed release and
            // refuses pre-existing recovery contents, so it cannot be used to
            // bypass an existing installation's selector.
            let data_root = data_root.unwrap_or_else(|| Path::new("/var/lib/o3k").to_path_buf());
            match o3k::recovery_prepare::prepare(&data_root, &backend) {
                Ok(descriptor) => match serde_json::to_string(&descriptor) {
                    Ok(line) => {
                        println!("{line}");
                        ExitCode::SUCCESS
                    }
                    Err(_) => ExitCode::from(3),
                },
                Err(o3k::recovery_prepare::PrepareError::NotRoot) => {
                    eprintln!("recovery provisioning preparation requires root");
                    ExitCode::from(2)
                }
                Err(error) => {
                    eprintln!("recovery provisioning preparation failed: {error}");
                    ExitCode::from(1)
                }
            }
        }
        #[cfg(target_os = "linux")]
        Commands::RecoveryTrustUpdate { policy, trust } => {
            if !require_non_ea_recovery_profile("recovery trust update") {
                return ExitCode::from(1);
            }
            // Trust maintenance can be required precisely because the
            // installed generation denies operational admission. The updater
            // independently authenticates policy/trust, locks the data root,
            // and performs its protected compare-and-swap without opening the
            // canonical store.
            match o3k::recovery_trust_update::update(&policy, &trust) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("recovery trust update failed: {error}");
                    ExitCode::from(1)
                }
            }
        }
        #[cfg(target_os = "linux")]
        Commands::RecoveryDesignate { state } => {
            if !require_maintenance_selector() {
                return ExitCode::from(1);
            }
            let installed = match o3k::recovery_installation::InstalledRecovery::load(Path::new(
                "/var/lib/o3k",
            )) {
                Ok(installed) => installed,
                Err(reason) => {
                    eprintln!("recovery designation rejected: {reason}");
                    return ExitCode::from(2);
                }
            };
            let signed = match std::fs::read(&state) {
                Ok(bytes) => bytes,
                Err(error) => {
                    eprintln!("recovery designation state is unreadable: {error}");
                    return ExitCode::from(2);
                }
            };
            match installed.persist_designation(&signed) {
                Ok(()) => ExitCode::SUCCESS,
                Err(reason) => {
                    eprintln!("recovery designation failed: {reason}");
                    ExitCode::from(1)
                }
            }
        }
        #[cfg(target_os = "linux")]
        Commands::RecoveryRelease { state } => {
            if !require_maintenance_selector() {
                return ExitCode::from(1);
            }
            let installed = match o3k::recovery_installation::InstalledRecovery::load(Path::new(
                "/var/lib/o3k",
            )) {
                Ok(installed) => installed,
                Err(reason) => {
                    eprintln!("recovery release rejected: {reason}");
                    return ExitCode::from(2);
                }
            };
            let signed = match std::fs::read(&state) {
                Ok(bytes) => bytes,
                Err(error) => {
                    eprintln!("recovery release state is unreadable: {error}");
                    return ExitCode::from(2);
                }
            };
            match installed.persist_release(&signed) {
                Ok(()) => ExitCode::SUCCESS,
                Err(reason) => {
                    eprintln!("recovery release failed: {reason}");
                    ExitCode::from(1)
                }
            }
        }
        #[cfg(target_os = "linux")]
        Commands::RecoveryReanchor {
            reanchor,
            checkpoint,
            policy,
            trust,
            revalidation,
            custody_record,
        } => {
            if !require_non_ea_recovery_profile("recovery re-anchor") {
                return ExitCode::from(1);
            }
            // The plan builder authenticates a complete generation and
            // verifies the signed R/C against the durable prior bytes for an
            // exact-forward resume; a full operational selector check here
            // would deny designated/released installations that require this
            // maintenance operation. This path opens no store and grants no
            // operational readiness.
            let installed = match o3k::recovery_installation::InstalledRecovery::load_partial(
                Path::new("/var/lib/o3k"),
            ) {
                Ok(installed) => installed,
                Err(reason) => {
                    eprintln!("recovery rotation rejected: {reason}");
                    return ExitCode::from(2);
                }
            };
            let read_input =
                |path: &std::path::PathBuf, label: &str| -> Result<Vec<u8>, ExitCode> {
                    std::fs::read(path).map_err(|error| {
                        eprintln!("recovery rotation {label} is unreadable: {error}");
                        ExitCode::from(2)
                    })
                };
            let signed_reanchor = match read_input(&reanchor, "re-anchor record") {
                Ok(bytes) => bytes,
                Err(code) => return code,
            };
            let signed_checkpoint = match &checkpoint {
                Some(path) => match read_input(path, "checkpoint") {
                    Ok(bytes) => Some(bytes),
                    Err(code) => return code,
                },
                None => None,
            };
            let new_policy = match read_input(&policy, "installation policy") {
                Ok(bytes) => bytes,
                Err(code) => return code,
            };
            let new_trust_bundle = match read_input(&trust, "recovery trust bundle") {
                Ok(bytes) => bytes,
                Err(code) => return code,
            };
            let signed_revalidation = match &revalidation {
                Some(path) => match read_input(path, "revalidation evidence") {
                    Ok(bytes) => Some(bytes),
                    Err(code) => return code,
                },
                None => None,
            };
            let custody_record = match &custody_record {
                Some(path) => match read_input(path, "custody record") {
                    Ok(bytes) => Some(bytes),
                    Err(code) => return code,
                },
                None => None,
            };
            let inputs = o3k::recovery_reanchor::RotationInputs {
                signed_reanchor,
                signed_checkpoint,
                new_policy,
                new_trust_bundle,
                signed_revalidation,
                custody_record,
            };
            match o3k::recovery_reanchor::rotate(&installed, &inputs) {
                Ok(()) => ExitCode::SUCCESS,
                Err(reason) => {
                    eprintln!("recovery rotation failed: {reason}");
                    ExitCode::from(1)
                }
            }
        }
        #[cfg(all(target_os = "linux", feature = "a10-process-test-hooks"))]
        Commands::RecoveryMigrateV2 {
            policy,
            event,
            manifest,
            artifact,
            release_digests,
            release_signature,
            source_manifest,
            source_release_digests,
            source_release_signature,
        } => {
            if !require_non_ea_recovery_profile("recovery policy migration") {
                return ExitCode::from(1);
            }
            let inputs = o3k::recovery_migration_publisher::MigrationInputs {
                policy_v2: &policy,
                migration_event: &event,
                release_manifest_v2: &manifest,
                candidate_artifact: &artifact,
                release_digests: &release_digests,
                release_signature: &release_signature,
                source_manifest: &source_manifest,
                source_release_digests: &source_release_digests,
                source_release_signature: &source_release_signature,
            };
            match o3k::recovery_migration_publisher::publish_v2(&inputs) {
                Ok(position) => {
                    println!("{position:?}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("installation policy migration failed: {error}");
                    ExitCode::from(1)
                }
            }
        }
        Commands::Upgrade {
            to,
            check,
            yes,
            json,
        } => {
            let requested = to
                .as_deref()
                .map(|v| {
                    v.parse::<ReleaseVersion>()
                        .map_err(|e| format!("invalid version '{v}': {e}"))
                })
                .transpose();
            match requested {
                Ok(r) => run_upgrade_cli(r, check, yes, json),
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::Rollback { yes: _, json } => run_rollback_cli(json),
        Commands::Service { action } => match action {
            ServiceAction::List => handle_result(native_cli::list_services()),
            ServiceAction::Show { id } => handle_result(native_cli::show_service(&id)),
        },
        Commands::ResourceType { action } => match action {
            ResourceTypeAction::List => handle_result(native_cli::list_resource_types()),
        },
        Commands::Resource { action } => match action {
            ResourceAction::List { resource_type } => {
                handle_result(native_cli::list_resources(&resource_type))
            }
            ResourceAction::Show { resource_type, id } => {
                handle_result(native_cli::show_resource(&resource_type, &id))
            }
            ResourceAction::Create {
                resource_type,
                file,
                idempotency_key,
            } => handle_result(native_cli::create_resource(
                &resource_type,
                &file,
                idempotency_key.as_deref(),
            )),
            ResourceAction::Delete {
                resource_type,
                id,
                idempotency_key,
            } => handle_result(native_cli::delete_resource(
                &resource_type,
                &id,
                idempotency_key.as_deref(),
            )),
        },
        Commands::Init {
            profile_id,
            agent_id,
        } => handle_result(native_cli::init(profile_id.as_deref(), agent_id.as_deref())),
        Commands::Join {
            token,
            agent_id,
            agent_epoch,
            certificate,
            enrollment_endpoint,
            enrollment_ca,
            private_key,
            region,
            availability_domain,
            failure_domain_id,
            vcpus,
            memory_mb,
            disk_gb,
        } => handle_result((|| {
            if let Some(endpoint) = enrollment_endpoint.as_deref() {
                let ca = enrollment_ca
                    .as_deref()
                    .ok_or("--enrollment-ca is required with --enrollment-endpoint")?;
                let key = private_key
                    .as_deref()
                    .ok_or("--private-key is required with --enrollment-endpoint")?;
                native_cli::enroll_host(
                    token.as_deref(),
                    &agent_id,
                    &agent_epoch,
                    endpoint,
                    ca,
                    key,
                    &certificate,
                )?;
            }
            native_cli::join(
                token.as_deref(),
                &agent_id,
                &agent_epoch,
                &certificate,
                region.as_deref(),
                availability_domain.as_deref(),
                failure_domain_id.as_deref(),
                vcpus,
                memory_mb,
                disk_gb,
            )
        })()),
        #[cfg(target_os = "linux")]
        Commands::Bootstrap { action } => match action {
            BootstrapAction::Operator {
                operator_name,
                request_id,
                secret_out,
                api_url,
            } => handle_result(o3k::bootstrap_cli::bootstrap_operator(
                &operator_name,
                &request_id,
                &secret_out,
                api_url.as_deref(),
            )),
        },
        Commands::EnrollmentCredential { action } => match action {
            EnrollmentCredentialAction::Create {
                agent_id,
                agent_epoch,
                csr_sha256,
                ttl_seconds,
                out,
                api_url,
            } => handle_result(o3k::remote_enrollment_cli::credential_create(
                api_url.as_deref(),
                agent_id.as_deref(),
                agent_epoch.as_deref(),
                csr_sha256.as_deref(),
                ttl_seconds,
                &out,
            )),
            EnrollmentCredentialAction::Rotate {
                agent_id,
                agent_epoch,
                csr_sha256,
                ttl_seconds,
                out,
                api_url,
            } => handle_result(o3k::remote_enrollment_cli::credential_rotate(
                api_url.as_deref(),
                &agent_id,
                &agent_epoch,
                csr_sha256.as_deref(),
                ttl_seconds,
                &out,
            )),
            EnrollmentCredentialAction::Revoke {
                credential_id,
                api_url,
            } => handle_result(o3k::remote_enrollment_cli::credential_revoke(
                api_url.as_deref(),
                &credential_id,
            )),
        },
        Commands::EnrollRemote {
            controller,
            credential_file,
            agent_id,
            agent_epoch,
            out_dir,
            server_ca_file,
            vcpus,
            memory_mb,
            disk_gb,
        } => handle_result(o3k::remote_enrollment_cli::enroll_remote(
            &controller,
            &credential_file,
            &agent_id,
            &agent_epoch,
            &out_dir,
            &server_ca_file,
            vcpus,
            memory_mb,
            disk_gb,
        )),
        #[cfg(target_os = "linux")]
        Commands::Restore { command } => match command {
            RestoreCommand::Preflight { artifact, target } => {
                if !require_selector_if_installed() {
                    return ExitCode::from(1);
                }
                o3k::restore_preflight::run_restore_preflight(
                    &o3k::restore_preflight::RestorePreflightArgs { artifact, target },
                )
            }
        },
        #[cfg(target_os = "linux")]
        Commands::Backup { command } => match command {
            BackupCommand::Create {
                destination,
                operation_id,
            } => {
                if o3k::backup_create::validate_destination(&destination).is_ok()
                    && !require_selector_if_installed()
                {
                    return ExitCode::from(1);
                }
                o3k::backup_create::run_backup_create(&o3k::backup_create::BackupCreateArgs {
                    destination,
                    operation_id,
                })
            }
            BackupCommand::Verify { artifact } => {
                if !require_selector_if_installed() {
                    return ExitCode::from(1);
                }
                o3k::backup_verify::run_backup_verify(&o3k::backup_verify::BackupVerifyArgs {
                    artifact,
                })
            }
        },
    }
}

#[cfg(not(target_os = "linux"))]
fn deny_non_linux_operator(command: &str) -> Result<(), String> {
    Err(format!(
        "{command} requires Linux host support: installation authority, restore quarantine, and store-locking checks are unavailable on non-Linux hosts"
    ))
}

#[cfg(target_os = "linux")]
fn require_maintenance_selector() -> bool {
    match o3k::recovery_installation::verify_operator_installation_selector(Path::new(
        "/var/lib/o3k",
    )) {
        Ok(()) => true,
        Err(reason) => {
            eprintln!("o3k maintenance: installation authority denied: {reason}");
            false
        }
    }
}

#[cfg(target_os = "linux")]
fn require_non_ea_recovery_profile(operation: &str) -> bool {
    match o3k::ea_installation::verify_startup(Path::new("/var/lib/o3k"), None) {
        Ok(true) => {
            eprintln!("o3k {operation}: unsupported in Early Access");
            false
        }
        Ok(false) => true,
        Err(reason) => {
            eprintln!("o3k {operation}: installation profile cannot be verified: {reason}");
            false
        }
    }
}

#[cfg(target_os = "linux")]
fn require_selector_if_installed() -> bool {
    let installed_executable =
        std::env::current_exe().is_ok_and(|path| path == Path::new("/usr/local/bin/o3k"));
    let manifest_claims_c1 =
        match o3k::upgrade::release_identity::read_fixed_installed_release_manifest() {
            Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
                Ok(value) => {
                    value.get("installation_policy_format").is_some()
                        || value.get("installation_policy_path").is_some()
                        || value.get("installation_policy_authority").is_some()
                        || value.get("installation_policy_v2_authority").is_some()
                        || value.get("installation_security_profile").is_some()
                        || value.get("installation_authority").is_some()
                }
                Err(_) => {
                    eprintln!("o3k maintenance: installed release manifest is malformed");
                    return false;
                }
            },
            Err(_) => false,
        };
    if !installed_executable && !manifest_claims_c1 {
        return true;
    }
    if let Some(data_dir) = std::env::var_os("O3K_DATA_DIR") {
        let data_dir = Path::new(&data_dir);
        match o3k::recovery_installation::verify_operator_installation_selector(data_dir) {
            Ok(()) => true,
            Err(reason) => {
                eprintln!("o3k maintenance: installation authority denied: {reason}");
                false
            }
        }
    } else {
        // Without an explicit TestLab root, the command resolves to the
        // canonical installed data root and must use its protected authority.
        require_maintenance_selector()
    }
}

fn handle_result(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn build_runtime() -> Result<tokio::runtime::Runtime, ExitCode> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            eprintln!("o3k: failed to build the async runtime: {error}");
            ExitCode::from(2)
        })
}

fn run_version() -> ExitCode {
    println!("o3k {}", env!("CARGO_PKG_VERSION"));
    let installed = installed_version();
    println!("installed {installed}");
    ExitCode::SUCCESS
}

fn installed_version() -> String {
    // Root ignores O3K_UPGRADE_PREFIX: release metadata must resolve from the
    // canonical install location (SPEC-0050 §8 posture).
    let prefix = if rustix::process::geteuid().as_raw() != 0 {
        std::env::var("O3K_UPGRADE_PREFIX")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("/usr/local"))
    } else {
        std::path::PathBuf::from("/usr/local")
    };
    let candidates = [prefix, std::path::PathBuf::from("/usr")];
    for candidate in &candidates {
        // Same bounded, no-follow installation-metadata posture as the backup
        // verifier (SPEC-0050 §8); never follow a substituted manifest path.
        let Ok(contents) =
            o3k::upgrade::release_identity::read_installed_release_manifest(candidate)
        else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&contents) else {
            continue;
        };
        if let Some(version) = value
            .get("version")
            .and_then(serde_json::Value::as_str)
            .filter(|version| !version.is_empty())
        {
            return version.to_owned();
        }
    }
    "unknown".to_owned()
}

fn run_doctor(json: bool) -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    if let Err(reason) = deny_non_linux_operator("doctor") {
        return doctor_access_denied(json, &reason);
    }
    let is_root = o3k::context::current_euid() == 0;
    let context = Context::load(
        Arc::new(SystemExec::new(is_root)),
        Arc::new(SystemHttpClient),
        Arc::new(SqlxDoctorDb),
    );
    if context.doctor_profile_read_error {
        return doctor_access_denied(json, "database profile configuration unavailable");
    }
    #[cfg(target_os = "linux")]
    if let Err(reason) = o3k::recovery_installation::deny_operator_startup_access(&context.data_dir)
    {
        return doctor_access_denied(json, &format!("installation authority: {reason}"));
    }
    #[cfg(target_os = "linux")]
    if let Err(reason) = o3k::restore_preflight::deny_startup_if_restore_state(&context.data_dir) {
        return doctor_access_denied(json, &format!("recovery quarantine: {reason}"));
    }
    // Keep the guard alive through runtime shutdown, including connection
    // cleanup. Diagnostics never create missing installation or lock state.
    // PostgreSQL is the authoritative durable store for the EA profile and
    // does not use the local SQLite StoreAccessLock. A running controller may
    // therefore be inspected read-only. SQLite/C1 keeps the lock denial
    // fail-closed because the local file remains the authority.
    let _store_guard = if context.is_postgres() {
        None
    } else {
        match o3k_store::StoreAccessLock::acquire_read_only(&context.data_dir) {
            Ok(guard) => Some(guard),
            Err(_) => return doctor_access_denied(json, "store-access lock unavailable"),
        }
    };
    #[cfg(target_os = "linux")]
    if let Err(reason) = o3k::restore_preflight::deny_startup_if_restore_state(&context.data_dir) {
        return doctor_access_denied(json, &format!("recovery quarantine: {reason}"));
    }
    let runtime = match build_runtime() {
        Ok(runtime) => runtime,
        Err(exit) => return exit,
    };
    let report = runtime.block_on(o3k::run_all(&context));
    render_doctor_report(json, report)
}

fn doctor_access_denied(json: bool, reason: &str) -> ExitCode {
    let report = o3k::Report {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        timestamp: o3k::now_utc_rfc3339(),
        overall_status: o3k::OverallStatus::Unhealthy,
        checks: vec![
            o3k::Check::new(
                "database.accessible",
                o3k::Category::Database,
                o3k::CheckStatus::Fail,
                format!("canonical store access denied: {reason}"),
            )
            .with_actions(vec!["systemctl status o3kd".to_owned()]),
        ],
    };
    render_doctor_report(json, report)
}

fn render_doctor_report(json: bool, report: o3k::Report) -> ExitCode {
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(serialized) => println!("{serialized}"),
            Err(error) => {
                eprintln!("o3k: failed to serialize the report: {error}");
                return ExitCode::from(2);
            }
        }
    } else {
        print!("{}", report.render_human());
    }
    if report.overall_status == o3k::OverallStatus::Healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run_upgrade_cli(
    requested: Option<ReleaseVersion>,
    check_only: bool,
    assume_yes: bool,
    json: bool,
) -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    if let Err(reason) = deny_non_linux_operator("upgrade") {
        eprintln!("o3k upgrade: {reason}");
        return ExitCode::from(1);
    }
    #[cfg(target_os = "linux")]
    {
        if o3k::ea_installation::verify_startup(&o3k::upgrade::state::default_data_dir(), None)
            .is_ok_and(|ea_selected| ea_selected)
        {
            eprintln!("o3k upgrade: unsupported in Early Access");
            return ExitCode::from(1);
        }
        if let Err(reason) = o3k::recovery_installation::deny_operator_startup_access(
            &o3k::upgrade::state::default_data_dir(),
        ) {
            eprintln!("o3k upgrade: installation authority denied: {reason}");
            return ExitCode::from(1);
        }
    }
    let runtime = match build_runtime() {
        Ok(runtime) => runtime,
        Err(exit) => return exit,
    };
    let io = SystemUpgradeIo::from_env();
    let args = UpgradeArgs {
        requested,
        check_only,
        assume_yes,
        doctor_retry_attempts: std::env::var("O3K_UPGRADE_DOCTOR_RETRY_ATTEMPTS")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(5),
        doctor_retry_delay_ms: std::env::var("O3K_UPGRADE_DOCTOR_RETRY_DELAY_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(15_000),
    };
    let outcome = runtime.block_on(run_upgrade(&io, &args));
    render_upgrade_outcome("upgrade", outcome, json)
}

fn run_rollback_cli(json: bool) -> ExitCode {
    #[cfg(not(target_os = "linux"))]
    if let Err(reason) = deny_non_linux_operator("rollback") {
        eprintln!("o3k rollback: {reason}");
        return ExitCode::from(1);
    }
    #[cfg(target_os = "linux")]
    {
        if o3k::ea_installation::verify_startup(&o3k::upgrade::state::default_data_dir(), None)
            .is_ok_and(|ea_selected| ea_selected)
        {
            eprintln!("o3k rollback: unsupported in Early Access");
            return ExitCode::from(1);
        }
        if let Err(reason) = o3k::recovery_installation::deny_operator_startup_access(
            &o3k::upgrade::state::default_data_dir(),
        ) {
            eprintln!("o3k rollback: installation authority denied: {reason}");
            return ExitCode::from(1);
        }
    }
    let runtime = match build_runtime() {
        Ok(runtime) => runtime,
        Err(exit) => return exit,
    };
    let io = SystemUpgradeIo::from_env();
    let outcome = runtime.block_on(run_rollback(&io));
    render_upgrade_outcome("rollback", outcome, json)
}

fn render_upgrade_outcome(command: &str, outcome: UpgradeOutcome, json: bool) -> ExitCode {
    if json {
        let serialized = UpgradeJson::new(
            outcome.source_version.as_ref().map(ToString::to_string),
            outcome.target_version.as_ref().map(ToString::to_string),
            Some(outcome.phase),
            outcome.backup_id.clone(),
            outcome.status,
            outcome.rollback_performed,
            outcome.doctor_status.clone(),
        );
        match serde_json::to_string_pretty(&serialized) {
            Ok(serialized) => println!("{serialized}"),
            Err(error) => {
                eprintln!("o3k {command}: failed to serialize the result: {error}");
                return ExitCode::from(2);
            }
        }
        if let Some(error) = &outcome.error {
            eprintln!("o3k {command}: {error}");
        }
    } else {
        render_upgrade_human(command, &outcome);
    }
    match outcome.status {
        UpgradeStatus::Committed | UpgradeStatus::RolledBack | UpgradeStatus::CheckPassed => {
            ExitCode::SUCCESS
        }
        UpgradeStatus::Failed | UpgradeStatus::CheckBlocked => ExitCode::from(1),
    }
}

fn render_upgrade_human(command: &str, outcome: &UpgradeOutcome) {
    let versions = match (&outcome.source_version, &outcome.target_version) {
        (Some(source), Some(target)) => format!("{source} -> {target}"),
        _ => "unknown".to_owned(),
    };
    match outcome.status {
        UpgradeStatus::Committed => {
            println!("o3k {command}: upgrade committed: {versions}");
            if let Some(doctor) = &outcome.doctor_status {
                println!("o3k {command}: doctor overall: {doctor}");
            }
        }
        UpgradeStatus::RolledBack => {
            println!("o3k {command}: rollback completed: {versions}");
        }
        UpgradeStatus::CheckPassed => {
            println!("o3k {command}: check passed: {versions}");
        }
        UpgradeStatus::CheckBlocked => {
            if let Some(error) = &outcome.error {
                eprintln!("o3k {command}: check blocked: {error}");
            } else {
                eprintln!("o3k {command}: check blocked");
            }
        }
        UpgradeStatus::Failed => {
            if let Some(error) = &outcome.error {
                eprintln!("o3k {command}: {error}");
            } else {
                eprintln!("o3k {command}: failed");
            }
        }
    }
}

#[cfg(test)]
mod cli_contract_tests {
    use super::Cli;
    use clap::Parser;

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_operator_paths_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        use std::process::ExitCode;

        let root = std::env::temp_dir().join(format!(
            "o3k-nonlinux-operator-dispatch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir(&root)?;
        let create_out = root.join("create-credential");
        let rotate_out = root.join("rotate-credential");
        let create_out_arg = create_out.to_string_lossy().into_owned();
        let rotate_out_arg = rotate_out.to_string_lossy().into_owned();
        let commands: Vec<(Vec<String>, &str)> = vec![
            (
                vec!["o3k".into(), "doctor".into(), "--json".into()],
                "doctor",
            ),
            (
                vec![
                    "o3k".into(),
                    "upgrade".into(),
                    "--check".into(),
                    "--yes".into(),
                    "--json".into(),
                ],
                "upgrade",
            ),
            (
                vec![
                    "o3k".into(),
                    "rollback".into(),
                    "--yes".into(),
                    "--json".into(),
                ],
                "rollback",
            ),
            (
                vec![
                    "o3k".into(),
                    "enrollment-credential".into(),
                    "create".into(),
                    "--out".into(),
                    create_out_arg,
                    "--api-url".into(),
                    "http://127.0.0.1:9".into(),
                ],
                "enrollment-credential",
            ),
            (
                vec![
                    "o3k".into(),
                    "enrollment-credential".into(),
                    "rotate".into(),
                    "--agent-id".into(),
                    "compute-a".into(),
                    "--agent-epoch".into(),
                    "epoch-1".into(),
                    "--out".into(),
                    rotate_out_arg,
                    "--api-url".into(),
                    "http://127.0.0.1:9".into(),
                ],
                "enrollment-credential",
            ),
            (
                vec![
                    "o3k".into(),
                    "enrollment-credential".into(),
                    "revoke".into(),
                    "--credential-id".into(),
                    "credential-1".into(),
                    "--api-url".into(),
                    "http://127.0.0.1:9".into(),
                ],
                "enrollment-credential",
            ),
        ];
        for (args, expected_command) in commands {
            let cli = match super::Cli::try_parse_from(&args) {
                Ok(cli) => cli,
                Err(error) => {
                    let _ = std::fs::remove_dir_all(&root);
                    return Err(format!("failed to parse {args:?}: {error}").into());
                }
            };
            let operator = match super::non_linux_operator_command(&cli) {
                Some(operator) => operator,
                None => {
                    let _ = std::fs::remove_dir_all(&root);
                    return Err(format!(
                        "non-Linux operator command {expected_command} was not gated"
                    )
                    .into());
                }
            };
            assert_eq!(operator.name(), expected_command);
            let error = super::deny_non_linux_operator(operator.name())
                .err()
                .unwrap_or_default();
            assert!(
                error.contains(expected_command) && error.contains("requires Linux host support"),
                "{expected_command} must refuse non-Linux operation: {error}"
            );
            let code = super::dispatch(cli);
            assert_eq!(
                code,
                ExitCode::from(1),
                "{args:?} must fail closed on non-Linux"
            );
        }
        assert!(
            !create_out.exists() && !rotate_out.exists(),
            "refused enrollment-credential dispatch must not create output files"
        );
        let entries = std::fs::read_dir(&root)?.count();
        assert_eq!(
            entries, 0,
            "refused non-Linux operator dispatch must not create credential artifacts"
        );
        std::fs::remove_dir_all(&root)?;
        Ok(())
    }

    #[test]
    fn remote_enrollment_requires_an_explicit_controller_ca_pin() {
        let args = [
            "o3k",
            "enroll-remote",
            "--controller",
            "https://controller.example:9443",
            "--credential-file",
            "credential",
            "--agent-id",
            "compute-a",
            "--agent-epoch",
            "epoch-1",
            "--out-dir",
            "identity",
        ];
        assert!(Cli::try_parse_from(args).is_err());

        let args = [
            "o3k",
            "enroll-remote",
            "--controller",
            "https://controller.example:9443",
            "--credential-file",
            "credential",
            "--agent-id",
            "compute-a",
            "--agent-epoch",
            "epoch-1",
            "--out-dir",
            "identity",
            "--server-ca-file",
            "controller-ca.pem",
        ];
        assert!(Cli::try_parse_from(args).is_ok());
    }
}
