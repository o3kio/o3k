//! Libvirt provider domain types: errors, configuration, capabilities.

use std::{cmp::Ordering, fmt};

use thiserror::Error;

use crate::{ErrorCategory, proto};

pub const LOCAL_SYSTEM_URI: &str = "qemu:///system";
pub const O3K_METADATA_NAMESPACE: &str = "urn:o3k:compute:domain";

#[derive(Debug, Error, PartialEq, Eq)]
#[error("libvirt {category:?}: {message}")]
pub struct LibvirtError {
    pub category: ErrorCategory,
    message: String,
}

impl LibvirtError {
    pub fn new(category: ErrorCategory, message: impl Into<String>) -> Self {
        Self {
            category,
            message: message.into(),
        }
    }

    /// Returns the bounded provider detail retained for host-local diagnostics.
    ///
    /// The compute-agent protocol still projects only the finite error category;
    /// this accessor exists so the execution boundary can record the exact
    /// libvirt operation and provider message without putting it on the wire.
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Explicit guest CPU mode written to libvirt domain XML.
///
/// `host-model` is the default because it gives ordinary guests the host CPU
/// feature set while letting libvirt describe the model in a migration-aware
/// form. `host-passthrough` exposes the host CPU directly. `CustomModel`
/// selects one named CPU model that must be reported by host capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum GuestCpuMode {
    #[default]
    HostModel,
    HostPassthrough,
    CustomModel(String),
}

impl fmt::Display for GuestCpuMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostModel => f.write_str("host-model"),
            Self::HostPassthrough => f.write_str("host-passthrough"),
            Self::CustomModel(model) => write!(f, "custom:{model}"),
        }
    }
}

impl GuestCpuMode {
    /// Parses the compute-agent configuration form:
    /// `host-model`, `host-passthrough`, or `custom` plus a named model.
    pub fn from_config(mode: Option<&str>, model: Option<&str>) -> Result<Self, LibvirtError> {
        let mode = mode.map(str::trim).filter(|value| !value.is_empty());
        let model = model.map(str::trim).filter(|value| !value.is_empty());
        let value = match (mode, model) {
            (None, None) => Self::HostModel,
            (Some("host-model"), None) => Self::HostModel,
            (Some("host-passthrough"), None) => Self::HostPassthrough,
            (Some("custom"), Some(model)) => {
                validate_cpu_model_name(model)?;
                Self::CustomModel(model.to_owned())
            }
            (Some("custom"), None) => {
                return Err(LibvirtError::new(
                    ErrorCategory::InvalidRequest,
                    "custom guest CPU mode requires a CPU model",
                ));
            }
            (Some("host-model" | "host-passthrough"), Some(_)) => {
                return Err(LibvirtError::new(
                    ErrorCategory::InvalidRequest,
                    "guest CPU model is only valid with custom CPU mode",
                ));
            }
            (None, Some(_)) => {
                return Err(LibvirtError::new(
                    ErrorCategory::InvalidRequest,
                    "guest CPU model requires custom CPU mode",
                ));
            }
            (Some(_), _) => {
                return Err(LibvirtError::new(
                    ErrorCategory::InvalidRequest,
                    "guest CPU mode must be host-model, host-passthrough, or custom",
                ));
            }
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), LibvirtError> {
        match self {
            Self::HostModel | Self::HostPassthrough => Ok(()),
            Self::CustomModel(model) => validate_cpu_model_name(model),
        }
    }
}

fn validate_cpu_model_name(value: &str) -> Result<(), LibvirtError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
    {
        return Err(LibvirtError::new(
            ErrorCategory::InvalidRequest,
            "guest CPU model name is invalid",
        ));
    }
    Ok(())
}

/// Machine-type policy resolved against libvirt host capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum MachineTypePolicy {
    /// Choose the newest host-supported versioned `pc-q35-*` machine type.
    #[default]
    LatestQ35,
    /// Require one exact host-supported versioned `pc-q35-*` machine type.
    Pinned(String),
}

impl fmt::Display for MachineTypePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LatestQ35 => f.write_str("latest-q35"),
            Self::Pinned(value) => f.write_str(value),
        }
    }
}

impl MachineTypePolicy {
    pub fn from_config(value: Option<&str>) -> Result<Self, LibvirtError> {
        match value.map(str::trim).filter(|value| !value.is_empty()) {
            None | Some("latest-q35") => Ok(Self::LatestQ35),
            Some(value) => {
                if !is_versioned_q35_machine_type(value) {
                    return Err(LibvirtError::new(
                        ErrorCategory::InvalidRequest,
                        "machine type must be a versioned pc-q35-* machine type",
                    ));
                }
                Ok(Self::Pinned(value.to_owned()))
            }
        }
    }

    fn validate(&self) -> Result<(), LibvirtError> {
        match self {
            Self::LatestQ35 => Ok(()),
            Self::Pinned(value) if is_versioned_q35_machine_type(value) => Ok(()),
            Self::Pinned(_) => Err(LibvirtError::new(
                ErrorCategory::InvalidRequest,
                "machine type must be a versioned pc-q35-* machine type",
            )),
        }
    }
}

/// Resolved guest hardware ABI emitted into the domain XML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestHardware {
    pub cpu_mode: GuestCpuMode,
    pub machine_type: String,
}

/// Returns true only for a versioned q35 machine type such as `pc-q35-8.2`.
///
/// Legacy unversioned `pc` and `q35` aliases are deliberately rejected so a
/// QEMU upgrade cannot silently change the guest ABI.
pub fn is_versioned_q35_machine_type(value: &str) -> bool {
    versioned_q35_parts(value).is_some()
}

fn versioned_q35_parts(value: &str) -> Option<Vec<u64>> {
    let version = value.strip_prefix("pc-q35-")?;
    let parts = version
        .split('.')
        .map(|part| {
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            part.parse::<u64>().ok()
        })
        .collect::<Option<Vec<_>>>()?;
    if parts.is_empty() {
        return None;
    }
    Some(parts)
}

fn compare_version_parts(left: &[u64], right: &[u64]) -> Ordering {
    let length = left.len().max(right.len());
    for index in 0..length {
        let left = left.get(index).copied().unwrap_or_default();
        let right = right.get(index).copied().unwrap_or_default();
        match left.cmp(&right) {
            Ordering::Equal => {}
            ordering => return ordering,
        }
    }
    Ordering::Equal
}

fn select_latest_q35_machine_type(machine_types: &[String]) -> Result<String, LibvirtError> {
    let mut selected: Option<(Vec<u64>, &str)> = None;
    for candidate in machine_types {
        let Some(parts) = versioned_q35_parts(candidate) else {
            continue;
        };
        let replace = match &selected {
            None => true,
            Some((current_parts, _)) => {
                compare_version_parts(&parts, current_parts) == Ordering::Greater
            }
        };
        if replace {
            selected = Some((parts, candidate.as_str()));
        }
    }
    selected.map(|(_, value)| value.to_owned()).ok_or_else(|| {
        LibvirtError::new(
            ErrorCategory::InvalidRequest,
            "host capabilities do not report a supported versioned pc-q35 machine type",
        )
    })
}

/// Resolves the configured machine policy against host capabilities.
///
/// The selected machine type is also used to scope libvirt domain-capability
/// discovery (`get_domain_capabilities`) so CPU modes and custom models are
/// validated for the exact guest machine ABI.
pub(crate) fn resolve_machine_type(
    policy: &MachineTypePolicy,
    machine_types: &[String],
) -> Result<String, LibvirtError> {
    match policy {
        MachineTypePolicy::LatestQ35 => select_latest_q35_machine_type(machine_types),
        MachineTypePolicy::Pinned(value) => {
            policy.validate()?;
            if !machine_types.iter().any(|candidate| candidate == value) {
                return Err(LibvirtError::new(
                    ErrorCategory::InvalidRequest,
                    "configured machine type is not supported by host capabilities",
                ));
            }
            Ok(value.clone())
        }
    }
}

/// Resolves and validates the configured guest CPU/machine ABI against host
/// capabilities. Unsupported CPU modes, custom models, and machine types fail
/// closed with typed errors rather than falling back to legacy defaults or
/// unvalidated host capability fields.
pub fn resolve_guest_hardware(
    config: &LibvirtConfig,
    capabilities: &LibvirtCapabilities,
) -> Result<GuestHardware, LibvirtError> {
    let machine_type = resolve_machine_type(&config.machine_type, &capabilities.machine_types)?;
    let domain_cpu = capabilities.domain_cpu.as_ref().ok_or_else(|| {
        LibvirtError::new(
            ErrorCategory::Unavailable,
            "libvirt domain capabilities are unavailable for guest CPU validation",
        )
    })?;
    let cpu_mode = match &config.cpu_mode {
        GuestCpuMode::HostModel => {
            if !domain_cpu.host_model_supported {
                return Err(LibvirtError::new(
                    ErrorCategory::InvalidRequest,
                    "configured guest CPU mode host-model is not supported by host domain capabilities",
                ));
            }
            GuestCpuMode::HostModel
        }
        GuestCpuMode::HostPassthrough => {
            if !domain_cpu.host_passthrough_supported {
                return Err(LibvirtError::new(
                    ErrorCategory::InvalidRequest,
                    "configured guest CPU mode host-passthrough is not supported by host domain capabilities",
                ));
            }
            GuestCpuMode::HostPassthrough
        }
        GuestCpuMode::CustomModel(model) => {
            validate_cpu_model_name(model)?;
            let supported = domain_cpu.custom_supported
                && domain_cpu
                    .custom_models
                    .iter()
                    .any(|candidate| candidate == model);
            if !supported {
                return Err(LibvirtError::new(
                    ErrorCategory::InvalidRequest,
                    "configured guest CPU model is not supported by host domain capabilities",
                ));
            }
            GuestCpuMode::CustomModel(model.clone())
        }
    };
    Ok(GuestHardware {
        cpu_mode,
        machine_type,
    })
}

/// Validates a resolved guest hardware selection before XML generation.
pub fn validate_guest_hardware(hardware: &GuestHardware) -> Result<(), LibvirtError> {
    hardware.cpu_mode.validate()?;
    if !is_versioned_q35_machine_type(&hardware.machine_type) {
        return Err(LibvirtError::new(
            ErrorCategory::InvalidRequest,
            "machine type must be a versioned pc-q35-* machine type",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibvirtConfig {
    pub uri: String,
    pub managed_domain_prefix: String,
    pub cpu_mode: GuestCpuMode,
    pub machine_type: MachineTypePolicy,
}

impl Default for LibvirtConfig {
    fn default() -> Self {
        Self {
            uri: LOCAL_SYSTEM_URI.to_owned(),
            managed_domain_prefix: "o3k-".to_owned(),
            cpu_mode: GuestCpuMode::default(),
            machine_type: MachineTypePolicy::default(),
        }
    }
}

impl LibvirtConfig {
    pub(crate) fn validate(&self) -> Result<(), LibvirtError> {
        if self.uri != LOCAL_SYSTEM_URI {
            return Err(LibvirtError::new(
                ErrorCategory::InvalidRequest,
                "only the local qemu:///system URI is supported",
            ));
        }
        if self.managed_domain_prefix.is_empty() || self.managed_domain_prefix.len() > 64 {
            return Err(LibvirtError::new(
                ErrorCategory::InvalidRequest,
                "managed domain prefix is invalid",
            ));
        }
        self.cpu_mode.validate()?;
        self.machine_type.validate()?;
        Ok(())
    }
}

/// Mode-scoped CPU configuration reported by libvirt domain capabilities for
/// the selected versioned machine type and `kvm` virttype.
///
/// `custom_models` contains only models from a supported `<mode
/// name="custom" supported="yes">` entry whose explicit `usable` attribute is
/// `yes`. Missing domain capabilities are represented by the enclosing
/// `Option` being `None` so every CPU mode fails closed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainCpuCapabilities {
    pub host_model_supported: bool,
    pub host_passthrough_supported: bool,
    pub custom_supported: bool,
    pub custom_models: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct LibvirtCapabilities {
    pub uri: String,
    pub libvirt_version: Option<String>,
    pub hypervisor_version: Option<String>,
    pub architecture: Option<String>,
    pub total_memory_kib: Option<u64>,
    pub total_vcpus: Option<u32>,
    /// Raw host-reported machine inventory used for policy resolution.
    /// Protocol capability projection advertises only the adapter-supported
    /// versioned `pc-q35-*` subset from this list.
    pub machine_types: Vec<String>,
    pub domain_cpu: Option<DomainCpuCapabilities>,
    pub kvm_available: bool,
    pub supported_operations: Vec<String>,
}

impl LibvirtCapabilities {
    pub fn unavailable(uri: &str) -> Self {
        Self {
            uri: uri.to_owned(),
            supported_operations: Vec::new(),
            ..Self::default()
        }
    }

    pub fn usable_custom_cpu_models(&self) -> &[String] {
        self.domain_cpu
            .as_ref()
            .map(|cpu| cpu.custom_models.as_slice())
            .unwrap_or(&[])
    }

    /// Returns only the machine types the adapter can actually select: exact
    /// versioned `pc-q35-*` names from the raw host inventory. Unversioned
    /// aliases and other machine families are not advertised as supported.
    pub fn supported_machine_types(&self) -> Vec<String> {
        self.machine_types
            .iter()
            .filter(|value| is_versioned_q35_machine_type(value))
            .cloned()
            .collect()
    }

    pub fn to_protocol_capabilities(&self) -> proto::Capabilities {
        let custom_models = self.usable_custom_cpu_models();
        let machine_types = self.supported_machine_types();
        proto::Capabilities {
            architecture: self.architecture.clone().unwrap_or_default(),
            agent_provider_name: "o3k-libvirt".to_owned(),
            agent_provider_version: self.libvirt_version.clone().unwrap_or_default(),
            max_vcpus: self.total_vcpus.unwrap_or_default(),
            max_memory_mib: self.total_memory_kib.unwrap_or_default() / 1024,
            lifecycle_actions: self.supported_operations.clone(),
            console_log: true,
            max_console_log_bytes: 64 * 1024,
            flags: vec![
                proto::CapabilityFlag {
                    name: "kvm".to_owned(),
                    supported: self.kvm_available,
                    bounded_value: String::new(),
                },
                proto::CapabilityFlag {
                    name: "config_drive".to_owned(),
                    supported: true,
                    bounded_value: String::new(),
                },
                proto::CapabilityFlag {
                    name: "artifact_transfer".to_owned(),
                    supported: true,
                    bounded_value: String::new(),
                },
                proto::CapabilityFlag {
                    name: "cpu_models".to_owned(),
                    supported: !custom_models.is_empty(),
                    bounded_value: bounded_capability_list(custom_models, 512),
                },
                proto::CapabilityFlag {
                    name: "machine_types".to_owned(),
                    supported: !machine_types.is_empty(),
                    bounded_value: bounded_capability_list(&machine_types, 512),
                },
            ],
            ..Default::default()
        }
    }
}

fn bounded_capability_list(values: &[String], max_bytes: usize) -> String {
    let mut result = String::new();
    for value in values {
        let separator = usize::from(!result.is_empty());
        if value.chars().any(char::is_control) || result.len() + separator + value.len() > max_bytes
        {
            break;
        }
        if separator == 1 {
            result.push(',');
        }
        result.push_str(value);
    }
    result
}
