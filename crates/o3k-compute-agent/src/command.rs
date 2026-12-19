use super::*;

/// Derives the stable transfer identity shared by the control-plane journal
/// and the agent-local committed-artifact lookup. The artifact kind is part
/// of the identity so resolver ordering cannot alias image and config-drive
/// transfers.
#[must_use]
pub fn deterministic_artifact_transfer_id(
    command_id: &str,
    kind: proto::ArtifactKind,
    artifact_id: &str,
) -> String {
    let kind = match kind {
        proto::ArtifactKind::ImageBase => "image_base",
        proto::ArtifactKind::ConfigDriveIso => "config_drive_iso",
        proto::ArtifactKind::Unspecified => "unspecified",
    };
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("o3k:artifact-transfer:{command_id}:{kind}:{artifact_id}").as_bytes(),
    )
    .to_string()
}

pub(super) fn validate_command(command: &proto::Command) -> Result<(), AgentError> {
    validate_command_with_deadline(command, true, true)
}

pub(super) fn validate_command_with_deadline(
    command: &proto::Command,
    require_live_deadline: bool,
    require_live_transfers: bool,
) -> Result<(), AgentError> {
    if !valid_reference(&command.command_id)
        || !valid_reference(&command.operation_id)
        || !valid_idempotency_key(&command.idempotency_key)
        || !valid_reference(&command.agent_id)
        || !valid_reference(&command.agent_epoch)
        || !valid_reference(&command.resource_id)
        || command.action.is_none()
    {
        return Err(AgentError::Protocol(
            "command identity, action, and idempotency key are required".to_owned(),
        ));
    }
    let Some(version) = command.protocol_version.as_ref() else {
        return Err(AgentError::Protocol(
            "command protocol version is required".to_owned(),
        ));
    };
    if version != &PROTOCOL_VERSION {
        return Err(AgentError::Protocol(
            "command protocol version is unsupported".to_owned(),
        ));
    }
    if require_live_deadline && command.deadline_unix_ms <= unix_ms() {
        return Err(AgentError::Protocol(
            "command deadline has expired".to_owned(),
        ));
    }
    validate_command_action(command, require_live_transfers)?;
    let expected = command_payload_fingerprint(command)?;
    if command.payload_fingerprint_sha256 != expected {
        return Err(AgentError::Protocol(
            "command payload fingerprint does not match canonical payload".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn validate_command_action(
    command: &proto::Command,
    require_live_transfers: bool,
) -> Result<(), AgentError> {
    match command.action.as_ref() {
        Some(proto::command::Action::Create(_)) => {
            if require_live_transfers {
                validate_proto_create(command)
            } else {
                validate_proto_create_identity(command)
            }
        }
        Some(proto::command::Action::ConsoleLog(console))
            if console.max_bytes > 0 && console.max_bytes as usize <= o3k_console_limit() =>
        {
            Ok(())
        }
        Some(proto::command::Action::ConsoleLog(_)) => Err(AgentError::Protocol(
            "console command bounds are invalid".to_owned(),
        )),
        Some(proto::command::Action::Reboot(reboot))
            if matches!(
                proto::reboot_command::RebootType::try_from(reboot.r#type),
                Ok(proto::reboot_command::RebootType::Soft)
                    | Ok(proto::reboot_command::RebootType::Hard)
            ) =>
        {
            Ok(())
        }
        Some(proto::command::Action::Reboot(_)) => {
            Err(AgentError::Protocol("reboot type is invalid".to_owned()))
        }
        Some(
            proto::command::Action::Inspect(_)
            | proto::command::Action::Start(_)
            | proto::command::Action::Stop(_)
            | proto::command::Action::Delete(_),
        ) => Ok(()),
        Some(proto::command::Action::CollectConnector(_)) => Ok(()),
        Some(proto::command::Action::AttachDisk(device)) => validate_attach_disk(device),
        Some(proto::command::Action::DetachDisk(device)) => validate_detach_disk(device),
        Some(proto::command::Action::ObserveDisk(observe)) => {
            if !valid_reference(&observe.volume_id) || !valid_reference(&observe.attachment_id) {
                return Err(AgentError::Protocol(
                    "observe disk command identity is invalid".to_owned(),
                ));
            }
            Ok(())
        }
        None => Err(AgentError::Protocol(
            "command action is required".to_owned(),
        )),
    }
}

pub(super) fn canonical_action(
    action: &proto::command::Action,
) -> proto::canonical_command_payload::Action {
    match action {
        proto::command::Action::Create(value) => {
            proto::canonical_command_payload::Action::Create(value.clone())
        }
        proto::command::Action::Inspect(value) => {
            proto::canonical_command_payload::Action::Inspect(*value)
        }
        proto::command::Action::Start(value) => {
            proto::canonical_command_payload::Action::Start(*value)
        }
        proto::command::Action::Stop(value) => {
            proto::canonical_command_payload::Action::Stop(*value)
        }
        proto::command::Action::Reboot(value) => {
            proto::canonical_command_payload::Action::Reboot(*value)
        }
        proto::command::Action::Delete(value) => {
            proto::canonical_command_payload::Action::Delete(*value)
        }
        proto::command::Action::ConsoleLog(value) => {
            proto::canonical_command_payload::Action::ConsoleLog(*value)
        }
        proto::command::Action::CollectConnector(value) => {
            proto::canonical_command_payload::Action::CollectConnector(*value)
        }
        proto::command::Action::AttachDisk(value) => {
            proto::canonical_command_payload::Action::AttachDisk(value.clone())
        }
        proto::command::Action::DetachDisk(value) => {
            proto::canonical_command_payload::Action::DetachDisk(value.clone())
        }
        proto::command::Action::ObserveDisk(value) => {
            proto::canonical_command_payload::Action::ObserveDisk(value.clone())
        }
    }
}

pub(super) fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[usize::from(byte >> 4)] as char);
        output.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    output
}

pub(super) fn command_payload_fingerprint(command: &proto::Command) -> Result<String, AgentError> {
    let action = command
        .action
        .as_ref()
        .ok_or_else(|| AgentError::Protocol("command action is required".to_owned()))?;
    let canonical = proto::CanonicalCommandPayload {
        operation_id: command.operation_id.clone(),
        resource_id: command.resource_id.clone(),
        action: Some(canonical_action(action)),
    };
    let digest = Sha256::digest(canonical.encode_to_vec());
    Ok(hex_digest(&digest))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateCommandSpec {
    pub agent_id: String,
    pub agent_epoch: String,
    pub project_id: String,
    pub operation_id: String,
    pub resource_id: String,
    pub idempotency_key: String,
    pub deadline_unix_ms: i64,
    pub image_id: String,
    pub flavor_id: String,
    pub image_artifact_id: String,
    pub image_sha256: String,
    pub image_format: String,
    pub vcpus: u32,
    pub memory_mib: u64,
    pub disk_gib: u64,
    pub config_drive: Option<ResolvedConfigDrive>,
    pub network_attachments: Vec<NetworkAttachmentSpec>,
}

/// The bounded application-level network attachment description; the wire
/// builder converts it into the protocol form at the boundary.
pub use o3k_provider::NetworkAttachmentSpec;

pub fn build_create_command(spec: CreateCommandSpec) -> Result<proto::Command, AgentError> {
    let CreateCommandSpec {
        agent_id,
        agent_epoch,
        project_id,
        operation_id,
        resource_id,
        idempotency_key,
        deadline_unix_ms,
        image_id,
        flavor_id,
        image_artifact_id,
        image_sha256,
        image_format,
        vcpus,
        memory_mib,
        disk_gib,
        config_drive,
        network_attachments,
    } = spec;
    if agent_id.trim().is_empty()
        || agent_epoch.trim().is_empty()
        || !valid_reference(&project_id)
        || operation_id.trim().is_empty()
        || resource_id.trim().is_empty()
        || !valid_idempotency_key(&idempotency_key)
        || image_id.trim().is_empty()
        || flavor_id.trim().is_empty()
        || deadline_unix_ms <= unix_ms()
        || !valid_reference(&image_id)
        || !valid_reference(&flavor_id)
        || !valid_reference(&image_artifact_id)
        || !valid_sha256(&image_sha256)
        || !matches!(image_format.as_str(), "raw" | "qcow2")
        || !(1..=256).contains(&vcpus)
        || !(1..=1_048_576).contains(&memory_mib)
        || !(1..=1_048_576).contains(&disk_gib)
        || config_drive.as_ref().is_some_and(|drive| {
            !valid_reference(&drive.artifact_id) || !valid_sha256(&drive.sha256)
        })
        || network_attachments.is_empty()
        || network_attachments
            .iter()
            .any(|attachment| !valid_network_attachment(attachment))
        || has_duplicate_network_ports(&network_attachments)
    {
        return Err(AgentError::Protocol(
            "create command identity, resolved resources, and deadline are invalid".to_owned(),
        ));
    }
    let command_id = Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("o3k:command:{agent_id}:{operation_id}").as_bytes(),
    )
    .to_string();
    let image_transfer_id = deterministic_artifact_transfer_id(
        &command_id,
        proto::ArtifactKind::ImageBase,
        &image_artifact_id,
    );
    let config_drive_transfer = config_drive.as_ref().map(|drive| proto::ArtifactReference {
        transfer_id: deterministic_artifact_transfer_id(
            &command_id,
            proto::ArtifactKind::ConfigDriveIso,
            &drive.artifact_id,
        ),
        size_bytes: 0,
        expires_at_unix_ms: deadline_unix_ms,
    });
    let network_port_ids = network_attachments
        .iter()
        .map(|attachment| attachment.port_id.clone())
        .collect();
    let create = proto::CreateCommand {
        image_id,
        flavor_id,
        network_port_ids,
        resolved: Some(proto::ResolvedCreateInputs {
            image_artifact_id,
            image_sha256,
            image_format,
            vcpus,
            memory_mib,
            disk_gib,
            config_drive_artifact_id: config_drive
                .as_ref()
                .map_or_else(String::new, |drive| drive.artifact_id.clone()),
            config_drive_sha256: config_drive
                .as_ref()
                .map_or_else(String::new, |drive| drive.sha256.clone()),
            image_transfer: Some(proto::ArtifactReference {
                transfer_id: image_transfer_id,
                size_bytes: 0,
                expires_at_unix_ms: deadline_unix_ms,
            }),
            config_drive_transfer,
            network_attachments: network_attachments
                .into_iter()
                .map(|attachment| proto::NetworkAttachment {
                    port_id: attachment.port_id,
                    mac: attachment.mac,
                    fixed_ipv4: attachment.fixed_ipv4,
                    subnet_cidr: attachment.subnet_cidr,
                    gateway_ipv4: attachment.gateway_ipv4,
                })
                .collect(),
            project_id,
            config_drive_enabled: Some(config_drive.is_some()),
        }),
    };
    let canonical = proto::CanonicalCommandPayload {
        operation_id: operation_id.clone(),
        resource_id: resource_id.clone(),
        action: Some(proto::canonical_command_payload::Action::Create(
            create.clone(),
        )),
    };
    let digest = Sha256::digest(canonical.encode_to_vec());
    let payload_fingerprint_sha256 = hex_digest(&digest);
    Ok(proto::Command {
        command_id,
        operation_id,
        idempotency_key,
        agent_id,
        agent_epoch,
        resource_id,
        deadline_unix_ms,
        protocol_version: Some(PROTOCOL_VERSION),
        payload_fingerprint_sha256,
        action: Some(proto::command::Action::Create(create)),
    })
}

/// The lifecycle mutations that can be dispatched after a provider resource
/// has been resolved.  Keeping this list typed prevents callers from turning
/// an arbitrary string into a host command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleCommand {
    Inspect,
    Start,
    Stop,
    HardReboot,
    Delete,
}

/// Builds a deterministic, fenced lifecycle command for the selected agent.
/// The command identity is stable for the operation and resource, so a
/// reconnect or retry cannot silently become a second mutation.
pub fn build_lifecycle_command(
    action: LifecycleCommand,
    agent_id: &str,
    agent_epoch: &str,
    operation_id: &str,
    resource_id: &str,
) -> Result<proto::Command, AgentError> {
    if !valid_reference(agent_id)
        || !valid_reference(agent_epoch)
        || !valid_reference(operation_id)
        || !valid_reference(resource_id)
    {
        return Err(AgentError::Protocol(
            "lifecycle command identity is invalid".to_owned(),
        ));
    }
    let action_name = match action {
        LifecycleCommand::Inspect => "inspect",
        LifecycleCommand::Start => "start",
        LifecycleCommand::Stop => "stop",
        LifecycleCommand::HardReboot => "hard-reboot",
        LifecycleCommand::Delete => "delete",
    };
    let canonical_action = match action {
        LifecycleCommand::Inspect => {
            proto::canonical_command_payload::Action::Inspect(proto::InspectCommand {})
        }
        LifecycleCommand::Start => {
            proto::canonical_command_payload::Action::Start(proto::StartCommand {})
        }
        LifecycleCommand::Stop => {
            proto::canonical_command_payload::Action::Stop(proto::StopCommand {})
        }
        LifecycleCommand::HardReboot => {
            proto::canonical_command_payload::Action::Reboot(proto::RebootCommand {
                r#type: proto::reboot_command::RebootType::Hard as i32,
            })
        }
        LifecycleCommand::Delete => {
            proto::canonical_command_payload::Action::Delete(proto::DeleteCommand {})
        }
    };
    let canonical = proto::CanonicalCommandPayload {
        operation_id: operation_id.to_owned(),
        resource_id: resource_id.to_owned(),
        action: Some(canonical_action.clone()),
    };
    let digest = Sha256::digest(canonical.encode_to_vec());
    let payload_fingerprint_sha256 = hex_digest(&digest);
    let action = match canonical_action {
        proto::canonical_command_payload::Action::Inspect(value) => {
            proto::command::Action::Inspect(value)
        }
        proto::canonical_command_payload::Action::Start(value) => {
            proto::command::Action::Start(value)
        }
        proto::canonical_command_payload::Action::Stop(value) => {
            proto::command::Action::Stop(value)
        }
        proto::canonical_command_payload::Action::Reboot(value) => {
            proto::command::Action::Reboot(value)
        }
        proto::canonical_command_payload::Action::Delete(value) => {
            proto::command::Action::Delete(value)
        }
        proto::canonical_command_payload::Action::Create(_)
        | proto::canonical_command_payload::Action::ConsoleLog(_)
        | proto::canonical_command_payload::Action::CollectConnector(_)
        | proto::canonical_command_payload::Action::AttachDisk(_)
        | proto::canonical_command_payload::Action::DetachDisk(_)
        | proto::canonical_command_payload::Action::ObserveDisk(_) => {
            return Err(AgentError::Protocol(
                "unsupported lifecycle command action".to_owned(),
            ));
        }
    };
    let idempotency_key = format!("{action_name}:{resource_id}:{operation_id}");
    Ok(proto::Command {
        command_id: Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!("o3k:lifecycle-command:{agent_id}:{operation_id}").as_bytes(),
        )
        .to_string(),
        operation_id: operation_id.to_owned(),
        idempotency_key,
        agent_id: agent_id.to_owned(),
        agent_epoch: agent_epoch.to_owned(),
        resource_id: resource_id.to_owned(),
        deadline_unix_ms: unix_ms().saturating_add(10_000),
        protocol_version: Some(PROTOCOL_VERSION),
        payload_fingerprint_sha256,
        action: Some(action),
    })
}

/// Builds a bounded, fenced console-log query using the existing protocol.
pub fn build_console_log_command(
    agent_id: &str,
    agent_epoch: &str,
    operation_id: &str,
    resource_id: &str,
    offset: u64,
    max_bytes: u32,
) -> Result<proto::Command, AgentError> {
    if !valid_reference(agent_id)
        || !valid_reference(agent_epoch)
        || !valid_reference(operation_id)
        || !valid_reference(resource_id)
        || max_bytes == 0
        || max_bytes as usize > o3k_console_limit()
    {
        return Err(AgentError::Protocol(
            "console command identity and bounds are invalid".to_owned(),
        ));
    }
    let action = proto::canonical_command_payload::Action::ConsoleLog(proto::ConsoleLogCommand {
        offset,
        max_bytes,
    });
    let canonical = proto::CanonicalCommandPayload {
        operation_id: operation_id.to_owned(),
        resource_id: resource_id.to_owned(),
        action: Some(action),
    };
    let digest = Sha256::digest(canonical.encode_to_vec());
    let payload_fingerprint_sha256 = hex_digest(&digest);
    // Each console request is its own operation, so the idempotency identity
    // must include the operation id. Sharing a key across operations would
    // make every sequential poll conflict with the durable journal record.
    let idempotency_key = format!("console:{resource_id}:{operation_id}:{offset}:{max_bytes}");
    Ok(proto::Command {
        command_id: Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!("o3k:console-command:{agent_id}:{operation_id}").as_bytes(),
        )
        .to_string(),
        operation_id: operation_id.to_owned(),
        idempotency_key,
        agent_id: agent_id.to_owned(),
        agent_epoch: agent_epoch.to_owned(),
        resource_id: resource_id.to_owned(),
        deadline_unix_ms: unix_ms().saturating_add(10_000),
        protocol_version: Some(PROTOCOL_VERSION),
        payload_fingerprint_sha256,
        action: Some(proto::command::Action::ConsoleLog(
            proto::ConsoleLogCommand { offset, max_bytes },
        )),
    })
}

pub(super) const fn o3k_console_limit() -> usize {
    64 * 1024
}

/// Block-device commands dispatched to the compute execution boundary.
pub enum BlockDeviceCommand {
    CollectConnector,
    Attach {
        device: proto::AttachDiskCommand,
    },
    Detach {
        device: proto::DetachDiskCommand,
    },
    Observe {
        volume_id: String,
        attachment_id: String,
    },
}

pub(super) fn valid_disk_reference(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte.is_ascii_whitespace() || byte == b'/')
}

pub(super) fn validate_attach_disk(device: &proto::AttachDiskCommand) -> Result<(), AgentError> {
    if !valid_reference(&device.volume_id)
        || !valid_reference(&device.attachment_id)
        || !valid_disk_reference(&device.driver_volume_type)
    {
        return Err(AgentError::Protocol(
            "attach disk command identity is invalid".to_owned(),
        ));
    }
    match device.driver_volume_type.as_str() {
        "iscsi" => {
            if !valid_disk_reference(&device.target_iqn)
                || !valid_disk_reference(&device.target_portal)
            {
                return Err(AgentError::Protocol(
                    "attach disk iscsi target is incomplete".to_owned(),
                ));
            }
        }
        "local" => {
            if !valid_disk_reference(device.device_path.as_str()) {
                return Err(AgentError::Protocol(
                    "attach disk local path is missing".to_owned(),
                ));
            }
        }
        _ => {
            return Err(AgentError::Protocol(
                "attach disk driver volume type is unsupported".to_owned(),
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_detach_disk(device: &proto::DetachDiskCommand) -> Result<(), AgentError> {
    if !valid_reference(&device.volume_id)
        || !valid_reference(&device.attachment_id)
        || !valid_disk_reference(&device.driver_volume_type)
    {
        return Err(AgentError::Protocol(
            "detach disk command identity is invalid".to_owned(),
        ));
    }
    Ok(())
}

/// Builds a deterministic, fenced block-device command for the selected agent.
/// Only non-secret bounded connection data crosses the agent boundary.
pub fn build_block_device_command(
    action: BlockDeviceCommand,
    agent_id: &str,
    agent_epoch: &str,
    operation_id: &str,
    resource_id: &str,
) -> Result<proto::Command, AgentError> {
    if !valid_reference(agent_id)
        || !valid_reference(agent_epoch)
        || !valid_reference(operation_id)
        || !valid_reference(resource_id)
    {
        return Err(AgentError::Protocol(
            "block-device command identity is invalid".to_owned(),
        ));
    }
    let (action_name, canonical_action, command_action) = match action {
        BlockDeviceCommand::CollectConnector => (
            "collect-connector",
            proto::canonical_command_payload::Action::CollectConnector(
                proto::CollectConnectorCommand {},
            ),
            proto::command::Action::CollectConnector(proto::CollectConnectorCommand {}),
        ),
        BlockDeviceCommand::Attach { device } => {
            validate_attach_disk(&device)?;
            (
                "attach-disk",
                proto::canonical_command_payload::Action::AttachDisk(device.clone()),
                proto::command::Action::AttachDisk(device),
            )
        }
        BlockDeviceCommand::Detach { device } => {
            validate_detach_disk(&device)?;
            (
                "detach-disk",
                proto::canonical_command_payload::Action::DetachDisk(device.clone()),
                proto::command::Action::DetachDisk(device),
            )
        }
        BlockDeviceCommand::Observe {
            volume_id,
            attachment_id,
        } => {
            if !valid_reference(&volume_id) || !valid_reference(&attachment_id) {
                return Err(AgentError::Protocol(
                    "observe disk command identity is invalid".to_owned(),
                ));
            }
            (
                "observe-disk",
                proto::canonical_command_payload::Action::ObserveDisk(proto::ObserveDiskCommand {
                    volume_id: volume_id.clone(),
                    attachment_id: attachment_id.clone(),
                }),
                proto::command::Action::ObserveDisk(proto::ObserveDiskCommand {
                    volume_id,
                    attachment_id,
                }),
            )
        }
    };
    let canonical = proto::CanonicalCommandPayload {
        operation_id: operation_id.to_owned(),
        resource_id: resource_id.to_owned(),
        action: Some(canonical_action),
    };
    let digest = Sha256::digest(canonical.encode_to_vec());
    let payload_fingerprint_sha256 = hex_digest(&digest);
    let idempotency_key = format!("{action_name}:{resource_id}:{operation_id}");
    Ok(proto::Command {
        command_id: Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!("o3k:block-device-command:{agent_id}:{operation_id}").as_bytes(),
        )
        .to_string(),
        operation_id: operation_id.to_owned(),
        idempotency_key,
        agent_id: agent_id.to_owned(),
        agent_epoch: agent_epoch.to_owned(),
        resource_id: resource_id.to_owned(),
        deadline_unix_ms: unix_ms().saturating_add(60_000),
        protocol_version: Some(PROTOCOL_VERSION),
        payload_fingerprint_sha256,
        action: Some(command_action),
    })
}

pub(super) fn valid_reference(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

pub(super) fn valid_idempotency_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-' | b'/')
        })
}

pub(super) fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn valid_network_attachment(attachment: &NetworkAttachmentSpec) -> bool {
    valid_reference(&attachment.port_id)
        && attachment.mac.len() == 17
        && attachment.mac.split(':').count() == 6
        && attachment
            .mac
            .split(':')
            .all(|part| part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit()))
        && attachment.fixed_ipv4.parse::<std::net::Ipv4Addr>().is_ok()
        && valid_ipv4_cidr(&attachment.subnet_cidr)
        && attachment
            .gateway_ipv4
            .parse::<std::net::Ipv4Addr>()
            .is_ok()
}

pub(super) fn valid_ipv4_cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    address.parse::<std::net::Ipv4Addr>().is_ok()
        && prefix.parse::<u8>().is_ok_and(|prefix| prefix <= 32)
}

pub(super) fn has_duplicate_network_ports(attachments: &[NetworkAttachmentSpec]) -> bool {
    attachments.iter().enumerate().any(|(index, attachment)| {
        attachments[..index]
            .iter()
            .any(|prior| prior.port_id == attachment.port_id)
    })
}

/// Validates resolved create identity and shape without the admission expiry
/// fence.
///
/// Expiry fences new transfer admission; it must not prevent replay of an
/// already admitted command: a journaled create was admitted when accepted,
/// and its embedded transfer references expire with the command deadline
/// (seconds after build), so decoding the journal must accept it regardless
/// of age. Rejecting it bricks every later agent restart on the first
/// journaled create (real-host failure at commit 4421013, issue #87: every
/// restart exits "create command resolved inputs are invalid" before any
/// network connect).
pub(super) fn validate_proto_create_identity(command: &proto::Command) -> Result<(), AgentError> {
    let Some(proto::command::Action::Create(create)) = command.action.as_ref() else {
        return Err(AgentError::Protocol("create command is invalid".to_owned()));
    };
    let Some(resolved) = create.resolved.as_ref() else {
        return Err(AgentError::Protocol(
            "create command resolved inputs are required".to_owned(),
        ));
    };
    if !valid_reference(&create.image_id)
        || !valid_reference(&create.flavor_id)
        || !valid_reference(&resolved.image_artifact_id)
        || !valid_sha256(&resolved.image_sha256)
        || !matches!(resolved.image_format.as_str(), "raw" | "qcow2")
        || !(1..=256).contains(&resolved.vcpus)
        || !(1..=1_048_576).contains(&resolved.memory_mib)
        || !(1..=1_048_576).contains(&resolved.disk_gib)
        || config_drive::validate_config_drive_identity(command).is_err()
        || resolved.image_transfer.as_ref().is_none_or(|reference| {
            !valid_reference(&reference.transfer_id) || reference.size_bytes > MAX_ARTIFACT_BYTES
        })
        || resolved.network_attachments.iter().any(|attachment| {
            !valid_network_attachment(&NetworkAttachmentSpec {
                port_id: attachment.port_id.clone(),
                mac: attachment.mac.clone(),
                fixed_ipv4: attachment.fixed_ipv4.clone(),
                subnet_cidr: attachment.subnet_cidr.clone(),
                gateway_ipv4: attachment.gateway_ipv4.clone(),
            })
        })
        || resolved.network_attachments.is_empty()
        || has_duplicate_network_ports(
            &resolved
                .network_attachments
                .iter()
                .map(|attachment| NetworkAttachmentSpec {
                    port_id: attachment.port_id.clone(),
                    mac: attachment.mac.clone(),
                    fixed_ipv4: attachment.fixed_ipv4.clone(),
                    subnet_cidr: attachment.subnet_cidr.clone(),
                    gateway_ipv4: attachment.gateway_ipv4.clone(),
                })
                .collect::<Vec<_>>(),
        )
        || create.network_port_ids.len() != resolved.network_attachments.len()
        || create
            .network_port_ids
            .iter()
            .zip(&resolved.network_attachments)
            .any(|(port_id, attachment)| port_id != &attachment.port_id)
    {
        return Err(AgentError::Protocol(
            "create command resolved inputs are invalid".to_owned(),
        ));
    }
    Ok(())
}

/// Admission-time validation of a create: identity and shape plus the
/// transfer admission expiry fence. The fence must never run on the journal
/// decode/replay path — use `validate_proto_create_identity` there.
pub(super) fn validate_proto_create(command: &proto::Command) -> Result<(), AgentError> {
    validate_proto_create_identity(command)?;
    let resolved = command.action.as_ref().and_then(|action| match action {
        proto::command::Action::Create(create) => create.resolved.as_ref(),
        _ => None,
    });
    if let Some(reference) = resolved.and_then(|resolved| resolved.image_transfer.as_ref())
        && reference.expires_at_unix_ms <= unix_ms()
    {
        return Err(AgentError::Protocol(
            "create command resolved inputs are invalid".to_owned(),
        ));
    }
    if let Some(reference) = resolved.and_then(|resolved| resolved.config_drive_transfer.as_ref())
        && reference.expires_at_unix_ms <= unix_ms()
    {
        return Err(AgentError::Protocol(
            "create command resolved inputs are invalid".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn matches_stream_identity(
    message_agent_id: &str,
    message_agent_epoch: &str,
    stream_agent_id: &str,
    stream_agent_epoch: &str,
) -> bool {
    message_agent_id == stream_agent_id && message_agent_epoch == stream_agent_epoch
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(&mut digest, "{byte:02x}");
    }
    digest
}

pub(super) fn validate_artifact_dispatch(
    offer: &proto::ArtifactOffer,
    bytes: &[u8],
) -> Result<(), AgentError> {
    let chunk_size = usize::try_from(offer.chunk_size_bytes)
        .map_err(|_| AgentError::Protocol("artifact chunk size is invalid".to_owned()))?;
    let expected_chunks = offer
        .size_bytes
        .div_ceil(u64::from(offer.chunk_size_bytes.max(1)));
    if !valid_reference(&offer.transfer_id)
        || !valid_reference(&offer.command_id)
        || !valid_reference(&offer.operation_id)
        || !valid_reference(&offer.resource_id)
        || !valid_reference(&offer.agent_id)
        || !valid_reference(&offer.artifact_id)
        || !valid_sha256(&offer.sha256)
        || offer.size_bytes == 0
        || offer.size_bytes > MAX_ARTIFACT_BYTES
        || bytes.len() as u64 != offer.size_bytes
        || chunk_size == 0
        || chunk_size > MAX_ARTIFACT_CHUNK_BYTES
        || offer.chunk_count == 0
        || offer.chunk_count > MAX_ARTIFACT_CHUNKS
        || u64::from(offer.chunk_count) != expected_chunks
        || expected_chunks > u64::from(u32::MAX)
        || !matches!(offer.kind, 1 | 2)
        || !matches!(offer.format.as_str(), "raw" | "qcow2" | "iso")
        || (offer.kind == proto::ArtifactKind::ImageBase as i32 && offer.format == "iso")
        || (offer.kind == proto::ArtifactKind::ConfigDriveIso as i32 && offer.format != "iso")
        || offer.expires_at_unix_ms <= unix_ms()
        || sha256_hex(bytes) != offer.sha256
    {
        return Err(AgentError::Protocol(
            "artifact offer or payload is invalid".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn validate_artifact_metadata(offer: &proto::ArtifactOffer) -> Result<(), AgentError> {
    let chunk_size = usize::try_from(offer.chunk_size_bytes)
        .map_err(|_| AgentError::Protocol("artifact chunk size is invalid".to_owned()))?;
    let expected_chunks = offer
        .size_bytes
        .div_ceil(u64::from(offer.chunk_size_bytes.max(1)));
    if !valid_reference(&offer.transfer_id)
        || !valid_reference(&offer.command_id)
        || !valid_reference(&offer.operation_id)
        || !valid_reference(&offer.resource_id)
        || !valid_reference(&offer.agent_id)
        || !valid_reference(&offer.artifact_id)
        || !valid_sha256(&offer.sha256)
        || offer.size_bytes == 0
        || offer.size_bytes > MAX_ARTIFACT_BYTES
        || chunk_size == 0
        || chunk_size > MAX_ARTIFACT_CHUNK_BYTES
        || offer.chunk_count == 0
        || offer.chunk_count > MAX_ARTIFACT_CHUNKS
        || u64::from(offer.chunk_count) != expected_chunks
        || expected_chunks > u64::from(u32::MAX)
        || !matches!(offer.kind, 1 | 2)
        || !matches!(offer.format.as_str(), "raw" | "qcow2" | "iso")
        || (offer.kind == proto::ArtifactKind::ImageBase as i32 && offer.format == "iso")
        || (offer.kind == proto::ArtifactKind::ConfigDriveIso as i32 && offer.format != "iso")
        || offer.expires_at_unix_ms <= unix_ms()
    {
        return Err(AgentError::Protocol("artifact offer is invalid".to_owned()));
    }
    Ok(())
}

pub(super) fn validate_register(request: &proto::RegisterRequest) -> Result<(), Box<Status>> {
    if request.agent_id.trim().is_empty()
        || request.agent_id.len() > MAX_AGENT_ID
        || request.agent_epoch.trim().is_empty()
        || request.host_label.len() > crate::types::MAX_HOST_LABEL
        || !o3k_provider::is_valid_host_id(&request.host_label)
        || request.capabilities.is_none()
    {
        return Err(Box::new(Status::invalid_argument(
            "registration is incomplete",
        )));
    }
    let versions = &request.supported_versions;
    if !versions.iter().any(|v| {
        v.major == PROTOCOL_VERSION.major && v.wire_revision == PROTOCOL_VERSION.wire_revision
    }) {
        return Err(Box::new(Status::failed_precondition(
            "no compatible compute-agent protocol version",
        )));
    }
    Ok(())
}
