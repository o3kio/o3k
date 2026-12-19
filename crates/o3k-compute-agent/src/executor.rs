use super::*;

#[async_trait::async_trait]
pub trait CommandExecutor: Send + Sync {
    async fn execute(&self, command: &proto::Command)
    -> Result<CommandExecutionResult, AgentError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeFailureStage {
    Image,
    Network,
    Domain,
}

#[derive(Debug, Clone)]
struct FakeResource {
    fingerprint: String,
    artifacts: Vec<String>,
    active: bool,
    console_log: Vec<u8>,
}

/// Stateful command executor for protocol and failure-recovery tests.
///
/// It models the ownership shape of a host realization without claiming that
/// fake artifacts are libvirt, network, or image evidence. Every successful
/// create owns all staged artifacts; an injected failure removes them in
/// reverse order before returning the generic execution error.
#[derive(Clone, Default)]
pub struct FakeCommandExecutor {
    resources: Arc<Mutex<HashMap<String, FakeResource>>>,
    failure_stage: Arc<Mutex<Option<FakeFailureStage>>>,
    block_devices: Arc<Mutex<HashMap<(String, String), proto::BlockDeviceObservation>>>,
}

impl FakeCommandExecutor {
    pub fn set_failure_stage(&self, stage: Option<FakeFailureStage>) -> Result<(), AgentError> {
        self.failure_stage
            .lock()
            .map_err(|_| AgentError::Protocol("fake executor lock failed".to_owned()))
            .map(|mut value| *value = stage)
    }

    #[must_use]
    pub fn resource_count(&self) -> usize {
        self.resources
            .lock()
            .map(|resources| resources.len())
            .unwrap_or(0)
    }

    #[must_use]
    pub fn artifact_count(&self) -> usize {
        self.resources
            .lock()
            .map(|resources| {
                resources
                    .values()
                    .map(|resource| resource.artifacts.len())
                    .sum()
            })
            .unwrap_or(0)
    }

    fn should_fail(&self, stage: FakeFailureStage) -> Result<bool, AgentError> {
        self.failure_stage
            .lock()
            .map_err(|_| AgentError::Protocol("fake executor lock failed".to_owned()))
            .map(|value| *value == Some(stage))
    }

    fn failure() -> AgentError {
        AgentError::Protocol("fake realization failed".to_owned())
    }
}

#[async_trait::async_trait]
impl CommandExecutor for FakeCommandExecutor {
    async fn execute(
        &self,
        command: &proto::Command,
    ) -> Result<CommandExecutionResult, AgentError> {
        let resource_key = command.resource_id.clone();
        let provider_resource_id = format!("fake-{}", stable_fake_resource_id(&resource_key));
        match command.action.as_ref() {
            Some(proto::command::Action::Create(create)) => {
                validate_proto_create(command)?;
                let mut resources = self
                    .resources
                    .lock()
                    .map_err(|_| AgentError::Protocol("fake executor lock failed".to_owned()))?;
                if let Some(existing) = resources.get(&resource_key) {
                    if existing.fingerprint != command.payload_fingerprint_sha256 {
                        return Err(AgentError::Protocol(
                            "fake create idempotency conflict".to_owned(),
                        ));
                    }
                    return Ok(fake_success(
                        provider_resource_id,
                        proto::ResourceState::Running as i32,
                    ));
                }
                let mut artifacts = Vec::new();
                artifacts.push(format!("image:{}", create.image_id));
                if self.should_fail(FakeFailureStage::Image)? {
                    artifacts.clear();
                    return Err(Self::failure());
                }
                artifacts.extend(
                    create
                        .network_port_ids
                        .iter()
                        .map(|port| format!("network:{port}")),
                );
                if self.should_fail(FakeFailureStage::Network)? {
                    artifacts.clear();
                    return Err(Self::failure());
                }
                artifacts.push(format!("domain:{provider_resource_id}"));
                if self.should_fail(FakeFailureStage::Domain)? {
                    artifacts.clear();
                    return Err(Self::failure());
                }
                resources.insert(
                    resource_key,
                    FakeResource {
                        fingerprint: command.payload_fingerprint_sha256.clone(),
                        artifacts,
                        active: true,
                        console_log: b"fake boot output\n".to_vec(),
                    },
                );
                Ok(fake_success(
                    provider_resource_id,
                    proto::ResourceState::Running as i32,
                ))
            }
            Some(proto::command::Action::Delete(_)) => {
                self.resources
                    .lock()
                    .map_err(|_| AgentError::Protocol("fake executor lock failed".to_owned()))?
                    .remove(&resource_key);
                Ok(fake_success(
                    provider_resource_id,
                    proto::ResourceState::Deleted as i32,
                ))
            }
            Some(proto::command::Action::Inspect(_))
            | Some(proto::command::Action::Start(_))
            | Some(proto::command::Action::Stop(_))
            | Some(proto::command::Action::Reboot(_)) => {
                let mut resources = self
                    .resources
                    .lock()
                    .map_err(|_| AgentError::Protocol("fake executor lock failed".to_owned()))?;
                let resource = resources.get_mut(&resource_key).ok_or_else(Self::failure)?;
                if matches!(
                    command.action.as_ref(),
                    Some(proto::command::Action::Start(_))
                ) {
                    resource.active = true;
                } else if matches!(
                    command.action.as_ref(),
                    Some(proto::command::Action::Stop(_))
                ) {
                    resource.active = false;
                }
                let resource_state = if resource.active {
                    proto::ResourceState::Running as i32
                } else {
                    proto::ResourceState::Stopped as i32
                };
                let mut result = fake_success(provider_resource_id, resource_state);
                if matches!(
                    command.action.as_ref(),
                    Some(proto::command::Action::Inspect(_))
                ) {
                    result.redacted_message = if resource.active {
                        "fake resource is active"
                    } else {
                        "fake resource is stopped"
                    }
                    .to_owned();
                }
                Ok(result)
            }
            Some(proto::command::Action::ConsoleLog(request)) => {
                let resources = self
                    .resources
                    .lock()
                    .map_err(|_| AgentError::Protocol("fake executor lock failed".to_owned()))?;
                let resource = resources.get(&resource_key).ok_or_else(Self::failure)?;
                let start = usize::try_from(request.offset)
                    .unwrap_or(usize::MAX)
                    .min(resource.console_log.len());
                let max_bytes = usize::try_from(request.max_bytes)
                    .unwrap_or(usize::MAX)
                    .min(64 * 1024);
                let end = start
                    .saturating_add(max_bytes)
                    .min(resource.console_log.len());
                Ok(CommandExecutionResult {
                    state: proto::OperationState::Succeeded as i32,
                    error_category: proto::ErrorCategory::Unspecified as i32,
                    resource_state: if resource.active {
                        proto::ResourceState::Running as i32
                    } else {
                        proto::ResourceState::Stopped as i32
                    },
                    redacted_message: "fake console output read".to_owned(),
                    provider_resource_id,
                    console_log: Some(ConsoleLogResult {
                        bytes: resource.console_log[start..end].to_vec(),
                        offset: start as u64,
                        complete: end == resource.console_log.len(),
                        truncated: end < resource.console_log.len(),
                    }),
                    block_device: None,
                })
            }
            Some(proto::command::Action::CollectConnector(_)) => {
                let observation = proto::BlockDeviceObservation {
                    volume_id: String::new(),
                    attachment_id: String::new(),
                    driver_volume_type: String::new(),
                    device_path: String::new(),
                    host_path: String::new(),
                    attached: false,
                    found: true,
                    initiator: "iqn.1993-08.org.debian:01:o3k-fake".to_owned(),
                    host_name: "fake-compute-host".to_owned(),
                    ip_address: "10.0.0.5".to_owned(),
                    iscsi_logged_in: false,
                };
                let mut result =
                    fake_success(provider_resource_id, proto::ResourceState::Running as i32);
                result.block_device = Some(observation);
                Ok(result)
            }
            Some(proto::command::Action::AttachDisk(device)) => {
                if device.driver_volume_type != "iscsi" && device.driver_volume_type != "local" {
                    return Err(AgentError::Protocol(
                        "fake attach disk driver volume type is unsupported".to_owned(),
                    ));
                }
                let key = (resource_key.clone(), device.volume_id.clone());
                let mut block_devices = self
                    .block_devices
                    .lock()
                    .map_err(|_| AgentError::Protocol("fake executor lock failed".to_owned()))?;
                // Idempotent: an already-attached device is returned unchanged.
                if let Some(existing) = block_devices.get(&key) {
                    let mut result =
                        fake_success(provider_resource_id, proto::ResourceState::Running as i32);
                    result.block_device = Some(existing.clone());
                    return Ok(result);
                }
                let host_path = if device.driver_volume_type == "iscsi" {
                    format!(
                        "/dev/sd{}",
                        ["b", "c", "d", "e"][device.target_lun as usize % 4]
                    )
                } else {
                    device.device_path.clone()
                };
                let observation = proto::BlockDeviceObservation {
                    volume_id: device.volume_id.clone(),
                    attachment_id: device.attachment_id.clone(),
                    driver_volume_type: device.driver_volume_type.clone(),
                    device_path: device.device_path.clone(),
                    host_path,
                    attached: true,
                    found: true,
                    initiator: device.initiator.clone(),
                    host_name: String::new(),
                    ip_address: String::new(),
                    iscsi_logged_in: true,
                };
                block_devices.insert(key, observation.clone());
                let mut result =
                    fake_success(provider_resource_id, proto::ResourceState::Running as i32);
                result.block_device = Some(observation);
                Ok(result)
            }
            Some(proto::command::Action::DetachDisk(device)) => {
                let key = (resource_key.clone(), device.volume_id.clone());
                let mut block_devices = self
                    .block_devices
                    .lock()
                    .map_err(|_| AgentError::Protocol("fake executor lock failed".to_owned()))?;
                let previous = block_devices.remove(&key);
                // Repeated detach is idempotent.
                let observation = proto::BlockDeviceObservation {
                    volume_id: device.volume_id.clone(),
                    attachment_id: device.attachment_id.clone(),
                    driver_volume_type: device.driver_volume_type.clone(),
                    device_path: previous
                        .as_ref()
                        .map_or_else(String::new, |value| value.device_path.clone()),
                    host_path: String::new(),
                    attached: false,
                    found: previous.is_some(),
                    initiator: device.initiator.clone(),
                    host_name: String::new(),
                    ip_address: String::new(),
                    iscsi_logged_in: false,
                };
                let mut result =
                    fake_success(provider_resource_id, proto::ResourceState::Running as i32);
                result.block_device = Some(observation);
                Ok(result)
            }
            Some(proto::command::Action::ObserveDisk(observe)) => {
                let key = (resource_key.clone(), observe.volume_id.clone());
                let attached = self
                    .block_devices
                    .lock()
                    .map_err(|_| AgentError::Protocol("fake executor lock failed".to_owned()))?
                    .contains_key(&key);
                let observation = proto::BlockDeviceObservation {
                    volume_id: observe.volume_id.clone(),
                    attachment_id: observe.attachment_id.clone(),
                    driver_volume_type: String::new(),
                    device_path: String::new(),
                    host_path: String::new(),
                    attached,
                    found: attached,
                    initiator: String::new(),
                    host_name: String::new(),
                    ip_address: String::new(),
                    iscsi_logged_in: attached,
                };
                let mut result =
                    fake_success(provider_resource_id, proto::ResourceState::Running as i32);
                result.block_device = Some(observation);
                Ok(result)
            }
            None => Err(Self::failure()),
        }
    }
}

fn stable_fake_resource_id(resource_id: &str) -> String {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("o3k-fake:{resource_id}").as_bytes(),
    )
    .to_string()
}

pub(super) fn fake_success(
    provider_resource_id: String,
    resource_state: i32,
) -> CommandExecutionResult {
    CommandExecutionResult {
        state: proto::OperationState::Succeeded as i32,
        error_category: proto::ErrorCategory::Unspecified as i32,
        resource_state,
        redacted_message: "fake operation succeeded".to_owned(),
        provider_resource_id,
        console_log: None,
        block_device: None,
    }
}

/// Returns the stable, payload-free name of a command action for diagnostics.
pub(super) fn command_action_name(command: &proto::Command) -> &'static str {
    match command.action.as_ref() {
        Some(proto::command::Action::Inspect(_)) => "inspect",
        Some(proto::command::Action::Start(_)) => "start",
        Some(proto::command::Action::Stop(_)) => "stop",
        Some(proto::command::Action::Reboot(_)) => "reboot",
        Some(proto::command::Action::Delete(_)) => "delete",
        Some(proto::command::Action::Create(_)) => "create",
        Some(proto::command::Action::ConsoleLog(_)) => "console_log",
        Some(proto::command::Action::CollectConnector(_)) => "collect_connector",
        Some(proto::command::Action::AttachDisk(_)) => "attach_disk",
        Some(proto::command::Action::DetachDisk(_)) => "detach_disk",
        Some(proto::command::Action::ObserveDisk(_)) => "observe_disk",
        None => "missing",
    }
}

/// Returns a finite, payload-free category for a failed command execution.
pub(super) fn command_execution_error_kind(error: &AgentError) -> &'static str {
    match error {
        AgentError::StartupAdmission(_) => "startup_admission",
        AgentError::InvalidConfiguration(_) => "configuration",
        AgentError::IdentityStore(_) => "identity_store",
        AgentError::Transport(_) => "transport",
        AgentError::TlsMaterial => "tls",
        AgentError::Protocol(message) => {
            let message = message.to_ascii_lowercase();
            if message.contains("libvirt command failed: unavailable") {
                "libvirt_unavailable"
            } else if message.contains("libvirt command failed: connection_lost") {
                "libvirt_connection_lost"
            } else if message.contains("libvirt command failed: not_found") {
                "libvirt_not_found"
            } else if message.contains("libvirt command failed: invalid_request") {
                "libvirt_invalid_request"
            } else if message.contains("libvirt command failed: operation_failed") {
                "libvirt_operation_failed"
            } else if message.contains("tap")
                || message.contains("network")
                || message.contains("dhcp")
            {
                "network"
            } else if message.contains("artifact")
                || message.contains("image")
                || message.contains("config-drive")
            {
                "artifact"
            } else if message.contains("libvirt")
                || message.contains("domain")
                || message.contains("console")
            {
                "libvirt"
            } else if message.contains("journal") {
                "journal"
            } else {
                "protocol"
            }
        }
    }
}

pub(super) fn observation_from_result(
    agent_id: &str,
    agent_epoch: &str,
    command: &proto::Command,
    result: &CommandExecutionResult,
    observation_sequence: u64,
) -> proto::Observation {
    let console_log = result.console_log.as_ref();
    proto::Observation {
        agent_id: agent_id.to_owned(),
        agent_epoch: agent_epoch.to_owned(),
        resource_id: command.resource_id.clone(),
        provider_resource_id: result.provider_resource_id.clone(),
        operation_id: command.operation_id.clone(),
        operation_state: result.state,
        state: result.resource_state,
        observation_sequence,
        observed_at_unix_ms: unix_ms(),
        redacted_message: result.redacted_message.clone(),
        console_log_bytes: console_log.map_or_else(Vec::new, |value| value.bytes.clone()),
        console_log_offset: console_log.map_or(0, |value| value.offset),
        console_log_complete: console_log.is_some_and(|value| value.complete),
        console_log_truncated: console_log.is_some_and(|value| value.truncated),
        block_device: result.block_device.clone(),
    }
}

pub(super) struct RejectingCommandExecutor;

#[async_trait::async_trait]
impl CommandExecutor for RejectingCommandExecutor {
    async fn execute(
        &self,
        _command: &proto::Command,
    ) -> Result<CommandExecutionResult, AgentError> {
        Err(AgentError::Protocol(
            "no command executor is configured".to_owned(),
        ))
    }
}

pub(super) async fn send_command_accepted(
    tx: &mpsc::Sender<proto::ControlRequest>,
    command: &proto::Command,
    agent_id: &str,
    agent_epoch: &str,
    operation_sequence: u64,
) -> Result<(), AgentError> {
    tx.send(proto::ControlRequest {
        body: Some(proto::control_request::Body::CommandAccepted(
            proto::CommandAccepted {
                command_id: command.command_id.clone(),
                operation_id: command.operation_id.clone(),
                state: proto::OperationState::Accepted as i32,
                operation_sequence,
                agent_id: agent_id.to_owned(),
                agent_epoch: agent_epoch.to_owned(),
            },
        )),
    })
    .await
    .map_err(|_| AgentError::Protocol("control stream closed".to_owned()))
}

pub(super) async fn replay_journal_entries(
    tx: &mpsc::Sender<proto::ControlRequest>,
    journal: &CommandJournal,
    agent_id: &str,
    agent_epoch: &str,
) -> Result<(), AgentError> {
    for entry in journal.replay_entries() {
        replay_journal_entry(tx, &entry, &entry.command, agent_id, agent_epoch).await?;
    }
    Ok(())
}

pub(super) async fn replay_journal_entry(
    tx: &mpsc::Sender<proto::ControlRequest>,
    entry: &JournalEntry,
    command: &proto::Command,
    agent_id: &str,
    agent_epoch: &str,
) -> Result<(), AgentError> {
    let (state, error_category, provider_resource_id, redacted_message) = match entry.state {
        JournalState::Unknown => (
            proto::OperationState::UnknownOutcome,
            proto::ErrorCategory::UnknownOutcome,
            String::new(),
            "command outcome is unknown after agent restart".to_owned(),
        ),
        JournalState::Terminal => {
            let result = entry.result.as_ref().ok_or_else(|| {
                AgentError::Protocol("terminal command journal result is missing".to_owned())
            })?;
            (
                proto::OperationState::try_from(result.state).map_err(|_| {
                    AgentError::Protocol("journal operation state is invalid".to_owned())
                })?,
                proto::ErrorCategory::try_from(result.error_category).map_err(|_| {
                    AgentError::Protocol("journal error category is invalid".to_owned())
                })?,
                result.provider_resource_id.clone(),
                result.redacted_message.clone(),
            )
        }
        JournalState::Accepted | JournalState::Running => return Ok(()),
    };
    if let Some(result) = entry.result.as_ref() {
        let observation =
            observation_from_result(agent_id, agent_epoch, command, result, entry.last_sequence);
        info!(
            operation_id = %observation.operation_id,
            resource_id = %observation.resource_id,
            operation_state = observation.operation_state,
            console_bytes = observation.console_log_bytes.len(),
            "command observation sent"
        );
        tx.send(proto::ControlRequest {
            body: Some(proto::control_request::Body::Observation(observation)),
        })
        .await
        .map_err(|_| AgentError::Protocol("control stream closed".to_owned()))?;
    }
    tx.send(proto::ControlRequest {
        body: Some(proto::control_request::Body::Operation(
            proto::OperationUpdate {
                operation_id: command.operation_id.clone(),
                resource_id: command.resource_id.clone(),
                state: state as i32,
                error_category: error_category as i32,
                redacted_message,
                operation_sequence: entry.last_sequence,
                provider_resource_id,
                agent_id: agent_id.to_owned(),
                agent_epoch: agent_epoch.to_owned(),
            },
        )),
    })
    .await
    .map_err(|_| AgentError::Protocol("control stream closed".to_owned()))
}

pub(super) fn protocol_error_for_command(
    command: &proto::Command,
    error: &AgentError,
) -> proto::ProtocolError {
    proto::ProtocolError {
        category: proto::ErrorCategory::InvalidRequest as i32,
        code: "invalid_command".to_owned(),
        redacted_message: error.to_string(),
        operation_id: command.operation_id.clone(),
        retryable: false,
        command_id: command.command_id.clone(),
    }
}
