use super::*;

#[derive(Debug, Clone, PartialEq)]
pub struct CommandExecutionResult {
    pub state: i32,
    pub error_category: i32,
    /// Provider resource state observed after the command completed.
    /// `UNSPECIFIED` is intentionally invalid for a state-bearing observation.
    pub resource_state: i32,
    pub redacted_message: String,
    pub provider_resource_id: String,
    pub console_log: Option<ConsoleLogResult>,
    pub block_device: Option<proto::BlockDeviceObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleLogResult {
    pub bytes: Vec<u8>,
    pub offset: u64,
    pub complete: bool,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JournalState {
    Accepted = 1,
    Running = 2,
    Terminal = 3,
    Unknown = 4,
}

impl JournalState {
    fn decode(value: u8) -> Result<Self, AgentError> {
        match value {
            1 => Ok(Self::Accepted),
            2 => Ok(Self::Running),
            3 => Ok(Self::Terminal),
            4 => Ok(Self::Unknown),
            _ => Err(AgentError::Protocol(
                "command journal contains an invalid state".to_owned(),
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct JournalEntry {
    pub(super) command: proto::Command,
    pub(super) state: JournalState,
    pub(super) accepted_sequence: u64,
    pub(super) last_sequence: u64,
    pub(super) result: Option<CommandExecutionResult>,
}

#[derive(Debug, Clone)]
pub(super) enum JournalDecision {
    New { key: String, accepted_sequence: u64 },
    Existing(Box<JournalEntry>),
}

/// A small, bounded, single-writer command journal.
///
/// The journal is a complete snapshot, rewritten to a temporary file and
/// atomically renamed after every state transition. This intentionally keeps
/// recovery independent of SQLite or a second agent-local service while
/// ensuring a torn write can expose only the previous or the next valid
/// snapshot. Records contain the encoded typed command and a bounded terminal
/// result; they never contain host paths, credentials, or arbitrary shell text.
pub(super) struct CommandJournal {
    path: PathBuf,
    agent_id: String,
    pub(super) entries: HashMap<String, JournalEntry>,
    next_sequence: u64,
}

impl CommandJournal {
    pub(super) fn open(identity_path: &Path, agent_id: &str) -> Result<Self, AgentError> {
        let path = command_journal_file(identity_path);
        let (entries, next_sequence) = match fs::read(&path) {
            Ok(bytes) => decode_journal(&bytes, agent_id)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => (HashMap::new(), 1),
            Err(error) => return Err(AgentError::IdentityStore(error)),
        };
        let mut journal = Self {
            path,
            agent_id: agent_id.to_owned(),
            entries,
            next_sequence,
        };
        let in_flight: Vec<String> = journal
            .entries
            .iter()
            .filter_map(|(key, entry)| {
                matches!(entry.state, JournalState::Accepted | JournalState::Running)
                    .then_some(key.clone())
            })
            .collect();
        for key in &in_flight {
            let entry = journal.entries.get_mut(key).ok_or_else(|| {
                AgentError::Protocol("command journal entry disappeared".to_owned())
            })?;
            entry.state = JournalState::Unknown;
            entry.result = None;
            entry.last_sequence = journal.next_sequence;
            journal.next_sequence = journal.next_sequence.saturating_add(1);
        }
        if !journal.entries.is_empty() && !in_flight.is_empty() {
            journal.persist()?;
        }
        Ok(journal)
    }

    pub(super) fn accept(
        &mut self,
        command: &proto::Command,
    ) -> Result<JournalDecision, AgentError> {
        // Admission keeps the transfer expiry fence: a command whose embedded
        // transfer offers already expired must not be admitted.
        validate_command_with_deadline(command, false, true)?;
        let key = journal_key(&command.agent_id, &command.operation_id);
        for entry in self.entries.values() {
            let same_command_id = entry.command.command_id == command.command_id;
            let same_operation = entry.command.operation_id == command.operation_id;
            let same_idempotency = entry.command.idempotency_key == command.idempotency_key;
            if !(same_command_id || same_operation || same_idempotency) {
                continue;
            }
            let equivalent = entry.command.agent_id == command.agent_id
                && entry.command.operation_id == command.operation_id
                && entry.command.resource_id == command.resource_id
                && entry.command.idempotency_key == command.idempotency_key
                && entry.command.payload_fingerprint_sha256 == command.payload_fingerprint_sha256;
            if !equivalent {
                return Err(AgentError::Protocol(
                    "command identity or fingerprint conflicts with durable record".to_owned(),
                ));
            }
            return Ok(JournalDecision::Existing(Box::new(entry.clone())));
        }
        if command.agent_id != self.agent_id {
            return Err(AgentError::Protocol(
                "command agent identity does not match this journal".to_owned(),
            ));
        }
        if command.deadline_unix_ms <= unix_ms() {
            return Err(AgentError::Protocol(
                "command deadline has expired".to_owned(),
            ));
        }
        if self.entries.len() >= MAX_COMMAND_JOURNAL_ENTRIES {
            return Err(AgentError::Protocol(
                "command journal entry limit has been reached".to_owned(),
            ));
        }
        let accepted_sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.entries.insert(
            key.clone(),
            JournalEntry {
                command: command.clone(),
                state: JournalState::Accepted,
                accepted_sequence,
                last_sequence: accepted_sequence,
                result: None,
            },
        );
        if let Err(error) = self.persist() {
            self.entries.remove(&key);
            self.next_sequence = accepted_sequence;
            return Err(error);
        }
        Ok(JournalDecision::New {
            key,
            accepted_sequence,
        })
    }

    pub(super) fn mark_running(&mut self, key: &str) -> Result<(), AgentError> {
        let entry = self
            .entries
            .get_mut(key)
            .ok_or_else(|| AgentError::Protocol("command journal entry is missing".to_owned()))?;
        if entry.state == JournalState::Accepted {
            entry.state = JournalState::Running;
            self.persist()?;
        }
        Ok(())
    }

    pub(super) fn complete(
        &mut self,
        key: &str,
        result: CommandExecutionResult,
    ) -> Result<JournalEntry, AgentError> {
        validate_execution_result(&result)?;
        let next_sequence = self.next_sequence;
        let entry = self
            .entries
            .get_mut(key)
            .ok_or_else(|| AgentError::Protocol("command journal entry is missing".to_owned()))?;
        if entry.state == JournalState::Terminal {
            return Ok(entry.clone());
        }
        entry.state = JournalState::Terminal;
        entry.last_sequence = next_sequence;
        entry.result = Some(result);
        self.next_sequence = self.next_sequence.saturating_add(1);
        let completed = entry.clone();
        if let Err(error) = self.persist() {
            self.next_sequence = next_sequence;
            return Err(error);
        }
        Ok(completed)
    }

    pub(super) fn replay_entries(&self) -> Vec<JournalEntry> {
        let mut entries: Vec<_> = self.entries.values().cloned().collect();
        entries.sort_by_key(|entry| entry.accepted_sequence);
        entries
    }

    /// Returns the last terminal lifecycle-mutation outcome per resource from
    /// the durable journal: for `create`, `start`, `stop`, `reboot`, and
    /// `delete` commands, the recorded provider resource state of the most
    /// recently accepted terminal entry. Resources whose most recent
    /// lifecycle mutation is not terminal are excluded — their convergence is
    /// owned by the control plane's re-drive, never by startup restoration.
    ///
    /// This is the agent-side authority for host-reboot restoration: a host
    /// reboot leaves every qemu domain defined but inactive while the
    /// control plane still reports the durable server state, so the startup
    /// restore starts exactly the domains whose last executed mutation
    /// provably left them running.
    pub fn last_lifecycle_resource_states(&self) -> HashMap<String, (u64, proto::ResourceState)> {
        let mut latest: HashMap<String, (u64, Option<proto::ResourceState>)> = HashMap::new();
        for entry in self.entries.values() {
            if !matches!(
                entry.command.action,
                Some(proto::command::Action::Create(_))
                    | Some(proto::command::Action::Start(_))
                    | Some(proto::command::Action::Stop(_))
                    | Some(proto::command::Action::Reboot(_))
                    | Some(proto::command::Action::Delete(_))
            ) {
                continue;
            }
            let terminal_state = matches!(entry.state, JournalState::Terminal)
                .then(|| entry.result.as_ref())
                .flatten()
                .and_then(|result| proto::ResourceState::try_from(result.resource_state).ok());
            match latest.entry(entry.command.resource_id.clone()) {
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    if entry.accepted_sequence > slot.get().0 {
                        slot.insert((entry.accepted_sequence, terminal_state));
                    }
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert((entry.accepted_sequence, terminal_state));
                }
            }
        }
        latest
            .into_iter()
            .filter_map(|(resource_id, (sequence, state))| {
                state.map(|state| (resource_id, (sequence, state)))
            })
            .collect()
    }

    pub(super) fn persist(&self) -> Result<(), AgentError> {
        let bytes = encode_journal(&self.entries)?;
        atomic_write_command_journal(&self.path, &bytes)
    }
}

/// Opens the durable command journal read-only: the decoded snapshot is
/// returned without the in-flight → unknown mutation that the live journal
/// applies on open. Startup restoration only needs the recorded terminal
/// outcomes, and the live journal is opened separately by the control
/// connection.
fn open_command_journal_read_only(
    identity_path: &Path,
    agent_id: &str,
) -> Result<CommandJournal, AgentError> {
    let path = command_journal_file(identity_path);
    let (entries, next_sequence) = match fs::read(&path) {
        Ok(bytes) => decode_journal(&bytes, agent_id)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => (HashMap::new(), 1),
        Err(error) => return Err(AgentError::IdentityStore(error)),
    };
    Ok(CommandJournal {
        path,
        agent_id: agent_id.to_owned(),
        entries,
        next_sequence,
    })
}

/// Reads the durable command journal and returns the last terminal
/// lifecycle-mutation resource state per resource for host startup
/// restoration. Read-only: the live journal used by the control connection
/// is opened separately by [`AgentClient::run_with_executor`].
pub fn load_journal_lifecycle_resource_states(
    identity_file: &Path,
    agent_id: &str,
) -> Result<HashMap<String, (u64, proto::ResourceState)>, AgentError> {
    let journal = open_command_journal_read_only(identity_file, agent_id)?;
    Ok(journal.last_lifecycle_resource_states())
}

/// Reads the last successfully created guest network attachments from the
/// durable command journal. This is a read-only startup projection used to
/// re-attest external Fabric TAPs before restoring a domain; it does not
/// create a second attachment or ownership database.
pub fn load_journal_successful_create_network_attachments(
    identity_file: &Path,
    agent_id: &str,
) -> Result<HashMap<String, Vec<NetworkAttachmentSpec>>, AgentError> {
    let journal = open_command_journal_read_only(identity_file, agent_id)?;
    let mut latest: HashMap<String, (u64, Vec<NetworkAttachmentSpec>)> = HashMap::new();
    for entry in journal.entries.values() {
        let Some(proto::command::Action::Create(create)) = entry.command.action.as_ref() else {
            continue;
        };
        let Some(result) = entry.result.as_ref() else {
            continue;
        };
        if entry.state != JournalState::Terminal
            || proto::OperationState::try_from(result.state) != Ok(proto::OperationState::Succeeded)
            || proto::ResourceState::try_from(result.resource_state)
                != Ok(proto::ResourceState::Running)
        {
            continue;
        }
        let Some(resolved) = create.resolved.as_ref() else {
            continue;
        };
        let attachments = resolved
            .network_attachments
            .iter()
            .map(|attachment| NetworkAttachmentSpec {
                port_id: attachment.port_id.clone(),
                mac: attachment.mac.clone(),
                fixed_ipv4: attachment.fixed_ipv4.clone(),
                subnet_cidr: attachment.subnet_cidr.clone(),
                gateway_ipv4: attachment.gateway_ipv4.clone(),
            })
            .collect::<Vec<_>>();
        match latest.entry(entry.command.resource_id.clone()) {
            std::collections::hash_map::Entry::Occupied(mut slot)
                if entry.accepted_sequence > slot.get().0 =>
            {
                slot.insert((entry.accepted_sequence, attachments));
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert((entry.accepted_sequence, attachments));
            }
            _ => {}
        }
    }
    Ok(latest
        .into_iter()
        .map(|(resource_id, (_, attachments))| (resource_id, attachments))
        .collect())
}

pub(super) fn command_journal_file(identity_path: &Path) -> PathBuf {
    identity_path.with_extension(COMMAND_JOURNAL_FILE_EXTENSION)
}

pub(super) fn journal_key(agent_id: &str, operation_id: &str) -> String {
    format!("{agent_id}\0{operation_id}")
}

pub(super) fn validate_execution_result(result: &CommandExecutionResult) -> Result<(), AgentError> {
    if !matches!(
        proto::OperationState::try_from(result.state),
        Ok(proto::OperationState::Succeeded)
            | Ok(proto::OperationState::Failed)
            | Ok(proto::OperationState::UnknownOutcome)
    ) || !matches!(
        proto::ResourceState::try_from(result.resource_state),
        Ok(proto::ResourceState::Running)
            | Ok(proto::ResourceState::Stopped)
            | Ok(proto::ResourceState::Deleted)
            | Ok(proto::ResourceState::Error)
    ) || result.redacted_message.len() > MAX_REDACTED_RESULT_BYTES
        || result.provider_resource_id.len() > 128
        || result.console_log.as_ref().is_some_and(|console| {
            console.bytes.len() > o3k_console_limit()
                || console.offset > u64::MAX.saturating_sub(console.bytes.len() as u64)
        })
    {
        return Err(AgentError::Protocol(
            "command execution result exceeds journal bounds".to_owned(),
        ));
    }
    Ok(())
}

fn encode_journal(entries: &HashMap<String, JournalEntry>) -> Result<Vec<u8>, AgentError> {
    if entries.len() > MAX_COMMAND_JOURNAL_ENTRIES {
        return Err(AgentError::Protocol(
            "command journal contains too many entries".to_owned(),
        ));
    }
    let mut sorted: Vec<_> = entries.values().collect();
    sorted.sort_by_key(|entry| entry.accepted_sequence);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(COMMAND_JOURNAL_MAGIC);
    bytes.push(COMMAND_JOURNAL_VERSION);
    push_u32(&mut bytes, sorted.len())?;
    for entry in sorted {
        let record = encode_journal_entry(entry)?;
        if record.len() > MAX_MESSAGE_SIZE + 128 * 1024 {
            return Err(AgentError::Protocol(
                "command journal record is too large".to_owned(),
            ));
        }
        push_u32(&mut bytes, record.len())?;
        bytes.extend_from_slice(&record);
        if bytes.len() > MAX_COMMAND_JOURNAL_BYTES {
            return Err(AgentError::Protocol(
                "command journal exceeds its size limit".to_owned(),
            ));
        }
    }
    Ok(bytes)
}

fn encode_journal_entry(entry: &JournalEntry) -> Result<Vec<u8>, AgentError> {
    let command = entry.command.encode_to_vec();
    if command.is_empty() || command.len() > MAX_MESSAGE_SIZE {
        return Err(AgentError::Protocol(
            "command journal command is too large".to_owned(),
        ));
    }
    if entry.accepted_sequence == 0 || entry.last_sequence < entry.accepted_sequence {
        return Err(AgentError::Protocol(
            "command journal sequence is invalid".to_owned(),
        ));
    }
    if entry.state == JournalState::Terminal && entry.result.is_none() {
        return Err(AgentError::Protocol(
            "terminal command journal record has no result".to_owned(),
        ));
    }
    if entry.state != JournalState::Terminal && entry.result.is_some() {
        return Err(AgentError::Protocol(
            "non-terminal command journal record has a result".to_owned(),
        ));
    }
    let mut record = Vec::new();
    record.push(entry.state as u8);
    push_u64(&mut record, entry.accepted_sequence)?;
    push_u64(&mut record, entry.last_sequence)?;
    push_bytes(&mut record, &command)?;
    match &entry.result {
        Some(result) => {
            record.push(1);
            encode_execution_result(&mut record, result)?;
        }
        None => record.push(0),
    }
    Ok(record)
}

fn encode_execution_result(
    bytes: &mut Vec<u8>,
    result: &CommandExecutionResult,
) -> Result<(), AgentError> {
    validate_execution_result(result)?;
    push_i32(bytes, result.state)?;
    push_i32(bytes, result.error_category)?;
    push_i32(bytes, result.resource_state)?;
    push_bytes(bytes, result.provider_resource_id.as_bytes())?;
    push_bytes(bytes, result.redacted_message.as_bytes())?;
    match &result.console_log {
        Some(console) => {
            bytes.push(1);
            push_u64(bytes, console.offset)?;
            bytes.push(u8::from(console.complete));
            bytes.push(u8::from(console.truncated));
            push_bytes(bytes, &console.bytes)?;
        }
        None => bytes.push(0),
    }
    match &result.block_device {
        Some(block_device) => {
            let encoded = block_device.encode_to_vec();
            if encoded.len() > MAX_BLOCK_DEVICE_RESULT_BYTES {
                return Err(AgentError::Protocol(
                    "command journal block-device result exceeds its bound".to_owned(),
                ));
            }
            bytes.push(1);
            push_bytes(bytes, &encoded)?;
        }
        None => bytes.push(0),
    }
    Ok(())
}

fn push_u32(bytes: &mut Vec<u8>, value: usize) -> Result<(), AgentError> {
    let value = u32::try_from(value).map_err(|_| {
        AgentError::Protocol("command journal length exceeds encoding limit".to_owned())
    })?;
    bytes.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

fn push_u64(bytes: &mut Vec<u8>, value: u64) -> Result<(), AgentError> {
    bytes.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

fn push_i32(bytes: &mut Vec<u8>, value: i32) -> Result<(), AgentError> {
    bytes.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

fn push_bytes(bytes: &mut Vec<u8>, value: &[u8]) -> Result<(), AgentError> {
    push_u32(bytes, value.len())?;
    bytes.extend_from_slice(value);
    Ok(())
}

struct JournalReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> JournalReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], AgentError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| AgentError::Protocol("command journal offset overflow".to_owned()))?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| AgentError::Protocol("command journal is truncated".to_owned()))?;
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, AgentError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, AgentError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(
            |_| AgentError::Protocol("command journal integer is truncated".to_owned()),
        )?))
    }

    fn u64(&mut self) -> Result<u64, AgentError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(
            |_| AgentError::Protocol("command journal integer is truncated".to_owned()),
        )?))
    }

    fn i32(&mut self) -> Result<i32, AgentError> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().map_err(
            |_| AgentError::Protocol("command journal integer is truncated".to_owned()),
        )?))
    }

    fn bytes(&mut self, maximum: usize) -> Result<Vec<u8>, AgentError> {
        let length = usize::try_from(self.u32()?)
            .map_err(|_| AgentError::Protocol("command journal length is invalid".to_owned()))?;
        if length > maximum {
            return Err(AgentError::Protocol(
                "command journal field exceeds its bound".to_owned(),
            ));
        }
        Ok(self.take(length)?.to_vec())
    }

    fn finished(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

fn decode_journal(
    bytes: &[u8],
    agent_id: &str,
) -> Result<(HashMap<String, JournalEntry>, u64), AgentError> {
    if bytes.len() > MAX_COMMAND_JOURNAL_BYTES || bytes.len() < COMMAND_JOURNAL_MAGIC.len() + 1 + 4
    {
        return Err(AgentError::Protocol(
            "command journal is missing or exceeds its bound".to_owned(),
        ));
    }
    let mut reader = JournalReader::new(bytes);
    if reader.take(COMMAND_JOURNAL_MAGIC.len())? != COMMAND_JOURNAL_MAGIC {
        return Err(AgentError::Protocol(
            "command journal header is invalid".to_owned(),
        ));
    }
    let version = reader.u8()?;
    if !matches!(
        version,
        LEGACY_COMMAND_JOURNAL_VERSION | COMMAND_JOURNAL_VERSION
    ) {
        return Err(AgentError::Protocol(
            "command journal header is invalid".to_owned(),
        ));
    }
    let count = usize::try_from(reader.u32()?)
        .map_err(|_| AgentError::Protocol("command journal entry count is invalid".to_owned()))?;
    if count > MAX_COMMAND_JOURNAL_ENTRIES {
        return Err(AgentError::Protocol(
            "command journal contains too many entries".to_owned(),
        ));
    }
    let mut entries = HashMap::with_capacity(count);
    let mut next_sequence = 1_u64;
    for _ in 0..count {
        let length = usize::try_from(reader.u32()?).map_err(|_| {
            AgentError::Protocol("command journal record length is invalid".to_owned())
        })?;
        if length > MAX_MESSAGE_SIZE + 128 * 1024 {
            return Err(AgentError::Protocol(
                "command journal record exceeds its bound".to_owned(),
            ));
        }
        let record = reader.take(length)?;
        let mut record_reader = JournalReader::new(record);
        let state = JournalState::decode(record_reader.u8()?)?;
        let accepted_sequence = record_reader.u64()?;
        let last_sequence = record_reader.u64()?;
        let command_bytes = record_reader.bytes(MAX_MESSAGE_SIZE)?;
        let command = proto::Command::decode(command_bytes.as_slice()).map_err(|_| {
            AgentError::Protocol("command journal contains an invalid command".to_owned())
        })?;
        // Decode/replay validates identity and integrity without the
        // admission expiry fence: a journaled command was already admitted
        // when accepted, and its embedded transfer offers expire with the
        // command deadline, so rejecting them here would brick every later
        // agent restart on the first journaled create (issue #87, mirror of
        // the #542 artifact-statuses replay fix).
        validate_command_with_deadline(&command, false, false)?;
        if command.agent_id != agent_id
            || accepted_sequence == 0
            || last_sequence < accepted_sequence
        {
            return Err(AgentError::Protocol(
                "command journal identity or sequence is invalid".to_owned(),
            ));
        }
        let result = if record_reader.u8()? == 1 {
            Some(decode_execution_result(
                &mut record_reader,
                version >= COMMAND_JOURNAL_VERSION,
            )?)
        } else {
            None
        };
        if !record_reader.finished()
            || (state == JournalState::Terminal) != result.is_some()
            || (state != JournalState::Terminal && result.is_some())
        {
            return Err(AgentError::Protocol(
                "command journal result state is invalid".to_owned(),
            ));
        }
        let key = journal_key(&command.agent_id, &command.operation_id);
        if entries
            .insert(
                key,
                JournalEntry {
                    command,
                    state,
                    accepted_sequence,
                    last_sequence,
                    result,
                },
            )
            .is_some()
        {
            return Err(AgentError::Protocol(
                "command journal contains duplicate operations".to_owned(),
            ));
        }
        next_sequence = next_sequence.max(last_sequence.saturating_add(1));
    }
    if !reader.finished() {
        return Err(AgentError::Protocol(
            "command journal has trailing bytes".to_owned(),
        ));
    }
    Ok((entries, next_sequence))
}

fn decode_execution_result(
    reader: &mut JournalReader<'_>,
    has_block_device: bool,
) -> Result<CommandExecutionResult, AgentError> {
    let result = CommandExecutionResult {
        state: reader.i32()?,
        error_category: reader.i32()?,
        resource_state: reader.i32()?,
        provider_resource_id: String::from_utf8(reader.bytes(128)?).map_err(|_| {
            AgentError::Protocol("command journal provider identity is invalid".to_owned())
        })?,
        redacted_message: String::from_utf8(reader.bytes(MAX_REDACTED_RESULT_BYTES)?).map_err(
            |_| AgentError::Protocol("command journal result message is invalid".to_owned()),
        )?,
        console_log: if reader.u8()? == 1 {
            let offset = reader.u64()?;
            let complete = reader.u8()? != 0;
            let truncated = reader.u8()? != 0;
            Some(ConsoleLogResult {
                bytes: reader.bytes(o3k_console_limit())?,
                offset,
                complete,
                truncated,
            })
        } else {
            None
        },
        block_device: if has_block_device && reader.u8()? == 1 {
            let encoded = reader.bytes(MAX_BLOCK_DEVICE_RESULT_BYTES)?;
            Some(
                proto::BlockDeviceObservation::decode(encoded.as_slice()).map_err(|_| {
                    AgentError::Protocol(
                        "command journal block-device result is invalid".to_owned(),
                    )
                })?,
            )
        } else {
            None
        },
    };
    validate_execution_result(&result)?;
    Ok(result)
}

pub(super) fn atomic_write_command_journal(path: &Path, bytes: &[u8]) -> Result<(), AgentError> {
    if bytes.len() > MAX_COMMAND_JOURNAL_BYTES {
        return Err(AgentError::Protocol(
            "command journal exceeds its size limit".to_owned(),
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(AgentError::IdentityStore)?;
    }
    let temporary = path.with_extension(COMMAND_JOURNAL_TEMP_EXTENSION);
    let mut file = fs::OpenOptions::new();
    file.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        file.mode(0o600);
    }
    let mut file = file.open(&temporary).map_err(AgentError::IdentityStore)?;
    file.write_all(bytes).map_err(AgentError::IdentityStore)?;
    file.sync_all().map_err(AgentError::IdentityStore)?;
    fs::rename(&temporary, path).map_err(AgentError::IdentityStore)?;
    if let Some(parent) = path.parent() {
        fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(AgentError::IdentityStore)?;
    }
    Ok(())
}
