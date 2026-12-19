use super::*;

pub(super) fn is_terminal_startup_admission_error(error: &AgentError) -> bool {
    matches!(error, AgentError::StartupAdmission(_))
}

pub(super) async fn run_startup_admission<C, Fut>(
    startup_admission: &mut Option<C>,
) -> Result<(), AgentError>
where
    C: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), AgentError>> + Send + 'static,
{
    if let Some(admission) = startup_admission.take() {
        admission()
            .await
            .map_err(|error| AgentError::StartupAdmission(error.to_string()))?;
    }
    Ok(())
}

pub(super) fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub fn load_or_create_identity(path: &Path) -> Result<String, AgentError> {
    match fs::read_to_string(path) {
        Ok(value) => {
            let value = value.trim();
            if !value.is_empty()
                && value.len() <= MAX_AGENT_ID
                && !value.chars().any(char::is_whitespace)
            {
                return Ok(value.to_owned());
            }
            return Err(AgentError::InvalidConfiguration(
                "identity file contains an invalid identity",
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(AgentError::IdentityStore(error)),
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(AgentError::IdentityStore)?;
    }
    let value = Uuid::now_v7().to_string();
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, format!("{value}\n")).map_err(AgentError::IdentityStore)?;
    fs::rename(temporary, path).map_err(AgentError::IdentityStore)?;
    Ok(value)
}

pub fn administrative_state_file(identity_path: &Path) -> PathBuf {
    identity_path.with_extension(ADMINISTRATIVE_STATE_FILE_EXTENSION)
}

pub(super) fn administrative_state_from_i32(
    value: i32,
) -> Result<proto::AdministrativeState, AgentError> {
    let state = proto::AdministrativeState::try_from(value)
        .map_err(|_| AgentError::Protocol("administrative state is invalid".to_owned()))?;
    if !valid_admin_state(state as i32) {
        return Err(AgentError::Protocol(
            "administrative state is invalid".to_owned(),
        ));
    }
    Ok(state)
}

pub(super) fn load_administrative_state(
    path: &Path,
) -> Result<proto::AdministrativeState, AgentError> {
    match fs::read_to_string(path) {
        Ok(value) => {
            let value = value.trim();
            let value = value.parse::<i32>().map_err(|_| {
                AgentError::InvalidConfiguration("administrative state file is invalid")
            })?;
            administrative_state_from_i32(value)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(proto::AdministrativeState::Enabled)
        }
        Err(error) => Err(AgentError::IdentityStore(error)),
    }
}

pub(super) fn persist_administrative_state(
    path: &Path,
    state: proto::AdministrativeState,
) -> Result<(), AgentError> {
    if !valid_admin_state(state as i32) {
        return Err(AgentError::InvalidConfiguration(
            "administrative state is invalid",
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(AgentError::IdentityStore)?;
    }
    let temporary = path.with_extension("state.tmp");
    fs::write(&temporary, format!("{}\n", state as i32)).map_err(AgentError::IdentityStore)?;
    fs::rename(temporary, path).map_err(AgentError::IdentityStore)
}

pub(super) fn validate_register_response(
    response: &proto::RegisterResponse,
    agent_id: &str,
    agent_epoch: &str,
) -> Result<(), AgentError> {
    if response.agent_id != agent_id || response.agent_epoch != agent_epoch {
        return Err(AgentError::Protocol(
            "registration identity mismatch".to_owned(),
        ));
    }
    if response.selected_version.as_ref() != Some(&PROTOCOL_VERSION) {
        return Err(AgentError::Protocol(
            "registration version mismatch".to_owned(),
        ));
    }
    administrative_state_from_i32(response.desired_state).map(|_| ())
}
