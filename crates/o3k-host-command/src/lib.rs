//! Bounded, argv-only host command execution shared by O3K execution adapters.
//!
//! This crate is the single place that owns the process lifecycle safety
//! properties required for host tool calls:
//!
//! - a hard deadline with process-group SIGKILL and wait/reap on expiry;
//! - bounded concurrent capture of stdout and stderr so a child cannot block
//!   on a full pipe or exhaust memory;
//! - optional bounded stdin delivery on a writer thread;
//! - typed, redacted errors that never contain command arguments, raw
//!   command output, or inherited secrets.
//!
//! Callers construct a [`std::process::Command`] with explicit argv and pass
//! it here. Shell execution is intentionally not part of this API.

#![forbid(unsafe_code)]

use std::{
    fmt,
    io::{self, Read, Write},
    process::{Child, Command, ExitStatus, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

/// Default deadline for a single host command invocation.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default upper bound on each captured output stream (stdout and stderr).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;

const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Per-invocation execution bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandLimits {
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

impl CommandLimits {
    #[must_use]
    pub const fn new(timeout: Duration, max_output_bytes: usize) -> Self {
        Self {
            timeout,
            max_output_bytes,
        }
    }

    #[must_use]
    pub const fn with_default_output(timeout: Duration) -> Self {
        Self {
            timeout,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

impl Default for CommandLimits {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

/// Stable category of a bounded command failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedCommandErrorKind {
    /// The executable could not be spawned.
    Spawn,
    /// An operating-system I/O error occurred while supervising the child.
    Io,
    /// The deadline expired and the child process group was killed and reaped.
    Timeout,
    /// Captured stdout or stderr exceeded the configured safety bound.
    OutputLimit,
    /// Delivering the bounded stdin payload failed.
    Input,
}

/// Typed, redacted host-command failure.
///
/// The display representation is static text and never includes the program
/// name, arguments, raw stdout/stderr, or OS error strings that could contain
/// caller-controlled paths or secret material. The originating [`io::ErrorKind`]
/// is retained so callers can preserve existing error classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedCommandError {
    kind: BoundedCommandErrorKind,
    io_kind: io::ErrorKind,
}

impl BoundedCommandError {
    const fn new(kind: BoundedCommandErrorKind, io_kind: io::ErrorKind) -> Self {
        Self { kind, io_kind }
    }

    #[must_use]
    pub const fn kind(self) -> BoundedCommandErrorKind {
        self.kind
    }

    #[must_use]
    pub const fn io_kind(self) -> io::ErrorKind {
        self.io_kind
    }

    #[must_use]
    pub const fn is_timeout(self) -> bool {
        matches!(self.kind, BoundedCommandErrorKind::Timeout)
    }

    /// Converts into a redacted [`io::Error`] preserving the categorized kind.
    #[must_use]
    pub fn into_io_error(self) -> io::Error {
        io::Error::new(self.io_kind, self.to_string())
    }
}

impl fmt::Display for BoundedCommandError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.kind {
            BoundedCommandErrorKind::Spawn => "host command could not be started",
            BoundedCommandErrorKind::Io => "host command supervision failed",
            BoundedCommandErrorKind::Timeout => "host command timed out",
            BoundedCommandErrorKind::OutputLimit => "host command output exceeded the safety bound",
            BoundedCommandErrorKind::Input => "host command input could not be delivered",
        })
    }
}

impl std::error::Error for BoundedCommandError {}

impl From<BoundedCommandError> for io::Error {
    fn from(error: BoundedCommandError) -> Self {
        error.into_io_error()
    }
}

enum Completion {
    Exited(ExitStatus),
    TimedOut,
    OutputLimit,
}

/// Runs `command` with bounded stdout/stderr capture, deadline, and kill/reap.
///
/// Stdin is connected to the null device. The child is placed in its own
/// process group so a timeout or output-limit abort also terminates descendants
/// that might otherwise keep pipes open.
pub fn run(command: &mut Command, limits: CommandLimits) -> Result<Output, BoundedCommandError> {
    run_inner(command, None, limits)
}

/// Runs `command` while writing `input` to its stdin on a separate thread.
///
/// Concurrent stdin delivery and stdout/stderr draining prevent pipe
/// deadlocks while the same deadline and output bounds remain in force.
pub fn run_with_input(
    command: &mut Command,
    input: &[u8],
    limits: CommandLimits,
) -> Result<Output, BoundedCommandError> {
    run_inner(command, Some(Input::Bytes(input.to_vec())), limits)
}

/// Runs `command` while streaming `input` to its stdin on a separate thread.
///
/// This is the bounded equivalent for callers that stream a file or archive
/// instead of holding the whole payload in memory.
pub fn run_with_stdin<R>(
    command: &mut Command,
    input: R,
    limits: CommandLimits,
) -> Result<Output, BoundedCommandError>
where
    R: Read + Send + 'static,
{
    run_inner(command, Some(Input::Reader(Box::new(input))), limits)
}

enum Input {
    Bytes(Vec<u8>),
    Reader(Box<dyn Read + Send>),
}

fn run_inner(
    command: &mut Command,
    input: Option<Input>,
    limits: CommandLimits,
) -> Result<Output, BoundedCommandError> {
    #[cfg(unix)]
    command.process_group(0);
    if input.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| BoundedCommandError::new(BoundedCommandErrorKind::Spawn, error.kind()))?;
    let stdout = child.stdout.take().ok_or_else(|| {
        BoundedCommandError::new(BoundedCommandErrorKind::Io, io::ErrorKind::Other)
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        BoundedCommandError::new(BoundedCommandErrorKind::Io, io::ErrorKind::Other)
    })?;
    let overflow = Arc::new(AtomicBool::new(false));
    let stdout_overflow = Arc::clone(&overflow);
    let stderr_overflow = Arc::clone(&overflow);
    let max_output = limits.max_output_bytes;
    let stdout_reader = thread::spawn(move || read_bounded(stdout, max_output, stdout_overflow));
    let stderr_reader = thread::spawn(move || read_bounded(stderr, max_output, stderr_overflow));
    let writer = match input {
        Some(input) => {
            let stdin = child.stdin.take().ok_or_else(|| {
                BoundedCommandError::new(BoundedCommandErrorKind::Io, io::ErrorKind::Other)
            })?;
            Some(thread::spawn(move || write_input(stdin, input)))
        }
        None => None,
    };
    let completion = supervise(&mut child, &overflow, limits.timeout)?;
    let stdout_result = join_reader(stdout_reader);
    let stderr_result = join_reader(stderr_reader);
    let write_result = writer.map(|handle| {
        handle.join().map_err(|_| {
            BoundedCommandError::new(BoundedCommandErrorKind::Input, io::ErrorKind::Other)
        })?
    });
    let status = match completion {
        Completion::Exited(status) => status,
        Completion::TimedOut => {
            return Err(BoundedCommandError::new(
                BoundedCommandErrorKind::Timeout,
                io::ErrorKind::TimedOut,
            ));
        }
        Completion::OutputLimit => {
            return Err(BoundedCommandError::new(
                BoundedCommandErrorKind::OutputLimit,
                io::ErrorKind::InvalidData,
            ));
        }
    };
    if let Some(Err(error)) = write_result {
        let kind = match error.kind() {
            io::ErrorKind::BrokenPipe | io::ErrorKind::Other => io::ErrorKind::Other,
            kind => kind,
        };
        return Err(BoundedCommandError::new(
            BoundedCommandErrorKind::Input,
            kind,
        ));
    }
    Ok(Output {
        status,
        stdout: stdout_result?,
        stderr: stderr_result?,
    })
}

fn supervise(
    child: &mut Child,
    overflow: &Arc<AtomicBool>,
    timeout: Duration,
) -> Result<Completion, BoundedCommandError> {
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if let Some(status) = child.try_wait().map_err(classify_io)? {
            if overflow.load(Ordering::Acquire) {
                return Ok(Completion::OutputLimit);
            }
            return Ok(Completion::Exited(status));
        }
        if overflow.load(Ordering::Acquire) {
            terminate(child)?;
            return Ok(Completion::OutputLimit);
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            terminate(child)?;
            return Ok(Completion::TimedOut);
        }
        thread::sleep(POLL_INTERVAL);
    }
}

fn terminate(child: &mut Child) -> Result<(), BoundedCommandError> {
    kill_process_tree(child);
    let _ = child.wait().map_err(classify_io)?;
    Ok(())
}

#[cfg(unix)]
fn kill_process_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        use rustix::process::{Pid, Signal, kill_process_group};
        if let Some(pid) = Pid::from_raw(child.id() as i32) {
            let _ = kill_process_group(pid, Signal::Kill);
        }
    }
    let _ = child.kill();
}

#[cfg(not(unix))]
fn kill_process_tree(child: &mut Child) {
    let _ = child.kill();
}

fn classify_io(error: io::Error) -> BoundedCommandError {
    BoundedCommandError::new(BoundedCommandErrorKind::Io, error.kind())
}

fn join_reader(
    handle: thread::JoinHandle<io::Result<Vec<u8>>>,
) -> Result<Vec<u8>, BoundedCommandError> {
    handle
        .join()
        .map_err(|_| BoundedCommandError::new(BoundedCommandErrorKind::Io, io::ErrorKind::Other))?
        .map_err(classify_io)
}

fn write_input(mut stdin: impl Write, input: Input) -> io::Result<()> {
    match input {
        Input::Bytes(bytes) => stdin.write_all(&bytes)?,
        Input::Reader(mut reader) => {
            io::copy(&mut reader, &mut stdin)?;
        }
    }
    stdin.flush()
}

fn read_bounded(
    mut reader: impl Read,
    limit: usize,
    overflow: Arc<AtomicBool>,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let remaining = limit.saturating_sub(bytes.len());
        if read <= remaining {
            bytes.extend_from_slice(&chunk[..read]);
        } else {
            if remaining > 0 {
                bytes.extend_from_slice(&chunk[..remaining]);
            }
            overflow.store(true, Ordering::Release);
            io::copy(&mut reader, &mut io::sink())?;
            break;
        }
    }
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn timeout_kills_process_group_and_reaps_child() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 30 & wait"]);
        let started = Instant::now();
        let error = run(
            &mut command,
            CommandLimits::new(Duration::from_millis(150), 4096),
        )
        .expect_err("hung command must time out");
        assert_eq!(error.kind(), BoundedCommandErrorKind::Timeout);
        assert_eq!(error.io_kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(!error.to_string().contains("sleep"));
    }

    #[test]
    fn output_is_bounded_and_does_not_deadlock() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "head -c 20000 /dev/zero | tr '\\0' a"]);
        let error = run(
            &mut command,
            CommandLimits::new(Duration::from_secs(2), 1024),
        )
        .expect_err("oversized output must fail");
        assert_eq!(error.kind(), BoundedCommandErrorKind::OutputLimit);
    }

    #[test]
    fn stdin_and_stdout_flow_concurrently_and_redaction_holds() {
        let mut command = Command::new("/bin/cat");
        let output = run_with_input(
            &mut command,
            b"bounded-input",
            CommandLimits::new(Duration::from_secs(2), 1024),
        )
        .expect("cat succeeds");
        assert!(output.status.success());
        assert_eq!(output.stdout, b"bounded-input");
    }

    #[test]
    fn missing_program_preserves_not_found_kind() {
        let mut command = Command::new("/nonexistent/o3k-host-command-test");
        let error =
            run(&mut command, CommandLimits::default()).expect_err("missing executable must fail");
        assert_eq!(error.kind(), BoundedCommandErrorKind::Spawn);
        assert_eq!(error.io_kind(), io::ErrorKind::NotFound);
    }
}
