//! Bounded, argv-only host command execution shared by O3K execution adapters.
//!
//! This crate is the single place that owns the process lifecycle safety
//! properties required for host tool calls:
//!
//! - a deadline governing spawn, stdin delivery, stdout/stderr drain, and wait;
//!   deadline expiry triggers process-group kill and a bounded reap rather
//!   than a strict return-by-deadline guarantee, so the call may return after
//!   the deadline while bounded cleanup (up to the `REAP_GRACE` window of
//!   200 ms, plus normal poll/scheduling latency) completes;
//! - transient `ETXTBSY` spawn failures are retried with a small bounded
//!   backoff, while all other spawn errors are returned immediately;
//! - bounded concurrent capture of stdout and stderr so a child cannot block
//!   on a full pipe or exhaust memory;
//! - bounded stdin delivery with an explicit input-size limit;
//! - typed, redacted errors that never contain command arguments, raw
//!   command output, or inherited secrets.
//!
//! Callers construct a [`std::process::Command`] with explicit argv and pass
//! it here. Shell execution is intentionally not part of this API.
//!
//! On Unix (the supported host-command platform) pipes are non-blocking and
//! driven by a single `poll(2)` loop in the calling thread: there are no
//! output-reader threads to join after a timeout, the process group is killed
//! on expiry, and the child is reaped with a bounded wait that may extend past
//! the deadline by the bounded `REAP_GRACE` cleanup window (200 ms, plus
//! normal poll/scheduling latency). A streaming stdin
//! reader is pumped by a detached helper thread because an arbitrary
//! [`Read`] implementation can block; on timeout that thread is asked to stop
//! and detached, never joined unboundedly, and the pipe fd remains owned by
//! the supervising thread and is closed immediately. On non-Unix targets this
//! crate fails closed at spawn time because process-group termination and
//! poll-based supervision are Unix-only.

#![forbid(unsafe_code)]

use std::{
    fmt,
    io::{self, Read, Write},
    process::{Command, ExitStatus, Output, Stdio},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::{
    os::fd::AsFd,
    process::{Child, ChildStderr, ChildStdin, ChildStdout},
    sync::{
        Arc,
        atomic::Ordering,
        mpsc::{self, Receiver, SyncSender, TryRecvError},
    },
    thread,
};

/// Default deadline for a single host command invocation.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default upper bound on each captured output stream (stdout and stderr).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
/// Default upper bound on stdin bytes delivered to a child process.
pub const DEFAULT_MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound applied to any requested deadline.
///
/// Durations larger than this are clamped instead of allowing an overflowing
/// [`Instant`] calculation to silently disable deadline enforcement.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(365 * 24 * 60 * 60);

#[cfg(unix)]
const POLL_QUANTUM: Duration = Duration::from_millis(10);
#[cfg(unix)]
const STREAM_POLL_QUANTUM: Duration = Duration::from_millis(5);
#[cfg(unix)]
const REAP_GRACE: Duration = Duration::from_millis(200);
#[cfg(unix)]
const REAP_POLL: Duration = Duration::from_millis(1);
#[cfg(unix)]
const SPAWN_RETRY_ATTEMPTS: usize = 16;
#[cfg(unix)]
const SPAWN_RETRY_MAX_BACKOFF: Duration = Duration::from_millis(8);

/// Per-invocation execution bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandLimits {
    /// Deadline for the operation. Expiry triggers process-group kill and a
    /// bounded reap rather than a strict return-by-deadline guarantee; the
    /// call may return after this deadline while bounded cleanup runs (up to
    /// the `REAP_GRACE` window of 200 ms plus poll/scheduling latency). Values
    /// above [`MAX_TIMEOUT`] are clamped.
    pub timeout: Duration,
    /// Maximum captured bytes for each of stdout and stderr.
    pub max_output_bytes: usize,
    /// Maximum stdin bytes accepted from the caller's input.
    pub max_input_bytes: usize,
}

impl CommandLimits {
    #[must_use]
    pub const fn new(timeout: Duration, max_output_bytes: usize) -> Self {
        Self {
            timeout,
            max_output_bytes,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
        }
    }

    #[must_use]
    pub const fn with_default_output(timeout: Duration) -> Self {
        Self {
            timeout,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
        }
    }

    /// Overrides the stdin input bound for this invocation.
    #[must_use]
    pub const fn with_max_input(mut self, max_input_bytes: usize) -> Self {
        self.max_input_bytes = max_input_bytes;
        self
    }
}

impl Default for CommandLimits {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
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
    /// The caller's stdin payload exceeded the configured input bound.
    InputLimit,
    /// The caller requested cancellation of the in-flight operation.
    Cancelled,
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

    #[must_use]
    pub const fn is_cancelled(self) -> bool {
        matches!(self.kind, BoundedCommandErrorKind::Cancelled)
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
            BoundedCommandErrorKind::InputLimit => "host command input exceeded the safety bound",
            BoundedCommandErrorKind::Cancelled => "host command was cancelled",
        })
    }
}

impl std::error::Error for BoundedCommandError {}

impl From<BoundedCommandError> for io::Error {
    fn from(error: BoundedCommandError) -> Self {
        error.into_io_error()
    }
}

enum Input<'a> {
    Bytes(&'a [u8]),
    Reader(Box<dyn Read + Send>),
}

/// Computes a deadline from `timeout`, clamping overflowing durations.
fn deadline_for(timeout: Duration) -> Instant {
    deadline_after(Instant::now(), timeout)
}

fn deadline_after(now: Instant, timeout: Duration) -> Instant {
    let mut bounded = timeout.min(MAX_TIMEOUT);
    loop {
        if let Some(deadline) = now.checked_add(bounded) {
            return deadline;
        }
        if bounded.is_zero() {
            return now;
        }
        bounded /= 2;
    }
}

fn timeout_error() -> BoundedCommandError {
    BoundedCommandError::new(BoundedCommandErrorKind::Timeout, io::ErrorKind::TimedOut)
}

fn output_limit_error() -> BoundedCommandError {
    BoundedCommandError::new(
        BoundedCommandErrorKind::OutputLimit,
        io::ErrorKind::InvalidData,
    )
}

fn input_limit_error() -> BoundedCommandError {
    BoundedCommandError::new(
        BoundedCommandErrorKind::InputLimit,
        io::ErrorKind::InvalidInput,
    )
}

fn cancelled_error() -> BoundedCommandError {
    BoundedCommandError::new(
        BoundedCommandErrorKind::Cancelled,
        io::ErrorKind::Interrupted,
    )
}

fn classify_io(error: io::Error) -> BoundedCommandError {
    BoundedCommandError::new(BoundedCommandErrorKind::Io, error.kind())
}

fn input_error_from_io(error: io::Error) -> BoundedCommandError {
    let kind = match error.kind() {
        io::ErrorKind::BrokenPipe | io::ErrorKind::Other => io::ErrorKind::Other,
        kind => kind,
    };
    BoundedCommandError::new(BoundedCommandErrorKind::Input, kind)
}

/// Runs `command` with bounded stdout/stderr capture, deadline, and kill/reap.
///
/// Stdin is connected to the null device. The child is placed in its own
/// process group so a timeout or output-limit abort also terminates descendants
/// that might otherwise keep pipes open. A descendant that escapes the process
/// group can keep a pipe open, but the supervisor closes its own pipe ends,
/// kills and reaps the child with a bounded wait. Deadline expiry triggers that
/// kill/reap; it is not a strict return-by-deadline guarantee because bounded
/// cleanup may add up to the `REAP_GRACE` window (200 ms plus normal
/// poll/scheduling latency) after the deadline.
pub fn run(command: &mut Command, limits: CommandLimits) -> Result<Output, BoundedCommandError> {
    run_inner(command, None, limits, None)
}

/// Runs `command` like [`run`], aborting with
/// [`BoundedCommandErrorKind::Cancelled`] when `cancelled` becomes `true`.
///
/// If `cancelled` is already `true` on entry the call returns
/// [`BoundedCommandErrorKind::Cancelled`] before touching or spawning the child.
/// Otherwise cancellation is observed within the poll quantum and goes through
/// the same process-group kill and bounded reap path as a timeout. This is
/// useful for callers that run host commands inside an abortable task and need
/// the child terminated when the task's ownership ends.
pub fn run_cancellable(
    command: &mut Command,
    limits: CommandLimits,
    cancelled: &AtomicBool,
) -> Result<Output, BoundedCommandError> {
    run_inner(command, None, limits, Some(cancelled))
}

/// Runs `command` while writing `input` to its stdin within the deadline.
///
/// Input is borrowed rather than copied. If `input.len()` exceeds
/// [`CommandLimits::max_input_bytes`] the call fails without spawning with
/// [`BoundedCommandErrorKind::InputLimit`]. Bytes are written non-blockingly
/// while stdout and stderr are drained in the same event loop, so a child that
/// stops reading cannot deadlock the caller indefinitely. Deadline expiry
/// triggers process-group kill and a bounded reap rather than a strict
/// return-by-deadline guarantee, so the return may include up to the bounded
/// `REAP_GRACE` cleanup window (200 ms plus normal poll/scheduling latency).
pub fn run_with_input(
    command: &mut Command,
    input: &[u8],
    limits: CommandLimits,
) -> Result<Output, BoundedCommandError> {
    run_inner(command, Some(Input::Bytes(input)), limits, None)
}

/// Runs `command` while streaming `input` to its stdin within the deadline.
///
/// The reader is pumped by a detached helper thread into a small bounded
/// channel while the supervising thread owns the stdin pipe and performs
/// non-blocking writes alongside stdout/stderr draining. Total bytes read from
/// `input` are bounded by [`CommandLimits::max_input_bytes`]; exceeding the
/// bound fails with [`BoundedCommandErrorKind::InputLimit`] and kills/reaps the
/// child. Streaming delivery and drain are both governed by the same deadline.
///
/// Because an arbitrary [`Read`] implementation may block indefinitely inside
/// `read`, a timeout can detach the reader thread until that `read` call
/// returns. The child process group, stdout/stderr pipes, and stdin pipe are
/// still closed and killed/reaped; deadline expiry triggers that kill/reap and
/// the return may follow the deadline by the bounded `REAP_GRACE` cleanup
/// window (200 ms plus normal poll/scheduling latency). The detached thread
/// holds no child pipe descriptor and is never joined unboundedly.
pub fn run_with_stdin<R>(
    command: &mut Command,
    input: R,
    limits: CommandLimits,
) -> Result<Output, BoundedCommandError>
where
    R: Read + Send + 'static,
{
    run_inner(command, Some(Input::Reader(Box::new(input))), limits, None)
}

#[cfg(not(unix))]
fn run_inner(
    _command: &mut Command,
    _input: Option<Input<'_>>,
    _limits: CommandLimits,
    _cancelled: Option<&AtomicBool>,
) -> Result<Output, BoundedCommandError> {
    // Bounded supervision relies on Unix process groups and poll(2). Fail
    // closed rather than running a command without deadline/kill guarantees.
    Err(BoundedCommandError::new(
        BoundedCommandErrorKind::Spawn,
        io::ErrorKind::Unsupported,
    ))
}

#[cfg(unix)]
fn run_inner(
    command: &mut Command,
    input: Option<Input<'_>>,
    limits: CommandLimits,
    cancelled: Option<&AtomicBool>,
) -> Result<Output, BoundedCommandError> {
    use std::os::unix::process::CommandExt as _;

    if cancellation_requested(cancelled) {
        return Err(cancelled_error());
    }
    if let Some(Input::Bytes(bytes)) = &input
        && bytes.len() > limits.max_input_bytes
    {
        return Err(input_limit_error());
    }

    let deadline = deadline_for(limits.timeout);
    command.process_group(0);
    if input.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = spawn_child(command)
        .map_err(|error| BoundedCommandError::new(BoundedCommandErrorKind::Spawn, error.kind()))?;
    let mut process = ChildProcess::new(child);

    let mut pipes = match Pipes::take(&mut process.child, input.is_some()) {
        Ok(pipes) => pipes,
        Err(error) => {
            let cleanup = process.abort_bounded();
            return Err(match cleanup {
                Ok(()) => error,
                Err(cleanup_error) => cleanup_error,
            });
        }
    };

    let mut writer = match input {
        None => Writer::None,
        Some(Input::Bytes(bytes)) => Writer::Bytes {
            data: bytes,
            offset: 0,
        },
        Some(Input::Reader(reader)) => match Writer::spawn_stream(reader, limits.max_input_bytes) {
            Ok(writer) => writer,
            Err(error) => {
                let cleanup = process.abort_bounded();
                pipes.close();
                return Err(match cleanup {
                    Ok(()) => error,
                    Err(cleanup_error) => cleanup_error,
                });
            }
        },
    };

    let result = supervise_unix(
        &mut process,
        &mut pipes,
        &mut writer,
        limits,
        deadline,
        cancelled,
    );
    if result.is_err() {
        writer.stop();
    }
    let cleanup = if result.is_ok() {
        Ok(())
    } else {
        pipes.close();
        process.abort_bounded()
    };
    match (result, cleanup) {
        (Ok(output), _) => Ok(output),
        (Err(primary), Ok(())) => Err(primary),
        (Err(_), Err(cleanup_error)) => Err(cleanup_error),
    }
}

/// Spawn a preconfigured child, retrying only transient `ETXTBSY` failures
/// with a small bounded backoff. Freshly written executable fixtures can
/// briefly report `ETXTBSY` when another descriptor still has the script open
/// for writing; all other spawn errors are returned immediately.
#[cfg(unix)]
fn spawn_child(command: &mut Command) -> io::Result<Child> {
    retry_busy_spawn(|| command.spawn())
}

#[cfg(unix)]
fn retry_busy_spawn(mut spawn: impl FnMut() -> io::Result<Child>) -> io::Result<Child> {
    let busy_error = rustix::io::Errno::TXTBSY.raw_os_error();
    let mut backoff = Duration::from_millis(1);
    let mut attempt = 0;
    loop {
        match spawn() {
            Ok(child) => return Ok(child),
            Err(error)
                if error.raw_os_error() == Some(busy_error)
                    && attempt + 1 < SPAWN_RETRY_ATTEMPTS =>
            {
                thread::sleep(backoff);
                backoff = (backoff * 2).min(SPAWN_RETRY_MAX_BACKOFF);
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(unix)]
struct ChildProcess {
    child: Child,
    status: Option<ExitStatus>,
}

#[cfg(unix)]
impl ChildProcess {
    fn new(child: Child) -> Self {
        Self {
            child,
            status: None,
        }
    }

    fn poll_status(&mut self) -> Result<Option<ExitStatus>, BoundedCommandError> {
        if let Some(status) = self.status {
            return Ok(Some(status));
        }
        match self.child.try_wait() {
            Ok(Some(status)) => {
                self.status = Some(status);
                Ok(Some(status))
            }
            Ok(None) => Ok(None),
            Err(error) => Err(classify_io(error)),
        }
    }

    /// Kills the child/process group and reaps with a bounded grace window.
    ///
    /// If the child was already reaped through `try_wait`, only the process
    /// group is signalled (to stop descendants that may hold inherited pipes)
    /// and no second wait is attempted.
    fn abort_bounded(&mut self) -> Result<(), BoundedCommandError> {
        let group_result = kill_process_group(self.child.id());
        if self.status.is_some() {
            return match group_result {
                Ok(()) => Ok(()),
                Err(error) => Err(classify_io(error)),
            };
        }
        let kill_result = self.child.kill();
        let reap_deadline = deadline_for(REAP_GRACE);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    self.status = Some(status);
                    return Ok(());
                }
                Ok(None) => {}
                Err(error) => return Err(classify_io(error)),
            }
            if Instant::now() >= reap_deadline {
                break;
            }
            thread::sleep(REAP_POLL);
        }
        if let Err(error) = kill_result {
            return Err(classify_io(error));
        }
        if let Err(error) = group_result {
            return Err(classify_io(error));
        }
        Err(BoundedCommandError::new(
            BoundedCommandErrorKind::Io,
            io::ErrorKind::TimedOut,
        ))
    }
}

#[cfg(unix)]
fn kill_process_group(child_id: u32) -> io::Result<()> {
    use rustix::{
        io::Errno,
        process::{Pid, Signal, kill_process_group as rustix_kill_process_group},
    };
    let Ok(raw_pid) = i32::try_from(child_id) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid child process id",
        ));
    };
    let Some(pid) = Pid::from_raw(raw_pid) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid child process id",
        ));
    };
    match rustix_kill_process_group(pid, Signal::Kill) {
        Ok(()) | Err(Errno::SRCH) => Ok(()),
        Err(error) => Err(io::Error::from(error)),
    }
}

#[cfg(unix)]
struct Pipes {
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    stdin: Option<ChildStdin>,
}

#[cfg(unix)]
impl Pipes {
    fn take(child: &mut Child, wants_stdin: bool) -> Result<Self, BoundedCommandError> {
        let io_failure =
            || BoundedCommandError::new(BoundedCommandErrorKind::Io, io::ErrorKind::Other);
        let stdout = child
            .stdout
            .take()
            .ok_or_else(io_failure)
            .and_then(|stream| {
                set_nonblocking(&stream).map_err(classify_io)?;
                Ok(stream)
            })?;
        let stderr = match child.stderr.take().ok_or_else(io_failure) {
            Ok(stream) => stream,
            Err(error) => {
                drop(stdout);
                return Err(error);
            }
        };
        if let Err(error) = set_nonblocking(&stderr) {
            drop(stdout);
            drop(stderr);
            return Err(classify_io(error));
        }
        let stdin = if wants_stdin {
            match child.stdin.take().ok_or_else(io_failure) {
                Ok(stream) => {
                    if let Err(error) = set_nonblocking(&stream) {
                        drop(stdout);
                        drop(stderr);
                        drop(stream);
                        return Err(classify_io(error));
                    }
                    Some(stream)
                }
                Err(error) => {
                    drop(stdout);
                    drop(stderr);
                    return Err(error);
                }
            }
        } else {
            None
        };
        Ok(Self {
            stdout: Some(stdout),
            stderr: Some(stderr),
            stdin,
        })
    }

    fn close(&mut self) {
        self.stdout = None;
        self.stderr = None;
        self.stdin = None;
    }
}

#[cfg(unix)]
fn set_nonblocking<Fd: AsFd>(fd: Fd) -> io::Result<()> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    let flags = fcntl_getfl(fd.as_fd()).map_err(io::Error::from)?;
    fcntl_setfl(fd.as_fd(), flags | OFlags::NONBLOCK).map_err(io::Error::from)
}

#[cfg(unix)]
enum PumpMessage {
    Data(Vec<u8>),
    Error(io::Error),
}

#[cfg(unix)]
enum Writer<'a> {
    None,
    Bytes {
        data: &'a [u8],
        offset: usize,
    },
    Stream {
        receiver: Receiver<PumpMessage>,
        pending: Vec<u8>,
        pending_offset: usize,
        eof: bool,
        stop: Arc<AtomicBool>,
        limit_hit: Arc<AtomicBool>,
    },
}

#[cfg(unix)]
impl<'a> Writer<'a> {
    fn spawn_stream(
        reader: Box<dyn Read + Send>,
        max_input_bytes: usize,
    ) -> Result<Self, BoundedCommandError> {
        let (sender, receiver) = mpsc::sync_channel(2);
        let stop = Arc::new(AtomicBool::new(false));
        let limit_hit = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_limit = Arc::clone(&limit_hit);
        let handle = thread::Builder::new()
            .name("o3k-host-command-stdin".to_owned())
            .spawn(move || {
                pump_input(reader, sender, max_input_bytes, &thread_stop, &thread_limit);
            })
            .map_err(classify_io)?;
        drop(handle);
        Ok(Self::Stream {
            receiver,
            pending: Vec::new(),
            pending_offset: 0,
            eof: false,
            stop,
            limit_hit,
        })
    }

    fn stop(&mut self) {
        if let Self::Stream { stop, .. } = self {
            stop.store(true, Ordering::Release);
        }
    }

    fn is_done(&self, pipes: &Pipes) -> bool {
        match self {
            Self::None => true,
            Self::Bytes { data, offset } => *offset >= data.len() && pipes.stdin.is_none(),
            Self::Stream {
                pending,
                pending_offset,
                eof,
                ..
            } => *eof && *pending_offset >= pending.len() && pipes.stdin.is_none(),
        }
    }

    fn progress(
        &mut self,
        stdin: &mut Option<ChildStdin>,
        deadline: Instant,
        cancelled: Option<&AtomicBool>,
    ) -> Result<(), BoundedCommandError> {
        if cancellation_requested(cancelled) {
            return Err(cancelled_error());
        }
        match self {
            Self::None => Ok(()),
            Self::Bytes { data, offset } => {
                if *offset < data.len() {
                    let Some(pipe) = stdin.as_mut() else {
                        return Err(input_error_from_io(io::Error::other(
                            "stdin pipe unavailable",
                        )));
                    };
                    while *offset < data.len() {
                        if cancellation_requested(cancelled) {
                            return Err(cancelled_error());
                        }
                        if Instant::now() >= deadline {
                            return Err(timeout_error());
                        }
                        match pipe.write(&data[*offset..]) {
                            Ok(0) => {
                                return Err(input_error_from_io(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "stdin write made no progress",
                                )));
                            }
                            Ok(written) => *offset += written,
                            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                            Err(error) => return Err(input_error_from_io(error)),
                        }
                    }
                }
                if *offset >= data.len() {
                    stdin.take();
                }
                Ok(())
            }
            Self::Stream {
                receiver,
                pending,
                pending_offset,
                eof,
                limit_hit,
                ..
            } => {
                if limit_hit.load(Ordering::Acquire) {
                    return Err(input_limit_error());
                }
                while *pending_offset >= pending.len() && !*eof {
                    match receiver.try_recv() {
                        Ok(PumpMessage::Data(chunk)) => {
                            *pending = chunk;
                            *pending_offset = 0;
                            if !pending.is_empty() {
                                break;
                            }
                        }
                        Ok(PumpMessage::Error(error)) => {
                            return Err(input_error_from_io(error));
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            // The pump sets `limit_hit` before dropping its
                            // sender; re-check after observing disconnection so
                            // an input-limit abort cannot be mistaken for EOF
                            // and reported as a successful short command.
                            if limit_hit.load(Ordering::Acquire) {
                                return Err(input_limit_error());
                            }
                            *eof = true;
                            pending.clear();
                            *pending_offset = 0;
                            break;
                        }
                    }
                }
                if limit_hit.load(Ordering::Acquire) {
                    return Err(input_limit_error());
                }
                if *pending_offset < pending.len() {
                    let Some(pipe) = stdin.as_mut() else {
                        return Err(input_error_from_io(io::Error::other(
                            "stdin pipe unavailable",
                        )));
                    };
                    while *pending_offset < pending.len() {
                        if cancellation_requested(cancelled) {
                            return Err(cancelled_error());
                        }
                        if limit_hit.load(Ordering::Acquire) {
                            return Err(input_limit_error());
                        }
                        if Instant::now() >= deadline {
                            return Err(timeout_error());
                        }
                        match pipe.write(&pending[*pending_offset..]) {
                            Ok(0) => {
                                return Err(input_error_from_io(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "stdin write made no progress",
                                )));
                            }
                            Ok(written) => *pending_offset += written,
                            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                            Err(error) => return Err(input_error_from_io(error)),
                        }
                    }
                    if *pending_offset >= pending.len() {
                        pending.clear();
                        *pending_offset = 0;
                    }
                }
                if *eof && *pending_offset >= pending.len() {
                    if limit_hit.load(Ordering::Acquire) {
                        return Err(input_limit_error());
                    }
                    stdin.take();
                }
                Ok(())
            }
        }
    }
}

#[cfg(unix)]
fn cancellation_requested(cancelled: Option<&AtomicBool>) -> bool {
    cancelled.is_some_and(|flag| flag.load(Ordering::Acquire))
}

#[cfg(unix)]
fn pump_input(
    mut reader: Box<dyn Read + Send>,
    sender: SyncSender<PumpMessage>,
    max_input_bytes: usize,
    stop: &AtomicBool,
    limit_hit: &AtomicBool,
) {
    let mut total = 0usize;
    let mut chunk = [0_u8; 8192];
    loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        let read = match reader.read(&mut chunk) {
            Ok(0) => return,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                let _ = sender.send(PumpMessage::Error(error));
                return;
            }
        };
        let Some(next_total) = total.checked_add(read) else {
            limit_hit.store(true, Ordering::Release);
            return;
        };
        if next_total > max_input_bytes {
            limit_hit.store(true, Ordering::Release);
            return;
        }
        total = next_total;
        if stop.load(Ordering::Acquire) {
            return;
        }
        if sender
            .send(PumpMessage::Data(chunk[..read].to_vec()))
            .is_err()
        {
            return;
        }
    }
}

#[cfg(unix)]
fn drain_stream<R: Read>(
    stream: &mut Option<R>,
    buffer: &mut Vec<u8>,
    limit: usize,
    deadline: Instant,
    cancelled: Option<&AtomicBool>,
) -> Result<(), BoundedCommandError> {
    let mut chunk = [0_u8; 8192];
    let mut eof = false;
    if let Some(reader) = stream.as_mut() {
        loop {
            if cancellation_requested(cancelled) {
                return Err(cancelled_error());
            }
            if Instant::now() >= deadline {
                return Err(timeout_error());
            }
            match reader.read(&mut chunk) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(read) => {
                    let remaining = limit.saturating_sub(buffer.len());
                    if read > remaining {
                        return Err(output_limit_error());
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(classify_io(error)),
            }
        }
    }
    if eof {
        *stream = None;
    }
    Ok(())
}

#[cfg(unix)]
fn supervise_unix(
    process: &mut ChildProcess,
    pipes: &mut Pipes,
    writer: &mut Writer<'_>,
    limits: CommandLimits,
    deadline: Instant,
    cancelled: Option<&AtomicBool>,
) -> Result<Output, BoundedCommandError> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    loop {
        if cancellation_requested(cancelled) {
            return Err(cancelled_error());
        }
        // Drain captured output before advancing stdin so an output-limit
        // violation is reported deterministically even if the child has
        // already exited and its stdin pipe returns a broken-pipe error.
        drain_stream(
            &mut pipes.stdout,
            &mut stdout,
            limits.max_output_bytes,
            deadline,
            cancelled,
        )?;
        drain_stream(
            &mut pipes.stderr,
            &mut stderr,
            limits.max_output_bytes,
            deadline,
            cancelled,
        )?;
        writer.progress(&mut pipes.stdin, deadline, cancelled)?;
        let status = process.poll_status()?;
        if cancellation_requested(cancelled) {
            return Err(cancelled_error());
        }
        if Instant::now() >= deadline {
            return Err(timeout_error());
        }
        if let Some(status) = status
            && pipes.stdout.is_none()
            && pipes.stderr.is_none()
            && writer.is_done(pipes)
        {
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }
        wait_for_events(pipes, writer, deadline)?;
    }
}

#[cfg(unix)]
fn wait_for_events(
    pipes: &Pipes,
    writer: &Writer<'_>,
    deadline: Instant,
) -> Result<(), BoundedCommandError> {
    use rustix::event::{PollFd, PollFlags, poll};
    let now = Instant::now();
    if now >= deadline {
        return Ok(());
    }
    let remaining = deadline.saturating_duration_since(now);
    let quantum = if matches!(writer, Writer::Stream { .. }) {
        STREAM_POLL_QUANTUM
    } else {
        POLL_QUANTUM
    };
    let wait = remaining.min(quantum);
    let wait_ms = wait.as_millis().clamp(1, i32::MAX as u128) as i32;
    let mut fds = Vec::with_capacity(3);
    if let Some(stream) = &pipes.stdout {
        fds.push(PollFd::from_borrowed_fd(
            stream.as_fd(),
            PollFlags::IN | PollFlags::HUP | PollFlags::ERR,
        ));
    }
    if let Some(stream) = &pipes.stderr {
        fds.push(PollFd::from_borrowed_fd(
            stream.as_fd(),
            PollFlags::IN | PollFlags::HUP | PollFlags::ERR,
        ));
    }
    if let Some(stdin) = &pipes.stdin {
        let wants_write = match writer {
            Writer::None => false,
            Writer::Bytes { data, offset } => *offset < data.len(),
            Writer::Stream {
                pending,
                pending_offset,
                ..
            } => *pending_offset < pending.len(),
        };
        if wants_write {
            fds.push(PollFd::from_borrowed_fd(
                stdin.as_fd(),
                PollFlags::OUT | PollFlags::HUP | PollFlags::ERR,
            ));
        }
    }
    if fds.is_empty() {
        thread::sleep(wait);
        return Ok(());
    }
    match poll(&mut fds, wait_ms) {
        Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
        Err(error) => Err(classify_io(io::Error::from(error))),
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    struct SlowReader {
        delay: Duration,
        completed: bool,
    }

    impl Read for SlowReader {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            if self.completed {
                return Ok(0);
            }
            thread::sleep(self.delay);
            self.completed = true;
            Ok(0)
        }
    }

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
    fn output_limit_wins_even_when_child_exits_immediately() {
        for _ in 0..5 {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", "head -c 1025 /dev/zero"]);
            let error = run(
                &mut command,
                CommandLimits::new(Duration::from_secs(2), 1024),
            )
            .expect_err("output over bound must fail even after fast child exit");
            assert_eq!(error.kind(), BoundedCommandErrorKind::OutputLimit);
            assert_eq!(error.io_kind(), io::ErrorKind::InvalidData);
        }
        let mut exact = Command::new("/bin/sh");
        exact.args(["-c", "head -c 1024 /dev/zero"]);
        let output = run(&mut exact, CommandLimits::new(Duration::from_secs(2), 1024))
            .expect("output exactly at bound succeeds");
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 1024);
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

    #[test]
    fn overflowing_timeout_is_clamped_instead_of_disabling_deadline() {
        let now = Instant::now();
        let deadline = deadline_after(now, Duration::MAX);
        assert!(deadline > now);
        assert!(deadline.saturating_duration_since(now) <= MAX_TIMEOUT);

        let mut command = Command::new("/bin/true");
        let output = run(&mut command, CommandLimits::new(Duration::MAX, 4096))
            .expect("huge timeout must not overflow or panic");
        assert!(output.status.success());
    }

    #[test]
    fn descendant_in_group_holding_descriptors_times_out_promptly() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 5 & exit 0"]);
        let started = Instant::now();
        let error = run(
            &mut command,
            CommandLimits::new(Duration::from_millis(150), 4096),
        )
        .expect_err("background descendant holding pipes must not complete as success");
        assert_eq!(error.kind(), BoundedCommandErrorKind::Timeout);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "elapsed {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn escaped_group_holder_does_not_delay_timeout() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "(setsid sleep 5 &) ; exec sleep 30"]);
        let started = Instant::now();
        let error = run(
            &mut command,
            CommandLimits::new(Duration::from_millis(150), 4096),
        )
        .expect_err("outside-group descriptor holder must not delay timeout");
        assert_eq!(error.kind(), BoundedCommandErrorKind::Timeout);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "elapsed {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn blocking_stdin_reader_does_not_delay_child_exit_timeout() {
        let mut command = Command::new("/bin/true");
        let started = Instant::now();
        let error = run_with_stdin(
            &mut command,
            SlowReader {
                delay: Duration::from_secs(2),
                completed: false,
            },
            CommandLimits::new(Duration::from_millis(100), 4096),
        )
        .expect_err("blocked streaming reader must exceed deadline");
        assert_eq!(error.kind(), BoundedCommandErrorKind::Timeout);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "elapsed {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn oversized_input_is_rejected_with_input_limit() {
        let input = vec![b'a'; 33];
        let mut command = Command::new("/bin/cat");
        let error = run_with_input(
            &mut command,
            &input,
            CommandLimits::new(Duration::from_secs(1), 4096).with_max_input(32),
        )
        .expect_err("oversized byte input must fail");
        assert_eq!(error.kind(), BoundedCommandErrorKind::InputLimit);
        assert_eq!(error.io_kind(), io::ErrorKind::InvalidInput);

        let mut command = Command::new("/bin/cat");
        let error = run_with_stdin(
            &mut command,
            io::Cursor::new(vec![b'b'; 33]),
            CommandLimits::new(Duration::from_secs(1), 4096).with_max_input(32),
        )
        .expect_err("oversized streamed input must fail");
        assert_eq!(error.kind(), BoundedCommandErrorKind::InputLimit);

        // The child exits successfully before the pump observes the limit.
        // Disconnection of the pump channel must still surface InputLimit
        // rather than a truncated success or an input write error.
        for _ in 0..5 {
            let mut command = Command::new("/bin/true");
            let error = run_with_stdin(
                &mut command,
                io::Cursor::new(vec![b'c'; 33]),
                CommandLimits::new(Duration::from_secs(1), 4096).with_max_input(32),
            )
            .expect_err("oversized streamed input must not become success on fast exit");
            assert_eq!(error.kind(), BoundedCommandErrorKind::InputLimit);
        }
    }

    #[test]
    fn output_limit_wins_over_broken_stdin_when_child_exits() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "head -c 1025 /dev/zero; exit 0"]);
        let error = run_with_input(
            &mut command,
            &vec![b'x'; 128 * 1024],
            CommandLimits::new(Duration::from_secs(2), 1024).with_max_input(128 * 1024),
        )
        .expect_err("oversized output must be reported even with unwritten stdin");
        assert_eq!(error.kind(), BoundedCommandErrorKind::OutputLimit);
    }

    #[test]
    fn cancellation_kills_process_group_promptly() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&cancelled);
        let trigger = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            signal.store(true, Ordering::Release);
        });
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 30 & wait"]);
        let started = Instant::now();
        let error = run_cancellable(
            &mut command,
            CommandLimits::new(Duration::from_secs(30), 4096),
            &cancelled,
        )
        .expect_err("cancelled command must not succeed");
        trigger.join().expect("trigger thread joins");
        assert_eq!(error.kind(), BoundedCommandErrorKind::Cancelled);
        assert!(error.is_cancelled());
        assert_eq!(error.io_kind(), io::ErrorKind::Interrupted);
        assert_eq!(error.to_string(), "host command was cancelled");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "elapsed {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn child_that_stops_reading_times_out_without_deadlock() {
        let input = vec![b'x'; 256 * 1024];
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 30"]);
        let started = Instant::now();
        let error = run_with_input(
            &mut command,
            &input,
            CommandLimits::new(Duration::from_millis(150), 4096).with_max_input(input.len()),
        )
        .expect_err("child refusing stdin must time out");
        assert_eq!(error.kind(), BoundedCommandErrorKind::Timeout);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "elapsed {:?}",
            started.elapsed()
        );

        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 30"]);
        let started = Instant::now();
        let error = run_with_stdin(
            &mut command,
            io::Cursor::new(input.clone()),
            CommandLimits::new(Duration::from_millis(150), 4096).with_max_input(input.len()),
        )
        .expect_err("child refusing streamed stdin must time out");
        assert_eq!(error.kind(), BoundedCommandErrorKind::Timeout);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "elapsed {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn spawn_retry_is_limited_to_transient_etxtbsy() {
        let mut attempts = 0;
        let error = retry_busy_spawn(|| {
            attempts += 1;
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "not transient",
            ))
        })
        .expect_err("non-ETXTBSY spawn failure must surface immediately");
        assert_eq!(attempts, 1);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        let mut attempts = 0;
        let mut child = retry_busy_spawn(|| {
            attempts += 1;
            if attempts < 3 {
                Err(io::Error::from_raw_os_error(
                    rustix::io::Errno::TXTBSY.raw_os_error(),
                ))
            } else {
                Command::new("/bin/true").spawn()
            }
        })
        .expect("transient ETXTBSY retries and then spawns");
        assert_eq!(attempts, 3);
        let _ = child.wait();

        let mut attempts = 0;
        let error = retry_busy_spawn(|| {
            attempts += 1;
            Err(io::Error::from_raw_os_error(
                rustix::io::Errno::TXTBSY.raw_os_error(),
            ))
        })
        .expect_err("persistent ETXTBSY must stop after the bounded attempt budget");
        assert_eq!(attempts, SPAWN_RETRY_ATTEMPTS);
        assert_eq!(
            error.raw_os_error(),
            Some(rustix::io::Errno::TXTBSY.raw_os_error())
        );
    }

    #[test]
    fn executing_a_script_while_a_write_handle_is_open_retries_until_released() {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            time::{SystemTime, UNIX_EPOCH},
        };

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "o3k-host-command-spawn-retry-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        let script = dir.join("fake.sh");
        fs::write(&script, "#!/bin/sh\nprintf ok\n").expect("script");
        let mut permissions = fs::metadata(&script).expect("metadata").permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script, permissions).expect("permissions");
        let write_handle = fs::OpenOptions::new()
            .write(true)
            .open(&script)
            .expect("hold write handle");
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            drop(write_handle);
        });
        let mut command = Command::new(&script);
        let output = run(
            &mut command,
            CommandLimits::new(Duration::from_secs(2), 4096),
        )
        .expect("spawn succeeds after ETXTBSY clears");
        release.join().expect("release thread");
        assert!(output.status.success());
        assert_eq!(output.stdout, b"ok");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn already_cancelled_call_does_not_spawn_child() {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "o3k-host-command-cancel-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        let marker = dir.join("spawned");
        let mut command = Command::new("/bin/sh");
        command.args(["-c", &format!(": > '{}'", marker.display())]);
        let cancelled = AtomicBool::new(true);
        let limits = CommandLimits::new(Duration::from_secs(1), 4096);
        let error = run_cancellable(&mut command, limits, &cancelled)
            .expect_err("pre-cancelled call must fail");
        assert!(error.is_cancelled());

        let mut missing = Command::new("/nonexistent/o3k-host-command-pre-cancel");
        let error = run_cancellable(&mut missing, limits, &cancelled)
            .expect_err("pre-cancelled call must not attempt spawn");
        assert!(
            error.is_cancelled(),
            "pre-cancelled call must return Cancelled before spawn errors are possible"
        );
        thread::sleep(Duration::from_millis(20));
        assert!(
            !marker.exists(),
            "pre-cancelled command must not start a child process"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_byte_input_fails_without_spawning_child() {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "o3k-host-command-input-limit-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        let marker = dir.join("spawned");
        let mut command = Command::new("/bin/sh");
        command.args(["-c", &format!(": > '{}'", marker.display())]);
        let limits = CommandLimits::new(Duration::from_secs(1), 4096).with_max_input(4);
        let error = run_with_input(&mut command, b"oversized", limits)
            .expect_err("oversized byte input must fail before spawn");
        assert_eq!(error.kind(), BoundedCommandErrorKind::InputLimit);

        let mut missing = Command::new("/nonexistent/o3k-host-command-input-limit");
        let error = run_with_input(&mut missing, b"oversized", limits)
            .expect_err("input limit must be enforced before spawn");
        assert_eq!(
            error.kind(),
            BoundedCommandErrorKind::InputLimit,
            "input-limit failure must not be replaceable by a spawn error"
        );
        thread::sleep(Duration::from_millis(20));
        assert!(
            !marker.exists(),
            "input-limit failure must not start a child process"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
