//! The macOS denial trace: Seatbelt's denials, read out of the live unified log.
//!
//! There are no preconditions to refuse on ([spec §14.5]). The kernel logs every denial in the
//! confined tree under the run's **denial tag** ([`crate::backend::denial_tag`]), so the trace is
//! the `log stream` of those, filtered on that tag and drained through playpen. The stream is
//! joined when the trace is opened, before the fork, because `log stream` shows nothing logged
//! before it attached.
//!
//! One `log stream` serves all of a user's runs, because each costs a share of a core whatever it
//! is asked to match ([#221]). It belongs to a **streamer**: a detached process, started by the
//! first run, that listens on a socket in the state directory and hands each run the lines
//! carrying its tag. It ends a few seconds after the last run leaves. If it dies, every run that
//! has joined it sees the stream end, and its recording is unverified from that point.
//!
//! Every run is streamed, because the log does not reliably keep a denial once it was shown
//! ([ADR 0035]): the denials go into the run's **recording**, beside its record, and into the file
//! `--trace-denials` names where the flag was given. One stream feeds both.
//!
//! Neither its attaching nor its draining is taken on trust. playpen provokes a denial of its own
//! under the run's tag, a **mark**, and waits to see it come through: at open, so the child's
//! first denials cannot be lost to the race, and at stop, so the last are not cut off. A mark
//! that never comes leaves both files **unverified**. Marks are told apart from the agent's
//! denials by the message the kernel appends, which is the profile's and never the agent's to
//! choose.
//!
//! [#221]: https://github.com/firefly-engineering/playpen/issues/221
//! [ADR 0035]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0035-macos-records-each-runs-denials-live.md
//! [spec §14.5]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#145---trace-denials

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use crate::backend::DENIAL_TAG_PREFIX;
use crate::code::Code;
use crate::record::{self, RecordingState, RunId, UNVERIFIED};
use crate::refusal::Refusal;

/// How long a mark may take to come through before the stream is taken not to have attached, or
/// not to have drained. A denial reaches `log stream` within milliseconds, measured on macOS 26.
const MARK_BUDGET: Duration = Duration::from_secs(2);

/// How `log stream` begins the notice that it dropped messages, whatever its style. It goes to
/// whichever of its two outputs it likes, so the [`TETHER`] makes them one.
const DROPPED: &str = "=== Messages dropped";

/// The type of the entry that says the logging system itself lost some.
const LOSS: &str = "lossEvent";

/// How often a mark is provoked again while waiting for one: one provoked before the stream
/// attached is never shown, so it is repeated until one is.
const MARK_EVERY: Duration = Duration::from_millis(100);

/// Why a stream that did not last the run leaves a gap.
const ENDED: &str = "the log stream ended mid-run";

/// How long the streamer waits, with no run joined, before it ends. A run that is about to start
/// another, or a launch that is joining as the last one leaves, keeps the stream it would
/// otherwise have to start again.
#[cfg(not(test))]
const IDLE_GRACE: Duration = Duration::from_secs(3);
#[cfg(test)]
const IDLE_GRACE: Duration = Duration::from_secs(2);

/// How soon a run that cannot join the streamer starts one again: the one it started may have
/// lost the election to a streamer that was on its way out.
const RESTART_AFTER: Duration = Duration::from_millis(500);

/// The streamer's socket, and the lock whose holder is the streamer, in the state directory. Short,
/// because a socket's path is limited to [`socket_path`]'s bound.
const SOCKET: &str = "denials.sock";
const LOCK: &str = "denials.lock";

/// The first argument with which the playpen binary is the streamer, followed by the state
/// directory. It is not a subcommand: the binary is started so by a run and by nothing else, so it
/// is left out of `--help` and parsed by [`streamer`] before the command line is.
pub const STREAMER_ARG: &str = "__denial-streamer";

/// Runs the stream for exactly as long as its streamer lives. `log stream` would outlast a
/// streamer that was killed or aborted: it writes only when a denial matches, so it would never
/// meet the closed pipe. This shell waits on a stdin only the streamer holds open, and takes its
/// process group, which is its own, down with it. It closes its stdout, so that the stream's end
/// is seen as one. `KILL`, because a caller that ignores `TERM` has every process here ignore it.
const TETHER: &str = r#""$@" 2>&1 & exec >&-; read -r _; kill -s KILL 0"#;

/// The system's two programs a trace is made with, by path: `log` alone is a zsh builtin. A value,
/// so a test can stand in for a log it cannot make fail. It also says how a streamer is started,
/// because a test has no playpen binary to start one with.
#[derive(Debug, Clone)]
struct Programs {
    log: PathBuf,
    sandbox_exec: PathBuf,
    /// Start a streamer for the state directory, which need not have bound its socket on return.
    start: fn(&Programs, &Path) -> Result<(), String>,
}

impl Programs {
    fn host() -> Self {
        Self {
            log: "/usr/bin/log".into(),
            sandbox_exec: "/usr/bin/sandbox-exec".into(),
            start: reexec,
        }
    }
}

/// One run's denials being collected: its share of the streamer's `log stream`, draining into its
/// files.
#[derive(Debug)]
pub struct Tracing {
    /// The file the operator named, where `--trace-denials` was given.
    trace: Option<PathBuf>,
    /// The live stream, or why there is none or it was not seen to attach.
    stream: Result<Stream, String>,
    /// What can be said of the recording so far.
    recording: RecordingState,
}

/// A connection to the streamer seen to attach. Read on the supervisor's own thread until the
/// fork, because the supervisor must be single-threaded through it ([`crate::supervisor`]), and by
/// a drain thread from then on, as the Linux trace's journal is.
#[derive(Debug)]
struct Stream {
    /// The same connection as the one being read, so that [`Stream::finish`] can end the read.
    conn: UnixStream,
    programs: Programs,
    tag: String,
    /// Until the drain starts: the connection, what was read of it past the open mark, and the
    /// files.
    pending: Option<(UnixStream, Vec<u8>, Sinks)>,
    /// Once it has: the thread writing each denial into the files, and the marks it saw instead.
    drain: Option<(JoinHandle<Sinks>, Receiver<Mark>)>,
}

/// Where each denial is written.
#[derive(Debug)]
struct Sinks {
    recording: Sink,
    trace: Option<Sink>,
}

impl Sinks {
    fn write(&mut self, line: &str) {
        self.recording.write(line);
        if let Some(trace) = &mut self.trace {
            trace.write(line);
        }
    }

    /// Denials may be missing from here on, because of `why`. The recording says so at once, and
    /// in itself: `explain --run` may read it while the run goes on, before the record can.
    fn miss(&mut self, why: &str) {
        if self.recording.failed.is_none() {
            self.recording.write(&format!("{UNVERIFIED}{why}\n"));
        }
        for sink in [Some(&mut self.recording), self.trace.as_mut()]
            .into_iter()
            .flatten()
        {
            sink.failed.get_or_insert_with(|| why.to_owned());
        }
    }
}

/// One file, and why it may be missing a denial if it may: a gap must be said.
#[derive(Debug)]
struct Sink {
    file: File,
    failed: Option<String>,
}

impl Sink {
    fn new(file: File) -> Self {
        Self { file, failed: None }
    }

    fn write(&mut self, line: &str) {
        if let Err(err) = self.file.write_all(line.as_bytes()) {
            self.failed
                .get_or_insert_with(|| format!("a denial could not be written: {err}"));
        }
    }
}

/// Which of playpen's own denials came through.
#[derive(Debug, PartialEq)]
enum Mark {
    Open,
    Stop,
}

impl Mark {
    /// The message the mark's denial carries, as its last line: the run's tag, so the stream's
    /// filter passes it, and a word the agent's denials, which carry the bare tag, never end with.
    fn message(&self, tag: &str) -> String {
        match self {
            Mark::Open => format!("{tag} mark open"),
            Mark::Stop => format!("{tag} mark stop"),
        }
    }

    /// Provoke the mark: a throwaway sandbox under the run's tag, denied the one exec it makes.
    /// Written as a profile here rather than built through the backend: nono compiles a
    /// capability set, and has no way to ask for one denial and nothing else.
    fn provoke(&self, sandbox_exec: &Path, tag: &str) -> Result<(), String> {
        let profile = format!(
            "(version 1)(allow default)(deny process-exec (literal \"/usr/bin/true\") (with message \"{}\"))",
            self.message(tag)
        );
        let mut provoking = Command::new(sandbox_exec)
            .args(["-p", &profile, "/usr/bin/true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| format!("the mark could not be provoked: {err}"))?;
        // Its status is nothing to go by: the mark coming through is. It is waited for only so as
        // not to leave a zombie, which [`reapable`] makes safe.
        let _ = provoking.wait();
        Ok(())
    }
}

/// Sort one line of the stream: a mark is returned, a denial is written into `sinks` as one line,
/// a notice that messages were lost is a gap in every sink, whoever's they were, and anything else,
/// the stream's banner among it, is dropped. The kernel puts the profile's
/// message on the denial's last line, so a mark is told by that line alone, which the agent
/// cannot choose. A newline the agent put in a denied path is escaped, so it cannot forge a line.
fn sort(line: &str, tag: &str, sinks: &mut Sinks) -> Option<Mark> {
    let lost = "the log stream dropped messages";
    if line.starts_with(DROPPED) {
        sinks.miss(lost);
        return None;
    }
    let entry: serde_json::Value = serde_json::from_str(line).ok()?;
    if entry["eventType"] == LOSS {
        sinks.miss(lost);
        return None;
    }
    let (at, message) = (
        entry["timestamp"].as_str()?,
        entry["eventMessage"].as_str()?,
    );
    let (denial, last) = message.rsplit_once('\n').unwrap_or((message, ""));
    for mark in [Mark::Open, Mark::Stop] {
        if last == mark.message(tag) {
            return Some(mark);
        }
    }
    sinks.write(&format!("{at} {}\n", denial.replace('\n', "\\n")));
    None
}

/// Start streaming the denials of `run` into its recording, in the state directory `state`, and
/// into `trace` where `--trace-denials` named a file. Both are created empty, so an operator
/// reading the trace sees this run's denials and never the last run's. Refused only when a file
/// cannot be created. For the flag's operand that is the invocation's problem, and no
/// `refusal.trace.*` code would be true of it; for the recording it is playpen's own state.
pub fn open(trace: Option<&Path>, state: &Path, run: &RunId) -> Result<Option<Tracing>, Refusal> {
    reapable();
    open_with(Programs::host(), trace, state, run).map(Some)
}

/// Put `SIGCHLD` at its default action. Under an ignored one the kernel reaps every child itself,
/// and macOS wakes a wait for one of them only once the last has exited. The stream is a child that
/// lasts the run, so the first wait beside it, a mark's or a minter's, would never return. A caller
/// can hand playpen that disposition, and the floor self-test restores it. It is not restored
/// here: the supervisor puts its own handler in its place before the fork, and the agent starts
/// with the default either way.
fn reapable() {
    // SAFETY: a valid signal and a valid disposition; this cannot fail for `SIGCHLD`.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
}

/// [`open`], with the programs handed in.
fn open_with(
    programs: Programs,
    trace: Option<&Path>,
    state: &Path,
    run: &RunId,
) -> Result<Tracing, Refusal> {
    let traced = trace
        .map(|file| {
            File::create(file).map(Sink::new).map_err(|err| {
                Refusal::new(
                    Code::InvocationUsage,
                    format!("--trace-denials cannot write {}: {err}", file.display()),
                )
            })
        })
        .transpose()?;
    let sinks = Sinks {
        recording: Sink::new(record::create_recording(state, run)?),
        trace: traced,
    };
    // The tag the backend attaches to this run's default deny, taken from the backend so the two
    // cannot drift. It is a run id behind a fixed prefix, so it needs no quoting in a predicate.
    let stream = crate::backend::denial_tag(run)
        .ok_or_else(|| "the run has no denial tag to stream".to_string())
        .and_then(|tag| stream(programs, state, sinks, tag));
    Ok(Tracing {
        trace: trace.map(Path::to_owned),
        recording: match &stream {
            Ok(_) => RecordingState::Attached,
            Err(why) => RecordingState::Unverified { why: why.clone() },
        },
        stream,
    })
}

/// Join the streamer's stream of `tag`'s denials, starting a streamer where there is none, and
/// wait, on this thread, for it to attach.
fn stream(
    programs: Programs,
    state: &Path,
    mut sinks: Sinks,
    tag: String,
) -> Result<Stream, String> {
    // A streamer that was ending as this run joined it drops the connection before the open mark
    // can come back through it. That says nothing of the log, so join once more, which finds or
    // starts another.
    // shortcut: the second join has a budget of its own, so a launch may wait twice as long as the
    // marks' budget, upgrade to one shared deadline if that is ever felt.
    let mut again = true;
    loop {
        let conn = join(&programs, state, &tag)?;
        let attached = attach(&conn, &mut sinks, &programs.sandbox_exec, &tag)
            .map_err(|why| format!("the log stream was not seen to attach: {why}"))?;
        match attached {
            Some(past) => {
                let conn_for_finish = conn
                    .try_clone()
                    .map_err(|err| format!("the log stream could not be shared: {err}"))?;
                return Ok(Stream {
                    conn: conn_for_finish,
                    programs,
                    tag,
                    pending: Some((conn, past, sinks)),
                    drain: None,
                });
            }
            None if again => again = false,
            None => return Err("the log stream was not seen to attach: the stream ended".into()),
        }
    }
}

/// The streamer's socket in `state`, or why there cannot be one: a socket's path has a bound that
/// the state directory may exceed.
fn socket_path(state: &Path) -> Result<PathBuf, String> {
    let path = state.join(SOCKET);
    // SAFETY: `sockaddr_un` is plain data, for which all zeroes is a valid value; only its size is
    // read.
    let room = unsafe { std::mem::zeroed::<libc::sockaddr_un>() }
        .sun_path
        .len()
        - 1;
    let len = path.as_os_str().len();
    if len > room {
        return Err(format!(
            "the state directory is too deep for the log streamer's socket: {} is {len} bytes and a socket path may have {room}",
            path.display()
        ));
    }
    Ok(path)
}

/// Connect to the streamer and say which run's denials are wanted, starting a streamer if nothing
/// answers, and again every [`RESTART_AFTER`] while nothing does, until [`MARK_BUDGET`] is out.
fn join(programs: &Programs, state: &Path, tag: &str) -> Result<UnixStream, String> {
    let socket = socket_path(state)?;
    let deadline = Instant::now() + MARK_BUDGET;
    let mut started: Option<Instant> = None;
    loop {
        let err = match UnixStream::connect(&socket) {
            Ok(mut conn) => match conn.write_all(format!("{tag}\n").as_bytes()) {
                Ok(()) => return Ok(conn),
                Err(err) => err,
            },
            Err(err) => err,
        };
        if started.is_none_or(|at| at.elapsed() >= RESTART_AFTER) {
            (programs.start)(programs, state)?;
            started = Some(Instant::now());
        }
        if Instant::now() > deadline {
            return Err(format!(
                "the log streamer could not be joined within {MARK_BUDGET:?}: {err}"
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Start the streamer as playpen's own binary, detached: double-forked by a shell that is waited
/// for at once, so that it is launchd's child and never one of the supervisor's, whose exits the
/// supervisor must not see, and in a process group of its own, so that a `^C` meant for the agent
/// does not end the stream of the other runs.
fn reexec(_programs: &Programs, state: &Path) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|err| format!("the log streamer's program is unknown: {err}"))?;
    let status = Command::new("/bin/sh")
        .args(["-c", r#""$@" </dev/null >/dev/null 2>&1 &"#, "sh"])
        .arg(exe)
        .args([STREAMER_ARG])
        .arg(state)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .status()
        .map_err(|err| format!("the log streamer could not be started: {err}"))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("the log streamer could not be started: {status}"))
}

/// The streamer, if `args` are the ones [`reexec`] starts it with, and the status it ends with.
/// Called before the command line is parsed, so the entry stays out of the CLI.
pub fn streamer(args: &[OsString]) -> Option<i32> {
    let [_, flag, state] = args else { return None };
    if flag != STREAMER_ARG {
        return None;
    }
    reapable();
    Some(match serve(&Programs::host(), Path::new(state)) {
        Ok(()) => 0,
        Err(_) => 1,
    })
}

/// What reaches the streamer's loop.
enum Event {
    /// A line of the stream.
    Line(String),
    /// The stream ended.
    LogEnded,
    /// A run asked for the denials under `tag`, and is written to through the connection.
    Joined(u64, String, UnixStream),
    /// A run's connection ended.
    Left(u64),
}

/// Who a line of the stream is for.
enum Audience {
    /// Every run: the log lost messages, and nobody can tell whose.
    Everyone,
    /// The run whose tag begins the last line of the message, which the agent cannot choose.
    Last(String),
    /// Nobody: the banner, or an entry with no message.
    Nobody,
}

fn audience(line: &str) -> Audience {
    if line.starts_with(DROPPED) {
        return Audience::Everyone;
    }
    let Ok(entry) = serde_json::from_str::<serde_json::Value>(line) else {
        return Audience::Nobody;
    };
    if entry["eventType"] == LOSS {
        return Audience::Everyone;
    }
    match entry["eventMessage"].as_str() {
        Some(message) => Audience::Last(message.rsplit('\n').next().unwrap_or("").to_owned()),
        None => Audience::Nobody,
    }
}

/// Spawn the `log stream` of every run's denials under the [`TETHER`], in a process group of its
/// own. Nothing of it reaches the streamer's stderr. One JSON object per line, so a denial is
/// read by field rather than picked out of text, and the banner, which is not JSON, falls away.
fn tethered(programs: &Programs) -> std::io::Result<Child> {
    Command::new("/bin/sh")
        .args(["-c", TETHER, "sh"])
        .arg(&programs.log)
        .args(["stream", "--style", "ndjson", "--predicate"])
        .arg(format!(
            "sender == \"Sandbox\" AND eventMessage CONTAINS \"{DENIAL_TAG_PREFIX}\""
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
}

/// Be the streamer of `state`, unless there is one: one `log stream`, whose lines are handed to the
/// runs joined by their tags. Ends when no run has been joined for [`IDLE_GRACE`] or when the log
/// does, closing every connection, and takes its `log` with it either way.
fn serve(programs: &Programs, state: &Path) -> Result<(), String> {
    let socket = socket_path(state)?;
    let lock = File::options()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(state.join(LOCK))
        .map_err(|err| format!("the streamer's lock could not be opened: {err}"))?;
    // SAFETY: a valid descriptor, which `lock` holds open until the streamer is done.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        // Another streamer is alive, and it is the one to join.
        return if err.kind() == std::io::ErrorKind::WouldBlock {
            Ok(())
        } else {
            Err(format!("the streamer's lock could not be taken: {err}"))
        };
    }
    // Holding the lock, whatever is here is a dead streamer's.
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)
        .map_err(|err| format!("the streamer's socket could not be bound: {err}"))?;
    std::fs::set_permissions(&socket, PermissionsExt::from_mode(0o600))
        .map_err(|err| format!("the streamer's socket could not be restricted: {err}"))?;
    let mut log =
        tethered(programs).map_err(|err| format!("the log could not be streamed: {err}"))?;
    let (send, events) = channel();
    if let Some(out) = log.stdout.take() {
        let send = send.clone();
        std::thread::spawn(move || {
            let mut out = BufReader::new(out);
            let mut line = Vec::new();
            while out.read_until(b'\n', &mut line).is_ok_and(|read| read > 0) {
                let _ = send.send(Event::Line(String::from_utf8_lossy(&line).into_owned()));
                line.clear();
            }
            let _ = send.send(Event::LogEnded);
        });
    }
    let done = Arc::new(AtomicBool::new(false));
    let accepting = Arc::clone(&done);
    std::thread::spawn(move || {
        for (id, conn) in (1..).zip(listener.incoming()) {
            if accepting.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(conn) = conn {
                let send = send.clone();
                std::thread::spawn(move || greet(id, conn, &send));
            }
        }
    });
    let mut conns: HashMap<u64, (String, UnixStream)> = HashMap::new();
    let mut idle_since = Some(Instant::now());
    loop {
        let wait = idle_since.map_or(IDLE_GRACE, |at| IDLE_GRACE.saturating_sub(at.elapsed()));
        match events.recv_timeout(wait) {
            Ok(Event::Line(line)) => hand_out(&line, &mut conns),
            Ok(Event::Joined(id, tag, conn)) => {
                conns.insert(id, (tag, conn));
            }
            Ok(Event::Left(id)) => {
                conns.remove(&id);
            }
            Ok(Event::LogEnded) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        idle_since = match (conns.is_empty(), idle_since) {
            (true, at) => Some(at.unwrap_or_else(Instant::now)),
            (false, _) => None,
        };
        if idle_since.is_some_and(|at| at.elapsed() >= IDLE_GRACE) {
            break;
        }
    }
    // The whole group, whether or not the shell leading it is still alive.
    if let Ok(group) = libc::pid_t::try_from(log.id()) {
        // SAFETY: the group is the child's own, made by `process_group(0)`, and the child is not
        // reaped yet, so its id names nothing else.
        unsafe { libc::killpg(group, libc::SIGKILL) };
    }
    let _ = log.wait();
    for (_, conn) in conns.values() {
        let _ = conn.shutdown(Shutdown::Both);
    }
    done.store(true, Ordering::SeqCst);
    // `accept` is woken by a connection of its own, which `done` makes it drop. It is not waited
    // for: if the socket was removed under the streamer there is nothing to wake it with, and the
    // process is about to end.
    let _ = UnixStream::connect(&socket);
    let _ = std::fs::remove_file(&socket);
    drop(lock);
    Ok(())
}

/// Write `line` to the runs it is for. A run whose connection cannot be written to is dropped: it
/// is gone, or it reads too slowly to hold the others up, and either way it sees the stream end.
fn hand_out(line: &str, conns: &mut HashMap<u64, (String, UnixStream)>) {
    let audience = audience(line);
    let line = if line.ends_with('\n') {
        line.to_owned()
    } else {
        format!("{line}\n")
    };
    conns.retain(|_, (tag, conn)| {
        let wanted = match &audience {
            Audience::Everyone => true,
            Audience::Last(last) => last.starts_with(tag.as_str()),
            Audience::Nobody => false,
        };
        let kept = !wanted || conn.write_all(line.as_bytes()).is_ok();
        if !kept {
            let _ = conn.shutdown(Shutdown::Both);
        }
        kept
    });
}

/// Read which run's denials a connection wants, hand the connection to the loop, and report when it
/// ends. A connection that does not say within [`MARK_BUDGET`], or whose tag is not a run's, is
/// closed: a tag that is only a prefix would be handed every run's denials.
fn greet(id: u64, conn: UnixStream, send: &Sender<Event>) {
    let _ = conn.set_read_timeout(Some(MARK_BUDGET));
    let _ = conn.set_write_timeout(Some(MARK_BUDGET));
    let Ok(writer) = conn.try_clone() else { return };
    let mut reader = BufReader::new(conn.take(256));
    let mut tag = String::new();
    let wanted = reader.read_line(&mut tag).is_ok()
        && tag
            .trim_end()
            .strip_prefix(DENIAL_TAG_PREFIX)
            .and_then(RunId::parse)
            .is_some();
    if !wanted {
        let _ = writer.shutdown(Shutdown::Both);
        return;
    }
    let _ = writer.set_read_timeout(None);
    let _ = send.send(Event::Joined(id, tag.trim_end().to_owned(), writer));
    // Whatever else a run says is nothing; its end is what is waited for.
    let mut reader = reader.into_inner().into_inner();
    let mut sink = [0; 64];
    while reader.read(&mut sink).is_ok_and(|read| read > 0) {}
    let _ = send.send(Event::Left(id));
}

/// Provoke the open mark every [`MARK_EVERY`] until it comes through: one made before the stream
/// attached is never shown. No thread: the connection is polled. Returns what was read past the
/// mark, or `None` if the streamer ended the connection first.
fn attach(
    conn: &UnixStream,
    sinks: &mut Sinks,
    sandbox_exec: &Path,
    tag: &str,
) -> Result<Option<Vec<u8>>, String> {
    let fd = conn.as_raw_fd();
    let deadline = Instant::now() + MARK_BUDGET;
    let mut read = Vec::new();
    loop {
        Mark::Open.provoke(sandbox_exec, tag)?;
        let mut ready = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid `pollfd`, on a descriptor `conn` holds open.
        let polled = unsafe { libc::poll(&mut ready, 1, MARK_EVERY.as_millis() as libc::c_int) };
        if polled > 0 {
            let mut chunk = [0; 8192];
            // SAFETY: `chunk` is writable for its length, and `fd` is held open by `conn`. One
            // read, which `poll` said will not block; a partial line waits for the next.
            let got = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
            match got {
                0 => return Ok(None),
                n if n < 0 => return Err(std::io::Error::last_os_error().to_string()),
                n => read.extend_from_slice(&chunk[..n as usize]),
            }
        }
        while let Some(end) = read.iter().position(|&byte| byte == b'\n') {
            let line: Vec<u8> = read.drain(..=end).collect();
            if sort(&String::from_utf8_lossy(&line), tag, sinks) == Some(Mark::Open) {
                return Ok(Some(read));
            }
        }
        if Instant::now() > deadline {
            return Err(format!("no mark within {MARK_BUDGET:?}"));
        }
    }
}

impl Stream {
    /// Hand the stream to a drain thread, if it has not been already. Only after the fork.
    fn drain(&mut self) -> &Receiver<Mark> {
        if let Some((conn, past, mut sinks)) = self.pending.take() {
            let (send, marks) = channel();
            let tag = self.tag.clone();
            let drain = std::thread::spawn(move || {
                let mut stopping = false;
                let lines = BufReader::new(Cursor::new(past).chain(conn)).lines();
                for line in lines.map_while(Result::ok) {
                    if let Some(mark) = sort(&line, &tag, &mut sinks) {
                        stopping |= mark == Mark::Stop;
                        let _ = send.send(mark);
                    }
                }
                if !stopping {
                    sinks.miss(ENDED);
                }
                sinks
            });
            self.drain = Some((drain, marks));
        }
        let Some((_, marks)) = &self.drain else {
            unreachable!("pending until drained, and drained from then on")
        };
        marks
    }

    /// Provoke the stop mark and wait for it to come through, after every denial before it.
    // ponytail: assumes `log stream` delivers the kernel's denials in the order they were made,
    // which holds on macOS 26 but is not documented.
    fn drained(&mut self) -> Result<(), String> {
        let deadline = Instant::now() + MARK_BUDGET;
        loop {
            Mark::Stop.provoke(&self.programs.sandbox_exec, &self.tag)?;
            match self.drain().recv_timeout(MARK_EVERY) {
                Ok(Mark::Stop) => return Ok(()),
                // A late copy of an open mark.
                Ok(Mark::Open) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(ENDED.into());
                }
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "the log stream was not seen to drain: no mark within {MARK_BUDGET:?}"
                ));
            }
        }
    }

    /// Leave the stream, wait for its drain, and hand back the files with all it had in them.
    /// `None` before the drain started, and once it has been handed back. The streamer is not
    /// this run's to end: it ends itself with the last run.
    fn finish(&mut self) -> Option<Sinks> {
        // Ends the drain's read, whether or not the streamer is still there to end it.
        let _ = self.conn.shutdown(Shutdown::Both);
        let (drain, _) = self.drain.take()?;
        drain.join().ok()
    }
}

impl Tracing {
    /// What can be said of the run's recording now, for the record to hold.
    pub fn recording(&self) -> Option<RecordingState> {
        Some(self.recording.clone())
    }

    /// Start draining, now the fork is past. The stream has run since [`open`], and it filters on
    /// the run's tag, which covers the whole confined tree rather than one pid.
    pub fn follow(&mut self, _pid: libc::pid_t, _since: SystemTime) {
        if let Ok(stream) = &mut self.stream {
            stream.drain();
        }
    }

    /// Wait for the stream to drain, then stop it, and settle what [`Tracing::recording`] says.
    /// Returns why the operator's trace is **unverified**, where there is one and it is: a stream
    /// that never attached, that ended before the run did, or that was not seen to drain may have
    /// missed denials, and a trace that cannot be vouched for is said to be so rather than
    /// presented as complete.
    pub fn stop(&mut self) -> Option<String> {
        let (recording, trace) =
            match std::mem::replace(&mut self.stream, Err("the trace was stopped".into())) {
                Err(why) => (Some(why.clone()), Some(why)),
                Ok(mut stream) => {
                    let missed = stream.drained().err();
                    // Killed, and the drain joined, before anything is appended after it.
                    match stream.finish() {
                        Some(sinks) => (
                            missed.clone().or(sinks.recording.failed),
                            missed.or(sinks.trace.and_then(|trace| trace.failed)),
                        ),
                        None => {
                            let why = missed.unwrap_or_else(|| "the drain died".into());
                            (Some(why.clone()), Some(why))
                        }
                    }
                }
            };
        self.recording = match recording {
            None => RecordingState::Drained,
            Some(why) => RecordingState::Unverified { why },
        };
        let (file, why) = (self.trace.as_ref()?, trace?);
        // In the trace itself, marked so it cannot be read as a kernel log line: the operator may
        // never read the run record, and a file that ends without this reads as complete.
        let noted = std::fs::OpenOptions::new()
            .append(true)
            .open(file)
            .and_then(|mut file| writeln!(file, "{UNVERIFIED}{why}"));
        let _ = noted;
        Some(why)
    }

    /// The Landlock domain this run was confined by, which macOS has none of.
    pub fn domain(&self) -> Option<&str> {
        None
    }
}

/// A stream is left when dropped, whether stopped or not — the run was refused after the trace
/// opened. Where playpen dies without dropping anything, the kernel closes the connection.
impl Drop for Stream {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Start the streamer on a thread, which is all a test can do: it has no playpen binary to
    /// start. The thread ends as the streamer does.
    fn on_a_thread(programs: &Programs, state: &Path) -> Result<(), String> {
        let (programs, state) = (programs.clone(), state.to_owned());
        std::thread::spawn(move || serve(&programs, &state));
        Ok(())
    }

    /// Whether a process of this id is alive.
    fn alive(pid: libc::pid_t) -> bool {
        // SAFETY: signal 0 only asks whether the process exists.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    /// Poll until `done`, which is a deadline's worth of waiting and no more.
    fn eventually(what: &str, done: impl Fn() -> bool) {
        let started = Instant::now();
        while !done() {
            assert!(started.elapsed() < Duration::from_secs(10), "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A state directory for the runs, and a log that is a file: the streamer follows it, and a
    /// mark provoked is a line appended to it. What the real programs do is the enforcement suite's
    /// to show; this is what playpen makes of what they say.
    struct Fake {
        dir: tempfile::TempDir,
        run: RunId,
    }

    impl Fake {
        fn new() -> Self {
            let dir = tempfile::TempDir::new().expect("dir");
            std::fs::create_dir(dir.path().join("runs")).expect("runs");
            std::fs::write(dir.path().join("kernel"), "Filtering the log data\n").expect("kernel");
            let fake = Self {
                dir,
                run: RunId::allocate().expect("id"),
            };
            // Says which process it is, so a test can end the log as the kernel never would.
            fake.program(
                "log",
                r#"echo $$ >"${0%/*}/log.pid"; exec tail -n +1 -f "${0%/*}/kernel""#,
            );
            // The profile is `$2`, and the message its one deny carries is what the kernel logs.
            fake.program(
                "sandbox-exec",
                r#"m=${2##*message \"}; m=${m%%\"*}
printf '{"timestamp":"T","eventMessage":"Sandbox: true(1) deny(1) process-exec* /usr/bin/true\\n%s"}\n' "$m" >>"${0%/*}/kernel""#,
            );
            fake
        }

        fn program(&self, name: &str, script: &str) {
            let path = self.dir.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).expect("program");
            std::fs::set_permissions(&path, PermissionsExt::from_mode(0o755)).expect("chmod");
        }

        fn programs(&self) -> Programs {
            Programs {
                log: self.dir.path().join("log"),
                sandbox_exec: self.dir.path().join("sandbox-exec"),
                start: on_a_thread,
            }
        }

        fn open(&self, trace: Option<&Path>) -> Tracing {
            self.open_run(&self.run, trace)
        }

        fn open_run(&self, run: &RunId, trace: Option<&Path>) -> Tracing {
            open_with(self.programs(), trace, self.dir.path(), run).expect("opened")
        }

        /// The process id of the log the streamer last started.
        fn log(&self) -> libc::pid_t {
            let pid = std::fs::read_to_string(self.dir.path().join("log.pid")).expect("a log");
            pid.trim().parse().expect("a pid")
        }

        fn socket(&self) -> PathBuf {
            self.dir.path().join(SOCKET)
        }

        /// The kernel logs a denial of `path` to a process in the run's tree.
        fn deny(&self, path: &str) {
            self.deny_as(&self.run, path);
        }

        fn deny_as(&self, run: &RunId, path: &str) {
            self.show(&self.denial(run, path));
        }

        fn denial(&self, run: &RunId, path: &str) -> String {
            let tag = crate::backend::denial_tag(run).expect("a tag");
            let entry = serde_json::json!({
                "timestamp": "T",
                "eventMessage": format!("Sandbox: cat(7) deny(1) file-read-data {path}\n{tag}"),
            });
            entry.to_string()
        }

        /// The stream shows `line`.
        fn show(&self, line: &str) {
            let mut kernel = File::options()
                .append(true)
                .open(self.dir.path().join("kernel"))
                .expect("kernel");
            kernel
                .write_all(format!("{line}\n").as_bytes())
                .expect("logged");
        }

        fn recorded(&self) -> String {
            self.recorded_of(&self.run)
        }

        fn recorded_of(&self, run: &RunId) -> String {
            let path = record::recording_path(self.dir.path(), run);
            std::fs::read_to_string(path).expect("the recording")
        }
    }

    fn unverified(tracing: &Tracing) -> String {
        match tracing.recording() {
            Some(RecordingState::Unverified { why }) => why,
            other => panic!("vouched for: {other:?}"),
        }
    }

    /// A run with no flag is recorded all the same, and one with the flag is written to both files
    /// by the one stream. A denial made before the fork is drained is in them, and so is the last.
    #[test]
    fn every_run_is_recorded_and_a_traced_one_is_written_to_both_files() {
        let denials = "T Sandbox: cat(7) deny(1) file-read-data /a\n\
                       T Sandbox: cat(7) deny(1) file-read-data /b\n";
        for traced in [false, true] {
            let fake = Fake::new();
            let trace = fake.dir.path().join("trace");
            let mut tracing = fake.open(traced.then_some(&*trace));
            assert_eq!(tracing.recording(), Some(RecordingState::Attached));
            fake.deny("/a");
            tracing.follow(0, SystemTime::now());
            fake.deny("/b");
            assert_eq!(tracing.stop(), None);
            assert_eq!(tracing.recording(), Some(RecordingState::Drained));
            assert_eq!(fake.recorded(), denials);
            assert_eq!(trace.exists(), traced);
            if traced {
                assert_eq!(std::fs::read_to_string(&trace).expect("trace"), denials);
            }
        }
    }

    /// A stream that never shows a mark was never seen to attach, and nothing after it is vouched
    /// for. The run is not refused: the recording is an account of it, and says it is none.
    #[test]
    fn a_stream_never_seen_to_attach_leaves_the_recording_unverified() {
        let fake = Fake::new();
        fake.program("sandbox-exec", "exit 0");
        let mut tracing = fake.open(None);
        assert!(unverified(&tracing).contains("attach"), "{tracing:?}");
        tracing.follow(0, SystemTime::now());
        assert_eq!(tracing.stop(), None, "no trace was asked for");
        assert!(unverified(&tracing).contains("attach"), "{tracing:?}");
    }

    /// And one that attached but was not seen to drain may be missing the last denials.
    #[test]
    fn a_stream_never_seen_to_drain_leaves_the_recording_unverified() {
        let fake = Fake::new();
        let mut tracing = fake.open(None);
        fake.program("sandbox-exec", "exit 0");
        tracing.follow(0, SystemTime::now());
        assert_eq!(tracing.stop(), None, "no trace was asked for");
        assert!(unverified(&tracing).contains("drain"), "{tracing:?}");
    }

    /// The stream says when messages were dropped, and the marks still come through: the denials
    /// that did are kept, and nothing is vouched for.
    #[test]
    fn a_stream_that_dropped_messages_leaves_both_files_unverified() {
        for notice in [
            "=== Messages dropped during live streaming (use `log show` to see what they were)",
            r#"{"eventType":"lossEvent","lossCount":3,"timestamp":"T"}"#,
        ] {
            let fake = Fake::new();
            let trace = fake.dir.path().join("trace");
            let mut tracing = fake.open(Some(&trace));
            tracing.follow(0, SystemTime::now());
            fake.show(notice);
            fake.deny("/a");
            let why = tracing.stop().expect("unverified");
            assert!(why.contains("dropped"), "{why}");
            assert_eq!(unverified(&tracing), why);
            assert!(fake.recorded().contains("file-read-data /a\n"));
        }
    }

    /// A denial that could not be written is a gap, and the file that has it says so.
    #[test]
    fn a_denial_that_cannot_be_written_leaves_that_file_unverified() {
        let fake = Fake::new();
        let mut tracing = fake.open(Some(&fake.dir.path().join("trace")));
        let stream = tracing.stream.as_mut().expect("streaming");
        let (_, _, sinks) = stream.pending.as_mut().expect("not yet drained");
        // Open for reading only, so every write to it fails.
        sinks.recording.file = File::open("/dev/null").expect("null");
        fake.deny("/a");
        assert_eq!(tracing.stop(), None, "the trace itself is whole");
        assert!(unverified(&tracing).contains("written"), "{tracing:?}");
    }

    /// A streamer that was killed drops nothing. Its log ends with it all the same, by the stdin
    /// only the streamer held open: the log's stdout reaches its end, so nothing is left holding it.
    #[test]
    fn a_log_does_not_outlive_a_streamer_that_was_killed() {
        let fake = Fake::new();
        let mut log = tethered(&fake.programs()).expect("started");
        let group = log.id() as libc::pid_t;
        let mut out = log.stdout.take().expect("stdout");
        drop(log.stdin.take());
        let (done, ended) = channel();
        std::thread::spawn(move || done.send(std::io::copy(&mut out, &mut std::io::sink())));
        ended
            .recv_timeout(Duration::from_secs(10))
            .expect("the log is still going")
            .expect("read");
        let _ = log.wait();
        // SAFETY: signal 0 only asks whether the group exists.
        assert_ne!(unsafe { libc::killpg(group, 0) }, 0, "the log outlived it");
    }

    /// A run that made no denial is traced to an empty file, vouched for: the stream was seen to
    /// attach and to drain, and neither its banner nor playpen's own marks are written as if
    /// they were the kernel's.
    #[test]
    fn a_run_without_denials_is_traced_empty_and_verified() {
        let fake = Fake::new();
        let file = fake.dir.path().join("trace");
        // The host's own programs, not the fake's, with the streamer on a thread.
        let programs = Programs {
            start: on_a_thread,
            ..Programs::host()
        };
        let mut tracing =
            open_with(programs, Some(&file), fake.dir.path(), &fake.run).expect("opened");
        assert_eq!(tracing.stop(), None);
        assert_eq!(tracing.recording(), Some(RecordingState::Drained));
        assert_eq!(std::fs::read_to_string(&file).expect("the trace"), "");
        assert_eq!(fake.recorded(), "");
    }

    /// Only the agent's denials reach the file, one line each: a mark and the stream's banner are
    /// not denials, and a newline in a denied path, which the agent chooses, cannot forge a line.
    #[test]
    fn a_denial_is_one_line_and_a_mark_is_none() {
        let dir = tempfile::TempDir::new().expect("dir");
        let path = dir.path().join("trace");
        let mut sinks = Sinks {
            recording: Sink::new(File::create(&path).expect("file")),
            trace: None,
        };
        let entry = |message: &str| {
            serde_json::json!({"timestamp": "T", "eventMessage": message}).to_string()
        };
        let tag = "playpen-run-X";
        let forged = format!("Sandbox: sh(1) deny(1) file-read-data /a\nT forged\n{tag}");
        assert_eq!(sort(&entry(&forged), tag, &mut sinks), None);
        let open = format!(
            "Sandbox: sandbox-exec(2) deny(1) process-exec* /usr/bin/true\n{tag} mark open"
        );
        assert_eq!(sort(&entry(&open), tag, &mut sinks), Some(Mark::Open));
        let stop = format!(
            "Sandbox: sandbox-exec(3) deny(1) process-exec* /usr/bin/true\n{tag} mark stop"
        );
        assert_eq!(sort(&entry(&stop), tag, &mut sinks), Some(Mark::Stop));
        assert_eq!(
            sort("Filtering the log data using …", tag, &mut sinks),
            None
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("the trace"),
            "T Sandbox: sh(1) deny(1) file-read-data /a\\nT forged\n"
        );
    }

    /// A stream that ended before the run did may have missed denials, and the trace says so. The
    /// streamer ends with its log, closing the connection, and the next run starts another.
    #[test]
    fn a_stream_that_ended_mid_run_leaves_the_trace_unverified() {
        let fake = Fake::new();
        let file = fake.dir.path().join("trace");
        let mut tracing = fake.open(Some(&file));
        tracing.follow(0, SystemTime::now());
        let log = fake.log();
        // SAFETY: the pid is the fake log's, which the streamer has not reaped, being its shell's.
        assert_eq!(unsafe { libc::kill(log, libc::SIGKILL) }, 0);
        eventually("the streamer outlived its log", || !fake.socket().exists());
        let why = tracing.stop().expect("unverified");
        assert!(why.contains("ended mid-run"), "{why}");
        let written = std::fs::read_to_string(&file).expect("the trace");
        assert_eq!(written, format!("# playpen: unverified: {why}\n"));
        assert_eq!(unverified(&tracing), why);
        assert_eq!(fake.recorded(), format!("{UNVERIFIED}{ENDED}\n"));
        let mut next = fake.open_run(&RunId::allocate().expect("id"), None);
        assert_eq!(next.recording(), Some(RecordingState::Attached));
        assert_eq!(next.stop(), None);
        assert_ne!(fake.log(), log, "a new stream was started");
    }

    /// Two runs share one stream and each is handed its own denials only. A notice that messages
    /// were lost is for both, whoever's they were.
    #[test]
    fn runs_sharing_a_stream_get_their_own_denials_and_both_the_loss() {
        let fake = Fake::new();
        let other = RunId::allocate().expect("id");
        let mut one = fake.open(None);
        let log = fake.log();
        let mut two = fake.open_run(&other, None);
        assert_eq!(fake.log(), log, "one stream for both");
        one.follow(0, SystemTime::now());
        two.follow(0, SystemTime::now());
        fake.deny("/one");
        fake.deny_as(&other, "/two");
        fake.show("=== Messages dropped during live streaming");
        assert_eq!(one.stop(), None, "no trace was asked for");
        assert_eq!(two.stop(), None, "no trace was asked for");
        for (run, mine, theirs) in [(&fake.run, "/one", "/two"), (&other, "/two", "/one")] {
            let recorded = fake.recorded_of(run);
            assert!(
                recorded.contains(&format!("file-read-data {mine}\n")),
                "{recorded}"
            );
            assert!(!recorded.contains(theirs), "{recorded}");
            assert!(recorded.contains("dropped"), "{recorded}");
        }
        assert!(unverified(&one).contains("dropped"));
        assert!(unverified(&two).contains("dropped"));
    }

    /// The stream ends with the last run to leave and not with the first, and its log with it.
    #[test]
    fn the_stream_ends_after_the_last_run_leaves() {
        let fake = Fake::new();
        let other = RunId::allocate().expect("id");
        let mut one = fake.open(None);
        let log = fake.log();
        let mut two = fake.open_run(&other, None);
        one.follow(0, SystemTime::now());
        two.follow(0, SystemTime::now());
        assert_eq!(one.stop(), None);
        // The grace is over well before this, and the second run is still being served.
        std::thread::sleep(IDLE_GRACE + Duration::from_millis(500));
        assert!(fake.socket().exists() && alive(log), "ended with the first");
        fake.deny_as(&other, "/two");
        assert_eq!(two.stop(), None);
        assert_eq!(two.recording(), Some(RecordingState::Drained));
        assert!(fake.recorded_of(&other).contains("file-read-data /two\n"));
        eventually("the socket outlived the last run", || {
            !fake.socket().exists()
        });
        eventually("the log outlived the last run", || !alive(log));
    }

    /// A path too long for a socket is said, rather than left to a connection that never comes.
    #[test]
    fn a_state_directory_too_deep_for_the_socket_is_said() {
        let deep = Path::new("/").join("d".repeat(200));
        let why = socket_path(&deep).expect_err("too long");
        assert!(why.contains("too deep"), "{why}");
    }

    /// A connection that names no run, or only the prefix every run's tag begins with, is given
    /// nothing: the second would be handed every run's denials.
    #[test]
    fn a_connection_that_names_no_run_is_closed() {
        let fake = Fake::new();
        let mut tracing = fake.open(None);
        for tag in ["\n", "playpen-run-\n", "other\n"] {
            let mut conn = UnixStream::connect(fake.socket()).expect("connected");
            conn.write_all(tag.as_bytes()).expect("said");
            let mut rest = String::new();
            assert_eq!(conn.read_to_string(&mut rest).expect("closed"), 0);
        }
        assert_eq!(tracing.stop(), None);
    }
}
