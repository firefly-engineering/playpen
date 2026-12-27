//! The macOS denial trace: Seatbelt's denials, read out of the live unified log.
//!
//! There are no preconditions to refuse on ([spec §14.5]). The kernel logs every denial in the
//! confined tree under the run's **denial tag** ([`crate::backend::denial_tag`]), so the trace is
//! `log stream` filtered on that tag, drained through playpen. The stream starts when the trace is
//! opened, before the fork, because `log stream` shows nothing logged before it attached.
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
//! [ADR 0035]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0035-macos-records-each-runs-denials-live.md
//! [spec §14.5]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#145---trace-denials

use std::fs::File;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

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

/// Runs the stream for exactly as long as playpen lives. Every run has one, and `log stream` would
/// outlast a playpen that was killed or aborted: it writes only when a denial matches, so it would
/// never meet the closed pipe. This shell waits on a stdin only playpen holds open, and takes its
/// process group, which is its own, down with it. It closes its stdout, so that the stream's end
/// is seen as one. `KILL`, because a caller that ignores `TERM` has every process here ignore it.
const TETHER: &str = r#""$@" 2>&1 & exec >&-; read -r _; kill -s KILL 0"#;

/// The system's two programs a trace is made with, by path: `log` alone is a zsh builtin. A value,
/// so a test can stand in for a log it cannot make fail.
#[derive(Debug, Clone)]
struct Programs {
    log: PathBuf,
    sandbox_exec: PathBuf,
}

impl Programs {
    fn host() -> Self {
        Self {
            log: "/usr/bin/log".into(),
            sandbox_exec: "/usr/bin/sandbox-exec".into(),
        }
    }
}

/// One run's denials being collected: the `log stream` draining into its files.
#[derive(Debug)]
pub struct Tracing {
    /// The file the operator named, where `--trace-denials` was given.
    trace: Option<PathBuf>,
    /// The live stream, or why there is none or it was not seen to attach.
    stream: Result<Stream, String>,
    /// What can be said of the recording so far.
    recording: RecordingState,
}

/// A `log stream` seen to attach. Read on the supervisor's own thread until the fork, because the
/// supervisor must be single-threaded through it ([`crate::supervisor`]), and by a drain thread
/// from then on, as the Linux trace's journal is.
#[derive(Debug)]
struct Stream {
    /// The [`TETHER`], leading a process group that holds the stream.
    child: Child,
    programs: Programs,
    tag: String,
    /// Until the drain starts: the stream's stdout, what was read of it past the open mark, and
    /// the files.
    pending: Option<(ChildStdout, Vec<u8>, Sinks)>,
    /// Once it has: the thread writing each denial into the files, and the marks it saw instead.
    drain: Option<(JoinHandle<Sinks>, Receiver<Mark>)>,
    /// Whether [`Stream::finish`] has reaped the child, after which its pid may name another's.
    reaped: bool,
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
        .and_then(|tag| stream(programs, sinks, tag));
    Ok(Tracing {
        trace: trace.map(Path::to_owned),
        recording: match &stream {
            Ok(_) => RecordingState::Attached,
            Err(why) => RecordingState::Unverified { why: why.clone() },
        },
        stream,
    })
}

/// Start `log stream` on `tag`'s denials and wait, on this thread, for it to attach.
fn stream(programs: Programs, mut sinks: Sinks, tag: String) -> Result<Stream, String> {
    // Nothing of it reaches playpen's stderr, which a trace never writes to. One JSON object per line, so a
    // denial is read by field rather than picked out of text, and the stream's banner, which is
    // not JSON, falls away. A process group of its own, so a `^C` at the terminal, which is the
    // agent's to handle, does not end the stream of a run that goes on.
    let mut child = Command::new("/bin/sh")
        .args(["-c", TETHER, "sh"])
        .arg(&programs.log)
        .args(["stream", "--style", "ndjson", "--predicate"])
        .arg(format!(
            "sender == \"Sandbox\" AND eventMessage CONTAINS \"{tag}\""
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|err| format!("the unified log could not be streamed: {err}"))?;
    let out = child.stdout.take();
    // Held by the stream from here, so a failure below kills the child as it drops.
    let mut stream = Stream {
        child,
        programs,
        tag,
        pending: None,
        drain: None,
        reaped: false,
    };
    let out = out.ok_or("the log stream has no stdout")?;
    let past = attach(&out, &mut sinks, &stream.programs.sandbox_exec, &stream.tag)
        .map_err(|why| format!("the log stream was not seen to attach: {why}"))?;
    stream.pending = Some((out, past, sinks));
    Ok(stream)
}

/// Provoke the open mark every [`MARK_EVERY`] until it comes through: one made before the stream
/// attached is never shown. No thread: the pipe is polled. Returns what was read past the mark.
fn attach(
    out: &ChildStdout,
    sinks: &mut Sinks,
    sandbox_exec: &Path,
    tag: &str,
) -> Result<Vec<u8>, String> {
    let fd = out.as_raw_fd();
    let deadline = Instant::now() + MARK_BUDGET;
    let mut read = Vec::new();
    loop {
        Mark::Open.provoke(sandbox_exec, tag)?;
        let mut ready = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid `pollfd`, on a descriptor `out` holds open.
        let polled = unsafe { libc::poll(&mut ready, 1, MARK_EVERY.as_millis() as libc::c_int) };
        if polled > 0 {
            let mut chunk = [0; 8192];
            // SAFETY: `chunk` is writable for its length, and `fd` is held open by `out`. One
            // read, which `poll` said will not block; a partial line waits for the next.
            let got = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
            match got {
                0 => return Err("the stream ended".into()),
                n if n < 0 => return Err(std::io::Error::last_os_error().to_string()),
                n => read.extend_from_slice(&chunk[..n as usize]),
            }
        }
        while let Some(end) = read.iter().position(|&byte| byte == b'\n') {
            let line: Vec<u8> = read.drain(..=end).collect();
            if sort(&String::from_utf8_lossy(&line), tag, sinks) == Some(Mark::Open) {
                return Ok(read);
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
        if let Some((out, past, mut sinks)) = self.pending.take() {
            let (send, marks) = channel();
            let tag = self.tag.clone();
            let drain = std::thread::spawn(move || {
                let mut stopping = false;
                let lines = BufReader::new(Cursor::new(past).chain(out)).lines();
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

    /// Kill the stream, wait for its drain, and hand back the files with all it had in them.
    /// `None` before the drain started, and once it has been handed back.
    fn finish(&mut self) -> Option<Sinks> {
        if !self.reaped {
            // The whole group, whether or not the shell leading it is still alive: the stream
            // outlasting it would hold the drain below for ever.
            if let Ok(group) = libc::pid_t::try_from(self.child.id()) {
                // SAFETY: the group is the child's own, made by `process_group(0)`, and the child
                // is not reaped yet, so its id names nothing else.
                unsafe { libc::killpg(group, libc::SIGKILL) };
            }
            let _ = self.child.wait();
            self.reaped = true;
        }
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

/// A stream is killed when dropped, whether stopped or not — the run was refused after the trace
/// opened: a std `Child` is not killed on drop. Where playpen dies without dropping anything, the
/// [`TETHER`] does it instead.
impl Drop for Stream {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A state directory for one run, and a log that is a file: the stream follows it, and a mark
    /// provoked is a line appended to it. What the real programs do is the enforcement suite's to
    /// show; this is what playpen makes of what they say.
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
            fake.program("log", r#"exec tail -n +1 -f "${0%/*}/kernel""#);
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

        fn open(&self, trace: Option<&Path>) -> Tracing {
            let programs = Programs {
                log: self.dir.path().join("log"),
                sandbox_exec: self.dir.path().join("sandbox-exec"),
            };
            open_with(programs, trace, self.dir.path(), &self.run).expect("opened")
        }

        /// The kernel logs a denial of `path` to a process in the run's tree.
        fn deny(&self, path: &str) {
            self.show(&self.denial(path));
        }

        fn denial(&self, path: &str) -> String {
            let tag = crate::backend::denial_tag(&self.run).expect("a tag");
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
            let path = record::recording_path(self.dir.path(), &self.run);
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

    /// A playpen that was killed drops nothing. The stream ends with it all the same, by the stdin
    /// only playpen held open: its stdout reaches its end, so nothing is left holding it.
    #[test]
    fn a_stream_does_not_outlive_a_playpen_that_was_killed() {
        let fake = Fake::new();
        let mut tracing = fake.open(None);
        let stream = tracing.stream.as_mut().expect("streaming");
        stream.drain();
        drop(stream.child.stdin.take());
        let started = Instant::now();
        while !stream.drain.as_ref().expect("draining").0.is_finished() {
            assert!(started.elapsed() < Duration::from_secs(10), "still going");
            std::thread::sleep(Duration::from_millis(10));
        }
        // Said in the recording itself, before the run ends and the record can say it.
        assert_eq!(fake.recorded(), format!("{UNVERIFIED}{ENDED}\n"));
        assert_eq!(tracing.stop(), None);
        assert_eq!(unverified(&tracing), ENDED);
    }

    /// A run that made no denial is traced to an empty file, vouched for: the stream was seen to
    /// attach and to drain, and neither its banner nor playpen's own marks are written as if
    /// they were the kernel's.
    #[test]
    fn a_run_without_denials_is_traced_empty_and_verified() {
        let fake = Fake::new();
        let file = fake.dir.path().join("trace");
        // The host's own programs, not the fake's.
        let mut tracing = open(Some(&file), fake.dir.path(), &fake.run)
            .expect("opened")
            .expect("every run is recorded");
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

    /// A stream that ended before the run did may have missed denials, and the trace says so.
    #[test]
    fn a_stream_that_ended_mid_run_leaves_the_trace_unverified() {
        let fake = Fake::new();
        let file = fake.dir.path().join("trace");
        let mut tracing = fake.open(Some(&file));
        tracing.follow(0, SystemTime::now());
        let group = tracing.stream.as_ref().expect("streaming").child.id() as libc::pid_t;
        // SAFETY: the group is the stream's own, and its leader is not reaped.
        assert_eq!(unsafe { libc::killpg(group, libc::SIGKILL) }, 0);
        let why = tracing.stop().expect("unverified");
        assert!(why.contains("ended mid-run"), "{why}");
        let written = std::fs::read_to_string(&file).expect("the trace");
        assert_eq!(written, format!("# playpen: unverified: {why}\n"));
        assert_eq!(unverified(&tracing), why);
    }

    /// A run refused after the trace opened drops it unstopped, and the stream must go with it
    /// rather than outlive playpen holding the file open.
    #[test]
    fn a_dropped_trace_takes_its_stream_with_it() {
        let fake = Fake::new();
        let tracing = fake.open(None);
        let pid = tracing.stream.as_ref().expect("streaming").child.id() as libc::pid_t;
        drop(tracing);
        // SAFETY: signal 0 only asks whether the group exists.
        assert_ne!(
            unsafe { libc::killpg(pid, 0) },
            0,
            "the stream outlived its trace"
        );
    }
}
