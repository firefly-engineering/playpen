//! The fixture shared by the end-to-end suites: a policy with one read-write root holding a copy
//! of the probe, a state directory of its own, and helpers to run playpen and the probe against
//! them.

#![allow(dead_code)] // each suite uses its own subset

use std::fs::File;
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

pub const PLAYPEN: &str = env!("CARGO_BIN_EXE_playpen");
pub const PROBE: &str = env!("CARGO_BIN_EXE_playpen-probe");

/// An OS-owned command binary by name, resolved by the floor itself ([`playpen::floor::binary`]).
/// A test names the binary it needs and never a path, so a non-FHS host needs no special case of
/// its own.
///
/// Every binary this returns is inside the floor, so a target that uses one is confined by the
/// floor alone and needs no root of its own. A name the floor does not hold is a broken fixture,
/// and panics naming where it looked rather than surfacing later as `refusal.target.exec`.
pub fn os_bin(name: &str) -> String {
    let path =
        playpen::floor::binary(dedicated_floor().as_deref(), name).unwrap_or_else(|searched| {
            panic!("test setup: the floor holds no `{name}`; looked at {searched:?}")
        });
    path.to_str().expect("utf-8 path").to_owned()
}

/// The dedicated floor this host supplies, as `main` resolves it for a real launch. The library
/// reads no environment of its own ([#134]), so a test that needs the host's own floor — rather
/// than one it is deliberately varying — asks for it here. Reading is all that happens: nothing
/// sets the variable, so this stays safe under the parallel harness.
///
/// [#134]: https://github.com/firefly-engineering/playpen/issues/134
pub fn dedicated_floor() -> Option<PathBuf> {
    playpen::floor::dedicated(std::env::var_os(playpen::floor::FLOOR_ENV))
}

/// The denial errnos of this platform ([spec §15.2]); `ENOENT` is never one.
///
/// [spec §15.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#152-capability-matrix
#[cfg(target_os = "macos")]
pub const DENIAL_ERRNOS: &[i32] = &[libc::EPERM];
#[cfg(target_os = "linux")]
pub const DENIAL_ERRNOS: &[i32] = &[libc::EACCES, libc::EXDEV, libc::EPERM];

/// One workspace with one brought root, holding a copy of the probe.
pub struct Fixture {
    root: TempDir,
    pub policy: PathBuf,
    /// Kept apart from the root so the policy is never inside the boundary.
    pub policy_dir: TempDir,
    /// `XDG_STATE_HOME` for every playpen this fixture runs, so no test touches the real one.
    state_home: TempDir,
}

impl Fixture {
    /// The root is read-write.
    pub fn new() -> Self {
        Self::with_mode("readwrite")
    }

    /// The root is granted at `mode` (`read` or `readwrite`).
    pub fn with_mode(mode: &str) -> Self {
        Self::with_toolchain(mode, &[])
    }

    /// The root is granted at `mode`, and the profile's toolchain is `toolchain`.
    pub fn with_toolchain(mode: &str, toolchain: &[&Path]) -> Self {
        let toolchain: Vec<Value> = toolchain.iter().map(|path| json!({"path": path})).collect();
        let root = TempDir::new().expect("root");
        copy_executable(PROBE, root.path().join("probe"));
        let policy_dir = TempDir::new().expect("policy dir");
        let policy = policy_dir.path().join("policy.json");
        let document = json!({
            "version": 1,
            "workspaces": {"w": {"roots": [{"path": root.path(), "mode": mode}]}},
            "profiles": {"p": {"workspaces": ["w"], "toolchain": toolchain}},
        });
        std::fs::write(&policy, document.to_string()).expect("write policy");
        Self {
            root,
            policy,
            policy_dir,
            state_home: TempDir::new().expect("state home"),
        }
    }

    pub fn state_home(&self) -> &Path {
        self.state_home.path()
    }

    /// Where playpen keeps this fixture's run records.
    pub fn runs(&self) -> PathBuf {
        self.state_home().join("playpen/runs")
    }

    /// The stored record of run `id`.
    pub fn record(&self, id: &str) -> Value {
        let path = self.runs().join(format!("{id}.json"));
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        serde_json::from_slice(&bytes).expect("a record is JSON")
    }

    /// The ids of every run this fixture has recorded.
    pub fn run_ids(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.runs()) else {
            return Vec::new();
        };
        let mut ids: Vec<_> = entries
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .into_string()
                    .expect("utf-8")
            })
            .filter_map(|name| name.strip_suffix(".json").map(str::to_owned))
            .collect();
        ids.sort();
        ids
    }

    /// `playpen` with `args`, from inside the root, under this fixture's state directory.
    pub fn playpen(&self, args: &[&str]) -> Command {
        let mut command = Command::new(PLAYPEN);
        command
            .args(args)
            .current_dir(self.root())
            .env("XDG_STATE_HOME", self.state_home());
        command
    }

    pub fn root(&self) -> &Path {
        self.root.path()
    }

    pub fn probe(&self) -> PathBuf {
        self.root().join("probe")
    }

    /// `playpen run` from inside the root.
    pub fn run(&self, argv: &[&str]) -> Command {
        self.run_from(self.root(), argv)
    }

    pub fn run_from(&self, cwd: &Path, argv: &[&str]) -> Command {
        let mut command = self.playpen(&["run", "--profile", "p", "--agent", "claude", "--policy"]);
        command
            .arg(&self.policy)
            .arg("--")
            .args(argv)
            .current_dir(cwd);
        command
    }

    /// Write `document` beside the fixture's own policy, as `name`, and return its path.
    pub fn policy_named(&self, name: &str, document: &Value) -> PathBuf {
        let path = self.policy_dir.path().join(name);
        std::fs::write(&path, document.to_string()).expect("write policy");
        path
    }

    /// `playpen run` of profile `p` under `policy`, from inside the root.
    pub fn run_under(&self, policy: &Path, argv: &[&str]) -> Command {
        let mut command = self.playpen(&["run", "--profile", "p", "--agent", "claude", "--policy"]);
        command.arg(policy).arg("--").args(argv);
        command
    }

    /// Run the probe confined under `policy` and return its verdict.
    pub fn probe_under(&self, policy: &Path, args: &[&str]) -> Value {
        let probe = self.probe();
        let mut argv = vec![probe.to_str().expect("utf-8 path")];
        argv.extend(args);
        verdict(self.run_under(policy, &argv).output().expect("run playpen"))
    }

    /// Run the probe confined and return its verdict.
    pub fn probe_inside(&self, args: &[&str]) -> Value {
        let probe = self.probe();
        let mut argv = vec![probe.to_str().expect("utf-8 path")];
        argv.extend(args);
        verdict(self.run(&argv).output().expect("run playpen"))
    }
}

/// Exactly one stderr line `playpen: <code>: … — run <id>`, exit 125, and nothing on stdout.
/// Returns the run id.
pub fn assert_refused(output: &Output, code: &str) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "stderr={stderr}");
    assert!(
        output.stdout.is_empty(),
        "stdout is sacred: {:?}",
        output.stdout
    );
    let lines: Vec<_> = stderr.lines().collect();
    assert_eq!(lines.len(), 1, "a refusal is one line: {stderr:?}");
    assert!(stderr.ends_with('\n'));
    let prefix = format!("playpen: {code}: ");
    assert!(
        lines[0].starts_with(&prefix),
        "expected {prefix:?}, got {:?}",
        lines[0]
    );
    let (_, run) = lines[0]
        .rsplit_once(" — run ")
        .unwrap_or_else(|| panic!("no run id on {:?}", lines[0]));
    assert_eq!(run.len(), 26, "a run id is a ULID: {run:?}");
    run.to_owned()
}

pub fn verdict(output: Output) -> Value {
    assert!(
        output.status.success(),
        "the probe broke: {output:?} stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("probe verdict is JSON")
}

pub fn probe_outside(args: &[&str]) -> Value {
    verdict(Command::new(PROBE).args(args).output().expect("run probe"))
}

/// Copy an executable file in a child process so the test process never holds a write descriptor
/// on `dst`. Under the parallel test harness on Linux, a sibling thread that forks during an
/// in-process copy inherits that write descriptor until it `exec`s, and any `execve` of `dst` in
/// that window fails with `ETXTBSY`
/// ([#225](https://github.com/firefly-engineering/playpen/issues/225)).
pub fn copy_executable(src: impl AsRef<Path>, dst: impl AsRef<Path>) {
    let (src, dst) = (src.as_ref(), dst.as_ref());
    let output = Command::new(os_bin("cp"))
        .arg("--")
        .arg(src)
        .arg(dst)
        .output()
        .expect("spawn cp");
    assert!(
        output.status.success(),
        "cp {} {} failed: {output:?} stderr={}",
        src.display(),
        dst.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Write an executable file (mode `0755`) in a child process so the test process never holds a
/// write descriptor on `dst`
/// ([#225](https://github.com/firefly-engineering/playpen/issues/225)).
pub fn try_write_executable(
    dst: impl AsRef<Path>,
    contents: impl AsRef<[u8]>,
) -> std::io::Result<()> {
    let dst = dst.as_ref();
    let mut child = Command::new(os_bin("sh"))
        .args(["-c", r#""$1" > "$3" && "$2" -- 0755 "$3""#, "sh"])
        .arg(os_bin("cat"))
        .arg(os_bin("chmod"))
        .arg(dst)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("stdin was configured as piped");
    // If the child exits early (e.g. `dst` cannot be opened), writing to the pipe may return
    // EPIPE; still reap the child first so its stderr surfaces the real error.
    let write_result = stdin.write_all(contents.as_ref());
    drop(stdin);
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "write executable {} exited with {}: {}",
            dst.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    write_result
}

/// Write an executable file (mode `0755`) in a child process, panicking on failure.
pub fn write_executable(dst: impl AsRef<Path>, contents: impl AsRef<[u8]>) {
    let dst = dst.as_ref();
    try_write_executable(dst, contents)
        .unwrap_or_else(|err| panic!("write executable {}: {err}", dst.display()));
}

/// The slave device path for an open pseudo-terminal master.
///
/// `ptsname(3)` writes into a process-global static buffer on Linux (glibc), so parallel tests
/// calling it concurrently can receive the same slave path and then fail `TIOCSCTTY` with `EPERM`
/// ([#225](https://github.com/firefly-engineering/playpen/issues/225)). Linux has the reentrant
/// `ptsname_r(3)`; other platforms serialize `ptsname(3)` until the string is copied out.
#[cfg(target_os = "linux")]
fn pty_slave_name(master: BorrowedFd<'_>) -> std::io::Result<String> {
    let mut buf = [0 as libc::c_char; 128];
    // SAFETY: `master` is a live open descriptor and `buf` is valid for `buf.len()` bytes;
    // `ptsname_r` NUL-terminates on success.
    let rc = unsafe { libc::ptsname_r(master.as_raw_fd(), buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc));
    }
    // SAFETY: `ptsname_r` returned 0, so `buf` holds a NUL-terminated string.
    let name = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    name.to_str()
        .map(str::to_owned)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

/// The slave device path for an open pseudo-terminal master. See the Linux sibling above.
#[cfg(not(target_os = "linux"))]
fn pty_slave_name(master: BorrowedFd<'_>) -> std::io::Result<String> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: `master` is a live open descriptor, and `LOCK` serializes callers so any static
    // buffer `ptsname` uses cannot be overwritten before the string is copied out.
    let name = unsafe { libc::ptsname(master.as_raw_fd()) };
    if name.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: non-null, so a NUL-terminated string valid while `LOCK` is held.
    let name = unsafe { std::ffi::CStr::from_ptr(name) };
    name.to_str()
        .map(str::to_owned)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

/// Allocate a pseudo-terminal master (close-on-exec, granted and unlocked) and its slave path.
pub fn pty_master() -> std::io::Result<(OwnedFd, String)> {
    // SAFETY: posix_openpt has no memory preconditions.
    let fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor nothing else owns.
    let master = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: `master` is a valid open descriptor owned here alone.
    if unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: grantpt and unlockpt act on the master descriptor only.
    if unsafe { libc::grantpt(master.as_raw_fd()) } != 0
        || unsafe { libc::unlockpt(master.as_raw_fd()) } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let name = pty_slave_name(master.as_fd())?;
    Ok((master, name))
}

/// A new pseudo-terminal: the master, and the slave as a file.
pub fn pty() -> (OwnedFd, File) {
    let (master, name) = pty_master().expect("open pty");
    // `O_NOCTTY` keeps the test process from claiming the slave as its own controlling terminal
    // when the suite runs as a session leader with no terminal, which would make a child's
    // `TIOCSCTTY` fail with `EPERM`.
    let slave = File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(name)
        .expect("open slave");
    (master, slave)
}
