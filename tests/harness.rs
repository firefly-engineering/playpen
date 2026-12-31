//! Tests for the shared integration-test harness in `tests/common/mod.rs`.

mod common;

use std::collections::HashSet;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;

use tempfile::TempDir;

/// Concurrent callers of `common::pty()` must each receive their own distinct master/slave pair.
/// `ptsname(3)` is not required to be thread-safe and writes into a process-global static buffer
/// on Linux (glibc), so unsynchronized calls can hand two threads the same slave path — which
/// then fails `TIOCSCTTY` with `EPERM` (#225).
#[test]
fn concurrent_pty_calls_return_distinct_slaves() {
    const THREADS: usize = 8;
    const ROUNDS: usize = 32;

    for round in 0..ROUNDS {
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|id| {
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    let (master, slave) = common::pty();
                    (id, master, slave)
                })
            })
            .collect();

        // Hold every pair open for the whole round so the kernel cannot reuse a slave device
        // number before we check uniqueness and pairing.
        let mut pairs: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().expect("pty thread panicked"))
            .collect();

        let mut seen = HashSet::new();
        let mut children = Vec::with_capacity(THREADS);
        for (id, master, slave) in &mut pairs {
            // SAFETY: `master` is a valid open descriptor.
            let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFD) };
            assert_ne!(flags, -1, "fcntl F_GETFD");
            assert_ne!(
                flags & libc::FD_CLOEXEC,
                0,
                "master descriptor must be close-on-exec"
            );

            let meta = slave.metadata().expect("fstat slave");
            assert!(
                seen.insert((meta.dev(), meta.ino(), meta.rdev())),
                "round {round}: thread {id} received a duplicate slave device"
            );

            // Verify master and slave are actually paired with each other (catches swaps too).
            let tag = format!("p{id}-r{round}!");
            slave.write_all(tag.as_bytes()).expect("write slave");
            let mut buf = vec![0u8; tag.len()];
            let mut read = 0;
            while read < buf.len() {
                // SAFETY: `master` is a valid open descriptor and the slice is valid for writes.
                let n = unsafe {
                    libc::read(
                        master.as_raw_fd(),
                        buf[read..].as_mut_ptr().cast(),
                        buf.len() - read,
                    )
                };
                assert!(
                    n > 0,
                    "round {round}: thread {id}: master read failed: {}",
                    std::io::Error::last_os_error()
                );
                read += n as usize;
            }
            assert_eq!(
                std::str::from_utf8(&buf).expect("utf-8"),
                tag,
                "round {round}: thread {id}: master/slave pair mismatch"
            );

            // Each slave can be claimed concurrently as a new session's controlling terminal.
            let mut cmd = Command::new(common::os_bin("true"));
            cmd.stdin(slave.try_clone().expect("dup slave"));
            // SAFETY: setsid and ioctl are async-signal-safe; stdin is the slave in the child.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            children.push((*id, cmd.spawn().expect("spawn with TIOCSCTTY")));
        }

        for (id, mut child) in children {
            let status = child.wait().expect("wait TIOCSCTTY child");
            assert!(status.success(), "round {round}: thread {id}: {status}");
        }
    }
}

#[test]
fn copy_executable_produces_a_runnable_copy() {
    let dir = TempDir::new().expect("tempdir");
    let src = common::os_bin("true");
    let dst = dir.path().join("true");
    common::copy_executable(&src, &dst);

    assert_eq!(
        std::fs::read(&dst).expect("read copy"),
        std::fs::read(&src).expect("read src")
    );
    let status = Command::new(&dst).status().expect("run copied binary");
    assert!(status.success(), "{status}");
}

#[test]
fn write_executable_produces_a_runnable_script() {
    let dir = TempDir::new().expect("tempdir");
    let script = dir.path().join("hello");
    common::write_executable(&script, format!("#!{}\necho ok\n", common::os_bin("sh")));

    let mode = std::fs::metadata(&script)
        .expect("metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o755);

    let output = Command::new(&script).output().expect("run script");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"ok\n");
}

#[test]
fn try_write_executable_reports_an_error_for_a_missing_parent() {
    let dir = TempDir::new().expect("tempdir");
    let missing = dir.path().join("no-such-dir/script");
    let err = common::try_write_executable(&missing, "#!/bin/sh\n")
        .expect_err("missing parent must fail");
    assert!(!err.to_string().is_empty());
}

/// Creating and immediately executing binaries and scripts while sibling threads fork must not
/// fail with `ETXTBSY` on Linux (#225).
#[test]
fn writing_and_execing_executables_while_sibling_threads_fork_succeeds() {
    const WORKERS: usize = 4;
    const ITERATIONS: usize = 16;

    let dir = Arc::new(TempDir::new().expect("tempdir"));
    let barrier = Arc::new(Barrier::new(WORKERS * 2));
    let mut handles = Vec::with_capacity(WORKERS * 2);

    // Forking threads using `pre_exec` so Rust uses `fork` + `exec` on Linux rather than
    // `posix_spawn`, maximizing overlap with any open write descriptor in this process.
    for _ in 0..WORKERS {
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..ITERATIONS {
                let mut cmd = Command::new(common::os_bin("true"));
                // SAFETY: no-op pre_exec is async-signal-safe.
                unsafe {
                    cmd.pre_exec(|| Ok(()));
                }
                let status = cmd.status().expect("fork sibling");
                assert!(status.success(), "{status}");
            }
        }));
    }

    // Writer + executor threads creating both copied binaries and scripts.
    for worker in 0..WORKERS {
        let dir = Arc::clone(&dir);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for iter in 0..ITERATIONS {
                let bin = dir.path().join(format!("bin-{worker}-{iter}"));
                common::copy_executable(common::os_bin("true"), &bin);
                let status = Command::new(&bin).status().expect("exec copied binary");
                assert!(status.success(), "{status}");

                let script = dir.path().join(format!("script-{worker}-{iter}"));
                common::write_executable(&script, format!("#!{}\nexit 0\n", common::os_bin("sh")));
                let status = Command::new(&script).status().expect("exec script");
                assert!(status.success(), "{status}");
            }
        }));
    }

    for handle in handles {
        handle.join().expect("worker panicked");
    }
}
