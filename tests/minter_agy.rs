//! `playpen-minter-agy`, the reference minter for agy's host login ([spec §7.5]), run as playpen
//! runs a minter: through [`playpen::minter::mint`]. The store is a temporary file or a fake
//! `security`, and `agy` a fake script, so no test reaches the operator's own Keychain, their
//! login, or the network.
//!
//! [spec §7.5]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#75-subscription-logins

mod common;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use playpen::code::Code;
use playpen::explain::timestamp;
use playpen::minter::{Destination, Minted, Request, instant, mint};
use playpen::policy::Minter;
use serde_json::json;

const BIN: &str = env!("CARGO_BIN_EXE_playpen-minter-agy");
const SECRET: &str = "ya29.s3cret-never-in-a-message";
const REFRESHED: &str = "ya29.s3cret-refreshed-by-agy";
const REFRESH: &str = "1//refresh-never-read";

/// What the minter has the host's `agy` run to refresh its login.
const AGY_ARGV: &str = "usage --json";

const REQUEST: &str = r#"{"version":1,"route":{"host":"daily-cloudcode-pa.googleapis.com","path_prefix":"/"},"scope":null}"#;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
}

/// `unix_s` as agy writes an expiry: Go's RFC 3339 with nanoseconds and a `+01:00` offset, so the
/// minter has to read an offset rather than assume UTC.
fn go_expiry(unix_s: u64) -> String {
    let utc = timestamp((unix_s + 3600) * 1000 + 132);
    let local = utc.strip_suffix('Z').expect("a UTC timestamp");
    format!("{local}468000+01:00")
}

/// The host login as agy 1.6.0 stores it in the Keychain: `go-keyring-base64:` and base64 of its
/// JSON.
fn login(token: &str, expiry: &str) -> String {
    let json = json!({
        "token": {
            "access_token": token,
            "token_type": "Bearer",
            "refresh_token": REFRESH,
            "expiry": expiry,
            "expires_in": 3599,
        },
        "auth_method": "oauth",
        "id_token_email": "operator@example.com",
        "writer_id": "agy-cli",
    });
    format!("go-keyring-base64:{}", BASE64.encode(json.to_string()))
}

/// A fake `agy` in `dir`: it appends its argv to `agy-argv`, then does what `body` says.
fn fake_agy(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("agy");
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}/agy-argv\n{body}\n",
            dir.display()
        ),
    )
    .expect("the fake is written");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// A fake `agy` that refreshes: it replaces the store with `refreshed`, as agy saves its login.
fn refreshing_agy(dir: &Path, store: &Path, refreshed: &str) -> PathBuf {
    let next = dir.join("next");
    std::fs::write(&next, refreshed).expect("next login");
    fake_agy(
        dir,
        &format!(
            "{} {} > {}",
            common::os_bin("cat"),
            next.display(),
            store.display()
        ),
    )
}

/// How often `fake_agy` was run, one argv per line.
fn agy_runs(dir: &Path) -> Option<String> {
    std::fs::read_to_string(dir.join("agy-argv")).ok()
}

/// Run the minter as playpen does, on a profile route to agy's API host.
fn minted(args: &[&str]) -> Result<Minted, playpen::refusal::Refusal> {
    let mut command = vec![BIN.to_owned()];
    command.extend(args.iter().map(|arg| (*arg).to_owned()));
    mint(
        "agy",
        &Minter {
            command,
            revoke: None,
            timeout: None,
        },
        &Request::new(
            Destination {
                host: "daily-cloudcode-pa.googleapis.com".into(),
                path_prefix: "/".into(),
            },
            None,
        ),
    )
}

/// Run the minter directly, with only `env` in its environment and the request on its stdin.
fn direct(args: &[&str], env: &[(&str, &Path)]) -> Output {
    let mut child = Command::new(BIN)
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the minter runs");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(REQUEST.as_bytes())
        .expect("stdin is written");
    child.wait_with_output().expect("the minter exits")
}

/// A failed run: non-zero, nothing on stdout, and no token or refresh token on stderr. Returns
/// stderr.
fn failed(output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        !stderr.contains("s3cret") && !stderr.contains("refresh-never"),
        "{stderr}"
    );
    stderr
}

/// A token with an hour left is returned as it is stored, its expiry read through its offset and
/// written in UTC, and `agy` is never run.
#[test]
fn a_fresh_token_is_returned_and_agy_is_not_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("login");
    let expires = now() + 3600;
    std::fs::write(&store, login(SECRET, &go_expiry(expires))).expect("store");
    let agy = fake_agy(dir.path(), "");
    let minted = minted(&[
        "--file",
        store.to_str().expect("utf-8"),
        "--agy",
        agy.to_str().expect("utf-8"),
    ])
    .expect("minted");
    assert_eq!(minted.secret(), SECRET);
    assert_eq!(instant(&minted.expires_at), Some(expires));
    assert!(minted.expires_at.ends_with('Z'), "{}", minted.expires_at);
    assert_eq!(agy_runs(dir.path()), None);
}

/// A token inside the margin has the host's `agy` refresh the login, once, and what the store holds
/// afterwards is returned.
#[test]
fn a_token_near_expiry_is_refreshed_through_agy() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("login");
    std::fs::write(&store, login(SECRET, &go_expiry(now() + 120))).expect("store");
    let expires = now() + 3600;
    let agy = refreshing_agy(dir.path(), &store, &login(REFRESHED, &go_expiry(expires)));
    let minted = minted(&[
        "--file",
        store.to_str().expect("utf-8"),
        "--agy",
        agy.to_str().expect("utf-8"),
    ])
    .expect("minted");
    assert_eq!(minted.secret(), REFRESHED);
    assert_eq!(instant(&minted.expires_at), Some(expires));
    assert_eq!(agy_runs(dir.path()), Some(format!("{AGY_ARGV}\n")));
}

/// With no `--agy`, the `agy` run is the first one on `PATH`.
#[test]
fn agy_is_found_on_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("login");
    std::fs::write(&store, login(SECRET, &go_expiry(now() + 60))).expect("store");
    refreshing_agy(
        dir.path(),
        &store,
        &login(REFRESHED, &go_expiry(now() + 3600)),
    );
    let output = direct(
        &["--file", store.to_str().expect("utf-8")],
        &[("PATH", dir.path())],
    );
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains(REFRESHED));
    assert_eq!(agy_runs(dir.path()), Some(format!("{AGY_ARGV}\n")));
}

/// A wider `--margin` takes a token with an hour left as near expiry.
#[test]
fn the_margin_is_an_option() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("login");
    std::fs::write(&store, login(SECRET, &go_expiry(now() + 3600))).expect("store");
    let agy = fake_agy(dir.path(), "");
    let minted = minted(&[
        "--file",
        store.to_str().expect("utf-8"),
        "--agy",
        agy.to_str().expect("utf-8"),
        "--margin",
        "7200",
    ])
    .expect("minted");
    assert_eq!(minted.secret(), SECRET);
    assert_eq!(agy_runs(dir.path()), Some(format!("{AGY_ARGV}\n")));
}

/// An `agy` that leaves the login as it was: the token is still good, so it is returned with its
/// true expiry, and what happens when it lapses is the supervisor's to handle.
#[test]
fn a_token_agy_did_not_refresh_is_returned_with_its_true_expiry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("login");
    let expires = now() + 120;
    std::fs::write(&store, login(SECRET, &go_expiry(expires))).expect("store");
    let agy = fake_agy(dir.path(), "");
    let minted = minted(&[
        "--file",
        store.to_str().expect("utf-8"),
        "--agy",
        agy.to_str().expect("utf-8"),
    ])
    .expect("minted");
    assert_eq!(minted.secret(), SECRET);
    assert_eq!(instant(&minted.expires_at), Some(expires));
    assert_eq!(agy_runs(dir.path()), Some(format!("{AGY_ARGV}\n")));
}

/// A token that has already expired, and that agy did not refresh, fails rather than launch a run
/// that fails at its first request.
#[test]
fn a_token_still_expired_after_agy_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("login");
    std::fs::write(&store, login(SECRET, &go_expiry(now() - 60))).expect("store");
    let agy = fake_agy(dir.path(), "");
    let store = store.to_str().expect("utf-8");
    let agy = agy.to_str().expect("utf-8");
    let refusal = minted(&["--file", store, "--agy", agy]).expect_err("expired");
    assert_eq!(refusal.code, Code::MinterFailed);
    let stderr = failed(&direct(&["--file", store, "--agy", agy], &[]));
    assert!(stderr.contains("expired at"), "{stderr}");
}

/// An `agy` that hangs is killed at `--agy-timeout`, well inside the minter's own, and the minter
/// fails.
#[test]
fn an_agy_that_hangs_fails_the_minter() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("login");
    std::fs::write(&store, login(SECRET, &go_expiry(now() + 60))).expect("store");
    let agy = fake_agy(dir.path(), &format!("{} 60", common::os_bin("sleep")));
    let store = store.to_str().expect("utf-8");
    let agy = agy.to_str().expect("utf-8");
    let args = ["--file", store, "--agy", agy, "--agy-timeout", "1"];
    let started = Instant::now();
    let stderr = failed(&direct(&args, &[]));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(stderr.contains("within 1s"), "{stderr}");
    let refusal = minted(&args).expect_err("hung");
    assert_eq!(refusal.code, Code::MinterFailed);
}

/// An `agy` that exits non-zero, or is not there, fails the minter.
#[test]
fn an_agy_that_fails_fails_the_minter() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("login");
    std::fs::write(&store, login(SECRET, &go_expiry(now() + 60))).expect("store");
    let agy = fake_agy(dir.path(), "exit 1");
    let store = store.to_str().expect("utf-8");
    let stderr = failed(&direct(
        &["--file", store, "--agy", agy.to_str().expect("utf-8")],
        &[],
    ));
    assert!(stderr.contains("exited with"), "{stderr}");
    let missing = dir.path().join("no-agy");
    let stderr = failed(&direct(
        &["--file", store, "--agy", missing.to_str().expect("utf-8")],
        &[],
    ));
    assert!(stderr.contains("cannot run"), "{stderr}");
}

/// A malformed store value fails, and the message says where it broke but never quotes it.
#[test]
fn a_malformed_login_fails_without_its_secret() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("login");
    let agy = fake_agy(dir.path(), "");
    let store_arg = store.to_str().expect("utf-8");
    let encoded = |text: &str| format!("go-keyring-base64:{}", BASE64.encode(text));
    for value in [
        SECRET.to_owned(),
        format!("go-keyring-base64:{SECRET}"),
        encoded(SECRET),
        encoded(&format!(r#"{{"token":{{"access_token":"{SECRET}"#)),
        encoded(&format!(r#"{{"token":{{"access_token":"{SECRET}"}}}}"#)),
        encoded(&format!(
            r#"{{"token":{{"access_token":"{SECRET}","expiry":"{SECRET}"}}}}"#
        )),
        encoded(&format!(
            r#"{{"token":{{"access_token":"","expiry":"{}"}}}}"#,
            go_expiry(now() + 3600)
        )),
    ] {
        std::fs::write(&store, &value).expect("store");
        let args = ["--file", store_arg, "--agy", agy.to_str().expect("utf-8")];
        let stderr = failed(&direct(&args, &[]));
        assert!(stderr.contains(store_arg), "{value}: {stderr}");
        let refusal = minted(&args).expect_err("malformed");
        assert_eq!(refusal.code, Code::MinterFailed);
        assert!(
            !refusal.message().contains("s3cret"),
            "{}",
            refusal.message()
        );
    }
    assert_eq!(agy_runs(dir.path()), None);
}

/// A login with no `go-keyring-base64:` prefix is read as the JSON itself, which is how go-keyring
/// stores a value it need not encode.
#[test]
fn an_unprefixed_login_is_read_as_json() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("login");
    let expires = now() + 3600;
    let prefixed = login(SECRET, &go_expiry(expires));
    let json = BASE64
        .decode(
            prefixed
                .strip_prefix("go-keyring-base64:")
                .expect("prefixed"),
        )
        .expect("base64");
    std::fs::write(&store, [&json[..], b"\n"].concat()).expect("store");
    let minted = minted(&["--file", store.to_str().expect("utf-8")]).expect("minted");
    assert_eq!(minted.secret(), SECRET);
    assert_eq!(instant(&minted.expires_at), Some(expires));
}

/// A missing item fails: a file that is not there, and a Keychain item `security` cannot find.
#[test]
fn a_missing_login_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("no-login");
    let stderr = failed(&direct(&["--file", missing.to_str().expect("utf-8")], &[]));
    assert!(stderr.contains("cannot read"), "{stderr}");
    let security = fake_security(dir.path());
    let stderr = failed(&direct(
        &[
            "--service",
            "gemini",
            "--security",
            security.to_str().expect("utf-8"),
        ],
        &[],
    ));
    assert!(stderr.contains("there is no Keychain item"), "{stderr}");
}

/// A fake `security` in `dir`: it appends its argv to `argv`, and answers `find-generic-password`
/// with the file `item`, or `errSecItemNotFound`.
fn fake_security(dir: &Path) -> PathBuf {
    let path = dir.join("security");
    let cat = common::os_bin("cat");
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\n\
             d={}\n\
             printf '%s\\n' \"$*\" >> \"$d/argv\"\n\
             {cat} \"$d/item\" 2>/dev/null || exit 44\n",
            dir.display()
        ),
    )
    .expect("the fake is written");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// With no item named, the minter reads agy's own Keychain item, by service and account, and takes
/// `-w`'s trailing newline off it.
#[cfg(target_os = "macos")]
#[test]
fn the_host_login_is_agys_own_keychain_item() {
    let dir = tempfile::tempdir().expect("tempdir");
    let security = fake_security(dir.path());
    std::fs::write(
        dir.path().join("item"),
        format!("{}\n", login(SECRET, &go_expiry(now() + 3600))),
    )
    .expect("item");
    let minted = minted(&["--security", security.to_str().expect("utf-8")]).expect("minted");
    assert_eq!(minted.secret(), SECRET);
    let argv = std::fs::read_to_string(dir.path().join("argv")).expect("argv");
    assert_eq!(argv, "find-generic-password -s gemini -a antigravity -w\n");
}

/// Where agy keeps its login on Linux is not known, so with no `--file` the minter says so.
#[cfg(not(target_os = "macos"))]
#[test]
fn on_linux_the_store_must_be_named() {
    let stderr = failed(&direct(&[], &[]));
    assert!(stderr.contains("not known"), "{stderr}");
    assert!(stderr.contains("--file"), "{stderr}");
}
