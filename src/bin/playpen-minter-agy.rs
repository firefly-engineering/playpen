//! `playpen-minter-agy`: the reference minter for agy's host login ([spec §7.5]). playpen models no
//! service, so this is a separate executable an operator names in a policy's `minters:` `command`,
//! never something `playpen` runs on its own.
//!
//! It returns the current access token of the host's own `agy` login, made natively outside the
//! boundary. **It refreshes**, unlike `playpen-minter-anthropic`: when the token it reads expires
//! within `--margin`, it has the host's own `agy` refresh the login, bounded by `--agy-timeout`,
//! and reads the store again. Google's refresh tokens are not single-use, so a refresh the host
//! also relies on logs nobody out ([ADR 0034]). It holds no client secret and speaks no Google
//! protocol: the exchange is agy's, and so is writing it back.
//!
//! If the token is still inside the margin after that, it is returned with its true expiry: a
//! credential that lapses mid-run is the supervisor's to handle. One that has already expired is a
//! failure, because a run launched with it fails at its first request.
//!
//! The store is the Keychain on macOS, through `/usr/bin/security`; where agy keeps its login on
//! Linux is not known, so there `--file` is required. `--service` or `--file` names either one on
//! any platform. The value is decoded as data — the `go-keyring-base64:` prefix, base64, JSON —
//! and held in [`Zeroizing`]; no message quotes it, and `agy`'s own output goes nowhere.
//!
//! [spec §7.5]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#75-subscription-logins
//! [ADR 0034]: https://github.com/firefly-engineering/playpen/pull/193

use std::fmt;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use clap::Parser;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use playpen::explain::timestamp;
use playpen::minter::{VERSION, instant, kill, wait_bounded};

/// agy's own Keychain item for its login, as agy 1.6.0 names it on macOS.
const HOST_LOGIN_SERVICE: &str = "gemini";
const HOST_LOGIN_ACCOUNT: &str = "antigravity";

/// The prefix go-keyring puts before a value it base64-encodes, which agy 1.6.0's always is on
/// macOS.
const GO_KEYRING_BASE64: &[u8] = b"go-keyring-base64:";

/// What the host's `agy` is run with to refresh its login and save it to the store. Measured on
/// agy 1.6.0: see [`refresh`].
const AGY_REFRESH: [&str; 2] = ["usage", "--json"];

/// `security`'s exit status for an item that is not there (`errSecItemNotFound`).
const SECURITY_NOT_FOUND: i32 = 44;

#[derive(Parser)]
#[command(
    version,
    about = "playpen's reference minter for agy's host login. Refreshes through the host's own agy."
)]
struct Cli {
    /// The Keychain item's service.
    #[arg(long, conflicts_with = "file")]
    service: Option<String>,
    /// The Keychain item's account.
    #[arg(long, default_value = HOST_LOGIN_ACCOUNT, conflicts_with = "file")]
    account: String,
    /// A file holding the item.
    #[arg(long)]
    file: Option<PathBuf>,
    /// The `security` that reaches the Keychain.
    #[arg(long, default_value = "/usr/bin/security")]
    security: PathBuf,
    /// The host's `agy`, run to refresh the login.
    #[arg(long, default_value = "agy")]
    agy: PathBuf,
    /// How long `agy` may take, in seconds: below playpen's default minter timeout of 30 s, so a
    /// hung `agy` fails this minter rather than the whole wait.
    #[arg(long, default_value_t = 20)]
    agy_timeout: u64,
    /// How little lifetime, in seconds, makes a token near expiry.
    #[arg(long, default_value_t = 600)]
    margin: u64,
}

/// One keystore item.
enum Item {
    Keychain {
        security: PathBuf,
        service: String,
        account: String,
    },
    File(PathBuf),
}

impl fmt::Display for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keychain {
                service, account, ..
            } => write!(f, "Keychain item {service:?} (account {account:?})"),
            Self::File(path) => write!(f, "file {}", path.display()),
        }
    }
}

/// agy's stored login. Only the two fields read are named: the refresh token is skipped over,
/// never held.
#[derive(Deserialize)]
struct HostLogin {
    token: Token,
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    /// RFC 3339 with an offset and nanoseconds, as Go writes a `time.Time`.
    expiry: String,
}

/// The minter's answer: the contract's `{token, expires_at}`.
#[derive(Serialize)]
struct Grant<'a> {
    token: &'a str,
    expires_at: String,
}

/// What a minter is handed: only the version is read, since the answer does not depend on the
/// route.
#[derive(Deserialize)]
struct Request {
    version: u32,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("playpen-minter-agy: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    request()?;
    let item = match (cli.service, cli.file) {
        (_, Some(path)) => Item::File(path),
        (Some(service), None) => Item::Keychain {
            security: cli.security,
            service,
            account: cli.account,
        },
        (None, None) if cfg!(target_os = "macos") => Item::Keychain {
            security: cli.security,
            service: HOST_LOGIN_SERVICE.into(),
            account: cli.account,
        },
        (None, None) => {
            return Err(
                "where agy keeps its host login on this platform is not known: name the file \
                 with --file"
                    .into(),
            );
        }
    };
    let (mut token, mut expires) = read(&item)?;
    if expires <= now().saturating_add(cli.margin) {
        refresh(&cli.agy, Duration::from_secs(cli.agy_timeout))?;
        (token, expires) = read(&item)?;
    }
    if expires <= now() {
        return Err(format!(
            "the token in {item} expired at {}, and agy did not refresh it: run `agy` on the \
             host, or `agy login` if it is logged out",
            timestamp(expires * 1000)
        ));
    }
    answer(&token, timestamp(expires * 1000))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Read the request off stdin, whole: answering before it is read would close the pipe playpen
/// is still writing to.
fn request() -> Result<(), String> {
    let mut text = Vec::new();
    std::io::stdin()
        .read_to_end(&mut text)
        .map_err(|e| format!("cannot read the request from stdin: {e}"))?;
    let request: Request = serde_json::from_slice(&text)
        .map_err(|e| format!("stdin does not hold a minter request: {e}"))?;
    if request.version != VERSION {
        return Err(format!(
            "speaks minter contract version {VERSION}, and was handed version {}",
            request.version
        ));
    }
    Ok(())
}

/// The access token `item` holds, and its expiry in seconds since the epoch.
fn read(item: &Item) -> Result<(Zeroizing<String>, u64), String> {
    let raw = item.read()?;
    let value = raw.trim_ascii_end();
    // go-keyring encodes a value it cannot store as it is; agy 1.6.0's always is, on macOS. One
    // without the prefix is the JSON itself.
    let json = match value.strip_prefix(GO_KEYRING_BASE64) {
        // The decoder's own message names the offending byte, which is a byte of the secret.
        Some(encoded) => Zeroizing::new(
            BASE64
                .decode(encoded)
                .map_err(|_| format!("{item} holds a go-keyring value that is not base64"))?,
        ),
        None => Zeroizing::new(value.to_vec()),
    };
    // serde's own message can quote the value it choked on, so this says where, never what.
    let login: HostLogin = serde_json::from_slice(&json).map_err(|e| {
        format!(
            "{item} does not hold an agy login: {:?} error at line {}, column {}",
            e.classify(),
            e.line(),
            e.column()
        )
    })?;
    let token = Zeroizing::new(login.token.access_token);
    let expiry = login.token.expiry;
    if token.is_empty() {
        return Err(format!(
            "{item} holds no token: run `agy login` on the host"
        ));
    }
    let expires = instant(&expiry)
        .ok_or_else(|| format!("{item} holds an expiry that is not an RFC 3339 timestamp"))?;
    Ok((token, expires))
}

impl Item {
    fn read(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        match self {
            Self::File(path) => std::fs::read(path)
                .map(Zeroizing::new)
                .map_err(|e| format!("cannot read {self}: {e}")),
            Self::Keychain {
                security,
                service,
                account,
            } => {
                let mut child = Command::new(security)
                    .args(["find-generic-password", "-s", service, "-a", account, "-w"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("cannot run {}: {e}", security.display()))?;
                let mut value = Zeroizing::new(Vec::new());
                let read = child
                    .stdout
                    .take()
                    .map(|mut stdout| stdout.read_to_end(&mut value));
                let status = child
                    .wait()
                    .map_err(|e| format!("cannot wait for {}: {e}", security.display()))?;
                match status.code() {
                    Some(0) => {}
                    Some(SECURITY_NOT_FOUND) => return Err(format!("there is no {self}")),
                    _ => return Err(format!("cannot read {self}: security exited with {status}")),
                }
                if let Some(Err(e)) = read {
                    return Err(format!("cannot read {self}: {e}"));
                }
                Ok(value)
            }
        }
    }
}

/// Have the host's `agy` refresh its login and save it to its store, within `timeout`.
///
/// Measured on agy 1.6.0, macOS 27, against its Keychain item: with 85 s of the access token
/// left, `agy usage --json` refreshed the login and saved it (a new access token, an expiry an hour
/// out, the same refresh token). With 9 min 19 s left, neither it nor `agy login --status` did:
/// agy refreshes only inside a threshold of its own, narrower than the default `--margin`. Run
/// earlier than that, this changes nothing, and the token is returned with its true expiry; the
/// supervisor's renewal comes back for it.
///
/// Nothing of agy's reaches the minter's stdout, which is the secret channel, or its stderr: what
/// agy prints about a login is not this minter's to pass on.
fn refresh(agy: &Path, timeout: Duration) -> Result<(), String> {
    // Its own process group, so a kill reaches whatever agy started.
    let mut child = Command::new(agy)
        .args(AGY_REFRESH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("cannot run {} to refresh the login: {e}", agy.display()))?;
    match wait_bounded(&mut child, timeout) {
        Some(status) if status.success() => Ok(()),
        Some(status) => Err(format!(
            "`{} {}` exited with {status}: is agy logged in on the host?",
            agy.display(),
            AGY_REFRESH.join(" ")
        )),
        None => {
            kill(&mut child);
            Err(format!(
                "`{} {}` did not exit within {}s",
                agy.display(),
                AGY_REFRESH.join(" "),
                timeout.as_secs()
            ))
        }
    }
}

/// Write the contract's `{token, expires_at}` to stdout.
fn answer(token: &str, expires_at: String) -> Result<(), String> {
    let out = Zeroizing::new(
        serde_json::to_vec(&Grant { token, expires_at })
            .map_err(|e| format!("cannot encode the answer: {e}"))?,
    );
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&out)
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("cannot write the answer: {e}"))
}
