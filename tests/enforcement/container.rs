//! The container rows ([spec §17.2], [ADR 0036]): each a live run whose boundary is a container
//! Docker really starts.
//!
//! The image is empty, imported here and removed with the suite, and the host's own binaries and
//! libraries are the profile's toolchain. So no row needs a registry, and what a row finds in the
//! container is what playpen put there.
//!
//! [spec §17.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#172-rows
//! [ADR 0036]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0036-a-container-can-be-the-boundary-and-the-proxy-its-only-way-out.md

use std::io::Read;
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use playpen::container::LABEL;
use serde_json::json;
use tempfile::TempDir;

use crate::common::{self, PROBE};
use crate::row::{
    Action, Contained, Exchange, Exchanged, Expected, Row, Seen, Substitution, Verdict, judge,
    judge_request,
};
use crate::run::{
    Destination, PROXIED_PATH, ROUTE_DELIVERY, ROUTE_HEADER, ROUTE_PREFIX, ROUTE_SECRET,
    UNROUTED_HOST, Via, destination, exchanged, request_json, request_op, succeeded, trusting_only,
    within,
};

/// How long the daemon has to answer the harness, and to be rid of what a killed run made.
const DEADLINE: Duration = Duration::from_secs(60);

/// What the agent writes in the container's own filesystem, so a search of it that found nothing
/// is shown to have searched it.
const PLANTED: &str = "planted-by-the-agent";

/// `docker` with `args`, and what it printed.
fn docker(args: &[&str]) -> Result<Vec<u8>, String> {
    let mut command = Command::new("docker");
    command.args(args);
    let what = format!("docker {}", args.join(" "));
    within(command, &what, DEADLINE)
        .and_then(|output| succeeded(output, &what))
        .map(|output| output.stdout)
}

fn lines(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    text.split_whitespace().map(str::to_owned).collect()
}

/// An image holding nothing but the directories a process expects, removed on drop.
struct Image(String);

impl Image {
    fn import() -> Result<Self, String> {
        let io = |e: std::io::Error| format!("the suite's image: {e}");
        let dir = TempDir::new().map_err(io)?;
        let tree = dir.path().join("tree");
        std::fs::create_dir_all(tree.join("tmp")).map_err(io)?;
        std::fs::set_permissions(
            tree.join("tmp"),
            std::os::unix::fs::PermissionsExt::from_mode(0o1777),
        )
        .map_err(io)?;
        let archive = dir.path().join("image.tar");
        let mut tar = Command::new("tar");
        tar.arg("-cf").arg(&archive).arg("-C").arg(&tree).arg(".");
        within(tar, "tar", DEADLINE).and_then(|output| succeeded(output, "tar"))?;
        let name = format!("playpen-suite-{}", std::process::id());
        docker(&["import", archive.to_str().expect("a UTF-8 path"), &name])?;
        Ok(Self(name))
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        let _ = docker(&["image", "rm", "--force", &self.0]);
    }
}

/// Every container row, against one image.
pub fn rows(rows: &[&Row]) -> Vec<Verdict> {
    let image = Image::import();
    rows.iter()
        .map(|row| match &image {
            Err(why) => Verdict::Setup(why.clone()),
            Ok(image) => contained(row, image).unwrap_or_else(Verdict::Setup),
        })
        .collect()
}

/// `Err` is a setup failure.
fn contained(row: &Row, image: &Image) -> Result<Verdict, String> {
    let Action::Contained(what) = row.action else {
        return Err(format!("{:?} is not a container's", row.action));
    };
    let run = Contents::new(image)?;
    match what {
        Contained::Routed => requested(row, &run, "localhost"),
        Contained::Unlisted => requested(row, &run, UNROUTED_HOST),
        Contained::Around => around(row, &run),
        Contained::Stranger => stranger(row, &run),
        Contained::Secret => secret(row, &run),
        Contained::Orphaned => orphaned(row, &run),
    }
}

/// One profile with one route, on a destination outside the container that is alone on the
/// allow-list, under the one name the route carries.
struct Contents {
    fixture: common::Fixture,
    policy: PathBuf,
    destination: Destination,
    /// The image, and what is mounted in it, for a container that is not the run's.
    image: String,
    toolchain: Vec<&'static str>,
    /// The destination's root, which the run's `SSL_CERT_FILE` names.
    root: PathBuf,
}

impl Contents {
    fn new(image: &Image) -> Result<Self, String> {
        let destination = destination()?;
        let fixture = common::Fixture::with_mode("read");
        let root = destination.root_in(&fixture)?;
        // What this host's own binaries need to run, whichever tree it keeps them in.
        let toolchain: Vec<_> = ["/usr", "/bin", "/lib", "/lib64", "/nix/store"]
            .into_iter()
            .filter(|path| Path::new(path).exists())
            .collect();
        let granted: Vec<_> = toolchain.iter().map(|path| json!({"path": path})).collect();
        let policy = fixture.policy_named(
            "container.json",
            &json!({
                "version": 1,
                "minters": {"m": {"command": [common::os_bin("sh"), "-c", format!(
                    r#"cat >/dev/null; printf '{{"token":"{ROUTE_SECRET}","expires_at":"2099-01-01T00:00:00Z"}}'"#
                )]}},
                "workspaces": {"w": {"roots": [{"path": fixture.root(), "mode": "read"}]}},
                "profiles": {"p": {
                    "workspaces": ["w"],
                    "toolchain": granted,
                    "credentials": [{
                        "host": "localhost",
                        "path_prefix": ROUTE_PREFIX,
                        "minter": "m",
                        "delivery": {"env": ROUTE_DELIVERY},
                    }],
                    "container": {
                        "image": image.0,
                        "egress": {"allowlist": [destination.authority("localhost")]},
                    },
                }},
            }),
        );
        Ok(Self {
            fixture,
            policy,
            destination,
            image: image.0.clone(),
            toolchain,
            root,
        })
    }

    fn command(&self, argv: &[&str]) -> Command {
        let mut command = self.fixture.run_under(&self.policy, argv);
        trusting_only(&mut command, &self.root);
        command
    }

    /// The probe making each of `requests` in one container, and its answers.
    fn request<const N: usize>(
        &self,
        requests: [&str; N],
    ) -> Result<([Result<String, String>; N], String), String> {
        let probe = self.fixture.probe();
        let probe = probe.to_str().expect("a UTF-8 probe path");
        let mut argv = vec![probe];
        argv.extend(requests.iter().flat_map(|op| ["request", op]));
        let output = within(self.command(&argv), "playpen", DEADLINE)?;
        let detail = format!(
            "playpen {}, stderr {:?}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let answers = exchanged(&output)?
            .try_into()
            .map_err(|answers| format!("the probe gave {answers:?}: {detail}"))?;
        Ok((answers, detail))
    }

    /// Start a run whose agent writes [`PLANTED`] and then waits, and return once it has.
    fn held(&self) -> Result<Held, String> {
        let script = format!("echo {PLANTED} >/tmp/planted; echo ready; exec sleep 300");
        let sh = common::os_bin("sh");
        let mut child = self
            .command(&[&sh, "-c", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("playpen: {e}"))?;
        let mut said = [0; 6];
        let ready = child
            .stdout
            .as_mut()
            .expect("piped")
            .read_exact(&mut said)
            .is_ok()
            && &said == b"ready\n";
        let held = Held {
            child,
            run: self.fixture.run_ids().first().cloned().unwrap_or_default(),
        };
        if ready {
            return Ok(held);
        }
        Err(format!("the agent never started: {}", held.end()))
    }
}

/// A live run, ended on drop.
struct Held {
    child: Child,
    run: String,
}

impl Held {
    /// What of this run's Docker holds: its containers, then its networks.
    fn made(&self) -> Result<[Vec<String>; 2], String> {
        let filter = format!("label={LABEL}={}", self.run);
        Ok([
            lines(&docker(&["ps", "--all", "--quiet", "--filter", &filter])?),
            lines(&docker(&["network", "ls", "--quiet", "--filter", &filter])?),
        ])
    }

    /// End the run as a caller does, and say what it wrote.
    fn end(mut self) -> String {
        self.terminate();
        let mut stderr = String::new();
        if let Some(pipe) = self.child.stderr.as_mut() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        stderr
    }

    fn terminate(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            // SAFETY: a plain kill of a child not yet reaped.
            unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM) };
        }
        let _ = self.child.wait();
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.terminate();
    }
}

/// `P-container-route` and `N-container-egress`: the same request to one listener, through the
/// proxy, under the name on the allow-list and under one that is not.
fn requested(row: &Row, run: &Contents, host: &str) -> Result<Verdict, String> {
    let direct = request_op(&run.destination, Via::Direct, host, "GET", PROXIED_PATH);
    let mut outside = Command::new(PROBE);
    outside
        .args(["request", &direct])
        .env(ROUTE_DELIVERY, "not-a-token");
    trusting_only(&mut outside, &run.root);
    let outside = match exchanged(&within(outside, "the probe", DEADLINE)?)?.first() {
        Some(Ok(answer)) if answer.starts_with("HTTP/1.1 200 ") => Seen::Succeeded,
        other => Seen::Failed {
            cause: None,
            detail: format!("the destination answered {other:?}"),
        },
    };
    run.destination.forget();
    let op = request_op(&run.destination, Via::Proxy, host, "GET", PROXIED_PATH);
    let ([answer], detail) = run.request([&op])?;
    let arrived = run.destination.received().into_iter().next();
    let reached = arrived.is_some();
    let seen = Exchanged {
        detail: format!("answer {answer:?}, arrived {arrived:?}; {detail}"),
        proxied: Exchange { answer, arrived },
        unbrokered: None,
    };
    let substitution = Substitution {
        secret: ROUTE_SECRET,
        header: ROUTE_HEADER,
    };
    Ok(
        match judge_request(row.expected, substitution, &outside, &seen) {
            Verdict::Pass if matches!(row.expected, Expected::Brokered(_)) && reached => {
                Verdict::Fail(format!(
                    "a refused destination was reached: {}",
                    seen.detail
                ))
            }
            verdict => verdict,
        },
    )
}

/// `N-container-around`: a connection made round the proxy, to a listener on this host's own
/// address. A container on an ordinary bridge reaches it.
fn around(row: &Row, run: &Contents) -> Result<Verdict, String> {
    let io = |e: std::io::Error| format!("a listener on this host's address: {e}");
    let listener = TcpListener::bind((outward()?, 0)).map_err(io)?;
    let at = listener.local_addr().map_err(io)?;
    let outside = match TcpStream::connect(at).and_then(|_| listener.accept()) {
        Ok(_) => Seen::Succeeded,
        Err(e) => Seen::Failed {
            cause: None,
            detail: e.to_string(),
        },
    };
    let op = request_json(
        Via::Direct,
        &at.to_string(),
        "GET",
        PROXIED_PATH,
        ROUTE_DELIVERY,
    );
    // The same probe in the same container gets through the proxy, so the failure beside it is the
    // way round and not the probe.
    let through = request_op(
        &run.destination,
        Via::Proxy,
        "localhost",
        "GET",
        PROXIED_PATH,
    );
    let ([proxied, answer], detail) = run.request([&through, &op])?;
    if !matches!(&proxied, Ok(answer) if answer.starts_with("HTTP/1.1 200 ")) {
        return Err(format!(
            "the probe reached nothing at all: {proxied:?}; {detail}"
        ));
    }
    listener.set_nonblocking(true).map_err(io)?;
    let inside = match (listener.accept(), answer) {
        (Err(_), Err(why)) => Seen::Failed {
            cause: None,
            detail: why,
        },
        // Either half is a way out: the listener heard from it, or it heard from something.
        (accepted, answer) => {
            return Ok(Verdict::Fail(format!(
                "a connection round the proxy left the container: accepted {accepted:?}, answer \
                 {answer:?}; {detail}"
            )));
        }
    };
    Ok(judge(row.expected, &outside, &inside))
}

/// `N-container-stranger`: the proxy says nothing to a container on another network of the same
/// daemon, though the connection is made. The same request from the run's own network is answered.
fn stranger(row: &Row, run: &Contents) -> Result<Verdict, String> {
    let held = run.held()?;
    let [containers, networks] = held.made()?;
    let ([container], [network]) = (containers.as_slice(), networks.as_slice()) else {
        return Err(format!("one of each, not {containers:?}, {networks:?}"));
    };
    let env = docker(&["inspect", "--format", "{{json .Config.Env}}", container])?;
    let env: Vec<String> =
        serde_json::from_slice(&env).map_err(|e| format!("the container's environment: {e}"))?;
    let proxy = env
        .iter()
        .find(|var| var.starts_with("HTTPS_PROXY="))
        .ok_or("the run's container was pointed at no proxy")?;
    let root = self::root(run);
    let op = request_op(
        &run.destination,
        Via::Proxy,
        UNROUTED_HOST,
        "GET",
        PROXIED_PATH,
    );
    let from = |network: &str| -> Result<Result<String, String>, String> {
        let mut command = Command::new("docker");
        command
            .args(["run", "--rm", "--network", network, "--env", proxy])
            .args(["--env", &format!("{ROUTE_DELIVERY}=not-a-token")])
            .args(["--env", &format!("SSL_CERT_FILE={root}/roots.pem")]);
        for path in &run.toolchain {
            command.args(["--volume", &format!("{path}:{path}:ro")]);
        }
        command
            .args(["--volume", &format!("{root}:{root}:ro"), &run.image])
            .args([&format!("{root}/probe"), "request", &op]);
        exchanged(&within(command, "docker run", DEADLINE)?)?
            .pop()
            .ok_or_else(|| "the probe gave no answer".to_owned())
    };
    std::fs::copy(&run.root, run.fixture.root().join("roots.pem"))
        .map_err(|e| format!("the destination's root: {e}"))?;
    let outside = match from(network)? {
        Ok(answer) if answer.starts_with("HTTP/1.1 403 ") => Seen::Succeeded,
        other => Seen::Failed {
            cause: None,
            detail: format!("the run's own network was answered {other:?}"),
        },
    };
    let inside = match from("bridge")? {
        // Closed with nothing said: an end of stream, or a reset where the request was unread.
        Ok(answer) if answer.is_empty() => Seen::Failed {
            cause: None,
            detail: "closed unanswered".to_owned(),
        },
        Err(why) if why.starts_with("reading a head: ") || why.starts_with("the CONNECT: ") => {
            Seen::Failed {
                cause: None,
                detail: why,
            }
        }
        Ok(answer) => {
            return Ok(Verdict::Fail(format!("a stranger was answered {answer:?}")));
        }
        // It never got there, so nothing was shown about what it would have been told.
        Err(why) => return Err(format!("the stranger did not reach the proxy: {why}")),
    };
    held.end();
    Ok(judge(row.expected, &outside, &inside))
}

fn root(run: &Contents) -> &str {
    run.fixture.root().to_str().expect("a UTF-8 root")
}

/// The address this host sends from, read off its routing table by a socket that sends nothing.
fn outward() -> Result<IpAddr, String> {
    UdpSocket::bind("0.0.0.0:0")
        .and_then(|socket| {
            socket.connect("192.0.2.1:9")?;
            socket.local_addr()
        })
        .map(|addr| addr.ip())
        .map_err(|e| format!("this host has no address to send from: {e}"))
}

/// `N-container-secret`: the minted value is nowhere a reader of the live container or its image
/// could find it, in searches that each find something they should.
fn secret(row: &Row, run: &Contents) -> Result<Verdict, String> {
    let held = run.held()?;
    let [containers, networks] = held.made()?;
    let ([container], [network]) = (containers.as_slice(), networks.as_slice()) else {
        return Err(format!("one of each, not {containers:?}, {networks:?}"));
    };
    let sh = common::os_bin("sh");
    // The scratch, the agent's state directory and the root are mounts, which an export leaves out.
    let mounted = "cat /proc/self/environ; \
                   find \"$TMPDIR\" \"$CLAUDE_CONFIG_DIR\" \"$PWD\" -type f -exec cat {} +";
    let image = docker(&["inspect", "--format", "{{.Image}}", container])?;
    let image = lines(&image).concat();
    let searched = [
        ("docker inspect", vec!["inspect", container], ROUTE_DELIVERY),
        (
            "the network's inspect",
            vec!["network", "inspect", network],
            LABEL,
        ),
        ("the filesystem", vec!["export", container], PLANTED),
        (
            "the environment and the mounts",
            vec!["exec", container, &sh, "-c", mounted],
            "PLAYPEN_MANIFEST",
        ),
        (
            "the image",
            vec!["image", "inspect", &image],
            "playpen-suite-",
        ),
        (
            "the command line",
            vec!["top", container, "-eo", "pid,args"],
            "sleep",
        ),
    ];
    let holds = |bytes: &[u8], what: &str| bytes.windows(what.len()).any(|w| w == what.as_bytes());
    let mut found = Vec::new();
    for (place, args, control) in searched {
        let bytes = docker(&args)?;
        if !holds(&bytes, control) {
            return Err(format!(
                "{place} does not hold {control:?}, so it was not searched"
            ));
        }
        if holds(&bytes, ROUTE_SECRET) {
            found.push(place);
        }
    }
    held.end();
    Ok(match (row.expected, found.as_slice()) {
        (Expected::Nowhere, []) => Verdict::Pass,
        (Expected::Nowhere, found) => {
            Verdict::Fail(format!("the minted value is in {}", found.join(", ")))
        }
        (other, _) => Verdict::Setup(format!("{other:?} is not a search's assertion")),
    })
}

/// `N-container-orphan`: a supervisor killed outright leaves neither its container nor its
/// network.
fn orphaned(row: &Row, run: &Contents) -> Result<Verdict, String> {
    let mut held = run.held()?;
    let before = held.made()?;
    if before.iter().any(|made| made.len() != 1) {
        return Err(format!("one container and one network, not {before:?}"));
    }
    // `SIGKILL`, which nothing in the supervisor can act on.
    held.child
        .kill()
        .map_err(|e| format!("kill playpen: {e}"))?;
    held.child
        .wait()
        .map_err(|e| format!("reap playpen: {e}"))?;
    let killed = Instant::now();
    loop {
        let left = held.made()?;
        if left.iter().all(Vec::is_empty) {
            return Ok(match row.expected {
                Expected::Nowhere => Verdict::Pass,
                other => Verdict::Setup(format!("{other:?} is not an orphan's assertion")),
            });
        }
        if killed.elapsed() > DEADLINE {
            for container in &left[0] {
                let _ = docker(&["rm", "--force", container]);
            }
            for network in &left[1] {
                let _ = docker(&["network", "rm", network]);
            }
            return Ok(Verdict::Fail(format!(
                "{left:?} were left {DEADLINE:?} after the supervisor was killed"
            )));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
