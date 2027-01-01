//! The container boundary ([spec §21], [ADR 0036]): a run whose agent is confined by a Docker
//! container the supervisor starts, rather than by the kernel mechanism it applies to itself.
//!
//! What playpen keeps is its own half. The minted secrets and the proxy stay in the supervisor,
//! and the container is given the session phantom alone. What it hands over is the filesystem and
//! process boundary, which is Docker's, and which playpen states rather than claims ([`claims`]).
//!
//! **The proxy is the only way out.** The container's one network is made for the run with
//! `--internal`, so Docker forwards nothing off it, and the proxy listens on that network's
//! gateway. A supervisor that dies takes the listener with it, so an orphaned container has no
//! egress whether or not anything removes it.
//!
//! **Everything playpen makes is removed by one process** ([`Reaper`]), forked before anything is
//! made and outliving a supervisor that is killed, so the ordinary end and a `SIGKILL` take the
//! same path.
//!
//! **The daemon may be rootless.** Then that gateway is in a namespace of the daemon's, which
//! [`crate::rootless`] gets a socket in, and the invoking user is the container's root.
//!
//! The daemon is driven through the `docker` client. No value of the environment reaches its
//! command line, where the host's process table would show it, nor its own environment, where a
//! `LD_LIBRARY_PATH` meant for the agent would act on it.
//!
//! [spec §21]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#21-the-container-boundary
//! [ADR 0036]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0036-a-container-can-be-the-boundary-and-the-proxy-its-only-way-out.md

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::{PipeReader, PipeWriter, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::capability::{Access, CapabilitySet, PathGrant, Scope};
use crate::code::Code;
use crate::environment::Var;
use crate::policy::{Container, Egress, MountSource, Policy, Profile};
use crate::provision::Layout;
use crate::proxy::{Reach, Subnet};
use crate::record::RunId;
use crate::refusal::Refusal;
use crate::resolve::{NetworkMode, ResolvedNetwork};

/// The label on everything a run makes, whose value is the run id: what the reaper finds it by,
/// and what tells an operator which run a stray belongs to.
pub const LABEL: &str = "playpen.run";

/// How long one question to the daemon may take. It answers from its own state, so a longer wait
/// is a daemon that is wedged.
const DEADLINE: Duration = Duration::from_secs(60);

/// How long an agent that outlived the client attached to it has to end by itself, in seconds, once
/// asked to.
const GRACE: &str = "10";

/// Where Docker's resolver in the container forwards a query: an address of the container's own
/// loopback.
const NO_RESOLVER: &str = "127.0.0.1";

/// The keys that detach the client from the container, which Docker lets a caller change and not
/// turn off. Its default starts with Ctrl-P, which an agent's own interface uses, so this is a
/// sequence nobody types.
const DETACH_KEYS: &str = "ctrl-@,ctrl-^,ctrl-@,ctrl-^";

/// How a unix-socket credential oracle is denied in a container ([spec §6.3]), stated where the
/// kernel mechanism's regime is.
///
/// [spec §6.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#63-credential-oracles
pub const REGIME: &str = "container: a unix socket is reachable only where a mount holds it";

/// One surface of the boundary, and whose word it rests on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Claim {
    pub surface: Surface,
    /// Whether playpen claims it. What it does not claim it states, with who holds it.
    pub claimed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Surface {
    Credentials,
    Traffic,
    Filesystem,
    Processes,
}

/// What a run in `container` claims and what it does not.
pub fn claims(container: &Container) -> Vec<Claim> {
    let claim = |surface, claimed, detail: &str| Claim {
        surface,
        claimed,
        detail: detail.to_owned(),
    };
    vec![
        claim(
            Surface::Credentials,
            true,
            "the container is given the session phantom, and the secrets stay in the supervisor",
        ),
        match container.egress {
            Egress::Allowlist(_) => claim(
                Surface::Traffic,
                true,
                "the proxy is the only way off this host, and it opens the listed hosts and the \
                 routed ones; a service this host runs on every interface, or a socket in a mount, \
                 is reachable without it",
            ),
            Egress::Open => claim(
                Surface::Traffic,
                false,
                "the proxy is the only way off this host, and it opens any destination but this host",
            ),
        },
        claim(
            Surface::Filesystem,
            false,
            "Docker's: the image and the mounts, not Landlock",
        ),
        claim(
            Surface::Processes,
            false,
            "Docker's: the container's namespaces, on the host's own kernel",
        ),
    ]
}

/// One mount of a run's container, with the authored source that asked for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Bind {
    /// An absolute host path, or the name of a Docker volume.
    pub source: PathBuf,
    /// Whether `source` names a volume.
    pub volume: bool,
    pub target: PathBuf,
    pub access: Access,
    pub from: String,
}

/// The container as `explain` and the run record state it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Stated {
    pub image: String,
    pub user: String,
    pub mounts: Vec<Bind>,
    pub claims: Vec<Claim>,
    pub from: String,
}

impl Stated {
    /// `user` is [`Daemon::user`], or [`either_user`] where no daemon was asked.
    pub fn new(profile: &str, container: &Container, user: String, mounts: Vec<Bind>) -> Self {
        Self {
            image: container.image.clone(),
            user,
            mounts,
            claims: claims(container),
            from: format!("profile:{profile}.container"),
        }
    }
}

/// The network of a run in `container`, as `explain` and the run record state it.
pub fn network(profile: &str, container: &Container) -> ResolvedNetwork {
    let (mode, hosts) = match &container.egress {
        Egress::Open => (NetworkMode::ProxyOnly, Vec::new()),
        Egress::Allowlist(hosts) => (
            NetworkMode::Allowlist,
            hosts.iter().map(ToString::to_string).collect(),
        ),
    };
    ResolvedNetwork {
        mode,
        hosts,
        from: format!("profile:{profile}.container.egress"),
    }
}

/// The invoking user in a container of a rootless daemon, which maps the one that started it to
/// root there, and every other id to one that owns nothing of theirs.
const ROOTLESS_USER: &str = "0:0";

/// The invoking user, as a rootful daemon's containers number them.
fn invoking_user() -> String {
    // SAFETY: neither call has preconditions.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    format!("{uid}:{gid}")
}

/// Who the command runs as, where which kind of daemon runs it is not known.
pub fn either_user(container: &Container) -> String {
    container.user.clone().unwrap_or_else(|| {
        format!(
            "{}, or {ROOTLESS_USER} under a rootless daemon",
            invoking_user()
        )
    })
}

/// What the broker of a run in `container` dials.
pub fn reach(container: &Container) -> Reach {
    match &container.egress {
        Egress::Open => Reach::ButThisHost,
        Egress::Allowlist(hosts) => Reach::Only(hosts.clone()),
    }
}

/// The host paths profile `name` asks to mount beside its roots, as grants, so that every check
/// made of a granted path is made of these.
pub fn grants(name: &str, container: &Container) -> Result<Vec<PathGrant>, Refusal> {
    let mut grants = Vec::new();
    for (i, mount) in container.mounts.iter().enumerate() {
        let MountSource::Path(source) = &mount.source else {
            continue;
        };
        let from = from_mount(name, i);
        let path = source.canonicalize().map_err(|e| {
            Refusal::new(
                Code::RootMissing,
                format!("{from}: mount {} is unavailable: {e}", source.display()),
            )
        })?;
        grants.push(PathGrant {
            path,
            access: mount.mode.into(),
            scope: Scope::Subtree,
            from,
            state_derived: false,
        });
    }
    Ok(grants)
}

fn from_mount(profile: &str, i: usize) -> String {
    format!("profile:{profile}.container.mounts[{i}]")
}

/// Every mount of a run of `name`: each granted path at its own path, so a path means inside what
/// it means outside, then each at the path the policy named it by where that goes through a link,
/// then the mounts the policy placed itself.
///
/// A link is never mounted itself, though the kernel mechanism grants it: a mount of a link shows
/// all its target holds, which for a link above the root is more than was granted.
pub fn binds(
    policy: &Policy,
    name: &str,
    selected: &Profile,
    container: &Container,
    caps: &CapabilitySet,
    layout: &Layout,
) -> Vec<Bind> {
    let placed: HashSet<String> = (0..container.mounts.len())
        .map(|i| from_mount(name, i))
        .collect();
    let mut binds: Vec<Bind> = Vec::new();
    let mut add = |bind: Bind| {
        let same = binds
            .iter_mut()
            .find(|b| b.target == bind.target && b.source == bind.source);
        match same {
            // Two grants of one path are their union, as they are under the kernel mechanism.
            Some(same) => {
                if bind.access == Access::ReadWrite {
                    same.access = Access::ReadWrite;
                }
            }
            None => binds.push(bind),
        }
    };
    let own = || {
        caps.paths
            .iter()
            .filter(|grant| grant.scope == Scope::Subtree && !placed.contains(&grant.from))
    };
    for grant in own() {
        add(Bind {
            source: grant.path.clone(),
            volume: false,
            target: grant.path.clone(),
            access: grant.access,
            from: grant.from.clone(),
        });
    }
    let roots = selected
        .workspaces
        .iter()
        .filter_map(|w| policy.workspaces.get(&w.value).map(|ws| (&w.value, ws)))
        .flat_map(|(w, workspace)| {
            workspace.roots.iter().enumerate().map(move |(i, root)| {
                (
                    root.path.clone(),
                    Access::from(root.mode),
                    format!("workspace:{w}.roots[{i}]"),
                )
            })
        });
    let toolchain = selected.toolchain.iter().enumerate().map(|(i, root)| {
        (
            root.path.clone(),
            Access::Read,
            format!("profile:{name}.toolchain[{i}]"),
        )
    });
    let shares = layout
        .share_sources()
        .into_iter()
        .map(|(named, from)| (named, Access::Read, from));
    for (named, access, from) in roots.chain(toolchain).chain(shares) {
        let Ok(source) = named.canonicalize() else {
            continue;
        };
        // Docker reads `..` lexically, so a name holding one would land elsewhere. One beneath
        // another mount is there already, as the link it is.
        if named.components().any(|part| part == Component::ParentDir)
            || own().any(|grant| named.starts_with(&grant.path))
        {
            continue;
        }
        add(Bind {
            source,
            volume: false,
            target: named,
            access,
            from,
        });
    }
    for (i, mount) in container.mounts.iter().enumerate() {
        let (source, volume) = match &mount.source {
            MountSource::Path(path) => (
                path.canonicalize().unwrap_or_else(|_| path.to_owned()),
                false,
            ),
            MountSource::Volume(name) => (name.into(), true),
        };
        add(Bind {
            source,
            volume,
            target: mount.target.clone(),
            access: mount.mode.into(),
            from: from_mount(name, i),
        });
    }
    binds
}

/// One `--mount` value. Docker reads it as a line of CSV, so a field is quoted as CSV quotes one.
fn mount_flag(bind: &Bind) -> OsString {
    let field = |name: &str, path: &Path| {
        let mut quoted = vec![b'"'];
        quoted.extend_from_slice(name.as_bytes());
        quoted.push(b'=');
        for &byte in path.as_os_str().as_bytes() {
            if byte == b'"' {
                quoted.push(b'"');
            }
            quoted.push(byte);
        }
        quoted.push(b'"');
        quoted
    };
    let mut flag = format!("type={},", if bind.volume { "volume" } else { "bind" }).into_bytes();
    flag.extend(field("source", &bind.source));
    flag.push(b',');
    flag.extend(field("target", &bind.target));
    if bind.access == Access::Read {
        flag.extend_from_slice(b",readonly");
    }
    OsStr::from_bytes(&flag).to_owned()
}

/// `env` in the form `--env-file` reads: a line per variable, everything after the first `=` being
/// its value. A value holding a line break has no such form, and is refused rather than cut.
fn env_file(env: &[Var]) -> Result<Vec<u8>, Refusal> {
    let mut file = Vec::new();
    for var in env {
        let value = var.value.as_os_str().as_bytes();
        if value.iter().any(|byte| matches!(byte, b'\n' | b'\r')) {
            return Err(setup(format!(
                "the value of {} (from {}) holds a line break, which cannot be handed to a \
                 container",
                var.name, var.from
            )));
        }
        file.extend_from_slice(var.name.as_bytes());
        file.push(b'=');
        file.extend_from_slice(value);
        file.push(b'\n');
    }
    Ok(file)
}

fn setup(message: String) -> Refusal {
    Refusal::new(Code::ContainerSetup, message)
}

fn unavailable(message: String) -> Refusal {
    Refusal::new(Code::ContainerUnavailable, message)
}

/// The Docker daemon a run uses, found and checked before anything is made.
#[derive(Debug, Clone)]
pub struct Daemon {
    client: PathBuf,
    /// The daemon's endpoint, `unix://<socket>`, resolved once and named on every command.
    endpoint: String,
    /// A configuration directory that does not exist. The operator's own can name proxies, which
    /// the client writes into every container it creates, credentials and all.
    config: PathBuf,
    /// The id of the image, so what was checked is what runs.
    image: String,
    /// Where a rootless daemon keeps its images and containers. `None` for a rootful one.
    rootless_data: Option<PathBuf>,
}

impl Daemon {
    /// The daemon the caller's environment names, holding the image `container` runs, or
    /// `refusal.container.unavailable` naming what is missing. Makes nothing.
    pub fn find(
        container: &Container,
        env: &[(OsString, OsString)],
        state: &Path,
    ) -> Result<Self, Refusal> {
        if !cfg!(target_os = "linux") {
            return Err(unavailable(
                "a container boundary needs Linux: elsewhere Docker runs its containers in a \
                 virtual machine, whose network this host is not on"
                    .into(),
            ));
        }
        let client = on_path(env).ok_or_else(|| {
            unavailable("no `docker` on the PATH: a container boundary needs Docker".into())
        })?;
        // The one command run under the caller's own configuration, which is where a context or
        // DOCKER_HOST says which daemon is meant.
        let mut context = Command::new(&client);
        context.env_clear().envs(env.iter().cloned()).args([
            "context",
            "inspect",
            "--format",
            "{{.Endpoints.docker.Host}}",
        ]);
        let endpoint = ask(context, None)
            .map_err(|e| unavailable(format!("Docker does not say which daemon it uses: {e}")))?
            .trim()
            .to_owned();
        if !endpoint.starts_with("unix://") {
            return Err(unavailable(format!(
                "the Docker daemon is at {endpoint}, and a container boundary needs one on this \
                 host, reached over a unix socket"
            )));
        }
        let mut daemon = Self {
            client,
            endpoint,
            config: state.join("no-docker-config"),
            image: String::new(),
            rootless_data: None,
        };
        let options = daemon
            .run(&["info", "--format", "{{json .SecurityOptions}}"])
            .map_err(|e| {
                unavailable(format!(
                    "the Docker daemon at {} does not answer: {e}",
                    daemon.endpoint
                ))
            })?;
        // `null` where a daemon has none.
        let options: Option<Vec<String>> = serde_json::from_str(options.trim()).map_err(|e| {
            unavailable(format!(
                "the Docker daemon at {} does not state its security options: {e}",
                daemon.endpoint
            ))
        })?;
        if options
            .unwrap_or_default()
            .iter()
            .any(|option| option.split(',').any(|field| field == "name=rootless"))
        {
            let data = daemon
                .run(&["info", "--format", "{{.DockerRootDir}}"])
                .map_err(|e| {
                    unavailable(format!(
                        "the Docker daemon at {} does not say where it keeps its data: {e}",
                        daemon.endpoint
                    ))
                })?;
            daemon.rootless_data = Some(data.trim().into());
        }
        daemon.image = daemon
            .run(&[
                "image",
                "inspect",
                "--format",
                "{{.Id}}",
                container.image.as_str(),
            ])
            .map_err(|e| {
                unavailable(format!(
                    "the Docker daemon holds no image {:?}, and playpen pulls none: {e}",
                    container.image
                ))
            })?
            .trim()
            .to_owned();
        Ok(daemon)
    }

    /// Where this daemon's socket is.
    fn socket(&self) -> &Path {
        Path::new(self.endpoint.trim_start_matches("unix://"))
    }

    /// For a rootless daemon, a socket the proxy can listen with on a network of its, or
    /// `refusal.container.unavailable` where its namespace cannot be entered. `None` for a rootful
    /// one, whose networks are the host's. Makes nothing.
    pub fn listening(&self) -> Result<Option<OwnedFd>, Refusal> {
        if self.rootless_data.is_none() {
            return Ok(None);
        }
        crate::rootless::listener_socket(self.socket())
            .map(Some)
            .map_err(|e| {
                unavailable(format!(
                    "the Docker daemon at {} is rootless, and the proxy cannot listen in the \
                     namespace its networks are in: {e}",
                    self.endpoint
                ))
            })
    }

    /// Who the command runs as: whom the profile says, and otherwise the invoking user.
    pub fn user(&self, container: &Container) -> String {
        self.identity(container).0
    }

    /// [`Daemon::user`], and the capabilities it is denied. The root that is only the invoking user
    /// has none of root's, as that user has none under a rootful daemon.
    fn identity(&self, container: &Container) -> (String, &'static str) {
        match (&container.user, &self.rootless_data) {
            (Some(user), _) => (user.clone(), "NET_RAW"),
            (None, Some(_)) => (ROOTLESS_USER.to_owned(), "ALL"),
            (None, None) => (invoking_user(), "NET_RAW"),
        }
    }

    /// The `docker` client found, which runs unconfined on the next launch.
    pub fn client(&self) -> &Path {
        &self.client
    }

    /// Refuse if a granted path holds the socket of the daemon, or of the runtime beneath it.
    /// Whoever reaches one starts a container of their own choosing, so it is a way out of any
    /// container, read-only mount or not.
    ///
    /// Refuse too if one can write what a rootless daemon keeps, which the invoking user owns: the
    /// daemon starts containers from what it reads there.
    pub fn refuse_if_reachable(&self, caps: &CapabilitySet) -> Result<(), Refusal> {
        let mut sockets = vec![
            self.socket().to_owned(),
            "/run/docker.sock".into(),
            "/run/containerd/containerd.sock".into(),
        ];
        if let Some(data) = &self.rootless_data {
            // Its own containerd's, in the directory it is given for them.
            sockets.push(
                self.socket()
                    .with_file_name("docker/containerd/containerd.sock"),
            );
            let data = data.canonicalize().unwrap_or_else(|_| data.to_owned());
            if let Some(grant) = caps.paths.iter().find(|grant| {
                grant.access == Access::ReadWrite
                    && (data.starts_with(&grant.path) || grant.path.starts_with(&data))
            }) {
                return Err(Refusal::new(
                    Code::ContainerDaemonReachable,
                    format!(
                        "{}: the mount of {} can write {}, from which the rootless Docker daemon \
                         starts its containers",
                        grant.from,
                        grant.path.display(),
                        data.display()
                    ),
                ));
            }
        }
        for socket in sockets {
            let resolved = socket.canonicalize().unwrap_or_else(|_| socket.to_owned());
            if let Some(grant) = caps
                .paths
                .iter()
                .find(|grant| grant.scope == Scope::Subtree && resolved.starts_with(&grant.path))
            {
                return Err(Refusal::new(
                    Code::ContainerDaemonReachable,
                    format!(
                        "{}: the mount of {} holds {}, through which the container could start \
                         another with no boundary at all",
                        grant.from,
                        grant.path.display(),
                        resolved.display()
                    ),
                ));
            }
        }
        Ok(())
    }

    /// The client, pointed at this daemon and given nothing of the caller's environment.
    fn command(&self) -> Command {
        let mut command = Command::new(&self.client);
        command.env_clear().args(self.globals());
        command
    }

    fn globals(&self) -> [&OsStr; 4] {
        [
            OsStr::new("--host"),
            OsStr::new(&self.endpoint),
            OsStr::new("--config"),
            self.config.as_os_str(),
        ]
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        let mut command = self.command();
        command.args(args);
        ask(command, None)
    }

    /// Make `run`'s network: a bridge of its own that Docker forwards nothing off, and with IPv4
    /// alone, which is what the proxy listens on.
    pub fn network(&self, run: &RunId) -> Result<Subnet, Refusal> {
        let failed = |e: String| setup(format!("cannot make the run's network: {e}"));
        let name = named(run);
        self.run(&[
            "network",
            "create",
            "--driver",
            "bridge",
            "--internal",
            "--ipv6=false",
            "--label",
            &format!("{LABEL}={run}"),
            &name,
        ])
        .map_err(failed)?;
        let config = self
            .run(&[
                "network",
                "inspect",
                "--format",
                "{{json .IPAM.Config}}",
                &name,
            ])
            .map_err(failed)?;
        subnet(&config).ok_or_else(|| {
            failed(format!(
                "Docker gave it no IPv4 subnet with a gateway: {}",
                config.trim()
            ))
        })
    }

    /// Create `run`'s container, not yet started, and return its id.
    pub fn create(&self, run: &RunId, inside: &Inside) -> Result<String, Refusal> {
        let Inside {
            container,
            binds,
            cwd,
            env,
            argv,
        } = *inside;
        let (target, args) = argv
            .split_first()
            .ok_or_else(|| Refusal::new(Code::InvocationUsage, "no target after `--`"))?;
        // Docker takes an empty entrypoint to mean the image's own command.
        if target.is_empty() {
            return Err(Refusal::new(
                Code::TargetExec,
                "cannot exec the target: its name is empty",
            ));
        }
        // They travel to the daemon as JSON, which would carry other bytes as different ones.
        if let Some(arg) = argv.iter().find(|arg| arg.to_str().is_none()) {
            return Err(setup(format!(
                "the argument {} is not UTF-8, which cannot be handed to a container",
                arg.display()
            )));
        }
        let name = named(run);
        let (user, denied) = self.identity(container);
        let mut command = self.command();
        command
            .args(["create", "--name", &name])
            .args(["--label", &format!("{LABEL}={run}")])
            .args(["--network", &name])
            // Docker's own resolver answers on every network, and forwards what it does not know to
            // this address, which is the container's own loopback. Nothing answers there, so a name
            // carries nothing out: names are the proxy's to resolve.
            .args(["--dns", NO_RESOLVER])
            // An init, so a signal reaches an agent that installs no handler for it, which the
            // kernel would withhold from a pid 1.
            .args(["--init", "--pull", "never"])
            // Else everything the agent prints is kept in the daemon's own logs.
            .args(["--log-driver", "none"])
            .args(["--security-opt", "no-new-privileges"])
            .args(["--cap-drop", denied])
            .args(["--user", &user])
            .arg("--workdir")
            .arg(cwd)
            .args(["--env-file", "/dev/stdin", "--interactive"]);
        if on_a_terminal() {
            command.arg("--tty");
        }
        for bind in binds {
            command.arg("--mount").arg(mount_flag(bind));
        }
        command
            .arg("--entrypoint")
            .arg(target)
            .arg(&self.image)
            .args(args);
        ask(command, Some(&env_file(env)?))
            .map(|id| id.trim().to_owned())
            .map_err(|e| setup(format!("cannot create the run's container: {e}")))
    }

    /// The command that starts container `id` with the caller's stdio attached, and lasts as long
    /// as it does. Without a terminal it forwards every signal it is sent.
    pub fn attached(&self, id: &str) -> Vec<OsString> {
        std::iter::once(self.client.as_os_str())
            .chain(self.globals())
            .chain(
                [
                    "start",
                    "--attach",
                    "--interactive",
                    "--detach-keys",
                    DETACH_KEYS,
                    id,
                ]
                .map(OsStr::new),
            )
            .map(OsStr::to_owned)
            .collect()
    }

    /// How container `id` ended, once the client attached to it has exited. One still running has
    /// lost the caller's stdio, so it is killed: the run is over.
    pub fn ended(&self, id: &str) -> Result<Ended, String> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct State {
            status: String,
            exit_code: i32,
            #[serde(default)]
            error: String,
        }
        let state = || -> Result<State, String> {
            let state = self.run(&["container", "inspect", "--format", "{{json .State}}", id])?;
            serde_json::from_str(state.trim())
                .map_err(|e| format!("Docker's account of the container does not read: {e}"))
        };
        let mut seen = state()?;
        if !matches!(seen.status.as_str(), "created" | "exited" | "dead") {
            // Asked before it is killed, as the signal that ended the client asked. It may exit on
            // its own first, which is the same outcome.
            let _ = self.run(&["container", "stop", "--time", GRACE, id]);
            self.run(&["container", "wait", id])?;
            seen = state()?;
        }
        Ok(match seen.status.as_str() {
            "created" => Ended::NeverStarted(seen.error),
            _ => Ended::Exited(seen.exit_code),
        })
    }

    /// Remove every container and network labelled with `run`, containers first since a network
    /// in use stays. An error names what is left.
    fn sweep(&self, run: &str) -> Result<(), String> {
        let filter = format!("label={LABEL}={run}");
        let containers = ["ps", "--all", "--quiet", "--filter", &filter];
        let networks = ["network", "ls", "--quiet", "--filter", &filter];
        for id in self.run(&containers)?.split_whitespace() {
            let _ = self.run(&["rm", "--force", "--volumes", id]);
        }
        for id in self.run(&networks)?.split_whitespace() {
            let _ = self.run(&["network", "rm", id]);
        }
        let left = self.run(&containers)? + &self.run(&networks)?;
        let left: Vec<&str> = left.split_whitespace().collect();
        if left.is_empty() {
            return Ok(());
        }
        Err(format!("Docker still holds {}", left.join(", ")))
    }
}

/// What a run's container holds and runs.
#[derive(Clone, Copy)]
pub struct Inside<'a> {
    pub container: &'a Container,
    pub binds: &'a [Bind],
    pub cwd: &'a Path,
    pub env: &'a [Var],
    pub argv: &'a [OsString],
}

/// How a run's container ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    /// The command ran, and this is its status.
    Exited(i32),
    /// It never ran, for the reason Docker gives.
    NeverStarted(String),
}

/// What a run's container and its network are called.
fn named(run: &RunId) -> String {
    format!("playpen-{run}")
}

/// Whether the agent is given a terminal: where the caller's own input and output are one.
fn on_a_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// `docker` as the caller's `PATH` finds it.
fn on_path(env: &[(OsString, OsString)]) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let (_, path) = env.iter().rev().find(|(name, _)| name == "PATH")?;
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("docker"))
        .find(|file| {
            file.metadata()
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}

/// The first IPv4 subnet with a gateway in a network's `IPAM.Config`, as `docker network inspect`
/// prints it.
fn subnet(config: &str) -> Option<Subnet> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Ipam {
        #[serde(default)]
        subnet: String,
        #[serde(default)]
        gateway: String,
    }
    let configs: Vec<Ipam> = serde_json::from_str(config.trim()).ok()?;
    configs.iter().find_map(|ipam| {
        let (base, prefix) = ipam.subnet.split_once('/')?;
        // Some versions write the gateway with the subnet's own prefix length.
        let gateway = ipam.gateway.split('/').next()?;
        Some(Subnet {
            base: base.parse::<Ipv4Addr>().ok()?,
            prefix: prefix.parse().ok().filter(|&prefix| prefix <= 32)?,
            gateway: gateway.parse().ok()?,
        })
    })
}

/// Run `command` with `input` on its stdin and return its stdout, or why it failed: its own stderr
/// where it wrote any.
fn ask(mut command: Command, input: Option<&[u8]>) -> Result<String, String> {
    let mut child = command
        .stdin(match input {
            Some(_) => Stdio::piped(),
            None => Stdio::null(),
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Its own group, so ending it ends whatever it started.
        .process_group(0)
        .spawn()
        .map_err(|e| format!("cannot run {}: {e}", command.get_program().display()))?;
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        // A client that exits without reading says why on its stderr.
        let _ = stdin.write_all(input);
    }
    let Some(status) = crate::minter::wait_bounded(&mut child, DEADLINE) else {
        crate::minter::kill(&mut child);
        return Err(format!("no answer within {}s", DEADLINE.as_secs()));
    };
    let read = |pipe: Option<&mut dyn Read>| {
        let mut bytes = Vec::new();
        if let Some(pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let stdout = read(child.stdout.as_mut().map(|pipe| pipe as &mut dyn Read));
    if status.success() {
        return Ok(stdout);
    }
    let stderr = read(child.stderr.as_mut().map(|pipe| pipe as &mut dyn Read));
    Err(match stderr.trim() {
        "" => status.to_string(),
        why => why.to_owned(),
    })
}

/// The process that removes a run's container and network: a child of the supervisor's in a
/// session of its own, forked before either exists. It waits on a pipe whose other end the
/// supervisor alone holds, so it wakes when the supervisor says the run is over or dies by any
/// route, `SIGKILL` included. A container is the daemon's child, so no parent-death signal of the
/// supervisor's reaches it.
///
/// Forked before anything is minted, so it holds no secret.
pub struct Reaper {
    daemon: Daemon,
    run: String,
    pid: libc::pid_t,
    /// `None` once the run is over and the reaper has been waited for.
    alive: Option<PipeWriter>,
}

/// What the supervisor writes when it ends the run itself.
const OVER: u8 = 1;

/// How long the reaper waits before each sweep after a supervisor that died. A command of the
/// supervisor's own can still be with the daemon then, so what it makes can appear after a sweep:
/// they span the time such a command is given ([`DEADLINE`]).
const AFTER_A_DEATH: [Duration; 5] = [
    Duration::ZERO,
    Duration::from_secs(1),
    Duration::from_secs(3),
    Duration::from_secs(10),
    Duration::from_secs(46),
];

/// How often, and how many times, a reaper the daemon refused goes on trying: an hour, which is
/// long enough for a daemon that is being restarted or upgraded.
const PERSISTING: (Duration, usize) = (Duration::from_secs(30), 120);

impl Reaper {
    /// Fork the reaper of `run`. The supervisor must still be single-threaded, as for
    /// [`crate::child::run_confined`].
    pub fn start(daemon: &Daemon, run: &RunId) -> Result<Self, Refusal> {
        let failed = |e: std::io::Error| {
            Refusal::new(
                Code::ProcessFork,
                format!("cannot start the process that removes the container: {e}"),
            )
        };
        // Close-on-exec at both ends, so no command of the supervisor's holds it open.
        let (over, alive) = std::io::pipe().map_err(failed)?;
        let run = run.to_string();
        // SAFETY: plain fork; the child only runs `reap`, which never returns.
        match unsafe { libc::fork() } {
            -1 => Err(failed(std::io::Error::last_os_error())),
            0 => reap(daemon, &run, over),
            pid => Ok(Self {
                daemon: daemon.clone(),
                run,
                pid,
                alive: Some(alive),
            }),
        }
    }

    /// End the run: have the reaper remove what it made, and wait until it has. Returns what
    /// could not be removed.
    pub fn finish(&mut self) -> Option<String> {
        let mut alive = self.alive.take()?;
        let _ = alive.write_all(&[OVER]);
        drop(alive);
        let mut status = 0;
        // SAFETY: `status` is a valid out-pointer for the duration of each call.
        while unsafe { libc::waitpid(self.pid, &mut status, 0) } == -1
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
        {}
        if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
            return None;
        }
        // It was killed, or the daemon refused it. The supervisor tries once itself, and has the
        // reason to report.
        self.daemon
            .sweep(&self.run)
            .err()
            .map(|e| format!("the run's container or network was not removed: {e}"))
    }
}

impl Drop for Reaper {
    fn drop(&mut self) {
        self.finish();
    }
}

/// The reaper's whole life.
fn reap(daemon: &Daemon, run: &str, mut over: PipeReader) -> ! {
    // SAFETY: each call is made with valid arguments, in a process with one thread. A failure
    // leaves the reaper as it was, which it can still do its work from.
    unsafe {
        // Out of the caller's job, so neither its terminal nor a kill of its group ends this.
        libc::setsid();
        for sig in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
            libc::signal(sig, libc::SIG_IGN);
        }
        libc::chdir(c"/".as_ptr());
        // The caller's stdio let go, or a pipeline around playpen would wait on this.
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        for fd in 0..3 {
            libc::dup2(null, fd);
        }
        // A name of its own, so a `pkill playpen` leaves this to clean up after it.
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_NAME, c"pp-reaper".as_ptr());
    }
    let _ = crate::child::close_inherited_fds(over.as_raw_fd());
    let mut said = [0];
    let died = !matches!(over.read(&mut said), Ok(1));
    let mut swept = daemon.sweep(run);
    if died {
        for wait in &AFTER_A_DEATH[1..] {
            std::thread::sleep(*wait);
            swept = daemon.sweep(run);
        }
    }
    // The supervisor waits for this process, and is told now. What is left is a child's to keep
    // trying for, since the daemon may only be away.
    // SAFETY: plain fork, in a process with one thread; both sides end in `_exit` below.
    if swept.is_err() && (died || unsafe { libc::fork() } == 0) {
        let (pause, times) = PERSISTING;
        for _ in 0..times {
            std::thread::sleep(pause);
            swept = daemon.sweep(run);
            if swept.is_ok() {
                break;
            }
        }
    }
    // SAFETY: `_exit` skips the parent's atexit handlers, which must not run twice.
    unsafe { libc::_exit(i32::from(swept.is_err())) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::environment::Value;

    fn bind(source: &str, target: &str, access: Access) -> Bind {
        Bind {
            source: source.into(),
            volume: false,
            target: target.into(),
            access,
            from: String::new(),
        }
    }

    #[test]
    fn a_mount_is_one_line_of_csv_whatever_its_path_holds() {
        assert_eq!(
            mount_flag(&bind("/a", "/b", Access::ReadWrite)),
            r#"type=bind,"source=/a","target=/b""#
        );
        assert_eq!(
            mount_flag(&bind("/a,readonly=false", "/b\"c", Access::Read)),
            r#"type=bind,"source=/a,readonly=false","target=/b""c",readonly"#
        );
    }

    #[test]
    fn a_value_with_a_line_break_is_refused_and_never_stated() {
        let var = |value: &str| Var {
            name: "A".into(),
            value: Value::Written(value.into()),
            from: "profile:p.env.set.A".into(),
        };
        assert_eq!(env_file(&[var("x=y z")]).expect("a file"), b"A=x=y z\n");
        let refusal = env_file(&[var("one\nB=two")]).expect_err("a line break");
        assert_eq!(refusal.code, Code::ContainerSetup);
        assert!(!refusal.message().contains("two"), "{refusal}");
    }

    #[test]
    fn the_subnet_is_the_first_with_an_ipv4_gateway() {
        let read = subnet(
            r#"[{"Subnet":"fd00::/64","Gateway":"fd00::1"},{"Subnet":"172.20.0.0/16","Gateway":"172.20.0.1"}]"#,
        )
        .expect("a subnet");
        assert_eq!(read.gateway, Ipv4Addr::new(172, 20, 0, 1));
        assert_eq!(read.prefix, 16);
        for none in ["null", "[]", r#"[{"Subnet":"172.20.0.0/16"}]"#, "no"] {
            assert_eq!(subnet(none), None, "{none}");
        }
    }

    fn container(document: serde_json::Value) -> Result<Policy, Refusal> {
        let text = serde_json::json!({
            "version": 1,
            "profiles": {"p": {"workspaces": [], "toolchain": [], "container": document}},
        });
        Policy::parse(&text.to_string(), Path::new("/p.json"))
    }

    #[test]
    fn a_container_table_is_read_strictly() {
        let good = container(serde_json::json!({
            "image": "agent:1",
            "egress": {"allowlist": ["API.example", "mirror.example:8443"]},
            "mounts": [{"source": "nix", "target": "/nix", "mode": "readwrite"}],
        }))
        .expect("parses");
        let read = good.profiles["p"].container.as_ref().expect("a container");
        let Egress::Allowlist(hosts) = &read.egress else {
            panic!("{read:?}");
        };
        let hosts: Vec<String> = hosts.iter().map(ToString::to_string).collect();
        assert_eq!(hosts, ["api.example:443", "mirror.example:8443"]);
        assert_eq!(read.mounts[0].source, MountSource::Volume("nix".into()));
        assert!(container(serde_json::json!({"image": "a", "egress": "open"})).is_ok());
        for bad in [
            // What the proxy lets through is stated, never assumed.
            serde_json::json!({"image": "a"}),
            // The client would read it as a flag.
            serde_json::json!({"image": "--privileged", "egress": "open"}),
            serde_json::json!({"image": "a", "egress": {"allowlist": ["*.example"]}}),
            serde_json::json!({"image": "a", "egress": {"allowlist": ["a.example:0"]}}),
            serde_json::json!({"image": "a", "egress": {"allowlist": ["https://a.example"]}}),
            serde_json::json!({"image": "a", "egress": "open",
                "mounts": [{"source": "./here", "target": "/x", "mode": "read"}]}),
            serde_json::json!({"image": "a", "egress": "open",
                "mounts": [{"source": "/here", "target": "x", "mode": "read"}]}),
        ] {
            assert!(container(bad.clone()).is_err(), "{bad} was accepted");
        }
    }

    fn daemon(rootless: Option<PathBuf>) -> Daemon {
        Daemon {
            client: "/usr/bin/docker".into(),
            endpoint: "unix:///run/user/1000/docker.sock".into(),
            config: "/none".into(),
            image: "sha256:0".into(),
            rootless_data: rootless,
        }
    }

    /// The invoking user is a rootless daemon's root, and the profile's own word is kept.
    #[test]
    fn the_invoking_user_is_root_to_a_rootless_daemon_alone() {
        let mut policy = container(serde_json::json!({"image": "a", "egress": "open"}))
            .expect("parses")
            .profiles["p"]
            .container
            .clone()
            .expect("a container");
        assert_eq!(daemon(None).identity(&policy), (invoking_user(), "NET_RAW"));
        let rootless = daemon(Some("/data".into()));
        assert_eq!(rootless.identity(&policy), ("0:0".into(), "ALL"));
        policy.user = Some("7:8".into());
        assert_eq!(rootless.identity(&policy), ("7:8".into(), "NET_RAW"));
    }

    /// What a rootless daemon keeps is the invoking user's, so a mount can hold it, and one that
    /// can write it, or part of it, refuses. Its runtime's socket refuses at any mode.
    #[test]
    fn a_mount_that_reaches_a_rootless_daemon_refuses() {
        let rootless = daemon(Some("/home/op/.local/share/docker".into()));
        let code = |daemon: &Daemon, path: &str, access| {
            let caps = CapabilitySet {
                paths: vec![PathGrant {
                    path: path.into(),
                    access,
                    scope: Scope::Subtree,
                    from: "profile:p.container.mounts[0]".into(),
                    state_derived: false,
                }],
                ..CapabilitySet::default()
            };
            daemon.refuse_if_reachable(&caps).map_err(|e| e.code)
        };
        let refused = Err(Code::ContainerDaemonReachable);
        for held in ["/home/op", "/home/op/.local/share/docker/containers"] {
            assert_eq!(code(&rootless, held, Access::ReadWrite), refused, "{held}");
            assert_eq!(code(&rootless, held, Access::Read), Ok(()), "{held}");
        }
        assert_eq!(code(&rootless, "/home/op/src", Access::ReadWrite), Ok(()));
        let runtime = "/run/user/1000/docker";
        assert_eq!(code(&rootless, runtime, Access::Read), refused);
        assert_eq!(code(&daemon(None), "/home/op", Access::ReadWrite), Ok(()));
    }

    /// A root named through a link above it is mounted at both its names, and the link itself
    /// never is: that mount would show everything beside the root too.
    #[test]
    fn a_root_behind_a_link_is_mounted_without_what_is_beside_it() {
        let dir = tempfile::TempDir::new().expect("dir");
        let real = dir.path().canonicalize().expect("real");
        std::fs::create_dir_all(real.join("store/root")).expect("root");
        std::os::unix::fs::symlink(real.join("store"), real.join("link")).expect("link");
        let text = serde_json::json!({
            "version": 1,
            "workspaces": {"w": {"roots": [{"path": real.join("link/root"), "mode": "readwrite"}]}},
            "profiles": {"p": {"workspaces": ["w"], "toolchain": [],
                "container": {"image": "a", "egress": "open"}}},
        });
        let policy = Policy::parse(&text.to_string(), Path::new("/p.json")).expect("parses");
        let selected = &policy.profiles["p"];
        let layout = Layout::unlaunched(Path::new("/state"), &policy, "p", selected, None);
        let caps = crate::resolve::capabilities(&policy, "p", &layout, None).expect("resolves");
        assert!(
            caps.paths.iter().all(|grant| grant.from != "floor"),
            "the image is the floor: {caps:?}"
        );
        let binds = binds(
            &policy,
            "p",
            selected,
            selected.container.as_ref().expect("a container"),
            &caps,
            &layout,
        );
        let of_root: Vec<_> = binds
            .iter()
            .filter(|bind| bind.from == "workspace:w.roots[0]")
            .map(|bind| (bind.source.clone(), bind.target.clone()))
            .collect();
        assert_eq!(
            of_root,
            [
                (real.join("store/root"), real.join("store/root")),
                (real.join("store/root"), real.join("link/root")),
            ]
        );
    }
}
