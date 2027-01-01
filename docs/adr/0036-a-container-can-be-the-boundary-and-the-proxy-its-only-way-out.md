# A container can be the boundary, and the proxy its only way out

*Amends [ADR 0010](0010-concurrency-is-a-property-of-a-provisioned-area.md),
[ADR 0013](0013-the-proxy-is-the-supervisors-and-the-two-confinements-are-independent.md) and
[ADR 0020](0020-playpen-claims-credential-confinement-only.md).*

A profile may declare a `container`. A run of it starts a Docker container that the **supervisor**
owns, in place of confining a forked child with the kernel mechanism. The supervisor keeps what
[ADR 0013](0013-the-proxy-is-the-supervisors-and-the-two-confinements-are-independent.md) gave it:
the minted secrets and the **proxy**. The container gets the **phantom**, `HTTPS_PROXY`, and a
network with no other way out. Linux only, with a Docker daemon on the same host
([#224](https://github.com/firefly-engineering/playpen/issues/224)): a rootful one, or a rootless
one the invoking user started
([#228](https://github.com/firefly-engineering/playpen/issues/228)).

## Why

**The two halves were never one thing.** An agent that must run in a container still needs its
credentials kept out of it, and what does that is the broker, not Landlock. Without this mode the
caller of such an agent puts real tokens in the container, or rebuilds the broker beside it.

**Traffic confinement returns, for this mode alone.**
[ADR 0020](0020-playpen-claims-credential-confinement-only.md) retired it because no mechanism
could pin per-host egress and the operator had not asked for it. Both have changed here: a
container network with no route off the host is a pin, it costs one flag, and
[#224](https://github.com/firefly-engineering/playpen/issues/224) asks for it.
Under the kernel mechanism nothing changes, and the retirement stands.

## The rule

- **The policy chooses, by a table in the profile.** `container: {image, egress, mounts?, user?}`.
  `egress` is required, because what the one way out lets through is not a thing to assume.
- **The only route out is the proxy, under either `egress`.** The run's network is a bridge of its
  own made with `--internal`, IPv4 alone. `allowlist` opens the listed destinations and the hosts
  of the credential routes on 443, and **claims** traffic confinement. `open` opens any destination
  and claims nothing about traffic. It does not open the host's own addresses, or those where a cloud's metadata endpoint answers:
  the proxy dials from the host, and would otherwise lend the container a position it does not have.
- **The proxy listens on that network's gateway**, at a port the kernel picks, and answers only
  addresses of that network other than the gateway. A connection from
  the host, from a container on another network or from another machine is closed unanswered.
- **Under a rootless daemon it listens in the daemon's namespace, and dials from the host's.** That
  daemon's networks, gateways included, are in a network namespace of its own. A socket belongs for
  good to the namespace it was made in, so a helper process enters that one, makes a socket and
  passes it back, and the supervisor binds it to the gateway. The namespace belongs to the user that
  started the daemon, and that is all the right it takes to enter. It is entered when Docker is
  checked, so where it cannot be, the run refuses before anything is made.
- **Unless the profile says otherwise, the agent runs as the invoking user.** A rootless daemon maps
  that user to its containers' root, and every other id to one that owns nothing of theirs. So there
  the agent is `0:0`, with every capability dropped: it may do what the invoking user may.
- **A name is looked up by the proxy, never in the container.** Docker's resolver
  forwards what it cannot answer, which is a way out for whatever a name can spell, so it is
  pointed at the container's own loopback, where nothing answers.
- **playpen says whose word each surface rests on.** `explain` and the run record list credentials
  as claimed, traffic as claimed under `allowlist` alone, and the filesystem and processes as **not
  claimed**: those are Docker's. The manifest and the instruction file tell the agent the same.
- **The caller chooses the image, the mounts and the command.** playpen neither builds nor pulls.
  The profile's roots, areas and toolchain are mounted at their own paths, so a path means inside
  what it means outside. The floor is not: the image is the floor.
- **One process removes what the run made.** The **reaper** is forked before the network exists and
  before anything is minted, in a session of its own, waiting on a pipe only the supervisor holds.
  It finds everything by the label `playpen.run=<run id>`. Both ends of a run go through it: the
  supervisor's word that the run is over, and its death by any route. A supervisor that finds the
  reaper gone or unable sweeps once itself, and records what is left. A daemon that is away
  when the run ends is asked again for an hour.
- **Docker is checked before anything is made**: the client on `PATH`, a daemon that answers on a
  local unix socket, the namespace of a rootless one, and the image. What is missing is
  `refusal.container.unavailable`.
- **A mount that holds the daemon's socket refuses.** Whoever reaches it starts a container with no
  boundary. So does a mount through which the Docker client itself could be rewritten, or what a
  rootless daemon keeps: the invoking user owns that, and the daemon starts containers from it.

## Considered Options

- **The listener's address.** *Loopback* is unreachable from a container that has its own network
  namespace, and sharing the host's gives up the pin. *All interfaces* serves the LAN. *A unix
  socket mounted in*, with `--network none`, is the tightest: no address at all. But no agent
  speaks HTTPS through a proxy on a unix socket, so it needs a relay running inside, which playpen
  would have to put in an image it does not choose. *A socket opened inside the container's
  namespace* needs privilege on the host. The gateway of a network made for the run is reachable
  by exactly the container, unprivileged, and dies with the run.
- **How to listen for a rootless daemon.** It is the better daemon to stand behind: whoever may use a
  rootful one is root on the host. *A published port, or a listener on the host the namespace can
  reach*, serves more than the run's network, and `--internal` stops the container reaching it.
  *A supervisor that enters the namespace itself* could not dial from the host, nor leave again.
  *A relay running there* would be one more process to end with the run, and would hide which
  container a connection is from. A socket passed back is none of these: no process stays, and the
  peer's address is the container's own.
- **Flags on `playpen run`.** The policy is the one place a boundary is declared, and `explain` and
  `check` could not see a flag.
- **`docker run --rm`.** The daemon removes a container that exits. It does nothing for one whose
  supervisor died while the agent was still running, nor for the network.
- **The parent-death signal** of
  [ADR 0025](0025-the-agent-does-not-outlive-its-supervisor-where-the-kernel-can-say-so.md).
  The agent is the daemon's child, so the signal reaches only the attached client.
- **The Docker API over its socket.** An HTTP client for a versioned API, against a CLI whose flags
  are stable and which is on `PATH` wherever the daemon is.
- **The kernel mechanism inside the container as well.** It needs playpen in the image. An operator
  who wants both can put it there.

## Consequences

- **The namespace is found through the process that serves the daemon's socket**, as the kernel names
  it. Docker by default leaves a rootless daemon itself in the host's network namespace
  (RootlessKit's `--detach-netns`) and keeps the other in a file under RootlessKit's state directory,
  which the daemon's environment names. Without that option it is the daemon's own. Where neither
  is a namespace but the host's, as when the socket is served through a relay, the run refuses.
- **An agent that refuses to run as root refuses under a rootless daemon**, though its root is only
  the invoking user. A profile that names another `user` gives that up for an agent that cannot
  write the roots.
- **What is run as the client is the caller's; what it is told is not.** Only the question "which
  daemon" uses the caller's Docker configuration. Every other command names that daemon and an
  empty configuration, because the operator's own can hold proxy settings, credentials and all,
  that the client writes into each container it creates. The environment goes in on stdin, so no
  phantom is on a command line, and a value holding a line break refuses.
- **The host's `PATH`, `HOME`, `USER`, `LOGNAME` and `SHELL` do not cross.** They are facts about the
  image. A kind that finds its configuration through `HOME` (`omp`) needs the profile to set one.
- **An init runs in the container**, so a signal reaches an agent that handles none. It also `exec`s
  the target, so a target the image lacks is the init's message and status `127`, as under
  `docker run --init`, and not `refusal.target.exec`. That refusal is for a container that Docker
  could not start.
- **The agent's terminal is one Docker allocates**, where the caller's stdin and stdout are both a
  terminal, because a container cannot be handed the caller's. It is the one place playpen looks at
  what its stdio is.
- **A path that is not mounted reads `ENOENT`**, where the kernel mechanism would deny it. The
  manifest tells the agent that absence there says nothing about the host.
- **`refusal.target.exec` is preceded by the Docker client's own line**, because that client is
  already attached to the caller's stderr.
- **Exclusions and `--trace-denials` refuse.** A mount has nothing to subtract with, and Docker logs
  no denial.
- **Residuals** ([spec §18](../spec.md#18-named-residuals)): a service on the host that listens on
  every interface is reachable at the gateway, round the proxy (under a rootless daemon, only one
  in its namespace, such as another container's published port), and a unix socket under a mount is
  reachable whatever the mount's mode. Either can act for the container: a host resolver looks names
  up for it, and a nix daemon fetches. A kill that takes the supervisor
  and the reaper together leaves a container, which has no egress and no credential, since both
  were the supervisor's. A host firewall that drops traffic from bridges to the host leaves the
  container with no way out at all.
