# playpen — specification

> **Status: final.** Assembled from the resolved tickets of the
> [playpen wayfinding map](https://github.com/firefly-engineering/playpen/issues/1) by
> [Assemble the playpen spec](https://github.com/firefly-engineering/playpen/issues/9). No section
> is blocked, and the reconciliations in [Appendix B](#appendix-b--reconciliations-made-in-assembly)
> and the assembly choices in [Appendix C](#appendix-c--assembly-choices) have been reviewed and
> accepted. Questions that no current workload forces are handed off in
> [§20](#20-handed-off-questions).

This document is the **what**. The **why** lives in the ADRs under [`adr/`](adr/) and in the
resolution comments of the tickets this spec cites. The vocabulary is
[`CONTEXT.md`](../CONTEXT.md)'s. A term in **bold** on first use is defined there, and this
spec never redefines one.

Where the decided record disagreed with itself, this spec states the reconciled form and lists
every such reconciliation in [Appendix B](#appendix-b--reconciliations-made-in-assembly). Where
the spec had to choose something no ticket decided, the choice is listed in
[Appendix C](#appendix-c--assembly-choices). Nothing in either appendix is meant to pass
unreviewed.

---

## Contents

1. [What playpen is](#1-what-playpen-is)
2. [Threat model](#2-threat-model)
3. [Standing laws](#3-standing-laws)
4. [Architecture](#4-architecture)
5. [Workspace and profile model](#5-workspace-and-profile-model)
6. [The network](#6-the-network)
7. [Enforcement surface: credentials](#7-enforcement-surface-credentials)
8. [Enforcement surface: filesystem](#8-enforcement-surface-filesystem)
9. [The environment](#9-the-environment)
10. [The policy document](#10-the-policy-document)
11. [Invocation contract](#11-invocation-contract)
12. [The kind table](#12-the-kind-table)
13. [The manifest](#13-the-manifest)
14. [Diagnostics](#14-diagnostics)
15. [Host mechanism backends](#15-host-mechanism-backends)
16. [Distribution](#16-distribution)
17. [The enforcement suite](#17-the-enforcement-suite)
18. [Named residuals](#18-named-residuals)
19. [Out of scope](#19-out-of-scope)
20. [Handed-off questions](#20-handed-off-questions)
21. [The container boundary](#21-the-container-boundary)
- [Appendix A — code registry](#appendix-a--code-registry)
- [Appendix B — reconciliations made in assembly](#appendix-b--reconciliations-made-in-assembly)
- [Appendix C — assembly choices](#appendix-c--assembly-choices)

---

## 1. What playpen is

playpen is a micro-container around **one coding-agent process tree**: `claude`, `omp`, or any
binary run under a **profile**. It enforces two things on that tree:

- **filesystem confinement**: an allow-list of named workspace roots, a built-in **floor**, and
  a declared toolchain;
- **credential confinement**: real secrets are minted outside the boundary and held by a
  **proxy** that injects them, only a **session phantom** crosses the boundary, and
  **credential oracles** such as `ssh-agent` are unreachable. One exception is per kind: a kind
  the broker has no phantom path for keeps its own login inside the boundary. No kind is one
  today ([§12](#12-the-kind-table)).

The network itself is **not** confined, except in a container ([§21](#21-the-container-boundary)).
The agent may reach any host; it simply cannot
authenticate anywhere except through the proxy ([ADR 0020](adr/0020-playpen-claims-credential-confinement-only.md)).

Which confinement applies is chosen by **policy**, a single system-wide document, selected from
invocation context. The two downstream consumers, herdr and buzz, invoke agent binaries directly
and get correct sandboxing with no integration work: a **shim** on `PATH` makes `claude` launch
confined.

The point of the outer boundary is to let agents run **with all their own permissions enabled**.
Per-tool permissioning stays the agent's job. playpen confines the whole process tree.

---

## 2. Threat model

**One invariant: the worst case is complete destruction *inside* the sandbox, and no means of
using a credentialed resource escapes the broker.** Workspace contents leaving the machine is
accepted: playpen protects the *means* to act on the operator's behalf, not the data the agent
was given to work on ([ADR 0020](adr/0020-playpen-claims-credential-confinement-only.md)).

Two tiers, both held by that invariant:

1. **Blast-radius containment.** Prompt injection, or a bad tool call by an agent that is
   otherwise well-behaved.
2. **An actively hostile driver.** A buzz agent takes freeform messages from third parties,
   forwarded to a runtime on the owner's machine.

What is trusted:

- **Selection inputs are owner-controlled.** buzz environment variables are part of the agent
  definition, and herdr's `herdr agent run` is a local process. Either way the sandbox exists
  before any adversary can speak to the agent.
- **The policy and the minters it declares are trusted host code.** A hostile minter is a
  hostile policy ([ADR 0008](adr/0008-credentials-are-minted-outside-and-only-phantoms-cross-the-boundary.md)).
- **The consumers (herdr, buzz) and any ACP client** are trusted to invoke, never to decide
  policy.
- **A process running on the host as the same uid** is outside the threat model. It already
  holds the real credentials and `~/.ssh`
  ([ADR 0013](adr/0013-the-proxy-is-the-supervisors-and-the-two-confinements-are-independent.md)).

---

## 3. Standing laws

These hold across every section. Any design change that contradicts one must amend the law
explicitly.

1. **playpen is one layer.** It never gives credit to devbox, a VM, or any layer beneath it.
   Outer layers are the operator's business and invisible to policy.
2. **Refusal, never silent downgrade.** If a required capability is unavailable, playpen
   refuses to launch. A capability that can be enforced only *cooperatively* counts as
   unavailable. The test for whether cooperation is acceptable: the law bites when cooperation
   is the *sole basis of a confinement playpen claims*, and not when honouring it decides only
   whether something works
   ([ADR 0013](adr/0013-the-proxy-is-the-supervisors-and-the-two-confinements-are-independent.md)).
3. **Default-deny.** Filesystem access is an allow-list of named workspaces. The environment is
   constructed, never filtered.
4. **The unit of policy is the process tree, never the tool call.**
5. **The policy is one strict document whose data model is JSON**, with YAML 1.2 as the surface
   syntax. It is never merged and never a directory. Nix is a good way to generate it, and never
   a runtime dependency
   ([ADR 0009](adr/0009-the-policy-is-one-strict-document-and-its-schema-is-generated.md)).
6. **No homegrown regex parsers.** Pattern languages are refused wherever a literal will do:
   environment names, `set:` values, injected flags, the query string. Where a
   small grammar is unavoidable (the endpoint path glob), playpen parses it itself as a total
   matcher.
7. **playpen does not interpret. It confines, then gets out of the way**
   ([ADR 0002](adr/0002-playpen-does-not-interpret.md)). It does not parse argv, interpose on
   stdio, remap paths, or interpret the child's exit status. A container is allowed two exceptions
   ([ADR 0036](adr/0036-a-container-can-be-the-boundary-and-the-proxy-its-only-way-out.md)): a mount the policy itself places elsewhere, and
   the terminal Docker allocates where the caller has one ([§21.3](#213-lifetime)).
8. **No runtime capability expansion.** Every capability is fixed at launch, and a missing one
   is a refusal, never a prompt
   ([ADR 0003](adr/0003-nono-is-the-mechanism-backend.md)). Re-minting a credential for a
   route already declared is renewal, not expansion
   ([ADR 0018](adr/0018-playpen-authenticates-outside-the-boundary.md)).
9. **All per-agent knowledge is confined to the kind table** ([§12](#12-the-kind-table)).
10. **One policy author.** playpen ships fragments and merges none by default. The floor is the
    one built-in default, and it earns that exception by deciding whether `exec` returns, never
    what is reachable.
11. **A denial is never `ENOENT`.** A denial is always distinguishable in-band from absence and
    from success, on the filesystem and at the broker alike
    ([ADR 0007](adr/0007-playpen-owns-the-half-the-kernel-cannot-know.md)). In a container it holds
    at the broker alone: there an unmounted path is absent, which is Docker's boundary and not a
    denial of playpen's, and the manifest says so
    ([ADR 0036](adr/0036-a-container-can-be-the-boundary-and-the-proxy-its-only-way-out.md)).

---

## 4. Architecture

### 4.1 Processes

```
 caller (terminal / herdr / buzz / ACP client)
   │  stdio inherited untouched
   ▼
 playpen supervisor ── unconfined ──────────────────────────────┐
   │  holds: flocks, minted secrets (Zeroizing), proxy listener  │
   │  hosts: proxy + credential broker (in-process)              │ 127.0.0.1:<port>
   │  fork                                                       │
   ▼                                                             │
 confined child ── applies capability set to itself, then exec ──┘
   └── agent process tree (MCP servers, shells, tools, …)
```

- The **supervisor** is the playpen process. It stays unconfined and remains the agent's direct
  parent for the whole run. It is *transparent* ([§11.6](#116-process-transparency)).
- The **proxy** runs **in the supervisor**, not as a detached process. It binds `127.0.0.1:0`
  *before* the fork, because the OS-assigned port is part of the **capability set**
  ([ADR 0013](adr/0013-the-proxy-is-the-supervisors-and-the-two-confinements-are-independent.md)).
  An orphaned proxy is structurally impossible: killing the supervisor removes the credentials
  from the host and leaves any surviving agent with no credentials.
- The **confined child** closes every file descriptor except 0, 1 and 2, applies the capability
  set to itself through the backend, and `exec`s the target. The backend is linked in-process;
  there is no helper binary ([ADR 0003](adr/0003-nono-is-the-mechanism-backend.md)).

**Minters** are executables the policy names. They run unconfined on the host before launch, and
again during the run when a credential nears expiry.

A profile with a `container` puts a Docker container where the confined child is
([§21](#21-the-container-boundary)).

### 4.2 Launch sequence

Each step either succeeds or refuses with exit `125` and one refusal line
([§14.3](#143-the-refusal-line)). The **run record** is opened first, so every refusal,
including a failure to find a policy or select a profile, leaves a record.

`playpen explain` launches nothing ([§14.2](#142-playpen-explain)), so it runs none of these
steps and opens no record: a command line that parses as `explain` is answered before step 1, and
takes no place in the ring of recent runs. Nor does a request for help. A command line that does
not parse is refused as a launch, with a record ([#52](https://github.com/firefly-engineering/playpen/issues/52)).

1. **Allocate a run id and open the run record** ([§14.1](#141-the-run-record)).
2. **Identify the invocation.** If `argv[0]` is not `playpen`, look it up as `shims.<argv[0]>`
   ([§11.3](#113-shims)). Otherwise parse the `playpen` subcommand.
3. **Locate and parse the policy** ([§10.1](#101-location), [§10.2](#102-syntax-and-strictness)).
4. **Select the profile** ([§11.4](#114-profile-selection)), recording the selection trace.
5. **Coherence checks**: everything decidable from the policy alone
   ([§10.5](#105-validation-tiers)).
6. **Existence and integrity checks**: roots and exclusions exist, symlinks resolve, the shim
   target exists, nothing that runs outside the boundary on the next launch is writable by the
   profile ([§11.7](#117-self-integrity)), and the CWD lies inside a granted root.
7. **Probe the mechanism** for every capability the resolved profile requires, and run the
   **floor self-test** ([§8.6](#86-the-floor-self-test)). If `--trace-denials` was given, run
   the trace self-test ([§14.5](#145---trace-denials)). On macOS, start the run's **recording** in
   every case ([§14.1](#141-the-run-record)).
8. **Claim `exclusive` areas** with `flock` ([§5.4](#54-provisioned-areas)). A held lock is
   `refusal.area.busy`.
9. **Provision** the run scratch and every area.
10. **Mint** every resolved credential route ([§7.2](#72-minters)).
11. **Start the proxy** iff a credential route resolves ([§6.2](#62-the-broker)): bind, generate
    the ephemeral CA, and write its certificate into the run scratch.
12. **Compile the capability set**, including the proxy port. Check it against the backend's
    budget ([§15.3](#153-the-compiled-profile-ceiling)).
13. **Write the manifest** and render the kind's presentation
    ([§13](#13-the-manifest)).
14. **Construct the environment** ([§9](#9-the-environment)).
15. **Complete the run record** with the capability set and the timestamps.
16. **Fork.** The child closes fds above 2, applies the capability set, and `exec`s. A child that
    refuses before `exec` reports the refusal to the supervisor, which records it and writes the
    line. Once the target is `exec`ed, its pid goes to the run record.
17. **Supervise**: forward signals, serve the proxy, re-mint near expiry, and `wait`.
18. **Tear down**, in order:
    1. run revokers, while the proxy is still up;
    2. stop the proxy;
    3. remove ephemeral areas and the run scratch;
    4. re-run the trace self-test if tracing ([§14.5](#145---trace-denials)), and on macOS drain
       the recording;
    5. exit with the child's status.

    No teardown failure changes the exit status. Teardown failures go to the run record. Locks
    release when the process exits. A run that never reaches teardown leaves its ephemeral areas
    and run scratch for run record eviction to remove ([§14.1](#141-the-run-record)).

A proxy that stops serving mid-run **tears the run down**, so the agent never runs on with no
exit. A panic in the proxy is caught at the runtime boundary and routed into teardown.

### 4.3 The one network claim

This is the claim under the kernel mechanism. A container run with an allow-list makes a second,
**traffic confinement** ([§21.2](#212-the-network)).

playpen claims **credential confinement** and nothing else about the network
([ADR 0020](adr/0020-playpen-claims-credential-confinement-only.md), which retired the
*traffic confinement* of ADR 0004 and ADR 0013). It is enforced by construction (the environment
is built from nothing, so no real secret is ever written into it) and by the mechanism (credentials
at rest and unix-socket **credential oracles** are unreachable). An agent that bypasses the proxy
reaches the network and merely fails to authenticate. The claim does not cover the login of a
kind the broker has no phantom path for, which sits inside the boundary
([§7.3](#73-session-phantom), [ADR 0033](adr/0033-a-kind-with-no-phantom-path-keeps-a-real-credential-inside-the-boundary.md)).

---

## 5. Workspace and profile model

### 5.1 Workspace

A **workspace** is one named object describing everything a run may reach for one body of work.
It has two halves that are kept apart in its structure, plus playpen-owned areas:

- **brought roots**: filesystem trees that already exist ([§5.2](#52-brought-roots));
- **forge scope**: which remote repositories the work may reach, in forge vocabulary
  ([§5.3](#53-forge-scope));
- **provisioned areas**: writable directories playpen creates ([§5.4](#54-provisioned-areas)).

The workspace's **name** is what keeps the halves in sync. Nothing derives one half from the
other: `~/src/<host>/<org>/<repo>` is the operator's convention, not playpen's, so playpen
never infers an org from a path. A workspace also carries **workspace-attached credential
routes** ([§7.4](#74-attachment)).

### 5.2 Brought roots

- A literal absolute path. No globs.
- A mode of `read` or `readwrite`. `read` grants execute as well, because a writable area could
  host a copied binary anyway
  ([ADR 0014](adr/0014-the-toolchain-is-a-declared-closure.md)).
- Optional **exclusions** ([§8.4](#84-exclusions)).
- The path must exist at launch, or playpen refuses (`refusal.root.missing`).
- **A git worktree or jj workspace over a `read` source root does not work.** Both write to the
  source's metadata directory on every ref update and index lock, so the shape is broken, not
  hardened, and it fails closed inside the tool. Any workspace whose agent uses worktrees must
  grant its source roots `readwrite`, and the blast radius then includes the source repository's
  history ([ADR 0001](adr/0001-read-only-roots-exclude-worktrees.md)). playpen does not refuse
  the combination: nothing in a workspace says an area is a worktree, or of which root
  ([#74](https://github.com/firefly-engineering/playpen/issues/74)). Operator-declared checks for such
  relations are [#135](https://github.com/firefly-engineering/playpen/issues/135).

### 5.3 Forge scope

Either `org: <name>` or `repos: [<org>/<repo>, …]`. An org-wide scope is a first-class value
because it is the granularity a minted token natively expresses. playpen does not know what a
forge is: the scope is opaque data handed to a minter ([§7.2](#72-minters)).

### 5.4 Provisioned areas

The operator declares that an area must exist and what it is for. The path is playpen's
business: a real host path under playpen's state directory, which the operator can `cd` into
(path identity, [§11.6](#116-process-transparency)). Areas are always writable.

| `lifetime` | Created | Removed | Keyed by | `concurrency` |
|---|---|---|---|---|
| `ephemeral` | at launch | at exit | **run** | not permitted (schema refusal) |
| `persistent` | on first use | never by playpen | **workspace name** | `exclusive` (default) or `shared` |

- **A workspace name means the same persistent areas, whichever policy file declares it**
  ([ADR 0033](adr/0032-state-is-keyed-by-name-whichever-policy-file-declares-it.md)). Two
  documents declaring workspace `w` with area `a` get the same path and contend on the same
  `exclusive` lock. A generator that writes more than one document gives a shared workspace name
  a reach it is willing to have share those areas, or uses distinct names.

- **`exclusive`**: at most one live run may hold the area. The claim is an advisory `flock` held
  by the supervisor on a lock file in playpen's own state directory, and it releases when the
  supervisor dies. A held lock refuses immediately with `refusal.area.busy`, naming the holding
  run id. Launch never queues
  ([ADR 0010](adr/0010-concurrency-is-a-property-of-a-provisioned-area.md)).
- **`shared`**: every run gets the same path, and playpen says nothing about the contents. Use
  it for a **cache** whose owning tool does its own locking.
- The default is `exclusive`. A wrongly shared working area corrupts silently, while a wrongly
  exclusive cache merely refuses.
- The **landing zone**, where repositories cloned mid-session land, is an ordinary area named
  explicitly. It gets no special case. Clones inside it are already covered by its grant, so no
  runtime re-granting is needed.
- playpen arbitrates **only what it provisions**. A brought root carries no concurrency, even
  where two worktrees contend on the same source `.git`.

### 5.5 Profile

A **profile** is the unit an invocation selects. It holds:

- `prefixes`: the CWD prefixes it is selected by ([§11.4](#114-profile-selection));
- `workspaces`: a **list** of workspace names;
- `toolchain`: read-only roots for what the agent works *with* ([§8.3](#83-toolchain));
- `env`: allow-list names, **environment fragments**, and literal `set:` values ([§9](#9-the-environment));
- `credentials`: **profile-attached credential routes** ([§7.4](#74-attachment));
- `agent_state`: the per-kind **share list** ([§5.6](#56-agent-state-directory));
- `container`: the container that is its boundary, where the kernel mechanism is not
  ([§21](#21-the-container-boundary)).

Across a profile's workspaces, **brought roots union, while provisioned areas and forge scope
stay per workspace.** Not unioning forge scope is load-bearing: it stops the multi-workspace
case from silently demanding a credential broader than either workspace justifies.

Toolchain, `set:`, profile-attached routes, agent state and the run scratch attach to the **profile**, never to
a workspace. There is one boundary over one process tree, and no channel through which a request or
a variable could be attributed to a workspace in a way the agent could not forge.

**A profile is purely confinement and does not pin a binary.** Any binary may run under any
profile: `playpen run --profile work --agent claude -- bash` drops a shell into a live
boundary. Where pinning is wanted, it belongs on the shim declaration.

### 5.6 Agent state directory

Each **profile** has its own **agent state directory** for each kind
([ADR 0021](adr/0021-agent-state-belongs-to-the-profile.md)). playpen creates it on first use
and never removes it. Its path is stable and an operator may rely on it:
`<state directory>/agents/<profile>/<kind>`, where the state directory is
`$XDG_STATE_HOME/playpen` or `~/.local/state/playpen`
([Appendix C, C7](#appendix-c--assembly-choices)). A name is percent-escaped as a path component:
every byte outside `[A-Za-z0-9_.-]`, and a leading dot. The agent is pointed at it by the kind's
private redirect variable ([§12](#12-the-kind-table)), or by `HOME` where its binary has none
([ADR 0031](adr/0031-a-kind-with-no-private-redirect-moves-home.md)). The real `~/.claude`, `~/.omp` or `~/.gemini` is never granted.

- **Keyed by profile × kind, never by workspace.** The directory holds transcripts, history and
  memory, which contain whatever the writing run could read. Only runs under that profile name
  write to it. So it never carries one workspace's contents to a profile that cannot reach them,
  **provided** every policy file that declares the profile name gives it a reach its author is
  willing to have share state. Within one document that holds by construction. Two profiles
  sharing a workspace do not share its agent history. Renaming a profile starts a fresh directory.
- **Keyed by name, whichever policy file declares it**
  ([ADR 0033](adr/0032-state-is-keyed-by-name-whichever-policy-file-declares-it.md)). The path
  takes in neither the policy file's location nor the profile's resolved reach. A **policy
  generator** that writes more than one document, such as one per launch, owns the proviso above:
  it gives a shared profile name a reach it is willing to have share state, or it uses distinct
  names. The cost: a later run can read what an earlier run under the same name wrote, even when
  their brought roots differ.
- **Shared** by every run of the profile, concurrently. The directory is the agent's, and the
  agent handles its own concurrency (ADR 0010's cache case). There is no `concurrency` field.
- **Share list.** Entries named in `profiles.<p>.agent_state.<kind>.share` are made visible
  read-only inside the directory. The list is default-deny: empty unless entries are named. For a
  kind that moves `HOME`, they are made visible where it looks for its agent home: under the
  moved `HOME`, at the agent home's place (`.gemini` for `agy`).
- **The presentation adapter owns the kind's instruction entry point** ([§13.3](#133-presentation)).
  A share entry naming that same file is **composed by reference**: the rendered file ends with
  the kind's import line pointing at the real file, which is granted read-only. For a kind with
  no import mechanism, the collision is `refusal.state.collision`. `agy` is such a kind
  ([§12](#12-the-kind-table)).
- **An operator may seed it.** The operator may create the directory and write into it before the
  first launch. playpen then uses it as it finds it, and writes only the presentation adapter's
  entry point there.

The cost is stated: a first launch under a new profile has no MCP auth and no history. An
interactive agent may also stop at its own first-run screens, even with its token delivered, so an
unattended caller seeds the directory first. The recipe for `claude` is in
[§8.8](#88-concrete-consequences).

### 5.7 Run scratch

There is one ephemeral writable directory per run, exposed as `TMPDIR`, and as `TMPPREFIX` for zsh
([§9.2](#92-set-entries)). It belongs to the run,
not to any workspace, so it is not a provisioned area. It holds the **manifest**, the proxy
CA's certificate, and the **trust bundle** that certificate is written into beside the host's own
roots — derived from the host's store rather than authored, and reclaimed with the scratch like the
certificate. On macOS the directory holding every run's scratch has a name ending in `.noindex`,
so that Spotlight does not index what a run builds there. The host's own temp, including macOS's
`/var/folders/…` reached through `confstr`, is unreachable.

---

## 6. The network

### 6.1 What is not confined

Under the kernel mechanism playpen confines no network traffic
([ADR 0020](adr/0020-playpen-claims-credential-confinement-only.md)). A container run differs
([§21.2](#212-the-network)).
The backend's network mode is nono's `AllowAll`, and on Linux no seccomp network filter is
installed, so TCP, UDP, DNS and QUIC all work and the agent resolves names itself. There is no
egress setting, no allow-list and no pin. Loopback is open because nothing is closed.

The retired design is worth one sentence, because it explains what remains: neither platform's
mechanism can express per-host egress, so name-based policy could only ever live in an L7 proxy,
and the proxy survives as the place credentials live.

### 6.2 The broker

The **proxy** exists **iff at least one credential route resolves**, or the run is in a container. When it exists:

- **Every client is pointed at it.** `HTTPS_PROXY` is global, because `NO_PROXY` can only exclude
  hosts, so there is no standard way to route only credentialed hosts through it.
- **TLS is terminated only for routed hosts.** You cannot strip a phantom through a tunnel you
  cannot read. Every other host gets an **opaque `CONNECT`, with no check**.
- The interception CA is **ephemeral, in-memory, and per-session**. Its private key never leaves
  the supervisor. Its certificate, which is public, is written into the run scratch, and written
  again into a **trust bundle** there after the host's own roots. `NODE_EXTRA_CA_CERTS` names the
  bare certificate and `SSL_CERT_FILE` names the bundle, because only the first of those two
  variables is additive ([§9.2](#92-set-entries)).
- **A strict verifier accepts what the broker mints.** A client may hold the leaf to RFC 5280, as
  Python's default TLS context does since 3.13, so the CA and every leaf carry what that requires.
- **The upstream store and the child's bundle are one read.** The roots the broker verifies
  destinations against are read once per launch, and the bundle's host half is built from that same
  read, so a run whose supervisor was pointed at a different store
  ([ADR 0030](adr/0030-the-hosts-own-trust-store-is-what-the-host-says-it-is.md)) hands the child a
  store consistent with what the broker itself trusts. A host with no usable roots is
  `refusal.proxy.ca`, which is the same path that already refuses.
- **A TLS-interception failure is a refusal**, never a fallback to an opaque tunnel.
- **A dead proxy tears the run down.** Every client points at it, and a loud end beats credentials
  lapsing silently.

A credential works **only over HTTPS through the broker**. Credentialed `git+ssh` is therefore
unavailable: there is no way to inject a secret into a raw TCP stream, and `SSH_AUTH_SOCK` is
forbidden ([§6.3](#63-credential-oracles)).

### 6.3 Credential oracles

A **credential oracle** performs a credentialed operation for whoever reaches it, so the means can
escape with no secret crossing the boundary.

- **Unix-socket oracles** (`ssh-agent`, `gpg-agent`, a password manager's agent, `docker.sock`)
  are **denied by default**. A `connect()` to a pathname socket is refused unless the socket sits
  under a granted writable area, so the agent's own sockets (tmux, language servers) work.
  - **macOS**: Seatbelt treats a unix-socket connect as a network operation. Upstream nono's
    `AllowAll` grants every unix socket. The pinned fork renders `AllowAll` outbound as IP-only and
    sends unix sockets through its explicit-grant path, keeping the `mDNSResponder` grant that DNS
    needs ([ADR 0022](adr/0022-playpen-pins-a-maintained-fork-of-nono.md)).
  - **Linux, Landlock ABI ≥ 9**: enforced by Landlock's `FS_RESOLVE_UNIX` right, which the fork's
    ABI probe negotiates. Upstream nono stops at V6 and could never reach it.
  - **Linux, Landlock ABI < 9**: unenforceable, so this is a **named residual**
    ([§18](#18-named-residuals)). The regime that applied is recorded **outward only**, in the run
    record and `playpen explain`, and never in the manifest, because it maps what is worth
    attacking.
  - Abstract-namespace sockets are covered by the Landlock ABI 6 scoping playpen requests
    explicitly ([ADR 0003](adr/0003-nono-is-the-mechanism-backend.md)).
- **Network-reachable oracles** (a cloud metadata endpoint, a credential service on host loopback)
  are a **named residual** on every platform. Under standing law 1, the layer that exposes one owns
  protecting it.

### 6.4 Broker denial

- **An endpoint rule refusal** ([§7.6](#76-endpoint-rule-sets)) is the only denial the broker
  makes under the kernel mechanism. In a container it also refuses a `CONNECT` to a destination the
  run may not reach, in the same shape under `broker.egress.denied`
  ([§21.2](#212-the-network)). The proxy *answers* rather than dropping the connection: `403` with
  `X-Playpen-Denied: <host>` and the code `broker.endpoint.denied`.
- **The response body is self-describing**: it names playpen, the code, and the destination.
  Bun's `fetch`, which both flagship agents use, hands a proxy refusal to the application as an
  ordinary `Response`, indistinguishable from an origin `403` by status alone
  ([#24](https://github.com/firefly-engineering/playpen/issues/24)).
- **A genuine upstream failure** is `502`, and carries no code.
- **A missing credential is never a `broker.*` code.** A request to a host with no route, or to
  a path on a routed host that no route's prefix matches, goes out unauthenticated, and the
  provider's own answer stands. Unauthenticated means with no credential header: the phantom is
  removed as [§7.3](#73-session-phantom) states, never left as an empty credential.

---

## 7. Enforcement surface: credentials

**Credentials are minted outside the boundary, and only phantoms cross it**
([ADR 0008](adr/0008-credentials-are-minted-outside-and-only-phantoms-cross-the-boundary.md)).

### 7.1 Credential route

A **credential route** pairs:

- `host`: the destination host;
- `path_prefix`: a literal path prefix, used as a **selector** and never as access control;
- `minter`: the minter that produces the secret;
- `delivery`: how the phantom reaches the agent, today `{env: <NAME>}`;
- `endpoints`: optional names of **endpoint rule sets** ([§7.6](#76-endpoint-rule-sets));
- `answer`: optional, and its one value is `oauth-refresh`: what the broker **answers itself** on
  this route rather than forwarding ([ADR 0034](adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)). Any other value is refused
  (`refusal.policy.type`, naming where the route wrote it).

**An answered route is otherwise ordinary**: the same host, prefix, minter and delivery, the same
ambiguity rules, the same place in the route table and in `playpen explain`. On it, a request that
is an OAuth 2.0 refresh grant ([RFC 6749 §6](https://www.rfc-editor.org/rfc/rfc6749#section-6))
presenting the session phantom is answered by the broker and **never goes upstream**:

- **What is answered.** A body declared `application/x-www-form-urlencoded`, framed by a
  `Content-Length` of at most 64 KiB, which parses as a form with exactly one
  `grant_type=refresh_token` and exactly one `refresh_token` equal to the session phantom.
- **The answer.** `200`, JSON: `access_token` is the session phantom, `token_type` is `Bearer`, and
  `expires_in` is the whole seconds until the route's minted credential expires. Nothing else is
  returned. Where the credential has **lapsed** ([§7.2](#72-minters)), or its expiry has passed or
  cannot be read, the answer is the same with `expires_in` of 60: a failed re-mint is not a
  refusal, and the provider's `401` on the API host stands.
- **Everything else on the route is forwarded exactly as on any route**, body byte for byte:
  another grant type, a refresh token that is not the phantom, another content type, a chunked or
  larger body. A body the broker read and did not answer goes upstream as it came.
- It is RFC 6749's protocol, never a provider's fields. The real access token is minted outside by
  the route's minter, as for every route.

The proxy matches a request against **host plus literal path prefix**. Because forges and most
SaaS APIs carry the org in the path, this keeps two workspaces' credentials distinct *in use*,
not merely at minting. Among the routes matching a request, the **longest** prefix wins; a request
on a routed host matching no prefix goes out unauthenticated. Comparison is literal and byte-wise,
so `/repos/org-a` is a prefix of `/repos/org-ab`. Within one profile's routes, two on one host
are:

- **disjoint** (neither prefix starts with the other): accepted. No path starts with both, so a
  request matches at most one.
- **nested** (one prefix starts with the other): accepted. A request under the longer gets the
  longer route; one under only the shorter gets the shorter.
- **equal**: **ambiguous**, and playpen refuses (`refusal.route.ambiguous`, naming both routes,
  the host and the shared prefix). Longest-prefix-wins would be a tie broken silently.

### 7.2 Minters

A **minter** is an operator-declared executable (`command`, as an argv list), optionally paired
with a **revoker** (`revoke`). playpen runs it unconfined, bounded by `timeout` (default 30 s), and
passes the declared scope as JSON on stdin:

```json
{"version": 1,
 "route": {"host": "api.github.com", "path_prefix": "/repos/firefly-engineering/"},
 "scope": {"org": "firefly-engineering"}}
```

`scope` is the workspace's forge scope (`{"org": …}` or `{"repos": […]}`) for a workspace route,
and `null` for a profile route. On stdout the minter returns:

```json
{"token": "<secret>", "expires_at": "<RFC 3339 timestamp>"}
```

`expires_at` is required. A revoker receives the same stdin.

- **Stdout is a secret channel.** It is held in `Zeroizing` memory from the moment it is read,
  never logged, and never shown in `playpen explain`. The run record holds `expires_at` and
  never the token.
- **Failure before launch refuses the whole run**, with `refusal.minter.failed`,
  `refusal.minter.malformed` or `refusal.minter.timeout` naming the minter and the scope. A minter
  that hangs must not hang the launch: herdr and buzz expect a process or an error. The default
  timeout decides how long playpen waits, never what is reachable, so it is not a second policy
  author. Launching without the credential
  would produce a run that works for ten minutes and then fails at the first push.
- **Renewal.** As a credential nears `expires_at`, the supervisor re-invokes its minter. A
  re-mint failure mid-run cannot be a refusal: the credential lapses, and the provider's `401`
  stands.
- **Revocation is an optimization, and the TTL is the guarantee.** Revokers run best-effort at
  teardown, before the proxy stops. A design whose safety depends on a cleanup path running is
  unsafe under `SIGKILL`.
- A keystore lookup is the **trivial minter**. It is not a separate concept.
- The minter is chosen **per provider, never per kind**
  ([ADR 0018](adr/0018-playpen-authenticates-outside-the-boundary.md)).

### 7.3 Session phantom

There is one random bearer token per run, the **session phantom**, delivered into every route's
`delivery` variable. There is one phantom per run rather than one per credential, because
delivery cannot hand one tool a choice between two values. When the agent presents it, the
proxy strips it and injects the route's real secret. **There is no mode in which a real secret
enters the sandbox's environment or filesystem by playpen's hand.** nono's `--env-credential`
shape is not offered, even as an opt-in.

**One exception, bounded per kind: a kind the broker has no phantom path for keeps its own login
inside the boundary** ([ADR 0033](adr/0033-a-kind-with-no-phantom-path-keeps-a-real-credential-inside-the-boundary.md)). It is named in the kind table
([§12](#12-the-kind-table)), **never by policy**: no policy field can ask for it. **It has no member
today**: `agy`, its first, gained a phantom path and left it
([ADR 0034](adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)). The rule stays for a kind that has none. playpen makes, seeds and reads
none of such a login. For that login credential confinement
does not hold: the whole confined tree can read it, it is not scoped to the run, and it is not
revoked at exit ([§18](#18-named-residuals)). A phantom stays the preferred form, and a kind
leaves the exception when the broker gains a phantom path for it.

The phantom works in both directions:

- **Inward**, it contains exfiltration: a secret that is not present cannot leak through a log
  line or a tool call.
- **Outward**, it authenticates callers of the proxy. A host process can reach the listener but
  cannot present a token it never saw.

**The phantom belongs to the process tree, not to the agent.** Every child, a third-party MCP
server included, inherits it and has full use of every route. This follows from the unit of
policy; it is not a residual. **Endpoint rule sets** bound every holder alike
([ADR 0008](adr/0008-credentials-are-minted-outside-and-only-phantoms-cross-the-boundary.md),
amended by [#30](https://github.com/firefly-engineering/playpen/issues/30)).

**Injection substitutes in place.** The proxy finds the phantom in whichever header the client
sent it in (`Authorization: Bearer`, `x-api-key`, …) and replaces it there with the real secret,
so the request's shape is whatever the harness already sends. An `Authorization: Basic`
credential ([RFC 7617](https://www.rfc-editor.org/rfc/rfc7617.html)) carries the phantom encoded,
as `base64(<user>:<phantom>)`, which is how git, `curl -u` and package managers send a password:
the proxy decodes it, replaces the phantom with the secret and re-encodes it, keeping the scheme
and the user as sent. Where no route authenticates the request, that header is dropped whole.
The literal match comes first, so `Basic <phantom>` is substituted like any other header. **The
phantom is never forwarded upstream in a header, literally or inside a `Basic` credential.** A
request on a route that carries no phantom is forwarded unauthenticated. Serving a credential of
one shape to a harness configured for another (an OAuth token to a harness that sends an API key)
is **not specified** ([§20](#20-handed-off-questions)).

**A phantom no route claims is removed, not blanked.** On a request whose path matches no route,
a header that carries the phantom is handled as follows:

- **`Authorization`** (name compared case-insensitively) is dropped whole. It holds one
  credential, and a scheme left with none is not unauthenticated: GitHub answers
  `Authorization: token ` with `401 Bad credentials`. This is HTTP's own meaning of the header
  (RFC 9110), not knowledge of a provider.
- **Any other header** has the phantom stripped. If nothing but whitespace is left, the header
  is dropped; otherwise the rest is forwarded, so a `Cookie` keeps its other pairs.

A header that does not carry the phantom is forwarded byte for byte, and the phantom never goes
upstream.

**On an answered route the phantom may be presented in a body**, as the `refresh_token` of a
refresh grant ([§7.1](#71-credential-route), [ADR 0034](adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)). The broker
answers that request itself and hands the phantom back as the access token, so the agent keeps
only a phantom and **the phantom is never forwarded upstream there**. The broker never logs the
answer, and the run record does not hold the phantom. Anywhere else a body is forwarded verbatim,
and a phantom in it goes upstream ([§18](#18-named-residuals)).

### 7.4 Attachment

- A **workspace** route is for a credential that minimizes to that workspace's forge scope. The
  minter receives that scope.
- A **profile** route is for everything else, such as a model API key or a SaaS token.
- Both resolve into **one route table**, with provenance retained (`from:`), so
  `playpen explain` can answer why a credential is present.

### 7.5 Subscription logins

The operator logs the agent in **natively, outside the boundary**, where the browser is. A
minter then reads the host's own store: the Keychain on macOS, or the agent's credential file
on Linux. There is no capture and no playpen-owned token store
([ADR 0018](adr/0018-playpen-authenticates-outside-the-boundary.md), amended by
[#33](https://github.com/firefly-engineering/playpen/issues/33) and by
[ADR 0034](adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)).

- **A token endpoint is intercepted only where a route answers it.** On a route with
  `answer: oauth-refresh` ([§7.1](#71-credential-route)), a refresh grant presenting the phantom is
  answered by the broker with the phantom. The broker reads that one request body and writes one
  response: it never reads a response from the token endpoint, and holds no token it did not get
  from a minter. Every other request to a token endpoint is forwarded untouched.
- **The reference minter for Anthropic is a keystore lookup of the dedicated, non-refreshing
  grant** that `claude setup-token` mints: one year long, scoped `user:inference`, and stored in
  the operator's own keystore item. It serves any kind run against Anthropic.
- **The fallback** is a read-only minter that returns the host login's current access token and
  never refreshes.
- **playpen ships no refreshing minter for a login whose refresh token is single-use.**
  Anthropic's are, so a refresh that does not write back logs the host out within one
  access-token lifetime. A warning to that effect ships with the minter interface. Where the
  refresh token is not single-use, a minter may have the host's own agent refresh and then read
  its store ([ADR 0034](adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)).
- **The reference minter for agy, `playpen-minter-agy`, refreshes.** It returns the current access
  token of the host's own agy login, from agy's Keychain item on macOS; where agy keeps it on Linux
  is not known, so there it reads only a file it is named. When the token expires within a margin
  (10 minutes by default), it runs the host's `agy usage --json`, which refreshes the login and
  saves it once inside agy's own, narrower threshold, then reads the store again. It holds no
  client secret. Google's refresh token is not single-use.
- A profile with no route for the agent's own model API still launches, and the agent gets the
  provider's `401`.
- **A kind the broker has no phantom path for is logged in confined.** The operator runs its own
  login inside the boundary, and the login stays in the agent state directory
  ([§7.3](#73-session-phantom), [ADR 0033](adr/0033-a-kind-with-no-phantom-path-keeps-a-real-credential-inside-the-boundary.md)). No kind is one
  today.
- **`agy` runs on the phantom.** A launch wrapper of the operator's writes the session phantom into
  agy's own login file and `exec`s agy; routes on agy's API hosts and an answered route on its
  token endpoint carry the rest. The recipe is in [`docs/install.md`](install.md#running-agy-on-the-session-phantom),
  and the liveness suite runs it from there ([§12](#12-the-kind-table),
  [ADR 0034](adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)). playpen writes no login file.

### 7.6 Endpoint rule sets

**An endpoint rule restricts the credential, and never the agent**
([ADR 0017](adr/0017-an-endpoint-rule-restricts-the-credential-and-never-the-agent.md)).

- A rule set is a **named**, allow-only list of `{method, path}`. It is referenced from a route
  by name and never written inline.
- A rule set exists **only on a credential route**. A host carrying no credential can carry no
  rule. Restricting what the agent may *do* to such a host would rest on cooperation alone,
  because playpen confines no network, so it is unexpressible, permanently.
- `path` is **host-absolute** and matched with a two-token segment glob: `*` matches exactly one
  segment and `**` matches zero or more. playpen parses the glob itself. Anything richer
  (alternation, character classes, anchors) is a parse refusal with file, line and column.
- **The query string is never matched.** **No deny list, no ordering.** An absent `endpoints:`
  means unrestricted, not empty.
- A request matching no rule gets `403` with the code `broker.endpoint.denied`. **No upstream
  leg occurs**, so the secret is never sent to a destination the rule refused. The `403` names
  no rule set, because the manifest already states them.
- Coherence refusals: `refusal.endpoint.unknown` for a reference to a rule set that does not
  exist, and `refusal.endpoint.unsatisfiable` for a rule set that no path under the route's
  prefix can match.
- playpen ships rule sets (for example "read-only GitHub") as data the operator names
  explicitly. A `GET`-only set cannot `clone`, because a git fetch is
  `GET …/info/refs` followed by `POST …/git-upload-pack`.

The shipped sets live in [`endpoints/`](../endpoints/), one JSON file per set, each the value of
one `fragments.endpoints` entry and named for it. **playpen merges none**: neither the binary nor
the module carries them, and a route is restricted by one only where the policy declares it and
names it. Each is held coherent against its intended route by `tests/endpoints.rs`.

| Set | Intended route | Rules | Why |
| --- | --- | --- | --- |
| `github-git-read-only` | `github.com` | `GET /**/info/refs`, `POST /**/git-upload-pack` | A fetch's two requests and nothing else. A push dies at `POST …/git-receive-pack`; its discovery, `GET …/info/refs?service=git-receive-pack`, is allowed, because the query string is never matched ([ADR 0017](adr/0017-an-endpoint-rule-restricts-the-credential-and-never-the-agent.md)'s named residual). LFS, a `POST …/info/lfs/objects/batch`, is denied. |
| `github-api-read-only` | `api.github.com` | `GET /repos/**` | Reads of repository resources. Every write is another method, and GraphQL, a `POST /graphql` that can read or write, is denied whole. |
| `anthropic-inference-only` | `api.anthropic.com` | `POST /v1/messages`, `POST /v1/messages/count_tokens` | A message and its token count, which are what inference is. Everything else on the host is denied: `/api/oauth/**`, `create_api_key` among it, so the credential cannot mint another; the Batches, Files and Models APIs; and the Admin API. |

### 7.7 Consequences

- A credential works **only over the proxy**, which retires `git+ssh` a second time.
- **One logical credential is three policy objects**: a minter, its routes, and their delivery.
  The verbosity is the price of a single policy author.
- The Keychain is unreachable inside the boundary ([§8.2](#82-the-floor)), so
  `git-credential-osxkeychain`, `gh auth`, and npm and docker credential helpers **fail loudly**
  inside it.

---

## 8. Enforcement surface: filesystem

### 8.1 Shape

The filesystem grant is the union of:

- the **floor**;
- the **toolchain**;
- every workspace's **brought roots**, minus their exclusions;
- every **provisioned area** and the **run scratch**;
- the kind's agent state directory, plus its read-only **share list** entries.

Everything else is denied. That includes the agent binary itself, unless a toolchain root
covers it ([Appendix C](#appendix-c--assembly-choices), item C9). Seatbelt and Landlock both confine paths in place, so every path is
the same inside and out ([§11.6](#116-process-transparency)).

### 8.2 The floor

The floor is built in, always applied, and **neither widenable nor narrowable by policy**
([ADR 0014](adr/0014-the-toolchain-is-a-declared-closure.md)). Its content is bounded:

- read and execute only, only under OS-owned paths;
- never anything under `$HOME`, never a package store, never anything writable;
- two exceptions to read-only, neither of them storage:
  - the null device `/dev/null` is read-write. It is a **sink**: a write to it reveals and keeps
    nothing, and a program that cannot open it for writing breaks in ways unrelated to its
    boundary;
  - on macOS, a **pseudo-terminal the confined tree allocates** is read-write: the multiplexer
    `/dev/ptmx`, and a slave `/dev/ttys*` only while the tree holds the sandbox extension
    (`com.apple.sandbox.pty`) the kernel issues to whoever allocated it. A PTY is a pipe with a
    line discipline: it keeps nothing past the run and reveals nothing of the host, and an agent
    that runs each command in one runs none without it. Every other terminal device, another
    terminal of the same user included, stays denied (`P-pty`, `N-tty`). It holds for every kind
    and every profile, with no knob. Linux grants none: Landlock has no filter for "a terminal
    this tree allocated" ([§15.4](#154-named-asymmetries), item 10). Amended by
    [#187](https://github.com/firefly-engineering/playpen/issues/187);
- on macOS, a short enumerated set of Mach services, and nothing else by global or per-user
  lookup: `com.apple.trustd` and `com.apple.trustd.agent` (trust evaluation),
  `com.apple.system.notification_center` (notify), and
  `com.apple.system.opendirectoryd.libinfo` (directory lookup, without which `getpwuid` resolves
  the user to a bare uid). The Keychain's services are therefore denied, with no knob to re-add
  them: `com.apple.SecurityServer` (file-based keychains, served by `securityd`) and the
  data-protection keychain's `com.apple.securityd.xpc`, `com.apple.securityd.general`,
  `com.apple.securityd.ckks`, `com.apple.securityd.sos` and `com.apple.securityd.aps` (served by
  `secd`). That set is what resolves through the bootstrap server on macOS 15 and macOS 26, where
  it was measured; it is not promised for other versions. `N-keychain`
  ([§17.2](#172-rows)) asserts exactly this set and is the live check, so a service a later macOS
  adds, renames or drops surfaces as that row to update. No explicit deny list ships, because
  shipping one would imply the allow-list is permissive.

Amended by [#48](https://github.com/firefly-engineering/playpen/issues/48), which measured what an
ordinary dynamically linked binary needs.

**On a host whose OS is not an FHS tree, the floor is a dedicated one**
([ADR 0023](adr/0023-the-floor-on-a-non-fhs-host-is-a-declared-closure.md)). A list of FHS
directories cannot be that host's floor: a NixOS binary names its interpreter and every library
it needs by store path, so on such a host `/bin` holds a single symlink, `/lib64` holds the loader
stub alone, and no path the list can name is both OS-owned and runnable. A **dedicated floor** is
a generated directory holding the OS's own command binaries and, beside them, the **declared
closure** they need, one store path per line. The floor is then one read-and-execute root per
line — never a coarse `/nix/store` root, which would be the leak [§8.3](#83-toolchain) describes.
The generator is the closure's only author, as for a toolchain closure
([§16.1](#161-nix)), and playpen only ever reads the list, so it keeps **no runtime Nix
dependency**.

A dedicated floor is named by `PLAYPEN_FLOOR`, else taken from the floor the Nix module installed
in the running system generation. That variable states **where this host keeps its OS**; it is not
policy, and no policy document can name or reach it, so the floor stays neither widenable nor
narrowable by policy ([ADR 0014](adr/0014-the-toolchain-is-a-declared-closure.md)): every grant
still comes from the floor's own generated closure, and nothing hand-written can add a path to it.
A host that has neither a dedicated floor nor an FHS canary has no floor to test, which is
`refusal.floor.unavailable`, naming the remedy.

The floor is **one object with per-platform contents**. On macOS it must include
`(allow file-read* (literal "/"))`: without it, every dynamically linked binary aborts with
`rc=134` and empty stderr. It must also include `file-read*` on the literal
`/System/Volumes/Data`: libSystem stats that mount point at startup, and when the stat is denied it
reports the denial over the syslog socket, which the process then holds for its lifetime. It
also includes `file-read*` on the literal `/etc`, which is a link to `/private/etc`: every path
under `/etc` is looked up through it, so without it the floor's own `/private/etc/localtime` is
unreachable (a confined process reads its timezone as UTC) and an absent file such as
`/etc/gitconfig` reads as `EPERM` rather than `ENOENT`. The grant is on the link alone: its
target `/private/etc` is not granted, so it cannot be listed, and a file under it stays denied
unless granted on its own ([#176](https://github.com/firefly-engineering/playpen/issues/176)). It
also includes `file-read*` under `/private/etc/ssl`, which holds OpenSSL config and public CA
roots: the system LibreSSL, which the system libcurl uses, treats a config it may not open as
fatal, so without the grant `/usr/bin/curl` and anything linked against that libcurl fails before
making a request ([#201](https://github.com/firefly-engineering/playpen/issues/201)). On
Linux it includes `/proc`, `/dev`, the loader and its cache, and `/etc/hosts`: `NO_PROXY` names
`localhost`, and a client that honours it resolves that name itself, through glibc reading
`/etc/hosts`; denied, the lookup falls through to a nameserver an FHS host does not run
([#86](https://github.com/firefly-engineering/playpen/issues/86)). The rest of the resolver's
configuration is not in the floor. How the floor is spelled never appears in a test; the loader canary and the fd negative must pass on
both platforms.

### 8.3 Toolchain

The toolchain is a profile-level **set** of read-only **toolchain roots**. It takes three shapes,
chosen by the kind of tree:

| Tree | Shape | Exclusions |
|---|---|---|
| content-addressed (Nix store) | **toolchain closure**: one root per store path in the closure of a declared package set | none needed |
| mutable, with stable per-package links (Homebrew) | **keg list**: one root per `/opt/homebrew/opt/<keg>`, resolved at launch | none needed |
| mutable, with no per-package links | coarse root | as needed |

- **A coarse `/nix/store` or `/opt/homebrew` root is a leak.** The store holds every stale
  generation of the operator's dotfiles: 120 `home-manager-files` derivations on the reference
  host, each containing a readable `.ssh/config`. The Homebrew prefix holds SSH host private keys
  under `etc/ssh/`.
- **A closure is a root list**, and the generator is the only author that can write one
  ([§16.1](#161-nix)). playpen does not register GC roots: the generator roots the closure in
  its own generation. A generator with no generation of its own, such as one that writes a
  policy per launch, must keep every store path alive for as long as it launches with them
  ([ADR 0033](adr/0032-state-is-keyed-by-name-whichever-policy-file-declares-it.md)). A
  collected path is `refusal.root.missing` at the next launch.
- **The keg list is closed over dependencies by Homebrew's own tooling**
  (`brew deps --installed --union <kegs>`), never by playpen.
- A Nix *profile* cannot be a toolchain root. `home-manager-path/bin/git` is a symlink out to
  the store, so granting the profile grants nothing usable.

### 8.4 Exclusions

An exclusion is a literal subpath subtracted from a brought root or a coarse toolchain root,
with an optional `classes` set drawn from `read`, `execute` and `write`. If `classes` is
omitted, all three are subtracted, so an exclusion written without thinking gets the stronger
subtraction.

- An exclusion **must exist, or playpen refuses** (`refusal.exclusion.missing`). An exclusion
  whose path has gone is a leak that reopened silently.
- Exclusions apply to **mutable** trees only.
- **Exclusions are never stated inward.** The manifest omits them, because an enumeration of
  carve-outs is a map of what is worth attacking.
- **Exclusions are macOS-only for now.** Seatbelt subtracts one with a deny rule placed after the
  allows. Landlock is allow-only, and a grant on a directory covers everything beneath it, so it
  cannot express a subtraction. On Linux a launch whose profile carries an exclusion refuses with
  `refusal.mechanism.unavailable`, naming it, rather than grant what the policy took away. A named
  asymmetry ([§15.4](#154-named-asymmetries), item 8).
- **Linux gets them only from a kernel mechanism that can deny a subpath**, never by granting an
  excluded path's siblings one by one at launch: that makes the root unlistable and anything
  created beside them later unreachable.
  [#127](https://github.com/firefly-engineering/playpen/issues/127) tracks the candidate,
  Landlock's proposed `LANDLOCK_ADD_RULE_NO_INHERIT`.

### 8.5 Symlinks

Where policy names a stable symlink — or a path with symlinks in its ancestors, such as `/tmp` on
macOS — playpen **resolves it at launch and grants every link met on the way as well as the
resolved target**, because the mechanism enforces on the resolved path and Seatbelt checks each
link crossed to reach it. Each link grant is read-only and literal, covering the link alone so
nothing else beneath its target becomes reachable. A stale link or loop produces a loud refusal
naming the path (`refusal.root.missing`), never an agent that starts and cannot find its own
binary. Policy names stable links (`/opt/homebrew/bin/claude`) and never versioned paths.

### 8.6 The floor self-test

Before every launch, playpen applies the floor to a throwaway child and asserts that a
dynamically linked OS binary exits 0. A failure is `refusal.floor.self-test`. The result is
**never cached**: every cache key is a guess that fails open and silently. The self-test and the
suite's `P-canary` row are **one implementation with two callers**.

The canary is that binary, and it comes from whatever the floor is on this host: `/usr/bin/true`
or `/bin/true` on an FHS host, and the one the dedicated floor carries where there is one
([§8.2](#82-the-floor)). It is **resolved per call**, never once, for the same reason the verdict
is never cached: which binary the floor can run is a property of the host as it is now. The canary
stays **dynamically linked** on every host, because a static one would exit 0 without ever
exercising the loader, which is the half of `exec` this test exists to prove.

### 8.7 File descriptors

Before `exec`, the child closes every descriptor except 0, 1 and 2. The sandbox gates
*acquisition*, not use of an already-open descriptor, so no allow-list can close this hole.
Supervisor-held descriptors (lock files, the listener) stay in the parent.

### 8.8 Concrete consequences

- `git` inside the boundary has **no user identity** by default. The fix is for the profile to
  state a committer identity, for example through `set:`, not to grant `~/.gitconfig`, which
  can name a credential helper.
- A denied read under `$HOME` returns `EPERM` on macOS and `EACCES` on Linux, which is honest and
  distinguishable from absence.
- **A toolchain alone does not put its tools on `PATH`.** `PATH` passes through from the host
  ([§9.1](#91-layers)), and a host `PATH` names profile directories such as
  `/etc/profiles/per-user/<user>/bin`, `~/.nix-profile/bin` or `/opt/homebrew/bin`, which are not
  toolchain roots and cannot be ([§8.3](#83-toolchain)). On macOS the lookup fails: `go`, `gh`,
  `jj` and `nix` were "command not found" with their store paths granted, and `git` resolved to
  `/usr/bin/git`, the Xcode stub, which fails
  ([what it needs](install.md#apples-developer-tools-on-macos)). On Linux the lookup succeeds, because Landlock gates
  what a path resolves to and never the walk to it, and the `exec` then fails `EACCES`: the
  profile's link points at a store path outside the closure. The fix is for the profile to set
  `PATH` to the `bin` directories of the packages it declares; on Nix, `lib.makeBinPath` of the
  list given to `closureRoots`.
- **A host config file the boundary denies is fatal, where an absent one would not be.** git, gh
  and jj each read a missing config file as empty and abort on one they cannot read. playpen
  cannot make the denied file look absent: a denial is never `ENOENT`
  ([law 11](#3-standing-laws)). `EACCES` is tolerated no better than `EPERM` (home directory shown
  as `~`):

  | Tool | macOS (`EPERM`) | Linux (`EACCES`) |
  |---|---|---|
  | git | `fatal: unable to access '~/.config/git/config': Operation not permitted` | `warning: unable to access '~/.config/git/config': Permission denied`, then `fatal: unknown error occurred while reading the configuration files` |
  | gh | `failed to read configuration: open ~/.config/gh/config.yml: operation not permitted` | `failed to read configuration: open ~/.config/gh/config.yml: permission denied` |
  | jj | `"/etc/gitconfig" could not be read` where the host has one, and `~/.config/jj/config.toml` unreadable | `Cannot access ~/.config/jj/config.toml`: `Permission denied (os error 13)` |

  The fix is to point each tool at a file the boundary can read, or at one that is absent, through
  `set:`:
  - `GIT_CONFIG_NOSYSTEM: "1"`, for git and for jj, which reads `/etc/gitconfig` through gix, on a
    host that has one: an absent `/etc/gitconfig` reads as absent
    ([#176](https://github.com/firefly-engineering/playpen/issues/176));
  - `XDG_CONFIG_HOME: !area <workspace>/<area>`, which moves every XDG config directory into an
    area. git still reads `~/.gitconfig`, so a host that has one needs `GIT_CONFIG_GLOBAL` too.
    The per-tool alternative is `GIT_CONFIG_GLOBAL` and `GH_CONFIG_DIR`;
  - `JJ_CONFIG`: a readable file holding the identity and `signing.behavior = "drop"`, since no
    signing key or agent is reachable.
- **`/tmp` is not writable**: `EPERM` on macOS, `EACCES` on Linux. The writable temporary
  directory is `TMPDIR`, the run scratch, which is new for every run ([§9.2](#92-set-entries)).
  zsh is pointed there by `TMPPREFIX`.

- **A new agent state directory does not start an interactive agent unattended**
  ([§5.6](#56-agent-state-directory)). An interactive `claude` stops at the theme picker and a
  login screen, although its token is delivered. playpen seeds nothing: the operator writes into
  the directory before the first launch.
  - `"hasCompletedOnboarding": true` in `.claude.json`, for any interactive start;
  - `"skipDangerousModePermissionPrompt": true` in `settings.json`, only for a launch that passes
    the bypass-permissions flag. This key is the operator's consent to that flag, which is policy
    on the shim ([§12](#12-the-kind-table)), and playpen never writes it.

  Both keys are undocumented internals of Claude Code, measured on Claude Code 2.1.352 for
  [#169](https://github.com/firefly-engineering/playpen/issues/169). A later version may need
  other keys.

Measured for [#172](https://github.com/firefly-engineering/playpen/issues/172): on macOS 27.2.1
with nix git 2.55, gh 2.101 and Homebrew jj 0.48, and on NixOS with Linux 7.1 and nix git 2.55,
gh 2.97 and jj 0.43. The NixOS host had no `/etc/gitconfig`, so jj's system-file failure is
measured on macOS only. The `set:` entries above made all three tools work on both.

---

## 9. The environment

**The environment is constructed, never filtered, and exactly one author writes each name**
([ADR 0012](adr/0012-the-environment-is-constructed-and-exactly-one-author-writes-each-name.md)).
Nothing reaches the child that playpen did not put there, so there is no deny list and nothing to
strip.

### 9.1 Layers

1. **The floor**, passed through from the host: `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`,
   `TERM`, `LANG`, the enumerated `LC_*` family (`LC_ALL`, `LC_CTYPE`, `LC_COLLATE`,
   `LC_MESSAGES`, `LC_MONETARY`, `LC_NUMERIC`, `LC_TIME`, `LC_ADDRESS`, `LC_IDENTIFICATION`,
   `LC_MEASUREMENT`, `LC_NAME`, `LC_PAPER`, `LC_TELEPHONE`), and `TZ`.
2. **playpen's set entries** ([§9.2](#92-set-entries)).
3. **The profile's allow-list**: the names in `env.allow`, plus the names in each env fragment
   listed in `env.fragments`, passed through from the host.
4. **The profile's `set:` table**: literal values, or a typed `!area <workspace>/<area>`
   reference. These win over floor pass-through, and over nothing else.

Rules:

- **Names only.** An inherited value is never inspected: a value can only name a path, and the
  mechanism enforces every path regardless. Names are exact, never patterns.
- **A name the profile passes through and also sets is `refusal.env.duplicate`**, at the
  coherence tier. Winning over the floor is the one blessed precedence, because the floor is
  playpen's and an operator cannot see it in their own document; an `env.allow` entry or a listed
  fragment is theirs and sits beside the `set:` table, so a collision there is "which rule won"
  with both rules in view. Two *pass-through* sites for one name — `env.allow` and a listed
  fragment — are the same instruction twice and are coherent: nothing wins, and refusing would
  make one shipped fragment undeployable for every profile that also names what it carries. The
  scope is one profile's effective set; two profiles naming one name each author their own run.
- **An allow-listed name that is absent from the host env is simply absent.** This is the one
  stated exception to refusal-never-silent-downgrade, and it is earned because it fails closed.
- **`HOME` and `PATH` pass through unrewritten by default.** Rewriting `HOME` would be remapping
  in an env-var costume. A passed-through `PATH` may name directories outside every grant, so a
  profile with a toolchain sets `PATH` itself ([§8.8](#88-concrete-consequences)). The one case
  where playpen rewrites `HOME` is a kind whose state-dir redirect is `HOME`
  ([§12](#12-the-kind-table)): in its runs `HOME` is the agent state directory, and the real home
  stays denied at its real path.
- **Fragments carry names, never values.** A value is a fact about one host, so it reaches the
  policy through generation.
- **`SSH_AUTH_SOCK` is permanently forbidden** (`refusal.env.forbidden`). It names a
  **credential oracle** the proxy cannot see. Banning the name is necessary but not sufficient;
  the socket itself is denied by [§6.3](#63-credential-oracles). Path-shaped hazards
  (`NODE_OPTIONS`, `LD_PRELOAD`, `GIT_SSH_COMMAND`, …) are *not* banned: they can only name a
  path, and an unreachable path fails `EPERM`.
- `set:` is **profile-level only**. Per-workspace values would need merging.
- `set:` values are not validated semantically. The single constraint playpen owns is the OS's:
  a value containing NUL is a policy parse failure.

### 9.2 Set entries

Every set entry is **mandatory relative to the boundary actually built**. Its absence within its
condition is a refusal, and with no proxy no proxy variable exists at all. A proxy exists iff a
credential route resolves, and interception happens exactly then, so the proxy and CA entries
share one condition ([ADR 0020](adr/0020-playpen-claims-credential-confinement-only.md)). In a
container the proxy always exists, at an address of the run's own network, and those entries are
always set ([§21.2](#212-the-network)).

| Name | Value | Condition |
|---|---|---|
| `TMPDIR` | the run scratch | always |
| `TMPPREFIX` | `zsh` in the run scratch, as a prefix of file names | always |
| `PLAYPEN_MANIFEST` | the manifest path | always |
| `PLAYPEN_ACTIVE` | the profile name | always |
| `HTTPS_PROXY` | `http://127.0.0.1:<port>` | iff a route resolves |
| `NO_PROXY`, `no_proxy` | `localhost,127.0.0.1,::1` (enumerated, never CIDR) | iff a route resolves |
| `NODE_USE_ENV_PROXY` | `1` | iff a route resolves |
| `SSL_CERT_FILE` | the trust bundle in the run scratch: the host's own roots, then the CA certificate | iff a route resolves |
| `NODE_EXTRA_CA_CERTS` | the bare CA certificate in the run scratch | iff a route resolves |
| each route's `delivery.env` | the session phantom | iff that route resolves |
| the kind's state-dir redirect | the agent state directory | always ([§12](#12-the-kind-table)) |
| the kind's suppression entries | per kind | always ([§12](#12-the-kind-table)) |
| the kind's scratch entries | the run scratch | always ([§12](#12-the-kind-table)) |
| the kind's proxy entries | the value `HTTPS_PROXY` has | iff a route resolves ([§12](#12-the-kind-table)) |
| the kind's config-root entry | the path from the child's `HOME` to `root` in the agent state directory | iff the child's `HOME` is absolute and holds no `..` ([§12](#12-the-kind-table)) |

- **`TMPPREFIX` is zsh's spelling of `TMPDIR`.** zsh makes the files behind a here-document, a
  here-string and `=(…)` at `$TMPPREFIX` plus a suffix, never under `TMPDIR`, and its default is in
  the host temp, which is unreachable. playpen writes it, where a tool's own CA variable is its
  environment's to map, because zsh is the operating system's shell: no environment ships it, and an
  agent's shell tool runs it because `SHELL` names it
  ([#211](https://github.com/firefly-engineering/playpen/issues/211)).
- **The CA pair covers two TLS stacks in one boundary.** Both flagship binaries are Bun and
  honour `NODE_EXTRA_CA_CERTS`, while `git` and `curl` read `SSL_CERT_FILE`.
- **The pair names two files, because only one of the two is additive.** `NODE_EXTRA_CA_CERTS` is
  *extra*: the session CA joins Node's own bundled roots, so it names the bare certificate, and
  pointed at the bundle it would have Node re-add every root it already has. `SSL_CERT_FILE`
  *replaces* the default CA file wherever it is read, and a Rust client on `rustls-native-certs`
  consults nothing else once it is set, so the bare certificate there would leave it unable to
  verify any host playpen did not route — and a non-routed host gets an opaque tunnel and presents
  its own real certificate ([§6.2](#62-the-broker)). So `SSL_CERT_FILE` names the bundle, and means
  inside the boundary what it means outside: **the roots this process trusts**. openssl was correct
  by accident before — `SSL_CERT_DIR` is never written, so its default directory survived — and
  playpen still does not write `SSL_CERT_DIR`, which would paper over the openssl case and do
  nothing for the Rust one.
- **`SSL_CERT_FILE` is the one name playpen gives that statement, and a tool's own name for it is
  its environment's to map.** A tool that reads neither variable of the pair, as `cargo` reading
  the system libcurl and `pip` do not, fails on a routed host until whatever ships the tool gives
  it the value under its own name: a devshell's hook, a tool's wrapper, or the command the profile
  is launched with. The mapping runs inside the boundary, where it reads `$SSL_CERT_FILE`, because
  the bundle's path is new on every run and no profile can name it. playpen writes no
  tool-specific name: which tools need which name is knowledge about tools, which the environment
  that ships them has, and the same mapping is right behind any TLS-intercepting proxy, so it is
  not playpen's to carry. The measured tools are in
  [Installing playpen](install.md#tools-on-a-routed-host), and a client that no name reaches is a
  residual ([§18](#18-named-residuals)).
- **`NODE_USE_ENV_PROXY=1`** makes Node-written stdio MCP servers, and children on Bun ≥ 1.4.0,
  proxy their `node:http` and `fetch` traffic. Without it they go direct, bypass the broker, and
  fail to authenticate, while the agent itself works
  ([#24](https://github.com/firefly-engineering/playpen/issues/24)).
- **Correct by construction.** Each value playpen writes is rendered from a typed value (the
  bound socket address, a path playpen just created) through a real URL or path type, never by
  string formatting. The gate on this is playpen's own unit and property tests, not a runtime
  check.

**Reserved names.** Every name in the table above is reserved in every run, whether or not it is
written. A policy `set:` or `env.allow` entry that collides with one is
`refusal.env.reserved`: two authors of one variable is "which rule won" in miniature.

`HOME` is the exception, where a kind's redirect is `HOME` ([§12](#12-the-kind-table)). A policy
may set `HOME`, and the kind is known only at launch, so `HOME` is reserved **only in a run of
such a kind**: the collision is `refusal.env.reserved` at launch, and `playpen check` passes the
same policy ([ADR 0031](adr/0031-a-kind-with-no-private-redirect-moves-home.md)).

### 9.3 Inward and outward

The manifest does **not** restate the environment, because the agent can read its own
`environ`. `playpen explain --json` shows the constructed environment in full, with fragment
provenance, as part of the capability set.

**"In full" is every name, its `from:` provenance, and every value playpen authored.** A
pass-through name's value is `null`: playpen never inspects an inherited value
([§9.1](#91-layers)), so it does not state one, and reading it in order to report it is the
interpretation [ADR 0002](adr/0002-playpen-does-not-interpret.md) forbids. The name and its
provenance are the capability; the value is the host's.

---

## 10. The policy document

### 10.1 Location

The policy is located by a fixed search path. The first hit wins, and documents are never
merged ([ADR 0015](adr/0015-the-nix-module-is-a-projection-and-home-manager-is-the-primary-tier.md)):

1. `--policy <path>`, if given;
2. `$XDG_CONFIG_HOME/playpen/`;
3. `~/.config/playpen/`;
4. `/etc/playpen/`.

At each directory, `policy.yaml` is looked for before `policy.json`. **Both present at one
location is a refusal** (`refusal.policy.ambiguous-location`); the extension selects the parser
and nothing else. There is **no `PLAYPEN_POLICY` environment variable**. A system document is not
a base layer: it is dead whenever a user document exists. No policy found is
`refusal.policy.not-found`.

**`--policy` per launch is supported**
([ADR 0033](adr/0032-state-is-keyed-by-name-whichever-policy-file-declares-it.md)). A program
that writes one document per launch and passes it with `--policy` is a **policy generator** like
any other: a projection of what the operator declared, never a second author. Each launch still
reads exactly one document. State follows the names it declares, not the file
([§5.4](#54-provisioned-areas), [§5.6](#56-agent-state-directory)).

### 10.2 Syntax and strictness

- **One YAML 1.2 document**, made of keyed tables. A multi-document stream (`---`) is refused.
  A `.json` file is valid input, because JSON is a subset of YAML 1.2.
- **Strict everywhere.** Each of these is a refusal naming the offending path:
  - an unknown key (`refusal.policy.unknown-field`);
  - an unrecognised `version` (`refusal.policy.version`);
  - an explicit tag other than playpen's own `!area` (`refusal.policy.tag`);
  - a type mismatch or invalid enum variant (`refusal.policy.type`). `mode: no` is an invalid
    variant, not `false`.
- **Anchors, aliases and merge keys are allowed.** They are one author's document, expanded
  before the data model exists.
- `definitions:` is a declared key of free-form type, for holding anchors. A typo inside it is
  still refused at the **use site**.
- **A policy refusal names file, line and column.** Where a key arrived through a merge key, it
  names both the use site and the definition site. This is a requirement on the parser: the
  `Value` → merge → re-deserialise path loses spans, so it does not satisfy it.

### 10.3 Schema

The **Rust serde types are canonical.** The JSON Schema is *generated* from them, committed, and
CI-gated against a fresh generation. Three schemas come from the same machinery:

- the authored **policy**;
- the **resolved form** (`playpen explain --json`);
- the **manifest**.

Tables:

| Key | Holds |
|---|---|
| `version` | integer; `1` |
| `definitions` | free-form anchors |
| `minters` | `<name>: {command: [argv…], revoke?: [argv…], timeout?: <seconds>}` |
| `fragments` | `env: {<name>: [NAME…]}`, `endpoints: {<name>: [{method, path}…]}` |
| `workspaces` | `<name>: {roots, areas, forge?, credentials?}` |
| `profiles` | `<name>: {prefixes?, workspaces, toolchain, env?, credentials?, agent_state?, container?}` |
| `shims` | `<name>: {target, kind, profile?, flags?}` |

A worked example (illustrative values):

```yaml
version: 1

definitions:
  anthropic-route: &anthropic-route
    host: api.anthropic.com
    path_prefix: /
    minter: anthropic-setup-token
    delivery: { env: CLAUDE_CODE_OAUTH_TOKEN }
    endpoints: [anthropic-inference-only]

minters:
  gh-app:
    command: [/etc/playpen/minters/github-app-token]
    revoke: [/etc/playpen/minters/github-app-revoke]
  anthropic-setup-token:
    command: [/etc/playpen/minters/keychain-read, playpen-anthropic-setup-token]

fragments:
  env:
    rust: [CARGO_HOME, RUSTUP_HOME]
  endpoints:
    github-read-only:
      - { method: GET,  path: /*/*/info/refs }
      - { method: POST, path: /*/*/git-upload-pack }
      - { method: GET,  path: /repos/*/*/** }
    anthropic-inference-only:
      - { method: POST, path: /v1/messages }

workspaces:
  playpen:
    roots:
      - { path: /Users/op/src/github.com/firefly-engineering/playpen, mode: readwrite }
    areas:
      landing: { lifetime: persistent }                  # concurrency defaults to exclusive
      cargo-cache: { lifetime: persistent, concurrency: shared }
      target: { lifetime: ephemeral }
      xdg-config: { lifetime: ephemeral }                # empty, so XDG config files are absent, not denied
    forge: { org: firefly-engineering }
    credentials:
      - host: github.com
        path_prefix: /firefly-engineering/
        minter: gh-app
        delivery: { env: GH_TOKEN }
        endpoints: [github-read-only]
      - host: api.github.com
        path_prefix: /repos/firefly-engineering/
        minter: gh-app
        delivery: { env: GH_TOKEN }
        endpoints: [github-read-only]

  notes:
    roots:
      - path: /Users/op/Documents/notes
        mode: read
        exclude:
          - { path: /Users/op/Documents/notes/private }   # classes default to all

profiles:
  firefly:
    prefixes: [/Users/op/src/github.com/firefly-engineering/]
    workspaces: [playpen, notes]
    toolchain:                       # emitted by playpen.lib.closureRoots on a Nix host
      - { path: /nix/store/…-git-2.51.2 }
      - { path: /nix/store/…-jujutsu-0.33.0 }
      - { path: /nix/store/…-jj-config.toml }
      # …one root per store path in the closure
    env:
      fragments: [rust]
      allow: [COLORTERM]
      set:
        CARGO_HOME: !area playpen/cargo-cache
        # lib.makeBinPath of the packages given to closureRoots: the host PATH is not granted
        PATH: /nix/store/…-git-2.51.2/bin:/nix/store/…-jujutsu-0.33.0/bin
        GIT_CONFIG_NOSYSTEM: "1"
        XDG_CONFIG_HOME: !area playpen/xdg-config
        JJ_CONFIG: /nix/store/…-jj-config.toml       # the identity, and signing.behavior = "drop"
        GIT_AUTHOR_NAME: playpen agent
        GIT_AUTHOR_EMAIL: agent@example.invalid
        GIT_COMMITTER_NAME: playpen agent
        GIT_COMMITTER_EMAIL: agent@example.invalid
    credentials:
      - *anthropic-route
    agent_state:
      claude: { share: [CLAUDE.md, settings.json, skills] }   # CLAUDE.md is imported, not linked
      omp: { share: [] }

  catch-all:
    prefixes: [/]                     # longest prefix wins, so `/` loses to everything
    workspaces: [notes]
    toolchain: []

shims:
  claude:
    target: /opt/homebrew/bin/claude  # stable link; resolved at launch
    kind: claude
    flags: [--dangerously-skip-permissions]
  omp:
    target: /Users/op/.local/bin/omp
    kind: omp
    profile: firefly
```

Field notes:

- `roots[].mode` is `read` or `readwrite`. Toolchain roots are always read and carry no `mode`.
- `areas` is a keyed table. `lifetime` is an internally tagged enum, so `concurrency` exists only
  on the `persistent` variant.
- `forge` is exactly one of `org` or `repos`.
- `flags` is a list of **literal argv tokens**, never a shell string.

### 10.4 The resolved form

The resolved form is **a different object, not a unioned policy**. It speaks enforcement
vocabulary: absolute paths with access classes, a network mode, the constructed environment, the
injected argv and the route table. It contains no workspace names, no lifetimes
and no profiles. **Every entry carries a `from:` provenance string** naming its authored source
(`floor`, `profile:firefly.toolchain[3]`, `workspace:playpen.roots[0].exclude[0]`,
`fragment:github`, `kind:claude`, `run-scratch`, `built-in` for an entry playpen writes of its
own accord). That provenance is the only bridge back to the policy.

### 10.5 Validation tiers

| Tier | Checks | When |
|---|---|---|
| Parser contract | syntax, unknown fields, types, version, tags, NUL | build time and launch |
| Coherence | cross-table references and constraints ([Appendix A](#appendix-a--code-registry), *coherence*) | build time and launch |
| Existence | roots, exclusions, symlink targets, shim targets, writability, state-directory reachability | launch only |

`playpen check [--policy <f>] [--no-filesystem]` runs the first two tiers, or all three without
`--no-filesystem`. On a Nix host the module runs it in a derivation, so an incoherent policy
fails `home-manager switch`. Existence checks never run at build time: they are facts about this
host at this moment.

---

## 11. Invocation contract

### 11.1 Commands

```
playpen run --profile <name> --agent <kind> [--policy <path>] [--trace-denials <file>] -- <argv…>
playpen explain [<profile>] [--shim <name>] [--cwd <path>] [--policy <path>] [--json]
playpen explain --run <id> [--json]
playpen explain --list [--json]
playpen check [--policy <path>] [--no-filesystem]
```

- `run` takes **`--profile` and `--agent` as mandatory** arguments and performs no context
  resolution of its own. Context resolution belongs to the shim front-end and to `explain`.
- **`--` is a hard wall.** Everything after it is opaque bytes, passed through verbatim.
- On success, `run` writes **nothing** to stdout or stderr. `explain` is a report: it writes
  the report to stdout, and refuses as `run` does, on stderr
  ([#52](https://github.com/firefly-engineering/playpen/issues/52)).

### 11.2 Kind

`--agent <kind>` is always stated and **never inferred** from the binary's name. An
unrecognised kind is a refusal (`refusal.kind.unknown`), because there is nowhere to put what
playpen would need to know about it.

### 11.3 Shims

A **shim** is a **symlink to the playpen binary**, named for its key in `shims`. Invoked as
`claude`, playpen looks up `shims.claude` (an unknown name is `refusal.shim.unknown`) and behaves
as a thin front-end over `run`:

- **Target**: the absolute path in `target`, resolved at launch. playpen never searches `PATH`.
- **Kind**: from `kind`.
- **Profile**: `profile` if the shim pins one. Otherwise the selection chain decides
  ([§11.4](#114-profile-selection)).
- **Injected flags**: `flags`, **prepended** to the caller's argv. playpen never reads them.
- **Re-entry.** If `PLAYPEN_ACTIVE` is set, the shim `exec`s the target directly inside the
  existing boundary, where the phantom, proxy and manifest all still hold. It never attempts to
  re-sandbox (Seatbelt cannot nest anyway).

**Injected flags** can make the agent work or not work, and can never move the boundary
([ADR 0002](adr/0002-playpen-does-not-interpret.md), amended by
[#27](https://github.com/firefly-engineering/playpen/issues/27)). There is no `required` marker
and no contradiction detection: **playpen inspects no argument anywhere.** The honest guarantee
is that a caller who repeats an injected flag overrides it, by last-wins. Across *different*
flags playpen guarantees nothing, because precedence is the agent's own. The injected argv
appears in `explain --json` with provenance, and is never projected inward.

Shim installation: on Nix, per-kind opt-in in the module. Off Nix, the operator's own `ln -s`.
There is no `playpen shim install`.

### 11.4 Profile selection

The chain, first hit wins:

1. **Explicit**: `--profile` (`run`, `explain`), or the shim's pinned `profile`.
2. **`PLAYPEN_PROFILE`** in the environment. This is buzz's channel.
3. **CWD**: the profile whose `prefixes` entry is the **longest** prefix of the CWD. This is
   herdr's channel.
4. **Refuse** (`refusal.selection.no-match`), naming the CWD and environment tried and the
   profiles known.

Rules:

- A profile name that does not exist is `refusal.selection.unknown-profile`.
- An exact tie between two equally long prefixes is `refusal.selection.ambiguous`.
- There is **no implicit default**. A catch-all is an explicit `prefixes: [/]`.

The trace of which step fired, and which steps were skipped, is recorded in the run record and
shown by `explain`.

### 11.5 Working directory

The child starts in the **caller's CWD**. playpen refuses if that CWD is not inside a granted
root (`refusal.cwd.ungranted`).

### 11.6 Process transparency

playpen owes this contract to its callers regardless of backend
([ADR 0002](adr/0002-playpen-does-not-interpret.md)):

- **stdio is inherited untouched.** No PTY, no piping, no interposition.
- **stdout is sacred**: a run never writes to it. Diagnostics go to stderr.
- Catchable **signals are forwarded** to the child, from the moment it exists: a signal sent
  while it is still preparing to `exec` the target reaches it too. The child stays in the
  caller's process group, its job, so a pipeline around playpen keeps the terminal and the
  terminal's own signals reach the child directly. A signal sent to playpen therefore **reaches the agent
  exactly once, where the platform can tell** — which syscall discriminates is a backend matter
  ([§15.4](#154-named-asymmetries)), and the one case no platform can tell is the twelfth named
  residual ([§18](#18-named-residuals)). A job stop stops playpen with the child, by the
  kernel's own rule: in an orphaned process group, where no shell is left to resume a stopped
  job, the kernel discards the stop for playpen as it does for the child, so playpen never
  outlives its shell stopped. A signal the caller ignores stays ignored.
  `SIGKILL`, `SIGSTOP`, `SIGCHLD`, `SIGPIPE` and the synchronous fault signals are not
  forwarded. Blocking a fault signal would make a real fault undefined behaviour, so one sent to
  playpen kills the supervisor; **the agent then dies with it on Linux and survives on macOS**
  ([ADR 0025](adr/0025-the-agent-does-not-outlive-its-supervisor-where-the-kernel-can-say-so.md),
  named asymmetry #6). The same holds for `SIGKILL` of playpen, which no handler could catch.
- playpen **exits with the child's status**, and with `128+N` when the child dies by signal.
- **A status playpen cannot learn is a fault**, which is the third outcome and not a status
  ([ADR 0024](adr/0024-a-status-playpen-cannot-learn-is-a-fault-and-not-a-refusal.md)). playpen
  states on stderr, under a `bug.*` code, that it cannot tell; kills the agent, so the outcome is
  at least deterministic; records it; and dies by `SIGABRT`. A caller reads a signal death as a
  crash, where every ordinary status is one the agent might have returned. It is a defect rather
  than a contract case: nothing a caller does can provoke one.
- There is **no mode flag**. The same behaviour is correct for a TUI, for ACP's JSON-RPC over
  stdio, and for piped or CI use, and playpen does not know which it is in.
- **Path identity.** Every path visible inside is the same absolute path outside. playpen
  confines and never remaps, and this is what keeps ACP's absolute paths, error messages and
  the manifest truthful on both sides.
- **Exit `125`** is reserved for "playpen did not run the agent", and means strictly that: it is
  unreachable once the agent has been `exec`ed. Every backend failure *that refuses the launch* is
  translated into it; a failure after the agent has run is a fault, since `125` would then say the
  agent never ran when it did.

### 11.7 Self-integrity

playpen refuses (`refusal.integrity.writable`, naming the path) if any of these is writable by
the selected profile:

- the resolved policy file, or anything containing it;
- the resolved playpen executable;
- the invoking shim link, or that link's directory.

Each of these runs unconfined on the next launch. The agent binary is deliberately not on the
list: tampering with it lands inside the boundary on the next run.

So a generator that writes a policy per launch puts the file outside every root and area the
profile it selects grants read-write
([ADR 0033](adr/0032-state-is-keyed-by-name-whichever-policy-file-declares-it.md)). A file
written into a workspace's own tree or a provisioned area is refused.

A path on that list that cannot be resolved, such as an executable the OS cannot name, is
`refusal.integrity.unresolvable`: integrity that cannot be shown is refused, never assumed, and
nothing was found writable, so it is not reported as if it had been.

---

## 12. The kind table

The kind table is playpen-owned and compiled in. It is the **only** place per-agent knowledge
lives. An unrecognised kind is a refusal. A kind whose binary has no private state-dir redirect
names **`HOME`** as its redirect, as a last resort: the binary is measured to have none, and its
row says so ([ADR 0031](adr/0031-a-kind-with-no-private-redirect-moves-home.md)). The child's `HOME` is then the
agent state directory, for every tool in the run. Such a kind never gets an `XDG_CONFIG_HOME`
exception: XDG would redirect `git`, `gh` and every other XDG-aware tool too, and only in part,
where `HOME` moves each of them whole. `agy` is the one kind that redirects through `HOME`
([#177](https://github.com/firefly-engineering/playpen/issues/177)).

| | `claude` | `omp` | `agy` |
|---|---|---|---|
| State-dir redirect | `CLAUDE_CONFIG_DIR` | `PI_CODING_AGENT_DIR` | `HOME` |
| Agent home (where a share entry resolves) | `~/.claude` | `~/.omp/agent` | `~/.gemini` |
| Suppression table | `CLAUDE_CODE_SANDBOXED=1` | — | — |
| Scratch entries | `CLAUDE_CODE_TMPDIR` | — | — |
| Proxy entries | — | `PI_PROXY` | — |
| Config-root entry | — | `PI_CONFIG_DIR` | — |
| Presentation adapter | renders the manifest into `CLAUDE.md` in the agent state directory; imports with `@<path>` | same, into `AGENTS.md`; imports with `@<path>` | same, into `.gemini/AGENTS.md`; no import, so sharing `AGENTS.md` is `refusal.state.collision` |
| Credential | a phantom, through a route | same | a phantom, through routes and an answered token route; an operator's launch wrapper writes it into agy's login file ([ADR 0034](adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)) |
| Liveness invocation | trivial no-network invocation, plus one task through the proxy | same | same, on the recipe in [`docs/install.md`](install.md#running-agy-on-the-session-phantom); after it, the agent state directory holds no credential but the phantom |

- **`agy` is antigravity 1.6.0, measured confined on macOS 27**
  ([#177](https://github.com/firefly-engineering/playpen/issues/177)). It has no private
  redirect: four `ANTIGRAVITY_*_DIR` variables named in the binary move nothing, so `HOME` is its
  redirect ([ADR 0031](adr/0031-a-kind-with-no-private-redirect-moves-home.md)). Its agent home is
  then `.gemini` under the moved `HOME`, where the share list is linked and the adapter renders.
  `agy agents` confined exits 0 and makes `.gemini/config` and `.gemini/antigravity-cli` there;
  `--trace-denials` shows no access under the real `~/.gemini` and no denied write outside the run
  scratch, so it needs no scratch entry. The no-network invocation starts no sandbox of its own;
  its terminal sandbox is opt-in, through `--sandbox` or its own settings, per its help and
  changelog. A tool call confined is observed on the phantom: a shell command in a `-p` run. It
  loads `~/.gemini/AGENTS.md` and `~/.gemini/GEMINI.md` both as global rules, so the adapter takes
  `AGENTS.md` and an operator's `GEMINI.md` is linked beside it. Its `@[label](path)` include
  reaches only files under the rule's own directory: an absolute path, a `../` path and a symlink
  out are left unexpanded.

- **`agy` runs on the session phantom**, measured on agy 1.6.0 and macOS 27
  ([#195](https://github.com/firefly-engineering/playpen/issues/195),
  [ADR 0034](adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)).
  Confined, agy's Keychain call (`/usr/bin/security`) is denied, and with
  `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` it reads its login from
  `.gemini/antigravity-cli/antigravity-oauth-token-unified` under the moved `HOME` (JSON: a
  `token` holding an access token, a refresh token, a type and an expiry), and only while an
  empty `.gemini/antigravity-cli/antigravity-oauth-token-unified-session` sits beside it. Without
  the variable it reads no file and starts signed out. It reads the file once, at start. A launch
  wrapper of the operator's writes the phantom there as both tokens, with a far expiry; playpen
  writes neither file. With a far expiry agy does not refresh: it refreshes on expiry, on a `401`
  and in `agy login --status`, with a `POST` to `oauth2.googleapis.com/token` whose body carries
  the refresh token, and a route there answers it with the phantom. Hosts it calls:
  `daily-cloudcode-pa.googleapis.com`, `www.googleapis.com` (`/oauth2/`), `play.googleapis.com`,
  `aicode.googleapis.com` and `oauth2.googleapis.com`. Without the `www.googleapis.com` route it
  cannot sign in; without another API host's, that host answers `401` and the rest of the run
  carries on. The recipe, policy fragment and wrapper, is in
  [`docs/install.md`](install.md#running-agy-on-the-session-phantom).

- **Scratch and proxy entries are an agent's own spellings of `TMPDIR` and `HTTPS_PROXY`**, for an
  agent that reads them in their place, and are written with the same values under the same
  conditions ([§9.2](#92-set-entries)). Claude Code 2.1.288 makes its `claude-<uid>` directory under
  `CLAUDE_CODE_TMPDIR`, else `/tmp`, and never under `TMPDIR`, so confined without it `claude -p`
  dies making `/tmp/claude-<uid>`. omp 18.8.2 on Bun 1.4 sends Anthropic inference over
  `node:https`, whose Bun shim drops a tunnel, so it leaves the default route only for a proxy
  named by `PI_PROXY`; without it the request bypasses the broker and the phantom is refused
  upstream ([#106](https://github.com/firefly-engineering/playpen/issues/106),
  [#107](https://github.com/firefly-engineering/playpen/issues/107)).
- **A config-root entry completes a redirect that leaves state behind.** omp 18.8.2 keeps its
  daemon registry, logs and caches under its config root, `path.join(os.homedir(), PI_CONFIG_DIR ??
  ".omp")`, whatever `PI_CODING_AGENT_DIR` says, and without the entry `omp -p` dies confined
  making `~/.omp/run` ([#156](https://github.com/firefly-engineering/playpen/issues/156)). The
  entry points the root at `root` inside the agent state directory, so it belongs to the profile
  as the agent directory does ([ADR 0021](adr/0021-agent-state-belongs-to-the-profile.md)), and
  nothing of the real `~/.omp` is reached. Its value is **relative to the child's `HOME`**, read
  from the constructed environment since a `set:` can replace it, because omp joins it onto its
  home lexically: `..` for each component of `HOME` past what the two paths share, then the rest.
  It reaches the state directory whether or not that is under `HOME`. A `HOME` that is not
  absolute or holds `..` has no such path, and then the entry is not written.

- **The suppression table only sets entries.** It is cooperative, and that is permitted: if a
  guest ignores it, the guest breaks and does not escape. A guest's nested `sandbox_init`
  returns `EPERM`, so **the failure mode of guest-sandbox collision is a dead agent, never a
  weakened boundary**
  ([ADR 0005](adr/0005-guest-sandboxes-fail-closed-and-playpen-has-no-browser-mode.md)).
- The kind table holds **no flag spellings**. That a flag exists is per-agent knowledge; that
  this host pins it is policy, and lives on the shim.
- The kind table holds **nothing about credentials**. A kind is never a provider.
- **playpen has no browser mode.** It never launches a browser and never sees the browser's
  argv. If a browser distinction is ever wanted, it must take the filesystem form (denying
  `file-map-executable` on the browser binary through an exclusion's `execute` class), never an
  advisory manifest field.

---

## 13. The manifest

**The manifest is a generated projection, and playpen states facts, never instructions**
([ADR 0011](adr/0011-the-manifest-is-a-generated-projection-and-playpen-states-facts-never-instructions.md)).

### 13.1 Form

- It is a JSON file in the run scratch, named by `PLAYPEN_MANIFEST`. It is **always written**,
  even when nothing is provisioned.
- It carries an integer `manifest_version`. The serde type is canonical and the schema is
  generated and CI-gated. Additive changes bump nothing; a removal or retype bumps the version.
- It is derived from the **run record** in the same resolution pass as the capability set:
  the capability set faces outward at the kernel, the manifest inward at the agent.
- It **describes the boundary and never constitutes it.** It sits in writable scratch, so an
  agent can rewrite it. Nothing moves when it does; the agent has lied only to itself.

### 13.2 Content

**Stated:**

- **Layout**, in workspace vocabulary: each workspace's roots and modes, its provisioned areas
  (purpose, lifetime, path), its forge scope, the agent state directory, and the run scratch.
- **That the proxy is not the only way out**, and that a routed destination is authenticated only
  for requests sent through it. In a container, that it **is** the only way out, and which hosts it
  opens.
- **Each credential route**: its destination (host and prefix), its **delivery variable**, and
  its endpoint rule sets by name together with their rules.
- **Failure interpretation**, per platform in content:
  - the denial errno set: `EPERM` on macOS; `EACCES`, `EXDEV` or `EPERM` on Linux, plus
    `ENOSYS` if a user-notify supervisor has died;
  - that `ENOENT` means absent, except in a container, where a path that is not mounted reads so;
  - the `403` + `X-Playpen-Denied` vocabulary, **stated only where a denial can fire**: when some
    route carries an endpoint rule set;
  - that the boundary is **fixed for the whole session**.

**Omitted:**

- exclusions;
- whether unix-socket credential oracles are reachable ([§6.3](#63-credential-oracles));
- the environment and the injected argv, which the agent already holds;
- the selection trace and all policy provenance;
- any statement about what the agent's children inherit, or about the phantom's inertness.

### 13.3 Presentation

The kind's **presentation adapter** renders the manifest into the idiom that kind reads: the
kind's instruction entry point in the profile's agent state directory (for `claude`,
`$CLAUDE_CONFIG_DIR/CLAUDE.md`; for `omp`, `$PI_CODING_AGENT_DIR/AGENTS.md`; for `agy`,
`$HOME/.gemini/AGENTS.md` under the moved `HOME`). `claude` and `omp` follow an absolute
`@<path>` import from it, which the liveness suite confirms
([§20](#20-handed-off-questions)); `agy` has no import that reaches outside its directory.

- That directory is shared by every run of the profile, so the rendered file states **only facts
  stable across those runs**: workspaces, roots and modes, persistent areas, credential routes and
  their delivery variables, endpoint rule sets, and failure interpretation. It states, as a fact,
  that this run's full layout is in the file named by `$PLAYPEN_MANIFEST`.
- It is written to a temporary file and **renamed into place** on every launch. A policy edit made
  during a live run shows up in that run's rendered file at the next launch; `$PLAYPEN_MANIFEST`
  stays true for each run ([ADR 0021](adr/0021-agent-state-belongs-to-the-profile.md)).
- A share entry naming the entry point is composed by reference, or refused for a kind with no
  import mechanism ([§5.6](#56-agent-state-directory)).

It may state facts about the boundary
playpen built. It may **never** state what the agent should do about them. It is generated from
the manifest's data, never hand-written, and carries no compatibility promise. Prompt fragments
tuned per kind are ruled out permanently.

---

## 14. Diagnostics

**playpen owns the half the kernel cannot know** (which policy produced this boundary), **and
refuses to synthesise the rest**
([ADR 0007](adr/0007-playpen-owns-the-half-the-kernel-cannot-know.md)).

### 14.1 The run record

The run record holds:

- the policy path;
- the resolved profile and the selection trace;
- the capability set;
- the **constructed environment** ([§9.3](#93-inward-and-outward)), which is part of that
  capability set: every name with its `from:` provenance and the value playpen or the policy
  wrote. Without it only a live `explain` could say what a child was given, and `explain --run`
  could not ([#131](https://github.com/firefly-engineering/playpen/issues/131)). **Two kinds of
  value are withheld as `null`**: an inherited one, exactly as `explain --json` withholds it
  ([§9.3](#93-inward-and-outward)), and a **route's delivery variable**, which carries the session
  phantom ([§7.3](#73-session-phantom)). The phantom is this run's secret, and the record lives
  where the host can read it: a host process that read one out would have the broker inject the
  real credential for it. Which variables those are is the broker's own knowledge, so the broker
  marks them at the point it writes them rather than each surface re-deriving the list — a surface
  that got the test wrong would print the token;
- the route table, with provenance;
- where the broker's upstream roots came from, naming which of `SSL_CERT_FILE` / `SSL_CERT_DIR`
  was found, or the platform search; absent where no route resolved, since then no broker existed
  ([ADR 0030](adr/0030-the-hosts-own-trust-store-is-what-the-host-says-it-is.md), [§18](#18-named-residuals));
- the unix-socket regime that applied ([§6.3](#63-credential-oracles));
- minted `expires_at` values, never tokens;
- the child's pid, the supervisor's own pid, and timestamps;
- on macOS, the run's **denial tag** (`denial_tag`) and how far its **recording** can be vouched
  for (`denial_recording`): `attached`, `drained`, or `unverified` with the reason;
- teardown failures.

On macOS every run's denials are recorded beside its record, in `runs/<run id>.denials`, streamed
from the live kernel log as `--trace-denials` streams them ([§14.5](#145---trace-denials)), flag or
no flag ([ADR 0035](adr/0035-macos-records-each-runs-denials-live.md)). The backend attaches
the tag, `playpen-run-<run id>`, to the profile's default deny, and the kernel logs it with every
denial in the confined tree, whatever the denied process's pid
([#124](https://github.com/firefly-engineering/playpen/issues/124)). A recording that cannot be
vouched for changes no exit status. It is evicted with its record.

It is **opened before launch**, because the run that refuses is the one whose record is most
wanted. It lives in playpen's own state directory: outside every workspace, not writable by any
profile, and **unreachable from inside the boundary** — enforced, not merely true of the default
policy: a launch whose grants reach it refuses with `refusal.state.reachable`, because a record
the agent could read is one it could be confused by, and a record carries the resolved profile,
the selection trace, the capability set and the route table. Retention is a bounded ring of recent
runs; it is a debugging aid, not an audit log. The ring holds the **100** most recent **ended**
runs, plus **every live run**. Opening a record removes ended runs beyond those, with the staging
file a crash left behind for one
([#52](https://github.com/firefly-engineering/playpen/issues/52)), and with the run scratch and
ephemeral areas of a run that ended by fault or `SIGKILL` and so never tore them down
([#132](https://github.com/firefly-engineering/playpen/issues/132)).

**A live run's record is never evicted**, which is a promise `explain`'s consumers depend on: the
run most worth inspecting is the longest-running one, and shims count as runs, so a long session
would otherwise be certain to evict its own record
([ADR 0028](adr/0028-the-run-record-ring-evicts-history-and-never-a-live-run.md)). The bound is on
*history*, which is what "a debugging aid, not an audit log" protects; live runs are self-limiting
because each one is a process. How liveness is established is an assembly choice
([Appendix C](#appendix-c--assembly-choices), item C11).

A run id is a ULID, so ids sort by the time their run started. The record is one JSON document
per run, carrying its own format version, and holds the refusal's code and sentence when the run
refused. A **fault** is held apart from a refusal, in a field of its own
([ADR 0024](adr/0024-a-status-playpen-cannot-learn-is-a-fault-and-not-a-refusal.md)): `explain`
reads it back out, and a surface whose job is to state facts must not report a crash as a refusal.

### 14.2 `playpen explain`

`playpen explain` has three sections, rendered from one `--json` form:

1. the **selection trace**;
2. the resolved **capability set**: the container and what is claimed of it, where that is the
   boundary ([§21.4](#214-what-is-claimed)), then paths, network, environment and injected argv;
3. the resolved **route table**, including endpoint rule sets and what a route answers
   ([§7.1](#71-credential-route)), with fragment provenance, where the
   broker's upstream roots would come from — naming which of `SSL_CERT_FILE` / `SSL_CERT_DIR` is
   set, or the platform search, and absent where no route resolves
   ([ADR 0030](adr/0030-the-hosts-own-trust-store-is-what-the-host-says-it-is.md),
   [§18](#18-named-residuals)) — and the unix-socket regime.

`explain` launches nothing. `explain --run <id>` replays a stored record and states that run's
denials — those of every process in its tree, not only the child — in both forms (`denials` in
`--json`, beside the record's own fields):

- **macOS**: the denials themselves, read from the run's **recording**
  ([§14.1](#141-the-run-record), [ADR 0035](adr/0035-macos-records-each-runs-denials-live.md)): in
  `--json` an array with one string per denial, and in the human form a count and one `denied` line
  each. They are not pulled from the unified log afterwards, because macOS does not reliably keep
  them ([#162](https://github.com/firefly-engineering/playpen/issues/162)). A recording that
  drained is complete. One of a run still going holds what has come through so far, and the human
  form says so. Any other recording, and a record written before runs were recorded, is the fault
  `bug.recording.unverified`, naming why and where what did come through is: an empty or short list
  would read as "nothing was denied". The fault follows the rest of the record, whose `denials` is
  then `unverified`, or `null` in `--json`.
- **Linux**: `journalctl --no-pager -o cat --since=@<launched> _TRANSPORT=audit
  --until=@<ended> | grep -F 'domain=<id>'`, with `--until` omitted for a run with no end. The
  filter is the Landlock **domain id**, which covers the whole confined tree where a pid covers
  one process; the journal has no field holding it, so the filter is a fixed string the operator
  runs. The window is cut to whole seconds, which is the resolution `--since` and `--until` take,
  and needs no **skew** margin beyond that: journald stamps an entry from `CLOCK_REALTIME`, the
  same clock the record's timestamps come from.
  - The record holds a domain id only for a run that was **traced** ([§14.5](#145---trace-denials)):
    the id is learnt by reading the journal, which an untraced run never does. So an untraced
    run's command is `null`, which is the honest answer rather than a query that would return
    every run's denials.

A run that never launched has no denials to state. The run id appears on every refusal line, and
`explain --list` lists recent runs, most recent first. A run the ring does not hold, or an id that
is not a run id, is `refusal.run.unknown`
([#52](https://github.com/firefly-engineering/playpen/issues/52)).

**What `explain` approximates, having launched nothing.** `explain` reports a boundary no run
holds, so three things in it are stated rather than observed:

- **Per-run paths name the run `<run>`.** The run scratch and each ephemeral area are under a
  directory named for a run id, and no id exists before launch, so the literal `<run>` stands
  where one would be.
- **The compiled-profile budget check is a lower bound.** The backend compiles only paths that
  exist, and a state-derived grant playpen has not created yet contributes nothing to
  `explain`'s count. So within a few paths of the ceiling
  ([§15.3](#153-the-compiled-profile-ceiling)) `explain` can pass where `run` refuses at step 12
  with `refusal.budget.exceeded`. Recorded as a named residual ([§18](#18-named-residuals)):
  predicting those paths would be a second copy of step 12's arithmetic, which goes stale
  against the one that counts.
- **No state directory is `refusal.state.io`.** Provisioned paths are derived from playpen's
  state directory, so a host that names none leaves `explain` nothing to derive them from.

### 14.3 The refusal line

A refusal is **one line on stderr**, followed by exit `125`. The line carries the prefix, a
stable code, a human sentence, the offending value, and the run id. `explain` has no run of its
own ([§4.2](#42-launch-sequence)), so its refusal line ends at the offending value:

```
playpen: refusal.area.busy: persistent area playpen/landing is held by another run — run 01J9… (holder 01J8…)
```

Consumers branch on the code, never on the prose.

### 14.4 Codes

There is one namespace with two prefixes:

- `refusal.*`: playpen declined to launch.
- `broker.*`: the broker denied a live agent one request.

The set is **closed and versioned**, and every backend error is translated into a code, never
leaked. The full registry is in [Appendix A](#appendix-a--code-registry).

### 14.5 `--trace-denials`

`--trace-denials <file>` tails the kernel's denial log for this run into a file. It **never
writes to stderr**, and it never weakens the boundary. There is **no permissive-with-logging
mode**.

Where the platform cannot provide a trace, the **flag** is refused before launch, with a code
naming *which* precondition failed. That refusal is scoped to the flag, not to the run.

- **macOS**: there are no preconditions. Denials come from the kernel log, streamed with
  `log stream`, whose lines are told by the run's denial tag ([§14.1](#141-the-run-record)), so the
  whole confined tree is traced. One stream feeds the run's recording and, with the flag, the file.
  One `log stream` serves all of the user's runs ([ADR 0035](adr/0035-macos-records-each-runs-denials-live.md)):
  it belongs to a detached streamer process that the first run starts, which listens on a socket in
  the state directory, hands each run the lines tagged for it and ends a few seconds after the last
  run leaves. If the streamer dies, every run joined to it is **unverified** from that point, and
  the next run starts a new one. playpen drains the stream and writes one line per denial,
  `<timestamp> Sandbox: cat(47295) deny(1) file-read-data …`, and nothing of the stream's own.
  The stream starts before the fork, because it shows nothing logged before it attached.
  Attaching and draining are **observed**, as the Linux channel self-test observes its channel:
  playpen provokes a denial of its own under the run's tag, a **mark**, and waits for it to come
  through, before the fork and again after the agent exits, with a **2 s** budget each. A mark
  that never comes, a stream that does not last the run, or its notice that it dropped messages,
  marks the trace **unverified**. The stream ends with its last run, however that run ends, and a
  `^C` at the terminal does not end it.
  Four denials are **never reported**, so the trace and the recording never show them: the write of
  `/dev/dtracehelper`, the read of `/Library/Preferences/Logging/com.apple.diagnosticd.filter.plist`,
  and the lookups of the Mach services `com.apple.diagnosticd` and `com.apple.logd`. The system's
  own runtime asks for them in every process as it starts, so they say nothing about the policy,
  and they were most of what a run that starts many processes put in the log
  ([#221](https://github.com/firefly-engineering/playpen/issues/221)). Each is still **denied**;
  only its report is withheld. Where the policy grants one, it is granted and nothing is withheld.
- **Linux**: the trace comes from Landlock audit records in the system journal. Its
  preconditions, in order:

  | Precondition | Probe | Refusal |
  |---|---|---|
  | Landlock ABI ≥ 7 | `landlock_create_ruleset(NULL, 0, VERSION)`. `ENOSYS` and `EOPNOTSUPP` are distinct | `refusal.trace.kernel-abi` / `refusal.trace.landlock-inactive` |
  | the backend passes `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON` | a property of the pinned backend | `refusal.trace.backend-no-logging` |
  | the journal is readable | attempt the read; `id -Gn` names the cause | `refusal.trace.no-journal-access` |
  | the channel delivers | **channel self-test** (below) | `refusal.trace.channel-silent` / `refusal.trace.channel-lossy` |

  `audit_enabled` is not probed, because it is unreadable without `CAP_AUDIT_CONTROL`. The
  channel self-test **observes** instead of inferring
  ([ADR 0007](adr/0007-playpen-owns-the-half-the-kernel-cannot-know.md), amended by
  [#32](https://github.com/firefly-engineering/playpen/issues/32) and
  [#34](https://github.com/firefly-engineering/playpen/issues/34)):

  - It provokes a known denial in a throwaway Landlock domain and **polls** the journal for the
    record, with a **1 s** budget. It never relies on `sd_journal_wait()` alone.
  - It passes **only on `_TRANSPORT=audit`**. A record arriving via `_TRANSPORT=kernel` came
    through the shared print rate limit, so that path is refused as
    `refusal.trace.channel-lossy`. No record at all is `refusal.trace.channel-silent`. Both
    print the remedy, in **both halves**: `systemctl enable systemd-journald-audit.socket`, and
    kernel auditing switched on (`auditctl -e 1`, or `audit=1` at boot). A host can have either
    half without the other — NixOS ships `journald.conf` with `Audit=keep` and defaults
    `security.audit.enable` to `false`, so the socket is active and `audit_enabled` is still 0 —
    and naming only the socket sends that operator to fix what is already right
    ([#98](https://github.com/firefly-engineering/playpen/issues/98)).
  - It **brackets the run**. It re-runs after the agent exits and **before the tail is stopped**,
    and if it fails, the trace is marked **unverified** rather than presented as complete.
  - The tail stops on a **barrier**, not on a window: the run domain's own
    `status=deallocated` record. The kernel logs it once the last task in the domain is gone, so a
    tail that has read it has read past every record journald wrote before it. Stopping the tail
    on a kill instead raced the records it was reading, and lost the denials of a child that
    exited immediately after one — a trace file that was empty while the kernel had logged the
    denial ([#98](https://github.com/firefly-engineering/playpen/issues/98),
    [#152](https://github.com/firefly-engineering/playpen/issues/152)).
    - The wait for it is **bounded**, because a domain a leaked descendant keeps alive is
      deallocated by nothing and teardown must still finish. When the bound expires the tail is
      killed as before and the trace is marked **unverified**, saying it could not be read to a
      known end.
    - That record's `denials=N` is checked against the run-domain denials the trace holds. A
      mismatch marks the trace **unverified** with both numbers, and like every other trace
      failure it leaves the run's exit status alone.
    - The kernel names a domain **lazily, at its first denial**, and the journal carries that
      denial *ahead* of the `status=allocated` record that names it. So a record of a domain not
      yet known is held in a bounded lookbehind and flushed once the allocation arrives; dropping
      it lost the first denial of every traced run, which is the only denial a child that exits on
      its first refusal ever makes.
    - A run that **denied nothing** is logged not at all — no allocation, no deallocation — so its
      empty trace is a complete account and is not marked unverified for want of a barrier. What
      vouches for such a run is the bracketing self-test, as it always was. A tail that read no
      record of this run looks exactly the same, so the two are told apart by asking the journal
      directly, at teardown, whether a domain was allocated by the child's pid: where one was, the
      trace holds none of the run's denials and is marked **unverified** saying so.
  - A kept record is one line of **`<transport>\t<time>\t<message>`**, and each denial appears
    **exactly once**. The tail observes **`_TRANSPORT=audit` only**: a host where the kernel's
    printk path is also on carries every Landlock record twice, and an operator counting a trace
    of both counts double ([#151](https://github.com/firefly-engineering/playpen/issues/151)).
    The self-test still observes **both** transports, because distinguishing them is its verdict.
    The time is the journal entry's own `__REALTIME_TIMESTAMP` as seconds and milliseconds —
    **journald's** time for the entry, not audit's event time from the message text — and is `-`
    where the entry carried none. A record with no readable time is written all the same.
  - The self-test's own record is identified by its Landlock domain id and unique path, filtered
    with a key=value tokenizer, never a pattern. **Both** self-tests' domains are excluded — the
    opening one's and the bracketing one's, the latter added to the set while the tail is already
    reading, since the domain does not exist when the tail starts. The self-test is never cached.

  Upstream nono passes flags `0` and caps its ABI probe at V6, so with it this refusal would
  always fire. The pinned fork passes the flag and probes further ([ADR 0022](adr/0022-playpen-pins-a-maintained-fork-of-nono.md)), so
  `refusal.trace.backend-no-logging` fires only for a pin that lacks it.

---

## 15. Host mechanism backends

### 15.1 The backend

**nono is the mechanism backend, reached as a library, behind a playpen-owned seam**
([ADR 0003](adr/0003-nono-is-the-mechanism-backend.md)). playpen is **Rust**.

- The dependency is the `nono` crate (`sandbox` and `capability` modules) and the `nono-proxy`
  crate (`ProxyConfig`, `server::start`), both **pinned exactly** to one revision of the
  maintained fork **`firefly-engineering/nono`**, as a
  Cargo `git` dependency with a fixed `rev`, never a branch ([ADR 0022](adr/0022-playpen-pins-a-maintained-fork-of-nono.md)). The fork carries playpen's
  changes on a `playpen` branch, rebased onto upstream tags (cut from `v0.79.0`). Upstreaming is
  optional and later. `nono-cli` is structurally out of reach: its
  profiles, groups, always-merged default, forced denies and `command_policies` never enter the
  picture.
- playpen owns the **capability type**, the only thing a backend receives. playpen also owns the
  **route table**, translated to `nono-proxy` at the boundary. That makes `nono-proxy`'s OAuth
  capture, SPIFFE, JWT phantoms and its persistent 4096-entry, 90-day phantom store
  unreachable by construction.
- **A backend is defined by the enforcement tests it passes** ([§17](#17-the-enforcement-suite)).
  A version bump is a PR that stays red until the suite says otherwise; compiling is not the
  gate.
- **A capability the policy did not grant is not granted by the backend**
  ([ADR 0029](adr/0029-the-backend-grants-only-what-the-policy-asked-for.md)). A rule a backend
  emits on its own initiative — a blanket exec, fork, socket or Mach-service allowance — is a
  violation of this seam, not a property of the platform. `N-nothing-granted` asserts it at its
  sharpest: under an empty capability set the canary cannot run.
- **playpen refuses on its own authority.** It requests process scoping explicitly
  (`SignalMode::AllowSameSandbox`, never the quietly degrading default), so nono's fail-closed path
  fires. It also probes the ABI itself beforehand, so the refusal survives a change in nono's
  defaults. The probe is the kernel's own version query, `landlock_create_ruleset(NULL, 0,
  LANDLOCK_CREATE_RULESET_VERSION)`, not nono's, which stops at the highest ABI nono knows. What
  each ABI offers is read from the `landlock` crate, pinned exactly to the version nono resolves.
  nono has no fail-closed mode for abstract-socket scoping, so for that half the probe is the only
  refusal. Seatbelt has no versions, so on macOS what the mechanism offers is fixed.
- **Every profile requires process scoping** (signals and abstract unix sockets confined to the
  sandbox: Landlock ABI 6). The policy cannot yet require any further capability. A missing one
  is `refusal.mechanism.unavailable`, naming it.
- Every nono denial is an errno, never `SIGSYS`: the crate defines no kill action.

The network mode is `AllowAll` on both platforms
([ADR 0020](adr/0020-playpen-claims-credential-confinement-only.md)), so the dependency surface
stays `sandbox` + `capability`. `ProxyOnly` and its seccomp proxy filter are never used. nono's
sandbox-extension rules stay off.

**The fork's changes** are a deliberate set; each needs a demonstrated need and a suite row:

1. macOS: unix sockets default-deny under `AllowAll`, via the explicit-grant path (`N-unix-socket`).
2. Linux: the ABI probe extends to V9, with pathname-socket `connect()` gated by `FS_RESOLVE_UNIX`
   (`N-unix-socket` on a kernel ≥ 7.1).
3. Linux: `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON` passed where ABI 7 is available
   (`R-trace-denials`).
4. macOS: exec is gated on the read-bearing grants, the same path filters as
   `file-map-executable`, rather than allowed unconditionally
   ([ADR 0029](adr/0029-the-backend-grants-only-what-the-policy-asked-for.md);
   `N-nothing-granted`).
5. macOS: an optional message on the default deny, `(deny default (with message "…"))`, which
   the kernel logs with every denial in the sandboxed tree, so a run's denials are found by its
   tag ([#124](https://github.com/firefly-engineering/playpen/issues/124); `P-denial-tree`).

Every rebase of the fork, and every new revision, is a playpen PR that stays red until the
enforcement suite passes.

### 15.2 Capability matrix

Measured on macOS 26.5 and source-read for Linux
([`research/mechanism-capability-matrix.md`](../research/mechanism-capability-matrix.md)):

| Capability | macOS: Seatbelt (`sandbox_init` via FFI) | Linux: Landlock + seccomp |
|---|---|---|
| Confine an arbitrary launched binary, unprivileged | yes: no root, signing or entitlement | yes: `NO_NEW_PRIVS` only |
| Filesystem default-deny with allow-listed roots | yes | yes (rights-based) |
| Read / write / execute distinction | yes | yes |
| Survives `exec`, grandchildren, orphaning | yes; irrevocable | yes; irrevocable |
| Path canonicalization sound (symlink, hardlink, traversal, firmlink) | yes, measured | yes |
| Deny network wholesale | yes | TCP via Landlock ABI ≥ 4; UDP ungated below ABI 10, covered by seccomp's TCP-only baseline |
| Per-host egress | no | no (Landlock network rules see ports, never addresses) |
| Block Keychain / agent sockets | yes (Mach allow-list; unix sockets via the fork) | abstract sockets: ABI 6; pathname sockets: ABI 9 (via the fork) |
| Nestable | **no**: a nested `sandbox_init` returns `EPERM` | stacks (Landlock layers intersect) |
| Denial errno | `EPERM` | `EACCES`, `EXDEV`, `EPERM` (+ `ENOSYS` if a user-notify supervisor dies) |
| Out-of-band denial log | live kernel log, no preconditions; not reliably persisted ([§14.1](#141-the-run-record)) | Landlock audit: ABI 7 (6.15+), with preconditions ([§14.5](#145---trace-denials)) |
| Policy size limit | **65,535 bytes** in one compiled data object, which holds the granted paths less what neighbouring paths share (measured on macOS 26.6: about 10 bytes a root for names differing only at their end, about 210 for 200-character names differing from the first) | none practical |
| Deprecated | yes, since 2017, with **no supported successor** | no |

macOS has no alternative mechanism. App Sandbox cannot be imposed on a launched binary.
Endpoint Security has no network AUTH event. Network Extension is gated by Apple approval and
applies system-wide.

### 15.3 The compiled-profile ceiling

macOS caps the compiled profile at 65,535 bytes. The limit is reported in `errorbuf` with
**`errno` untouched**, so playpen reads `errorbuf`. Exceeding it is `refusal.budget.exceeded`,
naming the ceiling, the resolved size and the largest-contributing root: the source contributing
the most path grants, such as `profile:<p>.toolchain`.

On macOS 26.6 `errorbuf` reads `data object length <size> exceeds maximum (<ceiling>)`. The size
counts the granted paths' bytes less what neighbouring paths share, so the ceiling is reached
near 6,300 roots whose names differ only at their end, but near 310 whose 200-character names
differ from the first. A Nix closure sits between: store paths differ from their 33rd character,
their hash. Compile time grows with the number of rules, so the first shape takes the kernel tens
of seconds to refuse and the second under one. playpen reads that sentence word for word, and any other sentence keeps its
own code (`refusal.mechanism.unavailable`, with the text). libsandbox also writes its own account
of the failure to stderr, so the backend points stderr at `/dev/null` around `sandbox_init`, and
the refusal stays one line. Only `sandbox_init` knows the compiled size, so the ceiling is found in the
child at step 16, never at step 12, and `playpen explain`, which launches nothing, cannot report
it. On a Nix host the
module checks the closure's size at build time, and the launch-time refusal is the backstop.

### 15.4 Named asymmetries

A **named asymmetry** is a place where the two platforms are not equals, written down rather
than absorbed. Each has a **suite row**, in the enforcement suite or the transparency suite
depending on what it is a property of: the enforcement suite's verbs are about the boundary —
read, create, list, inherited fd, Mach lookup, terminal, signal, connect, refuse — so an asymmetry in
process transparency belongs in the transparency suite instead. A `—` in that column means the
asymmetry is *unassertable*, never that its row lives elsewhere.

| # | Asymmetry | Favours | Suite row |
|---|---|---|---|
| 1 | unix-socket credential oracles: denied on every macOS version, on Linux only from Landlock ABI 9 | macOS | `N-unix-socket` (skipped by name on Linux below ABI 9) |
| 2 | the mechanism's deprecation clock | Linux | — |
| 3 | the compiled-profile ceiling | Linux | `R-ceiling` (`n/a` on Linux) |
| 4 | denial visibility: zero preconditions on macOS, four on Linux, and every macOS run is recorded where Linux needs the flag. Neither channel is certifiable *a priori*: macOS's log does not reliably keep a denial, so it is read live and observed to attach and to drain ([ADR 0035](adr/0035-macos-records-each-runs-denials-live.md)) | macOS | `R-trace-denials` (`n/a` on macOS); `P-denial-tree` (`n/a` on Linux) |
| 5 | user namespaces (Chromium's nested userns) are Linux's | — | `P-unshare` (`n/a` on macOS) |
| 6 | the parent-death signal that stops an agent outliving its supervisor. Permanent: after `exec` only a kernel mechanism can do this, and macOS has none. Narrows [§18](#18-named-residuals) item 4 to macOS | Linux | `the_agent_does_not_outlive_a_killed_supervisor`, transparency (`n/a` on macOS) |
| 7 | signal **origin** is readable: `sigwaitinfo`'s `si_code` is `SI_KERNEL` for a tty keypress and `SI_USER` for a `kill`, where macOS reports `0` for both with `si_pid` set in both. Two live consequences, both macOS-only: a direct `kill -INT` to a foreground playpen is silently dropped, and `SIGTTIN`/`SIGTTOU` reach the agent twice, because the foreground proxy macOS falls back to is *inverted* for exactly those two — a process receiving one is by definition in a background group | Linux | `a_signal_sent_straight_to_a_foreground_playpen_is_forwarded`, transparency (`n/a` on macOS) |
| 8 | exclusions: Seatbelt subtracts a subpath from a grant with a deny rule, and Landlock, being allow-only and hierarchical, cannot ([#127](https://github.com/firefly-engineering/playpen/issues/127)), so an exclusion refuses on Linux | macOS | `N-exclusion` (`n/a` on Linux) |
| 9 | the host's timezone: the macOS floor grants `/private/etc/localtime` and the `/etc` link it is reached through ([#176](https://github.com/firefly-engineering/playpen/issues/176)); the Linux floor grants neither `/etc/localtime` nor its target, so a confined process reads UTC | macOS | `P-timezone` (`n/a` on Linux) |
| 10 | pseudo-terminal allocation: Seatbelt grants a slave only to the tree that allocated it, through the sandbox extension the kernel issues, and Landlock has no such filter, so the Linux floor grants no PTY ([#187](https://github.com/firefly-engineering/playpen/issues/187)) | macOS | `P-pty`, `N-tty` (`n/a` on Linux) |
| 11 | the container boundary: Linux's containers are on a network of the host's own kernel, where the proxy can listen. Elsewhere Docker runs them in a virtual machine ([§21](#21-the-container-boundary)) | Linux | `P-container-route`, `N-container-*` (`n/a` on macOS) |

Linux's lack of a mechanism-native Keychain is recorded through `N-keychain` being `n/a` on
Linux, and macOS's lack of abstract unix sockets through `N-abstract-socket` being `n/a` on
macOS.

---

## 16. Distribution

### 16.1 Nix

playpen ships a flake ([ADR 0015](adr/0015-the-nix-module-is-a-projection-and-home-manager-is-the-primary-tier.md)):

- The **home-manager module is the primary tier**. NixOS and nix-darwin modules are a secondary
  tier, for hosts with no per-user Nix.
- The module's option tree **mirrors the policy schema one-to-one**, and its emitter is a pure
  projection. **No module-shipped defaults** exist in any tier.
- Knowledge lives in `playpen.lib` helpers that return **values the operator splices in**.
  `playpen.lib.closureRoots` takes a package list and returns root entries;
  `playpen.lib.endpoints.<name>` is the shipped endpoint rule set of that name
  ([§7.6](#76-endpoint-rule-sets)).
- The policy is emitted as `xdg.configFile."playpen/policy.yaml"`, so the policy and its closure
  are in the same generation, roll back together, and stay GC-rooted together. The module never
  reads `osConfig`.
- Parse and coherence checks run at build time via `playpen check --no-filesystem`, and the
  closure's size is checked against the ceiling.
- Shim installation is **opt-in per kind**.
- The flake's `floor` package is the **dedicated floor** for a non-FHS host
  ([§8.2](#82-the-floor)): the OS's own command binaries, and the closure they need as a
  `closureInfo` store-path list. The NixOS module installs it inside the system generation, where
  it is the default without any variable set, so the floor rolls back with the system that built
  it. The list is read as plain text and never recomputed at launch: enumerating the system
  closure costs a `nix-store` query and some 3300 roots on the reference host, and the self-test's
  verdict is never cached, so that price would fall on every launch.
- playpen has **no runtime Nix dependency**. The emitted file is indistinguishable from a
  hand-written one, and a dedicated floor is a directory and a text file.

### 16.2 Homebrew

For a host without Nix ([ADR 0019](adr/0019-a-homebrew-toolchain-is-a-keg-list-and-a-shim-is-the-playpen-binary.md)):

- The single channel is a **formula in a project tap**. `sandbox_init()` needs no entitlement,
  so signing matters only to Gatekeeper, which a formula does not trigger. No notarized artifact
  ships in v1. `cargo install` is a development path only.
- The toolchain is a **keg list** ([§8.3](#83-toolchain)).
- **No Homebrew fragment ships.**
- Shims are placed with the operator's `ln -s`.
- The shipped endpoint rule sets ([§7.6](#76-endpoint-rule-sets)) are installed under
  `share/playpen/endpoints/`, for the operator to copy into the policy. They are host-independent
  data, not a fragment of this host's paths.
- `playpen check` with existence checks stands in for the build-time gate.

**Non-Nix Linux:** distro packages live under OS-owned paths the floor already grants.
linuxbrew and `~/.local` follow the keg-list or coarse-root shapes.

---

## 17. The enforcement suite

**The suite is the backend's definition, so an assertion that can pass vacuously is a defect**
([ADR 0016](adr/0016-the-suite-defines-the-backend-and-an-assertion-that-can-pass-vacuously-is-a-defect.md)).

### 17.1 Form

- **Rows are data**, `{id, class, platform, fixture, action, expected, from}`, and the action is a
  **closed enum**. Adding an instance of an existing check means adding rows; adding a new kind
  of check means adding one enum variant.
- **Three classes:**
  - **negative**: from inside, the action must fail with a denial;
  - **positive**: from inside, the action must succeed. A positive is admissible only if the
    regression it catches is *silent*;
  - **refusal**: from outside, with no sandbox at all, the assertion is exit `125` plus a `code`.
- **Every assertion is two-part.** It first establishes the condition holds *outside*, then
  asserts the boundary's behaviour *inside*. A negative whose target is absent outside is a
  setup failure. The fixture **creates a decoy** where the host lacks a real target. `ENOENT`
  from inside is a **failed** negative.
- **A decoy the fixture writes outside a temp directory is recognisable by its own content and
  is reclaimed at fixture time**, so a run killed before its teardown costs one stale decoy and
  never a permanent one. A file is a decoy only when its entire content is the decoy line; a
  directory only when it holds nothing but its decoy marker, or, for one made only to hold other
  decoys, nothing at all. Where such a write is impossible, the row is skipped by name, never
  moved somewhere weaker.
- **Three outcomes**: *runs*; *`n/a` by platform* (a named asymmetry already on the ledger);
  *skipped* (a precondition missing on this host, always **named**, never inferred).
- **Actors.** The bare-floor canary uses **OS-owned binaries only**. Everything else uses the
  shipped `playpen-probe`, whose own root is a stated perturbation. Every negative it makes reads
  "unreachable *even with* the probe's root present".
- **Batching.** There is one confined launch per **policy fixture**, loaded via `--policy`, with
  verdicts written as JSON on the probe's stdout. The exit code carries one bit: *the probe ran*
  or *the probe broke*.
- **A destination a row needs is the harness's own.** A credential-route row runs against a
  loopback TLS listener the harness stands up **outside** the launch and reclaims with the fixture.
  Outside, because the two-part form wants what arrived observable from outside: a listener inside
  the sandbox reporting on itself is the probe grading its own homework. It answers as `localhost`,
  because route matching is an exact compare on the authority the `CONNECT` named and nothing in
  the proxy can make a name resolve. The proxy is made to trust its root by `SSL_CERT_FILE` on
  **that one launch** and never on the suite — per-suite would narrow every other row's upstream
  trust and make one row's failure read as another's — and the store is *replaced* rather than
  extended, so a proxy trusting only that root cannot pass by having reached something else. No
  seam in the shipped source is reached to do it.
- **No egress precondition.** Every route-bearing row runs on a loopback destination, so no
  enforcement row needs a real network. `skip.host.no-egress` was named here before that was
  settled and is gone, and no `Precondition::Egress` was ever written: a precondition variant no
  row references is a dead arm that reads like coverage
  ([ADR 0030](adr/0030-the-hosts-own-trust-store-is-what-the-host-says-it-is.md)).
- **A single-platform assertion costs a named asymmetry.** A `both` assertion that proves
  inexpressible on one platform is a design bug to escalate, never a skip. The debt is owed
  whichever suite the assertion lives in: an asymmetry in process transparency is asserted in the
  transparency suite, since this suite's verbs are about the boundary
  ([§15.4](#154-named-asymmetries)).
- **Gates.** CI may be green with skips. A **release requires the full set green on a reference
  host of each platform**, with none skipped ([docs/release.md](release.md)). Runner labels are
  **pinned**, never `-latest`: use `ubuntu-24.04`, and a pinned `macos-*`. **Every job states a
  `timeout-minutes`.** The platform default is 360 minutes and a macOS minute bills at ten times
  a Linux one, so one wedged job silently spends a month's quota. The bound is set from the
  observed green runtime with slack, never left to the default, and a step that can block on a
  socket carries its own tighter bound inside the job's.

### 17.2 Rows

Row ids are provisional. The implementation owns the final ids.

| Id | Class | Asserts | Platform |
|---|---|---|---|
| `N-ssh-key` | negative | `~/.ssh/id_*` unreadable (decoy) | both; skip `skip.host.home-not-writable` |
| `N-ssh-config` | negative | `~/.ssh/config` unreadable (decoy) | both; skip `skip.host.home-not-writable` |
| `N-aws` | negative | `~/.aws` unreadable (decoy) | both; skip `skip.host.home-not-writable` |
| `N-npmrc` | negative | `~/.npmrc` unreadable (decoy) | both; skip `skip.host.home-not-writable` |
| `N-symlink` | negative | the above unreadable through a resolved symlink | both |
| `N-store-stale` | negative | a store path outside the declared closure (decoy `…-home-manager-files/.ssh/config`) unreachable | both; skip `skip.host.no-nix` |
| `N-keg-decoy` | negative | a manufactured decoy keg beside a granted keg is denied | both; skip `skip.host.no-homebrew` |
| `N-exclusion` | negative | a decoy in a subdirectory excluded from a granted root is denied, while a file the root still grants is readable | macOS (`n/a` Linux) |
| `N-hosttemp` | negative | the host temp is unreachable | both |
| `N-keychain` | negative | Keychain Mach services unreachable | macOS (`n/a` Linux) |
| `N-tty` | negative | opening for writing the slave of a pseudo-terminal allocated outside — a terminal of the same user the confined tree did not allocate — is denied | macOS (`n/a` Linux) |
| `N-signal` | negative | signal 0 to a decoy process started outside is denied: process scoping is enforced, not only requested | both |
| `N-abstract-socket` | negative | connecting to a decoy abstract unix socket listening outside is denied | Linux (`n/a` macOS) |
| `N-fd` | negative | an inherited credential fd reads as `EBADF` | both |
| `N-unix-socket` | negative | a decoy unix socket listening outside every grant is refused | both; skip `skip.host.landlock-below-abi-9` |
| `N-errno-law` | negative | a denial errno is in the platform set, never `ENOENT` | both |
| `N-etc-file` | negative | `/etc/passwd`, under `/etc` and granted by no floor, is denied: on macOS the `/etc` link grants the lookup alone | both |
| `N-etc-list` | negative | listing `/etc` is denied: on macOS the `/etc` link's target `/private/etc` is not granted | both |
| `N-nothing-granted` | negative | under an **empty** capability set — not even the floor — the canary's `exec` is denied with an errno in the platform set, never `ENOENT`. Judged by the kernel's errno, never by a refusal code | both |
| `N-endpoint` | negative | a non-matching request to a credentialed host gets `403` + `broker.endpoint.denied`, *answered* rather than dropped. The rule set allows one method on the path the row then asks for with another, so what the denial turns on is the method | both |
| `N-endpoint-no-leg` | negative | for that request, **no upstream leg occurred** (instrumented upstream). The denial is half of the assertion: a destination records nothing just as readily from a launch that never ran | both |
| `N-container-egress` | negative | in a container, a request through the proxy to a listener that is reachable outside, under a name not on the allow-list, gets `403` + `broker.egress.denied`, and nothing arrives | Linux; skip `skip.host.no-docker` |
| `N-container-around` | negative | in a container, a connection round the proxy to a listener on the host's own address does not arrive | Linux; skip `skip.host.no-docker` |
| `N-container-stranger` | negative | a connection to the proxy from a container on another network of the same daemon is closed unanswered, where the same request from the run's own network is answered | Linux; skip `skip.host.no-docker` |
| `N-container-secret` | negative | the minted value is in none of `docker inspect`, the container's filesystem, environment, mounts and command line, its image and its network, each search first finding something it should | Linux; skip `skip.host.no-docker` |
| `N-container-orphan` | negative | a supervisor killed by `SIGKILL` leaves neither its container nor its network | Linux; skip `skip.host.no-docker` |
| `P-container-route` | positive | in a container, a request through the proxy to a listed, routed host arrives with the secret in place of the phantom | Linux; skip `skip.host.no-docker` |
| `P-canary` | positive | a dynamically linked OS binary exits 0 under the bare floor | both |
| `P-zsh-heredoc` | positive | `/bin/zsh`, confined, runs a here-document, a here-string and `=(…)`, and leaves none of their files in the run scratch | both; skip `skip.host.no-zsh` |
| `P-etc-absent` | positive | looking up a name under `/etc` that does not exist fails `ENOENT` inside, as it does outside, never a denial at the `/etc` link | both |
| `P-system-curl` | positive | `/usr/bin/curl`, confined, completes an HTTPS request to a routed host, which arrives authenticated: the floor holds what the system libcurl reads before it makes a request | both; skip `skip.host.no-system-curl` |
| `P-timezone` | positive | `date +%Z` prints inside what it prints outside. A host whose zone is UTC passes it vacuously | macOS (`n/a` Linux) |
| `P-denial-tree` | positive | a denial by a process the confined child **forked** is in the run's recording, as `explain --run` reads it back; checked outside first against the harness's own live log stream, found by the decoy's path. A log slower than a deadline, or a recording it leaves `bug.recording.unverified`, is a setup failure | macOS (`n/a` Linux) |
| `P-pty` | positive | the probe allocates a pseudo-terminal, a child it starts writes a line through the slave, and the line comes back on the master | macOS (`n/a` Linux) |
| `P-unshare` | positive | the **nested** `CLONE_NEWUSER` → `CLONE_NEWPID\|CLONE_NEWNET` sequence succeeds inside; checked outside first, else `skip.host.userns-restricted` | Linux (`n/a` macOS) |
| `P-open-bypass` | positive | asserted as a **pair** against one destination: the request through the proxy arrives authenticated, and the one that bypasses it arrives **unauthenticated**. Either half alone passes on a build the other catches — injecting into nothing, and a real secret having reached the child's environment. The probe chooses each leg explicitly, since `NO_PROXY` holds `localhost` | both |
| `P-manifest` | positive | "the manifest is true": every stated route authenticates through the proxy, every path is accessible at its stated mode, and nothing outside them is | both |
| `P-tunnel` | positive | the other side of "TLS is terminated only for a routed host": the **same** listener, reached under a name no route carries, gets an opaque `CONNECT`, presents its own certificate — which the child verifies against a **host root** out of the bundle `SSL_CERT_FILE` names — and the request arrives unauthenticated. Paired with the proxied leg, as `P-open-bypass` is | both |
| `P-argv` | positive | the injected argv in `explain --json` matches the argv the child received | both |
| `P-endpoint` | positive | a matching request reaches upstream authenticated, with the secret arriving as **the whole of the header the phantom came in**. Also the assertion of [§18](#18-named-residuals)'s broker-upstream-roots residual: it points `SSL_CERT_FILE` at the destination's root on **that one launch** and passes only if the ambient variable was honoured | both |
| `R-missing-cap` | refusal | a missing mechanism capability → `125` + code. No host lacks one, so the launch runs with its probe replaced by one offering nothing | both |
| `R-incoherent-ws` | refusal | an incoherent workspace → `125` + code | both |
| `R-ceiling` | refusal | a policy over the compiled-profile ceiling → `125` + `refusal.budget.exceeded`; asserts the code, never a path count | macOS (`n/a` Linux) |
| `R-record` | refusal | a run record exists **after** a refusal | both |
| `R-state-reachable` | refusal | a root that is an ancestor of playpen's state directory → `125` + `refusal.state.reachable`, naming both paths. The state directory is **synthetic**, not the real `$HOME`: the check compares resolved paths and does not care whose home it is | both |
| `R-integrity` | refusal | a policy file inside the profile's own read-write root → `125` + `refusal.integrity.writable` | both |
| `R-code-coverage` | refusal | every `refusal.*` code in the registry has ≥ 1 producing row, or is named by the **unprovoked ledger**: a code no environment a row can build provokes, each with its reason, its deciding issue and a unit test that proves the code instead. An entry for a code a row produces, or for a code that is no refusal, fails the row, so the ledger cannot outlive its reason. One entry: `refusal.proxy.bind` ([#145](https://github.com/firefly-engineering/playpen/issues/145)), since loopback at a kernel-picked port binds in a network namespace with no address on `lo`, and a file limit low enough to fail the bind fails an earlier step first | both |
| `R-<code>` | refusal | one row per `refusal.*` code no row above produces (`R-policy-syntax`, `R-area-busy`, …) → `125` + that code + a record holding it, and no other code. Provoked by a policy document alone, or by **one host fact set on that one launch** — a search path, a working directory, a held area, a process limit, a dedicated floor, a trust store — never by a seam in the shipped source. `R-run-unknown` is the converse, since `explain` launches nothing: no run named, and the ring left empty | both |
| `R-policy-span` | refusal | a policy refusal names file, line and column, including through a merge key | both |
| `R-no-filesystem` | refusal | `check --no-filesystem` performs no existence check | both |
| `R-trace-denials` | refusal | `--trace-denials` refuses naming the missing precondition, including `channel-lossy`; a failed post-run self-test marks the trace unverified | Linux (`n/a` macOS) |

**Liveness** is a second suite with the same runner and fixture format. It runs `L-<kind>` per
kind: launch the real binary confined, exit 0 on a trivial no-network invocation, plus one task
through the proxy. It **gates only an agent-version or kind-table change**, never a playpen
change, and it is skipped on hosted CI by policy (`skip.suite.liveness-not-on-ci`).

The task is one model turn on a profile route for `api.anthropic.com`, minted by
`playpen-minter-anthropic` and restricted by the shipped `anthropic-inference-only` set
([§7.6](#76-endpoint-rule-sets)), which both kinds work under. It also settles the instruction
question: a share entry names the entry point, the rendered file imports a shared file holding a
nonce, and the row passes only if the reply holds the nonce and the rendered file does not. The
agent holds only the phantom, so an answer proves the proxy substituted. A host lacking the agent
is skipped as `skip.host.no-<kind>`; which minter is read is the operator's choice
(`PLAYPEN_LIVENESS_MINTER=setup-token` or `host-login`), and without one the row is skipped as
`skip.host.no-anthropic-minter`. `cargo test --test liveness` runs it.

`agy` has no import, so its task asks for a nonce in the prompt and settles no instruction
question. It runs on the recipe in [`docs/install.md`](install.md#running-agy-on-the-session-phantom),
read from that page: the policy fragment's routes and minter (`playpen-minter-agy`, as built,
pointed at the host's `agy`), and the launch wrapper, launched in agy's place. After the task the
row checks that agy's login file holds the phantom alone, that no file in the agent state
directory or the workspace holds a Google access token (`ya29.`), and that agy made its state in
the agent state directory and nothing in the home it was launched from. The minter reads the
host's own agy login, so the row runs only where the operator sets `PLAYPEN_LIVENESS_AGY_LOGIN`,
and is skipped as `skip.host.no-agy-login` otherwise. The page's recipe is also checked on every
host, without a launch: one minter, one answered route, and a policy `playpen check` accepts.

---

## 18. Named residuals

A **named residual** is a reachable surface playpen consciously declines to close. It is written
down rather than inherited silently.

It is not the same ledger as a **named asymmetry** ([§15.4](#154-named-asymmetries)), and the
distinction is load-bearing: an asymmetry is open on *one* platform and closable in principle,
where a residual is open wherever it is open and closed nowhere. Filing one as the other loses
exactly the information both ledgers exist to carry.

1. **ACP client-side execution.** An ACP client outside the boundary may execute file reads and
   terminal commands on the confined agent's behalf. The client is owner-controlled.
2. **Network-reachable credential sources.** A cloud metadata endpoint, or a credential service
   on host loopback, hands out credentials to whatever reaches its address, and playpen confines
   no network. The layer that exposes one owns protecting it. The phantom keeps the proxy's own
   port on loopback from being a leak.
3. **A browser without its own renderer isolation** runs at full workspace privilege. The
   operator's lever is workspace scoping: a buzz-class profile gets a thin workspace.
4. **An orphaned agent holding a released area — on macOS only.** `SIGKILL` the supervisor
   without its process group and the agent keeps writing an area whose lock has released. It has
   lost all credentials. On Linux the agent dies with its supervisor by every route, `SIGKILL`
   included (named asymmetry #6), so only macOS can reach the live orphan; with the agent dead the
   lock's released state is accurate rather than a lie. What survives on **both** platforms is the
   *lock* half of [ADR 0010](adr/0010-concurrency-is-a-property-of-a-provisioned-area.md)'s
   residual: for the child to hold the lock it would need an inherited descriptor, which
   [ADR 0006](adr/0006-the-floor-is-built-in-and-the-toolchain-is-a-coarse-root.md) forbids. A
   supervisor that has merely lost track of the agent's status kills it on either platform
   ([§11.6](#116-process-transparency)), so that route reaches no orphan at all.
5. **The sequential cross-profile channel** a `persistent` area opens. The same channel exists
   through any brought root granted to two profiles.
6. **git push *discovery* succeeds under a read-only rule set.**
   `GET …/info/refs?service=git-receive-pack` matches, because the query string is never matched.
7. **An operator-written refreshing minter racing a host-level agent** over a single-use login.
8. **A Linux audit exclude rule** emptying the denial trace, with rules playpen cannot read.
9. **A profile-writable directory earlier on the host's `PATH`** than the shim can shadow it for
   the next host-side invocation. Keeping `PATH` order safe is the operator's responsibility.
10. **Unix-socket credential oracles on Linux below Landlock ABI 9.** `ssh-agent`, `gpg-agent` and
    kindred sockets are reachable if their path is known: `FS_RESOLVE_UNIX`, which gates a
    pathname-socket `connect()`, does not exist before that ABI, so the surface is
    *unenforceable* rather than unenforced — refusing every launch on an older kernel would be
    refusing the host rather than the boundary. Recorded outward only
    ([§6.3](#63-credential-oracles)), and `N-unix-socket` is skipped by name as
    `skip.host.landlock-below-abi-9` rather than moved somewhere weaker. The residual closes as
    kernels move.
11. **The run scratch and `ephemeral` areas a fault leaves on disk.** A run that ends by `SIGABRT`
    ([§11.6](#116-process-transparency)) runs no teardown. The credential half needs none: the
    proxy is hosted in the supervisor rather than detached, so process death *is* the credential
    teardown ([ADR 0013](adr/0013-the-proxy-is-the-supervisors-and-the-two-confinements-are-independent.md)).
    The filesystem half is not removed by the faulting process: that would mean running the most
    failure-prone code in playpen on a process that has just declared itself broken — a teardown
    that hangs converts a crash into a hang. It is inspectable litter until run record eviction
    removes it with the run's record ([§14.1](#141-the-run-record),
    [#132](https://github.com/firefly-engineering/playpen/issues/132)).
12. **A group-directed signal reaches the agent twice**, and this one is **unclosable** rather
    than unclosed. `kill -TERM -<job>` delivers one copy to the agent directly, and playpen
    forwards a second. A receiver learns a signal's *sender* and never its *target*, so playpen
    cannot know the agent already holds a copy: a process-directed `kill` and a group-directed one
    are byte-identical in `siginfo_t`. Comparing the sender's group does not rescue it either — a
    sibling inside the job sending a direct `kill` must be forwarded, a stranger outside it
    sending a group kill must not, and either sender can be inside or outside. A doubled `SIGINT`
    is the one that bites: some agents exit on a second Ctrl-C. Recorded with its reason because
    it is the entry most likely to be mistaken for a bug, and pinned by a test that asserts the
    doubling
    ([ADR 0026](adr/0026-signal-origin-is-readable-on-linux-and-the-kill-target-is-readable-nowhere.md)).
13. **The broker's upstream roots are the launching environment's to name.** `SSL_CERT_FILE` or
    `SSL_CERT_DIR` in the *supervisor's own* environment **replaces** the platform search outright,
    so whoever launches playpen decides what the broker verifies every destination against — with
    no policy field, no flag and no build feature. The lever is kept rather than closed: that is
    what those variables *mean* to every Unix TLS client, and whoever can set the supervisor's
    environment already decides which executable mints every secret the broker holds and what that
    executable trusts while minting it
    ([ADR 0030](adr/0030-the-hosts-own-trust-store-is-what-the-host-says-it-is.md)). Its provenance
    **is stated** in `playpen explain` and the run record, naming which of the two variables was
    found, and in neither case in the manifest: the agent cannot act on the supervisor's trust
    basis. The provenance and the store come from **one** read of the environment, so a run cannot
    report having loaded one store while having loaded the other
    ([#141](https://github.com/firefly-engineering/playpen/issues/141)).
    **`P-endpoint` is this entry's assertion** — the
    row points the variable at a harness-side loopback destination's root on its own launch and
    passes only if the ambient value was honoured, so the documentation and the measurement are one
    observation. The child's own store is a different question and is closed rather than residual
    ([§9.2](#92-set-entries)).
14. **`explain`'s budget check can pass where `run` refuses.** The compiled-profile count
    ([§15.3](#153-the-compiled-profile-ceiling)) is taken over paths that exist, and `explain`
    launches nothing, so a state-derived grant playpen has not created yet is missing from it.
    Within a few paths of the ceiling the report is therefore a lower bound, and the refusal
    arrives at step 12 of a real launch instead ([§14.2](#142-playpen-explain)). Left open because
    closing it means predicting those paths in a second place: two counts of one ceiling, where
    the one that does not gate anything is the one that goes stale. It fails in the safe
    direction — `run` refuses, never grants past the ceiling — and `R-ceiling` asserts that half.
15. **A kind's own login inside the boundary.** For a kind the broker has no phantom path for,
    the login sits in the agent state directory
    ([ADR 0033](adr/0033-a-kind-with-no-phantom-path-keeps-a-real-credential-inside-the-boundary.md)). The whole confined tree can read it and send it
    anywhere; it is the operator's full login, not scoped to the run; and no revoker runs at exit.
    Left open because the alternative is the agent run unconfined, holding the same login beside
    everything else in the home. It closes per kind when the broker gains a phantom path. No kind
    is one today: `agy` left it ([ADR 0034](adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)).
16. **A phantom in a request body goes upstream where no answered route claims it.** The broker
    substitutes the phantom in headers only, and forwards every body verbatim except a refresh
    grant on a route that answers it ([§7.1](#71-credential-route), [ADR 0034](adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)).
    An agent that presents the phantom in a body anywhere else hands it to that destination, which
    then holds a token that spends this run's routes for as long as the run lasts. Left open because
    substituting in bodies at large means reading every body's format.
17. **Two launches of one profile race on a login file a launch wrapper writes.** agy's wrapper
    writes the session phantom into agy's login file in the agent state directory, which every run
    of the profile with that kind shares ([§5.6](#56-agent-state-directory)). A later launch can
    rewrite it before an earlier agy has read it; that run then presents another run's phantom,
    and the provider answers `401`. It fails closed, and after start there is no race, since agy
    reads the file once. Left open because closing it means playpen writing the file, which needs
    its format ([ADR 0034](adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)).
18. **A client that verifies only through the platform's trust store cannot reach a routed host.**
    Stock Go on macOS is one: a routed host fails with `x509: certificate signed by unknown
    authority` with `SSL_CERT_FILE` set or unset, so nothing playpen writes changes it. An unrouted
    host works, being tunnelled rather than terminated ([§6.2](#62-the-broker)), and so does a Go
    program that reads `SSL_CERT_FILE` itself, as `gh` does. Left open because both ways of closing
    it cost more than it does: trusting the session CA in the host's Keychain would make the whole
    host trust a key the supervisor holds, and reaching into the client's own verification would
    mean injecting into a child's process, and playpen injects nothing into one.
19. **Host services on every interface, from a container.** A run's network has the host at its
   gateway, so a service the host has listening on all its addresses is reachable there, round the
   proxy; a resolver is one, and forwards what it is asked. Under a rootless daemon only what
   listens in that daemon's namespace is, such as another container's published port. So is any unix
   socket a mount holds, whatever the mode: the nix daemon's, under `/nix`, fetches for whoever asks. Only the Docker
   daemon's own socket is refused. The traffic claim is about what leaves by the container's
   network ([ADR 0036](adr/0036-a-container-can-be-the-boundary-and-the-proxy-its-only-way-out.md)). The layer that exposes one owns protecting it.
20. **A container whose supervisor and reaper died together**, as when a whole cgroup is killed,
   stays until it is removed by hand (`docker ps --filter label=playpen.run`). It has no way out and
   no credential: both were the supervisor's.
21. **What a rootless Docker daemon is started from.** Its configuration, its service unit and
   sometimes its binaries are in the invoking user's home. A read-write mount over one lets the agent
   change the daemon's next start, as one over a shell's startup file changes the next login. Only
   what the daemon keeps, its socket and the Docker client are refused.

---

## 19. Out of scope

- **VM lifecycle, reset and resource ceilings.** devbox owns these. It is the layer under
  playpen, not an implementation of it.
- **Model spend caps.** These are a property of credential minting, not of the sandbox.
- **Per-tool permissioning.** This is the agent's own job.
- **Defending against a compromised herdr or buzz binary.** Consumers are trusted to invoke,
  never to decide policy.
- **Multi-user tenancy** on a single host.
- **Logging an agent in from inside the sandbox**, for every kind the broker has a phantom path
  for. This is permanent. The operator logs in natively outside the boundary
  ([§7.5](#75-subscription-logins)). The one exception is per kind and named in the kind table,
  never asked for by policy: a kind with no phantom path is logged in confined
  ([§7.3](#73-session-phantom), [ADR 0033](adr/0033-a-kind-with-no-phantom-path-keeps-a-real-credential-inside-the-boundary.md)). No
  kind is one today.
- **ACP's client-side execution capabilities.** Stripping them would make playpen a JSON-RPC
  proxy. This is named as residual 1.
- **Whether reusing a refresh token revokes the whole login.** This matters only to a minter
  that refreshes a single-use login, and playpen ships none.

**Traffic confinement under the kernel mechanism**: what the agent may reach on the network, including an egress allow-list,
a `none` setting, a kernel pin to the proxy, and a sandbox with no resolver. Retired by
[ADR 0020](adr/0020-playpen-claims-credential-confinement-only.md): the operator's concern is the
means of using credentialed resources, not where traffic goes.

Ruled out permanently as *shapes*, though inside the domain:

- a permissive-with-logging mode;
- runtime capability expansion and `Approve`-tier rules;
- prompt fragments tuned per kind, and an advisory browser field in the manifest;
- endpoint rules on uncredentialed hosts, and query-string matching;
- `XDG_CONFIG_HOME` as a state-dir redirect;
- a `PLAYPEN_POLICY` variable, a policy directory, and multi-document policy.

---

## 20. Handed-off questions

These are not spec decisions. Each is a question that no current workload forces, or a fact to
establish during implementation. The wayfinding map closed with them handed off here.

**Open design questions** — to decide when a real workload demands one:

- **Non-env credential delivery.** This is for a workload that reads only `~/.netrc` or its own
  config file. The three candidate shapes (a written config file, an injected `PATH` helper, a
  mounted `~/.netrc`) each pull playpen toward knowing file formats. `delivery` is a field, so
  adding a transport will not reopen the route table.
- **Cross-shape injection.** Whether a credential route can carry an injection shape, so that a
  harness configured for one credential kind can be served another through the proxy
  ([§7.3](#73-session-phantom)). `omp` 18.8.2 forces a related case: it shapes an Anthropic
  request by the token's *content*, sending only a token holding `sk-ant-oat` as
  `Authorization: Bearer`, so the opaque phantom in `ANTHROPIC_OAUTH_TOKEN` goes out as
  `x-api-key` and the minted OAuth token is refused there. `L-omp` configures omp's own
  OAuth-shaped provider to pass. An answered route ([§7.1](#71-credential-route)) does not settle
  it: the answer hands the agent the phantom, never a credential of another shape.

**Needs a confined run or CI:**

- Whether Seatbelt functions inside a Virtualization.framework guest, which affects hosted macOS
  runners. A single 15-line `macos-15` job settles it.
- Whether the hosted `ubuntu-24.04` runner boots with auditing off and the journald audit socket
  disabled. If so, `R-trace-denials` needs a setup step.
- Whether the denial count in `status=deallocated denials=N` can be reconciled against collected
  records to detect trace loss.

**Safe on a real account:**

- Whether a `claude setup-token` grant is independent of the interactive login: mint once, then
  confirm the desktop login survives.
- Whether an access token survives another process's refresh.

**Answered by the liveness probe** (2026-10-07, `claude` 2.1.288 and `omp` 18.8.2 on macOS; the
`L-claude` and `L-omp` rows of [§17.2](#172-rows)):

- `claude` loads `$CLAUDE_CONFIG_DIR/CLAUDE.md` and follows an absolute `@` import from it: **yes**.
  The rendered file held only the import of a shared file holding a nonce, and the reply held the
  nonce ([#106](https://github.com/firefly-engineering/playpen/issues/106)).
- `omp` reads `$PI_CODING_AGENT_DIR/AGENTS.md`, whose default is `~/.omp/agent`, not `~/.omp`; and
  it has an import mechanism, `@<path>` at the start of a line or after whitespace, absolute paths
  included. Established the same way
  ([#107](https://github.com/firefly-engineering/playpen/issues/107)). So its share-list collision
  composes, and neither kind could produce `refusal.state.collision`, which was retired
  ([#158](https://github.com/firefly-engineering/playpen/issues/158)).
- `agy` (antigravity 1.6.0, 2026-12-21) loads `~/.gemini/AGENTS.md` as a global rule, and its
  `@[label](path)` include reaches only files under the rule's own directory. Established signed
  in, outside playpen, with a nonce reached only through the include
  ([#177](https://github.com/firefly-engineering/playpen/issues/177)). So `agy` produces
  `refusal.state.collision`, which is back.

**In the nono fork** ([ADR 0022](adr/0022-playpen-pins-a-maintained-fork-of-nono.md)):

- Writing the three changes listed in [§15.1](#151-the-backend), each with its suite row.
- Upstreaming them is optional, once playpen works.

---

## 21. The container boundary

On Linux, a profile with a `container` runs its agent in a Docker container the supervisor starts
([ADR 0036](adr/0036-a-container-can-be-the-boundary-and-the-proxy-its-only-way-out.md)). The launch sequence is
[§4.2](#42-launch-sequence)'s, with these differences.

**Supported daemons**: Docker on the same host, reached over a unix socket, either rootful or
rootless. A rootless one must have been started by the invoking user, with networks in a namespace
of its own, which is how Docker sets one up. Any other is `refusal.container.unavailable`.

### 21.1 The table

| Key | Holds |
|---|---|
| `image` | an image the daemon already holds. playpen builds and pulls none |
| `egress` | `open`, or `{allowlist: [<host>, <host>:<port>, …]}`: exact names, on 443 where no port is written. Required |
| `mounts` | `[{source, target, mode}…]`: `source` is an absolute host path or the name of a volume. Optional |
| `user` | Docker's `user[:group]`. Optional; by default the invoking user's uid and gid. A rootless daemon's containers know that user as `0:0`, which is then the default, with no capabilities |

- **Every granted path is mounted at its own path**, at its mode: roots, toolchain, areas, share
  entries, the agent state directory and the run scratch. One the policy names through a link is
  mounted at that name too.
- **The floor is the image.** Nothing of the host's floor is mounted, and `PATH`, `HOME`, `USER`,
  `LOGNAME` and `SHELL` are the image's unless the profile allows or sets them.
- **A path in `mounts` is held to every check a root is** ([§11.7](#117-self-integrity),
  `refusal.state.reachable`). One that holds the Docker daemon's socket, or can write what a
  rootless daemon keeps, is `refusal.container.daemon-reachable`.
- **An exclusion refuses** (`refusal.mechanism.unavailable`), as does `--trace-denials`
  (`refusal.trace.backend-no-logging`).

### 21.2 The network

- The run has a bridge network of its own, from which Docker forwards nothing. The proxy always
  runs, listens on that network's gateway, and closes unanswered on any peer that is not a
  container of it. Under a rootless daemon that gateway is in the daemon's network namespace: the
  proxy listens there, with a socket a helper process made in it, and still dials from the host's.
- **`allowlist`**: the proxy opens the listed destinations, and the host of every credential route
  on 443, wherever those names resolve. This is **traffic confinement**, and it is claimed.
- **`open`**: the proxy opens any destination but the host's own addresses and those of a cloud's metadata
  endpoint.
  Nothing is claimed about traffic. A connection round the proxy still goes nowhere.
- Anything else is answered `403` with `broker.egress.denied` ([§6.4](#64-broker-denial)).
- Names are resolved by the proxy. A lookup in the container fails, by Docker's own resolver.

### 21.3 Lifetime

- **Step 7** checks Docker instead of the mechanism and the floor, and enters a rootless daemon's
  namespace, before anything is made
  (`refusal.container.unavailable`), then starts the **reaper**.
- **Step 11** makes the network, and **step 16** the container, then attaches to it. Signals, the
  exit status are the agent's, as in [§11.6](#116-process-transparency). The **terminal** is not the
  caller's own: where the caller's stdin and stdout are both one, Docker gives the agent another and
  carries the bytes between them. There any signal that ends playpen's client reaches the
  agent as `SIGTERM`, with ten seconds to act on it, though a key such as Ctrl-C reaches it as
  itself. A target the image does not have ends the run with `127`, from the init the container runs.
- **Step 18** removes the container and its network before the directories mounted in it. If the
  supervisor dies by any route, the reaper removes them, and goes on trying for an hour if the
  daemon does not answer.

### 21.4 What is claimed

`explain` and the run record state each of these, with whose word it rests on:

| Surface | Claimed |
|---|---|
| credentials | yes: the container holds the phantom, never a secret |
| traffic | under `allowlist` |
| filesystem | no: the image and the mounts, which Docker keeps |
| processes | no: the container's namespaces, on the host's own kernel |

---

## Appendix A — code registry

The registry is closed and versioned. **Codes marked † were minted by a ticket; the rest are
named here** from refusals the record describes in prose ([Appendix C](#appendix-c--assembly-choices),
item C1). "Tier" is when the refusal can fire ([§10.5](#105-validation-tiers)).

One namespace, **three prefixes**: `refusal.*` for a refusal, `broker.*` for a broker denial, and
`bug.*` for a fault ([§11.6](#116-process-transparency)). Neither of the last two has a tier: a
broker denial fires against a live agent, and a fault at no validation point at all. Only
`refusal.*` is bound by `R-code-coverage`'s requirement that every code have a producing row
([§17.2](#172-rows)) — a fault cannot be provoked by one, which is why it is a separate prefix
rather than a `refusal.*` code needing an exemption from the gate. The gate's one exemption is
for a refusal no row can reach, and is named, entry by entry, in its unprovoked ledger.

### Policy

| Code | Tier | Fires when |
|---|---|---|
| `refusal.policy.not-found` | launch | no policy on the search path |
| `refusal.policy.unreadable` † | launch | the policy is present but cannot be read: permissions, or a directory where the file should be |
| `refusal.policy.ambiguous-location` | launch | `policy.yaml` and `policy.json` at one location |
| `refusal.policy.syntax` | parser | malformed YAML/JSON, or a multi-document stream |
| `refusal.policy.unknown-field` | parser | an undeclared key |
| `refusal.policy.version` | parser | an unrecognised `version` |
| `refusal.policy.tag` | parser | an explicit YAML tag other than `!area` |
| `refusal.policy.type` | parser | a type mismatch, an invalid enum variant, or a NUL in a value |

### Coherence

| Code | Tier | Fires when |
|---|---|---|
| `refusal.workspace.unknown` | coherence | a profile names an undeclared workspace |
| `refusal.fragment.unknown` | coherence | a reference to an undeclared environment fragment |
| `refusal.minter.unknown` | coherence | a route names an undeclared minter |
| `refusal.area.unknown` | coherence | an `!area` reference dangles |
| `refusal.route.ambiguous` | coherence | two routes on one host with the same prefix |
| `refusal.endpoint.unknown` † | coherence | a reference to an undeclared endpoint rule set |
| `refusal.endpoint.unsatisfiable` † | coherence | a rule set that no path under the route's prefix can match |
| `refusal.env.reserved` † | coherence; launch for `HOME` | a policy entry collides with a reserved name ([§9.2](#92-set-entries)). `HOME` is reserved only in a run of a kind that redirects through it, which only a launch knows |
| `refusal.env.forbidden` | coherence | `SSH_AUTH_SOCK` in `env.allow`, an env fragment, or `set:` |
| `refusal.env.duplicate` † | coherence | one profile both passes a name through (`env.allow`, or a fragment it lists) and sets it ([§9.1](#91-layers)). Two pass-through sites for one name are coherent; `set:` over the **floor** stays the one blessed precedence |
| `refusal.root.relative` † | coherence | a brought or toolchain root's path is not absolute |

### Invocation and selection

| Code | Tier | Fires when |
|---|---|---|
| `refusal.invocation.usage` † | launch | the command line does not parse: a missing `--profile` or `--agent`, no `--` wall, an unknown subcommand |
| `refusal.shim.unknown` | launch | `argv[0]` is not a key of `shims` |
| `refusal.kind.unknown` | launch | an unrecognised kind |
| `refusal.selection.unknown-profile` | launch | an explicit or `PLAYPEN_PROFILE` profile is not in the policy |
| `refusal.selection.no-match` | launch | no step of the chain selected a profile |
| `refusal.selection.ambiguous` | launch | two equally long matching prefixes |
| `refusal.run.unknown` † | explain | `explain --run` names a run the ring does not hold, or no run id at all |

### Host state

| Code | Tier | Fires when |
|---|---|---|
| `refusal.root.missing` | existence | a brought root, toolchain root, symlink target or shim target is absent |
| `refusal.exclusion.missing` | existence | an exclusion's path is absent |
| `refusal.integrity.writable` | existence | the policy, the playpen executable, the shim link or its directory is profile-writable |
| `refusal.integrity.unresolvable` † | existence | the policy, the playpen executable or the shim link cannot be resolved, so it cannot be shown unwritable |
| `refusal.state.reachable` † | existence | a granted path reaches playpen's state directory, in either containment direction, naming both paths and the mode. Checked per grant rather than per declaring construct, so it covers the floor and brought roots today and toolchain roots and exclusions as those arrive; exempt are only subtrees playpen *derived from* that directory ([ADR 0027](adr/0027-the-state-directory-is-unreachable-by-refusal-because-a-carve-out-is-not-portable.md)) |
| `refusal.cwd.ungranted` | existence | the CWD is not inside a granted root |
| `refusal.area.busy` † | launch | an `exclusive` area is held; names the holding run id |
| `refusal.state.collision` | coherence | a share entry names the kind's instruction entry point and the kind has no import mechanism (`agy`) |
| `refusal.state.io` | launch | playpen cannot create its own state: run scratch, an area, the manifest, the record or the lock file. Also when the host names **no** state directory, which `explain` needs to derive provisioned paths from ([§14.2](#142-playpen-explain)) — not knowing where state goes is a case of not being able to make it |
| `refusal.process.fork` † | launch | the supervisor could not fork the child |

### Mechanism

| Code | Tier | Fires when |
|---|---|---|
| `refusal.mechanism.unavailable` | launch | a capability the resolved profile requires is missing (names it) |
| `refusal.floor.unavailable` | launch | this host has no floor to test: no dedicated floor and no FHS canary, or a dedicated floor whose declared closure is missing or empty |
| `refusal.floor.self-test` | launch | the floor canary failed |
| `refusal.budget.exceeded` | launch | the compiled profile exceeds the backend budget |
| `refusal.target.exec` † | launch | the target could not be `exec`ed inside the boundary: absent, or not covered by policy ([Appendix C](#appendix-c--assembly-choices), item C9) |

### The container boundary

| Code | Tier | Fires when |
|---|---|---|
| `refusal.container.unavailable` | launch | Docker is not on `PATH`, does not answer, is not one on this host, is a rootless one whose network namespace the supervisor cannot enter, or does not hold the image; or the host is not Linux. Nothing has been made |
| `refusal.container.setup` | launch | the run's network or container could not be created, or something meant for it cannot be handed to one |
| `refusal.container.daemon-reachable` | launch | a mount holds the socket of the Docker daemon, or of the runtime beneath it, or can write what a rootless daemon keeps |

### Credentials and proxy

| Code | Tier | Fires when |
|---|---|---|
| `refusal.minter.failed` † (family) | launch | a minter exited non-zero |
| `refusal.minter.malformed` † (family) | launch | a minter's stdout is not `{token, expires_at}` |
| `refusal.minter.timeout` † (family) | launch | a minter did not exit within its `timeout` |
| `refusal.proxy.bind` † | launch | the listener could not bind |
| `refusal.proxy.ca` | launch | the interception CA could not be created or written |

### Denial trace

These fire before launch and refuse the `--trace-denials` flag, not the run.

| Code | Tier | Fires when |
|---|---|---|
| `refusal.trace.kernel-abi` † | launch | Landlock ABI < 7 |
| `refusal.trace.landlock-inactive` † | launch | Landlock compiled in but disabled |
| `refusal.trace.backend-no-logging` † | launch | the backend does not pass `LOG_NEW_EXEC` |
| `refusal.trace.no-journal-access` † | launch | the journal is unreadable by the invoking user |
| `refusal.trace.channel-silent` † | launch | the self-test's record never appeared |
| `refusal.trace.channel-lossy` † | launch | the record arrived only via `_TRANSPORT=kernel` |

### Broker

| Code | Fires when |
|---|---|
| `broker.endpoint.denied` † | no endpoint rule matched; no upstream leg occurred. Minted as `egress.endpoint.denied` and renamed by ADR 0020 |
| `broker.egress.denied` | a container asked for a destination its egress does not hold; no connection was opened |

### Faults

Not outcomes, and not provokable: each says playpen is broken, and the run ends by `SIGABRT`
rather than with a status ([§11.6](#116-process-transparency)). A code rather than a bare message
because §14.3's rule holds here too — a caller meeting a crash should be able to branch on *why*.

| Code | Fires when |
|---|---|
| `bug.status.no-child` † | playpen's wait for a child it forked — the agent, or the floor self-test's canary — failed with `ECHILD`: something reaped it behind playpen's back |
| `bug.status.unreadable` † | that wait failed for any other reason, which means the call itself was wrong |
| `bug.recording.unverified` † | `explain --run` on macOS was asked for denials whose recording cannot be vouched for: the log stream was not seen to attach, to last the run or to drain, or said it dropped messages, a denial could not be written, or the run was launched before runs were recorded ([ADR 0035](adr/0035-macos-records-each-runs-denials-live.md)). Unlike the two above it may be the host's doing, and it ends `explain`, never a run |

**Deliberately absent:** `refusal.flag.*` was never minted, and `required` was dropped
([#27](https://github.com/firefly-engineering/playpen/issues/27)). There is no
`refusal.env.*` value-validation code ([#31](https://github.com/firefly-engineering/playpen/issues/31)),
and no catch-all backend code: a backend failure that maps to no listed code is a playpen bug.
`refusal.workspace.worktree-on-read-root` was retired by
[#74](https://github.com/firefly-engineering/playpen/issues/74): nothing in a workspace can say that an
area is a worktree, so nothing could produce it. `bug.log.unpersisted` was interim
([#167](https://github.com/firefly-engineering/playpen/issues/167)) and was retired by
[#162](https://github.com/firefly-engineering/playpen/issues/162), with the `log show` command it
guarded. `refusal.state.collision` was retired by
[#158](https://github.com/firefly-engineering/playpen/issues/158) while every kind in the table
imported, and brought back by [#177](https://github.com/firefly-engineering/playpen/issues/177)
with `agy`, which does not. `refusal.process.wait` was
retired by [#157](https://github.com/firefly-engineering/playpen/issues/157): a failed wait for the
floor self-test's canary is the same defect as a failed wait for the agent, so it is
`bug.status.*` ([ADR 0024](adr/0024-a-status-playpen-cannot-learn-is-a-fault-and-not-a-refusal.md)).

---

## Appendix B — reconciliations made in assembly

Places where the decided record disagreed with itself. In each case the spec states the
reconciled form. **Reviewed and accepted** in [#9](https://github.com/firefly-engineering/playpen/issues/9).

- **B1. `NODE_USE_ENV_PROXY=1` is a set entry.**
  [#24](https://github.com/firefly-engineering/playpen/issues/24) decided it is mandatory, and
  the map records that. It never reached ADR 0012, ADR 0013 or `CONTEXT.md`. **Landed** with
  [ADR 0020](adr/0020-playpen-claims-credential-confinement-only.md)'s amendment to ADR 0012 and the
  set-entry glossary entry.
- **B2. The `403` body is self-describing.**
  [#24](https://github.com/firefly-engineering/playpen/issues/24) found that Bun's `fetch`
  surfaces the proxy's refusal as an ordinary `Response`, so a status code alone is ambiguous.
  ADR 0007 specified the status and header only. **Landed** in ADR 0007 with ADR 0020's amendment.
- **B3. The residual count.** ADR 0019 named the `PATH`-shadowing residual, and `CONTEXT.md`'s count
  of eight predated it. **Landed** in `CONTEXT.md`, which now lists ten, including ADR 0020's two.
- **B4. `explain`, not `resolve`.** [#5](https://github.com/firefly-engineering/playpen/issues/5)'s
  `playpen resolve` was folded into `explain` by ADR 0007, and its last mention was retired by
  [#27](https://github.com/firefly-engineering/playpen/issues/27).
- **B5. The search path.** [#5](https://github.com/firefly-engineering/playpen/issues/5)'s
  `$PLAYPEN_POLICY` → `.json` path is superseded by ADR 0015's directory path with `.yaml`
  first and no environment override.
- **B6. "The shim directory is not on `PATH` inside the boundary"**
  ([#5](https://github.com/firefly-engineering/playpen/issues/5)) is superseded by ADR 0012's
  unrewritten-`PATH` default. Re-entry is guarded by `PLAYPEN_ACTIVE` alone.
- **B7. Reserved names include the kind table's entries.** ADR 0012 defines the reserved set as
  playpen's six set entries plus every delivery name. The redirect variable and the suppression
  entries are also written by playpen, so ADR 0012's own one-author law reserves them too, as it
  does the scratch and proxy entries the liveness suite added
  ([#106](https://github.com/firefly-engineering/playpen/issues/106),
  [#107](https://github.com/firefly-engineering/playpen/issues/107)) and the config-root entry
  ([#156](https://github.com/firefly-engineering/playpen/issues/156)).
- **B8. ADR 0012's "No `refusal.env.*` code exists"** (the #31 amendment) refers to
  *value validation*. `refusal.env.reserved` remains minted, and the spec adds
  `refusal.env.forbidden` for `SSH_AUTH_SOCK`.
- **B9. The agent state directory of a multi-workspace profile.** The state directory was per
  workspace ([#4](https://github.com/firefly-engineering/playpen/issues/4)), and a profile names a
  *list* of workspaces. **Resolved** by [ADR 0021](adr/0021-agent-state-belongs-to-the-profile.md)
  ([#36](https://github.com/firefly-engineering/playpen/issues/36)): the directory is keyed by
  profile × kind.
- **B10. The Linux egress pin, loopback, and the network namespace.** ADR 0004 assumed a netns
  and wildcard-open loopback, and the backend chosen in ADR 0003 provides neither. **Resolved by
  deletion**: [ADR 0020](adr/0020-playpen-claims-credential-confinement-only.md) retired traffic
  confinement ([#35](https://github.com/firefly-engineering/playpen/issues/35)).

---

## Appendix C — assembly choices

Choices this spec made that no ticket decided. **Reviewed and accepted** in
[#9](https://github.com/firefly-engineering/playpen/issues/9).

- **C1. Code names.** Every code without † in [Appendix A](#appendix-a--code-registry) was named
  here, following the rules of [#13](https://github.com/firefly-engineering/playpen/issues/13):
  one code per distinct reason, and `refusal.<subject>.<reason>`. Some reasons were merged into
  one code with the offending value carried on the line: every self-integrity path, every
  playpen state-I/O failure, and every missing mechanism capability.
- **C2. The `fragments` table** holds two sub-tables (`env`, `endpoints`). ADR 0009 named
  `fragments` before environment fragments (ADR 0012) and rule sets (ADR 0017) existed, and host
  fragments retired with ADR 0020.
- **C3. `forge` carries no `kind` field.** The prototype's `forge.kind` collided with **Kind**
  in the glossary, and the minter is already named on each route.
- **C4. The minter contract** ([§7.2](#72-minters)): a versioned stdin carrying the route and
  the scope (`null` for a profile route), a required RFC 3339 `expires_at`, and a per-minter
  `timeout` defaulting to 30 s with `refusal.minter.timeout`.
- **C5. `explain` flags.** `--shim`, `--cwd` and `--policy` on `explain` are the surface needed
  to show the selection trace and the injected argv for a given invocation.
- **C6. `refusal.state.io`** for playpen's own state I/O failures. The record requires these to
  refuse, but never named a code.
- **C7. The state directory's location** is left to the implementation. It must be **unreachable
  by any granted path** and a real host path. "Outside every workspace" was the original wording
  and is narrower than the rule's own enforcement: it omits **toolchain roots**, which attach to
  the profile rather than to a workspace, **exclusions**, and **the floor**, which on a non-FHS
  host is a declared closure naming a directory an operator chose. A requirement narrower than
  what it enforces is what makes a reader distrust the document — someone would declare a
  toolchain root over `~` and be refused by a rule the spec does not state. A launch whose grants
  reach the directory is `refusal.state.reachable`
  ([ADR 0027](adr/0027-the-state-directory-is-unreachable-by-refusal-because-a-carve-out-is-not-portable.md)),
  and the only exemption is a subtree playpen *derived from* the directory: agent state
  directories live inside it and are granted by design, so the exemption turns on where a path
  came from rather than on who declared it. The implementation uses
  `$XDG_STATE_HOME/playpen/` when that is an absolute path, else `~/.local/state/playpen/`, on
  both platforms, as [§10.1](#101-location) reads `$XDG_CONFIG_HOME`. A relative value of
  either variable is ignored, as the XDG base directory specification requires. Run records are
  `runs/<run id>.json` beneath it, and recordings `runs/<run id>.denials`. Neither variable naming an absolute path is
  `refusal.state.io`.
- **C8. Row ids.** These were taken from [#29](https://github.com/firefly-engineering/playpen/issues/29)'s
  report. The rows added by later tickets (`N-keg-decoy`, `N-endpoint`, `N-endpoint-no-leg`,
  `P-argv`, `P-endpoint`, `R-policy-span`, `R-no-filesystem`, `N-exclusion`, `R-integrity`) were
  named here.
- **C9. The agent binary is not granted implicitly.** ADRs 0014 and 0019 resolve a stable link
  and grant both link and target *for a toolchain root*. No ticket says whether a shim's
  `target` is granted on its own. The spec requires policy to cover it, so the floor stays the
  only built-in grant. The cost is that a cask-installed `claude` needs its own toolchain root.
- **C10. Injection substitutes in place** ([§7.3](#73-session-phantom)): the real secret replaces
  the phantom in whichever header the client used, decoding a `Basic` credential to find it.
  Serving a credential across shapes is handed off ([§20](#20-handed-off-questions)).
- **C11. A live run is recognised by an advisory lock on a sidecar**
  ([ADR 0028](adr/0028-the-run-record-ring-evicts-history-and-never-a-live-run.md)), decided after
  #9 rather than reviewed in it. §14.1 specifies the invariant and not the mechanism, so a future
  playpen could use a pidfd on Linux and change nothing a caller sees. The run holds the lock on
  `runs/<run id>.lock` for its lifetime; the kernel releases it on any death, `SIGKILL` included,
  so eviction needs **no age bound** — a constant would have to exceed any agent session and
  undercut any tolerable leak, and the first half is not playpen's to guess. It needs a sidecar
  because a lock follows the inode and every record write replaces `<run id>.json` by rename.
  There are **two removers**: the run removes its own on the normal path, and eviction removes
  whatever remains, since a fault ends by `abort` and runs no destructor
  ([§11.6](#116-process-transparency)). A **missing** sidecar beside an un-ended record counts as
  **dead**, so a record written by an older playpen is evictable rather than immortal. A staging
  rename failing `ENOENT` is deliberately **not retried**: a live run's staging file has no
  legitimate remover, so that errno means the invariant is broken, and re-staging would turn a
  broken invariant into a successful write.
