# A kind with no private redirect moves `HOME`

A kind whose binary has **no private state-dir redirect** may name **`HOME`** as its redirect.
playpen then sets the child's `HOME` to the agent state directory, and everything the agent keeps
under its home lands there. This is the **last resort**: it is open only to a binary measured to
have no private redirect, and the kind's row says so. `XDG_CONFIG_HOME` stays ruled out as a
redirect.

In a run of such a kind `HOME` is the kind's name, so a policy that sets it is refused for that
run. Every other kind's runs are unchanged.

## Why

**The alternative is an agent that is not confined at all.** [§12](../spec.md#12-the-kind-table)
refused any kind without a private redirect. antigravity 1.6.0 is such a binary: it keeps its
state under `~/.gemini`, its command line has no flag that moves it, and four variables named in
the binary (`ANTIGRAVITY_GEMINI_DIR`, `ANTIGRAVITY_APP_DATA_DIR`, `ANTIGRAVITY_EXECUTABLE_DATA_DIR`,
`ANTIGRAVITY_SIDECAR_APP_DATA_DIR`) move nothing. With `HOME` on an empty directory it creates
`.gemini/config` and `.gemini/antigravity-cli` there
([#177](https://github.com/firefly-engineering/playpen/issues/177)). Under the old rule the choice
was to wait for upstream or to run the agent outside any boundary. A refusal that sends the
operator to the unconfined binary protects nothing.

**Inside a boundary the real home was never there to lose.** The floor holds nothing under
`$HOME` ([§8.2](../spec.md#82-the-floor)), and a denied read under it is `EPERM`
([§8.8](../spec.md#88-concrete-consequences)). Measured confined on macOS 27: `git`, `gh` and
`jj` die on `~/.config/git/config`, `~/.config/gh` and `~/.config/jj/config.toml` unless the
profile points each one elsewhere ([#172](https://github.com/firefly-engineering/playpen/issues/172)).
So moving `HOME` takes away no file a tool could read. It turns a set of denials into absences,
which those tools handle.

**It is a redirect, and it follows the redirect's rules.** The value is the agent state
directory, keyed by profile × kind
([ADR 0021](0021-agent-state-belongs-to-the-profile.md)). What any tool in the run writes under
its home is then bounded by the profile, the same unit that bounds what the run could read. A
`HOME` on a provisioned area would not have that property by construction: the area is the
policy's, and playpen's share list, presentation adapter and state checks have nothing to attach
to there.

**`HOME` moves every tool, and that is the cost.** [§12](../spec.md#12-the-kind-table) rejected
`XDG_CONFIG_HOME` because it "would redirect `git`, `gh` and every other XDG-aware tool too".
`HOME` does that to more tools. The difference is that `HOME` moves them **whole**: a tool finds
all of its files in the new home or none. `XDG_CONFIG_HOME` splits a tool, moving
`~/.config/git/config` and leaving `~/.gitconfig` behind. And a binary that keeps its state under
an XDG directory is covered by `HOME` as well, so the XDG exception buys nothing this one does
not.

**[§9.1](../spec.md#91-layers) said rewriting `HOME` "would be remapping in an env-var
costume".** That stays true of the default, and of playpen in general: no path is remapped, and
the real home is still denied at its real path. What changes is that one kind's row may spend
`HOME` as its redirect, as the others spend `CLAUDE_CONFIG_DIR` and `PI_CODING_AGENT_DIR`.

## Considered Options

- **Wait for upstream to add a private redirect.** Rejected: no date, and the agent runs
  unconfined in the meantime. When the binary grows one, the row changes and this exception stops
  applying to it.
- **The policy sets `HOME` to an area, and the kind declares no redirect.** Rejected: the state
  then lives outside the agent state directory, so ADR 0021 needs a second exception, and a kind
  with no redirect is a new shape in the table.
- **`XDG_CONFIG_HOME` as the redirect.** Rejected, as before: it does not move `~/.gemini`, and it
  splits the tools it does move.
- **Grant the real `~/.gemini`.** Rejected: it holds the host's Google login, which is exactly
  what must stay outside
  ([ADR 0008](0008-credentials-are-minted-outside-and-only-phantoms-cross-the-boundary.md)).
- **The kind's `HOME` wins silently over a policy `set:`.** Rejected: one name has one author
  ([ADR 0012](0012-the-environment-is-constructed-and-exactly-one-author-writes-each-name.md)).

## Consequences

- **[§12](../spec.md#12-the-kind-table)'s rule changes** from "no private redirect is a refusal"
  to "no private redirect means `HOME`, as a measured last resort". The table gains no column
  here: the antigravity row is written when its other cells are measured confined
  ([#177](https://github.com/firefly-engineering/playpen/issues/177)).
- **The kind's `HOME` wins over the floor's pass-through**, as a `set:` does. It is the first
  floor name a kind writes.
- **`HOME` is reserved only in a run of such a kind.** Every other reserved name is reserved in
  every run and judged at the coherence tier. That cannot hold for `HOME`: a policy may set it
  ([§9.1](../spec.md#91-layers)), and the kind is known only at launch. So a profile that sets or
  allow-lists `HOME` passes `playpen check`, runs under `claude` and `omp`, and is
  `refusal.env.reserved` at launch under a `HOME`-redirect kind.
- **The login does not follow.** antigravity started on a fresh `HOME` is signed out. Its kind
  does not wait for the credential: running it confined comes first, and the credential path is
  settled separately
  ([#177](https://github.com/firefly-engineering/playpen/issues/177#issuecomment-7915130442)).
- **Cost: tools that find a granted root through `HOME` stop finding it.** A profile that brings
  `~/.cargo` as a root and relies on the default lookup must name it instead (`CARGO_HOME`). The
  root itself is still granted at its real path.
- **Cost: every tool's dotfiles in the run land in the agent state directory**, shell history and
  tool caches included. They persist with it and are shared by the profile's runs of that kind,
  as the agent's own state is.
- **The agent's home on the host** (`~/.gemini`) is never granted, and a share entry resolves
  under it, as for the other kinds.
- **The config-root entry is unaffected.** It is computed from the child's constructed `HOME`
  already, and no kind has both.

- _Amended by [ADR 0033](0033-a-kind-with-no-phantom-path-keeps-a-real-credential-inside-the-boundary.md) ([#188](https://github.com/firefly-engineering/playpen/issues/188)): the credential path is settled. agy's login is a real credential in the agent
  state directory, made by the operator running `agy login --no-browser` confined. The kind still
  does not wait for it._
- _Amended by [ADR 0034](0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md) ([#195](https://github.com/firefly-engineering/playpen/issues/195)): agy's login file in the agent state
  directory holds the session phantom, written by the operator's launch wrapper. No real credential
  of agy's is inside the boundary._
