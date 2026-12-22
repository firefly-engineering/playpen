# A kind with no phantom path keeps a real credential inside the boundary

*Amends [ADR 0008](0008-credentials-are-minted-outside-and-only-phantoms-cross-the-boundary.md),
[ADR 0018](0018-playpen-authenticates-outside-the-boundary.md) and
[ADR 0020](0020-playpen-claims-credential-confinement-only.md).*

_Amended by [ADR 0034](0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md) ([#189](https://github.com/firefly-engineering/playpen/issues/189)): `agy` gains a phantom path and
**leaves this exception** once that work lands. The rule stays, with no member._

A **phantom** stays the preferred form of every credential. Where the broker has **no phantom
path** for a kind, that kind's own login may sit **inside the boundary**, as a real credential in
the agent state directory. The exception is **per kind**: the kind table names it, and a policy
cannot ask for it. Today it is `agy` alone.

For `agy` the credential is the login the operator makes by running `agy login --no-browser`
**confined**. playpen makes, seeds, copies and reads none of it.

For a run of such a kind, **credential confinement does not hold for that kind's credential.**
Anything in the confined tree can read it and send it anywhere. It is not scoped to the run, and
it is not revoked when the run ends.

## Why

**An unconfined agent is worse.** [ADR 0031](0031-a-kind-with-no-private-redirect-moves-home.md)
made the same trade for the state directory: a refusal that sends the operator to the unconfined
binary protects nothing. Unconfined, `agy` holds the same login in the host's own `~/.gemini` and
Keychain, next to every other file in the home. Confined, it holds only its own login, and the
filesystem confinement around it still holds.

**The broker has no phantom path for `agy`.** Measured on agy 1.6.0, macOS 27, from the agy spike
([quartermaster#412](https://github.com/firefly-engineering/quartermaster/issues/412#issuecomment-7926860484),
playpen at 79f5efea; not re-run on playpen's side):

- Confined, agy's Keychain call (`/usr/bin/security`) is denied. With
  `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` it reads its login from a file under the moved `HOME`:
  `.gemini/antigravity-cli/antigravity-oauth-token-unified`, JSON holding an access token, a
  refresh token and an expiry. It reads that file only when an empty
  `.gemini/antigravity-cli/antigravity-oauth-token-unified-session` sits beside it.
- `agy login --no-browser` run confined makes both files.
- agy refreshes on expiry, on a `401` and in `agy login --status`, and sends its refresh token in
  the **body** of a `POST` to `oauth2.googleapis.com`. A fake refresh token gets `invalid_grant`.
  The broker swaps a header only, so it cannot stand in for the refresh token.
- Hosts seen: `oauth2.googleapis.com` and `daily-cloudcode-pa.googleapis.com`.

_Corrected by [#195](https://github.com/firefly-engineering/playpen/issues/195)
([ADR 0034](0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)), measured on
agy 1.6.0 and macOS 27: the spike gave the marker as
`.gemini/antigravity-unified-session`, which has no effect, and said agy refreshes at start
whatever the expiry says. With a far expiry it does not refresh, and a phantom access token is
used; without `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` a confined agy reads no file at all._

**The kind table is where per-agent knowledge lives.** A policy that could ask for a real
credential inside would make credential confinement a policy choice, for every kind. Tying the
exception to a measured row keeps it a fact about one binary, which changes when the binary or the
broker does.

## What this costs

Credential confinement ([ADR 0020](0020-playpen-claims-credential-confinement-only.md)) is lost
for that one credential, in four ways:

- **Readable by the whole confined tree.** The file is in the agent state directory, which the run
  grants read-write. Every process in the tree, a third-party MCP server included, can read the
  refresh token and send it to any host, since playpen confines no network.
- **Not scoped to the run.** The token is the operator's Google login, with its full scope. It is
  shared by every run of the profile with that kind ([ADR 0021](0021-agent-state-belongs-to-the-profile.md)).
- **Not scoped to the model API.** The login is granted
  `https://www.googleapis.com/auth/cloud-platform` with offline access, so it acts on every Google
  Cloud resource the account reaches. The binary embeds its OAuth client secrets, so a copied
  refresh token works from any machine that has agy. Measured on the host login of agy 1.6.0,
  2026-12-22 ([#189](https://github.com/firefly-engineering/playpen/issues/189#issuecomment-7957495111));
  a login made confined was not measured, and uses the same client. An operator who wants less
  logs agy in with an account that owns no Cloud projects.
- **Not revoked at exit.** No minter made it, so no revoker runs. It lives as long as Google says,
  and agy rotates it on its own schedule.

Filesystem confinement is unchanged. The host's own `~/.gemini` and Keychain stay unreachable, so a
login the operator holds outside is not exposed by a confined run.

## Considered Options

- **A phantom refresh token, swapped in the request body.** Rejected for now: the broker swaps
  headers only, and a body swap on the OAuth token endpoint is new broker surface. Tracked as a
  phantom path for agy ([#189](https://github.com/firefly-engineering/playpen/issues/189)). When it
  lands, `agy` leaves this exception.
- **Seed the login from the host's.** Rejected: playpen would then copy a real token into the
  boundary itself, which is the thing ADR 0008 exists to prevent. Where the operator's login comes
  from is the operator's, or quartermaster's.
- **Grant the Keychain.** Rejected: it holds every credential on the host, not only agy's.
- **Run agy signed out.** Rejected: confined, it can do nothing an agent is for, so the operator
  runs it unconfined instead.
- **A policy field that allows a real credential inside.** Rejected: see *Why*. One row decides,
  never a policy.

## Consequences

- **ADR 0008's "no mode in which the real secret is placed in the sandbox's environment or
  filesystem" holds for playpen's own action**: playpen never writes a real secret into either. It
  no longer holds for every credential a run can reach, since a kind's own login may be there.
- **ADR 0018's "logging in from inside the sandbox is out of scope, permanently" holds for every
  kind with a phantom path.** For a kind in this exception, logging in confined is how the
  credential is made. playpen still drives no login, captures no token and owns no store.
- **ADR 0020's claim is qualified per kind.** A run of `agy` keeps credential confinement for every
  credential route it has, and loses it for agy's own login.
- **[§12](../spec.md#12-the-kind-table)'s `agy` row names where the credential lives and how it is
  made.** Its liveness invocation stays the no-network one: a task would need the operator's
  login, which playpen does not make.
- **The manifest and `explain` claim nothing new.** Neither asserts credential confinement today,
  so neither needs a caveat.
- **[§18](../spec.md#18-named-residuals) gains a residual** for the login inside the boundary.
