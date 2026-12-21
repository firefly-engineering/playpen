# State is keyed by name, whichever policy file declares it

A **profile name** selects the same agent state directory, and a **workspace name** the same
persistent areas and the same `exclusive` lock, whichever policy file declares them. This is a
promise, not an accident of the implementation. A **policy generator** that writes one document
per launch and passes it with `--policy` is a supported use. It carries the duties that make the
promise safe: every document it writes gives a shared name a reach it is willing to have share
state, it roots the store paths it launches with, and it writes the file where the selected
profile cannot.

## Why

**Keying by anything else would lose the state the operator relies on.** The agent state
directory sits at `<state directory>/agents/<profile>/<kind>`, a path an operator may rely on and
seed ([#169](https://github.com/firefly-engineering/playpen/issues/169)), and for a kind that
moves `HOME` it is the whole of the agent's home
([ADR 0031](0031-a-kind-with-no-private-redirect-moves-home.md)). A generator that writes one file
per launch would get a fresh directory on every run if the key took in the file: no history,
nothing seeded, signed out each time. A persistent area keyed that way would stop persisting, and
its `exclusive` lock would stop excluding.

**Nothing new is introduced.** One policy file edited over time already gives a profile name a
changing reach while its state persists, and
[ADR 0021](0021-agent-state-belongs-to-the-profile.md) tolerates that. Two files declaring one
name is the same situation at the same time instead of in sequence.

**So the safety argument moves to the author.** [§5.6](../spec.md#56-agent-state-directory) said
the directory can never carry one workspace's contents to a profile that cannot reach them, because
only runs whose reach is that profile's write to it. That holds by construction only while a name
has one reach. With several documents it holds **provided** each document that declares the name
gives it a reach the generator is willing to have share state. playpen cannot check this: it reads
one document per launch and keeps no record of another's reach. The generator can, because it is
the one projecting the operator's declarations into every document it writes. A generator that
cannot promise equal reach uses distinct names.

**A per-launch document is still one document.** First hit wins and nothing is merged
([§10.1](../spec.md#101-location)). A generator that writes a document per launch is a projection
of what the operator declared, like any other, and never a second author. playpen cannot tell it
from a hand-written file, which is the property that lets a generator exist at all.

## Considered Options

- **Key state by the policy file's path.** Rejected: a generator writing one file per launch gets
  a fresh agent state directory and fresh persistent areas each run, which breaks seeding
  ([#169](https://github.com/firefly-engineering/playpen/issues/169)) and a moved `HOME`
  ([#177](https://github.com/firefly-engineering/playpen/issues/177)). And one file edited over
  time already changes a name's reach under a fixed key.
- **Key state by the resolved reach.** Rejected for the same two reasons: any edit to a profile's
  roots would start fresh state, and the case it guards against already exists within one file.
- **Refuse, or warn, when a name's reach differs from an earlier launch.** Not taken here: it
  needs playpen to keep a record of each name's reach across launches, and the edited-file case
  would trip it as often as the generator case.

## Consequences

- **Cost: a later run can read what an earlier run under the same name wrote**, even when their
  brought roots differ. Transcripts, history and memory in the agent state directory, and whatever
  sits in a persistent area, cross from one document's reach to another's.
- **The generator's duties are stated in the spec**, where each applies:
  [§5.4](../spec.md#54-provisioned-areas) for areas and their lock,
  [§5.6](../spec.md#56-agent-state-directory) for equal reach,
  [§8.3](../spec.md#83-toolchain) for GC roots, [§10.1](../spec.md#101-location) for `--policy`
  per launch, and [§11.7](../spec.md#117-self-integrity) for where the file lives.
- **No behaviour changes.** State is keyed as before. playpen registers no GC roots, adds no check
  across documents, and still has no policy directory, multi-document policy or `PLAYPEN_POLICY`
  variable ([§19](../spec.md#19-out-of-scope)).
- **Renaming is still the way to start fresh.** A profile or workspace under a new name gets new
  state, whichever document declares it.
