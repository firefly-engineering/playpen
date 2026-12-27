# macOS records each run's denials live

*Amends [ADR 0007](0007-playpen-owns-the-half-the-kernel-cannot-know.md) and
[ADR 0024](0024-a-status-playpen-cannot-learn-is-a-fault-and-not-a-refusal.md).*

On macOS playpen no longer relies on the unified log keeping a **denial**. Every macOS run streams
its own denials from `log stream` while it is live, into a **recording** beside its run record, and
`playpen explain --run` reads the recording. It prints the denials themselves, where it used to
print a `log show` command.

## Why

**The persisted log can be empty when the denials happened.** On macOS 27.2.1 a user process's
Sandbox denial reached `log stream` within 3 seconds and `log show` never returned it, before or
after ([#162](https://github.com/firefly-engineering/playpen/issues/162)). A command that finds
nothing cannot be told from "nothing was denied", which is the vacuous answer
[ADR 0016](0016-the-suite-defines-the-backend-and-an-assertion-that-can-pass-vacuously-is-a-defect.md)
forbids. The live stream had the denial, and playpen already knew how to attach to it, drain it and
check both, for `--trace-denials`.

**A named host precondition was rejected.** It would have made the suite green on macOS 27 while
`explain` kept giving operators the empty answer.

**Every run records, not only a run that asked.** `explain --run` is asked about a run after it
misbehaved, and nobody knows beforehand which run that is. A recording that had to be requested
would be missing for exactly the runs it is wanted for. The operator who does know asks for
`--trace-denials`, and the same single stream then feeds that file as well.

## The rule

- **The record says how far the recording can be vouched for**, in `denial_recording`: `attached`
  once a **mark** was seen before the fork, `drained` once one was seen after the agent exited, and
  otherwise `unverified` with the reason. `drained` is written only after the observation, so a
  playpen that died before teardown leaves a recording that claims nothing.
- **`explain --run` lists denials only from a recording it can vouch for.** One that `drained` is
  complete. One still `attached`, of a run still going, holds the denials that have come through so
  far, and the human form says so; in `--json`, `ended_at_unix_ms` is `null`.
- **Anything else is a fault**, `bug.recording.unverified`
  ([ADR 0024](0024-a-status-playpen-cannot-learn-is-a-fault-and-not-a-refusal.md)): a stream that
  did not attach, did not last the run, said it dropped messages or did not drain, a denial that could not be written, a
  playpen that died before teardown, and a record from before runs were recorded. The fault names
  the reason and, where there is one, the file holding what did come through. It is never an empty
  list, and never a short one passed off as whole. The rest of the record is printed first, with
  the denials stated `unverified` (`null` in `--json`): a run that ended by a fault never drained,
  and its record is where that fault is read back.
- **A gap is said in the recording as it happens**, on a line of its own, because the record of a
  run still going cannot be the one to say it.
- **A stream that does not attach does not refuse the run.** The recording is an account of the run
  and no part of the boundary. A recording that cannot be *created* is `refusal.state.io`, as for
  the record itself.

## Consequences

- **"Certifiable *a priori*" is withdrawn.** ADR 0007 and the spec said macOS's denial channel could
  be trusted without looking, where Linux's could be certified only *a posteriori*. That was a claim
  about the persisted log and it is false. macOS still has no precondition an operator must meet,
  but its channel too is certified by observation, once per run at each end.
- **Every macOS launch pays for the attach and the drain**: one `log stream`, and at least one
  throwaway sandbox at each end. Where the log cannot be streamed, a launch waits up to the marks'
  2 s budget before it goes on. This is the price of the first and last denials not being lost.
- **The stream belongs to playpen's life, not to the terminal's.** It runs in a process group of its
  own, so a `^C` meant for the agent does not end it. It is tethered to a pipe only playpen holds,
  so a playpen that is killed or aborts does not leave it running.
- **`denials` in `explain --run --json` is an array of lines on macOS**, and stays a command string
  on Linux, whose journal does keep the records.
- **`bug.log.unpersisted` is retired** with the probe behind it
  ([#167](https://github.com/firefly-engineering/playpen/issues/167)), and so are the `log show`
  command, its clock margin ([#142](https://github.com/firefly-engineering/playpen/issues/142)) and
  its fallback to the child's pid.
- **The recording is evicted with its record** and lives in the same directory, so it is as
  unreachable from inside the boundary. It is not bounded in size: a run that is denied without end
  fills it, as it would fill a `--trace-denials` file.
