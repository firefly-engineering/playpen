# playpen

playpen confines one coding-agent process tree (`claude`, `omp`, `agy`, or any binary) to a
boundary you declare. The point is to let an agent run with all its own permissions enabled: the
worst case is destruction *inside* the boundary, and nothing real to steal from it.

It enforces two things on that tree:

- **Filesystem confinement.** The tree sees an allow-list: the workspace roots you name, a
  built-in floor, and the toolchain you declare. Everything else is denied.
- **Credential confinement.** Real secrets are minted outside the boundary and held by a proxy
  in the supervisor. Only a per-run phantom crosses the boundary, and the proxy swaps it for the
  real credential on the routes you declare. Credential oracles such as `ssh-agent` are
  unreachable.

The network is **not** confined. The agent may reach any host; it cannot authenticate anywhere
except through the proxy.

The enforcement is the kernel's: Seatbelt on macOS, Landlock on Linux. If a capability playpen
needs is missing, it refuses to launch. It never downgrades silently.

On Linux, a profile can instead run its agent [in a Docker container](#in-a-container). What
playpen claims differs:

| | Kernel mechanism (macOS, Linux) | Container (Linux, Docker rootful or rootless) |
|---|---|---|
| Credentials: no real secret inside | claimed | claimed |
| Traffic: only listed hosts are reachable | not claimed: any host is | claimed with an `allowlist`; not with `open` |
| Filesystem: only what is declared is reachable | claimed | Docker's: the image and the mounts |
| Processes: nothing outside can be signalled | claimed | Docker's: the container's namespaces |
| If playpen is killed | the agent dies too on Linux, not on macOS | its container and network are removed |

## Install

Nix (a home-manager, NixOS or nix-darwin module that also writes the policy) or Homebrew (this
repository is its own tap). Both are in [docs/install.md](docs/install.md), with the reference
minters for Anthropic and agy.

## Use

Everything playpen does is chosen by one policy file: `~/.config/playpen/policy.yaml`, or
`/etc/playpen/policy.yaml`. A minimal one:

```yaml
version: 1
workspaces:
  playpen:
    roots:
      - { path: /Users/op/src/playpen, mode: readwrite }
profiles:
  work:
    workspaces: [playpen]
    toolchain:
      - { path: /opt/homebrew/bin/claude }
```

```sh
playpen check                                      # validate the policy, launch nothing
playpen explain work                               # show the boundary a profile resolves to
playpen run --profile work --agent claude -- claude
playpen explain --list                             # the runs on record; --run <id> replays one
```

A **shim** on `PATH` makes a bare `claude` launch confined, with the profile selected from the
working directory, so tools that start agents need no integration.

- The policy's location, syntax and schema: [spec §10](docs/spec.md#10-the-policy-document).
  JSON Schemas are in [`schema/`](schema/).
- Commands, shims and profile selection: [spec §11](docs/spec.md#11-invocation-contract).
- What each agent kind gets: [spec §12](docs/spec.md#12-the-kind-table).
- Credential routes and minters: [spec §7](docs/spec.md#7-enforcement-surface-credentials).
  Shipped endpoint rule sets are in [`endpoints/`](endpoints/).
- Why a run was refused or a path denied: [spec §14](docs/spec.md#14-diagnostics).

### In a container

```yaml
profiles:
  work:
    workspaces: [playpen]
    toolchain: []
    container:
      image: my-agent:latest            # already on this host: playpen builds and pulls nothing
      egress: { allowlist: [registry.npmjs.org] }   # or `open`
      mounts:
        - { source: /home/op/.npm, target: /cache, mode: readwrite }
```

The proxy is the container's only way off the host, whichever `egress` says. A service the host
runs on every interface is still reachable, as is any unix socket under a path you mount. Credentialed hosts need no
place on the list. The workspace's roots are mounted at their own paths, and nothing else of the
host is unless you mount it. See [spec §21](docs/spec.md#21-the-container-boundary).

## What it does not claim

Read the [threat model](docs/spec.md#2-threat-model) and the
[named residuals](docs/spec.md#18-named-residuals) before you rely on playpen. The residuals
list every gap that is known and accepted, and
[what is out of scope](docs/spec.md#19-out-of-scope) says what playpen will not do.

## Documentation

| | |
|---|---|
| [docs/spec.md](docs/spec.md) | What playpen is and does. The reference. |
| [docs/install.md](docs/install.md) | Installing, writing a policy by hand, minters. |
| [CONTEXT.md](CONTEXT.md) | The glossary. Every term the spec sets in bold. |
| [docs/adr/](docs/adr/) | Why each decision was made. |
| [docs/release.md](docs/release.md) | What gates a release. |
| [research/](research/) | The measurements behind the decisions. |

## Development

The toolchain is pinned in `rust-toolchain.toml`; `nix develop` provides it.

```sh
just build    # cargo build --all-targets --locked
just test     # cargo test --locked --no-fail-fast, the enforcement suite included
just schema   # regenerate schema/ from the serde types
```

CI also runs `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings` and
`nix flake check`. The [enforcement suite](docs/spec.md#17-the-enforcement-suite) confines real
processes on the host it runs on, and it defines what a backend must do. Issues live in
[GitHub issues](https://github.com/firefly-engineering/playpen/issues);
[AGENTS.md](AGENTS.md) has the conventions for agents working here.

## License

[Apache-2.0](LICENSE).
