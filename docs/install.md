# Installing playpen

playpen reads one policy file from a fixed search path ([spec §10.1](spec.md#101-location)) and
cannot tell who wrote it. On a Nix host the flake's module writes it; anywhere else you do. Either
way playpen itself has no runtime dependency on how it was installed
([spec §16](spec.md#16-distribution)).

## Nix

The flake exposes `homeManagerModules.default` (the primary tier), and `nixosModules.default` and
`darwinModules.default` for a host with no per-user Nix
([ADR 0015](adr/0015-the-nix-module-is-a-projection-and-home-manager-is-the-primary-tier.md)).

```nix
{ playpen, pkgs, ... }:
{
  imports = [ playpen.homeManagerModules.default ];

  programs.playpen = {
    enable = true;
    # Key for key the policy document (spec §10.3). Nothing here has a default: an option you do
    # not set is absent from the file.
    policy = {
      version = 1;
      workspaces.playpen.roots = [
        { path = "/Users/op/src/github.com/firefly-engineering/playpen"; mode = "readwrite"; }
      ];
      profiles.firefly = {
        workspaces = [ "playpen" ];
        # One root per store path in the closure.
        toolchain = playpen.lib.closureRoots [ pkgs.git pkgs.jujutsu ];
        env.set.CARGO_HOME.area = "playpen/cargo-cache"; # `!area playpen/cargo-cache`
      };
      shims.claude = {
        target = "/opt/homebrew/bin/claude";
        kind = "claude";
      };
    };
    # Shims are opt-in by kind: this links `claude` to playpen.
    shims.claude.enable = true;
  };
}
```

- The home-manager module writes `~/.config/playpen/policy.yaml`; the NixOS and nix-darwin
  modules write `/etc/playpen/policy.yaml`. A user document wins over the system one, which is
  then never read.
- The policy is checked as it is built, with `playpen check --no-filesystem`: a policy playpen
  would refuse fails the switch. On macOS a profile whose roots would not fit the compiled-profile
  ceiling ([spec §15.3](spec.md#153-the-compiled-profile-ceiling)) fails it too.
- `closureRoots` reads its closure while evaluating, so it needs import-from-derivation, which Nix
  allows unless `allow-import-from-derivation` is off.
- An `!area` value is written `{ area = "<workspace>/<area>"; }`, its untagged form.
- A shipped endpoint rule set ([spec §7.6](spec.md#76-endpoint-rule-sets)) is spliced in by name,
  and applies only to a route that names it:

  ```nix
  policy.fragments.endpoints.github-git-read-only = playpen.lib.endpoints.github-git-read-only;
  # and on the route: endpoints = [ "github-git-read-only" ];
  ```
- On NixOS the module also installs the dedicated floor ([spec §8.2](spec.md#82-the-floor)) in
  the system generation, where playpen finds it without `PLAYPEN_FLOOR`.

## Homebrew

This repository is its own tap ([ADR 0019](adr/0019-a-homebrew-toolchain-is-a-keg-list-and-a-shim-is-the-playpen-binary.md)).
Until a release is tagged the formula builds `main`:

```sh
brew tap firefly-engineering/playpen https://github.com/firefly-engineering/playpen
brew install --HEAD firefly-engineering/playpen/playpen
```

### The toolchain is a keg list

Grant each keg the agent needs by its `opt/` link, never `/opt/homebrew` whole: the prefix holds
SSH host private keys under `etc/ssh/` ([spec §8.3](spec.md#83-toolchain)). Homebrew closes the
list over dependencies; name the kegs you want and let it add the rest:

```sh
sh -c '{ printf "%s\n" "$@"; brew deps --installed --union "$@"; } | sort -u |
  while read -r keg; do echo "      - { path: $(brew --prefix)/opt/${keg##*/} }"; done' - node jj
```

Paste the output under the profile's `toolchain:`. Rerun it when you add a keg; `brew upgrade`
re-points the `opt/` links, so an upgrade needs nothing.

### Shims are links you place

A shim is a symlink to playpen named for its key in `shims` ([spec §11.3](spec.md#113-shims)).
For `shims.claude`:

```sh
ln -s "$(brew --prefix)/bin/playpen" ~/.local/bin/claude
```

Put the link in a directory the agent cannot write, and ahead of the real `claude` on your `PATH`.
playpen refuses to launch through a link or directory a profile can write.

### Shipped endpoint rule sets are data you copy

The formula installs the shipped endpoint rule sets
([spec §7.6](spec.md#76-endpoint-rule-sets)) under `$(brew --prefix)/share/playpen/endpoints/`,
one JSON file per set. playpen applies none of them by itself: copy a file's list in as the value
of `fragments.endpoints.<name>`, and name it on the route. JSON is YAML, so the list pastes as is:

```yaml
fragments:
  endpoints:
    github-git-read-only:
      [
        { "method": "GET", "path": "/**/info/refs" },
        { "method": "POST", "path": "/**/git-upload-pack" },
      ]
```

The copy is yours from then on: an upgrade changes the installed file, never your policy.

### Check the policy

There is no build to fail, so check the policy yourself after editing it:

```sh
playpen check
```

Without `--no-filesystem` this also checks that every root, exclusion and shim target exists on
this host.

## Apple's developer tools on macOS

The floor holds no developer tools. `/usr/bin/git`, `/usr/bin/cc` and `/usr/bin/xcrun` are stubs
that find the real tool in the active developer directory, so with no grant they report that no
developer tools were found, and nothing can link against the macOS SDK. Where that directory is
Xcode's, grant both of these under the profile's `toolchain:`, Homebrew host or not:

```yaml
version: 1
profiles:
  firefly:
    workspaces: []
    toolchain:
      - { path: /Applications/Xcode.app }
      - { path: /Library/Preferences/com.apple.dt.Xcode.plist }
```

Add the two roots to the profile you already have.

| Grant | What it is for | Without it |
|---|---|---|
| `/Applications/Xcode.app` | the tools and the SDK | the stubs report that no developer tools were found |
| `/Library/Preferences/com.apple.dt.Xcode.plist` | the host's record that the Xcode license was accepted | the tools stop with a license-agreement error |

The profile can then read and execute everything in the Xcode bundle, including anything you have
added to it, and can read the host-wide Xcode preferences file.

With both grants, on macOS 27.2 with playpen at `133702f` and Xcode.app as the active developer
directory, `xcrun --show-sdk-path` prints the SDK, `cc` builds a test file and `git` starts.

- **`git` still needs its configuration dealt with.** It stops on the host git config it cannot
  read ([spec §8.8](spec.md#88-concrete-consequences)).
- **`xcodebuild` warns once about `confstr` and `DARWIN_USER_CACHE_DIR`.** This is expected, and
  it carries on.
- **The Command Line Tools were not measured.** Where the active developer directory is
  `/Library/Developer/CommandLineTools` (`xcode-select -p` prints it), do not assume these two
  grants are the right ones.

## Tools on a routed host

playpen terminates TLS for a host a credential route names, so a client inside the boundary has to
trust the run's own certificate authority. Where a route resolves, playpen says so under two names:
`SSL_CERT_FILE`, a bundle of the host's roots and that authority, and `NODE_EXTRA_CA_CERTS`, the
authority alone. It writes no tool-specific name
([spec §9.2](spec.md#92-set-entries)).

Measured on macOS 27.2, confined, against a routed host, with nothing but playpen's own
environment:

| Tool | Reaches a routed host | What it needs |
|---|---|---|
| `/usr/bin/curl`, curl 8.21.0 and git 2.55.0 from Nix, wget 1.25.0, gh 2.101.0 from Nix, uv, npm, node 26.15.1, bun 1.5.0 | yes | nothing |
| cargo 1.98.1, which links the system libcurl | with a name of its own | `CARGO_HTTP_CAINFO`, naming the bundle |
| pip, on Python 3.15.3 | with a name of its own | `REQUESTS_CA_BUNDLE`, naming the bundle |
| go 1.26.5, stock | no | no variable changes it ([spec §18](spec.md#18-named-residuals)) |
| Python `urllib` | no | no variable changes it: it refuses the certificate's shape ([#207](https://github.com/firefly-engineering/playpen/issues/207)) |

Linux was not measured, for any row.

For a tool that needs a name of its own, map it from `SSL_CERT_FILE` in the devshell hook or the
wrapper that ships the tool. For cargo:

```sh
[ -z "${SSL_CERT_FILE:-}" ] || export CARGO_HTTP_CAINFO="$SSL_CERT_FILE"
```

The line has to run inside the boundary: the bundle's path is new on every run, so a value taken
outside, or written into the policy, names the wrong file. The guard leaves the name unset where
there is no bundle to name. The mapping for the Firefly devshells, and a Go that reads
`SSL_CERT_FILE` on macOS, are [toolbox#10](https://github.com/firefly-engineering/toolbox/issues/10).

## Minters for Anthropic

Both channels install `playpen-minter-anthropic` beside `playpen`: the reference minters for
Anthropic ([spec §7.5](spec.md#75-subscription-logins)). playpen models no service, so it never
runs one on its own: a policy names it in `minters`, and a credential route names the minter.

> **Never declare a minter that refreshes the host's Anthropic login.** Anthropic refresh tokens
> are single-use, so a minter that refreshes without writing back logs the host out within one
> access-token lifetime. Both of these only read.

The reference minter is a lookup of the dedicated grant `claude setup-token` mints: one year long,
scoped `user:inference`, with no refresh token. Mint it outside the boundary, then store it in
your own keystore item, never Claude Code's: the Keychain item `playpen-anthropic-setup-token` on
macOS, `~/.config/playpen/anthropic-setup-token.json` (mode 0600) on Linux. `store` reads the
token on stdin, so it is on no command line; paste it and end with Ctrl-D:

```sh
claude setup-token
playpen-minter-anthropic store
```

`store` records `expires_at` as a year from now. Repeat both steps when the grant expires; until
then the minter fails, refusing the run, rather than hand over a dead token.

The fallback, `host-login`, returns the access token of the host's own `claude` login, read-only:
Claude Code's Keychain item on macOS, and `$CLAUDE_CONFIG_DIR/.credentials.json`, else
`~/.claude/.credentials.json`, on Linux. It never refreshes, so it fails once that token has
expired until `claude` on the host has refreshed it.

```yaml
minters:
  anthropic:
    command: [playpen-minter-anthropic, setup-token]
  anthropic-host-login:
    command: [playpen-minter-anthropic, host-login]
profiles:
  firefly:
    credentials:
      - host: api.anthropic.com
        path_prefix: /
        minter: anthropic # or anthropic-host-login
        delivery: { env: CLAUDE_CODE_OAUTH_TOKEN }
```

`--service <name>` names a Keychain item and `--file <path>` a file, on either platform. On macOS
with `CLAUDE_CONFIG_DIR` set, Claude Code adds a hash of that directory to its item's name, so
`host-login` needs `--service` naming it.

## Minter for agy

Both channels also install `playpen-minter-agy`, the reference minter for agy's Google login
([spec §7.5](spec.md#75-subscription-logins)). Log agy in on the host, natively, outside the
boundary:

```sh
agy login
```

The minter returns that login's current access token, read from agy's own Keychain item (service
`gemini`, account `antigravity`) on macOS. **It refreshes**: when the token expires within
`--margin` seconds (default 600), it runs the host's own `agy usage --json` and reads the item again.
agy refreshes and saves its login only inside a threshold of its own, narrower than the margin
(measured on agy 1.6.0: not with 9 minutes left, but with 85 seconds), so an early run returns the
same token and playpen's renewal comes back for it. Google's refresh token is not single-use, so the
host stays logged in. The minter holds no client secret, and never makes the exchange itself.

`agy` is the first one on the minter's `PATH`; `--agy <path>` names another. It is given
`--agy-timeout` seconds (default 20, below playpen's default minter timeout of 30), and the minter
fails if it hangs or exits non-zero. A token agy did not refresh is returned with its true expiry
while it is still good, and fails the minter once it has expired.

`--service <name>` (with `--account <name>`) names a Keychain item and `--file <path>` a file, on
either platform. Where agy keeps its login on Linux is not known, so there the minter needs
`--file`.

### Running agy on the session phantom

Confined, agy holds the session phantom and nothing real
([ADR 0034](adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md)). A launch
wrapper of yours writes the phantom into agy's own login file, and the broker answers the refresh
agy makes with it. playpen writes no login file and does not know its format. The liveness suite
runs this section's two blocks as they stand here, so the text is the tested text.

The policy: the minter, a route on each of the four API hosts agy calls, and one on its token
endpoint that the broker answers. Every route delivers the phantom in `AGY_TOKEN`, which only the
wrapper reads.

```yaml
minters:
  agy:
    command: [playpen-minter-agy]
profiles:
  firefly:
    credentials:
      - host: daily-cloudcode-pa.googleapis.com
        path_prefix: /
        minter: agy
        delivery: { env: AGY_TOKEN }
      - host: www.googleapis.com
        path_prefix: /oauth2/
        minter: agy
        delivery: { env: AGY_TOKEN }
      - host: play.googleapis.com
        path_prefix: /
        minter: agy
        delivery: { env: AGY_TOKEN }
      - host: aicode.googleapis.com
        path_prefix: /
        minter: agy
        delivery: { env: AGY_TOKEN }
      - host: oauth2.googleapis.com
        path_prefix: /token
        minter: agy
        delivery: { env: AGY_TOKEN }
        answer: oauth-refresh
```

The wrapper is a POSIX `sh` script. Put it in a directory the agent cannot write, and launch it
in agy's place: `playpen run --agent agy -- agy-phantom -p '…'`.

```sh
#!/bin/sh
# agy-phantom: run agy confined on the session phantom (playpen's docs/install.md).
set -eu
phantom=${AGY_TOKEN:?the session phantom is not delivered in AGY_TOKEN}
dir="$HOME/.gemini/antigravity-cli"
login="$dir/antigravity-oauth-token-unified"
umask 077
mkdir -p "$dir"
printf '{"token":{"access_token":"%s","token_type":"Bearer","refresh_token":"%s","expiry":"%s"},"auth_method":"consumer","unified":true}\n' \
  "$phantom" "$phantom" "2999-01-01T00:00:00Z" >"$login"
: >"$login-session"
chmod 600 "$login" "$login-session"
export AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1
exec agy "$@"
```

- **It overwrites any login already in the agent state directory**, at every launch. If you
  logged agy in confined under
  [ADR 0033](adr/0033-a-kind-with-no-phantom-path-keeps-a-real-credential-inside-the-boundary.md)
  (`agy login --no-browser`), that login is a real Google refresh token the whole confined tree
  can read: remove `.gemini/antigravity-cli/antigravity-oauth-token-unified` from
  `<state directory>/agents/<profile>/agy` ([spec §5.6](spec.md#56-agent-state-directory)) before
  you switch. A confined `agy login` would write one again; the next launch overwrites it.
- `HOME` inside is the agent state directory, since agy's kind moves it
  ([spec §12](spec.md#12-the-kind-table)). The empty `-session` file beside the login and
  `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` are both needed: without the variable a confined agy reads
  no file and reports itself signed out. `printf` is the shell's builtin, so the phantom is on no
  command line.
- The expiry is far, so agy does not refresh on its own schedule. It refreshes on a `401` and in
  `agy login --status`, and the broker answers with the phantom and the minted credential's
  remaining lifetime. A host agy calls with no route gets the phantom and answers `401`; the
  refresh that follows is answered, and the rest of the run carries on. `www.googleapis.com` is
  the exception: agy signs in through it, so without that route it starts signed out.
- It runs the first `agy` on the search path inside the boundary, so agy's directory must be a
  toolchain root and on `PATH`. If a shim named `agy` launches the wrapper, write agy's real path
  on the last line, or the wrapper finds the shim.
- **Two launches of one profile race on the login file**, which they share. A later launch can
  rewrite it before an earlier agy has read it; that run then presents another run's phantom and
  fails with the provider's `401`. After start there is no race: agy reads the file once
  ([spec §18](spec.md#18-named-residuals)).
- The file names, the variable and the hosts are agy 1.6.0's, measured on macOS 27.
