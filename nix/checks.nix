# The module's own checks: each tier emits a policy playpen accepts, a policy playpen would refuse
# fails the build, and shims exist only for an enabled kind.
{
  self,
  nixpkgs,
  home-manager,
  darwin,
  system,
}:
let
  pkgs = nixpkgs.legacyPackages.${system};
  inherit (pkgs) lib;
  playpen = self.packages.${system}.playpen;
  jjConfig = pkgs.writeText "jj-config.toml" ''
    user = { name = "playpen agent", email = "agent@example.invalid" }
    signing.behavior = "drop"
  '';

  # Every shape the option tree has to carry: a tagged union, a one-of table, a tag-or-string
  # value, a free-form table, and a closure and a shipped endpoint rule set spliced in by name.
  policy = {
    version = 1;
    definitions.note = "free-form";
    minters.gh.command = [ "/etc/playpen/minters/gh" ];
    fragments = {
      env.rust = [ "RUSTUP_HOME" ];
      endpoints.github-git-read-only = self.lib.endpoints.github-git-read-only;
    };
    workspaces.w = {
      roots = [
        {
          path = "/home/op/src/w";
          mode = "readwrite";
        }
      ];
      areas = {
        cache = {
          lifetime = "persistent";
          concurrency = "shared";
        };
        target.lifetime = "ephemeral";
        xdg-config.lifetime = "ephemeral";
      };
      forge.org = "firefly-engineering";
      credentials = [
        {
          host = "github.com";
          path_prefix = "/firefly-engineering/";
          minter = "gh";
          delivery.env = "GH_TOKEN";
          endpoints = [ "github-git-read-only" ];
        }
      ];
    };
    profiles.p = {
      workspaces = [ "w" ];
      toolchain = self.lib.closureRoots [
        pkgs.hello
        jjConfig
      ];
      env = {
        fragments = [ "rust" ];
        set = {
          CARGO_HOME.area = "w/cache";
          # The host PATH names profile directories no grant covers (spec §8.8).
          PATH = lib.makeBinPath [ pkgs.hello ];
          GIT_CONFIG_NOSYSTEM = "1";
          XDG_CONFIG_HOME.area = "w/xdg-config";
          JJ_CONFIG = "${jjConfig}";
          GIT_AUTHOR_NAME = "playpen agent";
        };
      };
    };
    shims = {
      claude = {
        target = "/opt/homebrew/bin/claude";
        kind = "claude";
        flags = [ "--dangerously-skip-permissions" ];
      };
      omp = {
        target = "/home/op/.local/bin/omp";
        kind = "omp";
        profile = "p";
      };
    };
  };

  home =
    extra:
    (home-manager.lib.homeManagerConfiguration {
      inherit pkgs;
      modules = [
        self.homeManagerModules.default
        {
          home = {
            username = "op";
            homeDirectory = "/home/op";
            stateVersion = "25.05";
            # nix-pins moves nixpkgs and home-manager together.
            enableNixpkgsReleaseCheck = false;
          };
          programs.playpen = {
            enable = true;
            inherit policy;
            shims.claude.enable = true;
          };
        }
        extra
      ];
    }).config;

  document = (home { }).xdg.configFile."playpen/policy.yaml".source;
  shims = lib.findFirst (p: p.name == "playpen-shims") null (home { }).home.packages;

  # Fails to build, saying `expected`: a failure for any other reason is not this one.
  refused =
    name: expected: extra:
    let
      failure = pkgs.testers.testBuildFailure (home extra).xdg.configFile."playpen/policy.yaml".source;
    in
    pkgs.runCommand name { } ''
      grep -F ${lib.escapeShellArg expected} ${failure}/testBuildFailure.log
      touch $out
    '';

  # Fails the build unless `grep` reads the file and finds no match (exit 1): both a match (exit 0)
  # and a read error such as a missing file or directory (exit 2) fail the check (ADR 0016).
  # A bare `! grep` is ignored by bash's `set -e`.
  assertAbsent = args: ''{ rc=0; grep ${args} || rc=$?; [ "$rc" -eq 1 ]; }'';
in
{
  # A standalone home-manager configuration, so the module reads no `osConfig`: there is none.
  home-document = pkgs.runCommand "home-document" { nativeBuildInputs = [ pkgs.yq-go ]; } ''
    # Unset options are absent, never null.
    ${assertAbsent "-q null ${document}"}
    [ "$(yq '.profiles.p.env.set.CARGO_HOME.area' ${document})" = w/cache ]
    # A store path is a literal value, never a module to import.
    [ "$(yq '.profiles.p.env.set.JJ_CONFIG' ${document})" = ${jjConfig} ]
    [ "$(yq -o=json -I=0 '.fragments.endpoints["github-git-read-only"]' ${document})" = \
      "$(yq -p=json -o=json -I=0 . ${../endpoints/github-git-read-only.json})" ]
    [ "$(yq '.profiles.p.toolchain[].path' ${document})" = "$(cat ${
      pkgs.closureInfo {
        rootPaths = [
          pkgs.hello
          jjConfig
        ];
      }
    }/store-paths)" ]
    touch $out
  '';

  home-shims = pkgs.runCommand "home-shims" { } ''
    [ "$(readlink ${shims}/bin/claude)" = ${lib.getExe playpen} ]
    # `omp` is a kind nobody enabled.
    [ ! -e ${shims}/bin/omp ]
    touch $out
  '';

  # A profile naming a workspace that does not exist is incoherent.
  home-incoherent = refused "home-incoherent" "refusal.workspace.unknown" {
    programs.playpen.policy.profiles.p.workspaces = lib.mkForce [ "nowhere" ];
  };
}
// lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
  # 1,500 distinct store-path-shaped roots compile to about 93 kB, well over the ceiling.
  home-over-ceiling = refused "home-over-ceiling" "over macOS's ceiling of 65535" {
    programs.playpen.policy.profiles.p.toolchain = lib.mkForce (
      map (i: {
        path = "/nix/store/${lib.substring 0 32 (builtins.hashString "sha256" (toString i))}-pkg-1.0";
      }) (lib.range 1 1500)
    );
  };

  nix-darwin-document =
    (darwin.lib.darwinSystem {
      inherit system;
      modules = [
        self.darwinModules.default
        {
          system.stateVersion = 6;
          programs.playpen = {
            enable = true;
            inherit policy;
          };
        }
      ];
    }).config.environment.etc."playpen/policy.yaml".source;
}
// lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
  let
    nixos =
      extra:
      (nixpkgs.lib.nixosSystem {
        modules = [
          self.nixosModules.default
          {
            nixpkgs.hostPlatform = system;
            system.stateVersion = "25.05";
            boot.loader.grub.enable = false;
            fileSystems."/" = {
              device = "none";
              fsType = "tmpfs";
            };
            programs.playpen = {
              enable = true;
              inherit policy;
            };
          }
          extra
        ];
      }).config;

    # Distinct store paths that differ from playpen's own `bash` and `coreutils`, each carrying a
    # transitive dependency (`dash` and `hello`) so the check proves the floor takes their whole
    # closures, not just the link target's top-level path.
    altBinsh = pkgs.runCommand "alt-binsh" { } ''
      mkdir -p "$out/bin"
      ln -s ${pkgs.dash}/bin/dash "$out/bin/sh"
    '';
    altUsrbinenv = pkgs.runCommand "alt-usrbinenv" { } ''
      mkdir -p "$out/bin"
      ln -s ${pkgs.hello}/bin/hello "$out/bin/env"
    '';
  in
  {
    # The dedicated floor carries the OS's standard commands (`grep`, `sed`, `find`, `xargs`,
    # `awk` alongside `coreutils` and `sh`), each resolving into a store path on its declared
    # closure list (#232).
    floor-commands =
      let
        floor = self.packages.${system}.floor;
      in
      pkgs.runCommand "floor-commands" { } ''
        closure=${floor}/closure
        [ -s "$closure" ]
        if grep -Fxq /nix/store "$closure"; then
          exit 1
        fi
        for cmd in true sh grep sed find xargs awk; do
          exe=${floor}/bin/$cmd
          [ -x "$exe" ]
          target=$(readlink -f "$exe")
          rel=''${target#/nix/store/}
          [ "$rel" != "$target" ]
          grep -Fxq "/nix/store/''${rel%%/*}" "$closure"
        done
        touch $out
      '';

    nixos-document =
      let
        config = nixos { };
      in
      pkgs.runCommand "nixos-document" { } ''
        cp ${config.environment.etc."playpen/policy.yaml".source} $out
        [ -e ${config.system.path}/share/playpen/floor/closure ]
      '';

    # A NixOS host whose `/bin/sh` and `/usr/bin/env` point to packages other than playpen's own
    # gets both — and their transitive closures — in its module-installed floor (#230).
    nixos-floor-host-links =
      let
        config = nixos {
          environment.binsh = "${altBinsh}/bin/sh";
          environment.usrbinenv = "${altUsrbinenv}/bin/env";
        };
      in
      pkgs.runCommand "nixos-floor-host-links" { } ''
        closure=${config.system.path}/share/playpen/floor/closure
        # Non-vacuous: neither target is in playpen's standalone flake floor.
        ${assertAbsent "-Fxq ${altBinsh} ${self.packages.${system}.floor}/closure"}
        ${assertAbsent "-Fxq ${altUsrbinenv} ${self.packages.${system}.floor}/closure"}
        # Both host targets and their transitive closures are in the NixOS system floor.
        grep -Fxq ${altBinsh} "$closure"
        grep -Fxq ${pkgs.dash} "$closure"
        grep -Fxq ${altUsrbinenv} "$closure"
        grep -Fxq ${pkgs.hello} "$closure"
        # The floor stays a declared closure: no coarse `/nix/store` grant, and no marker leak.
        ${assertAbsent ''-Fxq /nix/store "$closure"''}
        ${assertAbsent ''-q playpen-floor-extra-roots "$closure"''}
        touch $out
      '';

    # A host that has turned either or both links off still builds and keeps the remaining link
    # (and the floor's own commands) in its closure.
    nixos-floor-without-host-links =
      let
        noBinsh = nixos {
          environment.binsh = null;
          environment.usrbinenv = "${altUsrbinenv}/bin/env";
        };
        noUsrbinenv = nixos {
          environment.binsh = "${altBinsh}/bin/sh";
          environment.usrbinenv = null;
        };
        neither = nixos {
          environment.binsh = null;
          environment.usrbinenv = null;
        };
      in
      pkgs.runCommand "nixos-floor-without-host-links" { } ''
        [ -s ${noBinsh.system.path}/share/playpen/floor/closure ]
        [ -s ${noUsrbinenv.system.path}/share/playpen/floor/closure ]
        [ -s ${neither.system.path}/share/playpen/floor/closure ]
        [ -x ${neither.system.path}/share/playpen/floor/bin/true ]
        [ -x ${neither.system.path}/share/playpen/floor/bin/sh ]
        grep -Fxq ${altUsrbinenv} ${noBinsh.system.path}/share/playpen/floor/closure
        grep -Fxq ${altBinsh} ${noUsrbinenv.system.path}/share/playpen/floor/closure
        touch $out
      '';
  }
)
