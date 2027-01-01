# A dedicated floor, for a host whose OS is not an FHS tree ([spec §8.2], [ADR 0023]). It carries
# the OS's own command binaries under `bin`, the canary among them at `bin/true`, and at `closure`
# the store paths they need, one per line.
#
# `closureInfo` is the generator and the only author of that list, as for a toolchain closure
# ([spec §8.3], [spec §16.1]): nothing hand-written can widen it, and playpen grants one root per
# line rather than a coarse `/nix/store` root, which would be a leak.
#
# coreutils, bash, gnugrep, gnused, findutils and gawk, because that is what the FHS floor already
# grants: `/bin` and `/usr/bin` are floor subtrees, so on an FHS host every standard OS command —
# shell, core utilities, and `grep`, `sed`, `find`, `xargs` and `awk` — is inside the floor. A
# floor carrying less than that would be a narrower floor, not a faithful one.
#
# `extraRoots` carries host-configured paths — on NixOS, `environment.binsh` and
# `environment.usrbinenv` — whose targets may live in different store paths from `pkgs.bash` and
# `pkgs.coreutils`. Each entry may be a file subpath inside a store path (such as
# `${pkgs.bashInteractive}/bin/sh`), which `exportReferencesGraph` under structured attrs rejects
# on older Nix and Lix; writing the paths to a file lets Nix's reference scanner extract their
# store paths, and the marker file itself is stripped from the emitted closure list.
#
# [spec §8.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#82-the-floor
# [spec §8.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#83-toolchain
# [spec §16.1]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#161-nix
# [ADR 0023]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0023-the-floor-on-a-non-fhs-host-is-a-declared-closure.md
{
  pkgs,
  extraRoots ? [ ],
}:
let
  inherit (pkgs) lib;
  packages = [
    pkgs.coreutils
    pkgs.bash
    pkgs.gnugrep
    pkgs.gnused
    pkgs.findutils
    pkgs.gawk
  ];
  hasExtra = extraRoots != [ ];
  extraFile = pkgs.writeText "playpen-floor-extra-roots" (
    lib.concatMapStringsSep "\n" (p: "${p}") extraRoots
  );
  closure = pkgs.closureInfo {
    rootPaths = packages ++ lib.optional hasExtra extraFile;
  };
in
pkgs.runCommand "playpen-floor" { } ''
  mkdir -p "$out/bin"
  for pkg in ${lib.escapeShellArgs packages}; do
    for exe in "$pkg"/bin/*; do
      ln -s "$exe" "$out/bin/$(basename "$exe")"
    done
  done
  ${
    if hasExtra then
      ''grep -Fxv ${extraFile} ${closure}/store-paths > "$out/closure"''
    else
      ''cp ${closure}/store-paths "$out/closure"''
  }
''
