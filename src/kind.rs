//! The kind table ([spec §12]): playpen-owned, compiled in, and the **only** place per-agent
//! knowledge lives. A kind is always stated, never inferred ([spec §11.2]).
//!
//! [spec §12]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#12-the-kind-table
//! [spec §11.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#112-kind

use std::path::{Path, PathBuf};

use crate::code::Code;
use crate::refusal::Refusal;

/// The redirect of a kind whose binary has no private one: the child's whole home moves to the
/// agent state directory, as a measured last resort ([ADR 0031]).
///
/// [ADR 0031]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0031-a-kind-with-no-private-redirect-moves-home.md
pub const HOME: &str = "HOME";

/// One agent kind.
#[derive(Debug)]
pub struct Kind {
    pub name: &'static str,
    /// The private variable that points the agent at its state directory, or [`HOME`] where the
    /// binary has none.
    pub redirect: &'static str,
    /// Entries set so a guest's own sandbox stands down; set only, never stripped.
    pub suppression: &'static [(&'static str, &'static str)],
    /// The agent's own variables naming its temporary directory, where it reads one of those in
    /// place of `TMPDIR`. Each is written with the run scratch, as `TMPDIR` is ([spec §5.7]).
    ///
    /// [spec §5.7]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#57-run-scratch
    pub scratch: &'static [&'static str],
    /// The agent's own variables naming an HTTPS proxy, where its model traffic reads one of
    /// those in place of `HTTPS_PROXY`. Each is written with the broker's address wherever
    /// `HTTPS_PROXY` is, and nowhere else ([spec §6.2]).
    ///
    /// [spec §6.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#62-the-broker
    pub proxy: &'static [&'static str],
    /// The agent's own home on the host, relative to `$HOME`. It is never granted ([spec §5.6]);
    /// it is where a **share** entry is resolved, which is the only way anything in it is reached
    /// from inside.
    ///
    /// [spec §5.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#56-agent-state-directory
    pub home: &'static str,
    /// How this kind reads instruction, where playpen knows ([spec §13.3]). `None` where it does
    /// not, and then nothing is rendered: a guess would be a file the agent never opens, stating
    /// facts about a boundary to nobody.
    ///
    /// [spec §13.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#133-presentation
    pub presentation: Option<Presentation>,
    /// The agent's own variable naming its config root, where that root holds state the redirect
    /// does not move. Written as a path relative to the child's `HOME` that reaches
    /// [`CONFIG_ROOT`] inside the agent state directory, because the agent joins it onto its home
    /// lexically.
    pub config_root: Option<&'static str>,
}

/// Where a kind's config root is pointed, inside its agent state directory ([`Kind::config_root`]).
/// A directory of its own, so the root's names never meet the agent directory's.
pub const CONFIG_ROOT: &str = "root";

/// What the presentation adapter needs of a kind ([spec §13.3]).
///
/// [spec §13.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#133-presentation
#[derive(Debug)]
pub struct Presentation {
    /// The file inside the agent state directory this kind reads for instruction, which the
    /// adapter owns.
    pub entry_point: &'static str,
    /// What this kind reads as "also read this file", as the prefix an absolute path follows. A
    /// share entry naming the entry point is composed by reference through it ([spec §5.6]).
    /// `None` where the kind has no import mechanism that reaches an absolute path, and then a
    /// share entry naming the entry point is `refusal.state.collision`.
    ///
    /// [spec §5.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#56-agent-state-directory
    pub import: Option<&'static str>,
}

impl Presentation {
    /// Whether a share entry named `entry` collides with this kind's instruction entry point in
    /// the one way that cannot be resolved: the adapter owns that file, and a kind with no import
    /// mechanism has no way to compose the shared one in by reference ([spec §5.6]).
    ///
    /// [spec §5.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#56-agent-state-directory
    pub fn collides_with(&self, entry: &str) -> bool {
        self.entry_point == entry && self.import.is_none()
    }
}

/// Every kind this playpen knows.
pub const KINDS: &[Kind] = &[
    Kind {
        name: "claude",
        redirect: "CLAUDE_CONFIG_DIR",
        suppression: &[("CLAUDE_CODE_SANDBOXED", "1")],
        // Claude Code 2.1.288 makes its own `claude-<uid>` directory under `CLAUDE_CODE_TMPDIR`,
        // else `/tmp`, and never under `TMPDIR`: without this the first `claude -p` confined dies
        // on `EPERM: mkdir '/tmp/claude-502'`
        // ([#106](https://github.com/firefly-engineering/playpen/issues/106)).
        scratch: &["CLAUDE_CODE_TMPDIR"],
        proxy: &[],
        home: ".claude",
        presentation: Some(Presentation {
            entry_point: "CLAUDE.md",
            import: Some("@"),
        }),
        config_root: None,
    },
    Kind {
        name: "omp",
        redirect: "PI_CODING_AGENT_DIR",
        suppression: &[],
        scratch: &[],
        // omp 18.8.2 on Bun 1.4 sends Anthropic inference over `node:https`, whose Bun shim drops a
        // tunnel, so `HTTPS_PROXY` leaves that traffic on the default route; it leaves it only for
        // a proxy named by `PI_PROXY` (`pi-ai/src/providers/cowork-fetch.ts`). Confined without
        // it, a request on a route that denies everything came back as Anthropic's own `401`
        // rather than the broker's `403`: it never reached the proxy
        // ([#107](https://github.com/firefly-engineering/playpen/issues/107)).
        proxy: &["PI_PROXY"],
        // `PI_CODING_AGENT_DIR` redirects omp's *agent* directory, which is `~/.omp/agent` by
        // default (`pi-utils/src/dirs.ts`), so that is the home a share entry is resolved in.
        home: ".omp/agent",
        // omp 18.8.2 reads `<PI_CODING_AGENT_DIR>/AGENTS.md` for instruction
        // (`discovery/builtin.ts`), and follows an `@<path>` at the start of a line or after
        // whitespace, absolute paths included (`discovery/at-imports.ts`). Confirmed by `L-omp`
        // ([#107](https://github.com/firefly-engineering/playpen/issues/107)).
        presentation: Some(Presentation {
            entry_point: "AGENTS.md",
            import: Some("@"),
        }),
        // omp 18.8.2 keeps its daemon registry, logs and caches under its config root,
        // `path.join(os.homedir(), PI_CONFIG_DIR ?? ".omp")` (`pi-utils/src/dirs.ts`), whatever
        // `PI_CODING_AGENT_DIR` says: confined without this, `omp -p` dies on `EPERM` making
        // `~/.omp/run/daemons` ([#156](https://github.com/firefly-engineering/playpen/issues/156)).
        // The join is lexical, so a relative value reaches the state directory wherever it is.
        config_root: Some("PI_CONFIG_DIR"),
    },
    Kind {
        name: "agy",
        // antigravity 1.6.0 has no private redirect: `ANTIGRAVITY_GEMINI_DIR`,
        // `ANTIGRAVITY_APP_DATA_DIR`, `ANTIGRAVITY_EXECUTABLE_DATA_DIR` and
        // `ANTIGRAVITY_SIDECAR_APP_DATA_DIR` move nothing, and on a fresh `HOME` it makes
        // `.gemini/config` and `.gemini/antigravity-cli` there
        // ([#177](https://github.com/firefly-engineering/playpen/issues/177)).
        redirect: HOME,
        // antigravity 1.6.0's `agents`, confined, starts no sandbox; its terminal sandbox is
        // opt-in (`--sandbox`, or its own settings), per its help and changelog. A shell command
        // in a confined `-p` run, on the session phantom, needed none
        // ([#195](https://github.com/firefly-engineering/playpen/issues/195)).
        suppression: &[],
        // antigravity 1.6.0's `agents`, confined under `--trace-denials`, wrote nothing outside
        // `HOME` and the run scratch.
        scratch: &[],
        // antigravity 1.6.0 is a Go binary that honours `HTTPS_PROXY`: confined, its model traffic
        // reached the broker's routes with nothing of its own set. Its credential is the session
        // phantom, which an operator's launch wrapper writes into its login file; the routes are
        // policy, so nothing of it is in this table (ADR 0034,
        // [#195](https://github.com/firefly-engineering/playpen/issues/195)).
        proxy: &[],
        // Confined, `agy agents` made its state under the moved `HOME`'s `.gemini` and reached
        // nothing under the real one.
        home: ".gemini",
        // antigravity 1.6.0 reads `~/.gemini/AGENTS.md` and `~/.gemini/GEMINI.md` both as global
        // rules, so the adapter takes `AGENTS.md` and an operator's `GEMINI.md` is linked beside
        // it. Its `@[label](path)` include reaches only files under the rule's own directory:
        // an absolute path, a `../` path and a symlink out are all left unexpanded, so it has no
        // import a shared entry point could be composed through
        // ([#177](https://github.com/firefly-engineering/playpen/issues/177)).
        presentation: Some(Presentation {
            entry_point: "AGENTS.md",
            import: None,
        }),
        config_root: None,
    },
];

impl Kind {
    /// Where the agent keeps what it would keep in its agent home, inside `agent_state`: the
    /// directory itself where the redirect is private, and the agent home's place under the moved
    /// `HOME` where it is [`HOME`]. Share entries are linked, and the entry point rendered, there.
    pub fn agent_dir(&self, agent_state: &Path) -> PathBuf {
        if self.redirect == HOME {
            agent_state.join(self.home)
        } else {
            agent_state.to_owned()
        }
    }

    /// The provenance of everything this kind authors ([spec §10.4]), which is the only bridge
    /// from a constructed entry back to the table that wrote it.
    ///
    /// [spec §10.4]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#104-the-resolved-form
    pub fn from(&self) -> String {
        format!("kind:{}", self.name)
    }
}

/// The kind named `name`, if this playpen knows it.
pub fn get(name: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|kind| kind.name == name)
}

/// The kind named `name`, or the refusal that this playpen knows no such kind: there is nowhere to
/// put what playpen would need to know about it ([spec §11.2]).
///
/// [spec §11.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#112-kind
pub fn require(name: &str) -> Result<&'static Kind, Refusal> {
    get(name).ok_or_else(|| {
        Refusal::new(
            Code::KindUnknown,
            format!(
                "unknown agent kind {name:?}; known kinds: {}",
                KINDS
                    .iter()
                    .map(|kind| kind.name)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A kind is always stated, never inferred, so an unrecognised one is a refusal that names
    /// what this playpen does know.
    #[test]
    fn an_unrecognised_kind_refuses_naming_the_known_ones() {
        let refusal = require("codex").expect_err("refused");
        assert_eq!(refusal.code, Code::KindUnknown);
        assert!(refusal.message().contains("\"codex\""), "{refusal}");
        assert!(refusal.message().contains("claude, omp, agy"), "{refusal}");
    }

    /// The one unresolvable collision is the entry point of a kind that cannot import: anything
    /// else a share list names is linked, and a kind that imports composes its own entry point by
    /// reference.
    #[test]
    fn only_an_unimportable_entry_point_collides() {
        let imports = Presentation {
            entry_point: "CLAUDE.md",
            import: Some("@"),
        };
        assert!(!imports.collides_with("CLAUDE.md"));
        assert!(!imports.collides_with("settings.json"));
        let cannot = Presentation {
            entry_point: "CLAUDE.md",
            import: None,
        };
        assert!(cannot.collides_with("CLAUDE.md"));
        assert!(!cannot.collides_with("settings.json"));
    }

    /// A kind that moves `HOME` finds its agent home under the moved one; any other finds it in
    /// the agent state directory itself.
    #[test]
    fn the_agent_dir_follows_the_redirect() {
        let state = Path::new("/state/agents/p/k");
        assert_eq!(require("claude").expect("known").agent_dir(state), state);
        assert_eq!(
            require("agy").expect("known").agent_dir(state),
            state.join(".gemini")
        );
    }

    /// Every kind has a state-dir redirect: a kind whose binary has no private one moves `HOME`,
    /// and never gets an `XDG_CONFIG_HOME` exception, so the table cannot hold one ([spec §12]).
    ///
    /// [spec §12]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#12-the-kind-table
    #[test]
    fn every_kind_redirects_its_own_state_directory() {
        for kind in KINDS {
            assert!(!kind.redirect.is_empty(), "{}", kind.name);
            assert_ne!(kind.redirect, "XDG_CONFIG_HOME", "{}", kind.name);
            assert_eq!(kind.from(), format!("kind:{}", kind.name));
        }
    }
}
