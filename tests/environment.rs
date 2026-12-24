//! The constructed environment end to end ([spec §9]): what the confined child's `environ` holds,
//! and what `explain` says it holds.
//!
//! [spec §9]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#9-the-environment

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Value, json};

use common::{Fixture, assert_refused, os_bin};

/// A policy whose profile `p` has the fixture's root and the env table `env`.
fn with_env(fx: &Fixture, env: Value) -> std::path::PathBuf {
    fx.policy_named(
        "env.json",
        &json!({
            "version": 1,
            "fragments": {"env": {"rust": ["CARGO_HOME", "RUSTUP_HOME"]}},
            "workspaces": {"w": {"roots": [{"path": fx.root(), "mode": "readwrite"}]}},
            "profiles": {"p": {"workspaces": ["w"], "toolchain": [], "env": env}},
        }),
    )
}

/// The confined child's environment, as `env` prints it.
fn environ(fx: &Fixture, policy: &Path, host: &[(&str, &str)]) -> BTreeMap<String, String> {
    environ_without(fx, policy, host, &[])
}

/// [`environ`], on a host that lacks every name in `absent`: removed here rather than assumed
/// missing from the test's own environment, which a CI runner's toolchain setup fills in.
fn environ_without(
    fx: &Fixture,
    policy: &Path,
    host: &[(&str, &str)],
    absent: &[&str],
) -> BTreeMap<String, String> {
    let mut command = fx.run_under(policy, &[&os_bin("env")]);
    command.envs(host.iter().copied());
    for name in absent {
        command.env_remove(name);
    }
    let output = command.output().expect("playpen");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout)
        .expect("utf-8")
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

#[test]
fn nothing_reaches_the_child_that_playpen_did_not_put_there() {
    let fx = Fixture::new();
    let policy = with_env(&fx, json!({}));
    let env = environ(
        &fx,
        &policy,
        &[("PLAYPEN_TEST_SECRET", "decoy"), ("TERM", "xterm")],
    );
    // The test process carries cargo's variables and the decoy; the child carries the floor.
    assert!(std::env::var_os("CARGO_PKG_NAME").is_some(), "cargo set it");
    assert!(!env.contains_key("CARGO_PKG_NAME"), "{env:?}");
    assert!(!env.contains_key("PLAYPEN_TEST_SECRET"), "{env:?}");
    assert_eq!(env.get("TERM").map(String::as_str), Some("xterm"));
    let kind = playpen::kind::require("claude").expect("a known kind");
    let authored_by_kind = |name: &str| {
        name == kind.redirect
            || kind.suppression.iter().any(|(set, _)| *set == name)
            || kind.scratch.contains(&name)
            || kind.proxy.contains(&name)
    };
    let allowed: Vec<_> = env
        .keys()
        .filter(|name| !playpen::environment::FLOOR.contains(&name.as_str()))
        .filter(|name| {
            !name.starts_with("PLAYPEN_") && !["TMPDIR", "TMPPREFIX"].contains(&name.as_str())
        })
        .filter(|name| !authored_by_kind(name))
        .collect();
    assert!(allowed.is_empty(), "beyond the floor: {allowed:?}");
}

/// The stated kind's scratch entries name the run scratch, as `TMPDIR` does, whatever the host
/// says: Claude Code makes its own directory under `CLAUDE_CODE_TMPDIR`, else `/tmp`, and never
/// under `TMPDIR` ([#106](https://github.com/firefly-engineering/playpen/issues/106)).
#[test]
fn the_kinds_scratch_entries_name_the_run_scratch() {
    let fx = Fixture::new();
    let policy = with_env(&fx, json!({}));
    let env = environ(&fx, &policy, &[("CLAUDE_CODE_TMPDIR", "/tmp")]);
    let scratch = env.get("TMPDIR").expect("TMPDIR");
    assert_eq!(env.get("CLAUDE_CODE_TMPDIR"), Some(scratch));
}

/// zsh reads `TMPPREFIX`, not `TMPDIR`, for its temporary files, so it names a prefix in the run
/// scratch, whatever the host says ([#211](https://github.com/firefly-engineering/playpen/issues/211)).
#[test]
fn zshs_temporary_prefix_is_in_the_run_scratch() {
    let fx = Fixture::new();
    let policy = with_env(&fx, json!({}));
    let env = environ(&fx, &policy, &[("TMPPREFIX", "/tmp/zsh")]);
    let scratch = env.get("TMPDIR").expect("TMPDIR");
    assert_eq!(env.get("TMPPREFIX"), Some(&format!("{scratch}/zsh")));
}

/// The stated kind's suppression entries are set in every run of it, whatever the policy says,
/// so a guest's own sandbox stands down ([spec §12]).
///
/// [spec §12]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#12-the-kind-table
#[test]
fn the_kinds_suppression_entries_are_set_in_every_run() {
    let fx = Fixture::new();
    let policy = with_env(&fx, json!({}));
    // The host sets the opposite value: the entry is playpen's, so the host's never crosses.
    let env = environ(&fx, &policy, &[("CLAUDE_CODE_SANDBOXED", "0")]);
    assert_eq!(
        env.get("CLAUDE_CODE_SANDBOXED").map(String::as_str),
        Some("1")
    );
    // `omp` suppresses nothing, so nothing of `claude`'s is set under it.
    let mut command = fx.playpen(&["run", "--profile", "p", "--agent", "omp", "--policy"]);
    command.arg(&policy).arg("--").arg(os_bin("env"));
    let output = command.output().expect("playpen");
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).expect("utf-8");
    assert!(!text.contains("CLAUDE_CODE_SANDBOXED"), "{text}");
}

/// An unrecognised kind is a refusal: there is nowhere to put what playpen would need to know
/// about it ([spec §11.2]).
///
/// [spec §11.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#112-kind
#[test]
fn an_unknown_kind_is_refused() {
    let fx = Fixture::new();
    let policy = with_env(&fx, json!({}));
    let mut command = fx.playpen(&["run", "--profile", "p", "--agent", "codex", "--policy"]);
    command.arg(&policy).arg("--").arg(os_bin("true"));
    let output = command.output().expect("playpen");
    assert_refused(&output, "refusal.kind.unknown");
}

#[test]
fn home_and_path_pass_through_unrewritten() {
    let fx = Fixture::new();
    let policy = with_env(&fx, json!({}));
    let env = environ(
        &fx,
        &policy,
        &[("HOME", "/nonexistent/home"), ("PATH", "/a:/b")],
    );
    assert_eq!(env["HOME"], "/nonexistent/home");
    assert_eq!(env["PATH"], "/a:/b");
}

#[test]
fn allowed_and_fragment_names_pass_through_and_set_values_win_over_the_floor() {
    let fx = Fixture::new();
    let policy = with_env(
        &fx,
        json!({
            "allow": ["COLORTERM"],
            "fragments": ["rust"],
            "set": {"TERM": "dumb", "GIT_AUTHOR_NAME": "playpen agent"},
        }),
    );
    let env = environ_without(
        &fx,
        &policy,
        &[
            ("COLORTERM", "truecolor"),
            ("CARGO_HOME", "/c"),
            ("TERM", "xterm"),
        ],
        &["RUSTUP_HOME"],
    );
    assert_eq!(env["COLORTERM"], "truecolor");
    assert_eq!(env["CARGO_HOME"], "/c");
    assert!(!env.contains_key("RUSTUP_HOME"), "absent on the host");
    assert_eq!(env["TERM"], "dumb");
    assert_eq!(env["GIT_AUTHOR_NAME"], "playpen agent");
}

#[test]
fn an_unknown_env_fragment_is_refused() {
    let fx = Fixture::new();
    let policy = with_env(&fx, json!({"fragments": ["nope"]}));
    let output = fx
        .run_under(&policy, &[&os_bin("true")])
        .output()
        .expect("playpen");
    assert_refused(&output, "refusal.fragment.unknown");
    let output = fx
        .playpen(&[
            "check",
            "--no-filesystem",
            "--policy",
            policy.to_str().unwrap(),
        ])
        .output()
        .expect("playpen check");
    assert_eq!(output.status.code(), Some(125), "{output:?}");
}

#[test]
fn explain_shows_the_constructed_environment_with_its_provenance() {
    let fx = Fixture::new();
    let policy = with_env(
        &fx,
        json!({"fragments": ["rust"], "set": {"GIT_AUTHOR_NAME": "agent"}}),
    );
    let output = fx
        .playpen(&[
            "explain",
            "p",
            "--json",
            "--policy",
            policy.to_str().unwrap(),
        ])
        .env("CARGO_HOME", "/c")
        .env("HOME", "/home/u")
        .output()
        .expect("playpen explain");
    assert!(output.status.success(), "{output:?}");
    let resolved: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    let var = |name: &str| {
        resolved["env"]
            .as_array()
            .expect("env")
            .iter()
            .find(|var| var["name"] == name)
            .unwrap_or_else(|| panic!("{name} is not in {resolved}"))
            .clone()
    };
    assert_eq!(
        var("CARGO_HOME"),
        json!({"name": "CARGO_HOME", "value": null, "from": "fragment:rust"})
    );
    assert_eq!(var("HOME")["from"], "floor");
    assert_eq!(
        var("GIT_AUTHOR_NAME"),
        json!({"name": "GIT_AUTHOR_NAME", "value": "agent", "from": "profile:p.env.set.GIT_AUTHOR_NAME"})
    );
}

/// Both are coherence-tier refusals, so `check` makes them without looking at this host.
#[test]
fn check_refuses_a_reserved_or_forbidden_name() {
    let fx = Fixture::new();
    for (env, code) in [
        (json!({"set": {"TMPDIR": "/tmp"}}), "refusal.env.reserved"),
        (
            json!({"set": {"TMPPREFIX": "/tmp/zsh"}}),
            "refusal.env.reserved",
        ),
        (json!({"allow": ["TMPPREFIX"]}), "refusal.env.reserved"),
        (json!({"allow": ["SSH_AUTH_SOCK"]}), "refusal.env.forbidden"),
    ] {
        let policy = with_env(&fx, env);
        let output = fx
            .playpen(&[
                "check",
                "--no-filesystem",
                "--policy",
                policy.to_str().unwrap(),
            ])
            .output()
            .expect("playpen check");
        assert_eq!(output.status.code(), Some(125), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.starts_with(&format!("playpen: {code}: ")),
            "{stderr}"
        );
    }
}

/// `HOME` is reserved only in a run of a kind that redirects through it ([ADR 0031]): a profile
/// that sets or allow-lists it passes `check` and launches as `claude`, and is refused at launch
/// as `agy`, naming the name and the kind.
///
/// [ADR 0031]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0031-a-kind-with-no-private-redirect-moves-home.md
#[test]
fn home_is_reserved_only_in_a_run_of_a_kind_that_moves_it() {
    let fx = Fixture::new();
    for env in [json!({"set": {"HOME": "/tmp"}}), json!({"allow": ["HOME"]})] {
        let policy = with_env(&fx, env.clone());
        let check = fx
            .playpen(&[
                "check",
                "--no-filesystem",
                "--policy",
                policy.to_str().unwrap(),
            ])
            .output()
            .expect("playpen check");
        assert!(check.status.success(), "{env}: {check:?}");
        let claude = fx
            .run_under(&policy, &[&os_bin("true")])
            .output()
            .expect("playpen");
        assert!(claude.status.success(), "{env}: {claude:?}");
        let mut agy = fx.playpen(&["run", "--profile", "p", "--agent", "agy", "--policy"]);
        agy.arg(&policy).arg("--").arg(os_bin("true"));
        let output = agy.output().expect("playpen");
        let run = assert_refused(&output, "refusal.env.reserved");
        let message = fx.record(&run)["refusal"]["message"]
            .as_str()
            .expect("a message")
            .to_owned();
        assert!(message.contains("\"HOME\""), "{message}");
        assert!(message.contains("kind:agy"), "{message}");
    }
}
