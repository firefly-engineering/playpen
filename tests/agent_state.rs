//! The agent state directory end to end ([spec §5.6]): where the kind's redirect points, who
//! shares it, and what stays out of reach.
//!
//! [spec §5.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#56-agent-state-directory

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use tempfile::TempDir;

use common::{DENIAL_ERRNOS, Fixture, os_bin, probe_outside};

fn assert_denied(v: &Value) {
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["enoent"], false, "a denial never reads as absence: {v}");
    let errno = v["errno"].as_i64().expect("errno") as i32;
    assert!(DENIAL_ERRNOS.contains(&errno), "errno {errno}: {v}");
}

/// A policy with two profiles over the one workspace: they share the work, and not the agent's
/// history ([ADR 0021]).
///
/// [ADR 0021]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0021-agent-state-belongs-to-the-profile.md
fn two_profiles(fx: &Fixture) -> PathBuf {
    let profile = json!({"workspaces": ["w"], "toolchain": []});
    fx.policy_named(
        "agent-state.json",
        &json!({
            "version": 1,
            "workspaces": {"w": {"roots": [{"path": fx.root(), "mode": "readwrite"}]}},
            "profiles": {"p": profile, "q": profile},
        }),
    )
}

/// `playpen run` of `profile` as `kind` under `policy`.
fn run(fx: &Fixture, policy: &Path, profile: &str, kind: &str, argv: &[&str]) -> Command {
    let mut command = fx.playpen(&["run", "--profile", profile, "--agent", kind, "--policy"]);
    command.arg(policy).arg("--").args(argv);
    command
}

/// What the kind's redirect variable holds inside a run of `profile` as `kind`.
fn redirect(fx: &Fixture, policy: &Path, profile: &str, kind: &str) -> PathBuf {
    let name = playpen::kind::require(kind).expect("a known kind").redirect;
    let output = run(fx, policy, profile, kind, &[&os_bin("env")])
        .output()
        .expect("playpen");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout)
        .expect("utf-8")
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(var, _)| *var == name)
        .map(|(_, value)| PathBuf::from(value))
        .unwrap_or_else(|| panic!("{name} is not in the child's environment"))
}

/// The redirect names a directory the agent can write, keyed by profile and kind.
#[test]
fn the_redirect_names_a_writable_directory_keyed_by_profile_and_kind() {
    let fx = Fixture::new();
    let policy = two_profiles(&fx);
    let dir = redirect(&fx, &policy, "p", "claude");
    assert!(dir.is_dir(), "{dir:?} was not created");
    assert!(
        // Resolved, as playpen resolves it: a temporary directory is under a symlink on macOS.
        dir.starts_with(
            fx.state_home()
                .canonicalize()
                .expect("canonical")
                .join("playpen")
        ),
        "the agent state directory is playpen's own: {dir:?}"
    );
    let written = dir.join("history.jsonl");
    assert_eq!(
        fx.probe_under(&policy, &["write", written.to_str().unwrap()])["ok"],
        true,
        "the agent cannot write its own state directory"
    );
}

/// Two profiles sharing a workspace get different directories, and one profile's two kinds do
/// too: the directory holds whatever the writing run could read.
#[test]
fn two_profiles_sharing_a_workspace_get_different_directories() {
    let fx = Fixture::new();
    let policy = two_profiles(&fx);
    let p = redirect(&fx, &policy, "p", "claude");
    let q = redirect(&fx, &policy, "q", "claude");
    let omp = redirect(&fx, &policy, "p", "omp");
    assert_ne!(p, q);
    assert_ne!(p, omp);
}

/// Shared by every run of the profile, concurrently: there is no lock and no `concurrency` field,
/// because the agent handles its own.
#[test]
fn concurrent_runs_of_one_profile_share_the_directory() {
    let fx = Fixture::new();
    let policy = two_profiles(&fx);
    let first = redirect(&fx, &policy, "p", "claude");
    // A run that holds the directory open while a second one starts.
    let mut held = run(&fx, &policy, "p", "claude", &[&os_bin("sleep"), "5"])
        .spawn()
        .expect("spawn");
    let second = redirect(&fx, &policy, "p", "claude");
    assert_eq!(first, second);
    let _ = held.kill();
    let _ = held.wait();
}

/// The real `~/.claude` is never granted: the redirect is what the agent gets, and the host's own
/// agent home is outside every grant.
#[test]
fn the_real_agent_home_stays_unreadable() {
    let fx = Fixture::new();
    let policy = two_profiles(&fx);
    let home = TempDir::new().expect("home");
    let real = home.path().join(".claude");
    std::fs::create_dir(&real).expect("mkdir");
    let credentials = real.join(".credentials.json");
    std::fs::write(&credentials, "{\"token\":\"decoy\"}").expect("seed");
    let credentials = credentials.to_str().expect("a UTF-8 path");
    assert_eq!(
        probe_outside(&["read", credentials])["ok"],
        true,
        "readable outside"
    );
    assert_denied(&fx.probe_under(&policy, &["read", credentials]));
}

/// A real `~/.claude` holding `settings.json`, which the policy shares, and `.credentials.json`,
/// which it does not. Returns the home and the policy.
fn with_share(fx: &Fixture, share: Value) -> (TempDir, PathBuf) {
    let home = TempDir::new().expect("home");
    let agent_home = home.path().join(".claude");
    std::fs::create_dir(&agent_home).expect("mkdir");
    std::fs::write(agent_home.join("settings.json"), "{\"theme\":\"dark\"}").expect("seed");
    std::fs::write(
        agent_home.join(".credentials.json"),
        "{\"token\":\"decoy\"}",
    )
    .expect("seed");
    let policy = fx.policy_named(
        "share.json",
        &json!({
            "version": 1,
            "workspaces": {"w": {"roots": [{"path": fx.root(), "mode": "readwrite"}]}},
            "profiles": {"p": {
                "workspaces": ["w"],
                "toolchain": [],
                "agent_state": {"claude": {"share": share}},
            }},
        }),
    );
    (home, policy)
}

/// A run of profile `p` as `claude` under `policy`, with `home` as the caller's home.
fn run_at_home(fx: &Fixture, policy: &Path, home: &Path, argv: &[&str]) -> Command {
    let mut command = run(fx, policy, "p", "claude", argv);
    command.env("HOME", home);
    command
}

/// The agent state directory of profile `p` as `claude`, with `home` as the caller's home.
fn redirect_at_home(fx: &Fixture, policy: &Path, home: &Path) -> PathBuf {
    let name = playpen::kind::require("claude")
        .expect("a known kind")
        .redirect;
    let output = run_at_home(fx, policy, home, &[&os_bin("env")])
        .output()
        .expect("playpen");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout)
        .expect("utf-8")
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(var, _)| *var == name)
        .map(|(_, value)| PathBuf::from(value))
        .unwrap_or_else(|| panic!("{name} is not in the child's environment"))
}

/// A named entry is readable inside the state directory and not writable; the list is
/// default-deny, so an unnamed one from the same agent home is not visible at all ([spec §5.6]).
///
/// [spec §5.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#56-agent-state-directory
#[test]
fn a_named_share_entry_is_readable_inside_and_an_unnamed_one_is_not() {
    let fx = Fixture::new();
    let (home, policy) = with_share(&fx, json!(["settings.json"]));
    let dir = redirect_at_home(&fx, &policy, home.path());
    let shared = dir.join("settings.json");
    let unnamed = dir.join(".credentials.json");
    // Outside first: the entry is there, and it is where playpen says it is.
    assert!(shared.symlink_metadata().expect("the link").is_symlink());
    assert_eq!(
        std::fs::read_link(&shared).expect("the link"),
        home.path()
            .canonicalize()
            .expect("canonical")
            .join(".claude/settings.json")
    );
    let probe = fx.probe();
    let inside = |argv: &[&str]| {
        let mut full = vec![probe.to_str().expect("a UTF-8 path")];
        full.extend(argv);
        let output = run_at_home(&fx, &policy, home.path(), &full)
            .output()
            .expect("playpen");
        common::verdict(output)
    };
    assert_eq!(inside(&["read", shared.to_str().unwrap()])["ok"], true);
    assert_denied(&inside(&["write", shared.to_str().unwrap()]));
    // Not visible: no link was made, and the real file is outside every grant.
    assert!(!unnamed.exists(), "{unnamed:?} is visible");
    let real = home.path().join(".claude/.credentials.json");
    assert_denied(&inside(&["read", real.to_str().unwrap()]));
}

/// A share list that silently shared nothing would read as a working policy, so a missing source
/// refuses.
#[test]
fn a_missing_share_source_refuses() {
    let fx = Fixture::new();
    let (home, policy) = with_share(&fx, json!(["settings.json", "gone.json"]));
    let output = run_at_home(&fx, &policy, home.path(), &[&os_bin("true")])
        .output()
        .expect("playpen");
    let run = common::assert_refused(&output, "refusal.root.missing");
    let message = fx.record(&run)["refusal"]["message"]
        .as_str()
        .expect("a message")
        .to_owned();
    assert!(
        message.contains("profile:p.agent_state.claude.share[1]"),
        "{message}"
    );
    assert!(message.contains("gone.json"), "{message}");
}

/// The presentation adapter owns the kind's instruction entry point, rendered from the manifest
/// and renamed into place on every launch ([spec §13.3]). A share entry naming that same file is
/// composed **by reference**: the rendered file ends with the kind's `@` import of the real path,
/// which is granted read and never write ([spec §5.6]).
///
/// [spec §13.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#133-presentation
/// [spec §5.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#56-agent-state-directory
#[test]
fn the_entry_point_is_rendered_and_a_shared_one_is_imported() {
    let fx = Fixture::new();
    let (home, policy) = with_share(&fx, json!([]));
    // Without a share entry: the adapter's file alone, stating facts and importing nothing.
    let dir = redirect_at_home(&fx, &policy, home.path());
    let entry = dir.join("CLAUDE.md");
    let rendered = std::fs::read_to_string(&entry).expect("the rendered entry point");
    assert!(rendered.contains("PLAYPEN_MANIFEST"), "{rendered}");
    assert!(rendered.contains(fx.root().to_str().unwrap()), "{rendered}");
    assert!(!rendered.contains('@'), "nothing to import: {rendered}");
    assert!(
        !entry.symlink_metadata().expect("the file").is_symlink(),
        "the entry point is the adapter's own file"
    );

    // With one: the same facts, and the real file imported at the end.
    let real = home.path().join(".claude/CLAUDE.md");
    std::fs::write(&real, "# the operator's own instructions\n").expect("seed");
    let (_, shared) = (
        &real,
        fx.policy_named(
            "share-entry-point.json",
            &json!({
                "version": 1,
                "workspaces": {"w": {"roots": [{"path": fx.root(), "mode": "readwrite"}]}},
                "profiles": {"p": {
                    "workspaces": ["w"],
                    "toolchain": [],
                    "agent_state": {"claude": {"share": ["CLAUDE.md"]}},
                }},
            }),
        ),
    );
    let dir = redirect_at_home(&fx, &shared, home.path());
    let composed = std::fs::read_to_string(dir.join("CLAUDE.md")).expect("the rendered file");
    let canonical = real.canonicalize().expect("canonical");
    assert!(
        composed
            .trim_end()
            .ends_with(&format!("@{}", canonical.display())),
        "the import is not the last line of:\n{composed}"
    );
    assert!(composed.contains("PLAYPEN_MANIFEST"), "{composed}");
    // Readable inside, and not writable: the import points at the real file, which is granted
    // read-only.
    let probe = fx.probe();
    let inside = |argv: &[&str]| {
        let mut full = vec![probe.to_str().expect("a UTF-8 path")];
        full.extend(argv);
        common::verdict(
            run_at_home(&fx, &shared, home.path(), &full)
                .output()
                .expect("playpen"),
        )
    };
    assert_eq!(inside(&["read", canonical.to_str().unwrap()])["ok"], true);
    assert_denied(&inside(&["write", canonical.to_str().unwrap()]));
}

/// A share entry is one name in the kind's agent home: a nested path or `..` names nothing
/// playpen can share, and refuses rather than reaching out of the agent home.
#[test]
fn a_share_entry_that_is_not_one_name_refuses() {
    let fx = Fixture::new();
    for entry in ["../.ssh", "a/b", "/etc/passwd", "."] {
        let (home, policy) = with_share(&fx, json!([entry]));
        let output = run_at_home(&fx, &policy, home.path(), &[&os_bin("true")])
            .output()
            .expect("playpen");
        common::assert_refused(&output, "refusal.root.missing");
    }
}

/// A kind whose redirect leaves state outside it gets its config root pointed into the state
/// directory too, relative to the child's own `HOME` because that is how the agent joins it: omp
/// keeps its daemon registry under its config root whatever `PI_CODING_AGENT_DIR` says, and dies
/// confined making it ([#156]). The root is under the redirect, and the agent can write it.
///
/// [#156]: https://github.com/firefly-engineering/playpen/issues/156
#[test]
fn the_config_root_is_reached_from_home_inside_the_state_directory() {
    let fx = Fixture::new();
    let policy = two_profiles(&fx);
    let kind = playpen::kind::require("omp").expect("a known kind");
    let name = kind.config_root.expect("omp names its config root");
    let output = run(&fx, &policy, "p", "omp", &[&os_bin("env")])
        .output()
        .expect("playpen");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    let var = |wanted: &str| {
        stdout
            .lines()
            .filter_map(|line| line.split_once('='))
            .find(|(var, _)| *var == wanted)
            .map(|(_, value)| PathBuf::from(value))
            .unwrap_or_else(|| panic!("{wanted} is not in the child's environment"))
    };
    let (home, relative) = (var("HOME"), var(name));
    assert!(relative.is_relative(), "{name}={relative:?}");
    // Joined as omp joins it (`path.join(os.homedir(), PI_CONFIG_DIR)`): lexically.
    let mut root = home.clone();
    for part in relative.components() {
        match part {
            std::path::Component::ParentDir => {
                root.pop();
            }
            part => root.push(part),
        }
    }
    assert_eq!(
        root,
        redirect(&fx, &policy, "p", "omp").join(playpen::kind::CONFIG_ROOT)
    );
    // omp makes the root itself, as the agent state directory's own; made here because the probe
    // only writes files.
    std::fs::create_dir_all(&root).expect("the config root");
    let written = root.join("registry");
    assert_eq!(
        common::verdict(
            run(
                &fx,
                &policy,
                "p",
                "omp",
                &[
                    fx.probe().to_str().expect("utf-8"),
                    "write",
                    written.to_str().expect("utf-8"),
                ]
            )
            .output()
            .expect("playpen")
        )["ok"],
        true,
        "the agent cannot write its config root"
    );
}

/// A real `~/.gemini` holding `GEMINI.md` and `AGENTS.md`, and a policy whose profile `p` shares
/// `share` as `agy`. Returns the home and the policy.
fn agy_with_share(fx: &Fixture, share: Value) -> (TempDir, PathBuf) {
    let home = TempDir::new().expect("home");
    let agent_home = home.path().join(".gemini");
    std::fs::create_dir(&agent_home).expect("mkdir");
    std::fs::write(agent_home.join("GEMINI.md"), "the operator's rules\n").expect("seed");
    std::fs::write(
        agent_home.join("AGENTS.md"),
        "more of the operator's rules\n",
    )
    .expect("seed");
    let policy = fx.policy_named(
        "agy.json",
        &json!({
            "version": 1,
            "workspaces": {"w": {"roots": [{"path": fx.root(), "mode": "readwrite"}]}},
            "profiles": {"p": {
                "workspaces": ["w"],
                "toolchain": [],
                "agent_state": {"agy": {"share": share}},
            }},
        }),
    );
    (home, policy)
}

/// antigravity has no private redirect, so its kind moves `HOME` to the agent state directory
/// ([ADR 0031]). Its agent home is then `.gemini` under the moved one: the adapter renders there,
/// a share entry is linked there, and the real `~/.gemini` is still never granted.
///
/// [ADR 0031]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0031-a-kind-with-no-private-redirect-moves-home.md
#[test]
fn a_kind_that_moves_home_keeps_its_agent_home_under_the_moved_one() {
    let fx = Fixture::new();
    let (home, policy) = agy_with_share(&fx, json!(["GEMINI.md"]));
    let mut command = run(&fx, &policy, "p", "agy", &[&os_bin("env")]);
    command.env("HOME", home.path());
    let output = command.output().expect("playpen");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    let moved = stdout
        .lines()
        .find_map(|line| line.strip_prefix("HOME="))
        .map(PathBuf::from)
        .expect("HOME is in the child's environment");
    assert_eq!(
        moved,
        fx.state_home()
            .canonicalize()
            .expect("canonical")
            .join("playpen/agents/p/agy")
    );
    let record = fx.record(&fx.run_ids().pop().expect("a run"));
    let stated = record["env"]
        .as_array()
        .and_then(|env| env.iter().find(|var| var["name"] == "HOME"))
        .expect("the record states HOME");
    assert_eq!(stated["from"], "kind:agy");
    let real = home
        .path()
        .canonicalize()
        .expect("canonical")
        .join(".gemini");
    assert!(moved.join(".gemini/AGENTS.md").is_file(), "not rendered");
    assert_eq!(
        std::fs::read_link(moved.join(".gemini/GEMINI.md")).expect("the link"),
        real.join("GEMINI.md")
    );
    let probe = fx.probe();
    let unshared = real.join("AGENTS.md");
    let mut inside = run(
        &fx,
        &policy,
        "p",
        "agy",
        &[probe.to_str().unwrap(), "read", unshared.to_str().unwrap()],
    );
    inside.env("HOME", home.path());
    assert_denied(&common::verdict(inside.output().expect("playpen")));
}

/// antigravity's include reaches only files under the rule's own directory, so sharing the entry
/// point the adapter owns cannot be composed by reference: `check` refuses it.
#[test]
fn sharing_the_entry_point_of_a_kind_that_cannot_import_collides() {
    let fx = Fixture::new();
    let (_home, policy) = agy_with_share(&fx, json!(["AGENTS.md"]));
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
        stderr.starts_with("playpen: refusal.state.collision: "),
        "{stderr}"
    );
    assert!(
        stderr.contains("profile:p.agent_state.agy.share[0]"),
        "{stderr}"
    );
}

/// An operator may seed the agent state directory before the first launch ([spec §5.6]): a launch
/// takes a directory that already exists as it finds it, and leaves a file it did not write as it
/// was.
///
/// [spec §5.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#56-agent-state-directory
#[test]
fn a_launch_takes_a_seeded_directory_as_it_finds_it() {
    let fx = Fixture::new();
    let policy = two_profiles(&fx);
    let seeded = fx.state_home().join("playpen/agents/p/claude");
    std::fs::create_dir_all(&seeded).expect("seed the directory");
    let content = "{\"hasCompletedOnboarding\":true}";
    std::fs::write(seeded.join(".claude.json"), content).expect("seed a file");
    let dir = redirect(&fx, &policy, "p", "claude");
    assert_eq!(
        dir,
        seeded.canonicalize().expect("canonical"),
        "the seeded path is the one playpen uses"
    );
    assert_eq!(
        std::fs::read_to_string(seeded.join(".claude.json")).expect("read"),
        content,
        "a launch rewrote a file it did not write"
    );
}
