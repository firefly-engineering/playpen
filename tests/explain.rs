//! `playpen explain --run` and `--list` ([spec §14.2]) end to end, and the bounded ring they read
//! ([spec §14.1]).
//!
//! [spec §14.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#142-playpen-explain
//! [spec §14.1]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#141-the-run-record

mod common;

use std::path::PathBuf;
use std::process::Output;

use serde_json::Value;

use common::{Fixture, assert_refused, os_bin};

/// `explain` with `args` succeeded, wrote nothing to stderr, and opened no record of its own.
/// Returns its stdout.
fn explain(fx: &Fixture, args: &[&str]) -> String {
    let before = fx.run_ids();
    let mut command = fx.playpen(&["explain"]);
    let output = command.args(args).output().expect("playpen explain");
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(fx.run_ids(), before, "explain launches nothing");
    String::from_utf8(output.stdout).expect("utf-8")
}

/// `explain --run <id>`, in its `--json` form when `json`: it succeeded and opened no record of its
/// own. On macOS it is answered in-process over [`keeping_log`]: whether the host's log keeps a
/// denial is not what these callers ask, and the binary would fault where it does not
/// ([#180](https://github.com/firefly-engineering/playpen/issues/180)).
#[cfg(target_os = "macos")]
fn explain_run(fx: &Fixture, id: &str, json: bool) -> String {
    use playpen::explain::{Args, explain_with};

    let before = fx.run_ids();
    let mut out = Vec::new();
    explain_with(
        &Args::for_run(id, json),
        &host_for(fx),
        &mut out,
        &mut keeping_log(),
    )
    .expect("explain --run");
    assert_eq!(fx.run_ids(), before, "explain launches nothing");
    String::from_utf8(out).expect("utf-8")
}

/// `explain --run <id>`, in its `--json` form when `json`. Linux probes no log, so this is the
/// binary itself.
#[cfg(not(target_os = "macos"))]
fn explain_run(fx: &Fixture, id: &str, json: bool) -> String {
    let form: &[&str] = if json { &["--json"] } else { &[] };
    explain(fx, &[&["--run", id], form].concat())
}

/// Exactly one stderr line `playpen: <code>: …`, with no run id, since `explain` has no run of
/// its own; exit 125, and nothing on stdout.
fn assert_explain_refused(output: &Output, code: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "stderr={stderr}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let lines: Vec<_> = stderr.lines().collect();
    assert_eq!(lines.len(), 1, "a refusal is one line: {stderr:?}");
    assert!(
        lines[0].starts_with(&format!("playpen: {code}: ")),
        "{:?}",
        lines[0]
    );
    assert!(!lines[0].contains(" — run "), "{:?}", lines[0]);
}

#[test]
fn explain_run_replays_a_stored_record_in_both_forms() {
    let fx = Fixture::new();
    let output = fx
        .run(&[&os_bin("sh"), "-c", "echo $$; exit 3"])
        .output()
        .expect("playpen");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let pid = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let id = fx.run_ids().pop().expect("a record");

    let mut json: Value = serde_json::from_str(&explain_run(&fx, &id, true)).expect("JSON");
    let denials = json
        .as_object_mut()
        .and_then(|fields| fields.remove("denials"))
        .expect("the denials command, or null");
    assert_eq!(
        json,
        fx.record(&id),
        "the JSON form is the stored record, beside the command"
    );

    let human = explain_run(&fx, &id, false);
    let field = |name: &str| {
        human
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(' ')?;
                (key == name).then(|| value.trim().to_owned())
            })
            .unwrap_or_else(|| panic!("no {name} in {human}"))
    };
    assert_eq!(field("run"), id);
    assert_eq!(field("pid"), pid);
    assert_eq!(field("profile"), "p");
    assert_eq!(field("kind"), "claude");
    assert_eq!(field("status"), "3");
    assert_eq!(field("refusal"), "-");
    // The command is the same in both forms. On macOS it names the run's tag, which the record
    // holds; on Linux it waits on the trace work, so it is absent.
    match denials.as_str() {
        Some(command) => {
            assert_eq!(field("denials"), command);
            assert!(command.starts_with("/usr/bin/log show "), "{command}");
            let tag = json["denial_tag"].as_str().expect("the run's tag");
            // Spelled out rather than taken from the backend: this is the shape §14.2 states.
            assert_eq!(tag, format!("playpen-run-{id}"));
            assert!(command.contains(&format!("\"{tag}\"")), "{command}");
        }
        None => assert_eq!(field("denials"), "-"),
    }
    assert_eq!(denials.is_string(), cfg!(target_os = "macos"), "{denials}");
    let root = fx.root().canonicalize().expect("root");
    assert!(
        human
            .lines()
            .any(|line| line.contains(root.to_str().unwrap())
                && line.contains("readwrite")
                && line.contains("(from workspace:w.roots[0])")),
        "the brought root, with its provenance: {human}"
    );
}

/// The environment is part of the capability set ([spec §9.3]), so a past run's record holds it
/// and `explain --run` states it — where before only a live `explain` could
/// ([#131](https://github.com/firefly-engineering/playpen/issues/131)). An inherited value is
/// withheld in the record exactly as the live report withholds it: playpen never inspected it.
#[test]
fn explain_run_states_the_environment_the_child_was_given() {
    let fx = Fixture::new();
    let policy = fx.policy_named(
        "env.json",
        &serde_json::json!({
            "version": 1,
            "workspaces": {"w": {"roots": [{"path": fx.root(), "mode": "readwrite"}]}},
            "profiles": {"p": {
                "workspaces": ["w"],
                "toolchain": [],
                "env": {"allow": ["COLORTERM"], "set": {"CARGO_HOME": "/cargo"}},
            }},
        }),
    );
    let output = fx
        .run_under(&policy, &[&os_bin("sh"), "-c", "exit 0"])
        .output()
        .expect("playpen");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let id = fx.run_ids().pop().expect("a record");

    let stored = fx.record(&id);
    let env = stored["env"].as_array().expect("the record holds env");
    let var = |name: &str| {
        env.iter()
            .find(|var| var["name"] == name)
            .unwrap_or_else(|| panic!("no {name} in {env:?}"))
    };
    assert_eq!(var("CARGO_HOME")["value"], "/cargo");
    assert_eq!(var("CARGO_HOME")["from"], "profile:p.env.set.CARGO_HOME");
    assert_eq!(
        var(playpen::environment::TMPDIR)["from"],
        playpen::provision::FROM_SCRATCH
    );
    let scratch = var(playpen::environment::TMPDIR)["value"]
        .as_str()
        .expect("a stated scratch")
        .to_owned();
    let prefix = var(playpen::environment::TMPPREFIX);
    assert_eq!(prefix["from"], playpen::provision::FROM_SCRATCH);
    assert_eq!(prefix["value"], format!("{scratch}/zsh"));
    assert_eq!(var(playpen::environment::PLAYPEN_ACTIVE)["value"], "p");
    assert_eq!(
        var(playpen::environment::PLAYPEN_ACTIVE)["from"],
        playpen::resolve::BUILT_IN
    );
    // A floor name is passed through, so its value is `null`: playpen never read it.
    assert!(var("PATH")["value"].is_null(), "{:?}", var("PATH"));
    assert_eq!(var("PATH")["from"], playpen::environment::FROM_FLOOR);

    // Both forms, as §14.2 asks ([spec §14.2]): the JSON replay is the stored record, so the
    // environment reaches it by the same route every other field does.
    let replayed: Value = serde_json::from_str(&explain_run(&fx, &id, true)).expect("JSON");
    assert_eq!(replayed["env"], stored["env"]);

    let human = explain_run(&fx, &id, false);
    assert!(
        human.lines().any(|line| line.contains("CARGO_HOME=/cargo")
            && line.contains("(from profile:p.env.set.CARGO_HOME)")),
        "the written value, with its provenance: {human}"
    );
    assert!(
        human
            .lines()
            .any(|line| line.contains("PATH (inherited)") && line.contains("(from floor)")),
        "an inherited name is shown as inherited: {human}"
    );
}

#[test]
fn explain_run_shows_a_refused_runs_code() {
    let fx = Fixture::new();
    let id = assert_refused(
        &fx.playpen(&["run", "--profile", "p", "--agent", "nobody", "--", "x"])
            .output()
            .expect("playpen"),
        "refusal.kind.unknown",
    );
    let human = explain(&fx, &["--run", &id]);
    assert!(
        human
            .lines()
            .any(|line| line.starts_with("refusal") && line.contains("refusal.kind.unknown")),
        "{human}"
    );
    assert!(
        human.lines().any(|line| line == "capabilities -"),
        "{human}"
    );
}

#[test]
fn explain_list_lists_recent_runs_most_recent_first() {
    let fx = Fixture::new();
    assert_eq!(explain(&fx, &["--list"]), "", "no runs yet");
    assert!(
        fx.run(&[&os_bin("true")])
            .status()
            .expect("playpen")
            .success()
    );
    let refused = fx
        .playpen(&["run", "--profile", "p", "--agent", "nobody", "--", "x"])
        .output()
        .expect("playpen");
    let refused = assert_refused(&refused, "refusal.kind.unknown");
    let ids = fx.run_ids();
    assert_eq!(ids.len(), 2);

    let json: Value = serde_json::from_str(&explain(&fx, &["--list", "--json"])).expect("JSON");
    assert_eq!(
        json,
        Value::Array(vec![fx.record(&ids[1]), fx.record(&ids[0])])
    );

    let human = explain(&fx, &["--list"]);
    let lines: Vec<_> = human.lines().collect();
    assert_eq!(lines.len(), 2, "{human}");
    assert!(lines[0].starts_with(&refused), "{human}");
    assert!(lines[0].ends_with("refusal.kind.unknown"), "{human}");
    assert!(lines[1].starts_with(&ids[0]), "{human}");
    assert!(lines[1].ends_with("claude  p  status 0"), "{human}");
}

#[test]
fn an_unknown_run_is_refused_without_a_record() {
    let fx = Fixture::new();
    for id in ["01ARZ3NDEKTSV4RRFFQ69G5FAV", "../../../etc/passwd"] {
        let output = fx
            .playpen(&["explain", "--run", id])
            .output()
            .expect("playpen");
        assert_explain_refused(&output, "refusal.run.unknown");
    }
    assert_eq!(fx.run_ids(), Vec::<String>::new());
}

#[test]
fn explain_with_no_state_directory_is_state_io() {
    let fx = Fixture::new();
    let output = fx
        .playpen(&["explain", "--list"])
        .env_remove("XDG_STATE_HOME")
        .env_remove("HOME")
        .output()
        .expect("playpen");
    assert_explain_refused(&output, "refusal.state.io");
}

/// A profile's boundary, one run's record, or the ring: never two at once. A bare `explain` is the
/// first, with the selection chain naming the profile.
#[test]
fn explain_asks_one_question() {
    let fx = Fixture::new();
    for args in [
        &["explain", "--list", "--run", "x"][..],
        &["explain", "p", "--list"],
        &["explain", "--cwd", "/", "--run", "x"],
    ] {
        let output = fx.playpen(args).output().expect("playpen");
        assert_refused(&output, "refusal.invocation.usage");
    }
}

#[test]
fn the_ring_keeps_the_most_recent_ended_runs() {
    let fx = Fixture::new();
    // One more than the bound, all of them history: ids in the ULID alphabet, below any id
    // allocated today, and none with a sidecar, so none reads as live.
    std::fs::create_dir_all(fx.runs()).expect("runs");
    let planted: Vec<_> = (0..=playpen::record::RETAINED)
        .map(|i| format!("0000000000000000000000{i:04}"))
        .collect();
    for id in &planted {
        std::fs::write(fx.runs().join(format!("{id}.json")), "{}").expect("plant");
    }
    assert!(
        fx.run(&[&os_bin("true")])
            .status()
            .expect("playpen")
            .success()
    );

    let ids = fx.run_ids();
    assert_eq!(ids[0], planted[1], "only the oldest piece of history went");
    assert!(
        ids[ids.len() - 1] > planted[planted.len() - 1],
        "the new run stays"
    );
    // The bound is on history; the run that was live while the ring was swept took no place in
    // it, which is what keeps a long session's own record (ADR 0028).
    assert_eq!(ids.len(), playpen::record::RETAINED + 1);
}

#[test]
fn a_request_for_help_opens_no_record() {
    let fx = Fixture::new();
    for args in [&["--help"][..], &["explain", "--help"], &["run", "--help"]] {
        let output = fx.playpen(args).output().expect("playpen");
        assert!(output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(!output.stderr.is_empty(), "help goes to stderr");
    }
    assert_eq!(fx.run_ids(), Vec::<String>::new());
}

/// `explain <profile>` with `args`, with no `PLAYPEN_PROFILE` of the caller's own unless `env`
/// gives one.
fn explain_profile(fx: &Fixture, args: &[&str], env: Option<&str>) -> std::process::Command {
    let mut command = fx.playpen(&["explain"]);
    command
        .args(args)
        .arg("--policy")
        .arg(&fx.policy)
        .env_remove("PLAYPEN_PROFILE");
    if let Some(profile) = env {
        command.env("PLAYPEN_PROFILE", profile);
    }
    command
}

fn resolved(fx: &Fixture, args: &[&str], env: Option<&str>) -> Value {
    let before = fx.run_ids();
    let output = explain_profile(fx, args, env)
        .arg("--json")
        .output()
        .expect("playpen explain");
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(fx.run_ids(), before, "explain launches nothing");
    serde_json::from_slice(&output.stdout).expect("JSON")
}

#[test]
fn explain_resolves_a_profile_with_provenance_on_every_entry() {
    let fx = Fixture::new();
    let form = resolved(&fx, &["p"], None);
    assert_eq!(form["profile"], "p");
    assert_eq!(form["policy"], fx.policy.to_str().unwrap());
    assert_eq!(
        form["selection"],
        serde_json::json!([{"step": "explicit", "outcome": "selected", "profile": "p"}])
    );
    let paths = form["paths"].as_array().expect("paths");
    let root = fx.root().canonicalize().expect("root");
    assert!(
        paths.iter().any(|p| p["path"] == root.to_str().unwrap()
            && p["access"] == "readwrite"
            && p["from"] == "workspace:w.roots[0]"),
        "{form}"
    );
    assert!(paths.iter().any(|p| p["from"] == "floor"), "{form}");
    let entries = paths
        .iter()
        .chain(form["mach_services"].as_array().expect("services"))
        .chain([&form["network"]]);
    for entry in entries {
        assert!(
            entry["from"].as_str().is_some_and(|from| !from.is_empty()),
            "an entry without provenance: {entry}"
        );
    }
    assert_eq!(
        form["network"],
        serde_json::json!({"mode": "allow-all", "from": "built-in"})
    );
}

/// On macOS the floor grants the `/etc` link alone, and nothing grants `/private/etc` itself, which
/// would make it listable ([#176](https://github.com/firefly-engineering/playpen/issues/176)).
#[test]
#[cfg(target_os = "macos")]
fn explain_shows_the_floor_grants_the_etc_link_and_not_its_target() {
    let fx = Fixture::new();
    let form = resolved(&fx, &["p"], None);
    let paths = form["paths"].as_array().expect("paths");
    assert!(
        paths.iter().any(|p| p["path"] == "/etc"
            && p["from"] == "floor"
            && p["access"] == "read"
            && p["scope"] == "literal"),
        "{form}"
    );
    assert!(!paths.iter().any(|p| p["path"] == "/private/etc"), "{form}");
}

/// The human form is rendered from the JSON one: every path and its provenance appear in it.
#[test]
fn the_human_form_shows_what_the_json_form_holds() {
    let fx = Fixture::new();
    let form = resolved(&fx, &["p"], None);
    let output = explain_profile(&fx, &["p"], None)
        .output()
        .expect("playpen explain");
    assert!(output.status.success(), "{output:?}");
    let human = String::from_utf8(output.stdout).expect("utf-8");
    assert!(human.contains("selected  p"), "{human}");
    assert!(
        human.contains("network   allow-all  (from built-in)"),
        "{human}"
    );
    for path in form["paths"].as_array().expect("paths") {
        let line = format!(
            "{}  (from {})",
            path["path"].as_str().unwrap(),
            path["from"].as_str().unwrap()
        );
        assert!(human.contains(&line), "{line} missing from {human}");
    }
}

#[test]
fn explain_selects_from_the_environment_then_the_working_directory() {
    let fx = Fixture::new();
    let form = resolved(&fx, &[], Some("p"));
    assert_eq!(form["selection"][1]["step"], "environment");
    assert_eq!(form["selection"][1]["outcome"], "selected");

    // A policy whose one profile is selected by a prefix: the fixture's root.
    let root = fx.root().canonicalize().expect("root");
    let policy = fx.policy_dir.path().join("prefixed.json");
    let document = serde_json::json!({
        "version": 1,
        "workspaces": {"w": {"roots": [{"path": root, "mode": "read"}]}},
        "profiles": {"p": {"prefixes": [root], "workspaces": ["w"], "toolchain": []}},
    });
    std::fs::write(&policy, document.to_string()).expect("policy");
    let output = fx
        .playpen(&[
            "explain",
            "--json",
            "--policy",
            policy.to_str().unwrap(),
            "--cwd",
        ])
        .arg(root.join("sub"))
        .env_remove("PLAYPEN_PROFILE")
        .output()
        .expect("playpen explain");
    assert!(output.status.success(), "{output:?}");
    let form: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(
        form["selection"][2],
        serde_json::json!({
            "step": "cwd", "outcome": "selected", "profile": "p", "prefix": root,
        })
    );

    let output = fx
        .playpen(&[
            "explain",
            "--policy",
            policy.to_str().unwrap(),
            "--cwd",
            "/",
        ])
        .env_remove("PLAYPEN_PROFILE")
        .output()
        .expect("playpen explain");
    assert_explain_refused(&output, "refusal.selection.no-match");
}

#[test]
fn explain_refuses_where_run_would() {
    let fx = Fixture::new();
    let output = explain_profile(&fx, &["nope"], None)
        .output()
        .expect("playpen explain");
    assert_explain_refused(&output, "refusal.selection.unknown-profile");
    let output = explain_profile(&fx, &[], Some("nope"))
        .output()
        .expect("playpen explain");
    assert_explain_refused(&output, "refusal.selection.unknown-profile");
}

/// `explain --json` lists **every route with its provenance and never a token** ([spec §14.2]),
/// and the human form renders the same table. Nothing is minted to answer: the only secret a
/// route has is the one a launch's minter makes, and `explain` launches nothing.
///
/// [spec §14.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#142-playpen-explain
#[test]
fn explain_states_the_resolved_route_table_with_provenance_and_no_token() {
    let fx = Fixture::new();
    // A minter that would hand back a token if anything ran it, so a route table that held one
    // could only have got it by running one.
    let policy = fx.policy_named(
        "routes.json",
        &serde_json::json!({
            "version": 1,
            "minters": {"gh-app": {"command": [
                os_bin("sh"), "-c",
                r#"cat >/dev/null; printf '{"token":"s3cret","expires_at":"2027-01-01T00:00:00Z"}'"#,
            ]}},
            "fragments": {"endpoints": {
                "github-read-only": [{"method": "GET", "path": "/repos/*/*/**"}],
            }},
            "workspaces": {"w": {
                "roots": [{"path": fx.root(), "mode": "readwrite"}],
                "forge": {"org": "firefly-engineering"},
                "credentials": [{
                    "host": "api.github.com",
                    "path_prefix": "/repos/firefly-engineering/",
                    "minter": "gh-app",
                    "delivery": {"env": "GH_TOKEN"},
                    "endpoints": ["github-read-only"],
                }],
            }},
            "profiles": {"p": {
                "workspaces": ["w"],
                "toolchain": [],
                "credentials": [{
                    "host": "api.anthropic.com",
                    "path_prefix": "/",
                    "minter": "gh-app",
                    "delivery": {"env": "CLAUDE_CODE_OAUTH_TOKEN"},
                }],
            }},
        }),
    );
    let text = explain(
        &fx,
        &["p", "--policy", policy.to_str().expect("utf-8"), "--json"],
    );
    let json: Value = serde_json::from_str(&text).expect("JSON");
    let routes = json["routes"].as_array().expect("a route table").clone();
    assert_eq!(routes.len(), 2, "{routes:?}");
    // The workspace's own route first, then the profile's, as a launch resolves them.
    assert_eq!(routes[0]["host"], "api.github.com");
    assert_eq!(routes[0]["path_prefix"], "/repos/firefly-engineering/");
    assert_eq!(routes[0]["delivery_env"], "GH_TOKEN");
    // §14.2 asks for the route table with fragment provenance, not for the minter: which keystore
    // the operator reaches is the run record's business, and it holds it.
    assert_eq!(routes[0]["minter"], Value::Null);
    assert_eq!(routes[0]["from"], "workspace:w.credentials[0]");
    let set = &routes[0]["endpoints"][0];
    assert_eq!(set["name"], "github-read-only");
    assert_eq!(set["from"], "fragment:endpoints.github-read-only");
    assert_eq!(set["rules"][0]["method"], "GET");
    assert_eq!(set["rules"][0]["path"], "/repos/*/*/**");
    assert_eq!(routes[1]["host"], "api.anthropic.com");
    assert_eq!(routes[1]["from"], "profile:p.credentials[0]");
    // Absent `endpoints:` means unrestricted, which is the empty list and not a rule set.
    assert_eq!(routes[1]["endpoints"], serde_json::json!([]));
    // Never a token, in either form.
    assert!(!text.contains("s3cret"), "{text}");

    let human = explain(&fx, &["p", "--policy", policy.to_str().expect("utf-8")]);
    assert!(!human.contains("s3cret"), "{human}");
    let routes = human.split_once("\nroutes\n").expect("a routes section").1;
    assert!(
        routes.contains(
            "  api.github.com/repos/firefly-engineering/  deliver GH_TOKEN  \
             (from workspace:w.credentials[0])\n"
        ),
        "{routes}"
    );
    assert!(
        routes.contains(
            "    endpoints github-read-only  (from fragment:endpoints.github-read-only)\n      \
             allow GET /repos/*/*/**\n"
        ),
        "{routes}"
    );
    assert!(routes.contains("    unrestricted\n"), "{routes}");
}

/// A route the broker answers says so in both forms ([ADR 0034]), and an ordinary one does not:
/// the route is otherwise ordinary, in the same table, and what is answered on it is the one
/// thing an operator cannot read off its host and prefix.
///
/// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
#[test]
fn explain_names_a_route_the_broker_answers_in_both_forms() {
    let fx = Fixture::new();
    let policy = policy_with(
        &fx,
        "answered.json",
        serde_json::json!([
            {
                "host": "oauth2.googleapis.com",
                "path_prefix": "/token",
                "minter": "m",
                "delivery": {"env": "AGY_TOKEN"},
                "answer": "oauth-refresh",
            },
            {
                "host": "cloudcode-pa.googleapis.com",
                "path_prefix": "/",
                "minter": "m",
                "delivery": {"env": "AGY_TOKEN"},
            },
        ]),
    );
    let policy = policy.to_str().expect("utf-8");
    let json: Value =
        serde_json::from_str(&explain(&fx, &["p", "--policy", policy, "--json"])).expect("JSON");
    let routes = json["routes"].as_array().expect("a route table");
    assert_eq!(routes[0]["answer"], "oauth-refresh", "{routes:?}");
    assert_eq!(routes[1]["answer"], Value::Null, "{routes:?}");

    let human = explain(&fx, &["p", "--policy", policy]);
    let routes = human.split_once("\nroutes\n").expect("a routes section").1;
    assert!(
        routes.contains(
            "  oauth2.googleapis.com/token  deliver AGY_TOKEN  (from profile:p.credentials[0])\n    \
             answers oauth-refresh: a refresh grant presenting the phantom gets it back\n"
        ),
        "{routes}"
    );
    assert_eq!(routes.matches("answers").count(), 1, "{routes}");
}

/// A policy whose profile resolves `credentials`, for the route-table questions that do not care
/// what a route says.
fn policy_with(fx: &Fixture, name: &str, credentials: serde_json::Value) -> PathBuf {
    fx.policy_named(
        name,
        &serde_json::json!({
            "version": 1,
            "minters": {"m": {"command": [
                os_bin("sh"), "-c",
                r#"cat >/dev/null; printf '{"token":"t","expires_at":"2027-01-01T00:00:00Z"}'"#,
            ]}},
            "workspaces": {"w": {"roots": [{"path": fx.root(), "mode": "readwrite"}]}},
            "profiles": {"p": {
                "workspaces": ["w"],
                "toolchain": [],
                "credentials": credentials,
            }},
        }),
    )
}

/// `explain` states where the broker's upstream trust store comes from ([ADR 0030], [spec §18]):
/// the launching environment, **naming which variable**, or the platform search.
///
/// The variables are named rather than summarised, because the operator's next action is to go and
/// look at one of them. Both can be set at once, so both are reported when both are.
///
/// Absent with no route, in both forms: the broker exists only where a route does, so a run with
/// no route has no upstream store for a provenance to be about.
///
/// `explain` launches nothing, so what it reports is what a launch from *this* environment would
/// read — by the same reading a launch performs, never a second one that could disagree.
///
/// [ADR 0030]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0030-the-hosts-own-trust-store-is-what-the-host-says-it-is.md
/// [spec §18]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#18-named-residuals
#[test]
fn explain_states_where_the_brokers_upstream_roots_come_from() {
    let fx = Fixture::new();
    let route = serde_json::json!([{
        "host": "api.anthropic.com",
        "path_prefix": "/",
        "minter": "m",
        "delivery": {"env": "CLAUDE_CODE_OAUTH_TOKEN"},
    }]);
    let policy = policy_with(&fx, "upstream.json", route);
    let policy = policy.to_str().expect("utf-8");
    // Named, but never read by `explain`, which loads no store: the provenance is about which
    // lever was pulled, not about what the file holds.
    let named = fx.root().join("roots.pem");
    let dir = fx.root().join("roots.d");

    // The host this suite runs on may well set these itself — NixOS does — so every case states
    // both variables rather than trusting the ambient environment to be empty.
    let run = |args: &[&str], file: Option<&PathBuf>, cert_dir: Option<&PathBuf>| -> String {
        let mut command = fx.playpen(&["explain"]);
        command.args(args);
        match file {
            Some(path) => command.env("SSL_CERT_FILE", path),
            None => command.env_remove("SSL_CERT_FILE"),
        };
        match cert_dir {
            Some(path) => command.env("SSL_CERT_DIR", path),
            None => command.env_remove("SSL_CERT_DIR"),
        };
        let output = command.output().expect("playpen explain");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).expect("utf-8")
    };

    // `SSL_CERT_FILE` alone: the environment decided, and the report says which one.
    let json: Value = serde_json::from_str(&run(
        &["p", "--policy", policy, "--json"],
        Some(&named),
        None,
    ))
    .expect("JSON");
    assert_eq!(json["upstream_roots"]["from"], "environment");
    assert_eq!(json["upstream_roots"]["ssl_cert_file"], true);
    assert_eq!(json["upstream_roots"]["ssl_cert_dir"], false);
    let human = run(&["p", "--policy", policy], Some(&named), None);
    assert!(
        human.contains("  upstream roots  the environment (SSL_CERT_FILE)\n"),
        "{human}"
    );

    // Both: both named, so neither is mistaken for the only one in force.
    let human = run(&["p", "--policy", policy], Some(&named), Some(&dir));
    assert!(
        human.contains("  upstream roots  the environment (SSL_CERT_FILE, SSL_CERT_DIR)\n"),
        "{human}"
    );
    let json: Value = serde_json::from_str(&run(
        &["p", "--policy", policy, "--json"],
        Some(&named),
        Some(&dir),
    ))
    .expect("JSON");
    assert_eq!(json["upstream_roots"]["ssl_cert_dir"], true);

    // Neither: the platform search answered.
    let json: Value =
        serde_json::from_str(&run(&["p", "--policy", policy, "--json"], None, None)).expect("JSON");
    assert_eq!(json["upstream_roots"]["from"], "platform");
    let human = run(&["p", "--policy", policy], None, None);
    assert!(
        human.contains("  upstream roots  the platform store\n"),
        "{human}"
    );

    // No route, so no broker and no upstream store to name — however the environment is set.
    let none = policy_with(&fx, "no-route.json", serde_json::json!([]));
    let none = none.to_str().expect("utf-8");
    let json: Value =
        serde_json::from_str(&run(&["p", "--policy", none, "--json"], Some(&named), None))
            .expect("JSON");
    assert_eq!(json["upstream_roots"], Value::Null);
    let human = run(&["p", "--policy", none], Some(&named), None);
    assert!(!human.contains("upstream roots"), "{human}");
    assert!(human.contains("  none, so no proxy runs\n"), "{human}");
}

/// A profile with no credential route states so, because "no route resolves, and so no proxy
/// runs" is the answer to a question an operator asks.
#[test]
fn explain_states_that_a_profile_with_no_route_runs_no_proxy() {
    let fx = Fixture::new();
    let policy = fx.policy_named(
        "no-routes.json",
        &serde_json::json!({
            "version": 1,
            "workspaces": {"w": {"roots": [{"path": fx.root(), "mode": "readwrite"}]}},
            "profiles": {"p": {"workspaces": ["w"], "toolchain": []}},
        }),
    );
    let args = ["p", "--policy", policy.to_str().expect("utf-8")];
    let json: Value =
        serde_json::from_str(&explain(&fx, &[&args[..], &["--json"]].concat())).expect("JSON");
    assert_eq!(json["routes"], serde_json::json!([]));
    assert!(
        explain(&fx, &args).contains("routes\n  none, so no proxy runs\n"),
        "no route was stated"
    );
}

#[cfg(target_os = "macos")]
fn host_for(fx: &Fixture) -> playpen::launch::Host {
    playpen::launch::Host {
        cwd: Ok(fx.root().to_owned()),
        state: playpen::record::state_dir(Some(fx.state_home().as_os_str().to_owned()), None),
        policies: playpen::policy::SearchPath::of(Vec::new()),
        profile: None,
        executable: std::env::current_exe(),
        env: Vec::new(),
        floor: common::dedicated_floor(),
    }
}

/// Synthetic `log show --style ndjson` output carrying only its filter banner (which echoes
/// `marker`) and an empty summary, so tests prove the banner is never mistaken for a denial.
#[cfg(target_os = "macos")]
fn empty_log_show(marker: &str) -> String {
    format!(
        "Filtering the log data using \"sender == \\\"Sandbox\\\" AND \
         composedMessage CONTAINS \\\"{marker}\\\"\"\n\
         Skipping info and debug messages, pass --info and/or --debug to include.\n\
         {{\"count\":0,\"finished\":1}}\n"
    )
}

/// Synthetic `log show --style ndjson` output holding the denial provoked on `marker`.
#[cfg(target_os = "macos")]
fn kept_log_show(marker: &str) -> String {
    let entry = serde_json::json!({
        "timestamp": "2026-12-20 22:00:00.000000+0000",
        "eventMessage": format!("Sandbox: cat(42) deny(1) file-read-data {marker}"),
    });
    format!("{entry}\n{{\"count\":1,\"finished\":1}}\n")
}

/// A log that keeps every denial: it starts neither `sandbox-exec` nor `/usr/bin/log`.
#[cfg(target_os = "macos")]
fn keeping_log() -> playpen::explain::LogChannel<'static> {
    playpen::explain::LogChannel {
        provoke: Box::new(|_| Ok(())),
        show: Box::new(|marker| Ok(kept_log_show(marker))),
        deadline: std::time::Duration::from_secs(1),
        poll_every: std::time::Duration::from_millis(5),
    }
}

/// On macOS, `explain --run` establishes that this host's unified log keeps Sandbox denials before
/// presenting a `log show` query ([#167]). With the log channel injected (no real `log`), when the
/// provoked marker appears — even after a poll that only returned the banner — both the human and
/// JSON forms present the query as usual.
///
/// [#167]: https://github.com/firefly-engineering/playpen/issues/167
#[test]
#[cfg(target_os = "macos")]
fn explain_run_presents_the_query_when_the_log_keeps_the_marker() {
    use playpen::explain::{Args, LogChannel, explain_with};

    let fx = Fixture::new();
    let output = fx
        .run(&[&os_bin("sh"), "-c", "exit 0"])
        .output()
        .expect("playpen");
    assert!(output.status.success(), "{output:?}");
    let id = fx.run_ids().pop().expect("a record");
    let host = host_for(&fx);

    for json in [false, true] {
        let mut provoked: Option<PathBuf> = None;
        let mut polls = 0usize;
        let mut out = Vec::new();
        {
            let mut channel = LogChannel {
                provoke: Box::new(|path| {
                    // The probe must hand `provoke` an existing unique file on disk, since
                    // Seatbelt reports ENOENT before file-read-data for a missing path.
                    assert!(path.is_file(), "marker path must exist: {}", path.display());
                    provoked = Some(path.to_owned());
                    Ok(())
                }),
                show: Box::new(|marker| {
                    polls += 1;
                    // First poll: banner + empty summary only. Second poll: real ndjson denial.
                    if polls == 1 {
                        Ok(empty_log_show(marker))
                    } else {
                        Ok(kept_log_show(marker))
                    }
                }),
                ..keeping_log()
            };
            explain_with(&Args::for_run(&id, json), &host, &mut out, &mut channel)
                .expect("marker was found, so explain succeeds");
        }
        let marker = provoked.expect("provoke ran");
        assert!(
            !marker.exists(),
            "the throwaway marker file is removed after the probe: {}",
            marker.display()
        );
        assert_eq!(polls, 2, "banner alone did not pass; second poll succeeded");
        let rendered = String::from_utf8(out).expect("utf-8");
        if json {
            let parsed: Value = serde_json::from_str(&rendered).expect("JSON");
            let command = parsed["denials"].as_str().expect("denials command");
            assert!(command.starts_with("/usr/bin/log show "), "{command}");
        } else {
            assert!(
                rendered
                    .lines()
                    .any(|line| line.starts_with("denials ") && line.contains("/usr/bin/log show ")),
                "{rendered}"
            );
        }
    }
}

/// On macOS, when the provoked marker never appears in `log show` before the deadline — even when
/// `log show` echoes the marker path in its filter banner — `explain --run` faults naming the
/// cause and writes nothing to stdout, in both human and JSON forms ([#167]).
///
/// [#167]: https://github.com/firefly-engineering/playpen/issues/167
#[test]
#[cfg(target_os = "macos")]
fn explain_run_faults_when_the_log_does_not_keep_the_marker() {
    use std::time::Duration;

    use playpen::code::Code;
    use playpen::explain::{Args, Error, LogChannel, explain_with};

    let fx = Fixture::new();
    let output = fx
        .run(&[&os_bin("sh"), "-c", "exit 0"])
        .output()
        .expect("playpen");
    assert!(output.status.success(), "{output:?}");
    let id = fx.run_ids().pop().expect("a record");
    let host = host_for(&fx);

    for json in [false, true] {
        let mut provoked: Option<PathBuf> = None;
        let mut polls = 0usize;
        let mut out = Vec::new();
        let err = {
            let mut channel = LogChannel {
                provoke: Box::new(|path| {
                    provoked = Some(path.to_owned());
                    Ok(())
                }),
                show: Box::new(|marker| {
                    polls += 1;
                    Ok(empty_log_show(marker))
                }),
                deadline: Duration::from_millis(30),
                poll_every: Duration::from_millis(5),
            };
            explain_with(&Args::for_run(&id, json), &host, &mut out, &mut channel)
                .expect_err("missing marker must fault")
        };
        let marker = provoked.expect("provoke ran");
        assert!(
            !marker.exists(),
            "marker file is cleaned up even on fault: {}",
            marker.display()
        );
        assert!(polls >= 1, "log show was polled");
        assert!(
            out.is_empty(),
            "a fault writes nothing to stdout: {:?}",
            String::from_utf8_lossy(&out)
        );
        let Error::Fault(fault) = err else {
            panic!("expected a fault, got {err:?}");
        };
        assert_eq!(fault.code, Code::BugLogUnpersisted);
        assert_eq!(
            fault.message(),
            "this host's unified log does not keep Sandbox denials; see #162"
        );
    }
}

/// A run that never launched has no `log show` query to present, and `explain --list` presents
/// none either, so neither probes the log channel ([#167]).
///
/// [#167]: https://github.com/firefly-engineering/playpen/issues/167
#[test]
#[cfg(target_os = "macos")]
fn explain_skips_the_log_probe_when_no_query_is_presented() {
    use std::time::Duration;

    use playpen::explain::{Args, LogChannel, explain_with};

    let fx = Fixture::new();
    let refused_id = assert_refused(
        &fx.playpen(&["run", "--profile", "p", "--agent", "nobody", "--", "x"])
            .output()
            .expect("playpen"),
        "refusal.kind.unknown",
    );
    let host = host_for(&fx);

    let mut channel = LogChannel {
        provoke: Box::new(|_| panic!("probe must not run when no query is presented")),
        show: Box::new(|_| panic!("log show must not run when no query is presented")),
        deadline: Duration::from_millis(10),
        poll_every: Duration::from_millis(5),
    };

    let mut out = Vec::new();
    explain_with(
        &Args::for_run(&refused_id, false),
        &host,
        &mut out,
        &mut channel,
    )
    .expect("a refused run has no query to probe for");
    let human = String::from_utf8(out).expect("utf-8");
    assert!(human.contains("refusal.kind.unknown"), "{human}");

    let mut out = Vec::new();
    explain_with(&Args::for_list(false), &host, &mut out, &mut channel)
        .expect("listing runs presents no query");
    let listed = String::from_utf8(out).expect("utf-8");
    assert!(listed.contains(&refused_id), "{listed}");
}
