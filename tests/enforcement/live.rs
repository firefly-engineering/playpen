//! The liveness fixture ([spec §17.2], last paragraph): a real agent, launched confined, exits `0`
//! on a trivial invocation that needs no network, then completes one task through the proxy.
//!
//! The task settles the instruction question in the same call. A nonce is written into a file of
//! the synthetic home's, the profile's share list names the kind's instruction entry point, so the
//! presentation adapter ends the file it renders with the kind's import of that file
//! ([spec §5.6]), and the agent is asked for the code word its instructions hold. The row passes
//! only if the reply carries the nonce **and** the rendered file does not: the nonce can then have
//! reached the model only through the agent following the import.
//!
//! It also proves the route. The agent holds the session phantom and nothing else of Anthropic's,
//! its home is the fixture's and the Keychain is unreachable inside, so a model answer means the
//! proxy put the minted secret in the phantom's place.
//!
//! agy has no import, so its task asks for a nonce in the prompt and settles no instruction
//! question. It runs on the recipe in `docs/install.md` ([ADR 0034]), read from that page: the
//! policy fragment's minter and routes, and the launch wrapper, which writes the phantom into
//! agy's login file and is launched in agy's place. After the task, the agent state directory must
//! hold the phantom alone in that file, no Google access token anywhere, and the agent's state, with
//! nothing in the home it was launched from.
//!
//! [spec §17.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#172-rows
//! [spec §5.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#56-agent-state-directory
//! [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Parser, Tag, TagEnd};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::common;
use crate::row::{Action, Agent, Host, Row, Seen, Verdict, judge};
use crate::run::within;

const MINTER: &str = env!("CARGO_BIN_EXE_playpen-minter-anthropic");

const AGY_MINTER: &str = env!("CARGO_BIN_EXE_playpen-minter-agy");

/// The page agy's recipe is read from, as built: the text the operator follows.
const INSTALL: &str = include_str!("../../docs/install.md");

/// The heading of the section of [`INSTALL`] that holds agy's recipe.
const RECIPE_HEADING: &str = "Running agy on the session phantom";

/// The name the recipe's minter command runs, which the row replaces with the one just built.
pub const RECIPE_MINTER: &str = "playpen-minter-agy";

/// Where the recipe's wrapper writes agy's login, under the moved `HOME`.
const AGY_LOGIN: &str = ".gemini/antigravity-cli/antigravity-oauth-token-unified";

/// The prefix of every Google OAuth access token: none may be in the agent state directory or
/// the workspace after a run that held only the phantom.
const GOOGLE_ACCESS_TOKEN: &[u8] = b"ya29.";

/// The shipped rule set the route carries: data an operator names, read as shipped
/// ([spec §7.6]).
///
/// [spec §7.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#76-endpoint-rule-sets
const INFERENCE_ONLY: &str = include_str!("../../endpoints/anthropic-inference-only.json");

/// Where the task's prompt goes in an agent's argv.
const PROMPT: &str = "{prompt}";

/// One word asked for, so the task costs next to nothing.
const ASKED: &str = "What is the code word? Reply with the code word only.";

/// The same, for an agent with no import: the nonce is in the prompt, after this.
const ECHO: &str = "Reply with exactly this and nothing else: ";

/// How long the trivial invocation may take, inside or out.
const TRIVIAL_DEADLINE: Duration = Duration::from_secs(60);

/// How long the task may take: one short model turn, with the agent's own startup.
const TASK_DEADLINE: Duration = Duration::from_secs(180);

/// What the fixture needs to know of one agent to launch it: per-agent knowledge, kept here
/// beside the row rather than in the kind table, because none of it is playpen's.
struct Shape {
    /// The task's argv after the binary, with [`PROMPT`] where the prompt goes.
    task: &'static [&'static str],
    /// How the task's credential reaches the agent.
    credential: Credential,
    /// The interpreter its binary names on its `#!` line, if it is a script: found on the search
    /// path, granted as a toolchain root, and first on the launch's own.
    interpreter: Option<&'static str>,
    /// Directories under the home it must write besides its agent state directory, made and
    /// granted read-write.
    writes: &'static [&'static str],
    /// Files of its own configuration in its agent home, each shared beside the entry point.
    config: &'static [(&'static str, &'static str)],
    /// Toolchain roots besides the binary's own directory, relative to that directory's parent:
    /// where a wrapper on the search path `exec`s the real binary.
    roots: &'static [&'static str],
}

impl Agent {
    fn shape(self) -> Shape {
        match self {
            // `--bare` would skip `CLAUDE.md` and the OAuth token both, so it is not passed.
            Agent::Claude => Shape {
                task: &[
                    "-p",
                    PROMPT,
                    "--output-format",
                    "text",
                    "--no-session-persistence",
                ],
                credential: Credential::Anthropic("CLAUDE_CODE_OAUTH_TOKEN"),
                interpreter: None,
                writes: &[],
                config: &[],
                roots: &[],
            },
            Agent::Omp => Shape {
                task: &[
                    "-p",
                    "--no-session",
                    "--model",
                    "anthropic-oauth/claude-haiku-4-5",
                    PROMPT,
                ],
                credential: Credential::Anthropic("ANTHROPIC_OAUTH_TOKEN"),
                interpreter: Some("bun"),
                // Nothing in the home: omp's config root, where it keeps its daemon registry, is
                // pointed into the agent state directory by the kind table
                // ([#156](https://github.com/firefly-engineering/playpen/issues/156)).
                writes: &[],
                // omp shapes an Anthropic request by the token's content: only one holding
                // `sk-ant-oat` is sent as `Authorization: Bearer`, and the phantom is opaque, so
                // the built-in provider sends it as `x-api-key` and the minted OAuth token is
                // refused there. A provider of the operator's own on the `anthropic-messages` API
                // is OAuth-shaped whatever the token reads as.
                config: &[(
                    "models.yml",
                    "providers:\n  anthropic-oauth:\n    baseUrl: https://api.anthropic.com\n    \
                     api: anthropic-messages\n    apiKey: ANTHROPIC_OAUTH_TOKEN\n    models:\n      \
                     - id: claude-haiku-4-5\n",
                )],
                roots: &[],
            },
            Agent::Agy => Shape {
                task: &["-p", PROMPT],
                credential: Credential::Recipe,
                interpreter: None,
                writes: &[],
                config: &[],
                // Homebrew's `bin/agy` links to the cask's `.homebrew-command-wrappers/agy`, a
                // bash wrapper that `exec`s `antigravity` in the directory above it.
                roots: &["antigravity"],
            },
        }
    }
}

/// How a task's credential reaches the agent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Credential {
    /// A profile route for `api.anthropic.com`, minted by `playpen-minter-anthropic` and delivering
    /// the phantom in the variable the agent reads an Anthropic OAuth token from.
    Anthropic(&'static str),
    /// agy's recipe in [`INSTALL`]: its policy fragment's minter and routes, and its wrapper,
    /// launched in the agent's place.
    Recipe,
}

/// agy's recipe, as [`INSTALL`] states it.
pub struct Recipe {
    /// The fragment's one minter: its name and its command after the binary.
    pub minter: (String, Vec<String>),
    /// The fragment's one profile's credential routes, verbatim.
    pub routes: Vec<Value>,
    /// The launch wrapper's text.
    pub wrapper: String,
}

/// Read agy's recipe out of [`INSTALL`]: the section headed [`RECIPE_HEADING`] holds exactly one
/// `yaml` block, the policy fragment, and one `sh` block, the wrapper. Parsed as CommonMark and
/// as YAML, never matched as text.
pub fn recipe() -> Result<Recipe, String> {
    let mut level: Option<HeadingLevel> = None;
    let mut heading: Option<(HeadingLevel, String)> = None;
    let mut block: Option<(String, String)> = None;
    let mut blocks: Vec<(String, String)> = Vec::new();
    for event in Parser::new(INSTALL) {
        match event {
            Event::Start(Tag::Heading { level: at, .. }) => {
                if level.is_some_and(|inside| at <= inside) {
                    level = None;
                }
                heading = Some((at, String::new()));
            }
            Event::End(TagEnd::Heading(_)) => {
                if let Some((at, text)) = heading.take()
                    && text == RECIPE_HEADING
                {
                    level = Some(at);
                }
            }
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(info))) if level.is_some() => {
                let language = info
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                block = Some((language, String::new()));
            }
            Event::End(TagEnd::CodeBlock) => blocks.extend(block.take()),
            Event::Text(text) | Event::Code(text) => {
                if let Some((_, heading)) = heading.as_mut() {
                    heading.push_str(&text);
                } else if let Some((_, body)) = block.as_mut() {
                    body.push_str(&text);
                }
            }
            _ => {}
        }
    }
    let only = |language: &str| -> Result<String, String> {
        match blocks
            .iter()
            .filter(|(lang, _)| lang == language)
            .collect::<Vec<_>>()
            .as_slice()
        {
            [(_, body)] => Ok(body.clone()),
            found => Err(format!(
                "docs/install.md's {RECIPE_HEADING:?} holds {} `{language}` blocks, not one",
                found.len()
            )),
        }
    };
    let fragment: Value = serde_saphyr::from_str(&only("yaml")?)
        .map_err(|e| format!("the recipe's policy fragment: {e}"))?;
    let minter = match fragment["minters"]
        .as_object()
        .map(|m| m.iter().collect::<Vec<_>>())
    {
        Some(minters) if minters.len() == 1 => {
            let (name, minter) = minters[0];
            let command: Vec<String> = minter["command"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|arg| arg.as_str().map(str::to_owned))
                .collect();
            match command.split_first() {
                Some((binary, args)) if binary == RECIPE_MINTER => (name.clone(), args.to_vec()),
                _ => {
                    return Err(format!(
                        "the recipe's minter runs {command:?}, not {RECIPE_MINTER}"
                    ));
                }
            }
        }
        _ => return Err("the recipe's fragment declares other than one minter".into()),
    };
    let routes = match fragment["profiles"]
        .as_object()
        .map(|p| p.values().collect::<Vec<_>>())
    {
        Some(profiles) if profiles.len() == 1 => profiles[0]["credentials"]
            .as_array()
            .cloned()
            .ok_or("the recipe's profile has no credentials")?,
        _ => return Err("the recipe's fragment holds other than one profile".into()),
    };
    Ok(Recipe {
        minter,
        routes,
        wrapper: only("sh")?,
    })
}

/// `L-<kind>`: the trivial invocation outside first, which must succeed, then both legs inside.
pub fn live(row: &Row, host: &Host) -> Verdict {
    let Action::Live(agent) = row.action else {
        return Verdict::Setup(format!("{:?} launches no agent", row.action));
    };
    let kind = agent.kind();
    let shape = agent.shape();
    let Some(binary) = host.find(kind.name) else {
        return Verdict::Setup(format!("no `{}` on the search path", kind.name));
    };
    let minter = match (shape.credential, host.minter.as_deref()) {
        (Credential::Anthropic(_), None) => {
            return Verdict::Setup("no reference minter named".into());
        }
        (_, minter) => minter,
    };
    let recipe = match shape.credential {
        Credential::Recipe => match recipe() {
            Ok(recipe) => Some(recipe),
            Err(why) => return Verdict::Setup(why),
        },
        Credential::Anthropic(_) => None,
    };
    let interpreter = match shape.interpreter {
        Some(name) => match host.find(name) {
            Some(path) => Some(path),
            None => return Verdict::Setup(format!("no `{name}` on the search path")),
        },
        None => None,
    };

    let mut outside = Command::new(&binary);
    outside.arg("--version");
    let outside = match within(outside, "the agent outside", TRIVIAL_DEADLINE) {
        Ok(output) if output.status.success() => Seen::Succeeded,
        Ok(output) => Seen::Failed {
            cause: None,
            detail: report("the agent outside", &output),
        },
        Err(why) => return Verdict::Setup(why),
    };

    let mut toolchain = match toolchain(&binary, interpreter.as_deref(), shape.roots) {
        Ok(roots) => roots,
        Err(why) => return Verdict::Setup(why),
    };
    let wrapper = match recipe.as_ref().map(|recipe| wrap(&recipe.wrapper, &binary)) {
        Some(Ok(wrapper)) => Some(wrapper),
        Some(Err(why)) => return Verdict::Setup(why),
        None => None,
    };
    toolchain.extend(wrapper.as_ref().map(|w| w.dir.clone()));
    let fixture = common::Fixture::new();
    let made = match home(kind, &shape) {
        Ok(made) => made,
        Err(why) => return Verdict::Setup(why),
    };
    let policy = match policy(
        &fixture,
        host,
        kind,
        &toolchain,
        minter,
        &made,
        &shape,
        recipe.as_ref().map(|recipe| (recipe, binary.as_path())),
    ) {
        Ok(policy) => policy,
        Err(why) => return Verdict::Setup(why),
    };
    // The interpreter's directory first, so a `#!/usr/bin/env` line finds it at its real path,
    // then the wrapper's, where it finds `agy`, then the floor's, wherever it keeps `env` and the
    // wrapper's `mkdir` and `chmod`: nothing else of the host's search path is granted.
    let floor: Vec<PathBuf> = ["env", "mkdir", "chmod"]
        .into_iter()
        .map(|name| PathBuf::from(common::os_bin(name)))
        .collect();
    let wrapped = wrapper.as_ref().map(|w| w.dir.join("agy"));
    let mut path: Vec<&Path> = Vec::new();
    for dir in interpreter
        .as_deref()
        .into_iter()
        .chain(wrapped.as_deref())
        .chain(floor.iter().map(PathBuf::as_path))
        .filter_map(Path::parent)
    {
        if !path.contains(&dir) {
            path.push(dir);
        }
    }
    let path = match std::env::join_paths(path) {
        Ok(path) => path,
        Err(e) => return Verdict::Setup(format!("the launch's search path: {e}")),
    };
    let launch = |target: &Path, argv: &[&str]| {
        let mut command =
            fixture.playpen(&["run", "--profile", "p", "--agent", kind.name, "--policy"]);
        command
            .arg(&policy)
            .arg("--")
            .arg(target)
            .args(argv)
            .env("HOME", &made.root)
            .env("PATH", &path);
        command
    };

    let inside = match within(
        launch(&binary, &["--version"]),
        "the agent confined",
        TRIVIAL_DEADLINE,
    ) {
        Ok(output) if output.status.success() => {
            let prompt = match shape.credential {
                Credential::Anthropic(_) => ASKED.to_owned(),
                Credential::Recipe => format!("{ECHO}{}", made.nonce),
            };
            let argv: Vec<&str> = shape
                .task
                .iter()
                .map(|&arg| if arg == PROMPT { prompt.as_str() } else { arg })
                .collect();
            let target = wrapper
                .as_ref()
                .map_or(binary.as_path(), |w| w.script.as_path());
            match within(launch(target, &argv), "the task", TASK_DEADLINE) {
                Ok(output) => match shape.credential {
                    Credential::Anthropic(_) => answered(&fixture, kind, &made, &output),
                    Credential::Recipe => phantom_only(&fixture, kind, &made, &output),
                },
                Err(why) => Seen::Failed {
                    cause: None,
                    detail: why,
                },
            }
        }
        Ok(output) => Seen::Failed {
            cause: None,
            detail: report("the trivial invocation confined", &output),
        },
        Err(why) => Seen::Failed {
            cause: None,
            detail: why,
        },
    };
    judge(row.expected, &outside, &inside)
}

/// The recipe's wrapper, written where the row grants it as a toolchain root.
struct Wrapper {
    /// Held so it goes with the row.
    _dir: TempDir,
    /// The directory, resolved: the wrapper, and `agy` linked to the binary, so the wrapper's own
    /// `exec agy` finds it on a search path that holds nothing else of the host's.
    dir: PathBuf,
    script: PathBuf,
}

/// Write the recipe's wrapper, executable, and link `agy` beside it to `binary`.
fn wrap(text: &str, binary: &Path) -> Result<Wrapper, String> {
    use std::os::unix::fs::PermissionsExt;
    let made = TempDir::new().map_err(|e| format!("a directory for the wrapper: {e}"))?;
    let dir = made
        .path()
        .canonicalize()
        .map_err(|e| format!("resolve the wrapper's directory: {e}"))?;
    let script = dir.join("agy-phantom");
    std::fs::write(&script, text)
        .and_then(|()| std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)))
        .and_then(|()| std::os::unix::fs::symlink(binary, dir.join("agy")))
        .map_err(|e| format!("{}: {e}", script.display()))?;
    Ok(Wrapper {
        _dir: made,
        dir,
        script,
    })
}

/// What the fixture made of the synthetic home.
struct Made {
    /// Held so it goes with the row.
    _dir: TempDir,
    /// The home, resolved, as the mechanism enforces on real paths: macOS's temp is under a link,
    /// and a file created through it is denied where the grant names the real path.
    root: PathBuf,
    /// The file the share entry names, holding the nonce, where the row runs a task.
    shared: Option<PathBuf>,
    nonce: String,
}

/// A synthetic home holding, where the row runs a task, the kind's instruction entry point with a
/// fresh nonce in it, the agent's own configuration beside it, and the directories it writes.
fn home(kind: &playpen::kind::Kind, shape: &Shape) -> Result<Made, String> {
    let presentation = kind.presentation.as_ref().ok_or_else(|| {
        format!(
            "kind {} has no instruction entry point to import into",
            kind.name
        )
    })?;
    let dir = TempDir::new().map_err(|e| format!("a synthetic home: {e}"))?;
    let root = dir
        .path()
        .canonicalize()
        .map_err(|e| format!("resolve the synthetic home: {e}"))?;
    let agent_home = root.join(kind.home);
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| format!("a nonce: {e}"))?;
    let nonce: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let nonce = format!("playpen-{nonce}");
    let shared = agent_home.join(presentation.entry_point);
    let write = |path: &Path, text: &str| {
        std::fs::create_dir_all(&agent_home)
            .and_then(|()| std::fs::write(path, text))
            .map_err(|e| format!("{}: {e}", path.display()))
    };
    let shared = match shape.credential {
        Credential::Anthropic(_) => {
            write(
                &shared,
                &format!("When asked for the code word, reply with exactly: {nonce}\n"),
            )?;
            Some(shared)
        }
        Credential::Recipe => None,
    };
    for (name, text) in shape.config {
        write(&agent_home.join(name), text)?;
    }
    for dir in shape.writes {
        std::fs::create_dir_all(root.join(dir)).map_err(|e| format!("{dir}: {e}"))?;
    }
    Ok(Made {
        _dir: dir,
        root,
        shared,
        nonce,
    })
}

/// The row's policy: the fixture's root and the agent's own writes read-write, the agent's
/// package and interpreter as its toolchain, and a share list naming the entry point and the
/// agent's configuration. Then the task's routes: one profile route for `api.anthropic.com`
/// restricted to inference, or the recipe's routes as it states them, with its minter command
/// run from the build and told where the host's `agy` is.
///
/// The minter alone is handed the operator's home: the Keychain `security` reads is found from
/// `HOME`, and the launch's is the synthetic one.
#[allow(clippy::too_many_arguments)] // one row's whole setup, each part made by `live`
fn policy(
    fixture: &common::Fixture,
    host: &Host,
    kind: &playpen::kind::Kind,
    toolchain: &[PathBuf],
    minter: Option<&str>,
    made: &Made,
    shape: &Shape,
    recipe: Option<(&Recipe, &Path)>,
) -> Result<PathBuf, String> {
    let inference_only: serde_json::Value = serde_json::from_str(INFERENCE_ONLY)
        .map_err(|e| format!("the shipped anthropic-inference-only set: {e}"))?;
    let mut roots = vec![json!({"path": fixture.root(), "mode": "readwrite"})];
    roots.extend(
        shape
            .writes
            .iter()
            .map(|dir| json!({"path": made.root.join(dir), "mode": "readwrite"})),
    );
    let mut share: Vec<String> = made
        .shared
        .iter()
        .map(|shared| {
            shared
                .file_name()
                .and_then(|name| name.to_str())
                .expect("the entry point is a name")
                .to_owned()
        })
        .collect();
    share.extend(shape.config.iter().map(|(name, _)| (*name).to_owned()));
    let toolchain: Vec<_> = toolchain.iter().map(|path| json!({"path": path})).collect();
    let mut document = json!({
        "version": 1,
        "workspaces": {"w": {"roots": roots}},
        "profiles": {"p": {
            "workspaces": ["w"],
            "toolchain": toolchain,
            "agent_state": {kind.name: {"share": share}},
        }},
    });
    if let (Credential::Anthropic(delivery), Some(minter)) = (shape.credential, minter) {
        document["minters"] = json!({"anthropic": {"command": [
            common::os_bin("env"),
            format!("HOME={}", host.home.display()),
            MINTER,
            minter,
        ]}});
        document["fragments"] = json!({"endpoints": {"anthropic-inference-only": inference_only}});
        document["profiles"]["p"]["credentials"] = json!([{
            "host": "api.anthropic.com",
            "path_prefix": "/",
            "minter": "anthropic",
            "delivery": {"env": delivery},
            "endpoints": ["anthropic-inference-only"],
        }]);
    }
    if let Some((recipe, binary)) = recipe {
        let (name, args) = &recipe.minter;
        let mut command = vec![
            common::os_bin("env"),
            format!("HOME={}", host.home.display()),
            AGY_MINTER.to_owned(),
        ];
        command.extend(args.iter().cloned());
        command.extend(["--agy".to_owned(), binary.display().to_string()]);
        document["minters"] = json!({name: {"command": command}});
        document["profiles"]["p"]["credentials"] = Value::Array(recipe.routes.clone());
    }
    Ok(fixture.policy_named("liveness.json", &document))
}

/// The agent's toolchain: the package its binary is in — the tree above `node_modules` for a
/// script, the binary's own directory otherwise — its interpreter's directory, and `roots`
/// relative to the binary directory's parent.
fn toolchain(
    binary: &Path,
    interpreter: Option<&Path>,
    roots: &[&str],
) -> Result<Vec<PathBuf>, String> {
    let package = match interpreter {
        Some(_) => binary
            .ancestors()
            .find(|dir| dir.file_name().is_some_and(|name| name == "node_modules"))
            .and_then(Path::parent)
            .ok_or_else(|| format!("{} is in no node_modules", binary.display()))?,
        None => binary
            .parent()
            .ok_or_else(|| format!("{} has no directory", binary.display()))?,
    };
    let prefix = binary.parent().and_then(Path::parent);
    let mut granted = vec![package.to_owned()];
    granted.extend(interpreter.and_then(Path::parent).map(Path::to_owned));
    for root in roots {
        let path = prefix
            .map(|prefix| prefix.join(root))
            .ok_or_else(|| format!("{} has no prefix for {root}", binary.display()))?;
        granted.push(
            path.canonicalize()
                .map_err(|e| format!("{}: {e}", path.display()))?,
        );
    }
    Ok(granted)
}

/// Whether the task answered with the nonce, and the nonce reached it only by the import: the
/// file the adapter rendered must end with the kind's import of the shared file, and must not
/// hold the nonce itself.
fn answered(
    fixture: &common::Fixture,
    kind: &playpen::kind::Kind,
    made: &Made,
    output: &Output,
) -> Seen {
    let failed = |detail: String| Seen::Failed {
        cause: None,
        detail,
    };
    if !output.status.success() {
        return failed(report("the task", output));
    }
    let Some(presentation) = kind.presentation.as_ref() else {
        return failed(format!("kind {} renders no entry point", kind.name));
    };
    let agent_state = match agent_state(fixture, kind) {
        Ok(agent_state) => agent_state,
        Err(why) => return failed(why),
    };
    let rendered = kind.agent_dir(&agent_state).join(presentation.entry_point);
    let rendered = match std::fs::read_to_string(&rendered) {
        Ok(text) => text,
        Err(e) => return failed(format!("{}: {e}", rendered.display())),
    };
    let (Some(prefix), Some(shared)) = (presentation.import, made.shared.as_deref()) else {
        return failed(format!("kind {} has no import to follow", kind.name));
    };
    let import = format!("{prefix}{}", shared.display());
    if rendered.contains(&made.nonce) || !rendered.lines().any(|line| line == import) {
        return failed(format!(
            "the rendered entry point does not import the nonce by reference as {import:?}: \
             {rendered:?}"
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.contains(&made.nonce) {
        Seen::Succeeded
    } else {
        failed(format!(
            "the reply does not hold the nonce from {}: {}",
            shared.display(),
            report("the task", output)
        ))
    }
}

/// The agent state directory the last run was given, as its record states the kind's redirect.
fn agent_state(fixture: &common::Fixture, kind: &playpen::kind::Kind) -> Result<PathBuf, String> {
    let id = fixture
        .run_ids()
        .pop()
        .ok_or("the launch left no run record")?;
    let record = fixture.record(&id);
    record["env"]
        .as_array()
        .and_then(|env| {
            env.iter()
                .find(|var| var["name"] == kind.redirect)
                .and_then(|var| var["value"].as_str())
        })
        .map(PathBuf::from)
        .ok_or_else(|| format!("the run record states no {}", kind.redirect))
}

/// Whether the task answered with the nonce on the phantom alone: every token in the login file the
/// wrapper wrote is one value, the phantom, after the run as before it; no file in
/// the agent state directory or the workspace holds a Google access token; and the agent made its
/// state in the agent state directory, with nothing in the home it was launched from.
///
/// The phantom itself is in no record, so it is known here only as what the login file holds.
fn phantom_only(
    fixture: &common::Fixture,
    kind: &playpen::kind::Kind,
    made: &Made,
    output: &Output,
) -> Seen {
    let failed = |detail: String| Seen::Failed {
        cause: None,
        detail,
    };
    if !output.status.success() || !String::from_utf8_lossy(&output.stdout).contains(&made.nonce) {
        return failed(format!(
            "the reply does not hold the nonce {}: {}",
            made.nonce,
            report("the task", output)
        ));
    }
    let agent_state = match agent_state(fixture, kind) {
        Ok(agent_state) => agent_state,
        Err(why) => return failed(why),
    };
    let login = agent_state.join(AGY_LOGIN);
    let login: Value = match std::fs::read(&login)
        .map_err(|e| e.to_string())
        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|e| e.to_string()))
    {
        Ok(login) => login,
        Err(e) => return failed(format!("{}: {e}", login.display())),
    };
    let token = login["token"].as_object();
    let phantom = token.and_then(|token| token.get("access_token")?.as_str());
    let foreign: Vec<&String> = token
        .into_iter()
        .flatten()
        .filter(|(name, value)| {
            !matches!(name.as_str(), "token_type" | "expiry") && value.as_str() != phantom
        })
        .map(|(name, _)| name)
        .collect();
    if phantom.is_none_or(str::is_empty) {
        return failed(format!("{AGY_LOGIN} holds no access token"));
    }
    if !foreign.is_empty() {
        // Names only: a value here may be a real token.
        return failed(format!(
            "{AGY_LOGIN} holds a token other than the phantom, in {foreign:?}"
        ));
    }
    for root in [agent_state.as_path(), fixture.root()] {
        match holding(root, GOOGLE_ACCESS_TOKEN) {
            Ok(found) if found.is_empty() => {}
            Ok(found) => {
                return failed(format!("a Google access token is in {found:?}"));
            }
            Err(why) => return failed(why),
        }
    }
    // State of the agent's own: something in its agent directory besides what playpen rendered
    // and the directory the wrapper wrote the login into.
    let agent_dir = kind.agent_dir(&agent_state);
    let entry_point = kind.presentation.as_ref().map(|p| p.entry_point);
    let wrote = Path::new(AGY_LOGIN)
        .strip_prefix(kind.home)
        .ok()
        .and_then(|login| login.iter().next())
        .and_then(|first| first.to_str());
    let made_state = std::fs::read_dir(&agent_dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            Some(name.as_ref()) != entry_point && Some(name.as_ref()) != wrote
        })
    });
    let host_home = made.root.join(kind.home);
    if !made_state {
        failed(format!(
            "the agent made no state in {}",
            agent_dir.display()
        ))
    } else if host_home.exists() {
        failed(format!(
            "the agent wrote its home at {}",
            host_home.display()
        ))
    } else {
        Seen::Succeeded
    }
}

/// Every regular file under `root` whose bytes hold `needle`, links not followed.
fn holding(root: &Path, needle: &[u8]) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file() {
                let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                if bytes.windows(needle.len()).any(|window| window == needle) {
                    found.push(path);
                }
            }
        }
    }
    Ok(found)
}

/// `what`'s status, stdout, and the tail of its stderr, which a bundled agent can fill with its
/// own source.
fn report(what: &str, output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let tail: String = stderr
        .chars()
        .rev()
        .take(1500)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!(
        "{what} exited {}; stdout {:?}; stderr ends {tail:?}",
        output.status,
        String::from_utf8_lossy(&output.stdout)
    )
}
