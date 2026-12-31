//! From a selected profile to the boundary it builds, and the resolved form that states it
//! ([spec §10.4]).
//!
//! The resolved form is a different object from the policy, not a unioned one: it speaks
//! enforcement vocabulary — absolute paths with access classes, a network mode — and holds no
//! workspaces, lifetimes or profiles beyond the selection that chose it. Every entry carries a
//! `from:` naming its authored source, the only bridge back to the policy.
//!
//! `run` launches from [`capabilities`] and `explain` renders [`Resolved`] built from the same
//! function, so what `explain` shows is what a launch would grant, never a second reading of
//! the policy.
//!
//! [spec §10.4]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#104-the-resolved-form

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::capability::{Access, CapabilitySet, Class, PathDenial, PathGrant, Scope};
use crate::code::Code;
use crate::environment::{self, Value, Var};
use crate::floor::floor;
use crate::kind::Kind;
use crate::policy::{Policy, Profile};
use crate::provision::{self, Layout};
use crate::refusal::Refusal;
use crate::select::Trace;

/// The selected profile's brought roots, canonicalised, as path grants with provenance. The
/// coherence tier has already refused an undeclared workspace and a relative root.
pub fn roots(policy: &Policy, selected: &Profile) -> Result<Vec<PathGrant>, Refusal> {
    let mut grants = Vec::new();
    for name in selected.workspaces.iter().map(|name| &name.value) {
        let Some(workspace) = policy.workspaces.get(name) else {
            continue;
        };
        for (i, root) in workspace.roots.iter().enumerate() {
            let from = format!("workspace:{name}.roots[{i}]");
            let path = root.path.canonicalize().map_err(|e| {
                Refusal::new(
                    Code::RootMissing,
                    format!("{from}: root {} is unavailable: {e}", root.path.display()),
                )
            })?;
            grants.extend(link(&root.path, &from)?);
            grants.push(PathGrant {
                path,
                access: root.mode.into(),
                scope: Scope::Subtree,
                from,
                // Policy-declared, so never exempt: a brought root of `~` is exactly the breach
                // the state-reachability check exists to refuse (ADR 0027).
                state_derived: false,
            });
        }
    }
    Ok(grants)
}

/// The kernel's own bound on links followed in one lookup (`MAXSYMLINKS` on macOS, Linux's is
/// the same).
const MAX_LINKS: usize = 40;

/// The grants on every link met while resolving `named`, whether in an ancestor, in `named`
/// itself, or in a link's target: read-only, each link alone, granted once at its own resolved
/// location ([spec §8.5]). The mechanism enforces on the resolved path, which the caller grants,
/// and Seatbelt checks a path against each link it passes on the way, so every link met during
/// resolution is granted.
///
/// [spec §8.5]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#85-symlinks
fn link(named: &Path, from: &str) -> Result<Vec<PathGrant>, Refusal> {
    use std::path::Component;

    enum Step {
        Root,
        Parent,
        Normal(OsString),
    }

    let push_components = |stack: &mut Vec<Step>, path: &Path| {
        for component in path.components().rev() {
            match component {
                Component::RootDir => stack.push(Step::Root),
                Component::ParentDir => stack.push(Step::Parent),
                Component::Normal(part) => stack.push(Step::Normal(part.to_os_string())),
                Component::CurDir | Component::Prefix(_) => {}
            }
        }
    };

    let unavailable = |e: std::io::Error| {
        Refusal::new(
            Code::RootMissing,
            format!("{from}: link {} is unavailable: {e}", named.display()),
        )
    };

    let mut grants: Vec<PathGrant> = Vec::new();
    let mut resolved = PathBuf::new();
    let mut stack = Vec::new();
    let mut followed = 0usize;
    push_components(&mut stack, named);

    while let Some(step) = stack.pop() {
        match step {
            Step::Root => {
                resolved.clear();
                resolved.push(Component::RootDir);
            }
            Step::Parent => {
                resolved.pop();
            }
            Step::Normal(name) => {
                let candidate = resolved.join(&name);
                let meta = candidate.symlink_metadata().map_err(unavailable)?;
                if meta.file_type().is_symlink() {
                    if followed == MAX_LINKS {
                        return Err(unavailable(std::io::Error::other(
                            "too many levels of links",
                        )));
                    }
                    followed += 1;
                    let target = std::fs::read_link(&candidate).map_err(unavailable)?;
                    if !grants.iter().any(|grant| grant.path == candidate) {
                        grants.push(PathGrant {
                            path: candidate,
                            access: Access::Read,
                            scope: Scope::Literal,
                            from: from.to_owned(),
                            state_derived: false,
                        });
                    }
                    // A relative target resolves against the link's own directory, which `resolved`
                    // already holds; an absolute target starts with `Step::Root` and resets it.
                    push_components(&mut stack, &target);
                } else {
                    resolved = candidate;
                }
            }
        }
    }
    Ok(grants)
}

/// The toolchain of profile `name`: one read-only root per entry, the link too where an entry names
/// one ([spec §8.3]). Read grants execute, and a toolchain root carries no `mode`, so nothing in it
/// is ever writable.
///
/// [spec §8.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#83-toolchain
pub fn toolchain(name: &str, selected: &Profile) -> Result<Vec<PathGrant>, Refusal> {
    let mut grants = Vec::new();
    for (i, root) in selected.toolchain.iter().enumerate() {
        let from = format!("profile:{name}.toolchain[{i}]");
        let path = root.path.canonicalize().map_err(|e| {
            Refusal::new(
                Code::RootMissing,
                format!(
                    "{from}: toolchain root {} is unavailable: {e}",
                    root.path.display()
                ),
            )
        })?;
        grants.extend(link(&root.path, &from)?);
        grants.push(PathGrant {
            path,
            access: Access::Read,
            scope: Scope::Subtree,
            from,
            state_derived: false,
        });
    }
    Ok(grants)
}

/// The whole capability set a launch of profile `name` applies ([spec §8.1]): the floor, the
/// toolchain, the brought roots, then what playpen provisions for the run under `layout`. `run`
/// applies it and `explain` shows it.
///
/// [spec §8.1]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#81-shape
pub fn capabilities(
    policy: &Policy,
    name: &str,
    layout: &Layout,
    dedicated_floor: Option<&Path>,
) -> Result<CapabilitySet, Refusal> {
    let Some(selected) = policy.profiles.get(name) else {
        return Err(Refusal::new(
            Code::SelectionUnknownProfile,
            format!("profile {name:?} is not in the policy"),
        ));
    };
    // A container's floor is its image, which nothing of this host's stands in for ([ADR 0036]).
    //
    // [ADR 0036]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0036-a-container-can-be-the-boundary-and-the-proxy-its-only-way-out.md
    let mut caps = match selected.container {
        Some(_) => CapabilitySet::default(),
        None => floor(dedicated_floor)?,
    };
    caps.paths.extend(toolchain(name, selected)?);
    caps.paths.extend(roots(policy, selected)?);
    caps.paths.extend(layout.grants());
    caps.paths.extend(layout.shares()?);
    caps.exclusions = exclusions(policy, name, selected)?;
    if let Some(container) = &selected.container {
        // Links are followed on the host, and what they lead to is mounted
        // ([`crate::container::binds`]).
        caps.paths.retain(|grant| grant.scope == Scope::Subtree);
        caps.paths
            .extend(crate::container::grants(name, container)?);
        if let Some(exclusion) = caps.exclusions.first() {
            return Err(Refusal::new(
                Code::MechanismUnavailable,
                format!(
                    "{}: a container cannot subtract {} from the mount that holds it",
                    exclusion.from,
                    exclusion.path.display()
                ),
            ));
        }
    }
    Ok(caps)
}

/// The environment a launch of profile `name`, `selected` from `policy`, under `layout` constructs
/// on a host whose own is `host` ([spec §9]). `run` hands it to the child and `explain` shows it.
///
/// playpen's own entries are rendered from typed values — a path playpen provisions, the profile's
/// name — and never by string formatting ([spec §9.2]).
///
/// `kind` is the agent kind this launch states, whose suppression entries are written in every run
/// of it ([spec §12]). `explain` without a shim names no kind, and so shows none of them: there is
/// no kind to infer one from.
///
/// [spec §9]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#9-the-environment
/// [spec §9.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#92-set-entries
/// [spec §12]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#12-the-kind-table
pub fn environment(
    policy: &Policy,
    name: &str,
    selected: &Profile,
    host: &[(OsString, OsString)],
    layout: &Layout,
    kind: Option<&Kind>,
    broker: Option<&crate::proxy::Set>,
) -> Vec<Var> {
    let mut written = vec![
        Var {
            name: environment::TMPDIR.into(),
            value: Value::Written(layout.scratch().into_os_string()),
            from: provision::FROM_SCRATCH.into(),
        },
        // A prefix of file names rather than a directory, so nothing is created for it.
        Var {
            name: environment::TMPPREFIX.into(),
            value: Value::Written(layout.scratch().join("zsh").into_os_string()),
            from: provision::FROM_SCRATCH.into(),
        },
        Var {
            name: environment::PLAYPEN_ACTIVE.into(),
            value: Value::Written(name.into()),
            from: BUILT_IN.into(),
        },
        Var {
            name: crate::manifest::ENV.into(),
            value: Value::Written(layout.manifest().into_os_string()),
            from: provision::FROM_SCRATCH.into(),
        },
    ];
    // The suppression table only ever *sets*: a guest that ignores it breaks, and does not escape
    // ([ADR 0005]).
    //
    // [ADR 0005]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0005-guest-sandboxes-fail-closed-and-playpen-has-no-browser-mode.md
    if let Some(kind) = kind {
        written.extend(kind.suppression.iter().map(|&(name, value)| Var {
            name: name.into(),
            value: Value::Written(value.into()),
            from: kind.from(),
        }));
        // The kind's own spelling of `TMPDIR`, for an agent that reads that in its place.
        written.extend(kind.scratch.iter().map(|&name| Var {
            name: name.into(),
            value: Value::Written(layout.scratch().into_os_string()),
            from: kind.from(),
        }));
        // The private redirect is what points the agent at the profile's own state directory, in
        // place of the real `~/.claude` or `~/.omp`, which nothing grants ([spec §5.6]).
        //
        // [spec §5.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#56-agent-state-directory
        if let Some(agent_state) = layout.agent_state() {
            written.push(Var {
                name: kind.redirect.into(),
                value: Value::Written(agent_state.into_os_string()),
                from: kind.from(),
            });
        }
    }
    // The proxy's entries exist iff a proxy does, which under the kernel mechanism is iff a
    // credential route resolved ([spec §6.2]).
    //
    // [spec §6.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#62-the-broker
    if let Some(broker) = broker {
        let entries = broker.entries();
        // The kind's own spelling of `HTTPS_PROXY`, for an agent whose model traffic reads that in
        // its place: the same address, so it exists exactly where the broker does.
        if let Some(kind) = kind
            && let Some((_, address)) = entries.iter().find(|(name, _)| name == "HTTPS_PROXY")
        {
            written.extend(kind.proxy.iter().map(|&name| Var {
                name: name.into(),
                value: address.clone(),
                from: kind.from(),
            }));
        }
        written.extend(entries.into_iter().map(|(name, value)| Var {
            name,
            // The broker says which of its entries is a secret; nothing here re-derives it.
            value,
            from: crate::proxy::FROM.into(),
        }));
    }
    let mut env = environment::construct(policy, name, selected, host, written, |reference| {
        layout.area(reference)
    });
    // In a container these are facts about the image and not about this host. A profile that
    // allows or sets one still has it.
    if selected.container.is_some() {
        env.retain(|var| {
            var.from != environment::FROM_FLOOR
                || !environment::OF_THE_HOST.contains(&var.name.as_str())
        });
    }
    // Relative to the child's own `HOME`, which the agent joins it onto, so it is read from the
    // constructed environment rather than the host's: a profile's `set:` can replace it. With no
    // home a lexical join reads, the entry is not written.
    if let Some(kind) = kind
        && let Some(name) = kind.config_root
        && let Some(agent_state) = layout.agent_state()
        && let Some(relative) = env.iter().find(|var| var.name == "HOME").and_then(|home| {
            home_relative(
                Path::new(home.value.as_os_str()),
                &agent_state.join(crate::kind::CONFIG_ROOT),
            )
        })
    {
        env.push(Var {
            name: name.into(),
            value: Value::Written(relative.into_os_string()),
            from: kind.from(),
        });
    }
    env
}

/// The path that, joined lexically onto `home`, is `target`: `..` for each component of `home`
/// past what the two share, then the rest of `target`. `None` unless both are absolute and hold
/// no `..`, the only paths whose lexical join is the path itself.
fn home_relative(home: &Path, target: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let plain = |path: &Path| {
        path.is_absolute() && path.components().all(|part| part != Component::ParentDir)
    };
    if !plain(home) || !plain(target) {
        return None;
    }
    let (home, target): (Vec<_>, Vec<_>) =
        (home.components().collect(), target.components().collect());
    let shared = home.iter().zip(&target).take_while(|(a, b)| a == b).count();
    let mut relative: PathBuf = home[shared..]
        .iter()
        .map(|_| Component::ParentDir)
        .collect();
    relative.extend(&target[shared..]);
    Some(relative)
}

/// Every exclusion on the selected profile's roots, brought and toolchain alike, at its resolved
/// path ([spec §8.4]). One that does not exist refuses: an exclusion whose path has gone is a leak
/// that reopened silently.
///
/// [spec §8.4]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#84-exclusions
pub fn exclusions(
    policy: &Policy,
    name: &str,
    selected: &Profile,
) -> Result<Vec<PathDenial>, Refusal> {
    let brought = selected
        .workspaces
        .iter()
        .filter_map(|w| policy.workspaces.get(&w.value).map(|ws| (&w.value, ws)))
        .flat_map(|(w, workspace)| {
            workspace.roots.iter().enumerate().map(move |(i, root)| {
                (format!("workspace:{w}.roots[{i}]"), root.exclude.as_slice())
            })
        });
    let toolchain = selected.toolchain.iter().enumerate().map(|(i, root)| {
        (
            format!("profile:{name}.toolchain[{i}]"),
            root.exclude.as_slice(),
        )
    });
    let mut denials = Vec::new();
    for (root, exclude) in toolchain.chain(brought) {
        for (j, exclusion) in exclude.iter().enumerate() {
            let from = format!("{root}.exclude[{j}]");
            let path = exclusion.path.canonicalize().map_err(|e| {
                Refusal::new(
                    Code::ExclusionMissing,
                    format!(
                        "{from}: exclusion {} is unavailable: {e}",
                        exclusion.path.display()
                    ),
                )
            })?;
            let classes = match &exclusion.classes {
                Some(classes) => classes.iter().map(|&class| class.into()).collect(),
                None => Class::ALL.to_vec(),
            };
            denials.push(PathDenial {
                path,
                classes,
                from,
            });
        }
    }
    Ok(denials)
}

/// The route table profile `name` resolves ([spec §14.2]): every credential route, with the
/// provenance of where it was written and the endpoint rule sets it carries.
///
/// **Never a token.** Nothing here mints anything: a route table is what the policy says, and
/// `explain` launches nothing, so it can state the table a run would serve without reaching a
/// keystore. The secret is the proxy's alone ([`crate::minter::Minting::route`]).
///
/// Read through [`crate::minter::attached`], the same function a launch mints from and the
/// coherence tier checks, so what `explain` lists is the set a launch would resolve.
///
/// [spec §14.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#142-playpen-explain
pub fn routes(policy: &Policy, name: &str, selected: &Profile) -> Vec<ResolvedRoute> {
    crate::minter::attached(policy, name, selected)
        .into_iter()
        .map(|(from, route, _)| ResolvedRoute {
            host: route.host.clone(),
            path_prefix: route.path_prefix.clone(),
            delivery_env: route.delivery.env.clone(),
            endpoints: route
                .endpoints
                .iter()
                .map(|set| ResolvedRuleSet {
                    name: set.clone(),
                    // A reference the coherence tier refuses, so an absent one is a policy that
                    // changed under the read: stated as the empty set it resolved to, never
                    // dropped, because a rule set that is named and shows no rules is the
                    // operator's answer to why nothing authenticates.
                    rules: policy
                        .fragments
                        .endpoints
                        .get(set)
                        .map(|rules| {
                            rules
                                .iter()
                                .map(|rule| crate::manifest::Rule {
                                    method: rule.method.clone(),
                                    path: rule.path.as_str().to_owned(),
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                    from: format!("{FROM_ENDPOINTS}{set}"),
                })
                .collect(),
            answer: route.answer,
            from,
        })
        .collect()
}

/// The provenance prefix of an endpoint rule set, which `fragments.endpoints` declares
/// ([spec §14.2] names it "fragment provenance"). Its own prefix rather than `fragment:`, because
/// `fragments.env` is a separate table and the two can declare the same name.
///
/// [spec §14.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#142-playpen-explain
pub const FROM_ENDPOINTS: &str = "fragment:endpoints.";

/// One credential route as `explain` states it ([spec §14.2]): where it goes, what authenticates
/// it, and what it is restricted to. Never a token.
///
/// [spec §14.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#142-playpen-explain
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedRoute {
    pub host: String,
    pub path_prefix: String,
    /// The variable the phantom is delivered in — never the phantom's value, which is this run's
    /// and is made after `explain` has already answered.
    pub delivery_env: String,
    /// The endpoint rule sets this route carries. Empty means unrestricted, not empty
    /// ([spec §7.6]).
    ///
    /// [spec §7.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#76-endpoint-rule-sets
    pub endpoints: Vec<ResolvedRuleSet>,
    /// What the broker answers itself on this route ([ADR 0034]). Absent on an ordinary route.
    ///
    /// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<crate::policy::Answer>,
    /// Where the route was written, the bridge back to the policy.
    pub from: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedRuleSet {
    pub name: String,
    pub rules: Vec<crate::manifest::Rule>,
    /// Where the rule set was declared.
    pub from: String,
}

/// The resolved form: what `explain --json` prints, and what its human form is rendered from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Resolved {
    /// The policy document the boundary was resolved from.
    pub policy: PathBuf,
    /// How the profile was selected: each step up to the one that selected.
    pub selection: Trace,
    pub profile: String,
    pub paths: Vec<ResolvedPath>,
    /// Subtracted from `paths`: these classes are denied at and beneath each path. Stated here,
    /// to the operator, and never inward ([spec §8.4]).
    ///
    /// [spec §8.4]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#84-exclusions
    pub exclusions: Vec<ResolvedExclusion>,
    /// macOS Mach services the child may look up; every other service is denied.
    pub mach_services: Vec<ResolvedService>,
    pub network: ResolvedNetwork,
    /// The container that is the boundary, and what is claimed of it. Absent under the kernel
    /// mechanism.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<crate::container::Stated>,
    /// The resolved route table ([spec §14.2]): every credential route with its provenance, and
    /// never a token. Empty where the profile resolves none, and then a proxy runs only for a
    /// container.
    ///
    /// [spec §14.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#142-playpen-explain
    #[serde(default)]
    pub routes: Vec<ResolvedRoute>,
    /// Where the broker's upstream trust store would come from ([ADR 0030], [spec §18]): the
    /// launching environment, naming which variable, or the platform search.
    ///
    /// `None` where no route resolves, because then no broker runs and there is no upstream store
    /// to name. `explain` launches nothing, so this is what a launch from *this* environment would
    /// read, by the same reading a launch performs.
    ///
    /// Additive, so a form written before this field existed still reads.
    ///
    /// [ADR 0030]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0030-the-hosts-own-trust-store-is-what-the-host-says-it-is.md
    /// [spec §18]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#18-named-residuals
    #[serde(default)]
    pub upstream_roots: Option<crate::proxy::Provenance>,
    /// Which regime would deny a unix-socket **credential oracle** on this host ([spec §6.3]).
    ///
    /// Beside the route table rather than beside the capability set, because it is a fact about
    /// *credentials* reachable without one crossing the boundary. Stated outward only — here and
    /// in the run record, never in the manifest — because it maps what is worth attacking.
    ///
    /// `explain` launches nothing, so this is what a launch from *this* host would apply, by the
    /// same probe a launch makes. Additive, so a form written before this field existed still
    /// reads.
    ///
    /// [spec §6.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#63-credential-oracles
    #[serde(default)]
    pub unix_socket_regime: Option<String>,
    /// The constructed environment, by name ([spec §9.3]): outward only, since the agent can read
    /// its own `environ`.
    ///
    /// [spec §9.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#93-inward-and-outward
    pub env: Vec<ResolvedVar>,
    /// The argv a shim injects ahead of the caller's: the target it resolved, then each literal
    /// flag ([spec §11.3]). Empty where no shim was named. Shown outward only, and never projected
    /// inward — the manifest omits it, because the agent already holds its own argv.
    ///
    /// [spec §11.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#113-shims
    #[serde(default)]
    pub argv: Vec<InjectedArg>,
}

/// One token a shim puts in front of the caller's argv, with where it was written. playpen reads
/// none of them: a flag can make the agent work or not work, and can never move the boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InjectedArg {
    pub value: String,
    pub from: String,
}

/// One variable of the constructed environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedVar {
    pub name: String,
    /// What playpen or the policy wrote, shown lossily where it is not UTF-8. `null` for a name
    /// passed through from the host, whose value playpen never inspects, and so never states.
    pub value: Option<String>,
    pub from: String,
}

impl From<&Var> for ResolvedVar {
    /// One conversion, so `explain` and the run record withhold the same values: an inherited one
    /// is never stated in either ([spec §9.3]).
    ///
    /// [spec §9.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#93-inward-and-outward
    fn from(var: &Var) -> Self {
        Self {
            name: var.name.clone(),
            value: var
                .value
                .stated()
                .map(|value| value.to_string_lossy().into_owned()),
            from: var.from.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedPath {
    pub path: PathBuf,
    pub access: Access,
    pub scope: Scope,
    pub from: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedExclusion {
    pub path: PathBuf,
    pub classes: Vec<Class>,
    pub from: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedService {
    pub name: String,
    pub from: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedNetwork {
    pub mode: NetworkMode,
    /// What an allow-list holds, beside the hosts of the route table. Empty in every other mode.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    pub from: String,
}

/// playpen confines no network traffic under the kernel mechanism ([spec §6.1]); in a container the
/// proxy is the only way out ([spec §21]).
///
/// [spec §6.1]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#61-what-is-not-confined
/// [spec §21]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#21-the-container-boundary
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    AllowAll,
    /// Through the proxy alone, which opens any destination but this host.
    ProxyOnly,
    /// Through the proxy alone, which opens the listed hosts and the routed ones.
    Allowlist,
}

/// The provenance of what no policy authors and no host decides: the network mode, which is the
/// same for every boundary, and `PLAYPEN_ACTIVE`.
pub const BUILT_IN: &str = "built-in";

impl Resolved {
    /// The resolved form of `caps` and `env`, selected by `selection` as `profile` from the policy
    /// at `policy`.
    pub fn new(
        policy: PathBuf,
        selection: Trace,
        profile: String,
        caps: &CapabilitySet,
        env: &[Var],
    ) -> Self {
        Self {
            policy,
            selection,
            profile,
            paths: caps
                .paths
                .iter()
                .map(|grant| ResolvedPath {
                    path: grant.path.clone(),
                    access: grant.access,
                    scope: grant.scope,
                    from: grant.from.clone(),
                })
                .collect(),
            exclusions: caps
                .exclusions
                .iter()
                .map(|denial| ResolvedExclusion {
                    path: denial.path.clone(),
                    classes: denial.classes.clone(),
                    from: denial.from.clone(),
                })
                .collect(),
            mach_services: caps
                .mach_services
                .iter()
                .map(|name| ResolvedService {
                    name: name.clone(),
                    from: crate::floor::FROM.into(),
                })
                .collect(),
            network: ResolvedNetwork {
                mode: NetworkMode::AllowAll,
                hosts: Vec::new(),
                from: BUILT_IN.into(),
            },
            container: None,
            routes: Vec::new(),
            upstream_roots: None,
            unix_socket_regime: Some(crate::mechanism::Regime::probe().stated().to_owned()),
            env: env.iter().map(ResolvedVar::from).collect(),
            argv: Vec::new(),
        }
    }

    /// This resolved form with the argv a shim injects. Separate from [`Resolved::new`] because
    /// the capability set and the environment are what a launch resolves; the injected argv is
    /// what the shim front-end put in front of it, and only `explain --shim` has one.
    #[must_use]
    pub fn with_argv(mut self, argv: Vec<InjectedArg>) -> Self {
        self.argv = argv;
        self
    }

    /// This resolved form with `container` for its boundary, whose network and unix sockets are the
    /// container's rather than the mechanism's.
    #[must_use]
    pub fn with_container(
        mut self,
        stated: crate::container::Stated,
        network: ResolvedNetwork,
    ) -> Self {
        self.network = network;
        self.unix_socket_regime = Some(crate::container::REGIME.into());
        self.container = Some(stated);
        self
    }

    /// This resolved form with the route table [`routes`] read from the policy. Separate for the
    /// same reason as the argv: the capability set and the environment are what a boundary is,
    /// and the route table is what the broker inside it will serve.
    ///
    /// The upstream-roots provenance is set here and only here, because it exists exactly when the
    /// broker does: a route table decides whether a proxy runs at all, so one place deciding both
    /// cannot report a trust store for a run that would have no broker to use it.
    #[must_use]
    pub fn with_routes(mut self, routes: Vec<ResolvedRoute>) -> Self {
        self.upstream_roots = (self.container.is_some() || !routes.is_empty())
            .then(crate::proxy::Provenance::from_env);
        self.routes = routes;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(root: &Path) -> Policy {
        let text = serde_json::json!({
            "version": 1,
            "workspaces": {"w": {"roots": [{"path": root, "mode": "readwrite"}]}},
            "profiles": {"p": {"workspaces": ["w"], "toolchain": []}},
        });
        Policy::parse(&text.to_string(), Path::new("/p.json")).expect("parses")
    }

    /// `home` joined with what [`home_relative`] returns, as a lexical join does it: `..` takes a
    /// component off, which is how omp reaches its config root ([#156]).
    ///
    /// [#156]: https://github.com/firefly-engineering/playpen/issues/156
    fn joined(home: &Path, relative: &Path) -> PathBuf {
        let mut path = home.to_path_buf();
        for part in relative.components() {
            match part {
                std::path::Component::ParentDir => {
                    path.pop();
                }
                part => path.push(part),
            }
        }
        path
    }

    /// A path relative to `HOME` reaches its target wherever the target is: under the home, beside
    /// it, or nowhere near it. Only a home or target a lexical join would misread has none.
    #[test]
    fn a_home_relative_path_reaches_its_target_from_the_home() {
        for (home, target) in [
            ("/home/u", "/home/u/.local/state/playpen/agent/root"),
            ("/Users/u", "/var/state/playpen/agent/root"),
            ("/home/u/", "/home/v/state"),
            ("/", "/state/root"),
        ] {
            let (home, target) = (Path::new(home), Path::new(target));
            let relative = home_relative(home, target).expect("a relative path");
            assert!(relative.is_relative(), "{relative:?}");
            assert_eq!(joined(home, &relative), target, "{home:?} {relative:?}");
        }
        for (home, target) in [
            ("home/u", "/state"),
            ("/home/u", "state"),
            ("/home/u/../v", "/state"),
            ("/home/u", "/state/../x"),
        ] {
            assert_eq!(
                home_relative(Path::new(home), Path::new(target)),
                None,
                "{home} {target}"
            );
        }
    }

    /// A temporary directory addressed by its resolved path, so an ancestor link on the host's
    /// temp directory (such as `/var` on macOS) does not enter the grant count under test.
    struct ResolvedDir {
        _dir: tempfile::TempDir,
        path: PathBuf,
    }

    impl ResolvedDir {
        fn new() -> Self {
            let dir = tempfile::TempDir::new().expect("tempdir");
            let path = dir.path().canonicalize().expect("canonical");
            Self { _dir: dir, path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    fn roots_of(root: &Path) -> Vec<PathGrant> {
        let policy = policy(root);
        roots(&policy, &policy.profiles["p"]).expect("resolves")
    }

    fn literal_grant(path: PathBuf, from: &str) -> PathGrant {
        PathGrant {
            path,
            access: Access::Read,
            scope: Scope::Literal,
            from: from.into(),
            state_derived: false,
        }
    }

    /// Seatbelt checks a path against every link it passes, including links in ancestors of a
    /// plain directory root ([spec §8.5]).
    ///
    /// [spec §8.5]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#85-symlinks
    #[test]
    fn a_root_beneath_an_ancestor_link_grants_the_ancestor_link() {
        let real = ResolvedDir::new();
        let ws = real.path().join("ws");
        std::fs::create_dir(&ws).expect("mkdir ws");
        let links = ResolvedDir::new();
        let ancestor = links.path().join("alias");
        std::os::unix::fs::symlink(real.path(), &ancestor).expect("symlink");

        let grants = roots_of(&ancestor.join("ws"));
        assert_eq!(
            grants,
            [
                literal_grant(ancestor, "workspace:w.roots[0]"),
                PathGrant {
                    path: ws,
                    access: Access::ReadWrite,
                    scope: Scope::Subtree,
                    from: "workspace:w.roots[0]".into(),
                    state_derived: false,
                },
            ]
        );
    }

    /// A link whose target passes through another link — including via relative segments resolved
    /// against the link's own directory — grants every link met on the way at its resolved path.
    #[test]
    fn a_link_whose_target_passes_through_another_link_grants_both() {
        let base = ResolvedDir::new();
        let ws = base.path().join("real/ws");
        std::fs::create_dir_all(&ws).expect("mkdir ws");
        let sub = base.path().join("sub");
        std::fs::create_dir(&sub).expect("mkdir sub");

        let mid = base.path().join("mid");
        std::os::unix::fs::symlink("real", &mid).expect("symlink mid");
        let entry = sub.join("entry");
        std::os::unix::fs::symlink("../mid/ws", &entry).expect("symlink entry");

        let grants = roots_of(&entry);
        assert_eq!(
            grants,
            [
                literal_grant(entry, "workspace:w.roots[0]"),
                literal_grant(mid, "workspace:w.roots[0]"),
                PathGrant {
                    path: ws,
                    access: Access::ReadWrite,
                    scope: Scope::Subtree,
                    from: "workspace:w.roots[0]".into(),
                    state_derived: false,
                },
            ]
        );
    }

    /// A link met more than once during one walk is still granted once.
    #[test]
    fn a_link_visited_more_than_once_is_granted_once() {
        let base = ResolvedDir::new();
        let ws = base.path().join("real/ws");
        std::fs::create_dir_all(&ws).expect("mkdir ws");
        let alias = base.path().join("alias");
        std::os::unix::fs::symlink(base.path().join("real"), &alias).expect("symlink alias");
        let reentry = base.path().join("real/reentry");
        std::os::unix::fs::symlink(alias.join("ws"), &reentry).expect("symlink reentry");

        let grants = roots_of(&alias.join("reentry"));
        assert_eq!(
            grants,
            [
                literal_grant(alias, "workspace:w.roots[0]"),
                literal_grant(reentry, "workspace:w.roots[0]"),
                PathGrant {
                    path: ws,
                    access: Access::ReadWrite,
                    scope: Scope::Subtree,
                    from: "workspace:w.roots[0]".into(),
                    state_derived: false,
                },
            ]
        );
    }

    /// A symlink loop refuses with `refusal.root.missing` rather than hanging, both through
    /// `roots` and inside `link`'s own walk.
    #[test]
    fn a_link_loop_is_refused_as_missing_root() {
        let base = ResolvedDir::new();
        let (a, b) = (base.path().join("a"), base.path().join("b"));
        std::os::unix::fs::symlink(&b, &a).expect("symlink a");
        std::os::unix::fs::symlink(&a, &b).expect("symlink b");

        let direct = link(&a, "workspace:w.roots[0]").expect_err("link loop refused");
        assert_eq!(direct.code, Code::RootMissing);

        let policy = policy(&a);
        let through_roots = roots(&policy, &policy.profiles["p"]).expect_err("roots loop refused");
        assert_eq!(through_roots.code, Code::RootMissing);
    }

    #[test]
    fn a_root_is_granted_at_its_resolved_path() {
        let dir = ResolvedDir::new();
        let grants = roots_of(dir.path());
        assert_eq!(grants.len(), 1, "{grants:?}");
        assert_eq!(grants[0].path, dir.path());
        assert_eq!(grants[0].access, Access::ReadWrite);
        assert_eq!(grants[0].scope, Scope::Subtree);
        assert_eq!(grants[0].from, "workspace:w.roots[0]");
    }

    /// The link itself is granted read-only, alone; its target at the root's mode, as a subtree.
    #[test]
    fn a_root_named_by_a_link_grants_the_link_and_its_target() {
        let target = ResolvedDir::new();
        let links = ResolvedDir::new();
        let link = links.path().join("current");
        std::os::unix::fs::symlink(target.path(), &link).expect("symlink");
        let grants = roots_of(&link);
        assert_eq!(grants.len(), 2, "{grants:?}");
        assert!(grants.iter().any(|g| g.path == target.path()
            && g.access == Access::ReadWrite
            && g.scope == Scope::Subtree));
        assert!(
            grants
                .iter()
                .any(|g| g.path == link && g.access == Access::Read && g.scope == Scope::Literal)
        );
        assert!(grants.iter().all(|g| g.from == "workspace:w.roots[0]"));
    }

    /// Seatbelt checks a path against every link it passes, so each link in a chain is granted.
    #[test]
    fn a_root_named_through_a_chain_of_links_grants_every_link() {
        let target = ResolvedDir::new();
        let links = ResolvedDir::new();
        let (first, second) = (links.path().join("first"), links.path().join("second"));
        std::os::unix::fs::symlink(target.path(), &second).expect("symlink");
        std::os::unix::fs::symlink(&second, &first).expect("symlink");
        let grants = roots_of(&first);
        let literal: Vec<_> = grants
            .iter()
            .filter(|g| g.scope == Scope::Literal)
            .map(|g| g.path.clone())
            .collect();
        assert_eq!(literal, [first, second]);
        assert_eq!(grants.len(), 3, "{grants:?}");
    }

    fn with_toolchain(toolchain: &[&Path]) -> Policy {
        let toolchain: Vec<_> = toolchain
            .iter()
            .map(|path| serde_json::json!({"path": path}))
            .collect();
        let text = serde_json::json!({
            "version": 1,
            "profiles": {"p": {"workspaces": [], "toolchain": toolchain}},
        });
        Policy::parse(&text.to_string(), Path::new("/p.json")).expect("parses")
    }

    /// Toolchain roots are read and execute only, each with its own provenance ([spec §8.3]).
    ///
    /// [spec §8.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#83-toolchain
    #[test]
    fn toolchain_roots_are_read_only_with_provenance() {
        let first = ResolvedDir::new();
        let second = ResolvedDir::new();
        let policy = with_toolchain(&[first.path(), second.path()]);
        let grants = toolchain("p", &policy.profiles["p"]).expect("resolves");
        let expected: Vec<_> = [&first, &second]
            .iter()
            .enumerate()
            .map(|(i, dir)| PathGrant {
                path: dir.path().to_path_buf(),
                access: Access::Read,
                scope: Scope::Subtree,
                from: format!("profile:p.toolchain[{i}]"),
                state_derived: false,
            })
            .collect();
        assert_eq!(grants, expected);
    }

    /// A keg list names stable per-package links, resolved at launch: link and target are both
    /// granted.
    #[test]
    fn a_toolchain_root_named_by_a_link_grants_the_link_and_its_target() {
        let keg = ResolvedDir::new();
        let opt = ResolvedDir::new();
        let link = opt.path().join("git");
        std::os::unix::fs::symlink(keg.path(), &link).expect("symlink");
        let policy = with_toolchain(&[&link]);
        let grants = toolchain("p", &policy.profiles["p"]).expect("resolves");
        assert_eq!(grants.len(), 2, "{grants:?}");
        assert!(grants.iter().all(|g| g.access == Access::Read));
        assert!(
            grants
                .iter()
                .any(|g| g.scope == Scope::Literal && g.path.ends_with("git"))
        );
    }

    /// A toolchain root beneath an ancestor link grants the ancestor link too, because toolchain
    /// roots share the same link walk as brought roots.
    #[test]
    fn a_toolchain_root_beneath_a_link_grants_the_ancestor_link() {
        let real = ResolvedDir::new();
        let tool = real.path().join("bin");
        std::fs::create_dir(&tool).expect("mkdir bin");
        let links = ResolvedDir::new();
        let ancestor = links.path().join("alias");
        std::os::unix::fs::symlink(real.path(), &ancestor).expect("symlink");

        let policy = with_toolchain(&[&ancestor.join("bin")]);
        let grants = toolchain("p", &policy.profiles["p"]).expect("resolves");
        assert_eq!(
            grants,
            [
                literal_grant(ancestor, "profile:p.toolchain[0]"),
                PathGrant {
                    path: tool,
                    access: Access::Read,
                    scope: Scope::Subtree,
                    from: "profile:p.toolchain[0]".into(),
                    state_derived: false,
                },
            ]
        );
    }

    #[test]
    fn a_missing_toolchain_root_is_refused() {
        let dir = tempfile::TempDir::new().expect("dir");
        let policy = with_toolchain(&[&dir.path().join("gone")]);
        let refusal = toolchain("p", &policy.profiles["p"]).expect_err("refused");
        assert_eq!(refusal.code, Code::RootMissing);
        assert!(
            refusal.message().contains("profile:p.toolchain[0]"),
            "{refusal}"
        );
    }

    /// The capability set is the floor, the toolchain and the brought roots: what `run` applies
    /// and `explain` shows.
    #[test]
    fn the_capability_set_holds_the_toolchain() {
        let tool = tempfile::TempDir::new().expect("tool");
        let policy = with_toolchain(&[tool.path()]);
        let caps = capabilities(
            &policy,
            "p",
            &Layout::unlaunched(
                Path::new("/state"),
                &policy,
                "p",
                &policy.profiles["p"],
                None,
            ),
            None,
        )
        .expect("resolves");
        assert!(caps.paths.iter().any(|g| g.from == "floor"));
        assert!(
            caps.paths
                .iter()
                .any(|g| g.from == "profile:p.toolchain[0]")
        );
    }

    fn excluding(root: &Path, exclude: serde_json::Value) -> Policy {
        let text = serde_json::json!({
            "version": 1,
            "workspaces": {"w": {"roots": [{"path": root, "mode": "readwrite", "exclude": exclude}]}},
            "profiles": {"p": {"workspaces": ["w"], "toolchain": []}},
        });
        Policy::parse(&text.to_string(), Path::new("/p.json")).expect("parses")
    }

    /// An exclusion is subtracted at its resolved path, for the classes it names; none named is
    /// all three ([spec §8.4]).
    ///
    /// [spec §8.4]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#84-exclusions
    #[test]
    fn exclusions_are_subtracted_for_their_classes() {
        let root = tempfile::TempDir::new().expect("root");
        for dir in ["secrets", "hooks"] {
            std::fs::create_dir(root.path().join(dir)).expect("mkdir");
        }
        let policy = excluding(
            root.path(),
            serde_json::json!([
                {"path": root.path().join("secrets")},
                {"path": root.path().join("hooks"), "classes": ["write"]},
            ]),
        );
        let caps = capabilities(
            &policy,
            "p",
            &Layout::unlaunched(
                Path::new("/state"),
                &policy,
                "p",
                &policy.profiles["p"],
                None,
            ),
            None,
        )
        .expect("resolves");
        let resolved = root.path().canonicalize().expect("canonical");
        assert_eq!(
            caps.exclusions,
            [
                PathDenial {
                    path: resolved.join("secrets"),
                    classes: Class::ALL.to_vec(),
                    from: "workspace:w.roots[0].exclude[0]".into(),
                },
                PathDenial {
                    path: resolved.join("hooks"),
                    classes: vec![Class::Write],
                    from: "workspace:w.roots[0].exclude[1]".into(),
                },
            ]
        );
    }

    #[test]
    fn a_missing_exclusion_is_refused() {
        let root = tempfile::TempDir::new().expect("root");
        let policy = excluding(
            root.path(),
            serde_json::json!([{"path": root.path().join("gone")}]),
        );
        let refusal = capabilities(
            &policy,
            "p",
            &Layout::unlaunched(
                Path::new("/state"),
                &policy,
                "p",
                &policy.profiles["p"],
                None,
            ),
            None,
        )
        .expect_err("refused");
        assert_eq!(refusal.code, Code::ExclusionMissing);
        assert!(
            refusal
                .message()
                .contains("workspace:w.roots[0].exclude[0]"),
            "{refusal}"
        );
    }

    #[test]
    fn a_toolchain_root_carries_its_exclusions() {
        let tool = tempfile::TempDir::new().expect("tool");
        std::fs::create_dir(tool.path().join("etc")).expect("mkdir");
        let text = serde_json::json!({
            "version": 1,
            "profiles": {"p": {"workspaces": [], "toolchain": [
                {"path": tool.path(), "exclude": [{"path": tool.path().join("etc")}]},
            ]}},
        });
        let policy = Policy::parse(&text.to_string(), Path::new("/p.json")).expect("parses");
        let caps = capabilities(
            &policy,
            "p",
            &Layout::unlaunched(
                Path::new("/state"),
                &policy,
                "p",
                &policy.profiles["p"],
                None,
            ),
            None,
        )
        .expect("resolves");
        assert_eq!(caps.exclusions.len(), 1, "{:?}", caps.exclusions);
        assert_eq!(caps.exclusions[0].from, "profile:p.toolchain[0].exclude[0]");
    }
}
