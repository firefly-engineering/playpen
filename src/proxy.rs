//! The broker's proxy ([spec §6.2]): **the proxy is the supervisor's, and the two confinements are
//! independent** ([ADR 0013]).
//!
//! It exists **iff at least one credential route resolves**. It binds `127.0.0.1:0` *before the
//! fork*, so the port the child is pointed at is a port that already exists, and serves in the
//! supervisor's own process — never a sibling to be orphaned, never a port on a wider interface.
//!
//! One thread per connection, blocking. Nothing here holds ten thousand sockets, so an async
//! runtime would buy complexity and no throughput.
//!
//! **Every client is pointed at it**, because `HTTPS_PROXY` is global and `NO_PROXY` can only
//! exclude hosts: there is no standard way to route only credentialed hosts through a proxy. So a
//! host with no route gets an **opaque `CONNECT`, with no check** — playpen confines no network
//! traffic ([spec §6.1]), and a tunnel it cannot read is a tunnel it does not look at.
//!
//! **A container run is the exception to each of these** ([ADR 0036]): there the proxy always
//! exists, listens on the gateway of the run's own network, is the one way out, and opens only what
//! [`Reach`] holds.
//!
//! **A dead proxy tears the run down.** Every client points at it, so a proxy that stopped serving
//! would leave the agent making requests that fail in ways it cannot interpret; a loud end beats
//! credentials lapsing silently. A panic in any proxy thread is caught here and routed into
//! teardown the same way ([spec §4.2]).
//!
//! [spec §6.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#62-the-broker
//! [spec §6.1]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#61-what-is-not-confined
//! [spec §4.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#42-launch-sequence
//! [ADR 0013]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0013-the-proxy-is-the-supervisors-and-the-two-confinements-are-independent.md
//! [ADR 0036]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0036-a-container-can-be-the-boundary-and-the-proxy-its-only-way-out.md

use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket,
};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::code::Code;
use crate::environment::Value;
use crate::manifest::DENIED_HEADER;
use crate::policy::{Destination, HTTPS};
use crate::refusal::Refusal;

/// The one interface the proxy binds for a run under the kernel mechanism. A container run's binds
/// its own network's gateway instead ([`bind_for_container`]). Loopback is open because nothing is
/// closed
/// ([spec §6.1]), and a proxy on a wider interface would be a credential oracle for the host's
/// whole network.
///
/// [spec §6.1]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#61-what-is-not-confined
const INTERFACE: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// How long a connection waits on a peer that has said nothing. A client that opens a socket and
/// never speaks must not hold a thread for the run's whole life.
const IDLE: std::time::Duration = std::time::Duration::from_secs(120);

/// The most of a request head the proxy will read before giving up on it: a `CONNECT` line and its
/// headers, with room to spare. A peer that sends more than this is not speaking HTTP.
const MAX_HEAD: usize = 64 * 1024;

/// The provenance of everything the broker authors in the child's environment.
pub const FROM: &str = "broker";

/// What the CA certificate is called in the run scratch. Public, because the certificate is: it is
/// the key beside it that never leaves the supervisor.
pub const CA_FILE: &str = "broker-ca.pem";

/// What the trust bundle is called in the run scratch, beside [`CA_FILE`]: the host's own roots
/// followed by the session CA's certificate. Derived from the host's store rather than authored,
/// and public for the same reason the certificate is — every certificate in it is already public,
/// and no key is.
pub const BUNDLE_FILE: &str = "broker-trust-bundle.pem";

/// The one protocol the broker speaks. Offered on both legs, so a client that would have chosen
/// HTTP/2 chooses this instead rather than speaking something the broker would mangle.
const ALPN: &[u8] = b"http/1.1";

/// How many bytes of the session phantom. 32 bytes of the kernel's randomness, hex-encoded: long
/// enough that a host process cannot guess it, which is the outward half of what the phantom is
/// for ([spec §7.3]).
///
/// [spec §7.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#73-session-phantom
const PHANTOM_BYTES: usize = 32;

/// What hosts are never proxied: the agent's own loopback, so a language server, a dev server or
/// an MCP server it started for itself is reached directly. Both spellings of the name are written
/// because clients disagree about which they read ([spec §9.2]).
///
/// It cannot do the thing one would want of it — route only credentialed hosts through the proxy —
/// because `NO_PROXY` can only *exclude*, and that is why `HTTPS_PROXY` is global.
///
/// [spec §9.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#92-set-entries
pub const NO_PROXY: &str = "localhost,127.0.0.1,::1";

/// What the broker contributes to the child's environment ([spec §9.2]). There is no such value
/// where no credential route resolved, and then none of these names exists at all.
///
/// [spec §9.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#92-set-entries
pub struct Set {
    /// Where the proxy is listening, which `HTTPS_PROXY` is rendered from.
    pub addr: SocketAddr,
    /// The session CA's certificate in the run scratch, which `NODE_EXTRA_CA_CERTS` names.
    pub ca: PathBuf,
    /// The trust bundle in the run scratch — the host's own roots and the session CA — which
    /// `SSL_CERT_FILE` names.
    pub bundle: PathBuf,
    /// The session phantom, which every route's delivery variable carries. **Never a real
    /// secret**: there is no mode in which one enters the sandbox's environment ([spec §7.3]).
    ///
    /// [spec §7.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#73-session-phantom
    pub phantom: Phantom,
    /// Every route's delivery variable, each carrying the phantom. One phantom rather than one
    /// per credential, because delivery cannot hand one tool a choice between two values.
    pub deliveries: Vec<String>,
}

impl Set {
    /// The entries the broker writes, by name and value: rendered from the bound address and the
    /// paths playpen made, never formatted from a string the policy supplied.
    ///
    /// Each value says whether it may be **stated outward**. Every entry here but the deliveries
    /// is a path or an address a report may repeat; a delivery carries the session phantom, which
    /// is this run's secret, so it is [`Value::Secret`] and no surface states it
    /// ([spec §14.1], "never tokens"). This is the only place that knows which names those are, so
    /// it is the place that marks them.
    ///
    /// [spec §14.1]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#141-the-run-record
    pub fn entries(&self) -> Vec<(String, Value)> {
        let written = |value: String| Value::Written(value.into());
        let mut entries = vec![
            (
                "HTTPS_PROXY".to_owned(),
                written(format!("http://{}", self.addr)),
            ),
            ("NO_PROXY".to_owned(), written(NO_PROXY.to_owned())),
            ("no_proxy".to_owned(), written(NO_PROXY.to_owned())),
            // Bun and Node honour a proxy from the environment only when asked to
            // ([ADR 0012]), and both flagship agents are Bun.
            //
            // [ADR 0012]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0012-the-environment-is-constructed-and-exactly-one-author-writes-each-name.md
            ("NODE_USE_ENV_PROXY".to_owned(), written("1".to_owned())),
        ];
        // Both names, because `git` and `curl` read one and Bun reads the other ([ADR 0012]) —
        // and they name **two different files**, because only one of them is additive.
        //
        // `SSL_CERT_FILE` *replaces* the default CA file wherever it is read, and a Rust client on
        // `rustls-native-certs` consults nothing else once it is set, so the bare session CA there
        // would leave such a client unable to verify any host playpen did not route. It names the
        // bundle, which means inside the boundary what it means outside: the roots this process
        // trusts.
        //
        // `NODE_EXTRA_CA_CERTS` is *extra* — the session CA joins Node's own bundled roots — so it
        // names the bare certificate. Pointed at the bundle it would have Node re-add every host
        // root it already has ([spec §9.2]).
        //
        // [spec §9.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#92-set-entries
        entries.push((
            "SSL_CERT_FILE".to_owned(),
            written(self.bundle.to_string_lossy().into_owned()),
        ));
        entries.push((
            "NODE_EXTRA_CA_CERTS".to_owned(),
            written(self.ca.to_string_lossy().into_owned()),
        ));
        for delivery in &self.deliveries {
            entries.push((
                delivery.clone(),
                Value::Secret(self.phantom.as_str().into()),
            ));
        }
        entries
    }
}

/// The session phantom ([spec §7.3]): one random bearer token per run, delivered into every
/// route's delivery variable, which the proxy strips and replaces with the real secret.
///
/// It works in both directions. **Inward** it contains exfiltration: a secret that is not present
/// cannot leak through a log line or a tool call. **Outward** it authenticates callers of the
/// proxy — a host process can reach the listener but cannot present a token it never saw.
///
/// It belongs to the process tree, not to the agent: every child, a third-party MCP server
/// included, inherits it and has full use of every route. That follows from the unit of policy,
/// and endpoint rule sets bound every holder alike ([spec §7.6]).
///
/// [spec §7.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#73-session-phantom
/// [spec §7.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#76-endpoint-rule-sets
#[derive(Clone)]
pub struct Phantom(Arc<String>);

impl Phantom {
    /// One phantom, from the kernel's randomness. A failure to get randomness is
    /// `refusal.proxy.ca`: the broker could not be set up, and a guessable phantom would let any
    /// host process spend the run's credentials.
    pub fn random() -> Result<Self, Refusal> {
        let mut bytes = [0u8; PHANTOM_BYTES];
        getrandom::fill(&mut bytes).map_err(|e| {
            Refusal::new(
                Code::ProxyCa,
                format!("the broker cannot make a session phantom: {e}"),
            )
        })?;
        let mut hex = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            let _ = write!(hex, "{byte:02x}");
        }
        Ok(Self(Arc::new(hex)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Never the phantom's value in a `Debug`: it is not a secret, but it spends the run's credentials
/// for anyone who has it, so it is treated like one everywhere but the child's environment.
impl std::fmt::Debug for Phantom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Phantom(<redacted>)")
    }
}

/// The interception CA ([spec §6.2]): **ephemeral, in-memory, and per-session.** Its private key
/// never leaves the supervisor — it is never written anywhere, and dies with the process. Its
/// certificate, which is public, goes into the run scratch.
///
/// A leaf is minted per host on first use and kept for the run, because a handshake must not wait
/// on a key generation it has already done once.
///
/// [spec §6.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#62-the-broker
pub struct Ca {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    /// The certificate, PEM, which is what a client is told to trust.
    pem: String,
    certificate: CertificateDer<'static>,
    leaves: Mutex<HashMap<String, Arc<Leaf>>>,
}

/// `SSL_CERT_FILE`: a file of PEM roots that replaces the platform search.
const ENV_CERT_FILE: &str = "SSL_CERT_FILE";

/// `SSL_CERT_DIR`: a `PATH`-separated list of directories of roots that replaces the platform
/// search. A list, which is the whole reason [`CertPaths::load`] cannot be one call.
const ENV_CERT_DIR: &str = "SSL_CERT_DIR";

/// Where the broker's upstream trust store came from ([ADR 0030]).
///
/// Stated outward, in `explain` and the run record, because the launching environment decides it
/// with no policy field and no flag — which is what makes it a **named residual** ([spec §18]).
/// An operator who cannot see which lever was pulled cannot tell a store they chose from one a
/// shell profile chose for them.
///
/// Never inward: the manifest omits it, because the agent cannot change the supervisor's trust
/// basis, reach around it, or observe its effect ([ADR 0011]).
///
/// [ADR 0030]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0030-the-hosts-own-trust-store-is-what-the-host-says-it-is.md
/// [ADR 0011]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0011-the-manifest-is-a-generated-projection-and-playpen-states-facts-never-instructions.md
/// [spec §18]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#18-named-residuals
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "from", rename_all = "lowercase")]
pub enum Provenance {
    /// The supervisor's environment named the roots, and the platform search was not consulted.
    ///
    /// Which variable is carried rather than the bare fact: "the environment decided" does not
    /// tell an operator which of the two to go and look at, and both can be set at once.
    Environment {
        /// Whether `SSL_CERT_FILE` was set.
        ssl_cert_file: bool,
        /// Whether `SSL_CERT_DIR` named at least one directory.
        ssl_cert_dir: bool,
    },
    /// Neither variable named anything, so the platform store answered.
    Platform,
}

impl Provenance {
    /// What the supervisor's environment says, by the same reading that chooses the load.
    ///
    /// `explain` needs this without loading anything: it launches nothing, so there is no store to
    /// have read, and what it reports is what a launch from this environment *would* get. It must
    /// not be a second procedure — one that could answer differently from the one a launch
    /// obeys is worse than no answer, since the report is what a reader trusts.
    pub fn from_env() -> Self {
        CertPaths::from_env().provenance()
    }
}

/// The two variables that can replace the platform search, as **one** read of the environment.
///
/// Its own type so that a single read both chooses the load and states the provenance. Deriving
/// the provenance from a *second* inspection would let the two disagree — the load taking one
/// branch while the report named the other — and the report is the half a reader believes
/// ([#141](https://github.com/firefly-engineering/playpen/issues/141)).
struct CertPaths {
    file: Option<PathBuf>,
    dirs: Vec<PathBuf>,
}

impl CertPaths {
    /// The supervisor's own environment, read once.
    fn from_env() -> Self {
        Self::read(
            std::env::var_os(ENV_CERT_FILE),
            std::env::var_os(ENV_CERT_DIR),
        )
    }

    /// The reading, from two values rather than from the process, so a test can state a host
    /// without writing a process-global every other test would see.
    ///
    /// Mirrors how `rustls-native-certs` reads the same two variables, which is the behaviour this
    /// must not quietly change: `SSL_CERT_FILE` counts as set **even when empty**, while
    /// `SSL_CERT_DIR`'s empty entries are dropped, so `SSL_CERT_DIR=""` names no directory at all.
    fn read(file: Option<OsString>, dirs: Option<OsString>) -> Self {
        Self {
            file: file.map(PathBuf::from),
            dirs: dirs
                .map(|dirs| {
                    std::env::split_paths(&dirs)
                        .filter(|dir| !dir.as_os_str().is_empty())
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    /// What these paths say about where the roots came from. Either variable naming anything is
    /// enough to replace the platform search, so only "neither" is [`Provenance::Platform`].
    fn provenance(&self) -> Provenance {
        match (self.file.is_some(), !self.dirs.is_empty()) {
            (false, false) => Provenance::Platform,
            (ssl_cert_file, ssl_cert_dir) => Provenance::Environment {
                ssl_cert_file,
                ssl_cert_dir,
            },
        }
    }

    /// The roots these paths name, with how many could not be read at all — or `None` where they
    /// name nothing, which is not this type's answer to give.
    ///
    /// **The platform search deliberately does not live here.** `load_native_certs` performs its
    /// own read of the two variables, so a `CertPaths` that named nothing could not delegate to it
    /// without answering from the *process* environment instead of from the values it was handed —
    /// and [`CertPaths::provenance`] would then say `platform` over a store the environment had
    /// chosen. That is not hypothetical: something in this crate's own dependency graph initialises
    /// `SSL_CERT_DIR` inside the test process, so a `read(None, None)` that delegated would load
    /// the environment's roots while reporting the platform's.
    ///
    /// [`Roots::host`] owns the fallback instead, where [`CertPaths::from_env`] has already
    /// established that the environment names nothing.
    ///
    /// `load_certs_from_paths` takes **one** directory while `SSL_CERT_DIR` is a list, so each
    /// entry is loaded in turn and the results merged. Both halves are merged: the certificates,
    /// so a directory late in the list is not silently dropped, and the error counts, so the
    /// number in a `refusal.proxy.ca` sentence still totals every root the host named and nothing
    /// could use. Sorted and deduplicated afterwards, as the single call does internally, so a
    /// root two entries both name is one root.
    fn load(&self) -> Option<(Vec<CertificateDer<'static>>, usize)> {
        if self.file.is_none() && self.dirs.is_empty() {
            return None;
        }
        let mut certificates = Vec::new();
        let mut errors = 0;
        let mut merge = |loaded: rustls_native_certs::CertificateResult| {
            certificates.extend(loaded.certs);
            errors += loaded.errors.len();
        };
        if let Some(file) = &self.file {
            merge(rustls_native_certs::load_certs_from_paths(Some(file), None));
        }
        for dir in &self.dirs {
            merge(rustls_native_certs::load_certs_from_paths(None, Some(dir)));
        }
        // By the encoded bytes, which is how the single call orders them too: `CertificateDer` is
        // not `Ord` itself, and a root is the same root iff its DER is.
        certificates.sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
        certificates.dedup_by(|a, b| a.as_ref() == b.as_ref());
        Some((certificates, errors))
    }
}

/// `certificates` as PEM, in order, which is how a root is named on disk in both directions: the
/// bundle the child's `SSL_CERT_FILE` points at, and the file a test hands to [`CertPaths`].
///
/// A root comes out of a platform store as DER — on macOS there is no PEM file to concatenate at
/// all — so encoding is not a copy and the line ending is fixed rather than the platform's.
fn encode_roots(certificates: &[CertificateDer<'static>]) -> String {
    let mut pem = String::new();
    for certificate in certificates {
        pem.push_str(&pem::encode_config(
            &pem::Pem::new("CERTIFICATE", certificate.as_ref()),
            pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
        ));
    }
    pem
}

/// The roots the run trusts upstream: **what the host says it trusts** ([ADR 0030]).
///
/// Read once per launch and used twice, so the two can never disagree: the broker verifies every
/// destination against them, and the bundle the child's `SSL_CERT_FILE` names is built from them.
/// A run whose supervisor was pointed at a different store gets a child consistent with what the
/// broker itself trusts.
///
/// The [`Provenance`] travels **with** the certificates for the same reason: a caller that loaded
/// a store cannot report a different one, because it never held the two apart.
///
/// [`Provenance::from_env`] does answer without loading, for `explain`, which loads nothing and
/// has nothing to be inconsistent with. That is a convention and not a structural guarantee —
/// nothing stops a future caller asking it *instead of* reading the roots it did load. The
/// guarantee is only that both come from one [`CertPaths`] on the path a launch takes.
///
/// [ADR 0030]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0030-the-hosts-own-trust-store-is-what-the-host-says-it-is.md
pub struct Roots {
    certificates: Vec<CertificateDer<'static>>,
    provenance: Provenance,
}

impl Roots {
    /// The host's own, read the way every Unix TLS client reads them: `SSL_CERT_FILE` or
    /// `SSL_CERT_DIR` in the *supervisor's* environment **replaces** the platform search, and the
    /// platform store answers where neither is set. That lever is the launching environment's, and
    /// a named residual ([ADR 0030]).
    ///
    /// One [`CertPaths`] decides both halves: which store is loaded, and what the run reports
    /// having loaded.
    ///
    /// A host with no usable roots is `refusal.proxy.ca`: there would be nothing to verify a
    /// destination against, and the alternative is trusting whatever answers.
    ///
    /// [ADR 0030]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0030-the-hosts-own-trust-store-is-what-the-host-says-it-is.md
    pub fn host() -> Result<Self, Refusal> {
        let paths = CertPaths::from_env();
        let provenance = paths.provenance();
        // The platform search is reached here and nowhere else, and only where `from_env` found
        // nothing named — which is exactly when `load_native_certs`' own read of the two variables
        // finds nothing either, so the store it returns is the one `provenance` names. Anywhere
        // else, that second read could answer for an environment this one did not see.
        let (certificates, errors) = paths.load().unwrap_or_else(|| {
            let native = rustls_native_certs::load_native_certs();
            (native.certs, native.errors.len())
        });
        Self::usable(certificates, errors, provenance)
    }

    /// Where these roots came from, for `explain` and the run record.
    pub fn provenance(&self) -> Provenance {
        self.provenance
    }

    /// The roots among `certificates` the verification store will take, or `refusal.proxy.ca` where
    /// there are none. `errors` is how many the loader could not read at all, for the sentence.
    ///
    /// A certificate the store rejects is **dropped rather than refused** — the host named it, and
    /// one root nothing can parse is not a reason to decline a run the rest can verify — and it is
    /// dropped from the **bundle** too, so the child is never pointed at a root nothing could use.
    ///
    /// "No usable roots" is therefore decided on the store and never on the count the loader
    /// returned: a host whose every certificate failed to parse has none, however many it named.
    fn usable(
        certificates: Vec<CertificateDer<'static>>,
        errors: usize,
        provenance: Provenance,
    ) -> Result<Self, Refusal> {
        let mut store = rustls::RootCertStore::empty();
        let usable: Vec<CertificateDer<'static>> = certificates
            .into_iter()
            .filter(|certificate| store.add(certificate.clone()).is_ok())
            .collect();
        if usable.is_empty() {
            return Err(Refusal::new(
                Code::ProxyCa,
                format!(
                    "the broker cannot verify destinations: this host offers no usable trusted \
                     roots ({errors} errors loading them)"
                ),
            ));
        }
        Ok(Self {
            certificates: usable,
            provenance,
        })
    }

    /// These roots as a store for upstream verification. Every one of them is usable, because
    /// [`Roots::host`] kept only those the store took.
    fn store(&self) -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        for certificate in &self.certificates {
            let _ = roots.add(certificate.clone());
        }
        roots
    }

    /// Roots of a test's own naming, for one that stands up a destination with a root of its own.
    /// Never a launch's: [`Roots::host`] is the only thing a launch builds one from.
    ///
    /// Their provenance is [`Provenance::Platform`]: a test that named its own certificates did
    /// not get them from the environment, and no test asserts a provenance through this.
    #[cfg(test)]
    fn of(certificates: Vec<CertificateDer<'static>>) -> Self {
        Self {
            certificates,
            provenance: Provenance::Platform,
        }
    }

    /// Write the bundle `SSL_CERT_FILE` names: these roots, then `ca`'s certificate.
    ///
    /// The host's half is **encoded**, not copied. A root comes out of the platform store as DER —
    /// on macOS there is no PEM file to concatenate at all — so the bundle has to be built on both
    /// platforms or the variable would mean two different things again.
    ///
    /// Only certificates go in. The session CA's private key is still written nowhere
    /// ([spec §6.2]).
    ///
    /// [spec §6.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#62-the-broker
    pub fn bundle(&self, ca: &Ca, at: &Path) -> Result<(), Refusal> {
        let mut bundle = encode_roots(&self.certificates);
        bundle.push_str(&ca.pem);
        std::fs::write(at, &bundle).map_err(|e| {
            Refusal::new(
                Code::ProxyCa,
                format!(
                    "the broker cannot write its trust bundle {}: {e}",
                    at.display()
                ),
            )
        })
    }
}

/// One host's leaf: the chain a client is served, and the key that proves it.
struct Leaf {
    chain: Vec<CertificateDer<'static>>,
    /// PKCS#8 DER. Held as bytes because a `PrivateKeyDer` is not `Clone`, and a config is built
    /// per connection.
    key: Vec<u8>,
}

/// Generate the session CA. A failure is `refusal.proxy.ca`: a route resolved, and **a
/// TLS-interception failure is a refusal, never a fallback to an opaque tunnel** — a tunnel would
/// carry the phantom to the destination unexamined.
pub fn ca() -> Result<Ca, Refusal> {
    let failed = |what: &str, e: rcgen::Error| {
        Refusal::new(
            Code::ProxyCa,
            format!("the broker cannot {what} for this session: {e}"),
        )
    };
    let key = rcgen::KeyPair::generate().map_err(|e| failed("make a CA key", e))?;
    let mut params =
        rcgen::CertificateParams::new(Vec::new()).map_err(|e| failed("describe its CA", e))?;
    // Path length zero: this CA signs end-entity certificates and nothing else.
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "playpen session CA");
    let certificate = params
        .self_signed(&key)
        .map_err(|e| failed("sign its CA", e))?;
    Ok(Ca {
        pem: certificate.pem(),
        certificate: certificate.der().clone(),
        issuer: rcgen::Issuer::new(params, key),
        leaves: Mutex::new(HashMap::new()),
    })
}

impl Ca {
    /// Write the certificate — and only the certificate — where both certificate variables name
    /// it. The key is not written, here or anywhere.
    pub fn write(&self, at: &Path) -> Result<(), Refusal> {
        std::fs::write(at, &self.pem).map_err(|e| {
            Refusal::new(
                Code::ProxyCa,
                format!(
                    "the broker cannot write its CA certificate {}: {e}",
                    at.display()
                ),
            )
        })
    }

    /// The leaf for `host`, minted on first use and kept for the run.
    fn leaf(&self, host: &str) -> Result<Arc<Leaf>, rcgen::Error> {
        if let Some(found) = self
            .leaves
            .lock()
            .ok()
            .and_then(|leaves| leaves.get(host).cloned())
        {
            return Ok(found);
        }
        let key = rcgen::KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()])?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host);
        // RFC 5280 requires it of a certificate another issued, and a strict verifier, which Python's
        // default context is since 3.13, refuses a leaf without it. The CA already carries what is
        // asked of it: rcgen writes its key identifier, and marks its constraints and usage critical.
        params.use_authority_key_identifier_extension = true;
        let certificate = params.signed_by(&key, &self.issuer)?;
        let leaf = Arc::new(Leaf {
            // The CA beside the leaf, so a client that was given the certificate to trust can
            // build the chain without having to have cached it.
            chain: vec![certificate.der().clone(), self.certificate.clone()],
            key: key.serialize_der(),
        });
        if let Ok(mut leaves) = self.leaves.lock() {
            leaves.insert(host.to_owned(), Arc::clone(&leaf));
        }
        Ok(leaf)
    }
}

/// One credential route the proxy can authenticate ([spec §7.1]): where it goes, and the secret it
/// puts in place of the phantom.
///
/// `path_prefix` is **a selector and never access control**: it decides *which* credential a
/// request gets, not whether the request may be made. What a credential may reach is an endpoint
/// rule set's business ([spec §7.6]).
///
/// [spec §7.1]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#71-credential-route
/// [spec §7.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#76-endpoint-rule-sets
pub struct Route {
    pub host: String,
    pub path_prefix: String,
    pub secret: Secret,
    pub allowed: Allowed,
    /// What the broker answers itself on this route rather than forwarding ([ADR 0034]). `None`
    /// on an ordinary route, which forwards everything it does not deny.
    ///
    /// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
    pub answer: Option<crate::policy::Answer>,
}

/// One route's real secret, held so that **renewal can replace it in place** ([spec §7.2]): the
/// proxy reads it on every request and the supervisor's renewal writes it between two of them,
/// so it is behind a lock and shared rather than owned by either.
///
/// Beside it, when it expires, which is what an answered refresh grant states as its lifetime
/// ([ADR 0034]). `None` where that is not known or the credential has lapsed, which the answer
/// treats alike.
///
/// Zeroized on every write and on the last drop, so a token that has been renewed away does not
/// stay in this process's memory behind the one that replaced it.
///
/// [spec §7.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#72-minters
/// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
#[derive(Clone)]
pub struct Secret(Arc<Mutex<Held>>);

/// What a [`Secret`] guards: the token, and when it expires in whole seconds since the epoch.
struct Held {
    token: Zeroizing<String>,
    expires_at: Option<u64>,
}

impl Secret {
    /// A secret whose expiry is not known, which an answer treats as lapsed.
    pub fn new(secret: String) -> Self {
        Self::held(secret, None)
    }

    /// A secret that expires at `expires_at`, in whole seconds since the epoch.
    pub fn expiring(secret: String, expires_at: u64) -> Self {
        Self::held(secret, Some(expires_at))
    }

    fn held(secret: String, expires_at: Option<u64>) -> Self {
        Self(Arc::new(Mutex::new(Held {
            token: Zeroizing::new(secret),
            expires_at,
        })))
    }

    /// Put `secret`, expiring at `expires_at`, in place of what this held, which is zeroized as it
    /// goes.
    pub fn replace(&self, secret: String, expires_at: Option<u64>) {
        let mut held = self.lock();
        held.token = Zeroizing::new(secret);
        held.expires_at = expires_at;
    }

    /// Mark the credential lapsed: a re-mint failed, so its expiry is no longer one to state
    /// ([spec §7.2]). The token stays, because the provider is still the one to refuse it.
    ///
    /// [spec §7.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#72-minters
    pub fn lapse(&self) {
        self.lock().expires_at = None;
    }

    /// The secret as it stands, copied. A copy rather than a guard because the caller goes on to
    /// talk to upstream, and a request must not hold this lock while it does: renewal would wait
    /// on the slowest destination.
    pub(crate) fn read(&self) -> Zeroizing<String> {
        self.lock().token.clone()
    }

    /// Whole seconds the credential has left at `now`, or `None` where it has lapsed, its expiry
    /// is not known, or that expiry has passed.
    fn remaining(&self, now: u64) -> Option<u64> {
        self.lock()
            .expires_at
            .and_then(|at| at.checked_sub(now))
            .filter(|&left| left > 0)
    }

    /// A poisoned lock is used anyway: what it guards is replaced whole, never left half-written,
    /// and a panic in a proxy thread has already torn the run down.
    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.0.lock().unwrap_or_else(|held| held.into_inner())
    }
}

/// Never the secret: a `Debug` that printed it would put it in every log line that formatted a
/// route.
impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// What a credential route allows ([spec §7.6]).
///
/// A two-case type rather than a list whose emptiness means something, because the two meanings
/// an empty list would carry are opposites: **an absent `endpoints:` means unrestricted, not
/// empty.** Anything that cannot name which it holds eventually picks the wrong one, and the
/// wrong one here is a credential spent on a request the operator restricted.
///
/// [spec §7.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#76-endpoint-rule-sets
#[derive(Debug, Clone)]
pub enum Allowed {
    /// The route carries no endpoint rule set, so the credential is unrestricted: what a route's
    /// prefix decides is *which* credential a request gets, never whether it may be made.
    Everything,
    /// The rules of every rule set the route carries, **unioned**: a set is a list of what is
    /// allowed and nothing else, so two of them on one route allow each other's rules, and there
    /// is no ordering for one to overrule the other with. A list that allows nothing denies
    /// everything, which is what makes a rule set playpen could not resolve safe.
    Only(Vec<Rule>),
}

/// One allow-only endpoint rule ([spec §7.6]): a method and a host-absolute path glob.
///
/// The method is matched **exactly**. HTTP methods are case-sensitive, and a client that sent
/// `get` where the operator wrote `GET` is denied rather than quietly allowed.
///
/// [spec §7.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#76-endpoint-rule-sets
#[derive(Debug, Clone)]
pub struct Rule {
    pub method: String,
    pub path: crate::endpoint::Glob,
}

impl Route {
    /// Whether this route allows `method` on `path`, which carries no query string
    /// ([spec §7.6]).
    ///
    /// [spec §7.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#76-endpoint-rule-sets
    fn allows(&self, method: &str, path: &str) -> bool {
        match &self.allowed {
            Allowed::Everything => true,
            Allowed::Only(rules) => rules
                .iter()
                .any(|rule| rule.method == method && rule.path.matches(path)),
        }
    }
}

/// Everything the proxy needs to serve, shared by every connection thread.
pub struct Broker {
    ca: Ca,
    phantom: Phantom,
    routes: Vec<Route>,
    upstream: Arc<rustls::ClientConfig>,
    reach: Reach,
}

/// What the broker opens a connection to ([ADR 0036]).
///
/// [ADR 0036]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0036-a-container-can-be-the-boundary-and-the-proxy-its-only-way-out.md
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// Anywhere, with no check: a client under the kernel mechanism could dial it itself.
    Anywhere,
    /// Anywhere but this host. A container has no way to the host's loopback, nor to a cloud
    /// metadata endpoint, and the broker dials from where both are reachable, so it must not lend
    /// the container its own position.
    ButThisHost,
    /// These destinations, and each routed host on 443.
    Only(Vec<Destination>),
}

/// Why the broker opened no connection.
enum Undialled {
    /// [`Reach`] does not hold the destination.
    Denied,
    /// The destination could not be reached.
    Failed,
}

/// The one address a cloud's metadata endpoint answers at that is not link-local: AWS's, over IPv6.
const METADATA: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);

/// Whether `ip` is this host, or an address where a cloud metadata endpoint answers for it, which
/// is a link-local one or [`METADATA`]. An address a socket can be bound to is one of the host's own, whichever interface
/// holds it.
fn is_this_host(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    let named = match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_unspecified() || ip.is_link_local(),
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.is_unspecified() || ip.is_unicast_link_local() || ip == METADATA
        }
    };
    named || UdpSocket::bind((ip, 0)).is_ok()
}

impl Broker {
    /// The broker of a run with `routes`, delivering `phantom`, intercepting under `ca`, verifying
    /// every destination against `roots`.
    ///
    /// Upstream verification is the host's own trust store: playpen intercepts the agent's TLS and
    /// must not weaken its own. [`Roots::host`] is the only thing that makes one, and what "the
    /// host's own" means is stated there. The roots are handed in rather than loaded here because
    /// the bundle the child is pointed at is built from the same read ([#140]).
    ///
    /// [#140]: https://github.com/firefly-engineering/playpen/issues/140
    pub fn new(
        ca: Ca,
        phantom: Phantom,
        routes: Vec<Route>,
        roots: &Roots,
    ) -> Result<Self, Refusal> {
        Self::trusting(ca, phantom, routes, roots.store())
    }

    /// As [`Broker::new`], against a store built here rather than from [`Roots`].
    ///
    /// A seam, so a test can stand up a destination of its own and show that a request reaches it
    /// with the phantom stripped and the secret injected. Every launch uses [`Broker::new`]: there
    /// is no policy field and no flag that reaches this. The launching environment can still name
    /// the store [`Roots::host`] reads, which is the host answering, not the policy.
    pub fn trusting(
        ca: Ca,
        phantom: Phantom,
        routes: Vec<Route>,
        roots: rustls::RootCertStore,
    ) -> Result<Self, Refusal> {
        let failed = |detail: String| {
            Refusal::new(
                Code::ProxyCa,
                format!("the broker cannot verify destinations: {detail}"),
            )
        };
        let mut upstream = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| failed(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        upstream.alpn_protocols = vec![ALPN.to_vec()];
        Ok(Self {
            ca,
            phantom,
            routes,
            upstream: Arc::new(upstream),
            reach: Reach::Anywhere,
        })
    }

    /// This broker, dialling only what `reach` holds.
    #[must_use]
    pub fn reaching(mut self, reach: Reach) -> Self {
        self.reach = reach;
        self
    }

    /// Whether `target`, a `host:port`, is one the broker may dial, as far as its name says.
    fn permits(&self, target: &str) -> bool {
        let Reach::Only(allowed) = &self.reach else {
            return true;
        };
        let Some((host, port)) = target
            .rsplit_once(':')
            .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
        else {
            return false;
        };
        allowed
            .iter()
            .any(|to| to.port == port && to.host.eq_ignore_ascii_case(host))
            || (port == HTTPS && self.routed(host))
    }

    /// Open a connection to `target`, whose name [`Broker::permits`]. A host the operator wrote,
    /// on the allow-list or a route, is dialled wherever it resolves.
    fn dial(&self, target: &str) -> Result<TcpStream, Undialled> {
        if self.reach != Reach::ButThisHost || self.routed(authority_host(target)) {
            return TcpStream::connect(target).map_err(|_| Undialled::Failed);
        }
        let resolved: Vec<SocketAddr> = target
            .to_socket_addrs()
            .map_err(|_| Undialled::Failed)?
            .collect();
        let elsewhere: Vec<SocketAddr> = resolved
            .iter()
            .copied()
            .filter(|addr| !is_this_host(addr.ip()))
            .collect();
        if elsewhere.is_empty() && !resolved.is_empty() {
            return Err(Undialled::Denied);
        }
        // The addresses judged are the ones dialled: resolving again could answer otherwise.
        TcpStream::connect(elsewhere.as_slice()).map_err(|_| Undialled::Failed)
    }

    /// Whether any route names `host`. TLS is terminated **only** for a routed host: you cannot
    /// strip a phantom through a tunnel you cannot read, and reading one you have no credential
    /// for would buy nothing and cost the agent its own trust chain.
    fn routed(&self, host: &str) -> bool {
        self.routes.iter().any(|route| route.host == host)
    }

    /// The route a request to `host` for `path` is authenticated with, if one matches. A request
    /// on a routed host matching no prefix goes out unauthenticated, which is what the provider's
    /// own `401` is for.
    fn route(&self, host: &str, path: &str) -> Option<&Route> {
        self.routes
            .iter()
            .filter(|route| route.host == host && path.starts_with(&route.path_prefix))
            // The longest prefix among those that match. Two matching prefixes are nested, and the
            // coherence tier has already refused equal ones on one host, so there is exactly one
            // longest and no tie to break.
            .max_by_key(|route| route.path_prefix.len())
    }
}

/// The crypto provider for both legs. Named rather than taken from process-global state, so there
/// is one provider in the proxy and no way for two halves of it to disagree.
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// A listener bound before the fork, not yet serving ([spec §4.2] step 11).
///
/// Bound first and served later because the child's environment must name the port, and the
/// environment is constructed before the fork: a proxy that bound after it would be pointed at
/// from a variable written before it existed.
///
/// [spec §4.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#42-launch-sequence
pub struct Bound {
    listener: TcpListener,
    addr: SocketAddr,
    clients: Clients,
}

/// Whose connections the proxy serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Clients {
    /// Whoever reaches the listener, which on loopback is this host.
    Any,
    /// The containers of one network. The gateway's address is the host's, so every process on the
    /// host and every container on another bridge can reach it too, and none of those is this run.
    Network(Subnet),
}

impl Clients {
    fn admit(self, peer: IpAddr) -> bool {
        match self {
            Clients::Any => true,
            Clients::Network(subnet) => {
                matches!(peer.to_canonical(), IpAddr::V4(peer) if subnet.holds_container(peer))
            }
        }
    }
}

/// The addresses of a run's container network, and the one the host holds in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    pub base: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
}

impl Subnet {
    /// Whether `ip` is in this network and is not the host's own end of it.
    fn holds_container(self, ip: Ipv4Addr) -> bool {
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.prefix.min(32)))
            .unwrap_or(0);
        ip != self.gateway && ip.to_bits() & mask == self.base.to_bits() & mask
    }
}

/// Bind the proxy's listener on loopback, at a port the kernel picks ([spec §6.2]). A failure is
/// `refusal.proxy.bind`: a route resolved, so there is a credential to serve and nothing to serve
/// it from.
///
/// [spec §6.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#62-the-broker
pub fn bind() -> Result<Bound, Refusal> {
    bind_on(INTERFACE, Clients::Any, None)
}

/// Bind the proxy's listener for a container run ([ADR 0036]): on the gateway of the run's own
/// network, which is the one address of the host's that a container on it is meant to use, and
/// serving that network alone. `rootless` is the socket to bind where the daemon is rootless, made
/// where its networks are ([`crate::rootless`]).
///
/// [ADR 0036]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0036-a-container-can-be-the-boundary-and-the-proxy-its-only-way-out.md
pub fn bind_for_container(network: Subnet, rootless: Option<OwnedFd>) -> Result<Bound, Refusal> {
    bind_on(network.gateway, Clients::Network(network), rootless)
}

/// [`bind`], on `interface`, with `socket` where one is given.
fn bind_on(
    interface: Ipv4Addr,
    clients: Clients,
    socket: Option<OwnedFd>,
) -> Result<Bound, Refusal> {
    let bind_failed = |what: &str, e: std::io::Error| {
        Refusal::new(
            Code::ProxyBind,
            format!("the broker cannot {what} on {interface}: {e}"),
        )
    };
    let listener = match socket {
        Some(socket) => crate::rootless::listen(socket, interface),
        None => TcpListener::bind((interface, 0)),
    }
    .map_err(|e| bind_failed("bind", e))?;
    let addr = listener
        .local_addr()
        .map_err(|e| bind_failed("read back the address it bound", e))?;
    Ok(Bound {
        listener,
        addr,
        clients,
    })
}

impl Bound {
    /// Where the child is pointed, which the proxy set entries are rendered from.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Serve until [`Serving`] is dropped, which is teardown.
    ///
    /// `child` is the confined child, killed if the proxy ever stops before teardown does: that is
    /// what "a dead proxy tears the run down" means in one process, where the proxy cannot exit on
    /// its own without taking the run with it.
    pub fn serve(self, broker: Arc<Broker>, child: libc::pid_t) -> Serving {
        let stopping = Arc::new(AtomicBool::new(false));
        let accepting = Arc::clone(&stopping);
        // A second descriptor on the same socket, kept here so the socket stays listening at
        // `addr` until teardown has woken the accept loop through it ([`wake`]).
        //
        // Held, not just the address: the moment the loop returns and drops its descriptor the
        // kernel is free to hand the port to the next socket anyone binds, and a wake-up connect
        // after the fact would reach into whatever had since taken it.
        let addr = self.addr;
        let (listener, served) = match self.listener.try_clone() {
            Ok(held) => {
                let served = std::thread::Builder::new()
                    .name("playpen-broker".into())
                    .spawn(move || {
                        accept_loop(self.listener, self.clients, &broker, &accepting, child)
                    })
                    .ok();
                (Some(held), served)
            }
            // Nothing is serving, which is a dead proxy, which tears the run down.
            Err(_) => {
                tear_down(child);
                (None, None)
            }
        };
        Serving {
            stopping,
            addr,
            listener,
            served,
        }
    }
}

/// The proxy, for as long as the run lasts.
pub struct Serving {
    stopping: Arc<AtomicBool>,
    /// Where the listening socket is.
    addr: SocketAddr,
    /// A descriptor on the listening socket, held for this value's whole life so that what
    /// stopping wakes is that socket.
    listener: Option<TcpListener>,
    /// `None` where the thread could not be spawned, which has already torn the run down.
    served: Option<std::thread::JoinHandle<()>>,
}

impl Serving {
    /// Stop serving, in teardown's own order: after the revokers, which need the proxy up, and
    /// before the scratch goes ([spec §4.2] step 18).
    ///
    /// [spec §4.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#42-launch-sequence
    pub fn stop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        // No teardown failure changes the exit status, so a wake-up that fails is dropped, and so is
        // the loop: nothing woke it, so waiting for it would wait forever.
        let woken = self
            .listener
            .as_ref()
            .is_some_and(|listener| wake(listener, self.addr));
        if let Some(served) = self.served.take()
            && woken
        {
            let _ = served.join();
        }
    }
}

/// Wake a blocked `accept` on `listener`, which is at `addr`, and say whether that worked.
///
/// `shutdown` breaks it, and needs no way to `addr`: under a rootless Docker daemon there is none
/// from here, and an unrelated service of this host's could answer at the same address.
#[cfg(target_os = "linux")]
fn wake(listener: &TcpListener, _: SocketAddr) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: a plain call on a descriptor the borrow keeps open.
    unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) == 0 }
}

/// Darwin refuses that with `ENOTCONN` and leaves `accept` blocked, so there it is a connection,
/// which the loop accepts, sees the flag, and returns. Where the loop has already returned the
/// connection waits in the backlog of `listener`, unread. It can fail, as in a sandbox where
/// loopback can be bound but not connected to.
#[cfg(not(target_os = "linux"))]
fn wake(_: &TcpListener, addr: SocketAddr) -> bool {
    TcpStream::connect(addr).is_ok()
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Accept until told to stop. Anything that ends this loop early tears the run down, because every
/// client is pointed here and a silent end is the one failure the agent cannot interpret.
fn accept_loop(
    listener: TcpListener,
    clients: Clients,
    broker: &Arc<Broker>,
    stopping: &AtomicBool,
    child: libc::pid_t,
) {
    loop {
        match listener.accept() {
            Ok((client, peer)) => {
                if stopping.load(Ordering::SeqCst) {
                    return;
                }
                // Closed unanswered: a stranger learns nothing about what listens here.
                if !clients.admit(peer.ip()) {
                    continue;
                }
                // One thread per connection, detached: a connection that outlives its usefulness
                // is bounded by `IDLE` rather than by anything this loop does.
                let serving = Arc::clone(broker);
                let _ = std::thread::Builder::new()
                    .name("playpen-broker-connection".into())
                    .spawn(move || {
                        // A panic in a connection is a panic in the proxy, which tears the run
                        // down ([spec §4.2]): it means the credential path is broken, and the
                        // agent must not run on against a broker that half works.
                        let served = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            serve_connection(client, &serving);
                        }));
                        if served.is_err() {
                            tear_down(child);
                        }
                    });
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            // Broken. Stop, and tear the run down unless teardown was already stopping the proxy.
            Err(_) => {
                if !stopping.load(Ordering::SeqCst) {
                    tear_down(child);
                }
                return;
            }
        }
        if stopping.load(Ordering::SeqCst) {
            return;
        }
    }
}

/// End the run, loudly. `SIGTERM` first, so the agent can exit as it would for any caller; the
/// supervisor reaps it and exits with its status, and the caller sees a death rather than a run
/// that quietly stopped authenticating.
fn tear_down(child: libc::pid_t) {
    // SAFETY: kill has no memory preconditions. A pid that has already been reaped simply fails.
    unsafe { libc::kill(child, libc::SIGTERM) };
}

/// Serve one client connection ([spec §6.2]).
fn serve_connection(mut client: TcpStream, broker: &Broker) {
    let _ = client.set_read_timeout(Some(IDLE));
    let _ = client.set_write_timeout(Some(IDLE));
    let Some(head) = read_head(&mut client) else {
        return;
    };
    match connect_target(&head) {
        Some(target) if !broker.permits(&target) => {
            let _ = client.write_all(egress_denial(authority_host(&target)).as_bytes());
        }
        // TLS is terminated only for a routed host; every other host gets an opaque tunnel, with
        // no check. playpen confines no network traffic, and a host with no credential route has
        // nothing for the broker to do.
        Some(target) if broker.routed(authority_host(&target)) => {
            intercept(client, &target, broker)
        }
        Some(target) => tunnel(client, &target, broker),
        // Only `HTTPS_PROXY` points here, so everything that arrives is a `CONNECT`. Anything else
        // is answered rather than dropped, and carries no `broker.*` code: the
        // broker denies an endpoint or a destination, and this names neither.
        None => {
            let _ = client.write_all(
                b"HTTP/1.1 501 Not Implemented\r\n\
                  Content-Type: text/plain\r\n\
                  Connection: close\r\n\
                  Content-Length: 78\r\n\
                  \r\n\
                  playpen's broker proxies CONNECT only; this request was not a CONNECT.\r\n",
            );
        }
    }
}

/// Read a request head — everything up to the blank line — or `None` if the peer sent no head
/// worth parsing. Bounded by [`MAX_HEAD`] and by [`IDLE`].
fn read_head(client: &mut impl Read) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while head.len() < MAX_HEAD {
        match client.read(&mut byte) {
            Ok(0) => return None,
            Ok(_) => head.push(byte[0]),
            Err(_) => return None,
        }
        if head.ends_with(b"\r\n\r\n") {
            return Some(head);
        }
    }
    None
}

/// The `host:port` a `CONNECT` request names, or `None` where `head` is not a `CONNECT`.
///
/// Parsed by `httparse`, never by a pattern over the bytes: a request line is a grammar, and a
/// pattern that matched most of one would differ from it exactly where an attacker looked.
fn connect_target(head: &[u8]) -> Option<String> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    // A head that does not parse names nothing, and a partial one cannot happen: `read_head`
    // returns only on the blank line that ends it.
    request.parse(head).ok()?;
    if !request.method.is_some_and(|method| method == "CONNECT") {
        return None;
    }
    // In a `CONNECT`, the target *is* the authority: `CONNECT host:port HTTP/1.1`.
    let authority = request.path?;
    // A target with no port is not one a tunnel can be opened to, and a `CONNECT` is required to
    // carry one.
    authority.rsplit_once(':').map(|_| authority.to_owned())
}

/// Open a tunnel to `target` and copy bytes both ways until either end closes ([spec §6.2]):
/// opaque, with no check, and nothing of it read.
fn tunnel(mut client: TcpStream, target: &str, broker: &Broker) {
    let upstream = match broker.dial(target) {
        Ok(upstream) => upstream,
        Err(Undialled::Denied) => {
            let _ = client.write_all(egress_denial(authority_host(target)).as_bytes());
            return;
        }
        // A destination playpen could not reach is an upstream failure, which is `502` and carries
        // no code ([spec §6.4]).
        Err(Undialled::Failed) => return bad_gateway(&mut client),
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    // No timeouts on a tunnel: a long-lived stream — an SSE subscription, a held connection — is
    // exactly what an agent's client does, and `IDLE` is about a peer that never spoke.
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    splice(client, upstream);
}

/// The host of a `host:port` authority, without the port.
fn authority_host(authority: &str) -> &str {
    authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host)
}

/// Terminate TLS for a routed host, substitute the phantom for the real secret, and forward
/// ([spec §7.3]).
///
/// **An interception failure never falls back to a tunnel.** A tunnel would carry the phantom to
/// the destination unread, which is the one thing the phantom exists to prevent; so a failure here
/// answers `502` and closes.
///
/// [spec §7.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#73-session-phantom
fn intercept(mut client: TcpStream, target: &str, broker: &Broker) {
    let host = authority_host(target).to_owned();
    let Ok(leaf) = broker.ca.leaf(&host) else {
        return bad_gateway(&mut client);
    };
    let certified = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .and_then(|builder| {
            builder.with_no_client_auth().with_single_cert(
                leaf.chain.clone(),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key.clone())),
            )
        });
    let Ok(mut config) = certified else {
        return bad_gateway(&mut client);
    };
    config.alpn_protocols = vec![ALPN.to_vec()];
    // The tunnel is established before the handshake, because the client speaks TLS only once it
    // believes it has one.
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let accepted = rustls::ServerConnection::new(Arc::new(config));
    let Ok(accepted) = accepted else {
        return;
    };
    let mut inside = rustls::StreamOwned::new(accepted, client);
    // The agent's request, in plaintext, for the first time.
    let Some(head) = read_head(&mut inside) else {
        return;
    };
    // What of the body the broker has already read, to be sent on before the rest of it.
    let mut read = Vec::new();
    let rewritten = match decide(&head, &host, broker) {
        Some(Decision::Forward(rewritten)) => rewritten,
        // **Answered, and no upstream leg occurs** ([ADR 0034]); or forwarded as it came, the
        // body read here sent on byte for byte.
        //
        // [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
        Some(Decision::Inspect {
            rewritten,
            length,
            secret,
        }) => {
            if Read::by_ref(&mut inside)
                .take(length)
                .read_to_end(&mut read)
                .is_err()
            {
                return;
            }
            // Only a body that arrived whole is read for a grant: a cut-off one could end on a
            // field that only looks complete. It is forwarded as far as it came, as any is.
            let whole = u64::try_from(read.len()) == Ok(length);
            if whole
                && let Some(answered) =
                    answer(&read, &broker.phantom, &secret, crate::minter::now_unix_s())
            {
                let _ = inside.write_all(answered.as_bytes());
                let _ = inside.flush();
                return;
            }
            Rewritten {
                head: rewritten.head,
                body: Body::None,
            }
        }
        // **No upstream leg occurs** ([spec §7.6]): the answer is written and the connection
        // closed before anything is opened to the destination, so the secret is never sent to a
        // destination a rule refused.
        Some(Decision::Denied) => {
            let _ = inside.write_all(denial(&host).as_bytes());
            let _ = inside.flush();
            return;
        }
        None => {
            let _ = inside.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
            return;
        }
    };
    // Upstream: the real host, verified against the host's own roots.
    let Ok(server_name) = rustls::pki_types::ServerName::try_from(host.clone()) else {
        let _ = inside.write_all(
            b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        );
        return;
    };
    let upstream = broker.dial(target).ok().and_then(|socket| {
        let session =
            rustls::ClientConnection::new(Arc::clone(&broker.upstream), server_name).ok()?;
        Some(rustls::StreamOwned::new(session, socket))
    });
    let Some(mut upstream) = upstream else {
        let _ = inside.write_all(
            b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        );
        return;
    };
    if upstream.write_all(&rewritten.head).is_err() || upstream.write_all(&read).is_err() {
        return;
    }
    // The body, verbatim, for exactly as long as the head said it would be. Reading until the
    // client closed instead would stall every request that has no body at all — which is every
    // `GET` — until the idle timeout.
    //
    // One request per connection: the head is the only thing rewritten, so a second request on the
    // same connection would go out carrying the phantom. `Connection: close` is forced on the
    // forwarded head, and the client reconnects, which is a cost stated rather than a risk taken.
    if forward_body(&mut inside, &mut upstream, rewritten.body).is_err() {
        return;
    }
    let _ = upstream.flush();
    // The response, verbatim and to the end: `Connection: close` means upstream closes when it is
    // done, so end of stream is end of response.
    let mut answer = Vec::new();
    let _ = upstream.read_to_end(&mut answer);
    let _ = inside.write_all(&answer);
    let _ = inside.flush();
}

/// How much body follows a request head ([RFC 9112 §6]). A request with neither framing header has
/// no body, which is what makes a `GET` answerable without waiting on the client to close.
///
/// [RFC 9112 §6]: https://www.rfc-editor.org/rfc/rfc9112.html#name-message-body-length
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Body {
    None,
    Length(u64),
    Chunked,
}

/// A head rewritten for upstream, and the body the original said would follow it.
struct Rewritten {
    head: Vec<u8>,
    body: Body,
}

/// What the broker does with one request head.
enum Decision {
    /// Send this upstream in place of what arrived.
    Forward(Rewritten),
    /// The route this request selected carries endpoint rule sets, and none of their rules allows
    /// it: `403`, and no upstream leg ([spec §7.6]).
    ///
    /// [spec §7.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#76-endpoint-rule-sets
    Denied,
    /// The request selected a route the broker answers, and declares a form body small enough to
    /// read ([ADR 0034]): read those `length` bytes, then **answer** it where it is a refresh
    /// grant presenting the phantom, and otherwise forward `rewritten` with the bytes read, as
    /// they came. `secret` is the route's, whose expiry the answer states.
    ///
    /// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
    Inspect {
        rewritten: Rewritten,
        length: u64,
        secret: Secret,
    },
}

/// The largest body the broker reads to answer a refresh grant ([ADR 0034]). A refresh grant is a
/// handful of short fields; anything larger is forwarded unread.
///
/// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
const MAX_ANSWERED_BODY: u64 = 64 * 1024;

/// The `expires_in` an answer states for a credential that has lapsed ([ADR 0034]): short, so the
/// agent asks again soon, and never a verdict the provider did not give.
///
/// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
const LAPSED_EXPIRES_IN: u64 = 60;

/// The response to `body`, where it is an OAuth 2.0 refresh grant ([RFC 6749 §6]) whose
/// `refresh_token` is `phantom`: `200`, and a JSON token response ([RFC 6749 §5.1]) handing the
/// phantom back as the access token, with `secret`'s remaining lifetime at `now` as `expires_in`,
/// or [`LAPSED_EXPIRES_IN`] where it has none ([ADR 0034]). `None` for anything else, which is
/// then forwarded.
///
/// `body` is parsed as the form it says it is, percent-decoding and all, never matched as text.
/// A grant that names `grant_type` or `refresh_token` other than exactly once is not one the
/// broker can read a meaning from, so it is not answered.
///
/// Nothing here is logged, and the answer holds no token but the phantom.
///
/// [RFC 6749 §6]: https://www.rfc-editor.org/rfc/rfc6749#section-6
/// [RFC 6749 §5.1]: https://www.rfc-editor.org/rfc/rfc6749#section-5.1
/// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
fn answer(body: &[u8], phantom: &Phantom, secret: &Secret, now: u64) -> Option<String> {
    let mut grant_type = Vec::new();
    let mut refresh_token = Vec::new();
    for (name, value) in form_urlencoded::parse(body) {
        match name.as_ref() {
            "grant_type" => grant_type.push(value),
            "refresh_token" => refresh_token.push(value),
            _ => {}
        }
    }
    let ([grant_type], [refresh_token]) = (grant_type.as_slice(), refresh_token.as_slice()) else {
        return None;
    };
    if grant_type != "refresh_token" || refresh_token != phantom.as_str() {
        return None;
    }
    let expires_in = secret.remaining(now).unwrap_or(LAPSED_EXPIRES_IN);
    let body = serde_json::json!({
        "access_token": phantom.as_str(),
        "token_type": "Bearer",
        "expires_in": expires_in,
    })
    .to_string();
    // `no-store`, as RFC 6749 §5.1 has every token response say.
    Some(format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/json\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\
         \r\n\
         {body}",
        body.len()
    ))
}

/// Copy `body` from `from` to `to`, exactly as framed and no further.
fn forward_body(from: &mut impl Read, to: &mut impl Write, body: Body) -> std::io::Result<()> {
    match body {
        Body::None => Ok(()),
        Body::Length(length) => {
            std::io::copy(&mut from.take(length), to)?;
            Ok(())
        }
        // Chunk by chunk, so the end of the body is read from the body itself rather than from the
        // client closing: a size line, that many bytes and their terminator, until the zero chunk,
        // then whatever trailers follow up to the blank line. Everything is passed on byte for
        // byte; only the framing is read.
        Body::Chunked => {
            loop {
                let line = read_line(from)?;
                to.write_all(&line)?;
                let size = std::str::from_utf8(&line)
                    .ok()
                    .map(|line| line.trim_end())
                    // A chunk size may carry extensions after a `;`, which are not the size.
                    .map(|line| line.split(';').next().unwrap_or_default())
                    .and_then(|size| u64::from_str_radix(size.trim(), 16).ok())
                    .ok_or_else(|| std::io::Error::other("a chunk size that is not one"))?;
                if size == 0 {
                    break;
                }
                std::io::copy(&mut from.take(size), to)?;
                // The chunk's own terminator.
                to.write_all(&read_line(from)?)?;
            }
            // Trailers, up to and including the blank line that ends them.
            loop {
                let line = read_line(from)?;
                to.write_all(&line)?;
                if line == b"\r\n" || line.is_empty() {
                    return Ok(());
                }
            }
        }
    }
}

/// One CRLF-terminated line, terminator included. Bounded, because a peer that sends no newline
/// must not be able to grow this without limit.
fn read_line(from: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < MAX_HEAD {
        match from.read(&mut byte)? {
            0 => return Ok(line),
            _ => line.push(byte[0]),
        }
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
    }
    Err(std::io::Error::other("a line with no end"))
}

/// What to do with `head`, addressed to `host`: deny it where the route it selects allows nothing
/// matching it ([spec §7.6]), and otherwise forward it with the phantom replaced by the route's
/// real secret, in whichever header carried it ([spec §7.3]), and `Connection: close` forced.
///
/// `None` where the head does not parse as a request, which is not something to forward.
///
/// **The query string is never matched** ([spec §7.6]): both the route's prefix and the rules see
/// the path alone. The forwarded request line still carries the path as it arrived — playpen
/// decides what a request may reach, and never what it says.
///
/// Substitution is **in place**: the proxy finds the phantom in whichever header the client sent
/// it in — `Authorization: Bearer`, `x-api-key`, whatever the harness already sends — and replaces
/// it there, so the request's shape stays the harness's own. The head is rebuilt from the parse
/// rather than edited as bytes, so a phantom that appeared in a path or a body is left alone: only
/// a header value is a place a credential is presented.
///
/// A request whose host has a route but whose path matches no prefix goes out **unauthenticated**,
/// and with the phantom still stripped: the provider's own answer stands, and a destination
/// playpen did not mean to authenticate should not learn the run's phantom either. Unauthenticated
/// means no credential header at all: an `Authorization` that carried the phantom is dropped
/// whole, and any other header that carried it loses the phantom, and is dropped if nothing but
/// whitespace is left.
///
/// [spec §7.3]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#73-session-phantom
fn decide(head: &[u8], host: &str, broker: &Broker) -> Option<Decision> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    request.parse(head).ok()?;
    let method = request.method?;
    let path = request.path?;
    // Everything policy is decided on is the path alone, query string stripped.
    let matched = path.split_once('?').map_or(path, |(before, _)| before);
    let phantom = broker.phantom.as_str();
    let route = broker.route(host, matched);
    if route.is_some_and(|route| !route.allows(method, matched)) {
        return Some(Decision::Denied);
    }
    let secret = route.map(|route| route.secret.read());
    let mut body = Body::None;
    // How many `Content-Type` headers name a form, and how many there are: a body is read for a
    // grant only where exactly one names its type and that type is a form.
    let (mut forms, mut content_types) = (0, 0);
    let mut out = Vec::with_capacity(head.len() + 64);
    out.extend_from_slice(format!("{method} {path} HTTP/1.1\r\n").as_bytes());
    for header in request.headers.iter() {
        let name = header.name;
        // Read the framing as it is passed on, so the body that follows is read to the length the
        // head it came with declared. Chunked wins, as the standard has it.
        if name.eq_ignore_ascii_case("transfer-encoding")
            && std::str::from_utf8(header.value)
                .is_ok_and(|value| value.to_ascii_lowercase().contains("chunked"))
        {
            body = Body::Chunked;
        } else if name.eq_ignore_ascii_case("content-length")
            && body != Body::Chunked
            && let Some(length) = std::str::from_utf8(header.value)
                .ok()
                .and_then(|value| value.trim().parse().ok())
        {
            body = Body::Length(length);
        }
        if name.eq_ignore_ascii_case("content-type") {
            content_types += 1;
            // The media type is what precedes any parameter ([RFC 9110 §8.3.1]).
            //
            // [RFC 9110 §8.3.1]: https://www.rfc-editor.org/rfc/rfc9110#section-8.3.1
            let media_type = header
                .value
                .split(|&b| b == b';')
                .next()
                .unwrap_or_default();
            if media_type
                .trim_ascii()
                .eq_ignore_ascii_case(b"application/x-www-form-urlencoded")
            {
                forms += 1;
            }
        }
        // The broker's own hop-by-hop headers, and the one it is about to author itself.
        if name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        let value = header.value;
        let carries = std::str::from_utf8(value).is_ok_and(|value| value.contains(phantom));
        // The literal match comes first, so `Basic <phantom>` is substituted as any header is.
        if !carries
            && name.eq_ignore_ascii_case("authorization")
            && let Some((scheme, decoded)) = basic_carrying(value, phantom)
        {
            // No route: the whole header goes, since a credential with the phantom taken out of
            // it authenticates nothing.
            if let Some(ref secret) = secret {
                let encoded = BASE64.encode(decoded.replace(phantom, secret.as_str()));
                out.extend_from_slice(format!("{name}: {scheme} {encoded}\r\n").as_bytes());
            }
            continue;
        }
        if carries {
            // A value is UTF-8 here, because that is what carrying the phantom required.
            let value = std::str::from_utf8(value).unwrap_or_default();
            let replaced = match secret {
                Some(ref secret) => value.replace(phantom, secret.as_str()),
                // `Authorization` holds one credential (RFC 9110 §11.6.2): a scheme left with
                // none is not unauthenticated, and a provider answers it `401 Bad credentials`.
                None if name.eq_ignore_ascii_case("authorization") => continue,
                // Stripped rather than forwarded: the phantom is not a secret, but it spends this
                // run's credentials for anyone who learns it.
                None => value.replace(phantom, ""),
            };
            // A header the phantom was all of is dropped, not sent empty.
            if replaced.trim().is_empty() {
                continue;
            }
            out.extend_from_slice(format!("{name}: {replaced}\r\n").as_bytes());
        } else {
            out.extend_from_slice(format!("{name}: ").as_bytes());
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    let rewritten = Rewritten { head: out, body };
    // A route the broker answers reads a body only where it can be a refresh grant: a form,
    // framed by a length, and small ([ADR 0034]). Anything else is forwarded as every route does.
    //
    // [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
    if let Some(route) = route
        && route.answer == Some(crate::policy::Answer::OauthRefresh)
        && (forms, content_types) == (1, 1)
        && let Body::Length(length) = body
        && length <= MAX_ANSWERED_BODY
    {
        return Some(Decision::Inspect {
            rewritten,
            length,
            secret: route.secret.clone(),
        });
    }
    Some(Decision::Forward(rewritten))
}

/// The scheme as sent and the decoded `user:password`, where `value` is a `Basic` credential
/// ([RFC 7617]) whose decoded text holds the phantom. `None` for anything else, which is then
/// forwarded as it came.
///
/// [RFC 7617]: https://www.rfc-editor.org/rfc/rfc7617.html
fn basic_carrying<'v>(value: &'v [u8], phantom: &str) -> Option<(&'v str, String)> {
    let (scheme, credential) = std::str::from_utf8(value).ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(BASE64.decode(credential.trim()).ok()?).ok()?;
    decoded.contains(phantom).then_some((scheme, decoded))
}

/// The denial of a request no endpoint rule allows ([spec §6.4]): `403`, the destination in `X-Playpen-Denied`,
/// and a body that **names playpen, the code and the destination**.
///
/// The proxy *answers* rather than dropping the connection, because Bun's `fetch` — which both
/// flagship agents use — hands a proxy refusal to the application as an ordinary `Response`,
/// indistinguishable from an origin `403` by status alone. The body is what tells the agent which
/// of the two it met.
///
/// It names no rule set: the manifest already states them, and the agent reads that.
///
/// `host` is the authority the child's own `CONNECT` named, so it is written into a header only
/// when it holds nothing that could end one. A destination playpen cannot state is stated as
/// unprintable rather than echoed.
///
/// [spec §6.4]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#64-broker-denial
fn denial(host: &str) -> String {
    forbidden(host, Code::BrokerEndpointDenied, |named| {
        format!(
            "No endpoint rule on the credential route for {named} allows it, so playpen sent \
             nothing to {named}. The endpoint rule sets this run's routes carry are stated in the \
             manifest named by $PLAYPEN_MANIFEST.\n"
        )
    })
}

/// The answer to a container's `CONNECT` to a destination [`Reach`] does not hold: the shape of
/// [`denial`], under a code of its own ([spec §6.4]).
///
/// [spec §6.4]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#64-broker-denial
fn egress_denial(host: &str) -> String {
    forbidden(host, Code::BrokerEgressDenied, |named| {
        format!(
            "{named} is not a destination this run's container may reach, so playpen sent nothing \
             to it. What the container may reach is stated in the manifest named by \
             $PLAYPEN_MANIFEST.\n"
        )
    })
}

/// A `403` that names playpen, `code` and `host`, with `why` for its prose.
fn forbidden(host: &str, code: Code, why: impl FnOnce(&str) -> String) -> String {
    // Graphic ASCII only, and no `:`, so nothing here can end the header line it is written into
    // or start another.
    let named = if host.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
        host
    } else {
        "a destination whose name is unprintable"
    };
    let body = format!(
        "playpen's broker refused this request: {code}\n{}",
        why(named)
    );
    format!(
        "HTTP/1.1 403 Forbidden\r\n\
         {DENIED_HEADER}: {named}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\
         \r\n\
         {body}",
        body.len()
    )
}

/// A destination the broker could not reach or could not intercept: `502`, and no code
/// ([spec §6.4]).
///
/// [spec §6.4]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#64-broker-denial
fn bad_gateway(client: &mut TcpStream) {
    let _ = client
        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
}

/// Copy between two streams in both directions until either closes.
fn splice(client: TcpStream, upstream: TcpStream) {
    let Ok(client_back) = client.try_clone() else {
        return;
    };
    let Ok(upstream_back) = upstream.try_clone() else {
        return;
    };
    let outbound = std::thread::Builder::new()
        .name("playpen-broker-tunnel".into())
        .spawn(move || {
            let mut from = client;
            let mut to = upstream;
            let _ = std::io::copy(&mut from, &mut to);
            // Half-close, so the far end learns the near end is done rather than waiting on a
            // stream that will never speak again.
            let _ = to.shutdown(std::net::Shutdown::Write);
        });
    let mut from = upstream_back;
    let mut to = client_back;
    let _ = std::io::copy(&mut from, &mut to);
    let _ = to.shutdown(std::net::Shutdown::Write);
    if let Ok(outbound) = outbound {
        let _ = outbound.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A broker with `routes`, its own session CA and its own phantom, against the host's roots as
    /// a launch has them.
    fn brokering(routes: Vec<Route>) -> Arc<Broker> {
        let ca = ca().expect("a session CA");
        let phantom = Phantom::random().expect("a phantom");
        let roots = Roots::host().expect("the host's roots");
        Arc::new(Broker::new(ca, phantom, routes, &roots).expect("a broker"))
    }

    /// A broker with no route at all: every host gets an opaque tunnel.
    fn tunnelling() -> Arc<Broker> {
        brokering(Vec::new())
    }

    /// A route on `localhost` under `prefix` carrying `secret`, with no endpoint rule set, which
    /// is what unrestricted is.
    fn unrestricted(prefix: &str, secret: &str) -> Route {
        Route {
            host: "localhost".into(),
            path_prefix: prefix.into(),
            secret: Secret::new(secret.into()),
            allowed: Allowed::Everything,
            answer: None,
        }
    }

    /// One allow-only rule.
    fn rule(method: &str, path: &str) -> Rule {
        Rule {
            method: method.into(),
            path: crate::endpoint::Glob::parse(path).expect("a path glob"),
        }
    }

    /// The head `head` as the broker would send it upstream, or a panic naming what it did
    /// instead: these tests are about what is forwarded, so a denial here is a failure.
    fn forwarded(head: &str, host: &str, broker: &Broker) -> String {
        match decide(head.as_bytes(), host, broker) {
            Some(Decision::Forward(rewritten)) => String::from_utf8(rewritten.head).expect("utf-8"),
            Some(Decision::Denied) => panic!("denied rather than forwarded: {head}"),
            Some(Decision::Inspect { .. }) => panic!("read for an answer: {head}"),
            None => panic!("not a request: {head}"),
        }
    }

    /// A TLS destination on loopback with a certificate for `localhost`, which records every
    /// request head it is sent, one per connection. Returns its address, its own root, and where
    /// the heads will land.
    ///
    /// A `challenging` destination answers a request with no `Authorization` header `401` and
    /// `WWW-Authenticate: Basic`, as a forge does an anonymous git client; every other request is
    /// answered `200`.
    ///
    /// `localhost` rather than a made-up name, because the proxy connects to the authority the
    /// `CONNECT` named and nothing here can make a name resolve.
    fn destination(
        challenging: bool,
    ) -> (
        SocketAddr,
        CertificateDer<'static>,
        Arc<Mutex<Vec<Vec<u8>>>>,
    ) {
        let root_key = rcgen::KeyPair::generate().expect("a root key");
        let mut root_params = rcgen::CertificateParams::new(Vec::new()).expect("root params");
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let root = root_params.self_signed(&root_key).expect("a root");
        let leaf_key = rcgen::KeyPair::generate().expect("a leaf key");
        let leaf_params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("leaf params");
        let leaf = leaf_params
            .signed_by(
                &leaf_key,
                &rcgen::Issuer::from_params(&root_params, &root_key),
            )
            .expect("a leaf");
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone(), root.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .expect("a destination certificate");
        config.alpn_protocols = vec![ALPN.to_vec()];
        let listener = TcpListener::bind((INTERFACE, 0)).expect("a destination");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recording = Arc::clone(&seen);
        let config = Arc::new(config);
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(socket) = socket else { return };
                let session =
                    rustls::ServerConnection::new(Arc::clone(&config)).expect("a session");
                let mut tls = rustls::StreamOwned::new(session, socket);
                let Some(mut head) = read_head(&mut tls) else {
                    continue;
                };
                let anonymous = !String::from_utf8_lossy(&head)
                    .to_ascii_lowercase()
                    .contains("\r\nauthorization:");
                // The body the head declared, recorded after it, so a test can see what arrived.
                let length = {
                    let mut headers = [httparse::EMPTY_HEADER; 64];
                    let mut request = httparse::Request::new(&mut headers);
                    let _ = request.parse(&head);
                    request
                        .headers
                        .iter()
                        .find(|header| header.name.eq_ignore_ascii_case("content-length"))
                        .and_then(|header| std::str::from_utf8(header.value).ok())
                        .and_then(|value| value.trim().parse::<u64>().ok())
                        .unwrap_or(0)
                };
                let _ = Read::by_ref(&mut tls).take(length).read_to_end(&mut head);
                recording.lock().expect("the recording").push(head);
                let answer: &[u8] = if challenging && anonymous {
                    b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"git\"\r\n\
                      Content-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                let _ = tls.write_all(answer);
                let _ = tls.flush();
            }
        });
        (addr, root.der().clone(), seen)
    }

    /// A self-signed root and the leaf for one host it issued: what a root a client has to trust
    /// looks like, and what the destination behind it serves.
    struct Issued {
        root: CertificateDer<'static>,
        chain: Vec<CertificateDer<'static>>,
        key: Vec<u8>,
    }

    /// A root of its own, and the leaf for `host` it issues.
    fn issued(host: &str) -> Issued {
        let root_key = rcgen::KeyPair::generate().expect("a root key");
        let mut root_params = rcgen::CertificateParams::new(Vec::new()).expect("root params");
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let root = root_params.self_signed(&root_key).expect("a root");
        let leaf_key = rcgen::KeyPair::generate().expect("a leaf key");
        let leaf = rcgen::CertificateParams::new(vec![host.to_owned()])
            .expect("leaf params")
            .signed_by(
                &leaf_key,
                &rcgen::Issuer::from_params(&root_params, &root_key),
            )
            .expect("a leaf");
        Issued {
            root: root.der().clone(),
            chain: vec![leaf.der().clone(), root.der().clone()],
            key: leaf_key.serialize_der(),
        }
    }

    /// A TLS listener on loopback serving `chain` proved by `key`, which answers one request and
    /// closes. Returns where it is listening.
    fn serving_tls(chain: Vec<CertificateDer<'static>>, key: Vec<u8>) -> SocketAddr {
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(chain, PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)))
            .expect("a server certificate");
        config.alpn_protocols = vec![ALPN.to_vec()];
        let listener = TcpListener::bind((INTERFACE, 0)).expect("a listener");
        let addr = listener.local_addr().expect("addr");
        std::thread::spawn(move || {
            let Ok((socket, _)) = listener.accept() else {
                return;
            };
            let session = rustls::ServerConnection::new(Arc::new(config)).expect("a session");
            let mut tls = rustls::StreamOwned::new(session, socket);
            let _ = read_head(&mut tls);
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = tls.flush();
        });
        addr
    }

    /// Whether a client trusting **only** what the PEM `bundle` holds can verify `addr` as
    /// `localhost`: one client config, built the way a tool that reads `SSL_CERT_FILE` as a
    /// replacement builds it.
    fn verified_by(bundle: &str, addr: SocketAddr) -> Result<(), String> {
        let mut roots = rustls::RootCertStore::empty();
        for certificate in pem::parse_many(bundle).expect("the bundle is PEM") {
            assert_eq!(certificate.tag(), "CERTIFICATE", "the bundle holds a key");
            roots
                .add(CertificateDer::from(certificate.contents().to_vec()))
                .expect("a root the store takes");
        }
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![ALPN.to_vec()];
        let socket = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
        let session = rustls::ClientConnection::new(
            Arc::new(config),
            rustls::pki_types::ServerName::try_from("localhost").expect("a name"),
        )
        .map_err(|e| format!("a session: {e}"))?;
        let mut tls = rustls::StreamOwned::new(session, socket);
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .map_err(|e| format!("the handshake: {e}"))?;
        tls.flush().map_err(|e| format!("flush: {e}"))?;
        let mut answer = Vec::new();
        let _ = tls.read_to_end(&mut answer);
        match String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200 OK") {
            true => Ok(()),
            false => Err(format!("answered {:?}", String::from_utf8_lossy(&answer))),
        }
    }

    /// `SSL_CERT_FILE` means the same thing inside the boundary as outside — **the roots this
    /// process trusts** — so it names a bundle of the host's own roots *and* the session CA. A
    /// client that reads the variable as a replacement, which `rustls-native-certs` does, can then
    /// verify a routed host against the session CA and a non-routed one against a host root
    /// ([#140]).
    ///
    /// [#140]: https://github.com/firefly-engineering/playpen/issues/140
    #[test]
    fn the_bundle_verifies_both_a_session_leaf_and_a_host_root() {
        let dir = tempfile::TempDir::new().expect("dir");
        // A host root, standing for the platform store's, with a destination it signed: the
        // non-routed host an opaque tunnel reaches.
        let host = issued("localhost");
        let roots = Roots::of(vec![host.root.clone()]);
        let session = ca().expect("a session CA");
        let at = dir.path().join(BUNDLE_FILE);
        roots.bundle(&session, &at).expect("the bundle");
        let bundle = std::fs::read_to_string(&at).expect("the bundle");

        // Every certificate and no key, the host's roots first and the session CA last.
        let held = pem::parse_many(&bundle).expect("PEM");
        assert_eq!(held.len(), 2, "the host's root and the session CA");
        assert_eq!(held[0].contents(), host.root.as_ref());
        assert_eq!(held[1].contents(), session.certificate.as_ref());
        assert!(!bundle.contains("PRIVATE KEY"), "a key is in the bundle");

        // A routed host, as the proxy serves it: a leaf the session CA issued.
        let leaf = session.leaf("localhost").expect("a leaf");
        let routed = serving_tls(leaf.chain.clone(), leaf.key.clone());
        assert_eq!(verified_by(&bundle, routed), Ok(()));
        // A non-routed host, as the opaque tunnel reaches it: its own certificate, chaining to a
        // host root. This is what the bare session CA lost.
        let direct = serving_tls(host.chain, host.key);
        assert_eq!(verified_by(&bundle, direct), Ok(()));
    }

    /// A root the verification store will not take is dropped from the bundle too, so the child is
    /// never pointed at one nothing could use — and "no usable roots" is decided on the store, not
    /// on the count the platform loader returned. A host whose every certificate failed to parse
    /// has none, however many it named, and that is `refusal.proxy.ca`.
    #[test]
    fn a_root_the_store_will_not_take_reaches_neither_the_store_nor_the_bundle() {
        let dir = tempfile::TempDir::new().expect("dir");
        let usable = issued("localhost").root;
        // Not a certificate at all, which is what an unparseable root in a platform store is.
        let rubbish = CertificateDer::from(b"not a certificate".to_vec());

        // The rest of the host's store still verifies destinations, so the run goes on — and the
        // child is pointed at the roots it can use and no others.
        let roots = Roots::usable(
            vec![rubbish.clone(), usable.clone()],
            0,
            Provenance::Platform,
        )
        .expect("one usable");
        assert_eq!(roots.certificates, vec![usable]);
        let session = ca().expect("a session CA");
        let at = dir.path().join(BUNDLE_FILE);
        roots.bundle(&session, &at).expect("the bundle");
        let bundle = std::fs::read_to_string(&at).expect("the bundle");
        assert_eq!(
            pem::parse_many(&bundle).expect("PEM").len(),
            2,
            "the unusable root reached the bundle: {bundle}"
        );

        // A host whose every certificate the store rejects has no usable roots, however many it
        // named: the loader returned one, and this is still `refusal.proxy.ca`.
        // ...and so does one the loader could read nothing from at all; the sentence says which.
        for (certificates, errors) in [(vec![rubbish], 0), (Vec::new(), 3)] {
            let refused = Roots::usable(certificates, errors, Provenance::Platform)
                .err()
                .expect("no usable root");
            assert_eq!(refused.code, Code::ProxyCa);
            assert!(
                refused.message().contains(&format!("{errors} errors")),
                "{}",
                refused.message()
            );
        }
    }

    /// One PEM file holding `certificates`, as a host names roots through `SSL_CERT_FILE`.
    fn pem_file(at: &Path, certificates: &[&CertificateDer<'static>]) {
        let owned: Vec<CertificateDer<'static>> =
            certificates.iter().map(|c| (*c).clone()).collect();
        std::fs::write(at, encode_roots(&owned)).expect("a PEM file");
    }

    /// Either variable naming anything replaces the platform search, so only "neither" is the
    /// platform's — and the two are read exactly as `rustls-native-certs` reads them, which is the
    /// behaviour this must not quietly change. The asymmetry is the crate's, not a slip:
    /// `SSL_CERT_FILE` counts as set even when empty, while `SSL_CERT_DIR=""` names no directory.
    #[test]
    fn the_provenance_is_decided_by_which_of_the_two_variables_named_something() {
        let cases: [(Option<&str>, Option<&str>, Provenance); 7] = [
            (None, None, Provenance::Platform),
            (
                Some("/roots.pem"),
                None,
                Provenance::Environment {
                    ssl_cert_file: true,
                    ssl_cert_dir: false,
                },
            ),
            (
                None,
                Some("/roots.d"),
                Provenance::Environment {
                    ssl_cert_file: false,
                    ssl_cert_dir: true,
                },
            ),
            (
                Some("/roots.pem"),
                Some("/roots.d"),
                Provenance::Environment {
                    ssl_cert_file: true,
                    ssl_cert_dir: true,
                },
            ),
            // Set but empty: the crate takes `SSL_CERT_FILE` as named regardless of its value, so
            // this host is not the platform's however little the variable says.
            (
                Some(""),
                None,
                Provenance::Environment {
                    ssl_cert_file: true,
                    ssl_cert_dir: false,
                },
            ),
            // ...and the other way for the list, whose empty entries are dropped: an empty
            // `SSL_CERT_DIR` names nothing, so the platform still answers.
            (None, Some(""), Provenance::Platform),
            (
                None,
                Some("/a::/b"),
                Provenance::Environment {
                    ssl_cert_file: false,
                    ssl_cert_dir: true,
                },
            ),
        ];
        for (file, dirs, expected) in cases {
            let paths = CertPaths::read(file.map(OsString::from), dirs.map(OsString::from));
            assert_eq!(
                paths.provenance(),
                expected,
                "SSL_CERT_FILE={file:?} SSL_CERT_DIR={dirs:?}"
            );
        }

        // The list's empty entries are dropped rather than carried as empty paths, which is what
        // keeps `SSL_CERT_DIR=""` off the environment branch above.
        let listed = CertPaths::read(None, Some(OsString::from("/a::/b")));
        assert_eq!(
            listed.dirs,
            vec![PathBuf::from("/a"), PathBuf::from("/b")],
            "an empty entry survived the split"
        );
    }

    /// `SSL_CERT_DIR` is a list and `load_certs_from_paths` takes one directory, so every entry has
    /// to be loaded in turn and merged. A build that honoured only the first would silently trust
    /// fewer roots than the host named — and look like a clean refactor doing it.
    ///
    /// Both halves merge: the certificates, and the error counts, so the number in a
    /// `refusal.proxy.ca` sentence still totals every root nothing could read.
    #[test]
    fn every_ssl_cert_dir_entry_is_loaded_and_a_root_two_name_is_one_root() {
        let dir = tempfile::TempDir::new().expect("dir");
        let (first, second, shared) = (issued("one.test"), issued("two.test"), issued("both.test"));
        let (one, two) = (dir.path().join("one"), dir.path().join("two"));
        for at in [&one, &two] {
            std::fs::create_dir(at).expect("a roots directory");
        }
        // The shared root sits in both, so the dedup has something to do.
        pem_file(&one.join("a.pem"), &[&first.root, &shared.root]);
        pem_file(&two.join("b.pem"), &[&second.root, &shared.root]);

        let listed = OsString::from(format!("{}:{}", one.display(), two.display()));
        let paths = CertPaths::read(None, Some(listed));
        let (certificates, errors) = paths.load().expect("paths that name two directories");

        assert_eq!(errors, 0, "a readable directory reported an error");
        let mut loaded: Vec<&[u8]> = certificates.iter().map(|c| c.as_ref()).collect();
        loaded.sort_unstable();
        let mut want: Vec<&[u8]> = [&first.root, &second.root, &shared.root]
            .into_iter()
            .map(|c| c.as_ref())
            .collect();
        want.sort_unstable();
        assert_eq!(
            loaded, want,
            "the second entry was dropped, or the shared root arrived twice"
        );

        // Every entry is reached for its errors too, not only the first.
        let missing = OsString::from(format!(
            "{}:{}",
            dir.path().join("absent-one").display(),
            dir.path().join("absent-two").display()
        ));
        let (none, errors) = CertPaths::read(None, Some(missing))
            .load()
            .expect("paths that name two directories");
        assert!(none.is_empty(), "a root came from nowhere");
        assert_eq!(errors, 2, "only one unreadable entry was counted");
    }

    /// The provenance and the store come from **one** read, so they cannot disagree — which is the
    /// whole point of [`CertPaths`] existing ([#141]).
    ///
    /// Observable rather than asserted in a comment, and the assertion is that the load used
    /// **only the values it was handed**: paths naming one root load *exactly* that root, on a
    /// process whose own `SSL_CERT_FILE`/`SSL_CERT_DIR` say something else entirely. A build whose
    /// load re-read the environment would come back with the process's store instead, and the
    /// provenance would be naming a store it had not loaded.
    ///
    /// That the process says something else is not arranged here and does not need to be: something
    /// in this crate's dependency graph initialises `SSL_CERT_DIR`, so the test process always has
    /// one. An ambient value is what makes this sharp rather than what weakens it.
    ///
    /// The platform branch is asserted as what it is — **absent**. [`CertPaths`] has no platform
    /// answer to give, precisely so that naming nothing cannot be answered from a second read; the
    /// fallback lives in [`Roots::host`], where `from_env` has established there is nothing to
    /// disagree with.
    ///
    /// [#141]: https://github.com/firefly-engineering/playpen/issues/141
    #[test]
    fn the_provenance_names_the_store_that_was_actually_loaded() {
        let dir = tempfile::TempDir::new().expect("dir");
        let only = issued("only.test");
        let at = dir.path().join("roots.pem");
        pem_file(&at, &[&only.root]);

        let named = CertPaths::read(Some(OsString::from(&at)), None);
        let (certificates, errors) = named.load().expect("paths that name a file");
        assert_eq!(
            named.provenance(),
            Provenance::Environment {
                ssl_cert_file: true,
                ssl_cert_dir: false,
            }
        );
        assert_eq!(errors, 0);
        assert_eq!(
            certificates.iter().map(|c| c.as_ref()).collect::<Vec<_>>(),
            vec![only.root.as_ref()],
            "the load answered from the process environment, not from the paths it was given"
        );

        // Naming nothing has no answer here, which is the structural half of the same claim.
        let unnamed = CertPaths::read(None, None);
        assert_eq!(unnamed.provenance(), Provenance::Platform);
        assert!(
            unnamed.load().is_none(),
            "a `CertPaths` that names nothing answered anyway, which it can only have done by \
             reading the environment a second time"
        );
    }

    /// The two variables name two different files, because only one of them is additive: pointed at
    /// the bundle, `NODE_EXTRA_CA_CERTS` would have Node re-add every root it already has.
    #[test]
    fn the_additive_variable_names_the_bare_ca_and_the_replacing_one_the_bundle() {
        let set = Set {
            addr: SocketAddr::from((INTERFACE, 1)),
            ca: PathBuf::from("/scratch").join(CA_FILE),
            bundle: PathBuf::from("/scratch").join(BUNDLE_FILE),
            phantom: Phantom::random().expect("a phantom"),
            deliveries: vec!["CLAUDE_CODE_OAUTH_TOKEN".to_owned()],
        };
        let entries: HashMap<String, Value> = set.entries().into_iter().collect();
        let named = |name: &str| entries[name].as_os_str().to_string_lossy().into_owned();
        assert_eq!(named("SSL_CERT_FILE"), "/scratch/broker-trust-bundle.pem");
        assert_eq!(named("NODE_EXTRA_CA_CERTS"), "/scratch/broker-ca.pem");
        assert_ne!(named("SSL_CERT_FILE"), named("NODE_EXTRA_CA_CERTS"));
    }

    /// The phantom is this run's secret, so the delivery entry is the one entry no surface outside
    /// the boundary may state ([spec §14.1], "never tokens"). The child is still given it: a
    /// phantom that did not reach the child would authenticate nothing.
    ///
    /// [spec §14.1]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#141-the-run-record
    #[test]
    fn a_delivery_carries_the_phantom_to_the_child_and_states_it_to_nobody() {
        let phantom = Phantom::random().expect("a phantom");
        let secret = phantom.as_str().to_owned();
        let set = Set {
            addr: SocketAddr::from((INTERFACE, 1)),
            ca: PathBuf::from("/scratch").join(CA_FILE),
            bundle: PathBuf::from("/scratch").join(BUNDLE_FILE),
            phantom,
            deliveries: vec!["CLAUDE_CODE_OAUTH_TOKEN".to_owned()],
        };
        let entries: HashMap<String, Value> = set.entries().into_iter().collect();
        let delivery = &entries["CLAUDE_CODE_OAUTH_TOKEN"];
        assert_eq!(delivery.as_os_str(), std::ffi::OsStr::new(&secret));
        assert_eq!(delivery.stated(), None, "the phantom is never stated");
        // And no other entry of the broker's is withheld: each one is a path or an address.
        for (name, value) in &entries {
            assert_eq!(
                value.stated().is_none(),
                name == "CLAUDE_CODE_OAUTH_TOKEN",
                "{name} is withheld"
            );
        }
    }

    /// `request` sent through a live proxy serving `route` on `localhost` with `phantom`, to a TLS
    /// destination on loopback: what the client was answered, and the head the destination
    /// recorded, which is empty where no upstream leg occurred.
    ///
    /// The agent's own client trusts the session CA, as `SSL_CERT_FILE` tells it to.
    fn exchanged(route: Route, phantom: Phantom, request: &str) -> (String, String) {
        let (destination, destination_root, seen) = destination(false);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(destination_root).expect("the destination's root");
        let session = ca().expect("a session CA");
        let ca_certificate = session.certificate.clone();
        let broker =
            Arc::new(Broker::trusting(session, phantom, vec![route], roots).expect("a broker"));
        let bound = bind().expect("bound");
        let addr = bound.addr();
        let mut serving = bound.serve(broker, 0);

        let mut trusted = rustls::RootCertStore::empty();
        trusted.add(ca_certificate).expect("the session CA");
        let mut client_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(trusted)
            .with_no_client_auth();
        client_config.alpn_protocols = vec![ALPN.to_vec()];
        let mut socket = TcpStream::connect(addr).expect("the proxy");
        socket
            .write_all(
                format!("CONNECT localhost:{} HTTP/1.1\r\n\r\n", destination.port()).as_bytes(),
            )
            .expect("the CONNECT");
        let mut established = [0u8; 39];
        socket.read_exact(&mut established).expect("established");
        let client = rustls::ClientConnection::new(
            Arc::new(client_config),
            rustls::pki_types::ServerName::try_from("localhost").expect("a name"),
        )
        .expect("a client session");
        let mut tls = rustls::StreamOwned::new(client, socket);
        tls.write_all(request.as_bytes()).expect("the request");
        tls.flush().expect("flushed");
        let mut answer = Vec::new();
        let _ = tls.read_to_end(&mut answer);
        serving.stop();
        let head = seen
            .lock()
            .expect("the recording")
            .first()
            .cloned()
            .unwrap_or_default();
        (
            String::from_utf8_lossy(&answer).into_owned(),
            String::from_utf8(head).expect("utf-8"),
        )
    }

    /// `P-endpoint` without rule sets ([spec §17.2]): a request through the proxy reaches upstream
    /// with the phantom stripped and the secret injected **in the same header**.
    ///
    /// [spec §17.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#172-rows
    #[test]
    fn a_routed_request_reaches_upstream_with_the_secret_in_place_of_the_phantom() {
        let phantom = Phantom::random().expect("a phantom");
        // The phantom, in the header this harness happens to use.
        let (answer, head) = exchanged(
            unrestricted("/v1/", "the-real-secret"),
            phantom.clone(),
            &format!(
                "GET /v1/messages HTTP/1.1\r\nHost: localhost\r\n\
                 x-api-key: {}\r\nAccept: application/json\r\n\r\n",
                phantom.as_str()
            ),
        );
        assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
        // The secret arrived, in the header the phantom came in, and the phantom did not.
        assert!(
            head.contains("x-api-key: the-real-secret"),
            "the secret was not injected in place: {head}"
        );
        assert!(
            !head.contains(phantom.as_str()),
            "the phantom reached upstream: {head}"
        );
        // Everything else the harness sent is still the harness's own.
        assert!(head.contains("Accept: application/json"), "{head}");
        assert!(head.starts_with("GET /v1/messages HTTP/1.1\r\n"), "{head}");
    }

    /// `N-endpoint` and `N-endpoint-no-leg` ([spec §17.2]): a request the route's rule set does
    /// not allow comes back `403` with `X-Playpen-Denied` and `broker.endpoint.denied`, and the
    /// **instrumented upstream sees no request at all** — so the secret is never sent to a
    /// destination a rule refused.
    ///
    /// [spec §17.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#172-rows
    #[test]
    fn a_denied_request_is_answered_and_no_upstream_leg_occurs() {
        let phantom = Phantom::random().expect("a phantom");
        // A `GET` where the one rule allows a `POST`.
        let (answer, head) = exchanged(
            Route {
                host: "localhost".into(),
                path_prefix: "/".into(),
                secret: Secret::new("the-real-secret".into()),
                allowed: Allowed::Only(vec![rule("POST", "/v1/messages")]),
                answer: None,
            },
            phantom.clone(),
            &format!(
                "GET /v1/messages HTTP/1.1\r\nHost: localhost\r\nx-api-key: {}\r\n\r\n",
                phantom.as_str()
            ),
        );
        assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
        assert!(answer.contains("X-Playpen-Denied: localhost"), "{answer}");
        assert!(answer.contains("broker.endpoint.denied"), "{answer}");
        // No upstream leg: the destination was never spoken to, so it recorded no head.
        assert!(head.is_empty(), "a request reached upstream: {head:?}");
    }

    /// The shipped `github-git-read-only` set ([spec §7.6]), applied the way a launch applies it,
    /// lets a clone through and stops a push. A fetch is `GET …/info/refs` then
    /// `POST …/git-upload-pack`, both forwarded authenticated; a push's discovery is forwarded too,
    /// because the query string that alone tells it from a fetch's is never matched, and the push
    /// itself, `POST …/git-receive-pack`, is `403` with no upstream leg.
    ///
    /// [spec §7.6]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#76-endpoint-rule-sets
    #[test]
    fn the_shipped_git_read_only_set_lets_a_clone_through_and_stops_a_push() {
        let text = format!(
            r#"{{"version": 1,
                "minters": {{"m": {{"command": ["/bin/true"]}}}},
                "fragments": {{"endpoints": {{"github-git-read-only": {}}}}},
                "workspaces": {{"w": {{"roots": [], "credentials": [{{
                    "host": "localhost", "path_prefix": "/", "minter": "m",
                    "delivery": {{"env": "GH_TOKEN"}}, "endpoints": ["github-git-read-only"]}}]}}}}}}"#,
            include_str!("../endpoints/github-git-read-only.json")
        );
        let policy = crate::policy::Policy::parse(&text, Path::new("policy.json")).expect("parsed");
        // Through the proxy, each request on a connection of its own. The phantom is the raw
        // credential, which git sends only when a credential helper answers with `authtype=Basic`
        // and `credential=<value>` (git 2.46 and later); its usual form, `base64(user:phantom)`,
        // is the next tests' subject.
        let through = |request: &str| {
            let phantom = Phantom::random().expect("a phantom");
            exchanged(
                Route {
                    host: "localhost".into(),
                    path_prefix: "/".into(),
                    secret: Secret::new("the-real-secret".into()),
                    allowed: crate::minter::allowed(
                        &policy,
                        &policy.workspaces["w"].credentials[0],
                    ),
                    answer: None,
                },
                phantom.clone(),
                &format!(
                    "{request} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {}\r\n\
                     Content-Length: 0\r\n\r\n",
                    phantom.as_str()
                ),
            )
        };
        for clone in [
            "GET /org/repo.git/info/refs?service=git-upload-pack",
            "POST /org/repo.git/git-upload-pack",
            // The push's discovery, which only its query string tells from a fetch's.
            "GET /org/repo.git/info/refs?service=git-receive-pack",
        ] {
            let (answer, upstream) = through(clone);
            assert!(answer.starts_with("HTTP/1.1 200 OK"), "{clone}: {answer}");
            assert!(
                upstream.starts_with(clone)
                    && upstream.contains("Authorization: Basic the-real-secret"),
                "{clone} did not reach upstream authenticated: {upstream}"
            );
        }
        let (answer, upstream) = through("POST /org/repo.git/git-receive-pack");
        assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
        assert!(answer.contains("broker.endpoint.denied"), "{answer}");
        assert!(
            upstream.is_empty(),
            "the push reached upstream: {upstream:?}"
        );
    }

    /// A routed host whose path matches no prefix goes out **unauthenticated** — and with the
    /// phantom stripped even so: a destination playpen did not mean to authenticate should not
    /// learn the run's phantom either. Unauthenticated means no credential header: an
    /// `Authorization` left holding a bare scheme is answered `401 Bad credentials`, not as a
    /// request that sent none.
    #[test]
    fn a_path_that_matches_no_prefix_is_neither_authenticated_nor_given_the_phantom() {
        let broker = brokering(vec![unrestricted("/v1/", "the-real-secret")]);
        let phantom = broker.phantom.as_str().to_owned();
        let unrouted = |header: &str| {
            let head = format!(
                "GET /other HTTP/1.1\r\nHost: localhost\r\n{header}\r\nAccept: */*\r\n\r\n"
            );
            let rewritten = forwarded(&head, "localhost", &broker);
            assert!(!rewritten.contains(&phantom), "{header}: {rewritten}");
            assert!(
                !rewritten.contains("the-real-secret"),
                "{header}: {rewritten}"
            );
            assert!(
                rewritten.contains("Accept: */*\r\n"),
                "{header}: {rewritten}"
            );
            rewritten.to_ascii_lowercase()
        };
        // `Authorization` is dropped whole, whatever its scheme and however its name is cased.
        for header in [
            format!("Authorization: token {phantom}"),
            format!("Authorization: Bearer {phantom}"),
            format!("Authorization: Basic {phantom}"),
            format!("authorization: Bearer {phantom}"),
        ] {
            let rewritten = unrouted(&header);
            assert!(
                !rewritten.contains("authorization"),
                "{header}: {rewritten}"
            );
        }
        // Any other header the phantom was all of is dropped rather than sent empty.
        let rewritten = unrouted(&format!("x-api-key: {phantom}"));
        assert!(!rewritten.contains("x-api-key"), "{rewritten}");
        // One that held more keeps the rest.
        let rewritten = unrouted(&format!("Cookie: a=1; t={phantom}"));
        assert!(rewritten.contains("cookie: a=1; t=\r\n"), "{rewritten}");
    }

    /// Through a running broker, a request to an unrouted path on a routed host arrives upstream
    /// with **no `Authorization` header at all**.
    #[test]
    fn an_unrouted_request_reaches_upstream_with_no_authorization() {
        let phantom = Phantom::random().expect("a phantom");
        let (answer, head) = exchanged(
            unrestricted("/repos/cli/cli", "the-real-secret"),
            phantom.clone(),
            &format!(
                "GET /repos/cli/go-gh HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: token {}\r\nAccept: application/json\r\n\r\n",
                phantom.as_str()
            ),
        );
        assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
        assert!(
            head.starts_with("GET /repos/cli/go-gh HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(
            !head.to_ascii_lowercase().contains("authorization"),
            "an Authorization header reached upstream: {head}"
        );
        assert!(!head.contains(phantom.as_str()), "{head}");
        assert!(!head.contains("the-real-secret"), "{head}");
        assert!(head.contains("Accept: application/json"), "{head}");
    }

    /// A request is authenticated with the route whose prefix matches it, and where two prefixes on
    /// one host both match, with the longer. The coherence tier has refused equal prefixes on one
    /// host, so "the longer" is never a tie.
    #[test]
    fn the_route_whose_prefix_matches_is_the_one_that_authenticates() {
        let broker = brokering(vec![
            unrestricted("/", "the-coarse-secret"),
            unrestricted("/repos/op/", "the-workspace-secret"),
        ]);
        let phantom = broker.phantom.as_str().to_owned();
        let authenticated = |path: &str| {
            let head = format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {phantom}\r\n\r\n"
            );
            forwarded(&head, "localhost", &broker)
        };
        // Only the coarse prefix matches.
        let coarse = authenticated("/user");
        assert!(
            coarse.contains("Authorization: Bearer the-coarse-secret"),
            "{coarse}"
        );
        // Both match, and the longer is the one that minimizes to a workspace.
        let narrow = authenticated("/repos/op/notes/commits");
        assert!(
            narrow.contains("Authorization: Bearer the-workspace-secret"),
            "{narrow}"
        );
        assert!(!narrow.contains("the-coarse-secret"), "{narrow}");
        // Route order is not what decided it.
        let reversed = brokering(vec![
            unrestricted("/repos/op/", "the-workspace-secret"),
            unrestricted("/", "the-coarse-secret"),
        ]);
        let head = format!(
            "GET /repos/op/notes HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\n\r\n",
            reversed.phantom.as_str()
        );
        let rewritten = forwarded(&head, "localhost", &reversed);
        assert!(
            rewritten.contains("Authorization: Bearer the-workspace-secret"),
            "{rewritten}"
        );
    }

    /// Disjoint prefixes on one host never both match a path: each request gets its own route's
    /// secret, and one under neither gets no credential at all.
    #[test]
    fn disjoint_prefixes_on_one_host_each_authenticate_their_own_requests() {
        let broker = brokering(vec![
            unrestricted("/repos/org-a/", "the-a-secret"),
            unrestricted("/repos/org-b/", "the-b-secret"),
        ]);
        let phantom = broker.phantom.as_str().to_owned();
        let authenticated = |path: &str| {
            let head = format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {phantom}\r\n\r\n"
            );
            forwarded(&head, "localhost", &broker)
        };
        let a = authenticated("/repos/org-a/notes");
        assert!(a.contains("Authorization: Bearer the-a-secret"), "{a}");
        assert!(!a.contains("the-b-secret"), "{a}");
        let b = authenticated("/repos/org-b/notes");
        assert!(b.contains("Authorization: Bearer the-b-secret"), "{b}");
        assert!(!b.contains("the-a-secret"), "{b}");
        let neither = authenticated("/repos/org-c/notes");
        assert!(
            !neither.to_ascii_lowercase().contains("authorization"),
            "{neither}"
        );
        assert!(!neither.contains(&phantom), "{neither}");
        assert!(!neither.contains("secret"), "{neither}");
    }

    /// The phantom is replaced in whichever header carried it, and nowhere else: a path or a
    /// header that merely looks like one is left alone.
    #[test]
    fn the_phantom_is_replaced_only_where_a_credential_is_presented() {
        let broker = brokering(vec![unrestricted("/", "the-real-secret")]);
        let phantom = broker.phantom.as_str().to_owned();
        for header in ["Authorization: Bearer", "x-api-key:", "X-Custom-Token:"] {
            let head = format!(
                "POST /v1/messages HTTP/1.1\r\nHost: localhost\r\n{header} {phantom}\r\n\r\n"
            );
            let rewritten = forwarded(&head, "localhost", &broker);
            assert!(
                rewritten.contains(&format!("{header} the-real-secret")),
                "{header}: {rewritten}"
            );
            assert!(!rewritten.contains(&phantom), "{rewritten}");
        }
        // A path that happens to hold the phantom is not a place a credential is presented.
        let head = format!("GET /{phantom} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let rewritten = forwarded(&head, "localhost", &broker);
        assert!(
            rewritten.contains(&format!("GET /{phantom} ")),
            "{rewritten}"
        );
        assert!(!rewritten.contains("the-real-secret"), "{rewritten}");
    }

    /// Whether `head` carries `phantom` either literally or inside any token that decodes as
    /// base64 to text holding it: the two ways a header could hand it upstream.
    fn leaks(head: &str, phantom: &str) -> bool {
        head.contains(phantom)
            || head.split_ascii_whitespace().any(|token| {
                BASE64
                    .decode(token)
                    .is_ok_and(|decoded| String::from_utf8_lossy(&decoded).contains(phantom))
            })
    }

    /// The phantom inside a `Basic` credential ([RFC 7617]) is found by decoding it: with a route,
    /// it is replaced and the credential re-encoded, the scheme and the user kept as sent.
    ///
    /// [RFC 7617]: https://www.rfc-editor.org/rfc/rfc7617.html
    #[test]
    fn the_phantom_inside_a_basic_credential_is_replaced_and_re_encoded() {
        let broker = brokering(vec![unrestricted("/", "the-real-secret")]);
        let phantom = broker.phantom.as_str().to_owned();
        let sent = BASE64.encode(format!("x-access-token:{phantom}"));
        let expected = BASE64.encode("x-access-token:the-real-secret");
        // The scheme is compared without regard to case, and kept as it came.
        for scheme in ["Basic", "basic"] {
            let head = format!(
                "GET /org/repo.git/info/refs HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: {scheme} {sent}\r\n\r\n"
            );
            let rewritten = forwarded(&head, "localhost", &broker);
            assert!(
                rewritten.contains(&format!("Authorization: {scheme} {expected}\r\n")),
                "{rewritten}"
            );
            assert!(!leaks(&rewritten, &phantom), "{rewritten}");
        }
    }

    /// With no route to authenticate it, a `Basic` credential carrying the phantom is dropped
    /// whole: forwarding it would hand the provider the phantom, encoded.
    #[test]
    fn a_basic_credential_no_route_authenticates_is_dropped() {
        let broker = brokering(vec![unrestricted("/v1/", "the-real-secret")]);
        let phantom = broker.phantom.as_str().to_owned();
        let head = format!(
            "GET /other HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {}\r\n\
             Accept: */*\r\n\r\n",
            BASE64.encode(format!("x-access-token:{phantom}"))
        );
        let rewritten = forwarded(&head, "localhost", &broker);
        assert!(
            !rewritten.to_ascii_lowercase().contains("authorization"),
            "{rewritten}"
        );
        assert!(rewritten.contains("Accept: */*\r\n"), "{rewritten}");
        assert!(!leaks(&rewritten, &phantom), "{rewritten}");
    }

    /// A `Basic` credential that is not base64, or decodes to something without the phantom, is
    /// not the broker's to touch; the raw `Basic <phantom>` form still has the secret substituted.
    #[test]
    fn a_basic_credential_without_the_phantom_is_forwarded_as_it_came() {
        let broker = brokering(vec![unrestricted("/", "the-real-secret")]);
        let phantom = broker.phantom.as_str().to_owned();
        let own = BASE64.encode("someone:their-own-password");
        for credential in ["not*base64!", own.as_str()] {
            let head = format!(
                "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {credential}\r\n\r\n"
            );
            let rewritten = forwarded(&head, "localhost", &broker);
            assert!(
                rewritten.contains(&format!("Authorization: Basic {credential}\r\n")),
                "{rewritten}"
            );
        }
        let head =
            format!("GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {phantom}\r\n\r\n");
        let rewritten = forwarded(&head, "localhost", &broker);
        assert!(
            rewritten.contains("Authorization: Basic the-real-secret\r\n"),
            "{rewritten}"
        );
        assert!(!leaks(&rewritten, &phantom), "{rewritten}");
    }

    /// A real `git ls-remote` over HTTPS, through a running broker, with the phantom as the
    /// password its credential helper answers: git sends it the standard way,
    /// `Basic base64(user:phantom)`, and the destination sees the route's secret in its place.
    #[test]
    fn git_reaches_the_destination_with_the_secret_in_its_basic_credential() {
        let (destination, destination_root, seen) = destination(true);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(destination_root).expect("the destination's root");
        let session = ca().expect("a session CA");
        let ca_pem = session.pem.clone();
        let phantom = Phantom::random().expect("a phantom");
        let broker = Arc::new(
            Broker::trusting(
                session,
                phantom.clone(),
                vec![unrestricted("/", "the-real-secret")],
                roots,
            )
            .expect("a broker"),
        );
        let bound = bind().expect("bound");
        let proxy = bound.addr();
        let mut serving = bound.serve(broker, 0);

        let home = tempfile::tempdir().expect("a home");
        let ca_file = home.path().join("session-ca.pem");
        std::fs::write(&ca_file, ca_pem).expect("the session CA");
        // git's configuration, all of it through its environment, and none of the host's.
        let config = [
            ("http.proxy", format!("http://{proxy}")),
            ("http.sslCAInfo", ca_file.display().to_string()),
            (
                "credential.helper",
                format!(
                    "!f() {{ echo username=x-access-token; echo password={}; }}; f",
                    phantom.as_str()
                ),
            ),
        ];
        let mut git = std::process::Command::new("git");
        git.args([
            "ls-remote",
            &format!("https://localhost:{}/org/repo.git", destination.port()),
        ])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_COUNT", config.len().to_string());
        for (i, (key, value)) in config.iter().enumerate() {
            git.env(format!("GIT_CONFIG_KEY_{i}"), key)
                .env(format!("GIT_CONFIG_VALUE_{i}"), value);
        }
        // The destination is no git server, so git fails after it sends: the head is the point.
        let output = git.output().expect("git ran");
        serving.stop();

        let heads: Vec<String> = seen
            .lock()
            .expect("the recording")
            .iter()
            .map(|head| String::from_utf8_lossy(head).into_owned())
            .collect();
        let expected = format!(
            "Authorization: Basic {}\r\n",
            BASE64.encode("x-access-token:the-real-secret")
        );
        assert!(
            heads.iter().any(|head| head.contains(&expected)),
            "no request reached the destination with the secret: {heads:?}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !heads.iter().any(|head| leaks(head, phantom.as_str())),
            "the phantom reached the destination: {heads:?}"
        );
    }

    /// `N-endpoint` ([spec §17.2]): a request a route's rule sets do not allow is **denied**, and
    /// one they do is forwarded. The query string is never matched, and the method is matched
    /// exactly.
    ///
    /// [spec §17.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#172-rows
    #[test]
    fn a_request_a_rule_set_does_not_allow_is_denied() {
        let broker = brokering(vec![Route {
            host: "localhost".into(),
            path_prefix: "/".into(),
            secret: Secret::new("the-real-secret".into()),
            // A `GET`-only set cannot `clone`: a git fetch is `GET …/info/refs` then
            // `POST …/git-upload-pack` ([spec §7.6]).
            allowed: Allowed::Only(vec![
                rule("GET", "/*/*/info/refs"),
                rule("GET", "/repos/*/*/**"),
            ]),
            answer: None,
        }]);
        let phantom = broker.phantom.as_str().to_owned();
        let head = |method: &str, path: &str| {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Bearer {phantom}\r\n\r\n"
            )
        };
        let denied = |method: &str, path: &str| {
            matches!(
                decide(head(method, path).as_bytes(), "localhost", &broker),
                Some(Decision::Denied)
            )
        };
        // Allowed, and the secret goes out in place of the phantom as it would unrestricted.
        let allowed = forwarded(
            &head("GET", "/repos/firefly/playpen/pulls"),
            "localhost",
            &broker,
        );
        assert!(
            allowed.contains("Authorization: Bearer the-real-secret"),
            "{allowed}"
        );
        // The query string is never matched, so it cannot make a request allowed or deny one.
        let queried = forwarded(
            &head("GET", "/repos/firefly/playpen/pulls?state=open"),
            "localhost",
            &broker,
        );
        assert!(
            queried.starts_with("GET /repos/firefly/playpen/pulls?state=open HTTP/1.1\r\n"),
            "the path reached upstream rewritten: {queried}"
        );
        assert!(denied("GET", "/user"), "a path no rule allows");
        assert!(
            denied("POST", "/firefly/playpen/git-upload-pack"),
            "a GET-only set allowed a POST"
        );
        assert!(
            denied("get", "/repos/firefly/playpen/pulls"),
            "the method was matched loosely"
        );
        // A query string holding an allowed path does not make a denied request allowed.
        assert!(
            denied("GET", "/user?next=/repos/firefly/playpen/pulls"),
            "a query string decided the match"
        );
    }

    /// A route with no rule set is unrestricted, and a route whose rule sets resolved to nothing
    /// denies everything: the two readings an empty list would share are opposites, so the type
    /// names which it holds.
    #[test]
    fn an_absent_rule_set_is_unrestricted_and_an_empty_one_allows_nothing() {
        let request = |broker: &Broker| {
            let head = format!(
                "GET /v1/messages HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Bearer {}\r\n\r\n",
                broker.phantom.as_str()
            );
            matches!(
                decide(head.as_bytes(), "localhost", broker),
                Some(Decision::Denied)
            )
        };
        assert!(!request(&brokering(vec![unrestricted("/", "s")])));
        assert!(request(&brokering(vec![Route {
            host: "localhost".into(),
            path_prefix: "/".into(),
            secret: Secret::new("s".into()),
            allowed: Allowed::Only(Vec::new()),
            answer: None,
        }])));
    }

    /// A rule set exists only on a credential route, so a routed host whose path matches no
    /// prefix is restricted by nothing: it goes out unauthenticated, which the provider's own
    /// `401` answers, and never as a `broker.*` denial ([spec §6.4]).
    ///
    /// [spec §6.4]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#64-broker-denial
    #[test]
    fn a_request_no_route_selects_is_never_a_broker_denial() {
        let broker = brokering(vec![Route {
            host: "localhost".into(),
            path_prefix: "/v1/".into(),
            secret: Secret::new("the-real-secret".into()),
            allowed: Allowed::Only(vec![rule("POST", "/v1/messages")]),
            answer: None,
        }]);
        // `DELETE /other` matches neither the prefix nor the rule, so no route selects it.
        let head = format!(
            "DELETE /other HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\n\r\n",
            broker.phantom.as_str()
        );
        let rewritten = forwarded(&head, "localhost", &broker);
        assert!(!rewritten.contains("the-real-secret"), "{rewritten}");
        assert!(!rewritten.contains(broker.phantom.as_str()), "{rewritten}");
    }

    /// The denial names playpen, the code and the destination, and carries the header the
    /// manifest states ([spec §6.4]). It is an *answer*, because Bun's `fetch` hands a proxy
    /// refusal to the application as an ordinary `Response`, and the body is the only thing that
    /// tells it apart from the origin's own `403`.
    ///
    /// [spec §6.4]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#64-broker-denial
    #[test]
    fn the_denial_is_self_describing_and_names_no_rule_set() {
        let answer = denial("api.github.com");
        assert!(answer.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{answer}");
        assert!(
            answer.contains("X-Playpen-Denied: api.github.com\r\n"),
            "{answer}"
        );
        let (head, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
        assert!(
            head.contains(&format!("Content-Length: {}", body.len())),
            "{answer}"
        );
        assert!(body.contains("playpen"), "{body}");
        assert!(body.contains("broker.endpoint.denied"), "{body}");
        assert!(body.contains("api.github.com"), "{body}");
        // It names no rule set: the manifest already states them.
        assert!(!body.contains("rule set `"), "{body}");
        // A destination that could end a header line is never echoed into one.
        let injected = denial("evil\r\nX-Smuggled: 1");
        assert_eq!(injected.matches("\r\n\r\n").count(), 1, "{injected}");
        assert!(!injected.contains("X-Smuggled"), "{injected}");
    }

    /// Whole seconds since the epoch, as the broker reads the clock.
    fn now() -> u64 {
        crate::minter::now_unix_s()
    }

    /// A route on `localhost` under `/token` that answers a refresh grant ([ADR 0034]), carrying
    /// `secret`.
    ///
    /// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
    fn answering(secret: Secret) -> Route {
        Route {
            host: "localhost".into(),
            path_prefix: "/token".into(),
            secret,
            allowed: Allowed::Everything,
            answer: Some(crate::policy::Answer::OauthRefresh),
        }
    }

    /// A `POST /token` carrying `body` as `content_type`, framed by its length.
    fn posted(content_type: &str, body: &str) -> String {
        format!(
            "POST /token HTTP/1.1\r\nHost: localhost\r\nContent-Type: {content_type}\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    /// The JSON body of an answer, which must be a `200`.
    fn answered_json(answer: &str) -> serde_json::Value {
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        assert!(
            answer
                .to_ascii_lowercase()
                .contains("\r\ncontent-type: application/json"),
            "{answer}"
        );
        let (_, body) = answer.split_once("\r\n\r\n").expect("a body");
        serde_json::from_str(body).expect("a JSON body")
    }

    /// A refresh grant presenting the session phantom on an answered route is answered by the
    /// broker with the phantom as the access token and the minted credential's remaining
    /// lifetime, and **the destination receives no request** ([ADR 0034]). The form is read as a
    /// form: a percent-encoded field name and the provider's other fields are no obstacle.
    ///
    /// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
    #[test]
    fn a_refresh_grant_presenting_the_phantom_is_answered_and_nothing_goes_upstream() {
        let phantom = Phantom::random().expect("a phantom");
        let expires_at = now() + 3600;
        let (answer, head) = exchanged(
            answering(Secret::expiring("the-real-token".into(), expires_at)),
            phantom.clone(),
            &posted(
                "application/x-www-form-urlencoded; charset=utf-8",
                &format!(
                    "client_id=abc.apps&client_secret=s%2Fx&grant_type=refresh%5Ftoken\
                     &refresh_token={}&scope=a+b",
                    phantom.as_str()
                ),
            ),
        );
        assert!(head.is_empty(), "a request reached upstream: {head:?}");
        let json = answered_json(&answer);
        assert_eq!(json["access_token"], phantom.as_str(), "{json}");
        assert_eq!(json["token_type"], "Bearer", "{json}");
        let expires_in = json["expires_in"].as_u64().expect("whole seconds");
        assert!(
            (3590..=3600).contains(&expires_in),
            "not the remaining lifetime: {expires_in}"
        );
        // Nothing else is returned, and never the real token.
        assert_eq!(json.as_object().expect("an object").len(), 3, "{json}");
        assert!(!answer.contains("the-real-token"), "{answer}");
    }

    /// A route whose credential has lapsed — a re-mint failed — still answers, with an
    /// `expires_in` of 60 ([ADR 0034]): the agent keeps the phantom, and the provider's own `401`
    /// on the API host stands.
    ///
    /// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
    #[test]
    fn a_lapsed_credential_is_still_answered_for_sixty_seconds() {
        let phantom = Phantom::random().expect("a phantom");
        let secret = Secret::expiring("the-real-token".into(), now() + 3600);
        secret.lapse();
        let (answer, head) = exchanged(
            answering(secret),
            phantom.clone(),
            &posted(
                "application/x-www-form-urlencoded",
                &format!(
                    "grant_type=refresh_token&refresh_token={}",
                    phantom.as_str()
                ),
            ),
        );
        assert!(head.is_empty(), "a request reached upstream: {head:?}");
        let json = answered_json(&answer);
        assert_eq!(json["access_token"], phantom.as_str(), "{json}");
        assert_eq!(json["expires_in"], 60, "{json}");
    }

    /// Every other request on an answered route is forwarded exactly as an ordinary route forwards
    /// it, **body byte for byte** ([ADR 0034]): a refresh token that is not the phantom, another
    /// grant type, another content type, a field given twice, and a body over the limit. A chunked
    /// body is the next test's.
    ///
    /// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
    #[test]
    fn every_other_request_on_an_answered_route_reaches_the_destination_unchanged() {
        let phantom = Phantom::random().expect("a phantom");
        let p = phantom.as_str();
        let form = "application/x-www-form-urlencoded";
        let padding = "x".repeat(64 * 1024);
        let cases = [
            (
                "a refresh token that is not the phantom",
                posted(form, "grant_type=refresh_token&refresh_token=1%2F%2Freal"),
            ),
            (
                "another grant type",
                posted(form, &format!("grant_type=authorization_code&code={p}")),
            ),
            (
                "another content type",
                posted(
                    "application/json",
                    &format!(r#"{{"grant_type":"refresh_token","refresh_token":"{p}"}}"#),
                ),
            ),
            (
                "a refresh token given twice",
                posted(
                    form,
                    &format!("grant_type=refresh_token&refresh_token={p}&refresh_token=other"),
                ),
            ),
            (
                "a body over the limit",
                posted(
                    form,
                    &format!("grant_type=refresh_token&refresh_token={p}&pad={padding}"),
                ),
            ),
        ];
        for (case, request) in cases {
            let (answer, seen) = exchanged(
                answering(Secret::expiring("the-real-token".into(), now() + 3600)),
                phantom.clone(),
                &request,
            );
            assert!(answer.ends_with("\r\n\r\nok"), "{case}: {answer}");
            let (_, sent) = request.split_once("\r\n\r\n").expect("a body");
            assert!(
                seen.ends_with(&format!("\r\n\r\n{sent}")),
                "{case}: the body was not forwarded as it came"
            );
            assert!(seen.starts_with("POST /token HTTP/1.1\r\n"), "{case}");
        }
    }

    /// An answered route reads a body for a grant only where the head frames it by a length of at
    /// most 64 KiB ([ADR 0034]): one byte more, or a chunked body, is forwarded as framed, unread.
    ///
    /// [ADR 0034]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0034-the-broker-answers-a-refresh-grant-that-presents-the-phantom.md
    #[test]
    fn only_a_form_framed_by_a_length_within_the_limit_is_read_for_a_grant() {
        let broker = brokering(vec![answering(Secret::new("s".into()))]);
        let head = |framing: &str| {
            format!(
                "POST /token HTTP/1.1\r\nHost: localhost\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\n{framing}\r\n\r\n"
            )
        };
        let read = |framing: &str| match decide(head(framing).as_bytes(), "localhost", &broker) {
            Some(Decision::Inspect { length, .. }) => Some(length),
            Some(Decision::Forward(_)) => None,
            _ => panic!("neither read nor forwarded: {framing}"),
        };
        assert_eq!(read("Content-Length: 65536"), Some(65536));
        assert_eq!(read("Content-Length: 65537"), None);
        assert_eq!(read("Transfer-Encoding: chunked"), None);
    }

    /// The body that follows a head is read to the length that head declared. A request with no
    /// framing header has no body — which is every `GET` — and reading until the client closed
    /// instead would stall each of them until the idle timeout.
    #[test]
    fn the_body_is_framed_by_the_head_and_never_by_the_client_closing() {
        let broker = tunnelling();
        let framed = |head: &str| match decide(head.as_bytes(), "localhost", &broker) {
            Some(Decision::Forward(rewritten)) => rewritten.body,
            _ => panic!("not forwarded: {head}"),
        };
        assert_eq!(framed("GET /x HTTP/1.1\r\nHost: h\r\n\r\n"), Body::None);
        assert_eq!(
            framed("POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 12\r\n\r\n"),
            Body::Length(12)
        );
        assert_eq!(
            framed("POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Body::Chunked
        );
        // Chunked wins over a length, as the standard has it.
        assert_eq!(
            framed(
                "POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\
                 Content-Length: 12\r\n\r\n"
            ),
            Body::Chunked
        );
    }

    /// A body is forwarded byte for byte, and the forwarding stops where the framing says: nothing
    /// after the body is read, so what follows on the stream is still there.
    #[test]
    fn a_framed_body_is_forwarded_and_nothing_past_it() {
        let mut from = std::io::Cursor::new(b"twelve bytesTRAILING".to_vec());
        let mut to = Vec::new();
        forward_body(&mut from, &mut to, Body::Length(12)).expect("forwarded");
        assert_eq!(to, b"twelve bytes");
        let mut rest = Vec::new();
        from.read_to_end(&mut rest).expect("the rest");
        assert_eq!(rest, b"TRAILING");

        let mut nothing = std::io::Cursor::new(b"NOT A BODY".to_vec());
        let mut to = Vec::new();
        forward_body(&mut nothing, &mut to, Body::None).expect("forwarded");
        assert!(to.is_empty(), "{to:?}");
    }

    /// A chunked body ends at its own zero chunk, read from the body rather than from the client
    /// closing, and every byte of it is passed on as it came.
    #[test]
    fn a_chunked_body_ends_at_its_zero_chunk() {
        let chunked = "4\r\nWiki\r\n7\r\npedia i\r\n0\r\n\r\nAFTER";
        let mut from = std::io::Cursor::new(chunked.as_bytes().to_vec());
        let mut to = Vec::new();
        forward_body(&mut from, &mut to, Body::Chunked).expect("forwarded");
        assert_eq!(
            String::from_utf8(to).expect("utf-8"),
            "4\r\nWiki\r\n7\r\npedia i\r\n0\r\n\r\n"
        );
        let mut rest = Vec::new();
        from.read_to_end(&mut rest).expect("the rest");
        assert_eq!(rest, b"AFTER");
        // A chunk size that is not one is an error, never a guess.
        let mut broken = std::io::Cursor::new(b"not-a-size\r\n".to_vec());
        assert!(forward_body(&mut broken, &mut Vec::new(), Body::Chunked).is_err());
    }

    /// TLS is terminated only for a routed host; every other host is a tunnel.
    #[test]
    fn only_a_routed_host_is_intercepted() {
        let broker = brokering(vec![Route {
            host: "api.anthropic.com".into(),
            path_prefix: "/".into(),
            secret: Secret::new("s".into()),
            allowed: Allowed::Everything,
            answer: None,
        }]);
        assert!(broker.routed("api.anthropic.com"));
        assert!(!broker.routed("example.com"));
        assert!(!broker.routed("evil.api.anthropic.com"));
        assert_eq!(authority_host("api.anthropic.com:443"), "api.anthropic.com");
        assert_eq!(authority_host("api.anthropic.com"), "api.anthropic.com");
    }

    /// The CA is ephemeral and per-session: two runs share nothing, and only the certificate is
    /// ever written.
    #[test]
    fn the_ca_is_per_session_and_only_its_certificate_is_written() {
        let dir = tempfile::TempDir::new().expect("dir");
        let first = ca().expect("a CA");
        let second = ca().expect("another CA");
        assert_ne!(first.pem, second.pem, "two sessions shared a CA");
        let at = dir.path().join(CA_FILE);
        first.write(&at).expect("written");
        let written = std::fs::read_to_string(&at).expect("the certificate");
        assert_eq!(written, first.pem);
        assert!(written.contains("BEGIN CERTIFICATE"), "{written}");
        assert!(
            !written.contains("PRIVATE KEY"),
            "the CA's key was written: {written}"
        );
        // The leaf for a host is minted once and kept.
        let leaf = first.leaf("api.github.com").expect("a leaf");
        let again = first.leaf("api.github.com").expect("the same leaf");
        assert!(Arc::ptr_eq(&leaf, &again));
        assert_eq!(leaf.chain.len(), 2, "the leaf is served with its CA");
    }

    /// The first major version of OpenSSL whose `-x509_strict` refuses a certificate with no
    /// Authority Key Identifier.
    const STRICT_OPENSSL: u32 = 3;

    /// Whether the program that printed this `version` line is strict enough to verify with.
    /// LibreSSL answers to the same name and takes `-x509_strict`, but accepts what OpenSSL
    /// refuses, and so does an OpenSSL older than [`STRICT_OPENSSL`].
    fn is_strict_openssl(version: &str) -> bool {
        version
            .strip_prefix("OpenSSL ")
            .and_then(|rest| rest.split('.').next())
            .and_then(|major| major.parse::<u32>().ok())
            .is_some_and(|major| major >= STRICT_OPENSSL)
    }

    /// An OpenSSL to verify with, by its version line. Homebrew's may be keg-only, or shadowed on
    /// `PATH` by an older one, hence the paths: the unversioned link, then the versioned kegs.
    fn openssl() -> &'static str {
        [
            "openssl",
            "/opt/homebrew/opt/openssl/bin/openssl",
            "/opt/homebrew/opt/openssl@4/bin/openssl",
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/usr/local/opt/openssl/bin/openssl",
            "/usr/local/opt/openssl@4/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl",
        ]
        .into_iter()
        .find(|at| {
            std::process::Command::new(at)
                .arg("version")
                .output()
                .is_ok_and(|out| is_strict_openssl(&String::from_utf8_lossy(&out.stdout)))
        })
        .unwrap_or_else(|| {
            panic!(
                "this test needs OpenSSL {STRICT_OPENSSL} or later, on PATH or from Homebrew; \
                 LibreSSL and older OpenSSLs will not do"
            )
        })
    }

    #[test]
    fn only_a_strict_openssl_is_verified_with() {
        for strict in [
            "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)\n",
            "OpenSSL 4.1.1 1 Dec 2026\n",
            "OpenSSL 10.0.0 1 Jan 2040\n",
        ] {
            assert!(is_strict_openssl(strict), "{strict}");
        }
        for lax in [
            "OpenSSL 1.1.1w  11 Sep 2023\n",
            "OpenSSL 0.9.8zh 3 Dec 2015\n",
            "LibreSSL 3.3.6\n",
            "LibreSSL 4.0.0\n",
            "OpenSSL \n",
            "",
        ] {
            assert!(!is_strict_openssl(lax), "{lax}");
        }
    }

    /// A client may verify strictly, as Python does by default since 3.13, and then RFC 5280's
    /// requirements of the certificates are requirements of ours ([#207]). OpenSSL is the
    /// reference for that reading.
    ///
    /// [#207]: https://github.com/firefly-engineering/playpen/issues/207
    #[test]
    fn a_minted_leaf_satisfies_a_strict_verifier() {
        let dir = tempfile::TempDir::new().expect("dir");
        let session = ca().expect("a session CA");
        let trusted = dir.path().join(CA_FILE);
        session.write(&trusted).expect("written");
        let strict = |der: &CertificateDer<'static>| {
            let at = dir.path().join("leaf.pem");
            std::fs::write(&at, encode_roots(std::slice::from_ref(der))).expect("a PEM file");
            std::process::Command::new(openssl())
                .args(["verify", "-x509_strict", "-purpose", "sslserver"])
                .args(["-verify_hostname", "api.github.com", "-trusted"])
                .args([&trusted, &at])
                .output()
                .expect("openssl ran")
        };

        let leaf = session.leaf("api.github.com").expect("a leaf");
        let verdict = strict(&leaf.chain[0]);
        assert!(
            verdict.status.success(),
            "{}",
            String::from_utf8_lossy(&verdict.stderr)
        );

        // The control: a leaf of the same CA with no Authority Key Identifier is refused, so the
        // pass above came from a verifier that looks.
        let key = rcgen::KeyPair::generate().expect("a key");
        let bare = rcgen::CertificateParams::new(vec!["api.github.com".to_owned()])
            .expect("params")
            .signed_by(&key, &session.issuer)
            .expect("a leaf");
        let verdict = strict(bare.der());
        assert!(!verdict.status.success(), "the verifier is not strict");
    }

    /// A phantom is this run's own, and never shown.
    #[test]
    fn a_phantom_is_random_and_never_shown() {
        let first = Phantom::random().expect("a phantom");
        let second = Phantom::random().expect("another");
        assert_ne!(first.as_str(), second.as_str());
        assert_eq!(first.as_str().len(), PHANTOM_BYTES * 2);
        assert!(first.as_str().bytes().all(|b| b.is_ascii_hexdigit()));
        let shown = format!("{first:?}");
        assert!(!shown.contains(first.as_str()), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }

    #[test]
    fn it_binds_loopback_at_a_port_the_kernel_picks() {
        let bound = bind().expect("bound");
        assert_eq!(bound.addr().ip(), INTERFACE);
        assert_ne!(bound.addr().port(), 0, "the kernel picked no port");
        // Two proxies never collide: each gets its own.
        let other = bind().expect("bound");
        assert_ne!(bound.addr(), other.addr());
    }

    /// A listener that cannot bind is `refusal.proxy.bind`, naming where it tried. No suite row
    /// can provoke this ([#145]), so the code is proven here, on an address no host holds
    /// (TEST-NET-1, RFC 5737), rather than on loopback.
    ///
    /// [#145]: https://github.com/firefly-engineering/playpen/issues/145
    #[test]
    fn a_listener_that_cannot_bind_is_refused() {
        let nowhere = Ipv4Addr::new(192, 0, 2, 1);
        let refusal = bind_on(nowhere, Clients::Any, None)
            .err()
            .expect("bound an address no host holds");
        assert_eq!(refusal.code, Code::ProxyBind);
        assert!(refusal.message().contains("192.0.2.1"), "{refusal}");
    }

    /// What a broker that reaches `reach` answers to a `CONNECT` for `target`.
    fn answered(reach: Reach, routes: Vec<Route>, target: &str) -> String {
        let broker = Arc::into_inner(brokering(routes))
            .expect("the only handle")
            .reaching(reach);
        let bound = bind().expect("bound");
        let addr = bound.addr();
        let mut serving = bound.serve(Arc::new(broker), 0);
        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes())
            .expect("send");
        let mut answer = [0; 512];
        let read = client.read(&mut answer).expect("an answer");
        serving.stop();
        String::from_utf8_lossy(&answer[..read]).into_owned()
    }

    fn only(hosts: &[&str]) -> Reach {
        Reach::Only(
            hosts
                .iter()
                .map(|&host| Destination::try_from(host.to_owned()).expect("a destination"))
                .collect(),
        )
    }

    fn denies_egress(answer: &str) -> bool {
        answer.starts_with("HTTP/1.1 403 ")
            && answer.contains(DENIED_HEADER)
            && answer.contains(Code::BrokerEgressDenied.as_str())
    }

    #[test]
    fn an_allow_list_opens_its_own_destinations_and_no_other() {
        let listener = TcpListener::bind((INTERFACE, 0)).expect("a destination");
        let port = listener.local_addr().expect("addr").port();
        let listed = only(&[&format!("LOCALHOST:{port}")]);
        let to = |host: &str| answered(listed.clone(), Vec::new(), &format!("{host}:{port}"));
        assert!(to("localhost").starts_with("HTTP/1.1 200 "));
        // The same listener, by a name that is not on the list.
        let refused = to("127.0.0.1");
        assert!(denies_egress(&refused), "{refused}");
        // A host is listed at a port, which is 443 where none is written.
        let elsewhere = answered(
            only(&["localhost"]),
            Vec::new(),
            &format!("localhost:{port}"),
        );
        assert!(denies_egress(&elsewhere), "{elsewhere}");
    }

    #[test]
    fn a_routed_host_needs_no_place_on_the_allow_list() {
        let broker = Arc::into_inner(brokering(vec![unrestricted("/", "s")]))
            .expect("the only handle")
            .reaching(only(&[]));
        assert!(broker.permits("localhost:443"));
        assert!(!broker.permits("localhost:22"));
        assert!(!broker.permits("elsewhere.example:443"));
    }

    /// A container cannot dial the host's loopback, so the proxy does not do it on its behalf,
    /// under any spelling.
    #[test]
    fn an_open_container_is_not_lent_the_hosts_own_position() {
        let listener = TcpListener::bind((INTERFACE, 0)).expect("a destination");
        let port = listener.local_addr().expect("addr").port();
        for host in [
            "localhost",
            "127.0.0.1",
            "0.0.0.0",
            "[::1]",
            "[::ffff:127.0.0.1]",
        ] {
            let answer = answered(Reach::ButThisHost, Vec::new(), &format!("{host}:{port}"));
            assert!(denies_egress(&answer), "{host}: {answer}");
        }
        for metadata in ["169.254.169.254", "fd00:ec2::254"] {
            assert!(is_this_host(metadata.parse().expect("an address")));
        }
        // TEST-NET-1 (RFC 5737), which no host holds.
        assert!(!is_this_host("192.0.2.1".parse().expect("an address")));
    }

    #[test]
    fn only_a_container_of_the_runs_own_network_is_answered() {
        let subnet = Subnet {
            base: Ipv4Addr::new(172, 20, 0, 0),
            prefix: 16,
            gateway: Ipv4Addr::new(172, 20, 0, 1),
        };
        let admits = |peer: &str| Clients::Network(subnet).admit(peer.parse().expect("a peer"));
        assert!(admits("172.20.0.2"));
        assert!(admits("::ffff:172.20.0.2"));
        // The host itself, a container of another network, and another machine.
        for stranger in ["172.20.0.1", "172.21.0.2", "192.168.1.7", "::1"] {
            assert!(!admits(stranger), "{stranger}");
        }
        // Here the test is the gateway, so it is turned away with nothing said.
        let own = Subnet {
            base: Ipv4Addr::new(127, 0, 0, 0),
            prefix: 8,
            gateway: INTERFACE,
        };
        let bound = bind_for_container(own, None).expect("bound");
        let addr = bound.addr();
        let mut serving = bound.serve(tunnelling(), 0);
        let mut client = TcpStream::connect(addr).expect("connect");
        let mut answer = Vec::new();
        let _ = client.write_all(b"CONNECT localhost:443 HTTP/1.1\r\n\r\n");
        let _ = client.read_to_end(&mut answer);
        assert!(answer.is_empty(), "{answer:?}");
        serving.stop();
    }

    /// A `CONNECT` names its authority, and nothing else here is one.
    #[test]
    fn a_connect_names_its_authority() {
        assert_eq!(
            connect_target(b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com\r\n\r\n"),
            Some("api.github.com:443".to_owned())
        );
        for other in [
            &b"GET /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n"[..],
            // No port: not a tunnel target.
            &b"CONNECT api.github.com HTTP/1.1\r\n\r\n"[..],
            &b"not a request at all\r\n\r\n"[..],
            &b"\r\n\r\n"[..],
        ] {
            assert_eq!(
                connect_target(other),
                None,
                "{:?}",
                String::from_utf8_lossy(other)
            );
        }
    }

    /// A head ends at the blank line, and a peer that never sends one gets nowhere.
    #[test]
    fn a_head_ends_at_the_blank_line() {
        let bound = bind().expect("bound");
        let addr = bound.addr();
        let serving = std::thread::spawn(move || {
            let (mut client, _) = bound.listener.accept().expect("accepted");
            read_head(&mut client)
        });
        let mut client = TcpStream::connect(addr).expect("connected");
        client
            .write_all(b"CONNECT h:1 HTTP/1.1\r\nHost: h\r\n\r\nand the body")
            .expect("wrote");
        let head = serving.join().expect("served").expect("a head");
        assert_eq!(head, b"CONNECT h:1 HTTP/1.1\r\nHost: h\r\n\r\n");
    }

    /// Every host gets an opaque tunnel, and nothing of it is read: what goes in one end comes out
    /// the other, byte for byte.
    #[test]
    fn a_tunnel_is_opaque_in_both_directions() {
        // An upstream that echoes what it is sent, with a greeting first.
        let upstream = TcpListener::bind((INTERFACE, 0)).expect("upstream");
        let upstream_addr = upstream.local_addr().expect("addr");
        std::thread::spawn(move || {
            let (mut peer, _) = upstream.accept().expect("accepted");
            peer.write_all(b"hello from upstream\n").expect("greeted");
            let mut echoed = Vec::new();
            let _ = peer.read_to_end(&mut echoed);
            let _ = peer.write_all(&echoed);
            let _ = peer.shutdown(std::net::Shutdown::Write);
        });
        let bound = bind().expect("bound");
        let addr = bound.addr();
        // Served with no child to kill: the pid 0 group is never signalled here, because the
        // tunnel closes in good order.
        let mut serving = bound.serve(tunnelling(), 0);

        let mut client = TcpStream::connect(addr).expect("connected");
        client
            .write_all(format!("CONNECT {upstream_addr} HTTP/1.1\r\n\r\n").as_bytes())
            .expect("wrote the CONNECT");
        // The tunnel is established, then the bytes are the peers' own.
        let mut answer = [0u8; 39];
        client.read_exact(&mut answer).expect("read the answer");
        assert_eq!(&answer[..], b"HTTP/1.1 200 Connection Established\r\n\r\n");
        client.write_all(b"opaque bytes").expect("wrote");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("half-closed");
        let mut seen = Vec::new();
        client.read_to_end(&mut seen).expect("read");
        assert_eq!(seen, b"hello from upstream\nopaque bytes");
        serving.stop();
    }

    /// Only `HTTPS_PROXY` points at the broker, so anything that is not a `CONNECT` is answered
    /// rather than dropped — and never with a `broker.*` code, which is the endpoint rule's alone.
    #[test]
    fn a_request_that_is_not_a_connect_is_answered() {
        let bound = bind().expect("bound");
        let addr = bound.addr();
        let mut serving = bound.serve(tunnelling(), 0);
        let mut client = TcpStream::connect(addr).expect("connected");
        client
            .write_all(b"GET /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n")
            .expect("wrote");
        let mut answer = String::new();
        client.read_to_string(&mut answer).expect("read");
        assert!(answer.starts_with("HTTP/1.1 501 "), "{answer}");
        assert!(!answer.contains("broker."), "{answer}");
        serving.stop();
    }

    /// A destination the proxy cannot reach is an upstream failure: `502`, and no code
    /// ([spec §6.4]).
    ///
    /// [spec §6.4]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#64-broker-denial
    #[test]
    fn an_unreachable_destination_is_a_bare_502() {
        // A port nothing listens on: bound and dropped, so the kernel has not reassigned it yet.
        let closed = TcpListener::bind((INTERFACE, 0)).expect("a port");
        let closed_addr = closed.local_addr().expect("addr");
        drop(closed);
        let bound = bind().expect("bound");
        let addr = bound.addr();
        let mut serving = bound.serve(tunnelling(), 0);
        let mut client = TcpStream::connect(addr).expect("connected");
        client
            .write_all(format!("CONNECT {closed_addr} HTTP/1.1\r\n\r\n").as_bytes())
            .expect("wrote");
        let mut answer = String::new();
        client.read_to_string(&mut answer).expect("read");
        assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
        assert!(!answer.contains("broker."), "{answer}");
        serving.stop();
    }

    /// A sleeping child of this process, to be torn down.
    fn sleeper() -> std::process::Child {
        let sleep = crate::floor::binary(crate::floor::from_env().as_deref(), "sleep")
            .unwrap_or_else(|searched| {
                panic!("the floor holds no `sleep`; looked at {searched:?}")
            });
        std::process::Command::new(sleep)
            .arg("30")
            .spawn()
            .expect("a child to tear down")
    }

    /// A dead proxy tears the run down: every client points at it, and a loud end beats
    /// credentials lapsing silently ([spec §6.2]).
    ///
    /// [spec §6.2]: https://github.com/firefly-engineering/playpen/blob/main/docs/spec.md#62-the-broker
    #[test]
    fn a_proxy_that_stops_serving_tears_the_run_down() {
        let mut child = sleeper();
        let pid = child.id() as libc::pid_t;
        // A listener whose `accept` fails, with nobody having asked it to stop: exactly what "the
        // proxy stopped serving" looks like from inside the loop. Non-blocking with nothing
        // pending fails with `WouldBlock` on every OS, where `shutdown` only breaks `accept` on
        // Linux.
        let listener = TcpListener::bind((INTERFACE, 0)).expect("bound");
        listener.set_nonblocking(true).expect("non-blocking");
        accept_loop(
            listener,
            Clients::Any,
            &tunnelling(),
            &AtomicBool::new(false),
            pid,
        );
        let status = child.wait().expect("reaped");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGTERM),
            "the run was not torn down: {status:?}"
        );
    }

    /// Teardown stopping the proxy is not the proxy dying, so it kills nothing.
    #[test]
    fn stopping_at_teardown_tears_nothing_down() {
        let mut child = sleeper();
        let pid = child.id() as libc::pid_t;
        let bound = bind().expect("bound");
        let mut serving = bound.serve(tunnelling(), pid);
        serving.stop();
        // Still running: it was teardown that stopped the proxy, not the proxy that stopped.
        assert_eq!(
            child.try_wait().expect("try_wait").map(|s| s.success()),
            None,
            "stopping the proxy killed the child"
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Stopping is what teardown does, and it is idempotent: the accept loop is woken out of
    /// `accept`, sees the flag, and ends.
    #[test]
    fn stopping_ends_the_accept_loop() {
        let bound = bind().expect("bound");
        let addr = bound.addr();
        let mut serving = bound.serve(tunnelling(), 0);
        serving.stop();
        serving.stop();
        drop(serving);
        // Nothing is served once it has stopped.
        if let Ok(mut client) = TcpStream::connect(addr) {
            let mut answer = String::new();
            let _ = client.write_all(b"CONNECT h:1 HTTP/1.1\r\n\r\n");
            let _ = client.read_to_string(&mut answer);
            assert!(answer.is_empty(), "{answer}");
        }
    }

    /// Stopping returns even where no connection to the listener can be made, as from outside the
    /// network namespace a rootless Docker daemon's networks are in. Where a connection is what
    /// wakes the accept loop, the loop is left blocked in `accept` rather than waited for.
    #[test]
    fn stopping_returns_when_the_wake_up_cannot_connect() {
        let mut serving = bind().expect("bound").serve(tunnelling(), 0);
        // Somewhere refusing connections, standing in for an address that cannot be reached.
        serving.addr = TcpListener::bind((INTERFACE, 0))
            .and_then(|closed| closed.local_addr())
            .expect("a closed port");
        let (stopped, returned) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            serving.stop();
            let _ = stopped.send(());
        });
        returned
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("stopping hung on an accept loop nothing could wake");
    }
}
