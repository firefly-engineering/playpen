//! A listener on a network of a rootless Docker daemon ([ADR 0036]).
//!
//! A rootless daemon's networks are in a network namespace of its own, so their gateways are not
//! addresses of this host's. A socket belongs for good to the namespace it was made in, whoever
//! holds it. So a helper process enters the daemon's namespace, makes one there and passes it
//! back, and the supervisor binds it to a gateway without ever leaving the host's namespace, from
//! which it still dials out.
//!
//! It takes no privilege on the host: the daemon's namespaces belong to the user that started it,
//! which is what lets that user enter them. Nobody else's can be.
//!
//! [ADR 0036]: https://github.com/firefly-engineering/playpen/blob/main/docs/adr/0036-a-container-can-be-the-boundary-and-the-proxy-its-only-way-out.md

use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

/// How many connections may wait to be accepted: far more than one agent opens at once.
const BACKLOG: libc::c_int = 128;

/// An unbound TCP socket in the namespace that holds the networks of the daemon whose own socket is `daemon`, or
/// why there is none. Makes nothing that outlives the socket.
#[cfg(target_os = "linux")]
pub fn listener_socket(daemon: &Path) -> Result<OwnedFd, String> {
    linux::listener_socket(daemon)
}

/// Rootless daemons are Linux's, and [`crate::container::Daemon::find`] refuses before this.
#[cfg(not(target_os = "linux"))]
pub fn listener_socket(_: &Path) -> Result<OwnedFd, String> {
    Err("this host has no network namespaces".to_owned())
}

/// Bind `socket` to `address`, at a port the kernel picks, and listen on it.
pub fn listen(socket: OwnedFd, address: Ipv4Addr) -> io::Result<TcpListener> {
    // SAFETY: every field of a `sockaddr_in` is an integer, for which zero is a value.
    let mut at: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    at.sin_family = libc::AF_INET as libc::sa_family_t;
    at.sin_addr.s_addr = u32::from(address).to_be();
    // SAFETY: `at` is a `sockaddr_in` of the length given, and `socket` is open.
    let listening = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&raw const at).cast(),
            size_of_val(&at) as libc::socklen_t,
        ) == 0
            && libc::listen(socket.as_raw_fd(), BACKLOG) == 0
    };
    if !listening {
        return Err(io::Error::last_os_error());
    }
    Ok(TcpListener::from(socket))
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};

    /// Where RootlessKit, which every rootless daemon is started by, tells the daemon its state
    /// directory is.
    const STATE_DIR: &[u8] = b"ROOTLESSKIT_STATE_DIR=";

    pub fn listener_socket(daemon: &Path) -> Result<OwnedFd, String> {
        let pid = serving(daemon).map_err(|e| {
            format!(
                "the process serving {} is not usable: {e}",
                daemon.display()
            )
        })?;
        let proc = PathBuf::from(format!("/proc/{pid}"));
        let opened = |path: &Path| {
            File::open(path).map_err(|e| format!("{} cannot be opened: {e}", path.display()))
        };
        let user = opened(&proc.join("ns/user"))?;
        let network = opened(&networks(&proc)?)?;
        let ours = opened(Path::new("/proc/self/ns/net"))?;
        let id = |file: &File| {
            file.metadata()
                .map(|meta| (meta.dev(), meta.ino()))
                .map_err(|e| format!("a namespace cannot be identified: {e}"))
        };
        if id(&network)? == id(&ours)? {
            return Err(format!(
                "process {pid}, which serves {}, names no network namespace but this host's",
                daemon.display()
            ));
        }
        passed_back(&user, &network)
            .map_err(|e| format!("the namespaces of process {pid} cannot be entered: {e}"))
    }

    /// The process that listens on the unix socket at `socket`, as the kernel noted it.
    fn serving(socket: &Path) -> io::Result<libc::pid_t> {
        let stream = UnixStream::connect(socket)?;
        let mut peer = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut length = size_of_val(&peer) as libc::socklen_t;
        // SAFETY: `peer` is a `ucred` of the length given, and both outlive the call.
        let read = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut peer).cast(),
                &mut length,
            )
        };
        if read != 0 {
            return Err(io::Error::last_os_error());
        }
        if peer.pid == 0 {
            return Err(io::Error::other("it is not a process this one can see"));
        }
        // Root could enter anyone's namespaces, but only the user that started the daemon is its
        // containers' root.
        // SAFETY: the call has no preconditions.
        if peer.uid != unsafe { libc::geteuid() } {
            return Err(io::Error::other(format!(
                "it is user {}'s, and only a daemon the invoking user started will do",
                peer.uid
            )));
        }
        Ok(peer.pid)
    }

    /// The network namespace that holds the networks of the daemon whose directory in `/proc` is
    /// `proc`. RootlessKit's `--detach-netns`, which Docker uses by default, leaves the daemon
    /// itself in the host's and keeps the other in a file, which only the daemon's own mounts show.
    fn networks(proc: &Path) -> Result<PathBuf, String> {
        let environ = proc.join("environ");
        let environ = std::fs::read(&environ)
            .map_err(|e| format!("{} cannot be read: {e}", environ.display()))?;
        let detached = environ
            .split(|&byte| byte == 0)
            .find_map(|var| var.strip_prefix(STATE_DIR))
            .and_then(|dir| Path::new(OsStr::from_bytes(dir)).strip_prefix("/").ok())
            .map(|dir| proc.join("root").join(dir).join("netns"));
        match detached {
            Some(file) if file.exists() => Ok(file),
            _ => Ok(proc.join("ns/net")),
        }
    }

    /// A socket made by a child that enters `user`, then `network`. The child is what enters,
    /// because a user namespace cannot be left again.
    fn passed_back(user: &File, network: &File) -> io::Result<OwnedFd> {
        let (ours, theirs) = UnixStream::pair()?;
        // SAFETY: plain fork; the child makes system calls alone, and ends in `_exit`.
        let pid = match unsafe { libc::fork() } {
            -1 => return Err(io::Error::last_os_error()),
            0 => {
                let errno = match entered(user, network).and_then(|made| send(&theirs, &made)) {
                    Ok(()) => 0,
                    Err(e) => e.raw_os_error().unwrap_or(libc::EIO),
                };
                // SAFETY: `_exit` skips the parent's atexit handlers, which must not run twice.
                unsafe { libc::_exit(errno) }
            }
            pid => pid,
        };
        drop(theirs);
        let mut status = 0;
        // SAFETY: `status` is a valid out-pointer for the duration of each call.
        while unsafe { libc::waitpid(pid, &mut status, 0) } == -1 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        match libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)) {
            // What it sent waits in the stream, though it is gone.
            Some(0) => receive(&ours),
            Some(errno) => Err(io::Error::from_raw_os_error(errno)),
            None => Err(io::Error::other("the process entering them was killed")),
        }
    }

    /// The user namespace first: it is what gives the right to enter the other.
    fn entered(user: &File, network: &File) -> io::Result<OwnedFd> {
        for (namespace, kind) in [(user, libc::CLONE_NEWUSER), (network, libc::CLONE_NEWNET)] {
            // SAFETY: `namespace` is open, and the kernel checks that it is of `kind`.
            if unsafe { libc::setns(namespace.as_raw_fd(), kind) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        // SAFETY: a plain call, whose descriptor nothing else owns.
        match unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) } {
            -1 => Err(io::Error::last_os_error()),
            made => Ok(unsafe { OwnedFd::from_raw_fd(made) }),
        }
    }

    /// Room for one control message holding one descriptor, aligned as its header must be.
    type Control = [u64; 4];

    /// Call `with` on a message of one byte, with room for one descriptor beside it.
    fn message<T>(with: impl FnOnce(&mut libc::msghdr) -> T) -> T {
        let mut byte = [0u8];
        let mut data = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: byte.len(),
        };
        let mut control: Control = [0; 4];
        // SAFETY: every field of a `msghdr` is an integer or a pointer, for which zero is a value.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &raw mut data;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        // SAFETY: arithmetic on a length.
        let room = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as libc::c_uint) } as usize;
        assert!(room <= size_of::<Control>());
        message.msg_controllen = room as _;
        with(&mut message)
    }

    fn send(over: &UnixStream, made: &OwnedFd) -> io::Result<()> {
        message(|message| {
            // SAFETY: `message` has room for the one header and descriptor written, and points at
            // buffers that outlive the call.
            let sent = unsafe {
                let header = libc::CMSG_FIRSTHDR(message);
                (*header).cmsg_level = libc::SOL_SOCKET;
                (*header).cmsg_type = libc::SCM_RIGHTS;
                (*header).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as libc::c_uint) as _;
                libc::CMSG_DATA(header)
                    .cast::<RawFd>()
                    .write_unaligned(made.as_raw_fd());
                libc::sendmsg(over.as_raw_fd(), message, 0)
            };
            match sent {
                -1 => Err(io::Error::last_os_error()),
                _ => Ok(()),
            }
        })
    }

    fn receive(over: &UnixStream) -> io::Result<OwnedFd> {
        message(|message| {
            // SAFETY: `message` points at buffers that outlive the call, of the lengths it states.
            if unsafe { libc::recvmsg(over.as_raw_fd(), message, libc::MSG_CMSG_CLOEXEC) } == -1 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the kernel wrote the control buffer, and a header is read only where it says
            // there is one. A descriptor it passed is this process's, and nothing else owns it.
            unsafe {
                let header = libc::CMSG_FIRSTHDR(message);
                if header.is_null() || (*header).cmsg_type != libc::SCM_RIGHTS {
                    return Err(io::Error::other("no socket was passed back"));
                }
                let made = libc::CMSG_DATA(header).cast::<RawFd>().read_unaligned();
                Ok(OwnedFd::from_raw_fd(made))
            }
        })
    }

    #[cfg(test)]
    mod tests {
        use std::os::unix::net::UnixListener;

        use super::*;

        #[test]
        fn a_descriptor_crosses_a_stream() {
            let (ours, theirs) = UnixStream::pair().expect("a pair");
            let made = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
            let at = made.local_addr().expect("its address");
            send(&theirs, &made.into()).expect("sent");
            let got = std::net::TcpListener::from(receive(&ours).expect("received"));
            assert_eq!(got.local_addr().expect("its address"), at);
        }

        /// A daemon whose networks are the host's own is no rootless one, whatever it says, and
        /// the socket it would be given is refused rather than made.
        #[test]
        fn a_daemon_in_this_hosts_own_namespace_gives_no_socket() {
            let dir = tempfile::TempDir::new().expect("dir");
            let at = dir.path().join("docker.sock");
            let _serving = UnixListener::bind(&at).expect("a socket");
            let why = listener_socket(&at).expect_err("this process is in the host's namespace");
            assert!(why.contains("names no network namespace"), "{why}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_listens_at_the_address_it_is_given() {
        // SAFETY: a plain call, whose descriptor nothing else owns.
        let made = unsafe {
            let made = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            assert_ne!(made, -1);
            <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(made)
        };
        let listener = listen(made, Ipv4Addr::LOCALHOST).expect("listening");
        let at = listener.local_addr().expect("its address");
        assert_eq!(at.ip(), Ipv4Addr::LOCALHOST);
        std::net::TcpStream::connect(at).expect("a connection");
    }
}
