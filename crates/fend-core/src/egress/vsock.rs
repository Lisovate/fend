//! Serving a virtual machine over vsock.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use super::server::{Accepted, Listener, Server};
use super::service::{AuthToken, EgressService};

const ADDRESS_LEN: libc::socklen_t = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
const BACKLOG: libc::c_int = 64;

/// Serves egress to one virtual machine, on a vsock port the kernel picks.
///
/// Every VM on the machine can connect to that port, so peers must have the
/// expected CID. CIDs are reused, so they must know the token as well.
pub struct EgressVsockServer {
    port: u32,
    server: Server,
}

/// The port of an [`EgressVsockServer`] that does not serve yet.
///
/// A VM has to be told the port when it starts, but its token is only known
/// afterwards. Connections made in between wait until [`serve`](Self::serve).
pub struct EgressVsockListener {
    port: u32,
    listener: VsockListener,
}

impl EgressVsockListener {
    pub fn bind(expected_cid: u32) -> io::Result<Self> {
        let listener = VsockListener::bind(expected_cid)?;
        let port = listener.port()?;
        Ok(Self { port, listener })
    }

    pub fn port(&self) -> u32 {
        self.port
    }

    pub fn serve(self, token: AuthToken, service: EgressService) -> io::Result<EgressVsockServer> {
        let server = Server::start(self.listener, service.with_auth_token(token))?;
        Ok(EgressVsockServer {
            port: self.port,
            server,
        })
    }
}

impl EgressVsockServer {
    pub fn bind(expected_cid: u32, token: AuthToken, service: EgressService) -> io::Result<Self> {
        EgressVsockListener::bind(expected_cid)?.serve(token, service)
    }

    pub fn port(&self) -> u32 {
        self.port
    }

    /// Stop listening and close all connections. Dropping the server does the
    /// same.
    pub fn stop(&mut self) {
        self.server.stop();
    }
}

struct VsockListener {
    fd: OwnedFd,
    expected_cid: u32,
}

fn address(cid: u32, port: u32) -> libc::sockaddr_vm {
    // SAFETY: all-zero bytes are a valid `sockaddr_vm`.
    let mut address: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    address.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    address.svm_cid = cid;
    address.svm_port = port;
    address
}

fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// Take ownership of a descriptor returned by a syscall.
fn owned_fd(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: the kernel just returned this descriptor, so nothing else owns it.
    check(fd).map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
}

impl VsockListener {
    fn bind(expected_cid: u32) -> io::Result<Self> {
        let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: socket() takes no pointers.
        let fd = owned_fd(unsafe { libc::socket(libc::AF_VSOCK, kind, 0) })?;
        let address = address(libc::VMADDR_CID_HOST, libc::VMADDR_PORT_ANY);
        // SAFETY: `address` is a `sockaddr_vm` of the length passed.
        check(unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &address as *const libc::sockaddr_vm as *const libc::sockaddr,
                ADDRESS_LEN,
            )
        })?;
        // SAFETY: listen() takes no pointers.
        check(unsafe { libc::listen(fd.as_raw_fd(), BACKLOG) })?;
        Ok(Self { fd, expected_cid })
    }

    fn port(&self) -> io::Result<u32> {
        let mut address = address(0, 0);
        let mut len = ADDRESS_LEN;
        // SAFETY: both out-pointers are valid for the sizes passed.
        check(unsafe {
            libc::getsockname(
                self.fd.as_raw_fd(),
                &mut address as *mut libc::sockaddr_vm as *mut libc::sockaddr,
                &mut len,
            )
        })?;
        Ok(address.svm_port)
    }
}

impl AsFd for VsockListener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Listener for VsockListener {
    fn accept(&self) -> io::Result<Accepted> {
        let mut peer = address(libc::VMADDR_CID_ANY, 0);
        let mut len = ADDRESS_LEN;
        // SAFETY: both out-pointers are valid for the sizes passed.
        let fd = owned_fd(unsafe {
            libc::accept4(
                self.fd.as_raw_fd(),
                &mut peer as *mut libc::sockaddr_vm as *mut libc::sockaddr,
                &mut len,
                libc::SOCK_CLOEXEC,
            )
        })?;
        Ok(if is_expected_peer(&peer, len, self.expected_cid) {
            Accepted::Trusted(fd.into())
        } else {
            Accepted::Untrusted(format!(
                "peer has vsock cid {}, expected {}",
                peer.svm_cid, self.expected_cid
            ))
        })
    }
}

fn is_expected_peer(peer: &libc::sockaddr_vm, len: libc::socklen_t, expected_cid: u32) -> bool {
    len >= ADDRESS_LEN
        && peer.svm_family == libc::AF_VSOCK as libc::sa_family_t
        && peer.svm_cid == expected_cid
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::EgressPolicyHandle;
    use crate::policy::EgressPolicy;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    const TOKEN: [u8; 64] = [b'a'; 64];

    #[test]
    fn only_the_expected_cid_is_accepted() {
        assert!(is_expected_peer(&address(42, 1), ADDRESS_LEN, 42));
        for cid in [0, 1, 2, 43, libc::VMADDR_CID_ANY] {
            assert!(!is_expected_peer(&address(cid, 1), ADDRESS_LEN, 42));
        }
        assert!(!is_expected_peer(&address(42, 1), 0, 42));
    }

    fn connect(port: u32) -> io::Result<UnixStream> {
        let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
        let fd = owned_fd(unsafe { libc::socket(libc::AF_VSOCK, kind, 0) })?;
        // Loopback connections come from the local CID, whichever they go to.
        let address = address(libc::VMADDR_CID_HOST, port);
        check(unsafe {
            libc::connect(
                fd.as_raw_fd(),
                &address as *const libc::sockaddr_vm as *const libc::sockaddr,
                ADDRESS_LEN,
            )
        })?;
        let stream = UnixStream::from(fd);
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        Ok(stream)
    }

    /// Needs the vhost_vsock and vsock_loopback modules; does nothing without.
    #[test]
    fn serves_only_the_expected_peer_with_the_token() {
        let exchange = |expected_cid, token: [u8; 64]| -> io::Result<String> {
            let handle = EgressPolicyHandle::new(EgressPolicy::default());
            let service = EgressService::proxy(handle);
            let mut server = EgressVsockServer::bind(expected_cid, AuthToken::new(TOKEN), service)?;
            assert_ne!(server.port(), libc::VMADDR_PORT_ANY);
            let mut client = connect(server.port())?;
            // Being cut off shows up as an error here or as an empty response.
            let _ = client.write_all(&token);
            let _ = client.write_all(b"CONNECT a.com:443 HTTP/1.1\r\n\r\n");
            let mut response = String::new();
            let _ = client.read_to_string(&mut response);
            server.stop();
            Ok(response)
        };
        let response = match exchange(libc::VMADDR_CID_LOCAL, TOKEN) {
            Ok(response) => response,
            Err(error) => return eprintln!("skipped, vsock is not available: {error}"),
        };
        assert!(response.starts_with("HTTP/1.1 403"), "{response:?}");
        assert_eq!(exchange(libc::VMADDR_CID_LOCAL, [b'b'; 64]).unwrap(), "");
        assert_eq!(exchange(42, TOKEN).unwrap(), "");
    }
}
