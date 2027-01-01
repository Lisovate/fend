use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

/// AF_VSOCK address family (Linux).
const AF_VSOCK: libc::c_int = 40;

/// Bind to any CID (the VM's own CID).
const VMADDR_CID_ANY: u32 = 0xFFFFFFFF;

/// The only peer fendd accepts connections from or connects to.
const VMADDR_CID_HOST: u32 = 2;

#[repr(C)]
struct SockaddrVm {
    svm_family: libc::sa_family_t,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_flags: u8,
    svm_zero: [u8; 3],
}

impl SockaddrVm {
    fn new(cid: u32, port: u32) -> Self {
        SockaddrVm {
            svm_family: AF_VSOCK as libc::sa_family_t,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_flags: 0,
            svm_zero: [0; 3],
        }
    }
}

const SOCKADDR_VM_LEN: libc::socklen_t = std::mem::size_of::<SockaddrVm>() as libc::socklen_t;

// ── VsockListener ───────────────────────────────────────────────────

pub struct VsockListener {
    fd: OwnedFd,
}

impl VsockListener {
    pub fn bind(port: u32) -> io::Result<Self> {
        let fd = open_socket()?;
        let addr = SockaddrVm::new(VMADDR_CID_ANY, port);

        let ret = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &addr as *const SockaddrVm as *const libc::sockaddr,
                SOCKADDR_VM_LEN,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        let ret = unsafe { libc::listen(fd.as_raw_fd(), 8) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(VsockListener { fd })
    }

    /// Accept the next connection from the host.
    ///
    /// Other peers are dropped here rather than reported as errors, so a guest
    /// process connecting over vsock loopback can't trigger accept back-off.
    pub fn accept(&self) -> io::Result<VsockStream> {
        loop {
            let mut peer_addr = SockaddrVm::new(VMADDR_CID_ANY, 0);
            let mut len = SOCKADDR_VM_LEN;
            let fd = accept_cloexec(&self.fd, &mut peer_addr, &mut len)?;
            if is_host_peer(&peer_addr, len) {
                return Ok(VsockStream { fd });
            }
            eprintln!(
                "fendd: rejected vsock connection from cid {}",
                peer_addr.svm_cid
            );
        }
    }
}

fn is_host_peer(addr: &SockaddrVm, len: libc::socklen_t) -> bool {
    len >= SOCKADDR_VM_LEN
        && addr.svm_family == AF_VSOCK as libc::sa_family_t
        && addr.svm_cid == VMADDR_CID_HOST
}

#[cfg(target_os = "linux")]
fn open_socket() -> io::Result<OwnedFd> {
    owned_fd(unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) })
}

#[cfg(not(target_os = "linux"))]
fn open_socket() -> io::Result<OwnedFd> {
    let fd = owned_fd(unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0) })?;
    set_cloexec(&fd)?;
    Ok(fd)
}

#[cfg(target_os = "linux")]
fn accept_cloexec(
    listener: &OwnedFd,
    peer_addr: &mut SockaddrVm,
    len: &mut libc::socklen_t,
) -> io::Result<OwnedFd> {
    owned_fd(unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            peer_addr as *mut SockaddrVm as *mut libc::sockaddr,
            len,
            libc::SOCK_CLOEXEC,
        )
    })
}

#[cfg(not(target_os = "linux"))]
fn accept_cloexec(
    listener: &OwnedFd,
    peer_addr: &mut SockaddrVm,
    len: &mut libc::socklen_t,
) -> io::Result<OwnedFd> {
    let fd = owned_fd(unsafe {
        libc::accept(
            listener.as_raw_fd(),
            peer_addr as *mut SockaddrVm as *mut libc::sockaddr,
            len,
        )
    })?;
    set_cloexec(&fd)?;
    Ok(fd)
}

/// Take ownership of a descriptor returned by a syscall.
fn owned_fd(fd: RawFd) -> io::Result<OwnedFd> {
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

/// Mark a descriptor close-on-exec.
pub fn set_cloexec(fd: &impl AsRawFd) -> io::Result<()> {
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// ── VsockStream ─────────────────────────────────────────────────────

pub struct VsockStream {
    fd: OwnedFd,
}

impl VsockStream {
    /// Connect to a vsock port on the host. The kernel bounds the attempt with
    /// its own connect timeout (2 seconds by default).
    pub fn connect_host(port: u32) -> io::Result<Self> {
        let fd = open_socket()?;
        let addr = SockaddrVm::new(VMADDR_CID_HOST, port);
        let ret = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                &addr as *const SockaddrVm as *const libc::sockaddr,
                SOCKADDR_VM_LEN,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(VsockStream { fd })
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        let fd = owned_fd(unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })?;
        Ok(VsockStream { fd })
    }

    /// Limit how long a single read may block. `None` blocks indefinitely.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        // An all-zero timeval disables the timeout, so round tiny values up.
        let timeout = timeout.map_or(Duration::ZERO, |t| t.max(Duration::from_micros(1)));
        let value = libc::timeval {
            tv_sec: timeout.as_secs() as _,
            tv_usec: timeout.subsec_micros() as _,
        };
        let ret = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &value as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Signal end-of-stream to the peer while still allowing reads.
    pub fn shutdown_write(&self) -> io::Result<()> {
        if unsafe { libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_WR) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Whether the peer has gone away, checked without blocking.
    pub fn is_closed(&self) -> bool {
        let mut byte = 0u8;
        let ret = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                &mut byte as *mut u8 as *mut libc::c_void,
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        match ret {
            0 => true,
            n if n > 0 => false,
            _ => !matches!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ),
        }
    }
}

#[cfg(test)]
impl VsockStream {
    /// Connected pair backed by Unix sockets.
    pub fn pair() -> (Self, Self) {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        (VsockStream { fd: a.into() }, VsockStream { fd: b.into() })
    }
}

impl AsRawFd for VsockStream {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = unsafe { libc::write(self.fd.as_raw_fd(), buf.as_ptr() as *const _, buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_host_cid_is_accepted() {
        let peer = |cid| SockaddrVm::new(cid, 1024);

        assert!(is_host_peer(&peer(VMADDR_CID_HOST), SOCKADDR_VM_LEN));
        for cid in [0, 1, 3, 42, VMADDR_CID_ANY] {
            assert!(!is_host_peer(&peer(cid), SOCKADDR_VM_LEN));
        }
        assert!(!is_host_peer(&peer(VMADDR_CID_HOST), 0));
    }

    #[test]
    fn cloned_stream_is_close_on_exec() {
        let (stream, _peer) = VsockStream::pair();
        let clone = stream.try_clone().unwrap();
        let flags = unsafe { libc::fcntl(clone.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }

    #[test]
    fn read_timeout_applies_and_clears() {
        let (mut stream, mut peer) = VsockStream::pair();
        let mut byte = [0u8; 1];

        stream
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let error = stream.read(&mut byte).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);

        stream.set_read_timeout(None).unwrap();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            peer.write_all(b"x").unwrap();
        });
        assert_eq!(stream.read(&mut byte).unwrap(), 1);
        writer.join().unwrap();
    }

    #[test]
    fn detects_closed_peer() {
        let (stream, peer) = VsockStream::pair();
        assert!(!stream.is_closed());
        drop(peer);
        assert!(stream.is_closed());
    }
}
