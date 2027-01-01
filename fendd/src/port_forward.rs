use crate::auth;
use crate::protocol::VSOCK_PORT_FORWARD;
use crate::server::{self, ConnectionLimit, MAX_CONCURRENT_CONNECTIONS};
use crate::vsock::VsockStream;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};

static FORWARD_CONNECTIONS: ConnectionLimit = ConnectionLimit::new(MAX_CONCURRENT_CONNECTIONS);

/// Start the port-forward listener on vsock port 1026.
/// Each connection sends the auth token and a big-endian u16 port, then is
/// relayed to that port on the guest's loopback interface.
pub fn start() {
    server::start_background(
        VSOCK_PORT_FORWARD,
        "port forward",
        &FORWARD_CONNECTIONS,
        |conn, _guard| handle_forward(conn),
    );
}

fn handle_forward(mut vsock: VsockStream) {
    let port = match read_target_port(&mut vsock) {
        Ok(port) => port,
        Err(e) => {
            eprintln!("fendd: port forward handshake failed: {}", e);
            return;
        }
    };

    eprintln!("fendd: forwarding to localhost:{}", port);

    let result = TcpStream::connect(("127.0.0.1", port)).and_then(|tcp| relay(vsock, tcp));
    if let Err(e) = result {
        eprintln!("fendd: forward to port {} failed: {}", port, e);
    }
}

fn read_target_port(vsock: &mut VsockStream) -> io::Result<u16> {
    vsock.set_read_timeout(Some(auth::HANDSHAKE_TIMEOUT))?;
    let port = auth::verify_raw_auth(vsock)?;
    vsock.set_read_timeout(None)?;
    Ok(port)
}

/// Relay data in both directions, propagating end-of-stream each way.
pub fn relay(mut vsock_read: VsockStream, mut tcp_write: TcpStream) -> io::Result<()> {
    let mut vsock_write = vsock_read.try_clone()?;
    let mut tcp_read = tcp_write.try_clone()?;

    let to_vsock = std::thread::spawn(move || {
        copy(&mut tcp_read, &mut vsock_write);
        vsock_write.shutdown_write().ok();
    });

    copy(&mut vsock_read, &mut tcp_write);
    tcp_write.shutdown(Shutdown::Write).ok();

    to_vsock.join().ok();
    Ok(())
}

/// Copy until end-of-stream or an error on either side.
fn copy(reader: &mut impl Read, writer: &mut impl Write) {
    let mut buf = [0u8; 16384];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn relay_forwards_data_and_guest_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut service, _) = listener.accept().unwrap();
        let (mut host, guest) = VsockStream::pair();
        let relay = std::thread::spawn(move || super::relay(guest, tcp).unwrap());

        host.write_all(b"ping").unwrap();
        let mut request = [0u8; 4];
        service.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");

        service.write_all(b"pong").unwrap();
        drop(service);

        // The host must see EOF while its own side of the connection is open.
        let mut response = Vec::new();
        host.read_to_end(&mut response).unwrap();
        assert_eq!(response, b"pong");

        drop(host);
        relay.join().unwrap();
    }
}
