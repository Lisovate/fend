//! Turning an allowed host into a connection to a permitted address.
//!
//! The name is resolved exactly once, and the connection goes to one of the
//! addresses that were checked. Resolving again when connecting would let a DNS
//! server give a harmless answer first and `127.0.0.1` second.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use super::ip::{is_loopback_ip, is_private_network_ip, is_public_ip};
use crate::policy::Host;

/// Time to connect, shared by all addresses of a host.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Which addresses besides public ones may be connected to.
#[derive(Clone, Copy, Default)]
pub(super) struct AddressRules {
    pub(super) allow_private: bool,
    pub(super) allow_loopback: bool,
}

impl AddressRules {
    fn permit(self, ip: IpAddr) -> bool {
        is_public_ip(ip)
            || (self.allow_private && is_private_network_ip(ip))
            || (self.allow_loopback && is_loopback_ip(ip))
    }

    /// One forbidden address condemns them all: an honest name does not mix
    /// public and internal addresses.
    fn find_forbidden(self, addresses: &[SocketAddr]) -> Option<IpAddr> {
        addresses
            .iter()
            .map(SocketAddr::ip)
            .find(|ip| !self.permit(*ip))
    }
}

pub(super) enum DialError {
    Forbidden(IpAddr),
    Resolve(io::Error),
    Connect(io::Error),
}

pub(super) fn dial(host: &Host, port: u16, rules: AddressRules) -> Result<TcpStream, DialError> {
    let addresses = resolve(host, port).map_err(DialError::Resolve)?;
    if let Some(ip) = rules.find_forbidden(&addresses) {
        return Err(DialError::Forbidden(ip));
    }
    connect(&addresses).map_err(DialError::Connect)
}

fn resolve(host: &Host, port: u16) -> io::Result<Vec<SocketAddr>> {
    match host {
        Host::Ip(ip) => Ok(vec![SocketAddr::new(*ip, port)]),
        Host::Name(name) => Ok((name.as_str(), port).to_socket_addrs()?.collect()),
    }
}

fn connect(addresses: &[SocketAddr]) -> io::Result<TcpStream> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "host has no addresses");
    for (index, address) in addresses.iter().enumerate() {
        // Leave time for the others, in case this one never answers.
        let remaining = deadline.saturating_duration_since(Instant::now());
        let share = remaining / (addresses.len() - index) as u32;
        if share.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(address, share) {
            Ok(stream) => {
                // Only a latency optimization.
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn addresses(texts: &[&str]) -> Vec<SocketAddr> {
        texts
            .iter()
            .map(|text| SocketAddr::new(text.parse().unwrap(), 443))
            .collect()
    }

    #[test]
    fn every_address_must_be_permitted() {
        let forbidden = |rules: AddressRules, texts: &[&str]| {
            rules
                .find_forbidden(&addresses(texts))
                .map(|ip| ip.to_string())
        };
        let strict = AddressRules::default();
        assert_eq!(forbidden(strict, &["1.1.1.1", "2606:4700::1"]), None);
        for bad in ["10.0.0.1", "127.0.0.1", "169.254.169.254", "::1"] {
            let mixed = ["1.1.1.1", bad, "8.8.8.8"];
            assert_eq!(forbidden(strict, &mixed), Some(bad.to_string()));
        }

        let private = AddressRules {
            allow_private: true,
            ..strict
        };
        assert_eq!(forbidden(private, &["10.0.0.1", "1.1.1.1"]), None);
        for bad in ["127.0.0.1", "169.254.169.254", "::1"] {
            assert_eq!(forbidden(private, &[bad]), Some(bad.to_string()));
        }

        let loopback = AddressRules {
            allow_loopback: true,
            ..strict
        };
        assert_eq!(forbidden(loopback, &["127.0.0.1", "::1"]), None);
        assert!(forbidden(loopback, &["10.0.0.1"]).is_some());
    }

    #[test]
    fn connecting_moves_on_to_the_next_address() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap();
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let stream = connect(&[closed, open]).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), open);
        assert!(connect(&[closed]).is_err());
        assert!(connect(&[]).is_err());
    }
}
