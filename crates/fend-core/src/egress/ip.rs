//! Which addresses the proxy may connect to on behalf of a guest.
//!
//! The proxy runs on the host, so without these checks a name that resolves to
//! `127.0.0.1` or `169.254.169.254` would hand the guest the host's own
//! services or its cloud credentials.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whether `ip` is an ordinary, globally routable unicast address.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let non_public = match ip.octets() {
        // "This network", private, loopback.
        [0 | 10 | 127, ..] => true,
        // Carrier-grade NAT, 100.64.0.0/10.
        [100, b, ..] => b & 0xc0 == 64,
        // Link-local, including cloud metadata.
        [169, 254, ..] => true,
        [172, b, ..] => b & 0xf0 == 16,
        // Protocol assignments, documentation, 6to4 relays, private.
        [192, 0, 0 | 2, _] | [192, 88, 99, _] | [192, 168, ..] => true,
        // Benchmarking, 198.18.0.0/15, and documentation.
        [198, 18 | 19, ..] | [198, 51, 100, _] | [203, 0, 113, _] => true,
        // Multicast, reserved and broadcast.
        [224..=255, ..] => true,
        _ => false,
    };
    !non_public
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(embedded) = embedded_ipv4(ip) {
        return is_public_ipv4(embedded);
    }
    let segments = ip.segments();
    // Only 2000::/3 is assigned for global unicast. This leaves out loopback,
    // unspecified, unique local, link-local, site-local and multicast.
    let is_global_unicast = segments[0] & 0xe000 == 0x2000;
    let is_special = match segments {
        // Protocol assignments, including Teredo tunnels to arbitrary IPv4.
        [0x2001, 0..=0x01ff, ..] => true,
        // Documentation.
        [0x2001, 0x0db8, ..] | [0x3fff, 0..=0x0fff, ..] => true,
        // 6to4 tunnels to arbitrary IPv4.
        [0x2002, ..] => true,
        _ => false,
    };
    is_global_unicast && !is_special
}

/// The IPv4 address that IPv4-mapped (`::ffff:0:0/96`) and NAT64
/// (`64:ff9b::/96`) addresses stand for.
fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    match ip.segments() {
        [0, 0, 0, 0, 0, 0xffff, ..] | [0x64, 0xff9b, 0, 0, 0, 0, ..] => {
            let [.., a, b, c, d] = ip.octets();
            Some(Ipv4Addr::new(a, b, c, d))
        }
        _ => None,
    }
}

/// Addresses that `allow_private_ips` opens up: RFC 1918, carrier-grade NAT and
/// IPv6 unique local, except for metadata services living in those ranges.
pub(super) fn is_private_network_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => match ip.octets() {
            // Alibaba Cloud metadata.
            [100, 100, 100, 200] => false,
            [10, ..] | [192, 168, ..] => true,
            [172, b, ..] => b & 0xf0 == 16,
            [100, b, ..] => b & 0xc0 == 64,
            _ => false,
        },
        IpAddr::V6(ip) => match embedded_ipv4(ip) {
            Some(embedded) => is_private_network_ip(embedded.into()),
            None => {
                let segments = ip.segments();
                let is_metadata = matches!(
                    segments,
                    // AWS and Google Cloud.
                    [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
                        | [0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254]
                );
                segments[0] & 0xfe00 == 0xfc00 && !is_metadata
            }
        },
    }
}

/// Loopback in any spelling. Only tests may connect there.
pub(super) fn is_loopback_ip(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn public_addresses() {
        for text in [
            "8.8.8.8",
            "1.1.1.1",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.1",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.1",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a00:1450::1",
            "::ffff:8.8.8.8",
            "64:ff9b::8.8.8.8",
        ] {
            assert!(is_public_ip(ip(text)), "{text}");
        }
    }

    #[test]
    fn non_public_addresses() {
        for text in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.0.1",
            "192.168.255.255",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::8.8.8.8",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
            "::ffff:0.0.0.0",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "2002:a9fe:a9fe::1",
            "3fff::1",
            "5f00::1",
            "fc00::1",
            "fd00:ec2::254",
            "fdff:ffff::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "ff02::1",
            "ff0e::1",
        ] {
            assert!(!is_public_ip(ip(text)), "{text}");
        }
    }

    #[test]
    fn private_networks_exclude_loopback_and_metadata() {
        for text in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "fd12:3456::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_private_network_ip(ip(text)), "{text}");
            assert!(!is_public_ip(ip(text)), "{text}");
        }
        for text in [
            "8.8.8.8",
            "127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "100.100.100.200",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "fd20:ce::254",
            "::ffff:169.254.169.254",
        ] {
            assert!(!is_private_network_ip(ip(text)), "{text}");
        }
        assert!(is_loopback_ip(ip("::ffff:127.0.0.1")));
        assert!(is_loopback_ip(ip("::1")));
        assert!(!is_loopback_ip(ip("169.254.169.254")));
    }
}
