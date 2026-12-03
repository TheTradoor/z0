//! Minimal SOCKS5 client (RFC 1928, CONNECT, no authentication) for outbound P2P through Tor or
//! another proxy (`z0d --proxy 127.0.0.1:9050`).
//!
//! Host names (including `.onion`) are sent to the proxy unresolved (address type 3), so the
//! node never asks its own DNS resolver about a peer; IP literals are sent as addresses.
//! Inbound onion services are set up in Tor itself (docs/privacy.md); z0d only listens.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

fn err(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::other(msg.into())
}

/// Split `host:port` (`[v6]:port` for IPv6 literals).
pub fn split_host_port(target: &str) -> std::io::Result<(String, u16)> {
    let (host, port) = target.rsplit_once(':').ok_or_else(|| err(format!("peer {target:?}: expected host:port")))?;
    let port: u16 = port.parse().map_err(|_| err(format!("peer {target:?}: bad port")))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(err(format!("peer {target:?}: empty host")));
    }
    Ok((host.to_string(), port))
}

/// Whether `target` names a Tor onion service (reachable only through the proxy).
pub fn is_onion(target: &str) -> bool {
    split_host_port(target).map(|(h, _)| h.to_ascii_lowercase().ends_with(".onion")).unwrap_or(false)
}

/// Open a TCP stream to `target` (`host:port`) through the SOCKS5 proxy at `proxy`.
pub fn connect(proxy: &str, target: &str, timeout: Duration) -> std::io::Result<TcpStream> {
    let (host, port) = split_host_port(target)?;
    let proxy_addr = proxy.to_socket_addrs()?.next().ok_or_else(|| err(format!("proxy {proxy:?}: no address")))?;
    let mut s = TcpStream::connect_timeout(&proxy_addr, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    handshake(&mut s, &host, port)?;
    s.set_read_timeout(None)?;
    s.set_write_timeout(None)?;
    Ok(s)
}

/// The SOCKS5 greeting and CONNECT request on an open stream to the proxy.
pub fn handshake<S: Read + Write>(s: &mut S, host: &str, port: u16) -> std::io::Result<()> {
    s.write_all(&[5, 1, 0])?;
    let mut choice = [0u8; 2];
    s.read_exact(&mut choice)?;
    if choice != [5, 0] {
        return Err(err("SOCKS5 proxy refused the no-authentication method"));
    }
    let mut req = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            req.push(1);
            req.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            req.push(4);
            req.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let name = host.as_bytes();
            if name.len() > 255 {
                return Err(err("SOCKS5: host name too long"));
            }
            req.push(3);
            req.push(name.len() as u8);
            req.extend_from_slice(name);
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    if head[0] != 5 {
        return Err(err("SOCKS5: bad reply version"));
    }
    if head[1] != 0 {
        let why = match head[1] {
            1 => "general failure",
            2 => "not allowed by ruleset",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "unknown error",
        };
        return Err(err(format!("SOCKS5 proxy: {why} (code {})", head[1])));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n)?;
            n[0] as usize
        }
        _ => return Err(err("SOCKS5: bad bound address type")),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn host_port_and_onion() {
        assert_eq!(split_host_port("1.2.3.4:9931").unwrap(), ("1.2.3.4".into(), 9931));
        assert_eq!(split_host_port("[::1]:9931").unwrap(), ("::1".into(), 9931));
        assert!(split_host_port("nohost").is_err());
        assert!(is_onion("abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:9931"));
        assert!(!is_onion("example.org:9931"));
    }

    /// A one-shot fake SOCKS5 server: the request must carry the unresolved name.
    #[test]
    fn connect_sends_the_unresolved_onion_name() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = l.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).unwrap();
            assert_eq!(g, [5, 1, 0]);
            s.write_all(&[5, 0]).unwrap();
            let mut h = [0u8; 5];
            s.read_exact(&mut h).unwrap();
            assert_eq!(&h[..4], &[5, 1, 0, 3]);
            let mut name = vec![0u8; h[4] as usize + 2];
            s.read_exact(&mut name).unwrap();
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            s.write_all(b"tunnel").unwrap();
            name
        });
        let mut s = connect(&proxy, "peer.onion:9931", Duration::from_secs(5)).unwrap();
        let mut buf = [0u8; 6];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"tunnel");
        let name = server.join().unwrap();
        assert_eq!(&name[..name.len() - 2], b"peer.onion");
        assert_eq!(&name[name.len() - 2..], &9931u16.to_be_bytes());
    }

    #[test]
    fn proxy_errors_are_reported() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).unwrap();
            s.write_all(&[5, 0]).unwrap();
            let mut h = [0u8; 10];
            s.read_exact(&mut h).unwrap();
            s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        let e = connect(&proxy, "10.0.0.1:9931", Duration::from_secs(5)).unwrap_err().to_string();
        assert!(e.contains("host unreachable"), "{e}");
    }
}
