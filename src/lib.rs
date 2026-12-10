//! Shared bits of the registrar and the client: time, randomness, prefixes.

use std::io::Read;
use std::net::Ipv6Addr;
use std::sync::OnceLock;

use rs_thread_core::time::Instant;

pub mod proxy;
pub mod registrar;

/// RFC 9665 §10.5: the SRP anycast address used when no registrar is configured.
pub const ANYCAST: Ipv6Addr = Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 3);

/// An IPv6 prefix, e.g. `fc00::/7`.
#[derive(Clone, Copy, Debug)]
pub struct Prefix(pub Ipv6Addr, pub u32);

impl std::str::FromStr for Prefix {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (a, l) = s.split_once('/').ok_or("prefix needs /len")?;
        let a: Ipv6Addr = a.parse().map_err(|e| format!("{a}: {e}"))?;
        let l: u32 = l.parse().map_err(|e| format!("{l}: {e}"))?;
        if l > 128 {
            return Err("prefix length > 128".into());
        }
        Ok(Prefix(a, l))
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.0, self.1)
    }
}

impl Prefix {
    pub fn contains(&self, a: &Ipv6Addr) -> bool {
        let mask = if self.1 == 0 { 0 } else { u128::MAX << (128 - self.1) };
        (u128::from(*a) & mask) == (u128::from(self.0) & mask)
    }
}

/// Monotonic time since the process started, in rs-thread's clock.
pub fn now() -> Instant {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    Instant::from_millis(start.elapsed().as_millis() as u64)
}

/// The kernel's random source.
pub struct OsRng;

impl rand_core::TryRng for OsRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(dst))
            .expect("/dev/urandom");
        Ok(())
    }
}

impl rand_core::TryCryptoRng for OsRng {}

/// The saved state: `SRPR1`, the save time (Unix seconds), then per host its remaining lease, the length
/// and the bytes of its last accepted update. All big-endian.
pub fn encode_state(saved_at: u64, entries: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"SRPR1".to_vec();
    out.extend(saved_at.to_be_bytes());
    for (left, m) in entries {
        out.extend(left.to_be_bytes());
        out.extend((m.len() as u16).to_be_bytes());
        out.extend(m);
    }
    out
}

pub fn decode_state(b: &[u8]) -> Option<(u64, Vec<(u32, Vec<u8>)>)> {
    let mut b = b.strip_prefix(b"SRPR1")?;
    let (at, rest) = b.split_first_chunk::<8>()?;
    b = rest;
    let mut out = Vec::new();
    while !b.is_empty() {
        let (left, rest) = b.split_first_chunk::<4>()?;
        let (len, rest) = rest.split_first_chunk::<2>()?;
        let (m, rest) = rest.split_at_checked(u16::from_be_bytes(*len) as usize)?;
        out.push((u32::from_be_bytes(*left), m.to_vec()));
        b = rest;
    }
    Some((u64::from_be_bytes(*at), out))
}

/// A dotted name from wire-format labels, without the trailing dot.
pub fn dotted(labels: impl Iterator<Item = impl AsRef<[u8]>>) -> String {
    labels
        .map(|l| String::from_utf8_lossy(l.as_ref()).into_owned())
        .collect::<Vec<_>>()
        .join(".")
}

/// TXT rdata (length-prefixed strings) as separate strings, without empty ones. An empty TXT record is one
/// zero-length string on the wire (RFC 6763 §6.1); avahi rejects zero-length strings ("Invalid record").
pub fn txt_strings(mut txt: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some((&n, rest)) = txt.split_first() {
        let n = (n as usize).min(rest.len());
        if n > 0 {
            out.push(rest[..n].to_vec());
        }
        txt = &rest[n..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_empty_record_is_no_strings() {
        assert!(txt_strings(&[0]).is_empty());
        assert_eq!(txt_strings(b"\x03a=b\x00\x01c"), vec![b"a=b".to_vec(), b"c".to_vec()]);
    }

    #[test]
    fn state_round_trip() {
        let e = vec![(7200, b"abc".to_vec()), (5, Vec::new())];
        assert_eq!(decode_state(&encode_state(99, &e)), Some((99, e)));
        assert_eq!(decode_state(b"SRPR1\0\0\0\0\0\0\0\x01\0\0\0\x05\0\x09ab"), None);
    }

    #[test]
    fn prefix_contains() {
        let p: Prefix = "fd12:3456:789a::/48".parse().unwrap();
        assert!(p.contains(&"fd12:3456:789a:1::5".parse().unwrap()));
        assert!(!p.contains(&"fd12:3456:789b::5".parse().unwrap()));
        let all: Prefix = "::/0".parse().unwrap();
        assert!(all.contains(&"2001:db8::1".parse().unwrap()));
    }
}
