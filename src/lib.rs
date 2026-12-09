//! Shared bits of the registrar and the client: time, randomness, prefixes.

use std::io::Read;
use std::net::Ipv6Addr;
use std::sync::OnceLock;

use rs_thread_core::time::Instant;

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

/// A dotted name from wire-format labels, without the trailing dot.
pub fn dotted(labels: impl Iterator<Item = impl AsRef<[u8]>>) -> String {
    labels
        .map(|l| String::from_utf8_lossy(l.as_ref()).into_owned())
        .collect::<Vec<_>>()
        .join(".")
}

/// TXT rdata (length-prefixed strings) as separate strings.
pub fn txt_strings(mut txt: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some((&n, rest)) = txt.split_first() {
        let n = (n as usize).min(rest.len());
        out.push(rest[..n].to_vec());
        txt = &rest[n..];
    }
    out
}
