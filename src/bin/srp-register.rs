//! srp-register: register one host and one service by SRP, and keep it registered until killed.
//!
//! For the registrar's gate and for any Linux box that wants a name. No Thread: the server and the
//! addresses are given. The key lives in a file, so the same name stays ours across runs (first come
//! first served); a new key file asking for a taken name gets a conflict.
//!
//! srp-register --host NAME --addr ADDR [--addr ADDR] --service _x._tcp --instance NAME --port N
//!              --key FILE [--txt k=v]... [--server [2001:1::3]:53] [--lease SECS] [--once]
//! --once: exit 0 after the first accepted update, 1 on failure (for tests).

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::time::Duration;

use srp_registrar::{now, OsRng, ANYCAST};
use rs_thread_core::crypto::ecdsa::SecretKey;
use rs_thread_core::crypto::SoftCrypto;
use rs_thread_dns::rdata::TxtEntry;
use rs_thread_dns::srp::{ServiceConfig, SrpClient, SrpContext, SrpEnv, SrpEvent, MAX_HOST_ADDRS};

struct Ctx {
    sock: UdpSocket,
    key_file: String,
    last: Option<SrpEvent>,
}

impl SrpContext for Ctx {
    fn send(&mut self, server: SocketAddrV6, payload: &[u8]) -> rs_thread_core::Result<()> {
        self.sock.send_to(payload, server).map(|_| ()).map_err(|_| rs_thread_core::Error::Drop)
    }
    fn event(&mut self, e: SrpEvent) {
        eprintln!("srp: {e:?}");
        self.last = Some(e);
    }
    fn auto_addresses(&mut self, _out: &mut heapless::Vec<Ipv6Addr, MAX_HOST_ADDRS>) {}
    fn ml_eid(&mut self) -> Ipv6Addr {
        Ipv6Addr::UNSPECIFIED
    }
    fn load_key(&mut self) -> Option<SecretKey> {
        let b = std::fs::read(&self.key_file).ok()?;
        Some(SecretKey(b.try_into().ok()?))
    }
    fn store_key(&mut self, key: &SecretKey) {
        use std::os::unix::fs::OpenOptionsExt;
        let f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&self.key_file);
        if let Err(e) = f.and_then(|mut f| std::io::Write::write_all(&mut f, &key.0)) {
            eprintln!("store key {}: {e}", self.key_file);
        }
    }
}

fn main() {
    let (mut host, mut service, mut instance, mut key) = (None, None, None, None);
    let (mut addrs, mut txt) = (Vec::<Ipv6Addr>::new(), Vec::<String>::new());
    let mut port = 0u16;
    let mut lease = 120u32;
    let mut once = false;
    let mut server = SocketAddrV6::new(ANYCAST, 53, 0, 0);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut v = || args.next().unwrap_or_else(|| panic!("{a} needs a value"));
        match a.as_str() {
            "--host" => host = Some(v()),
            "--addr" => addrs.push(v().parse().expect("--addr: IPv6 address")),
            "--service" => service = Some(v()),
            "--instance" => instance = Some(v()),
            "--port" => port = v().parse().expect("--port"),
            "--key" => key = Some(v()),
            "--txt" => txt.push(v()),
            "--lease" => lease = v().parse().expect("--lease"),
            "--server" => match v().parse::<SocketAddr>().expect("--server [addr]:port") {
                SocketAddr::V6(s) => server = s,
                SocketAddr::V4(_) => panic!("--server: IPv6 only"),
            },
            "--once" => once = true,
            _ => panic!("unknown argument {a}; see the top of srp-register.rs"),
        }
    }
    let (host, service, instance, key) = (
        host.expect("--host"),
        service.expect("--service"),
        instance.expect("--instance"),
        key.expect("--key"),
    );
    assert!(!addrs.is_empty(), "--addr");

    let sock = UdpSocket::bind("[::]:0").expect("udp socket");
    sock.set_read_timeout(Some(Duration::from_millis(250))).unwrap();
    let mut ctx = Ctx { sock: sock.try_clone().unwrap(), key_file: key, last: None };
    let (mut rng, crypto) = (OsRng, SoftCrypto);
    let mut c: SrpClient<4> = SrpClient::new();
    c.set_lease_interval(lease);
    {
        let mut env = SrpEnv { now: now(), rng: &mut rng, crypto: &crypto, ctx: &mut ctx };
        c.set_host_name(&mut env, &host).expect("host name");
        c.set_host_addresses(&mut env, &addrs).expect("addresses");
        let mut svc = ServiceConfig::new(&service, &instance, port).expect("service");
        let kv: Vec<(&str, Option<&str>)> = txt.iter().map(|t| match t.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (t.as_str(), None),
        }).collect();
        let entries: Vec<TxtEntry> = kv
            .iter()
            .map(|(k, v)| TxtEntry { key: k.as_bytes(), value: v.map(str::as_bytes) })
            .collect();
        if !entries.is_empty() {
            svc.set_txt_entries(&entries).expect("txt");
        }
        c.add_service(&mut env, svc).expect("add service");
        c.start(&mut env, server).expect("start");
    }
    eprintln!("registering {host} {addrs:?} {instance}.{service} port {port} at {server}");

    let mut buf = [0u8; 1500];
    loop {
        let got = match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V6(from))) => Some((n, from)),
            _ => None,
        };
        let mut env = SrpEnv { now: now(), rng: &mut rng, crypto: &crypto, ctx: &mut ctx };
        if let Some((n, from)) = got {
            c.handle_datagram(&mut env, from, &buf[..n]);
        }
        c.poll(&mut env);
        if once {
            match ctx.last.take() {
                Some(SrpEvent::Registered { .. }) => std::process::exit(0),
                Some(SrpEvent::Failed(_)) => std::process::exit(1),
                _ => {}
            }
        }
    }
}
