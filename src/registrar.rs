//! The registrar without I/O. Datagrams, mDNS answers and clock ticks go in; what to send, publish, browse,
//! run and save comes out as [`Action`]s. The SRP rules (SIG(0), first come first served, leases) are
//! rs-thread's `SrpServer`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddrV6;

use rs_thread_core::crypto::SoftCrypto;
use rs_thread_core::time::Instant;
use rs_thread_dns::srp::server::{LeaseConfig, SrpServer};
use rs_thread_dns::wire::rtype;

use crate::{dotted, proxy, txt_strings, Prefix};

pub type Server = SrpServer<128, 512, 16>;

/// What is published for one host. Compared to decide whether it changed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HostView {
    pub addresses: Vec<String>,
    pub services: Vec<ServiceView>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct ServiceView {
    pub instance: String,
    pub stype: String,
    pub sub_types: Vec<String>,
    pub port: u16,
    pub txt: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq)]
pub enum Action {
    Send { to: SocketAddrV6, data: Vec<u8> },
    Publish { host: String, view: HostView },
    Unpublish { host: String },
    /// Run the hook: `op` is add or del; the line is instance, type, host, address, port.
    Hook { op: &'static str, line: [String; 5] },
    /// Ask mDNS for `name` (avahi's escaped text form) and `rtype`, then call [`Registrar::mdns_answer`].
    Browse { id: u64, name: String, rtype: u16 },
    /// Store these, replay them with [`Registrar::restore`] after a restart: (remaining lease s, message).
    Save(Vec<(u32, Vec<u8>)>),
}

pub struct Config {
    pub allow: Vec<Prefix>,
    pub max_lease: u32,
    pub proxy: bool,
}

struct Pending {
    to: SocketAddrV6,
    query: Vec<u8>,
    own: Vec<Vec<u8>>,
}

pub struct Registrar {
    cfg: Config,
    srv: Box<Server>,
    /// The last accepted update of each live host: what a restart replays.
    msgs: BTreeMap<String, Vec<u8>>,
    published: BTreeMap<String, HostView>,
    hooked: BTreeSet<[String; 5]>,
    pending: BTreeMap<u64, Pending>,
    next_id: u64,
}

impl Registrar {
    pub fn new(cfg: Config) -> Self {
        let mut srv: Box<Server> = Box::new(Server::new());
        let lc = LeaseConfig { min_lease: 30, max_lease: cfg.max_lease, min_key_lease: 30, max_key_lease: 189 * 3600 };
        assert!(srv.set_lease_config(lc));
        Self { cfg, srv, msgs: BTreeMap::new(), published: BTreeMap::new(), hooked: BTreeSet::new(), pending: BTreeMap::new(), next_id: 0 }
    }

    /// Replay saved updates whose lease is still running `elapsed` seconds after they were saved. A
    /// replayed host gets its full lease again: it may outlive its client by one lease.
    pub fn restore(&mut self, now: Instant, saved: Vec<(u32, Vec<u8>)>, elapsed: u64) -> Vec<Action> {
        for (_, msg) in saved.into_iter().filter(|(left, _)| u64::from(*left) > elapsed) {
            self.update(now, &msg);
        }
        self.sync(now, true)
    }

    pub fn datagram(&mut self, now: Instant, from: SocketAddrV6, data: &[u8]) -> Vec<Action> {
        if !self.cfg.allow.iter().any(|p| p.contains(from.ip())) {
            return Vec::new();
        }
        if let Some((len, committed, out)) = self.update(now, data) {
            let mut a = self.sync(now, committed);
            if len > 0 {
                a.insert(0, Action::Send { to: from, data: out[..len].to_vec() });
            }
            return a;
        }
        let mut out = [0u8; 1500];
        let Some(len) = self.srv.handle_query(now, data, &mut out).filter(|l| *l > 0) else { return Vec::new() };
        let own = &out[..len];
        // Ours answers it, except browsing (PTR): there the LAN's instances count too.
        let q = proxy::question(data).filter(|q| self.cfg.proxy && (q.qtype == rtype::PTR || proxy::answer_count(own) == 0));
        let Some(q) = q else { return vec![Action::Send { to: from, data: own.to_vec() }] };
        let id = self.next_id;
        self.next_id += 1;
        self.pending.insert(id, Pending { to: from, query: data.to_vec(), own: proxy::own_ptr_rdata(own) });
        vec![Action::Browse { id, name: proxy::avahi_name(&q.labels), rtype: q.qtype }]
    }

    /// What mDNS found for [`Action::Browse`] `id`: (type, rdata) as avahi reports them.
    pub fn mdns_answer(&mut self, id: u64, found: &[(u16, Vec<u8>)]) -> Vec<Action> {
        let Some(p) = self.pending.remove(&id) else { return Vec::new() };
        let Some(q) = proxy::question(&p.query) else { return Vec::new() };
        let mut records: Vec<(u16, Vec<u8>)> = p.own.into_iter().map(|r| (rtype::PTR, r)).collect();
        for (rt, rdata) in found {
            if let Some(r) = proxy::rename_rdata(*rt, rdata).map(|r| (*rt, r)) {
                if !records.contains(&r) {
                    records.push(r);
                }
            }
        }
        vec![Action::Send { to: p.to, data: proxy::answer(&p.query, &q, &records) }]
    }

    /// Expire leases. Call every few seconds.
    pub fn tick(&mut self, now: Instant) -> Vec<Action> {
        self.srv.poll(now);
        self.sync(now, false)
    }

    /// avahi lost what it had (restart): publish everything again.
    pub fn mdns_restarted(&mut self) {
        self.published.clear();
    }

    /// Apply an UPDATE; `None` if `msg` is not one. On commit, the message becomes the replay record of the
    /// host it changed.
    fn update(&mut self, now: Instant, msg: &[u8]) -> Option<(usize, bool, [u8; 1500])> {
        let before = snapshot(&self.srv);
        let mut out = [0u8; 1500];
        let r = self.srv.handle_message(now, msg, &SoftCrypto, &mut out)?;
        if r.committed {
            for (host, v) in snapshot(&self.srv) {
                if before.get(&host) != Some(&v) || !self.msgs.contains_key(&host) {
                    self.msgs.insert(host, msg.to_vec());
                }
            }
        }
        Some((r.len, r.committed, out))
    }

    /// Bring avahi, the hook and the saved state in line with the server.
    fn sync(&mut self, now: Instant, save: bool) -> Vec<Action> {
        let mut a = Vec::new();
        let want = snapshot(&self.srv);
        let save = save || want.keys().ne(self.published.keys());
        for host in self.published.keys().filter(|h| !want.contains_key(*h)) {
            a.push(Action::Unpublish { host: host.clone() });
        }
        for (host, v) in &want {
            if self.published.get(host) != Some(v) {
                a.push(Action::Publish { host: host.clone(), view: v.clone() });
            }
        }
        self.published = want.clone();

        let hooks = hook_lines(&want);
        for l in self.hooked.difference(&hooks) {
            a.push(Action::Hook { op: "del", line: l.clone() });
        }
        for l in hooks.difference(&self.hooked) {
            a.push(Action::Hook { op: "add", line: l.clone() });
        }
        self.hooked = hooks;

        self.msgs.retain(|h, _| want.contains_key(h));
        if save {
            let left: BTreeMap<String, u32> = self
                .srv
                .hosts()
                .filter(|h| !h.is_deleted())
                .map(|h| (String::from_utf8_lossy(h.label()).into_owned(), h.remaining_lease(now)))
                .collect();
            a.push(Action::Save(self.msgs.iter().map(|(h, m)| (left.get(h).copied().unwrap_or(0), m.clone())).collect()));
        }
        a
    }
}

/// Every live registration, by host label.
fn snapshot(srv: &Server) -> BTreeMap<String, HostView> {
    let mut out = BTreeMap::new();
    for h in srv.hosts().filter(|h| !h.is_deleted()) {
        let mut services: Vec<ServiceView> = srv
            .services_of(h)
            .filter(|s| !s.deleted)
            .map(|s| ServiceView {
                instance: String::from_utf8_lossy(s.instance_label()).into_owned(),
                // service_name: _type._proto.<domain>; keep the first two labels.
                stype: dotted(s.service_name.labels().take(2)),
                sub_types: (0..s.sub_types.len()).map(|i| String::from_utf8_lossy(s.sub_type_label(i)).into_owned()).collect(),
                port: s.port,
                txt: txt_strings(&s.txt),
            })
            .collect();
        services.sort();
        let addresses = h.addresses.iter().map(|a| a.to_string()).collect();
        out.insert(String::from_utf8_lossy(h.label()).into_owned(), HostView { addresses, services });
    }
    out
}

/// One line per (instance, type, host, address, port) for the hook.
fn hook_lines(m: &BTreeMap<String, HostView>) -> BTreeSet<[String; 5]> {
    let mut out = BTreeSet::new();
    for (host, v) in m {
        for s in &v.services {
            let addr = v.addresses.first().cloned().unwrap_or_default();
            out.insert([s.instance.clone(), s.stype.clone(), host.clone(), addr, s.port.to_string()]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OsRng;
    use rs_thread_core::crypto::ecdsa::SecretKey;
    use rs_thread_dns::srp::{ServiceConfig, SrpClient, SrpContext, SrpEnv, SrpEvent, MAX_HOST_ADDRS};
    use std::net::Ipv6Addr;

    #[derive(Default)]
    struct Ctx {
        sent: Vec<Vec<u8>>,
        key: Option<SecretKey>,
    }

    impl SrpContext for Ctx {
        fn send(&mut self, _: SocketAddrV6, p: &[u8]) -> rs_thread_core::Result<()> {
            self.sent.push(p.to_vec());
            Ok(())
        }
        fn event(&mut self, _: SrpEvent) {}
        fn auto_addresses(&mut self, _: &mut heapless::Vec<Ipv6Addr, MAX_HOST_ADDRS>) {}
        fn ml_eid(&mut self) -> Ipv6Addr {
            Ipv6Addr::UNSPECIFIED
        }
        fn load_key(&mut self) -> Option<SecretKey> {
            self.key.clone()
        }
        fn store_key(&mut self, k: &SecretKey) {
            self.key = Some(k.clone());
        }
    }

    const FROM: &str = "[fd00::5]:5353";

    fn t(s: u64) -> Instant {
        Instant::from_millis(s * 1000)
    }

    fn reg() -> Registrar {
        Registrar::new(Config { allow: vec!["fc00::/7".parse().unwrap()], max_lease: 97200, proxy: true })
    }

    /// An SRP update for host `printer` with one `_ipp._tcp` service.
    fn update(lease: u32) -> Vec<u8> {
        let (mut rng, mut ctx) = (OsRng, Ctx::default());
        let mut c: SrpClient<4> = SrpClient::new();
        c.set_lease_interval(lease);
        let mut env = SrpEnv { now: t(1), rng: &mut rng, crypto: &SoftCrypto, ctx: &mut ctx };
        c.set_host_name(&mut env, "printer").unwrap();
        c.set_host_addresses(&mut env, &["fd00::5".parse().unwrap()]).unwrap();
        c.add_service(&mut env, ServiceConfig::new("_ipp._tcp", "office", 631).unwrap()).unwrap();
        c.start(&mut env, FROM.parse().unwrap()).unwrap();
        // The first update goes out after a random delay.
        let mut env = SrpEnv { now: t(60), rng: &mut rng, crypto: &SoftCrypto, ctx: &mut ctx };
        c.poll(&mut env);
        ctx.sent.pop().expect("an update")
    }

    fn saved(a: &[Action]) -> Vec<(u32, Vec<u8>)> {
        a.iter().find_map(|a| if let Action::Save(s) = a { Some(s.clone()) } else { None }).expect("save")
    }

    #[test]
    fn register_publish_save_restore() {
        let mut r = reg();
        let a = r.datagram(t(2), FROM.parse().unwrap(), &update(7200));
        assert!(matches!(&a[0], Action::Send { .. }));
        assert!(a.iter().any(|a| matches!(a, Action::Publish { host, .. } if host == "printer")));
        assert!(a.iter().any(|a| matches!(a, Action::Hook { op: "add", .. })));
        let s = saved(&a);
        assert_eq!(s.len(), 1);
        assert!(s[0].0 > 7000);

        // After a restart within the lease: back, published again.
        let mut r2 = reg();
        let a = r2.restore(t(1), s.clone(), 60);
        assert!(a.iter().any(|a| matches!(a, Action::Publish { host, .. } if host == "printer")));
        // After the lease ran out: gone.
        let mut r3 = reg();
        assert!(!r3.restore(t(1), s, 8000).iter().any(|a| matches!(a, Action::Publish { .. })));
    }

    #[test]
    fn outside_allow_is_ignored() {
        let mut r = reg();
        assert!(r.datagram(t(2), "[2001:db8::5]:5353".parse().unwrap(), &update(7200)).is_empty());
    }

    #[test]
    fn browse_merges_own_and_lan() {
        let mut r = reg();
        r.datagram(t(2), FROM.parse().unwrap(), &update(7200));
        let q = proxy::tests::query("_ipp._tcp.default.service.arpa", rtype::PTR);
        let a = r.datagram(t(3), FROM.parse().unwrap(), &q);
        let [Action::Browse { id, name, rtype: rtype::PTR }] = &a[..] else { panic!("{a:?}") };
        assert_eq!(name, "_ipp._tcp.local");
        let lan = b"\x03lan\x04_ipp\x04_tcp\x05local\x00".to_vec();
        let a = r.mdns_answer(*id, &[(rtype::PTR, lan)]);
        let [Action::Send { data, .. }] = &a[..] else { panic!("{a:?}") };
        assert_eq!(proxy::answer_count(data), 2);
    }

    #[test]
    fn own_host_answered_without_mdns() {
        let mut r = reg();
        r.datagram(t(2), FROM.parse().unwrap(), &update(7200));
        let q = proxy::tests::query("printer.default.service.arpa", rtype::AAAA);
        let a = r.datagram(t(3), FROM.parse().unwrap(), &q);
        assert!(matches!(&a[..], [Action::Send { .. }]), "{a:?}");
        let q = proxy::tests::query("other.default.service.arpa", rtype::AAAA);
        assert!(matches!(&r.datagram(t(3), FROM.parse().unwrap(), &q)[..], [Action::Browse { .. }]));
    }
}
