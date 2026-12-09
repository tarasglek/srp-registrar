//! srp-registrar: an SRP registrar (RFC 9665) for a LAN, publishing registrations by mDNS through avahi.
//!
//! The SRP rules (SIG(0) check, first come first served names, leases) are rs-thread's `SrpServer`; this file
//! is I/O, the avahi bridge, and a self-installer. See README.md.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use srp_registrar::{dotted, now, txt_strings, Prefix, ANYCAST};
use rs_thread_core::crypto::SoftCrypto;
use rs_thread_dns::srp::server::{LeaseConfig, SrpServer};
use zbus::blocking::Connection;
use zbus::zvariant::OwnedObjectPath;

type Server = SrpServer<128, 512, 16>;

const AVAHI: &str = "org.freedesktop.Avahi";
const IF_UNSPEC: i32 = -1;
const PROTO_UNSPEC: i32 = -1;
const PUBLISH_NO_REVERSE: u32 = 16;

/// What is published for one host. Compared to decide whether its entry group changes.
#[derive(Clone, PartialEq, Eq, Debug)]
struct HostView {
    addresses: Vec<String>,
    services: Vec<ServiceView>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct ServiceView {
    instance: String,
    stype: String,
    sub_types: Vec<String>,
    port: u16,
    txt: Vec<Vec<u8>>,
}

/// Every live registration, by host label.
fn snapshot(srv: &Server) -> BTreeMap<String, HostView> {
    let mut out = BTreeMap::new();
    for h in srv.hosts().filter(|h| !h.is_deleted()) {
        let mut services: Vec<ServiceView> = srv
            .services_of(h)
            .filter(|s| !s.deleted)
            .map(|s| {
                // service_name: _type._proto.<domain>; keep the first two labels.
                let stype = dotted(s.service_name.labels().take(2));
                ServiceView {
                    instance: String::from_utf8_lossy(s.instance_label()).into_owned(),
                    sub_types: (0..s.sub_types.len())
                        .map(|i| String::from_utf8_lossy(s.sub_type_label(i)).into_owned())
                        .collect(),
                    stype,
                    port: s.port,
                    txt: txt_strings(&s.txt),
                }
            })
            .collect();
        services.sort();
        let addresses = h.addresses.iter().map(|a| a.to_string()).collect();
        out.insert(String::from_utf8_lossy(h.label()).into_owned(), HostView { addresses, services });
    }
    out
}

struct Avahi {
    conn: Option<Connection>,
    cookie: u32,
    groups: BTreeMap<String, OwnedObjectPath>,
}

impl Avahi {
    fn connect(&mut self) -> zbus::Result<&Connection> {
        if self.conn.is_none() {
            let c = Connection::system()?;
            let cookie: u32 = c
                .call_method(Some(AVAHI), "/", Some("org.freedesktop.Avahi.Server"), "GetLocalServiceCookie", &())?
                .body()
                .deserialize()?;
            self.cookie = cookie;
            self.groups.clear();
            self.conn = Some(c);
        }
        Ok(self.conn.as_ref().unwrap())
    }

    /// True if avahi restarted (new cookie) or the bus went away: everything must be published again.
    fn restarted(&mut self) -> bool {
        let Some(c) = self.conn.as_ref() else { return true };
        let cookie: zbus::Result<u32> = c
            .call_method(Some(AVAHI), "/", Some("org.freedesktop.Avahi.Server"), "GetLocalServiceCookie", &())
            .and_then(|r| r.body().deserialize());
        match cookie {
            Ok(k) if k == self.cookie => false,
            _ => {
                self.conn = None;
                self.groups.clear();
                true
            }
        }
    }

    fn group_call<B>(&self, path: &OwnedObjectPath, method: &str, body: &B) -> zbus::Result<()>
    where
        B: serde::ser::Serialize + zbus::zvariant::DynamicType,
    {
        self.conn
            .as_ref()
            .unwrap()
            .call_method(Some(AVAHI), path.as_str(), Some("org.freedesktop.Avahi.EntryGroup"), method, body)?;
        Ok(())
    }

    fn publish(&mut self, host: &str, v: &HostView) -> zbus::Result<()> {
        self.connect()?;
        let path = match self.groups.get(host) {
            Some(p) => {
                self.group_call(p, "Reset", &())?;
                p.clone()
            }
            None => {
                let p: OwnedObjectPath = self
                    .conn
                    .as_ref()
                    .unwrap()
                    .call_method(Some(AVAHI), "/", Some("org.freedesktop.Avahi.Server"), "EntryGroupNew", &())?
                    .body()
                    .deserialize()?;
                self.groups.insert(host.to_string(), p.clone());
                p
            }
        };
        let fqdn = format!("{host}.local");
        for a in &v.addresses {
            self.group_call(&path, "AddAddress", &(IF_UNSPEC, PROTO_UNSPEC, PUBLISH_NO_REVERSE, fqdn.as_str(), a.as_str()))?;
        }
        for s in &v.services {
            self.group_call(
                &path,
                "AddService",
                &(IF_UNSPEC, PROTO_UNSPEC, 0u32, s.instance.as_str(), s.stype.as_str(), "", fqdn.as_str(), s.port, &s.txt),
            )?;
            for sub in &s.sub_types {
                let st = format!("{sub}._sub.{}", s.stype);
                self.group_call(
                    &path,
                    "AddServiceSubtype",
                    &(IF_UNSPEC, PROTO_UNSPEC, 0u32, s.instance.as_str(), s.stype.as_str(), "", st.as_str()),
                )?;
            }
        }
        self.group_call(&path, "Commit", &())
    }

    fn unpublish(&mut self, host: &str) {
        if let Some(p) = self.groups.remove(host) {
            if self.conn.is_some() {
                let _ = self.group_call(&p, "Free", &());
            }
        }
    }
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

fn run_hook(hook: &Path, op: &str, l: &[String; 5]) {
    if !hook.exists() {
        return;
    }
    match Command::new(hook).arg(op).args(l).status() {
        Ok(s) if s.success() => {}
        r => eprintln!("hook {op} {l:?}: {r:?}"),
    }
}

const USAGE: &str = "\
usage: srp-registrar [run] [OPTIONS]      serve
       srp-registrar install [OPTIONS]    install as a systemd service with these OPTIONS, start it
       srp-registrar uninstall            stop and remove the service

options:
  --listen ADDR:PORT   where to listen           [default: [2001:1::3]:53, the RFC 9665 anycast]
  --allow PREFIX       accept updates from here; repeatable   [default: fc00::/7]
  --max-lease SECS     longest lease granted     [default: 600]
  --hook PATH          run `PATH add|del INSTANCE TYPE HOST ADDRESS PORT` on changes
                                                 [default: /etc/srp-registrar/hook, if present]
install only:
  --no-dummy           do not create the dummy link srp0 holding the listen address
";

struct Config {
    listen: SocketAddr,
    allow: Vec<Prefix>,
    max_lease: u32,
    hook: String,
    dummy: bool,
    /// The options as given, for the installed unit's ExecStart.
    raw: Vec<String>,
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("srp-registrar: {msg}\n\n{USAGE}");
    std::process::exit(2)
}

fn parse(args: impl Iterator<Item = String>) -> Config {
    let mut c = Config {
        listen: SocketAddr::new(ANYCAST.into(), 53),
        allow: Vec::new(),
        max_lease: 600,
        hook: "/etc/srp-registrar/hook".into(),
        dummy: true,
        raw: Vec::new(),
    };
    let mut args = args.peekable();
    while let Some(a) = args.next() {
        if a == "--no-dummy" {
            c.dummy = false;
            continue;
        }
        let v = args.next().unwrap_or_else(|| die(format!("{a} needs a value")));
        match a.as_str() {
            "--listen" => c.listen = v.parse().unwrap_or_else(|e| die(format!("--listen {v}: {e}"))),
            "--allow" => c.allow.push(v.parse().unwrap_or_else(|e| die(format!("--allow {v}: {e}")))),
            "--max-lease" => c.max_lease = v.parse().unwrap_or_else(|e| die(format!("--max-lease {v}: {e}"))),
            "--hook" => c.hook = v.clone(),
            _ => die(format!("unknown option {a}")),
        }
        c.raw.extend([a, v]);
    }
    if !c.listen.is_ipv6() {
        die("--listen must be IPv6: SRP clients send to an IPv6 address");
    }
    if c.allow.is_empty() {
        c.allow.push("fc00::/7".parse().unwrap());
    }
    if c.max_lease < 30 {
        die("--max-lease must be >= 30");
    }
    c
}

const BIN: &str = "/usr/local/sbin/srp-registrar";
const UNIT: &str = "/etc/systemd/system/srp-registrar.service";
const SYSUSERS: &str = "/etc/sysusers.d/srp-registrar.conf";
const NETDEV: &str = "/etc/systemd/network/06-srp0.netdev";
const NETWORK: &str = "/etc/systemd/network/06-srp0.network";

fn sh(cmd: &str, args: &[&str]) {
    match Command::new(cmd).args(args).status() {
        Ok(s) if s.success() => {}
        r => die(format!("{cmd} {}: {r:?}", args.join(" "))),
    }
}

fn write(path: &str, body: &str) {
    if let Some(d) = Path::new(path).parent() {
        std::fs::create_dir_all(d).unwrap_or_else(|e| die(format!("{}: {e}", d.display())));
    }
    std::fs::write(path, body).unwrap_or_else(|e| die(format!("{path}: {e}")));
    println!("wrote {path}");
}

fn require_root() {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let uid = status.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|l| l.split_whitespace().next());
    if uid != Some("0") {
        die("install and uninstall need root");
    }
}

fn unit(c: &Config) -> String {
    let quoted: Vec<String> = c.raw.iter().map(|a| format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\""))).collect();
    let mut after = "network-online.target avahi-daemon.service".to_string();
    if c.dummy {
        after.push_str(" sys-subsystem-net-devices-srp0.device");
    }
    format!(
        r#"# Written by `srp-registrar install`. Rerun it to change options; `srp-registrar uninstall` removes it.
[Unit]
Description=SRP registrar (RFC 9665) on {listen}
Documentation=https://github.com/tarasglek/srp-registrar
Wants=network-online.target avahi-daemon.service
After={after}

[Service]
ExecStart={BIN} run {args}
Restart=always
RestartSec=2

# A fixed user from sysusers.d, not DynamicUser: on hosts whose nsswitch has no systemd module the system bus
# cannot resolve dynamic uids, and avahi's D-Bus calls fail.
User=srp-registrar
Group=srp-registrar
# Port 53 is the only privilege.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

# Read-only system, no home, no devices but the pseudo ones (/dev/urandom), private /tmp and IPC.
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
RemoveIPC=yes
UMask=0077
ProtectProc=invisible
ProcSubset=pid

# Kernel and host state off limits.
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes

# IPv6 for SRP, AF_UNIX for D-Bus. Nothing else.
RestrictAddressFamilies=AF_INET6 AF_UNIX
# The kernel drops packets from outside --allow too (the hook shares this rule).
IPAddressDeny=any
IPAddressAllow={allow}
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
"#,
        listen = c.listen,
        args = quoted.join(" "),
        allow = c.allow.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" "),
    )
}

fn install(c: &Config) {
    require_root();
    // Copy then rename: replacing a running binary in place fails with ETXTBSY.
    let tmp = format!("{BIN}.new");
    std::fs::copy("/proc/self/exe", &tmp).unwrap_or_else(|e| die(format!("{tmp}: {e}")));
    std::fs::rename(&tmp, BIN).unwrap_or_else(|e| die(format!("{BIN}: {e}")));
    println!("installed {BIN}");

    write(SYSUSERS, "u srp-registrar - \"SRP registrar\" - -\n");
    sh("systemd-sysusers", &[SYSUSERS]);

    let ip = c.listen.ip();
    if c.dummy && !ip.is_unspecified() {
        write(NETDEV, "# Written by `srp-registrar install`: a link of its own for the listen address.\n[NetDev]\nName=srp0\nKind=dummy\n");
        write(
            NETWORK,
            &format!("# Written by `srp-registrar install`.\n[Match]\nName=srp0\n\n[Network]\nAddress={ip}/128\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n"),
        );
        sh("networkctl", &["reload"]);
    }
    write(UNIT, &unit(c));
    sh("systemctl", &["daemon-reload"]);
    sh("systemctl", &["enable", "srp-registrar.service"]);
    sh("systemctl", &["restart", "srp-registrar.service"]);
    println!(
        "\nsrp-registrar is running on {}. Still yours to do, per site:\n\
         - route clients to {ip}: e.g. babeld `redistribute ip {ip}/128 eq 128 allow`,\n\
           \x20 and an RA route ([IPv6RoutePrefix] Route={ip}/128 in systemd-networkd);\n\
         - avahi-daemon running on the LAN interface.\n\
         Check: systemctl status srp-registrar; systemd-analyze security srp-registrar",
        c.listen
    );
}

fn uninstall() {
    require_root();
    let _ = Command::new("systemctl").args(["disable", "--now", "srp-registrar.service"]).status();
    for p in [UNIT, NETDEV, NETWORK, SYSUSERS, BIN] {
        match std::fs::remove_file(p) {
            Ok(()) => println!("removed {p}"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("{p}: {e}"),
        }
    }
    let _ = Command::new("systemctl").arg("daemon-reload").status();
    if Command::new("networkctl").arg("reload").status().is_ok() {
        let _ = Command::new("networkctl").args(["delete", "srp0"]).status();
    }
    println!("The srp-registrar user is kept (uids are not reused safely); `userdel srp-registrar` removes it.");
}

fn main() {
    let mut args = std::env::args().skip(1).peekable();
    match args.peek().map(String::as_str) {
        Some("install") => {
            args.next();
            install(&parse(args))
        }
        Some("uninstall") => uninstall(),
        Some("-h" | "--help" | "help") => print!("{USAGE}"),
        Some("run") => {
            args.next();
            run(parse(args))
        }
        _ => run(parse(args)),
    }
}

fn run(c: Config) {
    let sock = UdpSocket::bind(c.listen).unwrap_or_else(|e| die(format!("bind {}: {e}", c.listen)));
    let allow: Vec<String> = c.allow.iter().map(|p| p.to_string()).collect();
    eprintln!("srp-registrar on {}, leases <= {} s, updates from {}", c.listen, c.max_lease, allow.join(" "));
    let hook = Path::new(&c.hook);

    let mut srv: Box<Server> = Box::new(Server::new());
    let lc = LeaseConfig { min_lease: 30, max_lease: c.max_lease, min_key_lease: 30, max_key_lease: 189 * 3600 };
    assert!(srv.set_lease_config(lc));
    let crypto = SoftCrypto;
    let mut avahi = Avahi { conn: None, cookie: 0, groups: BTreeMap::new() };
    let mut published: BTreeMap<String, HostView> = BTreeMap::new(); // what avahi has
    let mut hooked: BTreeSet<[String; 5]> = BTreeSet::new(); // what the hook was told
    let mut last_check = std::time::Instant::now();
    let (mut buf, mut out) = ([0u8; 1500], [0u8; 1500]);
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V6(from))) if c.allow.iter().any(|p| p.contains(from.ip())) => {
                let t = now();
                let len = match srv.handle_message(t, &buf[..n], &crypto, &mut out) {
                    Some(r) => {
                        eprintln!("update from {from}: rcode {} committed {}", r.rcode, r.committed);
                        Some(r.len)
                    }
                    None => srv.handle_query(t, &buf[..n], &mut out),
                };
                if let Some(len) = len.filter(|l| *l > 0) {
                    let _ = sock.send_to(&out[..len], from);
                }
            }
            Ok(_) => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(e) => eprintln!("recv: {e}"),
        }
        srv.poll(now());

        // avahi gone or restarted: publish everything again.
        if last_check.elapsed() >= Duration::from_secs(30) {
            last_check = std::time::Instant::now();
            if avahi.restarted() {
                published.clear();
            }
        }

        let want = snapshot(&srv);
        if want != published {
            for host in published.keys().filter(|h| !want.contains_key(*h)).cloned().collect::<Vec<_>>() {
                eprintln!("unpublish {host}");
                avahi.unpublish(&host);
            }
            let mut failed = false;
            for (host, v) in &want {
                if published.get(host) != Some(v) {
                    eprintln!("publish {host} {:?} {} services", v.addresses, v.services.len());
                    if let Err(e) = avahi.publish(host, v) {
                        eprintln!("avahi {host}: {e}");
                        failed = true;
                    }
                }
            }
            // A failed publish: drop the connection, so the 30 s check publishes everything again.
            if failed {
                avahi.conn = None;
            }
            published = want.clone();
        }
        let hooks = hook_lines(&want);
        if hooks != hooked {
            hooked.difference(&hooks).for_each(|l| run_hook(hook, "del", l));
            hooks.difference(&hooked).for_each(|l| run_hook(hook, "add", l));
            hooked = hooks;
        }
    }
}
