//! srp-registrar: an SRP registrar (RFC 9665) for a LAN, publishing registrations by mDNS through avahi.
//!
//! The registrar itself is `srp_registrar::registrar`, without I/O. This file is the I/O: the socket, avahi on
//! D-Bus, the clock, the state file, the hook, and a self-installer. See README.md.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::{SocketAddr, SocketAddrV6, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use srp_registrar::registrar::{Action, Config as RegConfig, HostView, Registrar};
use srp_registrar::{decode_state, encode_state, now, Prefix, ANYCAST};
use zbus::blocking::{Connection, MessageIterator};
use zbus::zvariant::OwnedObjectPath;

const AVAHI: &str = "org.freedesktop.Avahi";
const SERVER: &str = "org.freedesktop.Avahi.Server";
const GROUP: &str = "org.freedesktop.Avahi.EntryGroup";
const BROWSER: &str = "org.freedesktop.Avahi.RecordBrowser";
const IF_UNSPEC: i32 = -1;
const PROTO_UNSPEC: i32 = -1;
const PUBLISH_NO_REVERSE: u32 = 16;
/// How long a discovery proxy question collects mDNS answers. Responders answer within 20-120 ms.
const BROWSE: Duration = Duration::from_millis(250);

/// avahi on one system bus connection: entry groups per host, record browsers for the discovery proxy.
struct Avahi {
    bus: Connection,
    cookie: u32,
    groups: BTreeMap<String, OwnedObjectPath>,
}

impl Avahi {
    fn call<B>(&self, path: &str, iface: &str, method: &str, body: &B) -> zbus::Result<zbus::message::Message>
    where
        B: serde::ser::Serialize + zbus::zvariant::DynamicType,
    {
        self.bus.call_method(Some(AVAHI), path, Some(iface), method, body)
    }

    fn cookie(&self) -> zbus::Result<u32> {
        self.call("/", SERVER, "GetLocalServiceCookie", &())?.body().deserialize()
    }

    fn publish(&mut self, host: &str, v: &HostView) -> zbus::Result<()> {
        let path = match self.groups.get(host) {
            Some(p) => {
                self.call(p, GROUP, "Reset", &())?;
                p.clone()
            }
            None => {
                let p: OwnedObjectPath = self.call("/", SERVER, "EntryGroupNew", &())?.body().deserialize()?;
                self.groups.insert(host.to_string(), p.clone());
                p
            }
        };
        let fqdn = format!("{host}.local");
        for a in &v.addresses {
            self.call(&path, GROUP, "AddAddress", &(IF_UNSPEC, PROTO_UNSPEC, PUBLISH_NO_REVERSE, fqdn.as_str(), a.as_str()))?;
        }
        for s in &v.services {
            let svc = (IF_UNSPEC, PROTO_UNSPEC, 0u32, s.instance.as_str(), s.stype.as_str(), "", fqdn.as_str(), s.port, &s.txt);
            self.call(&path, GROUP, "AddService", &svc)?;
            for sub in &s.sub_types {
                let st = format!("{sub}._sub.{}", s.stype);
                let body = (IF_UNSPEC, PROTO_UNSPEC, 0u32, s.instance.as_str(), s.stype.as_str(), "", st.as_str());
                self.call(&path, GROUP, "AddServiceSubtype", &body)?;
            }
        }
        self.call(&path, GROUP, "Commit", &()).map(|_| ())
    }

    fn unpublish(&mut self, host: &str) {
        if let Some(p) = self.groups.remove(host) {
            let _ = self.call(&p, GROUP, "Free", &());
        }
    }

    fn browse(&self, name: &str, rtype: u16) -> zbus::Result<OwnedObjectPath> {
        self.call("/", SERVER, "RecordBrowserNew", &(IF_UNSPEC, PROTO_UNSPEC, name, 1u16, rtype, 0u32))?.body().deserialize()
    }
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

fn unix_now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Write to a temporary file, flush it to disk, rename over the old one: a crash leaves the old or the new
/// file, never half of one.
fn save(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("new");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(path.parent().unwrap_or(Path::new("/")))?.sync_all()
}

const USAGE: &str = "\
usage: srp-registrar [run] [OPTIONS]      serve
       srp-registrar install [OPTIONS]    install as a systemd service with these OPTIONS, start it
       srp-registrar uninstall            stop and remove the service

options:
  --listen ADDR:PORT   where to listen           [default: [2001:1::3]:53, the RFC 9665 anycast]
  --allow PREFIX       accept updates from here; repeatable   [default: fc00::/7]
  --max-lease SECS     longest lease granted     [default: 97200, 27 h]
  --state PATH         registrations kept here across restarts  [default: /var/lib/srp-registrar/state]
  --no-proxy           answer only from registrations, do not ask mDNS (no discovery proxy)
  --hook PATH          run `PATH add|del INSTANCE TYPE HOST ADDRESS PORT` on changes
                                                 [default: /etc/srp-registrar/hook, if present]
install only:
  --no-dummy           do not create the dummy link srp0 holding the listen address
";

struct Config {
    listen: SocketAddr,
    allow: Vec<Prefix>,
    max_lease: u32,
    state: String,
    proxy: bool,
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
        max_lease: 97200,
        state: "/var/lib/srp-registrar/state".into(),
        proxy: true,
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
        if a == "--no-proxy" {
            c.proxy = false;
            c.raw.push(a);
            continue;
        }
        let v = args.next().unwrap_or_else(|| die(format!("{a} needs a value")));
        match a.as_str() {
            "--listen" => c.listen = v.parse().unwrap_or_else(|e| die(format!("--listen {v}: {e}"))),
            "--allow" => c.allow.push(v.parse().unwrap_or_else(|e| die(format!("--allow {v}: {e}")))),
            "--max-lease" => c.max_lease = v.parse().unwrap_or_else(|e| die(format!("--max-lease {v}: {e}"))),
            "--hook" => c.hook = v.clone(),
            "--state" => c.state = v.clone(),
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
# --state lives here, the only writable place.
StateDirectory=srp-registrar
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

enum Event {
    Datagram(SocketAddrV6, Vec<u8>),
    /// avahi found a record for one of our browsers.
    Record(String, u16, Vec<u8>),
}

fn run(c: Config) {
    let sock = UdpSocket::bind(c.listen).unwrap_or_else(|e| die(format!("bind {}: {e}", c.listen)));
    let bus = Connection::system().unwrap_or_else(|e| die(format!("system bus: {e}")));
    let (tx, rx) = mpsc::channel();

    let (s, t) = (sock.try_clone().unwrap(), tx.clone());
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        loop {
            if let Ok((n, SocketAddr::V6(from))) = s.recv_from(&mut buf) {
                if t.send(Event::Datagram(from, buf[..n].to_vec())).is_err() {
                    return;
                }
            }
        }
    });
    // avahi sends a browser's signals to the connection that made it: listen on the same one, from before
    // the first browser exists.
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface(BROWSER)
        .and_then(|r| r.member("ItemNew"))
        .map(|r| r.build())
        .unwrap();
    let signals = MessageIterator::for_match_rule(rule, &bus, None).unwrap_or_else(|e| die(format!("avahi signals: {e}")));
    std::thread::spawn(move || {
        for m in signals.flatten() {
            let path = m.header().path().map(|p| p.to_string()).unwrap_or_default();
            if let Ok((_, _, _, _, rt, rdata, _)) = m.body().deserialize::<(i32, i32, String, u16, u16, Vec<u8>, u32)>() {
                if tx.send(Event::Record(path, rt, rdata)).is_err() {
                    return;
                }
            }
        }
    });

    let mut avahi = Avahi { bus, cookie: 0, groups: BTreeMap::new() };
    avahi.cookie = avahi.cookie().unwrap_or_else(|e| die(format!("avahi: {e}")));
    let hook = Path::new(&c.hook);
    let state = Path::new(&c.state);
    let mut reg = Registrar::new(RegConfig { allow: c.allow.clone(), max_lease: c.max_lease, proxy: c.proxy });
    eprintln!(
        "srp-registrar on {}, leases <= {} s, updates from {}, discovery proxy {}",
        c.listen,
        c.max_lease,
        c.allow.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" "),
        if c.proxy { "on" } else { "off" }
    );

    let mut actions = match std::fs::read(state).ok().as_deref().map(decode_state) {
        Some(Some((at, saved))) => {
            eprintln!("restoring {} hosts from {}", saved.len(), state.display());
            reg.restore(now(), saved, unix_now().saturating_sub(at))
        }
        Some(None) => {
            eprintln!("{}: not a state file, starting empty", state.display());
            Vec::new()
        }
        None => Vec::new(),
    };
    // Open browsers: path → (question id, when to answer, what came in).
    let mut browsing: BTreeMap<String, (u64, Instant, Vec<(u16, Vec<u8>)>)> = BTreeMap::new();
    let (mut last_tick, mut last_check) = (Instant::now(), Instant::now());

    loop {
        for a in actions.drain(..).collect::<Vec<_>>() {
            match a {
                Action::Send { to, data } => {
                    let _ = sock.send_to(&data, to);
                }
                Action::Publish { host, view } => {
                    eprintln!("publish {host} {:?} {} services", view.addresses, view.services.len());
                    if let Err(e) = avahi.publish(&host, &view) {
                        eprintln!("avahi {host}: {e}");
                        reg.mdns_restarted(); // try all again at the next tick
                    }
                }
                Action::Unpublish { host } => {
                    eprintln!("unpublish {host}");
                    avahi.unpublish(&host);
                }
                Action::Hook { op, line } => run_hook(hook, op, &line),
                Action::Browse { id, name, rtype } => match avahi.browse(&name, rtype) {
                    Ok(p) => {
                        browsing.insert(p.to_string(), (id, Instant::now() + BROWSE, Vec::new()));
                    }
                    Err(e) => {
                        eprintln!("browse {name}: {e}");
                        actions.extend(reg.mdns_answer(id, &[]));
                    }
                },
                Action::Save(entries) => {
                    if let Err(e) = save(state, &encode_state(unix_now(), &entries)) {
                        eprintln!("{}: {e}", state.display());
                    }
                }
            }
        }

        let wake = browsing.values().map(|b| b.1).min().unwrap_or(Instant::now() + Duration::from_secs(1));
        match rx.recv_timeout(wake.saturating_duration_since(Instant::now())) {
            Ok(Event::Datagram(from, data)) => actions.extend(reg.datagram(now(), from, &data)),
            Ok(Event::Record(path, rt, rdata)) => {
                if let Some(b) = browsing.get_mut(&path) {
                    b.2.push((rt, rdata));
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => die("socket or D-Bus reader stopped"),
        }
        let done: Vec<String> = browsing.iter().filter(|(_, b)| b.1 <= Instant::now()).map(|(p, _)| p.clone()).collect();
        for p in done {
            let (id, _, found) = browsing.remove(&p).unwrap();
            let _ = avahi.call(&p, BROWSER, "Free", &());
            actions.extend(reg.mdns_answer(id, &found));
        }

        if last_check.elapsed() >= Duration::from_secs(30) {
            last_check = Instant::now();
            // A new cookie: avahi restarted and forgot our groups. No answer: the bus is gone, systemd
            // restarts us and the state file brings the registrations back.
            match avahi.cookie() {
                Ok(k) if k == avahi.cookie => {}
                Ok(k) => {
                    eprintln!("avahi restarted: publishing again");
                    avahi.cookie = k;
                    avahi.groups.clear();
                    reg.mdns_restarted();
                }
                Err(e) => die(format!("avahi: {e}")),
            }
        }
        if last_tick.elapsed() >= Duration::from_secs(5) {
            last_tick = Instant::now();
            actions.extend(reg.tick(now()));
        }
    }
}
