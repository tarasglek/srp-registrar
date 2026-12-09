# srp-registrar

An SRP registrar ([RFC 9665](https://www.rfc-editor.org/rfc/rfc9665)) for an ordinary LAN. Devices register
their name, addresses, and services with one unicast DNS UPDATE. The registrar then publishes the registration
by mDNS through avahi, so every Bonjour/DNS-SD browser on the LAN sees it.

This is useful when devices can't rely on mDNS reaching everyone: they sit behind a router, on another
link, on a mesh, or are too sleepy to answer queries. SRP replaces "shout on the local link" with "check in
at one known address".

## What it does

- Listens on `[2001:1::3]:53`, the SRP anycast address from RFC 9665 §10.5. A client needs no
  configuration: it sends to that address, and the network routes it to the registrar.
- Accepts updates only from configured prefixes (default `fc00::/7`, the ULA range).
- Enforces SRP's rules: each update is signed with SIG(0) over ECDSA P-256, names are first come first served
  (a different key asking for a taken name gets `YXDOMAIN`), and every registration has a lease.
- Publishes each host as one avahi entry group: `<host>.local` AAAA records plus its services, subtypes, and
  TXT. When a lease expires or the host deletes itself, the group goes away.
- Answers unicast DNS-SD queries (PTR, SRV, TXT, AAAA, KEY) for `default.service.arpa` from the same
  registrations.
- Optionally runs a hook on every service add or remove.

The SRP logic (parsing, SIG(0) verification, name ownership, leases) comes from
[`rs-thread`](https://github.com/markushx/rs-thread)'s `SrpServer`, pinned to a commit. This crate adds
socket I/O, the avahi D-Bus bridge, and installation.

## Install

Requires Linux with systemd (and systemd-networkd, unless you pass `--no-dummy`) plus a running
`avahi-daemon`.

```sh
cargo +1.95 build --release
sudo ./target/release/srp-registrar install --allow fd12:3456:789a::/48
```

`install` copies the binary to `/usr/local/sbin`, creates the system user `srp-registrar` (sysusers.d),
creates a dummy link `srp0` that holds the listen address, writes a sandboxed unit
`/etc/systemd/system/srp-registrar.service` with your options in `ExecStart`, and then enables and starts it.
Running `install` again with new options replaces the installed setup. `srp-registrar uninstall` removes
everything except the user.

You still have to make the anycast address reachable. On the registrar host, advertise a route to it:

- systemd-networkd RA on the LAN interface:
  ```ini
  [IPv6RoutePrefix]
  Route=2001:1::3/128
  ```
- babeld, for routers further away:
  ```
  redistribute ip 2001:1::3/128 eq 128 allow
  ```

The address gets its own dummy link instead of `lo` because DNS servers often bind `lo` (for example
dnsmasq with `interface=lo`), and then port 53 on the anycast address would already be taken.

## Options

```
srp-registrar [run] [OPTIONS]      serve
srp-registrar install [OPTIONS]    install as a systemd service with these OPTIONS, start it
srp-registrar uninstall            stop and remove the service

  --listen ADDR:PORT   where to listen           [default: [2001:1::3]:53]
  --allow PREFIX       accept updates from here; repeatable   [default: fc00::/7]
  --max-lease SECS     longest lease granted     [default: 600]
  --hook PATH          run on changes            [default: /etc/srp-registrar/hook, if present]
  --no-dummy           install only: do not create the dummy link srp0
```

The hook is called as `HOOK add|del INSTANCE TYPE HOST ADDRESS PORT`, for example
`hook add printer _ipp._tcp printer fd12:3456:789a::5 631`. It runs inside the same sandbox, as the same
unprivileged user. To act with privileges, have it signal something that does: a systemd path unit or a
polkit rule.

## Sandbox

The installed unit runs as a fixed system user. Its only capability is `CAP_NET_BIND_SERVICE`, and it has
`NoNewPrivileges`. It gets a read-only file system (`ProtectSystem=strict`), no home directories, and no
devices except pseudo devices. Its `/tmp` and IPC are private, and kernel tunables, modules, logs, cgroups,
clock, and hostname are protected. It may only create `AF_INET6` and `AF_UNIX` sockets (the latter for
D-Bus). It is limited to the `@system-service` syscall set, minus `@privileged` and `@resources`, and has
`MemoryDenyWriteExecute`. The kernel also filters packets: `IPAddressDeny=any` plus `IPAddressAllow=` set to
the `--allow` prefixes.

`systemd-analyze security srp-registrar` rates it 1.3 ("OK") on systemd 257.

The unit uses a fixed user instead of `DynamicUser=`. On hosts whose `nsswitch.conf` has no `systemd` module,
the system bus can't resolve dynamic uids, and calls to avahi fail with "Transport endpoint is not connected".

## Trust model

Anyone inside an allowed prefix can register a name that is not already taken. After that, only the holder
of the same key can update or delete it, until its key lease expires (at most 189 hours). This is SRP's
model, so choose `--allow` to match the people you trust to name devices on your LAN. Updates from elsewhere
are dropped without a reply.

## Test client

`srp-register` registers one host and one service and keeps the registration alive until it is killed. It
is meant for tests, and for Linux hosts that want a name without running a full mDNS responder:

```sh
srp-register --host nas --addr fd12:3456:789a::10 --service _smb._tcp --instance nas --port 445 \
             --key /var/lib/nas-srp.key [--txt k=v]... [--server [2001:1::3]:53] [--lease 600] [--once]
```

The key file is created on first use (mode 0600). Keep it, because it owns the name. `--once` exits with 0
after the first accepted update and 1 on failure.

## Limitations

- UDP only. RFC 9665 also expects TCP for large updates; with UDP, one update must fit in 1232 bytes.
- Registrations live in memory. After a restart, names reappear as clients refresh, which takes at most one
  `--max-lease`. A name can be claimed by a different key in that window.
- IPv6 only.
- It does not replicate between registrars. If two hosts serve the anycast address, each one knows only the
  clients routed to it.
- `rs-thread` is young and has a single author. Review the pinned commit before you change it.

## Build

Requires Rust 1.95 or newer (what `rs-thread` requires). The binaries link only against glibc,
so build them on the oldest distribution you deploy to.

## License

Apache-2.0, like `rs-thread`.
