# Plan: what Apple's SRP server has that this one lacks

Reference: Apple `mDNSResponder-2881.120.11`, `ServiceRegistration/` (`srp-mdns-proxy.c`, `dnssd-proxy.c`,
`srp-parse.c`, `srp-replication.c`). Apache-2.0, same as this repo.

## Compared

| Feature | Apple | Here | Plan |
|---|---|---|---|
| SRP update, SIG(0), first come first served, subtypes | yes | yes (rs-thread) | - |
| Publish to mDNS, republish after daemon restart | yes | yes (avahi) | - |
| Lease bounds | min/max flags, max 27 h default (`srp-mdns-proxy.c:3887`) | `--max-lease` default 27 h | done |
| Discovery proxy: unicast DNS question → mDNS answer | yes (`dnssd-proxy.c`) | yes, avahi RecordBrowser | done |
| Registrations survive restart | no on Linux (replication only; dataset id store unimplemented, `srp-replication.c:4847`) | yes, replay of signed updates | done |
| Answer only after mDNS registration is done; LAN name conflict → error to client | yes (`srp-mdns-proxy.c:1970`, `2458`) | no: answers at once, avahi collisions ignored | 4 |
| Retry failed mDNS registration | yes (`wait_retry`, max 120 s) | drop D-Bus connection, republish all within 30 s | - |
| Server address only while server is alive | n/a (Thread netdata) | no: static `srp0` | 5 |
| DNS over TCP | yes | no | 6 |
| State dump | yes (`srp_dump_server_stats`) | log lines | 7 |
| Real Thread / Matter client tested | yes | own test client only | 8 |
| Replication between servers (SRPL) | yes, 272 KB | no | later |
| DNS Push (RFC 8765), DNS over TLS | yes | no | no: OpenThread's DNS client has no DSO |
| Discovery relay across links, Thread netdata, compressed SRP, NAT64 | yes | no | no: one LAN; Thread side lives on the border routers |

## Steps

Done: 1, 2, 3 (sans-I/O core: `src/registrar.rs`, `src/proxy.rs`).

Each step is one commit with tests; the earlier steps do not depend on the later ones.

1. **Lease defaults like Apple and OpenThread.** `--max-lease` default 27 h, `--min-lease` 30 s. Today a
   device asking 2 h gets 10 min and refreshes six times as often.
2. **Discovery proxy (RFC 8766, unicast queries only).** A question for `X.default.service.arpa` that is not
   a registration: rename to `X.local`, avahi `RecordBrowserNew(name, class, type)` on D-Bus, collect for
   200 ms, rename back, answer. Types PTR, SRV, TXT, AAAA (A only if asked). NXDOMAIN when avahi finds
   nothing. Short cache (answer TTL, cap 10 s) so repeated questions do not flood the LAN. Registrations
   win over mDNS answers for the same name.
3. **Persistence.** `StateDirectory=srp-registrar`. Store each accepted update message (raw bytes, signed
   by the client) with its expiry. Write: temp file, `fsync`, rename. Start: replay messages whose expiry
   is in the future through `handle_message`. rs-thread does not check SIG(0) times, so replay works; the
   lease restarts on replay (a host may outlive its lease by one lease after a restart). No new rs-thread
   API needed.
4. **Wait for avahi before answering.** After `Commit`, wait for EntryGroup `StateChanged` Established
   (probing, ~1 s; cap 3 s). On Collision: remove the host again and answer YXDOMAIN, so the client picks
   another name. Needs rs-thread's commit split from its reply, or an undo: check the API first.
5. **Anycast only while healthy.** The registrar adds `2001:1::3` to `srp0` when its socket is up and
   avahi answers, removes it on exit (unit `ExecStartPre=+`/`ExecStopPost=+`, or the program with
   `CAP_NET_ADMIN`). A second registrar elsewhere: same address, higher Babel metric. Backup starts empty;
   devices move as they refresh.
6. **TCP on port 53** for DNS questions and updates, same handler, length-prefixed (RFC 1035 4.2.2).
7. **`srp-registrar status`**: hosts, addresses, services, remaining lease, read from the state file.
8. **Real-client gate.** OpenThread SRP client (CLI `srp client autostart`) on a test Thread network whose
   border router publishes this server; a Matter device on the house network. Check: register, subtypes,
   refresh, remove, restart survival, discovery proxy lookups of a LAN service.

Later: replication between two registrars (only if the empty-backup gap hurts).
