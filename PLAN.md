# Shepherd — Complete Product Plan & Milestone Checklist

**Module:** `github.com/elee1766/shepherd` | **Binary:** `shepherd` | **Target Host:** `jelly` (Alpine Linux x86_64, OpenRC)

> **Safety Guardrail:** NEVER stop, restart, overwrite, or modify live services or configs on `jelly` (`kea-dhcp4`, `kea-dhcp6`, `radvd`, `AdGuardHome`, `firewalld`, `caddy`) during autonomous development and testing. All builds and tests run locally. Only read-only config inspection for importer validation is permitted.

## Locked-In Product Decisions

- **Stack:** Single static Go binary (`CGO_ENABLED=0`, pure-Go SQLite via `modernc.org/sqlite`) + embedded React/TypeScript/Tailwind SPA (`embed.FS`).
- **3-Tier State:**
  1. `config.db` (SQLite WAL): Desired state + versioned `config_revisions` + declarative `apply`/`export`/`diff` + rollback.
  2. `telemetry.db` (SQLite WAL): DHCPv4/v6 leases, discovered clients, bounded DNS query logs, self-contained downsampled TSDB (`10s`/24h, `1m`/7d, `1h`/90d), in-UI alert history.
  3. In-memory ephemeral state: TTL overrides (e.g., pause adblock 15m), compiled filter trie, DNS cache, live presence/flows/topology.
- **DNS & LAN TLS:** UDP/TCP 53 + LAN DoH (`/dns-query`) + LAN DoT (853); upstreams support DoH, DoT, DNSCrypt (`sdns://`), UDP/TCP; TLS supports **both** cert-path hot-reload (Caddy certs) **and** built-in ACME (DNS-01 / HTTP-01) + self-signed fallback.
- **Topology:** Passive LLDP/CDP + SNMP v2c/v3 targeting **Zyxel switch & Zyxel AP** (`IF-MIB`, `BRIDGE-MIB`, `Q-BRIDGE-MIB`, `LLDP-MIB`, Zyxel wireless client MIBs) + manual/annotated nodes & links.
- **Alerts:** In-UI alert rules engine & live feed (no external Matrix/Discord/SMTP sinks needed; clean `Sink` interface kept for future extensibility).
- **Monitoring:** Fully self-contained (conntrack/netlink per-device bandwidth & flows, DNS-correlated destinations, WAN/host probes, SQLite TSDB, plus optional `/metrics` Prometheus endpoint).
- **Zero-Downtime Upgrades:** `SO_REUSEPORT` + Unix-socket FD passing & ephemeral TTL override transfer.
- **Future Firewall Seam:** Device groups/tags + Event Bus (`Device*`, `Lease*`) ready for future `firewalld`/`nftables` integration.

## Milestone Tracker

Update checkboxes as each milestone passes all its Definition of Done verification gates:

- [x] **M1 — Foundation, Dual SQLite Stores, Registry, Auth & Declarative API**
  - Go module, `Makefile`, structured logging, `config.db` + `telemetry.db` WAL stores & migrations
  - Typed Event Bus (`internal/bus`), Registry models & conflict validation, revision history & rollback
  - Auth (Argon2id users, HttpOnly sessions, scoped API tokens, optional trusted-proxy header)
  - REST CRUD API, declarative `plan`/`apply`/`export`, WebSocket hub, CLI commands
  - *Gate:* `go test -race ./...` passes; idempotent apply, validation rejection, rollback, and auth tests green.

- [x] **M2 — Unified DNS Server, Blocker, Encrypted Upstreams & LAN DoH/DoT**
  - UDP/TCP 53 + LAN DoH (`/dns-query`) + LAN DoT (853) with bounded concurrency & strict timeouts
  - Dual TLS cert manager: cert-file hot-reload + built-in ACME + self-signed fallback
  - Auto local zone (`A`/`AAAA`/`PTR`, bare hostnames + `.a` + aliases) synced from Event Bus + custom/wildcard records
  - Hosts + AdGuard/AdBlock filter engine (`||domain^`, `@@`, `$important`, `$client`, `$dnstype`), atomic trie swap, TTL pause
  - DoH / DoT / DNSCrypt (`sdns://`) / UDP upstreams (`parallel`/`fastest`/`round-robin` + `fallback` + `bootstrap`), LRU cache + singleflight, bounded query log
  - *Gate:* `go test -race ./internal/dns/...` passes; wire tests + filter rule tests + dead-upstream non-stalling stress test green.

- [x] **M3 — DHCPv4, DHCPv6, IPv6 Router Advertisements & Discovery**
  - DHCPv4 server (known/unknown pools, reservations, authoritative NAKs, ARP probe, persistent leases)
  - DHCPv6 server (stateful IA_NA + stateless Info-Req, PD prefix tracking, DUID↔MAC correlation)
  - Native ICMPv6 RA daemon (`mdlayher/ndp`, M/O flags, RDNSS, DNSSL, dynamic PD prefix + graceful deprecation)
  - Netlink ARP/NDP watcher, embedded OUI vendor lookup, presence state machine, unknown device discovery & promote
  - Instant lease/neighbor → DNS `A`/`AAAA`/`PTR` sync via Event Bus
  - *Gate:* `go test -race ./internal/dhcp4/... ./internal/dhcp6/... ./internal/ra/... ./internal/discovery/...` passes; full DORA/SARR/RA/PD-shift/lease-to-DNS integration tests green.

- [x] **M4 — Self-Contained Traffic Monitor, SQLite TSDB & In-UI Alerts**
  - Conntrack/netlink per-device bandwidth & active flow attribution + `/sys/class/net` interface stats + DNS-to-flow correlation
  - WAN latency/jitter/loss/IP/PD probes & host CPU/RAM/disk/link telemetry
  - SQLite downsampled TSDB (`10s`/24h, `1m`/7d, `1h`/90d) + retention pruner + optional `/metrics`
  - In-UI alert rules engine (new unknown device, watched offline, upstream down, WAN drop/prefix change, pool threshold, blocklist fail, disk quota) + feed & acknowledge/mute APIs
  - *Gate:* `go test -race ./internal/monitor/... ./internal/metrics/... ./internal/alerts/...` passes; attribution, rollup, `/metrics`, and alert lifecycle tests green.

- [x] **M5 — Network Topology Engine (LLDP + Zyxel Switch/AP SNMP + Manual)**
  - Topology graph builder (WAN → router → interfaces → Zyxel switch/AP & manual infra → clients) with live status & bandwidth edge weights
  - Passive LLDP/CDP frame decoder + SNMP v2c/v3 poller (`IF-MIB`, `BRIDGE-MIB`, `Q-BRIDGE-MIB`, `LLDP-MIB`, Zyxel wireless client MIBs)
  - Trunk vs. access port disambiguation + manual/annotated nodes & links
  - *Gate:* `go test -race ./internal/topology/...` passes using realistic Zyxel switch/AP SNMP & LLDP fixtures.

- [x] **M6 — Polished UniFi-Inspired Web UI (Embedded React + TypeScript + Tailwind)**
  - React + TypeScript + Vite + Tailwind SPA embedded in Go binary (`embed.FS`), dark-first + light theme, responsive layout, WebSocket live updates
  - All 7 views wired to real APIs: Overview Dashboard, Interactive Topology Map, Clients & Devices (with slide-over inspector & promote), DNS (live query log, blocklists, rules, records, upstreams, LAN DoH/DoT), Networks & DHCP, Alerts & Activity, System & Settings (revisions/diff/rollback, declarative YAML editor, Jelly Importer UI, users/tokens, upgrade status)
  - *Gate:* `tsc --noEmit` and `vite build` pass cleanly; embedded binary serves UI; live seeded server verification confirms all 7 views & interactive flows work with zero runtime errors.

- [x] **M7 — Zero-Downtime Upgrades, Jelly Importer, Packaging & Cutover Runbook**
  - `SO_REUSEPORT` + Unix-socket FD passing & ephemeral TTL override handoff (`shepherd upgrade` / `SIGUSR2`)
  - `shepherd import` for `jelly` (`kea-dhcp4.conf`, `kea-dhcp6.conf`, `AdGuardHome.yaml`, `radvd.conf`) with conflict/drift report (catching `nanami` IP mismatch)
  - `make build-alpine` static `CGO_ENABLED=0` `linux/amd64` binary + OpenRC scripts (`deploy/openrc/`) + `deploy/CUTOVER.md` shadow-mode & rollback runbook
  - *Gate:* Automated zero-packet-drop upgrade test under live DNS/HTTP load passes; importer test passes on `jelly`-matching configs; static Alpine binary verified; full `go test -race ./...` and `web` build green.
