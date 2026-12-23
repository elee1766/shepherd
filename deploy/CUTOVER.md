# Shepherd Cutover & Rollback Runbook (`jelly`)

**Target Host:** `jelly` (Alpine Linux x86_64, OpenRC)  
**Interfaces:** `eth1` (WAN), `eth3` (LAN `192.168.0.0/17`, IPv6 PD), `br-pan` (`192.168.128.0/24`)  
**Replaced Legacy Services:** `AdGuardHome`, `kea-dhcp4`, `kea-dhcp6`, `radvd`  
**Coexisting Services:** `caddy` (reverse proxy & TLS certs), `firewalld`, `monit`

> **Core Safety Principle:** Legacy configs and packages stay untouched on disk throughout shadow testing and cutover. Rollback to `AdGuardHome` + `kea-dhcp4` + `kea-dhcp6` + `radvd` takes **under 30 seconds**.

---

## 0. Pre-Flight Build & Installation (Zero Impact)

### 0.1 Build the static Alpine binary locally
```bash
make build-alpine
file bin/shepherd-linux-amd64
# Expected: ELF 64-bit LSB executable, x86-64, statically linked
```

### 0.2 Snapshot existing `jelly` configs (read-only backup)
```bash
ssh root@jelly 'mkdir -p /root/shepherd-migration-backup && \
  cp -a /etc/kea/kea-dhcp4.conf /etc/kea/kea-dhcp6.conf /etc/radvd.conf /root/shepherd-migration-backup/ && \
  cp -a /etc/AdGuardHome.yaml /root/shepherd-migration-backup/ 2>/dev/null || \
  cp -a /opt/AdGuardHome/AdGuardHome.yaml /root/shepherd-migration-backup/'
```

### 0.3 Create unprivileged service account, directories, and install artifacts on `jelly`
```bash
scp bin/shepherd-linux-amd64 root@jelly:/usr/local/bin/shepherd.new
scp deploy/openrc/shepherd.initd root@jelly:/etc/init.d/shepherd
scp deploy/openrc/shepherd.confd root@jelly:/etc/conf.d/shepherd

ssh root@jelly '
  set -e
  addgroup -S shepherd 2>/dev/null || true
  adduser -S -D -H -G shepherd -s /sbin/nologin shepherd 2>/dev/null || true
  # Allow Shepherd to read Caddy TLS certs for native DoT (:853)
  addgroup shepherd caddy 2>/dev/null || true

  install -d -m 0750 -o shepherd -g shepherd /var/lib/shepherd /var/log/shepherd
  install -d -m 0755 -o shepherd -g shepherd /run/shepherd

  chmod 0755 /usr/local/bin/shepherd.new /etc/init.d/shepherd
  mv -f /usr/local/bin/shepherd.new /usr/local/bin/shepherd

  # Required for unprivileged binding of ports 53/67/547/853, raw ICMPv6 RA, and netlink/conntrack
  apk add --no-cache libcap-utils >/dev/null
  setcap cap_net_bind_service,cap_net_raw,cap_net_admin+ep /usr/local/bin/shepherd
  getcap /usr/local/bin/shepherd
'
```

### 0.4 Enable conntrack accounting (`net.netfilter.nf_conntrack_acct=1`)
`jelly` currently has `net.netfilter.nf_conntrack_acct = 0`, which leaves kernel conntrack per-flow byte and packet counters disabled. Enable it before shadow-mode testing and persist it via `/etc/sysctl.d/99-shepherd.conf` so Shepherd's per-device bandwidth telemetry works immediately and across reboots:

```bash
ssh root@jelly '
  set -e
  cat <<EOF >/etc/sysctl.d/99-shepherd.conf
# Enable netfilter conntrack byte/packet accounting for Shepherd per-device bandwidth telemetry
net.netfilter.nf_conntrack_acct = 1
EOF
  sysctl -w net.netfilter.nf_conntrack_acct=1
  sysctl net.netfilter.nf_conntrack_acct
  # Expected: net.netfilter.nf_conntrack_acct = 1
'
```

---

## 1. Config Import & Drift Audit

Run the Jelly importer against the live read-only config files (either via CLI or via the Web UI Importer tab in Phase 2):

```bash
ssh root@jelly 'shepherd import \
  --kea4 /root/shepherd-migration-backup/kea-dhcp4.conf \
  --kea6 /root/shepherd-migration-backup/kea-dhcp6.conf \
  --adguard /root/shepherd-migration-backup/AdGuardHome.yaml \
  --radvd /root/shepherd-migration-backup/radvd.conf \
  --out /root/shepherd-migration-backup/shepherd-state.yaml'
```

### Review Conflict Report Carefully
Inspect every conflict reported by the importer before applying:
- **Known drift (`nanami`):** `kea-dhcp4` reserves `192.168.0.110`, whereas `AdGuardHome.yaml` has a stale rewrite `nanami -> 192.168.0.96`. The importer defaults to keeping the `kea-dhcp4` reservation (`192.168.0.110`) and flags a `high` severity `dns_ip_mismatch` conflict. Verify which IP `nanami` currently holds (`ip neigh show | grep -E '192\.168\.0\.(96|110)'`) and adjust `shepherd-state.yaml` if needed.
- Verify both subnets imported cleanly:
  - `eth3`: `192.168.0.0/17` with `known` and `unknown` DHCPv4 pools, IPv6 pool (`::1000`–`::ffff`), and `radvd` M+O flags (`ra_managed_flag`, `ra_other_config_flag`, `ra_autonomous_flag`, MTU, max interval).
  - `br-pan`: `192.168.128.0/24` with its DHCPv4 pool and reservations.
- Verify all AdGuardHome blocklists (preserving enabled/disabled states), `$client` and `@@||...^$important` user rules, upstreams, and wildcard custom records (`*.dev.gfx`, `*.prod.gfx`, `*.uat.gfx`, `dove`, `owl`, `mainnet-1..3`, `lion`).

Validate locally before touching any running daemon:
```bash
ssh root@jelly 'shepherd validate -f /root/shepherd-migration-backup/shepherd-state.yaml'
```

---

## 2. Shadow-Mode Testing (Zero Impact on Live Traffic)

Keep `AdGuardHome`, `kea-dhcp4`, `kea-dhcp6`, and `radvd` running normally!

### 2.1 Start Shepherd in shadow mode (API/UI + non-conflicting DNS test port)
1. In `/etc/conf.d/shepherd`, temporarily set:
   ```sh
   SHEPHERD_EXTRA_ARGS="--no-dataplane"
   ```
   *(Or edit `shepherd-state.yaml` temporarily so `dns.port: 5353`, `dns.dot_enabled: false`, `dhcpv4_enabled: false`, `dhcpv6_enabled: false`, `ra_enabled: false` to exercise the real DNS resolver on port `5353` alongside AdGuardHome on `53`.)*
2. Add the reverse proxy block from `deploy/openrc/Caddyfile.snippet` to `/etc/caddy/Caddyfile` and reload Caddy (`rc-service caddy reload`).
3. Start Shepherd:
   ```bash
   rc-service shepherd start
   rc-service shepherd status
   shepherd status
   ```
4. Open the Web UI via Caddy, complete first-run admin bootstrap, create a CLI API token (`SHEPHERD_TOKEN`), and apply the imported state:
   ```bash
   export SHEPHERD_TOKEN="<token>"
   shepherd diff -f /root/shepherd-migration-backup/shepherd-state.yaml
   shepherd apply -f /root/shepherd-migration-backup/shepherd-state.yaml
   ```

### 2.2 Shadow-Mode Verification Checklist
- [ ] **Local DNS parity** (when testing on port `5353`):
  ```bash
  dig +short @127.0.0.1 -p 5353 jelly.a
  dig +short @127.0.0.1 -p 5353 nanami.a
  dig +short @127.0.0.1 -p 5353 test.dev.gfx
  dig +short @127.0.0.1 -p 5353 dove
  dig +short @127.0.0.1 -p 5353 -x 192.168.0.110
  ```
- [ ] **Blocking & allowlists:** Use the UI **DNS → Test Domain** tool to verify blocked domains, `@@||...^$important` exceptions, and `$client='...'` per-client rules.
- [ ] **Upstreams:** Confirm encrypted upstreams (`DoH`/`DoT`/`sdns://`) resolve external names cleanly (`dig @127.0.0.1 -p 5353 example.com`).
- [ ] **Monitoring & Topology:** Confirm WAN probes (`eth1`), host metrics, conntrack per-device bandwidth, and Zyxel switch/AP SNMP/LLDP topology populate accurately.
- [ ] **TLS / DoT certs:** Confirm Shepherd reads Caddy's cert & key files cleanly without permission errors (`grep -i tls /var/log/shepherd/shepherd.log`).

---

## 3. Staged Live Cutover

Perform cutover in two small reversible steps: **DNS first**, then **DHCPv4/v6 + RA**.

### Step 3.1: Pause Monit watches on legacy services
Prevent Monit from auto-restarting legacy daemons during cutover:
```bash
monit unmonitor adguardhome
monit unmonitor kea-dhcp4
monit unmonitor kea-dhcp6
monit unmonitor radvd
```
*(Verify exact service names with `monit summary` first.)*

### Step 3.2: Cut over DNS (Port 53 / 853 / DoH)
1. Remove `--no-dataplane` from `/etc/conf.d/shepherd`.
2. Ensure `shepherd-state.yaml` has `dns.port: 53`, `dns.dot_enabled: true`, `dns.dot_port: 853`, and (temporarily for this step) `dhcpv4_enabled: false`, `dhcpv6_enabled: false`, `ra_enabled: false`.
3. Apply state, stop AdGuardHome, and restart Shepherd:
   ```bash
   rc-service adguardhome stop
   # Verify port 53/853 are free:
   ss -tulnp | grep -E ':(53|853)\b' || true
   rc-service shepherd restart
   ```
4. Verify live DNS from both `jelly` and a LAN client on `eth3`:
   ```bash
   dig +short @192.168.0.1 jelly.a
   dig +short @192.168.0.1 nanami
   dig +short @192.168.0.1 test.dev.gfx
   dig +short @192.168.0.1 cloudflare.com
   # Verify DoT (853) and DoH (/dns-query):
   kdig +tls @192.168.0.1 cloudflare.com 2>/dev/null || openssl s_client -connect 192.168.0.1:853 </dev/null | head -n 5
   ```
5. Confirm queries appear in Shepherd's live **DNS Query Log** UI and `shepherd.err` is clean.

### Step 3.3: Cut over DHCPv4, DHCPv6, and ICMPv6 RA
1. Stop legacy DHCP & RA daemons:
   ```bash
   rc-service radvd stop
   rc-service kea-dhcp6 stop
   rc-service kea-dhcp4 stop
   ss -ulnp | grep -E ':(67|547)\b' || true
   ```
2. Apply full `shepherd-state.yaml` with `dhcpv4_enabled: true`, `dhcpv6_enabled: true`, and `ra_enabled: true` on `eth3` (and `dhcpv4_enabled: true` on `br-pan`):
   ```bash
   shepherd apply -f /root/shepherd-migration-backup/shepherd-state.yaml
   ```
3. Verify DHCPv4/v6 & RA health:
   - Check `ss -ulnp | grep -E ':(67|547)\b'` shows `shepherd`.
   - Renew DHCP on a test client on `eth3` and verify it receives its reserved IP (or known/unknown pool IP), gateway `192.168.0.1`, DNS `192.168.0.1`, and instant local DNS resolution.
   - Verify a client on `br-pan` receives an IP in `192.168.128.0/24`.
   - Verify IPv6 Router Advertisements on `eth3` from a LAN host:
     ```bash
     rdisc6 -1 <lan-iface>
     # Confirm Managed (M) and Other (O) flags, current PD /64 prefix, and RDNSS match radvd.conf
     ```
   - Verify active leases appear in Shepherd UI under **Networks & DHCP**.

### Step 3.4: Persist boot configuration (after 24–48h clean soak)
Only after Shepherd has run cleanly for 24–48 hours:
```bash
rc-update add shepherd default
rc-update del adguardhome default
rc-update del kea-dhcp4 default
rc-update del kea-dhcp6 default
rc-update del radvd default
```
Update `/etc/monitrc` (or `/etc/monit.d/`) to monitor `shepherd` via `/run/shepherd/shepherd.pid` and `http://127.0.0.1:8080/api/v1/health`, then run `monit reload`.

---

## 4. Instant Rollback Procedure (< 30 Seconds)

If anything behaves unexpectedly during or after cutover, restore the entire legacy stack immediately:

```bash
# 1. Stop Shepherd (releases ports 53, 67, 547, 853 and raw RA socket)
rc-service shepherd stop

# 2. Restart legacy services with their untouched configs
rc-service adguardhome start
rc-service kea-dhcp4 start
rc-service kea-dhcp6 start
rc-service radvd start

# 3. Re-enable Monit watches
monit monitor adguardhome
monit monitor kea-dhcp4
monit monitor kea-dhcp6
monit monitor radvd

# 4. Verify legacy health
rc-service adguardhome status
rc-service kea-dhcp4 status
rc-service kea-dhcp6 status
rc-service radvd status
dig +short @192.168.0.1 cloudflare.com
```

---

## 5. Zero-Downtime Binary Upgrades (Post-Cutover)

Shepherd supports zero-packet-drop binary upgrades via `SO_REUSEPORT`, inherited listener FDs, and ephemeral state handoff (active timed DNS adblock pauses survive across upgrades):

```bash
# 1. Build and upload new static binary to a staging path
make build-alpine
scp bin/shepherd-linux-amd64 root@jelly:/usr/local/bin/shepherd.new

# 2. Set capabilities on the new binary and atomically replace
ssh root@jelly '
  set -e
  chmod 0755 /usr/local/bin/shepherd.new
  setcap cap_net_bind_service,cap_net_raw,cap_net_admin+ep /usr/local/bin/shepherd.new
  mv -f /usr/local/bin/shepherd.new /usr/local/bin/shepherd
  rc-service shepherd upgrade
'
```

If the new binary fails startup or readiness self-check, the parent process automatically aborts the upgrade, logs the error to `/var/log/shepherd/shepherd.err`, and continues serving DNS/DHCP/UI uninterrupted.
