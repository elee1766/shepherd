package main

import (
	"strings"
	"testing"

	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
)

const jellyKea4Fixture = `{
  // Realistic jelly kea-dhcp4.conf with eth3 LAN + br-pan + known/unknown pools
  "Dhcp4": {
    "valid-lifetime": 4000,
    "max-valid-lifetime": 86400,
    "authoritative": true,
    "interfaces-config": {
      "interfaces": ["eth3", "br-pan"]
    },
    "option-data": [
      { "name": "domain-name", "data": "a" },
      { "name": "domain-name-servers", "data": "192.168.0.1" }
    ],
    "subnet4": [
      {
        "id": 1,
        "subnet": "192.168.0.0/17",
        "interface": "eth3",
        "valid-lifetime": 7200,
        "max-valid-lifetime": 86400,
        "authoritative": true,
        "option-data": [
          { "name": "routers", "data": "192.168.0.1" },
          { "name": "domain-name-servers", "data": "192.168.0.1" },
          { "name": "ntp-servers", "data": "192.168.0.1" }
        ],
        "pools": [
          {
            "pool": "192.168.1.0 - 192.168.100.255",
            "client-class": "gen#_AND_#KNOWN#"
          },
          {
            "pool": "192.168.101.0 - 192.168.127.254",
            "client-class": "gen#!KNOWN#"
          }
        ],
        "reservations": [
          {
            "hw-address": "AA:BB:CC:DD:EE:01",
            "ip-address": "192.168.0.110",
            "hostname": "nanami"
          },
          {
            "hw-address": "aa:bb:cc:dd:ee:02",
            "ip-address": "192.168.0.10",
            "hostname": "nas"
          },
          {
            "hw-address": "aa:bb:cc:dd:ee:03",
            "ip-address": "192.168.0.50",
            "hostname": "workstation"
          }
        ]
      },
      {
        "id": 2,
        "subnet": "192.168.128.0/24",
        "interface": "br-pan",
        "valid-lifetime": 3600,
        "authoritative": true,
        "option-data": [
          { "name": "routers", "data": "192.168.128.1" },
          { "name": "domain-name-servers", "data": "192.168.0.1" }
        ],
        "pools": [
          {
            "pool": "192.168.128.100 - 192.168.128.200"
          }
        ],
        "reservations": [
          {
            "hw-address": "aa:bb:cc:dd:ee:99",
            "ip-address": "192.168.128.10",
            "hostname": "pan-node"
          }
        ]
      }
    ]
  }
}`

const jellyKea6Fixture = `{
  /* jelly kea-dhcp6.conf */
  "Dhcp6": {
    "interfaces-config": {
      "interfaces": ["eth3"]
    },
    "option-data": [
      { "name": "dns-servers", "data": "2601:db8:abcd:1::1" }
    ],
    "subnet6": [
      {
        "id": 1,
        "subnet": "2601:db8:abcd:1::/64",
        "interface": "eth3",
        "pools": [
          { "pool": "2601:db8:abcd:1::1000 - 2601:db8:abcd:1::ffff" }
        ],
        "reservations": [
          {
            "hw-address": "aa:bb:cc:dd:ee:01",
            "ip-addresses": ["2601:db8:abcd:1::110"],
            "hostname": "nanami"
          }
        ]
      }
    ]
  }
}`

const jellyRadvdFixture = `
# jelly radvd.conf
interface eth3 {
    AdvSendAdvert on;
    MinRtrAdvInterval 30;
    MaxRtrAdvInterval 100;
    AdvManagedFlag on;
    AdvOtherConfigFlag on;
    AdvLinkMTU 1500;

    prefix ::/64 {
        AdvOnLink on;
        AdvAutonomous on;
        AdvRouterAddr off;
    };

    RDNSS 2601:db8:abcd:1::1 {
        AdvRDNSSLifetime 300;
    };

    DNSSL a {
        AdvDNSSLLifetime 300;
    };
};
`

const jellyAdGuardFixture = `
dns:
  bind_hosts:
    - 0.0.0.0
  port: 53
  upstream_dns:
    - https://dns10.quad9.net:443/dns-query
    - https://1.1.1.1/dns-query
    - tls://dns.cloudflare.com
    - "# comment line ignored"
    - "[/corp.internal/]10.0.0.1"
  fallback_dns:
    - https://dns.quad9.net/dns-query
  bootstrap_dns:
    - 1.1.1.1
    - 8.8.8.8
  upstream_mode: parallel
  refuse_any: true
  cache_ttl_min: 60
  cache_ttl_max: 3600
  cache_optimistic: true
querylog:
  enabled: true
  ignored:
    - connectivity-check.ubuntu.com
    - "|^.*\\.arpa$|"
filters:
  - enabled: true
    url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt
    name: AdGuard DNS filter
    id: 1
  - enabled: false
    url: https://big.oisd.nl/
    name: OISD Big
    id: 2
  - enabled: true
    url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_2.txt
    name: AdAway Default Blocklist
    id: 3
user_rules:
  - "@@||s.youtube.com^$important"
  - "||tiktok.com^$client='192.168.0.50'"
  - "||ads.example.net^"
filtering:
  protection_enabled: true
  blocking_mode: nxdomain
  blocked_response_ttl: 10
  rewrites:
    - domain: jelly
      answer: 192.168.0.1
    - domain: nas
      answer: 192.168.0.10
    - domain: nanami
      answer: 192.168.0.96
    - domain: "*.dev.gfx"
      answer: 192.168.0.200
    - domain: "*.prod.gfx"
      answer: 192.168.0.201
    - domain: "*.uat.gfx"
      answer: 192.168.0.202
    - domain: dove
      answer: 192.168.0.20
    - domain: owl
      answer: 192.168.0.21
    - domain: mainnet-1
      answer: 192.168.0.31
    - domain: mainnet-2
      answer: 192.168.0.32
    - domain: mainnet-3
      answer: 192.168.0.33
    - domain: lion
      answer: 192.168.0.40
`

func TestJellyImporter_FullJellyConfigs(t *testing.T) {
	imp := NewJellyImporter()
	res, err := imp.Import(
		[]byte(jellyKea4Fixture),
		[]byte(jellyKea6Fixture),
		[]byte(jellyAdGuardFixture),
		[]byte(jellyRadvdFixture),
	)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if res == nil {
		t.Fatal("expected non-nil *ImportResult")
	}

	// Must pass full Shepherd registry normalization & validation with 0 errors.
	if errs := registry.NormalizeAndValidate(res.State.Clone()); len(errs) > 0 {
		t.Fatalf("NormalizeAndValidate returned errors: %v", errs)
	}

	// System hostname & domain
	if res.State.System.Hostname != "jelly" {
		t.Errorf("System.Hostname = %q, want %q", res.State.System.Hostname, "jelly")
	}
	if res.State.System.LocalDomain != "a" {
		t.Errorf("System.LocalDomain = %q, want %q", res.State.System.LocalDomain, "a")
	}

	// Networks: eth3 + br-pan
	if len(res.State.Networks) != 2 {
		t.Fatalf("expected 2 networks, got %d", len(res.State.Networks))
	}
	netByIface := make(map[string]model.Network)
	for _, n := range res.State.Networks {
		netByIface[n.Interface] = n
	}

	eth3, ok := netByIface["eth3"]
	if !ok {
		t.Fatalf("missing eth3 network")
	}
	if eth3.IPv4CIDR != "192.168.0.0/17" || eth3.IPv4Gateway != "192.168.0.1" {
		t.Errorf("eth3 IPv4 = %s gw %s, want 192.168.0.0/17 gw 192.168.0.1", eth3.IPv4CIDR, eth3.IPv4Gateway)
	}
	if !eth3.Authoritative || eth3.LeaseDurationSec != 7200 || eth3.MaxLeaseDurationSec != 86400 {
		t.Errorf("eth3 DHCP timing/auth = auth:%v lease:%d max:%d", eth3.Authoritative, eth3.LeaseDurationSec, eth3.MaxLeaseDurationSec)
	}
	if len(eth3.DHCPv4Pools) != 2 {
		t.Fatalf("eth3 expected 2 pools, got %d", len(eth3.DHCPv4Pools))
	}
	if eth3.DHCPv4Pools[0].ClientClass != "known" || eth3.DHCPv4Pools[0].Start != "192.168.1.0" || eth3.DHCPv4Pools[0].End != "192.168.100.255" {
		t.Errorf("eth3 pool[0] = %+v, want known 192.168.1.0-192.168.100.255", eth3.DHCPv4Pools[0])
	}
	if eth3.DHCPv4Pools[1].ClientClass != "unknown" || eth3.DHCPv4Pools[1].Start != "192.168.101.0" || eth3.DHCPv4Pools[1].End != "192.168.127.254" {
		t.Errorf("eth3 pool[1] = %+v, want unknown 192.168.101.0-192.168.127.254", eth3.DHCPv4Pools[1])
	}

	// IPv6 + radvd merged onto eth3
	if !eth3.DHCPv6Enabled || eth3.IPv6Mode != "pd-auto" {
		t.Errorf("eth3 IPv6 = enabled:%v mode:%q, want enabled:true mode:pd-auto", eth3.DHCPv6Enabled, eth3.IPv6Mode)
	}
	if eth3.DHCPv6PoolStart != "::1000" || eth3.DHCPv6PoolEnd != "::ffff" {
		t.Errorf("eth3 DHCPv6 pool = %s - %s, want ::1000 - ::ffff", eth3.DHCPv6PoolStart, eth3.DHCPv6PoolEnd)
	}
	if eth3.DHCPv6DNSServer != "2601:db8:abcd:1::1" {
		t.Errorf("eth3 DHCPv6DNSServer = %q, want 2601:db8:abcd:1::1", eth3.DHCPv6DNSServer)
	}
	if !eth3.RAEnabled || !eth3.RAManagedFlag || !eth3.RAOtherConfigFlag || !eth3.RAAutonomousFlag {
		t.Errorf("eth3 RA flags = enabled:%v M:%v O:%v A:%v, want all true",
			eth3.RAEnabled, eth3.RAManagedFlag, eth3.RAOtherConfigFlag, eth3.RAAutonomousFlag)
	}
	if eth3.RAMTU != 1500 || eth3.RAMaxIntervalSec != 100 || !eth3.RAAdvertiseDNS {
		t.Errorf("eth3 RA MTU/interval/RDNSS = mtu:%d maxInt:%d rdnss:%v, want 1500/100/true",
			eth3.RAMTU, eth3.RAMaxIntervalSec, eth3.RAAdvertiseDNS)
	}

	// br-pan network
	brPan, ok := netByIface["br-pan"]
	if !ok {
		t.Fatalf("missing br-pan network")
	}
	if brPan.IPv4CIDR != "192.168.128.0/24" || brPan.IPv4Gateway != "192.168.128.1" {
		t.Errorf("br-pan IPv4 = %s gw %s, want 192.168.128.0/24 gw 192.168.128.1", brPan.IPv4CIDR, brPan.IPv4Gateway)
	}
	if len(brPan.DHCPv4Pools) != 1 || brPan.DHCPv4Pools[0].ClientClass != "any" {
		t.Errorf("br-pan pools = %+v, want 1 pool with client_class=any", brPan.DHCPv4Pools)
	}

	// Devices & nanami IPv4 + IPv6 reservation
	devByName := make(map[string]model.Device)
	for _, d := range res.State.Devices {
		devByName[d.Hostname] = d
	}
	nanami, ok := devByName["nanami"]
	if !ok {
		t.Fatalf("missing nanami device")
	}
	if len(nanami.Reservations) != 1 || nanami.Reservations[0].IPv4 != "192.168.0.110" || nanami.Reservations[0].IPv6InterfaceID != "::110" {
		t.Errorf("nanami reservations = %+v, want IPv4 192.168.0.110 + IPv6 ::110", nanami.Reservations)
	}

	// Drift conflict detection: nanami mismatch between kea-dhcp4 (192.168.0.110) and adguardhome (192.168.0.96)
	var nanamiConflict *Conflict
	for i := range res.Conflicts {
		if res.Conflicts[i].Key == "nanami" {
			nanamiConflict = &res.Conflicts[i]
			break
		}
	}
	if nanamiConflict == nil {
		t.Fatalf("expected high-severity conflict for nanami IP mismatch, got conflicts: %+v", res.Conflicts)
	}
	if nanamiConflict.SourceA != "kea-dhcp4" || nanamiConflict.ValueA != "192.168.0.110" ||
		nanamiConflict.SourceB != "adguardhome" || nanamiConflict.ValueB != "192.168.0.96" ||
		nanamiConflict.Severity != "high" {
		t.Errorf("unexpected nanami conflict: %+v", *nanamiConflict)
	}

	// DNS settings: upstreams, blocklists (enabled & disabled), user rules, querylog ignored
	if len(res.State.DNS.Upstreams) != 3 {
		t.Errorf("DNS.Upstreams = %v, want 3 valid upstreams", res.State.DNS.Upstreams)
	}
	if len(res.State.DNS.FallbackUpstreams) != 1 || res.State.DNS.FallbackUpstreams[0] != "https://dns.quad9.net/dns-query" {
		t.Errorf("DNS.FallbackUpstreams = %v", res.State.DNS.FallbackUpstreams)
	}
	if res.State.DNS.UpstreamMode != "parallel" || !res.State.DNS.RefuseANY ||
		res.State.DNS.CacheMinTTL != 60 || res.State.DNS.CacheMaxTTL != 3600 {
		t.Errorf("DNS resolver config mismatch: %+v", res.State.DNS)
	}
	if res.State.DNS.BlockingMode != "nxdomain" || res.State.DNS.BlockedTTL != 10 {
		t.Errorf("DNS blocking config = mode:%q ttl:%d", res.State.DNS.BlockingMode, res.State.DNS.BlockedTTL)
	}
	if len(res.State.DNS.QueryLogIgnored) != 2 {
		t.Errorf("DNS.QueryLogIgnored = %v, want 2 entries", res.State.DNS.QueryLogIgnored)
	}
	if len(res.State.DNS.Blocklists) != 3 {
		t.Fatalf("DNS.Blocklists = %d, want 3", len(res.State.DNS.Blocklists))
	}
	if !res.State.DNS.Blocklists[0].Enabled || res.State.DNS.Blocklists[1].Enabled || !res.State.DNS.Blocklists[2].Enabled {
		t.Errorf("blocklist enabled flags not preserved: %+v", res.State.DNS.Blocklists)
	}
	if len(res.State.DNS.UserRules) != 3 ||
		res.State.DNS.UserRules[0] != "@@||s.youtube.com^$important" ||
		res.State.DNS.UserRules[1] != "||tiktok.com^$client='192.168.0.50'" {
		t.Errorf("DNS.UserRules not preserved verbatim: %v", res.State.DNS.UserRules)
	}

	// Custom DNS records: wildcards + standalone hosts present; jelly, nas (matches Kea), nanami (conflict kept Kea) absent!
	recMap := make(map[string]model.DNSRecord)
	for _, r := range res.State.DNS.CustomRecords {
		recMap[r.Domain] = r
	}
	for _, shouldNotExist := range []string{"jelly", "nas", "nanami"} {
		if _, found := recMap[shouldNotExist]; found {
			t.Errorf("custom_records should NOT contain %q (auto-generated or reconciled)", shouldNotExist)
		}
	}
	wantCustom := map[string]string{
		"*.dev.gfx":  "192.168.0.200",
		"*.prod.gfx": "192.168.0.201",
		"*.uat.gfx":  "192.168.0.202",
		"dove":       "192.168.0.20",
		"owl":        "192.168.0.21",
		"mainnet-1":  "192.168.0.31",
		"mainnet-2":  "192.168.0.32",
		"mainnet-3":  "192.168.0.33",
		"lion":       "192.168.0.40",
	}
	if len(res.State.DNS.CustomRecords) != len(wantCustom) {
		t.Fatalf("CustomRecords count = %d, want %d (%+v)", len(res.State.DNS.CustomRecords), len(wantCustom), res.State.DNS.CustomRecords)
	}
	for dom, wantIP := range wantCustom {
		rec, ok := recMap[dom]
		if !ok || rec.Type != "A" || rec.Value != wantIP {
			t.Errorf("custom record %q = %+v, want A %s", dom, rec, wantIP)
		}
	}

	// Stats check
	if res.Stats.Networks != 2 || res.Stats.Devices != 4 || res.Stats.Reservations != 4 ||
		res.Stats.Blocklists != 3 || res.Stats.UserRules != 3 ||
		res.Stats.Upstreams != 3 || res.Stats.CustomRecords != len(wantCustom) {
		t.Errorf("unexpected ImportStats: %+v", res.Stats)
	}
	// Conditional upstream should emit a warning
	if len(res.Warnings) == 0 {
		t.Errorf("expected warning for conditional upstream [/corp.internal/]10.0.0.1")
	}
}

func TestJellyImporter_EdgeCasesAndConflictsStillValidate(t *testing.T) {
	kea4 := `{
	  "Dhcp4": {
	    "client-classes": [
	      { "name": "known-clients", "test": "member('KNOWN')" },
	      { "name": "unknown-clients", "test": "not member('KNOWN')" }
	    ],
	    "subnet4": [
	      {
	        "id": 1,
	        "subnet": "10.10.0.0/24",
	        "interface": "eth0",
	        "pools": [
	          { "pool": "10.10.0.16/28", "client-class": "known-clients" },
	          { "pool": "10.10.0.32 - 10.10.0.63", "client-class": "unknown-clients" }
	        ],
	        "reservations": [
	          { "hw-address": "00:11:22:33:44:55", "ip-address": "10.10.0.5", "hostname": "alpha" },
	          { "hw-address": "00:11:22:33:44:66", "ip-address": "10.10.0.5", "hostname": "beta-dup-ip" },
	          { "hw-address": "00:11:22:33:44:55", "ip-address": "10.10.0.6", "hostname": "gamma-dup-mac" }
	        ]
	      }
	    ]
	  }
	}`
	kea6 := `{
	  "Dhcp6": {
	    "subnet6": [
	      {
	        "id": 1,
	        "subnet": "fd00:1234::/64",
	        "interface": "eth0",
	        "pools": [{ "pool": "fd00:1234::1 - fd00:1234::ff" }]
	      }
	    ]
	  }
	}`

	imp := NewJellyImporter()
	res, err := imp.Import([]byte(kea4), []byte(kea6), nil, nil)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if errs := registry.NormalizeAndValidate(res.State.Clone()); len(errs) > 0 {
		t.Fatalf("NormalizeAndValidate failed on edge-case import: %v", errs)
	}
	net0 := res.State.Networks[0]
	if net0.DHCPv4Pools[0].ClientClass != "known" || net0.DHCPv4Pools[0].Start != "10.10.0.16" || net0.DHCPv4Pools[0].End != "10.10.0.31" {
		t.Errorf("CIDR known pool = %+v", net0.DHCPv4Pools[0])
	}
	if net0.DHCPv4Pools[1].ClientClass != "unknown" {
		t.Errorf("unknown pool = %+v", net0.DHCPv4Pools[1])
	}
	if net0.IPv6Mode != "static" || net0.IPv6Prefix != "fd00:1234::/64" {
		t.Errorf("expected static IPv6 fd00:1234::/64, got mode=%q prefix=%q", net0.IPv6Mode, net0.IPv6Prefix)
	}
	// Reserved ::1 start adjusted to ::2 so validation passes
	if net0.DHCPv6PoolStart != "::2" || net0.DHCPv6PoolEnd != "::ff" {
		t.Errorf("expected adjusted IPv6 pool ::2 - ::ff, got %s - %s", net0.DHCPv6PoolStart, net0.DHCPv6PoolEnd)
	}
	if len(res.Conflicts) != 2 {
		t.Errorf("expected 2 conflicts (duplicate_ip + duplicate_mac), got %d: %+v", len(res.Conflicts), res.Conflicts)
	}
}

func TestJellyImporter_InvalidSyntaxReturnsError(t *testing.T) {
	imp := NewJellyImporter()
	if _, err := imp.Import([]byte(`{bad json`), nil, nil, nil); err == nil {
		t.Errorf("expected error for invalid kea4 JSON")
	}
	if _, err := imp.Import(nil, []byte(`{"Dhcp6": null}`), nil, nil); err == nil {
		t.Errorf("expected error for missing Dhcp6 object")
	}
	if _, err := imp.Import(nil, nil, []byte("dns: [\n"), nil); err == nil {
		t.Errorf("expected error for invalid AdGuardHome YAML")
	}
	if _, err := imp.Import(nil, nil, nil, []byte(`interface eth3 missing-brace`)); err == nil {
		t.Errorf("expected error for malformed radvd.conf")
	}
}

func TestJellyImporter_MultipleGatewayRewritesPreserveCustomRecords(t *testing.T) {
	kea4 := `{
	  "Dhcp4": {
	    "option-data": [{ "name": "domain-name", "data": "lan" }],
	    "subnet4": [
	      {
	        "id": 1,
	        "subnet": "192.168.0.0/24",
	        "interface": "eth3",
	        "option-data": [{ "name": "routers", "data": "192.168.0.1" }]
	      }
	    ]
	  }
	}`
	adguard := `
filtering:
  rewrites:
    - domain: jelly
      answer: 192.168.0.1
    - domain: jelly.lan
      answer: 192.168.0.1
    - domain: grafana.lan
      answer: 192.168.0.1
    - domain: dns.lan
      answer: 192.168.0.1
    - domain: metrics
      answer: 192.168.0.1
`

	imp := NewJellyImporter()
	res, err := imp.Import([]byte(kea4), nil, []byte(adguard), nil)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if errs := registry.NormalizeAndValidate(res.State.Clone()); len(errs) > 0 {
		t.Fatalf("NormalizeAndValidate failed: %v", errs)
	}
	if res.State.System.Hostname != "jelly" {
		t.Fatalf("System.Hostname = %q, want %q", res.State.System.Hostname, "jelly")
	}

	got := make(map[string]model.DNSRecord, len(res.State.DNS.CustomRecords))
	for _, r := range res.State.DNS.CustomRecords {
		got[r.Domain] = r
	}
	for _, excluded := range []string{"jelly", "jelly.lan"} {
		if _, found := got[excluded]; found {
			t.Errorf("router hostname rewrite %q should not be duplicated in CustomRecords", excluded)
		}
	}
	for _, wantDom := range []string{"grafana.lan", "dns.lan", "metrics"} {
		rec, ok := got[wantDom]
		if !ok || rec.Type != "A" || rec.Value != "192.168.0.1" {
			t.Errorf("missing or wrong gateway CustomRecord %q: got %+v", wantDom, rec)
		}
	}
	if len(res.State.DNS.CustomRecords) != 3 {
		t.Fatalf("CustomRecords count = %d, want 3: %+v", len(res.State.DNS.CustomRecords), res.State.DNS.CustomRecords)
	}
}

func TestJellyImporter_SameHostnameSameSubnetCreatesDistinctDevices(t *testing.T) {
	kea4 := `{
	  "Dhcp4": {
	    "subnet4": [
	      {
	        "id": 1,
	        "subnet": "192.168.0.0/24",
	        "interface": "eth3",
	        "reservations": [
	          { "hw-address": "aa:bb:cc:dd:ee:01", "ip-address": "192.168.0.20", "hostname": "laptop" },
	          { "hw-address": "aa:bb:cc:dd:ee:02", "ip-address": "192.168.0.21", "hostname": "laptop" },
	          { "hw-address": "aa:bb:cc:dd:ee:03", "ip-address": "192.168.0.22", "hostname": "laptop" },
	          { "hw-address": "aa:bb:cc:dd:ee:10", "ip-address": "192.168.0.10", "hostname": "nas" },
	          { "hw-address": "aa:bb:cc:dd:ee:11", "ip-address": "192.168.0.10", "hostname": "nas" }
	        ]
	      },
	      {
	        "id": 2,
	        "subnet": "192.168.128.0/24",
	        "interface": "br-pan",
	        "reservations": [
	          { "hw-address": "aa:bb:cc:dd:ee:04", "ip-address": "192.168.128.20", "hostname": "laptop" }
	        ]
	      }
	    ]
	  }
	}`

	imp := NewJellyImporter()
	res, err := imp.Import([]byte(kea4), nil, nil, nil)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if errs := registry.NormalizeAndValidate(res.State.Clone()); len(errs) > 0 {
		t.Fatalf("NormalizeAndValidate failed: %v", errs)
	}

	devByHost := make(map[string]model.Device, len(res.State.Devices))
	for _, d := range res.State.Devices {
		devByHost[d.Hostname] = d
	}

	// laptop merged across eth3 + br-pan (different subnets)
	laptop, ok := devByHost["laptop"]
	if !ok {
		t.Fatalf("missing laptop device")
	}
	if len(laptop.MACs) != 2 || len(laptop.Reservations) != 2 {
		t.Errorf("laptop should merge multi-subnet NICs only: macs=%v res=%+v", laptop.MACs, laptop.Reservations)
	}

	// laptop-2 and laptop-3 created as distinct devices on eth3 with distinct IPs
	laptop2, ok := devByHost["laptop-2"]
	if !ok || len(laptop2.Reservations) != 1 || laptop2.Reservations[0].IPv4 != "192.168.0.21" ||
		len(laptop2.MACs) != 1 || laptop2.MACs[0] != "aa:bb:cc:dd:ee:02" {
		t.Errorf("unexpected laptop-2 device: %+v", laptop2)
	}
	laptop3, ok := devByHost["laptop-3"]
	if !ok || len(laptop3.Reservations) != 1 || laptop3.Reservations[0].IPv4 != "192.168.0.22" ||
		len(laptop3.MACs) != 1 || laptop3.MACs[0] != "aa:bb:cc:dd:ee:03" {
		t.Errorf("unexpected laptop-3 device: %+v", laptop3)
	}

	// nas with two NICs sharing the identical IPv4 on eth3 still merges cleanly
	nas, ok := devByHost["nas"]
	if !ok || len(nas.MACs) != 2 || len(nas.Reservations) != 1 || nas.Reservations[0].IPv4 != "192.168.0.10" {
		t.Errorf("unexpected nas device: %+v", nas)
	}

	// Conflicts recorded for the two same-subnet duplicate hostnames
	dupHostConflicts := 0
	for _, c := range res.Conflicts {
		if c.Kind == "duplicate_hostname" && c.Key == "laptop" {
			dupHostConflicts++
		}
	}
	if dupHostConflicts != 2 {
		t.Errorf("expected 2 duplicate_hostname conflicts for laptop, got %d: %+v", dupHostConflicts, res.Conflicts)
	}
}

func TestJellyImporter_Kea6StandaloneAndUnmatchedReservations(t *testing.T) {
	kea6 := `{
	  "Dhcp6": {
	    "subnet6": [
	      {
	        "id": 1,
	        "subnet": "2601:db8:abcd:1::/64",
	        "interface": "eth3",
	        "reservations": [
	          {
	            "hw-address": "aa:bb:cc:dd:ee:77",
	            "ip-addresses": ["2601:db8:abcd:1::200"],
	            "hostname": "ipv6only"
	          },
	          {
	            "hw-address": "aa:bb:cc:dd:ee:78",
	            "ip-addresses": ["2601:db8:abcd:1::201"]
	          },
	          {
	            "duid": "00:01:00:01:2a:bc:de:f0:11:22:33:44:55:66",
	            "ip-addresses": ["2601:db8:abcd:1::202"],
	            "hostname": "duid-only"
	          }
	        ]
	      }
	    ]
	  }
	}`

	imp := NewJellyImporter()
	res, err := imp.Import(nil, []byte(kea6), nil, nil)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if errs := registry.NormalizeAndValidate(res.State.Clone()); len(errs) > 0 {
		t.Fatalf("NormalizeAndValidate failed: %v", errs)
	}

	devByHost := make(map[string]model.Device, len(res.State.Devices))
	for _, d := range res.State.Devices {
		devByHost[d.Hostname] = d
	}

	v6, ok := devByHost["ipv6only"]
	if !ok {
		t.Fatalf("expected new device for IPv6-only reservation with MAC, got devices: %+v", res.State.Devices)
	}
	if len(v6.MACs) != 1 || v6.MACs[0] != "aa:bb:cc:dd:ee:77" ||
		len(v6.Reservations) != 1 || v6.Reservations[0].IPv6InterfaceID != "::200" {
		t.Errorf("unexpected ipv6only device: %+v", v6)
	}

	v6Anon, ok := devByHost["host6-201"]
	if !ok {
		t.Fatalf("expected generated hostname host6-201 for unnamed IPv6-only MAC reservation, got: %+v", res.State.Devices)
	}
	if len(v6Anon.MACs) != 1 || v6Anon.MACs[0] != "aa:bb:cc:dd:ee:78" ||
		len(v6Anon.Reservations) != 1 || v6Anon.Reservations[0].IPv6InterfaceID != "::201" {
		t.Errorf("unexpected host6-201 device: %+v", v6Anon)
	}

	if _, found := devByHost["duid-only"]; found {
		t.Errorf("duid-only reservation without MAC should not create a device")
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("expected warning for unmatched DUID-only IPv6 reservation, got none")
	}
}

func TestJellyImporter_Kea6DuplicateHostnameSplitsAndAdGuardFilterSchemes(t *testing.T) {
	kea6 := `{
	  "Dhcp6": {
	    "subnet6": [
	      {
	        "id": 1,
	        "subnet": "2601:db8:abcd:1::/64",
	        "interface": "eth3",
	        "reservations": [
	          {
	            "hw-address": "aa:bb:cc:dd:ee:81",
	            "ip-addresses": ["2601:db8:abcd:1::301"],
	            "hostname": "printer"
	          },
	          {
	            "hw-address": "aa:bb:cc:dd:ee:82",
	            "ip-addresses": ["2601:db8:abcd:1::302"],
	            "hostname": "printer"
	          },
	          {
	            "hw-address": "aa:bb:cc:dd:ee:83",
	            "ip-addresses": ["2601:db8:abcd:1::301"],
	            "hostname": "printer"
	          }
	        ]
	      }
	    ]
	  }
	}`
	adguard := `
filters:
  - enabled: true
    url: /etc/adguard/local-blocklist.txt
    name: Local List
    id: 1
  - enabled: true
    url: ftp://example.com/unsupported.txt
    name: Unsupported FTP
    id: 2
  - enabled: true
    url: https://example.com/valid.txt
    name: Valid HTTPS
    id: 3
`

	imp := NewJellyImporter()
	res, err := imp.Import(nil, []byte(kea6), []byte(adguard), nil)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if errs := registry.NormalizeAndValidate(res.State.Clone()); len(errs) > 0 {
		t.Fatalf("NormalizeAndValidate failed: %v", errs)
	}

	devByHost := make(map[string]model.Device, len(res.State.Devices))
	for _, d := range res.State.Devices {
		devByHost[d.Hostname] = d
	}

	p1, ok := devByHost["printer"]
	if !ok {
		t.Fatalf("missing printer device: %+v", res.State.Devices)
	}
	if len(p1.MACs) != 2 || len(p1.Reservations) != 1 || p1.Reservations[0].IPv6InterfaceID != "::301" {
		t.Errorf("printer should merge non-conflicting MACs sharing ::301: %+v", p1)
	}

	p2, ok := devByHost["printer-2"]
	if !ok {
		t.Fatalf("missing split printer-2 device: %+v", res.State.Devices)
	}
	if len(p2.MACs) != 1 || p2.MACs[0] != "aa:bb:cc:dd:ee:82" ||
		len(p2.Reservations) != 1 || p2.Reservations[0].IPv6InterfaceID != "::302" {
		t.Errorf("unexpected printer-2 device: %+v", p2)
	}

	foundConflict := false
	for _, c := range res.Conflicts {
		if c.Kind == "duplicate_hostname" && c.Key == "printer" {
			foundConflict = true
		}
	}
	if !foundConflict {
		t.Errorf("expected duplicate_hostname conflict for Kea6 printer, got %+v", res.Conflicts)
	}

	// AdGuard bare path should normalize to file://, FTP should be skipped with a warning
	if len(res.State.DNS.Blocklists) != 2 {
		t.Fatalf("expected 2 valid blocklists, got %+v", res.State.DNS.Blocklists)
	}
	urls := map[string]bool{}
	for _, b := range res.State.DNS.Blocklists {
		urls[b.URL] = true
	}
	if !urls["file:///etc/adguard/local-blocklist.txt"] || !urls["https://example.com/valid.txt"] {
		t.Errorf("unexpected normalized blocklist URLs: %+v", res.State.DNS.Blocklists)
	}
	foundFTPWarning := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "ftp://example.com/unsupported.txt") {
			foundFTPWarning = true
		}
	}
	if !foundFTPWarning {
		t.Errorf("expected warning for unsupported ftp blocklist URL, got %+v", res.Warnings)
	}
}

func TestJellyImporter_Kea4AndKea6DuplicateIPAndDUIDConflictPreservation(t *testing.T) {
	// 1) Kea4 splits "printer" (ee:81 -> .20) and "printer-2" (ee:82 -> .21),
	//    and has a cross-subnet duplicate MAC (ee:82) trying to reuse hosta's IP (.30).
	// 2) Kea6 gives ::301 to BOTH ee:81 and ee:82 with hostname "printer" (must NOT attach ::301 to printer-2),
	//    and gives a DUID-only conflicting ::20 for "nas" (must NOT overwrite nas's ::10).
	kea4 := `{
	  "Dhcp4": {
	    "subnet4": [
	      {
	        "id": 1,
	        "subnet": "192.168.0.0/24",
	        "interface": "eth3",
	        "reservations": [
	          { "hw-address": "aa:bb:cc:dd:ee:81", "ip-address": "192.168.0.20", "hostname": "printer" },
	          { "hw-address": "aa:bb:cc:dd:ee:82", "ip-address": "192.168.0.21", "hostname": "printer" },
	          { "hw-address": "aa:bb:cc:dd:ee:90", "ip-address": "192.168.0.30", "hostname": "hosta" }
	        ]
	      },
	      {
	        "id": 2,
	        "subnet": "192.168.128.0/24",
	        "interface": "br-pan",
	        "reservations": [
	          { "hw-address": "aa:bb:cc:dd:ee:91", "ip-address": "192.168.128.30", "hostname": "hostb" },
	          { "hw-address": "aa:bb:cc:dd:ee:90", "ip-address": "192.168.128.30", "hostname": "hostb" }
	        ]
	      }
	    ]
	  }
	}`
	kea6 := `{
	  "Dhcp6": {
	    "subnet6": [
	      {
	        "id": 1,
	        "subnet": "2601:db8:abcd:1::/64",
	        "interface": "eth3",
	        "reservations": [
	          { "hw-address": "aa:bb:cc:dd:ee:81", "ip-addresses": ["2601:db8:abcd:1::301"], "hostname": "printer" },
	          { "hw-address": "aa:bb:cc:dd:ee:82", "ip-addresses": ["2601:db8:abcd:1::301"], "hostname": "printer" },
	          { "hw-address": "aa:bb:cc:dd:ee:95", "ip-addresses": ["2601:db8:abcd:1::10"], "hostname": "nas" },
	          { "duid": "00:01:00:01:2a:bc:de:f0:11:22:33:44:55:66", "ip-addresses": ["2601:db8:abcd:1::20"], "hostname": "nas" }
	        ]
	      }
	    ]
	  }
	}`

	imp := NewJellyImporter()
	res, err := imp.Import([]byte(kea4), []byte(kea6), nil, nil)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if errs := registry.NormalizeAndValidate(res.State.Clone()); len(errs) > 0 {
		t.Fatalf("NormalizeAndValidate failed: %v", errs)
	}

	devByHost := make(map[string]model.Device, len(res.State.Devices))
	for _, d := range res.State.Devices {
		devByHost[d.Hostname] = d
	}

	if p1 := devByHost["printer"]; len(p1.Reservations) != 1 || p1.Reservations[0].IPv6InterfaceID != "::301" {
		t.Errorf("printer should retain ::301: %+v", p1)
	}
	if p2 := devByHost["printer-2"]; len(p2.Reservations) != 1 || p2.Reservations[0].IPv6InterfaceID != "" {
		t.Errorf("printer-2 must NOT receive duplicate ::301: %+v", p2)
	}
	if nas := devByHost["nas"]; len(nas.Reservations) != 1 || nas.Reservations[0].IPv6InterfaceID != "::10" {
		t.Errorf("nas must retain ::10 and not be overwritten by DUID-only ::20: %+v", nas)
	}
	if hosta := devByHost["hosta"]; len(hosta.Reservations) != 1 || hosta.Reservations[0].IPv4 != "192.168.0.30" {
		t.Errorf("hosta must NOT receive duplicate br-pan 192.168.128.30: %+v", hosta)
	}
}
