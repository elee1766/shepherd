package monitor_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/control/metrics"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/monitor"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
	"github.com/elee1766/shepherd/pkg/storage/tsdb"
)

type scriptedFlows struct {
	mu      sync.Mutex
	entries []monitor.FlowSnapshot
	err     error
}

func (s *scriptedFlows) Set(entries []monitor.FlowSnapshot) {
	s.mu.Lock()
	s.entries = append([]monitor.FlowSnapshot(nil), entries...)
	s.err = nil
	s.mu.Unlock()
}

func (s *scriptedFlows) SetError(err error) {
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
}

func (s *scriptedFlows) ReadFlows(ctx context.Context) ([]monitor.FlowSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return append([]monitor.FlowSnapshot(nil), s.entries...), nil
}

type scriptedDrops struct {
	mu    sync.Mutex
	drops []monitor.KernelDropStat
	err   error
}

func (s *scriptedDrops) Set(drops []monitor.KernelDropStat) {
	s.mu.Lock()
	s.drops = append([]monitor.KernelDropStat(nil), drops...)
	s.err = nil
	s.mu.Unlock()
}

func (s *scriptedDrops) SetError(err error) {
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
}

func (s *scriptedDrops) ReadDrops(ctx context.Context) ([]monitor.KernelDropStat, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return append([]monitor.KernelDropStat(nil), s.drops...), nil
}

type scriptedHost struct {
	mu    sync.Mutex
	stats monitor.RawHostStats
}

func (s *scriptedHost) Set(st monitor.RawHostStats) {
	s.mu.Lock()
	s.stats = st
	s.mu.Unlock()
}

func (s *scriptedHost) ReadHost(ctx context.Context) (monitor.RawHostStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats, nil
}

type scriptedWAN struct {
	mu  sync.Mutex
	res monitor.WANProbeResult
}

func (s *scriptedWAN) Set(r monitor.WANProbeResult) {
	s.mu.Lock()
	s.res = r
	s.mu.Unlock()
}

func (s *scriptedWAN) Probe(ctx context.Context, wanIface string) monitor.WANProbeResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.res
}

func setupMonitorEnv(t *testing.T) (*store.Stores, *registry.Manager, *bus.Bus) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	evBus := bus.New(64)
	reg, err := registry.NewManager(ctx, st, evBus)
	if err != nil {
		t.Fatalf("new registry: %v", err)
	}

	// Configure a LAN network and two known devices
	_, err = reg.Mutate(ctx, "test", "seed network and devices", func(ds *model.DesiredState) error {
		ds.System.WANInterface = "eth1"
		ds.Networks = []model.Network{
			{
				ID:          "lan",
				Name:        "Main LAN",
				Interface:   "br0",
				Enabled:     true,
				IPv4CIDR:    "192.168.1.0/24",
				IPv4Gateway: "192.168.1.1",
				IPv6Mode:    "static",
				IPv6Prefix:  "2001:db8:1::/64",
			},
		}
		ds.Devices = []model.Device{
			{
				ID:       "dev-desktop",
				Hostname: "desktop",
				MACs:     []string{"aa:bb:cc:dd:ee:01"},
				Groups:   []string{"trusted"},
				Reservations: []model.Reservation{
					{NetworkID: "lan", IPv4: "192.168.1.10"},
				},
			},
			{
				ID:       "dev-phone",
				Hostname: "phone",
				MACs:     []string{"aa:bb:cc:dd:ee:02"},
				Groups:   []string{"trusted"},
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed desired state: %v", err)
	}

	// Give phone an active DHCPv4 lease and IPv6 lease in telemetry.db
	now := time.Now().UTC()
	if err := st.Telemetry.UpsertLease(ctx, model.Lease{
		ID:         "l4-phone",
		Family:     4,
		NetworkID:  "lan",
		IP:         "192.168.1.50",
		MAC:        "aa:bb:cc:dd:ee:02",
		Hostname:   "phone",
		DeviceID:   "dev-phone",
		AcquiredAt: now,
		ExpiresAt:  now.Add(time.Hour),
		State:      "active",
	}); err != nil {
		t.Fatalf("upsert lease4: %v", err)
	}
	if err := st.Telemetry.UpsertLease(ctx, model.Lease{
		ID:         "l6-phone",
		Family:     6,
		NetworkID:  "lan",
		IP:         "2001:db8:1::50",
		MAC:        "aa:bb:cc:dd:ee:02",
		Hostname:   "phone",
		DeviceID:   "dev-phone",
		AcquiredAt: now,
		ExpiresAt:  now.Add(time.Hour),
		State:      "active",
	}); err != nil {
		t.Fatalf("upsert lease6: %v", err)
	}

	return st, reg, evBus
}

func TestEBPFFlowAttributionAndDNSCorrelation(t *testing.T) {
	ctx := context.Background()
	st, reg, evBus := setupMonitorEnv(t)

	flows := &scriptedFlows{}
	drops := &scriptedDrops{}
	hr := &scriptedHost{}
	wp := &scriptedWAN{}

	domains := map[string]string{
		"142.250.72.14": "youtube.com",
		"2606:4700::1":  "cloudflare.com",
		"93.184.216.34": "example.com",
	}

	eng, err := tsdb.Open(t.TempDir(), tsdb.Options{})
	if err != nil {
		t.Fatalf("open tsdb: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	tempC := 52.5
	dnsCalls := 0
	svc := monitor.NewService(monitor.Options{
		Registry: reg,
		Stores:   st,
		Bus:      evBus,
		TSDB:     metrics.NewTSDB(eng, metrics.TSDBConfig{}),
		Flows:    flows,
		Drops:    drops,
		Host:     hr,
		WAN:      wp,
		EBPFStatusFunc: func() monitor.EBPFStatus {
			return monitor.EBPFStatus{Active: true, Interfaces: []string{"br0"}, DropTraceActive: true}
		},
		InfraTelemetryFunc: func() monitor.InfraTelemetrySnapshot {
			return monitor.InfraTelemetrySnapshot{
				SwitchPorts: []monitor.SwitchPortTelemetry{
					{NodeID: "sw-1", NodeName: "Zyxel", PortName: "port1", OperUp: true, SpeedMbps: 1000, RxBps: 500000, TxBps: 120000},
				},
				WiFiClients: []monitor.WiFiClientTelemetry{
					{NodeID: "ap-1", MAC: "aa:bb:cc:dd:ee:02", SSID: "Home5G", Band: "5GHz", RSSI: -58},
				},
			}
		},
		DomainLookup: func(ip string) string {
			return domains[ip]
		},
		DNSSummaryFunc: func() monitor.DNSSummary {
			dnsCalls++
			return monitor.DNSSummary{
				TotalQueries:   uint64(dnsCalls * 100),
				BlockedQueries: uint64(dnsCalls * 20),
				CachedQueries:  uint64(dnsCalls * 50),
				ErrorQueries:   uint64(dnsCalls * 2),
				BlockedPct:     20.0,
				AvgLatencyMs:   5.5,
			}
		},
		DHCPPoolsFunc: func() []monitor.DHCPPoolSummary {
			return []monitor.DHCPPoolSummary{
				{NetworkID: "lan", NetworkName: "Main LAN", PoolName: "dynamic", Total: 100, Used: 45, Percent: 45.0},
			}
		},
	})

	evCh, unsub := evBus.Subscribe(bus.EventTrafficSampled)
	defer unsub()

	t0 := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

	// Sample 1 (baseline)
	flows.Set([]monitor.FlowSnapshot{
		{
			Family: 4, Protocol: 6,
			SrcIP: "192.168.1.10", SrcPort: 50000,
			DstIP: "142.250.72.14", DstPort: 443,
			TxBytes: 1000, TxPackets: 10,
			RxBytes: 5000, RxPackets: 25,
		},
		{
			Family: 6, Protocol: 17,
			SrcIP: "2001:db8:1::50", SrcPort: 40000,
			DstIP: "2606:4700::1", DstPort: 443,
			TxBytes: 2000, TxPackets: 20,
			RxBytes: 8000, RxPackets: 40,
		},
	})
	drops.Set([]monitor.KernelDropStat{{Reason: "netfilter_drop", Count: 10}})
	hr.Set(monitor.RawHostStats{
		CPU:            monitor.RawCPUStats{Idle: 800, Total: 1000},
		MemTotalBytes:  8 << 30,
		MemAvailBytes:  4 << 30,
		TempC:          &tempC,
		ConntrackCount: 500,
		ConntrackMax:   2000,
		TCPRetrans:     100,
		Interfaces: []monitor.RawIfaceStats{
			{Name: "eth1", OperState: "up", SpeedMbps: 1000, RxBytes: 100000, TxBytes: 50000, RxDropped: 2, TxDropped: 1, RxErrors: 0, TxErrors: 0},
			{Name: "br0", OperState: "up", SpeedMbps: 1000, RxBytes: 50000, TxBytes: 100000},
		},
	})
	if err := svc.SampleTraffic(ctx, t0); err != nil {
		t.Fatalf("SampleTraffic t0: %v", err)
	}

	// Sample 2 (10 seconds later)
	t1 := t0.Add(10 * time.Second)
	flows.Set([]monitor.FlowSnapshot{
		{
			Family: 4, Protocol: 6,
			SrcIP: "192.168.1.10", SrcPort: 50000,
			DstIP: "142.250.72.14", DstPort: 443,
			TxBytes: 3000, TxPackets: 30,
			RxBytes: 15000, RxPackets: 75,
		},
		{
			Family: 4, Protocol: 6,
			SrcIP: "192.168.1.10", SrcPort: 50001,
			DstIP: "93.184.216.34", DstPort: 443,
			TxBytes: 1000, TxPackets: 10,
			RxBytes: 5000, RxPackets: 20,
		},
		{
			Family: 6, Protocol: 17,
			SrcIP: "2001:db8:1::50", SrcPort: 40000,
			DstIP: "2606:4700::1", DstPort: 443,
			TxBytes: 2500, TxPackets: 25,
			RxBytes: 10500, RxPackets: 50,
		},
	})
	drops.Set([]monitor.KernelDropStat{{Reason: "netfilter_drop", Count: 30}})
	hr.Set(monitor.RawHostStats{
		CPU:            monitor.RawCPUStats{Idle: 875, Total: 1100},
		MemTotalBytes:  8 << 30,
		MemAvailBytes:  4 << 30,
		TempC:          &tempC,
		ConntrackCount: 500,
		ConntrackMax:   2000,
		TCPRetrans:     120,
		Interfaces: []monitor.RawIfaceStats{
			{Name: "eth1", OperState: "up", SpeedMbps: 1000, RxBytes: 120000, TxBytes: 55000, RxDropped: 12, TxDropped: 1, RxErrors: 3, TxErrors: 0},
			{Name: "br0", OperState: "up", SpeedMbps: 1000, RxBytes: 55000, TxBytes: 120000},
		},
	})
	if err := svc.SampleTraffic(ctx, t1); err != nil {
		t.Fatalf("SampleTraffic t1: %v", err)
	}

	// Verify DeviceStats attribution
	statsSlice := svc.DeviceStats()
	byID := make(map[string]monitor.DeviceTrafficStats)
	for _, d := range statsSlice {
		byID[d.DeviceID] = d
	}

	desk, ok := byID["dev-desktop"]
	if !ok {
		t.Fatalf("missing dev-desktop in DeviceStats: %+v", statsSlice)
	}
	if math.Abs(desk.RxBps-12000) > 1e-6 || math.Abs(desk.TxBps-2400) > 1e-6 {
		t.Errorf("desktop bps = (rx=%v, tx=%v), want (12000, 2400)", desk.RxBps, desk.TxBps)
	}
	if desk.TotalRxBytes != 20000 || desk.TotalTxBytes != 4000 {
		t.Errorf("desktop totals = (rx=%d, tx=%d), want (20000, 4000)", desk.TotalRxBytes, desk.TotalTxBytes)
	}
	if desk.ActiveFlows != 2 || !desk.Online || desk.IPv4 != "192.168.1.10" {
		t.Errorf("desktop metadata unexpected: %+v", desk)
	}

	phone, ok := byID["dev-phone"]
	if !ok {
		t.Fatalf("missing dev-phone in DeviceStats")
	}
	if math.Abs(phone.RxBps-2000) > 1e-6 || math.Abs(phone.TxBps-400) > 1e-6 {
		t.Errorf("phone bps = (rx=%v, tx=%v), want (2000, 400)", phone.RxBps, phone.TxBps)
	}
	if phone.IPv6 != "2001:db8:1::50" || phone.IPv4 != "192.168.1.50" {
		t.Errorf("phone IPs = (v4=%q, v6=%q)", phone.IPv4, phone.IPv6)
	}

	// Verify DeviceFlows DNS domain correlation & sorting (youtube flow has higher bps than example.com)
	deskFlows := svc.DeviceFlows("dev-desktop")
	if len(deskFlows) != 2 {
		t.Fatalf("desktop flows = %d, want 2", len(deskFlows))
	}
	if deskFlows[0].DstDomain != "youtube.com" || deskFlows[0].Proto != "tcp" || math.Abs(deskFlows[0].RxBps-8000) > 1e-6 {
		t.Errorf("desktop flow[0] = %+v, want youtube.com tcp rx_bps=8000", deskFlows[0])
	}
	if deskFlows[1].DstDomain != "example.com" || math.Abs(deskFlows[1].RxBps-4000) > 1e-6 {
		t.Errorf("desktop flow[1] = %+v, want example.com rx_bps=4000", deskFlows[1])
	}

	phoneFlows := svc.DeviceFlows("dev-phone")
	if len(phoneFlows) != 1 || phoneFlows[0].DstDomain != "cloudflare.com" || phoneFlows[0].Proto != "udp" {
		t.Errorf("phone flows = %+v, want 1 udp flow to cloudflare.com", phoneFlows)
	}

	// Verify Overview & HostHealth
	ov := svc.Overview()
	if math.Abs(ov.TotalRxBps-16000) > 1e-6 || math.Abs(ov.TotalTxBps-4000) > 1e-6 {
		t.Errorf("overview bps = (rx=%v, tx=%v), want (16000, 4000)", ov.TotalRxBps, ov.TotalTxBps)
	}
	if ov.ActiveClients != 2 || ov.ActiveFlows != 3 {
		t.Errorf("overview counts = (clients=%d, flows=%d), want (2, 3)", ov.ActiveClients, ov.ActiveFlows)
	}
	if math.Abs(ov.DNS.QPS-10.0) > 1e-6 {
		t.Errorf("overview DNS QPS = %v, want 10", ov.DNS.QPS)
	}
	if math.Abs(ov.Host.CPUPct-25.0) > 1e-6 || math.Abs(ov.Host.MemPct-50.0) > 1e-6 {
		t.Errorf("host cpu/mem = (%v%%, %v%%), want (25%%, 50%%)", ov.Host.CPUPct, ov.Host.MemPct)
	}
	if !ov.EBPF.Active || !ov.Host.EBPFActive {
		t.Errorf("expected eBPF active in overview & host: %+v", ov.EBPF)
	}
	if ov.Host.TempC == nil || math.Abs(*ov.Host.TempC-52.5) > 1e-6 {
		t.Errorf("host TempC = %v, want 52.5", ov.Host.TempC)
	}
	if math.Abs(ov.Host.ConntrackPct-25.0) > 1e-6 || math.Abs(ov.Host.TCPRetransPS-2.0) > 1e-6 {
		t.Errorf("conntrackPct=%v tcpRetransPS=%v, want (25, 2)", ov.Host.ConntrackPct, ov.Host.TCPRetransPS)
	}
	if len(ov.Protocols) != 2 || ov.Protocols[0].Protocol != "HTTPS" || ov.Protocols[1].Protocol != "QUIC" {
		t.Errorf("unexpected protocol breakdown: %+v", ov.Protocols)
	}
	if len(ov.Host.KernelDrops) != 1 || ov.Host.KernelDrops[0].Reason != "netfilter_drop" || math.Abs(ov.Host.KernelDrops[0].DropsPS-2.0) > 1e-6 {
		t.Errorf("unexpected kernel drops: %+v", ov.Host.KernelDrops)
	}

	// Verify TSDB persistence across device, thermal, kernel drops, switch port, and Wi-Fi RSSI series.
	pts, err := svc.QuerySeries(ctx, metrics.Resolution10s, metrics.SeriesDeviceRxBps, "dev-desktop", t0, t1.Add(time.Second))
	if err != nil {
		t.Fatalf("QuerySeries: %v", err)
	}
	if len(pts) != 2 || math.Abs(pts[1].Value-12000) > 1e-6 {
		t.Errorf("QuerySeries device_rx_bps = %+v, want last value 12000", pts)
	}
	for _, check := range []struct {
		series string
		label  string
		want   float64
	}{
		{metrics.SeriesHostTempC, "", 52.5},
		{metrics.SeriesConntrackPct, "", 25.0},
		{metrics.SeriesTCPRetransPS, "", 2.0},
		{metrics.SeriesKernelDropsPS, "netfilter_drop", 2.0},
		{metrics.SeriesIfaceRxDropsPS, "eth1", 1.0},
		{metrics.SeriesDNSCacheHitPct, "", 50.0},
		{metrics.SeriesSwitchPortRxBps, "sw-1/port1", 500000},
		{metrics.SeriesWiFiRSSIDbm, "aa:bb:cc:dd:ee:02", -58},
	} {
		got, err := svc.QuerySeries(ctx, metrics.Resolution10s, check.series, check.label, t0, t1.Add(time.Second))
		if err != nil {
			t.Fatalf("QuerySeries(%s,%s): %v", check.series, check.label, err)
		}
		if len(got) == 0 || math.Abs(got[len(got)-1].Value-check.want) > 1e-6 {
			t.Errorf("QuerySeries(%s,%s) = %+v, want last %v", check.series, check.label, got, check.want)
		}
	}

	// Verify EventTrafficSampled emitted on bus
	select {
	case ev := <-evCh:
		if ev.Type != bus.EventTrafficSampled {
			t.Errorf("event type = %q, want %q", ev.Type, bus.EventTrafficSampled)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for EventTrafficSampled")
	}

	// Verify Prometheus handler serves real collected stats including eBPF, thermal, drops, SNMP & Wi-Fi
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	svc.PrometheusHandler().ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, substr := range []string{
		"shepherd_up 1",
		"shepherd_ebpf_active 1",
		"shepherd_host_temperature_celsius 52.5",
		"shepherd_conntrack_count 500",
		"shepherd_conntrack_max 2000",
		"shepherd_tcp_retrans_total 120",
		`shepherd_interface_rx_dropped_total{interface="eth1"} 12`,
		`shepherd_interface_rx_errors_total{interface="eth1"} 3`,
		`shepherd_kernel_drops_total{reason="netfilter_drop"} 30`,
		`shepherd_switch_port_rx_bps{node_id="sw-1",port="port1"} 500000`,
		`shepherd_wifi_client_rssi_dbm{node_id="ap-1",mac="aa:bb:cc:dd:ee:02",ssid="Home5G",band="5GHz"} -58`,
		`shepherd_device_rx_bytes_total{device_id="dev-desktop",hostname="desktop"} 20000`,
		`shepherd_interface_rx_bytes_total{interface="eth1"} 120000`,
		`shepherd_dhcp_pool_utilization_percent{network="lan",pool="dynamic"} 45`,
		"shepherd_dns_queries_total",
	} {
		if !strings.Contains(body, substr) {
			t.Errorf("/metrics missing %q\n%s", substr, body)
		}
	}
}

func TestLinuxHostReaderParsing(t *testing.T) {
	root := t.TempDir()
	procDir := filepath.Join(root, "proc")
	sysNet := filepath.Join(root, "sys", "class", "net")
	if err := os.MkdirAll(procDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, iface := range []string{"eth1", "lo"} {
		if err := os.MkdirAll(filepath.Join(sysNet, iface, "statistics"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	write := func(p, content string) {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(procDir, "stat"), "cpu  100 20 80 700 100 0 0 0 0 0\ncpu0 50 10 40 350 50 0 0 0 0 0\n")
	write(filepath.Join(procDir, "meminfo"), "MemTotal:       8388608 kB\nMemFree:        1048576 kB\nMemAvailable:   4194304 kB\n")
	write(filepath.Join(procDir, "loadavg"), "0.75 0.50 0.25 1/120 4321\n")
	write(filepath.Join(procDir, "uptime"), "86400.50 172800.00\n")
	write(filepath.Join(sysNet, "eth1", "operstate"), "up\n")
	write(filepath.Join(sysNet, "eth1", "speed"), "2500\n")
	write(filepath.Join(sysNet, "eth1", "statistics", "rx_bytes"), "1234567\n")
	write(filepath.Join(sysNet, "eth1", "statistics", "tx_bytes"), "7654321\n")
	write(filepath.Join(sysNet, "eth1", "statistics", "rx_packets"), "1000\n")
	write(filepath.Join(sysNet, "eth1", "statistics", "tx_packets"), "2000\n")
	write(filepath.Join(sysNet, "eth1", "statistics", "rx_dropped"), "7\n")
	write(filepath.Join(sysNet, "eth1", "statistics", "tx_dropped"), "3\n")
	write(filepath.Join(sysNet, "eth1", "statistics", "rx_errors"), "2\n")
	write(filepath.Join(sysNet, "eth1", "statistics", "tx_errors"), "1\n")
	write(filepath.Join(sysNet, "lo", "statistics", "rx_bytes"), "999\n")

	if err := os.MkdirAll(filepath.Join(root, "sys", "class", "thermal", "thermal_zone0"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(root, "sys", "class", "thermal", "thermal_zone0", "temp"), "48500\n")

	if err := os.MkdirAll(filepath.Join(procDir, "sys", "net", "netfilter"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(procDir, "sys", "net", "netfilter", "nf_conntrack_count"), "1742\n")
	write(filepath.Join(procDir, "sys", "net", "netfilter", "nf_conntrack_max"), "262144\n")

	if err := os.MkdirAll(filepath.Join(procDir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(procDir, "net", "snmp"), "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts\nTcp: 1 200 120000 -1 10 20 1 2 5 1000 900 42 0 3\n")

	reader := &monitor.LinuxHostReader{
		ProcRoot: procDir,
		SysRoot:  filepath.Join(root, "sys"),
		DiskPath: root,
	}
	raw, err := reader.ReadHost(context.Background())
	if err != nil {
		t.Fatalf("ReadHost: %v", err)
	}
	if raw.CPU.Total != 1000 || raw.CPU.Idle != 800 {
		t.Errorf("CPU = %+v, want Total=1000 Idle=800", raw.CPU)
	}
	if raw.MemTotalBytes != 8<<30 || raw.MemAvailBytes != 4<<30 {
		t.Errorf("Mem = (%d, %d), want (%d, %d)", raw.MemTotalBytes, raw.MemAvailBytes, uint64(8<<30), uint64(4<<30))
	}
	if raw.Load1 != 0.75 || raw.Load5 != 0.50 || raw.Load15 != 0.25 || raw.UptimeSec != 86400 {
		t.Errorf("Load/Uptime unexpected: %+v", raw)
	}
	if raw.TempC == nil || math.Abs(*raw.TempC-48.5) > 1e-6 {
		t.Errorf("TempC = %v, want 48.5", raw.TempC)
	}
	if raw.ConntrackCount != 1742 || raw.ConntrackMax != 262144 || raw.TCPRetrans != 42 {
		t.Errorf("Conntrack/TCP = (%d/%d, retrans=%d), want (1742/262144, 42)", raw.ConntrackCount, raw.ConntrackMax, raw.TCPRetrans)
	}
	if raw.DiskTotalBytes == 0 {
		t.Errorf("DiskTotalBytes should be > 0 from statfs")
	}
	// lo must be skipped; eth1 must be present
	if len(raw.Interfaces) != 1 || raw.Interfaces[0].Name != "eth1" {
		t.Fatalf("Interfaces = %+v, want only eth1", raw.Interfaces)
	}
	if raw.Interfaces[0].SpeedMbps != 2500 || raw.Interfaces[0].OperState != "up" || raw.Interfaces[0].RxBytes != 1234567 ||
		raw.Interfaces[0].RxDropped != 7 || raw.Interfaces[0].TxDropped != 3 || raw.Interfaces[0].RxErrors != 2 || raw.Interfaces[0].TxErrors != 1 {
		t.Errorf("eth1 stats = %+v", raw.Interfaces[0])
	}
}

func TestWANProberAndHealthTracking(t *testing.T) {
	ctx := context.Background()
	st, reg, evBus := setupMonitorEnv(t)

	// 1. Test real DefaultWANProber against a local TCP listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	realProber := monitor.NewDefaultWANProber([]string{ln.Addr().String()}, time.Second)
	realProber.IfaceAddrFn = func(iface string) (string, string) { return "203.0.113.10", "2001:db8::10" }
	realRes := realProber.Probe(ctx, "eth1")
	if !realRes.Up || realRes.IPv4 != "203.0.113.10" || realRes.IPv6 != "2001:db8::10" {
		t.Fatalf("DefaultWANProber result = %+v, want Up=true with IPs", realRes)
	}

	// 2. Test Service.ProbeWAN rolling jitter, packet loss, uptime, IP change detection, and EventWANHealth
	wp := &scriptedWAN{}
	svc := monitor.NewService(monitor.Options{
		Registry: reg,
		Stores:   st,
		Bus:      evBus,
		WAN:      wp,
	})

	wanCh, unsub := evBus.Subscribe(bus.EventWANHealth)
	defer unsub()

	t0 := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	wp.Set(monitor.WANProbeResult{Up: true, LatencyMs: 10, IPv4: "203.0.113.1"})
	s1 := svc.ProbeWAN(ctx, t0)
	if !s1.Up || s1.IPChanged || s1.UptimePct != 100 || s1.PacketLossPct != 0 {
		t.Fatalf("s1 = %+v", s1)
	}

	wp.Set(monitor.WANProbeResult{Up: true, LatencyMs: 20, IPv4: "203.0.113.1"})
	s2 := svc.ProbeWAN(ctx, t0.Add(15*time.Second))
	if math.Abs(s2.JitterMs-10.0) > 1e-6 || s2.IPChanged {
		t.Fatalf("s2 = %+v, want jitter=10 ip_changed=false", s2)
	}

	wp.Set(monitor.WANProbeResult{Up: false, Err: "timeout"})
	s3 := svc.ProbeWAN(ctx, t0.Add(30*time.Second))
	if s3.Up || math.Abs(s3.PacketLossPct-(100.0/3.0)) > 1e-6 {
		t.Fatalf("s3 = %+v, want Up=false loss=33.33%%", s3)
	}

	wp.Set(monitor.WANProbeResult{Up: true, LatencyMs: 30, IPv4: "198.51.100.42"})
	s4 := svc.ProbeWAN(ctx, t0.Add(45*time.Second))
	if !s4.Up || !s4.IPChanged || s4.PrevIPv4 != "203.0.113.1" || s4.IPv4 != "198.51.100.42" {
		t.Fatalf("s4 = %+v, want IPChanged true 203.0.113.1 -> 198.51.100.42", s4)
	}
	if math.Abs(s4.UptimePct-75.0) > 1e-6 || math.Abs(s4.PacketLossPct-25.0) > 1e-6 {
		t.Fatalf("s4 uptime/loss = (%v, %v), want (75, 25)", s4.UptimePct, s4.PacketLossPct)
	}
	// Successful latencies were 10, 20, 30 -> diffs |20-10|=10, |30-20|=10 -> jitter = 10
	if math.Abs(s4.JitterMs-10.0) > 1e-6 {
		t.Fatalf("s4 jitter = %v, want 10", s4.JitterMs)
	}

	// Verify 4 EventWANHealth events were published
	for i := 0; i < 4; i++ {
		select {
		case ev := <-wanCh:
			if ev.Type != bus.EventWANHealth {
				t.Errorf("ev[%d].Type = %q", i, ev.Type)
			}
		case <-time.After(time.Second):
			t.Fatalf("missing EventWANHealth #%d", i+1)
		}
	}

	// 3. Test HTTP probe success & unreachable target failure
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer httpSrv.Close()
	httpProber := monitor.NewDefaultWANProber([]string{httpSrv.URL}, time.Second)
	if r := httpProber.Probe(ctx, "eth1"); !r.Up {
		t.Fatalf("HTTP probe failed: %+v", r)
	}
	failProber := monitor.NewDefaultWANProber([]string{"127.0.0.1:1"}, 150*time.Millisecond)
	if r := failProber.Probe(ctx, "eth1"); r.Up || r.Err == "" {
		t.Fatalf("expected unreachable probe failure, got %+v", r)
	}
}

func TestLANToLANFlowAndLifecycleStartStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, reg, evBus := setupMonitorEnv(t)

	flows := &scriptedFlows{}
	hr := &scriptedHost{}
	wp := &scriptedWAN{}
	wp.Set(monitor.WANProbeResult{Up: true, LatencyMs: 5, IPv4: "203.0.113.1"})

	svc := monitor.NewService(monitor.Options{
		Registry:         reg,
		Stores:           st,
		Bus:              evBus,
		Flows:            flows,
		Host:             hr,
		WAN:              wp,
		TrafficInterval:  50 * time.Millisecond,
		WANProbeInterval: 50 * time.Millisecond,
	})

	// Reverse-direction flow (remote -> LAN desktop on post-DNAT LAN interface)
	t0 := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC)
	flows.Set([]monitor.FlowSnapshot{
		{
			Family: 4, Protocol: 6,
			SrcIP: "198.51.100.77", SrcPort: 54321,
			DstIP: "192.168.1.10", DstPort: 443,
			TxBytes: 1000, TxPackets: 5,
			RxBytes: 4000, RxPackets: 10,
		},
	})
	if err := svc.SampleTraffic(ctx, t0); err != nil {
		t.Fatal(err)
	}
	flows.Set([]monitor.FlowSnapshot{
		{
			Family: 4, Protocol: 6,
			SrcIP: "198.51.100.77", SrcPort: 54321,
			DstIP: "192.168.1.10", DstPort: 443,
			TxBytes: 3000, TxPackets: 15,
			RxBytes: 14000, RxPackets: 35,
		},
	})
	if err := svc.SampleTraffic(ctx, t0.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}

	// Lookup must use canonical device ID (hostname fallback is not supported).
	if stale := svc.DeviceFlows("desktop"); len(stale) != 0 {
		t.Fatalf("expected hostname lookup to return empty, got %+v", stale)
	}
	devFlows := svc.DeviceFlows("dev-desktop")
	if len(devFlows) != 1 {
		t.Fatalf("expected 1 flow for desktop, got %+v", devFlows)
	}
	if math.Abs(devFlows[0].RxBps-1600) > 1e-6 || math.Abs(devFlows[0].TxBps-8000) > 1e-6 {
		t.Errorf("reversed flow bps = (rx=%v, tx=%v), want (1600, 8000)", devFlows[0].RxBps, devFlows[0].TxBps)
	}

	// Exercise Start / Stop concurrency safely under -race
	svc.Start(ctx)
	time.Sleep(120 * time.Millisecond)
	svc.Stop()
	svc.Stop() // idempotent
}

func TestConntrackPressureAndEBPFErrorWarnings(t *testing.T) {
	ctx := context.Background()
	st, reg, evBus := setupMonitorEnv(t)

	hr := &scriptedHost{}
	hr.Set(monitor.RawHostStats{
		ConntrackCount: 900,
		ConntrackMax:   1000,
	})
	svc := monitor.NewService(monitor.Options{
		Registry: reg,
		Stores:   st,
		Bus:      evBus,
		Flows:    &scriptedFlows{},
		Host:     hr,
		WAN:      &scriptedWAN{},
		EBPFStatusFunc: func() monitor.EBPFStatus {
			return monitor.EBPFStatus{Active: false, Error: "operation not permitted"}
		},
	})

	t0 := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)
	if err := svc.SampleTraffic(ctx, t0); err != nil {
		t.Fatalf("SampleTraffic: %v", err)
	}
	ov := svc.Overview()
	if len(ov.Warnings) != 2 {
		t.Fatalf("expected 2 warnings (ebpf + conntrack pressure), got %v", ov.Warnings)
	}
	rawJSON, err := json.Marshal(ov)
	if err != nil {
		t.Fatalf("marshal overview: %v", err)
	}
	if !strings.Contains(string(rawJSON), `"ebpf_active":false`) || !strings.Contains(string(rawJSON), `"conntrack_pct":90`) {
		t.Errorf("overview JSON missing expected fields: %s", string(rawJSON))
	}
}

func TestReciprocalLANToLANFlowDeduplication(t *testing.T) {
	ctx := context.Background()
	st, reg, evBus := setupMonitorEnv(t)

	flows := &scriptedFlows{}
	svc := monitor.NewService(monitor.Options{
		Registry: reg,
		Stores:   st,
		Bus:      evBus,
		Flows:    flows,
		Host:     &scriptedHost{},
		WAN:      &scriptedWAN{},
		LocalAddrsFunc: func() ([]netip.Addr, error) {
			return nil, nil
		},
	})

	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	flows.Set([]monitor.FlowSnapshot{
		{
			Family: 4, Protocol: 6,
			SrcIP: "192.168.1.10", SrcPort: 50000,
			DstIP: "192.168.1.50", DstPort: 443,
			TxBytes: 1000, TxPackets: 5,
			RxBytes: 4000, RxPackets: 10,
		},
		{
			Family: 4, Protocol: 6,
			SrcIP: "192.168.1.50", SrcPort: 443,
			DstIP: "192.168.1.10", DstPort: 50000,
			TxBytes: 4000, TxPackets: 10,
			RxBytes: 1000, RxPackets: 5,
		},
	})
	if err := svc.SampleTraffic(ctx, t0); err != nil {
		t.Fatalf("SampleTraffic t0: %v", err)
	}

	t1 := t0.Add(10 * time.Second)
	flows.Set([]monitor.FlowSnapshot{
		{
			Family: 4, Protocol: 6,
			SrcIP: "192.168.1.10", SrcPort: 50000,
			DstIP: "192.168.1.50", DstPort: 443,
			TxBytes: 3000, TxPackets: 15, // +2000 bytes -> 1600 bps
			RxBytes: 14000, RxPackets: 35, // +10000 bytes -> 8000 bps
		},
		{
			Family: 4, Protocol: 6,
			SrcIP: "192.168.1.50", SrcPort: 443,
			DstIP: "192.168.1.10", DstPort: 50000,
			TxBytes: 14000, TxPackets: 35, // +10000 bytes -> 8000 bps
			RxBytes: 3000, RxPackets: 15, // +2000 bytes -> 1600 bps
		},
	})
	if err := svc.SampleTraffic(ctx, t1); err != nil {
		t.Fatalf("SampleTraffic t1: %v", err)
	}

	byID := make(map[string]monitor.DeviceTrafficStats)
	for _, d := range svc.DeviceStats() {
		byID[d.DeviceID] = d
	}

	desk := byID["dev-desktop"]
	if math.Abs(desk.RxBps-8000) > 1e-6 || math.Abs(desk.TxBps-1600) > 1e-6 {
		t.Errorf("desktop bps = (rx=%v, tx=%v), want (8000, 1600)", desk.RxBps, desk.TxBps)
	}
	if desk.TotalRxBytes != 14000 || desk.TotalTxBytes != 3000 {
		t.Errorf("desktop totals = (rx=%d, tx=%d), want (14000, 3000)", desk.TotalRxBytes, desk.TotalTxBytes)
	}
	if gotFlows := svc.DeviceFlows("dev-desktop"); len(gotFlows) != 1 {
		t.Errorf("desktop flows = %d, want 1 (deduplicated): %+v", len(gotFlows), gotFlows)
	}

	phone := byID["dev-phone"]
	if math.Abs(phone.RxBps-1600) > 1e-6 || math.Abs(phone.TxBps-8000) > 1e-6 {
		t.Errorf("phone bps = (rx=%v, tx=%v), want (1600, 8000)", phone.RxBps, phone.TxBps)
	}
	if phone.TotalRxBytes != 3000 || phone.TotalTxBytes != 14000 {
		t.Errorf("phone totals = (rx=%d, tx=%d), want (3000, 14000)", phone.TotalRxBytes, phone.TotalTxBytes)
	}
	if gotFlows := svc.DeviceFlows("dev-phone"); len(gotFlows) != 1 {
		t.Errorf("phone flows = %d, want 1 (deduplicated): %+v", len(gotFlows), gotFlows)
	}

	ov := svc.Overview()
	if len(ov.Protocols) != 1 || ov.Protocols[0].Protocol != "HTTPS" {
		t.Fatalf("protocols = %+v, want single HTTPS entry", ov.Protocols)
	}
	if ov.Protocols[0].Flows != 1 {
		t.Errorf("HTTPS flow count = %d, want 1 (reciprocal deduplicated)", ov.Protocols[0].Flows)
	}
	if gotTotalBytes := ov.Protocols[0].RxBytes + ov.Protocols[0].TxBytes; gotTotalBytes != 17000 {
		t.Errorf("HTTPS total bytes = %d, want 17000", gotTotalBytes)
	}
	if gotTotalBps := ov.Protocols[0].RxBps + ov.Protocols[0].TxBps; math.Abs(gotTotalBps-9600) > 1e-6 {
		t.Errorf("HTTPS total bps = %v, want 9600", gotTotalBps)
	}
}

func TestTransientFlowAndDropReadErrorsPreserveBaselines(t *testing.T) {
	ctx := context.Background()
	st, reg, evBus := setupMonitorEnv(t)

	flows := &scriptedFlows{}
	drops := &scriptedDrops{}
	svc := monitor.NewService(monitor.Options{
		Registry: reg,
		Stores:   st,
		Bus:      evBus,
		Flows:    flows,
		Drops:    drops,
		Host:     &scriptedHost{},
		WAN:      &scriptedWAN{},
		LocalAddrsFunc: func() ([]netip.Addr, error) {
			return nil, nil
		},
	})

	t0 := time.Date(2026, 12, 24, 11, 0, 0, 0, time.UTC)

	// Sample 1: baseline
	flows.Set([]monitor.FlowSnapshot{
		{
			Family: 4, Protocol: 6,
			SrcIP: "192.168.1.10", SrcPort: 50000,
			DstIP: "142.250.72.14", DstPort: 443,
			RxBytes: 10000, TxBytes: 2000,
		},
	})
	drops.Set([]monitor.KernelDropStat{{Reason: "netfilter_drop", Count: 100}})
	if err := svc.SampleTraffic(ctx, t0); err != nil {
		t.Fatalf("SampleTraffic t0: %v", err)
	}

	// Sample 2 (+10s): normal increment
	t1 := t0.Add(10 * time.Second)
	flows.Set([]monitor.FlowSnapshot{
		{
			Family: 4, Protocol: 6,
			SrcIP: "192.168.1.10", SrcPort: 50000,
			DstIP: "142.250.72.14", DstPort: 443,
			RxBytes: 20000, TxBytes: 4000, // +10000 rx, +2000 tx
		},
	})
	drops.Set([]monitor.KernelDropStat{{Reason: "netfilter_drop", Count: 120}})
	if err := svc.SampleTraffic(ctx, t1); err != nil {
		t.Fatalf("SampleTraffic t1: %v", err)
	}

	// Sample 3 (+20s): transient read failures for both flows and drops
	t2 := t0.Add(20 * time.Second)
	flows.SetError(errors.New("ebpf map temporarily unavailable"))
	drops.SetError(errors.New("ebpf drop map temporarily unavailable"))
	if err := svc.SampleTraffic(ctx, t2); err != nil {
		t.Fatalf("SampleTraffic t2: %v", err)
	}

	// Flows, protocols, and kernel drops must be preserved on read error (not wiped).
	if got := svc.DeviceFlows("dev-desktop"); len(got) != 1 {
		t.Fatalf("expected preserved device flows on ReadFlows error, got %+v", got)
	}
	ovErr := svc.Overview()
	if len(ovErr.Protocols) != 1 || ovErr.Protocols[0].Protocol != "HTTPS" {
		t.Fatalf("expected preserved protocols on ReadFlows error, got %+v", ovErr.Protocols)
	}
	if len(ovErr.Host.KernelDrops) != 1 || ovErr.Host.KernelDrops[0].Count != 120 {
		t.Fatalf("expected preserved kernel drops on ReadDrops error, got %+v", ovErr.Host.KernelDrops)
	}

	// Sample 4 (+30s, 20s since last successful read at t1): readers recover.
	t3 := t0.Add(30 * time.Second)
	flows.Set([]monitor.FlowSnapshot{
		{
			Family: 4, Protocol: 6,
			SrcIP: "192.168.1.10", SrcPort: 50000,
			DstIP: "142.250.72.14", DstPort: 443,
			RxBytes: 40000, TxBytes: 8000, // +20000 rx over 20s = 8000 bps, +4000 tx over 20s = 1600 bps
		},
	})
	drops.Set([]monitor.KernelDropStat{{Reason: "netfilter_drop", Count: 160}}) // +40 over 20s = 2.0/s
	if err := svc.SampleTraffic(ctx, t3); err != nil {
		t.Fatalf("SampleTraffic t3: %v", err)
	}

	var desk monitor.DeviceTrafficStats
	for _, d := range svc.DeviceStats() {
		if d.DeviceID == "dev-desktop" {
			desk = d
			break
		}
	}
	if desk.TotalRxBytes != 40000 || desk.TotalTxBytes != 8000 {
		t.Errorf("desktop totals after recovery = (rx=%d, tx=%d), want (40000, 8000) without counter-reset double count", desk.TotalRxBytes, desk.TotalTxBytes)
	}
	if math.Abs(desk.RxBps-8000) > 1e-6 || math.Abs(desk.TxBps-1600) > 1e-6 {
		t.Errorf("desktop bps after recovery = (rx=%v, tx=%v), want (8000, 1600)", desk.RxBps, desk.TxBps)
	}
	ovRec := svc.Overview()
	if len(ovRec.Host.KernelDrops) != 1 || math.Abs(ovRec.Host.KernelDrops[0].DropsPS-2.0) > 1e-6 {
		t.Errorf("kernel drops after recovery = %+v, want DropsPS=2.0", ovRec.Host.KernelDrops)
	}
}

func TestRouterLocalAddrsExcludedFromPhantomLANDevices(t *testing.T) {
	ctx := context.Background()
	st, reg, evBus := setupMonitorEnv(t)

	_, err := reg.Mutate(ctx, "test", "set dhcpv6 dns server", func(ds *model.DesiredState) error {
		ds.Networks[0].DHCPv6DNSServer = "2001:db8:1::53"
		return nil
	})
	if err != nil {
		t.Fatalf("set dhcpv6 dns server: %v", err)
	}

	flows := &scriptedFlows{}
	svc := monitor.NewService(monitor.Options{
		Registry: reg,
		Stores:   st,
		Bus:      evBus,
		Flows:    flows,
		Host:     &scriptedHost{},
		WAN:      &scriptedWAN{},
		LocalAddrsFunc: func() ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("192.168.1.2"),
				netip.MustParseAddr("2001:db8:1::1"),
			}, nil
		},
	})

	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	flows.Set([]monitor.FlowSnapshot{
		// Client talking to router IPv4 gateway & local interface IPv4
		{Family: 4, Protocol: 6, SrcIP: "192.168.1.10", SrcPort: 50001, DstIP: "192.168.1.1", DstPort: 80, RxBytes: 500, TxBytes: 200},
		{Family: 4, Protocol: 6, SrcIP: "192.168.1.10", SrcPort: 50002, DstIP: "192.168.1.2", DstPort: 22, RxBytes: 500, TxBytes: 200},
		// Client talking to router local IPv6 address & DHCPv6 DNS server
		{Family: 6, Protocol: 17, SrcIP: "2001:db8:1::50", SrcPort: 50003, DstIP: "2001:db8:1::1", DstPort: 53, RxBytes: 500, TxBytes: 200},
		{Family: 6, Protocol: 17, SrcIP: "2001:db8:1::50", SrcPort: 50004, DstIP: "2001:db8:1::53", DstPort: 53, RxBytes: 500, TxBytes: 200},
		// Unregistered non-local LAN IPv6 client talking to external IPv6 endpoint
		{Family: 6, Protocol: 6, SrcIP: "2001:db8:1::99", SrcPort: 50005, DstIP: "2606:4700::1", DstPort: 443, RxBytes: 4000, TxBytes: 1000},
	})
	if err := svc.SampleTraffic(ctx, t0); err != nil {
		t.Fatalf("SampleTraffic: %v", err)
	}

	byID := make(map[string]monitor.DeviceTrafficStats)
	for _, d := range svc.DeviceStats() {
		byID[d.DeviceID] = d
	}

	for _, routerIP := range []string{"192.168.1.1", "192.168.1.2", "2001:db8:1::1", "2001:db8:1::53"} {
		if _, exists := byID[routerIP]; exists {
			t.Errorf("router address %q created phantom LAN device in DeviceStats: %+v", routerIP, byID[routerIP])
		}
	}
	if _, exists := byID["2001:db8:1::99"]; !exists {
		t.Errorf("expected non-local LAN IPv6 client 2001:db8:1::99 to be tracked in DeviceStats")
	}
}

type blockingWANProber struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	res     monitor.WANProbeResult
}

func (b *blockingWANProber) Probe(ctx context.Context, wanIface string) monitor.WANProbeResult {
	b.once.Do(func() { close(b.started) })
	select {
	case <-b.release:
		return b.res
	case <-ctx.Done():
		return monitor.WANProbeResult{Up: false, Err: ctx.Err().Error()}
	}
}

func TestStartDoesNotBlockOnSlowWANProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, reg, evBus := setupMonitorEnv(t)

	wanProber := &blockingWANProber{
		started: make(chan struct{}),
		release: make(chan struct{}),
		res:     monitor.WANProbeResult{Up: true, LatencyMs: 12, IPv4: "203.0.113.55"},
	}
	svc := monitor.NewService(monitor.Options{
		Registry:         reg,
		Stores:           st,
		Bus:              evBus,
		Flows:            &scriptedFlows{},
		Host:             &scriptedHost{},
		WAN:              wanProber,
		TrafficInterval:  time.Hour,
		WANProbeInterval: time.Hour,
	})

	trafficCh, unsubTraffic := evBus.Subscribe(bus.EventTrafficSampled)
	defer unsubTraffic()
	wanCh, unsubWAN := evBus.Subscribe(bus.EventWANHealth)
	defer unsubWAN()

	startBegin := time.Now()
	svc.Start(ctx)
	if elapsed := time.Since(startBegin); elapsed > 200*time.Millisecond {
		t.Fatalf("Service.Start blocked for %v on slow WAN probe", elapsed)
	}

	// Traffic sampling should still run immediately in the background while WAN probe is blocked.
	select {
	case <-trafficCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial EventTrafficSampled")
	}

	// Ensure the WAN probe goroutine actually started before releasing it.
	select {
	case <-wanProber.started:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial background WAN probe to start")
	}

	close(wanProber.release)

	select {
	case <-wanCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial EventWANHealth after releasing WAN probe")
	}

	if wh := svc.WANHealth(); !wh.Up || wh.IPv4 != "203.0.113.55" {
		t.Fatalf("unexpected WANHealth after async probe: %+v", wh)
	}

	svc.Stop()

	// Also verify Stop cancels an in-flight blocked WAN probe without cancelling the caller ctx.
	wanProber2 := &blockingWANProber{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	svc2 := monitor.NewService(monitor.Options{
		Registry:         reg,
		Stores:           st,
		Bus:              evBus,
		Flows:            &scriptedFlows{},
		Host:             &scriptedHost{},
		WAN:              wanProber2,
		TrafficInterval:  time.Hour,
		WANProbeInterval: time.Hour,
	})
	svc2.Start(ctx)
	select {
	case <-wanProber2.started:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for second WAN probe to start")
	}
	stopDone := make(chan struct{})
	go func() {
		svc2.Stop()
		close(stopDone)
	}()
	select {
	case <-stopDone:
	case <-time.After(time.Second):
		t.Fatal("Service.Stop hung waiting on blocked WAN probe")
	}
}
