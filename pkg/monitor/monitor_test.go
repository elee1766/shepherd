package monitor_test

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elee1766/shepherd/pkg/api"
	"github.com/elee1766/shepherd/pkg/bus"
	"github.com/elee1766/shepherd/pkg/metrics"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/monitor"
	"github.com/elee1766/shepherd/pkg/registry"
	"github.com/elee1766/shepherd/pkg/store"
)

// Compile-time verification that *monitor.Service satisfies api.MonitorProvider.
var _ api.MonitorProvider = (*monitor.Service)(nil)

type scriptedConntrack struct {
	mu      sync.Mutex
	entries []monitor.ConntrackEntry
}

func (s *scriptedConntrack) Set(entries []monitor.ConntrackEntry) {
	s.mu.Lock()
	s.entries = append([]monitor.ConntrackEntry(nil), entries...)
	s.mu.Unlock()
}

func (s *scriptedConntrack) ReadFlows(ctx context.Context) ([]monitor.ConntrackEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]monitor.ConntrackEntry(nil), s.entries...), nil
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

func TestConntrackAttributionAndDNSCorrelation(t *testing.T) {
	ctx := context.Background()
	st, reg, evBus := setupMonitorEnv(t)

	ct := &scriptedConntrack{}
	hr := &scriptedHost{}
	wp := &scriptedWAN{}

	domains := map[string]string{
		"142.250.72.14": "youtube.com",
		"2606:4700::1":  "cloudflare.com",
		"93.184.216.34": "example.com",
	}

	dnsCalls := 0
	svc := monitor.NewService(monitor.Options{
		Registry:  reg,
		Stores:    st,
		Bus:       evBus,
		Conntrack: ct,
		Host:      hr,
		WAN:       wp,
		DomainLookup: func(ip string) string {
			return domains[ip]
		},
		DNSSummaryFunc: func() monitor.DNSSummary {
			dnsCalls++
			return monitor.DNSSummary{
				TotalQueries:   uint64(dnsCalls * 100),
				BlockedQueries: uint64(dnsCalls * 20),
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
	ct.Set([]monitor.ConntrackEntry{
		{
			Family: 4, Protocol: 6,
			OrigSrcIP: "192.168.1.10", OrigSrcPort: 50000,
			OrigDstIP: "142.250.72.14", OrigDstPort: 443,
			OrigBytes: 1000, OrigPackets: 10,
			ReplySrcIP: "142.250.72.14", ReplySrcPort: 443,
			ReplyDstIP: "203.0.113.1", ReplyDstPort: 50000,
			ReplyBytes: 5000, ReplyPackets: 25,
		},
		{
			Family: 6, Protocol: 17,
			OrigSrcIP: "2001:db8:1::50", OrigSrcPort: 40000,
			OrigDstIP: "2606:4700::1", OrigDstPort: 443,
			OrigBytes: 2000, OrigPackets: 20,
			ReplySrcIP: "2606:4700::1", ReplySrcPort: 443,
			ReplyDstIP: "2001:db8:1::50", ReplyDstPort: 40000,
			ReplyBytes: 8000, ReplyPackets: 40,
		},
	})
	hr.Set(monitor.RawHostStats{
		CPU:           monitor.RawCPUStats{Idle: 800, Total: 1000},
		MemTotalBytes: 8 << 30,
		MemAvailBytes: 4 << 30,
		Interfaces: []monitor.RawIfaceStats{
			{Name: "eth1", OperState: "up", SpeedMbps: 1000, RxBytes: 100000, TxBytes: 50000},
			{Name: "br0", OperState: "up", SpeedMbps: 1000, RxBytes: 50000, TxBytes: 100000},
		},
	})
	if err := svc.SampleTraffic(ctx, t0); err != nil {
		t.Fatalf("SampleTraffic t0: %v", err)
	}

	// Sample 2 (10 seconds later):
	// - desktop flow1: +2000 tx bytes (1600 bps), +10000 rx bytes (8000 bps)
	// - desktop new flow2: +1000 tx bytes (800 bps), +5000 rx bytes (4000 bps) -> total desktop: 2400 tx bps, 12000 rx bps
	// - phone IPv6 flow: +500 tx bytes (400 bps), +2500 rx bytes (2000 bps)
	// - eth1 interface: +20000 rx bytes (16000 bps), +5000 tx bytes (4000 bps)
	// - CPU delta: total +100, idle +75 -> 25% CPU
	t1 := t0.Add(10 * time.Second)
	ct.Set([]monitor.ConntrackEntry{
		{
			Family: 4, Protocol: 6,
			OrigSrcIP: "192.168.1.10", OrigSrcPort: 50000,
			OrigDstIP: "142.250.72.14", OrigDstPort: 443,
			OrigBytes: 3000, OrigPackets: 30,
			ReplySrcIP: "142.250.72.14", ReplySrcPort: 443,
			ReplyDstIP: "203.0.113.1", ReplyDstPort: 50000,
			ReplyBytes: 15000, ReplyPackets: 75,
		},
		{
			Family: 4, Protocol: 6,
			OrigSrcIP: "192.168.1.10", OrigSrcPort: 50001,
			OrigDstIP: "93.184.216.34", OrigDstPort: 443,
			OrigBytes: 1000, OrigPackets: 10,
			ReplySrcIP: "93.184.216.34", ReplySrcPort: 443,
			ReplyDstIP: "203.0.113.1", ReplyDstPort: 50001,
			ReplyBytes: 5000, ReplyPackets: 20,
		},
		{
			Family: 6, Protocol: 17,
			OrigSrcIP: "2001:db8:1::50", OrigSrcPort: 40000,
			OrigDstIP: "2606:4700::1", OrigDstPort: 443,
			OrigBytes: 2500, OrigPackets: 25,
			ReplySrcIP: "2606:4700::1", ReplySrcPort: 443,
			ReplyDstIP: "2001:db8:1::50", ReplyDstPort: 40000,
			ReplyBytes: 10500, ReplyPackets: 50,
		},
	})
	hr.Set(monitor.RawHostStats{
		CPU:           monitor.RawCPUStats{Idle: 875, Total: 1100},
		MemTotalBytes: 8 << 30,
		MemAvailBytes: 4 << 30,
		Interfaces: []monitor.RawIfaceStats{
			{Name: "eth1", OperState: "up", SpeedMbps: 1000, RxBytes: 120000, TxBytes: 55000},
			{Name: "br0", OperState: "up", SpeedMbps: 1000, RxBytes: 55000, TxBytes: 120000},
		},
	})
	if err := svc.SampleTraffic(ctx, t1); err != nil {
		t.Fatalf("SampleTraffic t1: %v", err)
	}

	// Verify DeviceStats attribution
	statsSlice := svc.DeviceStats().([]monitor.DeviceTrafficStats)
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
	deskFlows := svc.DeviceFlows("dev-desktop").([]monitor.FlowRecord)
	if len(deskFlows) != 2 {
		t.Fatalf("desktop flows = %d, want 2", len(deskFlows))
	}
	if deskFlows[0].DstDomain != "youtube.com" || deskFlows[0].Proto != "tcp" || math.Abs(deskFlows[0].RxBps-8000) > 1e-6 {
		t.Errorf("desktop flow[0] = %+v, want youtube.com tcp rx_bps=8000", deskFlows[0])
	}
	if deskFlows[1].DstDomain != "example.com" || math.Abs(deskFlows[1].RxBps-4000) > 1e-6 {
		t.Errorf("desktop flow[1] = %+v, want example.com rx_bps=4000", deskFlows[1])
	}

	phoneFlows := svc.DeviceFlows("dev-phone").([]monitor.FlowRecord)
	if len(phoneFlows) != 1 || phoneFlows[0].DstDomain != "cloudflare.com" || phoneFlows[0].Proto != "udp" {
		t.Errorf("phone flows = %+v, want 1 udp flow to cloudflare.com", phoneFlows)
	}

	// Verify Overview & HostHealth
	ov := svc.Overview().(monitor.OverviewSnapshot)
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

	// Verify TSDB persistence via QuerySeries
	pts, err := svc.QuerySeries(ctx, metrics.Resolution10s, metrics.SeriesDeviceRxBps, "dev-desktop", t0, t1.Add(time.Second))
	if err != nil {
		t.Fatalf("QuerySeries: %v", err)
	}
	if len(pts) != 2 || math.Abs(pts[1].Value-12000) > 1e-6 {
		t.Errorf("QuerySeries device_rx_bps = %+v, want last value 12000", pts)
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

	// Verify Prometheus handler serves real collected stats
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	svc.PrometheusHandler().ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, substr := range []string{
		"shepherd_up 1",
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
	write(filepath.Join(sysNet, "lo", "statistics", "rx_bytes"), "999\n")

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
	if raw.DiskTotalBytes == 0 {
		t.Errorf("DiskTotalBytes should be > 0 from statfs")
	}
	// lo must be skipped; eth1 must be present
	if len(raw.Interfaces) != 1 || raw.Interfaces[0].Name != "eth1" {
		t.Fatalf("Interfaces = %+v, want only eth1", raw.Interfaces)
	}
	if raw.Interfaces[0].SpeedMbps != 2500 || raw.Interfaces[0].OperState != "up" || raw.Interfaces[0].RxBytes != 1234567 {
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

func TestInboundDNATAndLifecycleStartStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, reg, evBus := setupMonitorEnv(t)

	ct := &scriptedConntrack{}
	hr := &scriptedHost{}
	wp := &scriptedWAN{}
	wp.Set(monitor.WANProbeResult{Up: true, LatencyMs: 5, IPv4: "203.0.113.1"})

	svc := monitor.NewService(monitor.Options{
		Registry:         reg,
		Stores:           st,
		Bus:              evBus,
		Conntrack:        ct,
		Host:             hr,
		WAN:              wp,
		TrafficInterval:  50 * time.Millisecond,
		WANProbeInterval: 50 * time.Millisecond,
	})

	// DNAT inbound flow from external client 198.51.100.77 -> WAN 203.0.113.1:8443 -> LAN desktop 192.168.1.10:443
	t0 := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC)
	ct.Set([]monitor.ConntrackEntry{
		{
			Family: 4, Protocol: 6,
			OrigSrcIP: "198.51.100.77", OrigSrcPort: 54321,
			OrigDstIP: "203.0.113.1", OrigDstPort: 8443,
			OrigBytes: 1000, OrigPackets: 5,
			ReplySrcIP: "192.168.1.10", ReplySrcPort: 443,
			ReplyDstIP: "198.51.100.77", ReplyDstPort: 54321,
			ReplyBytes: 4000, ReplyPackets: 10,
		},
	})
	if err := svc.SampleTraffic(ctx, t0); err != nil {
		t.Fatal(err)
	}
	ct.Set([]monitor.ConntrackEntry{
		{
			Family: 4, Protocol: 6,
			OrigSrcIP: "198.51.100.77", OrigSrcPort: 54321,
			OrigDstIP: "203.0.113.1", OrigDstPort: 8443,
			OrigBytes: 3000, OrigPackets: 15,
			ReplySrcIP: "192.168.1.10", ReplySrcPort: 443,
			ReplyDstIP: "198.51.100.77", ReplyDstPort: 54321,
			ReplyBytes: 14000, ReplyPackets: 35,
		},
	})
	if err := svc.SampleTraffic(ctx, t0.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}

	// Inbound: Orig delta (+2000B) = Rx (1600 bps), Reply delta (+10000B) = Tx (8000 bps)
	// Lookup must use canonical device ID (hostname fallback is not supported).
	if stale := svc.DeviceFlows("desktop").([]monitor.FlowRecord); len(stale) != 0 {
		t.Fatalf("expected hostname lookup to return empty, got %+v", stale)
	}
	flows := svc.DeviceFlows("dev-desktop").([]monitor.FlowRecord)
	if len(flows) != 1 {
		t.Fatalf("expected 1 DNAT inbound flow for desktop, got %+v", flows)
	}
	if math.Abs(flows[0].RxBps-1600) > 1e-6 || math.Abs(flows[0].TxBps-8000) > 1e-6 {
		t.Errorf("DNAT inbound bps = (rx=%v, tx=%v), want (1600, 8000)", flows[0].RxBps, flows[0].TxBps)
	}

	// Exercise Start / Stop concurrency safely under -race
	svc.Start(ctx)
	time.Sleep(120 * time.Millisecond)
	svc.Stop()
	svc.Stop() // idempotent
}

func TestConntrackAccountingDetection(t *testing.T) {
	ctx := context.Background()
	st, reg, evBus := setupMonitorEnv(t)

	root := t.TempDir()
	procDir := filepath.Join(root, "proc")
	netfilterDir := filepath.Join(procDir, "sys", "net", "netfilter")
	if err := os.MkdirAll(netfilterDir, 0o755); err != nil {
		t.Fatal(err)
	}
	acctPath := filepath.Join(netfilterDir, "nf_conntrack_acct")

	reader := &monitor.LinuxHostReader{
		ProcRoot: procDir,
		SysRoot:  filepath.Join(root, "sys"),
		DiskPath: root,
	}
	svc := monitor.NewService(monitor.Options{
		Registry:  reg,
		Stores:    st,
		Bus:       evBus,
		Conntrack: &scriptedConntrack{},
		Host:      reader,
		WAN:       &scriptedWAN{},
	})

	t0 := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)

	// 1. When nf_conntrack_acct is absent, field is nil and omitted with no warning.
	if err := svc.SampleTraffic(ctx, t0); err != nil {
		t.Fatalf("SampleTraffic (absent): %v", err)
	}
	hostSnap := svc.HostHealth().(monitor.HostHealthSnapshot)
	ovSnap := svc.Overview().(monitor.OverviewSnapshot)
	if hostSnap.ConntrackAccountingEnabled != nil || len(hostSnap.Warnings) != 0 {
		t.Fatalf("absent file: got host acct=%v warnings=%v, want nil / empty", hostSnap.ConntrackAccountingEnabled, hostSnap.Warnings)
	}
	if ovSnap.ConntrackAccountingEnabled != nil || len(ovSnap.Warnings) != 0 {
		t.Fatalf("absent file: got overview acct=%v warnings=%v, want nil / empty", ovSnap.ConntrackAccountingEnabled, ovSnap.Warnings)
	}

	// 2. When nf_conntrack_acct == "0", ConntrackAccountingEnabled=false and actionable warning is emitted.
	if err := os.WriteFile(acctPath, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := svc.SampleTraffic(ctx, t0.Add(10*time.Second)); err != nil {
		t.Fatalf("SampleTraffic (0): %v", err)
	}
	const wantWarning = "net.netfilter.nf_conntrack_acct is 0 — per-device traffic byte counters require running 'sysctl -w net.netfilter.nf_conntrack_acct=1' (and persisting in /etc/sysctl.d/99-shepherd.conf)"

	hostSnap = svc.HostHealth().(monitor.HostHealthSnapshot)
	ovSnap = svc.Overview().(monitor.OverviewSnapshot)
	if hostSnap.ConntrackAccountingEnabled == nil || *hostSnap.ConntrackAccountingEnabled {
		t.Fatalf("acct=0: host ConntrackAccountingEnabled = %v, want false", hostSnap.ConntrackAccountingEnabled)
	}
	if len(hostSnap.Warnings) != 1 || hostSnap.Warnings[0] != wantWarning {
		t.Fatalf("acct=0: host warnings = %q, want [%q]", hostSnap.Warnings, wantWarning)
	}
	if ovSnap.ConntrackAccountingEnabled == nil || *ovSnap.ConntrackAccountingEnabled {
		t.Fatalf("acct=0: overview ConntrackAccountingEnabled = %v, want false", ovSnap.ConntrackAccountingEnabled)
	}
	if len(ovSnap.Warnings) != 1 || ovSnap.Warnings[0] != wantWarning {
		t.Fatalf("acct=0: overview warnings = %q, want [%q]", ovSnap.Warnings, wantWarning)
	}

	rawJSON, err := json.Marshal(ovSnap)
	if err != nil {
		t.Fatalf("marshal overview: %v", err)
	}
	if !strings.Contains(string(rawJSON), `"conntrack_accounting_enabled":false`) {
		t.Errorf("overview JSON missing conntrack_accounting_enabled:false: %s", string(rawJSON))
	}

	// 3. When nf_conntrack_acct == "1", ConntrackAccountingEnabled=true with no warnings.
	if err := os.WriteFile(acctPath, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := svc.SampleTraffic(ctx, t0.Add(20*time.Second)); err != nil {
		t.Fatalf("SampleTraffic (1): %v", err)
	}
	hostSnap = svc.HostHealth().(monitor.HostHealthSnapshot)
	ovSnap = svc.Overview().(monitor.OverviewSnapshot)
	if hostSnap.ConntrackAccountingEnabled == nil || !*hostSnap.ConntrackAccountingEnabled {
		t.Fatalf("acct=1: host ConntrackAccountingEnabled = %v, want true", hostSnap.ConntrackAccountingEnabled)
	}
	if len(hostSnap.Warnings) != 0 {
		t.Fatalf("acct=1: host warnings = %v, want empty", hostSnap.Warnings)
	}
	if ovSnap.ConntrackAccountingEnabled == nil || !*ovSnap.ConntrackAccountingEnabled {
		t.Fatalf("acct=1: overview ConntrackAccountingEnabled = %v, want true", ovSnap.ConntrackAccountingEnabled)
	}
	if len(ovSnap.Warnings) != 0 {
		t.Fatalf("acct=1: overview warnings = %v, want empty", ovSnap.Warnings)
	}

	rawJSON, err = json.Marshal(ovSnap)
	if err != nil {
		t.Fatalf("marshal overview: %v", err)
	}
	if !strings.Contains(string(rawJSON), `"conntrack_accounting_enabled":true`) || strings.Contains(string(rawJSON), `"warnings"`) {
		t.Errorf("acct=1 overview JSON unexpected: %s", string(rawJSON))
	}
}
