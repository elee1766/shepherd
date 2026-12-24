package monitor

import (
	"context"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/control/metrics"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

const (
	defaultTrafficInterval  = 10 * time.Second
	defaultWANProbeInterval = 15 * time.Second
	wanHistoryWindow        = 60
)

// Options configures the traffic & health monitoring Service.
type Options struct {
	Registry *registry.Manager
	Stores   *store.Stores
	Bus      *bus.Bus
	TSDB     *metrics.TSDB
	Logger   *slog.Logger

	Flows FlowReader
	Drops DropReader
	Host  HostReader
	WAN   WANProber

	// Optional integration hooks wired from DNS, DHCP, Discovery, eBPF, and Topology subsystems.
	DomainLookup       func(ip string) string
	DNSSummaryFunc     func() DNSSummary
	DHCPPoolsFunc      func() []DHCPPoolSummary
	IsDeviceOnline     func(deviceID string) bool
	EBPFStatusFunc     func() EBPFStatus
	InfraTelemetryFunc func() InfraTelemetrySnapshot
	LocalAddrsFunc     func() ([]netip.Addr, error)

	TrafficInterval  time.Duration
	WANProbeInterval time.Duration
}

type flowKey struct {
	family  uint8
	proto   uint8
	srcIP   string
	srcPort uint16
	dstIP   string
	dstPort uint16
}

type flowPrev struct {
	rxBytes uint64
	txBytes uint64
}

type ifacePrev struct {
	rxBytes   uint64
	txBytes   uint64
	rxDropped uint64
	txDropped uint64
}

type devTotals struct {
	rxBytes uint64
	txBytes uint64
}

type wanProbeSample struct {
	up        bool
	latencyMs float64
}

// Service collects per-device eBPF bandwidth & flows, kernel drop reasons, interface/host/thermal
// telemetry, WAN health probes, and switch/AP SNMP metrics; writes 10s samples to TSDB; and serves api.MonitorProvider.
type Service struct {
	reg    *registry.Manager
	stores *store.Stores
	bus    *bus.Bus
	tsdb   *metrics.TSDB
	logger *slog.Logger

	flows FlowReader
	drops DropReader
	host  HostReader
	wan   WANProber

	domainLookup   func(ip string) string
	dnsSummaryFn   func() DNSSummary
	dhcpPoolsFn    func() []DHCPPoolSummary
	isDeviceOnline func(deviceID string) bool
	ebpfStatusFn   func() EBPFStatus
	infraTeleFn    func() InfraTelemetrySnapshot
	localAddrsFn   func() ([]netip.Addr, error)

	trafficInterval  time.Duration
	wanProbeInterval time.Duration

	mu sync.RWMutex

	// Previous sample baselines for delta calculation
	hasTrafficSample bool
	lastTrafficAt    time.Time
	hasFlowsSample   bool
	lastFlowsAt      time.Time
	hasDropsSample   bool
	lastDropsAt      time.Time
	hasHostSample    bool
	lastHostAt       time.Time
	prevFlows        map[flowKey]flowPrev
	devTotals        map[string]*devTotals
	prevIface        map[string]ifacePrev
	prevDrops        map[string]uint64
	hasCPU           bool
	prevCPU          RawCPUStats
	hasRetrans       bool
	prevRetrans      uint64
	hasDNS         bool
	prevDNSTotal   uint64
	prevDNSBlocked uint64

	// Latest snapshots served via API & Prometheus
	overview    OverviewSnapshot
	deviceStats []DeviceTrafficStats
	deviceFlows map[string][]FlowRecord
	hostHealth  HostHealthSnapshot
	wanHealth   WANHealthSnapshot
	wanHistory  []wanProbeSample
	lastWANIPv4 string
	lastWANIPv6 string
	lastDrops   []KernelDropStat
	lastInfra   InfraTelemetrySnapshot

	promHandler http.Handler

	runMu     sync.Mutex
	started   bool
	runCancel context.CancelFunc
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

// NewService constructs a monitor Service with sensible Linux defaults for any nil collector.
func NewService(opts Options) *Service {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Host == nil {
		opts.Host = NewLinuxHostReader()
	}
	if opts.WAN == nil {
		opts.WAN = NewDefaultWANProber(nil, 3*time.Second)
	}
	if opts.TrafficInterval <= 0 {
		opts.TrafficInterval = defaultTrafficInterval
	}
	if opts.WANProbeInterval <= 0 {
		opts.WANProbeInterval = defaultWANProbeInterval
	}

	localAddrsFn := opts.LocalAddrsFunc
	if localAddrsFn == nil {
		localAddrsFn = collectLocalInterfaceAddrs
	}

	s := &Service{
		reg:              opts.Registry,
		stores:           opts.Stores,
		bus:              opts.Bus,
		tsdb:             opts.TSDB,
		logger:           opts.Logger,
		flows:            opts.Flows,
		drops:            opts.Drops,
		host:             opts.Host,
		wan:              opts.WAN,
		domainLookup:     opts.DomainLookup,
		dnsSummaryFn:     opts.DNSSummaryFunc,
		dhcpPoolsFn:      opts.DHCPPoolsFunc,
		isDeviceOnline:   opts.IsDeviceOnline,
		ebpfStatusFn:     opts.EBPFStatusFunc,
		infraTeleFn:      opts.InfraTelemetryFunc,
		localAddrsFn:     localAddrsFn,
		trafficInterval:  opts.TrafficInterval,
		wanProbeInterval: opts.WANProbeInterval,
		prevFlows:        make(map[flowKey]flowPrev),
		devTotals:        make(map[string]*devTotals),
		prevIface:        make(map[string]ifacePrev),
		prevDrops:        make(map[string]uint64),
		deviceStats:      []DeviceTrafficStats{},
		deviceFlows:      make(map[string][]FlowRecord),
		hostHealth:       HostHealthSnapshot{Interfaces: []InterfaceStats{}},
		overview:         OverviewSnapshot{Host: HostHealthSnapshot{Interfaces: []InterfaceStats{}}},
	}
	s.promHandler = metrics.PrometheusHandler(s.prometheusDeps())
	return s
}

// SetInfraTelemetryFunc attaches the switch/AP telemetry provider (wired post-construction to avoid fx cycles).
func (s *Service) SetInfraTelemetryFunc(fn func() InfraTelemetrySnapshot) {
	s.mu.Lock()
	s.infraTeleFn = fn
	s.mu.Unlock()
}

// Start begins background traffic sampling, WAN probing, and TSDB rollups.
func (s *Service) Start(ctx context.Context) {
	s.runMu.Lock()
	if s.started {
		s.runMu.Unlock()
		return
	}
	runCtx, runCancel := context.WithCancel(ctx)
	stopCh := make(chan struct{})
	s.started = true
	s.runCancel = runCancel
	s.stopCh = stopCh
	if s.tsdb != nil {
		s.tsdb.Start(runCtx)
	}
	s.wg.Add(2)
	s.runMu.Unlock()
	go func() {
		defer s.wg.Done()
		select {
		case <-stopCh:
			return
		case <-runCtx.Done():
			return
		default:
		}
		if err := s.SampleTraffic(runCtx, time.Now().UTC()); err != nil && runCtx.Err() == nil {
			s.logger.Debug("traffic sample error", "err", err)
		}
		ticker := time.NewTicker(s.trafficInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-runCtx.Done():
				return
			case now := <-ticker.C:
				if err := s.SampleTraffic(runCtx, now.UTC()); err != nil && runCtx.Err() == nil {
					s.logger.Debug("traffic sample error", "err", err)
				}
			}
		}
	}()

	go func() {
		defer s.wg.Done()
		select {
		case <-stopCh:
			return
		case <-runCtx.Done():
			return
		default:
		}
		s.ProbeWAN(runCtx, time.Now().UTC())
		ticker := time.NewTicker(s.wanProbeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-runCtx.Done():
				return
			case now := <-ticker.C:
				s.ProbeWAN(runCtx, now.UTC())
			}
		}
	}()
}

// Stop halts background loops and TSDB rollups.
func (s *Service) Stop() {
	s.runMu.Lock()
	if !s.started {
		s.runMu.Unlock()
		return
	}
	s.started = false
	cancel := s.runCancel
	s.runCancel = nil
	close(s.stopCh)
	s.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	s.wg.Wait()
	if s.tsdb != nil {
		s.tsdb.Stop()
	}
}

// --- api.MonitorProvider implementation ---

func (s *Service) Overview() OverviewSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ov := s.overview
	if len(s.overview.Host.Interfaces) > 0 {
		ov.Host.Interfaces = append([]InterfaceStats(nil), s.overview.Host.Interfaces...)
	} else {
		ov.Host.Interfaces = []InterfaceStats{}
	}
	ov.Host.TempC = cloneFloatPtr(s.overview.Host.TempC)
	ov.Host.KernelDrops = append([]KernelDropStat(nil), s.overview.Host.KernelDrops...)
	ov.Host.Warnings = cloneStrings(s.overview.Host.Warnings)
	ov.EBPF.Interfaces = cloneStrings(s.overview.EBPF.Interfaces)
	ov.Protocols = append([]ProtocolTrafficStat(nil), s.overview.Protocols...)
	ov.Warnings = cloneStrings(s.overview.Warnings)
	ov.DBSizeBytes = s.storageSizeBytes()
	return ov
}

func (s *Service) storageSizeBytes() int64 {
	var total int64
	if s.stores != nil && s.stores.Telemetry != nil {
		total += s.stores.Telemetry.SizeBytes()
	}
	if s.tsdb != nil {
		total += s.tsdb.DiskUsageBytes()
	}
	return total
}

func (s *Service) DeviceStats() []DeviceTrafficStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DeviceTrafficStats, len(s.deviceStats))
	for i, d := range s.deviceStats {
		cp := d
		cp.Groups = append([]string{}, d.Groups...)
		out[i] = cp
	}
	return out
}

func (s *Service) DeviceFlows(deviceID string) []FlowRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	flows := s.deviceFlows[deviceID]
	if len(flows) == 0 {
		return []FlowRecord{}
	}
	out := make([]FlowRecord, len(flows))
	copy(out, flows)
	return out
}

func (s *Service) WANHealth() WANHealthSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.wanHealth
}

func (s *Service) HostHealth() HostHealthSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.hostHealth
	if len(s.hostHealth.Interfaces) > 0 {
		cp.Interfaces = append([]InterfaceStats(nil), s.hostHealth.Interfaces...)
	} else {
		cp.Interfaces = []InterfaceStats{}
	}
	cp.TempC = cloneFloatPtr(s.hostHealth.TempC)
	cp.KernelDrops = append([]KernelDropStat(nil), s.hostHealth.KernelDrops...)
	cp.Warnings = cloneStrings(s.hostHealth.Warnings)
	return cp
}

func (s *Service) QuerySeries(ctx context.Context, resolution, series, label string, from, to time.Time) ([]model.MetricPoint, error) {
	if s.tsdb == nil {
		return []model.MetricPoint{}, nil
	}
	return s.tsdb.Query(ctx, resolution, series, label, from, to)
}

func (s *Service) PrometheusHandler() http.Handler {
	return s.promHandler
}

// --- Sampling & Probing ---

type deviceMeta struct {
	id          string
	hostname    string
	displayName string
	mac         string
	ipv4        string
	ipv6        string
	groups      []string
	online      bool
	lastSeen    time.Time
}

// SampleTraffic runs one deterministic sampling pass at timestamp now:
// reads conntrack + host/interface stats + optional DNS/DHCP summaries,
// attributes per-device deltas, updates live snapshots, writes 10s TSDB points,
// and emits EventTrafficSampled.
func (s *Service) SampleTraffic(ctx context.Context, now time.Time) error {
	now = now.UTC()

	var st *model.DesiredState
	if s.reg != nil {
		st, _ = s.reg.State()
	}
	if st == nil {
		st = model.DefaultDesiredState()
	}

	var leases []model.Lease
	var discovered []model.DiscoveredDevice
	if s.stores != nil && s.stores.Telemetry != nil {
		leases, _ = s.stores.Telemetry.ListLeases(ctx, 0, true)
		discovered, _ = s.stores.Telemetry.ListDiscovered(ctx)
	}

	// Build IP -> device metadata index and known device directory.
	ipToDevID, devIndex := s.buildDeviceIndex(st, leases, discovered)
	var localAddrs []netip.Addr
	if s.localAddrsFn != nil {
		if addrs, err := s.localAddrsFn(); err == nil {
			localAddrs = addrs
		}
	}
	lanPrefixes, gatewayIPs := extractLANPrefixes(st, localAddrs)

	// Read raw eBPF flow, kernel drop, and host telemetry outside the lock.
	var flowEntries []FlowSnapshot
	haveFlows := false
	if s.flows != nil {
		if entries, err := s.flows.ReadFlows(ctx); err == nil {
			flowEntries = entries
			haveFlows = true
		} else {
			s.logger.Debug("ebpf flow read failed", "err", err)
		}
	}

	var dropEntries []KernelDropStat
	haveDrops := false
	if s.drops != nil {
		if drops, err := s.drops.ReadDrops(ctx); err == nil {
			dropEntries = drops
			haveDrops = true
		} else {
			s.logger.Debug("ebpf drop read failed", "err", err)
		}
	}

	var ebpfSt EBPFStatus
	if s.ebpfStatusFn != nil {
		ebpfSt = s.ebpfStatusFn()
	}

	var rawHost RawHostStats
	var haveHost bool
	if s.host != nil {
		if h, err := s.host.ReadHost(ctx); err == nil {
			rawHost = h
			haveHost = true
		} else {
			s.logger.Debug("host stats read failed", "err", err)
		}
	}

	var dnsSum DNSSummary
	hasDNSSum := false
	if s.dnsSummaryFn != nil {
		dnsSum = s.dnsSummaryFn()
		hasDNSSum = true
	}

	var dhcpPools []DHCPPoolSummary
	if s.dhcpPoolsFn != nil {
		dhcpPools = s.dhcpPoolsFn()
	}

	s.mu.RLock()
	infraFn := s.infraTeleFn
	s.mu.RUnlock()
	var infraSnap InfraTelemetrySnapshot
	if infraFn != nil {
		infraSnap = infraFn()
	}

	s.mu.Lock()
	dt := 0.0
	if s.hasTrafficSample {
		dt = now.Sub(s.lastTrafficAt).Seconds()
		if dt < 0 {
			dt = 0
		}
	}

	// 1. Attribute eBPF flows & deltas to devices and protocols.
	devDeltaRx := make(map[string]uint64)
	devDeltaTx := make(map[string]uint64)
	var devFlowLists map[string][]FlowRecord
	var protocols []ProtocolTrafficStat
	flowDt := 0.0

	if haveFlows {
		if s.hasFlowsSample {
			flowDt = now.Sub(s.lastFlowsAt).Seconds()
			if flowDt < 0 {
				flowDt = 0
			}
		}

		nextPrevFlows := make(map[flowKey]flowPrev, len(flowEntries))
		presentFlows := make(map[flowKey]struct{}, len(flowEntries))
		for _, e := range flowEntries {
			presentFlows[flowKey{
				family:  e.Family,
				proto:   e.Protocol,
				srcIP:   e.SrcIP,
				srcPort: e.SrcPort,
				dstIP:   e.DstIP,
				dstPort: e.DstPort,
			}] = struct{}{}
		}

		devFlowLists = make(map[string][]FlowRecord)
		protoAgg := make(map[string]*ProtocolTrafficStat)
		seenProtoPair := make(map[flowKey]struct{}, len(flowEntries))

		for _, e := range flowEntries {
			fk := flowKey{
				family:  e.Family,
				proto:   e.Protocol,
				srcIP:   e.SrcIP,
				srcPort: e.SrcPort,
				dstIP:   e.DstIP,
				dstPort: e.DstPort,
			}
			revKey := flowKey{
				family:  e.Family,
				proto:   e.Protocol,
				srcIP:   e.DstIP,
				srcPort: e.DstPort,
				dstIP:   e.SrcIP,
				dstPort: e.SrcPort,
			}
			_, hasReciprocal := presentFlows[revKey]
			if revKey == fk {
				hasReciprocal = false
			}

			nextPrevFlows[fk] = flowPrev{rxBytes: e.RxBytes, txBytes: e.TxBytes}

			var dRx, dTx uint64
			if prev, existed := s.prevFlows[fk]; existed {
				if e.RxBytes >= prev.rxBytes {
					dRx = e.RxBytes - prev.rxBytes
				} else {
					dRx = e.RxBytes
				}
				if e.TxBytes >= prev.txBytes {
					dTx = e.TxBytes - prev.txBytes
				} else {
					dTx = e.TxBytes
				}
			} else {
				dRx = e.RxBytes
				dTx = e.TxBytes
			}

			srcDevID := resolveIPToDevice(e.SrcIP, ipToDevID, devIndex, lanPrefixes, gatewayIPs)
			dstDevID := resolveIPToDevice(e.DstIP, ipToDevID, devIndex, lanPrefixes, gatewayIPs)

			protoName := protoToString(e.Protocol)
			appProto := classifyAppProtocol(e.Protocol, e.SrcPort, e.DstPort)
			flowRxBps := bytesToBps(dRx, flowDt)
			flowTxBps := bytesToBps(dTx, flowDt)

			if _, seen := seenProtoPair[fk]; !seen {
				seenProtoPair[fk] = struct{}{}
				if hasReciprocal {
					seenProtoPair[revKey] = struct{}{}
				}
				pa := protoAgg[appProto]
				if pa == nil {
					pa = &ProtocolTrafficStat{Protocol: appProto}
					protoAgg[appProto] = pa
				}
				pa.RxBps += flowRxBps
				pa.TxBps += flowTxBps
				pa.RxBytes += e.RxBytes
				pa.TxBytes += e.TxBytes
				pa.Flows++
			}

			if srcDevID != "" {
				devDeltaRx[srcDevID] += dRx
				devDeltaTx[srcDevID] += dTx
				var dstDomain string
				if s.domainLookup != nil && e.DstIP != "" {
					dstDomain = s.domainLookup(e.DstIP)
				}
				devFlowLists[srcDevID] = append(devFlowLists[srcDevID], FlowRecord{
					Proto:     protoName,
					SrcIP:     e.SrcIP,
					SrcPort:   e.SrcPort,
					DstIP:     e.DstIP,
					DstPort:   e.DstPort,
					DstDomain: dstDomain,
					RxBytes:   e.RxBytes,
					TxBytes:   e.TxBytes,
					RxPackets: e.RxPackets,
					TxPackets: e.TxPackets,
					RxBps:     flowRxBps,
					TxBps:     flowTxBps,
				})
			}

			if !hasReciprocal && dstDevID != "" && dstDevID != srcDevID {
				// Reverse side of a LAN-to-LAN or inbound-only flow: swap Rx/Tx.
				devDeltaRx[dstDevID] += dTx
				devDeltaTx[dstDevID] += dRx
				var remoteDomain string
				if s.domainLookup != nil && e.SrcIP != "" {
					remoteDomain = s.domainLookup(e.SrcIP)
				}
				devFlowLists[dstDevID] = append(devFlowLists[dstDevID], FlowRecord{
					Proto:     protoName,
					SrcIP:     e.DstIP,
					SrcPort:   e.DstPort,
					DstIP:     e.SrcIP,
					DstPort:   e.SrcPort,
					DstDomain: remoteDomain,
					RxBytes:   e.TxBytes,
					TxBytes:   e.RxBytes,
					RxPackets: e.TxPackets,
					TxPackets: e.RxPackets,
					RxBps:     flowTxBps,
					TxBps:     flowRxBps,
				})
			}
		}
		s.prevFlows = nextPrevFlows
		s.hasFlowsSample = true
		s.lastFlowsAt = now

		protocols = make([]ProtocolTrafficStat, 0, len(protoAgg))
		for _, p := range protoAgg {
			protocols = append(protocols, *p)
		}
		sort.Slice(protocols, func(i, j int) bool {
			bi := protocols[i].RxBps + protocols[i].TxBps
			bj := protocols[j].RxBps + protocols[j].TxBps
			if bi != bj {
				return bi > bj
			}
			if (protocols[i].RxBytes + protocols[i].TxBytes) != (protocols[j].RxBytes + protocols[j].TxBytes) {
				return (protocols[i].RxBytes + protocols[i].TxBytes) > (protocols[j].RxBytes + protocols[j].TxBytes)
			}
			return protocols[i].Protocol < protocols[j].Protocol
		})
	} else {
		// Preserve previous flow baselines, device flows, and protocol breakdown on transient read error.
		devFlowLists = s.deviceFlows
		protocols = append([]ProtocolTrafficStat(nil), s.overview.Protocols...)
	}

	// Accumulate monotonic per-device totals and build DeviceTrafficStats slice.
	devStatsList := make([]DeviceTrafficStats, 0, len(devIndex))
	tsdbDevRx := make(map[string]float64)
	tsdbDevTx := make(map[string]float64)
	var sumDevRxBps, sumDevTxBps float64
	activeClients := 0
	totalActiveFlows := 0

	for id, meta := range devIndex {
		tot := s.devTotals[id]
		if tot == nil {
			tot = &devTotals{}
			s.devTotals[id] = tot
		}
		dRx := devDeltaRx[id]
		dTx := devDeltaTx[id]
		tot.rxBytes += dRx
		tot.txBytes += dTx

		rxBps := bytesToBps(dRx, flowDt)
		txBps := bytesToBps(dTx, flowDt)
		flows := devFlowLists[id]
		if haveFlows {
			sort.Slice(flows, func(i, j int) bool {
				bi := flows[i].RxBps + flows[i].TxBps
				bj := flows[j].RxBps + flows[j].TxBps
				if bi != bj {
					return bi > bj
				}
				return (flows[i].RxBytes + flows[i].TxBytes) > (flows[j].RxBytes + flows[j].TxBytes)
			})
			devFlowLists[id] = flows
		}

		online := meta.online || len(flows) > 0
		if online {
			activeClients++
		}
		totalActiveFlows += len(flows)
		sumDevRxBps += rxBps
		sumDevTxBps += txBps

		if haveFlows && (rxBps > 0 || txBps > 0 || len(flows) > 0) {
			tsdbDevRx[id] = rxBps
			tsdbDevTx[id] = txBps
		}

		groups := meta.groups
		if groups == nil {
			groups = []string{}
		}
		devStatsList = append(devStatsList, DeviceTrafficStats{
			DeviceID:     id,
			Hostname:     meta.hostname,
			DisplayName:  meta.displayName,
			MAC:          meta.mac,
			IPv4:         meta.ipv4,
			IPv6:         meta.ipv6,
			Groups:       groups,
			Online:       online,
			RxBps:        rxBps,
			TxBps:        txBps,
			TotalRxBytes: tot.rxBytes,
			TotalTxBytes: tot.txBytes,
			ActiveFlows:  len(flows),
			LastSeen:     meta.lastSeen,
		})
	}

	sort.Slice(devStatsList, func(i, j int) bool {
		bi := devStatsList[i].RxBps + devStatsList[i].TxBps
		bj := devStatsList[j].RxBps + devStatsList[j].TxBps
		if bi != bj {
			return bi > bj
		}
		ti := devStatsList[i].TotalRxBytes + devStatsList[i].TotalTxBytes
		tj := devStatsList[j].TotalRxBytes + devStatsList[j].TotalTxBytes
		if ti != tj {
			return ti > tj
		}
		return devStatsList[i].Hostname < devStatsList[j].Hostname
	})

	// 2. Host, Interface, Thermal, Conntrack Pressure, TCP Retransmits, and Kernel Drops.
	tsdbIfaceRx := make(map[string]float64)
	tsdbIfaceTx := make(map[string]float64)
	tsdbIfaceRxDrops := make(map[string]float64)
	tsdbIfaceTxDrops := make(map[string]float64)
	tsdbKernelDrops := make(map[string]float64)

	var nextDrops []KernelDropStat
	if haveDrops {
		dropDt := 0.0
		if s.hasDropsSample {
			dropDt = now.Sub(s.lastDropsAt).Seconds()
			if dropDt < 0 {
				dropDt = 0
			}
		}
		nextDrops = make([]KernelDropStat, 0, len(dropEntries))
		nextPrevDrops := make(map[string]uint64, len(dropEntries))
		for _, d := range dropEntries {
			nextPrevDrops[d.Reason] = d.Count
			var rate float64
			if prev, ok := s.prevDrops[d.Reason]; ok && dropDt > 0 && d.Count >= prev {
				rate = float64(d.Count-prev) / dropDt
			}
			if rate > 0 {
				tsdbKernelDrops[d.Reason] = rate
			}
			nextDrops = append(nextDrops, KernelDropStat{
				Reason:  d.Reason,
				Count:   d.Count,
				DropsPS: rate,
			})
		}
		s.prevDrops = nextPrevDrops
		s.lastDrops = nextDrops
		s.hasDropsSample = true
		s.lastDropsAt = now
	} else {
		nextDrops = append([]KernelDropStat(nil), s.lastDrops...)
	}
	s.lastInfra = infraSnap

	hostSnap := s.hostHealth
	wanIface := st.System.WANInterface
	var wanRxBps, wanTxBps float64
	wanIfaceFound := false

	if haveHost {
		hostDt := 0.0
		if s.hasHostSample {
			hostDt = now.Sub(s.lastHostAt).Seconds()
			if hostDt < 0 {
				hostDt = 0
			}
		}

		cpuPct := 0.0
		if s.hasCPU && rawHost.CPU.Total > s.prevCPU.Total {
			dTotal := rawHost.CPU.Total - s.prevCPU.Total
			var dIdle uint64
			if rawHost.CPU.Idle >= s.prevCPU.Idle {
				dIdle = rawHost.CPU.Idle - s.prevCPU.Idle
			}
			if dTotal > 0 {
				busy := float64(dTotal-min(dIdle, dTotal)) / float64(dTotal)
				cpuPct = clampPct(busy * 100.0)
			}
		}
		s.prevCPU = rawHost.CPU
		s.hasCPU = true

		var tcpRetransPS float64
		if s.hasRetrans && hostDt > 0 && rawHost.TCPRetrans >= s.prevRetrans {
			tcpRetransPS = float64(rawHost.TCPRetrans-s.prevRetrans) / hostDt
		}
		s.prevRetrans = rawHost.TCPRetrans
		s.hasRetrans = true

		var memUsed uint64
		if rawHost.MemTotalBytes >= rawHost.MemAvailBytes {
			memUsed = rawHost.MemTotalBytes - rawHost.MemAvailBytes
		}
		memPct := 0.0
		if rawHost.MemTotalBytes > 0 {
			memPct = clampPct(float64(memUsed) * 100.0 / float64(rawHost.MemTotalBytes))
		}

		var diskUsed uint64
		if rawHost.DiskTotalBytes >= rawHost.DiskFreeBytes {
			diskUsed = rawHost.DiskTotalBytes - rawHost.DiskFreeBytes
		}
		diskPct := 0.0
		if rawHost.DiskTotalBytes > 0 {
			diskPct = clampPct(float64(diskUsed) * 100.0 / float64(rawHost.DiskTotalBytes))
		}

		conntrackPct := 0.0
		if rawHost.ConntrackMax > 0 {
			conntrackPct = clampPct(float64(rawHost.ConntrackCount) * 100.0 / float64(rawHost.ConntrackMax))
		}

		ifaces := make([]InterfaceStats, 0, len(rawHost.Interfaces))
		nextPrevIface := make(map[string]ifacePrev, len(rawHost.Interfaces))
		for _, raw := range rawHost.Interfaces {
			nextPrevIface[raw.Name] = ifacePrev{
				rxBytes:   raw.RxBytes,
				txBytes:   raw.TxBytes,
				rxDropped: raw.RxDropped,
				txDropped: raw.TxDropped,
			}
			var rxBps, txBps, rxDropsPS, txDropsPS float64
			if prev, ok := s.prevIface[raw.Name]; ok && hostDt > 0 {
				if raw.RxBytes >= prev.rxBytes {
					rxBps = bytesToBps(raw.RxBytes-prev.rxBytes, hostDt)
				}
				if raw.TxBytes >= prev.txBytes {
					txBps = bytesToBps(raw.TxBytes-prev.txBytes, hostDt)
				}
				if raw.RxDropped >= prev.rxDropped {
					rxDropsPS = float64(raw.RxDropped-prev.rxDropped) / hostDt
				}
				if raw.TxDropped >= prev.txDropped {
					txDropsPS = float64(raw.TxDropped-prev.txDropped) / hostDt
				}
			}
			tsdbIfaceRx[raw.Name] = rxBps
			tsdbIfaceTx[raw.Name] = txBps
			if rxDropsPS > 0 {
				tsdbIfaceRxDrops[raw.Name] = rxDropsPS
			}
			if txDropsPS > 0 {
				tsdbIfaceTxDrops[raw.Name] = txDropsPS
			}
			if raw.Name == wanIface {
				wanRxBps = rxBps
				wanTxBps = txBps
				wanIfaceFound = true
			}
			ifaces = append(ifaces, InterfaceStats{
				Name:      raw.Name,
				OperState: raw.OperState,
				SpeedMbps: raw.SpeedMbps,
				RxBytes:   raw.RxBytes,
				TxBytes:   raw.TxBytes,
				RxPackets: raw.RxPackets,
				TxPackets: raw.TxPackets,
				RxDropped: raw.RxDropped,
				TxDropped: raw.TxDropped,
				RxErrors:  raw.RxErrors,
				TxErrors:  raw.TxErrors,
				RxBps:     rxBps,
				TxBps:     txBps,
				RxDropsPS: rxDropsPS,
				TxDropsPS: txDropsPS,
			})
		}
		s.prevIface = nextPrevIface
		s.hasHostSample = true
		s.lastHostAt = now

		var warnings []string
		if ebpfSt.Error != "" {
			warnings = append(warnings, "eBPF traffic collector: "+ebpfSt.Error)
		}
		if conntrackPct >= 80.0 {
			warnings = append(warnings, "conntrack table utilization above 80%")
		}

		hostSnap = HostHealthSnapshot{
			CPUPct:         cpuPct,
			MemUsedBytes:   memUsed,
			MemTotalBytes:  rawHost.MemTotalBytes,
			MemPct:         memPct,
			DiskUsedBytes:  diskUsed,
			DiskTotalBytes: rawHost.DiskTotalBytes,
			DiskPct:        diskPct,
			Load1:          rawHost.Load1,
			Load5:          rawHost.Load5,
			Load15:         rawHost.Load15,
			UptimeSec:      rawHost.UptimeSec,
			TempC:          cloneFloatPtr(rawHost.TempC),
			ConntrackCount: rawHost.ConntrackCount,
			ConntrackMax:   rawHost.ConntrackMax,
			ConntrackPct:   conntrackPct,
			TCPRetrans:     rawHost.TCPRetrans,
			TCPRetransPS:   tcpRetransPS,
			EBPFActive:     ebpfSt.Active,
			KernelDrops:    nextDrops,
			Interfaces:     ifaces,
			Warnings:       warnings,
			SampledAt:      now,
		}
	}

	// 3. DNS QPS & Blocked QPS computation.
	var dnsBlockedQPS float64
	if hasDNSSum {
		if s.hasDNS && dt > 0 {
			if dnsSum.TotalQueries >= s.prevDNSTotal {
				dnsSum.QPS = float64(dnsSum.TotalQueries-s.prevDNSTotal) / dt
			}
			if dnsSum.BlockedQueries >= s.prevDNSBlocked {
				dnsBlockedQPS = float64(dnsSum.BlockedQueries-s.prevDNSBlocked) / dt
			}
		}
		s.prevDNSTotal = dnsSum.TotalQueries
		s.prevDNSBlocked = dnsSum.BlockedQueries
		s.hasDNS = true
	}

	totalRxBps := wanRxBps
	totalTxBps := wanTxBps
	if !wanIfaceFound {
		totalRxBps = sumDevRxBps
		totalTxBps = sumDevTxBps
		wanRxBps = sumDevRxBps
		wanTxBps = sumDevTxBps
	}

	dbSize := s.storageSizeBytes()

	s.deviceStats = devStatsList
	s.deviceFlows = devFlowLists
	s.hostHealth = hostSnap
	s.overview = OverviewSnapshot{
		WAN:           s.wanHealth,
		TotalRxBps:    totalRxBps,
		TotalTxBps:    totalTxBps,
		ActiveClients: activeClients,
		TotalDevices:  len(devStatsList),
		ActiveFlows:   totalActiveFlows,
		DNS:           dnsSum,
		Host:          hostSnap,
		EBPF:          ebpfSt,
		Protocols:     protocols,
		Warnings:      cloneStrings(hostSnap.Warnings),
		DBSizeBytes:   dbSize,
		UpdatedAt:     now,
	}
	s.hasTrafficSample = true
	s.lastTrafficAt = now
	wanSnap := s.wanHealth
	s.mu.Unlock()

	// 4. Persist 10s sample into TSDB.
	if s.tsdb != nil {
		snap := metrics.SampleSnapshot{
			Timestamp:      now,
			WANInterface:   wanIface,
			WANRxBps:       wanRxBps,
			WANTxBps:       wanTxBps,
			IfaceRxBps:     tsdbIfaceRx,
			IfaceTxBps:     tsdbIfaceTx,
			IfaceRxDropsPS: tsdbIfaceRxDrops,
			IfaceTxDropsPS: tsdbIfaceTxDrops,
			DeviceRxBps:    tsdbDevRx,
			DeviceTxBps:    tsdbDevTx,
			KernelDropsPS:  tsdbKernelDrops,
		}
		if !wanSnap.LastChecked.IsZero() {
			upVal := 0.0
			if wanSnap.Up {
				upVal = 1.0
				lat := wanSnap.LatencyMs
				snap.WANLatencyMs = &lat
			}
			snap.WANUp = &upVal
		}
		if haveHost {
			cpu := hostSnap.CPUPct
			mem := hostSnap.MemPct
			snap.HostCPUPct = &cpu
			snap.HostMemPct = &mem
			if hostSnap.TempC != nil {
				temp := *hostSnap.TempC
				snap.HostTempC = &temp
			}
			if hostSnap.ConntrackMax > 0 || hostSnap.ConntrackCount > 0 {
				cnt := float64(hostSnap.ConntrackCount)
				pct := hostSnap.ConntrackPct
				snap.ConntrackCount = &cnt
				snap.ConntrackPct = &pct
			}
			if hostSnap.TCPRetransPS > 0 || hostSnap.TCPRetrans > 0 {
				rt := hostSnap.TCPRetransPS
				snap.TCPRetransPS = &rt
			}
		}
		if hasDNSSum {
			qps := dnsSum.QPS
			blkQPS := dnsBlockedQPS
			blk := dnsSum.BlockedPct
			lat := dnsSum.AvgLatencyMs
			snap.DNSQPS = &qps
			snap.DNSBlockedQPS = &blkQPS
			snap.DNSBlockedPct = &blk
			snap.DNSLatencyMs = &lat
			if dnsSum.TotalQueries > 0 {
				cacheHit := clampPct(float64(dnsSum.CachedQueries) * 100.0 / float64(dnsSum.TotalQueries))
				errPct := clampPct(float64(dnsSum.ErrorQueries) * 100.0 / float64(dnsSum.TotalQueries))
				snap.DNSCacheHitPct = &cacheHit
				snap.DNSErrorPct = &errPct
			}
		}
		if len(dhcpPools) > 0 {
			snap.DHCPPoolPct = make(map[string]float64, len(dhcpPools))
			for _, p := range dhcpPools {
				key := p.NetworkID + "/" + p.PoolName
				snap.DHCPPoolPct[key] = p.Percent
			}
		}
		if len(infraSnap.SwitchPorts) > 0 {
			snap.SwitchPortRxBps = make(map[string]float64, len(infraSnap.SwitchPorts))
			snap.SwitchPortTxBps = make(map[string]float64, len(infraSnap.SwitchPorts))
			for _, sp := range infraSnap.SwitchPorts {
				key := sp.NodeID + "/" + sp.PortName
				snap.SwitchPortRxBps[key] = sp.RxBps
				snap.SwitchPortTxBps[key] = sp.TxBps
			}
		}
		if len(infraSnap.WiFiClients) > 0 {
			snap.WiFiRSSIDbm = make(map[string]float64, len(infraSnap.WiFiClients))
			for _, wc := range infraSnap.WiFiClients {
				snap.WiFiRSSIDbm[wc.MAC] = float64(wc.RSSI)
			}
		}
		if err := s.tsdb.RecordSnapshot(ctx, snap); err != nil {
			s.logger.Warn("tsdb record snapshot failed", "err", err)
		}
	}

	// 5. Publish live traffic sample event on bus.
	if s.bus != nil {
		s.bus.Publish(bus.Event{
			Type:      bus.EventTrafficSampled,
			Timestamp: now,
			Payload: TrafficSampleEvent{
				Timestamp:     now,
				WANRxBps:      wanRxBps,
				WANTxBps:      wanTxBps,
				TotalRxBps:    totalRxBps,
				TotalTxBps:    totalTxBps,
				ActiveClients: activeClients,
				ActiveFlows:   totalActiveFlows,
			},
		})
	}
	return nil
}

// ProbeWAN runs a single WAN connectivity probe at timestamp now, updates rolling
// latency/jitter/packet-loss/uptime statistics, detects WAN IP changes, and publishes EventWANHealth.
func (s *Service) ProbeWAN(ctx context.Context, now time.Time) WANHealthSnapshot {
	now = now.UTC()
	wanIface := "wan"
	if s.reg != nil {
		if st, _ := s.reg.State(); st != nil && st.System.WANInterface != "" {
			wanIface = st.System.WANInterface
		}
	}

	var res WANProbeResult
	if s.wan != nil {
		res = s.wan.Probe(ctx, wanIface)
	}

	s.mu.Lock()
	s.wanHistory = append(s.wanHistory, wanProbeSample{up: res.Up, latencyMs: res.LatencyMs})
	if len(s.wanHistory) > wanHistoryWindow {
		s.wanHistory = s.wanHistory[len(s.wanHistory)-wanHistoryWindow:]
	}

	var upCount int
	var jitterSum float64
	var jitterPairs int
	var prevLat float64
	hasPrevLat := false

	for _, h := range s.wanHistory {
		if h.up {
			upCount++
			if hasPrevLat {
				jitterSum += math.Abs(h.latencyMs - prevLat)
				jitterPairs++
			}
			prevLat = h.latencyMs
			hasPrevLat = true
		}
	}

	total := len(s.wanHistory)
	uptimePct := 0.0
	lossPct := 0.0
	if total > 0 {
		uptimePct = float64(upCount) * 100.0 / float64(total)
		lossPct = float64(total-upCount) * 100.0 / float64(total)
	}
	jitterMs := 0.0
	if jitterPairs > 0 {
		jitterMs = jitterSum / float64(jitterPairs)
	}

	prevV4 := s.lastWANIPv4
	prevV6 := s.lastWANIPv6
	ipChanged := false
	if res.IPv4 != "" {
		if s.lastWANIPv4 != "" && s.lastWANIPv4 != res.IPv4 {
			ipChanged = true
		}
		s.lastWANIPv4 = res.IPv4
	}
	if res.IPv6 != "" {
		if s.lastWANIPv6 != "" && s.lastWANIPv6 != res.IPv6 {
			ipChanged = true
		}
		s.lastWANIPv6 = res.IPv6
	}

	snap := WANHealthSnapshot{
		Up:            res.Up,
		Interface:     wanIface,
		IPv4:          s.lastWANIPv4,
		IPv6:          s.lastWANIPv6,
		PrevIPv4:      prevV4,
		PrevIPv6:      prevV6,
		IPChanged:     ipChanged,
		LatencyMs:     res.LatencyMs,
		JitterMs:      jitterMs,
		PacketLossPct: lossPct,
		UptimePct:     uptimePct,
		LastChecked:   now,
		LastError:     res.Err,
	}
	s.wanHealth = snap
	s.overview.WAN = snap
	s.mu.Unlock()

	if s.bus != nil {
		s.bus.Publish(bus.Event{
			Type:      bus.EventWANHealth,
			Timestamp: now,
			Payload:   snap,
		})
	}
	return snap
}

func (s *Service) buildDeviceIndex(st *model.DesiredState, leases []model.Lease, discovered []model.DiscoveredDevice) (map[string]string, map[string]*deviceMeta) {
	ipToDev := make(map[string]string)
	macToDev := make(map[string]string)
	devs := make(map[string]*deviceMeta, len(st.Devices))

	for _, d := range st.Devices {
		meta := &deviceMeta{
			id:          d.ID,
			hostname:    d.Hostname,
			displayName: d.DisplayName,
			groups:      append([]string{}, d.Groups...),
		}
		if len(d.MACs) > 0 {
			meta.mac = strings.ToLower(d.MACs[0])
		}
		for _, m := range d.MACs {
			macToDev[strings.ToLower(m)] = d.ID
		}
		for _, r := range d.Reservations {
			if r.IPv4 != "" {
				ipToDev[r.IPv4] = d.ID
				if meta.ipv4 == "" {
					meta.ipv4 = r.IPv4
				}
			}
		}
		if s.isDeviceOnline != nil && s.isDeviceOnline(d.ID) {
			meta.online = true
		}
		devs[d.ID] = meta
	}

	// Enrich from active leases
	for _, l := range leases {
		if l.State != "active" && l.State != "" {
			continue
		}
		devID := l.DeviceID
		if devID == "" && l.MAC != "" {
			devID = macToDev[strings.ToLower(l.MAC)]
		}
		if devID == "" {
			if l.MAC != "" {
				devID = strings.ToLower(l.MAC)
			} else {
				devID = l.IP
			}
		}
		meta, ok := devs[devID]
		if !ok {
			meta = &deviceMeta{
				id:       devID,
				hostname: l.Hostname,
				mac:      strings.ToLower(l.MAC),
				groups:   []string{},
			}
			devs[devID] = meta
		}
		if l.Family == 6 || strings.Contains(l.IP, ":") {
			if meta.ipv6 == "" {
				meta.ipv6 = l.IP
			}
		} else if meta.ipv4 == "" {
			meta.ipv4 = l.IP
		}
		if l.IP != "" {
			ipToDev[l.IP] = devID
		}
	}

	// Enrich from discovered devices
	for _, d := range discovered {
		mac := strings.ToLower(d.MAC)
		devID := d.DeviceID
		if devID == "" {
			devID = macToDev[mac]
		}
		if devID == "" {
			devID = mac
		}
		meta, ok := devs[devID]
		if !ok {
			host := d.ObservedHostname
			if host == "" {
				host = mac
			}
			meta = &deviceMeta{
				id:       devID,
				hostname: host,
				mac:      mac,
				groups:   []string{},
			}
			devs[devID] = meta
		}
		if d.Online {
			meta.online = true
		}
		if d.LastSeen.After(meta.lastSeen) {
			meta.lastSeen = d.LastSeen
		}
		if d.LastIPv4 != "" {
			ipToDev[d.LastIPv4] = devID
			if meta.ipv4 == "" {
				meta.ipv4 = d.LastIPv4
			}
		}
		if d.LastIPv6 != "" {
			ipToDev[d.LastIPv6] = devID
			if meta.ipv6 == "" {
				meta.ipv6 = d.LastIPv6
			}
		}
	}

	return ipToDev, devs
}

func collectLocalInterfaceAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap())
		}
	}
	return out, nil
}

func extractLANPrefixes(st *model.DesiredState, localAddrs []netip.Addr) ([]netip.Prefix, map[string]struct{}) {
	var pfxs []netip.Prefix
	gateways := make(map[string]struct{})
	addGateway := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			gateways[addr.Unmap().String()] = struct{}{}
		} else {
			gateways[raw] = struct{}{}
		}
	}
	for _, n := range st.Networks {
		if !n.Enabled {
			continue
		}
		addGateway(n.IPv4Gateway)
		addGateway(n.DHCPv6DNSServer)
		if n.IPv4CIDR != "" {
			if p, err := netip.ParsePrefix(n.IPv4CIDR); err == nil {
				pfxs = append(pfxs, p.Masked())
			}
		}
		if n.IPv6Prefix != "" {
			if p, err := netip.ParsePrefix(n.IPv6Prefix); err == nil {
				pfxs = append(pfxs, p.Masked())
			}
		}
	}
	for _, addr := range localAddrs {
		if addr.IsValid() {
			gateways[addr.Unmap().String()] = struct{}{}
		}
	}
	return pfxs, gateways
}

func resolveIPToDevice(ip string, ipToDev map[string]string, devIndex map[string]*deviceMeta, lanPrefixes []netip.Prefix, gatewayIPs map[string]struct{}) string {
	if ip == "" {
		return ""
	}
	if id, ok := ipToDev[ip]; ok {
		return id
	}
	if _, isGW := gatewayIPs[ip]; isGW {
		return ""
	}
	// If the IP belongs to a configured LAN subnet but wasn't in leases/registry yet,
	// attribute it by IP so LAN client traffic is never silently dropped.
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	canon := addr.Unmap().String()
	if canon != ip {
		if id, ok := ipToDev[canon]; ok {
			return id
		}
		if _, isGW := gatewayIPs[canon]; isGW {
			return ""
		}
	}
	for _, p := range lanPrefixes {
		if p.Contains(addr.Unmap()) {
			ipToDev[canon] = canon
			if _, exists := devIndex[canon]; !exists {
				meta := &deviceMeta{
					id:       canon,
					hostname: canon,
					groups:   []string{},
				}
				if addr.Unmap().Is4() {
					meta.ipv4 = canon
				} else {
					meta.ipv6 = canon
				}
				devIndex[canon] = meta
			}
			return canon
		}
	}
	return ""
}

func (s *Service) prometheusDeps() metrics.PrometheusDeps {
	return metrics.PrometheusDeps{
		DNS: func() *metrics.DNSMetrics {
			if s.dnsSummaryFn == nil {
				return nil
			}
			d := s.dnsSummaryFn()
			out := &metrics.DNSMetrics{
				TotalQueries:   d.TotalQueries,
				BlockedQueries: d.BlockedQueries,
				CachedQueries:  d.CachedQueries,
				LocalQueries:   d.LocalQueries,
				ErrorQueries:   d.ErrorQueries,
				AvgLatencyMs:   d.AvgLatencyMs,
			}
			for _, u := range d.Upstreams {
				out.Upstreams = append(out.Upstreams, metrics.DNSUpstreamMetric{
					Address:      u.Address,
					Protocol:     u.Protocol,
					Healthy:      u.Healthy,
					AvgLatencyMs: u.AvgLatencyMs,
				})
			}
			return out
		},
		DHCPPools: func() []metrics.DHCPPoolMetric {
			if s.dhcpPoolsFn == nil {
				return nil
			}
			pools := s.dhcpPoolsFn()
			out := make([]metrics.DHCPPoolMetric, 0, len(pools))
			for _, p := range pools {
				out = append(out, metrics.DHCPPoolMetric{
					NetworkID:   p.NetworkID,
					NetworkName: p.NetworkName,
					PoolName:    p.PoolName,
					Total:       p.Total,
					Used:        p.Used,
					Percent:     p.Percent,
				})
			}
			return out
		},
		WAN: func() *metrics.WANMetric {
			s.mu.RLock()
			w := s.wanHealth
			s.mu.RUnlock()
			if w.Interface == "" && w.LastChecked.IsZero() {
				return nil
			}
			return &metrics.WANMetric{
				Interface:     w.Interface,
				Up:            w.Up,
				LatencyMs:     w.LatencyMs,
				JitterMs:      w.JitterMs,
				PacketLossPct: w.PacketLossPct,
			}
		},
		Interfaces: func() []metrics.InterfaceMetric {
			s.mu.RLock()
			ifaces := append([]InterfaceStats(nil), s.hostHealth.Interfaces...)
			s.mu.RUnlock()
			out := make([]metrics.InterfaceMetric, 0, len(ifaces))
			for _, i := range ifaces {
				out = append(out, metrics.InterfaceMetric{
					Name:      i.Name,
					RxBytes:   i.RxBytes,
					TxBytes:   i.TxBytes,
					RxPackets: i.RxPackets,
					TxPackets: i.TxPackets,
					RxDropped: i.RxDropped,
					TxDropped: i.TxDropped,
					RxErrors:  i.RxErrors,
					TxErrors:  i.TxErrors,
					RxBps:     i.RxBps,
					TxBps:     i.TxBps,
				})
			}
			return out
		},
		Devices: func() []metrics.DeviceMetric {
			s.mu.RLock()
			devs := append([]DeviceTrafficStats(nil), s.deviceStats...)
			s.mu.RUnlock()
			out := make([]metrics.DeviceMetric, 0, len(devs))
			for _, d := range devs {
				out = append(out, metrics.DeviceMetric{
					DeviceID:     d.DeviceID,
					Hostname:     d.Hostname,
					Online:       d.Online,
					TotalRxBytes: d.TotalRxBytes,
					TotalTxBytes: d.TotalTxBytes,
					RxBps:        d.RxBps,
					TxBps:        d.TxBps,
				})
			}
			return out
		},
		Host: func() *metrics.HostMetric {
			s.mu.RLock()
			h := s.hostHealth
			s.mu.RUnlock()
			if h.SampledAt.IsZero() {
				return nil
			}
			return &metrics.HostMetric{
				CPUPct:         h.CPUPct,
				MemUsedBytes:   h.MemUsedBytes,
				MemTotalBytes:  h.MemTotalBytes,
				DiskUsedBytes:  h.DiskUsedBytes,
				DiskTotalBytes: h.DiskTotalBytes,
				Load1:          h.Load1,
				TempC:          cloneFloatPtr(h.TempC),
				ConntrackCount: h.ConntrackCount,
				ConntrackMax:   h.ConntrackMax,
				TCPRetrans:     h.TCPRetrans,
				EBPFActive:     h.EBPFActive,
			}
		},
		KernelDrops: func() []metrics.KernelDropMetric {
			s.mu.RLock()
			drops := append([]KernelDropStat(nil), s.lastDrops...)
			s.mu.RUnlock()
			out := make([]metrics.KernelDropMetric, 0, len(drops))
			for _, d := range drops {
				out = append(out, metrics.KernelDropMetric{
					Reason: d.Reason,
					Count:  d.Count,
				})
			}
			return out
		},
		SwitchPorts: func() []metrics.SwitchPortMetric {
			s.mu.RLock()
			ports := append([]SwitchPortTelemetry(nil), s.lastInfra.SwitchPorts...)
			s.mu.RUnlock()
			out := make([]metrics.SwitchPortMetric, 0, len(ports))
			for _, p := range ports {
				out = append(out, metrics.SwitchPortMetric{
					NodeID:   p.NodeID,
					PortName: p.PortName,
					RxBps:    p.RxBps,
					TxBps:    p.TxBps,
				})
			}
			return out
		},
		WiFiClients: func() []metrics.WiFiClientMetric {
			s.mu.RLock()
			clients := append([]WiFiClientTelemetry(nil), s.lastInfra.WiFiClients...)
			s.mu.RUnlock()
			out := make([]metrics.WiFiClientMetric, 0, len(clients))
			for _, c := range clients {
				out = append(out, metrics.WiFiClientMetric{
					NodeID: c.NodeID,
					MAC:    c.MAC,
					SSID:   c.SSID,
					Band:   c.Band,
					RSSI:   c.RSSI,
				})
			}
			return out
		},
		DBSize: func() int64 {
			return s.storageSizeBytes()
		},
	}
}

func classifyAppProtocol(proto uint8, srcPort, dstPort uint16) string {
	port := dstPort
	if port == 0 || (srcPort > 0 && srcPort < 1024 && dstPort >= 1024) {
		port = srcPort
	}
	switch proto {
	case 6: // TCP
		switch port {
		case 443:
			return "HTTPS"
		case 80:
			return "HTTP"
		case 22:
			return "SSH"
		case 53, 853:
			return "DNS"
		case 445:
			return "SMB"
		case 3389:
			return "RDP"
		default:
			return "TCP"
		}
	case 17: // UDP
		switch port {
		case 443:
			return "QUIC"
		case 53:
			return "DNS"
		case 123:
			return "NTP"
		case 51820:
			return "WireGuard"
		default:
			return "UDP"
		}
	case 1, 58:
		return "ICMP"
	default:
		return "Other"
	}
}

func bytesToBps(deltaBytes uint64, dtSec float64) float64 {
	if dtSec <= 0 || deltaBytes == 0 {
		return 0
	}
	return float64(deltaBytes) * 8.0 / dtSec
}

func protoToString(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmpv6"
	default:
		return strconv.Itoa(int(p))
	}
}

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func cloneFloatPtr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	return append([]string(nil), in...)
}
