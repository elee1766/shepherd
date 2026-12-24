//go:build linux

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const defaultIdleTTL = 60 * time.Second

// Options configures the eBPF TCX traffic & kernel drop collector.
type Options struct {
	IdleTTL time.Duration
	Logger  *slog.Logger
}

// FlowEntry is a bidirectional flow aggregated from TCX ingress + egress per-CPU maps.
// SrcIP/SrcPort is the LAN-side client endpoint; DstIP/DstPort is the remote endpoint.
type FlowEntry struct {
	Family     uint8
	Protocol   uint8
	SrcIP      string
	SrcPort    uint16
	DstIP      string
	DstPort    uint16
	RxBytes    uint64 // router -> LAN client (egress on LAN iface)
	TxBytes    uint64 // LAN client -> router (ingress on LAN iface)
	RxPackets  uint64
	TxPackets  uint64
	LastSeenNs uint64
}

// DropStat is a cumulative kernel skb drop counter grouped by enum skb_drop_reason.
type DropStat struct {
	Reason string `json:"reason"`
	Count  uint64 `json:"count"`
}

// Status reports live attachment state of the eBPF collector.
type Status struct {
	Active          bool     `json:"active"`
	Interfaces      []string `json:"interfaces"`
	DropTraceActive bool     `json:"drop_trace_active"`
	Error           string   `json:"error,omitempty"`
}

type ifaceLinks struct {
	ingress link.Link
	egress  link.Link
}

func (l ifaceLinks) close() {
	if l.ingress != nil {
		_ = l.ingress.Close()
	}
	if l.egress != nil {
		_ = l.egress.Close()
	}
}

// Collector attaches Linux 6.6+ TCX ingress/egress programs on LAN interfaces and a
// raw_tp/kfree_skb tracepoint to provide lock-free per-CPU flow & packet-drop telemetry.
type Collector struct {
	idleTTL time.Duration
	logger  *slog.Logger

	mu          sync.RWMutex
	started     bool
	objs        *trafficObjects
	ifaces      map[string]ifaceLinks
	dropLink    link.Link
	dropReasons map[uint32]string
	lastErr     string
}

// NewCollector creates an eBPF Collector ready to be started via Start.
func NewCollector(opts Options) *Collector {
	if opts.IdleTTL <= 0 {
		opts.IdleTTL = defaultIdleTTL
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	return &Collector{
		idleTTL:     opts.IdleTTL,
		logger:      opts.Logger,
		ifaces:      make(map[string]ifaceLinks),
		dropReasons: loadDropReasonNames(),
	}
}

// Start loads the embedded BPF programs into the kernel, attaches TCX ingress/egress
// hooks to each interface in ifaces, and attaches raw_tp/kfree_skb.
func (c *Collector) Start(_ context.Context, ifaces []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.started {
		return nil
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		c.logger.Debug("ebpf rlimit remove memlock skipped", "err", err)
	}

	var objs trafficObjects
	if err := loadTrafficObjects(&objs, nil); err != nil {
		c.lastErr = err.Error()
		return fmt.Errorf("ebpf load objects: %w", err)
	}

	c.objs = &objs
	c.started = true
	c.lastErr = ""

	if err := c.syncInterfacesLocked(ifaces); err != nil {
		c.lastErr = err.Error()
		c.logger.Warn("ebpf tcx partial attach", "err", err)
	}

	dropLink, err := link.AttachRawTracepoint(link.RawTracepointOptions{
		Name:    "kfree_skb",
		Program: objs.ShepherdKfreeSkb,
	})
	if err != nil {
		c.logger.Warn("ebpf raw_tp/kfree_skb attach failed", "err", err)
	} else {
		c.dropLink = dropLink
	}

	c.logger.Info("ebpf collector started",
		"interfaces", c.attachedNamesLocked(),
		"drop_trace", c.dropLink != nil,
		"drop_reasons_loaded", len(c.dropReasons),
	)
	return nil
}

// SetInterfaces updates the set of LAN interfaces with attached TCX hooks.
func (c *Collector) SetInterfaces(ifaces []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.started || c.objs == nil {
		return nil
	}
	err := c.syncInterfacesLocked(ifaces)
	if err != nil {
		c.lastErr = err.Error()
	} else {
		c.lastErr = ""
	}
	return err
}

func (c *Collector) syncInterfacesLocked(ifaces []string) error {
	desired := make(map[string]struct{}, len(ifaces))
	for _, raw := range ifaces {
		name := strings.TrimSpace(raw)
		if name == "" || name == "lo" {
			continue
		}
		desired[name] = struct{}{}
	}

	// Detach removed interfaces.
	for name, links := range c.ifaces {
		if _, ok := desired[name]; !ok {
			links.close()
			delete(c.ifaces, name)
		}
	}

	// Attach newly added interfaces.
	var errs []error
	for name := range desired {
		if _, exists := c.ifaces[name]; exists {
			continue
		}
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			errs = append(errs, fmt.Errorf("iface %s: %w", name, err))
			continue
		}
		inLink, err := link.AttachTCX(link.TCXOptions{
			Interface: ifi.Index,
			Program:   c.objs.ShepherdTcIngress,
			Attach:    ciliumebpf.AttachTCXIngress,
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("tcx ingress %s: %w", name, err))
			continue
		}
		outLink, err := link.AttachTCX(link.TCXOptions{
			Interface: ifi.Index,
			Program:   c.objs.ShepherdTcEgress,
			Attach:    ciliumebpf.AttachTCXEgress,
		})
		if err != nil {
			_ = inLink.Close()
			errs = append(errs, fmt.Errorf("tcx egress %s: %w", name, err))
			continue
		}
		c.ifaces[name] = ifaceLinks{ingress: inLink, egress: outLink}
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func (c *Collector) attachedNamesLocked() []string {
	names := make([]string, 0, len(c.ifaces))
	for name := range c.ifaces {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Status returns the current eBPF collector attachment status.
func (c *Collector) Status() Status {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return Status{
		Active:          c.started && len(c.ifaces) > 0,
		Interfaces:      c.attachedNamesLocked(),
		DropTraceActive: c.dropLink != nil,
		Error:           c.lastErr,
	}
}

// ReadFlows snapshots the per-CPU LRU flow_stats map, sums across CPUs, evicts flows idle
// beyond IdleTTL, and pairs ingress (client TX) + egress (client RX) entries.
func (c *Collector) ReadFlows(ctx context.Context) ([]FlowEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.started || c.objs == nil {
		return nil, nil
	}
	flowMap := c.objs.FlowStats

	nowMono := monotonicNowNs()
	idleNs := uint64(c.idleTTL.Nanoseconds())

	raw := make([]rawFlowRecord, 0, 256)
	var staleKeys []trafficFlowKey

	var key trafficFlowKey
	var perCPU []trafficFlowVal
	iter := flowMap.Iterate()
	for iter.Next(&key, &perCPU) {
		var totalBytes, totalPkts, maxSeen uint64
		for _, v := range perCPU {
			totalBytes += v.Bytes
			totalPkts += v.Packets
			if v.LastSeenNs > maxSeen {
				maxSeen = v.LastSeenNs
			}
		}
		if idleNs > 0 && maxSeen > 0 && nowMono > maxSeen && (nowMono-maxSeen) > idleNs {
			kCopy := key
			staleKeys = append(staleKeys, kCopy)
			continue
		}
		raw = append(raw, rawFlowRecord{
			key:        key,
			bytes:      totalBytes,
			packets:    totalPkts,
			lastSeenNs: maxSeen,
		})
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("ebpf iterate flow_stats: %w", err)
	}

	for i := range staleKeys {
		_ = flowMap.Delete(&staleKeys[i])
	}

	return aggregateFlows(raw), nil
}

// ReadDrops snapshots cumulative kernel packet drop counters from raw_tp/kfree_skb.
func (c *Collector) ReadDrops(ctx context.Context) ([]DropStat, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.started || c.objs == nil || c.dropLink == nil {
		return nil, nil
	}
	dropMap := c.objs.DropReasons
	names := c.dropReasons

	out := make([]DropStat, 0, 16)
	var reason uint32
	var perCPU []uint64
	iter := dropMap.Iterate()
	for iter.Next(&reason, &perCPU) {
		var total uint64
		for _, v := range perCPU {
			total += v
		}
		if total == 0 {
			continue
		}
		label, ok := names[reason]
		if !ok {
			label = fmt.Sprintf("reason_%d", reason)
		}
		out = append(out, DropStat{
			Reason: label,
			Count:  total,
		})
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("ebpf iterate drop_reasons: %w", err)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Reason < out[j].Reason
	})
	return out, nil
}

// Close detaches all TCX and raw tracepoint links and releases eBPF kernel objects.
func (c *Collector) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.started {
		return nil
	}
	c.started = false

	for name, links := range c.ifaces {
		links.close()
		delete(c.ifaces, name)
	}
	if c.dropLink != nil {
		_ = c.dropLink.Close()
		c.dropLink = nil
	}
	var err error
	if c.objs != nil {
		err = c.objs.Close()
		c.objs = nil
	}
	return err
}

type rawFlowRecord struct {
	key        trafficFlowKey
	bytes      uint64
	packets    uint64
	lastSeenNs uint64
}

type pairedFlowKey struct {
	family     uint8
	proto      uint8
	clientIP   string
	clientPort uint16
	remoteIP   string
	remotePort uint16
}

// aggregateFlows pairs directional TCX records on LAN interfaces into unified flows:
//   - direction 0 (ingress on LAN iface): src = LAN client, dst = remote -> client TX (upload)
//   - direction 1 (egress on LAN iface):  dst = LAN client, src = remote -> client RX (download)
func aggregateFlows(records []rawFlowRecord) []FlowEntry {
	byTuple := make(map[pairedFlowKey]*FlowEntry, len(records))
	for _, r := range records {
		srcIP := decodeIP(r.key.Family, r.key.SrcIp)
		dstIP := decodeIP(r.key.Family, r.key.DstIp)
		if srcIP == "" || dstIP == "" {
			continue
		}

		var pk pairedFlowKey
		var isRx bool
		if r.key.Direction == 0 {
			// LAN client -> router (upload)
			pk = pairedFlowKey{
				family:     r.key.Family,
				proto:      r.key.Proto,
				clientIP:   srcIP,
				clientPort: r.key.SrcPort,
				remoteIP:   dstIP,
				remotePort: r.key.DstPort,
			}
			isRx = false
		} else {
			// router -> LAN client (download)
			pk = pairedFlowKey{
				family:     r.key.Family,
				proto:      r.key.Proto,
				clientIP:   dstIP,
				clientPort: r.key.DstPort,
				remoteIP:   srcIP,
				remotePort: r.key.SrcPort,
			}
			isRx = true
		}

		fe, ok := byTuple[pk]
		if !ok {
			fe = &FlowEntry{
				Family:   pk.family,
				Protocol: pk.proto,
				SrcIP:    pk.clientIP,
				SrcPort:  pk.clientPort,
				DstIP:    pk.remoteIP,
				DstPort:  pk.remotePort,
			}
			byTuple[pk] = fe
		}
		if isRx {
			fe.RxBytes += r.bytes
			fe.RxPackets += r.packets
		} else {
			fe.TxBytes += r.bytes
			fe.TxPackets += r.packets
		}
		if r.lastSeenNs > fe.LastSeenNs {
			fe.LastSeenNs = r.lastSeenNs
		}
	}

	out := make([]FlowEntry, 0, len(byTuple))
	for _, fe := range byTuple {
		out = append(out, *fe)
	}
	return out
}

func decodeIP(family uint8, raw [16]uint8) string {
	switch family {
	case 4:
		return netip.AddrFrom4([4]byte{raw[0], raw[1], raw[2], raw[3]}).String()
	case 6:
		return netip.AddrFrom16(raw).String()
	default:
		return ""
	}
}

func monotonicNowNs() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	if ts.Sec < 0 || ts.Nsec < 0 {
		return 0
	}
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec)
}

// loadDropReasonNames resolves Linux kernel enum skb_drop_reason dynamically from
// /sys/kernel/btf/vmlinux so drop reason codes stay accurate across kernel versions.
func loadDropReasonNames() map[uint32]string {
	out := make(map[uint32]string)
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return out
	}
	var enum *btf.Enum
	if err := spec.TypeByName("skb_drop_reason", &enum); err != nil || enum == nil {
		return out
	}
	for _, v := range enum.Values {
		name := strings.TrimPrefix(v.Name, "SKB_DROP_REASON_")
		name = strings.TrimPrefix(name, "SKB_")
		name = strings.ToLower(name)
		out[uint32(v.Value)] = name
	}
	return out
}
