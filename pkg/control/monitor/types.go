package monitor

import (
	"context"
	"time"
)

// FlowSnapshot is a bidirectional flow reported by the eBPF TCX traffic collector.
// SrcIP/SrcPort is the LAN-side client endpoint; DstIP/DstPort is the remote endpoint.
type FlowSnapshot struct {
	Family    uint8  // 4 or 6
	Protocol  uint8  // IANA protocol number (6=TCP, 17=UDP, 1=ICMP, 58=ICMPv6)
	SrcIP     string // LAN client IP
	SrcPort   uint16
	DstIP     string // remote endpoint IP
	DstPort   uint16
	RxBytes   uint64 // router -> LAN client
	TxBytes   uint64 // LAN client -> router
	RxPackets uint64
	TxPackets uint64
}

// FlowReader reads live per-flow byte/packet counters (backed by eBPF TCX maps).
type FlowReader interface {
	ReadFlows(ctx context.Context) ([]FlowSnapshot, error)
}

// KernelDropStat reports cumulative and per-second kernel skb drops for a single drop reason.
type KernelDropStat struct {
	Reason  string  `json:"reason"`
	Count   uint64  `json:"count"`
	DropsPS float64 `json:"drops_ps,omitempty"`
}

// DropReader reads cumulative kernel packet drop counters from eBPF raw_tp/kfree_skb.
type DropReader interface {
	ReadDrops(ctx context.Context) ([]KernelDropStat, error)
}

// EBPFStatus summarizes the runtime state of the eBPF TCX + kfree_skb collector.
type EBPFStatus struct {
	Active          bool     `json:"active"`
	Interfaces      []string `json:"interfaces,omitempty"`
	DropTraceActive bool     `json:"drop_trace_active"`
	Error           string   `json:"error,omitempty"`
}

// ProtocolTrafficStat aggregates live bandwidth and cumulative bytes by application/transport protocol.
type ProtocolTrafficStat struct {
	Protocol string  `json:"protocol"`
	RxBps    float64 `json:"rx_bps"`
	TxBps    float64 `json:"tx_bps"`
	RxBytes  uint64  `json:"rx_bytes"`
	TxBytes  uint64  `json:"tx_bytes"`
	Flows    int     `json:"flows"`
}

// SwitchPortTelemetry summarizes a single SNMP-polled switch/AP port's live throughput.
type SwitchPortTelemetry struct {
	NodeID    string
	NodeName  string
	PortName  string
	OperUp    bool
	SpeedMbps int
	RxBps     float64
	TxBps     float64
}

// WiFiClientTelemetry summarizes an associated wireless station from AP SNMP telemetry.
type WiFiClientTelemetry struct {
	NodeID string
	MAC    string
	SSID   string
	Band   string
	RSSI   int
}

// InfraTelemetrySnapshot carries switch port throughput and wireless signal telemetry from topology.
type InfraTelemetrySnapshot struct {
	SwitchPorts []SwitchPortTelemetry
	WiFiClients []WiFiClientTelemetry
}

// RawCPUStats holds cumulative jiffies read from /proc/stat.
type RawCPUStats struct {
	Idle  uint64
	Total uint64
}

// RawIfaceStats holds cumulative interface counters and link info from /sys/class/net.
type RawIfaceStats struct {
	Name      string
	OperState string
	SpeedMbps int64
	RxBytes   uint64
	TxBytes   uint64
	RxPackets uint64
	TxPackets uint64
	RxDropped uint64
	TxDropped uint64
	RxErrors  uint64
	TxErrors  uint64
}

// RawHostStats holds a single point-in-time host telemetry snapshot.
type RawHostStats struct {
	CPU            RawCPUStats
	MemTotalBytes  uint64
	MemAvailBytes  uint64
	DiskTotalBytes uint64
	DiskFreeBytes  uint64
	Load1          float64
	Load5          float64
	Load15         float64
	UptimeSec      uint64
	TempC          *float64
	ConntrackCount uint64
	ConntrackMax   uint64
	TCPRetrans     uint64
	Interfaces     []RawIfaceStats
}

// HostReader reads OS host CPU, memory, disk, thermal, conntrack pressure, TCP retransmits, and interface counters.
type HostReader interface {
	ReadHost(ctx context.Context) (RawHostStats, error)
}

// WANProbeResult is the outcome of a single WAN reachability & IP check.
type WANProbeResult struct {
	Up        bool
	LatencyMs float64
	IPv4      string
	IPv6      string
	Err       string
}

// WANProber executes a connectivity probe and inspects the WAN interface addresses.
type WANProber interface {
	Probe(ctx context.Context, wanIface string) WANProbeResult
}

// DNSSummary provides optional DNS telemetry for Overview, TSDB, and Prometheus.
type DNSSummary struct {
	TotalQueries   uint64               `json:"total_queries"`
	BlockedQueries uint64               `json:"blocked_queries"`
	CachedQueries  uint64               `json:"cached_queries"`
	LocalQueries   uint64               `json:"local_queries"`
	ErrorQueries   uint64               `json:"error_queries"`
	BlockedPct     float64              `json:"blocked_pct"`
	AvgLatencyMs   float64              `json:"avg_latency_ms"`
	QPS            float64              `json:"qps"`
	Upstreams      []DNSUpstreamSummary `json:"upstreams,omitempty"`
}

type DNSUpstreamSummary struct {
	Address      string  `json:"address"`
	Protocol     string  `json:"protocol"`
	Healthy      bool    `json:"healthy"`
	AvgLatencyMs float64 `json:"avg_latency_ms"`
}

// DHCPPoolSummary provides optional DHCP pool utilization for TSDB and Prometheus.
type DHCPPoolSummary struct {
	NetworkID   string  `json:"network_id"`
	NetworkName string  `json:"network_name"`
	PoolName    string  `json:"pool_name"`
	Total       uint64  `json:"total"`
	Used        uint64  `json:"used"`
	Percent     float64 `json:"percent"`
}

// OverviewSnapshot is returned by GET /api/v1/monitor/overview.
type OverviewSnapshot struct {
	WAN           WANHealthSnapshot     `json:"wan"`
	TotalRxBps    float64               `json:"total_rx_bps"`
	TotalTxBps    float64               `json:"total_tx_bps"`
	ActiveClients int                   `json:"active_clients"`
	TotalDevices  int                   `json:"total_devices"`
	ActiveFlows   int                   `json:"active_flows"`
	DNS           DNSSummary            `json:"dns"`
	Host          HostHealthSnapshot    `json:"host"`
	EBPF          EBPFStatus            `json:"ebpf"`
	Protocols     []ProtocolTrafficStat `json:"protocols,omitempty"`
	Warnings      []string              `json:"warnings,omitempty"`
	DBSizeBytes   int64                 `json:"db_size_bytes"`
	UpdatedAt     time.Time             `json:"updated_at"`
}

// DeviceTrafficStats is returned by GET /api/v1/monitor/devices.
type DeviceTrafficStats struct {
	DeviceID     string    `json:"device_id"`
	Hostname     string    `json:"hostname"`
	DisplayName  string    `json:"display_name,omitempty"`
	MAC          string    `json:"mac,omitempty"`
	IPv4         string    `json:"ipv4,omitempty"`
	IPv6         string    `json:"ipv6,omitempty"`
	Groups       []string  `json:"groups"`
	Online       bool      `json:"online"`
	RxBps        float64   `json:"rx_bps"`
	TxBps        float64   `json:"tx_bps"`
	TotalRxBytes uint64    `json:"total_rx_bytes"`
	TotalTxBytes uint64    `json:"total_tx_bytes"`
	ActiveFlows  int       `json:"active_flows"`
	LastSeen     time.Time `json:"last_seen,omitempty"`
}

// FlowRecord is returned by GET /api/v1/monitor/devices/{id}/flows.
type FlowRecord struct {
	Proto     string  `json:"proto"`
	SrcIP     string  `json:"src_ip"`
	SrcPort   uint16  `json:"src_port"`
	DstIP     string  `json:"dst_ip"`
	DstPort   uint16  `json:"dst_port"`
	DstDomain string  `json:"dst_domain,omitempty"`
	RxBytes   uint64  `json:"rx_bytes"`
	TxBytes   uint64  `json:"tx_bytes"`
	RxPackets uint64  `json:"rx_packets"`
	TxPackets uint64  `json:"tx_packets"`
	RxBps     float64 `json:"rx_bps"`
	TxBps     float64 `json:"tx_bps"`
}

// WANHealthSnapshot is returned by GET /api/v1/monitor/wan and published on EventWANHealth.
type WANHealthSnapshot struct {
	Up            bool      `json:"up"`
	Interface     string    `json:"interface"`
	IPv4          string    `json:"ipv4,omitempty"`
	IPv6          string    `json:"ipv6,omitempty"`
	PrevIPv4      string    `json:"prev_ipv4,omitempty"`
	PrevIPv6      string    `json:"prev_ipv6,omitempty"`
	IPChanged     bool      `json:"ip_changed,omitempty"`
	LatencyMs     float64   `json:"latency_ms"`
	JitterMs      float64   `json:"jitter_ms"`
	PacketLossPct float64   `json:"packet_loss_pct"`
	UptimePct     float64   `json:"uptime_pct"`
	LastChecked   time.Time `json:"last_checked"`
	LastError     string    `json:"last_error,omitempty"`
}

// InterfaceStats summarizes link speed, operstate, traffic, drops, and errors for a host network interface.
type InterfaceStats struct {
	Name      string  `json:"name"`
	OperState string  `json:"oper_state"`
	SpeedMbps int64   `json:"speed_mbps"`
	RxBytes   uint64  `json:"rx_bytes"`
	TxBytes   uint64  `json:"tx_bytes"`
	RxPackets uint64  `json:"rx_packets"`
	TxPackets uint64  `json:"tx_packets"`
	RxDropped uint64  `json:"rx_dropped"`
	TxDropped uint64  `json:"tx_dropped"`
	RxErrors  uint64  `json:"rx_errors"`
	TxErrors  uint64  `json:"tx_errors"`
	RxBps     float64 `json:"rx_bps"`
	TxBps     float64 `json:"tx_bps"`
	RxDropsPS float64 `json:"rx_drops_ps,omitempty"`
	TxDropsPS float64 `json:"tx_drops_ps,omitempty"`
}

// HostHealthSnapshot is returned by GET /api/v1/monitor/host.
type HostHealthSnapshot struct {
	CPUPct         float64          `json:"cpu_pct"`
	MemUsedBytes   uint64           `json:"mem_used_bytes"`
	MemTotalBytes  uint64           `json:"mem_total_bytes"`
	MemPct         float64          `json:"mem_pct"`
	DiskUsedBytes  uint64           `json:"disk_used_bytes"`
	DiskTotalBytes uint64           `json:"disk_total_bytes"`
	DiskPct        float64          `json:"disk_pct"`
	Load1          float64          `json:"load1"`
	Load5          float64          `json:"load5"`
	Load15         float64          `json:"load15"`
	UptimeSec      uint64           `json:"uptime_sec"`
	TempC          *float64         `json:"temp_c,omitempty"`
	ConntrackCount uint64           `json:"conntrack_count,omitempty"`
	ConntrackMax   uint64           `json:"conntrack_max,omitempty"`
	ConntrackPct   float64          `json:"conntrack_pct,omitempty"`
	TCPRetrans     uint64           `json:"tcp_retrans,omitempty"`
	TCPRetransPS   float64          `json:"tcp_retrans_ps,omitempty"`
	EBPFActive     bool             `json:"ebpf_active"`
	KernelDrops    []KernelDropStat `json:"kernel_drops,omitempty"`
	Interfaces     []InterfaceStats `json:"interfaces"`
	Warnings       []string         `json:"warnings,omitempty"`
	SampledAt      time.Time        `json:"sampled_at"`
}

// TrafficSampleEvent is published on bus.EventTrafficSampled after each traffic sample.
type TrafficSampleEvent struct {
	Timestamp     time.Time `json:"timestamp"`
	WANRxBps      float64   `json:"wan_rx_bps"`
	WANTxBps      float64   `json:"wan_tx_bps"`
	TotalRxBps    float64   `json:"total_rx_bps"`
	TotalTxBps    float64   `json:"total_tx_bps"`
	ActiveClients int       `json:"active_clients"`
	ActiveFlows   int       `json:"active_flows"`
}
