package metrics

import (
	"bytes"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// PrometheusDeps supplies live subsystem snapshots to the Prometheus exposition handler.
// Every callback is optional; omitted callbacks simply omit their metric families.
type PrometheusDeps struct {
	DNS         func() *DNSMetrics
	DHCPPools   func() []DHCPPoolMetric
	WAN         func() *WANMetric
	Interfaces  func() []InterfaceMetric
	Devices     func() []DeviceMetric
	Host        func() *HostMetric
	KernelDrops func() []KernelDropMetric
	SwitchPorts func() []SwitchPortMetric
	WiFiClients func() []WiFiClientMetric
	DBSize      func() int64
}

type DNSMetrics struct {
	TotalQueries   uint64
	BlockedQueries uint64
	CachedQueries  uint64
	LocalQueries   uint64
	ErrorQueries   uint64
	AvgLatencyMs   float64
	Upstreams      []DNSUpstreamMetric
}

type DNSUpstreamMetric struct {
	Address      string
	Protocol     string
	Healthy      bool
	AvgLatencyMs float64
}

type DHCPPoolMetric struct {
	NetworkID   string
	NetworkName string
	PoolName    string
	Total       uint64
	Used        uint64
	Percent     float64
}

type WANMetric struct {
	Interface     string
	Up            bool
	LatencyMs     float64
	JitterMs      float64
	PacketLossPct float64
}

type InterfaceMetric struct {
	Name      string
	RxBytes   uint64
	TxBytes   uint64
	RxPackets uint64
	TxPackets uint64
	RxDropped uint64
	TxDropped uint64
	RxErrors  uint64
	TxErrors  uint64
	RxBps     float64
	TxBps     float64
}

type DeviceMetric struct {
	DeviceID     string
	Hostname     string
	Online       bool
	TotalRxBytes uint64
	TotalTxBytes uint64
	RxBps        float64
	TxBps        float64
}

type HostMetric struct {
	CPUPct         float64
	MemUsedBytes   uint64
	MemTotalBytes  uint64
	DiskUsedBytes  uint64
	DiskTotalBytes uint64
	Load1          float64
	TempC          *float64
	ConntrackCount uint64
	ConntrackMax   uint64
	TCPRetrans     uint64
	EBPFActive     bool
}

type KernelDropMetric struct {
	Reason string
	Count  uint64
}

type SwitchPortMetric struct {
	NodeID   string
	PortName string
	RxBps    float64
	TxBps    float64
}

type WiFiClientMetric struct {
	NodeID string
	MAC    string
	SSID   string
	Band   string
	RSSI   int
}

// PrometheusHandler returns an http.Handler serving Shepherd telemetry in
// Prometheus text exposition format (text/plain; version=0.0.4).
func PrometheusHandler(deps PrometheusDeps) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer

		writeHeader(&buf, "shepherd_up", "gauge", "Shepherd daemon is up")
		writeSample(&buf, "shepherd_up", nil, 1)

		if deps.DNS != nil {
			if d := deps.DNS(); d != nil {
				writeHeader(&buf, "shepherd_dns_queries_total", "counter", "Total DNS queries handled")
				writeSample(&buf, "shepherd_dns_queries_total", nil, float64(d.TotalQueries))

				writeHeader(&buf, "shepherd_dns_queries_blocked_total", "counter", "Total DNS queries blocked")
				writeSample(&buf, "shepherd_dns_queries_blocked_total", nil, float64(d.BlockedQueries))

				writeHeader(&buf, "shepherd_dns_queries_cached_total", "counter", "Total DNS queries answered from cache")
				writeSample(&buf, "shepherd_dns_queries_cached_total", nil, float64(d.CachedQueries))

				writeHeader(&buf, "shepherd_dns_queries_local_total", "counter", "Total DNS queries answered from local zone")
				writeSample(&buf, "shepherd_dns_queries_local_total", nil, float64(d.LocalQueries))

				writeHeader(&buf, "shepherd_dns_queries_error_total", "counter", "Total DNS queries resulting in error")
				writeSample(&buf, "shepherd_dns_queries_error_total", nil, float64(d.ErrorQueries))

				writeHeader(&buf, "shepherd_dns_avg_latency_ms", "gauge", "Average DNS query latency in milliseconds")
				writeSample(&buf, "shepherd_dns_avg_latency_ms", nil, d.AvgLatencyMs)

				if len(d.Upstreams) > 0 {
					ups := append([]DNSUpstreamMetric(nil), d.Upstreams...)
					sort.Slice(ups, func(i, j int) bool { return ups[i].Address < ups[j].Address })

					writeHeader(&buf, "shepherd_dns_upstream_healthy", "gauge", "DNS upstream health status (1=healthy, 0=unhealthy)")
					for _, u := range ups {
						writeSample(&buf, "shepherd_dns_upstream_healthy", []promLabel{
							{k: "upstream", v: u.Address},
							{k: "protocol", v: u.Protocol},
						}, boolGauge(u.Healthy))
					}

					writeHeader(&buf, "shepherd_dns_upstream_latency_ms", "gauge", "DNS upstream EWMA latency in milliseconds")
					for _, u := range ups {
						writeSample(&buf, "shepherd_dns_upstream_latency_ms", []promLabel{
							{k: "upstream", v: u.Address},
							{k: "protocol", v: u.Protocol},
						}, u.AvgLatencyMs)
					}
				}
			}
		}

		if deps.DHCPPools != nil {
			pools := deps.DHCPPools()
			if len(pools) > 0 {
				sorted := append([]DHCPPoolMetric(nil), pools...)
				sort.Slice(sorted, func(i, j int) bool {
					if sorted[i].NetworkID != sorted[j].NetworkID {
						return sorted[i].NetworkID < sorted[j].NetworkID
					}
					return sorted[i].PoolName < sorted[j].PoolName
				})

				writeHeader(&buf, "shepherd_dhcp_pool_total", "gauge", "Total addresses in DHCP pool")
				for _, p := range sorted {
					writeSample(&buf, "shepherd_dhcp_pool_total", []promLabel{
						{k: "network", v: p.NetworkID},
						{k: "pool", v: p.PoolName},
					}, float64(p.Total))
				}

				writeHeader(&buf, "shepherd_dhcp_pool_used", "gauge", "Allocated addresses in DHCP pool")
				for _, p := range sorted {
					writeSample(&buf, "shepherd_dhcp_pool_used", []promLabel{
						{k: "network", v: p.NetworkID},
						{k: "pool", v: p.PoolName},
					}, float64(p.Used))
				}

				writeHeader(&buf, "shepherd_dhcp_pool_utilization_percent", "gauge", "DHCP pool utilization percentage")
				for _, p := range sorted {
					writeSample(&buf, "shepherd_dhcp_pool_utilization_percent", []promLabel{
						{k: "network", v: p.NetworkID},
						{k: "pool", v: p.PoolName},
					}, p.Percent)
				}
			}
		}

		if deps.WAN != nil {
			if wan := deps.WAN(); wan != nil {
				lbls := []promLabel{{k: "interface", v: wan.Interface}}
				writeHeader(&buf, "shepherd_wan_up", "gauge", "WAN connectivity status (1=up, 0=down)")
				writeSample(&buf, "shepherd_wan_up", lbls, boolGauge(wan.Up))

				writeHeader(&buf, "shepherd_wan_latency_ms", "gauge", "WAN probe latency in milliseconds")
				writeSample(&buf, "shepherd_wan_latency_ms", lbls, wan.LatencyMs)

				writeHeader(&buf, "shepherd_wan_jitter_ms", "gauge", "WAN probe jitter in milliseconds")
				writeSample(&buf, "shepherd_wan_jitter_ms", lbls, wan.JitterMs)

				writeHeader(&buf, "shepherd_wan_packet_loss_percent", "gauge", "WAN probe packet loss percentage")
				writeSample(&buf, "shepherd_wan_packet_loss_percent", lbls, wan.PacketLossPct)
			}
		}

		if deps.Interfaces != nil {
			ifaces := deps.Interfaces()
			if len(ifaces) > 0 {
				sorted := append([]InterfaceMetric(nil), ifaces...)
				sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

				writeHeader(&buf, "shepherd_interface_rx_bytes_total", "counter", "Total received bytes on network interface")
				for _, iface := range sorted {
					writeSample(&buf, "shepherd_interface_rx_bytes_total", []promLabel{{k: "interface", v: iface.Name}}, float64(iface.RxBytes))
				}

				writeHeader(&buf, "shepherd_interface_tx_bytes_total", "counter", "Total transmitted bytes on network interface")
				for _, iface := range sorted {
					writeSample(&buf, "shepherd_interface_tx_bytes_total", []promLabel{{k: "interface", v: iface.Name}}, float64(iface.TxBytes))
				}

				writeHeader(&buf, "shepherd_interface_rx_bps", "gauge", "Current receive throughput in bits per second on network interface")
				for _, iface := range sorted {
					writeSample(&buf, "shepherd_interface_rx_bps", []promLabel{{k: "interface", v: iface.Name}}, iface.RxBps)
				}

				writeHeader(&buf, "shepherd_interface_tx_bps", "gauge", "Current transmit throughput in bits per second on network interface")
				for _, iface := range sorted {
					writeSample(&buf, "shepherd_interface_tx_bps", []promLabel{{k: "interface", v: iface.Name}}, iface.TxBps)
				}

				writeHeader(&buf, "shepherd_interface_rx_dropped_total", "counter", "Total received packets dropped on network interface")
				for _, iface := range sorted {
					writeSample(&buf, "shepherd_interface_rx_dropped_total", []promLabel{{k: "interface", v: iface.Name}}, float64(iface.RxDropped))
				}

				writeHeader(&buf, "shepherd_interface_tx_dropped_total", "counter", "Total transmitted packets dropped on network interface")
				for _, iface := range sorted {
					writeSample(&buf, "shepherd_interface_tx_dropped_total", []promLabel{{k: "interface", v: iface.Name}}, float64(iface.TxDropped))
				}

				writeHeader(&buf, "shepherd_interface_rx_errors_total", "counter", "Total receive errors on network interface")
				for _, iface := range sorted {
					writeSample(&buf, "shepherd_interface_rx_errors_total", []promLabel{{k: "interface", v: iface.Name}}, float64(iface.RxErrors))
				}

				writeHeader(&buf, "shepherd_interface_tx_errors_total", "counter", "Total transmit errors on network interface")
				for _, iface := range sorted {
					writeSample(&buf, "shepherd_interface_tx_errors_total", []promLabel{{k: "interface", v: iface.Name}}, float64(iface.TxErrors))
				}
			}
		}

		if deps.Devices != nil {
			devs := deps.Devices()
			if len(devs) > 0 {
				sorted := append([]DeviceMetric(nil), devs...)
				sort.Slice(sorted, func(i, j int) bool { return sorted[i].DeviceID < sorted[j].DeviceID })

				writeHeader(&buf, "shepherd_device_rx_bytes_total", "counter", "Total attributed receive bytes for device")
				for _, dev := range sorted {
					writeSample(&buf, "shepherd_device_rx_bytes_total", []promLabel{
						{k: "device_id", v: dev.DeviceID},
						{k: "hostname", v: dev.Hostname},
					}, float64(dev.TotalRxBytes))
				}

				writeHeader(&buf, "shepherd_device_tx_bytes_total", "counter", "Total attributed transmit bytes for device")
				for _, dev := range sorted {
					writeSample(&buf, "shepherd_device_tx_bytes_total", []promLabel{
						{k: "device_id", v: dev.DeviceID},
						{k: "hostname", v: dev.Hostname},
					}, float64(dev.TotalTxBytes))
				}

				writeHeader(&buf, "shepherd_device_rx_bps", "gauge", "Current receive throughput in bits per second for device")
				for _, dev := range sorted {
					writeSample(&buf, "shepherd_device_rx_bps", []promLabel{
						{k: "device_id", v: dev.DeviceID},
						{k: "hostname", v: dev.Hostname},
					}, dev.RxBps)
				}

				writeHeader(&buf, "shepherd_device_tx_bps", "gauge", "Current transmit throughput in bits per second for device")
				for _, dev := range sorted {
					writeSample(&buf, "shepherd_device_tx_bps", []promLabel{
						{k: "device_id", v: dev.DeviceID},
						{k: "hostname", v: dev.Hostname},
					}, dev.TxBps)
				}

				writeHeader(&buf, "shepherd_device_online", "gauge", "Device online presence status (1=online, 0=offline)")
				for _, dev := range sorted {
					writeSample(&buf, "shepherd_device_online", []promLabel{
						{k: "device_id", v: dev.DeviceID},
						{k: "hostname", v: dev.Hostname},
					}, boolGauge(dev.Online))
				}
			}
		}

		if deps.Host != nil {
			if h := deps.Host(); h != nil {
				writeHeader(&buf, "shepherd_host_cpu_percent", "gauge", "Host CPU utilization percentage")
				writeSample(&buf, "shepherd_host_cpu_percent", nil, h.CPUPct)

				writeHeader(&buf, "shepherd_host_memory_used_bytes", "gauge", "Host memory used in bytes")
				writeSample(&buf, "shepherd_host_memory_used_bytes", nil, float64(h.MemUsedBytes))

				writeHeader(&buf, "shepherd_host_memory_total_bytes", "gauge", "Host total memory in bytes")
				writeSample(&buf, "shepherd_host_memory_total_bytes", nil, float64(h.MemTotalBytes))

				writeHeader(&buf, "shepherd_host_disk_used_bytes", "gauge", "Host disk space used in bytes")
				writeSample(&buf, "shepherd_host_disk_used_bytes", nil, float64(h.DiskUsedBytes))

				writeHeader(&buf, "shepherd_host_disk_total_bytes", "gauge", "Host total disk space in bytes")
				writeSample(&buf, "shepherd_host_disk_total_bytes", nil, float64(h.DiskTotalBytes))

				writeHeader(&buf, "shepherd_host_load1", "gauge", "Host 1-minute load average")
				writeSample(&buf, "shepherd_host_load1", nil, h.Load1)

				if h.TempC != nil {
					writeHeader(&buf, "shepherd_host_temperature_celsius", "gauge", "Host thermal sensor temperature in Celsius")
					writeSample(&buf, "shepherd_host_temperature_celsius", nil, *h.TempC)
				}
				if h.ConntrackMax > 0 || h.ConntrackCount > 0 {
					writeHeader(&buf, "shepherd_conntrack_count", "gauge", "Current kernel netfilter conntrack table entries")
					writeSample(&buf, "shepherd_conntrack_count", nil, float64(h.ConntrackCount))

					writeHeader(&buf, "shepherd_conntrack_max", "gauge", "Maximum kernel netfilter conntrack table entries")
					writeSample(&buf, "shepherd_conntrack_max", nil, float64(h.ConntrackMax))
				}
				writeHeader(&buf, "shepherd_tcp_retrans_total", "counter", "Total kernel TCP segments retransmitted")
				writeSample(&buf, "shepherd_tcp_retrans_total", nil, float64(h.TCPRetrans))

				writeHeader(&buf, "shepherd_ebpf_active", "gauge", "Whether the eBPF TCX traffic collector is attached (1=active, 0=inactive)")
				writeSample(&buf, "shepherd_ebpf_active", nil, boolGauge(h.EBPFActive))
			}
		}

		if deps.KernelDrops != nil {
			drops := deps.KernelDrops()
			if len(drops) > 0 {
				sorted := append([]KernelDropMetric(nil), drops...)
				sort.Slice(sorted, func(i, j int) bool { return sorted[i].Reason < sorted[j].Reason })
				writeHeader(&buf, "shepherd_kernel_drops_total", "counter", "Total kernel skb drops observed via eBPF kfree_skb by reason")
				for _, d := range sorted {
					writeSample(&buf, "shepherd_kernel_drops_total", []promLabel{{k: "reason", v: d.Reason}}, float64(d.Count))
				}
			}
		}

		if deps.SwitchPorts != nil {
			ports := deps.SwitchPorts()
			if len(ports) > 0 {
				sorted := append([]SwitchPortMetric(nil), ports...)
				sort.Slice(sorted, func(i, j int) bool {
					if sorted[i].NodeID != sorted[j].NodeID {
						return sorted[i].NodeID < sorted[j].NodeID
					}
					return sorted[i].PortName < sorted[j].PortName
				})
				writeHeader(&buf, "shepherd_switch_port_rx_bps", "gauge", "Switch/AP port receive throughput in bits per second")
				for _, p := range sorted {
					writeSample(&buf, "shepherd_switch_port_rx_bps", []promLabel{
						{k: "node_id", v: p.NodeID},
						{k: "port", v: p.PortName},
					}, p.RxBps)
				}
				writeHeader(&buf, "shepherd_switch_port_tx_bps", "gauge", "Switch/AP port transmit throughput in bits per second")
				for _, p := range sorted {
					writeSample(&buf, "shepherd_switch_port_tx_bps", []promLabel{
						{k: "node_id", v: p.NodeID},
						{k: "port", v: p.PortName},
					}, p.TxBps)
				}
			}
		}

		if deps.WiFiClients != nil {
			clients := deps.WiFiClients()
			if len(clients) > 0 {
				sorted := append([]WiFiClientMetric(nil), clients...)
				sort.Slice(sorted, func(i, j int) bool { return sorted[i].MAC < sorted[j].MAC })
				writeHeader(&buf, "shepherd_wifi_client_rssi_dbm", "gauge", "Associated wireless client signal strength in dBm")
				for _, c := range sorted {
					writeSample(&buf, "shepherd_wifi_client_rssi_dbm", []promLabel{
						{k: "node_id", v: c.NodeID},
						{k: "mac", v: c.MAC},
						{k: "ssid", v: c.SSID},
						{k: "band", v: c.Band},
					}, float64(c.RSSI))
				}
			}
		}

		if deps.DBSize != nil {
			writeHeader(&buf, "shepherd_telemetry_db_bytes", "gauge", "Telemetry storage size in bytes (SQLite + TSDB)")
			writeSample(&buf, "shepherd_telemetry_db_bytes", nil, float64(deps.DBSize()))
		}

		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
	})
}

type promLabel struct {
	k string
	v string
}

func writeHeader(buf *bytes.Buffer, name, metricType, help string) {
	fmt.Fprintf(buf, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, metricType)
}

func writeSample(buf *bytes.Buffer, name string, labels []promLabel, val float64) {
	if math.IsNaN(val) || math.IsInf(val, 0) {
		val = 0
	}
	buf.WriteString(name)
	if len(labels) > 0 {
		buf.WriteByte('{')
		for i, l := range labels {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.WriteString(l.k)
			buf.WriteString(`="`)
			buf.WriteString(escapeLabelValue(l.v))
			buf.WriteByte('"')
		}
		buf.WriteByte('}')
	}
	buf.WriteByte(' ')
	buf.WriteString(strconv.FormatFloat(val, 'f', -1, 64))
	buf.WriteByte('\n')
}

func boolGauge(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func escapeLabelValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}
