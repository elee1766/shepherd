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
	DNS        func() *DNSMetrics
	DHCPPools  func() []DHCPPoolMetric
	WAN        func() *WANMetric
	Interfaces func() []InterfaceMetric
	Devices    func() []DeviceMetric
	Host       func() *HostMetric
	DBSize     func() int64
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
						val := 0.0
						if u.Healthy {
							val = 1.0
						}
						writeSample(&buf, "shepherd_dns_upstream_healthy", []promLabel{
							{k: "upstream", v: u.Address},
							{k: "protocol", v: u.Protocol},
						}, val)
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
				upVal := 0.0
				if wan.Up {
					upVal = 1.0
				}
				writeHeader(&buf, "shepherd_wan_up", "gauge", "WAN connectivity status (1=up, 0=down)")
				writeSample(&buf, "shepherd_wan_up", lbls, upVal)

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
					val := 0.0
					if dev.Online {
						val = 1.0
					}
					writeSample(&buf, "shepherd_device_online", []promLabel{
						{k: "device_id", v: dev.DeviceID},
						{k: "hostname", v: dev.Hostname},
					}, val)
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
			}
		}

		if deps.DBSize != nil {
			writeHeader(&buf, "shepherd_telemetry_db_bytes", "gauge", "Telemetry SQLite database size in bytes")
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

func escapeLabelValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}
