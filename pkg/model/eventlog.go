package model

import "time"

// FlowLogEntry represents a completed or sampled network flow enriched with
// Shepherd device identity, NAT mapping, DNS correlation, and L7 header metadata
// (TLS SNI/ALPN/JA4, QUIC SNI, HTTP Host, SSH banner) for columnar Parquet storage
// and SQL security analytics.
type FlowLogEntry struct {
	StartTime   time.Time `json:"start_time"`
	EndTime     time.Time `json:"end_time"`
	DurationMs  int64     `json:"duration_ms"`
	Family      uint8     `json:"family"`                // 4 or 6
	Protocol    string    `json:"protocol"`              // tcp, udp, icmp, icmpv6, ...
	ProtoNum    uint8     `json:"proto_num"`             // IP protocol number (6, 17, 1, 58, ...)
	SrcIP       string    `json:"src_ip"`
	SrcPort     uint16    `json:"src_port"`
	DstIP       string    `json:"dst_ip"`
	DstPort     uint16    `json:"dst_port"`
	NATSrcIP    string    `json:"nat_src_ip,omitempty"`
	NATSrcPort  uint16    `json:"nat_src_port,omitempty"`
	NATDstIP    string    `json:"nat_dst_ip,omitempty"`
	NATDstPort  uint16    `json:"nat_dst_port,omitempty"`
	Direction   string    `json:"direction,omitempty"`   // outbound, inbound, lan
	RxBytes     uint64    `json:"rx_bytes"`
	TxBytes     uint64    `json:"tx_bytes"`
	RxPackets   uint64    `json:"rx_packets"`
	TxPackets   uint64    `json:"tx_packets"`
	TCPState    string    `json:"tcp_state,omitempty"`
	CloseReason string    `json:"close_reason,omitempty"` // fin, rst, timeout, snapshot
	DeviceID    string    `json:"device_id,omitempty"`
	DeviceName  string    `json:"device_name,omitempty"`
	NetworkID   string    `json:"network_id,omitempty"`
	Interface   string    `json:"interface,omitempty"`
	DstDomain   string    `json:"dst_domain,omitempty"`
	AppProto    string    `json:"app_proto,omitempty"`   // tls, quic, http, ssh, dns
	SNI         string    `json:"sni,omitempty"`
	ALPN        string    `json:"alpn,omitempty"`
	JA4         string    `json:"ja4,omitempty"`
	HTTPHost    string    `json:"http_host,omitempty"`
	SSHBanner   string    `json:"ssh_banner,omitempty"`
	Action      string    `json:"action,omitempty"`      // allowed, blocked, flagged
	Rule        string    `json:"rule,omitempty"`
}
