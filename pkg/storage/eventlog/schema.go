package eventlog

import (
	"time"

	"github.com/elee1766/shepherd/pkg/model"
)

const (
	StreamDNS    = "dns"
	StreamFlows  = "flows"
	StreamAlerts = "alerts"
)

// dnsRow is the zstd-compressed Parquet layout for DNS query logs.
// Low-cardinality fields use dictionary encoding; timestamps use UTC microseconds
// with delta encoding so DuckDB can prune row groups via min/max statistics.
type dnsRow struct {
	TS         int64   `parquet:"ts,timestamp(microsecond:utc),delta,zstd" json:"ts"`
	ID         int64   `parquet:"id,delta,zstd" json:"id"`
	ClientIP   string  `parquet:"client_ip,dict,zstd" json:"client_ip"`
	DeviceID   string  `parquet:"device_id,dict,zstd" json:"device_id"`
	DeviceName string  `parquet:"device_name,dict,zstd" json:"device_name"`
	Domain     string  `parquet:"domain,dict,zstd" json:"domain"`
	QType      string  `parquet:"qtype,dict,zstd" json:"qtype"`
	Protocol   string  `parquet:"protocol,dict,zstd" json:"protocol"`
	Action     string  `parquet:"action,dict,zstd" json:"action"`
	Rule       string  `parquet:"rule,dict,zstd" json:"rule"`
	Upstream   string  `parquet:"upstream,dict,zstd" json:"upstream"`
	RCode      string  `parquet:"rcode,dict,zstd" json:"rcode"`
	Answer     string  `parquet:"answer,dict,zstd" json:"answer"`
	DurationMs float64 `parquet:"duration_ms,split,zstd" json:"duration_ms"`
}

func (r dnsRow) timestampMicros() int64 { return r.TS }

func toDNSRow(e model.DNSQueryEntry) dnsRow {
	ts := e.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	return dnsRow{
		TS:         ts.UnixMicro(),
		ID:         e.ID,
		ClientIP:   e.ClientIP,
		DeviceID:   e.DeviceID,
		DeviceName: e.DeviceName,
		Domain:     e.Domain,
		QType:      e.QType,
		Protocol:   e.Protocol,
		Action:     e.Action,
		Rule:       e.Rule,
		Upstream:   e.Upstream,
		RCode:      e.RCode,
		Answer:     e.Answer,
		DurationMs: e.DurationMs,
	}
}

func fromDNSRow(r dnsRow) model.DNSQueryEntry {
	return model.DNSQueryEntry{
		ID:         r.ID,
		Timestamp:  time.UnixMicro(r.TS).UTC(),
		ClientIP:   r.ClientIP,
		DeviceID:   r.DeviceID,
		DeviceName: r.DeviceName,
		Domain:     r.Domain,
		QType:      r.QType,
		Protocol:   r.Protocol,
		Action:     r.Action,
		Rule:       r.Rule,
		Upstream:   r.Upstream,
		RCode:      r.RCode,
		Answer:     r.Answer,
		DurationMs: r.DurationMs,
	}
}

// flowRow is the zstd-compressed Parquet layout for conntrack + eBPF L7 flow logs.
type flowRow struct {
	TS          int64  `parquet:"ts,timestamp(microsecond:utc),delta,zstd" json:"ts"`
	StartTime   int64  `parquet:"start_time,timestamp(microsecond:utc),delta,zstd" json:"start_time"`
	EndTime     int64  `parquet:"end_time,timestamp(microsecond:utc),delta,zstd" json:"end_time"`
	DurationMs  int64  `parquet:"duration_ms,delta,zstd" json:"duration_ms"`
	Family      uint8  `parquet:"family,uint(8),zstd" json:"family"`
	Protocol    string `parquet:"protocol,dict,zstd" json:"protocol"`
	ProtoNum    uint8  `parquet:"proto_num,uint(8),zstd" json:"proto_num"`
	SrcIP       string `parquet:"src_ip,dict,zstd" json:"src_ip"`
	SrcPort     uint16 `parquet:"src_port,uint(16),zstd" json:"src_port"`
	DstIP       string `parquet:"dst_ip,dict,zstd" json:"dst_ip"`
	DstPort     uint16 `parquet:"dst_port,uint(16),zstd" json:"dst_port"`
	NATSrcIP    string `parquet:"nat_src_ip,dict,zstd" json:"nat_src_ip"`
	NATSrcPort  uint16 `parquet:"nat_src_port,uint(16),zstd" json:"nat_src_port"`
	NATDstIP    string `parquet:"nat_dst_ip,dict,zstd" json:"nat_dst_ip"`
	NATDstPort  uint16 `parquet:"nat_dst_port,uint(16),zstd" json:"nat_dst_port"`
	Direction   string `parquet:"direction,dict,zstd" json:"direction"`
	RxBytes     uint64 `parquet:"rx_bytes,uint(64),delta,zstd" json:"rx_bytes"`
	TxBytes     uint64 `parquet:"tx_bytes,uint(64),delta,zstd" json:"tx_bytes"`
	RxPackets   uint64 `parquet:"rx_packets,uint(64),delta,zstd" json:"rx_packets"`
	TxPackets   uint64 `parquet:"tx_packets,uint(64),delta,zstd" json:"tx_packets"`
	TCPState    string `parquet:"tcp_state,dict,zstd" json:"tcp_state"`
	CloseReason string `parquet:"close_reason,dict,zstd" json:"close_reason"`
	DeviceID    string `parquet:"device_id,dict,zstd" json:"device_id"`
	DeviceName  string `parquet:"device_name,dict,zstd" json:"device_name"`
	NetworkID   string `parquet:"network_id,dict,zstd" json:"network_id"`
	Interface   string `parquet:"interface,dict,zstd" json:"interface"`
	DstDomain   string `parquet:"dst_domain,dict,zstd" json:"dst_domain"`
	AppProto    string `parquet:"app_proto,dict,zstd" json:"app_proto"`
	SNI         string `parquet:"sni,dict,zstd" json:"sni"`
	ALPN        string `parquet:"alpn,dict,zstd" json:"alpn"`
	JA4         string `parquet:"ja4,dict,zstd" json:"ja4"`
	HTTPHost    string `parquet:"http_host,dict,zstd" json:"http_host"`
	SSHBanner   string `parquet:"ssh_banner,dict,zstd" json:"ssh_banner"`
	Action      string `parquet:"action,dict,zstd" json:"action"`
	Rule        string `parquet:"rule,dict,zstd" json:"rule"`
}

func (r flowRow) timestampMicros() int64 { return r.TS }

func toFlowRow(e model.FlowLogEntry) flowRow {
	end := e.EndTime.UTC()
	start := e.StartTime.UTC()
	if end.IsZero() && !start.IsZero() {
		end = start
	} else if start.IsZero() && !end.IsZero() {
		start = end
	} else if start.IsZero() && end.IsZero() {
		now := time.Now().UTC()
		start = now
		end = now
	}
	durMs := e.DurationMs
	if durMs == 0 && end.After(start) {
		durMs = end.Sub(start).Milliseconds()
	}
	return flowRow{
		TS:          end.UnixMicro(),
		StartTime:   start.UnixMicro(),
		EndTime:     end.UnixMicro(),
		DurationMs:  durMs,
		Family:      e.Family,
		Protocol:    e.Protocol,
		ProtoNum:    e.ProtoNum,
		SrcIP:       e.SrcIP,
		SrcPort:     e.SrcPort,
		DstIP:       e.DstIP,
		DstPort:     e.DstPort,
		NATSrcIP:    e.NATSrcIP,
		NATSrcPort:  e.NATSrcPort,
		NATDstIP:    e.NATDstIP,
		NATDstPort:  e.NATDstPort,
		Direction:   e.Direction,
		RxBytes:     e.RxBytes,
		TxBytes:     e.TxBytes,
		RxPackets:   e.RxPackets,
		TxPackets:   e.TxPackets,
		TCPState:    e.TCPState,
		CloseReason: e.CloseReason,
		DeviceID:    e.DeviceID,
		DeviceName:  e.DeviceName,
		NetworkID:   e.NetworkID,
		Interface:   e.Interface,
		DstDomain:   e.DstDomain,
		AppProto:    e.AppProto,
		SNI:         e.SNI,
		ALPN:        e.ALPN,
		JA4:         e.JA4,
		HTTPHost:    e.HTTPHost,
		SSHBanner:   e.SSHBanner,
		Action:      e.Action,
		Rule:        e.Rule,
	}
}

func fromFlowRow(r flowRow) model.FlowLogEntry {
	return model.FlowLogEntry{
		StartTime:   time.UnixMicro(r.StartTime).UTC(),
		EndTime:     time.UnixMicro(r.EndTime).UTC(),
		DurationMs:  r.DurationMs,
		Family:      r.Family,
		Protocol:    r.Protocol,
		ProtoNum:    r.ProtoNum,
		SrcIP:       r.SrcIP,
		SrcPort:     r.SrcPort,
		DstIP:       r.DstIP,
		DstPort:     r.DstPort,
		NATSrcIP:    r.NATSrcIP,
		NATSrcPort:  r.NATSrcPort,
		NATDstIP:    r.NATDstIP,
		NATDstPort:  r.NATDstPort,
		Direction:   r.Direction,
		RxBytes:     r.RxBytes,
		TxBytes:     r.TxBytes,
		RxPackets:   r.RxPackets,
		TxPackets:   r.TxPackets,
		TCPState:    r.TCPState,
		CloseReason: r.CloseReason,
		DeviceID:    r.DeviceID,
		DeviceName:  r.DeviceName,
		NetworkID:   r.NetworkID,
		Interface:   r.Interface,
		DstDomain:   r.DstDomain,
		AppProto:    r.AppProto,
		SNI:         r.SNI,
		ALPN:        r.ALPN,
		JA4:         r.JA4,
		HTTPHost:    r.HTTPHost,
		SSHBanner:   r.SSHBanner,
		Action:      r.Action,
		Rule:        r.Rule,
	}
}

// alertRow is the zstd-compressed Parquet layout for security and health alerts.
type alertRow struct {
	TS             int64  `parquet:"ts,timestamp(microsecond:utc),delta,zstd" json:"ts"`
	ID             string `parquet:"id,zstd" json:"id"`
	Rule           string `parquet:"rule,dict,zstd" json:"rule"`
	Severity       string `parquet:"severity,dict,zstd" json:"severity"`
	Title          string `parquet:"title,dict,zstd" json:"title"`
	Message        string `parquet:"message,zstd" json:"message"`
	EntityKey      string `parquet:"entity_key,dict,zstd" json:"entity_key"`
	DeviceID       string `parquet:"device_id,dict,zstd" json:"device_id"`
	AcknowledgedAt *int64 `parquet:"acknowledged_at,timestamp(microsecond:utc),optional,zstd" json:"acknowledged_at,omitempty"`
	ResolvedAt     *int64 `parquet:"resolved_at,timestamp(microsecond:utc),optional,zstd" json:"resolved_at,omitempty"`
}

func (r alertRow) timestampMicros() int64 { return r.TS }

func toAlertRow(a model.AlertRecord) alertRow {
	ts := a.CreatedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	var ack, res *int64
	if a.AcknowledgedAt != nil {
		v := a.AcknowledgedAt.UTC().UnixMicro()
		ack = &v
	}
	if a.ResolvedAt != nil {
		v := a.ResolvedAt.UTC().UnixMicro()
		res = &v
	}
	return alertRow{
		TS:             ts.UnixMicro(),
		ID:             a.ID,
		Rule:           a.Rule,
		Severity:       a.Severity,
		Title:          a.Title,
		Message:        a.Message,
		EntityKey:      a.EntityKey,
		DeviceID:       a.DeviceID,
		AcknowledgedAt: ack,
		ResolvedAt:     res,
	}
}

func fromAlertRow(r alertRow) model.AlertRecord {
	var ack, res *time.Time
	if r.AcknowledgedAt != nil {
		t := time.UnixMicro(*r.AcknowledgedAt).UTC()
		ack = &t
	}
	if r.ResolvedAt != nil {
		t := time.UnixMicro(*r.ResolvedAt).UTC()
		res = &t
	}
	return model.AlertRecord{
		ID:             r.ID,
		Rule:           r.Rule,
		Severity:       r.Severity,
		Title:          r.Title,
		Message:        r.Message,
		EntityKey:      r.EntityKey,
		DeviceID:       r.DeviceID,
		CreatedAt:      time.UnixMicro(r.TS).UTC(),
		AcknowledgedAt: ack,
		ResolvedAt:     res,
	}
}

// EmptyViewSQL returns a typed 0-row SELECT statement matching the Parquet columns
// plus the Hive partition column `dt`, so DuckDB views resolve cleanly before the
// first Parquet file is flushed.
func EmptyViewSQL(stream string) string {
	switch stream {
	case StreamDNS:
		return `SELECT
			CAST(NULL AS TIMESTAMPTZ) AS ts,
			CAST(NULL AS BIGINT) AS id,
			CAST(NULL AS VARCHAR) AS client_ip,
			CAST(NULL AS VARCHAR) AS device_id,
			CAST(NULL AS VARCHAR) AS device_name,
			CAST(NULL AS VARCHAR) AS domain,
			CAST(NULL AS VARCHAR) AS qtype,
			CAST(NULL AS VARCHAR) AS protocol,
			CAST(NULL AS VARCHAR) AS action,
			CAST(NULL AS VARCHAR) AS rule,
			CAST(NULL AS VARCHAR) AS upstream,
			CAST(NULL AS VARCHAR) AS rcode,
			CAST(NULL AS VARCHAR) AS answer,
			CAST(NULL AS DOUBLE) AS duration_ms,
			CAST(NULL AS DATE) AS dt
		WHERE FALSE`
	case StreamFlows:
		return `SELECT
			CAST(NULL AS TIMESTAMPTZ) AS ts,
			CAST(NULL AS TIMESTAMPTZ) AS start_time,
			CAST(NULL AS TIMESTAMPTZ) AS end_time,
			CAST(NULL AS BIGINT) AS duration_ms,
			CAST(NULL AS UTINYINT) AS family,
			CAST(NULL AS VARCHAR) AS protocol,
			CAST(NULL AS UTINYINT) AS proto_num,
			CAST(NULL AS VARCHAR) AS src_ip,
			CAST(NULL AS USMALLINT) AS src_port,
			CAST(NULL AS VARCHAR) AS dst_ip,
			CAST(NULL AS USMALLINT) AS dst_port,
			CAST(NULL AS VARCHAR) AS nat_src_ip,
			CAST(NULL AS USMALLINT) AS nat_src_port,
			CAST(NULL AS VARCHAR) AS nat_dst_ip,
			CAST(NULL AS USMALLINT) AS nat_dst_port,
			CAST(NULL AS VARCHAR) AS direction,
			CAST(NULL AS UBIGINT) AS rx_bytes,
			CAST(NULL AS UBIGINT) AS tx_bytes,
			CAST(NULL AS UBIGINT) AS rx_packets,
			CAST(NULL AS UBIGINT) AS tx_packets,
			CAST(NULL AS VARCHAR) AS tcp_state,
			CAST(NULL AS VARCHAR) AS close_reason,
			CAST(NULL AS VARCHAR) AS device_id,
			CAST(NULL AS VARCHAR) AS device_name,
			CAST(NULL AS VARCHAR) AS network_id,
			CAST(NULL AS VARCHAR) AS interface,
			CAST(NULL AS VARCHAR) AS dst_domain,
			CAST(NULL AS VARCHAR) AS app_proto,
			CAST(NULL AS VARCHAR) AS sni,
			CAST(NULL AS VARCHAR) AS alpn,
			CAST(NULL AS VARCHAR) AS ja4,
			CAST(NULL AS VARCHAR) AS http_host,
			CAST(NULL AS VARCHAR) AS ssh_banner,
			CAST(NULL AS VARCHAR) AS action,
			CAST(NULL AS VARCHAR) AS rule,
			CAST(NULL AS DATE) AS dt
		WHERE FALSE`
	case StreamAlerts:
		return `SELECT
			CAST(NULL AS TIMESTAMPTZ) AS ts,
			CAST(NULL AS VARCHAR) AS id,
			CAST(NULL AS VARCHAR) AS rule,
			CAST(NULL AS VARCHAR) AS severity,
			CAST(NULL AS VARCHAR) AS title,
			CAST(NULL AS VARCHAR) AS message,
			CAST(NULL AS VARCHAR) AS entity_key,
			CAST(NULL AS VARCHAR) AS device_id,
			CAST(NULL AS TIMESTAMPTZ) AS acknowledged_at,
			CAST(NULL AS TIMESTAMPTZ) AS resolved_at,
			CAST(NULL AS DATE) AS dt
		WHERE FALSE`
	default:
		return `SELECT 1 WHERE FALSE`
	}
}
