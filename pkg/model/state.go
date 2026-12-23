package model

import (
	"encoding/json"
	"time"
)

const CurrentSchemaVersion = 1

// DesiredState is the complete, declarative configuration of Shepherd.
// Every durable setting lives here and can be managed via UI, REST API, or YAML apply/export.
type DesiredState struct {
	Version  int            `json:"version" yaml:"version"`
	System   SystemConfig   `json:"system" yaml:"system"`
	Networks []Network      `json:"networks" yaml:"networks"`
	Groups   []DeviceGroup  `json:"groups" yaml:"groups"`
	Devices  []Device       `json:"devices" yaml:"devices"`
	DNS       DNSConfig       `json:"dns" yaml:"dns"`
	Topology  TopologyConfig  `json:"topology" yaml:"topology"`
	Alerts    AlertsConfig    `json:"alerts" yaml:"alerts"`
	Reconcile ReconcileConfig `json:"reconcile" yaml:"reconcile"`
}

// Clone returns a deep copy of DesiredState so callers cannot mutate shared state.
func (s *DesiredState) Clone() *DesiredState {
	if s == nil {
		return nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		panic("model.DesiredState.Clone marshal: " + err.Error())
	}
	var out DesiredState
	if err := json.Unmarshal(b, &out); err != nil {
		panic("model.DesiredState.Clone unmarshal: " + err.Error())
	}
	out.NormalizeSlices()
	return &out
}

// NormalizeSlices converts nil slices/maps into empty non-nil ones for deterministic JSON/YAML output.
func (s *DesiredState) NormalizeSlices() {
	if s.Version == 0 {
		s.Version = CurrentSchemaVersion
	}
	if s.Networks == nil {
		s.Networks = []Network{}
	}
	for i := range s.Networks {
		if s.Networks[i].DHCPv4Pools == nil {
			s.Networks[i].DHCPv4Pools = []IPv4Pool{}
		}
		if s.Networks[i].DHCPv4Options == nil {
			s.Networks[i].DHCPv4Options = []DHCPOption{}
		}
	}
	if s.Groups == nil {
		s.Groups = []DeviceGroup{}
	}
	if s.Devices == nil {
		s.Devices = []Device{}
	}
	for i := range s.Devices {
		if s.Devices[i].MACs == nil {
			s.Devices[i].MACs = []string{}
		}
		if s.Devices[i].Reservations == nil {
			s.Devices[i].Reservations = []Reservation{}
		}
		if s.Devices[i].Aliases == nil {
			s.Devices[i].Aliases = []string{}
		}
		if s.Devices[i].Groups == nil {
			s.Devices[i].Groups = []string{}
		}
		if s.Devices[i].DNSPolicy.CustomRules == nil {
			s.Devices[i].DNSPolicy.CustomRules = []string{}
		}
	}
	if s.DNS.ListenAddresses == nil {
		s.DNS.ListenAddresses = []string{}
	}
	if s.DNS.Upstreams == nil {
		s.DNS.Upstreams = []string{}
	}
	if s.DNS.FallbackUpstreams == nil {
		s.DNS.FallbackUpstreams = []string{}
	}
	if s.DNS.BootstrapDNS == nil {
		s.DNS.BootstrapDNS = []string{}
	}
	if s.DNS.Blocklists == nil {
		s.DNS.Blocklists = []Blocklist{}
	}
	if s.DNS.UserRules == nil {
		s.DNS.UserRules = []string{}
	}
	if s.DNS.CustomRecords == nil {
		s.DNS.CustomRecords = []DNSRecord{}
	}
	if s.DNS.QueryLogIgnored == nil {
		s.DNS.QueryLogIgnored = []string{}
	}
	if s.DNS.TLS.ACMEDomains == nil {
		s.DNS.TLS.ACMEDomains = []string{}
	}
	if s.Topology.InfraNodes == nil {
		s.Topology.InfraNodes = []InfraNode{}
	}
	for i := range s.Topology.InfraNodes {
		if s.Topology.InfraNodes[i].PortLabels == nil {
			s.Topology.InfraNodes[i].PortLabels = map[string]string{}
		}
	}
	if s.Topology.DeviceLinks == nil {
		s.Topology.DeviceLinks = []ManualDeviceLink{}
	}
	if s.Reconcile.KindPolicies == nil {
		s.Reconcile.KindPolicies = map[string]string{}
	}
	if s.Reconcile.DefaultAction == "" {
		s.Reconcile.DefaultAction = ReconcileActionRequireApproval
	}
	if s.Reconcile.IntervalSec <= 0 {
		s.Reconcile.IntervalSec = 15
	}
}

// DefaultDesiredState returns a safe, sensible baseline configuration.
func DefaultDesiredState() *DesiredState {
	st := &DesiredState{
		Version: CurrentSchemaVersion,
		System: SystemConfig{
			Hostname:                 "jelly",
			LocalDomain:              "a",
			ServeBareHostnames:       true,
			WANInterface:             "eth1",
			Timezone:                 "UTC",
			QueryLogRetentionDays:    30,
			QueryLogMaxRows:          500000,
			MetricsPrometheusEnabled: true,
			OfflineGraceSeconds:      300,
		},
		Networks: []Network{},
		Groups: []DeviceGroup{
			{Name: "trusted", Description: "Trusted LAN devices", Color: "#22c55e", DNSProfile: GroupDNSProfile{BlockingEnabled: true}},
			{Name: "servers", Description: "Home servers and infrastructure", Color: "#3b82f6", DNSProfile: GroupDNSProfile{BlockingEnabled: true}},
			{Name: "iot", Description: "IoT and smart home devices", Color: "#f59e0b", DNSProfile: GroupDNSProfile{BlockingEnabled: true}},
			{Name: "guest", Description: "Guest and unknown devices", Color: "#a855f7", DNSProfile: GroupDNSProfile{BlockingEnabled: true}},
		},
		Devices: []Device{},
		DNS: DNSConfig{
			Enabled:           true,
			ListenAddresses:   []string{"0.0.0.0", "::"},
			Port:              53,
			DoHEnabled:        true,
			DoHPath:           "/dns-query",
			DoTEnabled:        true,
			DoTPort:           853,
			TLS:               TLSConfig{Mode: "self-signed", ServerName: "jelly.a"},
			UpstreamMode:      "parallel",
			Upstreams:         []string{"https://dns10.quad9.net:443/dns-query", "https://1.1.1.1/dns-query"},
			FallbackUpstreams: []string{"https://dns.quad9.net/dns-query"},
			BootstrapDNS:      []string{"1.1.1.1", "8.8.8.8"},
			UpstreamTimeoutMs: 5000,
			CacheSize:         10000,
			CacheMinTTL:       1,
			CacheMaxTTL:       3600,
			CacheOptimistic:   true,
			RateLimitPerSec:   0,
			RefuseANY:         true,
			BlockingEnabled:   true,
			BlockingMode:      "nxdomain",
			BlockedTTL:        10,
			Blocklists:        []Blocklist{},
			UserRules:         []string{},
			CustomRecords:     []DNSRecord{},
			QueryLogEnabled:   true,
			QueryLogIgnored:   []string{},
		},
		Topology: TopologyConfig{
			LLDPEnabled:     true,
			PollIntervalSec: 60,
			InfraNodes:      []InfraNode{},
			DeviceLinks:     []ManualDeviceLink{},
		},
		Alerts: AlertsConfig{
			Enabled:               true,
			NotifyUnknownDevice:   true,
			NotifyWatchedOffline:  true,
			NotifyDNSUpstreamDown: true,
			NotifyWANDown:         true,
			NotifyWANIPChange:     true,
			NotifyPrefixChange:    true,
			DHCPPoolWarnPct:       80,
			WANLatencyWarnMs:      150,
			CooldownSec:           300,
			DBQuotaWarnMB:         1024,
		},
		Reconcile: ReconcileConfig{
			Enabled:                true,
			IntervalSec:            15,
			DefaultAction:          ReconcileActionRequireApproval,
			MinAutoApplyConfidence: 0.85,
			KindPolicies:           map[string]string{},
		},
	}
	st.NormalizeSlices()
	return st
}

type SystemConfig struct {
	Hostname                 string `json:"hostname" yaml:"hostname"`
	LocalDomain              string `json:"local_domain" yaml:"local_domain"`
	ServeBareHostnames       bool   `json:"serve_bare_hostnames" yaml:"serve_bare_hostnames"`
	WANInterface             string `json:"wan_interface" yaml:"wan_interface"`
	Timezone                 string `json:"timezone" yaml:"timezone"`
	QueryLogRetentionDays    int    `json:"query_log_retention_days" yaml:"query_log_retention_days"`
	QueryLogMaxRows          int    `json:"query_log_max_rows" yaml:"query_log_max_rows"`
	MetricsPrometheusEnabled bool   `json:"metrics_prometheus_enabled" yaml:"metrics_prometheus_enabled"`
	OfflineGraceSeconds      int    `json:"offline_grace_seconds" yaml:"offline_grace_seconds"`
}

type Network struct {
	ID                  string       `json:"id" yaml:"id"`
	Name                string       `json:"name" yaml:"name"`
	Interface           string       `json:"interface" yaml:"interface"`
	Enabled             bool         `json:"enabled" yaml:"enabled"`
	IPv4CIDR            string       `json:"ipv4_cidr" yaml:"ipv4_cidr"`
	IPv4Gateway         string       `json:"ipv4_gateway" yaml:"ipv4_gateway"`
	DHCPv4Enabled       bool         `json:"dhcpv4_enabled" yaml:"dhcpv4_enabled"`
	LeaseDurationSec    int          `json:"lease_duration_sec" yaml:"lease_duration_sec"`
	MaxLeaseDurationSec int          `json:"max_lease_duration_sec" yaml:"max_lease_duration_sec"`
	Authoritative       bool         `json:"authoritative" yaml:"authoritative"`
	DHCPv4DNSServers    []string     `json:"dhcpv4_dns_servers,omitempty" yaml:"dhcpv4_dns_servers,omitempty"`
	DHCPv4Pools         []IPv4Pool   `json:"dhcpv4_pools" yaml:"dhcpv4_pools"`
	DHCPv4Options       []DHCPOption `json:"dhcpv4_options" yaml:"dhcpv4_options"`

	IPv6Mode          string `json:"ipv6_mode" yaml:"ipv6_mode"` // disabled, pd-auto, static
	IPv6Prefix        string `json:"ipv6_prefix,omitempty" yaml:"ipv6_prefix,omitempty"`
	DHCPv6Enabled     bool   `json:"dhcpv6_enabled" yaml:"dhcpv6_enabled"`
	DHCPv6PoolStart   string `json:"dhcpv6_pool_start,omitempty" yaml:"dhcpv6_pool_start,omitempty"` // e.g. "::1000"
	DHCPv6PoolEnd     string `json:"dhcpv6_pool_end,omitempty" yaml:"dhcpv6_pool_end,omitempty"`     // e.g. "::ffff"
	DHCPv6DNSServer   string `json:"dhcpv6_dns_server,omitempty" yaml:"dhcpv6_dns_server,omitempty"`
	RAEnabled         bool   `json:"ra_enabled" yaml:"ra_enabled"`
	RAManagedFlag     bool   `json:"ra_managed_flag" yaml:"ra_managed_flag"`
	RAOtherConfigFlag bool   `json:"ra_other_config_flag" yaml:"ra_other_config_flag"`
	RAAutonomousFlag  bool   `json:"ra_autonomous_flag" yaml:"ra_autonomous_flag"`
	RAMTU             int    `json:"ra_mtu" yaml:"ra_mtu"`
	RAMaxIntervalSec  int    `json:"ra_max_interval_sec" yaml:"ra_max_interval_sec"`
	RAAdvertiseDNS    bool   `json:"ra_advertise_dns" yaml:"ra_advertise_dns"`
}

type IPv4Pool struct {
	Name        string `json:"name" yaml:"name"`
	Start       string `json:"start" yaml:"start"`
	End         string `json:"end" yaml:"end"`
	ClientClass string `json:"client_class" yaml:"client_class"` // any, known, unknown, tag:<group>
}

type DHCPOption struct {
	Code  uint8  `json:"code" yaml:"code"`
	Name  string `json:"name,omitempty" yaml:"name,omitempty"`
	Value string `json:"value" yaml:"value"`
}

type DeviceGroup struct {
	Name         string          `json:"name" yaml:"name"`
	Description  string          `json:"description,omitempty" yaml:"description,omitempty"`
	Color        string          `json:"color,omitempty" yaml:"color,omitempty"`
	FirewallZone string          `json:"firewall_zone,omitempty" yaml:"firewall_zone,omitempty"` // Future firewalld seam
	DNSProfile   GroupDNSProfile `json:"dns_profile" yaml:"dns_profile"`
}

type GroupDNSProfile struct {
	BlockingEnabled bool   `json:"blocking_enabled" yaml:"blocking_enabled"`
	UpstreamOverride string `json:"upstream_override,omitempty" yaml:"upstream_override,omitempty"`
}

type Device struct {
	ID           string          `json:"id" yaml:"id"`
	Hostname     string          `json:"hostname" yaml:"hostname"`
	DisplayName  string          `json:"display_name,omitempty" yaml:"display_name,omitempty"`
	DeviceType   string          `json:"device_type,omitempty" yaml:"device_type,omitempty"`
	Notes        string          `json:"notes,omitempty" yaml:"notes,omitempty"`
	MACs         []string        `json:"macs" yaml:"macs"`
	Reservations []Reservation   `json:"reservations" yaml:"reservations"`
	Aliases      []string        `json:"aliases" yaml:"aliases"`
	Groups       []string        `json:"groups" yaml:"groups"`
	WatchOffline bool            `json:"watch_offline,omitempty" yaml:"watch_offline,omitempty"`
	DNSPolicy    DeviceDNSPolicy `json:"dns_policy" yaml:"dns_policy"`
}

type Reservation struct {
	NetworkID       string `json:"network_id" yaml:"network_id"`
	IPv4            string `json:"ipv4,omitempty" yaml:"ipv4,omitempty"`
	IPv6InterfaceID string `json:"ipv6_interface_id,omitempty" yaml:"ipv6_interface_id,omitempty"` // e.g. "::67"
}

type DeviceDNSPolicy struct {
	BlockingMode string   `json:"blocking_mode,omitempty" yaml:"blocking_mode,omitempty"` // inherit, enabled, disabled
	CustomRules  []string `json:"custom_rules" yaml:"custom_rules"`
}

type DNSConfig struct {
	Enabled           bool        `json:"enabled" yaml:"enabled"`
	ListenAddresses   []string    `json:"listen_addresses" yaml:"listen_addresses"`
	Port              int         `json:"port" yaml:"port"`
	DoHEnabled        bool        `json:"doh_enabled" yaml:"doh_enabled"`
	DoHPath           string      `json:"doh_path" yaml:"doh_path"`
	DoTEnabled        bool        `json:"dot_enabled" yaml:"dot_enabled"`
	DoTPort           int         `json:"dot_port" yaml:"dot_port"`
	TLS               TLSConfig   `json:"tls" yaml:"tls"`
	UpstreamMode      string      `json:"upstream_mode" yaml:"upstream_mode"` // parallel, fastest, round-robin
	Upstreams         []string    `json:"upstreams" yaml:"upstreams"`
	FallbackUpstreams []string    `json:"fallback_upstreams" yaml:"fallback_upstreams"`
	BootstrapDNS      []string    `json:"bootstrap_dns" yaml:"bootstrap_dns"`
	UpstreamTimeoutMs int         `json:"upstream_timeout_ms" yaml:"upstream_timeout_ms"`
	CacheSize         int         `json:"cache_size" yaml:"cache_size"`
	CacheMinTTL       int         `json:"cache_min_ttl" yaml:"cache_min_ttl"`
	CacheMaxTTL       int         `json:"cache_max_ttl" yaml:"cache_max_ttl"`
	CacheOptimistic   bool        `json:"cache_optimistic" yaml:"cache_optimistic"`
	RateLimitPerSec   int         `json:"rate_limit_per_sec" yaml:"rate_limit_per_sec"`
	RefuseANY         bool        `json:"refuse_any" yaml:"refuse_any"`
	BlockingEnabled   bool        `json:"blocking_enabled" yaml:"blocking_enabled"`
	BlockingMode      string      `json:"blocking_mode" yaml:"blocking_mode"` // nxdomain, null-ip, refused
	BlockedTTL        int         `json:"blocked_ttl" yaml:"blocked_ttl"`
	Blocklists        []Blocklist `json:"blocklists" yaml:"blocklists"`
	UserRules         []string    `json:"user_rules" yaml:"user_rules"`
	CustomRecords     []DNSRecord `json:"custom_records" yaml:"custom_records"`
	QueryLogEnabled   bool        `json:"query_log_enabled" yaml:"query_log_enabled"`
	QueryLogIgnored   []string    `json:"query_log_ignored" yaml:"query_log_ignored"`
}

type TLSConfig struct {
	Mode             string   `json:"mode" yaml:"mode"` // file, acme, auto, self-signed
	ServerName       string   `json:"server_name,omitempty" yaml:"server_name,omitempty"`
	CertFile         string   `json:"cert_file,omitempty" yaml:"cert_file,omitempty"`
	KeyFile          string   `json:"key_file,omitempty" yaml:"key_file,omitempty"`
	ACMEDomains      []string `json:"acme_domains" yaml:"acme_domains"`
	ACMEEmail        string   `json:"acme_email,omitempty" yaml:"acme_email,omitempty"`
	ACMEChallenge    string   `json:"acme_challenge,omitempty" yaml:"acme_challenge,omitempty"` // http-01, dns-01
	ACMEDNSProvider  string   `json:"acme_dns_provider,omitempty" yaml:"acme_dns_provider,omitempty"`
	ACMEDirectoryURL string   `json:"acme_directory_url,omitempty" yaml:"acme_directory_url,omitempty"`
}

type Blocklist struct {
	ID                   string `json:"id" yaml:"id"`
	Name                 string `json:"name" yaml:"name"`
	URL                  string `json:"url" yaml:"url"`
	Enabled              bool   `json:"enabled" yaml:"enabled"`
	RefreshIntervalHours int    `json:"refresh_interval_hours" yaml:"refresh_interval_hours"`
}

type DNSRecord struct {
	ID      string `json:"id" yaml:"id"`
	Domain  string `json:"domain" yaml:"domain"`
	Type    string `json:"type" yaml:"type"` // A, AAAA, CNAME, TXT, SRV, MX
	Value   string `json:"value" yaml:"value"`
	TTL     int    `json:"ttl" yaml:"ttl"`
	Enabled bool   `json:"enabled" yaml:"enabled"`
	Comment string `json:"comment,omitempty" yaml:"comment,omitempty"`
}

type TopologyConfig struct {
	LLDPEnabled     bool               `json:"lldp_enabled" yaml:"lldp_enabled"`
	PollIntervalSec int                `json:"poll_interval_sec" yaml:"poll_interval_sec"`
	InfraNodes      []InfraNode        `json:"infra_nodes" yaml:"infra_nodes"`
	DeviceLinks     []ManualDeviceLink `json:"device_links" yaml:"device_links"`
}

type InfraNode struct {
	ID              string            `json:"id" yaml:"id"`
	Name            string            `json:"name" yaml:"name"`
	Kind            string            `json:"kind" yaml:"kind"`     // switch, ap, router, other
	Vendor          string            `json:"vendor" yaml:"vendor"` // zyxel, generic
	ManagementIP    string            `json:"management_ip,omitempty" yaml:"management_ip,omitempty"`
	ParentNodeID    string            `json:"parent_node_id,omitempty" yaml:"parent_node_id,omitempty"`
	UplinkPort      string            `json:"uplink_port,omitempty" yaml:"uplink_port,omitempty"`
	SNMPEnabled     bool              `json:"snmp_enabled,omitempty" yaml:"snmp_enabled,omitempty"`
	SNMPPort        int               `json:"snmp_port,omitempty" yaml:"snmp_port,omitempty"`
	SNMPVersion     string            `json:"snmp_version,omitempty" yaml:"snmp_version,omitempty"` // 2c, 3
	SNMPCommunity   string            `json:"snmp_community,omitempty" yaml:"snmp_community,omitempty"`
	SNMPv3User      string            `json:"snmpv3_user,omitempty" yaml:"snmpv3_user,omitempty"`
	SNMPv3AuthProto string            `json:"snmpv3_auth_proto,omitempty" yaml:"snmpv3_auth_proto,omitempty"`
	SNMPv3AuthPass  string            `json:"snmpv3_auth_pass,omitempty" yaml:"snmpv3_auth_pass,omitempty"`
	SNMPv3PrivProto string            `json:"snmpv3_priv_proto,omitempty" yaml:"snmpv3_priv_proto,omitempty"`
	SNMPv3PrivPass  string            `json:"snmpv3_priv_pass,omitempty" yaml:"snmpv3_priv_pass,omitempty"`
	PortLabels      map[string]string `json:"port_labels" yaml:"port_labels"`
	Notes           string            `json:"notes,omitempty" yaml:"notes,omitempty"`
}

type ManualDeviceLink struct {
	DeviceID       string `json:"device_id" yaml:"device_id"`
	InfraNodeID    string `json:"infra_node_id" yaml:"infra_node_id"`
	Port           string `json:"port,omitempty" yaml:"port,omitempty"`
	ConnectionType string `json:"connection_type,omitempty" yaml:"connection_type,omitempty"` // wired, wifi
	SSID           string `json:"ssid,omitempty" yaml:"ssid,omitempty"`
}

type AlertsConfig struct {
	Enabled               bool `json:"enabled" yaml:"enabled"`
	NotifyUnknownDevice   bool `json:"notify_unknown_device" yaml:"notify_unknown_device"`
	NotifyWatchedOffline  bool `json:"notify_watched_offline" yaml:"notify_watched_offline"`
	NotifyDNSUpstreamDown bool `json:"notify_dns_upstream_down" yaml:"notify_dns_upstream_down"`
	NotifyWANDown         bool `json:"notify_wan_down" yaml:"notify_wan_down"`
	NotifyWANIPChange     bool `json:"notify_wan_ip_change" yaml:"notify_wan_ip_change"`
	NotifyPrefixChange    bool `json:"notify_prefix_change" yaml:"notify_prefix_change"`
	DHCPPoolWarnPct       int  `json:"dhcp_pool_warn_pct" yaml:"dhcp_pool_warn_pct"`
	WANLatencyWarnMs      int  `json:"wan_latency_warn_ms" yaml:"wan_latency_warn_ms"`
	CooldownSec           int  `json:"cooldown_sec" yaml:"cooldown_sec"`
	DBQuotaWarnMB         int  `json:"db_quota_warn_mb" yaml:"db_quota_warn_mb"`
}

// Operational & Audit Models

type ConfigRevision struct {
	ID          int64     `json:"id"`
	CreatedAt   time.Time `json:"created_at"`
	Actor       string    `json:"actor"`
	Summary     string    `json:"summary"`
	DiffSummary string    `json:"diff_summary"`
	StateJSON   string    `json:"state_json,omitempty"`
}

type AuditEntry struct {
	ID        int64     `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Detail    string    `json:"detail,omitempty"`
}

type Lease struct {
	ID         string    `json:"id"`
	Family     int       `json:"family"` // 4 or 6
	NetworkID  string    `json:"network_id"`
	IP         string    `json:"ip"`
	MAC        string    `json:"mac"`
	DUID       string    `json:"duid,omitempty"`
	Hostname   string    `json:"hostname,omitempty"`
	DeviceID   string    `json:"device_id,omitempty"`
	PoolName   string    `json:"pool_name,omitempty"`
	IsStatic   bool      `json:"is_static"`
	AcquiredAt time.Time `json:"acquired_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	State      string    `json:"state"` // active, expired, released
}

type DiscoveredDevice struct {
	MAC              string    `json:"mac"`
	Vendor           string    `json:"vendor,omitempty"`
	LastIPv4         string    `json:"last_ipv4,omitempty"`
	LastIPv6         string    `json:"last_ipv6,omitempty"`
	ObservedHostname string    `json:"observed_hostname,omitempty"`
	Fingerprint      string    `json:"fingerprint,omitempty"`
	NetworkID        string    `json:"network_id,omitempty"`
	Interface        string    `json:"interface,omitempty"`
	FirstSeen        time.Time `json:"first_seen"`
	LastSeen         time.Time `json:"last_seen"`
	Online           bool      `json:"online"`
	DeviceID         string    `json:"device_id,omitempty"` // non-empty once matched/promoted to a known device
}

type DNSQueryEntry struct {
	ID         int64     `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	ClientIP   string    `json:"client_ip"`
	DeviceID   string    `json:"device_id,omitempty"`
	DeviceName string    `json:"device_name,omitempty"`
	Domain     string    `json:"domain"`
	QType      string    `json:"qtype"`
	Protocol   string    `json:"protocol"` // udp, tcp, doh, dot
	Action     string    `json:"action"`   // allowed, blocked, local, cached, error
	Rule       string    `json:"rule,omitempty"`
	Upstream   string    `json:"upstream,omitempty"`
	RCode      string    `json:"rcode"`
	Answer     string    `json:"answer,omitempty"`
	DurationMs float64   `json:"duration_ms"`
}

type MetricPoint struct {
	Timestamp time.Time `json:"timestamp"`
	Series    string    `json:"series"`
	Label     string    `json:"label"`
	Value     float64   `json:"value"`
}

type AlertRecord struct {
	ID             string     `json:"id"`
	Rule           string     `json:"rule"`
	Severity       string     `json:"severity"` // info, warning, critical
	Title          string     `json:"title"`
	Message        string     `json:"message"`
	EntityKey      string     `json:"entity_key,omitempty"`
	DeviceID       string     `json:"device_id,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
	ResolvedAt     *time.Time `json:"resolved_at,omitempty"`
}

type DNSPause struct {
	Scope     string    `json:"scope"` // "global", "device:<id>", "group:<name>"
	Until     time.Time `json:"until"`
	Reason    string    `json:"reason,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
}

type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"` // admin, readonly
	CreatedAt    time.Time `json:"created_at"`
}

type APIToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	TokenHash  string     `json:"-"`
	Scope      string     `json:"scope"` // admin, readonly, metrics
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}
