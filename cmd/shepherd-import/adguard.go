package main

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/elee1766/shepherd/pkg/model"
)

type adguardConfig struct {
	DNS       adguardDNS       `yaml:"dns"`
	QueryLog  adguardQueryLog  `yaml:"querylog"`
	Filters   []adguardFilter  `yaml:"filters"`
	UserRules []string         `yaml:"user_rules"`
	Filtering adguardFiltering `yaml:"filtering"`
	Rewrites  []adguardRewrite `yaml:"rewrites"` // legacy top-level location fallback
}

type adguardDNS struct {
	BindHosts       []string `yaml:"bind_hosts"`
	Port            int      `yaml:"port"`
	UpstreamDNS     []string `yaml:"upstream_dns"`
	FallbackDNS     []string `yaml:"fallback_dns"`
	BootstrapDNS    []string `yaml:"bootstrap_dns"`
	UpstreamMode    string   `yaml:"upstream_mode"`
	AllServers      bool     `yaml:"all_servers"`
	FastestAddr     bool     `yaml:"fastest_addr"`
	RefuseAny       *bool    `yaml:"refuse_any"`
	CacheSize       int      `yaml:"cache_size"`
	CacheTTLMin     *int     `yaml:"cache_ttl_min"`
	CacheTTLMax     *int     `yaml:"cache_ttl_max"`
	CacheOptimistic *bool    `yaml:"cache_optimistic"`
	RateLimit       *int     `yaml:"ratelimit"`
}

type adguardQueryLog struct {
	Enabled *bool    `yaml:"enabled"`
	Ignored []string `yaml:"ignored"`
}

type adguardFilter struct {
	Enabled bool   `yaml:"enabled"`
	URL     string `yaml:"url"`
	Name    string `yaml:"name"`
	ID      int64  `yaml:"id"`
}

type adguardFiltering struct {
	ProtectionEnabled  *bool            `yaml:"protection_enabled"`
	BlockingMode       string           `yaml:"blocking_mode"`
	BlockedResponseTTL *int             `yaml:"blocked_response_ttl"`
	Rewrites           []adguardRewrite `yaml:"rewrites"`
}

type adguardRewrite struct {
	Domain  string `yaml:"domain"`
	Answer  string `yaml:"answer"`
	Enabled *bool  `yaml:"enabled"`
}

var validDNSNameRe = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

func (b *importBuilder) parseAdGuard(raw []byte) error {
	var ag adguardConfig
	if err := yaml.Unmarshal(raw, &ag); err != nil {
		return err
	}

	dnsCfg := &b.state.DNS

	if len(ag.DNS.BindHosts) > 0 {
		var addrs []string
		for _, h := range ag.DNS.BindHosts {
			h = strings.TrimSpace(h)
			if h != "" {
				addrs = append(addrs, h)
			}
		}
		if len(addrs) > 0 {
			dnsCfg.ListenAddresses = addrs
		}
	}
	if ag.DNS.Port > 0 && ag.DNS.Port <= 65535 {
		dnsCfg.Port = ag.DNS.Port
	}

	// Upstreams
	if len(ag.DNS.UpstreamDNS) > 0 {
		upstreams := b.filterValidUpstreams("upstream_dns", ag.DNS.UpstreamDNS)
		if len(upstreams) > 0 {
			dnsCfg.Upstreams = upstreams
		}
	}
	if len(ag.DNS.FallbackDNS) > 0 {
		dnsCfg.FallbackUpstreams = b.filterValidUpstreams("fallback_dns", ag.DNS.FallbackDNS)
	}
	if len(ag.DNS.BootstrapDNS) > 0 {
		var bs []string
		for _, entry := range ag.DNS.BootstrapDNS {
			s := strings.TrimSpace(entry)
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			bs = append(bs, s)
		}
		if len(bs) > 0 {
			dnsCfg.BootstrapDNS = bs
		}
	}

	// Upstream mode
	switch strings.ToLower(strings.TrimSpace(ag.DNS.UpstreamMode)) {
	case "parallel":
		dnsCfg.UpstreamMode = "parallel"
	case "fastest_addr", "fastest":
		dnsCfg.UpstreamMode = "fastest"
	case "load_balance", "round_robin", "round-robin":
		dnsCfg.UpstreamMode = "round-robin"
	case "":
		if ag.DNS.AllServers {
			dnsCfg.UpstreamMode = "parallel"
		} else if ag.DNS.FastestAddr {
			dnsCfg.UpstreamMode = "fastest"
		}
	default:
		b.warn("adguardhome: unrecognized upstream_mode %q, defaulting to parallel", ag.DNS.UpstreamMode)
		dnsCfg.UpstreamMode = "parallel"
	}

	if ag.DNS.RefuseAny != nil {
		dnsCfg.RefuseANY = *ag.DNS.RefuseAny
	}
	if ag.DNS.CacheTTLMin != nil {
		dnsCfg.CacheMinTTL = *ag.DNS.CacheTTLMin
	}
	if ag.DNS.CacheTTLMax != nil {
		dnsCfg.CacheMaxTTL = *ag.DNS.CacheTTLMax
	}
	if ag.DNS.CacheOptimistic != nil {
		dnsCfg.CacheOptimistic = *ag.DNS.CacheOptimistic
	}
	if ag.DNS.RateLimit != nil && *ag.DNS.RateLimit >= 0 {
		dnsCfg.RateLimitPerSec = *ag.DNS.RateLimit
	}

	// Query log
	if ag.QueryLog.Enabled != nil {
		dnsCfg.QueryLogEnabled = *ag.QueryLog.Enabled
	}
	if len(ag.QueryLog.Ignored) > 0 {
		ignored := make([]string, 0, len(ag.QueryLog.Ignored))
		for _, item := range ag.QueryLog.Ignored {
			s := strings.TrimSpace(item)
			if s != "" {
				ignored = append(ignored, s)
			}
		}
		dnsCfg.QueryLogIgnored = ignored
	}

	// Filtering settings
	if ag.Filtering.ProtectionEnabled != nil {
		dnsCfg.BlockingEnabled = *ag.Filtering.ProtectionEnabled
	}
	if ag.Filtering.BlockingMode != "" {
		switch strings.ToLower(strings.TrimSpace(ag.Filtering.BlockingMode)) {
		case "nxdomain":
			dnsCfg.BlockingMode = "nxdomain"
		case "null_ip", "null-ip", "default":
			dnsCfg.BlockingMode = "null-ip"
		case "refused":
			dnsCfg.BlockingMode = "refused"
		case "custom_ip":
			b.warn("adguardhome: blocking_mode=custom_ip mapped to null-ip")
			dnsCfg.BlockingMode = "null-ip"
		default:
			b.warn("adguardhome: unknown blocking_mode %q mapped to nxdomain", ag.Filtering.BlockingMode)
			dnsCfg.BlockingMode = "nxdomain"
		}
	}
	if ag.Filtering.BlockedResponseTTL != nil && *ag.Filtering.BlockedResponseTTL >= 0 {
		dnsCfg.BlockedTTL = *ag.Filtering.BlockedResponseTTL
	}

	// Blocklists (preserve all enabled & disabled filters)
	if len(ag.Filters) > 0 {
		lists := make([]model.Blocklist, 0, len(ag.Filters))
		seenID := make(map[string]struct{}, len(ag.Filters))
		for i, f := range ag.Filters {
			rawURL := strings.TrimSpace(f.URL)
			if rawURL == "" {
				continue
			}
			if strings.HasPrefix(rawURL, "/") {
				rawURL = (&url.URL{Scheme: "file", Path: rawURL}).String()
			}
			parsedURL, uErr := url.Parse(rawURL)
			if uErr != nil {
				b.warn("adguardhome filter[%d] (%q): invalid url %q, skipping", i, f.Name, f.URL)
				continue
			}
			switch strings.ToLower(parsedURL.Scheme) {
			case "http", "https":
				if parsedURL.Host == "" {
					b.warn("adguardhome filter[%d] (%q): url %q missing host, skipping", i, f.Name, f.URL)
					continue
				}
			case "file":
				if parsedURL.Path == "" {
					b.warn("adguardhome filter[%d] (%q): file url %q missing path, skipping", i, f.Name, f.URL)
					continue
				}
			default:
				b.warn("adguardhome filter[%d] (%q): unsupported url scheme %q in %q, skipping", i, f.Name, parsedURL.Scheme, f.URL)
				continue
			}
			id := fmt.Sprintf("ag-%d", f.ID)
			if f.ID == 0 {
				id = fmt.Sprintf("ag-filter-%d", i+1)
			}
			if _, dup := seenID[id]; dup {
				id = fmt.Sprintf("%s-%d", id, i+1)
			}
			seenID[id] = struct{}{}
			name := strings.TrimSpace(f.Name)
			if name == "" {
				name = id
			}
			lists = append(lists, model.Blocklist{
				ID:                   id,
				Name:                 name,
				URL:                  rawURL,
				Enabled:              f.Enabled,
				RefreshIntervalHours: 24,
			})
		}
		dnsCfg.Blocklists = lists
	}

	// User rules (preserve @@||...^$important, $client='...', etc.)
	if len(ag.UserRules) > 0 {
		rules := make([]string, 0, len(ag.UserRules))
		for _, r := range ag.UserRules {
			r = strings.TrimRight(r, "\r")
			if strings.TrimSpace(r) == "" {
				continue
			}
			rules = append(rules, r)
		}
		dnsCfg.UserRules = rules
	}

	// Rewrites reconciliation against Kea reservations & router self-rewrite
	rewrites := ag.Filtering.Rewrites
	if len(rewrites) == 0 && len(ag.Rewrites) > 0 {
		rewrites = ag.Rewrites
	}
	for i, rw := range rewrites {
		b.reconcileAdGuardRewrite(i, rw)
	}

	return nil
}

func (b *importBuilder) filterValidUpstreams(field string, rawList []string) []string {
	out := make([]string, 0, len(rawList))
	for _, entry := range rawList {
		s := strings.TrimSpace(entry)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if strings.HasPrefix(s, "[/") {
			b.warn("adguardhome %s: conditional upstream %q not imported automatically; review manually", field, s)
			continue
		}
		if !isSupportedUpstream(s) {
			b.warn("adguardhome %s: unsupported upstream format %q, skipping", field, s)
			continue
		}
		out = append(out, s)
	}
	return out
}

func isSupportedUpstream(s string) bool {
	for _, prefix := range []string{"https://", "tls://", "sdns://", "udp://", "tcp://"} {
		if strings.HasPrefix(s, prefix) {
			return len(s) > len(prefix)
		}
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return true
	}
	return false
}

func (b *importBuilder) reconcileAdGuardRewrite(idx int, rw adguardRewrite) {
	if rw.Enabled != nil && !*rw.Enabled {
		return
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rw.Domain)), ".")
	answer := strings.TrimSpace(rw.Answer)
	if domain == "" || answer == "" {
		return
	}

	recType := "CNAME"
	var answerIP netip.Addr
	if ip, err := netip.ParseAddr(answer); err == nil {
		answerIP = ip
		if ip.Is4() {
			recType = "A"
			answer = ip.String()
		} else {
			recType = "AAAA"
			answer = ip.String()
		}
	}

	baseLabel, isLocalLabel := b.stripLocalDomain(domain)

	// 1. Check against Kea device reservations
	if isLocalLabel && !strings.HasPrefix(domain, "*.") {
		if devIdx, ok := b.devByHostname[baseLabel]; ok {
			dev := &b.state.Devices[devIdx]
			if recType == "A" {
				// Compare against device's Kea IPv4 reservation(s)
				var keaIPs []string
				matched := false
				for _, r := range dev.Reservations {
					if r.IPv4 != "" {
						keaIPs = append(keaIPs, r.IPv4)
						if r.IPv4 == answer {
							matched = true
						}
					}
				}
				if matched {
					// Identical to Kea reservation: Shepherd auto-generates this DNS record.
					return
				}
				if len(keaIPs) > 0 {
					b.conflict(Conflict{
						Kind:       "dns_ip_mismatch",
						Key:        baseLabel,
						SourceA:    "kea-dhcp4",
						ValueA:     keaIPs[0],
						SourceB:    "adguardhome",
						ValueB:     answer,
						Resolution: "kept kea-dhcp4 reservation; review before applying",
						Severity:   "high",
					})
					return
				}
			}
		}

		// 2. Check router self-rewrite (e.g., jelly -> 192.168.0.1 matching a gateway IP).
		// Only consume the first gateway-IP rewrite (or duplicates matching the chosen router
		// hostname) into System.Hostname; additional gateway-IP rewrites (e.g. grafana.lan,
		// dns.lan) fall through into DNS.CustomRecords.
		if recType == "A" && answerIP.IsValid() {
			if _, isGW := b.gatewayIPs[answer]; isGW && validDNSNameRe.MatchString(baseLabel) && !strings.Contains(baseLabel, ".") {
				if !b.routerHostnameSet || baseLabel == b.state.System.Hostname {
					b.state.System.Hostname = baseLabel
					b.routerHostnameSet = true
					return
				}
			}
			// Also handle router self-rewrite when no Kea gateway was imported yet,
			// e.g. explicit "jelly" matching default system hostname.
			if baseLabel == b.state.System.Hostname && len(b.gatewayIPs) == 0 {
				b.routerHostnameSet = true
				return
			}
		}
	}

	// 3. Non-reservation rewrite -> DNS.CustomRecords
	if !validDNSNameRe.MatchString(domain) {
		b.warn("adguardhome rewrite[%d]: invalid domain %q, skipping", idx, domain)
		return
	}
	dedupKey := domain + "|" + recType + "|" + answer
	if _, seen := b.customRecSeen[dedupKey]; seen {
		return
	}
	b.customRecSeen[dedupKey] = struct{}{}

	b.state.DNS.CustomRecords = append(b.state.DNS.CustomRecords, model.DNSRecord{
		ID:      fmt.Sprintf("ag-rw-%d", len(b.state.DNS.CustomRecords)+1),
		Domain:  domain,
		Type:    recType,
		Value:   answer,
		TTL:     60,
		Enabled: true,
		Comment: "imported from AdGuardHome",
	})
}
