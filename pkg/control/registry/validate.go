package registry

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/elee1766/shepherd/pkg/model"
)

// ValidationError describes a single validation problem with its logical path.
type ValidationError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (e ValidationError) Error() string {
	return fmt.Sprintf("%s: %s", e.Path, e.Message)
}

// ValidationErrors is a non-empty list of validation errors.
type ValidationErrors []ValidationError

func (ve ValidationErrors) Error() string {
	parts := make([]string, len(ve))
	for i, e := range ve {
		parts[i] = e.Error()
	}
	return strings.Join(parts, "; ")
}

var (
	hostnameRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	groupNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	dnsNameRe   = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// NormalizeAndValidate canonicalizes MACs/hostnames/defaults on a copy and validates invariants.
// Mutates st in place (callers pass a clone).
func NormalizeAndValidate(st *model.DesiredState) ValidationErrors {
	if st == nil {
		return ValidationErrors{{Path: "$", Message: "state is nil"}}
	}
	rawReconcileInterval := st.Reconcile.IntervalSec
	st.NormalizeSlices()
	if rawReconcileInterval < 0 {
		st.Reconcile.IntervalSec = rawReconcileInterval
	}
	var errs ValidationErrors
	addErr := func(path, msg string) {
		errs = append(errs, ValidationError{Path: path, Message: msg})
	}

	// System
	st.System.Hostname = strings.ToLower(strings.TrimSpace(st.System.Hostname))
	st.System.LocalDomain = strings.Trim(strings.ToLower(strings.TrimSpace(st.System.LocalDomain)), ".")
	if st.System.Hostname != "" && !hostnameRe.MatchString(st.System.Hostname) {
		addErr("system.hostname", "must be a valid DNS label (lowercase alphanumeric and hyphens)")
	}
	if st.System.LocalDomain != "" && !dnsNameRe.MatchString(st.System.LocalDomain) {
		addErr("system.local_domain", "must be a valid DNS domain")
	}

	// Groups
	groupSet := make(map[string]struct{}, len(st.Groups))
	for i := range st.Groups {
		g := &st.Groups[i]
		g.Name = strings.ToLower(strings.TrimSpace(g.Name))
		p := fmt.Sprintf("groups[%d]", i)
		if !groupNameRe.MatchString(g.Name) {
			addErr(p+".name", "invalid group name (use lowercase letters, digits, - or _)")
			continue
		}
		if _, dup := groupSet[g.Name]; dup {
			addErr(p+".name", fmt.Sprintf("duplicate group %q", g.Name))
			continue
		}
		groupSet[g.Name] = struct{}{}
	}

	// Networks
	netMap := make(map[string]netip.Prefix, len(st.Networks))
	netByID := make(map[string]*model.Network, len(st.Networks))
	ifaceSeen := make(map[string]struct{}, len(st.Networks))
	var parsedPrefixes []struct {
		id     string
		prefix netip.Prefix
	}

	for i := range st.Networks {
		n := &st.Networks[i]
		p := fmt.Sprintf("networks[%d]", i)
		n.ID = strings.TrimSpace(n.ID)
		n.Interface = strings.TrimSpace(n.Interface)
		if n.ID == "" {
			addErr(p+".id", "network id is required")
		} else if _, dup := netByID[n.ID]; dup {
			addErr(p+".id", fmt.Sprintf("duplicate network id %q", n.ID))
		} else {
			netByID[n.ID] = n
		}
		if n.Interface == "" {
			addErr(p+".interface", "interface is required")
		} else {
			if _, dup := ifaceSeen[n.Interface]; dup {
				addErr(p+".interface", fmt.Sprintf("duplicate interface %q", n.Interface))
			}
			ifaceSeen[n.Interface] = struct{}{}
		}

		// IPv4 validation
		if n.IPv4CIDR != "" {
			pfx, err := netip.ParsePrefix(n.IPv4CIDR)
			if err != nil || !pfx.Addr().Is4() {
				addErr(p+".ipv4_cidr", "must be a valid IPv4 CIDR")
			} else {
				pfx = pfx.Masked()
				n.IPv4CIDR = pfx.String()
				for _, prev := range parsedPrefixes {
					if prev.prefix.Overlaps(pfx) {
						addErr(p+".ipv4_cidr", fmt.Sprintf("overlaps with network %q (%s)", prev.id, prev.prefix))
					}
				}
				parsedPrefixes = append(parsedPrefixes, struct {
					id     string
					prefix netip.Prefix
				}{id: n.ID, prefix: pfx})
				netMap[n.ID] = pfx

				if n.IPv4Gateway != "" {
					gw, err := netip.ParseAddr(n.IPv4Gateway)
					if err != nil || !gw.Is4() || !pfx.Contains(gw) {
						addErr(p+".ipv4_gateway", "must be a valid IPv4 address within ipv4_cidr")
					}
				}

				// Pools
				type poolRange struct {
					name       string
					start, end netip.Addr
				}
				var ranges []poolRange
				for j := range n.DHCPv4Pools {
					pool := &n.DHCPv4Pools[j]
					pp := fmt.Sprintf("%s.dhcpv4_pools[%d]", p, j)
					if pool.ClientClass == "" {
						pool.ClientClass = "any"
					}
					if pool.ClientClass != "any" && pool.ClientClass != "known" && pool.ClientClass != "unknown" {
						if strings.HasPrefix(pool.ClientClass, "tag:") {
							tag := strings.TrimPrefix(pool.ClientClass, "tag:")
							if _, ok := groupSet[tag]; !ok {
								addErr(pp+".client_class", fmt.Sprintf("unknown group %q in tag filter", tag))
							}
						} else {
							addErr(pp+".client_class", "must be one of any, known, unknown, or tag:<group>")
						}
					}
					start, err1 := netip.ParseAddr(pool.Start)
					end, err2 := netip.ParseAddr(pool.End)
					if err1 != nil || !start.Is4() || !pfx.Contains(start) {
						addErr(pp+".start", "must be a valid IPv4 address inside network CIDR")
						continue
					}
					if err2 != nil || !end.Is4() || !pfx.Contains(end) {
						addErr(pp+".end", "must be a valid IPv4 address inside network CIDR")
						continue
					}
					if start.Compare(end) > 0 {
						addErr(pp, "pool start must be <= pool end")
						continue
					}
					for _, prev := range ranges {
						if start.Compare(prev.end) <= 0 && end.Compare(prev.start) >= 0 {
							addErr(pp, fmt.Sprintf("overlaps with pool %q", prev.name))
						}
					}
					ranges = append(ranges, poolRange{name: pool.Name, start: start, end: end})
				}
			}
		}

		// IPv6 validation
		if n.IPv6Mode == "" {
			n.IPv6Mode = "disabled"
		}
		switch n.IPv6Mode {
		case "disabled", "pd-auto", "static":
		default:
			addErr(p+".ipv6_mode", "must be one of disabled, pd-auto, static")
		}
		if n.IPv6Mode == "static" {
			pfx6, err := netip.ParsePrefix(n.IPv6Prefix)
			if err != nil || !pfx6.Addr().Is6() || pfx6.Bits() > 64 {
				addErr(p+".ipv6_prefix", "static ipv6_mode requires a valid IPv6 prefix (<= /64)")
			}
		}
		if n.DHCPv6Enabled && (n.DHCPv6PoolStart != "" || n.DHCPv6PoolEnd != "") {
			s6, err1 := parseIPv6OffsetOrAddr(n.DHCPv6PoolStart)
			e6, err2 := parseIPv6OffsetOrAddr(n.DHCPv6PoolEnd)
			if err1 != nil {
				addErr(p+".dhcpv6_pool_start", err1.Error())
			} else if isReservedLowIPv6IID(s6) {
				addErr(p+".dhcpv6_pool_start", "must not include reserved low interface IDs (:: or ::1)")
			}
			if err2 != nil {
				addErr(p+".dhcpv6_pool_end", err2.Error())
			}
			if err1 == nil && err2 == nil && s6 > e6 {
				addErr(p+".dhcpv6_pool_start", "dhcpv6 pool start must be <= pool end")
			}
		}
	}

	// Devices
	devIDs := make(map[string]struct{}, len(st.Devices))
	hostnames := make(map[string]string, len(st.Devices))
	macOwners := make(map[string]string)
	ip4Owners := make(map[string]string)
	ip6Owners := make(map[string]string)

	for i := range st.Devices {
		d := &st.Devices[i]
		p := fmt.Sprintf("devices[%d]", i)
		d.ID = strings.TrimSpace(d.ID)
		d.Hostname = strings.ToLower(strings.TrimSpace(d.Hostname))
		if d.ID == "" {
			addErr(p+".id", "device id is required")
		} else if _, dup := devIDs[d.ID]; dup {
			addErr(p+".id", fmt.Sprintf("duplicate device id %q", d.ID))
		} else {
			devIDs[d.ID] = struct{}{}
		}
		if !hostnameRe.MatchString(d.Hostname) {
			addErr(p+".hostname", fmt.Sprintf("invalid hostname %q (must be a valid DNS label)", d.Hostname))
		} else if prev, dup := hostnames[d.Hostname]; dup {
			addErr(p+".hostname", fmt.Sprintf("hostname %q already used by device %q", d.Hostname, prev))
		} else {
			hostnames[d.Hostname] = d.ID
		}

		for j, rawAlias := range d.Aliases {
			alias := strings.ToLower(strings.TrimSpace(rawAlias))
			d.Aliases[j] = alias
			if !hostnameRe.MatchString(alias) {
				addErr(fmt.Sprintf("%s.aliases[%d]", p, j), fmt.Sprintf("invalid alias %q", alias))
			} else if prev, dup := hostnames[alias]; dup && prev != d.ID {
				addErr(fmt.Sprintf("%s.aliases[%d]", p, j), fmt.Sprintf("alias %q conflicts with device %q", alias, prev))
			} else {
				hostnames[alias] = d.ID
			}
		}

		if len(d.MACs) == 0 {
			addErr(p+".macs", "at least one MAC address is required")
		}
		seenLocalMAC := make(map[string]struct{}, len(d.MACs))
		for j, rawMAC := range d.MACs {
			hw, err := net.ParseMAC(strings.TrimSpace(rawMAC))
			if err != nil || len(hw) != 6 {
				addErr(fmt.Sprintf("%s.macs[%d]", p, j), fmt.Sprintf("invalid MAC address %q", rawMAC))
				continue
			}
			norm := strings.ToLower(hw.String())
			d.MACs[j] = norm
			if _, dup := seenLocalMAC[norm]; dup {
				addErr(fmt.Sprintf("%s.macs[%d]", p, j), fmt.Sprintf("duplicate MAC %q on same device", norm))
				continue
			}
			seenLocalMAC[norm] = struct{}{}
			if prev, dup := macOwners[norm]; dup {
				addErr(fmt.Sprintf("%s.macs[%d]", p, j), fmt.Sprintf("MAC %q already assigned to device %q", norm, prev))
			} else {
				macOwners[norm] = d.Hostname
			}
		}

		for j, g := range d.Groups {
			norm := strings.ToLower(strings.TrimSpace(g))
			d.Groups[j] = norm
			if _, ok := groupSet[norm]; !ok {
				addErr(fmt.Sprintf("%s.groups[%d]", p, j), fmt.Sprintf("unknown group %q", norm))
			}
		}

		if d.DNSPolicy.BlockingMode == "" {
			d.DNSPolicy.BlockingMode = "inherit"
		}
		switch d.DNSPolicy.BlockingMode {
		case "inherit", "enabled", "disabled":
		default:
			addErr(p+".dns_policy.blocking_mode", "must be inherit, enabled, or disabled")
		}

		for j := range d.Reservations {
			r := &d.Reservations[j]
			rp := fmt.Sprintf("%s.reservations[%d]", p, j)
			if _, ok := netByID[r.NetworkID]; !ok {
				addErr(rp+".network_id", fmt.Sprintf("references unknown network %q", r.NetworkID))
				continue
			}
			if r.IPv4 != "" {
				ip, err := netip.ParseAddr(strings.TrimSpace(r.IPv4))
				if err != nil || !ip.Is4() {
					addErr(rp+".ipv4", fmt.Sprintf("invalid IPv4 address %q", r.IPv4))
				} else {
					r.IPv4 = ip.String()
					if pfx, hasPfx := netMap[r.NetworkID]; hasPfx && !pfx.Contains(ip) {
						addErr(rp+".ipv4", fmt.Sprintf("IPv4 %s is outside network %q (%s)", ip, r.NetworkID, pfx))
					}
					if prev, dup := ip4Owners[r.IPv4]; dup {
						addErr(rp+".ipv4", fmt.Sprintf("IPv4 %s already reserved by %q", r.IPv4, prev))
					} else {
						ip4Owners[r.IPv4] = d.Hostname
					}
				}
			}
			if r.IPv6InterfaceID != "" {
				iid, err := parseIPv6OffsetOrAddr(r.IPv6InterfaceID)
				if err != nil {
					addErr(rp+".ipv6_interface_id", err.Error())
				} else if isReservedLowIPv6IID(iid) {
					addErr(rp+".ipv6_interface_id", "must not use reserved interface ID :: or ::1")
				} else {
					key := fmt.Sprintf("%s/%x", r.NetworkID, iid)
					if prev, dup := ip6Owners[key]; dup {
						addErr(rp+".ipv6_interface_id", fmt.Sprintf("IPv6 interface ID already reserved by %q", prev))
					} else {
						ip6Owners[key] = d.Hostname
					}
				}
			}
		}
	}

	// DNS validation
	validateDNS(&st.DNS, addErr)

	// Topology validation (unique IDs, valid parent refs, acyclic)
	validateTopology(&st.Topology, devIDs, addErr)

	// Alerts validation
	validateAlerts(&st.Alerts, addErr)

	// Reconcile policy validation
	validateReconcile(&st.Reconcile, addErr)

	return errs
}

func validateAlerts(a *model.AlertsConfig, addErr func(path, msg string)) {
	if a.CooldownSec < 0 {
		addErr("alerts.cooldown_sec", "must be >= 0")
	}
	if a.WANLatencyWarnMs < 0 {
		addErr("alerts.wan_latency_warn_ms", "must be >= 0")
	}
	if a.DHCPPoolWarnPct < 0 || a.DHCPPoolWarnPct > 100 {
		addErr("alerts.dhcp_pool_warn_pct", "must be between 0 and 100")
	}
	if a.DBQuotaWarnMB < 0 {
		addErr("alerts.db_quota_warn_mb", "must be >= 0")
	}
}

func validateReconcile(rc *model.ReconcileConfig, addErr func(path, msg string)) {
	if rc.DefaultAction == "" {
		rc.DefaultAction = model.ReconcileActionRequireApproval
	}
	switch rc.DefaultAction {
	case model.ReconcileActionRequireApproval, model.ReconcileActionAutoApply:
	default:
		addErr("reconcile.default_action", "must be require_approval or auto_apply")
	}
	if rc.MinAutoApplyConfidence < 0 || rc.MinAutoApplyConfidence > 1 {
		addErr("reconcile.min_auto_apply_confidence", "must be between 0.0 and 1.0")
	}
	if rc.IntervalSec < 0 || rc.IntervalSec > 86400 {
		addErr("reconcile.interval_sec", "must be between 0 and 86400")
	}
	for kind, action := range rc.KindPolicies {
		switch action {
		case model.ReconcileActionRequireApproval, model.ReconcileActionAutoApply:
		default:
			addErr("reconcile.kind_policies."+kind, "must be require_approval or auto_apply")
		}
	}
}

func validateDNS(d *model.DNSConfig, addErr func(path, msg string)) {
	if d.Port == 0 {
		d.Port = 53
	}
	if d.Port < 1 || d.Port > 65535 {
		addErr("dns.port", "must be between 1 and 65535")
	}
	if d.DoTPort == 0 {
		d.DoTPort = 853
	}
	if d.DoTPort < 1 || d.DoTPort > 65535 {
		addErr("dns.dot_port", "must be between 1 and 65535")
	}
	d.DoHPath = strings.TrimSpace(d.DoHPath)
	if d.DoHPath == "" {
		d.DoHPath = "/dns-query"
	}
	if err := validateDoHPath(d.DoHPath); err != nil {
		addErr("dns.doh_path", err.Error())
	}
	if d.UpstreamMode == "" {
		d.UpstreamMode = "parallel"
	}
	switch d.UpstreamMode {
	case "parallel", "fastest", "round-robin":
	default:
		addErr("dns.upstream_mode", "must be parallel, fastest, or round-robin")
	}
	if d.BlockingMode == "" {
		d.BlockingMode = "nxdomain"
	}
	switch d.BlockingMode {
	case "nxdomain", "null-ip", "refused":
	default:
		addErr("dns.blocking_mode", "must be nxdomain, null-ip, or refused")
	}
	if d.TLS.Mode == "" {
		d.TLS.Mode = "self-signed"
	}
	switch d.TLS.Mode {
	case "self-signed", "file", "acme":
	default:
		addErr("dns.tls.mode", "must be self-signed, file, or acme")
	}
	if d.TLS.Mode == "file" && (strings.TrimSpace(d.TLS.CertFile) == "" || strings.TrimSpace(d.TLS.KeyFile) == "") {
		addErr("dns.tls", "file mode requires both cert_file and key_file")
	}

	for i, u := range d.Upstreams {
		if err := validateUpstreamSpec(u); err != nil {
			addErr(fmt.Sprintf("dns.upstreams[%d]", i), err.Error())
		}
	}
	for i, u := range d.FallbackUpstreams {
		if err := validateUpstreamSpec(u); err != nil {
			addErr(fmt.Sprintf("dns.fallback_upstreams[%d]", i), err.Error())
		}
	}

	recIDs := make(map[string]struct{}, len(d.CustomRecords))
	for i := range d.CustomRecords {
		r := &d.CustomRecords[i]
		p := fmt.Sprintf("dns.custom_records[%d]", i)
		r.ID = strings.TrimSpace(r.ID)
		if r.ID == "" {
			addErr(p+".id", "dns record id is required")
		} else if _, dup := recIDs[r.ID]; dup {
			addErr(p+".id", fmt.Sprintf("duplicate dns record id %q", r.ID))
		} else {
			recIDs[r.ID] = struct{}{}
		}
		r.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Domain)), ".")
		r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
		if r.Domain == "" || !dnsNameRe.MatchString(r.Domain) {
			addErr(p+".domain", fmt.Sprintf("invalid domain %q", r.Domain))
		}
		switch r.Type {
		case "A":
			if ip, err := netip.ParseAddr(r.Value); err != nil || !ip.Is4() {
				addErr(p+".value", "A record requires a valid IPv4 address")
			}
		case "AAAA":
			if ip, err := netip.ParseAddr(r.Value); err != nil || !ip.Is6() {
				addErr(p+".value", "AAAA record requires a valid IPv6 address")
			}
		case "CNAME", "TXT", "SRV", "MX":
			if strings.TrimSpace(r.Value) == "" {
				addErr(p+".value", "record value is required")
			}
		default:
			addErr(p+".type", fmt.Sprintf("unsupported record type %q", r.Type))
		}
	}

	blIDs := make(map[string]struct{}, len(d.Blocklists))
	for i := range d.Blocklists {
		b := &d.Blocklists[i]
		p := fmt.Sprintf("dns.blocklists[%d]", i)
		b.ID = strings.TrimSpace(b.ID)
		if b.ID == "" {
			addErr(p+".id", "blocklist id is required")
		} else if _, dup := blIDs[b.ID]; dup {
			addErr(p+".id", fmt.Sprintf("duplicate blocklist id %q", b.ID))
		} else {
			blIDs[b.ID] = struct{}{}
		}
		b.URL = strings.TrimSpace(b.URL)
		if err := validateBlocklistURL(b.URL); err != nil {
			addErr(p+".url", err.Error())
		}
		if b.RefreshIntervalHours < 0 {
			addErr(p+".refresh_interval_hours", "must be >= 0")
		}
	}
}

func validateBlocklistURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("blocklist url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid blocklist url %q: %v", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if strings.TrimSpace(u.Host) == "" {
			return fmt.Errorf("blocklist url %q must include a host", raw)
		}
	case "file":
		if strings.TrimSpace(u.Path) == "" {
			return fmt.Errorf("file blocklist url %q must include a path", raw)
		}
	default:
		return fmt.Errorf("blocklist url %q must use http, https, or file scheme", raw)
	}
	return nil
}

func validateDoHPath(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("must start with '/'")
	}
	if p == "/" {
		return fmt.Errorf("must not be '/'")
	}
	if strings.IndexFunc(p, unicode.IsSpace) >= 0 {
		return fmt.Errorf("must not contain whitespace")
	}
	if strings.ContainsAny(p, "{}") {
		return fmt.Errorf("must not contain ServeMux wildcard characters '{' or '}'")
	}
	if p == "/api" || strings.HasPrefix(p, "/api/") {
		return fmt.Errorf("must not collide with reserved /api/ path")
	}
	if p == "/metrics" || strings.HasPrefix(p, "/metrics/") {
		return fmt.Errorf("must not collide with reserved /metrics path")
	}
	if p == "/.well-known" || strings.HasPrefix(p, "/.well-known/") {
		return fmt.Errorf("must not collide with reserved /.well-known/ path")
	}
	return nil
}

func validateUpstreamSpec(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("empty upstream")
	}
	for _, prefix := range []string{"https://", "tls://", "sdns://", "udp://", "tcp://"} {
		if strings.HasPrefix(s, prefix) {
			if len(s) <= len(prefix) {
				return fmt.Errorf("incomplete upstream %q", s)
			}
			return nil
		}
	}
	// Bare IP or host:port
	if _, err := netip.ParseAddr(s); err == nil {
		return nil
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return nil
	}
	return fmt.Errorf("invalid upstream address %q", s)
}

func validateTopology(t *model.TopologyConfig, devIDs map[string]struct{}, addErr func(path, msg string)) {
	nodeIDs := make(map[string]string, len(t.InfraNodes)) // id -> parentID
	for i := range t.InfraNodes {
		n := &t.InfraNodes[i]
		p := fmt.Sprintf("topology.infra_nodes[%d]", i)
		n.ID = strings.TrimSpace(n.ID)
		n.ParentNodeID = strings.TrimSpace(n.ParentNodeID)
		if n.ID == "" {
			addErr(p+".id", "infra node id is required")
			continue
		}
		if _, dup := nodeIDs[n.ID]; dup {
			addErr(p+".id", fmt.Sprintf("duplicate infra node id %q", n.ID))
			continue
		}
		nodeIDs[n.ID] = n.ParentNodeID
	}
	for i, n := range t.InfraNodes {
		p := fmt.Sprintf("topology.infra_nodes[%d]", i)
		if n.ParentNodeID != "" && n.ParentNodeID != "router" {
			if _, ok := nodeIDs[n.ParentNodeID]; !ok {
				addErr(p+".parent_node_id", fmt.Sprintf("references unknown infra node %q", n.ParentNodeID))
				continue
			}
		}
		// Cycle detection
		visited := map[string]bool{n.ID: true}
		cur := n.ParentNodeID
		for cur != "" && cur != "router" {
			if visited[cur] {
				addErr(p+".parent_node_id", "cycle detected in infra_nodes parent hierarchy")
				break
			}
			visited[cur] = true
			cur = nodeIDs[cur]
		}
	}
	for i, link := range t.DeviceLinks {
		p := fmt.Sprintf("topology.device_links[%d]", i)
		if _, ok := devIDs[link.DeviceID]; !ok {
			addErr(p+".device_id", fmt.Sprintf("references unknown device %q", link.DeviceID))
		}
		if link.InfraNodeID != "router" {
			if _, ok := nodeIDs[link.InfraNodeID]; !ok {
				addErr(p+".infra_node_id", fmt.Sprintf("references unknown infra node %q", link.InfraNodeID))
			}
		}
	}
}

func parseIPv6OffsetOrAddr(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty IPv6 interface ID")
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() {
		return 0, fmt.Errorf("invalid IPv6 address/interface ID %q (use e.g. '::1000')", s)
	}
	b := addr.As16()
	var iid uint64
	for i := 8; i < 16; i++ {
		iid = (iid << 8) | uint64(b[i])
	}
	return iid, nil
}

func isReservedLowIPv6IID(iid uint64) bool {
	return iid == 0 || iid == 1
}
