package dns

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	mdns "github.com/miekg/dns"

	"github.com/elee1766/shepherd/pkg/model"
)

// LocalZone serves authoritative local DNS records derived from:
// - Known devices (static IPv4 reservations, IPv6 prefix+IID, aliases)
// - Active DHCPv4/DHCPv6 leases
// - Observed SLAAC/NDP global IPv6 addresses
// - Router hostname (e.g., jelly / jelly.a)
// - Custom static and wildcard DNS records (*.dev.gfx, external hosts, etc.)
// - Automatic PTR reverse lookups for all local IPv4 & IPv6 addresses
type LocalZone struct {
	mu           sync.RWMutex
	localDomain  string
	serveBare    bool
	aRecords     map[string][]net.IP
	aaaaRecords  map[string][]net.IP
	ptrRecords   map[string]string
	customExact  map[string][]model.DNSRecord // fqdn(no dot) -> records
	customWild   map[string][]model.DNSRecord // suffix without "*." -> records
	ipToClient   map[string]ClientContext
}

// LocalZoneInput aggregates all sources used to rebuild the authoritative local zone.
type LocalZoneInput struct {
	State        *model.DesiredState
	Leases       []model.Lease
	ActivePrefix map[string]netip.Prefix // networkID -> active IPv6 /64 prefix
	ObservedIPv6 map[string][]string     // deviceID -> observed SLAAC global IPv6 addresses
}

func BuildLocalZone(in LocalZoneInput) *LocalZone {
	z := &LocalZone{
		aRecords:    make(map[string][]net.IP),
		aaaaRecords: make(map[string][]net.IP),
		ptrRecords:  make(map[string]string),
		customExact: make(map[string][]model.DNSRecord),
		customWild:  make(map[string][]model.DNSRecord),
		ipToClient:  make(map[string]ClientContext),
	}
	if in.State == nil {
		return z
	}
	st := in.State
	z.localDomain = strings.Trim(strings.ToLower(st.System.LocalDomain), ".")
	z.serveBare = st.System.ServeBareHostnames

	addHost := func(name string, ip4s []net.IP, ip6s []net.IP, primaryPTR bool) {
		name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
		if name == "" {
			return
		}
		fqdn := name
		if z.localDomain != "" && !strings.Contains(name, ".") {
			fqdn = name + "." + z.localDomain
		}
		names := []string{fqdn}
		if z.serveBare && !strings.Contains(name, ".") && fqdn != name {
			names = append(names, name)
		}
		for _, n := range names {
			for _, ip := range ip4s {
				z.aRecords[n] = appendUniqueIP(z.aRecords[n], ip)
			}
			for _, ip := range ip6s {
				z.aaaaRecords[n] = appendUniqueIP(z.aaaaRecords[n], ip)
			}
		}
		if primaryPTR {
			ptrTarget := fqdn + "."
			for _, ip := range ip4s {
				if rev, err := mdns.ReverseAddr(ip.String()); err == nil {
					z.ptrRecords[strings.ToLower(rev)] = ptrTarget
				}
			}
			for _, ip := range ip6s {
				if rev, err := mdns.ReverseAddr(ip.String()); err == nil {
					z.ptrRecords[strings.ToLower(rev)] = ptrTarget
				}
			}
		}
	}

	// 1. Router hostname (e.g. jelly / jelly.a) -> network gateways & active IPv6 ::1
	if st.System.Hostname != "" {
		var gw4, gw6 []net.IP
		for _, n := range st.Networks {
			if !n.Enabled {
				continue
			}
			if ip := net.ParseIP(n.IPv4Gateway); ip != nil && ip.To4() != nil {
				gw4 = append(gw4, ip.To4())
			}
			if pfx, ok := in.ActivePrefix[n.ID]; ok && pfx.Addr().Is6() {
				if ip6, ok := combinePrefixAndIID(pfx, "::1"); ok {
					gw6 = append(gw6, net.IP(ip6.AsSlice()))
				}
			} else if n.IPv6Prefix != "" {
				if pfx, err := netip.ParsePrefix(n.IPv6Prefix); err == nil && pfx.Addr().Is6() {
					if ip6, ok := combinePrefixAndIID(pfx, "::1"); ok {
						gw6 = append(gw6, net.IP(ip6.AsSlice()))
					}
				}
			}
		}
		addHost(st.System.Hostname, gw4, gw6, true)
	}

	// Index devices by ID and MAC for lease correlation
	devByID := make(map[string]model.Device, len(st.Devices))
	devByMAC := make(map[string]model.Device)
	for _, d := range st.Devices {
		devByID[d.ID] = d
		for _, mac := range d.MACs {
			devByMAC[strings.ToLower(mac)] = d
		}
	}

	// 2. Known devices (reservations + observed SLAAC IPv6)
	for _, d := range st.Devices {
		var ip4s, ip6s []net.IP
		for _, r := range d.Reservations {
			if r.IPv4 != "" {
				if ip := net.ParseIP(r.IPv4); ip != nil && ip.To4() != nil {
					ip4s = append(ip4s, ip.To4())
					z.ipToClient[ip.To4().String()] = ClientContext{
						IP: ip.To4().String(), DeviceID: d.ID, Hostname: d.Hostname, Groups: d.Groups,
					}
				}
			}
			if r.IPv6InterfaceID != "" {
				var pfx netip.Prefix
				if p, ok := in.ActivePrefix[r.NetworkID]; ok {
					pfx = p
				} else {
					for _, n := range st.Networks {
						if n.ID == r.NetworkID && n.IPv6Prefix != "" {
							if parsed, err := netip.ParsePrefix(n.IPv6Prefix); err == nil {
								pfx = parsed
							}
						}
					}
				}
				if pfx.IsValid() {
					if ip6, ok := combinePrefixAndIID(pfx, r.IPv6InterfaceID); ok {
						ip6s = append(ip6s, net.IP(ip6.AsSlice()))
						z.ipToClient[ip6.String()] = ClientContext{
							IP: ip6.String(), DeviceID: d.ID, Hostname: d.Hostname, Groups: d.Groups,
						}
					}
				}
			}
		}
		for _, raw6 := range in.ObservedIPv6[d.ID] {
			if ip := net.ParseIP(raw6); ip != nil && ip.To4() == nil {
				ip6s = append(ip6s, ip)
				z.ipToClient[ip.String()] = ClientContext{
					IP: ip.String(), DeviceID: d.ID, Hostname: d.Hostname, Groups: d.Groups,
				}
			}
		}
		addHost(d.Hostname, ip4s, ip6s, true)
		for _, alias := range d.Aliases {
			addHost(alias, ip4s, ip6s, false)
		}
	}

	// 3. Active DHCPv4/v6 leases
	for _, l := range in.Leases {
		if l.State != "active" {
			continue
		}
		ip := net.ParseIP(l.IP)
		if ip == nil {
			continue
		}
		dev, known := devByID[l.DeviceID]
		if !known {
			dev, known = devByMAC[strings.ToLower(l.MAC)]
		}
		hostname := l.Hostname
		if known {
			hostname = dev.Hostname
			z.ipToClient[ip.String()] = ClientContext{
				IP: ip.String(), DeviceID: dev.ID, Hostname: dev.Hostname, Groups: dev.Groups,
			}
		} else {
			z.ipToClient[ip.String()] = ClientContext{
				IP: ip.String(), Hostname: hostname,
			}
		}
		if hostname == "" {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			addHost(hostname, []net.IP{ip4}, nil, true)
			if known {
				for _, alias := range dev.Aliases {
					addHost(alias, []net.IP{ip4}, nil, false)
				}
			}
		} else {
			addHost(hostname, nil, []net.IP{ip}, true)
			if known {
				for _, alias := range dev.Aliases {
					addHost(alias, nil, []net.IP{ip}, false)
				}
			}
		}
	}

	// 4. Custom static & wildcard DNS records
	for _, rec := range st.DNS.CustomRecords {
		if !rec.Enabled {
			continue
		}
		dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rec.Domain)), ".")
		if strings.HasPrefix(dom, "*.") {
			suffix := strings.TrimPrefix(dom, "*.")
			z.customWild[suffix] = append(z.customWild[suffix], rec)
		} else {
			z.customExact[dom] = append(z.customExact[dom], rec)
		}
	}

	return z
}

// ClientForIP enriches a client IP with known device metadata if available.
func (z *LocalZone) ClientForIP(ip string) ClientContext {
	if z == nil {
		return ClientContext{IP: ip}
	}
	if c, ok := z.ipToClient[ip]; ok {
		return c
	}
	return ClientContext{IP: ip}
}

const maxLocalCNAMEHops = 8

// Resolve answers authoritative local & custom DNS queries.
// Returns (answers, authority, rcode, handled).
// - handled=true with RcodeSuccess and empty answers means NODATA for a known local name.
// - handled=true with RcodeNameError (NXDOMAIN) and synthetic SOA in authority means an
//   unmatched query within z.localDomain, preventing local-domain leakage to public upstreams.
// For A/AAAA queries that match a custom CNAME, local targets are chased up to maxLocalCNAMEHops
// with cycle detection.
func (z *LocalZone) Resolve(q mdns.Question) (answers []mdns.RR, authority []mdns.RR, rcode int, handled bool) {
	if z == nil {
		return nil, nil, 0, false
	}
	answers, authority, rcode, handled = z.resolveSingle(q)
	if !handled || (q.Qtype != mdns.TypeA && q.Qtype != mdns.TypeAAAA) {
		return answers, authority, rcode, handled
	}
	if rcode != mdns.RcodeSuccess || hasDirectRRType(answers, q.Qtype) {
		return answers, authority, rcode, handled
	}
	target := lastCNAMETarget(answers)
	if target == "" {
		return answers, authority, rcode, handled
	}

	visited := map[string]struct{}{
		strings.TrimSuffix(strings.ToLower(q.Name), "."): {},
	}
	chain := append([]mdns.RR(nil), answers...)
	for hops := 0; hops < maxLocalCNAMEHops && target != ""; hops++ {
		normTarget := strings.TrimSuffix(strings.ToLower(target), ".")
		if normTarget == "" {
			break
		}
		if _, seen := visited[normTarget]; seen {
			break
		}
		visited[normTarget] = struct{}{}

		nextAns, nextAuth, nextRcode, nextHandled := z.resolveSingle(mdns.Question{
			Name:   mdns.Fqdn(target),
			Qtype:  q.Qtype,
			Qclass: q.Qclass,
		})
		if !nextHandled {
			break
		}
		chain = append(chain, nextAns...)
		authority = nextAuth
		rcode = nextRcode
		if nextRcode != mdns.RcodeSuccess || hasDirectRRType(nextAns, q.Qtype) {
			break
		}
		target = lastCNAMETarget(nextAns)
	}
	return chain, authority, rcode, true
}

// NeedsUpstreamCNAMEChase returns the external CNAME target FQDN when Resolve returned a local
// CNAME chain for an A/AAAA query whose final target is not defined in the local zone and not a cycle.
func (z *LocalZone) NeedsUpstreamCNAMEChase(q mdns.Question, answers []mdns.RR, rcode int) (string, bool) {
	if z == nil || (q.Qtype != mdns.TypeA && q.Qtype != mdns.TypeAAAA) {
		return "", false
	}
	if rcode != mdns.RcodeSuccess || len(answers) == 0 || hasDirectRRType(answers, q.Qtype) {
		return "", false
	}
	target := lastCNAMETarget(answers)
	if target == "" {
		return "", false
	}
	normTarget := strings.TrimSuffix(strings.ToLower(target), ".")
	if normTarget == "" || normTarget == strings.TrimSuffix(strings.ToLower(q.Name), ".") {
		return "", false
	}
	for _, rr := range answers {
		if strings.TrimSuffix(strings.ToLower(rr.Header().Name), ".") == normTarget {
			return "", false
		}
	}
	_, _, _, handled := z.resolveSingle(mdns.Question{
		Name:   mdns.Fqdn(target),
		Qtype:  q.Qtype,
		Qclass: q.Qclass,
	})
	if handled {
		return "", false
	}
	return mdns.Fqdn(target), true
}

func hasDirectRRType(rrs []mdns.RR, qtype uint16) bool {
	for _, rr := range rrs {
		if rr.Header().Rrtype == qtype {
			return true
		}
	}
	return false
}

func lastCNAMETarget(rrs []mdns.RR) string {
	for i := len(rrs) - 1; i >= 0; i-- {
		if cn, ok := rrs[i].(*mdns.CNAME); ok {
			return cn.Target
		}
	}
	return ""
}

func (z *LocalZone) resolveSingle(q mdns.Question) (answers []mdns.RR, authority []mdns.RR, rcode int, handled bool) {
	qname := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	hdrName := q.Name

	// 1. PTR reverse lookup
	if q.Qtype == mdns.TypePTR {
		if target, ok := z.ptrRecords[strings.ToLower(q.Name)]; ok {
			return []mdns.RR{
				&mdns.PTR{
					Hdr: mdns.RR_Header{Name: hdrName, Rrtype: mdns.TypePTR, Class: mdns.ClassINET, Ttl: 60},
					Ptr: target,
				},
			}, nil, mdns.RcodeSuccess, true
		}
		if z.isLocalDomain(qname) {
			return nil, []mdns.RR{z.syntheticSOA()}, mdns.RcodeNameError, true
		}
		return nil, nil, 0, false
	}

	// 2. Exact custom records take precedence (lets user explicitly override anything)
	if recs, ok := z.customExact[qname]; ok {
		rrs := buildCustomRRs(hdrName, q.Qtype, recs)
		var ns []mdns.RR
		if len(rrs) == 0 && z.isLocalDomain(qname) {
			ns = []mdns.RR{z.syntheticSOA()}
		}
		return rrs, ns, mdns.RcodeSuccess, true
	}

	// 3. Device / lease / router local records
	ip4s, has4 := z.aRecords[qname]
	ip6s, has6 := z.aaaaRecords[qname]
	if has4 || has6 {
		var rrs []mdns.RR
		switch q.Qtype {
		case mdns.TypeA:
			for _, ip := range ip4s {
				rrs = append(rrs, &mdns.A{
					Hdr: mdns.RR_Header{Name: hdrName, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
					A:   ip,
				})
			}
		case mdns.TypeAAAA:
			for _, ip := range ip6s {
				rrs = append(rrs, &mdns.AAAA{
					Hdr:  mdns.RR_Header{Name: hdrName, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 60},
					AAAA: ip,
				})
			}
		}
		var ns []mdns.RR
		if len(rrs) == 0 && z.isLocalDomain(qname) {
			ns = []mdns.RR{z.syntheticSOA()}
		}
		return rrs, ns, mdns.RcodeSuccess, true
	}

	// 4. Wildcard custom records (longest suffix match, e.g. app.dev.gfx -> *.dev.gfx)
	cur := qname
	for {
		dot := strings.IndexByte(cur, '.')
		if dot == -1 {
			break
		}
		cur = cur[dot+1:]
		if recs, ok := z.customWild[cur]; ok {
			rrs := buildCustomRRs(hdrName, q.Qtype, recs)
			var ns []mdns.RR
			if len(rrs) == 0 && z.isLocalDomain(qname) {
				ns = []mdns.RR{z.syntheticSOA()}
			}
			return rrs, ns, mdns.RcodeSuccess, true
		}
	}

	// 5. Authoritative local domain NXDOMAIN (never leak <anything>.<localDomain> or <localDomain> upstream)
	if z.isLocalDomain(qname) {
		return nil, []mdns.RR{z.syntheticSOA()}, mdns.RcodeNameError, true
	}

	return nil, nil, 0, false
}

func (z *LocalZone) isLocalDomain(qname string) bool {
	if z == nil || z.localDomain == "" {
		return false
	}
	return qname == z.localDomain || strings.HasSuffix(qname, "."+z.localDomain)
}

func (z *LocalZone) syntheticSOA() *mdns.SOA {
	zone := mdns.Fqdn(z.localDomain)
	return &mdns.SOA{
		Hdr: mdns.RR_Header{
			Name:   zone,
			Rrtype: mdns.TypeSOA,
			Class:  mdns.ClassINET,
			Ttl:    60,
		},
		Ns:      "ns." + zone,
		Mbox:    "hostmaster." + zone,
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  60,
	}
}

func buildCustomRRs(hdrName string, qtype uint16, recs []model.DNSRecord) []mdns.RR {
	var out []mdns.RR
	for _, r := range recs {
		ttl := uint32(r.TTL)
		if ttl == 0 {
			ttl = 60
		}
		switch strings.ToUpper(r.Type) {
		case "A":
			if qtype == mdns.TypeA {
				if ip := net.ParseIP(r.Value); ip != nil && ip.To4() != nil {
					out = append(out, &mdns.A{
						Hdr: mdns.RR_Header{Name: hdrName, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: ttl},
						A:   ip.To4(),
					})
				}
			}
		case "AAAA":
			if qtype == mdns.TypeAAAA {
				if ip := net.ParseIP(r.Value); ip != nil && ip.To4() == nil {
					out = append(out, &mdns.AAAA{
						Hdr:  mdns.RR_Header{Name: hdrName, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: ttl},
						AAAA: ip,
					})
				}
			}
		case "CNAME":
			if qtype == mdns.TypeCNAME || qtype == mdns.TypeA || qtype == mdns.TypeAAAA {
				out = append(out, &mdns.CNAME{
					Hdr:    mdns.RR_Header{Name: hdrName, Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: ttl},
					Target: mdns.Fqdn(r.Value),
				})
			}
		case "TXT":
			if qtype == mdns.TypeTXT {
				out = append(out, &mdns.TXT{
					Hdr: mdns.RR_Header{Name: hdrName, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: ttl},
					Txt: []string{r.Value},
				})
			}
		case "MX":
			if qtype == mdns.TypeMX {
				out = append(out, &mdns.MX{
					Hdr:        mdns.RR_Header{Name: hdrName, Rrtype: mdns.TypeMX, Class: mdns.ClassINET, Ttl: ttl},
					Preference: 10,
					Mx:         mdns.Fqdn(r.Value),
				})
			}
		case "SRV":
			if qtype == mdns.TypeSRV {
				if rr, err := mdns.NewRR(fmt.Sprintf("%s %d IN SRV %s", hdrName, ttl, r.Value)); err == nil {
					out = append(out, rr)
				}
			}
		}
	}
	return out
}

func appendUniqueIP(list []net.IP, ip net.IP) []net.IP {
	for _, existing := range list {
		if existing.Equal(ip) {
			return list
		}
	}
	return append(list, ip)
}

func combinePrefixAndIID(pfx netip.Prefix, iidStr string) (netip.Addr, bool) {
	iidAddr, err := netip.ParseAddr(strings.TrimSpace(iidStr))
	if err != nil || !iidAddr.Is6() || !pfx.Addr().Is6() {
		return netip.Addr{}, false
	}
	pBytes := pfx.Masked().Addr().As16()
	iBytes := iidAddr.As16()
	var combined [16]byte
	copy(combined[:8], pBytes[:8])
	copy(combined[8:], iBytes[8:])
	return netip.AddrFrom16(combined), true
}
