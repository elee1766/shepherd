package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/elee1766/shepherd/pkg/model"
)

// --- Kea DHCPv4 ---

type kea4Root struct {
	Dhcp4 *kea4Config `json:"Dhcp4"`
}

type kea4Config struct {
	ValidLifetime    int               `json:"valid-lifetime"`
	MaxValidLifetime int               `json:"max-valid-lifetime"`
	Authoritative    *bool             `json:"authoritative"`
	InterfacesConfig keaInterfacesCfg  `json:"interfaces-config"`
	OptionData       []keaOptionData   `json:"option-data"`
	ClientClasses    []keaClientClass  `json:"client-classes"`
	Subnet4          []kea4Subnet      `json:"subnet4"`
}

type keaInterfacesCfg struct {
	Interfaces []string `json:"interfaces"`
}

type keaOptionData struct {
	Name string `json:"name"`
	Code int    `json:"code"`
	Data string `json:"data"`
}

type keaClientClass struct {
	Name string `json:"name"`
	Test string `json:"test"`
}

type kea4Subnet struct {
	ID               int               `json:"id"`
	Subnet           string            `json:"subnet"`
	Interface        string            `json:"interface"`
	ValidLifetime    int               `json:"valid-lifetime"`
	MaxValidLifetime int               `json:"max-valid-lifetime"`
	Authoritative    *bool             `json:"authoritative"`
	OptionData       []keaOptionData   `json:"option-data"`
	Pools            []keaPool         `json:"pools"`
	Reservations     []kea4Reservation `json:"reservations"`
}

type keaPool struct {
	Pool                      string   `json:"pool"`
	ClientClass               string   `json:"client-class"`
	ClientClasses             []string `json:"client-classes"`
	EvaluateAdditionalClasses []string `json:"evaluate-additional-classes"`
}

type kea4Reservation struct {
	HWAddress string `json:"hw-address"`
	ClientID  string `json:"client-id"`
	IPAddress string `json:"ip-address"`
	Hostname  string `json:"hostname"`
}

// --- Kea DHCPv6 ---

type kea6Root struct {
	Dhcp6 *kea6Config `json:"Dhcp6"`
}

type kea6Config struct {
	ValidLifetime    int              `json:"valid-lifetime"`
	MaxValidLifetime int              `json:"max-valid-lifetime"`
	InterfacesConfig keaInterfacesCfg `json:"interfaces-config"`
	OptionData       []keaOptionData  `json:"option-data"`
	Subnet6          []kea6Subnet     `json:"subnet6"`
}

type kea6Subnet struct {
	ID           int               `json:"id"`
	Subnet       string            `json:"subnet"`
	Interface    string            `json:"interface"`
	OptionData   []keaOptionData   `json:"option-data"`
	Pools        []keaPool         `json:"pools"`
	Reservations []kea6Reservation `json:"reservations"`
}

type kea6Reservation struct {
	HWAddress   string   `json:"hw-address"`
	DUID        string   `json:"duid"`
	IPAddresses []string `json:"ip-addresses"`
	Hostname    string   `json:"hostname"`
}

var dhcp4OptionNameToCode = map[string]uint8{
	"subnet-mask":             1,
	"routers":                 3,
	"domain-name-servers":     6,
	"host-name":               12,
	"domain-name":             15,
	"interface-mtu":           26,
	"broadcast-address":       28,
	"static-routes":           33,
	"ntp-servers":             42,
	"tftp-server-name":        66,
	"boot-file-name":          67,
	"domain-search":           119,
	"classless-static-route":  121,
}

func (b *importBuilder) parseKea4(raw []byte) error {
	cleaned := stripJSONComments(raw)
	var root kea4Root
	if err := json.Unmarshal(cleaned, &root); err != nil {
		return err
	}
	if root.Dhcp4 == nil {
		return fmt.Errorf("missing top-level Dhcp4 object")
	}
	cfg := root.Dhcp4

	classExprs := make(map[string]string, len(cfg.ClientClasses))
	for _, cc := range cfg.ClientClasses {
		classExprs[cc.Name] = cc.Test
	}

	globalAuth := false
	if cfg.Authoritative != nil {
		globalAuth = *cfg.Authoritative
	}

	// Check global domain-name option
	for _, opt := range cfg.OptionData {
		if strings.EqualFold(opt.Name, "domain-name") || opt.Code == 15 {
			if dom := strings.Trim(strings.ToLower(strings.TrimSpace(opt.Data)), "."); dom != "" {
				b.state.System.LocalDomain = dom
			}
		}
	}

	for subIdx, sub := range cfg.Subnet4 {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(sub.Subnet))
		if err != nil || !pfx.Addr().Is4() {
			b.warn("kea-dhcp4 subnet4[%d]: invalid IPv4 CIDR %q, skipping", subIdx, sub.Subnet)
			continue
		}
		pfx = pfx.Masked()

		iface := normalizeKeaInterface(sub.Interface)
		if iface == "" && subIdx < len(cfg.InterfacesConfig.Interfaces) {
			iface = normalizeKeaInterface(cfg.InterfacesConfig.Interfaces[subIdx])
		}
		if iface == "" {
			iface = fmt.Sprintf("lan%d", subIdx+1)
		}

		netCfg := b.ensureNetworkByInterface(iface)
		netCfg.IPv4CIDR = pfx.String()
		netCfg.DHCPv4Enabled = true
		netCfg.Name = formatNetworkName(iface, pfx.String())

		if sub.ValidLifetime > 0 {
			netCfg.LeaseDurationSec = sub.ValidLifetime
		} else if cfg.ValidLifetime > 0 {
			netCfg.LeaseDurationSec = cfg.ValidLifetime
		} else {
			netCfg.LeaseDurationSec = 4000
		}

		if sub.MaxValidLifetime > 0 {
			netCfg.MaxLeaseDurationSec = sub.MaxValidLifetime
		} else if cfg.MaxValidLifetime > 0 {
			netCfg.MaxLeaseDurationSec = cfg.MaxValidLifetime
		} else if netCfg.LeaseDurationSec > 0 {
			netCfg.MaxLeaseDurationSec = netCfg.LeaseDurationSec * 2
		}

		if sub.Authoritative != nil {
			netCfg.Authoritative = *sub.Authoritative
		} else {
			netCfg.Authoritative = globalAuth
		}

		// Merge global + subnet option-data (subnet overrides global)
		mergedOpts := mergeKeaOptions(cfg.OptionData, sub.OptionData)
		for _, opt := range mergedOpts {
			name := strings.ToLower(strings.TrimSpace(opt.Name))
			data := strings.TrimSpace(opt.Data)
			if data == "" {
				continue
			}
			switch {
			case name == "routers" || opt.Code == 3:
				for _, part := range strings.Split(data, ",") {
					ip, err := netip.ParseAddr(strings.TrimSpace(part))
					if err == nil && ip.Is4() && pfx.Contains(ip) {
						netCfg.IPv4Gateway = ip.String()
						b.gatewayIPs[ip.String()] = netCfg.ID
						break
					}
				}
			case name == "domain-name-servers" || opt.Code == 6:
				var servers []string
				for _, part := range strings.Split(data, ",") {
					ip, err := netip.ParseAddr(strings.TrimSpace(part))
					if err == nil && ip.Is4() {
						servers = append(servers, ip.String())
					}
				}
				if len(servers) > 0 {
					netCfg.DHCPv4DNSServers = servers
				}
			case name == "domain-name" || opt.Code == 15:
				if dom := strings.Trim(strings.ToLower(data), "."); dom != "" {
					b.state.System.LocalDomain = dom
				}
			default:
				code := opt.Code
				if code == 0 {
					if mapped, ok := dhcp4OptionNameToCode[name]; ok {
						code = int(mapped)
					}
				}
				if code >= 1 && code <= 254 {
					netCfg.DHCPv4Options = append(netCfg.DHCPv4Options, model.DHCPOption{
						Code:  uint8(code),
						Name:  name,
						Value: data,
					})
				}
			}
		}

		// Pools
		for poolIdx, p := range sub.Pools {
			start, end, err := parseIPv4PoolSpec(p.Pool)
			if err != nil {
				b.warn("kea-dhcp4 subnet %s pool[%d] (%q): %v", pfx, poolIdx, p.Pool, err)
				continue
			}
			if !pfx.Contains(start) || !pfx.Contains(end) {
				b.warn("kea-dhcp4 subnet %s pool[%d] (%s-%s) outside subnet, skipping", pfx, poolIdx, start, end)
				continue
			}
			cc := classifyKeaPool(p, classExprs)
			poolName := fmt.Sprintf("%s-%s-%d", netCfg.ID, cc, poolIdx+1)
			netCfg.DHCPv4Pools = append(netCfg.DHCPv4Pools, model.IPv4Pool{
				Name:        poolName,
				Start:       start.String(),
				End:         end.String(),
				ClientClass: cc,
			})
		}

		// Reservations
		for resIdx, r := range sub.Reservations {
			b.importKea4Reservation(netCfg.ID, pfx, resIdx, r)
		}
	}

	return nil
}

func (b *importBuilder) importKea4Reservation(netID string, pfx netip.Prefix, idx int, r kea4Reservation) {
	macStr := strings.TrimSpace(r.HWAddress)
	if macStr == "" && r.ClientID != "" {
		macStr = extractMACFromClientID(r.ClientID)
	}
	hw, err := net.ParseMAC(macStr)
	if err != nil || len(hw) != 6 {
		b.warn("kea-dhcp4 %s reservation[%d] (%q): missing or invalid hw-address %q, skipping", netID, idx, r.Hostname, r.HWAddress)
		return
	}
	normMAC := strings.ToLower(hw.String())

	ip, err := netip.ParseAddr(strings.TrimSpace(r.IPAddress))
	if err != nil || !ip.Is4() {
		b.warn("kea-dhcp4 %s reservation[%d] (%q): invalid ip-address %q, skipping", netID, idx, r.Hostname, r.IPAddress)
		return
	}
	if !pfx.Contains(ip) {
		b.warn("kea-dhcp4 %s reservation[%d] (%q): ip %s outside subnet %s, skipping", netID, idx, r.Hostname, ip, pfx)
		return
	}
	ipStr := ip.String()

	hostname := sanitizeHostname(r.Hostname)
	if hostname == "" {
		hostname = "host-" + strings.ReplaceAll(ipStr, ".", "-")
		b.warn("kea-dhcp4 %s reservation[%d]: empty/invalid hostname %q, generated %q", netID, idx, r.Hostname, hostname)
	}

	// Check duplicate IPv4 across reservations
	if prevHost, dup := b.reservedIP4[ipStr]; dup && prevHost != hostname {
		b.conflict(Conflict{
			Kind:       "duplicate_ip",
			Key:        ipStr,
			SourceA:    "kea-dhcp4",
			ValueA:     prevHost,
			SourceB:    "kea-dhcp4",
			ValueB:     hostname,
			Resolution: fmt.Sprintf("kept %s on %s; skipped duplicate reservation for %s", prevHost, ipStr, hostname),
			Severity:   "high",
		})
		return
	}

	// Check if MAC already belongs to an existing device
	if devIdx, exists := b.devByMAC[normMAC]; exists {
		dev := &b.state.Devices[devIdx]
		if dev.Hostname != hostname {
			b.conflict(Conflict{
				Kind:       "duplicate_mac",
				Key:        normMAC,
				SourceA:    "kea-dhcp4",
				ValueA:     dev.Hostname,
				SourceB:    "kea-dhcp4",
				ValueB:     hostname,
				Resolution: fmt.Sprintf("kept device %s for MAC %s", dev.Hostname, normMAC),
				Severity:   "medium",
			})
		}
		// Add reservation on this network if not already present
		hasNet := false
		for _, existingRes := range dev.Reservations {
			if existingRes.NetworkID == netID {
				hasNet = true
				break
			}
		}
		if !hasNet {
			if prevHost, dup := b.reservedIP4[ipStr]; dup && prevHost != dev.Hostname {
				b.conflict(Conflict{
					Kind:       "duplicate_ip",
					Key:        ipStr,
					SourceA:    "kea-dhcp4",
					ValueA:     prevHost,
					SourceB:    "kea-dhcp4",
					ValueB:     dev.Hostname,
					Resolution: fmt.Sprintf("kept %s on %s; skipped duplicate reservation for %s", prevHost, ipStr, dev.Hostname),
					Severity:   "high",
				})
				return
			}
			dev.Reservations = append(dev.Reservations, model.Reservation{
				NetworkID: netID,
				IPv4:      ipStr,
			})
			b.reservedIP4[ipStr] = dev.Hostname
		}
		return
	}

	// Check if hostname already exists on another device (multi-NIC / multi-subnet host)
	if devIdx, exists := b.devByHostname[hostname]; exists {
		dev := &b.state.Devices[devIdx]
		hasNet := false
		sameIPOnNet := false
		var existingIP string
		for _, existingRes := range dev.Reservations {
			if existingRes.NetworkID == netID {
				hasNet = true
				existingIP = existingRes.IPv4
				if existingRes.IPv4 == ipStr {
					sameIPOnNet = true
				}
				break
			}
		}
		if !hasNet || sameIPOnNet {
			dev.MACs = append(dev.MACs, normMAC)
			b.devByMAC[normMAC] = devIdx
			if !hasNet {
				dev.Reservations = append(dev.Reservations, model.Reservation{
					NetworkID: netID,
					IPv4:      ipStr,
				})
				b.reservedIP4[ipStr] = hostname
			}
			return
		}

		// Same hostname on the same subnet with a different IPv4: create a distinct
		// device with a unique suffixed hostname so two NICs never collide on the same IPv4.
		origHostname := hostname
		hostname = b.uniqueHostname(origHostname)
		b.conflict(Conflict{
			Kind:       "duplicate_hostname",
			Key:        origHostname,
			SourceA:    "kea-dhcp4",
			ValueA:     existingIP,
			SourceB:    "kea-dhcp4",
			ValueB:     ipStr,
			Resolution: fmt.Sprintf("created distinct device %s for MAC %s (%s) on %s", hostname, normMAC, ipStr, netID),
			Severity:   "medium",
		})
	}

	// Create new device
	dev := model.Device{
		ID:       b.uniqueDeviceID(hostname),
		Hostname: hostname,
		MACs:     []string{normMAC},
		Reservations: []model.Reservation{
			{
				NetworkID: netID,
				IPv4:      ipStr,
			},
		},
		Aliases: []string{},
		Groups:  []string{},
		DNSPolicy: model.DeviceDNSPolicy{
			BlockingMode: "inherit",
			CustomRules:  []string{},
		},
	}
	devIdx := len(b.state.Devices)
	b.state.Devices = append(b.state.Devices, dev)
	b.devByHostname[hostname] = devIdx
	b.devByMAC[normMAC] = devIdx
	b.usedHostnames[hostname] = struct{}{}
	b.reservedIP4[ipStr] = hostname
}

func (b *importBuilder) parseKea6(raw []byte) error {
	cleaned := stripJSONComments(raw)
	var root kea6Root
	if err := json.Unmarshal(cleaned, &root); err != nil {
		return err
	}
	if root.Dhcp6 == nil {
		return fmt.Errorf("missing top-level Dhcp6 object")
	}
	cfg := root.Dhcp6

	for subIdx, sub := range cfg.Subnet6 {
		iface := normalizeKeaInterface(sub.Interface)
		if iface == "" && subIdx < len(cfg.InterfacesConfig.Interfaces) {
			iface = normalizeKeaInterface(cfg.InterfacesConfig.Interfaces[subIdx])
		}
		if iface == "" {
			b.warn("kea-dhcp6 subnet6[%d]: missing interface, skipping", subIdx)
			continue
		}

		netCfg := b.ensureNetworkByInterface(iface)
		netCfg.DHCPv6Enabled = true

		subStr := strings.TrimSpace(sub.Subnet)
		if subStr != "" {
			pfx, err := netip.ParsePrefix(subStr)
			if err != nil || !pfx.Addr().Is6() {
				b.warn("kea-dhcp6 subnet6[%d]: invalid IPv6 prefix %q", subIdx, subStr)
			} else {
				pfx = pfx.Masked()
				if pfx.Addr().IsUnspecified() {
					netCfg.IPv6Mode = "pd-auto"
				} else if pfx.Bits() <= 64 {
					netCfg.IPv6Prefix = pfx.String()
					// Global unicast /64s on residential routers are often PD-derived,
					// but static mode is valid for explicit prefixes; radvd.conf prefix ::/64
					// will upgrade this to pd-auto if present.
					if netCfg.IPv6Mode == "" || netCfg.IPv6Mode == "disabled" {
						netCfg.IPv6Mode = "static"
					}
				} else {
					b.warn("kea-dhcp6 subnet6[%d]: prefix %s is longer than /64; defaulting to pd-auto", subIdx, pfx)
					netCfg.IPv6Mode = "pd-auto"
				}
			}
		} else if netCfg.IPv6Mode == "" || netCfg.IPv6Mode == "disabled" {
			netCfg.IPv6Mode = "pd-auto"
		}

		// Merge global + subnet DHCPv6 options
		mergedOpts := mergeKeaOptions(cfg.OptionData, sub.OptionData)
		for _, opt := range mergedOpts {
			name := strings.ToLower(strings.TrimSpace(opt.Name))
			data := strings.TrimSpace(opt.Data)
			if data == "" {
				continue
			}
			if name == "dns-servers" || opt.Code == 23 {
				for _, part := range strings.Split(data, ",") {
					ip, err := netip.ParseAddr(strings.TrimSpace(part))
					if err == nil && ip.Is6() {
						netCfg.DHCPv6DNSServer = ip.String()
						break
					}
				}
			}
		}

		// Pool (extract IID range e.g. ::1000 - ::ffff)
		for _, p := range sub.Pools {
			startAddr, endAddr, err := parseIPv6PoolSpec(p.Pool)
			if err != nil {
				b.warn("kea-dhcp6 subnet6[%d] pool %q: %v", subIdx, p.Pool, err)
				continue
			}
			sIID := ipv6IIDUint64(startAddr)
			eIID := ipv6IIDUint64(endAddr)
			if sIID <= 1 {
				b.warn("kea-dhcp6 subnet6[%d] pool start %s uses reserved IID; adjusting to ::2", subIdx, startAddr)
				sIID = 2
				var z [16]byte
				z[15] = 2
				startAddr = netip.AddrFrom16(z)
			}
			if sIID <= eIID {
				netCfg.DHCPv6PoolStart = formatIPv6IID(startAddr)
				netCfg.DHCPv6PoolEnd = formatIPv6IID(endAddr)
				break
			}
		}

		// Reservations (attach IPv6 interface ID to matching device or create IPv6-only device)
		for resIdx, r := range sub.Reservations {
			if len(r.IPAddresses) == 0 {
				continue
			}
			ip6, err := netip.ParseAddr(strings.TrimSpace(r.IPAddresses[0]))
			if err != nil || !ip6.Is6() {
				continue
			}
			iid := ipv6IIDUint64(ip6)
			if iid <= 1 {
				continue
			}
			iidStr := formatIPv6IID(ip6)
			key := fmt.Sprintf("%s/%x", netCfg.ID, iid)
			sanHost := sanitizeHostname(r.Hostname)
			if prevHost, dup := b.reservedIP6[key]; dup && (sanHost == "" || prevHost != sanHost) {
				continue
			}

			devIdx := -1
			matchedByMAC := false
			var normMAC string
			if r.HWAddress != "" {
				if hw, err := net.ParseMAC(strings.TrimSpace(r.HWAddress)); err == nil && len(hw) == 6 {
					normMAC = strings.ToLower(hw.String())
					if idx, ok := b.devByMAC[normMAC]; ok {
						devIdx = idx
						matchedByMAC = true
					}
				}
			}
			if devIdx == -1 && r.Hostname != "" {
				if idx, ok := b.devByHostname[sanitizeHostname(r.Hostname)]; ok {
					existing := &b.state.Devices[idx]
					var existingIID string
					hasConflictingIP6 := false
					for _, resv := range existing.Reservations {
						if resv.NetworkID == netCfg.ID && resv.IPv6InterfaceID != "" && resv.IPv6InterfaceID != iidStr {
							hasConflictingIP6 = true
							existingIID = resv.IPv6InterfaceID
							break
						}
					}
					if hasConflictingIP6 {
						origHost := sanitizeHostname(r.Hostname)
						if normMAC == "" {
							b.conflict(Conflict{
								Kind:       "duplicate_hostname",
								Key:        origHost,
								SourceA:    "kea-dhcp6",
								ValueA:     existingIID,
								SourceB:    "kea-dhcp6",
								ValueB:     iidStr,
								Resolution: fmt.Sprintf("kept %s on %s; skipped DUID-only conflicting reservation (%s) on %s", origHost, existingIID, iidStr, netCfg.ID),
								Severity:   "medium",
							})
							continue
						}
						b.conflict(Conflict{
							Kind:       "duplicate_hostname",
							Key:        origHost,
							SourceA:    "kea-dhcp6",
							ValueA:     existingIID,
							SourceB:    "kea-dhcp6",
							ValueB:     iidStr,
							Resolution: fmt.Sprintf("split distinct device for MAC %s (%s) on %s", normMAC, iidStr, netCfg.ID),
							Severity:   "medium",
						})
					} else {
						devIdx = idx
					}
				}
			}
			if devIdx == -1 {
				if normMAC == "" {
					b.warn("kea-dhcp6 %s reservation[%d] (%q, %s): no matching device and missing/invalid hw-address %q (duid %q), skipping",
						netCfg.ID, resIdx, r.Hostname, ip6, r.HWAddress, r.DUID)
					continue
				}
				if prevHost, dup := b.reservedIP6[key]; dup {
					b.conflict(Conflict{
						Kind:       "duplicate_ip",
						Key:        iidStr,
						SourceA:    "kea-dhcp6",
						ValueA:     prevHost,
						SourceB:    "kea-dhcp6",
						ValueB:     sanHost,
						Resolution: fmt.Sprintf("kept %s on %s; skipped duplicate IPv6 reservation for MAC %s on %s", prevHost, iidStr, normMAC, netCfg.ID),
						Severity:   "high",
					})
					continue
				}
				hostname := sanitizeHostname(r.Hostname)
				if hostname == "" {
					hostname = fmt.Sprintf("host6-%x", iid)
				}
				hostname = b.uniqueHostname(hostname)
				dev := model.Device{
					ID:       b.uniqueDeviceID(hostname),
					Hostname: hostname,
					MACs:     []string{normMAC},
					Reservations: []model.Reservation{
						{
							NetworkID:       netCfg.ID,
							IPv6InterfaceID: iidStr,
						},
					},
					Aliases: []string{},
					Groups:  []string{},
					DNSPolicy: model.DeviceDNSPolicy{
						BlockingMode: "inherit",
						CustomRules:  []string{},
					},
				}
				devIdx = len(b.state.Devices)
				b.state.Devices = append(b.state.Devices, dev)
				b.devByHostname[hostname] = devIdx
				b.devByMAC[normMAC] = devIdx
				b.usedHostnames[hostname] = struct{}{}
				b.reservedIP6[key] = hostname
				continue
			}

			dev := &b.state.Devices[devIdx]
			if prevHost, dup := b.reservedIP6[key]; dup && prevHost != dev.Hostname {
				b.conflict(Conflict{
					Kind:       "duplicate_ip",
					Key:        iidStr,
					SourceA:    "kea-dhcp6",
					ValueA:     prevHost,
					SourceB:    "kea-dhcp6",
					ValueB:     dev.Hostname,
					Resolution: fmt.Sprintf("kept %s on %s; skipped duplicate IPv6 reservation for %s on %s", prevHost, iidStr, dev.Hostname, netCfg.ID),
					Severity:   "high",
				})
				continue
			}
			var existingDevIID string
			for _, resv := range dev.Reservations {
				if resv.NetworkID == netCfg.ID && resv.IPv6InterfaceID != "" && resv.IPv6InterfaceID != iidStr {
					existingDevIID = resv.IPv6InterfaceID
					break
				}
			}
			if existingDevIID != "" {
				b.conflict(Conflict{
					Kind:       "duplicate_ip",
					Key:        dev.Hostname,
					SourceA:    "kea-dhcp6",
					ValueA:     existingDevIID,
					SourceB:    "kea-dhcp6",
					ValueB:     iidStr,
					Resolution: fmt.Sprintf("kept %s on %s; skipped conflicting IPv6 reservation %s on %s", dev.Hostname, existingDevIID, iidStr, netCfg.ID),
					Severity:   "medium",
				})
				continue
			}
			if !matchedByMAC && normMAC != "" {
				hasMAC := false
				for _, m := range dev.MACs {
					if m == normMAC {
						hasMAC = true
						break
					}
				}
				if !hasMAC {
					dev.MACs = append(dev.MACs, normMAC)
				}
				b.devByMAC[normMAC] = devIdx
			}
			attached := false
			for j := range dev.Reservations {
				if dev.Reservations[j].NetworkID == netCfg.ID {
					dev.Reservations[j].IPv6InterfaceID = iidStr
					attached = true
					break
				}
			}
			if !attached {
				dev.Reservations = append(dev.Reservations, model.Reservation{
					NetworkID:       netCfg.ID,
					IPv6InterfaceID: iidStr,
				})
			}
			b.reservedIP6[key] = dev.Hostname
		}
	}

	return nil
}

func classifyKeaPool(p keaPool, classExprs map[string]string) string {
	candidates := make([]string, 0, 1+len(p.ClientClasses))
	if p.ClientClass != "" {
		candidates = append(candidates, p.ClientClass)
	}
	candidates = append(candidates, p.ClientClasses...)

	for _, raw := range candidates {
		if cls := mapKeaClassString(raw); cls != "" {
			return cls
		}
		if expr, ok := classExprs[raw]; ok {
			if cls := mapKeaClassString(expr); cls != "" {
				return cls
			}
		}
	}
	return "any"
}

func mapKeaClassString(s string) string {
	norm := strings.TrimSpace(s)
	upper := strings.ToUpper(norm)
	if upper == "" {
		return ""
	}
	// Check negative/unknown forms first so "!KNOWN" or "not member('KNOWN')" doesn't match "KNOWN".
	if upper == "UNKNOWN" ||
		strings.Contains(upper, "!KNOWN") ||
		strings.Contains(upper, "NOT MEMBER('KNOWN')") ||
		strings.Contains(upper, `NOT MEMBER("KNOWN")`) ||
		strings.Contains(upper, "MEMBER('UNKNOWN')") ||
		strings.Contains(upper, `MEMBER("UNKNOWN")`) {
		return "unknown"
	}
	if upper == "KNOWN" ||
		strings.Contains(upper, "#KNOWN#") ||
		strings.Contains(upper, "MEMBER('KNOWN')") ||
		strings.Contains(upper, `MEMBER("KNOWN")`) {
		return "known"
	}
	return ""
}

func parseIPv4PoolSpec(spec string) (netip.Addr, netip.Addr, error) {
	spec = strings.TrimSpace(spec)
	if strings.Contains(spec, "-") {
		parts := strings.SplitN(spec, "-", 2)
		s, err1 := netip.ParseAddr(strings.TrimSpace(parts[0]))
		e, err2 := netip.ParseAddr(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || !s.Is4() || !e.Is4() {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid IPv4 range %q", spec)
		}
		return s, e, nil
	}
	if strings.Contains(spec, "/") {
		pfx, err := netip.ParsePrefix(spec)
		if err != nil || !pfx.Addr().Is4() {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid IPv4 CIDR pool %q", spec)
		}
		pfx = pfx.Masked()
		start := pfx.Addr()
		b := start.As4()
		hostBits := uint(32 - pfx.Bits())
		var mask uint32
		if hostBits == 32 {
			mask = 0xffffffff
		} else if hostBits > 0 {
			mask = (uint32(1) << hostBits) - 1
		}
		v := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) | mask
		end := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		return start, end, nil
	}
	return netip.Addr{}, netip.Addr{}, fmt.Errorf("unsupported pool format %q", spec)
}

func parseIPv6PoolSpec(spec string) (netip.Addr, netip.Addr, error) {
	spec = strings.TrimSpace(spec)
	if strings.Contains(spec, "-") {
		parts := strings.SplitN(spec, "-", 2)
		s, err1 := netip.ParseAddr(strings.TrimSpace(parts[0]))
		e, err2 := netip.ParseAddr(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || !s.Is6() || !e.Is6() {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid IPv6 range %q", spec)
		}
		return s, e, nil
	}
	if strings.Contains(spec, "/") {
		pfx, err := netip.ParsePrefix(spec)
		if err != nil || !pfx.Addr().Is6() {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid IPv6 CIDR pool %q", spec)
		}
		pfx = pfx.Masked()
		start := pfx.Addr()
		// End address within the CIDR
		b := start.As16()
		bits := pfx.Bits()
		for i := bits; i < 128; i++ {
			b[i/8] |= 1 << uint(7-(i%8))
		}
		end := netip.AddrFrom16(b)
		return start, end, nil
	}
	return netip.Addr{}, netip.Addr{}, fmt.Errorf("unsupported IPv6 pool format %q", spec)
}

func normalizeKeaInterface(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		// Kea allows "eth3/192.168.0.1" interface/address syntax
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func formatNetworkName(iface, cidr string) string {
	if iface == "eth3" {
		return "LAN (" + iface + ")"
	}
	if iface == "br-pan" {
		return "PAN (" + iface + ")"
	}
	return fmt.Sprintf("%s (%s)", iface, cidr)
}

func mergeKeaOptions(global, local []keaOptionData) []keaOptionData {
	seen := make(map[string]int)
	var out []keaOptionData
	keyOf := func(o keaOptionData) string {
		if o.Name != "" {
			return "n:" + strings.ToLower(strings.TrimSpace(o.Name))
		}
		return fmt.Sprintf("c:%d", o.Code)
	}
	for _, o := range global {
		k := keyOf(o)
		seen[k] = len(out)
		out = append(out, o)
	}
	for _, o := range local {
		k := keyOf(o)
		if idx, exists := seen[k]; exists {
			out[idx] = o
		} else {
			seen[k] = len(out)
			out = append(out, o)
		}
	}
	return out
}

func extractMACFromClientID(cid string) string {
	// DHCPv4 Ethernet client-id is 01:aa:bb:cc:dd:ee:ff
	norm := strings.ToLower(strings.TrimSpace(cid))
	if strings.HasPrefix(norm, "01:") && len(norm) == 20 {
		return norm[3:]
	}
	return ""
}

// stripJSONComments removes //, /* ... */, and # comments outside double-quoted JSON strings.
func stripJSONComments(src []byte) []byte {
	out := make([]byte, 0, len(src))
	inString := false
	escaped := false
	n := len(src)
	for i := 0; i < n; i++ {
		c := src[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			if i < n {
				out = append(out, '\n')
			}
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			if i < n {
				out = append(out, '\n')
			}
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				if src[i] == '\n' {
					out = append(out, '\n')
				}
				i++
			}
			i++ // skip '/'
			continue
		}
		out = append(out, c)
	}
	return out
}
