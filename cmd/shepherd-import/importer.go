package main

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
)

// Conflict describes a discrepancy or drift detected while reconciling legacy configs.
type Conflict struct {
	Kind       string `json:"kind"`
	Key        string `json:"key"`
	SourceA    string `json:"source_a"`
	ValueA     string `json:"value_a"`
	SourceB    string `json:"source_b"`
	ValueB     string `json:"value_b"`
	Resolution string `json:"resolution"`
	Severity   string `json:"severity"` // high, medium, low
}

// ImportStats summarizes the imported objects.
type ImportStats struct {
	Networks      int `json:"networks"`
	Devices       int `json:"devices"`
	Reservations  int `json:"reservations"`
	Blocklists    int `json:"blocklists"`
	UserRules     int `json:"user_rules"`
	Upstreams     int `json:"upstreams"`
	CustomRecords int `json:"custom_records"`
}

// ImportResult is returned by JellyImporter.Import and JellyImporter.ImportJellyConfigs.
type ImportResult struct {
	State     *model.DesiredState `json:"state"`
	Conflicts []Conflict          `json:"conflicts"`
	Warnings  []string            `json:"warnings"`
	Stats     ImportStats         `json:"stats"`
}

// JellyImporter imports legacy Kea4, Kea6, AdGuardHome, and radvd configs from jelly
// into a validated Shepherd DesiredState with drift/conflict detection.
type JellyImporter struct{}

// NewJellyImporter constructs a JellyImporter.
func NewJellyImporter() *JellyImporter {
	return &JellyImporter{}
}

// Import parses and reconciles legacy jelly configs into a validated DesiredState.
func (j *JellyImporter) Import(kea4, kea6, adguard, radvd []byte) (*ImportResult, error) {
	st := model.DefaultDesiredState()
	res := &ImportResult{
		State:     st,
		Conflicts: []Conflict{},
		Warnings:  []string{},
	}

	b := &importBuilder{
		state:          st,
		res:            res,
		netByIface:     make(map[string]int),
		netByID:        make(map[string]int),
		devByHostname:  make(map[string]int),
		devByMAC:       make(map[string]int),
		reservedIP4:    make(map[string]string),
		reservedIP6:    make(map[string]string),
		gatewayIPs:     make(map[string]string),
		customRecSeen:  make(map[string]struct{}),
		usedDeviceIDs:  make(map[string]struct{}),
		usedHostnames:  make(map[string]struct{}),
	}

	if len(strings.TrimSpace(string(kea4))) > 0 {
		if err := b.parseKea4(kea4); err != nil {
			return nil, fmt.Errorf("parse kea-dhcp4: %w", err)
		}
	}

	if len(strings.TrimSpace(string(kea6))) > 0 {
		if err := b.parseKea6(kea6); err != nil {
			return nil, fmt.Errorf("parse kea-dhcp6: %w", err)
		}
	}

	if len(strings.TrimSpace(string(radvd))) > 0 {
		if err := b.parseRadvd(radvd); err != nil {
			return nil, fmt.Errorf("parse radvd.conf: %w", err)
		}
	}

	if len(strings.TrimSpace(string(adguard))) > 0 {
		if err := b.parseAdGuard(adguard); err != nil {
			return nil, fmt.Errorf("parse AdGuardHome.yaml: %w", err)
		}
	}

	if errs := registry.NormalizeAndValidate(st); len(errs) > 0 {
		return nil, fmt.Errorf("imported state failed validation: %s", errs.Error())
	}

	res.Stats = computeStats(st)
	return res, nil
}

type importBuilder struct {
	state *model.DesiredState
	res   *ImportResult

	netByIface        map[string]int
	netByID           map[string]int
	devByHostname     map[string]int
	devByMAC          map[string]int
	reservedIP4       map[string]string // ip -> hostname
	reservedIP6       map[string]string // networkID/iidHex -> hostname
	gatewayIPs        map[string]string // gateway IPv4 -> networkID
	routerHostnameSet bool
	customRecSeen     map[string]struct{}
	usedDeviceIDs     map[string]struct{}
	usedHostnames     map[string]struct{}
}

func (b *importBuilder) warn(format string, args ...any) {
	b.res.Warnings = append(b.res.Warnings, fmt.Sprintf(format, args...))
}

func (b *importBuilder) conflict(c Conflict) {
	b.res.Conflicts = append(b.res.Conflicts, c)
}

func (b *importBuilder) ensureNetworkByInterface(iface string) *model.Network {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		iface = fmt.Sprintf("net%d", len(b.state.Networks)+1)
	}
	if idx, ok := b.netByIface[iface]; ok {
		return &b.state.Networks[idx]
	}

	id := sanitizeID(iface)
	if id == "" {
		id = fmt.Sprintf("net-%d", len(b.state.Networks)+1)
	}
	baseID := id
	for n := 2; ; n++ {
		if _, exists := b.netByID[id]; !exists {
			break
		}
		id = fmt.Sprintf("%s-%d", baseID, n)
	}

	netCfg := model.Network{
		ID:            id,
		Name:          iface,
		Interface:     iface,
		Enabled:       true,
		IPv6Mode:      "disabled",
		DHCPv4Pools:   []model.IPv4Pool{},
		DHCPv4Options: []model.DHCPOption{},
	}
	idx := len(b.state.Networks)
	b.state.Networks = append(b.state.Networks, netCfg)
	b.netByIface[iface] = idx
	b.netByID[id] = idx
	return &b.state.Networks[idx]
}

func (b *importBuilder) uniqueDeviceID(hostname string) string {
	base := "dev-" + sanitizeID(hostname)
	if base == "dev-" {
		base = "dev-host"
	}
	id := base
	for n := 2; ; n++ {
		if _, exists := b.usedDeviceIDs[id]; !exists {
			b.usedDeviceIDs[id] = struct{}{}
			return id
		}
		id = fmt.Sprintf("%s-%d", base, n)
	}
}

func (b *importBuilder) uniqueHostname(base string) string {
	if base == "" {
		base = "host"
	}
	if _, exists := b.usedHostnames[base]; !exists {
		b.usedHostnames[base] = struct{}{}
		return base
	}
	for n := 2; ; n++ {
		suffix := fmt.Sprintf("-%d", n)
		prefix := base
		if len(prefix)+len(suffix) > 63 {
			prefix = strings.TrimRight(prefix[:63-len(suffix)], "-")
		}
		cand := prefix + suffix
		if _, exists := b.usedHostnames[cand]; !exists {
			b.usedHostnames[cand] = struct{}{}
			return cand
		}
	}
}

func (b *importBuilder) stripLocalDomain(domain string) (string, bool) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	localDom := strings.Trim(strings.ToLower(strings.TrimSpace(b.state.System.LocalDomain)), ".")
	if localDom != "" && strings.HasSuffix(d, "."+localDom) {
		stripped := strings.TrimSuffix(d, "."+localDom)
		if !strings.Contains(stripped, ".") && stripped != "" {
			return stripped, true
		}
	}
	if !strings.Contains(d, ".") && d != "" {
		return d, true
	}
	return d, false
}

func sanitizeID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var out strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			out.WriteRune(r)
			prevDash = false
		} else if !prevDash && out.Len() > 0 {
			out.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(out.String(), "-")
}

func sanitizeHostname(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	if idx := strings.IndexByte(s, '.'); idx > 0 {
		s = s[:idx]
	}
	var out strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			out.WriteRune(r)
		} else if r == '_' || r == ' ' {
			out.WriteByte('-')
		}
	}
	res := strings.Trim(out.String(), "-")
	if len(res) > 63 {
		res = strings.TrimRight(res[:63], "-")
	}
	return res
}

func formatIPv6IID(addr netip.Addr) string {
	b := addr.As16()
	var zero [16]byte
	copy(zero[8:], b[8:])
	return netip.AddrFrom16(zero).String()
}

func ipv6IIDUint64(addr netip.Addr) uint64 {
	b := addr.As16()
	var iid uint64
	for i := 8; i < 16; i++ {
		iid = (iid << 8) | uint64(b[i])
	}
	return iid
}

func computeStats(st *model.DesiredState) ImportStats {
	resCount := 0
	for _, d := range st.Devices {
		resCount += len(d.Reservations)
	}
	return ImportStats{
		Networks:      len(st.Networks),
		Devices:       len(st.Devices),
		Reservations:  resCount,
		Blocklists:    len(st.DNS.Blocklists),
		UserRules:     len(st.DNS.UserRules),
		Upstreams:     len(st.DNS.Upstreams),
		CustomRecords: len(st.DNS.CustomRecords),
	}
}
