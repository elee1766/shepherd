package discovery

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

const maxObservedIPv6Addrs = 4

// PresenceInfo tracks live online state and observed network info for a MAC.
type PresenceInfo struct {
	MAC       string    `json:"mac"`
	DeviceID  string    `json:"device_id,omitempty"`
	IPv4      string    `json:"ipv4,omitempty"`
	IPv6Addrs []string  `json:"ipv6_addrs,omitempty"`
	Interface string    `json:"interface,omitempty"`
	Vendor    string    `json:"vendor,omitempty"`
	Online    bool      `json:"online"`
	LastSeen  time.Time `json:"last_seen"`
}

// Service watches Linux ARP/NDP neighbors and DHCP sightings to track device presence,
// discover unknown devices, map MACs to observed SLAAC IPv6 addresses, and emit events.
type Service struct {
	reg    *registry.Manager
	stores *store.Stores
	bus    *bus.Bus
	logger *slog.Logger

	mu           sync.RWMutex
	presence     map[string]*PresenceInfo // mac -> presence
	ipToMAC      map[string]string        // ip -> mac
	onDeviceIPv6 func(ctx context.Context, deviceID string, addrs []string)

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func NewService(reg *registry.Manager, stores *store.Stores, evBus *bus.Bus, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Service{
		reg:      reg,
		stores:   stores,
		bus:      evBus,
		logger:   logger,
		presence: make(map[string]*PresenceInfo),
		ipToMAC:  make(map[string]string),
		stopCh:   make(chan struct{}),
	}
}

// SetIPv6Observer registers a callback invoked when a known device's observed SLAAC IPv6 set changes.
func (s *Service) SetIPv6Observer(fn func(ctx context.Context, deviceID string, addrs []string)) {
	s.mu.Lock()
	s.onDeviceIPv6 = fn
	s.mu.Unlock()
}

// Start loads persisted sightings, starts the netlink neighbor watcher, and runs the offline sweeper.
func (s *Service) Start(ctx context.Context) {
	s.loadInitialFromStore(ctx)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.runNetlinkWatcher(ctx)
	}()

	// Offline hysteresis sweeper
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.sweepOffline(ctx)
			}
		}
	}()
}

func (s *Service) Stop() {
	select {
	case <-s.stopCh:
	default:
		close(s.stopCh)
	}
	s.wg.Wait()
}

// LookupMACByIP returns the most recently observed MAC for an IPv4/IPv6 address.
func (s *Service) LookupMACByIP(ip string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ipToMAC[ip]
}

// Snapshot returns current presence states for all observed MACs.
func (s *Service) Snapshot() []PresenceInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PresenceInfo, 0, len(s.presence))
	for _, p := range s.presence {
		cp := *p
		cp.IPv6Addrs = append([]string(nil), p.IPv6Addrs...)
		out = append(out, cp)
	}
	return out
}

// IsDeviceOnline reports whether any MAC belonging to deviceID is currently online.
func (s *Service) IsDeviceOnline(deviceID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.presence {
		if p.DeviceID == deviceID && p.Online {
			return true
		}
	}
	return false
}

// Observe records a device sighting from DHCP, ARP/NDP, or topology polling.
func (s *Service) Observe(ctx context.Context, mac, ipStr, hostname, fingerprint, netID, iface string) {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) != 6 {
		return
	}
	normMAC := strings.ToLower(hw.String())
	now := time.Now().UTC()

	dev, known := s.reg.FindDeviceByMAC(normMAC)
	devID := ""
	if known {
		devID = dev.ID
	}
	vendor := LookupOUI(normMAC)

	var ip4, ip6 string
	var isGlobalIPv6 bool
	if addr, err := netip.ParseAddr(strings.TrimSpace(ipStr)); err == nil {
		if addr.Is4() {
			ip4 = addr.String()
		} else if addr.Is6() {
			ip6 = addr.String()
			isGlobalIPv6 = addr.IsGlobalUnicast() && !addr.IsLinkLocalUnicast()
		}
	}

	var becameOnline bool
	var isNewUnknown bool
	var notifyIPv6 []string
	var obsFn func(context.Context, string, []string)

	s.mu.Lock()
	p, exists := s.presence[normMAC]
	if !exists {
		p = &PresenceInfo{MAC: normMAC, Vendor: vendor}
		s.presence[normMAC] = p
		if !known {
			isNewUnknown = true
		}
	}
	if !p.Online {
		p.Online = true
		becameOnline = true
	}
	p.LastSeen = now
	p.DeviceID = devID
	if vendor != "" {
		p.Vendor = vendor
	}
	if iface != "" {
		p.Interface = iface
	}
	if ip4 != "" {
		p.IPv4 = ip4
		s.ipToMAC[ip4] = normMAC
	}
	if ip6 != "" {
		s.ipToMAC[ip6] = normMAC
		if isGlobalIPv6 {
			var changed bool
			p.IPv6Addrs, changed = recordObservedIPv6(p.IPv6Addrs, ip6)
			if changed && devID != "" {
				seen := make(map[string]struct{}, len(p.IPv6Addrs))
				for _, a := range p.IPv6Addrs {
					if _, ok := seen[a]; !ok {
						seen[a] = struct{}{}
						notifyIPv6 = append(notifyIPv6, a)
					}
				}
				var otherMACs []string
				for m, entry := range s.presence {
					if m != normMAC && entry.DeviceID == devID && len(entry.IPv6Addrs) > 0 {
						otherMACs = append(otherMACs, m)
					}
				}
				sort.Strings(otherMACs)
				for _, m := range otherMACs {
					for _, a := range s.presence[m].IPv6Addrs {
						if _, ok := seen[a]; !ok {
							seen[a] = struct{}{}
							notifyIPv6 = append(notifyIPv6, a)
						}
					}
				}
				obsFn = s.onDeviceIPv6
			}
		}
	}
	snap := *p
	snap.IPv6Addrs = append([]string(nil), p.IPv6Addrs...)
	s.mu.Unlock()

	if s.stores != nil {
		_ = s.stores.Telemetry.UpsertDiscovered(ctx, model.DiscoveredDevice{
			MAC:              normMAC,
			Vendor:           vendor,
			LastIPv4:         ip4,
			LastIPv6:         ip6,
			ObservedHostname: hostname,
			Fingerprint:      fingerprint,
			NetworkID:        netID,
			Interface:        iface,
			FirstSeen:        now,
			LastSeen:         now,
			Online:           true,
			DeviceID:         devID,
		})
	}

	if obsFn != nil && len(notifyIPv6) > 0 {
		obsFn(ctx, devID, notifyIPv6)
	}

	if s.bus != nil {
		if isNewUnknown {
			s.bus.Publish(bus.Event{
				Type: bus.EventDeviceDiscovered,
				Payload: model.DiscoveredDevice{
					MAC:              normMAC,
					Vendor:           vendor,
					LastIPv4:         ip4,
					LastIPv6:         ip6,
					ObservedHostname: hostname,
					NetworkID:        netID,
					Interface:        iface,
					FirstSeen:        now,
					LastSeen:         now,
					Online:           true,
				},
			})
		}
		if becameOnline {
			s.bus.Publish(bus.Event{Type: bus.EventDevicePresenceChanged, Payload: snap})
		}
	}
}

func (s *Service) loadInitialFromStore(ctx context.Context) {
	if s.stores == nil {
		return
	}
	list, err := s.stores.Telemetry.ListDiscovered(ctx)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range list {
		p := &PresenceInfo{
			MAC:       d.MAC,
			DeviceID:  d.DeviceID,
			IPv4:      d.LastIPv4,
			Interface: d.Interface,
			Vendor:    d.Vendor,
			Online:    d.Online,
			LastSeen:  d.LastSeen,
		}
		if d.LastIPv6 != "" {
			if addr, err := netip.ParseAddr(strings.TrimSpace(d.LastIPv6)); err == nil && addr.Is6() {
				ip6 := addr.String()
				s.ipToMAC[ip6] = d.MAC
				if addr.IsGlobalUnicast() && !addr.IsLinkLocalUnicast() {
					p.IPv6Addrs = []string{ip6}
				}
			}
		}
		if d.LastIPv4 != "" {
			s.ipToMAC[d.LastIPv4] = d.MAC
		}
		s.presence[d.MAC] = p
	}
}

func (s *Service) sweepOffline(ctx context.Context) {
	st, _ := s.reg.State()
	grace := time.Duration(st.System.OfflineGraceSeconds) * time.Second
	if grace <= 0 {
		grace = 5 * time.Minute
	}
	cutoff := time.Now().UTC().Add(-grace)

	var wentOffline []PresenceInfo
	s.mu.Lock()
	for _, p := range s.presence {
		if p.Online && p.LastSeen.Before(cutoff) {
			p.Online = false
			cp := *p
			cp.IPv6Addrs = append([]string(nil), p.IPv6Addrs...)
			wentOffline = append(wentOffline, cp)
		}
	}
	s.mu.Unlock()

	for _, p := range wentOffline {
		if s.stores != nil {
			_ = s.stores.Telemetry.UpsertDiscovered(ctx, model.DiscoveredDevice{
				MAC:       p.MAC,
				FirstSeen: p.LastSeen,
				LastSeen:  p.LastSeen,
				Online:    false,
				DeviceID:  p.DeviceID,
			})
		}
		if s.bus != nil {
			s.bus.Publish(bus.Event{Type: bus.EventDevicePresenceChanged, Payload: p})
		}
	}
}

func (s *Service) runNetlinkWatcher(ctx context.Context) {
	// Initial snapshot of kernel ARP/NDP neighbor tables
	s.pollNeighbors(ctx, s.configuredInterfaces())

	updates := make(chan netlink.NeighUpdate, 128)
	done := make(chan struct{})
	if err := netlink.NeighSubscribe(updates, done); err != nil {
		s.logger.Warn("netlink neighbor subscription unavailable; continuing with DHCP and API observations", "err", err)
		return
	}

	defer close(done)
	for {
		select {
		case <-s.stopCh:
			return
		case <-ctx.Done():
			return
		case upd, ok := <-updates:
			if !ok {
				return
			}
			if upd.Type == unix.RTM_DELNEIGH {
				continue
			}
			s.handleNeigh(ctx, upd.Neigh, s.configuredInterfaces())
		}
	}
}

func (s *Service) pollNeighbors(ctx context.Context, allowed map[string]string) {
	if len(allowed) == 0 {
		return
	}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		neighs, err := netlink.NeighList(0, fam)
		if err != nil {
			continue
		}
		for _, n := range neighs {
			s.handleNeigh(ctx, n, allowed)
		}
	}
}

func (s *Service) handleNeigh(ctx context.Context, n netlink.Neigh, allowed map[string]string) {
	if len(n.HardwareAddr) != 6 || n.IP == nil {
		return
	}
	if n.State&(netlink.NUD_REACHABLE|netlink.NUD_STALE|netlink.NUD_DELAY|netlink.NUD_PROBE|netlink.NUD_PERMANENT) == 0 {
		return
	}
	if n.Family == syscall.AF_INET6 && n.IP.IsMulticast() {
		return
	}
	link, err := netlink.LinkByIndex(n.LinkIndex)
	if err != nil {
		return
	}
	iface := link.Attrs().Name
	netID, ok := allowed[iface]
	if !ok {
		return
	}
	s.Observe(ctx, n.HardwareAddr.String(), n.IP.String(), "", "", netID, iface)
}

func (s *Service) configuredInterfaces() map[string]string {
	st, _ := s.reg.State()
	out := make(map[string]string, len(st.Networks))
	for _, n := range st.Networks {
		if n.Enabled && n.Interface != "" {
			out[n.Interface] = n.ID
		}
	}
	return out
}

// recordObservedIPv6 maintains an LRU-ordered list (most recently seen first) of
// global unicast IPv6 addresses capped at maxObservedIPv6Addrs. It returns true when
// membership changes (a new address was added or an older one evicted).
func recordObservedIPv6(addrs []string, ip6 string) ([]string, bool) {
	for i, existing := range addrs {
		if existing == ip6 {
			if i > 0 {
				copy(addrs[1:i+1], addrs[0:i])
				addrs[0] = ip6
			}
			if len(addrs) > maxObservedIPv6Addrs {
				addrs = addrs[:maxObservedIPv6Addrs]
				return addrs, true
			}
			return addrs, false
		}
	}
	next := make([]string, 0, min(len(addrs)+1, maxObservedIPv6Addrs))
	next = append(next, ip6)
	limit := maxObservedIPv6Addrs - 1
	if len(addrs) < limit {
		limit = len(addrs)
	}
	next = append(next, addrs[:limit]...)
	return next, true
}
