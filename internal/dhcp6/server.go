package dhcp6

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/server6"
	"github.com/insomniacslk/dhcp/rfc1035label"
	"github.com/vishvananda/netlink"

	"github.com/elee1766/shepherd/internal/bus"
	"github.com/elee1766/shepherd/internal/discovery"
	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/registry"
	"github.com/elee1766/shepherd/internal/store"
)

// PrefixEvent payload emitted when a network's active delegated IPv6 /64 prefix changes.
type PrefixEvent struct {
	NetworkID string       `json:"network_id"`
	Interface string       `json:"interface"`
	OldPrefix netip.Prefix `json:"old_prefix"`
	NewPrefix netip.Prefix `json:"new_prefix"`
}

// Server is Shepherd's stateful/stateless DHCPv6 server replacing kea-dhcp6 with automatic PD prefix tracking.
type Server struct {
	reg    *registry.Manager
	stores *store.Stores
	bus    *bus.Bus
	disc   *discovery.Service
	logger *slog.Logger

	serverDUID dhcpv6.DUID

	mu             sync.Mutex
	leases         map[string]model.Lease  // ip6 -> lease
	activePrefixes map[string]netip.Prefix // networkID -> active /64 prefix
	servers        []*server6.Server

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func NewServer(reg *registry.Manager, stores *store.Stores, evBus *bus.Bus, disc *discovery.Service, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	duid := &dhcpv6.DUIDLL{
		HWType:        1,
		LinkLayerAddr: net.HardwareAddr{0x02, 0x73, 0x68, 0x65, 0x70, 0x06},
	}
	return &Server{
		reg:            reg,
		stores:         stores,
		bus:            evBus,
		disc:           disc,
		logger:         logger,
		serverDUID:     duid,
		leases:         make(map[string]model.Lease),
		activePrefixes: make(map[string]netip.Prefix),
		stopCh:         make(chan struct{}),
	}
}

// SetActivePrefix updates the active IPv6 /64 prefix for a network (called by netlink PD watcher or tests).
func (s *Server) SetActivePrefix(networkID, iface string, pfx netip.Prefix) {
	pfx = pfx.Masked()
	s.mu.Lock()
	old := s.activePrefixes[networkID]
	if old == pfx {
		s.mu.Unlock()
		return
	}
	s.activePrefixes[networkID] = pfx
	s.mu.Unlock()

	if s.bus != nil {
		s.bus.Publish(bus.Event{
			Type: bus.EventPrefixChanged,
			Payload: PrefixEvent{
				NetworkID: networkID,
				Interface: iface,
				OldPrefix: old,
				NewPrefix: pfx,
			},
		})
	}
}

// ActivePrefix returns the currently active /64 prefix for networkID (falling back to static config).
func (s *Server) ActivePrefix(netCfg model.Network) (netip.Prefix, bool) {
	s.mu.Lock()
	if p, ok := s.activePrefixes[netCfg.ID]; ok && p.IsValid() {
		s.mu.Unlock()
		return p, true
	}
	s.mu.Unlock()
	if netCfg.IPv6Prefix != "" {
		if p, err := netip.ParsePrefix(netCfg.IPv6Prefix); err == nil && p.Addr().Is6() {
			return p.Masked(), true
		}
	}
	return netip.Prefix{}, false
}

func (s *Server) LoadLeases(ctx context.Context) error {
	if s.stores == nil {
		return nil
	}
	list, err := s.stores.Telemetry.ListLeases(ctx, 6, false)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range list {
		s.leases[l.IP] = l
	}
	return nil
}

func (s *Server) Start(ctx context.Context) error {
	if err := s.LoadLeases(ctx); err != nil {
		return err
	}
	st, _ := s.reg.State()

	// Seed prefixes from static config or live interface global IPv6 addresses
	for _, n := range st.Networks {
		if !n.Enabled || n.IPv6Mode == "disabled" {
			continue
		}
		if n.IPv6Mode == "static" && n.IPv6Prefix != "" {
			if p, err := netip.ParsePrefix(n.IPv6Prefix); err == nil {
				s.SetActivePrefix(n.ID, n.Interface, p)
			}
		} else if n.IPv6Mode == "pd-auto" && n.Interface != "" {
			if p, ok := detectInterfaceGlobalPrefix(n.Interface); ok {
				s.SetActivePrefix(n.ID, n.Interface, p)
			}
		}
	}

	// Bind DHCPv6 listeners per enabled interface
	for _, n := range st.Networks {
		if !n.Enabled || !n.DHCPv6Enabled || n.IPv6Mode == "disabled" || n.Interface == "" {
			continue
		}
		netCfg := n
		laddr := &net.UDPAddr{IP: net.IPv6unspecified, Port: dhcpv6.DefaultServerPort}
		srv, err := server6.NewServer(netCfg.Interface, laddr, func(conn net.PacketConn, peer net.Addr, m dhcpv6.DHCPv6) {
			peerIP := ""
			if ua, ok := peer.(*net.UDPAddr); ok {
				peerIP = ua.IP.String()
			}
			resp := s.HandlePacket(ctx, netCfg.Interface, peerIP, m)
			if resp == nil {
				return
			}
			if _, err := conn.WriteTo(resp.ToBytes(), peer); err != nil {
				s.logger.Debug("dhcp6 write failed", "iface", netCfg.Interface, "err", err)
			}
		})
		if err != nil {
			s.logger.Warn("failed to bind dhcp6 listener", "iface", netCfg.Interface, "err", err)
			continue
		}
		s.mu.Lock()
		s.servers = append(s.servers, srv)
		s.mu.Unlock()
		s.wg.Add(1)
		go func(sv *server6.Server, iface string) {
			defer s.wg.Done()
			if err := sv.Serve(); err != nil {
				s.logger.Debug("dhcp6 server exited", "iface", iface, "err", err)
			}
		}(srv, netCfg.Interface)
	}

	// Watch interface IPv6 prefix changes via Netlink for pd-auto networks
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.watchPrefixes(ctx)
	}()

	return nil
}

func (s *Server) Stop() {
	select {
	case <-s.stopCh:
	default:
		close(s.stopCh)
	}
	s.mu.Lock()
	servers := append([]*server6.Server(nil), s.servers...)
	s.mu.Unlock()
	for _, sv := range servers {
		_ = sv.Close()
	}
	s.wg.Wait()
}

// HandlePacket processes a single DHCPv6 message on iface (directly testable without raw sockets).
func (s *Server) HandlePacket(ctx context.Context, iface, peerIP string, req dhcpv6.DHCPv6) dhcpv6.DHCPv6 {
	msg, err := req.GetInnerMessage()
	if err != nil || msg == nil {
		return nil
	}
	st, _ := s.reg.State()
	var netCfg model.Network
	found := false
	for _, n := range st.Networks {
		if n.Interface == iface && n.Enabled && n.DHCPv6Enabled && n.IPv6Mode != "disabled" {
			netCfg = n
			found = true
			break
		}
	}
	if !found {
		return nil
	}

	pfx, hasPfx := s.ActivePrefix(netCfg)
	if !hasPfx {
		return nil
	}

	// Build DNS option (RDNSS)
	dnsIP := net.ParseIP(netCfg.DHCPv6DNSServer)
	if dnsIP == nil {
		// Default to <prefix>::1 (router LAN IPv6)
		dnsAddr := combinePrefixIID(pfx, 1)
		dnsIP = net.IP(dnsAddr.AsSlice())
	}

	// Stateless Information-Request (O=1) — RFC 8415 allows Information-Request without ClientID
	if msg.Type() == dhcpv6.MessageTypeInformationRequest {
		reply := &dhcpv6.Message{
			MessageType:   dhcpv6.MessageTypeReply,
			TransactionID: msg.TransactionID,
		}
		if cid := msg.Options.ClientID(); cid != nil {
			reply.AddOption(dhcpv6.OptClientID(cid))
		}
		reply.AddOption(dhcpv6.OptServerID(s.serverDUID))
		reply.AddOption(dhcpv6.OptDNS(dnsIP))
		if st.System.LocalDomain != "" {
			reply.AddOption(dhcpv6.OptDomainSearchList(&rfc1035label.Labels{Labels: []string{st.System.LocalDomain}}))
		}
		return reply
	}

	// Extract client DUID and correlate MAC
	clientIDOpt := msg.Options.ClientID()
	duidHex := ""
	mac := ""
	if clientIDOpt != nil {
		duidHex = hex.EncodeToString(clientIDOpt.ToBytes())
		mac = extractMACFromDUID(clientIDOpt)
	}
	if mac == "" && peerIP != "" && s.disc != nil {
		mac = s.disc.LookupMACByIP(peerIP)
	}
	mac = strings.ToLower(mac)

	var dev *model.Device
	var known bool
	if mac != "" {
		dev, known = s.reg.FindDeviceByMAC(mac)
	}

	switch msg.Type() {
	case dhcpv6.MessageTypeSolicit:
		ia := msg.Options.OneIANA()
		if ia == nil {
			return nil
		}
		addr, isStatic, ok := s.selectIPv6(netCfg, pfx, duidHex, mac, dev, known)
		if !ok {
			adv, err := dhcpv6.NewAdvertiseFromSolicit(msg, dhcpv6.WithServerID(s.serverDUID))
			if err != nil {
				return nil
			}
			adv.AddOption(&dhcpv6.OptStatusCode{StatusCode: 2, StatusMessage: "NoAddrsAvail"})
			return adv
		}
		_ = isStatic
		leaseDur := leaseDuration(netCfg)
		adv, err := dhcpv6.NewAdvertiseFromSolicit(msg,
			dhcpv6.WithServerID(s.serverDUID),
			dhcpv6.WithDNS(dnsIP),
		)
		if err != nil {
			return nil
		}
		adv.AddOption(&dhcpv6.OptIANA{
			IaId: ia.IaId,
			T1:   leaseDur / 2,
			T2:   leaseDur * 4 / 5,
			Options: dhcpv6.IdentityOptions{
				Options: []dhcpv6.Option{
					&dhcpv6.OptIAAddress{
						IPv6Addr:          net.IP(addr.AsSlice()),
						PreferredLifetime: leaseDur / 2,
						ValidLifetime:     leaseDur,
					},
				},
			},
		})
		if st.System.LocalDomain != "" {
			adv.AddOption(dhcpv6.OptDomainSearchList(&rfc1035label.Labels{Labels: []string{st.System.LocalDomain}}))
		}
		return adv

	case dhcpv6.MessageTypeRequest, dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind:
		ia := msg.Options.OneIANA()
		if ia == nil {
			return nil
		}
		addr, isStatic, ok := s.selectIPv6(netCfg, pfx, duidHex, mac, dev, known)
		if !ok {
			reply, err := dhcpv6.NewReplyFromMessage(msg, dhcpv6.WithServerID(s.serverDUID))
			if err != nil {
				return nil
			}
			reply.AddOption(&dhcpv6.OptStatusCode{StatusCode: 2, StatusMessage: "NoAddrsAvail"})
			return reply
		}
		leaseDur := leaseDuration(netCfg)
		now := time.Now().UTC()
		hostname := ""
		devID := ""
		if known && dev != nil {
			hostname = dev.Hostname
			devID = dev.ID
		}
		s.mu.Lock()
		prev, existed := s.leases[addr.String()]
		lease := model.Lease{
			ID:         uuid.NewString(),
			Family:     6,
			NetworkID:  netCfg.ID,
			IP:         addr.String(),
			MAC:        mac,
			DUID:       duidHex,
			Hostname:   hostname,
			DeviceID:   devID,
			IsStatic:   isStatic,
			AcquiredAt: now,
			ExpiresAt:  now.Add(leaseDur),
			State:      "active",
		}
		if existed && prev.DUID == duidHex {
			lease.ID = prev.ID
		}
		s.leases[lease.IP] = lease
		s.mu.Unlock()

		if s.stores != nil {
			_ = s.stores.Telemetry.UpsertLease(ctx, lease)
		}
		if s.disc != nil && mac != "" {
			s.disc.Observe(ctx, mac, lease.IP, hostname, "", netCfg.ID, netCfg.Interface)
		}
		if s.bus != nil {
			evType := bus.EventLeaseAcquired
			if existed && prev.DUID == duidHex {
				evType = bus.EventLeaseRenewed
			}
			s.bus.Publish(bus.Event{Type: evType, Payload: lease})
		}

		reply, err := dhcpv6.NewReplyFromMessage(msg,
			dhcpv6.WithServerID(s.serverDUID),
			dhcpv6.WithDNS(dnsIP),
		)
		if err != nil {
			return nil
		}
		reply.AddOption(&dhcpv6.OptIANA{
			IaId: ia.IaId,
			T1:   leaseDur / 2,
			T2:   leaseDur * 4 / 5,
			Options: dhcpv6.IdentityOptions{
				Options: []dhcpv6.Option{
					&dhcpv6.OptIAAddress{
						IPv6Addr:          net.IP(addr.AsSlice()),
						PreferredLifetime: leaseDur / 2,
						ValidLifetime:     leaseDur,
					},
				},
			},
		})
		if st.System.LocalDomain != "" {
			reply.AddOption(dhcpv6.OptDomainSearchList(&rfc1035label.Labels{Labels: []string{st.System.LocalDomain}}))
		}
		return reply

	case dhcpv6.MessageTypeRelease:
		if ia := msg.Options.OneIANA(); ia != nil {
			for _, iaAddr := range ia.Options.Addresses() {
				ipStr := iaAddr.IPv6Addr.String()
				s.mu.Lock()
				l, ok := s.leases[ipStr]
				if ok {
					delete(s.leases, ipStr)
				}
				s.mu.Unlock()
				if ok {
					if s.stores != nil {
						_ = s.stores.Telemetry.MarkLeaseState(ctx, ipStr, "released")
					}
					if s.bus != nil {
						s.bus.Publish(bus.Event{Type: bus.EventLeaseReleased, Payload: l})
					}
				}
			}
		}
		reply, _ := dhcpv6.NewReplyFromMessage(msg, dhcpv6.WithServerID(s.serverDUID))
		return reply
	}
	return nil
}

func (s *Server) selectIPv6(netCfg model.Network, pfx netip.Prefix, duidHex, mac string, dev *model.Device, known bool) (netip.Addr, bool, bool) {
	// 1. Static IPv6 interface ID reservation combined with active /64 prefix
	if known && dev != nil {
		for _, r := range dev.Reservations {
			if r.NetworkID == netCfg.ID && r.IPv6InterfaceID != "" {
				if iid, ok := parseIID(r.IPv6InterfaceID); ok && iid > 1 {
					return combinePrefixIID(pfx, iid), true, true
				}
			}
		}
	}

	startIID := uint64(0x1000)
	endIID := uint64(0xffff)
	if v, ok := parseIID(netCfg.DHCPv6PoolStart); ok && v > 1 {
		startIID = v
	}
	if v, ok := parseIID(netCfg.DHCPv6PoolEnd); ok && v >= startIID {
		endIID = v
	}

	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	// 2. Reuse existing active lease in the same active prefix for this DUID
	for ipStr, l := range s.leases {
		if l.DUID == duidHex && l.NetworkID == netCfg.ID && l.State == "active" {
			if a, err := netip.ParseAddr(ipStr); err == nil && pfx.Contains(a) {
				return a, false, true
			}
		}
	}

	// 3. Allocate first free IID in [startIID, endIID] (always skipping :: and ::1)
	for iid := startIID; iid <= endIID; iid++ {
		if iid <= 1 {
			continue
		}
		cand := combinePrefixIID(pfx, iid)
		if l, exists := s.leases[cand.String()]; exists && l.State == "active" && now.Before(l.ExpiresAt) && l.DUID != duidHex {
			continue
		}
		return cand, false, true
	}
	return netip.Addr{}, false, false
}

func (s *Server) watchPrefixes(ctx context.Context) {
	updates := make(chan netlink.AddrUpdate, 32)
	done := make(chan struct{})
	if err := netlink.AddrSubscribe(updates, done); err != nil {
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
			if !upd.NewAddr || upd.LinkAddress.IP == nil || upd.LinkAddress.IP.To4() != nil || !upd.LinkAddress.IP.IsGlobalUnicast() {
				continue
			}
			link, err := netlink.LinkByIndex(upd.LinkIndex)
			if err != nil {
				continue
			}
			iface := link.Attrs().Name
			st, _ := s.reg.State()
			for _, n := range st.Networks {
				if n.Enabled && n.Interface == iface && n.IPv6Mode == "pd-auto" {
					if addr, ok := netip.AddrFromSlice(upd.LinkAddress.IP.To16()); ok {
						pfx := netip.PrefixFrom(addr, 64).Masked()
						s.SetActivePrefix(n.ID, iface, pfx)
					}
				}
			}
		}
	}
}

func detectInterfaceGlobalPrefix(iface string) (netip.Prefix, bool) {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return netip.Prefix{}, false
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		return netip.Prefix{}, false
	}
	for _, a := range addrs {
		if a.IP != nil && a.IP.IsGlobalUnicast() && !a.IP.IsLinkLocalUnicast() {
			if ip, ok := netip.AddrFromSlice(a.IP.To16()); ok {
				return netip.PrefixFrom(ip, 64).Masked(), true
			}
		}
	}
	return netip.Prefix{}, false
}

func leaseDuration(n model.Network) time.Duration {
	if n.LeaseDurationSec > 0 {
		return time.Duration(n.LeaseDurationSec) * time.Second
	}
	return 24 * time.Hour
}

func parseIID(raw string) (uint64, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !a.Is6() {
		return 0, false
	}
	b := a.As16()
	return binary.BigEndian.Uint64(b[8:16]), true
}

func combinePrefixIID(pfx netip.Prefix, iid uint64) netip.Addr {
	b := pfx.Masked().Addr().As16()
	binary.BigEndian.PutUint64(b[8:16], iid)
	return netip.AddrFrom16(b)
}

func extractMACFromDUID(duid dhcpv6.DUID) string {
	switch d := duid.(type) {
	case *dhcpv6.DUIDLLT:
		if len(d.LinkLayerAddr) == 6 {
			return d.LinkLayerAddr.String()
		}
	case *dhcpv6.DUIDLL:
		if len(d.LinkLayerAddr) == 6 {
			return d.LinkLayerAddr.String()
		}
	}
	return ""
}
