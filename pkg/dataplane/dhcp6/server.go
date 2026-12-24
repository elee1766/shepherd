package dhcp6

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/rfc1035label"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/dataplane/discovery"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

// PacketListener opens a UDP PacketConn for the given interface and listen address (e.g. "[::]:547").
// Wire this to lifecycle.UpgradeManager (or a loopback listener in tests) for zero-downtime socket handoff.
type PacketListener = func(ctx context.Context, iface, addr string) (net.PacketConn, error)

// PrefixEvent payload emitted when a network's active delegated IPv6 /64 prefix changes.
type PrefixEvent struct {
	NetworkID string       `json:"network_id"`
	Interface string       `json:"interface"`
	OldPrefix netip.Prefix `json:"old_prefix"`
	NewPrefix netip.Prefix `json:"new_prefix"`
}

type ifaceListener struct {
	iface string
	conn  net.PacketConn
	done  chan struct{}
}

// Server is Shepherd's stateful/stateless DHCPv6 server replacing kea-dhcp6 with automatic PD prefix tracking.
type Server struct {
	reg            *registry.Manager
	stores         *store.Stores
	bus            *bus.Bus
	disc           *discovery.Service
	logger         *slog.Logger
	packetListener PacketListener
	reaperInterval time.Duration

	serverDUID dhcpv6.DUID

	mu             sync.Mutex
	leases         map[string]model.Lease  // ip6 -> lease
	activePrefixes map[string]netip.Prefix // networkID -> active /64 prefix

	reconcileMu sync.Mutex
	stopped     bool
	listeners   map[string]*ifaceListener // iface -> active listener

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func NewServer(reg *registry.Manager, stores *store.Stores, evBus *bus.Bus, disc *discovery.Service, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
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
		reaperInterval: 30 * time.Second,
		serverDUID:     duid,
		leases:         make(map[string]model.Lease),
		activePrefixes: make(map[string]netip.Prefix),
		listeners:      make(map[string]*ifaceListener),
		stopCh:         make(chan struct{}),
	}
}

// SetPacketListener configures a custom UDP PacketConn binder (e.g. UpgradeManager SO_REUSEPORT/FD handoff).
func (s *Server) SetPacketListener(fn PacketListener) {
	s.mu.Lock()
	s.packetListener = fn
	s.mu.Unlock()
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

// Start hydrates IPv6 leases, seeds prefixes, binds per-interface DHCPv6 listeners,
// subscribes to EventConfigApplied for dynamic reconciliation, and runs the lease reaper
// and netlink PD watcher.
func (s *Server) Start(ctx context.Context) error {
	if err := s.LoadLeases(ctx); err != nil {
		return err
	}

	s.reconcile(ctx)

	// Reconcile per-interface listeners and prefixes dynamically on config changes
	if s.bus != nil {
		ch, unsub := s.bus.Subscribe(bus.EventConfigApplied)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer unsub()
			for {
				select {
				case <-s.stopCh:
					return
				case <-ctx.Done():
					return
				case _, ok := <-ch:
					if !ok {
						return
					}
					s.reconcile(ctx)
				}
			}
		}()
	}

	// Ensure listeners close immediately if ctx is canceled before Stop() is called
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		select {
		case <-s.stopCh:
		case <-ctx.Done():
			s.closeAllListeners()
		}
	}()

	// Periodic IPv6 lease expiration reaper (30s default)
	interval := s.reaperInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.expireLeases(ctx)
			}
		}
	}()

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
	s.closeAllListeners()
	s.wg.Wait()
}

func (s *Server) closeAllListeners() {
	s.reconcileMu.Lock()
	s.stopped = true
	active := make([]*ifaceListener, 0, len(s.listeners))
	for iface, ln := range s.listeners {
		delete(s.listeners, iface)
		active = append(active, ln)
	}
	s.reconcileMu.Unlock()

	for _, ln := range active {
		_ = ln.conn.Close()
		<-ln.done
	}
}

func (s *Server) reconcile(ctx context.Context) {
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()
	if s.stopped || ctx.Err() != nil {
		return
	}

	st, _ := s.reg.State()

	// Seed/re-seed static and pd-auto prefixes
	for _, n := range st.Networks {
		if !n.Enabled || n.IPv6Mode == "disabled" {
			continue
		}
		if n.IPv6Mode == "static" && n.IPv6Prefix != "" {
			if p, err := netip.ParsePrefix(n.IPv6Prefix); err == nil && p.Addr().Is6() {
				s.SetActivePrefix(n.ID, n.Interface, p)
			}
		} else if n.IPv6Mode == "pd-auto" && n.Interface != "" {
			if p, ok := detectInterfaceGlobalPrefix(n.Interface); ok {
				s.SetActivePrefix(n.ID, n.Interface, p)
			}
		}
	}

	desired := make(map[string]struct{})
	for _, n := range st.Networks {
		if n.Enabled && n.DHCPv6Enabled && n.IPv6Mode != "disabled" && n.Interface != "" {
			desired[n.Interface] = struct{}{}
		}
	}

	// Close listeners for removed or disabled interfaces
	for iface, ln := range s.listeners {
		if _, ok := desired[iface]; !ok {
			delete(s.listeners, iface)
			_ = ln.conn.Close()
			<-ln.done
			s.logger.Info("dhcp6 listener stopped", "iface", iface)
		}
	}

	// Bind listeners for newly added or enabled interfaces
	addr := net.JoinHostPort("::", strconv.Itoa(dhcpv6.DefaultServerPort))
	for iface := range desired {
		if existing, exists := s.listeners[iface]; exists {
			select {
			case <-existing.done:
				delete(s.listeners, iface)
			default:
				continue
			}
		}
		pc, err := s.openPacketConn(ctx, iface, addr)
		if err != nil {
			s.logger.Warn("failed to bind dhcp6 listener", "iface", iface, "err", err)
			continue
		}
		ln := &ifaceListener{
			iface: iface,
			conn:  pc,
			done:  make(chan struct{}),
		}
		s.listeners[iface] = ln
		s.wg.Add(1)
		go func(l *ifaceListener) {
			defer s.wg.Done()
			s.serveConn(ctx, l)
		}(ln)
		s.logger.Info("dhcp6 listener started", "iface", iface, "addr", pc.LocalAddr().String())
	}
}

func (s *Server) openPacketConn(ctx context.Context, iface, addr string) (net.PacketConn, error) {
	s.mu.Lock()
	custom := s.packetListener
	s.mu.Unlock()

	var targetIface *net.Interface
	if iface != "" {
		if ifi, ifErr := net.InterfaceByName(iface); ifErr == nil && ifi.Flags&net.FlagLoopback == 0 {
			targetIface = ifi
		}
	}

	var (
		pc  net.PacketConn
		err error
	)
	if custom != nil {
		pc, err = custom(ctx, iface, addr)
	} else {
		lc := net.ListenConfig{
			Control: func(network, address string, c syscall.RawConn) error {
				var sockErr error
				err := c.Control(func(fd uintptr) {
					if e := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1); e != nil {
						if errno, ok := e.(unix.Errno); !ok || errno != unix.ENOPROTOOPT {
							s.logger.Debug("dhcp6 IPV6_V6ONLY failed", "iface", iface, "err", e)
						}
					}
					if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); e != nil {
						sockErr = fmt.Errorf("setsockopt SO_REUSEADDR: %w", e)
						return
					}
					if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); e != nil {
						sockErr = fmt.Errorf("setsockopt SO_REUSEPORT: %w", e)
						return
					}
					if targetIface != nil {
						if e := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, targetIface.Name); e != nil {
							sockErr = fmt.Errorf("setsockopt SO_BINDTODEVICE %s: %w", targetIface.Name, e)
							return
						}
					}
				})
				if err != nil {
					return err
				}
				return sockErr
			},
		}
		pc, err = lc.ListenPacket(ctx, "udp6", addr)
	}
	if err != nil {
		return nil, err
	}

	// Join All_DHCP_Relay_Agents_and_Servers multicast group (ff02::1:2) on the target interface
	// so SO_REUSEPORT and FD-handed-off sockets receive link-local multicast DHCPv6 Solicits.
	if targetIface != nil {
		p6 := ipv6.NewPacketConn(pc)
		if jErr := p6.JoinGroup(targetIface, &net.UDPAddr{IP: net.ParseIP("ff02::1:2")}); jErr != nil {
			s.logger.Debug("dhcp6 multicast join ff02::1:2 failed", "iface", targetIface.Name, "err", jErr)
		}
	}

	return pc, nil
}

func (s *Server) serveConn(ctx context.Context, l *ifaceListener) {
	iface := l.iface
	conn := l.conn
	defer func() {
		close(l.done)
		s.reconcileMu.Lock()
		if cur, ok := s.listeners[iface]; ok && cur == l {
			delete(s.listeners, iface)
		}
		s.reconcileMu.Unlock()
	}()

	buf := make([]byte, 4096)
	var backoff time.Duration
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.stopCh:
				return
			case <-ctx.Done():
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) || errors.Is(err, syscall.EBADF) {
				return
			}
			if backoff == 0 {
				backoff = 50 * time.Millisecond
			} else if backoff < time.Second {
				backoff *= 2
				if backoff > time.Second {
					backoff = time.Second
				}
			}
			s.logger.Warn("dhcp6 transient read error; backing off", "iface", iface, "backoff", backoff, "err", err)
			timer := time.NewTimer(backoff)
			select {
			case <-s.stopCh:
				timer.Stop()
				return
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		backoff = 0
		m, err := dhcpv6.FromBytes(buf[:n])
		if err != nil {
			s.logger.Debug("dhcp6 parse failed", "iface", iface, "err", err)
			continue
		}
		peerIP := ""
		if ua, ok := peer.(*net.UDPAddr); ok {
			peerIP = ua.IP.String()
		}
		resp := s.HandlePacket(ctx, iface, peerIP, m)
		if resp == nil {
			continue
		}
		if _, err := conn.WriteTo(resp.ToBytes(), peer); err != nil {
			s.logger.Debug("dhcp6 write failed", "iface", iface, "err", err)
		}
	}
}

// RevokeLease forcibly revokes an active DHCPv6 lease by IP address.
func (s *Server) RevokeLease(ctx context.Context, ip string) error {
	s.mu.Lock()
	l, ok := s.leases[ip]
	if ok {
		l.State = "released"
		delete(s.leases, ip)
	}
	s.mu.Unlock()
	if s.stores != nil {
		if err := s.stores.Telemetry.DeleteLeaseByIP(ctx, ip); err != nil {
			return err
		}
	}
	if ok && s.bus != nil {
		s.bus.Publish(bus.Event{Type: bus.EventLeaseReleased, Payload: l})
	}
	return nil
}

func (s *Server) expireLeases(ctx context.Context) {
	now := time.Now().UTC()
	var expired []model.Lease
	s.mu.Lock()
	for ip, l := range s.leases {
		if l.State == "active" && now.After(l.ExpiresAt) {
			l.State = "expired"
			s.leases[ip] = l
			expired = append(expired, l)
		}
	}
	s.mu.Unlock()
	for _, l := range expired {
		if s.stores != nil {
			_ = s.stores.Telemetry.MarkLeaseState(ctx, l.IP, "expired")
		}
		if s.bus != nil {
			s.bus.Publish(bus.Event{Type: bus.EventLeaseExpired, Payload: l})
		}
	}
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
	// RFC 8415: stateful Solicit/Request/Renew/Rebind/Release MUST include a non-empty ClientID.
	if duidHex == "" {
		return nil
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
		addr, _, ok := s.selectIPv6(netCfg, pfx, duidHex, mac, dev, known)
		if !ok {
			adv, err := dhcpv6.NewAdvertiseFromSolicit(msg, dhcpv6.WithServerID(s.serverDUID))
			if err != nil {
				return nil
			}
			adv.AddOption(&dhcpv6.OptStatusCode{StatusCode: 2, StatusMessage: "NoAddrsAvail"})
			return adv
		}
		leaseDur := leaseDuration(netCfg)
		adv, err := dhcpv6.NewAdvertiseFromSolicit(msg,
			dhcpv6.WithServerID(s.serverDUID),
			dhcpv6.WithDNS(dnsIP),
		)
		if err != nil {
			return nil
		}
		addIANAAndSearchList(adv, ia.IaId, addr, leaseDur, st.System.LocalDomain)
		return adv

	case dhcpv6.MessageTypeRequest, dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind:
		if msg.Type() == dhcpv6.MessageTypeRequest || msg.Type() == dhcpv6.MessageTypeRenew {
			if srvID := msg.Options.ServerID(); srvID == nil || !duidEqual(srvID, s.serverDUID) {
				return nil
			}
		}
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
		var superseded []model.Lease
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
		for ipStr, l := range s.leases {
			if l.DUID == duidHex && l.NetworkID == netCfg.ID && ipStr != lease.IP && l.State == "active" {
				l.State = "released"
				delete(s.leases, ipStr)
				superseded = append(superseded, l)
			}
		}
		s.leases[lease.IP] = lease
		s.mu.Unlock()

		for _, old := range superseded {
			if s.stores != nil {
				_ = s.stores.Telemetry.MarkLeaseState(ctx, old.IP, "released")
			}
			if s.bus != nil {
				s.bus.Publish(bus.Event{Type: bus.EventLeaseReleased, Payload: old})
			}
		}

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
		addIANAAndSearchList(reply, ia.IaId, addr, leaseDur, st.System.LocalDomain)
		return reply

	case dhcpv6.MessageTypeRelease:
		if srvID := msg.Options.ServerID(); srvID == nil || !duidEqual(srvID, s.serverDUID) {
			return nil
		}
		if ia := msg.Options.OneIANA(); ia != nil {
			for _, iaAddr := range ia.Options.Addresses() {
				ipStr := iaAddr.IPv6Addr.String()
				s.mu.Lock()
				l, ok := s.leases[ipStr]
				if ok && l.DUID == duidHex {
					l.State = "released"
					delete(s.leases, ipStr)
				} else {
					ok = false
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

func duidEqual(a, b dhcpv6.DUID) bool {
	if a == nil || b == nil {
		return false
	}
	return bytes.Equal(a.ToBytes(), b.ToBytes())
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

	// Exclude statically reserved IIDs from dynamic allocation.
	st, _ := s.reg.State()
	reservedIIDs := make(map[uint64]struct{})
	for _, d := range st.Devices {
		for _, r := range d.Reservations {
			if r.NetworkID == netCfg.ID && r.IPv6InterfaceID != "" {
				if iid, ok := parseIID(r.IPv6InterfaceID); ok {
					reservedIIDs[iid] = struct{}{}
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

	// 2. Reuse existing active lease in the same active prefix for this DUID (if not reserved)
	for ipStr, l := range s.leases {
		if l.DUID == duidHex && l.NetworkID == netCfg.ID && l.State == "active" {
			if a, err := netip.ParseAddr(ipStr); err == nil && pfx.Contains(a) {
				b := a.As16()
				iid := binary.BigEndian.Uint64(b[8:16])
				if _, isRes := reservedIIDs[iid]; !isRes {
					return a, false, true
				}
			}
		}
	}

	// 3. Allocate first free IID in [startIID, endIID] (always skipping ::, ::1, and reserved IIDs)
	for iid := startIID; iid <= endIID; iid++ {
		if iid > 1 {
			if _, isRes := reservedIIDs[iid]; !isRes {
				cand := combinePrefixIID(pfx, iid)
				if l, exists := s.leases[cand.String()]; !exists || l.State != "active" || !now.Before(l.ExpiresAt) || l.DUID == duidHex {
					return cand, false, true
				}
			}
		}
		if iid == math.MaxUint64 {
			break
		}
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

func addIANAAndSearchList(msg *dhcpv6.Message, iaID [4]byte, addr netip.Addr, leaseDur time.Duration, localDomain string) {
	msg.AddOption(&dhcpv6.OptIANA{
		IaId: iaID,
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
	if localDomain != "" {
		msg.AddOption(dhcpv6.OptDomainSearchList(&rfc1035label.Labels{Labels: []string{localDomain}}))
	}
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
