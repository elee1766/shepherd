package dhcp4

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/rfc1035label"
	"golang.org/x/sys/unix"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/dataplane/discovery"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

// ConflictChecker optionally checks (e.g. via ARP) if an IP is already active on the LAN
// for a MAC address other than clientMAC.
type ConflictChecker func(iface string, ip net.IP, clientMAC string) bool

// PacketListener opens a UDP PacketConn for the given interface and listen address (e.g. "0.0.0.0:67").
// Wire this to lifecycle.UpgradeManager (or a loopback listener in tests) for zero-downtime socket handoff.
type PacketListener = func(ctx context.Context, iface string, addr string) (net.PacketConn, error)

// PoolUtilization summarizes allocation capacity for a single DHCPv4 pool.
type PoolUtilization struct {
	NetworkID   string  `json:"network_id"`
	NetworkName string  `json:"network_name"`
	PoolName    string  `json:"pool_name"`
	ClientClass string  `json:"client_class"`
	Start       string  `json:"start"`
	End         string  `json:"end"`
	Total       uint64  `json:"total"`
	Used        uint64  `json:"used"`
	Percent     float64 `json:"percent"`
}

type ifaceListener struct {
	iface string
	conn  net.PacketConn
	done  chan struct{}
}

// Server is Shepherd's authoritative DHCPv4 server replacing kea-dhcp4.
type Server struct {
	reg            *registry.Manager
	stores         *store.Stores
	bus            *bus.Bus
	disc           *discovery.Service
	logger         *slog.Logger
	conflict       ConflictChecker
	packetListener PacketListener

	mu       sync.Mutex
	leases   map[string]model.Lease // ip -> lease
	declined map[string]time.Time   // ip -> declined until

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
	return &Server{
		reg:       reg,
		stores:    stores,
		bus:       evBus,
		disc:      disc,
		logger:    logger,
		leases:    make(map[string]model.Lease),
		declined:  make(map[string]time.Time),
		listeners: make(map[string]*ifaceListener),
		stopCh:    make(chan struct{}),
	}
}

func (s *Server) SetConflictChecker(fn ConflictChecker) {
	s.mu.Lock()
	s.conflict = fn
	s.mu.Unlock()
}

// SetPacketListener configures a custom UDP PacketConn binder (e.g. UpgradeManager SO_REUSEPORT/FD handoff).
func (s *Server) SetPacketListener(fn PacketListener) {
	s.mu.Lock()
	s.packetListener = fn
	s.mu.Unlock()
}

// LoadLeases hydrates persisted DHCPv4 leases from telemetry.db.
func (s *Server) LoadLeases(ctx context.Context) error {
	if s.stores == nil {
		return nil
	}
	list, err := s.stores.Telemetry.ListLeases(ctx, 4, false)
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

// Start binds UDP port 67 on every enabled DHCPv4 network interface, reconciles listeners
// dynamically on EventConfigApplied, and runs the lease expiration reaper.
func (s *Server) Start(ctx context.Context) error {
	if err := s.LoadLeases(ctx); err != nil {
		return err
	}

	s.reconcileListeners(ctx)

	// Reconcile bound per-interface listeners dynamically when DesiredState changes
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
					s.reconcileListeners(ctx)
				}
			}
		}()
	}

	// Close active sockets promptly if ctx is canceled before Stop() is called
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		select {
		case <-s.stopCh:
		case <-ctx.Done():
			s.closeAllListeners()
		}
	}()

	// Lease expiration reaper
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(30 * time.Second)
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

func (s *Server) reconcileListeners(ctx context.Context) {
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()
	if s.stopped || ctx.Err() != nil {
		return
	}

	st, _ := s.reg.State()
	desired := make(map[string]struct{})
	for _, n := range st.Networks {
		if n.Enabled && n.DHCPv4Enabled && n.Interface != "" {
			desired[n.Interface] = struct{}{}
		}
	}

	// Stop listeners for networks that were removed or had DHCPv4 disabled
	for iface, ln := range s.listeners {
		if _, ok := desired[iface]; !ok {
			delete(s.listeners, iface)
			_ = ln.conn.Close()
			<-ln.done
			s.logger.Info("dhcp4 listener stopped", "iface", iface)
		}
	}

	// Start listeners for newly added or enabled DHCPv4 interfaces
	addr := net.JoinHostPort("0.0.0.0", strconv.Itoa(dhcpv4.ServerPort))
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
			s.logger.Warn("failed to bind dhcp4 listener", "iface", iface, "err", err)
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
		s.logger.Info("dhcp4 listener started", "iface", iface, "addr", pc.LocalAddr().String())
	}
}

func (s *Server) openPacketConn(ctx context.Context, iface, addr string) (net.PacketConn, error) {
	s.mu.Lock()
	custom := s.packetListener
	s.mu.Unlock()

	if custom != nil {
		pc, err := custom(ctx, iface, addr)
		if err != nil {
			return nil, err
		}
		enableBroadcast(pc)
		return pc, nil
	}

	var bindDevice string
	if iface != "" {
		if ifi, err := net.InterfaceByName(iface); err == nil && ifi.Flags&net.FlagLoopback == 0 {
			bindDevice = ifi.Name
		}
	}

	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); e != nil {
					sockErr = fmt.Errorf("setsockopt SO_REUSEADDR: %w", e)
					return
				}
				if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); e != nil {
					sockErr = fmt.Errorf("setsockopt SO_REUSEPORT: %w", e)
					return
				}
				if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1); e != nil {
					sockErr = fmt.Errorf("setsockopt SO_BROADCAST: %w", e)
					return
				}
				if bindDevice != "" {
					if e := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, bindDevice); e != nil {
						sockErr = fmt.Errorf("setsockopt SO_BINDTODEVICE %s: %w", bindDevice, e)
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
	return lc.ListenPacket(ctx, "udp4", addr)
}

func enableBroadcast(pc net.PacketConn) {
	sc, ok := pc.(syscall.Conn)
	if !ok {
		return
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
	})
}

func (s *Server) serveConn(ctx context.Context, l *ifaceListener) {
	iface := l.iface
	conn := l.conn
	defer func() {
		// Close l.done before acquiring reconcileMu so reconcileListeners/closeAllListeners
		// waiting on <-l.done while holding reconcileMu can never deadlock.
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
			s.logger.Warn("dhcp4 transient read error; backing off", "iface", iface, "backoff", backoff, "err", err)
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
		req, err := dhcpv4.FromBytes(buf[:n])
		if err != nil {
			s.logger.Debug("dhcp4 parse failed", "iface", iface, "err", err)
			continue
		}
		resp := s.HandlePacket(ctx, iface, req)
		if resp == nil {
			continue
		}
		s.writeReply(conn, iface, peer, req, resp)
	}
}

func replyDestination(peer net.Addr, req, resp *dhcpv4.DHCPv4) net.Addr {
	// RFC 2131 §4.1: relayed requests always return to giaddr:67.
	if req.GatewayIPAddr != nil && !req.GatewayIPAddr.IsUnspecified() {
		return &net.UDPAddr{IP: req.GatewayIPAddr, Port: dhcpv4.ServerPort}
	}

	// Loopback or non-standard-port test clients receive replies directly at peer.
	if upeer, ok := peer.(*net.UDPAddr); ok && upeer.IP != nil &&
		(upeer.IP.IsLoopback() || (upeer.Port != 0 && upeer.Port != dhcpv4.ClientPort)) {
		return upeer
	}

	// RFC 2131 §4.1: DHCPNAK with giaddr == 0 MUST always be broadcast to 255.255.255.255:68.
	if resp != nil && resp.MessageType() == dhcpv4.MessageTypeNak {
		return &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ClientPort}
	}

	// Unconfigured client (ciaddr == 0.0.0.0) or explicit Broadcast flag -> 255.255.255.255:68.
	if req.IsBroadcast() || req.ClientIPAddr == nil || req.ClientIPAddr.IsUnspecified() {
		return &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ClientPort}
	}

	// Configured client with real ciaddr -> unicast directly to ciaddr:68.
	return &net.UDPAddr{IP: req.ClientIPAddr, Port: dhcpv4.ClientPort}
}

func (s *Server) writeReply(conn net.PacketConn, iface string, peer net.Addr, req, resp *dhcpv4.DHCPv4) {
	dest := replyDestination(peer, req, resp)
	if _, err := conn.WriteTo(resp.ToBytes(), dest); err != nil {
		s.logger.Debug("dhcp4 write response failed", "iface", iface, "dest", dest, "err", err)
	}
}

// HandlePacket processes a single DHCPv4 wire packet received on iface and returns the reply (or nil).
func (s *Server) HandlePacket(ctx context.Context, iface string, req *dhcpv4.DHCPv4) *dhcpv4.DHCPv4 {
	if req == nil || req.OpCode != dhcpv4.OpcodeBootRequest {
		return nil
	}
	st, _ := s.reg.State()
	netCfg, ok := findNetworkByInterface(st, iface)
	if !ok || !netCfg.Enabled || !netCfg.DHCPv4Enabled {
		return nil
	}
	pfx, err := netip.ParsePrefix(netCfg.IPv4CIDR)
	if err != nil || !pfx.Addr().Is4() {
		return nil
	}
	gwIP := net.ParseIP(netCfg.IPv4Gateway).To4()
	if gwIP == nil {
		return nil
	}

	mac := strings.ToLower(req.ClientHWAddr.String())
	clientHostname := strings.TrimSpace(req.HostName())
	fingerprint := extractFingerprint(req)
	dev, known := s.reg.FindDeviceByMAC(mac)

	switch req.MessageType() {
	case dhcpv4.MessageTypeDiscover:
		ip, _, _, ok := s.selectIP(netCfg, pfx, mac, dev, known, req.RequestedIPAddress())
		if !ok {
			s.logger.Warn("dhcp4 pool exhausted", "network", netCfg.ID, "mac", mac, "known", known)
			return nil
		}
		resp, err := dhcpv4.NewReplyFromRequest(req,
			dhcpv4.WithMessageType(dhcpv4.MessageTypeOffer),
			dhcpv4.WithServerIP(gwIP),
			dhcpv4.WithYourIP(ip),
		)
		if err != nil {
			return nil
		}
		s.applyOptions(resp, st, netCfg, pfx, gwIP, dev, known, true)
		return resp

	case dhcpv4.MessageTypeRequest:
		// RFC 2131 §4.3.2: if client selected a different server via Option 54, ignore silently.
		if srvID := req.ServerIdentifier(); srvID != nil && !srvID.IsUnspecified() && !srvID.Equal(gwIP) {
			return nil
		}
		reqIP := req.RequestedIPAddress()
		if reqIP == nil || reqIP.IsUnspecified() {
			reqIP = req.ClientIPAddr
		}
		// If client requests an IP from a different subnet, authoritative server MUST NAK
		if reqIP != nil && !reqIP.IsUnspecified() {
			if addr, ok := netip.AddrFromSlice(reqIP.To4()); !ok || !pfx.Contains(addr) {
				if netCfg.Authoritative {
					return s.makeNAK(req, gwIP)
				}
				return nil
			}
		}

		ip, poolName, isStatic, ok := s.selectIP(netCfg, pfx, mac, dev, known, reqIP)
		if !ok {
			if netCfg.Authoritative {
				return s.makeNAK(req, gwIP)
			}
			return nil
		}
		// If client explicitly asked for a different IP than its reservation or valid pool IP, NAK it
		if reqIP != nil && !reqIP.IsUnspecified() && !reqIP.Equal(ip) {
			if netCfg.Authoritative {
				return s.makeNAK(req, gwIP)
			}
			return nil
		}

		leaseDur := time.Duration(netCfg.LeaseDurationSec) * time.Second
		if leaseDur <= 0 {
			leaseDur = 24 * time.Hour
		}
		now := time.Now().UTC()
		hostname := clientHostname
		devID := ""
		if known {
			devID = dev.ID
			hostname = dev.Hostname
		}

		var superseded []model.Lease
		s.mu.Lock()
		prev, existed := s.leases[ip.String()]
		lease := model.Lease{
			ID:         uuid.NewString(),
			Family:     4,
			NetworkID:  netCfg.ID,
			IP:         ip.String(),
			MAC:        mac,
			Hostname:   hostname,
			DeviceID:   devID,
			PoolName:   poolName,
			IsStatic:   isStatic,
			AcquiredAt: now,
			ExpiresAt:  now.Add(leaseDur),
			State:      "active",
		}
		if existed && prev.MAC == mac {
			lease.ID = prev.ID
		}
		for ipStr, l := range s.leases {
			if l.MAC == mac && l.NetworkID == netCfg.ID && ipStr != lease.IP && l.State == "active" {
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
		if s.disc != nil {
			s.disc.Observe(ctx, mac, lease.IP, hostname, fingerprint, netCfg.ID, netCfg.Interface)
		}
		if s.bus != nil {
			evType := bus.EventLeaseAcquired
			if existed && prev.MAC == mac && prev.State == "active" {
				evType = bus.EventLeaseRenewed
			}
			s.bus.Publish(bus.Event{Type: evType, Payload: lease})
		}

		resp, err := dhcpv4.NewReplyFromRequest(req,
			dhcpv4.WithMessageType(dhcpv4.MessageTypeAck),
			dhcpv4.WithServerIP(gwIP),
			dhcpv4.WithYourIP(ip),
		)
		if err != nil {
			return nil
		}
		s.applyOptions(resp, st, netCfg, pfx, gwIP, dev, known, true)
		return resp

	case dhcpv4.MessageTypeRelease:
		ip := req.ClientIPAddr
		if ip != nil && !ip.IsUnspecified() {
			s.releaseLease(ctx, ip.String(), mac)
		}
		return nil

	case dhcpv4.MessageTypeDecline:
		if srvID := req.ServerIdentifier(); srvID != nil && !srvID.IsUnspecified() && !srvID.Equal(gwIP) {
			return nil
		}
		ip := req.RequestedIPAddress()
		if ip == nil || ip.IsUnspecified() {
			return nil
		}
		addr, ok := netip.AddrFromSlice(ip.To4())
		if !ok || !pfx.Contains(addr) {
			return nil
		}
		ipStr := addr.String()
		var declinedLease model.Lease
		var matched bool
		s.mu.Lock()
		if l, exists := s.leases[ipStr]; exists && l.NetworkID == netCfg.ID && l.MAC == mac {
			declinedLease = l
			declinedLease.State = "declined"
			delete(s.leases, ipStr)
			s.declined[ipStr] = time.Now().UTC().Add(30 * time.Minute)
			matched = true
		}
		s.mu.Unlock()
		if matched {
			if s.stores != nil {
				_ = s.stores.Telemetry.DeleteLeaseByIP(ctx, ipStr)
			}
			if s.bus != nil {
				s.bus.Publish(bus.Event{Type: bus.EventLeaseReleased, Payload: declinedLease})
			}
		}
		return nil

	case dhcpv4.MessageTypeInform:
		resp, err := dhcpv4.NewReplyFromRequest(req,
			dhcpv4.WithMessageType(dhcpv4.MessageTypeAck),
			dhcpv4.WithServerIP(gwIP),
		)
		if err != nil {
			return nil
		}
		s.applyOptions(resp, st, netCfg, pfx, gwIP, dev, known, false)
		return resp
	}
	return nil
}

// RevokeLease forcibly revokes an active DHCPv4 lease by IP.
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

// PoolUtilization calculates live capacity and usage across all configured DHCPv4 pools.
func (s *Server) PoolUtilization() []PoolUtilization {
	st, _ := s.reg.State()
	now := time.Now().UTC()

	s.mu.Lock()
	activeIPs := make(map[string]struct{}, len(s.leases))
	for ip, l := range s.leases {
		if l.State == "active" && now.Before(l.ExpiresAt) {
			activeIPs[ip] = struct{}{}
		}
	}
	s.mu.Unlock()

	var out []PoolUtilization
	for _, n := range st.Networks {
		if !n.Enabled || !n.DHCPv4Enabled {
			continue
		}
		for _, pool := range n.DHCPv4Pools {
			start, err1 := netip.ParseAddr(pool.Start)
			end, err2 := netip.ParseAddr(pool.End)
			if err1 != nil || err2 != nil || !start.Is4() || !end.Is4() {
				continue
			}
			s32 := ip4ToUint32(start)
			e32 := ip4ToUint32(end)
			if e32 < s32 {
				continue
			}
			total := uint64(e32-s32) + 1
			var used uint64
			for ipStr := range activeIPs {
				if a, err := netip.ParseAddr(ipStr); err == nil && a.Is4() {
					v := ip4ToUint32(a)
					if v >= s32 && v <= e32 {
						used++
					}
				}
			}
			pct := 0.0
			if total > 0 {
				pct = float64(used) * 100.0 / float64(total)
			}
			out = append(out, PoolUtilization{
				NetworkID:   n.ID,
				NetworkName: n.Name,
				PoolName:    pool.Name,
				ClientClass: pool.ClientClass,
				Start:       pool.Start,
				End:         pool.End,
				Total:       total,
				Used:        used,
				Percent:     pct,
			})
		}
	}
	return out
}

func (s *Server) selectIP(netCfg model.Network, pfx netip.Prefix, mac string, dev *model.Device, known bool, requested net.IP) (net.IP, string, bool, bool) {
	// 1. Static reservation always wins
	if known && dev != nil {
		for _, r := range dev.Reservations {
			if r.NetworkID == netCfg.ID && r.IPv4 != "" {
				if ip := net.ParseIP(r.IPv4).To4(); ip != nil {
					return ip, "static", true, true
				}
			}
		}
	}

	// Build set of reserved IPs so dynamic pools never hand them out
	st, _ := s.reg.State()
	reservedIPs := make(map[string]struct{})
	if netCfg.IPv4Gateway != "" {
		reservedIPs[netCfg.IPv4Gateway] = struct{}{}
	}
	for _, d := range st.Devices {
		for _, r := range d.Reservations {
			if r.NetworkID == netCfg.ID && r.IPv4 != "" {
				reservedIPs[r.IPv4] = struct{}{}
			}
		}
	}

	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	isAvailable := func(ipStr string, ip net.IP) bool {
		if _, isRes := reservedIPs[ipStr]; isRes {
			return false
		}
		if until, decl := s.declined[ipStr]; decl && now.Before(until) {
			return false
		}
		if l, exists := s.leases[ipStr]; exists && l.State == "active" && now.Before(l.ExpiresAt) && l.MAC != mac {
			return false
		}
		if s.conflict != nil && s.conflict(netCfg.Interface, ip, mac) {
			return false
		}
		return true
	}

	// 2. Matching pools for this client's class
	matchingPools := make([]model.IPv4Pool, 0, len(netCfg.DHCPv4Pools))
	for _, pool := range netCfg.DHCPv4Pools {
		if poolMatchesClient(pool.ClientClass, dev, known) {
			matchingPools = append(matchingPools, pool)
		}
	}

	// 3. Check if requested IP is inside a matching pool and available
	if requested != nil && !requested.IsUnspecified() {
		if reqAddr, ok := netip.AddrFromSlice(requested.To4()); ok && pfx.Contains(reqAddr) {
			req32 := ip4ToUint32(reqAddr)
			for _, pool := range matchingPools {
				sA, e1 := netip.ParseAddr(pool.Start)
				eA, e2 := netip.ParseAddr(pool.End)
				if e1 == nil && e2 == nil && sA.Is4() && eA.Is4() && req32 >= ip4ToUint32(sA) && req32 <= ip4ToUint32(eA) {
					if isAvailable(reqAddr.String(), requested.To4()) {
						return requested.To4(), pool.Name, false, true
					}
				}
			}
		}
	}

	// 4. Reuse existing lease for this MAC if it falls in a matching pool and is still available
	for ipStr, l := range s.leases {
		if l.MAC == mac && l.NetworkID == netCfg.ID && l.State == "active" {
			if addr, err := netip.ParseAddr(ipStr); err == nil && addr.Is4() {
				v := ip4ToUint32(addr)
				for _, pool := range matchingPools {
					sA, e1 := netip.ParseAddr(pool.Start)
					eA, e2 := netip.ParseAddr(pool.End)
					if e1 == nil && e2 == nil && sA.Is4() && eA.Is4() && v >= ip4ToUint32(sA) && v <= ip4ToUint32(eA) {
						if ip4 := net.ParseIP(ipStr).To4(); ip4 != nil && isAvailable(ipStr, ip4) {
							return ip4, pool.Name, false, true
						}
					}
				}
			}
		}
	}

	// 5. Allocate first available IP in matching pools
	for _, pool := range matchingPools {
		sA, e1 := netip.ParseAddr(pool.Start)
		eA, e2 := netip.ParseAddr(pool.End)
		if e1 != nil || e2 != nil || !sA.Is4() || !eA.Is4() {
			continue
		}
		start32 := ip4ToUint32(sA)
		end32 := ip4ToUint32(eA)
		for cur := start32; cur <= end32; cur++ {
			ip := uint32ToIP4(cur)
			if isAvailable(ip.String(), ip) {
				return ip, pool.Name, false, true
			}
			if cur == 0xffffffff {
				break
			}
		}
	}

	return nil, "", false, false
}

func (s *Server) applyOptions(resp *dhcpv4.DHCPv4, st *model.DesiredState, netCfg model.Network, pfx netip.Prefix, gwIP net.IP, dev *model.Device, known bool, includeLeaseTime bool) {
	mask := net.CIDRMask(pfx.Bits(), 32)
	resp.UpdateOption(dhcpv4.OptServerIdentifier(gwIP))
	resp.UpdateOption(dhcpv4.OptSubnetMask(mask))
	resp.UpdateOption(dhcpv4.OptRouter(gwIP))
	if includeLeaseTime {
		leaseDur := time.Duration(netCfg.LeaseDurationSec) * time.Second
		if leaseDur <= 0 {
			leaseDur = 24 * time.Hour
		}
		resp.UpdateOption(dhcpv4.OptIPAddressLeaseTime(leaseDur))
	}

	var dnsIPs []net.IP
	for _, raw := range netCfg.DHCPv4DNSServers {
		if ip := net.ParseIP(raw).To4(); ip != nil {
			dnsIPs = append(dnsIPs, ip)
		}
	}
	if len(dnsIPs) == 0 {
		dnsIPs = []net.IP{gwIP}
	}
	resp.UpdateOption(dhcpv4.OptDNS(dnsIPs...))

	if st.System.LocalDomain != "" {
		resp.UpdateOption(dhcpv4.OptDomainName(st.System.LocalDomain))
	}
	if known && dev != nil && dev.Hostname != "" {
		resp.UpdateOption(dhcpv4.OptHostName(dev.Hostname))
	}

	// Emit custom configured DHCPv4 options
	for _, opt := range netCfg.DHCPv4Options {
		if encoded, ok := encodeCustomDHCPOption(opt); ok {
			resp.UpdateOption(encoded)
		} else {
			s.logger.Debug("skipping invalid custom dhcp4 option", "network", netCfg.ID, "code", opt.Code, "value", opt.Value)
		}
	}
}

func encodeCustomDHCPOption(opt model.DHCPOption) (dhcpv4.Option, bool) {
	if opt.Code == 0 || opt.Code == 255 || opt.Code == uint8(dhcpv4.OptionDHCPMessageType) {
		return dhcpv4.Option{}, false
	}
	val := strings.TrimSpace(opt.Value)
	if val == "" {
		return dhcpv4.Option{}, false
	}
	payload, ok := parseDHCPOptionPayload(opt.Code, val)
	if !ok || len(payload) == 0 {
		return dhcpv4.Option{}, false
	}
	return dhcpv4.OptGeneric(dhcpv4.GenericOptionCode(opt.Code), payload), true
}

func parseDHCPOptionPayload(code uint8, val string) ([]byte, bool) {
	lower := strings.ToLower(val)

	// Explicit hex encoding: 0x... or hex:...
	if strings.HasPrefix(lower, "0x") || strings.HasPrefix(lower, "hex:") {
		rawHex := val[2:]
		if strings.HasPrefix(lower, "hex:") {
			rawHex = val[4:]
		}
		rawHex = strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.TrimSpace(rawHex))
		if rawHex == "" || len(rawHex)%2 != 0 {
			return nil, false
		}
		b, err := hex.DecodeString(rawHex)
		if err != nil {
			return nil, false
		}
		return b, true
	}

	// Explicit type prefixes for custom/site-specific option codes
	if strings.HasPrefix(lower, "u16:") || strings.HasPrefix(lower, "uint16:") {
		raw := strings.TrimSpace(val[strings.IndexByte(val, ':')+1:])
		v, err := strconv.ParseUint(raw, 0, 16)
		if err != nil {
			return nil, false
		}
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(v))
		return b[:], true
	}
	if strings.HasPrefix(lower, "u32:") || strings.HasPrefix(lower, "uint32:") {
		raw := strings.TrimSpace(val[strings.IndexByte(val, ':')+1:])
		v, err := strconv.ParseUint(raw, 0, 32)
		if err != nil {
			return nil, false
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v))
		return b[:], true
	}
	if strings.HasPrefix(lower, "str:") {
		return []byte(val[4:]), true
	}

	switch code {
	// IPv4 / comma-separated IPv4 list options (RFC 2132 + 150 TFTP server address)
	case 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 28, 32, 33, 41, 42, 44, 45, 48, 49, 50, 54, 65, 68, 69, 70, 71, 72, 73, 74, 75, 76, 150:
		return parseIPv4ListBytes(val)

	// uint16 options (RFC 2132)
	case 22, 26, 57:
		v, err := strconv.ParseUint(val, 0, 16)
		if err != nil {
			return nil, false
		}
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(v))
		return b[:], true

	// uint32 options (RFC 2132)
	case 24, 35, 38, 51, 58, 59:
		v, err := strconv.ParseUint(val, 0, 32)
		if err != nil {
			return nil, false
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v))
		return b[:], true

	// int32 time-offset (RFC 2132 option 2)
	case 2:
		v, err := strconv.ParseInt(val, 0, 32)
		if err != nil {
			return nil, false
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(int32(v)))
		return b[:], true

	// uint8 / boolean options
	case 19, 20, 23, 27, 29, 30, 31, 34, 36, 37, 39, 46:
		switch lower {
		case "true", "yes":
			return []byte{1}, true
		case "false", "no":
			return []byte{0}, true
		}
		v, err := strconv.ParseUint(val, 0, 8)
		if err != nil {
			return nil, false
		}
		return []byte{uint8(v)}, true

	// RFC 3397 Domain Search List (option 119)
	case 119:
		parts := strings.Split(val, ",")
		labels := make([]string, 0, len(parts))
		for _, p := range parts {
			if d := strings.Trim(strings.TrimSpace(p), "."); d != "" {
				labels = append(labels, d)
			}
		}
		if len(labels) == 0 {
			return nil, false
		}
		return (&rfc1035label.Labels{Labels: labels}).ToBytes(), true

	// Standard string options (hostname, domain, TFTP server name, bootfile, captive portal, WPAD)
	case 12, 14, 15, 17, 18, 40, 47, 56, 60, 64, 66, 67, 114, 252:
		return []byte(val), true

	default:
		// For custom/private option codes: IPv4 / comma-separated IPv4 list first, else raw string bytes
		if b, ok := parseIPv4ListBytes(val); ok {
			return b, true
		}
		return []byte(val), true
	}
}

func parseIPv4ListBytes(val string) ([]byte, bool) {
	parts := strings.Split(val, ",")
	out := make([]byte, 0, len(parts)*4)
	for _, p := range parts {
		addr, err := netip.ParseAddr(strings.TrimSpace(p))
		if err != nil || !addr.Is4() {
			return nil, false
		}
		b := addr.As4()
		out = append(out, b[:]...)
	}
	return out, len(out) > 0
}

func (s *Server) makeNAK(req *dhcpv4.DHCPv4, gwIP net.IP) *dhcpv4.DHCPv4 {
	resp, err := dhcpv4.NewReplyFromRequest(req,
		dhcpv4.WithMessageType(dhcpv4.MessageTypeNak),
		dhcpv4.WithServerIP(gwIP),
	)
	if err != nil {
		return nil
	}
	resp.UpdateOption(dhcpv4.OptServerIdentifier(gwIP))
	return resp
}

func (s *Server) releaseLease(ctx context.Context, ip, mac string) {
	s.mu.Lock()
	l, ok := s.leases[ip]
	if ok && l.MAC == mac {
		l.State = "released"
		delete(s.leases, ip)
	} else {
		ok = false
	}
	s.mu.Unlock()
	if ok {
		if s.stores != nil {
			_ = s.stores.Telemetry.MarkLeaseState(ctx, ip, "released")
		}
		if s.bus != nil {
			s.bus.Publish(bus.Event{Type: bus.EventLeaseReleased, Payload: l})
		}
	}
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
	for ip, until := range s.declined {
		if now.After(until) {
			delete(s.declined, ip)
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

func poolMatchesClient(class string, dev *model.Device, known bool) bool {
	switch class {
	case "", "any":
		return true
	case "known":
		return known
	case "unknown":
		return !known
	default:
		if strings.HasPrefix(class, "tag:") && known && dev != nil {
			tag := strings.TrimPrefix(class, "tag:")
			for _, g := range dev.Groups {
				if g == tag {
					return true
				}
			}
		}
		return false
	}
}

func findNetworkByInterface(st *model.DesiredState, iface string) (model.Network, bool) {
	for _, n := range st.Networks {
		if n.Interface == iface {
			return n, true
		}
	}
	return model.Network{}, false
}

func ip4ToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToIP4(v uint32) net.IP {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, v)
	return ip
}

func extractFingerprint(req *dhcpv4.DHCPv4) string {
	var parts []string
	if vc := req.ClassIdentifier(); vc != "" {
		parts = append(parts, "vc:"+vc)
	}
	if prl := req.ParameterRequestList(); len(prl) > 0 {
		codes := make([]string, len(prl))
		for i, c := range prl {
			codes[i] = fmt.Sprintf("%d", c.Code())
		}
		parts = append(parts, "prl:"+strings.Join(codes, ","))
	}
	return strings.Join(parts, ";")
}
