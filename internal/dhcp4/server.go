package dhcp4

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"

	"github.com/elee1766/shepherd/internal/bus"
	"github.com/elee1766/shepherd/internal/discovery"
	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/registry"
	"github.com/elee1766/shepherd/internal/store"
)

// ConflictChecker optionally checks (e.g. via ARP) if an IP is already active on the LAN.
type ConflictChecker func(iface string, ip net.IP) bool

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

// Server is Shepherd's authoritative DHCPv4 server replacing kea-dhcp4.
type Server struct {
	reg      *registry.Manager
	stores   *store.Stores
	bus      *bus.Bus
	disc     *discovery.Service
	logger   *slog.Logger
	conflict ConflictChecker

	mu       sync.Mutex
	leases   map[string]model.Lease // ip -> lease
	declined map[string]time.Time   // ip -> declined until
	servers  []*server4.Server

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func NewServer(reg *registry.Manager, stores *store.Stores, evBus *bus.Bus, disc *discovery.Service, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		reg:      reg,
		stores:   stores,
		bus:      evBus,
		disc:     disc,
		logger:   logger,
		leases:   make(map[string]model.Lease),
		declined: make(map[string]time.Time),
		stopCh:   make(chan struct{}),
	}
}

func (s *Server) SetConflictChecker(fn ConflictChecker) {
	s.mu.Lock()
	s.conflict = fn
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

// Start binds UDP port 67 on every enabled DHCPv4 network interface and runs the lease reaper.
func (s *Server) Start(ctx context.Context) error {
	if err := s.LoadLeases(ctx); err != nil {
		return err
	}
	st, _ := s.reg.State()
	for _, n := range st.Networks {
		if !n.Enabled || !n.DHCPv4Enabled || n.Interface == "" {
			continue
		}
		netCfg := n
		srv, err := server4.NewServer(netCfg.Interface, &net.UDPAddr{IP: net.IPv4zero, Port: dhcpv4.ServerPort},
			func(conn net.PacketConn, peer net.Addr, req *dhcpv4.DHCPv4) {
				resp := s.HandlePacket(ctx, netCfg.Interface, req)
				if resp == nil {
					return
				}
				dest := peer
				if req.IsBroadcast() || req.GatewayIPAddr.Equal(net.IPv4zero) {
					dest = &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ClientPort}
				}
				if _, err := conn.WriteTo(resp.ToBytes(), dest); err != nil {
					s.logger.Debug("dhcp4 write response failed", "iface", netCfg.Interface, "err", err)
				}
			},
		)
		if err != nil {
			s.logger.Warn("failed to bind dhcp4 listener", "iface", netCfg.Interface, "err", err)
			continue
		}
		s.mu.Lock()
		s.servers = append(s.servers, srv)
		s.mu.Unlock()

		s.wg.Add(1)
		go func(sv *server4.Server, iface string) {
			defer s.wg.Done()
			if err := sv.Serve(); err != nil {
				s.logger.Debug("dhcp4 server exited", "iface", iface, "err", err)
			}
		}(srv, netCfg.Interface)
	}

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
	s.mu.Lock()
	servers := append([]*server4.Server(nil), s.servers...)
	s.mu.Unlock()
	for _, sv := range servers {
		_ = sv.Close()
	}
	s.wg.Wait()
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
		ip, poolName, isStatic, ok := s.selectIP(netCfg, pfx, mac, dev, known, req.RequestedIPAddress())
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
		s.applyOptions(resp, st, netCfg, pfx, gwIP, dev, known)
		_ = poolName
		_ = isStatic
		return resp

	case dhcpv4.MessageTypeRequest:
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
		s.leases[lease.IP] = lease
		s.mu.Unlock()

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
		s.applyOptions(resp, st, netCfg, pfx, gwIP, dev, known)
		return resp

	case dhcpv4.MessageTypeRelease:
		ip := req.ClientIPAddr
		if ip != nil && !ip.IsUnspecified() {
			s.releaseLease(ctx, ip.String(), mac)
		}
		return nil

	case dhcpv4.MessageTypeDecline:
		ip := req.RequestedIPAddress()
		if ip != nil && !ip.IsUnspecified() {
			s.mu.Lock()
			s.declined[ip.String()] = time.Now().UTC().Add(30 * time.Minute)
			delete(s.leases, ip.String())
			s.mu.Unlock()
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
		s.applyOptions(resp, st, netCfg, pfx, gwIP, dev, known)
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
		if s.conflict != nil && s.conflict(netCfg.Interface, ip) {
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
				if e1 == nil && e2 == nil && req32 >= ip4ToUint32(sA) && req32 <= ip4ToUint32(eA) {
					if isAvailable(reqAddr.String(), requested.To4()) {
						return requested.To4(), pool.Name, false, true
					}
				}
			}
		}
	}

	// 4. Reuse existing lease for this MAC if it falls in a matching pool
	for ipStr, l := range s.leases {
		if l.MAC == mac && l.NetworkID == netCfg.ID && l.State == "active" {
			if addr, err := netip.ParseAddr(ipStr); err == nil && addr.Is4() {
				v := ip4ToUint32(addr)
				for _, pool := range matchingPools {
					sA, e1 := netip.ParseAddr(pool.Start)
					eA, e2 := netip.ParseAddr(pool.End)
					if e1 == nil && e2 == nil && v >= ip4ToUint32(sA) && v <= ip4ToUint32(eA) {
						return net.ParseIP(ipStr).To4(), pool.Name, false, true
					}
				}
			}
		}
	}

	// 5. Allocate first available IP in matching pools
	for _, pool := range matchingPools {
		sA, e1 := netip.ParseAddr(pool.Start)
		eA, e2 := netip.ParseAddr(pool.End)
		if e1 != nil || e2 != nil {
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

func (s *Server) applyOptions(resp *dhcpv4.DHCPv4, st *model.DesiredState, netCfg model.Network, pfx netip.Prefix, gwIP net.IP, dev *model.Device, known bool) {
	leaseDur := time.Duration(netCfg.LeaseDurationSec) * time.Second
	if leaseDur <= 0 {
		leaseDur = 24 * time.Hour
	}
	mask := net.CIDRMask(pfx.Bits(), 32)
	resp.UpdateOption(dhcpv4.OptServerIdentifier(gwIP))
	resp.UpdateOption(dhcpv4.OptSubnetMask(mask))
	resp.UpdateOption(dhcpv4.OptRouter(gwIP))
	resp.UpdateOption(dhcpv4.OptIPAddressLeaseTime(leaseDur))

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
