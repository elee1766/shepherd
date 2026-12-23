package ra

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mdlayher/ndp"

	"github.com/elee1766/shepherd/internal/bus"
	"github.com/elee1766/shepherd/internal/dhcp6"
	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/registry"
)

// InterfaceStatus reports current IPv6 Router Advertisement state for one interface.
type InterfaceStatus struct {
	NetworkID         string    `json:"network_id"`
	Interface         string    `json:"interface"`
	ActivePrefix      string    `json:"active_prefix,omitempty"`
	DeprecatedPrefix  string    `json:"deprecated_prefix,omitempty"`
	ManagedFlag       bool      `json:"managed_flag"`
	OtherConfigFlag   bool      `json:"other_config_flag"`
	AutonomousFlag    bool      `json:"autonomous_flag"`
	MTU               int       `json:"mtu"`
	RDNSS             string    `json:"rdnss,omitempty"`
	LastAdvertisedAt  time.Time `json:"last_advertised_at,omitempty"`
	AdvertisementsSent uint64   `json:"advertisements_sent"`
}

// Daemon sends periodic and solicited ICMPv6 Router Advertisements, replacing radvd.
type Daemon struct {
	reg    *registry.Manager
	bus    *bus.Bus
	logger *slog.Logger

	mu                sync.RWMutex
	activePrefixes    map[string]netip.Prefix
	deprecatedPrefix  map[string]netip.Prefix
	deprecatedUntil   map[string]time.Time
	stats             map[string]*InterfaceStatus

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func NewDaemon(reg *registry.Manager, evBus *bus.Bus, logger *slog.Logger) *Daemon {
	if logger == nil {
		logger = slog.Default()
	}
	return &Daemon{
		reg:              reg,
		bus:              evBus,
		logger:           logger,
		activePrefixes:   make(map[string]netip.Prefix),
		deprecatedPrefix: make(map[string]netip.Prefix),
		deprecatedUntil:  make(map[string]time.Time),
		stats:            make(map[string]*InterfaceStatus),
		stopCh:           make(chan struct{}),
	}
}

// UpdatePrefix updates the advertised /64 prefix for networkID, deprecating the previous prefix gracefully.
func (d *Daemon) UpdatePrefix(networkID string, newPfx netip.Prefix) {
	newPfx = newPfx.Masked()
	d.mu.Lock()
	defer d.mu.Unlock()
	if old, ok := d.activePrefixes[networkID]; ok && old.IsValid() && old != newPfx {
		d.deprecatedPrefix[networkID] = old
		d.deprecatedUntil[networkID] = time.Now().UTC().Add(30 * time.Minute)
	}
	d.activePrefixes[networkID] = newPfx
}

// BuildAdvertisement constructs the exact ICMPv6 RouterAdvertisement for netCfg.
func (d *Daemon) BuildAdvertisement(st *model.DesiredState, netCfg model.Network, srcMAC net.HardwareAddr) *ndp.RouterAdvertisement {
	ra := &ndp.RouterAdvertisement{
		CurrentHopLimit:      64,
		ManagedConfiguration: netCfg.RAManagedFlag,
		OtherConfiguration:   netCfg.RAOtherConfigFlag,
		RouterLifetime:       30 * time.Minute,
	}

	if len(srcMAC) == 6 {
		ra.Options = append(ra.Options, &ndp.LinkLayerAddress{
			Direction: ndp.Source,
			Addr:      srcMAC,
		})
	}
	mtu := netCfg.RAMTU
	if mtu <= 0 {
		mtu = 1500
	}
	ra.Options = append(ra.Options, ndp.NewMTU(uint32(mtu)))

	d.mu.RLock()
	active := d.activePrefixes[netCfg.ID]
	dep := d.deprecatedPrefix[netCfg.ID]
	depUntil := d.deprecatedUntil[netCfg.ID]
	d.mu.RUnlock()

	if !active.IsValid() && netCfg.IPv6Prefix != "" {
		if parsed, err := netip.ParsePrefix(netCfg.IPv6Prefix); err == nil && parsed.Addr().Is6() {
			active = parsed.Masked()
		}
	}

	if active.IsValid() {
		ra.Options = append(ra.Options, &ndp.PrefixInformation{
			PrefixLength:                   uint8(active.Bits()),
			OnLink:                         true,
			AutonomousAddressConfiguration: netCfg.RAAutonomousFlag,
			ValidLifetime:                  24 * time.Hour,
			PreferredLifetime:              4 * time.Hour,
			Prefix:                         active.Addr(),
		})
	}

	// Graceful deprecation of old ISP PD prefix so clients stop using stale addresses immediately
	if dep.IsValid() && time.Now().UTC().Before(depUntil) {
		ra.Options = append(ra.Options, &ndp.PrefixInformation{
			PrefixLength:                   uint8(dep.Bits()),
			OnLink:                         true,
			AutonomousAddressConfiguration: netCfg.RAAutonomousFlag,
			ValidLifetime:                  2 * time.Minute,
			PreferredLifetime:              0,
			Prefix:                         dep.Addr(),
		})
	}

	if netCfg.RAAdvertiseDNS {
		var dnsAddr netip.Addr
		if netCfg.DHCPv6DNSServer != "" {
			if a, err := netip.ParseAddr(netCfg.DHCPv6DNSServer); err == nil && a.Is6() {
				dnsAddr = a
			}
		}
		if !dnsAddr.IsValid() && active.IsValid() {
			b := active.Masked().Addr().As16()
			binary.BigEndian.PutUint64(b[8:16], 1)
			dnsAddr = netip.AddrFrom16(b)
		}
		if dnsAddr.IsValid() {
			ra.Options = append(ra.Options, &ndp.RecursiveDNSServer{
				Lifetime: 30 * time.Minute,
				Servers:  []netip.Addr{dnsAddr},
			})
		}
		if st != nil && st.System.LocalDomain != "" {
			ra.Options = append(ra.Options, &ndp.DNSSearchList{
				Lifetime:    30 * time.Minute,
				DomainNames: []string{st.System.LocalDomain},
			})
		}
	}

	return ra
}

// Start launches ICMPv6 RA listeners/advertisers on all RA-enabled interfaces.
func (d *Daemon) Start(ctx context.Context) {
	// Subscribe to prefix rotation events from DHCPv6/Netlink
	if d.bus != nil {
		ch, unsub := d.bus.Subscribe(bus.EventPrefixChanged)
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			defer unsub()
			for {
				select {
				case <-d.stopCh:
					return
				case <-ctx.Done():
					return
				case ev, ok := <-ch:
					if !ok {
						return
					}
					if pe, ok := ev.Payload.(dhcp6.PrefixEvent); ok && pe.NewPrefix.IsValid() {
						d.UpdatePrefix(pe.NetworkID, pe.NewPrefix)
					}
				}
			}
		}()
	}

	st, _ := d.reg.State()
	for _, n := range st.Networks {
		if !n.Enabled || !n.RAEnabled || n.IPv6Mode == "disabled" || n.Interface == "" {
			continue
		}
		netCfg := n
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.serveInterface(ctx, netCfg)
		}()
	}
}

func (d *Daemon) Stop() {
	select {
	case <-d.stopCh:
	default:
		close(d.stopCh)
	}
	d.wg.Wait()
}

func (d *Daemon) Status() []InterfaceStatus {
	st, _ := d.reg.State()
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]InterfaceStatus, 0, len(st.Networks))
	for _, n := range st.Networks {
		if !n.Enabled || !n.RAEnabled || n.IPv6Mode == "disabled" {
			continue
		}
		item := InterfaceStatus{
			NetworkID:       n.ID,
			Interface:       n.Interface,
			ManagedFlag:     n.RAManagedFlag,
			OtherConfigFlag: n.RAOtherConfigFlag,
			AutonomousFlag:  n.RAAutonomousFlag,
			MTU:             n.RAMTU,
			RDNSS:           n.DHCPv6DNSServer,
		}
		if p, ok := d.activePrefixes[n.ID]; ok && p.IsValid() {
			item.ActivePrefix = p.String()
		} else if n.IPv6Prefix != "" {
			item.ActivePrefix = n.IPv6Prefix
		}
		if dep, ok := d.deprecatedPrefix[n.ID]; ok && dep.IsValid() && time.Now().UTC().Before(d.deprecatedUntil[n.ID]) {
			item.DeprecatedPrefix = dep.String()
		}
		if stRec, ok := d.stats[n.ID]; ok {
			item.LastAdvertisedAt = stRec.LastAdvertisedAt
			item.AdvertisementsSent = stRec.AdvertisementsSent
		}
		out = append(out, item)
	}
	return out
}

func (d *Daemon) serveInterface(ctx context.Context, netCfg model.Network) {
	ifi, err := net.InterfaceByName(netCfg.Interface)
	if err != nil {
		d.logger.Warn("ra interface not found", "iface", netCfg.Interface, "err", err)
		return
	}
	conn, _, err := ndp.Listen(ifi, ndp.LinkLocal)
	if err != nil {
		d.logger.Warn("ra ndp listen failed (needs CAP_NET_RAW)", "iface", netCfg.Interface, "err", err)
		return
	}
	defer conn.Close()

	interval := time.Duration(netCfg.RAMaxIntervalSec) * time.Second
	if interval <= 0 {
		interval = 15 * time.Second
	}

	sendRA := func(dst netip.Addr) {
		st, _ := d.reg.State()
		var curNet model.Network = netCfg
		for _, n := range st.Networks {
			if n.ID == netCfg.ID {
				curNet = n
				break
			}
		}
		msg := d.BuildAdvertisement(st, curNet, ifi.HardwareAddr)
		if err := conn.WriteTo(msg, nil, dst); err != nil {
			d.logger.Debug("ra send failed", "iface", netCfg.Interface, "err", err)
			return
		}
		d.mu.Lock()
		rec, ok := d.stats[netCfg.ID]
		if !ok {
			rec = &InterfaceStatus{NetworkID: netCfg.ID, Interface: netCfg.Interface}
			d.stats[netCfg.ID] = rec
		}
		rec.LastAdvertisedAt = time.Now().UTC()
		rec.AdvertisementsSent++
		d.mu.Unlock()
	}

	allNodes := netip.MustParseAddr("ff02::1")
	sendRA(allNodes)

	// Reader goroutine for Router Solicitations
	rsCh := make(chan netip.Addr, 16)
	go func() {
		for {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			msg, _, from, err := conn.ReadFrom()
			if err != nil {
				select {
				case <-d.stopCh:
					return
				case <-ctx.Done():
					return
				default:
					continue
				}
			}
			if _, ok := msg.(*ndp.RouterSolicitation); ok {
				dst := allNodes
				if from.IsLinkLocalUnicast() {
					dst = from
				}
				select {
				case rsCh <- dst:
				default:
				}
			}
		}
	}()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-d.stopCh:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			sendRA(allNodes)
		case dst := <-rsCh:
			sendRA(dst)
		}
	}
}
