package ra

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/net/ipv6"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/dataplane/dhcp6"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
)

// InterfaceStatus reports current IPv6 Router Advertisement state for one interface.
type InterfaceStatus struct {
	NetworkID          string    `json:"network_id"`
	Interface          string    `json:"interface"`
	ActivePrefix       string    `json:"active_prefix,omitempty"`
	DeprecatedPrefix   string    `json:"deprecated_prefix,omitempty"`
	ManagedFlag        bool      `json:"managed_flag"`
	OtherConfigFlag    bool      `json:"other_config_flag"`
	AutonomousFlag     bool      `json:"autonomous_flag"`
	MTU                int       `json:"mtu"`
	RDNSS              string    `json:"rdnss,omitempty"`
	LastAdvertisedAt   time.Time `json:"last_advertised_at,omitempty"`
	AdvertisementsSent uint64    `json:"advertisements_sent"`
}

type raConn interface {
	WriteTo(m ndp.Message, cm *ipv6.ControlMessage, dst netip.Addr) error
	ReadFrom() (ndp.Message, *ipv6.ControlMessage, netip.Addr, error)
	Close() error
}

type raIfaceConfig struct {
	networkID       string
	managedFlag     bool
	otherConfigFlag bool
	autonomousFlag  bool
	mtu             int
	maxIntervalSec  int
	advertiseDNS    bool
	dnsServer       string
	ipv6Mode        string
	ipv6Prefix      string
}

func raIfaceConfigFrom(n model.Network) raIfaceConfig {
	return raIfaceConfig{
		networkID:       n.ID,
		managedFlag:     n.RAManagedFlag,
		otherConfigFlag: n.RAOtherConfigFlag,
		autonomousFlag:  n.RAAutonomousFlag,
		mtu:             n.RAMTU,
		maxIntervalSec:  n.RAMaxIntervalSec,
		advertiseDNS:    n.RAAdvertiseDNS,
		dnsServer:       n.DHCPv6DNSServer,
		ipv6Mode:        n.IPv6Mode,
		ipv6Prefix:      n.IPv6Prefix,
	}
}

type ifaceWorker struct {
	iface    string
	cfg      raIfaceConfig
	cancel   context.CancelFunc
	reloadCh chan model.Network
	done     chan struct{}
	exited   atomic.Bool
}

func (w *ifaceWorker) notifyReload(netCfg model.Network) {
	// Replace any unread queued reload with the freshest configuration.
	select {
	case <-w.reloadCh:
	default:
	}
	select {
	case w.reloadCh <- netCfg:
	default:
	}
}

// Daemon sends periodic and solicited ICMPv6 Router Advertisements, replacing radvd.
type Daemon struct {
	reg      *registry.Manager
	bus      *bus.Bus
	logger   *slog.Logger
	listenFn func(iface string) (raConn, net.HardwareAddr, error)

	mu               sync.RWMutex
	activePrefixes   map[string]netip.Prefix
	deprecatedPrefix map[string]netip.Prefix
	deprecatedUntil  map[string]time.Time
	stats            map[string]*InterfaceStatus

	reconcileMu sync.Mutex
	stopped     bool
	workers     map[string]*ifaceWorker // iface -> active worker

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func NewDaemon(reg *registry.Manager, evBus *bus.Bus, logger *slog.Logger) *Daemon {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Daemon{
		reg:              reg,
		bus:              evBus,
		logger:           logger,
		listenFn:         defaultListenNDP,
		activePrefixes:   make(map[string]netip.Prefix),
		deprecatedPrefix: make(map[string]netip.Prefix),
		deprecatedUntil:  make(map[string]time.Time),
		stats:            make(map[string]*InterfaceStatus),
		workers:          make(map[string]*ifaceWorker),
		stopCh:           make(chan struct{}),
	}
}

type ndpMulticastConn interface {
	JoinGroup(group netip.Addr) error
	Close() error
}

func joinAllRoutersGroup(conn ndpMulticastConn) error {
	if err := conn.JoinGroup(netip.IPv6LinkLocalAllRouters()); err != nil {
		_ = conn.Close()
		return err
	}
	return nil
}

func defaultListenNDP(iface string) (raConn, net.HardwareAddr, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, nil, err
	}
	conn, _, err := ndp.Listen(ifi, ndp.LinkLocal)
	if err != nil {
		return nil, nil, err
	}
	if err := joinAllRoutersGroup(conn); err != nil {
		return nil, nil, err
	}
	return conn, ifi.HardwareAddr, nil
}

// UpdatePrefix updates the advertised /64 prefix for networkID, deprecating the previous prefix gracefully.
func (d *Daemon) UpdatePrefix(networkID string, newPfx netip.Prefix) {
	if !newPfx.IsValid() {
		return
	}
	newPfx = newPfx.Masked()
	d.mu.Lock()
	if old, ok := d.activePrefixes[networkID]; ok && old.IsValid() && old != newPfx {
		d.deprecatedPrefix[networkID] = old
		d.deprecatedUntil[networkID] = time.Now().UTC().Add(30 * time.Minute)
	}
	d.activePrefixes[networkID] = newPfx
	d.mu.Unlock()
}

// resolvePrefixesLocked returns the active prefix and any still-deprecating old prefix for netCfg.
// Caller must hold d.mu (read or write).
func (d *Daemon) resolvePrefixesLocked(netCfg model.Network, now time.Time) (active, deprecated netip.Prefix) {
	active = d.activePrefixes[netCfg.ID]
	if !active.IsValid() && netCfg.IPv6Prefix != "" {
		if parsed, err := netip.ParsePrefix(netCfg.IPv6Prefix); err == nil && parsed.Addr().Is6() {
			active = parsed.Masked()
		}
	}
	if dep := d.deprecatedPrefix[netCfg.ID]; dep.IsValid() && now.Before(d.deprecatedUntil[netCfg.ID]) {
		deprecated = dep
	}
	return active, deprecated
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
	active, dep := d.resolvePrefixesLocked(netCfg, time.Now().UTC())
	d.mu.RUnlock()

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
	if dep.IsValid() {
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
			b := active.Addr().As16()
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

// Start launches ICMPv6 RA listeners/advertisers on all RA-enabled interfaces and
// reconciles dynamically on EventConfigApplied and EventPrefixChanged.
func (d *Daemon) Start(ctx context.Context) {
	if d.bus != nil {
		pfxCh, unsubPfx := d.bus.Subscribe(bus.EventPrefixChanged)
		cfgCh, unsubCfg := d.bus.Subscribe(bus.EventConfigApplied)
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			defer unsubPfx()
			defer unsubCfg()
			for pfxCh != nil || cfgCh != nil {
				select {
				case <-d.stopCh:
					return
				case <-ctx.Done():
					return
				case ev, ok := <-pfxCh:
					if !ok {
						pfxCh = nil
						continue
					}
					if pe, ok := ev.Payload.(dhcp6.PrefixEvent); ok && pe.NewPrefix.IsValid() {
						d.UpdatePrefix(pe.NetworkID, pe.NewPrefix)
						d.triggerNetworkRA(pe.NetworkID)
					}
				case _, ok := <-cfgCh:
					if !ok {
						cfgCh = nil
						continue
					}
					d.reconcile(ctx)
				}
			}
		}()
	}

	d.reconcile(ctx)

	// Cancel all workers promptly if ctx is canceled before Stop()
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		select {
		case <-d.stopCh:
		case <-ctx.Done():
			d.stopAllWorkers()
		}
	}()
}

func (d *Daemon) Stop() {
	select {
	case <-d.stopCh:
	default:
		close(d.stopCh)
	}
	d.stopAllWorkers()
	d.wg.Wait()
}

func (d *Daemon) stopAllWorkers() {
	d.reconcileMu.Lock()
	d.stopped = true
	active := make([]*ifaceWorker, 0, len(d.workers))
	for iface, w := range d.workers {
		delete(d.workers, iface)
		active = append(active, w)
	}
	d.reconcileMu.Unlock()

	for _, w := range active {
		w.cancel()
		<-w.done
	}
}

func (d *Daemon) triggerNetworkRA(networkID string) {
	st, _ := d.reg.State()
	for _, n := range st.Networks {
		if n.ID == networkID {
			d.reconcileMu.Lock()
			w := d.workers[n.Interface]
			d.reconcileMu.Unlock()
			if w != nil && !w.exited.Load() {
				w.notifyReload(n)
			}
			return
		}
	}
}

func (d *Daemon) reconcile(ctx context.Context) {
	d.reconcileMu.Lock()
	defer d.reconcileMu.Unlock()
	if d.stopped || ctx.Err() != nil {
		return
	}

	st, _ := d.reg.State()
	desired := make(map[string]model.Network)
	for _, n := range st.Networks {
		if !n.Enabled || !n.RAEnabled || n.IPv6Mode == "disabled" || n.Interface == "" {
			continue
		}
		if n.IPv6Mode == "static" && n.IPv6Prefix != "" {
			if p, err := netip.ParsePrefix(n.IPv6Prefix); err == nil && p.Addr().Is6() {
				d.UpdatePrefix(n.ID, p)
			}
		}
		desired[n.Interface] = n
	}

	// Stop workers for interfaces where RA was disabled or network was removed
	for iface, w := range d.workers {
		if _, ok := desired[iface]; !ok {
			delete(d.workers, iface)
			w.cancel()
			<-w.done
			d.logger.Info("ra interface stopped", "iface", iface)
		}
	}

	// Start new workers or live-update changed RA parameters (M/O/A flags, MTU, interval, DNS)
	for iface, netCfg := range desired {
		wantCfg := raIfaceConfigFrom(netCfg)
		if existing, ok := d.workers[iface]; ok {
			if existing.exited.Load() {
				// Previous worker exited (e.g. interface wasn't ready yet); clean up and retry
				delete(d.workers, iface)
				<-existing.done
			} else if existing.cfg.networkID != wantCfg.networkID {
				delete(d.workers, iface)
				existing.cancel()
				<-existing.done
			} else {
				if existing.cfg != wantCfg {
					existing.cfg = wantCfg
					existing.notifyReload(netCfg)
					d.logger.Info("ra interface config reloaded", "iface", iface, "network", netCfg.ID)
				}
				continue
			}
		}

		ifCtx, cancel := context.WithCancel(ctx)
		w := &ifaceWorker{
			iface:    iface,
			cfg:      wantCfg,
			cancel:   cancel,
			reloadCh: make(chan model.Network, 1),
			done:     make(chan struct{}),
		}
		d.workers[iface] = w
		d.wg.Add(1)
		go func(worker *ifaceWorker, cfg model.Network) {
			defer d.wg.Done()
			defer func() {
				worker.exited.Store(true)
				close(worker.done)
			}()
			d.serveInterface(ifCtx, cfg, worker.reloadCh)
		}(w, netCfg)
	}
}

func (d *Daemon) Status() []InterfaceStatus {
	st, _ := d.reg.State()
	now := time.Now().UTC()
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
		active, dep := d.resolvePrefixesLocked(n, now)
		if active.IsValid() {
			item.ActivePrefix = active.String()
		}
		if dep.IsValid() {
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

func raInterval(netCfg model.Network) time.Duration {
	if netCfg.RAMaxIntervalSec > 0 {
		return time.Duration(netCfg.RAMaxIntervalSec) * time.Second
	}
	return 15 * time.Second
}

func (d *Daemon) serveInterface(ctx context.Context, netCfg model.Network, reloadCh <-chan model.Network) {
	conn, srcMAC, err := d.listenFn(netCfg.Interface)
	if err != nil {
		d.logger.Warn("ra ndp listen failed (needs CAP_NET_RAW or valid interface)", "iface", netCfg.Interface, "err", err)
		return
	}

	curNet := netCfg
	curInterval := raInterval(curNet)

	sendRA := func(dst netip.Addr) {
		st, _ := d.reg.State()
		liveNet := curNet
		for _, n := range st.Networks {
			if n.ID == curNet.ID {
				liveNet = n
				break
			}
		}
		msg := d.BuildAdvertisement(st, liveNet, srcMAC)
		if err := conn.WriteTo(msg, nil, dst); err != nil {
			d.logger.Debug("ra send failed", "iface", curNet.Interface, "err", err)
			return
		}
		d.mu.Lock()
		rec, ok := d.stats[curNet.ID]
		if !ok {
			rec = &InterfaceStatus{NetworkID: curNet.ID, Interface: curNet.Interface}
			d.stats[curNet.ID] = rec
		}
		rec.LastAdvertisedAt = time.Now().UTC()
		rec.AdvertisementsSent++
		d.mu.Unlock()
	}

	allNodes := netip.MustParseAddr("ff02::1")
	sendRA(allNodes)

	// Reader goroutine for Router Solicitations; unblocks immediately when conn is closed on exit.
	rsCh := make(chan netip.Addr, 16)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		var backoff time.Duration
		for {
			msg, _, from, err := conn.ReadFrom()
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) || errors.Is(err, syscall.EBADF) {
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
				timer := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				continue
			}
			backoff = 0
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

	ticker := time.NewTicker(curInterval)
	defer func() {
		ticker.Stop()
		_ = conn.Close()
		<-readerDone
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case updated := <-reloadCh:
			curNet = updated
			if nextInterval := raInterval(curNet); nextInterval != curInterval {
				curInterval = nextInterval
				ticker.Reset(curInterval)
			}
			sendRA(allNodes)
		case <-ticker.C:
			sendRA(allNodes)
		case dst := <-rsCh:
			sendRA(dst)
		}
	}
}
