package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"go.uber.org/fx"

	"github.com/elee1766/shepherd/pkg/control/alerts"
	"github.com/elee1766/shepherd/pkg/control/auth"
	"github.com/elee1766/shepherd/pkg/control/metrics"
	"github.com/elee1766/shepherd/pkg/control/monitor"
	"github.com/elee1766/shepherd/pkg/control/reconcile"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/control/topology"
	"github.com/elee1766/shepherd/pkg/dataplane/dhcp4"
	"github.com/elee1766/shepherd/pkg/dataplane/dhcp6"
	"github.com/elee1766/shepherd/pkg/dataplane/discovery"
	sdns "github.com/elee1766/shepherd/pkg/dataplane/dns"
	sebpf "github.com/elee1766/shepherd/pkg/dataplane/ebpf"
	"github.com/elee1766/shepherd/pkg/dataplane/ra"
	"github.com/elee1766/shepherd/pkg/storage/store"
	"github.com/elee1766/shepherd/pkg/storage/tsdb"
	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/support/lifecycle"
	"github.com/elee1766/shepherd/pkg/transport/api"
	"github.com/elee1766/shepherd/web"
)

type drainRegistry struct {
	mu         sync.Mutex
	hooks      []func(context.Context) error
	readyHooks []func()
	drained    atomic.Bool
	ready      atomic.Bool
}

func newDrainRegistry() *drainRegistry {
	return &drainRegistry{}
}

func (r *drainRegistry) Register(fn func(context.Context) error) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hooks = append(r.hooks, fn)
}

func (r *drainRegistry) OnReady(fn func()) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	if r.ready.Load() {
		r.mu.Unlock()
		fn()
		return
	}
	r.readyHooks = append(r.readyHooks, fn)
	r.mu.Unlock()
}

func (r *drainRegistry) MarkReady() {
	r.mu.Lock()
	if !r.ready.CompareAndSwap(false, true) {
		r.mu.Unlock()
		return
	}
	hooks := r.readyHooks
	r.readyHooks = nil
	r.mu.Unlock()
	for _, fn := range hooks {
		fn()
	}
}

func (r *drainRegistry) Ready() bool {
	return r.ready.Load()
}

func (r *drainRegistry) Drained() bool {
	return r.drained.Load()
}

func (r *drainRegistry) Drain(ctx context.Context) error {
	r.drained.Store(true)
	r.mu.Lock()
	hooks := append([]func(context.Context) error(nil), r.hooks...)
	r.mu.Unlock()

	var firstErr error
	for _, fn := range hooks {
		if err := fn(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// --- Core Module ---

var coreModule = fx.Module("core",
	fx.Provide(
		newLogger,
		newEventBus,
		newStores,
		newTSDBEngine,
		newRegistry,
		newAuthService,
		newDrainRegistry,
		fx.Annotate(
			newUpgradeManager,
			fx.As(new(api.UpgradeProvider)),
			fx.As(fx.Self()),
		),
	),
)

func newLogger(opts Options) *slog.Logger {
	return opts.Logger
}

func newEventBus() *bus.Bus {
	return bus.New(1024)
}

func newStores(lc fx.Lifecycle, opts Options) (*store.Stores, error) {
	initCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stores, err := store.Open(initCtx, opts.DataDir)
	if err != nil {
		return nil, err
	}
	lc.Append(fx.Hook{
		OnStop: func(context.Context) error {
			return stores.Close()
		},
	})
	return stores, nil
}

func newTSDBEngine(
	lc fx.Lifecycle,
	opts Options,
	upgMgr *lifecycle.UpgradeManager,
	drainer *drainRegistry,
) (*tsdb.Engine, error) {
	eng, err := tsdb.Open(filepath.Join(opts.DataDir, "tsdb"), tsdb.Options{
		Inherited: upgMgr.IsInherited(),
	})
	if err != nil {
		return nil, fmt.Errorf("open tsdb: %w", err)
	}
	lc.Append(fx.Hook{
		OnStop: func(context.Context) error {
			// Skip flushing/resetting head.wal when handing off to a child (drained)
			// OR when an inherited child rolls back before MarkReady() while the parent
			// still owns the TSDB directory.
			if drainer.Drained() || (upgMgr.IsInherited() && !drainer.Ready()) {
				return eng.CloseWithoutFlush()
			}
			return eng.Close()
		},
	})
	return eng, nil
}

func newRegistry(stores *store.Stores, evBus *bus.Bus) (*registry.Manager, error) {
	initCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return registry.NewManager(initCtx, stores, evBus)
}

func newAuthService(stores *store.Stores, opts Options) *auth.Service {
	var proxyCIDRs []string
	if opts.TrustedProxyCIDR != "" {
		proxyCIDRs = strings.Split(opts.TrustedProxyCIDR, ",")
	}
	return auth.NewService(stores.Config, auth.Options{
		SecureCookies:      opts.SecureCookies,
		TrustedProxyCIDRs:  proxyCIDRs,
		TrustedProxyHeader: opts.TrustedProxyHeader,
	})
}

func newUpgradeManager(
	lc fx.Lifecycle,
	opts Options,
	reg *registry.Manager,
	drainer *drainRegistry,
	shutdowner fx.Shutdowner,
	logger *slog.Logger,
) (*lifecycle.UpgradeManager, error) {
	upgMgr, err := lifecycle.NewUpgradeManager(lifecycle.Options{
		Version:   opts.Version,
		PidFile:   opts.PidFile,
		Logger:    logger,
		Ephemeral: reg.Ephemeral(),
		OnDrain:   drainer.Drain,
		OnExit: func(code int) {
			_ = shutdowner.Shutdown(fx.ExitCode(code))
		},
	})
	if err != nil {
		return nil, fmt.Errorf("init upgrade manager: %w", err)
	}
	lc.Append(fx.Hook{
		OnStop: func(context.Context) error {
			upgMgr.Close()
			return nil
		},
	})
	return upgMgr, nil
}

// --- Dataplane Module ---

var dataplaneModule = fx.Module("dataplane",
	fx.Provide(
		newDiscoveryService,
		newEBPFCollector,
		newDHCP4Server,
		newDHCP6Server,
		newRADaemon,
		fx.Annotate(
			newDNSServer,
			fx.As(new(api.DNSProvider)),
			fx.As(fx.Self()),
		),
		fx.Annotate(
			newDHCPCoordinator,
			fx.As(new(api.DHCPProvider)),
		),
	),
	fx.Invoke(startDataplane),
)

type dhcpCoordinator struct {
	d4  *dhcp4.Server
	d6  *dhcp6.Server
	rad *ra.Daemon
}

func newDHCPCoordinator(d4 *dhcp4.Server, d6 *dhcp6.Server, rad *ra.Daemon) *dhcpCoordinator {
	return &dhcpCoordinator{d4: d4, d6: d6, rad: rad}
}

func (c *dhcpCoordinator) RevokeLease(ctx context.Context, ip string) error {
	if strings.Contains(ip, ":") && c.d6 != nil {
		return c.d6.RevokeLease(ctx, ip)
	}
	return c.d4.RevokeLease(ctx, ip)
}

func (c *dhcpCoordinator) PoolUtilization() []dhcp4.PoolUtilization { return c.d4.PoolUtilization() }
func (c *dhcpCoordinator) RAStatus() []ra.InterfaceStatus           { return c.rad.Status() }

func newDiscoveryService(reg *registry.Manager, stores *store.Stores, evBus *bus.Bus, logger *slog.Logger) *discovery.Service {
	return discovery.NewService(reg, stores, evBus, logger)
}

func newEBPFCollector(logger *slog.Logger) *sebpf.Collector {
	return sebpf.NewCollector(sebpf.Options{Logger: logger})
}

func newDHCP4Server(
	reg *registry.Manager,
	stores *store.Stores,
	evBus *bus.Bus,
	disc *discovery.Service,
	upgMgr *lifecycle.UpgradeManager,
	logger *slog.Logger,
) *dhcp4.Server {
	d4 := dhcp4.NewServer(reg, stores, evBus, disc, logger)
	d4.SetConflictChecker(dhcp4.NewLinuxARPConflictChecker())
	d4.SetPacketListener(func(lctx context.Context, iface, addr string) (net.PacketConn, error) {
		return upgMgr.ListenUDPOnInterface(lctx, "udp4", iface, addr, false)
	})
	return d4
}

func newDHCP6Server(
	reg *registry.Manager,
	stores *store.Stores,
	evBus *bus.Bus,
	disc *discovery.Service,
	upgMgr *lifecycle.UpgradeManager,
	logger *slog.Logger,
) *dhcp6.Server {
	d6 := dhcp6.NewServer(reg, stores, evBus, disc, logger)
	d6.SetPacketListener(func(lctx context.Context, iface, addr string) (net.PacketConn, error) {
		return upgMgr.ListenUDPOnInterface(lctx, "udp6", iface, addr, true)
	})
	return d6
}

func newRADaemon(reg *registry.Manager, evBus *bus.Bus, logger *slog.Logger) *ra.Daemon {
	return ra.NewDaemon(reg, evBus, logger)
}

func newDNSServer(
	opts Options,
	reg *registry.Manager,
	stores *store.Stores,
	evBus *bus.Bus,
	logger *slog.Logger,
) (*sdns.Server, error) {
	initCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dnsSrv, err := sdns.NewServer(initCtx, opts.DataDir, reg, stores, evBus, logger)
	if err != nil {
		return nil, fmt.Errorf("init dns: %w", err)
	}
	return dnsSrv, nil
}

func startDataplane(
	lc fx.Lifecycle,
	opts Options,
	reg *registry.Manager,
	evBus *bus.Bus,
	upgMgr *lifecycle.UpgradeManager,
	drainer *drainRegistry,
	disc *discovery.Service,
	ebpfCol *sebpf.Collector,
	d4 *dhcp4.Server,
	d6 *dhcp6.Server,
	rad *ra.Daemon,
	dnsSrv *sdns.Server,
	logger *slog.Logger,
) {
	disc.SetIPv6Observer(dnsSrv.UpdateObservedIPv6)

	drainer.Register(func(drainCtx context.Context) error {
		rad.Stop()
		d6.Stop()
		d4.Stop()
		_ = ebpfCol.Close()
		_ = dnsSrv.Stop(drainCtx)
		return nil
	})

	var (
		runCancel context.CancelFunc
		unsubPfx  func()
		unsubCfg  func()
		wg        sync.WaitGroup
	)

	lanIfaces := func() []string {
		st, _ := reg.State()
		seen := make(map[string]struct{})
		var ifaces []string
		for _, n := range st.Networks {
			if n.Enabled && n.Interface != "" {
				if _, ok := seen[n.Interface]; !ok {
					seen[n.Interface] = struct{}{}
					ifaces = append(ifaces, n.Interface)
				}
			}
		}
		return ifaces
	}

	lc.Append(fx.Hook{
		OnStart: func(startCtx context.Context) error {
			var runCtx context.Context
			runCtx, runCancel = context.WithCancel(context.Background())

			pfxCh, unsub := evBus.Subscribe(bus.EventPrefixChanged)
			unsubPfx = unsub
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-runCtx.Done():
						return
					case ev, ok := <-pfxCh:
						if !ok {
							return
						}
						if pe, ok := ev.Payload.(dhcp6.PrefixEvent); ok && pe.NewPrefix.IsValid() {
							rad.UpdatePrefix(pe.NetworkID, pe.NewPrefix)
							dnsSrv.UpdateNetworkPrefix(runCtx, pe.NetworkID, pe.NewPrefix)
						}
					}
				}
			}()

			dnsSrv.StartBackground(runCtx)
			if !opts.DisableDataplane {
				if err := ebpfCol.Start(runCtx, lanIfaces()); err != nil {
					logger.Warn("ebpf traffic collector unavailable", "err", err)
				}
				cfgCh, unsubC := evBus.Subscribe(bus.EventConfigApplied, bus.EventConfigRolledBack)
				unsubCfg = unsubC
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						select {
						case <-runCtx.Done():
							return
						case _, ok := <-cfgCh:
							if !ok {
								return
							}
							if err := ebpfCol.SetInterfaces(lanIfaces()); err != nil {
								logger.Warn("ebpf interface sync failed", "err", err)
							}
						}
					}
				}()

				if err := bindDNSListeners(startCtx, runCtx, reg, upgMgr, dnsSrv, logger); err != nil {
					logger.Warn("dns listeners failed to bind", "err", err)
				}
				disc.Start(runCtx)
				if err := d4.Start(runCtx); err != nil {
					logger.Warn("dhcp4 start error", "err", err)
				}
				if err := d6.Start(runCtx); err != nil {
					logger.Warn("dhcp6 start error", "err", err)
				}
				rad.Start(runCtx)
			}
			return nil
		},
		OnStop: func(stopCtx context.Context) error {
			if runCancel != nil {
				runCancel()
			}
			if unsubPfx != nil {
				unsubPfx()
			}
			if unsubCfg != nil {
				unsubCfg()
			}
			wg.Wait()

			rad.Stop()
			d6.Stop()
			d4.Stop()
			disc.Stop()
			_ = ebpfCol.Close()
			_ = dnsSrv.Stop(stopCtx)
			return nil
		},
	})
}

func bindDNSListeners(
	bindCtx context.Context,
	runCtx context.Context,
	reg *registry.Manager,
	upgMgr *lifecycle.UpgradeManager,
	dnsSrv *sdns.Server,
	logger *slog.Logger,
) error {
	st, _ := reg.State()
	if !st.DNS.Enabled {
		return nil
	}
	addrs := st.DNS.ListenAddresses
	if len(addrs) == 0 {
		addrs = []string{"0.0.0.0"}
	}
	var dnsLns sdns.Listeners
	closeAll := func() {
		for _, pc := range dnsLns.UDP {
			_ = pc.Close()
		}
		for _, ln := range dnsLns.TCP {
			_ = ln.Close()
		}
		for _, ln := range dnsLns.DoT {
			_ = ln.Close()
		}
	}

	var bindErrs []error
	for _, host := range addrs {
		addr := net.JoinHostPort(host, strconv.Itoa(st.DNS.Port))
		pc, err := upgMgr.ListenUDP(bindCtx, addr)
		if err != nil {
			bindErrs = append(bindErrs, fmt.Errorf("dns udp %s: %w", addr, err))
			logger.Warn("dns udp listen failed", "addr", addr, "err", err)
			continue
		}
		tln, err := upgMgr.ListenTCP(bindCtx, addr)
		if err != nil {
			_ = pc.Close()
			bindErrs = append(bindErrs, fmt.Errorf("dns tcp %s: %w", addr, err))
			logger.Warn("dns tcp listen failed", "addr", addr, "err", err)
			continue
		}
		dnsLns.UDP = append(dnsLns.UDP, pc)
		dnsLns.TCP = append(dnsLns.TCP, tln)

		if st.DNS.DoTEnabled {
			dotAddr := net.JoinHostPort(host, strconv.Itoa(st.DNS.DoTPort))
			dln, err := upgMgr.ListenTCP(bindCtx, dotAddr)
			if err != nil {
				logger.Warn("dns dot listen failed", "addr", dotAddr, "err", err)
			} else {
				dnsLns.DoT = append(dnsLns.DoT, dln)
			}
		}
	}
	if len(dnsLns.UDP) == 0 && len(dnsLns.TCP) == 0 {
		closeAll()
		return errors.Join(bindErrs...)
	}
	if err := dnsSrv.StartWithListeners(runCtx, dnsLns); err != nil {
		closeAll()
		return err
	}
	return nil
}

// --- Telemetry Module ---

var telemetryModule = fx.Module("telemetry",
	fx.Provide(
		newTSDB,
		fx.Annotate(
			newMonitorService,
			fx.As(new(api.MonitorProvider)),
			fx.As(fx.Self()),
		),
		newAlertsEngine,
		fx.Annotate(
			newTopologyEngine,
			fx.As(new(api.TopologyProvider)),
			fx.As(fx.Self()),
		),
		fx.Annotate(
			newReconcileEngine,
			fx.As(new(api.ReconcileProvider)),
			fx.As(fx.Self()),
		),
	),
	fx.Invoke(func(*alerts.Engine) {}),
)

func newTSDB(
	lc fx.Lifecycle,
	engine *tsdb.Engine,
	upgMgr *lifecycle.UpgradeManager,
	drainer *drainRegistry,
	logger *slog.Logger,
) *metrics.TSDB {
	t := metrics.NewTSDB(engine, metrics.TSDBConfig{Logger: logger})
	var (
		mu      sync.Mutex
		cancel  context.CancelFunc
		stopped bool
	)
	startTSDB := func() {
		mu.Lock()
		if stopped || cancel != nil {
			mu.Unlock()
			return
		}
		runCtx, c := context.WithCancel(context.Background())
		cancel = c
		mu.Unlock()
		t.Start(runCtx)
	}
	stopTSDB := func() {
		mu.Lock()
		stopped = true
		c := cancel
		cancel = nil
		mu.Unlock()
		if c != nil {
			c()
		}
		t.Stop()
	}
	drainer.Register(func(context.Context) error {
		stopTSDB()
		return nil
	})
	lc.Append(fx.Hook{
		OnStart: func(context.Context) error {
			if upgMgr.IsInherited() {
				drainer.OnReady(startTSDB)
				return nil
			}
			startTSDB()
			return nil
		},
		OnStop: func(context.Context) error {
			stopTSDB()
			return nil
		},
	})
	return t
}

type ebpfMonitorAdapter struct {
	col *sebpf.Collector
}

func (a ebpfMonitorAdapter) ReadFlows(ctx context.Context) ([]monitor.FlowSnapshot, error) {
	raw, err := a.col.ReadFlows(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]monitor.FlowSnapshot, len(raw))
	for i, f := range raw {
		out[i] = monitor.FlowSnapshot{
			Family:    f.Family,
			Protocol:  f.Protocol,
			SrcIP:     f.SrcIP,
			SrcPort:   f.SrcPort,
			DstIP:     f.DstIP,
			DstPort:   f.DstPort,
			RxBytes:   f.RxBytes,
			TxBytes:   f.TxBytes,
			RxPackets: f.RxPackets,
			TxPackets: f.TxPackets,
		}
	}
	return out, nil
}

func (a ebpfMonitorAdapter) ReadDrops(ctx context.Context) ([]monitor.KernelDropStat, error) {
	raw, err := a.col.ReadDrops(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]monitor.KernelDropStat, len(raw))
	for i, d := range raw {
		out[i] = monitor.KernelDropStat{
			Reason: d.Reason,
			Count:  d.Count,
		}
	}
	return out, nil
}

func newMonitorService(
	lc fx.Lifecycle,
	reg *registry.Manager,
	stores *store.Stores,
	evBus *bus.Bus,
	tsdb *metrics.TSDB,
	ebpfCol *sebpf.Collector,
	dnsSrv *sdns.Server,
	d4 *dhcp4.Server,
	disc *discovery.Service,
	upgMgr *lifecycle.UpgradeManager,
	drainer *drainRegistry,
	logger *slog.Logger,
) *monitor.Service {
	ebpfAdapter := ebpfMonitorAdapter{col: ebpfCol}
	monSvc := monitor.NewService(monitor.Options{
		Registry:     reg,
		Stores:       stores,
		Bus:          evBus,
		TSDB:         tsdb,
		Logger:       logger,
		Flows:        ebpfAdapter,
		Drops:        ebpfAdapter,
		DomainLookup: dnsSrv.LookupDomainForIP,
		EBPFStatusFunc: func() monitor.EBPFStatus {
			st := ebpfCol.Status()
			return monitor.EBPFStatus{
				Active:          st.Active,
				Interfaces:      st.Interfaces,
				DropTraceActive: st.DropTraceActive,
				Error:           st.Error,
			}
		},
		DNSSummaryFunc: func() monitor.DNSSummary {
			snap := dnsSrv.Stats()
			ups := make([]monitor.DNSUpstreamSummary, 0, len(snap.Upstreams))
			for _, u := range snap.Upstreams {
				ups = append(ups, monitor.DNSUpstreamSummary{
					Address:      u.Address,
					Protocol:     u.Protocol,
					Healthy:      u.Healthy,
					AvgLatencyMs: u.AvgLatencyMs,
				})
			}
			return monitor.DNSSummary{
				TotalQueries:   snap.TotalQueries,
				BlockedQueries: snap.BlockedQueries,
				CachedQueries:  snap.CachedQueries,
				LocalQueries:   snap.LocalQueries,
				ErrorQueries:   snap.ErrorQueries,
				BlockedPct:     snap.BlockedPct,
				AvgLatencyMs:   snap.AvgLatencyMs,
				Upstreams:      ups,
			}
		},
		DHCPPoolsFunc: func() []monitor.DHCPPoolSummary {
			pools := d4.PoolUtilization()
			out := make([]monitor.DHCPPoolSummary, 0, len(pools))
			for _, p := range pools {
				out = append(out, monitor.DHCPPoolSummary{
					NetworkID:   p.NetworkID,
					NetworkName: p.NetworkName,
					PoolName:    p.PoolName,
					Total:       p.Total,
					Used:        p.Used,
					Percent:     p.Percent,
				})
			}
			return out
		},
		IsDeviceOnline: disc.IsDeviceOnline,
	})

	var (
		mu      sync.Mutex
		cancel  context.CancelFunc
		stopped bool
	)
	startMon := func() {
		mu.Lock()
		if stopped || cancel != nil {
			mu.Unlock()
			return
		}
		runCtx, c := context.WithCancel(context.Background())
		cancel = c
		mu.Unlock()
		monSvc.Start(runCtx)
	}
	stopMon := func() {
		mu.Lock()
		stopped = true
		c := cancel
		cancel = nil
		mu.Unlock()
		if c != nil {
			c()
		}
		monSvc.Stop()
	}
	drainer.Register(func(context.Context) error {
		stopMon()
		return nil
	})
	lc.Append(fx.Hook{
		OnStart: func(context.Context) error {
			if upgMgr.IsInherited() {
				drainer.OnReady(startMon)
				return nil
			}
			startMon()
			return nil
		},
		OnStop: func(context.Context) error {
			stopMon()
			return nil
		},
	})
	return monSvc
}

func newAlertsEngine(
	lc fx.Lifecycle,
	reg *registry.Manager,
	stores *store.Stores,
	tsdb *metrics.TSDB,
	evBus *bus.Bus,
	d4 *dhcp4.Server,
	logger *slog.Logger,
) *alerts.Engine {
	alertEng := alerts.NewEngine(alerts.Options{
		Registry: reg,
		Stores:   stores,
		Bus:      evBus,
		Logger:   logger,
		DBSizeFunc: func() int64 {
			var total int64
			if stores != nil && stores.Telemetry != nil {
				total += stores.Telemetry.SizeBytes()
			}
			if tsdb != nil {
				total += tsdb.DiskUsageBytes()
			}
			return total
		},
		DHCPPoolsFunc: func() []alerts.DHCPPoolUsage {
			pools := d4.PoolUtilization()
			out := make([]alerts.DHCPPoolUsage, 0, len(pools))
			for _, p := range pools {
				out = append(out, alerts.DHCPPoolUsage{
					NetworkID:   p.NetworkID,
					NetworkName: p.NetworkName,
					PoolName:    p.PoolName,
					Total:       p.Total,
					Used:        p.Used,
					Percent:     p.Percent,
				})
			}
			return out
		},
	})

	var cancel context.CancelFunc
	lc.Append(fx.Hook{
		OnStart: func(context.Context) error {
			var runCtx context.Context
			runCtx, cancel = context.WithCancel(context.Background())
			alertEng.Start(runCtx)
			return nil
		},
		OnStop: func(context.Context) error {
			if cancel != nil {
				cancel()
			}
			alertEng.Stop()
			return nil
		},
	})
	return alertEng
}

func newTopologyEngine(
	lc fx.Lifecycle,
	reg *registry.Manager,
	stores *store.Stores,
	evBus *bus.Bus,
	monSvc *monitor.Service,
	disc *discovery.Service,
	logger *slog.Logger,
) *topology.Engine {
	topoEng := topology.NewEngine(reg, stores, evBus,
		topology.WithLogger(logger),
		topology.WithBandwidthLookup(func(deviceID, mac, ip string) (float64, float64) {
			stats := monSvc.DeviceStats()
			for _, ds := range stats {
				if (deviceID != "" && ds.DeviceID == deviceID) || (ip != "" && ds.IPv4 == ip) {
					return ds.RxBps, ds.TxBps
				}
			}
			return 0, 0
		}),
		topology.WithPresenceLookup(func(deviceID, mac string) (bool, string, string, string) {
			for _, p := range disc.Snapshot() {
				if (mac != "" && strings.EqualFold(p.MAC, mac)) || (deviceID != "" && p.DeviceID == deviceID) {
					return p.Online, p.IPv4, p.Interface, p.Vendor
				}
			}
			return false, "", "", ""
		}),
	)

	monSvc.SetInfraTelemetryFunc(func() monitor.InfraTelemetrySnapshot {
		snap := topoEng.TelemetrySnapshot()
		out := monitor.InfraTelemetrySnapshot{
			SwitchPorts: make([]monitor.SwitchPortTelemetry, len(snap.SwitchPorts)),
			WiFiClients: make([]monitor.WiFiClientTelemetry, len(snap.WiFiClients)),
		}
		for i, sp := range snap.SwitchPorts {
			out.SwitchPorts[i] = monitor.SwitchPortTelemetry{
				NodeID:    sp.NodeID,
				NodeName:  sp.NodeName,
				PortName:  sp.PortName,
				OperUp:    sp.OperUp,
				SpeedMbps: sp.SpeedMbps,
				RxBps:     sp.RxBps,
				TxBps:     sp.TxBps,
			}
		}
		for i, wc := range snap.WiFiClients {
			out.WiFiClients[i] = monitor.WiFiClientTelemetry{
				NodeID: wc.NodeID,
				MAC:    wc.MAC,
				SSID:   wc.SSID,
				Band:   wc.Band,
				RSSI:   wc.RSSI,
			}
		}
		return out
	})

	var cancel context.CancelFunc
	lc.Append(fx.Hook{
		OnStart: func(context.Context) error {
			var runCtx context.Context
			runCtx, cancel = context.WithCancel(context.Background())
			topoEng.Start(runCtx)
			return nil
		},
		OnStop: func(context.Context) error {
			if cancel != nil {
				cancel()
			}
			topoEng.Stop()
			return nil
		},
	})
	return topoEng
}

func newReconcileEngine(
	lc fx.Lifecycle,
	reg *registry.Manager,
	stores *store.Stores,
	evBus *bus.Bus,
	logger *slog.Logger,
) *reconcile.Engine {
	recEng := reconcile.NewEngine(reg, stores, evBus, logger)
	var cancel context.CancelFunc
	lc.Append(fx.Hook{
		OnStart: func(context.Context) error {
			var runCtx context.Context
			runCtx, cancel = context.WithCancel(context.Background())
			recEng.Start(runCtx)
			return nil
		},
		OnStop: func(context.Context) error {
			if cancel != nil {
				cancel()
			}
			recEng.Stop()
			return nil
		},
	})
	return recEng
}

// --- HTTP Module ---

var httpModule = fx.Module("http",
	fx.Provide(
		newWebAssets,
		newAPIServer,
	),
	fx.Invoke(runHTTPServer),
)

func newWebAssets() (fs.FS, error) {
	webFS, err := web.Assets()
	if err != nil {
		return nil, fmt.Errorf("load embedded web assets: %w", err)
	}
	return webFS, nil
}

type apiServerParams struct {
	fx.In

	Lifecycle fx.Lifecycle
	Opts      Options
	Stores    *store.Stores
	Registry  *registry.Manager
	Auth      *auth.Service
	Bus       *bus.Bus
	Logger    *slog.Logger
	DNS       api.DNSProvider
	DHCP      api.DHCPProvider
	Monitor   api.MonitorProvider
	Topology  api.TopologyProvider
	Reconcile api.ReconcileProvider
	Upgrade   api.UpgradeProvider
	WebFS     fs.FS
}

func newAPIServer(p apiServerParams) *api.Server {
	apiSrv := api.NewServer(api.Deps{
		Version:   p.Opts.Version,
		Stores:    p.Stores,
		Registry:  p.Registry,
		Auth:      p.Auth,
		Bus:       p.Bus,
		Logger:    p.Logger,
		DNS:       p.DNS,
		DHCP:      p.DHCP,
		Monitor:   p.Monitor,
		Topology:  p.Topology,
		Reconcile: p.Reconcile,
		Upgrade:   p.Upgrade,
		WebFS:     p.WebFS,
	})
	p.Lifecycle.Append(fx.Hook{
		OnStop: func(context.Context) error {
			apiSrv.Close()
			return nil
		},
	})
	return apiSrv
}

func runHTTPServer(
	lc fx.Lifecycle,
	opts Options,
	apiSrv *api.Server,
	dnsSrv *sdns.Server,
	tsdbEng *tsdb.Engine,
	upgMgr *lifecycle.UpgradeManager,
	drainer *drainRegistry,
	fatal *fatalErrSink,
	shutdowner fx.Shutdowner,
	logger *slog.Logger,
) {
	var (
		httpSrv     *http.Server
		httpLn      net.Listener
		cancel      context.CancelFunc
		handoffDone chan struct{}
	)

	lc.Append(fx.Hook{
		OnStart: func(startCtx context.Context) error {
			ln, err := upgMgr.ListenTCP(startCtx, opts.ListenAddr)
			if err != nil {
				return fmt.Errorf("listen http %s: %w", opts.ListenAddr, err)
			}
			httpLn = ln
			httpSrv = &http.Server{
				Handler:           dnsSrv.TLSManager().HTTPChallengeHandler(apiSrv.Handler()),
				ReadHeaderTimeout: 10 * time.Second,
			}

			drainer.Register(func(drainCtx context.Context) error {
				return lifecycle.DrainHTTPServer(drainCtx, httpSrv, httpLn)
			})

			var runCtx context.Context
			runCtx, cancel = context.WithCancel(context.Background())
			upgMgr.WatchSIGUSR2(runCtx)

			go func() {
				logger.Info("shepherd listening",
					"addr", httpLn.Addr().String(),
					"data_dir", opts.DataDir,
					"version", opts.Version,
					"inherited", upgMgr.IsInherited(),
				)
				if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !(drainer.Drained() && errors.Is(err, net.ErrClosed)) {
					fatal.Send(err)
					_ = shutdowner.Shutdown()
				}
			}()

			if err := upgMgr.MarkReady(); err != nil {
				logger.Warn("failed to signal upgrade readiness to parent", "err", err)
			} else if upgMgr.IsInherited() {
				// Wait asynchronously for the draining parent process to exit before
				// reloading TSDB (picking up any late parent writes/flushes and the
				// live head.wal inode) and starting child TSDB/monitor writers.
				handoffDone = make(chan struct{})
				go func() {
					defer close(handoffDone)
					if payload, ok := upgMgr.InheritedPayload(); ok && payload.ParentPID > 0 {
						waitForParentExit(runCtx, payload.ParentPID, 12*time.Second)
					}
					if runCtx.Err() != nil {
						return
					}
					if err := tsdbEng.Reload(); err != nil {
						logger.Warn("failed to reload tsdb after upgrade parent exit", "err", err)
					}
					if runCtx.Err() != nil {
						return
					}
					drainer.MarkReady()
				}()
			} else {
				drainer.MarkReady()
			}
			if opts.OnReady != nil {
				opts.OnReady(httpLn.Addr().String())
			}
			return nil
		},
		OnStop: func(stopCtx context.Context) error {
			logger.Info("shutting down shepherd")
			if cancel != nil {
				cancel()
			}
			if handoffDone != nil {
				<-handoffDone
			}
			if httpSrv == nil {
				return nil
			}
			err := httpSrv.Shutdown(stopCtx)
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		},
	})
}

func waitForParentExit(ctx context.Context, pid int, timeout time.Duration) {
	if pid <= 0 || isProcessGone(pid) {
		return
	}
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if isProcessGone(pid) || time.Now().After(deadline) {
				return
			}
		}
	}
}

func isProcessGone(pid int) bool {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return true
	}
	statBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return os.IsNotExist(err)
	}
	if idx := strings.LastIndexByte(string(statBytes), ')'); idx >= 0 && idx+2 < len(statBytes) {
		state := statBytes[idx+2]
		if state == 'Z' || state == 'X' {
			return true
		}
	}
	return false
}
