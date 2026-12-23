package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/elee1766/shepherd/pkg/alerts"
	"github.com/elee1766/shepherd/pkg/api"
	"github.com/elee1766/shepherd/pkg/auth"
	"github.com/elee1766/shepherd/pkg/bus"
	"github.com/elee1766/shepherd/pkg/dhcp4"
	"github.com/elee1766/shepherd/pkg/dhcp6"
	"github.com/elee1766/shepherd/pkg/discovery"
	sdns "github.com/elee1766/shepherd/pkg/dns"
	"github.com/elee1766/shepherd/pkg/lifecycle"
	"github.com/elee1766/shepherd/pkg/metrics"
	"github.com/elee1766/shepherd/pkg/monitor"
	"github.com/elee1766/shepherd/pkg/ra"
	"github.com/elee1766/shepherd/pkg/reconcile"
	"github.com/elee1766/shepherd/pkg/registry"
	"github.com/elee1766/shepherd/pkg/store"
	"github.com/elee1766/shepherd/pkg/topology"
	"github.com/elee1766/shepherd/web"
)

type dhcpCoordinator struct {
	d4  *dhcp4.Server
	d6  *dhcp6.Server
	rad *ra.Daemon
}

func (c *dhcpCoordinator) RevokeLease(ctx context.Context, ip string) error {
	if strings.Contains(ip, ":") && c.d6 != nil {
		return c.d6.RevokeLease(ctx, ip)
	}
	return c.d4.RevokeLease(ctx, ip)
}

func (c *dhcpCoordinator) PoolUtilization() any { return c.d4.PoolUtilization() }
func (c *dhcpCoordinator) RAStatus() any        { return c.rad.Status() }

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dataDir := fs.String("data-dir", envOr("SHEPHERD_DATA_DIR", "./data"), "Directory for SQLite databases and caches")
	listenAddr := fs.String("listen", envOr("SHEPHERD_LISTEN", "127.0.0.1:8080"), "HTTP API & Web UI listen address")
	secureCookies := fs.Bool("secure-cookies", false, "Set Secure flag on session cookies")
	disableDataplane := fs.Bool("no-dataplane", false, "Disable binding low-level DNS/DHCP/RA network sockets (for API/UI-only or shadow mode)")
	trustedProxyCIDR := fs.String("trusted-proxy", envOr("SHEPHERD_TRUSTED_PROXY", ""), "Comma-separated trusted proxy CIDRs (e.g. 127.0.0.1/8)")
	trustedProxyHeader := fs.String("trusted-proxy-header", envOr("SHEPHERD_TRUSTED_PROXY_HEADER", ""), "Header for trusted proxy auth (e.g. X-Forwarded-User)")
	_ = fs.Parse(args)

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	stores, err := store.Open(ctx, *dataDir)
	if err != nil {
		return err
	}
	defer stores.Close()

	evBus := bus.New(1024)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		return err
	}

	var (
		httpSrv *http.Server
		httpLn  net.Listener
		dnsSrv  *sdns.Server
		d4      *dhcp4.Server
		d6      *dhcp6.Server
		rad     *ra.Daemon
	)

	upgMgr, err := lifecycle.NewUpgradeManager(lifecycle.Options{
		Version:   version,
		Logger:    logger,
		Ephemeral: reg.Ephemeral(),
		OnDrain: func(drainCtx context.Context) error {
			if rad != nil {
				rad.Stop()
			}
			if d6 != nil {
				d6.Stop()
			}
			if d4 != nil {
				d4.Stop()
			}
			if dnsSrv != nil {
				_ = dnsSrv.Stop(drainCtx)
			}
			if httpSrv != nil && httpLn != nil {
				return lifecycle.DrainHTTPServer(drainCtx, httpSrv, httpLn)
			}
			return nil
		},
		OnExit: func(code int) { cancel() },
	})
	if err != nil {
		return fmt.Errorf("init upgrade manager: %w", err)
	}

	disc := discovery.NewService(reg, stores, evBus, logger)
	d4 = dhcp4.NewServer(reg, stores, evBus, disc, logger)
	d4.SetConflictChecker(dhcp4.NewLinuxARPConflictChecker())
	d4.SetPacketListener(func(lctx context.Context, iface, addr string) (net.PacketConn, error) {
		return upgMgr.ListenUDP(lctx, addr)
	})
	d6 = dhcp6.NewServer(reg, stores, evBus, disc, logger)
	d6.SetPacketListener(func(lctx context.Context, iface, addr string) (net.PacketConn, error) {
		return upgMgr.ListenUDP(lctx, addr)
	})
	rad = ra.NewDaemon(reg, evBus, logger)

	dnsSrv, err = sdns.NewServer(ctx, *dataDir, reg, stores, evBus, logger)
	if err != nil {
		return fmt.Errorf("init dns: %w", err)
	}
	disc.SetIPv6Observer(dnsSrv.UpdateObservedIPv6)

	pfxCh, unsubPfx := evBus.Subscribe(bus.EventPrefixChanged)
	defer unsubPfx()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-pfxCh:
				if !ok {
					return
				}
				if pe, ok := ev.Payload.(dhcp6.PrefixEvent); ok && pe.NewPrefix.IsValid() {
					rad.UpdatePrefix(pe.NetworkID, pe.NewPrefix)
					dnsSrv.UpdateNetworkPrefix(ctx, pe.NetworkID, pe.NewPrefix)
				}
			}
		}
	}()

	dnsSrv.StartBackground(ctx)
	if !*disableDataplane {
		if err := bindDNSListeners(ctx, reg, upgMgr, dnsSrv, logger); err != nil {
			logger.Warn("dns listeners failed to bind", "err", err)
		}
		disc.Start(ctx)
		if err := d4.Start(ctx); err != nil {
			logger.Warn("dhcp4 start error", "err", err)
		}
		if err := d6.Start(ctx); err != nil {
			logger.Warn("dhcp6 start error", "err", err)
		}
		rad.Start(ctx)
	}
	defer func() {
		rad.Stop()
		d6.Stop()
		d4.Stop()
		disc.Stop()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = dnsSrv.Stop(shutCtx)
	}()

	tsdb := metrics.NewTSDB(stores.Telemetry, metrics.TSDBConfig{Logger: logger})
	tsdb.Start(ctx)
	defer tsdb.Stop()

	monSvc := monitor.NewService(monitor.Options{
		Registry:     reg,
		Stores:       stores,
		Bus:          evBus,
		TSDB:         tsdb,
		Logger:       logger,
		DomainLookup: dnsSrv.LookupDomainForIP,
		DNSSummaryFunc: func() monitor.DNSSummary {
			snap, _ := dnsSrv.Stats().(sdns.StatsSnapshot)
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
	monSvc.Start(ctx)
	defer monSvc.Stop()

	alertEng := alerts.NewEngine(alerts.Options{
		Registry: reg,
		Stores:   stores,
		Bus:      evBus,
		Logger:   logger,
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
	alertEng.Start(ctx)
	defer alertEng.Stop()

	topoEng := topology.NewEngine(reg, stores, evBus,
		topology.WithLogger(logger),
		topology.WithBandwidthLookup(func(deviceID, mac, ip string) (float64, float64) {
			stats, _ := monSvc.DeviceStats().([]monitor.DeviceTrafficStats)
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
	topoEng.Start(ctx)
	defer topoEng.Stop()

	recEng := reconcile.NewEngine(reg, stores, evBus, logger)
	recEng.Start(ctx)
	defer recEng.Stop()

	var proxyCIDRs []string
	if *trustedProxyCIDR != "" {
		proxyCIDRs = strings.Split(*trustedProxyCIDR, ",")
	}
	authSvc := auth.NewService(stores.Config, auth.Options{
		SecureCookies:      *secureCookies,
		TrustedProxyCIDRs:  proxyCIDRs,
		TrustedProxyHeader: *trustedProxyHeader,
	})

	webFS, err := web.Assets()
	if err != nil {
		return fmt.Errorf("load embedded web assets: %w", err)
	}
	apiSrv := api.NewServer(api.Deps{
		Version:  version,
		Stores:   stores,
		Registry: reg,
		Auth:     authSvc,
		Bus:      evBus,
		Logger:   logger,
		DNS:      dnsSrv,
		DHCP:     &dhcpCoordinator{d4: d4, d6: d6, rad: rad},
		Monitor:   monSvc,
		Topology:  topoEng,
		Reconcile: recEng,
		Upgrade:   upgMgr,
		WebFS:     webFS,
	})
	defer apiSrv.Close()

	httpLn, err = upgMgr.ListenTCP(ctx, *listenAddr)
	if err != nil {
		return fmt.Errorf("listen http %s: %w", *listenAddr, err)
	}
	httpSrv = &http.Server{
		Handler:           dnsSrv.TLSManager().HTTPChallengeHandler(apiSrv.Handler()),
		ReadHeaderTimeout: 10 * time.Second,
	}

	upgMgr.WatchSIGUSR2(ctx)

	errCh := make(chan error, 1)
	go func() {
		logger.Info("shepherd listening",
			"addr", httpLn.Addr().String(),
			"data_dir", *dataDir,
			"version", version,
			"inherited", upgMgr.IsInherited(),
		)
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	if err := upgMgr.MarkReady(); err != nil {
		logger.Warn("failed to signal upgrade readiness to parent", "err", err)
	}

	select {
	case <-ctx.Done():
		logger.Info("shutting down shepherd")
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutCancel()
		return httpSrv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func bindDNSListeners(ctx context.Context, reg *registry.Manager, upgMgr *lifecycle.UpgradeManager, dnsSrv *sdns.Server, logger *slog.Logger) error {
	st, _ := reg.State()
	if !st.DNS.Enabled {
		return nil
	}
	addrs := st.DNS.ListenAddresses
	if len(addrs) == 0 {
		addrs = []string{"0.0.0.0"}
	}
	var dnsLns sdns.Listeners
	for _, host := range addrs {
		addr := net.JoinHostPort(host, strconv.Itoa(st.DNS.Port))
		pc, err := upgMgr.ListenUDP(ctx, addr)
		if err != nil {
			return fmt.Errorf("dns udp %s: %w", addr, err)
		}
		dnsLns.UDP = append(dnsLns.UDP, pc)

		tln, err := upgMgr.ListenTCP(ctx, addr)
		if err != nil {
			return fmt.Errorf("dns tcp %s: %w", addr, err)
		}
		dnsLns.TCP = append(dnsLns.TCP, tln)

		if st.DNS.DoTEnabled {
			dotAddr := net.JoinHostPort(host, strconv.Itoa(st.DNS.DoTPort))
			dln, err := upgMgr.ListenTCP(ctx, dotAddr)
			if err != nil {
				logger.Warn("dns dot listen failed", "addr", dotAddr, "err", err)
			} else {
				dnsLns.DoT = append(dnsLns.DoT, dln)
			}
		}
	}
	return dnsSrv.StartWithListeners(ctx, dnsLns)
}
