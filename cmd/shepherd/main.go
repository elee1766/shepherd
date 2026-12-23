package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/elee1766/shepherd/internal/alerts"
	"github.com/elee1766/shepherd/internal/api"
	"github.com/elee1766/shepherd/internal/auth"
	"github.com/elee1766/shepherd/internal/bus"
	"github.com/elee1766/shepherd/internal/dhcp4"
	"github.com/elee1766/shepherd/internal/dhcp6"
	"github.com/elee1766/shepherd/internal/discovery"
	sdns "github.com/elee1766/shepherd/internal/dns"
	"github.com/elee1766/shepherd/internal/importer"
	"github.com/elee1766/shepherd/internal/lifecycle"
	"github.com/elee1766/shepherd/internal/metrics"
	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/monitor"
	"github.com/elee1766/shepherd/internal/ra"
	"github.com/elee1766/shepherd/internal/registry"
	"github.com/elee1766/shepherd/internal/store"
	"github.com/elee1766/shepherd/internal/topology"
	"github.com/elee1766/shepherd/web"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "validate":
		err = cmdValidate(args)
	case "export":
		err = cmdExport(args)
	case "diff":
		err = cmdDiff(args)
	case "apply":
		err = cmdApply(args)
	case "import":
		err = cmdImport(args)
	case "upgrade":
		err = cmdUpgrade(args)
	case "backup":
		err = cmdBackup(args)
	case "status":
		err = cmdStatus(args)
	case "version":
		fmt.Printf("shepherd %s\n", version)
	default:
		printUsage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `Shepherd — Unified Router Control Plane

Usage:
  shepherd serve [flags]      Start the Shepherd unified appliance daemon
  shepherd validate -f FILE   Validate a declarative YAML/JSON state file locally
  shepherd export [flags]     Export current desired state from a running Shepherd server
  shepherd diff -f FILE       Show declarative plan/diff against a running server
  shepherd apply -f FILE      Apply a declarative state file to a running server
  shepherd import [flags]     Import jelly legacy configs (kea4, kea6, adguard, radvd) with conflict report
  shepherd upgrade [flags]    Trigger zero-downtime graceful upgrade on a running server
  shepherd backup -o FILE     Download an online SQLite backup of config.db from a running server
  shepherd status [flags]     Query health and revision status of a running server
  shepherd version            Print version`)
}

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

func (c *dhcpCoordinator) PoolUtilization() any {
	return c.d4.PoolUtilization()
}

func (c *dhcpCoordinator) RAStatus() any {
	return c.rad.Status()
}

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

	// Zero-downtime upgrade & socket handoff manager
	var httpSrv *http.Server
	var httpLn net.Listener
	var dnsSrv *sdns.Server
	var d4 *dhcp4.Server
	var d6 *dhcp6.Server
	var rad *ra.Daemon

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
		OnExit: func(code int) {
			cancel()
		},
	})
	if err != nil {
		return fmt.Errorf("init upgrade manager: %w", err)
	}

	// M3: Discovery, DHCPv4, DHCPv6, IPv6 RA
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

	// M2: Unified DNS server (UDP/TCP/DoH/DoT + Blocker)
	dnsSrv, err = sdns.NewServer(ctx, *dataDir, reg, stores, evBus, logger)
	if err != nil {
		return fmt.Errorf("init dns: %w", err)
	}
	disc.SetIPv6Observer(dnsSrv.UpdateObservedIPv6)

	// Forward IPv6 PD prefix rotation events into DNS & RA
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
		// Bind DNS sockets through UpgradeManager so DNS gets zero-downtime SO_REUSEPORT/FD handoff!
		st, _ := reg.State()
		if st.DNS.Enabled {
			var dnsLns sdns.Listeners
			addrs := st.DNS.ListenAddresses
			if len(addrs) == 0 {
				addrs = []string{"0.0.0.0"}
			}
			bindOK := true
			for _, host := range addrs {
				addr := net.JoinHostPort(host, strconv.Itoa(st.DNS.Port))
				pc, err := upgMgr.ListenUDP(ctx, addr)
				if err != nil {
					logger.Warn("dns udp listen failed", "addr", addr, "err", err)
					bindOK = false
					break
				}
				dnsLns.UDP = append(dnsLns.UDP, pc)

				tln, err := upgMgr.ListenTCP(ctx, addr)
				if err != nil {
					logger.Warn("dns tcp listen failed", "addr", addr, "err", err)
					bindOK = false
					break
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
			if bindOK {
				_ = dnsSrv.StartWithListeners(ctx, dnsLns)
			}
		}
		disc.Start(ctx)
		_ = d4.Start(ctx)
		_ = d6.Start(ctx)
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

	// M4: Self-contained TSDB, Traffic/WAN/Host Monitor, and In-UI Alerts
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

	// M5: Network Topology Engine (LLDP + Zyxel Switch/AP SNMP + Manual)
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

	// Auth & Embedded Web UI
	var proxyCIDRs []string
	if *trustedProxyCIDR != "" {
		proxyCIDRs = strings.Split(*trustedProxyCIDR, ",")
	}
	authSvc := auth.NewService(stores.Config, auth.Options{
		SecureCookies:      *secureCookies,
		TrustedProxyCIDRs:  proxyCIDRs,
		TrustedProxyHeader: *trustedProxyHeader,
	})

	webFS, _ := web.Assets()
	apiSrv := api.NewServer(api.Deps{
		Version:  version,
		Stores:   stores,
		Registry: reg,
		Auth:     authSvc,
		Bus:      evBus,
		Logger:   logger,
		DNS:      dnsSrv,
		DHCP:     &dhcpCoordinator{d4: d4, d6: d6, rad: rad},
		Monitor:  monSvc,
		Topology: topoEng,
		Importer: importer.NewJellyImporter(),
		Upgrade:  upgMgr,
		WebFS:    webFS,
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

	// Watch SIGUSR2 for zero-downtime upgrade triggers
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

	// Signal parent (if spawned by zero-downtime upgrade) that all subsystems and sockets are live!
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

func cmdImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	kea4Path := fs.String("kea4", "", "Path to kea-dhcp4.conf")
	kea6Path := fs.String("kea6", "", "Path to kea-dhcp6.conf")
	adguardPath := fs.String("adguard", "", "Path to AdGuardHome.yaml")
	radvdPath := fs.String("radvd", "", "Path to radvd.conf")
	outPath := fs.String("out", "", "Write resulting declarative YAML to file (defaults to stdout)")
	_ = fs.Parse(args)

	readOpt := func(path string) ([]byte, error) {
		if path == "" {
			return nil, nil
		}
		return os.ReadFile(path)
	}
	k4, err := readOpt(*kea4Path)
	if err != nil {
		return err
	}
	k6, err := readOpt(*kea6Path)
	if err != nil {
		return err
	}
	ag, err := readOpt(*adguardPath)
	if err != nil {
		return err
	}
	rv, err := readOpt(*radvdPath)
	if err != nil {
		return err
	}

	imp := importer.NewJellyImporter()
	res, err := imp.Import(k4, k6, ag, rv)
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Imported: %d networks, %d devices (%d reservations), %d blocklists, %d user rules, %d upstreams, %d custom records\n",
		res.Stats.Networks, res.Stats.Devices, res.Stats.Reservations,
		res.Stats.Blocklists, res.Stats.UserRules, res.Stats.Upstreams, res.Stats.CustomRecords)
	if len(res.Conflicts) > 0 {
		fmt.Fprintf(os.Stderr, "\nDetected %d conflict(s) / drift:\n", len(res.Conflicts))
		for _, c := range res.Conflicts {
			fmt.Fprintf(os.Stderr, "  [%s] %s (%s): %s=%s vs %s=%s -> %s\n",
				strings.ToUpper(c.Severity), c.Key, c.Kind, c.SourceA, c.ValueA, c.SourceB, c.ValueB, c.Resolution)
		}
	}
	if len(res.Warnings) > 0 {
		fmt.Fprintf(os.Stderr, "\nWarnings (%d):\n", len(res.Warnings))
		for _, w := range res.Warnings {
			fmt.Fprintf(os.Stderr, "  - %s\n", w)
		}
	}

	yamlBytes, err := yaml.Marshal(res.State)
	if err != nil {
		return err
	}
	if *outPath != "" {
		return os.WriteFile(*outPath, yamlBytes, 0o640)
	}
	_, err = os.Stdout.Write(yamlBytes)
	return err
}

func cmdUpgrade(args []string) error {
	fs := flag.NewFlagSet("upgrade", flag.ExitOnError)
	serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
	token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "Admin API bearer token")
	binaryPath := fs.String("binary", "", "Optional path to replacement shepherd binary")
	_ = fs.Parse(args)

	body, _ := json.Marshal(map[string]string{"binary_path": *binaryPath})
	resp, err := apiRequest("POST", strings.TrimRight(*serverURL, "/")+"/api/v1/system/upgrade", *token, "application/json", body)
	if err != nil {
		return err
	}
	fmt.Println(string(resp))
	return nil
}

func cmdBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
	token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "Admin API bearer token")
	outPath := fs.String("o", "shepherd-config-backup.db", "Destination SQLite backup path")
	_ = fs.Parse(args)

	raw, err := apiRequest("GET", strings.TrimRight(*serverURL, "/")+"/api/v1/system/backup", *token, "", nil)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, raw, 0o600); err != nil {
		return err
	}
	fmt.Printf("saved config backup (%d bytes) to %s\n", len(raw), *outPath)
	return nil
}

func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	file := fs.String("f", "", "State file (YAML or JSON)")
	_ = fs.Parse(args)
	if *file == "" {
		return errors.New("-f <file> is required")
	}
	st, err := readStateFile(*file)
	if err != nil {
		return err
	}
	if errs := registry.NormalizeAndValidate(st); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e.Error())
		}
		return fmt.Errorf("validation failed with %d error(s)", len(errs))
	}
	fmt.Printf("valid (%d networks, %d groups, %d devices, %d custom DNS records, %d blocklists)\n",
		len(st.Networks), len(st.Groups), len(st.Devices), len(st.DNS.CustomRecords), len(st.DNS.Blocklists))
	return nil
}

func cmdExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
	token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "API bearer token")
	format := fs.String("format", "yaml", "Output format: yaml or json")
	_ = fs.Parse(args)

	body, err := apiRequest("GET", strings.TrimRight(*serverURL, "/")+"/api/v1/state?format="+*format, *token, "", nil)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(body)
	return err
}

func cmdDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	file := fs.String("f", "", "State file (YAML or JSON)")
	serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
	token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "API bearer token")
	_ = fs.Parse(args)
	if *file == "" {
		return errors.New("-f <file> is required")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	ct := "application/yaml"
	if strings.HasSuffix(strings.ToLower(*file), ".json") {
		ct = "application/json"
	}
	resp, err := apiRequest("POST", strings.TrimRight(*serverURL, "/")+"/api/v1/state/plan", *token, ct, raw)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, resp, "", "  ")
	fmt.Println(pretty.String())
	return nil
}

func cmdApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ExitOnError)
	file := fs.String("f", "", "State file (YAML or JSON)")
	serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
	token := fs.String("token", envOr("SHEPHERD_TOKEN", ""), "API bearer token")
	_ = fs.Parse(args)
	if *file == "" {
		return errors.New("-f <file> is required")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	ct := "application/yaml"
	if strings.HasSuffix(strings.ToLower(*file), ".json") {
		ct = "application/json"
	}
	resp, err := apiRequest("PUT", strings.TrimRight(*serverURL, "/")+"/api/v1/state", *token, ct, raw)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, resp, "", "  ")
	fmt.Println(pretty.String())
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	serverURL := fs.String("server", envOr("SHEPHERD_URL", "http://127.0.0.1:8080"), "Shepherd server URL")
	_ = fs.Parse(args)
	resp, err := apiRequest("GET", strings.TrimRight(*serverURL, "/")+"/api/v1/health", "", "", nil)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, resp, "", "  ")
	fmt.Println(pretty.String())
	return nil
}

func readStateFile(path string) (*model.DesiredState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st model.DesiredState
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		if err := json.Unmarshal(raw, &st); err != nil {
			return nil, err
		}
	} else {
		if err := yaml.Unmarshal(raw, &st); err != nil {
			return nil, err
		}
	}
	return &st, nil
}

func apiRequest(method, url, token, contentType string, body []byte) ([]byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
