package alerts

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/elee1766/shepherd/internal/bus"
	"github.com/elee1766/shepherd/internal/dhcp6"
	"github.com/elee1766/shepherd/internal/discovery"
	"github.com/elee1766/shepherd/internal/dns"
	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/monitor"
	"github.com/elee1766/shepherd/internal/registry"
	"github.com/elee1766/shepherd/internal/store"
)

// Canonical alert rule identifiers.
const (
	RuleUnknownDevice          = "unknown_device"
	RuleWatchedDeviceOffline   = "watched_device_offline"
	RuleDNSUpstreamDown        = "dns_upstream_down"
	RuleWANDown                = "wan_down"
	RuleWANHighLatency         = "wan_high_latency"
	RuleWANIPChanged           = "wan_ip_changed"
	RulePrefixChanged          = "prefix_changed"
	RuleDHCPPoolHigh           = "dhcp_pool_high"
	RuleBlocklistRefreshFailed = "blocklist_refresh_failed"
	RuleDBQuotaWarning         = "db_quota_warning"
)

// Alert severity levels.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

const defaultCheckInterval = 30 * time.Second

// Sink delivers triggered alerts to an optional external notification channel.
// No external sinks are required by default; alerts are always persisted to telemetry.db
// and broadcast over the internal Event Bus for the Web UI.
type Sink interface {
	Notify(ctx context.Context, alert model.AlertRecord) error
}

// DHCPPoolUsage describes live utilization of a single DHCP pool for periodic threshold checks.
type DHCPPoolUsage struct {
	NetworkID   string
	NetworkName string
	PoolName    string
	Total       uint64
	Used        uint64
	Percent     float64
}

// Options configures the Alert Engine.
type Options struct {
	Registry      *registry.Manager
	Stores        *store.Stores
	Bus           *bus.Bus
	Logger        *slog.Logger
	Sinks         []Sink
	DHCPPoolsFunc func() []DHCPPoolUsage
	DBSizeFunc    func() int64
	CheckInterval time.Duration
	Now           func() time.Time
}

type alertKey struct {
	rule      string
	entityKey string
}

// Engine evaluates Shepherd alert rules reactively from the Event Bus and periodically
// for threshold-based rules (DHCP pool utilization, telemetry DB quota), deduplicating
// per-(rule, entityKey) within CooldownSec, persisting to telemetry.db, auto-resolving
// recovered conditions, and emitting EventAlertTriggered / EventAlertResolved.
type Engine struct {
	reg           *registry.Manager
	stores        *store.Stores
	bus           *bus.Bus
	logger        *slog.Logger
	dhcpPoolsFn   func() []DHCPPoolUsage
	dbSizeFn      func() int64
	checkInterval time.Duration
	nowFn         func() time.Time

	mu        sync.Mutex
	sinks     []Sink
	lastFired map[alertKey]time.Time
	active    map[alertKey]model.AlertRecord

	runMu   sync.Mutex
	started bool
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

// NewEngine creates a new alert evaluation Engine.
func NewEngine(opts Options) *Engine {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.CheckInterval <= 0 {
		opts.CheckInterval = defaultCheckInterval
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	dbSizeFn := opts.DBSizeFunc
	if dbSizeFn == nil && opts.Stores != nil && opts.Stores.Telemetry != nil {
		tel := opts.Stores.Telemetry
		dbSizeFn = tel.SizeBytes
	}

	return &Engine{
		reg:           opts.Registry,
		stores:        opts.Stores,
		bus:           opts.Bus,
		logger:        opts.Logger,
		dhcpPoolsFn:   opts.DHCPPoolsFunc,
		dbSizeFn:      dbSizeFn,
		checkInterval: opts.CheckInterval,
		nowFn:         opts.Now,
		sinks:         append([]Sink(nil), opts.Sinks...),
		lastFired:     make(map[alertKey]time.Time),
		active:        make(map[alertKey]model.AlertRecord),
	}
}

// AddSink registers an optional notification sink at runtime.
func (e *Engine) AddSink(sink Sink) {
	if sink == nil {
		return
	}
	e.mu.Lock()
	e.sinks = append(e.sinks, sink)
	e.mu.Unlock()
}

// Start seeds unresolved alerts from telemetry.db, subscribes to the Event Bus,
// and starts the periodic threshold checker.
func (e *Engine) Start(ctx context.Context) {
	e.runMu.Lock()
	if e.started {
		e.runMu.Unlock()
		return
	}
	e.started = true
	e.stopCh = make(chan struct{})
	stopCh := e.stopCh
	e.runMu.Unlock()

	e.seedActiveFromStore(ctx)

	if e.bus != nil {
		ch, unsub := e.bus.Subscribe(
			bus.EventDeviceDiscovered,
			bus.EventDevicePresenceChanged,
			bus.EventDNSUpstreamHealth,
			bus.EventWANHealth,
			bus.EventPrefixChanged,
			bus.EventDNSBlocklistReloaded,
		)
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			defer unsub()
			for {
				select {
				case <-stopCh:
					return
				case <-ctx.Done():
					return
				case ev, ok := <-ch:
					if !ok {
						return
					}
					e.HandleEvent(ctx, ev)
				}
			}
		}()
	}

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		ticker := time.NewTicker(e.checkInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				e.CheckPeriodic(ctx)
			}
		}
	}()
}

// Stop halts bus subscription and periodic checks.
func (e *Engine) Stop() {
	e.runMu.Lock()
	if !e.started {
		e.runMu.Unlock()
		return
	}
	e.started = false
	close(e.stopCh)
	e.runMu.Unlock()
	e.wg.Wait()
}

func (e *Engine) seedActiveFromStore(ctx context.Context) {
	if e.stores == nil || e.stores.Telemetry == nil {
		return
	}
	list, err := e.stores.Telemetry.ListAlerts(ctx, 500, false)
	if err != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range list {
		if a.ResolvedAt != nil {
			continue
		}
		k := alertKey{rule: a.Rule, entityKey: a.EntityKey}
		if _, exists := e.active[k]; !exists {
			e.active[k] = a
		}
		if prev, ok := e.lastFired[k]; !ok || a.CreatedAt.After(prev) {
			e.lastFired[k] = a.CreatedAt
		}
	}
}

func (e *Engine) config() (model.AlertsConfig, *model.DesiredState) {
	if e.reg != nil {
		if st, _ := e.reg.State(); st != nil {
			return st.Alerts, st
		}
	}
	def := model.DefaultDesiredState()
	return def.Alerts, def
}

// HandleEvent evaluates a single domain event against configured alert rules.
func (e *Engine) HandleEvent(ctx context.Context, ev bus.Event) {
	cfg, st := e.config()
	if !cfg.Enabled {
		return
	}

	switch ev.Type {
	case bus.EventDeviceDiscovered:
		e.handleDeviceDiscovered(ctx, cfg, ev.Payload)
	case bus.EventDevicePresenceChanged:
		e.handlePresenceChanged(ctx, cfg, st, ev.Payload)
	case bus.EventDNSUpstreamHealth:
		e.handleDNSUpstreamHealth(ctx, cfg, ev.Payload)
	case bus.EventWANHealth:
		e.handleWANHealth(ctx, cfg, ev.Payload)
	case bus.EventPrefixChanged:
		e.handlePrefixChanged(ctx, cfg, ev.Payload)
	case bus.EventDNSBlocklistReloaded:
		e.handleBlocklistReloaded(ctx, cfg, ev.Payload)
	}
}

// CheckPeriodic evaluates threshold-based rules (DHCP pool utilization & DB quota).
func (e *Engine) CheckPeriodic(ctx context.Context) {
	cfg, _ := e.config()
	if !cfg.Enabled {
		return
	}

	if cfg.DHCPPoolWarnPct > 0 && e.dhcpPoolsFn != nil {
		pools := e.dhcpPoolsFn()
		for _, p := range pools {
			key := p.NetworkID + ":" + p.PoolName
			if p.Percent >= float64(cfg.DHCPPoolWarnPct) {
				netLabel := p.NetworkName
				if netLabel == "" {
					netLabel = p.NetworkID
				}
				e.trigger(ctx, cfg,
					RuleDHCPPoolHigh,
					SeverityWarning,
					"DHCP pool utilization high",
					fmt.Sprintf("Pool %s on network %s is %.1f%% full (%d/%d leases)", p.PoolName, netLabel, p.Percent, p.Used, p.Total),
					key,
					"",
				)
			} else {
				e.resolve(ctx, RuleDHCPPoolHigh, key)
			}
		}
	}

	if cfg.DBQuotaWarnMB > 0 && e.dbSizeFn != nil {
		sizeBytes := e.dbSizeFn()
		limitBytes := int64(cfg.DBQuotaWarnMB) * 1024 * 1024
		if sizeBytes >= limitBytes {
			mb := float64(sizeBytes) / (1024.0 * 1024.0)
			e.trigger(ctx, cfg,
				RuleDBQuotaWarning,
				SeverityWarning,
				"Telemetry database quota warning",
				fmt.Sprintf("telemetry.db size is %.1f MB (threshold %d MB)", mb, cfg.DBQuotaWarnMB),
				"telemetry.db",
				"",
			)
		} else {
			e.resolve(ctx, RuleDBQuotaWarning, "telemetry.db")
		}
	}
}

func (e *Engine) handleDeviceDiscovered(ctx context.Context, cfg model.AlertsConfig, payload any) {
	if !cfg.NotifyUnknownDevice {
		return
	}
	var disc model.DiscoveredDevice
	switch v := payload.(type) {
	case model.DiscoveredDevice:
		disc = v
	case *model.DiscoveredDevice:
		if v == nil {
			return
		}
		disc = *v
	default:
		return
	}
	if disc.DeviceID != "" {
		return // already matched to a known device
	}
	mac := strings.ToLower(strings.TrimSpace(disc.MAC))
	if mac == "" {
		return
	}
	parts := []string{fmt.Sprintf("MAC %s", mac)}
	if disc.LastIPv4 != "" {
		parts = append(parts, fmt.Sprintf("IP %s", disc.LastIPv4))
	} else if disc.LastIPv6 != "" {
		parts = append(parts, fmt.Sprintf("IP %s", disc.LastIPv6))
	}
	if disc.ObservedHostname != "" {
		parts = append(parts, fmt.Sprintf("hostname %q", disc.ObservedHostname))
	}
	if disc.Vendor != "" {
		parts = append(parts, fmt.Sprintf("vendor %q", disc.Vendor))
	}
	e.trigger(ctx, cfg,
		RuleUnknownDevice,
		SeverityInfo,
		"Unknown device discovered",
		"New unknown device joined the network: "+strings.Join(parts, ", "),
		mac,
		"",
	)
}

func (e *Engine) handlePresenceChanged(ctx context.Context, cfg model.AlertsConfig, st *model.DesiredState, payload any) {
	if !cfg.NotifyWatchedOffline {
		return
	}
	var p discovery.PresenceInfo
	switch v := payload.(type) {
	case discovery.PresenceInfo:
		p = v
	case *discovery.PresenceInfo:
		if v == nil {
			return
		}
		p = *v
	default:
		return
	}

	dev := findDevice(st, p.DeviceID, p.MAC)
	if dev == nil || !dev.WatchOffline {
		return
	}
	name := dev.DisplayName
	if name == "" {
		name = dev.Hostname
	}
	if name == "" {
		name = dev.ID
	}

	if !p.Online {
		e.trigger(ctx, cfg,
			RuleWatchedDeviceOffline,
			SeverityWarning,
			"Watched device offline",
			fmt.Sprintf("Watched device %s (%s) went offline", name, p.MAC),
			dev.ID,
			dev.ID,
		)
	} else {
		e.resolve(ctx, RuleWatchedDeviceOffline, dev.ID)
	}
}

func (e *Engine) handleDNSUpstreamHealth(ctx context.Context, cfg model.AlertsConfig, payload any) {
	if !cfg.NotifyDNSUpstreamDown {
		return
	}
	var h dns.UpstreamHealth
	switch v := payload.(type) {
	case dns.UpstreamHealth:
		h = v
	case *dns.UpstreamHealth:
		if v == nil {
			return
		}
		h = *v
	default:
		return
	}
	if h.Address == "" {
		return
	}
	if !h.Healthy {
		msg := fmt.Sprintf("DNS upstream %s (%s) is unhealthy", h.Address, h.Protocol)
		if h.LastError != "" {
			msg += ": " + h.LastError
		}
		e.trigger(ctx, cfg,
			RuleDNSUpstreamDown,
			SeverityWarning,
			"DNS upstream down",
			msg,
			h.Address,
			"",
		)
	} else {
		e.resolve(ctx, RuleDNSUpstreamDown, h.Address)
	}
}

func (e *Engine) handleWANHealth(ctx context.Context, cfg model.AlertsConfig, payload any) {
	var w monitor.WANHealthSnapshot
	switch v := payload.(type) {
	case monitor.WANHealthSnapshot:
		w = v
	case *monitor.WANHealthSnapshot:
		if v == nil {
			return
		}
		w = *v
	default:
		return
	}

	iface := w.Interface
	if iface == "" {
		iface = "wan"
	}

	if !w.Up {
		if cfg.NotifyWANDown {
			msg := fmt.Sprintf("WAN interface %s failed connectivity probe", iface)
			if w.LastError != "" {
				msg += ": " + w.LastError
			}
			e.trigger(ctx, cfg,
				RuleWANDown,
				SeverityCritical,
				"WAN connectivity down",
				msg,
				iface,
				"",
			)
		}
	} else {
		e.resolve(ctx, RuleWANDown, iface)

		if cfg.WANLatencyWarnMs > 0 {
			if w.LatencyMs >= float64(cfg.WANLatencyWarnMs) {
				e.trigger(ctx, cfg,
					RuleWANHighLatency,
					SeverityWarning,
					"High WAN latency",
					fmt.Sprintf("WAN latency on %s reached %.1f ms (threshold %d ms)", iface, w.LatencyMs, cfg.WANLatencyWarnMs),
					iface,
					"",
				)
			} else {
				e.resolve(ctx, RuleWANHighLatency, iface)
			}
		}
	}

	if w.IPChanged && cfg.NotifyWANIPChange {
		var changes []string
		if w.IPv4 != "" && w.IPv4 != w.PrevIPv4 {
			changes = append(changes, fmt.Sprintf("IPv4 %s -> %s", w.PrevIPv4, w.IPv4))
		}
		if w.IPv6 != "" && w.IPv6 != w.PrevIPv6 {
			changes = append(changes, fmt.Sprintf("IPv6 %s -> %s", w.PrevIPv6, w.IPv6))
		}
		if len(changes) == 0 {
			changes = append(changes, fmt.Sprintf("IPv4=%s IPv6=%s", w.IPv4, w.IPv6))
		}
		e.trigger(ctx, cfg,
			RuleWANIPChanged,
			SeverityInfo,
			"WAN IP address changed",
			fmt.Sprintf("WAN interface %s address changed (%s)", iface, strings.Join(changes, ", ")),
			iface,
			"",
		)
	}
}

func (e *Engine) handlePrefixChanged(ctx context.Context, cfg model.AlertsConfig, payload any) {
	if !cfg.NotifyPrefixChange {
		return
	}
	var ev dhcp6.PrefixEvent
	switch v := payload.(type) {
	case dhcp6.PrefixEvent:
		ev = v
	case *dhcp6.PrefixEvent:
		if v == nil {
			return
		}
		ev = *v
	default:
		return
	}
	key := ev.NetworkID
	if key == "" {
		key = ev.Interface
	}
	if key == "" {
		key = "ipv6"
	}
	oldStr := "none"
	if ev.OldPrefix.IsValid() {
		oldStr = ev.OldPrefix.String()
	}
	newStr := "none"
	if ev.NewPrefix.IsValid() {
		newStr = ev.NewPrefix.String()
	}
	e.trigger(ctx, cfg,
		RulePrefixChanged,
		SeverityInfo,
		"IPv6 delegated prefix changed",
		fmt.Sprintf("Network %s (%s) IPv6 prefix changed from %s to %s", ev.NetworkID, ev.Interface, oldStr, newStr),
		key,
		"",
	)
}

func (e *Engine) handleBlocklistReloaded(ctx context.Context, cfg model.AlertsConfig, payload any) {
	errs := extractBlocklistErrors(payload)
	if len(errs) > 0 {
		e.trigger(ctx, cfg,
			RuleBlocklistRefreshFailed,
			SeverityWarning,
			"DNS blocklist refresh failed",
			fmt.Sprintf("%d blocklist refresh error(s): %s", len(errs), strings.Join(errs, "; ")),
			"blocklists",
			"",
		)
	} else {
		e.resolve(ctx, RuleBlocklistRefreshFailed, "blocklists")
	}
}

func (e *Engine) trigger(ctx context.Context, cfg model.AlertsConfig, rule, severity, title, message, entityKey, deviceID string) {
	now := e.nowFn().UTC()
	key := alertKey{rule: rule, entityKey: entityKey}
	cooldown := time.Duration(cfg.CooldownSec) * time.Second

	e.mu.Lock()
	if cooldown > 0 {
		if last, ok := e.lastFired[key]; ok && now.Sub(last) < cooldown {
			e.mu.Unlock()
			return
		}
	}

	rec := model.AlertRecord{
		ID:        uuid.NewString(),
		Rule:      rule,
		Severity:  severity,
		Title:     title,
		Message:   message,
		EntityKey: entityKey,
		DeviceID:  deviceID,
		CreatedAt: now,
	}
	e.lastFired[key] = now
	e.active[key] = rec
	sinks := append([]Sink(nil), e.sinks...)
	e.mu.Unlock()

	if e.stores != nil && e.stores.Telemetry != nil {
		if err := e.stores.Telemetry.InsertAlert(ctx, rec); err != nil {
			e.logger.Warn("failed to persist alert", "rule", rule, "entity", entityKey, "err", err)
		}
	}
	if e.bus != nil {
		e.bus.Publish(bus.Event{
			Type:      bus.EventAlertTriggered,
			Timestamp: now,
			Payload:   rec,
		})
	}
	for _, sink := range sinks {
		if err := sink.Notify(ctx, rec); err != nil {
			e.logger.Warn("alert sink notify failed", "rule", rule, "err", err)
		}
	}
}

func (e *Engine) resolve(ctx context.Context, rule, entityKey string) {
	now := e.nowFn().UTC()
	key := alertKey{rule: rule, entityKey: entityKey}

	e.mu.Lock()
	rec, wasActive := e.active[key]
	if !wasActive {
		e.mu.Unlock()
		return
	}
	delete(e.active, key)
	e.mu.Unlock()

	if e.stores != nil && e.stores.Telemetry != nil {
		if err := e.stores.Telemetry.ResolveAlertByEntity(ctx, rule, entityKey); err != nil {
			e.logger.Warn("failed to resolve alert in store", "rule", rule, "entity", entityKey, "err", err)
		}
	}
	rec.ResolvedAt = &now
	if e.bus != nil {
		e.bus.Publish(bus.Event{
			Type:      bus.EventAlertResolved,
			Timestamp: now,
			Payload:   rec,
		})
	}
}

func findDevice(st *model.DesiredState, deviceID, mac string) *model.Device {
	if st == nil {
		return nil
	}
	if deviceID != "" {
		for i := range st.Devices {
			if st.Devices[i].ID == deviceID {
				return &st.Devices[i]
			}
		}
	}
	normMAC := strings.ToLower(strings.TrimSpace(mac))
	if normMAC != "" {
		for i := range st.Devices {
			for _, dm := range st.Devices[i].MACs {
				if strings.ToLower(dm) == normMAC {
					return &st.Devices[i]
				}
			}
		}
	}
	return nil
}

func extractBlocklistErrors(payload any) []string {
	switch v := payload.(type) {
	case map[string]any:
		raw, ok := v["errors"]
		if !ok || raw == nil {
			return nil
		}
		switch errs := raw.(type) {
		case []string:
			return errs
		case []any:
			out := make([]string, 0, len(errs))
			for _, item := range errs {
				if s, ok := item.(string); ok && s != "" {
					out = append(out, s)
				}
			}
			return out
		}
	}
	return nil
}
