package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"gopkg.in/yaml.v3"

	"github.com/elee1766/shepherd/pkg/auth"
	"github.com/elee1766/shepherd/pkg/bus"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/registry"
	"github.com/elee1766/shepherd/pkg/store"
)

// Optional subsystem providers wired in by runtime components.

type DNSProvider interface {
	Stats() any
	DeviceStats() any
	BlocklistStatus() any
	RefreshBlocklists(ctx context.Context) error
	TestDomain(ctx context.Context, domain, qtype, clientIP string) (any, error)
	DoHHandler() http.Handler
}

type DHCPProvider interface {
	RevokeLease(ctx context.Context, ip string) error
	PoolUtilization() any
	RAStatus() any
}

type MonitorProvider interface {
	Overview() any
	DeviceStats() any
	DeviceFlows(deviceID string) any
	WANHealth() any
	HostHealth() any
	QuerySeries(ctx context.Context, resolution, series, label string, from, to time.Time) ([]model.MetricPoint, error)
	PrometheusHandler() http.Handler
}

type TopologyProvider interface {
	Graph() any
	TriggerPoll(ctx context.Context) error
}

type UpgradeProvider interface {
	Status() any
	TriggerUpgrade(ctx context.Context, binaryPath string) error
}

type ReconcileProvider interface {
	SubmitProposal(ctx context.Context, p model.Proposal, actor string) (*model.Proposal, error)
	ApproveProposal(ctx context.Context, id, reviewer, note string) (*model.Proposal, error)
	RejectProposal(ctx context.Context, id, reviewer, note string) (*model.Proposal, error)
	ReconcileOnce(ctx context.Context) (any, error)
	FlagData(ctx context.Context, f model.DataFlag, actor string) (*model.DataFlag, error)
	ResolveFlag(ctx context.Context, id, status, reviewer, note string) (*model.DataFlag, error)
}

type Deps struct {
	Version  string
	Stores   *store.Stores
	Registry *registry.Manager
	Auth     *auth.Service
	Bus      *bus.Bus
	Logger   *slog.Logger

	DNS       DNSProvider
	DHCP      DHCPProvider
	Monitor   MonitorProvider
	Topology  TopologyProvider
	Upgrade   UpgradeProvider
	Reconcile ReconcileProvider
	WebFS     fs.FS // Optional embedded SPA filesystem
}

type Server struct {
	deps     Deps
	mux      *http.ServeMux
	upgrader websocket.Upgrader
	wsMu     sync.Mutex
	wsConns  map[*websocket.Conn]struct{}
	stopCh   chan struct{}
}

func NewServer(deps Deps) *Server {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	s := &Server{
		deps: deps,
		mux:  http.NewServeMux(),
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		},
		wsConns: make(map[*websocket.Conn]struct{}),
		stopCh:  make(chan struct{}),
	}
	s.routes()
	if deps.Bus != nil {
		go s.broadcastLoop()
	}
	return s
}

func (s *Server) Close() {
	select {
	case <-s.stopCh:
	default:
		close(s.stopCh)
	}
	s.wsMu.Lock()
	for c := range s.wsConns {
		_ = c.Close()
	}
	s.wsMu.Unlock()
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) routes() {
	ro := func(h http.HandlerFunc) http.Handler { return s.deps.Auth.RequireScope(auth.ScopeReadOnly, h) }
	prop := func(h http.HandlerFunc) http.Handler { return s.deps.Auth.RequireScope(auth.ScopePropose, h) }
	adm := func(h http.HandlerFunc) http.Handler { return s.deps.Auth.RequireScope(auth.ScopeAdmin, h) }
	met := func(h http.HandlerFunc) http.Handler { return s.deps.Auth.RequireScope(auth.ScopeMetrics, h) }

	// Public health & auth endpoints
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	s.mux.HandleFunc("POST /api/v1/auth/setup", s.handleAuthSetup)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)
	s.mux.Handle("GET /api/v1/auth/me", ro(s.handleAuthMe))

	// Users & API tokens (admin only)
	s.mux.Handle("GET /api/v1/auth/users", adm(s.handleListUsers))
	s.mux.Handle("POST /api/v1/auth/users", adm(s.handleCreateUser))
	s.mux.Handle("DELETE /api/v1/auth/users/{id}", adm(s.handleDeleteUser))
	s.mux.Handle("GET /api/v1/auth/tokens", adm(s.handleListTokens))
	s.mux.Handle("POST /api/v1/auth/tokens", adm(s.handleCreateToken))
	s.mux.Handle("DELETE /api/v1/auth/tokens/{id}", adm(s.handleDeleteToken))

	// Declarative state & revisions
	s.mux.Handle("GET /api/v1/state", ro(s.handleGetState))
	s.mux.Handle("POST /api/v1/state/plan", adm(s.handlePlanState))
	s.mux.Handle("PUT /api/v1/state", adm(s.handleApplyState))
	s.mux.Handle("GET /api/v1/revisions", ro(s.handleListRevisions))
	s.mux.Handle("GET /api/v1/revisions/{id}", ro(s.handleGetRevision))
	s.mux.Handle("GET /api/v1/revisions/{id}/diff", ro(s.handleDiffRevision))
	s.mux.Handle("POST /api/v1/revisions/{id}/rollback", adm(s.handleRollbackRevision))
	s.mux.Handle("GET /api/v1/audit", ro(s.handleListAudit))

	// Networks & Groups
	s.mux.Handle("GET /api/v1/networks", ro(s.handleListNetworks))
	s.mux.Handle("POST /api/v1/networks", adm(s.handleUpsertNetwork))
	s.mux.Handle("PUT /api/v1/networks/{id}", adm(s.handleUpsertNetwork))
	s.mux.Handle("DELETE /api/v1/networks/{id}", adm(s.handleDeleteNetwork))
	s.mux.Handle("GET /api/v1/groups", ro(s.handleListGroups))
	s.mux.Handle("POST /api/v1/groups", adm(s.handleUpsertGroup))
	s.mux.Handle("PUT /api/v1/groups/{name}", adm(s.handleUpsertGroup))
	s.mux.Handle("DELETE /api/v1/groups/{name}", adm(s.handleDeleteGroup))

	// Devices & Discovered
	s.mux.Handle("GET /api/v1/devices", ro(s.handleListDevices))
	s.mux.Handle("POST /api/v1/devices", adm(s.handleUpsertDevice))
	s.mux.Handle("GET /api/v1/devices/{id}", ro(s.handleGetDevice))
	s.mux.Handle("PUT /api/v1/devices/{id}", adm(s.handleUpsertDevice))
	s.mux.Handle("DELETE /api/v1/devices/{id}", adm(s.handleDeleteDevice))
	s.mux.Handle("GET /api/v1/discovered", ro(s.handleListDiscovered))
	s.mux.Handle("POST /api/v1/discovered/{mac}/promote", adm(s.handlePromoteDiscovered))

	// DHCP leases & RA
	s.mux.Handle("GET /api/v1/leases", ro(s.handleListLeases))
	s.mux.Handle("POST /api/v1/leases/{ip}/make-static", adm(s.handleMakeLeaseStatic))
	s.mux.Handle("DELETE /api/v1/leases/{ip}", adm(s.handleRevokeLease))
	s.mux.Handle("GET /api/v1/dhcp/pools", ro(s.handleDHCPPools))
	s.mux.Handle("GET /api/v1/ra/status", ro(s.handleRAStatus))

	// DNS config, records, blocklists, pauses, logs & test
	s.mux.Handle("GET /api/v1/dns/config", ro(s.handleGetDNSConfig))
	s.mux.Handle("PUT /api/v1/dns/config", adm(s.handleUpdateDNSConfig))
	s.mux.Handle("GET /api/v1/dns/records", ro(s.handleListDNSRecords))
	s.mux.Handle("POST /api/v1/dns/records", adm(s.handleUpsertDNSRecord))
	s.mux.Handle("PUT /api/v1/dns/records/{id}", adm(s.handleUpsertDNSRecord))
	s.mux.Handle("DELETE /api/v1/dns/records/{id}", adm(s.handleDeleteDNSRecord))
	s.mux.Handle("GET /api/v1/dns/blocklists", ro(s.handleListBlocklists))
	s.mux.Handle("POST /api/v1/dns/blocklists", adm(s.handleUpsertBlocklist))
	s.mux.Handle("PUT /api/v1/dns/blocklists/{id}", adm(s.handleUpsertBlocklist))
	s.mux.Handle("DELETE /api/v1/dns/blocklists/{id}", adm(s.handleDeleteBlocklist))
	s.mux.Handle("POST /api/v1/dns/blocklists/refresh", adm(s.handleRefreshBlocklists))
	s.mux.Handle("GET /api/v1/dns/pauses", ro(s.handleListDNSPauses))
	s.mux.Handle("POST /api/v1/dns/pauses", adm(s.handleSetDNSPause))
	s.mux.Handle("DELETE /api/v1/dns/pauses/{scope}", adm(s.handleClearDNSPause))
	s.mux.Handle("GET /api/v1/dns/queries", ro(s.handleQueryDNSLog))
	s.mux.Handle("GET /api/v1/dns/stats", ro(s.handleDNSStats))
	s.mux.Handle("GET /api/v1/dns/devices", ro(s.handleDNSDeviceStats))
	s.mux.Handle("POST /api/v1/dns/test", ro(s.handleDNSTest))

	// Monitoring & Metrics
	s.mux.Handle("GET /api/v1/monitor/overview", ro(s.handleMonitorOverview))
	s.mux.Handle("GET /api/v1/monitor/devices", ro(s.handleMonitorDevices))
	s.mux.Handle("GET /api/v1/monitor/devices/{id}/flows", ro(s.handleMonitorDeviceFlows))
	s.mux.Handle("GET /api/v1/monitor/wan", ro(s.handleMonitorWAN))
	s.mux.Handle("GET /api/v1/monitor/host", ro(s.handleMonitorHost))
	s.mux.Handle("GET /api/v1/metrics/query", ro(s.handleMetricsQuery))
	s.mux.Handle("GET /metrics", met(s.handlePrometheusMetrics))

	// Topology
	s.mux.Handle("GET /api/v1/topology/config", ro(s.handleGetTopologyConfig))
	s.mux.Handle("PUT /api/v1/topology/config", adm(s.handleUpdateTopologyConfig))
	s.mux.Handle("POST /api/v1/topology/nodes", adm(s.handleUpsertInfraNode))
	s.mux.Handle("PUT /api/v1/topology/nodes/{id}", adm(s.handleUpsertInfraNode))
	s.mux.Handle("DELETE /api/v1/topology/nodes/{id}", adm(s.handleDeleteInfraNode))
	s.mux.Handle("GET /api/v1/topology/graph", ro(s.handleTopologyGraph))
	s.mux.Handle("POST /api/v1/topology/poll", adm(s.handleTopologyPoll))

	// Alerts
	s.mux.Handle("GET /api/v1/alerts/config", ro(s.handleGetAlertsConfig))
	s.mux.Handle("PUT /api/v1/alerts/config", adm(s.handleUpdateAlertsConfig))
	s.mux.Handle("GET /api/v1/alerts", ro(s.handleListAlerts))
	s.mux.Handle("POST /api/v1/alerts/{id}/ack", adm(s.handleAckAlert))

	// Proposals, Data Quality Flags & Reconciliation
	s.mux.Handle("GET /api/v1/proposals", ro(s.handleListProposals))
	s.mux.Handle("GET /api/v1/proposals/{id}", ro(s.handleGetProposal))
	s.mux.Handle("POST /api/v1/proposals", prop(s.handleSubmitProposal))
	s.mux.Handle("POST /api/v1/proposals/{id}/approve", adm(s.handleApproveProposal))
	s.mux.Handle("POST /api/v1/proposals/{id}/reject", adm(s.handleRejectProposal))
	s.mux.Handle("POST /api/v1/reconcile/run", adm(s.handleRunReconcile))
	s.mux.Handle("GET /api/v1/reconcile/config", ro(s.handleGetReconcileConfig))
	s.mux.Handle("PUT /api/v1/reconcile/config", adm(s.handleUpdateReconcileConfig))
	s.mux.Handle("GET /api/v1/flags", ro(s.handleListFlags))
	s.mux.Handle("POST /api/v1/flags", prop(s.handleCreateFlag))
	s.mux.Handle("POST /api/v1/flags/{id}/resolve", adm(s.handleResolveFlag))

	// Maintenance & Upgrades
	s.mux.Handle("GET /api/v1/system/backup", adm(s.handleSystemBackup))
	s.mux.Handle("POST /api/v1/system/compact", adm(s.handleSystemCompact))
	s.mux.Handle("GET /api/v1/system/upgrade", ro(s.handleUpgradeStatus))
	s.mux.Handle("POST /api/v1/system/upgrade", adm(s.handleTriggerUpgrade))

	// WebSocket live event stream
	s.mux.Handle("GET /api/v1/ws", ro(s.handleWS))

	// Optional DoH endpoint on the same HTTP server when enabled
	if s.deps.DNS != nil && s.deps.DNS.DoHHandler() != nil {
		st, _ := s.deps.Registry.State()
		dohPath := st.DNS.DoHPath
		if dohPath == "" {
			dohPath = "/dns-query"
		}
		s.mux.Handle(dohPath, s.deps.DNS.DoHHandler())
	}

	// Embedded Web UI SPA
	if s.deps.WebFS != nil {
		s.mux.Handle("/", spaHandler(s.deps.WebFS))
	}
}

func (s *Server) actor(r *http.Request) string {
	if p, ok := auth.FromContext(r.Context()); ok {
		return p.Subject
	}
	return "unknown"
}

// --- WebSocket Live Event Feed ---

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	s.wsMu.Lock()
	s.wsConns[conn] = struct{}{}
	s.wsMu.Unlock()

	defer func() {
		s.wsMu.Lock()
		delete(s.wsConns, conn)
		s.wsMu.Unlock()
		_ = conn.Close()
	}()

	// Drain client messages (pings/pongs/close)
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
	}
}

func (s *Server) broadcastLoop() {
	ch, unsub := s.deps.Bus.Subscribe()
	defer unsub()
	for {
		select {
		case <-s.stopCh:
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			raw, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			s.wsMu.Lock()
			for conn := range s.wsConns {
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				if err := conn.WriteMessage(websocket.TextMessage, raw); err != nil {
					_ = conn.Close()
					delete(s.wsConns, conn)
				}
			}
			s.wsMu.Unlock()
		}
	}
}

// --- Request & Response Helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func writeMutationErr(w http.ResponseWriter, err error) {
	var valErrs registry.ValidationErrors
	if errors.As(err, &valErrs) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation failed", "errors": valErrs})
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	return dec.Decode(dst)
}

func isYAMLRequest(r *http.Request) bool {
	if strings.EqualFold(r.URL.Query().Get("format"), "yaml") {
		return true
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return false
	}
	switch strings.ToLower(mediaType) {
	case "application/yaml", "text/yaml", "application/x-yaml", "text/x-yaml":
		return true
	default:
		return false
	}
}

func decodeStateBody(r *http.Request) (*model.DesiredState, error) {
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if isYAMLRequest(r) {
		var st model.DesiredState
		if err := yaml.Unmarshal(raw, &st); err != nil {
			return nil, err
		}
		return &st, nil
	}
	// JSON: accept either {"state": DesiredState} envelope or a direct DesiredState object.
	var envelope struct {
		State *model.DesiredState `json:"state"`
	}
	if err := json.Unmarshal(raw, &envelope); err == nil && envelope.State != nil {
		return envelope.State, nil
	}
	var st model.DesiredState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func wantsYAML(r *http.Request) bool {
	if strings.EqualFold(r.URL.Query().Get("format"), "yaml") {
		return true
	}
	acc := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(acc, "application/yaml") || strings.Contains(acc, "text/yaml")
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func spaHandler(webFS fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(webFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		cleanPath := strings.TrimPrefix(r.URL.Path, "/")
		if cleanPath == "" {
			cleanPath = "index.html"
		}
		if f, err := webFS.Open(cleanPath); err == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}
		data, err := fs.ReadFile(webFS, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	})
}
