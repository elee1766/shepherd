package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"gopkg.in/yaml.v3"

	"github.com/elee1766/shepherd/internal/auth"
	"github.com/elee1766/shepherd/internal/bus"
	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/registry"
	"github.com/elee1766/shepherd/internal/store"
)

// Optional subsystem providers wired in by later milestones (M2-M7).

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

type ImportProvider interface {
	ImportJellyConfigs(kea4, kea6, adguard, radvd []byte) (any, error)
}

type UpgradeProvider interface {
	Status() any
	TriggerUpgrade(ctx context.Context, binaryPath string) error
}

type Deps struct {
	Version  string
	Stores   *store.Stores
	Registry *registry.Manager
	Auth     *auth.Service
	Bus      *bus.Bus
	Logger   *slog.Logger

	DNS      DNSProvider
	DHCP     DHCPProvider
	Monitor  MonitorProvider
	Topology TopologyProvider
	Importer ImportProvider
	Upgrade  UpgradeProvider
	WebFS    fs.FS // Optional embedded SPA filesystem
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

	// Importer, Maintenance & Upgrades
	s.mux.Handle("POST /api/v1/import/jelly", adm(s.handleImportJelly))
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

	// Embedded Web UI SPA fallback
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

// --- Health & Auth ---

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	_, revID := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"version":     s.deps.Version,
		"revision_id": revID,
		"time":        time.Now().UTC(),
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	needsSetup, err := s.deps.Auth.NeedsSetup(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	p, authed := s.deps.Auth.Authenticate(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"needs_setup":   needsSetup,
		"authenticated": authed,
		"principal":     p,
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := s.deps.Auth.BootstrapAdmin(r.Context(), req.Username, req.Password)
	if errors.Is(err, auth.ErrAlreadyInitialized) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rawTok, _, err := s.deps.Auth.Login(r.Context(), clientIP(r), req.Username, req.Password)
	if err == nil {
		s.deps.Auth.SetSessionCookie(w, rawTok)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rawTok, u, err := s.deps.Auth.Login(r.Context(), clientIP(r), req.Username, req.Password)
	if errors.Is(err, auth.ErrRateLimited) {
		writeErr(w, http.StatusTooManyRequests, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	s.deps.Auth.SetSessionCookie(w, rawTok)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.SessionCookieName); err == nil {
		_ = s.deps.Auth.Logout(r.Context(), c.Value)
	}
	s.deps.Auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.deps.Stores.Config.ListUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := s.deps.Auth.CreateUser(r.Context(), req.Username, req.Password, req.Role)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), s.actor(r), "user.create", u.Username, u.Role)
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Stores.Config.DeleteUser(r.Context(), id); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), s.actor(r), "user.delete", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	toks, err := s.deps.Stores.Config.ListAPITokens(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, toks)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name          string `json:"name"`
		Scope         string `json:"scope"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var exp *time.Time
	if req.ExpiresInDays > 0 {
		t := time.Now().UTC().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		exp = &t
	}
	raw, tok, err := s.deps.Auth.CreateAPIToken(r.Context(), req.Name, req.Scope, s.actor(r), exp)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), s.actor(r), "token.create", tok.Name, tok.Scope)
	writeJSON(w, http.StatusCreated, map[string]any{"token": raw, "meta": tok})
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Stores.Config.DeleteAPIToken(r.Context(), id); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), s.actor(r), "token.delete", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// --- Declarative State & Revisions ---

func (s *Server) handleGetState(w http.ResponseWriter, r *http.Request) {
	st, revID := s.deps.Registry.State()
	w.Header().Set("X-Shepherd-Revision", strconv.FormatInt(revID, 10))
	if wantsYAML(r) {
		b, err := yaml.Marshal(st)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/yaml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision_id": revID, "state": st})
}

func (s *Server) handlePlanState(w http.ResponseWriter, r *http.Request) {
	candidate, err := decodeStateBody(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, diff, valErrs := s.deps.Registry.Plan(candidate)
	if len(valErrs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"valid": false, "errors": valErrs})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "diff": diff})
}

func (s *Server) handleApplyState(w http.ResponseWriter, r *http.Request) {
	candidate, err := decodeStateBody(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	summary := r.URL.Query().Get("summary")
	rev, diff, changed, err := s.deps.Registry.Apply(r.Context(), candidate, s.actor(r), summary)
	if err != nil {
		var valErrs registry.ValidationErrors
		if errors.As(err, &valErrs) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "validation failed", "errors": valErrs})
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, curRev := s.deps.Registry.State()
	resp := map[string]any{"changed": changed, "diff": diff, "revision_id": curRev}
	if rev != nil {
		resp["revision"] = rev
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListRevisions(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	revs, err := s.deps.Stores.Config.ListRevisions(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, revs)
}

func (s *Server) handleGetRevision(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid revision id")
		return
	}
	rev, st, err := s.deps.Stores.Config.GetRevision(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "revision not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision": rev, "state": st})
}

func (s *Server) handleDiffRevision(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid revision id")
		return
	}
	targetRev, targetState, err := s.deps.Stores.Config.GetRevision(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "revision not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	var fromRevID int64
	var fromState *model.DesiredState
	against := strings.TrimSpace(r.URL.Query().Get("against"))
	switch {
	case against == "":
		fromState, fromRevID = s.deps.Registry.State()
	case strings.EqualFold(against, "prev"):
		prevRev, prevState, prevErr := s.deps.Stores.Config.GetPreviousRevision(r.Context(), id)
		if errors.Is(prevErr, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "previous revision not found")
			return
		}
		if prevErr != nil {
			writeErr(w, http.StatusInternalServerError, prevErr.Error())
			return
		}
		fromRevID = prevRev.ID
		fromState = prevState
	default:
		otherID, parseErr := strconv.ParseInt(against, 10, 64)
		if parseErr != nil {
			writeErr(w, http.StatusBadRequest, "invalid against revision id")
			return
		}
		otherRev, otherState, getErr := s.deps.Stores.Config.GetRevision(r.Context(), otherID)
		if errors.Is(getErr, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "comparison revision not found")
			return
		}
		if getErr != nil {
			writeErr(w, http.StatusInternalServerError, getErr.Error())
			return
		}
		fromRevID = otherRev.ID
		fromState = otherState
	}

	diff := registry.Diff(fromState, targetState)
	fromYAML, err := yaml.Marshal(fromState)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	toYAML, err := yaml.Marshal(targetState)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"from_revision": fromRevID,
		"to_revision":   targetRev.ID,
		"diff":          diff,
		"from_yaml":     string(fromYAML),
		"to_yaml":       string(toYAML),
	})
}

func (s *Server) handleRollbackRevision(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid revision id")
		return
	}
	rev, diff, err := s.deps.Registry.Rollback(r.Context(), id, s.actor(r))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "revision not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision": rev, "diff": diff})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	entries, err := s.deps.Stores.Config.ListAudit(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

// --- Networks & Groups ---

func (s *Server) handleListNetworks(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.Networks)
}

func (s *Server) handleUpsertNetwork(w http.ResponseWriter, r *http.Request) {
	var netCfg model.Network
	if err := decodeJSON(r, &netCfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("id"); id != "" {
		netCfg.ID = id
	}
	if netCfg.ID == "" {
		netCfg.ID = uuid.NewString()
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "upsert network "+netCfg.ID, func(st *model.DesiredState) error {
		for i := range st.Networks {
			if st.Networks[i].ID == netCfg.ID {
				st.Networks[i] = netCfg
				return nil
			}
		}
		st.Networks = append(st.Networks, netCfg)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, netCfg)
}

func (s *Server) handleDeleteNetwork(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "delete network "+id, func(st *model.DesiredState) error {
		idx := -1
		for i, n := range st.Networks {
			if n.ID == id {
				idx = i
				break
			}
		}
		if idx == -1 {
			return store.ErrNotFound
		}
		st.Networks = append(st.Networks[:idx], st.Networks[idx+1:]...)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.Groups)
}

func (s *Server) handleUpsertGroup(w http.ResponseWriter, r *http.Request) {
	var grp model.DeviceGroup
	if err := decodeJSON(r, &grp); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if name := r.PathValue("name"); name != "" {
		grp.Name = name
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "upsert group "+grp.Name, func(st *model.DesiredState) error {
		for i := range st.Groups {
			if st.Groups[i].Name == strings.ToLower(strings.TrimSpace(grp.Name)) {
				st.Groups[i] = grp
				return nil
			}
		}
		st.Groups = append(st.Groups, grp)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, grp)
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "delete group "+name, func(st *model.DesiredState) error {
		idx := -1
		for i, g := range st.Groups {
			if g.Name == name {
				idx = i
				break
			}
		}
		if idx == -1 {
			return store.ErrNotFound
		}
		st.Groups = append(st.Groups[:idx], st.Groups[idx+1:]...)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": name})
}

// --- Devices & Discovered ---

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.Devices)
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, _ := s.deps.Registry.State()
	for _, d := range st.Devices {
		if d.ID == id || d.Hostname == id {
			writeJSON(w, http.StatusOK, d)
			return
		}
	}
	writeErr(w, http.StatusNotFound, "device not found")
}

func (s *Server) handleUpsertDevice(w http.ResponseWriter, r *http.Request) {
	var dev model.Device
	if err := decodeJSON(r, &dev); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("id"); id != "" {
		dev.ID = id
	}
	saved, err := s.deps.Registry.UpsertDevice(r.Context(), dev, s.actor(r))
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Registry.DeleteDevice(r.Context(), id, s.actor(r)); err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleListDiscovered(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Stores.Telemetry.ListDiscovered(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handlePromoteDiscovered(w http.ResponseWriter, r *http.Request) {
	mac := r.PathValue("mac")
	var dev model.Device
	if err := decodeJSON(r, &dev); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := s.deps.Registry.PromoteDiscoveredDevice(r.Context(), mac, dev, s.actor(r))
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

// --- DHCP & RA ---

func (s *Server) handleListLeases(w http.ResponseWriter, r *http.Request) {
	family, _ := strconv.Atoi(r.URL.Query().Get("family"))
	activeOnly := r.URL.Query().Get("active") != "false"
	leases, err := s.deps.Stores.Telemetry.ListLeases(r.Context(), family, activeOnly)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, leases)
}

func (s *Server) handleMakeLeaseStatic(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.PathValue("ip"))
	lease, err := s.deps.Stores.Telemetry.GetLeaseByIP(r.Context(), ip)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "lease not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	addr, err := netip.ParseAddr(strings.TrimSpace(lease.IP))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid lease IP address")
		return
	}
	addr = addr.Unmap()

	var resIPv4, resIPv6IID string
	if lease.Family == 6 || addr.Is6() {
		if !addr.Is6() {
			writeErr(w, http.StatusBadRequest, "lease family 6 requires an IPv6 address")
			return
		}
		resIPv6IID = ipv6InterfaceIDFromAddr(addr)
	} else {
		if !addr.Is4() {
			writeErr(w, http.StatusBadRequest, "lease family 4 requires an IPv4 address")
			return
		}
		resIPv4 = addr.String()
	}

	normMAC := strings.ToLower(strings.TrimSpace(lease.MAC))
	if normMAC == "" {
		writeErr(w, http.StatusBadRequest, "lease has no MAC address")
		return
	}

	var savedID string
	var created bool
	_, err = s.deps.Registry.Mutate(r.Context(), s.actor(r), "make lease static "+lease.IP, func(st *model.DesiredState) error {
		netID := strings.TrimSpace(lease.NetworkID)
		if netID == "" {
			netID = findNetworkIDForAddr(st.Networks, addr)
		}

		// Check if a Known Device already owns this MAC.
		for i := range st.Devices {
			d := &st.Devices[i]
			ownsMAC := false
			for _, m := range d.MACs {
				if strings.EqualFold(strings.TrimSpace(m), normMAC) {
					ownsMAC = true
					break
				}
			}
			if !ownsMAC {
				continue
			}

			updatedRes := false
			for j := range d.Reservations {
				if d.Reservations[j].NetworkID == netID {
					if resIPv4 != "" {
						d.Reservations[j].IPv4 = resIPv4
					}
					if resIPv6IID != "" {
						d.Reservations[j].IPv6InterfaceID = resIPv6IID
					}
					updatedRes = true
					break
				}
			}
			if !updatedRes {
				d.Reservations = append(d.Reservations, model.Reservation{
					NetworkID:       netID,
					IPv4:            resIPv4,
					IPv6InterfaceID: resIPv6IID,
				})
			}
			savedID = d.ID
			created = false
			return nil
		}

		// Create a new Known Device for this MAC.
		existingNames := make(map[string]struct{}, len(st.Devices)*2)
		for _, d := range st.Devices {
			existingNames[strings.ToLower(strings.TrimSpace(d.Hostname))] = struct{}{}
			for _, a := range d.Aliases {
				existingNames[strings.ToLower(strings.TrimSpace(a))] = struct{}{}
			}
		}

		groups := []string{}
		for _, g := range st.Groups {
			if strings.EqualFold(g.Name, "trusted") {
				groups = []string{"trusted"}
				break
			}
		}

		dev := model.Device{
			ID:       uuid.NewString(),
			Hostname: sanitizeLeaseHostname(lease.Hostname, normMAC, existingNames),
			MACs:     []string{normMAC},
			Groups:   groups,
			Reservations: []model.Reservation{
				{
					NetworkID:       netID,
					IPv4:            resIPv4,
					IPv6InterfaceID: resIPv6IID,
				},
			},
		}
		st.Devices = append(st.Devices, dev)
		savedID = dev.ID
		created = true
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}

	cur, _ := s.deps.Registry.State()
	var saved model.Device
	for _, d := range cur.Devices {
		if d.ID == savedID {
			saved = d
			break
		}
	}
	_ = s.deps.Stores.Telemetry.LinkDiscoveredToDevice(r.Context(), normMAC, saved.ID)
	lease.IsStatic = true
	lease.DeviceID = saved.ID
	_ = s.deps.Stores.Telemetry.UpsertLease(r.Context(), *lease)

	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, saved)
}

func (s *Server) handleRevokeLease(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if s.deps.DHCP != nil {
		if err := s.deps.DHCP.RevokeLease(r.Context(), ip); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		if err := s.deps.Stores.Telemetry.DeleteLeaseByIP(r.Context(), ip); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": ip})
}

func (s *Server) handleDHCPPools(w http.ResponseWriter, r *http.Request) {
	if s.deps.DHCP == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DHCP.PoolUtilization())
}

func (s *Server) handleRAStatus(w http.ResponseWriter, r *http.Request) {
	if s.deps.DHCP == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DHCP.RAStatus())
}

// --- DNS ---

func (s *Server) handleGetDNSConfig(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.DNS)
}

func (s *Server) handleUpdateDNSConfig(w http.ResponseWriter, r *http.Request) {
	var cfg model.DNSConfig
	if err := decodeJSON(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "update dns config", func(st *model.DesiredState) error {
		st.DNS = cfg
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleListDNSRecords(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.DNS.CustomRecords)
}

func (s *Server) handleUpsertDNSRecord(w http.ResponseWriter, r *http.Request) {
	var rec model.DNSRecord
	if err := decodeJSON(r, &rec); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("id"); id != "" {
		rec.ID = id
	}
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "upsert dns record "+rec.Domain, func(st *model.DesiredState) error {
		for i := range st.DNS.CustomRecords {
			if st.DNS.CustomRecords[i].ID == rec.ID {
				st.DNS.CustomRecords[i] = rec
				return nil
			}
		}
		st.DNS.CustomRecords = append(st.DNS.CustomRecords, rec)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleDeleteDNSRecord(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "delete dns record "+id, func(st *model.DesiredState) error {
		idx := -1
		for i, rec := range st.DNS.CustomRecords {
			if rec.ID == id {
				idx = i
				break
			}
		}
		if idx == -1 {
			return store.ErrNotFound
		}
		st.DNS.CustomRecords = append(st.DNS.CustomRecords[:idx], st.DNS.CustomRecords[idx+1:]...)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleListBlocklists(w http.ResponseWriter, r *http.Request) {
	if s.deps.DNS != nil {
		writeJSON(w, http.StatusOK, s.deps.DNS.BlocklistStatus())
		return
	}
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.DNS.Blocklists)
}

func (s *Server) handleUpsertBlocklist(w http.ResponseWriter, r *http.Request) {
	var bl model.Blocklist
	if err := decodeJSON(r, &bl); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("id"); id != "" {
		bl.ID = id
	}
	if bl.ID == "" {
		bl.ID = uuid.NewString()
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "upsert blocklist "+bl.Name, func(st *model.DesiredState) error {
		for i := range st.DNS.Blocklists {
			if st.DNS.Blocklists[i].ID == bl.ID {
				st.DNS.Blocklists[i] = bl
				return nil
			}
		}
		st.DNS.Blocklists = append(st.DNS.Blocklists, bl)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, bl)
}

func (s *Server) handleDeleteBlocklist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "delete blocklist "+id, func(st *model.DesiredState) error {
		idx := -1
		for i, bl := range st.DNS.Blocklists {
			if bl.ID == id {
				idx = i
				break
			}
		}
		if idx == -1 {
			return store.ErrNotFound
		}
		st.DNS.Blocklists = append(st.DNS.Blocklists[:idx], st.DNS.Blocklists[idx+1:]...)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleRefreshBlocklists(w http.ResponseWriter, r *http.Request) {
	if s.deps.DNS == nil {
		writeErr(w, http.StatusServiceUnavailable, "dns subsystem not active")
		return
	}
	if err := s.deps.DNS.RefreshBlocklists(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DNS.BlocklistStatus())
}

func (s *Server) handleListDNSPauses(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.deps.Registry.Ephemeral().ActiveDNSPauses())
}

func (s *Server) handleSetDNSPause(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Scope           string `json:"scope"` // global, device:<id>, group:<name>
		DurationSeconds int    `json:"duration_seconds"`
		Reason          string `json:"reason"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Scope == "" {
		req.Scope = "global"
	}
	if req.DurationSeconds <= 0 || req.DurationSeconds > 86400 {
		writeErr(w, http.StatusBadRequest, "duration_seconds must be between 1 and 86400")
		return
	}
	p := s.deps.Registry.Ephemeral().SetDNSPause(req.Scope, time.Duration(req.DurationSeconds)*time.Second, req.Reason, s.actor(r))
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleClearDNSPause(w http.ResponseWriter, r *http.Request) {
	scope := r.PathValue("scope")
	s.deps.Registry.Ephemeral().ClearDNSPause(scope)
	writeJSON(w, http.StatusOK, map[string]any{"cleared": scope})
}

func (s *Server) handleQueryDNSLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	entries, err := s.deps.Stores.Telemetry.QueryDNSLog(r.Context(), store.DNSQueryFilter{
		ClientIP: q.Get("client_ip"),
		DeviceID: q.Get("device_id"),
		Domain:   q.Get("domain"),
		Action:   q.Get("action"),
		Limit:    limit,
		Offset:   offset,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleDNSStats(w http.ResponseWriter, r *http.Request) {
	if s.deps.DNS == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DNS.Stats())
}

func (s *Server) handleDNSDeviceStats(w http.ResponseWriter, r *http.Request) {
	if s.deps.DNS == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DNS.DeviceStats())
}

func (s *Server) handleDNSTest(w http.ResponseWriter, r *http.Request) {
	if s.deps.DNS == nil {
		writeErr(w, http.StatusServiceUnavailable, "dns subsystem not active")
		return
	}
	var req struct {
		Domain   string `json:"domain"`
		QType    string `json:"qtype"`
		ClientIP string `json:"client_ip"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.deps.DNS.TestDomain(r.Context(), req.Domain, req.QType, req.ClientIP)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- Monitor & Metrics ---

func (s *Server) handleMonitorOverview(w http.ResponseWriter, r *http.Request) {
	if s.deps.Monitor == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Monitor.Overview())
}

func (s *Server) handleMonitorDevices(w http.ResponseWriter, r *http.Request) {
	if s.deps.Monitor == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Monitor.DeviceStats())
}

func (s *Server) handleMonitorDeviceFlows(w http.ResponseWriter, r *http.Request) {
	if s.deps.Monitor == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Monitor.DeviceFlows(r.PathValue("id")))
}

func (s *Server) handleMonitorWAN(w http.ResponseWriter, r *http.Request) {
	if s.deps.Monitor == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Monitor.WANHealth())
}

func (s *Server) handleMonitorHost(w http.ResponseWriter, r *http.Request) {
	if s.deps.Monitor == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Monitor.HostHealth())
}

func (s *Server) handleMetricsQuery(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	res := q.Get("resolution")
	if res == "" {
		res = "10s"
	}
	series := q.Get("series")
	if series == "" {
		writeErr(w, http.StatusBadRequest, "series parameter is required")
		return
	}
	label := q.Get("label")
	to := time.Now().UTC()
	from := to.Add(-1 * time.Hour)
	if v := q.Get("from"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			from = t
		}
	}
	if v := q.Get("to"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			to = t
		}
	}
	pts, err := s.deps.Stores.Telemetry.QueryMetrics(r.Context(), res, series, label, from, to)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pts)
}

func (s *Server) handlePrometheusMetrics(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	if !st.System.MetricsPrometheusEnabled {
		writeErr(w, http.StatusNotFound, "prometheus metrics disabled")
		return
	}
	if s.deps.Monitor != nil && s.deps.Monitor.PrometheusHandler() != nil {
		s.deps.Monitor.PrometheusHandler().ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = w.Write([]byte("# HELP shepherd_up Shepherd daemon is up\n# TYPE shepherd_up gauge\nshepherd_up 1\n"))
}

// --- Topology ---

func (s *Server) handleGetTopologyConfig(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.Topology)
}

func (s *Server) handleUpdateTopologyConfig(w http.ResponseWriter, r *http.Request) {
	var cfg model.TopologyConfig
	if err := decodeJSON(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "update topology config", func(st *model.DesiredState) error {
		st.Topology = cfg
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleUpsertInfraNode(w http.ResponseWriter, r *http.Request) {
	var node model.InfraNode
	if err := decodeJSON(r, &node); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("id"); id != "" {
		node.ID = id
	}
	if node.ID == "" {
		node.ID = uuid.NewString()
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "upsert infra node "+node.Name, func(st *model.DesiredState) error {
		for i := range st.Topology.InfraNodes {
			if st.Topology.InfraNodes[i].ID == node.ID {
				st.Topology.InfraNodes[i] = node
				return nil
			}
		}
		st.Topology.InfraNodes = append(st.Topology.InfraNodes, node)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleDeleteInfraNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "delete infra node "+id, func(st *model.DesiredState) error {
		idx := -1
		for i, n := range st.Topology.InfraNodes {
			if n.ID == id {
				idx = i
				break
			}
		}
		if idx == -1 {
			return store.ErrNotFound
		}
		st.Topology.InfraNodes = append(st.Topology.InfraNodes[:idx], st.Topology.InfraNodes[idx+1:]...)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleTopologyGraph(w http.ResponseWriter, r *http.Request) {
	if s.deps.Topology == nil {
		writeJSON(w, http.StatusOK, map[string]any{"nodes": []any{}, "edges": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Topology.Graph())
}

func (s *Server) handleTopologyPoll(w http.ResponseWriter, r *http.Request) {
	if s.deps.Topology == nil {
		writeErr(w, http.StatusServiceUnavailable, "topology subsystem not active")
		return
	}
	if err := s.deps.Topology.TriggerPoll(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Topology.Graph())
}

// --- Alerts ---

func (s *Server) handleGetAlertsConfig(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.Alerts)
}

func (s *Server) handleUpdateAlertsConfig(w http.ResponseWriter, r *http.Request) {
	var cfg model.AlertsConfig
	if err := decodeJSON(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "update alerts config", func(st *model.DesiredState) error {
		st.Alerts = cfg
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	unacked := r.URL.Query().Get("unacked") == "true"
	list, err := s.deps.Stores.Telemetry.ListAlerts(r.Context(), limit, unacked)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleAckAlert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Stores.Telemetry.AcknowledgeAlert(r.Context(), id); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": id})
}

// --- Importer & Upgrades ---

func (s *Server) handleImportJelly(w http.ResponseWriter, r *http.Request) {
	if s.deps.Importer == nil {
		writeErr(w, http.StatusServiceUnavailable, "importer not available")
		return
	}
	var req struct {
		Kea4    string `json:"kea4"`
		Kea6    string `json:"kea6"`
		AdGuard string `json:"adguard"`
		Radvd   string `json:"radvd"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.deps.Importer.ImportJellyConfigs([]byte(req.Kea4), []byte(req.Kea6), []byte(req.AdGuard), []byte(req.Radvd))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSystemBackup(w http.ResponseWriter, r *http.Request) {
	tmpDir, err := os.MkdirTemp("", "shepherd-backup-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)

	backupPath := filepath.Join(tmpDir, "config.db")
	if err := s.deps.Stores.Config.BackupTo(r.Context(), backupPath); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	f, err := os.Open(backupPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer f.Close()

	filename := fmt.Sprintf("shepherd-config-%s.db", time.Now().UTC().Format("20060102-150405"))
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), s.actor(r), "system.backup", filename, "")

	w.Header().Set("Content-Type", "application/x-sqlite3")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	if fi, statErr := f.Stat(); statErr == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleSystemCompact(w http.ResponseWriter, r *http.Request) {
	before, after, err := s.deps.Stores.Telemetry.Compact(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	reclaimed := before - after
	if reclaimed < 0 {
		reclaimed = 0
	}
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), s.actor(r), "system.compact", "telemetry.db",
		fmt.Sprintf("before=%d after=%d reclaimed=%d", before, after, reclaimed))
	writeJSON(w, http.StatusOK, map[string]any{
		"before_bytes":    before,
		"after_bytes":     after,
		"reclaimed_bytes": reclaimed,
	})
}

func (s *Server) handleUpgradeStatus(w http.ResponseWriter, r *http.Request) {
	if s.deps.Upgrade == nil {
		writeJSON(w, http.StatusOK, map[string]any{"version": s.deps.Version, "supported": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Upgrade.Status())
}

func (s *Server) handleTriggerUpgrade(w http.ResponseWriter, r *http.Request) {
	if s.deps.Upgrade == nil {
		writeErr(w, http.StatusServiceUnavailable, "upgrade manager not active")
		return
	}
	var req struct {
		BinaryPath string `json:"binary_path"`
	}
	_ = decodeJSON(r, &req)
	if err := s.deps.Upgrade.TriggerUpgrade(r.Context(), req.BinaryPath); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "upgrading"})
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

// --- Helpers ---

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

func decodeStateBody(r *http.Request) (*model.DesiredState, error) {
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var st model.DesiredState
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "yaml") || strings.Contains(ct, "yml") || r.URL.Query().Get("format") == "yaml" {
		if err := yaml.Unmarshal(raw, &st); err != nil {
			return nil, err
		}
		return &st, nil
	}
	// Accept either raw DesiredState or {"state": DesiredState}
	var envelope struct {
		State *model.DesiredState `json:"state"`
	}
	if err := json.Unmarshal(raw, &envelope); err == nil && envelope.State != nil {
		return envelope.State, nil
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		// Fallback to YAML if JSON fails
		if yerr := yaml.Unmarshal(raw, &st); yerr != nil {
			return nil, err
		}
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

func ipv6InterfaceIDFromAddr(addr netip.Addr) string {
	var iid [16]byte
	b := addr.As16()
	copy(iid[8:], b[8:])
	return netip.AddrFrom16(iid).String()
}

func findNetworkIDForAddr(networks []model.Network, addr netip.Addr) string {
	for _, n := range networks {
		if addr.Is4() && n.IPv4CIDR != "" {
			if pfx, err := netip.ParsePrefix(n.IPv4CIDR); err == nil && pfx.Contains(addr) {
				return n.ID
			}
		}
		if addr.Is6() && n.IPv6Prefix != "" {
			if pfx, err := netip.ParsePrefix(n.IPv6Prefix); err == nil && pfx.Contains(addr) {
				return n.ID
			}
		}
	}
	return ""
}

func sanitizeLeaseHostname(raw, mac string, existing map[string]struct{}) string {
	macHex := make([]byte, 0, len(mac))
	for i := 0; i < len(mac); i++ {
		c := mac[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			macHex = append(macHex, c)
		} else if c >= 'A' && c <= 'F' {
			macHex = append(macHex, c+('a'-'A'))
		}
	}
	last4 := string(macHex)
	if len(last4) > 4 {
		last4 = last4[len(last4)-4:]
	}
	if last4 == "" {
		last4 = "0000"
	}

	s := strings.ToLower(strings.TrimSpace(raw))
	if dot := strings.IndexByte(s, '.'); dot > 0 {
		s = s[:dot]
	}
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if len(base) > 63 {
		base = strings.TrimRight(base[:63], "-")
	}
	if base == "" {
		base = "device-" + last4
	}
	if _, clash := existing[base]; !clash {
		return base
	}
	candidate := truncateDNSLabel(base, "-"+last4)
	if _, clash := existing[candidate]; !clash {
		return candidate
	}
	for n := 2; ; n++ {
		c := truncateDNSLabel(base, "-"+strconv.Itoa(n))
		if _, clash := existing[c]; !clash {
			return c
		}
	}
}

func truncateDNSLabel(base, suffix string) string {
	maxBase := 63 - len(suffix)
	if maxBase < 1 {
		return strings.Trim(suffix, "-")
	}
	if len(base) > maxBase {
		base = strings.TrimRight(base[:maxBase], "-")
	}
	if base == "" {
		base = "d"
	}
	return base + suffix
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
		// Fallback to index.html for client-side routes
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
