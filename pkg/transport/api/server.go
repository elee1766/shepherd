package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/goccy/go-yaml"
	"github.com/gorilla/websocket"

	"github.com/elee1766/shepherd/pkg/control/auth"
	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/dataplane/dhcp4"
	sdns "github.com/elee1766/shepherd/pkg/dataplane/dns"
	"github.com/elee1766/shepherd/pkg/support/lifecycle"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/monitor"
	"github.com/elee1766/shepherd/pkg/dataplane/ra"
	"github.com/elee1766/shepherd/pkg/control/reconcile"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
	"github.com/elee1766/shepherd/pkg/control/topology"
)

func init() {
	// Emit non-nullable array schemas in OpenAPI 3.1; handlers always return initialized slices.
	huma.DefaultArrayNullable = false
}

// Optional subsystem providers wired in by runtime components.

type DNSProvider interface {
	Stats() sdns.StatsSnapshot
	DeviceStats() []sdns.DeviceDNSStats
	BlocklistStatus() []sdns.BlocklistInfo
	RefreshBlocklists(ctx context.Context) error
	TestDomain(ctx context.Context, domain, qtype, clientIP string) (sdns.TestResult, error)
	DoHHandler() http.Handler
}

type DHCPProvider interface {
	RevokeLease(ctx context.Context, ip string) error
	PoolUtilization() []dhcp4.PoolUtilization
	RAStatus() []ra.InterfaceStatus
}

type MonitorProvider interface {
	Overview() monitor.OverviewSnapshot
	DeviceStats() []monitor.DeviceTrafficStats
	DeviceFlows(deviceID string) []monitor.FlowRecord
	WANHealth() monitor.WANHealthSnapshot
	HostHealth() monitor.HostHealthSnapshot
	QuerySeries(ctx context.Context, resolution, series, label string, from, to time.Time) ([]model.MetricPoint, error)
	PrometheusHandler() http.Handler
}

type TopologyProvider interface {
	Graph() *topology.Graph
	TriggerPoll(ctx context.Context) error
}

type UpgradeProvider interface {
	Status() lifecycle.UpgradeStatus
	TriggerUpgrade(ctx context.Context, binaryPath string) error
}

type ReconcileProvider interface {
	SubmitProposal(ctx context.Context, p model.Proposal, actor string) (*model.Proposal, error)
	ApproveProposal(ctx context.Context, id, reviewer, note string) (*model.Proposal, error)
	RejectProposal(ctx context.Context, id, reviewer, note string) (*model.Proposal, error)
	ReconcileOnce(ctx context.Context) (reconcile.ReconcileSummary, error)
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

type wsClient struct {
	conn    *websocket.Conn
	send    chan []byte
	done    chan struct{}
	isAdmin bool
	once    sync.Once
}

func (c *wsClient) close() {
	c.once.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

type Server struct {
	deps     Deps
	mux      *http.ServeMux
	humaAPI  huma.API
	upgrader websocket.Upgrader
	wsMu     sync.RWMutex
	wsConns  map[*wsClient]struct{}
	stopCh   chan struct{}
}

type clientIPCtxKey struct{}

var authSecurity = []map[string][]string{
	{"bearerAuth": {}},
	{"cookieAuth": {}},
}

func NewServer(deps Deps) *Server {
	if deps.Logger == nil {
		deps.Logger = slog.New(slog.DiscardHandler)
	}
	ver := deps.Version
	if ver == "" {
		ver = "dev"
	}

	mux := http.NewServeMux()
	cfg := huma.DefaultConfig("Shepherd API", ver)
	cfg.Info.Description = "Unified router control plane API (DHCPv4/v6, RA, DNS, monitoring, topology, alerts, declarative state, and agent proposal reconciliation)."
	cfg.CreateHooks = nil
	cfg.SchemasPath = ""
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"bearerAuth": {
			Type:         "http",
			Scheme:       "bearer",
			BearerFormat: "shep_...",
			Description:  "API token (scopes: admin, propose, readonly, metrics).",
		},
		"cookieAuth": {
			Type:        "apiKey",
			In:          "cookie",
			Name:        auth.SessionCookieName,
			Description: "Session cookie set by POST /api/v1/auth/login or POST /api/v1/auth/setup.",
		},
	}

	s := &Server{
		deps:    deps,
		mux:     mux,
		humaAPI: humago.New(mux, cfg),
		upgrader: websocket.Upgrader{
			CheckOrigin: checkSameOriginOrigin,
		},
		wsConns: make(map[*wsClient]struct{}),
		stopCh:  make(chan struct{}),
	}
	s.humaAPI.UseMiddleware(s.authAndMetaMiddleware)
	s.routes()
	if deps.Bus != nil {
		go s.broadcastLoop()
	}
	return s
}

// OpenAPI returns the live OpenAPI 3.1 specification generated from all registered operations.
func (s *Server) OpenAPI() *huma.OpenAPI {
	return s.humaAPI.OpenAPI()
}

func (s *Server) Close() {
	select {
	case <-s.stopCh:
	default:
		close(s.stopCh)
	}
	s.wsMu.Lock()
	for c := range s.wsConns {
		c.close()
		delete(s.wsConns, c)
	}
	s.wsMu.Unlock()
}

func (s *Server) Handler() http.Handler {
	return s.dohMiddleware(s.yamlStateMiddleware(s.mux))
}

func (s *Server) dohMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.deps.DNS != nil && s.deps.DNS.DoHHandler() != nil && s.deps.Registry != nil {
			st, _ := s.deps.Registry.State()
			if st.DNS.Enabled && st.DNS.DoHEnabled {
				dohPath := st.DNS.DoHPath
				if dohPath == "" {
					dohPath = "/dns-query"
				}
				if r.URL.Path == dohPath {
					s.deps.DNS.DoHHandler().ServeHTTP(w, r)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authAndMetaMiddleware(ctx huma.Context, next func(huma.Context)) {
	r, _ := humago.Unwrap(ctx)
	reqCtx := context.WithValue(ctx.Context(), clientIPCtxKey{}, clientIP(r))
	if s.deps.Auth != nil {
		if p, ok := s.deps.Auth.Authenticate(r); ok {
			if (p.Method == "session" || p.Method == "proxy") && isStateChangingMethod(r.Method) && !checkSameOriginCSRF(r) {
				_ = huma.WriteErr(s.humaAPI, ctx, http.StatusForbidden, "cross-origin session mutation rejected")
				return
			}
			reqCtx = auth.WithPrincipal(reqCtx, p)
		}
	}
	next(huma.WithContext(ctx, reqCtx))
}

func (s *Server) requireScope(required string) huma.Middlewares {
	return huma.Middlewares{
		func(ctx huma.Context, next func(huma.Context)) {
			p, ok := auth.FromContext(ctx.Context())
			if !ok {
				_ = huma.WriteErr(s.humaAPI, ctx, http.StatusUnauthorized, "authentication required")
				return
			}
			if !p.HasScope(required) {
				_ = huma.WriteErr(s.humaAPI, ctx, http.StatusForbidden, "insufficient permissions")
				return
			}
			next(ctx)
		},
	}
}

func (s *Server) routes() {
	s.registerAuthRoutes()
	s.registerStateRoutes()
	s.registerNetworkRoutes()
	s.registerDNSRoutes()
	s.registerSystemRoutes()
	s.registerProposalRoutes()

	// Non-JSON / streaming / binary / protocol endpoints stay on stdlib http.ServeMux.
	if s.deps.Auth != nil {
		s.mux.Handle("GET /metrics", s.deps.Auth.RequireScope(auth.ScopeMetrics, http.HandlerFunc(s.handlePrometheusMetrics)))
		s.mux.Handle("GET /api/v1/system/backup", s.deps.Auth.RequireScope(auth.ScopeAdmin, http.HandlerFunc(s.handleSystemBackup)))
		s.mux.Handle("GET /api/v1/ws", s.deps.Auth.RequireScope(auth.ScopeReadOnly, http.HandlerFunc(s.handleWS)))
	}

	// Embedded Web UI SPA (DoH is dispatched dynamically via dohMiddleware).
	if s.deps.WebFS != nil {
		s.mux.Handle("/", spaHandler(s.deps.WebFS))
	}
}

func actorFromCtx(ctx context.Context) string {
	if p, ok := auth.FromContext(ctx); ok {
		return p.Subject
	}
	return "unknown"
}

func clientIPFromCtx(ctx context.Context) string {
	if ip, ok := ctx.Value(clientIPCtxKey{}).(string); ok {
		return ip
	}
	return ""
}

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func mutationErr(err error) error {
	var valErrs registry.ValidationErrors
	if errors.As(err, &valErrs) {
		details := make([]error, 0, len(valErrs))
		for _, ve := range valErrs {
			details = append(details, &huma.ErrorDetail{
				Location: ve.Path,
				Message:  ve.Message,
			})
		}
		return huma.Error422UnprocessableEntity("validation failed", details...)
	}
	if errors.Is(err, store.ErrNotFound) {
		return huma.Error404NotFound(err.Error())
	}
	return huma.Error500InternalServerError(err.Error())
}

// --- Shared Simple Response Types ---

type DeletedResponse struct {
	Deleted string `json:"deleted"`
}

type OKResponse struct {
	OK bool `json:"ok"`
}

type PathIDInput struct {
	ID string `path:"id"`
}

// --- Declarative YAML Middleware for /api/v1/state* ---

func (s *Server) yamlStateMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// GET /api/v1/state with ?format=yaml or Accept: application/yaml
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/state" && wantsYAML(r) {
			if s.deps.Auth == nil {
				writeErr(w, http.StatusServiceUnavailable, "auth unavailable")
				return
			}
			s.deps.Auth.RequireScope(auth.ScopeReadOnly, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				st, revID := s.deps.Registry.State()
				st = redactStateForContext(r.Context(), st)
				w.Header().Set("X-Shepherd-Revision", strconv.FormatInt(revID, 10))
				b, err := yaml.Marshal(st)
				if err != nil {
					writeErr(w, http.StatusInternalServerError, err.Error())
					return
				}
				w.Header().Set("Content-Type", "application/yaml")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(b)
			})).ServeHTTP(w, r)
			return
		}

		// POST /api/v1/state/plan and PUT /api/v1/state support YAML bodies and JSON {"state": ...} envelopes.
		if (r.Method == http.MethodPost && r.URL.Path == "/api/v1/state/plan") ||
			(r.Method == http.MethodPut && r.URL.Path == "/api/v1/state") {
			if s.deps.Auth != nil {
				p, ok := s.deps.Auth.Authenticate(r)
				if !ok {
					writeErr(w, http.StatusUnauthorized, "authentication required")
					return
				}
				if (p.Method == "session" || p.Method == "proxy") && !checkSameOriginCSRF(r) {
					writeErr(w, http.StatusForbidden, "cross-origin session mutation rejected")
					return
				}
				if !p.HasScope(auth.ScopeAdmin) {
					writeErr(w, http.StatusForbidden, "insufficient permissions")
					return
				}
			}
			const maxStateBytes = 8 << 20
			raw, err := io.ReadAll(io.LimitReader(r.Body, maxStateBytes+1))
			_ = r.Body.Close()
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if int64(len(raw)) > maxStateBytes {
				writeErr(w, http.StatusRequestEntityTooLarge, "state payload exceeds 8 MiB limit")
				return
			}
			if len(bytes.TrimSpace(raw)) == 0 {
				writeErr(w, http.StatusBadRequest, "state payload must not be empty")
				return
			}
			if isYAMLRequest(r) {
				var rawDoc any
				if err := yaml.Unmarshal(raw, &rawDoc); err != nil {
					writeErr(w, http.StatusBadRequest, err.Error())
					return
				}
				if _, ok := rawDoc.(map[string]any); !ok {
					writeErr(w, http.StatusBadRequest, "YAML state payload must be a mapping object")
					return
				}
				var st model.DesiredState
				if err := yaml.Unmarshal(raw, &st); err != nil {
					writeErr(w, http.StatusBadRequest, err.Error())
					return
				}
				jsonBytes, err := json.Marshal(st)
				if err != nil {
					writeErr(w, http.StatusInternalServerError, err.Error())
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(jsonBytes))
				r.ContentLength = int64(len(jsonBytes))
				r.Header.Set("Content-Type", "application/json")
			} else {
				trimmed := bytes.TrimSpace(raw)
				if !json.Valid(trimmed) || len(trimmed) == 0 || trimmed[0] != '{' {
					writeErr(w, http.StatusBadRequest, "JSON state payload must be a JSON object")
					return
				}
				raw = trimmed
				// Accept optional {"state": DesiredState} JSON envelope alongside direct DesiredState.
				var envelope struct {
					State json.RawMessage `json:"state"`
				}
				if err := json.Unmarshal(raw, &envelope); err == nil && len(bytes.TrimSpace(envelope.State)) > 0 && bytes.TrimSpace(envelope.State)[0] == '{' {
					raw = envelope.State
				}
				r.Body = io.NopCloser(bytes.NewReader(raw))
				r.ContentLength = int64(len(raw))
			}
		}

		next.ServeHTTP(w, r)
	})
}

// --- WebSocket Live Event Feed ---

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	isAdmin := false
	if p, ok := auth.FromContext(r.Context()); ok && p.HasScope(auth.ScopeAdmin) {
		isAdmin = true
	}
	client := &wsClient{
		conn:    conn,
		send:    make(chan []byte, 64),
		done:    make(chan struct{}),
		isAdmin: isAdmin,
	}
	s.wsMu.Lock()
	s.wsConns[client] = struct{}{}
	s.wsMu.Unlock()

	defer func() {
		s.wsMu.Lock()
		delete(s.wsConns, client)
		s.wsMu.Unlock()
		client.close()
	}()

	// Dedicated writer goroutine ensures a stalled client never blocks broadcastLoop or s.wsMu.
	go func() {
		defer client.close()
		for {
			select {
			case <-client.done:
				return
			case <-s.stopCh:
				return
			case msg := <-client.send:
				_ = client.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				if err := client.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
					return
				}
			}
		}
	}()

	// Drain client messages (pings/pongs/close).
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
			rawNonAdmin := raw
			if redEv, redacted := redactEventForNonAdmin(ev); redacted {
				if b, err := json.Marshal(redEv); err == nil {
					rawNonAdmin = b
				}
			}
			var stalled []*wsClient
			s.wsMu.RLock()
			for client := range s.wsConns {
				msg := raw
				if !client.isAdmin {
					msg = rawNonAdmin
				}
				select {
				case client.send <- msg:
				default:
					stalled = append(stalled, client)
				}
			}
			s.wsMu.RUnlock()

			if len(stalled) > 0 {
				s.wsMu.Lock()
				for _, client := range stalled {
					delete(s.wsConns, client)
					client.close()
				}
				s.wsMu.Unlock()
			}
		}
	}
}

func isStateChangingMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func checkSameOriginOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func checkSameOriginCSRF(r *http.Request) bool {
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		return sfs == "same-origin" || sfs == "none"
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
	}
	return true
}

func redactTopologyForContext(ctx context.Context, tc model.TopologyConfig) model.TopologyConfig {
	if p, ok := auth.FromContext(ctx); ok && p.HasScope(auth.ScopeAdmin) {
		return tc
	}
	if len(tc.InfraNodes) == 0 {
		return tc
	}
	cp := tc
	cp.InfraNodes = make([]model.InfraNode, len(tc.InfraNodes))
	for i, n := range tc.InfraNodes {
		n.SNMPCommunity = ""
		n.SNMPv3AuthPass = ""
		n.SNMPv3PrivPass = ""
		cp.InfraNodes[i] = n
	}
	return cp
}

func redactStateForContext(ctx context.Context, st *model.DesiredState) *model.DesiredState {
	if st == nil {
		return nil
	}
	if p, ok := auth.FromContext(ctx); ok && p.HasScope(auth.ScopeAdmin) {
		return st
	}
	cp := st.Clone()
	cp.Topology = redactTopologyForContext(ctx, cp.Topology)
	return cp
}

func redactProposalPayload(kind string, raw json.RawMessage) json.RawMessage {
	if kind != model.ProposalUpsertInfraNode || len(raw) == 0 {
		return raw
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return raw
	}
	changed := false
	for k := range m {
		if strings.EqualFold(k, "snmp_community") ||
			strings.EqualFold(k, "snmpv3_auth_pass") ||
			strings.EqualFold(k, "snmpv3_priv_pass") ||
			strings.EqualFold(k, "snmp_v3_auth_pass") ||
			strings.EqualFold(k, "snmp_v3_priv_pass") {
			delete(m, k)
			changed = true
		}
	}
	if !changed {
		return raw
	}
	b, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return json.RawMessage(b)
}

func redactProposalForContext(ctx context.Context, p model.Proposal) model.Proposal {
	if pr, ok := auth.FromContext(ctx); ok && pr.HasScope(auth.ScopeAdmin) {
		return p
	}
	p.Payload = redactProposalPayload(p.Kind, p.Payload)
	return p
}

func redactEventForNonAdmin(ev bus.Event) (bus.Event, bool) {
	switch pl := ev.Payload.(type) {
	case model.Proposal:
		if pl.Kind == model.ProposalUpsertInfraNode {
			pl.Payload = redactProposalPayload(pl.Kind, pl.Payload)
			ev.Payload = pl
			return ev, true
		}
	case *model.Proposal:
		if pl != nil && pl.Kind == model.ProposalUpsertInfraNode {
			cp := *pl
			cp.Payload = redactProposalPayload(cp.Kind, cp.Payload)
			ev.Payload = &cp
			return ev, true
		}
	}
	return ev, false
}

// --- HTTP Helpers for Non-Huma Handlers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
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
