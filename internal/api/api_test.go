package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"gopkg.in/yaml.v3"

	"github.com/elee1766/shepherd/internal/api"
	"github.com/elee1766/shepherd/internal/auth"
	"github.com/elee1766/shepherd/internal/bus"
	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/registry"
	"github.com/elee1766/shepherd/internal/store"
)

func newTestAPI(t *testing.T) (*httptest.Server, *store.Stores, *registry.Manager, *auth.Service, *bus.Bus) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	evBus := bus.New(64)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	authSvc := auth.NewService(stores.Config, auth.Options{})
	srv := api.NewServer(api.Deps{
		Version:  "test",
		Stores:   stores,
		Registry: reg,
		Auth:     authSvc,
		Bus:      evBus,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		srv.Close()
		ts.Close()
		_ = stores.Close()
	})
	return ts, stores, reg, authSvc, evBus
}

func doReq(t *testing.T, method, url, token, ct string, body []byte) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do req: %v", err)
	}
	return resp
}

func TestAuthScopesDeclarativeYAMLAndWebSocketFlow(t *testing.T) {
	ts, stores, _, authSvc, _ := newTestAPI(t)
	ctx := context.Background()

	// 1. Unauthenticated access to protected route returns 401.
	resp := doReq(t, "GET", ts.URL+"/api/v1/devices", "", "", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", resp.StatusCode)
	}

	// 2. Bootstrap admin via HTTP endpoint; second setup must return 409.
	setupBody := []byte(`{"username":"admin","password":"supersecretpassword"}`)
	resp = doReq(t, "POST", ts.URL+"/api/v1/auth/setup", "", "application/json", setupBody)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup expected 201, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	resp = doReq(t, "POST", ts.URL+"/api/v1/auth/setup", "", "application/json", setupBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate setup expected 409, got %d", resp.StatusCode)
	}

	// 3. Create scoped tokens: admin, readonly, metrics.
	adminTok, _, err := authSvc.CreateAPIToken(ctx, "cli-admin", auth.ScopeAdmin, "admin", nil)
	if err != nil {
		t.Fatalf("admin token: %v", err)
	}
	roTok, _, err := authSvc.CreateAPIToken(ctx, "viewer", auth.ScopeReadOnly, "admin", nil)
	if err != nil {
		t.Fatalf("ro token: %v", err)
	}
	metTok, _, err := authSvc.CreateAPIToken(ctx, "prom", auth.ScopeMetrics, "admin", nil)
	if err != nil {
		t.Fatalf("metrics token: %v", err)
	}

	// Enforce scope boundaries: metrics token gets /metrics (200) but not /devices (403);
	// readonly token gets /devices (200) but cannot mutate /state (403).
	resp = doReq(t, "GET", ts.URL+"/metrics", metTok, "", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metrics token on /metrics expected 200, got %d", resp.StatusCode)
	}
	resp = doReq(t, "GET", ts.URL+"/api/v1/devices", metTok, "", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("metrics token on /devices expected 403, got %d", resp.StatusCode)
	}
	resp = doReq(t, "GET", ts.URL+"/api/v1/devices", roTok, "", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("readonly token on GET /devices expected 200, got %d", resp.StatusCode)
	}
	resp = doReq(t, "PUT", ts.URL+"/api/v1/state", roTok, "application/json", []byte(`{}`))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("readonly token on PUT /state expected 403, got %d", resp.StatusCode)
	}

	// 4. Open WebSocket with readonly token to verify live event delivery.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/ws"
	hdr := http.Header{"Authorization": []string{"Bearer " + roTok}}
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer wsConn.Close()

	// 5. Export state as YAML, add network + device, plan, and apply as YAML.
	resp = doReq(t, "GET", ts.URL+"/api/v1/state?format=yaml", adminTok, "", nil)
	yamlBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export yaml expected 200, got %d", resp.StatusCode)
	}
	var st model.DesiredState
	if err := yaml.Unmarshal(yamlBytes, &st); err != nil {
		t.Fatalf("unmarshal exported yaml: %v", err)
	}
	st.Networks = append(st.Networks, model.Network{
		ID:            "lan",
		Name:          "LAN",
		Interface:     "eth3",
		Enabled:       true,
		IPv4CIDR:      "192.168.0.0/17",
		IPv4Gateway:   "192.168.0.1",
		DHCPv4Enabled: true,
	})
	st.Devices = append(st.Devices, model.Device{
		ID:       "dev-dog",
		Hostname: "dog",
		MACs:     []string{"98:b7:85:21:e1:b3"},
		Reservations: []model.Reservation{
			{NetworkID: "lan", IPv4: "192.168.0.67"},
		},
	})
	updatedYAML, _ := yaml.Marshal(&st)

	resp = doReq(t, "POST", ts.URL+"/api/v1/state/plan", adminTok, "application/yaml", updatedYAML)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("plan yaml expected 200, got %d", resp.StatusCode)
	}

	resp = doReq(t, "PUT", ts.URL+"/api/v1/state", adminTok, "application/yaml", updatedYAML)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply yaml expected 200, got %d", resp.StatusCode)
	}

	// Verify WebSocket received event from the apply.
	_ = wsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, msg, err := wsConn.ReadMessage()
	if err != nil {
		t.Fatalf("expected websocket event after apply: %v", err)
	}
	var ev bus.Event
	if err := json.Unmarshal(msg, &ev); err != nil || ev.Type == "" {
		t.Fatalf("unexpected ws message: %s", string(msg))
	}

	// 6. Seed a discovered unknown device and promote it to a known device via API.
	now := time.Now().UTC()
	if err := stores.Telemetry.UpsertDiscovered(ctx, model.DiscoveredDevice{
		MAC:              "aa:bb:cc:dd:ee:01",
		Vendor:           "Zyxel",
		LastIPv4:         "192.168.64.5",
		ObservedHostname: "guestbox",
		FirstSeen:        now,
		LastSeen:         now,
		Online:           true,
	}); err != nil {
		t.Fatalf("upsert discovered: %v", err)
	}
	promoteBody := []byte(`{"hostname":"guestbox","groups":["trusted"],"reservations":[{"network_id":"lan","ipv4":"192.168.0.99"}]}`)
	resp = doReq(t, "POST", ts.URL+"/api/v1/discovered/aa:bb:cc:dd:ee:01/promote", adminTok, "application/json", promoteBody)
	promoteOut, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("promote expected 201, got %d: %s", resp.StatusCode, string(promoteOut))
	}

	// 7. Pause DNS blocking via API and confirm active pause appears.
	resp = doReq(t, "POST", ts.URL+"/api/v1/dns/pauses", adminTok, "application/json", []byte(`{"scope":"global","duration_seconds":60,"reason":"test"}`))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set dns pause expected 200, got %d", resp.StatusCode)
	}
}
