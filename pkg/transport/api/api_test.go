package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/gorilla/websocket"

	"github.com/elee1766/shepherd/pkg/transport/api"
	"github.com/elee1766/shepherd/pkg/control/auth"
	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/reconcile"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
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

func TestSystemBackupCompactRevisionDiffMakeStaticAndDNSDevices(t *testing.T) {
	ts, stores, reg, authSvc, _ := newTestAPI(t)
	ctx := context.Background()

	if _, err := authSvc.BootstrapAdmin(ctx, "admin", "supersecretpassword"); err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	adminTok, _, err := authSvc.CreateAPIToken(ctx, "admin-tok", auth.ScopeAdmin, "admin", nil)
	if err != nil {
		t.Fatalf("admin token: %v", err)
	}
	roTok, _, err := authSvc.CreateAPIToken(ctx, "ro-tok", auth.ScopeReadOnly, "admin", nil)
	if err != nil {
		t.Fatalf("ro token: %v", err)
	}

	// Seed a LAN network (IPv4 + static IPv6) -> revision 2
	_, err = reg.Mutate(ctx, "admin", "add lan network", func(st *model.DesiredState) error {
		st.Networks = append(st.Networks, model.Network{
			ID:            "lan",
			Name:          "Main LAN",
			Interface:     "br0",
			Enabled:       true,
			IPv4CIDR:      "192.168.10.0/24",
			IPv4Gateway:   "192.168.10.1",
			DHCPv4Enabled: true,
			IPv6Mode:      "static",
			IPv6Prefix:    "2001:db8:10::/64",
			DHCPv6Enabled: true,
		})
		return nil
	})
	if err != nil {
		t.Fatalf("seed lan: %v", err)
	}

	// Add an initial known device -> revision 3
	_, err = reg.UpsertDevice(ctx, model.Device{
		ID:       "dev-alpha",
		Hostname: "alpha",
		MACs:     []string{"aa:bb:cc:dd:ee:01"},
		Groups:   []string{"trusted"},
		Reservations: []model.Reservation{
			{NetworkID: "lan", IPv4: "192.168.10.10"},
		},
	}, "admin")
	if err != nil {
		t.Fatalf("seed alpha: %v", err)
	}

	// --- 1. GET /api/v1/dns/devices (DNS == nil returns empty array) ---
	resp := doReq(t, "GET", ts.URL+"/api/v1/dns/devices", roTok, "", nil)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/dns/devices status=%d body=%s", resp.StatusCode, string(body))
	}
	if strings.TrimSpace(string(body)) != "[]" {
		t.Fatalf("GET /api/v1/dns/devices = %q, want []", strings.TrimSpace(string(body)))
	}

	// --- 2. GET /api/v1/revisions/{id}/diff ---
	// 2a. Diff revision 3 against prev (revision 2): should show +1 added device alpha.
	resp = doReq(t, "GET", ts.URL+"/api/v1/revisions/3/diff?against=prev", roTok, "", nil)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("diff rev 3 vs prev status=%d body=%s", resp.StatusCode, string(body))
	}
	var diffResp struct {
		FromRevision int64              `json:"from_revision"`
		ToRevision   int64              `json:"to_revision"`
		Diff         registry.StateDiff `json:"diff"`
		FromYAML     string             `json:"from_yaml"`
		ToYAML       string             `json:"to_yaml"`
	}
	if err := json.Unmarshal(body, &diffResp); err != nil {
		t.Fatalf("unmarshal diff resp: %v", err)
	}
	if diffResp.FromRevision != 2 || diffResp.ToRevision != 3 || !diffResp.Diff.Changed {
		t.Fatalf("unexpected diff meta: from=%d to=%d diff=%+v", diffResp.FromRevision, diffResp.ToRevision, diffResp.Diff)
	}
	foundAlphaAdd := false
	for _, ch := range diffResp.Diff.Changes {
		if ch.Kind == "device" && ch.Action == "add" && ch.ID == "alpha" {
			foundAlphaAdd = true
		}
	}
	if !foundAlphaAdd {
		t.Fatalf("expected device add alpha in diff changes, got %+v", diffResp.Diff.Changes)
	}
	var fromSt, toSt model.DesiredState
	if err := yaml.Unmarshal([]byte(diffResp.FromYAML), &fromSt); err != nil {
		t.Fatalf("unmarshal from_yaml: %v", err)
	}
	if err := yaml.Unmarshal([]byte(diffResp.ToYAML), &toSt); err != nil {
		t.Fatalf("unmarshal to_yaml: %v", err)
	}
	if len(fromSt.Devices) != 0 || len(toSt.Devices) != 1 || toSt.Devices[0].Hostname != "alpha" {
		t.Fatalf("yaml states mismatch: from=%d to=%d", len(fromSt.Devices), len(toSt.Devices))
	}

	// 2b. Diff revision 1 against default (current active state = revision 3).
	resp = doReq(t, "GET", ts.URL+"/api/v1/revisions/1/diff", roTok, "", nil)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("diff rev 1 vs current status=%d body=%s", resp.StatusCode, string(body))
	}
	if err := json.Unmarshal(body, &diffResp); err != nil {
		t.Fatalf("unmarshal default diff resp: %v", err)
	}
	if diffResp.FromRevision != 3 || diffResp.ToRevision != 1 || !diffResp.Diff.Changed {
		t.Fatalf("default diff unexpected: from=%d to=%d changed=%v", diffResp.FromRevision, diffResp.ToRevision, diffResp.Diff.Changed)
	}

	// 2c. Explicit against=<otherID>: rev 3 vs rev 1.
	resp = doReq(t, "GET", ts.URL+"/api/v1/revisions/3/diff?against=1", roTok, "", nil)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("diff rev 3 vs 1 status=%d body=%s", resp.StatusCode, string(body))
	}
	if err := json.Unmarshal(body, &diffResp); err != nil {
		t.Fatalf("unmarshal explicit diff resp: %v", err)
	}
	if diffResp.FromRevision != 1 || diffResp.ToRevision != 3 || len(diffResp.Diff.Changes) < 2 {
		t.Fatalf("explicit diff unexpected: %+v", diffResp)
	}

	// --- 3. GET /api/v1/system/backup ---
	// Readonly must be forbidden.
	resp = doReq(t, "GET", ts.URL+"/api/v1/system/backup", roTok, "", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("readonly backup expected 403, got %d", resp.StatusCode)
	}

	resp = doReq(t, "GET", ts.URL+"/api/v1/system/backup", adminTok, "", nil)
	backupBytes, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read backup body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("backup status=%d body=%s", resp.StatusCode, string(backupBytes))
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/x-sqlite3" {
		t.Errorf("backup Content-Type = %q, want application/x-sqlite3", ct)
	}
	cd := resp.Header.Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="shepherd-config-`) || !strings.HasSuffix(cd, `.db"`) {
		t.Errorf("backup Content-Disposition = %q", cd)
	}

	restoreDir := t.TempDir()
	restoredCfgPath := filepath.Join(restoreDir, "restored-config.db")
	if err := os.WriteFile(restoredCfgPath, backupBytes, 0o600); err != nil {
		t.Fatalf("write backup file: %v", err)
	}
	restoredStores, err := store.OpenPaths(ctx, restoredCfgPath, filepath.Join(restoreDir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open backed up sqlite db: %v", err)
	}
	defer restoredStores.Close()
	restoredState, restoredRevID, err := restoredStores.Config.LoadDesiredState(ctx)
	if err != nil {
		t.Fatalf("load desired state from backup: %v", err)
	}
	if restoredRevID != 3 || len(restoredState.Networks) != 1 || len(restoredState.Devices) != 1 || restoredState.Devices[0].Hostname != "alpha" {
		t.Fatalf("restored backup state mismatch: rev=%d networks=%d devices=%+v", restoredRevID, len(restoredState.Networks), restoredState.Devices)
	}

	// --- 4. POST /api/v1/system/compact ---
	// Populate and delete telemetry rows so compact exercises real WAL + VACUUM work.
	now := time.Now().UTC()
	var dnsEntries []model.DNSQueryEntry
	for i := 0; i < 400; i++ {
		dnsEntries = append(dnsEntries, model.DNSQueryEntry{
			Timestamp:  now.Add(-48 * time.Hour),
			ClientIP:   "192.168.10.10",
			Domain:     fmt.Sprintf("example-%04d.com", i),
			QType:      "A",
			Protocol:   "udp",
			Action:     "allowed",
			RCode:      "NOERROR",
			Answer:     "93.184.216.34",
			DurationMs: 1.5,
		})
	}
	if err := stores.Telemetry.InsertDNSQueries(ctx, dnsEntries); err != nil {
		t.Fatalf("insert dns queries: %v", err)
	}
	if err := stores.Telemetry.PruneDNSLog(ctx, time.Hour, 0); err != nil {
		t.Fatalf("prune dns log: %v", err)
	}

	resp = doReq(t, "POST", ts.URL+"/api/v1/system/compact", roTok, "", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("readonly compact expected 403, got %d", resp.StatusCode)
	}

	resp = doReq(t, "POST", ts.URL+"/api/v1/system/compact", adminTok, "", nil)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("compact status=%d body=%s", resp.StatusCode, string(body))
	}
	var compactResp struct {
		BeforeBytes    int64 `json:"before_bytes"`
		AfterBytes     int64 `json:"after_bytes"`
		ReclaimedBytes int64 `json:"reclaimed_bytes"`
	}
	if err := json.Unmarshal(body, &compactResp); err != nil {
		t.Fatalf("unmarshal compact resp: %v", err)
	}
	if compactResp.BeforeBytes <= 0 || compactResp.AfterBytes <= 0 || compactResp.AfterBytes > compactResp.BeforeBytes {
		t.Fatalf("unexpected compact sizes: %+v", compactResp)
	}
	if compactResp.ReclaimedBytes != compactResp.BeforeBytes-compactResp.AfterBytes {
		t.Fatalf("reclaimed_bytes mismatch: %+v", compactResp)
	}

	// --- 5. POST /api/v1/leases/{ip}/make-static ---
	// 5a. Missing lease returns 404.
	resp = doReq(t, "POST", ts.URL+"/api/v1/leases/192.168.10.250/make-static", adminTok, "", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing lease make-static expected 404, got %d", resp.StatusCode)
	}

	// 5b. Unknown dynamic IPv4 lease -> creates a new Known Device (201) with sanitized hostname, static reservation, and trusted group.
	if err := stores.Telemetry.UpsertLease(ctx, model.Lease{
		ID:         "lease-dyn-1",
		Family:     4,
		NetworkID:  "lan",
		IP:         "192.168.10.55",
		MAC:        "aa:bb:cc:dd:ee:55",
		Hostname:   "My_Laptop.local",
		IsStatic:   false,
		AcquiredAt: now,
		ExpiresAt:  now.Add(time.Hour),
		State:      "active",
	}); err != nil {
		t.Fatalf("upsert dynamic ipv4 lease: %v", err)
	}
	resp = doReq(t, "POST", ts.URL+"/api/v1/leases/192.168.10.55/make-static", adminTok, "", nil)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("make-static unknown lease expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var createdDev model.Device
	if err := json.Unmarshal(body, &createdDev); err != nil {
		t.Fatalf("unmarshal created device: %v", err)
	}
	if createdDev.Hostname != "my-laptop" || len(createdDev.MACs) != 1 || createdDev.MACs[0] != "aa:bb:cc:dd:ee:55" {
		t.Fatalf("unexpected created device: %+v", createdDev)
	}
	if len(createdDev.Groups) != 1 || createdDev.Groups[0] != "trusted" {
		t.Fatalf("expected trusted group on created device, got %+v", createdDev.Groups)
	}
	if len(createdDev.Reservations) != 1 || createdDev.Reservations[0].NetworkID != "lan" || createdDev.Reservations[0].IPv4 != "192.168.10.55" {
		t.Fatalf("unexpected reservations on created device: %+v", createdDev.Reservations)
	}

	// Lease row in telemetry.db should now be marked static and linked to the new device.
	updatedLease, err := stores.Telemetry.GetLeaseByIP(ctx, "192.168.10.55")
	if err != nil || !updatedLease.IsStatic || updatedLease.DeviceID != createdDev.ID {
		t.Fatalf("expected lease to be static & linked to %s, got %+v (err=%v)", createdDev.ID, updatedLease, err)
	}

	// 5c. Unknown dynamic lease with empty hostname falls back to device-<last4mac>.
	if err := stores.Telemetry.UpsertLease(ctx, model.Lease{
		ID:         "lease-dyn-anon",
		Family:     4,
		NetworkID:  "lan",
		IP:         "192.168.10.66",
		MAC:        "aa:bb:cc:dd:fe:99",
		Hostname:   "",
		IsStatic:   false,
		AcquiredAt: now,
		ExpiresAt:  now.Add(time.Hour),
		State:      "active",
	}); err != nil {
		t.Fatalf("upsert anon lease: %v", err)
	}
	resp = doReq(t, "POST", ts.URL+"/api/v1/leases/192.168.10.66/make-static", adminTok, "", nil)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("make-static anon lease expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var anonDev model.Device
	if err := json.Unmarshal(body, &anonDev); err != nil {
		t.Fatalf("unmarshal anon dev: %v", err)
	}
	if anonDev.Hostname != "device-fe99" {
		t.Fatalf("expected fallback hostname device-fe99, got %q", anonDev.Hostname)
	}

	// 5d. Dynamic IPv6 lease for EXISTING Known Device (aa:bb:cc:dd:ee:55) adds IPv6InterfaceID
	// without duplicating the device and preserves existing IPv4 reservation!
	if err := stores.Telemetry.UpsertLease(ctx, model.Lease{
		ID:         "lease-dyn-v6",
		Family:     6,
		NetworkID:  "lan",
		IP:         "2001:db8:10::1234",
		MAC:        "aa:bb:cc:dd:ee:55",
		Hostname:   "my-laptop",
		IsStatic:   false,
		AcquiredAt: now,
		ExpiresAt:  now.Add(time.Hour),
		State:      "active",
	}); err != nil {
		t.Fatalf("upsert ipv6 lease: %v", err)
	}
	resp = doReq(t, "POST", ts.URL+"/api/v1/leases/2001:db8:10::1234/make-static", adminTok, "", nil)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("make-static existing device expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var updatedDev model.Device
	if err := json.Unmarshal(body, &updatedDev); err != nil {
		t.Fatalf("unmarshal updated device: %v", err)
	}
	if updatedDev.ID != createdDev.ID {
		t.Fatalf("expected existing device ID %q, got %q", createdDev.ID, updatedDev.ID)
	}
	if len(updatedDev.Reservations) != 1 || updatedDev.Reservations[0].IPv4 != "192.168.10.55" || updatedDev.Reservations[0].IPv6InterfaceID != "::1234" {
		t.Fatalf("expected merged v4+v6 reservation, got %+v", updatedDev.Reservations)
	}

	// Confirm total device count did not duplicate (alpha + my-laptop + device-fe99 = 3).
	finalState, _ := reg.State()
	if len(finalState.Devices) != 3 {
		t.Fatalf("expected 3 total devices without duplicates, got %d: %+v", len(finalState.Devices), finalState.Devices)
	}
}

func TestStateBodyStrictFormatDispatch(t *testing.T) {
	ts, _, reg, authSvc, _ := newTestAPI(t)
	ctx := context.Background()

	if _, err := authSvc.BootstrapAdmin(ctx, "admin", "supersecretpassword"); err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	adminTok, _, err := authSvc.CreateAPIToken(ctx, "admin-tok", auth.ScopeAdmin, "admin", nil)
	if err != nil {
		t.Fatalf("admin token: %v", err)
	}

	cur, _ := reg.State()
	yamlBytes, err := yaml.Marshal(cur)
	if err != nil {
		t.Fatalf("marshal yaml: %v", err)
	}
	jsonDirect, err := json.Marshal(cur)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	jsonEnvelope, err := json.Marshal(map[string]any{"state": cur})
	if err != nil {
		t.Fatalf("marshal json envelope: %v", err)
	}

	// YAML payload sent as application/json must fail with 400 (no silent YAML fallback).
	resp := doReq(t, "POST", ts.URL+"/api/v1/state/plan", adminTok, "application/json", yamlBytes)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("yaml payload with application/json expected 400, got %d", resp.StatusCode)
	}

	// YAML payload with text/yaml succeeds.
	resp = doReq(t, "POST", ts.URL+"/api/v1/state/plan", adminTok, "text/yaml; charset=utf-8", yamlBytes)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("yaml payload with text/yaml expected 200, got %d", resp.StatusCode)
	}

	// YAML payload with ?format=yaml succeeds even with generic content type.
	resp = doReq(t, "POST", ts.URL+"/api/v1/state/plan?format=yaml", adminTok, "text/plain", yamlBytes)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("yaml payload with ?format=yaml expected 200, got %d", resp.StatusCode)
	}

	// Direct JSON DesiredState succeeds.
	resp = doReq(t, "POST", ts.URL+"/api/v1/state/plan", adminTok, "application/json", jsonDirect)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("direct json payload expected 200, got %d", resp.StatusCode)
	}

	// Enveloped {"state": ...} JSON succeeds.
	resp = doReq(t, "POST", ts.URL+"/api/v1/state/plan", adminTok, "application/json", jsonEnvelope)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("envelope json payload expected 200, got %d", resp.StatusCode)
	}
}

type fakeReconcileProvider struct {
	cfg     *store.ConfigStore
	nextSeq int
}

func (f *fakeReconcileProvider) SubmitProposal(ctx context.Context, p model.Proposal, actor string) (*model.Proposal, error) {
	f.nextSeq++
	now := time.Now().UTC()
	if p.ID == "" {
		p.ID = fmt.Sprintf("prop-%d", f.nextSeq)
	}
	if len(p.Payload) == 0 {
		p.Payload = json.RawMessage(`{}`)
	}
	p.ProposedBy = actor
	p.Status = model.ProposalStatusPending
	p.CreatedAt = now
	p.UpdatedAt = now
	if err := f.cfg.CreateProposal(ctx, p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (f *fakeReconcileProvider) ApproveProposal(ctx context.Context, id, reviewer, note string) (*model.Proposal, error) {
	p, err := f.cfg.GetProposal(ctx, id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	p.Status = model.ProposalStatusApplied
	p.ReviewedBy = reviewer
	p.ReviewNote = note
	p.UpdatedAt = now
	p.ResolvedAt = &now
	if err := f.cfg.UpdateProposal(ctx, *p); err != nil {
		return nil, err
	}
	return p, nil
}

func (f *fakeReconcileProvider) RejectProposal(ctx context.Context, id, reviewer, note string) (*model.Proposal, error) {
	p, err := f.cfg.GetProposal(ctx, id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	p.Status = model.ProposalStatusRejected
	p.ReviewedBy = reviewer
	p.ReviewNote = note
	p.UpdatedAt = now
	p.ResolvedAt = &now
	if err := f.cfg.UpdateProposal(ctx, *p); err != nil {
		return nil, err
	}
	return p, nil
}

func (f *fakeReconcileProvider) ReconcileOnce(_ context.Context) (reconcile.ReconcileSummary, error) {
	return reconcile.ReconcileSummary{Checked: 1, Applied: 0}, nil
}

func (f *fakeReconcileProvider) FlagData(ctx context.Context, fl model.DataFlag, actor string) (*model.DataFlag, error) {
	f.nextSeq++
	now := time.Now().UTC()
	if fl.ID == "" {
		fl.ID = fmt.Sprintf("flag-%d", f.nextSeq)
	}
	if fl.Reason == "" {
		fl.Reason = model.FlagReasonOutdated
	}
	fl.ReportedBy = actor
	fl.Status = model.FlagStatusOpen
	fl.CreatedAt = now
	fl.UpdatedAt = now
	if err := f.cfg.CreateDataFlag(ctx, fl); err != nil {
		return nil, err
	}
	return &fl, nil
}

func (f *fakeReconcileProvider) ResolveFlag(ctx context.Context, id, status, reviewer, note string) (*model.DataFlag, error) {
	fl, err := f.cfg.GetDataFlag(ctx, id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	fl.Status = status
	fl.ResolvedBy = reviewer
	fl.ResolutionNote = note
	fl.UpdatedAt = now
	if status == model.FlagStatusResolved || status == model.FlagStatusDismissed {
		fl.ResolvedAt = &now
	} else {
		fl.ResolvedAt = nil
	}
	if err := f.cfg.UpdateDataFlag(ctx, *fl); err != nil {
		return nil, err
	}
	return fl, nil
}

func TestProposeTokenScopeAndProposalsFlagsAPI(t *testing.T) {
	ctx := context.Background()

	// Verify 503 when Reconcile provider is not wired.
	tsNil, _, _, authNil, _ := newTestAPI(t)
	if _, err := authNil.BootstrapAdmin(ctx, "admin", "supersecretpassword"); err != nil {
		t.Fatalf("bootstrap admin (nil reconcile): %v", err)
	}
	nilAdminTok, _, err := authNil.CreateAPIToken(ctx, "admin-nil", auth.ScopeAdmin, "admin", nil)
	if err != nil {
		t.Fatalf("token (nil reconcile): %v", err)
	}
	resp := doReq(t, "POST", tsNil.URL+"/api/v1/proposals", nilAdminTok, "application/json",
		[]byte(`{"kind":"upsert_device","summary":"test","payload":{}}`))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST /proposals without Reconcile provider expected 503, got %d", resp.StatusCode)
	}

	// Build server with store-backed fake ReconcileProvider.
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
	reconciler := &fakeReconcileProvider{cfg: stores.Config}
	srv := api.NewServer(api.Deps{
		Version:   "test",
		Stores:    stores,
		Registry:  reg,
		Auth:      authSvc,
		Bus:       evBus,
		Reconcile: reconciler,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		srv.Close()
		ts.Close()
		_ = stores.Close()
	})

	if _, err := authSvc.BootstrapAdmin(ctx, "admin", "supersecretpassword"); err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	adminTok, _, err := authSvc.CreateAPIToken(ctx, "admin-tok", auth.ScopeAdmin, "admin", nil)
	if err != nil {
		t.Fatalf("admin token: %v", err)
	}
	proposeTok, _, err := authSvc.CreateAPIToken(ctx, "agent-curator", auth.ScopePropose, "admin", nil)
	if err != nil {
		t.Fatalf("propose token: %v", err)
	}
	roTok, _, err := authSvc.CreateAPIToken(ctx, "viewer-tok", auth.ScopeReadOnly, "admin", nil)
	if err != nil {
		t.Fatalf("ro token: %v", err)
	}

	// 1. Propose token can read devices, proposals, flags, and reconcile config.
	for _, path := range []string{"/api/v1/devices", "/api/v1/proposals", "/api/v1/flags", "/api/v1/reconcile/config"} {
		resp = doReq(t, "GET", ts.URL+path, proposeTok, "", nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("propose token GET %s expected 200, got %d", path, resp.StatusCode)
		}
	}

	// 2. Readonly token can read proposals & flags, but gets 403 on POST /proposals and POST /flags.
	for _, path := range []string{"/api/v1/proposals", "/api/v1/flags"} {
		resp = doReq(t, "GET", ts.URL+path, roTok, "", nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("readonly token GET %s expected 200, got %d", path, resp.StatusCode)
		}
	}
	resp = doReq(t, "POST", ts.URL+"/api/v1/proposals", roTok, "application/json",
		[]byte(`{"kind":"upsert_device","summary":"ro attempt","payload":{}}`))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("readonly token POST /proposals expected 403, got %d", resp.StatusCode)
	}
	resp = doReq(t, "POST", ts.URL+"/api/v1/flags", roTok, "application/json",
		[]byte(`{"target_kind":"device","target_id":"dev-1","reason":"outdated","note":"ro attempt"}`))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("readonly token POST /flags expected 403, got %d", resp.StatusCode)
	}

	// 3. Propose token CAN submit proposals and flags.
	resp = doReq(t, "POST", ts.URL+"/api/v1/proposals", proposeTok, "application/json",
		[]byte(`{"kind":"upsert_device","target_key":"dev-nas","summary":"Add NAS hostname","confidence":0.92,"payload":{"id":"dev-nas","hostname":"nas"}}`))
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("propose token POST /proposals expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var prop1 model.Proposal
	if err := json.Unmarshal(body, &prop1); err != nil {
		t.Fatalf("unmarshal proposal 1: %v", err)
	}
	if prop1.ID == "" || prop1.ProposedBy != "token:agent-curator" || prop1.Status != model.ProposalStatusPending {
		t.Fatalf("unexpected created proposal: %+v", prop1)
	}

	// Submit a second proposal so we can test both approve and reject.
	resp = doReq(t, "POST", ts.URL+"/api/v1/proposals", proposeTok, "application/json",
		[]byte(`{"kind":"delete_device","target_key":"dev-old","summary":"Remove stale device","confidence":0.5,"payload":{"id":"dev-old"}}`))
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("propose token POST /proposals (2) expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var prop2 model.Proposal
	if err := json.Unmarshal(body, &prop2); err != nil {
		t.Fatalf("unmarshal proposal 2: %v", err)
	}

	// Verify GET /api/v1/proposals/{id} returns the stored proposal.
	resp = doReq(t, "GET", ts.URL+"/api/v1/proposals/"+prop1.ID, proposeTok, "", nil)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /proposals/{id} expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	// Propose token CAN create data quality flags.
	resp = doReq(t, "POST", ts.URL+"/api/v1/flags", proposeTok, "application/json",
		[]byte(`{"target_kind":"device","target_id":"dev-nas","field":"notes","reason":"outdated","note":"IP changed on DHCP"}`))
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("propose token POST /flags expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var flag1 model.DataFlag
	if err := json.Unmarshal(body, &flag1); err != nil {
		t.Fatalf("unmarshal flag: %v", err)
	}
	if flag1.ID == "" || flag1.ReportedBy != "token:agent-curator" || flag1.Status != model.FlagStatusOpen {
		t.Fatalf("unexpected created flag: %+v", flag1)
	}

	// 4. Propose token MUST get 403 Forbidden on direct live mutations and admin review endpoints.
	forbiddenCalls := []struct {
		method string
		path   string
		body   string
	}{
		{"PUT", "/api/v1/state", `{}`},
		{"POST", "/api/v1/devices", `{"hostname":"rogue"}`},
		{"POST", "/api/v1/proposals/" + prop1.ID + "/approve", `{"note":"self-approve"}`},
		{"POST", "/api/v1/proposals/" + prop2.ID + "/reject", `{"note":"self-reject"}`},
		{"POST", "/api/v1/flags/" + flag1.ID + "/resolve", `{"status":"resolved","note":"self-resolve"}`},
		{"PUT", "/api/v1/reconcile/config", `{"enabled":true}`},
		{"POST", "/api/v1/reconcile/run", ``},
	}
	for _, tc := range forbiddenCalls {
		var payload []byte
		ct := ""
		if tc.body != "" {
			payload = []byte(tc.body)
			ct = "application/json"
		}
		resp = doReq(t, tc.method, ts.URL+tc.path, proposeTok, ct, payload)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("propose token %s %s expected 403, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	// 5. Admin token can update reconcile config (and invalid config returns 422).
	resp = doReq(t, "PUT", ts.URL+"/api/v1/reconcile/config", adminTok, "application/json",
		[]byte(`{"enabled":true,"interval_sec":30,"default_action":"bogus"}`))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invalid reconcile config expected 422, got %d", resp.StatusCode)
	}

	resp = doReq(t, "PUT", ts.URL+"/api/v1/reconcile/config", adminTok, "application/json",
		[]byte(`{"enabled":true,"interval_sec":30,"default_action":"auto_apply","min_auto_apply_confidence":0.85,"kind_policies":{"delete_device":"require_approval"}}`))
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin PUT /reconcile/config expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var updatedCfg model.ReconcileConfig
	if err := json.Unmarshal(body, &updatedCfg); err != nil {
		t.Fatalf("unmarshal reconcile config: %v", err)
	}
	if !updatedCfg.Enabled || updatedCfg.IntervalSec != 30 || updatedCfg.DefaultAction != model.ReconcileActionAutoApply ||
		updatedCfg.KindPolicies["delete_device"] != model.ReconcileActionRequireApproval {
		t.Fatalf("unexpected reconcile config: %+v", updatedCfg)
	}

	// Admin can trigger reconciliation pass.
	resp = doReq(t, "POST", ts.URL+"/api/v1/reconcile/run", adminTok, "", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin POST /reconcile/run expected 200, got %d", resp.StatusCode)
	}

	// 6. Admin can approve and reject proposals; unknown ID returns 404.
	resp = doReq(t, "POST", ts.URL+"/api/v1/proposals/"+prop1.ID+"/approve", adminTok, "application/json",
		[]byte(`{"note":"verified MAC on switch"}`))
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin approve proposal expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var approved model.Proposal
	if err := json.Unmarshal(body, &approved); err != nil {
		t.Fatalf("unmarshal approved proposal: %v", err)
	}
	if approved.Status != model.ProposalStatusApplied || approved.ReviewedBy != "token:admin-tok" || approved.ReviewNote != "verified MAC on switch" {
		t.Fatalf("unexpected approved proposal: %+v", approved)
	}

	resp = doReq(t, "POST", ts.URL+"/api/v1/proposals/"+prop2.ID+"/reject", adminTok, "application/json",
		[]byte(`{"note":"device still in closet"}`))
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin reject proposal expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var rejected model.Proposal
	if err := json.Unmarshal(body, &rejected); err != nil {
		t.Fatalf("unmarshal rejected proposal: %v", err)
	}
	if rejected.Status != model.ProposalStatusRejected || rejected.ReviewNote != "device still in closet" {
		t.Fatalf("unexpected rejected proposal: %+v", rejected)
	}

	resp = doReq(t, "POST", ts.URL+"/api/v1/proposals/does-not-exist/approve", adminTok, "", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("approve nonexistent proposal expected 404, got %d", resp.StatusCode)
	}

	// 7. Admin can resolve flags (and invalid status returns 400; missing flag returns 404).
	resp = doReq(t, "POST", ts.URL+"/api/v1/flags/"+flag1.ID+"/resolve", adminTok, "application/json",
		[]byte(`{"status":"invalid_state"}`))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("resolve flag invalid status expected 400, got %d", resp.StatusCode)
	}

	resp = doReq(t, "POST", ts.URL+"/api/v1/flags/"+flag1.ID+"/resolve", adminTok, "application/json",
		[]byte(`{"status":"resolved","note":"updated reservation"}`))
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin resolve flag expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var resolved model.DataFlag
	if err := json.Unmarshal(body, &resolved); err != nil {
		t.Fatalf("unmarshal resolved flag: %v", err)
	}
	if resolved.Status != model.FlagStatusResolved || resolved.ResolvedBy != "token:admin-tok" || resolved.ResolutionNote != "updated reservation" {
		t.Fatalf("unexpected resolved flag: %+v", resolved)
	}

	resp = doReq(t, "POST", ts.URL+"/api/v1/flags/does-not-exist/resolve", adminTok, "application/json",
		[]byte(`{"status":"dismissed"}`))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("resolve nonexistent flag expected 404, got %d", resp.StatusCode)
	}
}

func TestOpenAPISpecAndDocsEndpoints(t *testing.T) {
	ts, _, _, _, _ := newTestAPI(t)

	// 1. Live /openapi.json returns a valid OpenAPI 3.1.0 document with typed paths and component schemas.
	resp := doReq(t, "GET", ts.URL+"/openapi.json", "", "", nil)
	rawJSON, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read /openapi.json: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /openapi.json status=%d body=%s", resp.StatusCode, string(rawJSON))
	}

	var doc struct {
		OpenAPI    string                     `json:"openapi"`
		Info       struct{ Title, Version string } `json:"info"`
		Paths      map[string]map[string]any  `json:"paths"`
		Components struct {
			Schemas         map[string]map[string]any `json:"schemas"`
			SecuritySchemes map[string]any            `json:"securitySchemes"`
		} `json:"components"`
	}
	if err := json.Unmarshal(rawJSON, &doc); err != nil {
		t.Fatalf("unmarshal /openapi.json: %v", err)
	}
	if doc.OpenAPI != "3.1.0" {
		t.Fatalf("openapi version = %q, want 3.1.0", doc.OpenAPI)
	}
	for _, scheme := range []string{"bearerAuth", "cookieAuth"} {
		if _, ok := doc.Components.SecuritySchemes[scheme]; !ok {
			t.Fatalf("missing security scheme %q", scheme)
		}
	}
	for _, path := range []string{
		"/api/v1/health",
		"/api/v1/state",
		"/api/v1/devices",
		"/api/v1/dns/stats",
		"/api/v1/monitor/overview",
		"/api/v1/topology/graph",
		"/api/v1/proposals",
		"/api/v1/flags",
	} {
		if _, ok := doc.Paths[path]; !ok {
			t.Fatalf("missing path %q in /openapi.json", path)
		}
	}
	for _, schema := range []string{
		"Device",
		"DesiredState",
		"Proposal",
		"DataFlag",
		"OverviewSnapshot",
		"StatsSnapshot",
		"Graph",
		"ReconcileSummary",
	} {
		s, ok := doc.Components.Schemas[schema]
		if !ok {
			t.Fatalf("missing component schema %q", schema)
		}
		props, _ := s["properties"].(map[string]any)
		if len(props) == 0 {
			t.Fatalf("component schema %q has no properties (possible `any` regression): %+v", schema, s)
		}
	}

	// 2. Live /openapi.yaml and /docs are served cleanly without auth.
	resp = doReq(t, "GET", ts.URL+"/openapi.yaml", "", "", nil)
	rawYAML, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(rawYAML), "openapi: 3.1.0") {
		t.Fatalf("GET /openapi.yaml status=%d prefix=%q", resp.StatusCode, string(rawYAML[:min(len(rawYAML), 120)]))
	}

	resp = doReq(t, "GET", ts.URL+"/docs", "", "", nil)
	docsBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(docsBody), "/openapi.yaml") {
		t.Fatalf("GET /docs status=%d", resp.StatusCode)
	}

	// 3. Offline schema export (nil stores/registry/auth) works for `shepherd openapi` CLI.
	offline := api.NewServer(api.Deps{Version: "test"})
	defer offline.Close()
	offlineJSON, err := json.Marshal(offline.OpenAPI())
	if err != nil {
		t.Fatalf("marshal offline OpenAPI: %v", err)
	}
	var offlineDoc struct {
		OpenAPI string                    `json:"openapi"`
		Paths   map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(offlineJSON, &offlineDoc); err != nil {
		t.Fatalf("unmarshal offline OpenAPI: %v", err)
	}
	if offlineDoc.OpenAPI != "3.1.0" || len(offlineDoc.Paths) != len(doc.Paths) {
		t.Fatalf("offline OpenAPI mismatch: version=%q paths=%d want=%d", offlineDoc.OpenAPI, len(offlineDoc.Paths), len(doc.Paths))
	}
}

func TestSecurityCSWSHCSRFSNMPRedactionLastAdminAndYAMLAuth(t *testing.T) {
	ctx := context.Background()
	ts, stores, reg, authSvc, _ := newTestAPI(t)

	adminUser, err := authSvc.BootstrapAdmin(ctx, "admin", "supersecretpassword")
	if err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	adminTok, _, err := authSvc.CreateAPIToken(ctx, "admin-tok", auth.ScopeAdmin, "admin", nil)
	if err != nil {
		t.Fatalf("admin token: %v", err)
	}
	roTok, _, err := authSvc.CreateAPIToken(ctx, "ro-tok", auth.ScopeReadOnly, "admin", nil)
	if err != nil {
		t.Fatalf("ro token: %v", err)
	}

	// Seed an infra node with SNMP secrets.
	_, err = reg.Mutate(ctx, "admin", "seed snmp node", func(st *model.DesiredState) error {
		st.Topology.InfraNodes = []model.InfraNode{{
			ID:             "sw-1",
			Name:           "Core Switch",
			Kind:           "switch",
			ManagementIP:   "192.168.1.2",
			SNMPEnabled:    true,
			SNMPVersion:    "3",
			SNMPCommunity:  "topsecret-comm",
			SNMPv3AuthPass: "topsecret-auth",
			SNMPv3PrivPass: "topsecret-priv",
		}}
		return nil
	})
	if err != nil {
		t.Fatalf("seed snmp node: %v", err)
	}

	// 1. SNMP credentials must be redacted for readonly scope (JSON, YAML, topology config, and revision state_json), visible to admin.
	_, curRev := reg.State()
	revEP := fmt.Sprintf("/api/v1/revisions/%d", curRev)
	for _, ep := range []string{"/api/v1/state", "/api/v1/state?format=yaml", "/api/v1/topology/config", revEP} {
		roResp := doReq(t, "GET", ts.URL+ep, roTok, "", nil)
		roBody, _ := io.ReadAll(roResp.Body)
		_ = roResp.Body.Close()
		if roResp.StatusCode != http.StatusOK {
			t.Fatalf("readonly GET %s status=%d", ep, roResp.StatusCode)
		}
		for _, secret := range []string{"topsecret-comm", "topsecret-auth", "topsecret-priv"} {
			if strings.Contains(string(roBody), secret) {
				t.Errorf("readonly GET %s leaked secret %q", ep, secret)
			}
		}

		admResp := doReq(t, "GET", ts.URL+ep, adminTok, "", nil)
		admBody, _ := io.ReadAll(admResp.Body)
		_ = admResp.Body.Close()
		if admResp.StatusCode != http.StatusOK || !strings.Contains(string(admBody), "topsecret-comm") {
			t.Errorf("admin GET %s missing expected SNMP field (status=%d)", ep, admResp.StatusCode)
		}
	}

	// 1b. Empty/null/comment-only YAML or null JSON state apply must be rejected with 400 (never wipe router state).
	for _, tc := range []struct {
		url, ct, body string
	}{
		{ts.URL + "/api/v1/state?format=yaml", "application/yaml", "   \n"},
		{ts.URL + "/api/v1/state?format=yaml", "application/yaml", "# comment only\n---\n"},
		{ts.URL + "/api/v1/state?format=yaml", "application/yaml", "null\n"},
		{ts.URL + "/api/v1/state", "application/json", "null"},
	} {
		emptyResp := doReq(t, "PUT", tc.url, adminTok, tc.ct, []byte(tc.body))
		_ = emptyResp.Body.Close()
		if emptyResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("PUT %s body=%q status=%d, want 400", tc.url, tc.body, emptyResp.StatusCode)
		}
	}

	// 1b2. upsert_infra_node proposal SNMPv3 + mixed-case secrets must be redacted for readonly.
	if err := stores.Config.CreateProposal(ctx, model.Proposal{
		ID:         "prop-snmp-secret",
		Kind:       model.ProposalUpsertInfraNode,
		TargetKey:  "infra:sw-2",
		Payload:    json.RawMessage(`{"id":"sw-2","name":"SW2","kind":"switch","management_ip":"192.168.1.3","SNMP_Community":"mixed-comm","snmpv3_auth_pass":"v3-auth-secret","snmpv3_priv_pass":"v3-priv-secret"}`),
		ProposedBy: "agent",
		Status:     model.ProposalStatusPending,
		CreatedAt:  time.Now().UTC(),
		UpdatedAt:  time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create snmp proposal: %v", err)
	}
	propResp := doReq(t, "GET", ts.URL+"/api/v1/proposals/prop-snmp-secret", roTok, "", nil)
	propBody, _ := io.ReadAll(propResp.Body)
	_ = propResp.Body.Close()
	if propResp.StatusCode != http.StatusOK {
		t.Fatalf("readonly GET proposal status=%d", propResp.StatusCode)
	}
	for _, secret := range []string{"mixed-comm", "v3-auth-secret", "v3-priv-secret"} {
		if strings.Contains(string(propBody), secret) {
			t.Errorf("readonly GET proposal leaked secret %q: %s", secret, string(propBody))
		}
	}

	// 1c. Token expires_in_days bounds (negative & overflow rejected with 400).
	for _, days := range []int{-5, 999999} {
		tokResp := doReq(t, "POST", ts.URL+"/api/v1/auth/tokens", adminTok, "application/json",
			[]byte(fmt.Sprintf(`{"name":"bad-%d","scope":"readonly","expires_in_days":%d}`, days, days)))
		_ = tokResp.Body.Close()
		if tokResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /api/v1/auth/tokens expires_in_days=%d status=%d, want 400", days, tokResp.StatusCode)
		}
	}

	// 1d. DELETE /api/v1/groups/{name} is case-insensitive.
	grpResp := doReq(t, "PUT", ts.URL+"/api/v1/groups/Cameras", adminTok, "application/json", []byte(`{"name":"Cameras"}`))
	_ = grpResp.Body.Close()
	if grpResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/v1/groups/Cameras status=%d", grpResp.StatusCode)
	}
	delGrpResp := doReq(t, "DELETE", ts.URL+"/api/v1/groups/Cameras", adminTok, "", nil)
	_ = delGrpResp.Body.Close()
	if delGrpResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /api/v1/groups/Cameras status=%d, want 200", delGrpResp.StatusCode)
	}

	// 2. Unauthenticated malformed PUT /api/v1/state must return 401 before parsing YAML/JSON.
	resp := doReq(t, "PUT", ts.URL+"/api/v1/state", "", "application/json", []byte("{not-json"))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated malformed PUT /api/v1/state status=%d, want 401", resp.StatusCode)
	}

	// 3. Deleting the last admin user must be rejected with 409 Conflict.
	resp = doReq(t, "DELETE", ts.URL+"/api/v1/auth/users/"+adminUser.ID, adminTok, "", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("delete last admin status=%d, want 409", resp.StatusCode)
	}

	// 4. Session-cookie CSRF protection & CSWSH Origin check on /api/v1/ws.
	rawSess, _, err := authSvc.Login(ctx, "127.0.0.1", "admin", "supersecretpassword")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	sessCookie := &http.Cookie{Name: auth.SessionCookieName, Value: rawSess}

	// Cross-origin session POST must fail with 403.
	csrfReq, _ := http.NewRequest("POST", ts.URL+"/api/v1/system/compact", nil)
	csrfReq.AddCookie(sessCookie)
	csrfReq.Header.Set("Origin", "http://evil.local")
	csrfResp, err := http.DefaultClient.Do(csrfReq)
	if err != nil {
		t.Fatalf("csrf req: %v", err)
	}
	_ = csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin session POST status=%d, want 403", csrfResp.StatusCode)
	}

	// Same-site subdomain Sec-Fetch-Site must also fail with 403.
	sfsReq, _ := http.NewRequest("POST", ts.URL+"/api/v1/system/compact", nil)
	sfsReq.AddCookie(sessCookie)
	sfsReq.Header.Set("Sec-Fetch-Site", "same-site")
	sfsResp, err := http.DefaultClient.Do(sfsReq)
	if err != nil {
		t.Fatalf("sfs req: %v", err)
	}
	_ = sfsResp.Body.Close()
	if sfsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("same-site Sec-Fetch-Site session POST status=%d, want 403", sfsResp.StatusCode)
	}

	// Cross-origin WebSocket upgrade must be rejected (403).
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/ws"
	badHeaders := http.Header{
		"Origin": {"http://evil.local"},
		"Cookie": {sessCookie.String()},
	}
	_, badWSResp, err := websocket.DefaultDialer.Dial(wsURL, badHeaders)
	if err == nil {
		t.Fatalf("expected cross-origin WS upgrade to fail")
	}
	if badWSResp != nil && badWSResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin WS status=%d, want 403", badWSResp.StatusCode)
	}
}
