package daemon_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"go.uber.org/fx"

	"github.com/elee1766/shepherd/pkg/control/daemon"
)

func TestAppGraphValid(t *testing.T) {
	err := fx.ValidateApp(daemon.AppOptions(daemon.Options{
		Version:          "test",
		DataDir:          t.TempDir(),
		ListenAddr:       "127.0.0.1:0",
		DisableDataplane: true,
	}))
	if err != nil {
		t.Fatalf("fx graph validation failed: %v", err)
	}
}

func TestDaemonStartStopNoDataplane(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)

	go func() {
		errCh <- daemon.Run(ctx, daemon.Options{
			Version:          "test",
			DataDir:          t.TempDir(),
			ListenAddr:       "127.0.0.1:0",
			DisableDataplane: true,
			OnReady: func(addr string) {
				readyCh <- addr
			},
		})
	}()

	var addr string
	select {
	case addr = <-readyCh:
	case err := <-errCh:
		t.Fatalf("daemon exited before ready: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for daemon readiness")
	}

	client := &http.Client{Timeout: 5 * time.Second}

	resp, err := client.Get("http://" + addr + "/api/v1/health")
	if err != nil {
		t.Fatalf("GET /api/v1/health failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/health status = %d, want 200", resp.StatusCode)
	}

	specResp, err := client.Get("http://" + addr + "/openapi.json")
	if err != nil {
		t.Fatalf("GET /openapi.json failed: %v", err)
	}
	defer specResp.Body.Close()
	if specResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /openapi.json status = %d, want 200", specResp.StatusCode)
	}
	var doc map[string]any
	if err := json.NewDecoder(specResp.Body).Decode(&doc); err != nil {
		t.Fatalf("decode /openapi.json: %v", err)
	}
	if _, ok := doc["openapi"]; !ok {
		t.Fatalf("expected openapi field in /openapi.json")
	}

	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("daemon.Run returned error on graceful shutdown: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for daemon shutdown")
	}
}
