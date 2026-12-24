package cli_test

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/elee1766/shepherd/pkg/transport/cli"
)

func captureMain(t *testing.T, args []string, version string, runServe cli.RunServe) (int, string, string) {
	t.Helper()

	origStdout, origStderr := os.Stdout, os.Stderr
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdout pipe: %v", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stderr pipe: %v", err)
	}

	os.Stdout = outW
	os.Stderr = errW

	var outBuf, errBuf bytes.Buffer
	outDone := make(chan struct{})
	errDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(&outBuf, outR)
		close(outDone)
	}()
	go func() {
		_, _ = io.Copy(&errBuf, errR)
		close(errDone)
	}()

	code := cli.Main(args, version, runServe)

	_ = outW.Close()
	_ = errW.Close()
	os.Stdout = origStdout
	os.Stderr = origStderr

	<-outDone
	<-errDone
	_ = outR.Close()
	_ = errR.Close()

	return code, outBuf.String(), errBuf.String()
}

func TestVersion(t *testing.T) {
	code, stdout, stderr := captureMain(t, []string{"version"}, "1.2.3-test", nil)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
	}
	if strings.TrimSpace(stdout) != "shepherd 1.2.3-test" {
		t.Fatalf("stdout = %q, want %q", stdout, "shepherd 1.2.3-test\n")
	}
}

func TestOpenAPIJSON(t *testing.T) {
	code, stdout, stderr := captureMain(t, []string{"openapi", "--format", "json"}, "1.2.3-test", nil)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("openapi output is not valid JSON: %v", err)
	}
	if doc["openapi"] == "" {
		t.Fatalf("expected non-empty openapi version in spec")
	}
	info, _ := doc["info"].(map[string]any)
	if info["version"] != "1.2.3-test" {
		t.Fatalf("info.version = %v, want 1.2.3-test", info["version"])
	}
}

func TestValidateYAML(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.yaml")
	validYAML := `version: 1
system:
  hostname: shepherd-test
  domain: home.arpa
  timezone: UTC
networks:
  - id: lan
    name: LAN
    interface: eth0
    ipv4_cidr: 192.168.10.1/24
    dhcp4_enabled: true
    dhcp4_pools:
      - name: default
        start: 192.168.10.100
        end: 192.168.10.200
`
	if err := os.WriteFile(statePath, []byte(validYAML), 0o644); err != nil {
		t.Fatalf("write state yaml: %v", err)
	}

	code, stdout, stderr := captureMain(t, []string{"validate", "-f", statePath}, "dev", nil)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
	}
	if !strings.HasPrefix(stdout, "valid (") {
		t.Fatalf("stdout = %q, want prefix %q", stdout, "valid (")
	}
}

func TestValidateUnwrapsExportJSONEnvelope(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "exported.json")
	enveloped := `{
  "revision_id": 7,
  "state": {
    "version": 1,
    "system": {"hostname": "shepherd-test", "domain": "home.arpa", "timezone": "UTC"},
    "networks": [{
      "id": "lan",
      "name": "LAN",
      "interface": "eth0",
      "ipv4_cidr": "192.168.10.1/24",
      "dhcp4_enabled": true,
      "dhcp4_pools": [{"name": "default", "start": "192.168.10.100", "end": "192.168.10.200"}]
    }]
  }
}`
	if err := os.WriteFile(statePath, []byte(enveloped), 0o644); err != nil {
		t.Fatalf("write json: %v", err)
	}

	code, stdout, stderr := captureMain(t, []string{"validate", "-f", statePath}, "dev", nil)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stdout, "1 networks") {
		t.Fatalf("expected unwrapped state with 1 network, got %q", stdout)
	}
}
