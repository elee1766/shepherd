package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
)

type helperInfoResp struct {
	PID       int              `json:"pid"`
	Version   string           `json:"version"`
	Inherited bool             `json:"inherited"`
	ParentPID int              `json:"parent_pid"`
	Pauses    []model.DNSPause `json:"pauses"`
}

type helperStartupFile struct {
	PID      int    `json:"pid"`
	HTTPAddr string `json:"http_addr"`
	UDPAddr  string `json:"udp_addr"`
}

// TestUpgradeHelperProcess acts as a real standalone Shepherd-like process when
// SHEPHERD_LIFECYCLE_HELPER=1 is set. It binds HTTP + UDP via UpgradeManager,
// serves live requests, exports/imports registry.EphemeralStore DNSPauses,
// handles POST /upgrade and SIGUSR2, and drains gracefully on handoff.
func TestUpgradeHelperProcess(t *testing.T) {
	if os.Getenv("SHEPHERD_LIFECYCLE_HELPER") != "1" {
		return
	}

	mode := os.Getenv("SHEPHERD_HELPER_MODE")
	switch mode {
	case "fail-exit":
		fmt.Fprintln(os.Stderr, "simulated child crash before READY")
		os.Exit(2)
	case "fail-hang":
		time.Sleep(30 * time.Second)
		os.Exit(3)
	}

	version := os.Getenv("SHEPHERD_HELPER_VERSION")
	if version == "" {
		version = "v1"
	}
	httpReqAddr := os.Getenv("SHEPHERD_HELPER_HTTP_ADDR")
	if httpReqAddr == "" {
		httpReqAddr = "127.0.0.1:0"
	}
	udpReqAddr := os.Getenv("SHEPHERD_HELPER_UDP_ADDR")
	if udpReqAddr == "" {
		udpReqAddr = "127.0.0.1:0"
	}
	startupFile := os.Getenv("SHEPHERD_HELPER_STARTUP_FILE")
	childMode := os.Getenv("SHEPHERD_HELPER_CHILD_MODE")
	childVersion := os.Getenv("SHEPHERD_HELPER_CHILD_VERSION")
	if childVersion == "" {
		childVersion = "v2"
	}
	readyTimeoutMs, _ := strconv.Atoi(os.Getenv("SHEPHERD_HELPER_READY_TIMEOUT_MS"))
	readyTimeout := 5 * time.Second
	if readyTimeoutMs > 0 {
		readyTimeout = time.Duration(readyTimeoutMs) * time.Millisecond
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	ephemeral := registry.NewEphemeralStore(nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var httpSrv *http.Server
	var tcpLn net.Listener
	var udpPC net.PacketConn
	var udpStop atomic.Bool
	var udpLoopDone chan struct{}

	childEnv := []string{
		"SHEPHERD_LIFECYCLE_HELPER=1",
		"SHEPHERD_HELPER_MODE=" + childMode,
		"SHEPHERD_HELPER_VERSION=" + childVersion,
		"SHEPHERD_HELPER_HTTP_ADDR=" + httpReqAddr,
		"SHEPHERD_HELPER_UDP_ADDR=" + udpReqAddr,
	}

	mgr, err := NewUpgradeManager(Options{
		Version:      version,
		BinaryPath:   os.Args[0],
		Args:         []string{"-test.run=^TestUpgradeHelperProcess$"},
		Env:          childEnv,
		ReadyTimeout: readyTimeout,
		DrainTimeout: 5 * time.Second,
		Logger:       logger,
		Ephemeral:    ephemeral,
		OnDrain: func(drainCtx context.Context) error {
			// Stop UDP read loop cleanly without losing in-flight packets.
			udpStop.Store(true)
			if udpPC != nil {
				_ = udpPC.SetReadDeadline(time.Now())
				<-udpLoopDone
				_ = udpPC.Close()
			}
			// Gracefully drain HTTP server without keep-alive close EOFs.
			if httpSrv != nil {
				return DrainHTTPServer(drainCtx, httpSrv, tcpLn)
			}
			return nil
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewUpgradeManager failed: %v\n", err)
		os.Exit(10)
	}
	defer mgr.Close()

	// Seed initial ephemeral DNSPause only on fresh parent startup if requested.
	if !mgr.IsInherited() {
		if scope := os.Getenv("SHEPHERD_HELPER_PAUSE_SCOPE"); scope != "" {
			ephemeral.SetDNSPause(scope, 10*time.Minute, "upgrade-handoff-check", "admin")
		}
	}

	tcpLn, err = mgr.ListenTCP(ctx, httpReqAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ListenTCP failed: %v\n", err)
		os.Exit(11)
	}
	udpPC, err = mgr.ListenUDP(ctx, udpReqAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ListenUDP failed: %v\n", err)
		os.Exit(12)
	}

	// Start UDP echo/DNS-like responder loop BEFORE MarkReady().
	udpLoopDone = make(chan struct{})
	go func() {
		defer close(udpLoopDone)
		buf := make([]byte, 2048)
		pidStr := strconv.Itoa(os.Getpid())
		for !udpStop.Load() {
			_ = udpPC.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			n, addr, rerr := udpPC.ReadFrom(buf)
			if rerr != nil {
				var ne net.Error
				if errors.As(rerr, &ne) && ne.Timeout() {
					continue
				}
				return
			}
			pauses := ephemeral.ActiveDNSPauses()
			reply := fmt.Sprintf("PID=%s;VER=%s;PAUSES=%d;REQ=%s", pidStr, version, len(pauses), string(buf[:n]))
			_, _ = udpPC.WriteTo([]byte(reply), addr)
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /info", func(w http.ResponseWriter, r *http.Request) {
		parentPID := 0
		if p, ok := mgr.InheritedPayload(); ok {
			parentPID = p.ParentPID
		}
		resp := helperInfoResp{
			PID:       os.Getpid(),
			Version:   version,
			Inherited: mgr.IsInherited(),
			ParentPID: parentPID,
			Pauses:    ephemeral.ActiveDNSPauses(),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("POST /upgrade", func(w http.ResponseWriter, r *http.Request) {
		if err := mgr.TriggerUpgrade(r.Context(), os.Args[0]); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "upgrading"})
	})
	mux.HandleFunc("POST /shutdown", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		go func() {
			time.Sleep(20 * time.Millisecond)
			cancel()
		}()
	})

	httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = httpSrv.Serve(tcpLn)
	}()

	// Signal parent (if inherited) AFTER both HTTP and UDP servers are actively accepting.
	if err := mgr.MarkReady(); err != nil {
		fmt.Fprintf(os.Stderr, "MarkReady failed: %v\n", err)
		os.Exit(13)
	}

	mgr.WatchSIGUSR2(ctx)

	// Announce bound addresses to the test harness on initial parent start.
	if !mgr.IsInherited() && startupFile != "" {
		meta := helperStartupFile{
			PID:      os.Getpid(),
			HTTPAddr: tcpLn.Addr().String(),
			UDPAddr:  udpPC.LocalAddr().String(),
		}
		b, _ := json.Marshal(meta)
		_ = os.WriteFile(startupFile+".tmp", b, 0o600)
		_ = os.Rename(startupFile+".tmp", startupFile)
	}

	select {
	case <-mgr.Done():
		os.Exit(0)
	case <-ctx.Done():
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		udpStop.Store(true)
		_ = udpPC.SetReadDeadline(time.Now())
		<-udpLoopDone
		_ = udpPC.Close()
		_ = httpSrv.Shutdown(shutCtx)
		os.Exit(0)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func startHelperParent(t *testing.T, extraEnv ...string) (*exec.Cmd, helperStartupFile, *syncBuffer) {
	t.Helper()
	dir := t.TempDir()
	startupPath := filepath.Join(dir, "startup.json")

	cmd := exec.Command(os.Args[0], "-test.run=^TestUpgradeHelperProcess$")
	stderrBuf := &syncBuffer{}
	cmd.Stderr = stderrBuf
	cmd.Env = append(os.Environ(),
		"SHEPHERD_LIFECYCLE_HELPER=1",
		"SHEPHERD_HELPER_VERSION=v1",
		"SHEPHERD_HELPER_STARTUP_FILE="+startupPath,
	)
	cmd.Env = append(cmd.Env, extraEnv...)

	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper parent: %v", err)
	}

	// Monitor early exit so test fails immediately with stderr instead of timing out.
	earlyExit := make(chan error, 1)
	go func() {
		earlyExit <- cmd.Wait()
	}()

	deadline := time.Now().Add(5 * time.Second)
	var info helperStartupFile
	for time.Now().Before(deadline) {
		select {
		case err := <-earlyExit:
			t.Fatalf("helper parent exited early (%v); stderr:\n%s", err, stderrBuf.String())
		default:
		}
		if raw, err := os.ReadFile(startupPath); err == nil {
			if err := json.Unmarshal(raw, &info); err == nil && info.HTTPAddr != "" && info.UDPAddr != "" {
				// Store earlyExit wait result via closure on cleanup
				t.Cleanup(func() {
					// Best-effort clean shutdown of whatever process owns HTTPAddr (parent or upgraded child)
					client := &http.Client{Timeout: 500 * time.Millisecond}
					if resp, err := client.Post("http://"+info.HTTPAddr+"/shutdown", "", nil); err == nil {
						_ = resp.Body.Close()
					}
					if cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
				})
				return cmd, info, stderrBuf
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	t.Fatalf("timed out waiting for helper parent startup; stderr:\n%s", stderrBuf.String())
	return nil, helperStartupFile{}, nil
}

func queryHelperInfo(client *http.Client, httpAddr string) (helperInfoResp, error) {
	resp, err := client.Get("http://" + httpAddr + "/info")
	if err != nil {
		return helperInfoResp{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return helperInfoResp{}, fmt.Errorf("status %d: %s", resp.StatusCode, string(body))
	}
	var out helperInfoResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return helperInfoResp{}, err
	}
	return out, nil
}

func queryHelperUDP(udpAddr, payload string) (int, string, error) {
	conn, err := net.DialTimeout("udp", udpAddr, time.Second)
	if err != nil {
		return 0, "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte(payload)); err != nil {
		return 0, "", err
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, "", err
	}
	reply := string(buf[:n])
	// Parse PID=<n>
	for _, part := range strings.Split(reply, ";") {
		if strings.HasPrefix(part, "PID=") {
			pid, err := strconv.Atoi(strings.TrimPrefix(part, "PID="))
			return pid, reply, err
		}
	}
	return 0, reply, fmt.Errorf("missing PID in reply %q", reply)
}

func TestZeroDowntimeUpgrade_MultiProcessHTTPAndUDP(t *testing.T) {
	_, info, stderrBuf := startHelperParent(t,
		"SHEPHERD_HELPER_PAUSE_SCOPE=device:dev-nanami",
		"SHEPHERD_HELPER_CHILD_MODE=serve",
		"SHEPHERD_HELPER_CHILD_VERSION=v2",
	)
	parentPID := info.PID

	httpClient := &http.Client{Timeout: 3 * time.Second}

	// Verify initial parent state and active DNSPause
	before, err := queryHelperInfo(httpClient, info.HTTPAddr)
	if err != nil {
		t.Fatalf("initial HTTP /info failed: %v", err)
	}
	if before.PID != parentPID || len(before.Pauses) != 1 || before.Pauses[0].Scope != "device:dev-nanami" {
		t.Fatalf("unexpected initial parent info: %+v", before)
	}
	expectedUntil := before.Pauses[0].Until

	// Hammer HTTP + UDP concurrently across the live upgrade handoff.
	stopLoad := make(chan struct{})
	var wg sync.WaitGroup

	var httpTotal, httpDrops atomic.Int64
	var udpTotal, udpDrops atomic.Int64
	var httpErrsMu sync.Mutex
	var httpErrSamples []string
	var udpErrsMu sync.Mutex
	var udpErrSamples []string

	httpPIDs := make(map[int]int)
	var httpPIDMu sync.Mutex
	udpPIDs := make(map[int]int)
	var udpPIDMu sync.Mutex

	// 4 concurrent HTTP workers
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &http.Client{Timeout: 3 * time.Second}
			for {
				select {
				case <-stopLoad:
					return
				default:
					res, err := queryHelperInfo(c, info.HTTPAddr)
					httpTotal.Add(1)
					if err != nil {
						httpDrops.Add(1)
						httpErrsMu.Lock()
						if len(httpErrSamples) < 5 {
							httpErrSamples = append(httpErrSamples, err.Error())
						}
						httpErrsMu.Unlock()
						continue
					}
					httpPIDMu.Lock()
					httpPIDs[res.PID]++
					httpPIDMu.Unlock()
				}
			}
		}()
	}

	// 4 concurrent UDP workers
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			seq := 0
			for {
				select {
				case <-stopLoad:
					return
				default:
					seq++
					pid, _, err := queryHelperUDP(info.UDPAddr, fmt.Sprintf("w%d-%d", workerID, seq))
					udpTotal.Add(1)
					if err != nil {
						udpDrops.Add(1)
						udpErrsMu.Lock()
						if len(udpErrSamples) < 5 {
							udpErrSamples = append(udpErrSamples, err.Error())
						}
						udpErrsMu.Unlock()
						continue
					}
					udpPIDMu.Lock()
					udpPIDs[pid]++
					udpPIDMu.Unlock()
				}
			}
		}(w)
	}

	// Let baseline traffic warm up on parent
	time.Sleep(150 * time.Millisecond)

	// Trigger real zero-downtime upgrade via HTTP endpoint (exercises async drain too!)
	resp, err := httpClient.Post("http://"+info.HTTPAddr+"/upgrade", "application/json", nil)
	if err != nil {
		close(stopLoad)
		wg.Wait()
		t.Fatalf("POST /upgrade failed: %v; stderr:\n%s", err, stderrBuf.String())
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		close(stopLoad)
		wg.Wait()
		t.Fatalf("POST /upgrade returned %d: %s; stderr:\n%s", resp.StatusCode, string(respBody), stderrBuf.String())
	}

	// Wait until parent PID exits cleanly and child handles sustained traffic.
	deadline := time.Now().Add(5 * time.Second)
	var after helperInfoResp
	switched := false
	for time.Now().Before(deadline) {
		cur, err := queryHelperInfo(httpClient, info.HTTPAddr)
		if err == nil && cur.PID != parentPID {
			after = cur
			switched = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !switched {
		close(stopLoad)
		wg.Wait()
		t.Fatalf("child never took over from parent PID %d; stderr:\n%s", parentPID, stderrBuf.String())
	}

	// Keep hammering child after takeover to prove both HTTP and UDP work on child
	time.Sleep(250 * time.Millisecond)
	close(stopLoad)
	wg.Wait()

	// Assert ZERO dropped requests across HTTP & UDP!
	if drops := httpDrops.Load(); drops != 0 {
		t.Errorf("dropped %d / %d HTTP requests during upgrade; samples: %v", drops, httpTotal.Load(), httpErrSamples)
	}
	if drops := udpDrops.Load(); drops != 0 {
		t.Errorf("dropped %d / %d UDP requests during upgrade; samples: %v", drops, udpTotal.Load(), udpErrSamples)
	}
	if httpTotal.Load() < 20 || udpTotal.Load() < 20 {
		t.Errorf("too few requests exercised: http=%d udp=%d", httpTotal.Load(), udpTotal.Load())
	}

	// Assert traffic transitioned from parent PID to child PID on both HTTP and UDP
	if httpPIDs[parentPID] == 0 || httpPIDs[after.PID] == 0 {
		t.Errorf("expected HTTP traffic on both parent (%d) and child (%d), got counts=%v", parentPID, after.PID, httpPIDs)
	}
	if udpPIDs[parentPID] == 0 || udpPIDs[after.PID] == 0 {
		t.Errorf("expected UDP traffic on both parent (%d) and child (%d), got counts=%v", parentPID, after.PID, udpPIDs)
	}

	// Assert child metadata & ephemeral DNSPause TTL survived intact across process handoff!
	if !after.Inherited || after.ParentPID != parentPID || after.Version != "v2" {
		t.Errorf("unexpected child identity after upgrade: %+v", after)
	}
	if len(after.Pauses) != 1 {
		t.Fatalf("expected 1 preserved DNSPause in child, got %+v", after.Pauses)
	}
	p := after.Pauses[0]
	if p.Scope != "device:dev-nanami" || p.Reason != "upgrade-handoff-check" || p.CreatedBy != "admin" {
		t.Errorf("preserved DNSPause fields mismatch: %+v", p)
	}
	if !p.Until.Equal(expectedUntil) {
		t.Errorf("preserved DNSPause Until = %v, want %v", p.Until, expectedUntil)
	}

	// Verify child PID is cleaned up via POST /shutdown in t.Cleanup
	if resp, err := httpClient.Post("http://"+info.HTTPAddr+"/shutdown", "", nil); err == nil {
		_ = resp.Body.Close()
	}
}

func TestZeroDowntimeUpgrade_FailedChildRollback(t *testing.T) {
	cases := []struct {
		name      string
		childMode string
	}{
		{name: "crash-before-ready", childMode: "fail-exit"},
		{name: "timeout-before-ready", childMode: "fail-hang"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, info, stderrBuf := startHelperParent(t,
				"SHEPHERD_HELPER_PAUSE_SCOPE=global",
				"SHEPHERD_HELPER_CHILD_MODE="+tc.childMode,
				"SHEPHERD_HELPER_READY_TIMEOUT_MS=400",
			)
			parentPID := info.PID
			httpClient := &http.Client{Timeout: 3 * time.Second}

			resp, err := httpClient.Post("http://"+info.HTTPAddr+"/upgrade", "application/json", nil)
			if err != nil {
				t.Fatalf("POST /upgrade (%s) transport error: %v", tc.childMode, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusInternalServerError {
				t.Fatalf("expected 500 on failed child (%s), got %d", tc.childMode, resp.StatusCode)
			}

			// Parent must still be serving HTTP and UDP uninterrupted with same PID & pause!
			cur, err := queryHelperInfo(httpClient, info.HTTPAddr)
			if err != nil || cur.PID != parentPID || len(cur.Pauses) != 1 {
				t.Fatalf("parent disrupted after %s: info=%+v err=%v stderr:\n%s", tc.childMode, cur, err, stderrBuf.String())
			}
			if pid, _, err := queryHelperUDP(info.UDPAddr, "ping-after-"+tc.childMode); err != nil || pid != parentPID {
				t.Fatalf("parent UDP disrupted after %s: pid=%d err=%v", tc.childMode, pid, err)
			}
		})
	}
}

func TestZeroDowntimeUpgrade_SIGUSR2(t *testing.T) {
	_, info, stderrBuf := startHelperParent(t,
		"SHEPHERD_HELPER_PAUSE_SCOPE=group:iot",
		"SHEPHERD_HELPER_CHILD_MODE=serve",
		"SHEPHERD_HELPER_CHILD_VERSION=v2-sigusr2",
	)
	parentPID := info.PID
	httpClient := &http.Client{Timeout: 3 * time.Second}

	// Ensure parent is up and SIGUSR2 handler is registered (startup file is written AFTER WatchSIGUSR2).
	if before, err := queryHelperInfo(httpClient, info.HTTPAddr); err != nil || before.PID != parentPID {
		t.Fatalf("parent not ready before SIGUSR2: %+v err=%v", before, err)
	}

	if err := syscall.Kill(parentPID, syscall.SIGUSR2); err != nil {
		t.Fatalf("send SIGUSR2 to %d: %v", parentPID, err)
	}

	deadline := time.Now().Add(5 * time.Second)
	var after helperInfoResp
	var lastCur helperInfoResp
	var lastErr error
	for time.Now().Before(deadline) {
		cur, err := queryHelperInfo(httpClient, info.HTTPAddr)
		lastCur, lastErr = cur, err
		if err == nil && cur.PID != parentPID {
			after = cur
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if after.PID == 0 || after.PID == parentPID {
		t.Fatalf("SIGUSR2 did not hand off to child; lastCur=%+v lastErr=%v stderr:\n%s", lastCur, lastErr, stderrBuf.String())
	}
	if after.Version != "v2-sigusr2" || !after.Inherited || len(after.Pauses) != 1 || after.Pauses[0].Scope != "group:iot" {
		t.Errorf("unexpected child state after SIGUSR2: %+v", after)
	}
}

func TestUnixSocketFDPassing(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "fdpass.sock")
	unixLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer unixLn.Close()

	// Create a live SO_REUSEPORT TCP listener to transfer over SCM_RIGHTS
	origLn, err := ListenTCPWithReusePort(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTCPWithReusePort: %v", err)
	}
	defer origLn.Close()
	addr := origLn.Addr().String()

	dupF, err := dupSocketFile(origLn)
	if err != nil {
		t.Fatalf("dupSocketFile: %v", err)
	}
	defer dupF.Close()

	recvErrCh := make(chan error, 1)
	recvLnCh := make(chan net.Listener, 1)
	go func() {
		conn, err := unixLn.AcceptUnix()
		if err != nil {
			recvErrCh <- err
			return
		}
		defer conn.Close()
		files, meta, err := RecvFDs(conn, 4)
		if err != nil {
			recvErrCh <- err
			return
		}
		if string(meta) != addr || len(files) != 1 {
			recvErrCh <- fmt.Errorf("unexpected meta=%q files=%d", string(meta), len(files))
			return
		}
		ln, err := net.FileListener(files[0])
		_ = files[0].Close()
		if err != nil {
			recvErrCh <- err
			return
		}
		recvLnCh <- ln
	}()

	clientConn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	defer clientConn.Close()

	if err := SendFDs(clientConn, []*os.File{dupF}, []byte(addr)); err != nil {
		t.Fatalf("SendFDs: %v", err)
	}

	var inheritedLn net.Listener
	select {
	case err := <-recvErrCh:
		t.Fatalf("receiver error: %v", err)
	case inheritedLn = <-recvLnCh:
		defer inheritedLn.Close()
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for RecvFDs")
	}

	// Close original listener and prove inherited listener accepts live TCP connections!
	_ = origLn.Close()

	acceptDone := make(chan error, 1)
	go func() {
		c, err := inheritedLn.Accept()
		if err != nil {
			acceptDone <- err
			return
		}
		_, _ = c.Write([]byte("ok"))
		_ = c.Close()
		acceptDone <- nil
	}()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial inherited TCP listener %s: %v", addr, err)
	}
	defer conn.Close()
	got, _ := io.ReadAll(conn)
	if string(got) != "ok" {
		t.Fatalf("expected 'ok' from inherited listener, got %q", string(got))
	}
	if err := <-acceptDone; err != nil {
		t.Fatalf("inherited Accept failed: %v", err)
	}
}

func TestUpgradeManagerCloseUnregistersPidFileAndListenUDPOnInterface(t *testing.T) {
	ctx := context.Background()
	pidFile := filepath.Join(t.TempDir(), "shepherd.pid")

	mgr, err := NewUpgradeManager(Options{
		Version: "test",
		PidFile: pidFile,
	})
	if err != nil {
		t.Fatalf("NewUpgradeManager: %v", err)
	}
	defer mgr.Close()

	tcpLn, err := mgr.ListenTCP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	if _, ok := tcpLn.(*net.TCPListener); !ok {
		t.Fatalf("ListenTCP returned %T, want raw *net.TCPListener", tcpLn)
	}
	udpPC, err := mgr.ListenUDPOnInterface(ctx, "udp4", "lo", "127.0.0.1:0", false)
	if err != nil {
		t.Fatalf("ListenUDPOnInterface: %v", err)
	}
	if _, ok := udpPC.(*net.UDPConn); !ok {
		t.Fatalf("ListenUDPOnInterface returned %T, want raw *net.UDPConn", udpPC)
	}
	udpPlain, err := mgr.ListenUDP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	if _, ok := udpPlain.(*net.UDPConn); !ok {
		t.Fatalf("ListenUDP returned %T, want raw *net.UDPConn", udpPlain)
	}

	if got := len(mgr.Status().Listeners); got != 3 {
		t.Fatalf("expected 3 registered listeners, got %d: %v", got, mgr.Status().Listeners)
	}

	// Closing raw sockets must lazily prune them in Status().
	_ = tcpLn.Close()
	if got := len(mgr.Status().Listeners); got != 2 {
		t.Fatalf("expected 2 listeners after tcp Close, got %d: %v", got, mgr.Status().Listeners)
	}
	_ = udpPC.Close()
	_ = udpPlain.Close()
	if got := len(mgr.Status().Listeners); got != 0 {
		t.Fatalf("expected 0 listeners after udp Close, got %d: %v", got, mgr.Status().Listeners)
	}

	// MarkReady must atomically write current PID to Options.PidFile.
	if err := mgr.MarkReady(); err != nil {
		t.Fatalf("MarkReady: %v", err)
	}
	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read pidfile: %v", err)
	}
	if strings.TrimSpace(string(rawPID)) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("pidfile = %q, want %d", strings.TrimSpace(string(rawPID)), os.Getpid())
	}

	// Verify claimInherited matches (network, iface, addr) strictly and never crosses interfaces.
	r1, w1, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w1.Close()
	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()

	mgr.mu.Lock()
	mgr.inheritedFDs = []*inheritedEntry{
		{meta: InheritedFDMeta{FD: 5, Network: "udp4", Interface: "eth3", RequestedAddr: "0.0.0.0:67", LocalAddr: "0.0.0.0:67"}, file: r1},
		{meta: InheritedFDMeta{FD: 6, Network: "udp4", Interface: "br-pan", RequestedAddr: "0.0.0.0:67", LocalAddr: "0.0.0.0:67"}, file: r2},
	}
	mgr.mu.Unlock()

	fPan, metaPan := mgr.claimInherited("udp4", "br-pan", "0.0.0.0:67")
	if fPan == nil || metaPan.Interface != "br-pan" || metaPan.FD != 6 {
		t.Fatalf("expected br-pan FD 6, got file=%v meta=%+v", fPan, metaPan)
	}
	_ = fPan.Close()

	fEth, metaEth := mgr.claimInherited("udp4", "eth3", "0.0.0.0:67")
	if fEth == nil || metaEth.Interface != "eth3" || metaEth.FD != 5 {
		t.Fatalf("expected eth3 FD 5, got file=%v meta=%+v", fEth, metaEth)
	}
	_ = fEth.Close()
}

func TestIsEquivalentHostNoCrossFamilyMatch(t *testing.T) {
	if isEquivalentHost("0.0.0.0", "::") || isEquivalentHost("::", "0.0.0.0") {
		t.Fatal("0.0.0.0 and :: must never be considered equivalent hosts")
	}
	for _, tc := range [][2]string{
		{"", "0.0.0.0"},
		{"0.0.0.0", ""},
		{"", "::"},
		{"::", ""},
		{"0.0.0.0", "0.0.0.0"},
		{"::", "::"},
		{"", ""},
	} {
		if !isEquivalentHost(tc[0], tc[1]) {
			t.Errorf("isEquivalentHost(%q, %q) = false, want true", tc[0], tc[1])
		}
	}
	if isEquivalentHost("127.0.0.1", "") || isEquivalentHost("127.0.0.1", "0.0.0.0") {
		t.Fatal("specific host must not match wildcard")
	}
}

func TestNewUpgradeManagerClosesInheritedFDsOnFailure(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	// Dup the pipe read end so os.NewFile inside loadInherited owns an independent FD.
	dupFD, err := syscall.Dup(int(r.Fd()))
	if err != nil {
		_ = r.Close()
		t.Fatal(err)
	}
	_ = r.Close()

	metaJSON, err := json.Marshal([]InheritedFDMeta{
		{FD: dupFD, Network: "tcp", RequestedAddr: "127.0.0.1:8080", LocalAddr: "127.0.0.1:8080"},
	})
	if err != nil {
		_ = syscall.Close(dupFD)
		t.Fatal(err)
	}

	t.Setenv(EnvFDsMeta, string(metaJSON))
	t.Setenv(EnvReadyFD, "not-an-fd")

	if _, err := NewUpgradeManager(Options{Version: "test"}); err == nil {
		t.Fatal("expected NewUpgradeManager to fail on invalid READY FD")
	}

	// Verify dupFD was closed by m.Close() instead of leaking.
	var st syscall.Stat_t
	if err := syscall.Fstat(dupFD, &st); !errors.Is(err, syscall.EBADF) {
		_ = syscall.Close(dupFD)
		t.Fatalf("expected inherited fd %d to be closed (EBADF), got err=%v", dupFD, err)
	}
}

func TestTriggerUpgradeFailureRestoresParentPidFile(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "shepherd.pid")
	// Simulate stale/child PID written before upgrade abort.
	if err := os.WriteFile(pidFile, []byte("999999\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewUpgradeManager(Options{
		Version: "test",
		PidFile: pidFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// Trigger upgrade with a nonexistent binary -> aborts via fail() and restores parent PID.
	if err := mgr.TriggerUpgrade(context.Background(), filepath.Join(t.TempDir(), "missing-bin")); err == nil {
		t.Fatal("expected TriggerUpgrade to fail for missing binary")
	}

	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read pidfile: %v", err)
	}
	if strings.TrimSpace(string(raw)) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("pidfile = %q, want parent PID %d", strings.TrimSpace(string(raw)), os.Getpid())
	}
}
