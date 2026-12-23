package lifecycle

import (
	"bufio"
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
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/elee1766/shepherd/internal/model"
	"github.com/elee1766/shepherd/internal/registry"
)

const (
	// EnvHandoffFD carries the child FD number of the JSON handoff state pipe.
	EnvHandoffFD = "SHEPHERD_UPGRADE_HANDOFF_FD"
	// EnvReadyFD carries the child FD number of the readiness acknowledgement pipe.
	EnvReadyFD = "SHEPHERD_UPGRADE_READY_FD"
	// EnvFDsMeta carries a JSON array of InheritedFDMeta describing passed listener FDs.
	EnvFDsMeta = "SHEPHERD_UPGRADE_FDS_META"

	readySignalLine = "READY\n"
)

// ErrUpgradeInProgress is returned if TriggerUpgrade is invoked while an upgrade is already running.
var ErrUpgradeInProgress = errors.New("upgrade already in progress")

// HandoffPayload is transferred from parent to child over the inherited handoff pipe.
type HandoffPayload struct {
	Version    string           `json:"version"`
	ParentPID  int              `json:"parent_pid"`
	ExportedAt time.Time        `json:"exported_at"`
	DNSPauses  []model.DNSPause `json:"dns_pauses"`
	Metadata   map[string]any   `json:"metadata,omitempty"`
}

// InheritedFDMeta describes a single listener file descriptor inherited by a child process.
type InheritedFDMeta struct {
	FD            int    `json:"fd"`
	Network       string `json:"network"`        // "tcp", "udp", "unix"
	RequestedAddr string `json:"requested_addr"` // address requested by caller
	LocalAddr     string `json:"local_addr"`     // actual bound address
}

// UpgradeStatus reports the live upgrade manager status for the REST API and CLI.
type UpgradeStatus struct {
	Version    string     `json:"version"`
	PID        int        `json:"pid"`
	Supported  bool       `json:"supported"`
	State      string     `json:"state"` // idle, spawning, draining, completed, failed
	Inherited  bool       `json:"inherited"`
	ParentPID  int        `json:"parent_pid,omitempty"`
	ChildPID   int        `json:"child_pid,omitempty"`
	Listeners  []string   `json:"listeners"`
	LastError  string     `json:"last_error,omitempty"`
	UpgradedAt *time.Time `json:"upgraded_at,omitempty"`
}

// Options configures an UpgradeManager.
type Options struct {
	Version      string
	BinaryPath   string
	Args         []string
	Env          []string
	Stdout       io.Writer
	Stderr       io.Writer
	ReadyTimeout time.Duration
	DrainTimeout time.Duration
	Logger       *slog.Logger

	// Ephemeral is optional; when provided, active DNSPause TTL overrides are automatically
	// exported on upgrade and imported on child startup.
	Ephemeral *registry.EphemeralStore

	// ExportState optionally augments or overrides the exported HandoffPayload.
	ExportState func() HandoffPayload
	// ImportState is optionally invoked in the child process after reading the HandoffPayload.
	ImportState func(HandoffPayload) error
	// OnDrain is invoked in the parent once the child sends READY, to stop accepting new
	// connections and drain in-flight HTTP/DNS requests.
	OnDrain func(ctx context.Context) error
	// OnExit is optionally invoked in the parent after OnDrain completes (e.g. os.Exit).
	OnExit func(code int)
}

type managedSocket struct {
	network       string
	requestedAddr string
	localAddr     string
	sock          any // net.Listener or net.PacketConn
}

type inheritedEntry struct {
	meta InheritedFDMeta
	file *os.File
	used bool
}

// UpgradeManager coordinates SO_REUSEPORT listener inheritance, ephemeral state handoff,
// readiness verification, graceful parent drain, and failed-child rollback.
// It satisfies api.UpgradeProvider.
type UpgradeManager struct {
	opts Options

	mu               sync.Mutex
	state            string
	inherited        bool
	inheritedPayload *HandoffPayload
	inheritedFDs     []*inheritedEntry
	readyPipe        *os.File
	listeners        []managedSocket
	childPID         int
	lastError        string
	upgradedAt       *time.Time

	doneCh   chan struct{}
	doneOnce sync.Once
}

// NewUpgradeManager initializes the upgrade manager and detects any inherited handoff FDs
// passed by a parent Shepherd process.
func NewUpgradeManager(opts Options) (*UpgradeManager, error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.ReadyTimeout <= 0 {
		opts.ReadyTimeout = 15 * time.Second
	}
	if opts.DrainTimeout <= 0 {
		opts.DrainTimeout = 10 * time.Second
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}

	m := &UpgradeManager{
		opts:   opts,
		state:  "idle",
		doneCh: make(chan struct{}),
	}

	if err := m.loadInherited(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *UpgradeManager) loadInherited() error {
	handoffFDEnv := os.Getenv(EnvHandoffFD)
	readyFDEnv := os.Getenv(EnvReadyFD)
	fdsMetaEnv := os.Getenv(EnvFDsMeta)

	// Unset immediately so unrelated child processes never see stale handoff vars.
	_ = os.Unsetenv(EnvHandoffFD)
	_ = os.Unsetenv(EnvReadyFD)
	_ = os.Unsetenv(EnvFDsMeta)

	if handoffFDEnv == "" && readyFDEnv == "" && fdsMetaEnv == "" {
		return nil
	}

	m.inherited = true

	// Parse inherited listener metadata
	if fdsMetaEnv != "" {
		var metas []InheritedFDMeta
		if err := json.Unmarshal([]byte(fdsMetaEnv), &metas); err != nil {
			return fmt.Errorf("parse %s: %w", EnvFDsMeta, err)
		}
		for _, meta := range metas {
			if meta.FD < 3 {
				return fmt.Errorf("invalid inherited fd %d", meta.FD)
			}
			f := os.NewFile(uintptr(meta.FD), fmt.Sprintf("inherited-%s-%s", meta.Network, meta.LocalAddr))
			m.inheritedFDs = append(m.inheritedFDs, &inheritedEntry{
				meta: meta,
				file: f,
			})
		}
	}

	// Open readiness pipe (held until MarkReady is called)
	if readyFDEnv != "" {
		fd, err := strconv.Atoi(readyFDEnv)
		if err != nil || fd < 3 {
			return fmt.Errorf("invalid %s=%q", EnvReadyFD, readyFDEnv)
		}
		m.readyPipe = os.NewFile(uintptr(fd), "shepherd-upgrade-ready")
	}

	// Read JSON handoff payload from parent
	if handoffFDEnv != "" {
		fd, err := strconv.Atoi(handoffFDEnv)
		if err != nil || fd < 3 {
			return fmt.Errorf("invalid %s=%q", EnvHandoffFD, handoffFDEnv)
		}
		handoffFile := os.NewFile(uintptr(fd), "shepherd-upgrade-handoff")
		raw, err := io.ReadAll(io.LimitReader(handoffFile, 8<<20))
		_ = handoffFile.Close()
		if err != nil {
			return fmt.Errorf("read upgrade handoff payload: %w", err)
		}
		if len(raw) > 0 {
			var payload HandoffPayload
			if err := json.Unmarshal(raw, &payload); err != nil {
				return fmt.Errorf("decode upgrade handoff payload: %w", err)
			}
			m.inheritedPayload = &payload
			if m.opts.Ephemeral != nil && len(payload.DNSPauses) > 0 {
				m.opts.Ephemeral.ImportPauses(payload.DNSPauses)
			}
			if m.opts.ImportState != nil {
				if err := m.opts.ImportState(payload); err != nil {
					return fmt.Errorf("import upgrade handoff state: %w", err)
				}
			}
		}
	}

	m.opts.Logger.Info("inherited upgrade state from parent",
		"fds", len(m.inheritedFDs),
		"has_payload", m.inheritedPayload != nil,
	)
	return nil
}

// IsInherited reports whether this process was spawned by a parent UpgradeManager.
func (m *UpgradeManager) IsInherited() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inherited
}

// InheritedPayload returns a copy of the handoff payload received from the parent, if any.
func (m *UpgradeManager) InheritedPayload() (HandoffPayload, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inheritedPayload == nil {
		return HandoffPayload{}, false
	}
	cp := *m.inheritedPayload
	if cp.DNSPauses != nil {
		cp.DNSPauses = append([]model.DNSPause(nil), cp.DNSPauses...)
	}
	return cp, true
}

// Done returns a channel closed once an upgrade has succeeded and parent drain has completed.
func (m *UpgradeManager) Done() <-chan struct{} {
	return m.doneCh
}

// Status satisfies api.UpgradeProvider.
func (m *UpgradeManager) Status() any {
	m.mu.Lock()
	defer m.mu.Unlock()
	listeners := make([]string, 0, len(m.listeners))
	for _, l := range m.listeners {
		listeners = append(listeners, fmt.Sprintf("%s://%s", l.network, l.localAddr))
	}
	st := UpgradeStatus{
		Version:   m.opts.Version,
		PID:       os.Getpid(),
		Supported: true,
		State:     m.state,
		Inherited: m.inherited,
		ChildPID:  m.childPID,
		Listeners: listeners,
		LastError: m.lastError,
	}
	if m.inheritedPayload != nil {
		st.ParentPID = m.inheritedPayload.ParentPID
	}
	if m.upgradedAt != nil {
		t := *m.upgradedAt
		st.UpgradedAt = &t
	}
	return st
}

// ListenTCP inherits a matching TCP listener from the parent if available, or binds a fresh
// SO_REUSEPORT TCP listener and registers it for future upgrades.
func (m *UpgradeManager) ListenTCP(ctx context.Context, addr string) (net.Listener, error) {
	if f, meta := m.claimInherited("tcp", addr); f != nil {
		ln, err := net.FileListener(f)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("inherit tcp listener %s: %w", addr, err)
		}
		m.recordSocket("tcp", meta.RequestedAddr, ln.Addr().String(), ln)
		return ln, nil
	}
	ln, err := ListenTCPWithReusePort(ctx, addr)
	if err != nil {
		return nil, err
	}
	m.recordSocket("tcp", addr, ln.Addr().String(), ln)
	return ln, nil
}

// ListenUDP inherits a matching UDP PacketConn from the parent if available, or binds a fresh
// SO_REUSEPORT UDP PacketConn and registers it for future upgrades.
func (m *UpgradeManager) ListenUDP(ctx context.Context, addr string) (net.PacketConn, error) {
	if f, meta := m.claimInherited("udp", addr); f != nil {
		pc, err := net.FilePacketConn(f)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("inherit udp listener %s: %w", addr, err)
		}
		m.recordSocket("udp", meta.RequestedAddr, pc.LocalAddr().String(), pc)
		return pc, nil
	}
	pc, err := ListenUDPWithReusePort(ctx, addr)
	if err != nil {
		return nil, err
	}
	m.recordSocket("udp", addr, pc.LocalAddr().String(), pc)
	return pc, nil
}

// RegisterListener tracks an externally created net.Listener so its FD is passed on upgrade.
func (m *UpgradeManager) RegisterListener(network, requestedAddr string, ln net.Listener) error {
	if ln == nil {
		return errors.New("listener is nil")
	}
	if _, ok := ln.(filer); !ok {
		return fmt.Errorf("listener %T does not support File()", ln)
	}
	m.recordSocket(network, requestedAddr, ln.Addr().String(), ln)
	return nil
}

// RegisterPacketConn tracks an externally created net.PacketConn so its FD is passed on upgrade.
func (m *UpgradeManager) RegisterPacketConn(network, requestedAddr string, pc net.PacketConn) error {
	if pc == nil {
		return errors.New("packet conn is nil")
	}
	if _, ok := pc.(filer); !ok {
		return fmt.Errorf("packet conn %T does not support File()", pc)
	}
	m.recordSocket(network, requestedAddr, pc.LocalAddr().String(), pc)
	return nil
}

func (m *UpgradeManager) recordSocket(network, requestedAddr, localAddr string, sock any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listeners = append(m.listeners, managedSocket{
		network:       network,
		requestedAddr: requestedAddr,
		localAddr:     localAddr,
		sock:          sock,
	})
}

func (m *UpgradeManager) claimInherited(network, addr string) (*os.File, InheritedFDMeta) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Pass 1: exact match on LocalAddr or RequestedAddr
	for _, entry := range m.inheritedFDs {
		if entry.used || entry.meta.Network != network {
			continue
		}
		if entry.meta.LocalAddr == addr || entry.meta.RequestedAddr == addr {
			entry.used = true
			return entry.file, entry.meta
		}
	}

	// Pass 2: normalized host:port equality (e.g. ":8080" vs "[::]:8080" or "0.0.0.0:8080")
	reqHost, reqPort, err := net.SplitHostPort(addr)
	if err == nil {
		for _, entry := range m.inheritedFDs {
			if entry.used || entry.meta.Network != network {
				continue
			}
			locHost, locPort, lerr := net.SplitHostPort(entry.meta.LocalAddr)
			if lerr == nil && reqPort == locPort && isEquivalentHost(reqHost, locHost) {
				entry.used = true
				return entry.file, entry.meta
			}
		}
	}

	return nil, InheritedFDMeta{}
}

func isEquivalentHost(a, b string) bool {
	if a == b {
		return true
	}
	isWildcard := func(h string) bool {
		return h == "" || h == "0.0.0.0" || h == "::"
	}
	return isWildcard(a) && isWildcard(b)
}

// MarkReady signals the parent process that this child has bound all listeners, passed its
// readiness self-check, and is actively serving traffic. Any unclaimed inherited FDs are closed.
func (m *UpgradeManager) MarkReady() error {
	m.mu.Lock()
	pipe := m.readyPipe
	m.readyPipe = nil
	var unused []*os.File
	for _, entry := range m.inheritedFDs {
		if !entry.used && entry.file != nil {
			entry.used = true
			unused = append(unused, entry.file)
		}
	}
	m.mu.Unlock()

	for _, f := range unused {
		_ = f.Close()
	}

	if pipe == nil {
		return nil
	}
	_, err := io.WriteString(pipe, readySignalLine)
	closeErr := pipe.Close()
	if err != nil {
		return fmt.Errorf("write READY signal to parent: %w", err)
	}
	return closeErr
}

// Close releases any unclaimed inherited FDs or open readiness pipe.
func (m *UpgradeManager) Close() {
	m.mu.Lock()
	pipe := m.readyPipe
	m.readyPipe = nil
	var unused []*os.File
	for _, entry := range m.inheritedFDs {
		if !entry.used && entry.file != nil {
			entry.used = true
			unused = append(unused, entry.file)
		}
	}
	m.mu.Unlock()

	if pipe != nil {
		_ = pipe.Close()
	}
	for _, f := range unused {
		_ = f.Close()
	}
}

// WatchSIGUSR2 listens for SIGUSR2 and triggers a zero-downtime upgrade until ctx is canceled.
func (m *UpgradeManager) WatchSIGUSR2(ctx context.Context) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGUSR2)
	go func() {
		defer signal.Stop(sigCh)
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.doneCh:
				return
			case <-sigCh:
				m.opts.Logger.Info("received SIGUSR2, starting zero-downtime upgrade")
				if err := m.TriggerUpgrade(ctx, ""); err != nil {
					m.opts.Logger.Error("SIGUSR2 upgrade failed; parent continues serving", "err", err)
				}
			}
		}
	}()
}

// TriggerUpgrade spawns the replacement binary with inherited listener FDs and ephemeral state,
// waits for the child to signal READY, and then asynchronously drains the parent process.
// If the child fails to start, crashes, or times out before READY, TriggerUpgrade returns an
// error and the parent continues serving uninterrupted.
func (m *UpgradeManager) TriggerUpgrade(ctx context.Context, binaryPath string) error {
	m.mu.Lock()
	if m.state == "spawning" || m.state == "draining" || m.state == "completed" {
		m.mu.Unlock()
		return ErrUpgradeInProgress
	}
	m.state = "spawning"
	m.lastError = ""
	sockets := append([]managedSocket(nil), m.listeners...)
	m.mu.Unlock()

	fail := func(err error) error {
		m.mu.Lock()
		m.state = "failed"
		m.lastError = err.Error()
		m.childPID = 0
		m.mu.Unlock()
		m.opts.Logger.Error("upgrade aborted; parent continuing uninterrupted", "err", err)
		return err
	}

	bin := strings.TrimSpace(binaryPath)
	if bin == "" {
		bin = strings.TrimSpace(m.opts.BinaryPath)
	}
	if bin == "" {
		exe, err := os.Executable()
		if err != nil {
			return fail(fmt.Errorf("resolve executable: %w", err))
		}
		bin = exe
	}
	st, err := os.Stat(bin)
	if err != nil {
		return fail(fmt.Errorf("stat binary %q: %w", bin, err))
	}
	if st.IsDir() {
		return fail(fmt.Errorf("binary path %q is a directory", bin))
	}

	// Dup all managed listener sockets
	dupFiles := make([]*os.File, 0, len(sockets))
	fdMetas := make([]InheritedFDMeta, 0, len(sockets))
	closeDups := func() {
		for _, f := range dupFiles {
			_ = f.Close()
		}
	}
	for i, s := range sockets {
		f, err := dupSocketFile(s.sock)
		if err != nil {
			closeDups()
			return fail(fmt.Errorf("dup listener %s://%s: %w", s.network, s.localAddr, err))
		}
		dupFiles = append(dupFiles, f)
		fdMetas = append(fdMetas, InheritedFDMeta{
			FD:            5 + i, // 3=handoffR, 4=readyW, 5+i=listeners
			Network:       s.network,
			RequestedAddr: s.requestedAddr,
			LocalAddr:     s.localAddr,
		})
	}

	// Export ephemeral state payload
	payload := m.buildHandoffPayload()
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		closeDups()
		return fail(fmt.Errorf("marshal handoff payload: %w", err))
	}
	fdsMetaJSON, err := json.Marshal(fdMetas)
	if err != nil {
		closeDups()
		return fail(fmt.Errorf("marshal inherited fd metadata: %w", err))
	}

	// Create handoff and readiness pipes
	handoffR, handoffW, err := os.Pipe()
	if err != nil {
		closeDups()
		return fail(fmt.Errorf("create handoff pipe: %w", err))
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		_ = handoffR.Close()
		_ = handoffW.Close()
		closeDups()
		return fail(fmt.Errorf("create ready pipe: %w", err))
	}

	args := m.opts.Args
	if args == nil {
		args = os.Args[1:]
	}

	cmd := exec.Command(bin, args...)
	cmd.Stdout = m.opts.Stdout
	cmd.Stderr = m.opts.Stderr
	cmd.ExtraFiles = append([]*os.File{handoffR, readyW}, dupFiles...)
	cmd.Env = buildChildEnv(m.opts.Env, string(fdsMetaJSON))

	if err := cmd.Start(); err != nil {
		_ = handoffR.Close()
		_ = handoffW.Close()
		_ = readyR.Close()
		_ = readyW.Close()
		closeDups()
		return fail(fmt.Errorf("start child binary %q: %w", bin, err))
	}

	// Parent closes child-side pipe ends and dup'd socket files immediately.
	_ = handoffR.Close()
	_ = readyW.Close()
	closeDups()

	childPID := cmd.Process.Pid
	m.mu.Lock()
	m.childPID = childPID
	m.mu.Unlock()

	m.opts.Logger.Info("spawned upgrade child process", "child_pid", childPID, "binary", bin, "listeners", len(fdMetas))

	// Stream JSON handoff payload asynchronously and close write end so child hits EOF.
	go func() {
		_, _ = handoffW.Write(payloadJSON)
		_ = handoffW.Close()
	}()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	type readyResult struct {
		line string
		err  error
	}
	readyCh := make(chan readyResult, 1)
	go func() {
		line, err := bufio.NewReader(readyR).ReadString('\n')
		readyCh <- readyResult{line: line, err: err}
	}()

	timer := time.NewTimer(m.opts.ReadyTimeout)
	defer timer.Stop()

	select {
	case res := <-readyCh:
		_ = readyR.Close()
		if res.err == nil && strings.TrimSpace(res.line) == "READY" {
			// Child is live and ready; transition parent to drain in background so
			// in-flight HTTP requests (including POST /api/v1/system/upgrade) finish cleanly.
			now := time.Now().UTC()
			m.mu.Lock()
			m.state = "draining"
			m.upgradedAt = &now
			m.mu.Unlock()

			m.opts.Logger.Info("upgrade child reported READY; draining parent", "child_pid", childPID)
			go m.drainAndComplete()
			return nil
		}

		// Child closed ready pipe or sent invalid response before READY.
		_ = cmd.Process.Kill()
		var exitErr error
		select {
		case exitErr = <-waitCh:
		case <-time.After(2 * time.Second):
		}
		if exitErr != nil {
			return fail(fmt.Errorf("child (pid %d) failed before READY: %v (pipe: %v)", childPID, exitErr, res.err))
		}
		return fail(fmt.Errorf("child (pid %d) sent invalid readiness response %q (err: %v)", childPID, strings.TrimSpace(res.line), res.err))

	case exitErr := <-waitCh:
		_ = readyR.Close()
		if exitErr == nil {
			return fail(fmt.Errorf("child (pid %d) exited 0 before sending READY", childPID))
		}
		return fail(fmt.Errorf("child (pid %d) exited before sending READY: %w", childPID, exitErr))

	case <-timer.C:
		_ = cmd.Process.Kill()
		_ = readyR.Close()
		select {
		case <-waitCh:
		case <-time.After(2 * time.Second):
		}
		return fail(fmt.Errorf("child (pid %d) timed out after %s waiting for READY", childPID, m.opts.ReadyTimeout))

	case <-ctx.Done():
		_ = cmd.Process.Kill()
		_ = readyR.Close()
		select {
		case <-waitCh:
		case <-time.After(2 * time.Second):
		}
		return fail(fmt.Errorf("upgrade canceled before child (pid %d) became READY: %w", childPID, ctx.Err()))
	}
}

func (m *UpgradeManager) drainAndComplete() {
	drainCtx, cancel := context.WithTimeout(context.Background(), m.opts.DrainTimeout)
	defer cancel()

	if m.opts.OnDrain != nil {
		if err := m.opts.OnDrain(drainCtx); err != nil {
			m.opts.Logger.Warn("parent drain finished with error", "err", err)
		}
	} else {
		// Close parent listener handles if caller did not supply OnDrain.
		m.mu.Lock()
		sockets := append([]managedSocket(nil), m.listeners...)
		m.mu.Unlock()
		for _, s := range sockets {
			if c, ok := s.sock.(io.Closer); ok {
				_ = c.Close()
			}
		}
	}

	m.mu.Lock()
	m.state = "completed"
	m.mu.Unlock()

	m.doneOnce.Do(func() {
		close(m.doneCh)
	})

	if m.opts.OnExit != nil {
		m.opts.OnExit(0)
	}
}

func (m *UpgradeManager) buildHandoffPayload() HandoffPayload {
	payload := HandoffPayload{
		Version:    m.opts.Version,
		ParentPID:  os.Getpid(),
		ExportedAt: time.Now().UTC(),
		DNSPauses:  []model.DNSPause{},
	}
	if m.opts.Ephemeral != nil {
		payload.DNSPauses = m.opts.Ephemeral.ExportPauses()
	}
	if m.opts.ExportState != nil {
		custom := m.opts.ExportState()
		if custom.Version != "" {
			payload.Version = custom.Version
		}
		if len(custom.DNSPauses) > 0 {
			payload.DNSPauses = custom.DNSPauses
		}
		if custom.Metadata != nil {
			payload.Metadata = custom.Metadata
		}
	}
	return payload
}

// DrainHTTPServer gracefully drains an http.Server during zero-downtime upgrade handoff.
// It disables keep-alives (causing active connections to receive "Connection: close" and
// reconnect to the new child process), closes the parent's listener FD so all new TCP
// connections go straight to the child, waits briefly for hot keep-alive connections to
// finish cleanly without tripping Go's idle-close EOF race, and then runs srv.Shutdown.
func DrainHTTPServer(ctx context.Context, srv *http.Server, ln net.Listener) error {
	if srv == nil {
		return nil
	}
	srv.SetKeepAlivesEnabled(false)
	if ln != nil {
		_ = ln.Close()
	}
	// Give actively-reused keep-alive connections a brief window to receive "Connection: close"
	// before Shutdown forcibly closes remaining idle sockets.
	grace := 50 * time.Millisecond
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline) / 4; rem < grace {
			grace = rem
		}
	}
	if grace > 0 {
		t := time.NewTimer(grace)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
		}
	}
	err := srv.Shutdown(ctx)
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func buildChildEnv(extra []string, fdsMetaJSON string) []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+len(extra)+3)
	for _, kv := range base {
		if strings.HasPrefix(kv, EnvHandoffFD+"=") ||
			strings.HasPrefix(kv, EnvReadyFD+"=") ||
			strings.HasPrefix(kv, EnvFDsMeta+"=") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, extra...)
	out = append(out,
		EnvHandoffFD+"=3",
		EnvReadyFD+"=4",
		EnvFDsMeta+"="+fdsMetaJSON,
	)
	return out
}
