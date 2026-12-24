package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/elee1766/shepherd/pkg/model"
)

// TLSManager manages TLS certificates across three explicit modes:
// 1. "self-signed" (default when empty): persisted ECDSA P-256 self-signed cert
// 2. "file": external cert/key files on disk with fsnotify hot-reload
// 3. "acme": built-in ACME (HTTP-01 / TLS-ALPN-01 via autocert, or ACME v2 DNS-01)
type TLSManager struct {
	dataDir string
	logger  *slog.Logger

	applyMu sync.Mutex
	mu      sync.RWMutex
	cfg                  model.TLSConfig
	initialized          bool
	cert                 atomic.Pointer[tls.Certificate]
	acmeMgr              *autocert.Manager
	dns01Mgr             *ACMEDNS01Manager
	customDNS01Provider  DNS01Provider
	customACMEHTTPClient *http.Client
	dns01PropDelaySet    bool
	dns01PropDelay       time.Duration
	dns01RenewInterval   time.Duration
	dns01RenewBefore     time.Duration
	source               string // "file", "acme", "acme-dns01", "self-signed"
	loadedAt             time.Time
	lastErr              string

	modeCancel context.CancelFunc
	stopCh     chan struct{}
	stopped    bool
	wg         sync.WaitGroup
}

// TLSManagerOption configures optional dependencies on TLSManager (useful for custom DNS-01 providers and tests).
type TLSManagerOption func(*TLSManager)

func WithDNS01Provider(p DNS01Provider) TLSManagerOption {
	return func(m *TLSManager) { m.customDNS01Provider = p }
}

func WithACMEHTTPClient(c *http.Client) TLSManagerOption {
	return func(m *TLSManager) { m.customACMEHTTPClient = c }
}

func WithDNS01PropagationDelay(d time.Duration) TLSManagerOption {
	return func(m *TLSManager) {
		m.dns01PropDelaySet = true
		m.dns01PropDelay = d
	}
}

func WithDNS01RenewInterval(d time.Duration) TLSManagerOption {
	return func(m *TLSManager) { m.dns01RenewInterval = d }
}

func WithDNS01RenewBefore(d time.Duration) TLSManagerOption {
	return func(m *TLSManager) { m.dns01RenewBefore = d }
}

type TLSStatus struct {
	Mode      string    `json:"mode"`
	Source    string    `json:"source"`
	Subject   string    `json:"subject,omitempty"`
	NotAfter  time.Time `json:"not_after,omitempty"`
	LoadedAt  time.Time `json:"loaded_at,omitempty"`
	LastError string    `json:"last_error,omitempty"`
}

func NewTLSManager(dataDir string, cfg model.TLSConfig, logger *slog.Logger) (*TLSManager, error) {
	return NewTLSManagerWithOptions(dataDir, cfg, logger)
}

func NewTLSManagerWithOptions(dataDir string, cfg model.TLSConfig, logger *slog.Logger, opts ...TLSManagerOption) (*TLSManager, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	m := &TLSManager{
		dataDir: dataDir,
		logger:  logger,
		cfg:     cfg,
		stopCh:  make(chan struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	if err := m.ApplyConfig(cfg); err != nil {
		return nil, err
	}
	return m, nil
}

// SetACMEDNS01Provider injects a custom DNS01Provider (takes effect on next ApplyConfig).
func (m *TLSManager) SetACMEDNS01Provider(p DNS01Provider) {
	m.mu.Lock()
	m.customDNS01Provider = p
	m.initialized = false
	m.mu.Unlock()
}

// SetACMEHTTPClient injects a custom *http.Client for ACME requests (takes effect on next ApplyConfig).
func (m *TLSManager) SetACMEHTTPClient(c *http.Client) {
	m.mu.Lock()
	m.customACMEHTTPClient = c
	m.initialized = false
	m.mu.Unlock()
}

// ApplyConfig reconfigures the certificate source atomically.
func (m *TLSManager) ApplyConfig(cfg model.TLSConfig) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	cfg.Mode = strings.TrimSpace(cfg.Mode)
	if cfg.Mode == "" {
		cfg.Mode = "self-signed"
	}

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return nil
	}
	if m.initialized && tlsConfigEqual(m.cfg, cfg) {
		m.mu.Unlock()
		return nil
	}
	customProv := m.customDNS01Provider
	customHTTP := m.customACMEHTTPClient
	propDelaySet := m.dns01PropDelaySet
	propDelay := m.dns01PropDelay
	renewInterval := m.dns01RenewInterval
	renewBefore := m.dns01RenewBefore
	m.mu.Unlock()

	switch cfg.Mode {
	case "self-signed":
		return m.applySelfSigned(cfg)
	case "file":
		return m.applyFile(cfg)
	case "acme":
		return m.applyACME(cfg, customProv, customHTTP, propDelaySet, propDelay, renewInterval, renewBefore)
	default:
		return fmt.Errorf("unsupported tls mode %q (must be self-signed, file, or acme)", cfg.Mode)
	}
}

func (m *TLSManager) applySelfSigned(cfg model.TLSConfig) error {
	cert, err := m.loadOrCreateSelfSigned(cfg.ServerName)
	if err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return nil
	}
	if m.modeCancel != nil {
		m.modeCancel()
		m.modeCancel = nil
	}
	m.cfg = cfg
	m.initialized = true
	m.acmeMgr = nil
	m.dns01Mgr = nil
	m.cert.Store(cert)
	m.source = "self-signed"
	m.loadedAt = time.Now().UTC()
	m.lastErr = ""
	m.mu.Unlock()
	return nil
}

func (m *TLSManager) applyFile(cfg model.TLSConfig) error {
	if strings.TrimSpace(cfg.CertFile) == "" || strings.TrimSpace(cfg.KeyFile) == "" {
		return fmt.Errorf("tls file mode requires both cert_file and key_file")
	}
	c, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		return fmt.Errorf("load tls cert/key pair: %w", err)
	}

	modeCtx, modeCancel := context.WithCancel(context.Background())
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		modeCancel()
		return nil
	}
	if m.modeCancel != nil {
		m.modeCancel()
	}
	m.modeCancel = modeCancel
	m.cfg = cfg
	m.initialized = true
	m.acmeMgr = nil
	m.dns01Mgr = nil
	m.cert.Store(&c)
	m.source = "file"
	m.loadedAt = time.Now().UTC()
	m.lastErr = ""
	m.mu.Unlock()

	if err := m.startFileWatcher(modeCtx, cfg.CertFile, cfg.KeyFile); err != nil {
		m.logger.Warn("tls file watcher failed to initialize; hot-reload disabled", "cert", cfg.CertFile, "err", err)
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
	}
	return nil
}

func (m *TLSManager) applyACME(
	cfg model.TLSConfig,
	customProv DNS01Provider,
	customHTTP *http.Client,
	propDelaySet bool,
	propDelay time.Duration,
	renewInterval time.Duration,
	renewBefore time.Duration,
) error {
	if strings.EqualFold(cfg.ACMEChallenge, "dns-01") {
		return m.applyACMEDNS01(cfg, customProv, customHTTP, propDelaySet, propDelay, renewInterval, renewBefore)
	}

	cacheDir := filepath.Join(m.dataDir, "certs", "acme")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		return fmt.Errorf("create acme cache dir: %w", err)
	}
	am := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(cacheDir),
		HostPolicy: autocert.HostWhitelist(cfg.ACMEDomains...),
		Email:      cfg.ACMEEmail,
	}
	if cfg.ACMEDirectoryURL != "" || customHTTP != nil {
		am.Client = &acme.Client{
			DirectoryURL: cfg.ACMEDirectoryURL,
			HTTPClient:   customHTTP,
		}
	}

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return nil
	}
	if m.modeCancel != nil {
		m.modeCancel()
		m.modeCancel = nil
	}
	m.cfg = cfg
	m.initialized = true
	m.dns01Mgr = nil
	m.acmeMgr = am
	m.source = "acme"
	m.cert.Store(nil)
	m.loadedAt = time.Now().UTC()
	m.lastErr = ""
	m.mu.Unlock()
	return nil
}

func (m *TLSManager) applyACMEDNS01(
	cfg model.TLSConfig,
	customProv DNS01Provider,
	customHTTP *http.Client,
	propDelaySet bool,
	propDelay time.Duration,
	renewInterval time.Duration,
	renewBefore time.Duration,
) error {
	prov := customProv
	if prov == nil {
		var err error
		prov, err = NewDNS01ProviderFromSpec(cfg.ACMEDNSProvider)
		if err != nil {
			m.mu.Lock()
			m.lastErr = err.Error()
			m.mu.Unlock()
			return err
		}
	}

	delay := propDelay
	if !propDelaySet {
		if customProv == nil {
			delay = defaultDNS01PropagationDelay
		} else {
			delay = 0
		}
	}

	dns01Dir := ""
	if m.dataDir != "" {
		dns01Dir = filepath.Join(m.dataDir, "certs", "acme-dns01")
	}

	mgr, err := newACMEDNS01Manager(acmeDNS01Config{
		Dir:              dns01Dir,
		Domains:          cfg.ACMEDomains,
		Email:            cfg.ACMEEmail,
		DirectoryURL:     cfg.ACMEDirectoryURL,
		Provider:         prov,
		HTTPClient:       customHTTP,
		PropagationDelay: delay,
		RenewBefore:      renewBefore,
		Logger:           m.logger,
	})
	if err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}

	// 1. Load existing valid certificate from disk immediately if available; otherwise prepare
	// a self-signed fallback cert immediately until asynchronous ACME issuance completes.
	var (
		activeLeaf *x509.Certificate
		initCert   *tls.Certificate
		initSource = "acme-dns01"
	)
	if cachedCert, leaf, err := mgr.LoadCachedCert(); err == nil {
		initCert = cachedCert
		activeLeaf = leaf
	} else if fallbackCert, fbErr := m.loadOrCreateSelfSigned(cfg.ServerName); fbErr == nil && fallbackCert != nil {
		initCert = fallbackCert
		initSource = "self-signed"
	}

	modeCtx, modeCancel := context.WithCancel(context.Background())
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		modeCancel()
		return nil
	}
	if m.modeCancel != nil {
		m.modeCancel()
	}
	m.modeCancel = modeCancel
	m.cfg = cfg
	m.initialized = true
	m.acmeMgr = nil
	m.dns01Mgr = mgr
	m.cert.Store(initCert)
	m.source = initSource
	if initCert != nil {
		m.loadedAt = time.Now().UTC()
	}
	m.lastErr = ""
	m.mu.Unlock()

	// 2. Run initial issuance (if needed) and periodic renewal asynchronously so ApplyConfig
	// never blocks startup or the event bus loop.
	m.startDNS01RenewalLoop(modeCtx, mgr, activeLeaf, renewInterval)
	return nil
}

func (m *TLSManager) startDNS01RenewalLoop(modeCtx context.Context, mgr *ACMEDNS01Manager, initialLeaf *x509.Certificate, interval time.Duration) {
	if interval <= 0 {
		interval = defaultACMEDNS01RenewCheckPeriod
	}

	m.mu.Lock()
	if m.stopped || modeCtx.Err() != nil {
		m.mu.Unlock()
		return
	}
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()

		leaf := initialLeaf
		obtainOnce := func() {
			issueCtx, cancel := context.WithTimeout(modeCtx, 2*time.Minute)
			newCert, newLeaf, err := mgr.ObtainCertificate(issueCtx)
			cancel()
			if err != nil {
				if modeCtx.Err() != nil {
					return
				}
				m.logger.Warn("acme dns-01 certificate issuance/renewal failed", "err", err)
				m.mu.Lock()
				if m.dns01Mgr == mgr && modeCtx.Err() == nil && !m.stopped {
					m.lastErr = err.Error()
				}
				m.mu.Unlock()
				return
			}
			m.mu.Lock()
			if m.dns01Mgr == mgr && modeCtx.Err() == nil && !m.stopped {
				m.cert.Store(newCert)
				m.source = "acme-dns01"
				m.loadedAt = time.Now().UTC()
				m.lastErr = ""
				leaf = newLeaf
			}
			m.mu.Unlock()
			m.logger.Info("issued/renewed ACME DNS-01 certificate", "subject", newLeaf.Subject.CommonName, "not_after", newLeaf.NotAfter)
		}

		// Perform initial issuance or urgent renewal immediately in the background.
		if leaf == nil || mgr.NeedsRenewal(leaf) {
			obtainOnce()
		}

		retryInterval := interval
		if leaf == nil && retryInterval > 5*time.Minute {
			retryInterval = 5 * time.Minute
		}
		ticker := time.NewTicker(retryInterval)
		defer ticker.Stop()

		for {
			select {
			case <-m.stopCh:
				return
			case <-modeCtx.Done():
				return
			case <-ticker.C:
				if leaf != nil && !mgr.NeedsRenewal(leaf) {
					continue
				}
				hadLeaf := leaf != nil
				obtainOnce()
				if !hadLeaf && leaf != nil && retryInterval != interval {
					retryInterval = interval
					ticker.Reset(interval)
				}
			}
		}
	}()
}

func (m *TLSManager) Close() {
	m.mu.Lock()
	m.stopped = true
	cancel := m.modeCancel
	m.modeCancel = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	select {
	case <-m.stopCh:
	default:
		close(m.stopCh)
	}
	m.wg.Wait()
}

// HTTPChallengeHandler returns the ACME HTTP-01 handler if ACME HTTP-01 mode is active.
func (m *TLSManager) HTTPChallengeHandler(fallback http.Handler) http.Handler {
	m.mu.RLock()
	am := m.acmeMgr
	m.mu.RUnlock()
	if am != nil {
		return am.HTTPHandler(fallback)
	}
	return fallback
}

// TLSConfig returns a TLS 1.2+/1.3 tls.Config that dynamically serves the latest reloaded cert.
func (m *TLSManager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.getCertificate,
		NextProtos:     []string{"h2", "http/1.1", "dot"},
	}
}

func (m *TLSManager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	am := m.acmeMgr
	src := m.source
	c := m.cert.Load()
	m.mu.RUnlock()

	if src == "acme" && am != nil {
		return am.GetCertificate(hello)
	}
	if c != nil {
		return c, nil
	}
	return nil, fmt.Errorf("no TLS certificate loaded")
}

func (m *TLSManager) Status() TLSStatus {
	m.mu.RLock()
	st := TLSStatus{
		Mode:      m.cfg.Mode,
		Source:    m.source,
		LoadedAt:  m.loadedAt,
		LastError: m.lastErr,
	}
	m.mu.RUnlock()
	if c := m.cert.Load(); c != nil && len(c.Certificate) > 0 {
		if x, err := x509.ParseCertificate(c.Certificate[0]); err == nil {
			st.Subject = x.Subject.CommonName
			st.NotAfter = x.NotAfter
		}
	}
	return st
}

func (m *TLSManager) loadFromFiles(modeCtx context.Context, certFile, keyFile string) error {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if m.cfg.Mode == "file" &&
		m.cfg.CertFile == certFile &&
		m.cfg.KeyFile == keyFile &&
		!m.stopped &&
		(modeCtx == nil || modeCtx.Err() == nil) {
		m.cert.Store(&c)
		m.source = "file"
		m.loadedAt = time.Now().UTC()
		m.lastErr = ""
	}
	m.mu.Unlock()
	return nil
}

func (m *TLSManager) startFileWatcher(modeCtx context.Context, certFile, keyFile string) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("init tls fsnotify watcher: %w", err)
	}
	certDir := filepath.Dir(certFile)
	if err := watcher.Add(certDir); err != nil {
		_ = watcher.Close()
		return fmt.Errorf("watch cert directory %s: %w", certDir, err)
	}
	keyDir := filepath.Dir(keyFile)
	if keyDir != certDir {
		if err := watcher.Add(keyDir); err != nil {
			_ = watcher.Close()
			return fmt.Errorf("watch key directory %s: %w", keyDir, err)
		}
	}

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		_ = watcher.Close()
		return nil
	}
	m.wg.Add(1)
	m.mu.Unlock()

	cleanCert := filepath.Clean(certFile)
	cleanKey := filepath.Clean(keyFile)

	go func() {
		defer m.wg.Done()
		defer watcher.Close()

		for {
			select {
			case <-m.stopCh:
				return
			case <-modeCtx.Done():
				return
			case ev, ok := <-watcher.Events:
				if !ok {
					return
				}
				if !ev.Has(fsnotify.Write) && !ev.Has(fsnotify.Create) && !ev.Has(fsnotify.Rename) {
					continue
				}
				name := filepath.Clean(ev.Name)
				if name != cleanCert && name != cleanKey {
					continue
				}
				time.Sleep(50 * time.Millisecond)
				if modeCtx.Err() != nil {
					return
				}
				if err := m.loadFromFiles(modeCtx, certFile, keyFile); err != nil {
					m.logger.Warn("failed to hot-reload TLS certificate from disk", "cert", certFile, "err", err)
					m.mu.Lock()
					if m.cfg.Mode == "file" && m.cfg.CertFile == certFile && m.cfg.KeyFile == keyFile && modeCtx.Err() == nil && !m.stopped {
						m.lastErr = err.Error()
					}
					m.mu.Unlock()
					continue
				}
				m.logger.Info("hot-reloaded TLS certificate from disk", "cert", certFile)
			case watchErr, ok := <-watcher.Errors:
				if !ok {
					return
				}
				m.logger.Warn("tls file watcher error", "err", watchErr)
				m.mu.Lock()
				if m.cfg.Mode == "file" && m.cfg.CertFile == certFile && m.cfg.KeyFile == keyFile && modeCtx.Err() == nil && !m.stopped {
					m.lastErr = watchErr.Error()
				}
				m.mu.Unlock()
			}
		}
	}()
	return nil
}

func (m *TLSManager) loadOrCreateSelfSigned(serverName string) (*tls.Certificate, error) {
	if serverName == "" {
		serverName = "shepherd.local"
	}
	certDir := filepath.Join(m.dataDir, "certs")
	certPath := filepath.Join(certDir, "self-signed.crt")
	keyPath := filepath.Join(certDir, "self-signed.key")

	if m.dataDir != "" {
		if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			return &c, nil
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: serverName, Organization: []string{"Shepherd Router"}},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{serverName, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if m.dataDir != "" {
		if err := os.MkdirAll(certDir, 0o700); err == nil {
			_ = os.WriteFile(certPath, certPEM, 0o644)
			_ = os.WriteFile(keyPath, keyPEM, 0o600)
		}
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ReloadFromDisk forces an immediate reload in file mode (useful for tests & SIGHUP).
func (m *TLSManager) ReloadFromDisk(_ context.Context) error {
	m.mu.RLock()
	cf, kf := m.cfg.CertFile, m.cfg.KeyFile
	m.mu.RUnlock()
	if cf == "" || kf == "" {
		return fmt.Errorf("no cert/key files configured")
	}
	return m.loadFromFiles(nil, cf, kf)
}

func tlsConfigEqual(a, b model.TLSConfig) bool {
	return a.Mode == b.Mode &&
		a.ServerName == b.ServerName &&
		a.CertFile == b.CertFile &&
		a.KeyFile == b.KeyFile &&
		slices.Equal(a.ACMEDomains, b.ACMEDomains) &&
		a.ACMEEmail == b.ACMEEmail &&
		a.ACMEChallenge == b.ACMEChallenge &&
		a.ACMEDNSProvider == b.ACMEDNSProvider &&
		a.ACMEDirectoryURL == b.ACMEDirectoryURL
}
