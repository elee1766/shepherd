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

	"github.com/elee1766/shepherd/internal/model"
)

// TLSManager provides hot-reloading TLS certificates supporting:
// 1. File mode (e.g., Caddy certs on jelly) with fsnotify + stat polling hot-reload
// 2. Built-in ACME mode (HTTP-01 / TLS-ALPN-01 via autocert, and real ACME v2 DNS-01)
// 3. Auto / Self-signed fallback (persisted ECDSA P-256 cert)
type TLSManager struct {
	dataDir string
	logger  *slog.Logger

	mu                   sync.RWMutex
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
		logger = slog.Default()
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
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return nil
	}
	if m.initialized && tlsConfigEqual(m.cfg, cfg) {
		m.mu.Unlock()
		return nil
	}
	prevCancel := m.modeCancel
	modeCtx, modeCancel := context.WithCancel(context.Background())
	m.modeCancel = modeCancel
	m.cfg = cfg
	m.initialized = true
	m.acmeMgr = nil
	m.dns01Mgr = nil
	customProv := m.customDNS01Provider
	customHTTP := m.customACMEHTTPClient
	propDelaySet := m.dns01PropDelaySet
	propDelay := m.dns01PropDelay
	renewInterval := m.dns01RenewInterval
	renewBefore := m.dns01RenewBefore
	m.mu.Unlock()

	if prevCancel != nil {
		prevCancel()
	}

	mode := cfg.Mode
	if mode == "" {
		mode = "auto"
	}

	// File mode or auto with existing files
	if mode == "file" || (mode == "auto" && cfg.CertFile != "" && cfg.KeyFile != "") {
		if err := m.loadFromFiles(cfg.CertFile, cfg.KeyFile); err == nil {
			m.startFileWatcher(modeCtx, cfg.CertFile, cfg.KeyFile)
			return nil
		} else if mode == "file" {
			m.mu.Lock()
			m.lastErr = err.Error()
			m.mu.Unlock()
			// Fall back to self-signed so listener still boots while waiting for cert files to appear
			_ = m.ensureSelfSigned(cfg.ServerName)
			m.startFileWatcher(modeCtx, cfg.CertFile, cfg.KeyFile)
			return nil
		}
	}

	// Built-in ACME mode
	if mode == "acme" || (mode == "auto" && len(cfg.ACMEDomains) > 0) {
		if strings.EqualFold(cfg.ACMEChallenge, "dns-01") {
			return m.applyACMEDNS01(modeCtx, cfg, customProv, customHTTP, propDelaySet, propDelay, renewInterval, renewBefore)
		}

		cacheDir := filepath.Join(m.dataDir, "certs", "acme")
		if err := os.MkdirAll(cacheDir, 0o700); err != nil {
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
		m.acmeMgr = am
		m.source = "acme"
		m.loadedAt = time.Now().UTC()
		m.lastErr = ""
		m.mu.Unlock()
		// Also prepare a self-signed fallback for LAN IPs not covered by ACME hostnames
		_ = m.ensureSelfSignedFallbackOnly(cfg.ServerName)
		return nil
	}

	// Self-signed default
	return m.ensureSelfSigned(cfg.ServerName)
}

func (m *TLSManager) applyACMEDNS01(
	modeCtx context.Context,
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
			_ = m.ensureSelfSigned(cfg.ServerName)
			return nil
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
		_ = m.ensureSelfSigned(cfg.ServerName)
		return nil
	}

	m.mu.Lock()
	m.dns01Mgr = mgr
	m.mu.Unlock()

	// 1. Load existing valid certificate from disk immediately if available.
	var activeLeaf *x509.Certificate
	if cachedCert, leaf, err := mgr.LoadCachedCert(); err == nil {
		m.cert.Store(cachedCert)
		activeLeaf = leaf
		m.mu.Lock()
		m.source = "acme-dns01"
		m.loadedAt = time.Now().UTC()
		m.lastErr = ""
		m.mu.Unlock()
	}

	// 2. Issue or renew immediately if no valid cert exists or < renewBefore remains.
	if activeLeaf == nil || mgr.NeedsRenewal(activeLeaf) {
		issueCtx, cancel := context.WithTimeout(modeCtx, 2*time.Minute)
		issuedCert, leaf, err := mgr.ObtainCertificate(issueCtx)
		cancel()
		if err != nil {
			m.logger.Warn("acme dns-01 certificate issuance failed", "domains", cfg.ACMEDomains, "err", err)
			m.mu.Lock()
			m.lastErr = err.Error()
			m.mu.Unlock()
			if activeLeaf == nil {
				_ = m.ensureSelfSignedFallbackOnly(cfg.ServerName)
			}
		} else {
			m.cert.Store(issuedCert)
			activeLeaf = leaf
			m.mu.Lock()
			m.source = "acme-dns01"
			m.loadedAt = time.Now().UTC()
			m.lastErr = ""
			m.mu.Unlock()
			m.logger.Info("issued ACME DNS-01 certificate", "subject", leaf.Subject.CommonName, "not_after", leaf.NotAfter)
		}
	}

	// 3. Start background renewal loop.
	m.startDNS01RenewalLoop(modeCtx, mgr, activeLeaf, renewInterval)
	return nil
}

func (m *TLSManager) startDNS01RenewalLoop(modeCtx context.Context, mgr *ACMEDNS01Manager, initialLeaf *x509.Certificate, interval time.Duration) {
	if interval <= 0 {
		interval = defaultACMEDNS01RenewCheckPeriod
	}

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		leaf := initialLeaf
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
				issueCtx, cancel := context.WithTimeout(modeCtx, 2*time.Minute)
				newCert, newLeaf, err := mgr.ObtainCertificate(issueCtx)
				cancel()
				if err != nil {
					m.logger.Warn("acme dns-01 background renewal failed", "err", err)
					m.mu.Lock()
					m.lastErr = err.Error()
					m.mu.Unlock()
					continue
				}
				m.cert.Store(newCert)
				leaf = newLeaf
				m.mu.Lock()
				m.source = "acme-dns01"
				m.loadedAt = time.Now().UTC()
				m.lastErr = ""
				m.mu.Unlock()
				m.logger.Info("renewed ACME DNS-01 certificate", "subject", newLeaf.Subject.CommonName, "not_after", newLeaf.NotAfter)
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
	m.mu.RUnlock()

	if src == "acme" && am != nil && hello != nil && hello.ServerName != "" {
		if cert, err := am.GetCertificate(hello); err == nil {
			return cert, nil
		}
	}
	if c := m.cert.Load(); c != nil {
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

func (m *TLSManager) loadFromFiles(certFile, keyFile string) error {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	m.cert.Store(&c)
	m.mu.Lock()
	m.source = "file"
	m.loadedAt = time.Now().UTC()
	m.lastErr = ""
	m.mu.Unlock()
	return nil
}

func (m *TLSManager) startFileWatcher(modeCtx context.Context, certFile, keyFile string) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		m.logger.Warn("tls fsnotify unavailable, using stat polling", "err", err)
	} else {
		_ = watcher.Add(filepath.Dir(certFile))
		if filepath.Dir(keyFile) != filepath.Dir(certFile) {
			_ = watcher.Add(filepath.Dir(keyFile))
		}
	}

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		if watcher != nil {
			_ = watcher.Close()
		}
		return
	}
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		if watcher != nil {
			defer watcher.Close()
		}
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()

		var lastMod time.Time
		if fi, err := os.Stat(certFile); err == nil {
			lastMod = fi.ModTime()
		}

		reload := func() {
			if err := m.loadFromFiles(certFile, keyFile); err != nil {
				m.mu.Lock()
				m.lastErr = err.Error()
				m.mu.Unlock()
				return
			}
			if fi, err := os.Stat(certFile); err == nil {
				lastMod = fi.ModTime()
			}
			m.logger.Info("hot-reloaded TLS certificate from disk", "cert", certFile)
		}

		for {
			if watcher != nil {
				select {
				case <-m.stopCh:
					return
				case <-modeCtx.Done():
					return
				case ev, ok := <-watcher.Events:
					if !ok {
						return
					}
					if ev.Has(fsnotify.Write) || ev.Has(fsnotify.Create) || ev.Has(fsnotify.Rename) {
						if filepath.Clean(ev.Name) == filepath.Clean(certFile) || filepath.Clean(ev.Name) == filepath.Clean(keyFile) {
							time.Sleep(50 * time.Millisecond)
							reload()
						}
					}
				case <-ticker.C:
					if fi, err := os.Stat(certFile); err == nil && !fi.ModTime().Equal(lastMod) {
						reload()
					}
				}
			} else {
				select {
				case <-m.stopCh:
					return
				case <-modeCtx.Done():
					return
				case <-ticker.C:
					if fi, err := os.Stat(certFile); err == nil && !fi.ModTime().Equal(lastMod) {
						reload()
					}
				}
			}
		}
	}()
}

func (m *TLSManager) ensureSelfSigned(serverName string) error {
	if err := m.ensureSelfSignedFallbackOnly(serverName); err != nil {
		return err
	}
	m.mu.Lock()
	m.source = "self-signed"
	m.loadedAt = time.Now().UTC()
	m.lastErr = ""
	m.mu.Unlock()
	return nil
}

func (m *TLSManager) ensureSelfSignedFallbackOnly(serverName string) error {
	if serverName == "" {
		serverName = "shepherd.local"
	}
	certDir := filepath.Join(m.dataDir, "certs")
	certPath := filepath.Join(certDir, "self-signed.crt")
	keyPath := filepath.Join(certDir, "self-signed.key")

	if m.dataDir != "" {
		if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			m.cert.Store(&c)
			return nil
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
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
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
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
		return err
	}
	m.cert.Store(&c)
	return nil
}

// ReloadFromDisk forces an immediate reload in file mode (useful for tests & SIGHUP).
func (m *TLSManager) ReloadFromDisk(_ context.Context) error {
	m.mu.RLock()
	cf, kf := m.cfg.CertFile, m.cfg.KeyFile
	m.mu.RUnlock()
	if cf == "" || kf == "" {
		return fmt.Errorf("no cert/key files configured")
	}
	return m.loadFromFiles(cf, kf)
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
