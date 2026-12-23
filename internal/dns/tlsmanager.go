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
// 2. Built-in ACME mode (HTTP-01 / TLS-ALPN-01 via autocert, with DNS-01 hook seam)
// 3. Auto / Self-signed fallback (persisted ECDSA P-256 cert)
type TLSManager struct {
	dataDir string
	logger  *slog.Logger

	mu       sync.RWMutex
	cfg      model.TLSConfig
	cert     atomic.Pointer[tls.Certificate]
	acmeMgr  *autocert.Manager
	source   string // "file", "acme", "self-signed"
	loadedAt time.Time
	lastErr  string

	stopCh chan struct{}
	wg     sync.WaitGroup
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
	if logger == nil {
		logger = slog.Default()
	}
	m := &TLSManager{
		dataDir: dataDir,
		logger:  logger,
		cfg:     cfg,
		stopCh:  make(chan struct{}),
	}
	if err := m.ApplyConfig(cfg); err != nil {
		return nil, err
	}
	return m, nil
}

// ApplyConfig reconfigures the certificate source atomically.
func (m *TLSManager) ApplyConfig(cfg model.TLSConfig) error {
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()

	mode := cfg.Mode
	if mode == "" {
		mode = "auto"
	}

	// File mode or auto with existing files
	if mode == "file" || (mode == "auto" && cfg.CertFile != "" && cfg.KeyFile != "") {
		if err := m.loadFromFiles(cfg.CertFile, cfg.KeyFile); err == nil {
			m.startFileWatcher(cfg.CertFile, cfg.KeyFile)
			return nil
		} else if mode == "file" {
			m.mu.Lock()
			m.lastErr = err.Error()
			m.mu.Unlock()
			// Fall back to self-signed so listener still boots while waiting for cert files to appear
			_ = m.ensureSelfSigned(cfg.ServerName)
			m.startFileWatcher(cfg.CertFile, cfg.KeyFile)
			return nil
		}
	}

	// Built-in ACME mode
	if mode == "acme" || (mode == "auto" && len(cfg.ACMEDomains) > 0) {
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
		if cfg.ACMEDirectoryURL != "" {
			am.Client = &acme.Client{DirectoryURL: cfg.ACMEDirectoryURL}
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

func (m *TLSManager) Close() {
	select {
	case <-m.stopCh:
	default:
		close(m.stopCh)
	}
	m.wg.Wait()
}

// HTTPChallengeHandler returns the ACME HTTP-01 handler if ACME mode is active.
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

func (m *TLSManager) startFileWatcher(certFile, keyFile string) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		m.logger.Warn("tls fsnotify unavailable, using stat polling", "err", err)
	} else {
		_ = watcher.Add(filepath.Dir(certFile))
		if filepath.Dir(keyFile) != filepath.Dir(certFile) {
			_ = watcher.Add(filepath.Dir(keyFile))
		}
	}

	m.wg.Add(1)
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
