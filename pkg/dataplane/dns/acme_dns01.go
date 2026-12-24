package dns

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

const (
	defaultACMEDNS01RenewBefore      = 30 * 24 * time.Hour
	defaultACMEDNS01RenewCheckPeriod = 12 * time.Hour
	defaultDNS01PropagationDelay     = 5 * time.Second
)

// DNS01Provider manages temporary TXT records for ACME DNS-01 challenges.
type DNS01Provider interface {
	Present(ctx context.Context, domain, fqdn, value string) error
	CleanUp(ctx context.Context, domain, fqdn, value string) error
}

// NewDNS01ProviderFromSpec constructs a built-in DNS-01 provider from config spec:
//   - "cloudflare": Cloudflare REST API (reads SHEPHERD_CF_API_TOKEN or CF_DNS_API_TOKEN)
//   - "exec:/path/to/script": invokes script with "present|cleanup <domain> <fqdn> <value>"
func NewDNS01ProviderFromSpec(spec string) (DNS01Provider, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, errors.New("acme_dns_provider is required for dns-01 challenge")
	}
	if strings.EqualFold(trimmed, "cloudflare") {
		return NewCloudflareDNS01Provider("")
	}
	if strings.HasPrefix(trimmed, "exec:") {
		script := strings.TrimSpace(strings.TrimPrefix(trimmed, "exec:"))
		return NewExecDNS01Provider(script)
	}
	return nil, fmt.Errorf("unsupported acme_dns_provider %q (supported: cloudflare, exec:/path/to/script)", trimmed)
}

// CloudflareDNS01Provider implements DNS01Provider via the Cloudflare DNS API v4.
type CloudflareDNS01Provider struct {
	Token      string
	BaseURL    string
	HTTPClient *http.Client

	mu      sync.Mutex
	records map[string]cfRecordRef
}

type cfRecordRef struct {
	zoneID   string
	recordID string
}

// NewCloudflareDNS01Provider creates a Cloudflare DNS-01 provider.
// If token is empty, it falls back to SHEPHERD_CF_API_TOKEN then CF_DNS_API_TOKEN.
func NewCloudflareDNS01Provider(token string) (*CloudflareDNS01Provider, error) {
	if token == "" {
		token = strings.TrimSpace(os.Getenv("SHEPHERD_CF_API_TOKEN"))
	}
	if token == "" {
		token = strings.TrimSpace(os.Getenv("CF_DNS_API_TOKEN"))
	}
	if token == "" {
		return nil, errors.New("cloudflare API token missing (set SHEPHERD_CF_API_TOKEN or CF_DNS_API_TOKEN)")
	}
	return &CloudflareDNS01Provider{
		Token:      token,
		BaseURL:    "https://api.cloudflare.com/client/v4",
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
		records:    make(map[string]cfRecordRef),
	}, nil
}

func (p *CloudflareDNS01Provider) apiBase() string {
	if p.BaseURL != "" {
		return strings.TrimRight(p.BaseURL, "/")
	}
	return "https://api.cloudflare.com/client/v4"
}

func (p *CloudflareDNS01Provider) client() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (p *CloudflareDNS01Provider) doJSON(ctx context.Context, method, endpoint string, reqBody any, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("cloudflare API %s %s returned HTTP %d: %s", method, endpoint, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if respOut != nil {
		if err := json.Unmarshal(raw, respOut); err != nil {
			return fmt.Errorf("decode cloudflare API response: %w", err)
		}
	}
	return nil
}

func (p *CloudflareDNS01Provider) discoverZoneID(ctx context.Context, domain string) (string, error) {
	cur := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	for {
		endpoint := fmt.Sprintf("%s/zones?name=%s&status=active", p.apiBase(), url.QueryEscape(cur))
		var res struct {
			Success bool `json:"success"`
			Result  []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"result"`
			Errors []struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"errors"`
		}
		if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &res); err != nil {
			return "", err
		}
		if res.Success && len(res.Result) > 0 && res.Result[0].ID != "" {
			return res.Result[0].ID, nil
		}
		dot := strings.IndexByte(cur, '.')
		if dot == -1 {
			break
		}
		cur = cur[dot+1:]
		if !strings.Contains(cur, ".") {
			break
		}
	}
	return "", fmt.Errorf("cloudflare zone not found for domain %q", domain)
}

func (p *CloudflareDNS01Provider) Present(ctx context.Context, domain, fqdn, value string) error {
	zoneID, err := p.discoverZoneID(ctx, domain)
	if err != nil {
		return err
	}
	recName := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	payload := map[string]any{
		"type":    "TXT",
		"name":    recName,
		"content": value,
		"ttl":     120,
	}
	var res struct {
		Success bool `json:"success"`
		Result  struct {
			ID string `json:"id"`
		} `json:"result"`
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records", p.apiBase(), zoneID)
	if err := p.doJSON(ctx, http.MethodPost, endpoint, payload, &res); err != nil {
		return err
	}
	if !res.Success || res.Result.ID == "" {
		return fmt.Errorf("cloudflare create TXT record failed for %s: %+v", recName, res.Errors)
	}
	p.mu.Lock()
	if p.records == nil {
		p.records = make(map[string]cfRecordRef)
	}
	p.records[recName+"|"+value] = cfRecordRef{zoneID: zoneID, recordID: res.Result.ID}
	p.mu.Unlock()
	return nil
}

func (p *CloudflareDNS01Provider) CleanUp(ctx context.Context, domain, fqdn, value string) error {
	recName := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	key := recName + "|" + value

	p.mu.Lock()
	ref, ok := p.records[key]
	if ok {
		delete(p.records, key)
	}
	p.mu.Unlock()

	if !ok {
		zoneID, err := p.discoverZoneID(ctx, domain)
		if err != nil {
			return err
		}
		endpoint := fmt.Sprintf("%s/zones/%s/dns_records?type=TXT&name=%s&content=%s",
			p.apiBase(), zoneID, url.QueryEscape(recName), url.QueryEscape(value))
		var res struct {
			Success bool `json:"success"`
			Result  []struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		if err := p.doJSON(ctx, http.MethodGet, endpoint, nil, &res); err != nil {
			return err
		}
		if len(res.Result) == 0 {
			return nil
		}
		ref = cfRecordRef{zoneID: zoneID, recordID: res.Result[0].ID}
	}

	delEndpoint := fmt.Sprintf("%s/zones/%s/dns_records/%s", p.apiBase(), ref.zoneID, ref.recordID)
	return p.doJSON(ctx, http.MethodDelete, delEndpoint, nil, nil)
}

// ExecDNS01Provider invokes an external executable hook script for DNS-01 challenges:
//   - "<script> present <domain> <fqdn> <value>"
//   - "<script> cleanup <domain> <fqdn> <value>"
type ExecDNS01Provider struct {
	ScriptPath string
}

func NewExecDNS01Provider(scriptPath string) (*ExecDNS01Provider, error) {
	scriptPath = strings.TrimSpace(scriptPath)
	if scriptPath == "" {
		return nil, errors.New("exec dns-01 script path is empty")
	}
	return &ExecDNS01Provider{ScriptPath: scriptPath}, nil
}

func (p *ExecDNS01Provider) Present(ctx context.Context, domain, fqdn, value string) error {
	return p.run(ctx, "present", domain, fqdn, value)
}

func (p *ExecDNS01Provider) CleanUp(ctx context.Context, domain, fqdn, value string) error {
	return p.run(ctx, "cleanup", domain, fqdn, value)
}

func (p *ExecDNS01Provider) run(ctx context.Context, action, domain, fqdn, value string) error {
	cmd := exec.CommandContext(ctx, p.ScriptPath, action, domain, fqdn, value)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("dns-01 exec %s %s failed: %w (output: %s)", p.ScriptPath, action, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ACMEDNS01Manager performs real RFC 8555 ACME v2 DNS-01 issuance, disk persistence, and renewal checks.
type ACMEDNS01Manager struct {
	dir              string
	domains          []string
	email            string
	directoryURL     string
	provider         DNS01Provider
	httpClient       *http.Client
	propagationDelay time.Duration
	renewBefore      time.Duration
	logger           *slog.Logger
}

type acmeDNS01Config struct {
	Dir              string
	Domains          []string
	Email            string
	DirectoryURL     string
	Provider         DNS01Provider
	HTTPClient       *http.Client
	PropagationDelay time.Duration
	RenewBefore      time.Duration
	Logger           *slog.Logger
}

func newACMEDNS01Manager(cfg acmeDNS01Config) (*ACMEDNS01Manager, error) {
	if cfg.Provider == nil {
		return nil, errors.New("acme dns-01 provider is nil")
	}
	if len(cfg.Domains) == 0 {
		return nil, errors.New("acme_domains must contain at least one domain")
	}
	domains := make([]string, 0, len(cfg.Domains))
	for _, d := range cfg.Domains {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d != "" {
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		return nil, errors.New("acme_domains must contain at least one non-empty domain")
	}
	renewBefore := cfg.RenewBefore
	if renewBefore <= 0 {
		renewBefore = defaultACMEDNS01RenewBefore
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &ACMEDNS01Manager{
		dir:              cfg.Dir,
		domains:          domains,
		email:            strings.TrimSpace(cfg.Email),
		directoryURL:     strings.TrimSpace(cfg.DirectoryURL),
		provider:         cfg.Provider,
		httpClient:       cfg.HTTPClient,
		propagationDelay: cfg.PropagationDelay,
		renewBefore:      renewBefore,
		logger:           logger,
	}, nil
}

func (a *ACMEDNS01Manager) AccountKeyPath() string { return filepath.Join(a.dir, "account.key") }
func (a *ACMEDNS01Manager) CertPath() string       { return filepath.Join(a.dir, "acme-dns01.crt") }
func (a *ACMEDNS01Manager) KeyPath() string        { return filepath.Join(a.dir, "acme-dns01.key") }

// LoadCachedCert loads the persisted ACME DNS-01 certificate if it exists, is currently valid,
// and covers all configured domains.
func (a *ACMEDNS01Manager) LoadCachedCert() (*tls.Certificate, *x509.Certificate, error) {
	if a.dir == "" {
		return nil, nil, os.ErrNotExist
	}
	c, err := tls.LoadX509KeyPair(a.CertPath(), a.KeyPath())
	if err != nil {
		return nil, nil, err
	}
	if len(c.Certificate) == 0 {
		return nil, nil, errors.New("cached certificate bundle is empty")
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("parse cached leaf cert: %w", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, nil, fmt.Errorf("cached cert expired or not yet valid (not_after=%s)", leaf.NotAfter.Format(time.RFC3339))
	}
	if !certCoversDomains(leaf, a.domains) {
		return nil, nil, errors.New("cached cert does not cover all configured acme_domains")
	}
	c.Leaf = leaf
	return &c, leaf, nil
}

// NeedsRenewal returns true if leaf is nil or has less than renewBefore remaining validity.
func (a *ACMEDNS01Manager) NeedsRenewal(leaf *x509.Certificate) bool {
	if leaf == nil {
		return true
	}
	return time.Until(leaf.NotAfter) < a.renewBefore
}

// ObtainCertificate executes the complete ACME v2 DNS-01 challenge flow, persists the account key
// and certificate/key bundle to disk, and returns the parsed tls.Certificate and leaf x509 cert.
func (a *ACMEDNS01Manager) ObtainCertificate(ctx context.Context) (*tls.Certificate, *x509.Certificate, error) {
	if a.dir != "" {
		if err := os.MkdirAll(a.dir, 0o700); err != nil {
			return nil, nil, fmt.Errorf("create acme-dns01 dir: %w", err)
		}
	}

	acctKey, err := a.loadOrCreateAccountKey()
	if err != nil {
		return nil, nil, fmt.Errorf("load/create acme account key: %w", err)
	}

	client := &acme.Client{
		Key:          acctKey,
		DirectoryURL: a.directoryURL,
		HTTPClient:   a.httpClient,
	}

	acct := &acme.Account{}
	if a.email != "" {
		acct.Contact = []string{"mailto:" + strings.TrimPrefix(a.email, "mailto:")}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, nil, fmt.Errorf("acme register account: %w", err)
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(a.domains...))
	if err != nil {
		return nil, nil, fmt.Errorf("acme authorize order: %w", err)
	}

	for _, authzURL := range order.AuthzURLs {
		if err := a.solveDNS01Authz(ctx, client, authzURL); err != nil {
			return nil, nil, err
		}
	}

	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, nil, fmt.Errorf("acme wait order: %w", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	csrTmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: a.domains[0]},
		DNSNames: a.domains,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, leafKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create csr: %w", err)
	}

	derChain, _, err := client.CreateCertFromOrder(ctx, order, csrDER, true)
	if err != nil {
		return nil, nil, fmt.Errorf("acme finalize order: %w", err)
	}
	if len(derChain) == 0 {
		return nil, nil, errors.New("acme server returned empty certificate chain")
	}

	var certBuf bytes.Buffer
	for _, der := range derChain {
		if err := pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return nil, nil, err
		}
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPEM := certBuf.Bytes()

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("parse issued keypair: %w", err)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("parse issued leaf cert: %w", err)
	}
	tlsCert.Leaf = leaf

	if a.dir != "" {
		if err := writeFileAtomic(a.CertPath(), certPEM, 0o644); err != nil {
			return nil, nil, fmt.Errorf("persist acme cert: %w", err)
		}
		if err := writeFileAtomic(a.KeyPath(), keyPEM, 0o600); err != nil {
			return nil, nil, fmt.Errorf("persist acme key: %w", err)
		}
	}
	return &tlsCert, leaf, nil
}

func (a *ACMEDNS01Manager) solveDNS01Authz(ctx context.Context, client *acme.Client, authzURL string) error {
	authz, err := client.GetAuthorization(ctx, authzURL)
	if err != nil {
		return fmt.Errorf("acme get authorization: %w", err)
	}
	if authz.Status == acme.StatusValid {
		return nil
	}

	var chal *acme.Challenge
	for _, c := range authz.Challenges {
		if c.Type == "dns-01" {
			chal = c
			break
		}
	}
	if chal == nil {
		return fmt.Errorf("acme authorization for %q offers no dns-01 challenge", authz.Identifier.Value)
	}

	txtVal, err := client.DNS01ChallengeRecord(chal.Token)
	if err != nil {
		return fmt.Errorf("compute dns-01 record value: %w", err)
	}
	domain := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(authz.Identifier.Value), "."), "*.")
	fqdn := "_acme-challenge." + domain + "."

	if err := a.provider.Present(ctx, domain, fqdn, txtVal); err != nil {
		return fmt.Errorf("dns-01 present %s: %w", fqdn, err)
	}
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if cleanErr := a.provider.CleanUp(cleanCtx, domain, fqdn, txtVal); cleanErr != nil {
			a.logger.Warn("dns-01 cleanup failed", "fqdn", fqdn, "err", cleanErr)
		}
	}()

	if a.propagationDelay > 0 {
		t := time.NewTimer(a.propagationDelay)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}

	if _, err := client.Accept(ctx, chal); err != nil {
		return fmt.Errorf("acme accept dns-01 challenge for %s: %w", domain, err)
	}
	if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
		return fmt.Errorf("acme wait authorization for %s: %w", domain, err)
	}
	return nil
}

func (a *ACMEDNS01Manager) loadOrCreateAccountKey() (crypto.Signer, error) {
	if a.dir != "" {
		if raw, err := os.ReadFile(a.AccountKeyPath()); err == nil {
			if block, _ := pem.Decode(raw); block != nil {
				if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
					return k, nil
				}
				if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
					if signer, ok := k.(crypto.Signer); ok {
						return signer, nil
					}
				}
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if a.dir != "" {
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		if err := writeFileAtomic(a.AccountKeyPath(), keyPEM, 0o600); err != nil {
			return nil, err
		}
	}
	return key, nil
}

func certCoversDomains(leaf *x509.Certificate, domains []string) bool {
	if leaf == nil {
		return false
	}
	for _, d := range domains {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d == "" {
			continue
		}
		if strings.HasPrefix(d, "*.") {
			matched := false
			for _, san := range leaf.DNSNames {
				if strings.EqualFold(san, d) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
			continue
		}
		if err := leaf.VerifyHostname(d); err != nil {
			return false
		}
	}
	return true
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
