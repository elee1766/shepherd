package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"

	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

const (
	ScopeAdmin    = "admin"
	ScopePropose  = "propose"
	ScopeReadOnly = "readonly"
	ScopeMetrics  = "metrics"

	SessionCookieName = "shepherd_session"
	DefaultSessionTTL = 14 * 24 * time.Hour
)

var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrRateLimited        = errors.New("too many failed login attempts, try again later")
	ErrAlreadyInitialized = errors.New("admin user already exists")
)

type Principal struct {
	Subject string `json:"subject"` // username or token:<name>
	Role    string `json:"role"`    // admin, readonly, metrics
	Method  string `json:"method"`  // session, token, proxy
}

func (p Principal) HasScope(required string) bool {
	if p.Role == ScopeAdmin {
		return true
	}
	if p.Role == ScopePropose {
		return required == ScopePropose || required == ScopeReadOnly || required == ScopeMetrics
	}
	if required == ScopeMetrics && (p.Role == ScopeMetrics || p.Role == ScopeReadOnly) {
		return true
	}
	return p.Role == required
}

type ctxKey struct{}

func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

type Options struct {
	SessionTTL         time.Duration
	SecureCookies      bool
	TrustedProxyCIDRs  []string
	TrustedProxyHeader string // e.g. "X-Forwarded-User"
}

type Service struct {
	cfg            *store.ConfigStore
	sessionTTL     time.Duration
	secureCookies  bool
	trustedProxies []netip.Prefix
	proxyHeader    string

	bootstrapMu sync.Mutex

	rlMu     sync.Mutex
	failures map[string][]time.Time
}

func NewService(cfg *store.ConfigStore, opts Options) *Service {
	ttl := opts.SessionTTL
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	var proxies []netip.Prefix
	for _, raw := range opts.TrustedProxyCIDRs {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
			proxies = append(proxies, pfx)
		}
	}
	return &Service{
		cfg:            cfg,
		sessionTTL:     ttl,
		secureCookies:  opts.SecureCookies,
		trustedProxies: proxies,
		proxyHeader:    opts.TrustedProxyHeader,
		failures:       make(map[string][]time.Time),
	}
}

func (s *Service) NeedsSetup(ctx context.Context) (bool, error) {
	n, err := s.cfg.CountUsers(ctx)
	return n == 0, err
}

func (s *Service) BootstrapAdmin(ctx context.Context, username, password string) (*model.User, error) {
	s.bootstrapMu.Lock()
	defer s.bootstrapMu.Unlock()

	username = strings.TrimSpace(username)
	if len(username) < 1 || len(username) > 64 {
		return nil, fmt.Errorf("username must be 1..64 characters")
	}
	if len(password) < 8 {
		return nil, fmt.Errorf("password must be at least 8 characters")
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	u := model.User{
		ID:           uuid.NewString(),
		Username:     username,
		PasswordHash: hash,
		Role:         ScopeAdmin,
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.cfg.BootstrapAdminUser(ctx, u); err != nil {
		if errors.Is(err, store.ErrAlreadyBootstrapped) {
			return nil, ErrAlreadyInitialized
		}
		return nil, err
	}
	return &u, nil
}

func (s *Service) CreateUser(ctx context.Context, username, password, role string) (*model.User, error) {
	username = strings.TrimSpace(username)
	if len(username) < 1 || len(username) > 64 {
		return nil, fmt.Errorf("username must be 1..64 characters")
	}
	if len(password) < 8 {
		return nil, fmt.Errorf("password must be at least 8 characters")
	}
	if role != ScopeAdmin && role != ScopeReadOnly {
		return nil, fmt.Errorf("role must be admin or readonly")
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	u := model.User{
		ID:           uuid.NewString(),
		Username:     username,
		PasswordHash: hash,
		Role:         role,
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.cfg.CreateUser(ctx, u); err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Service) Login(ctx context.Context, clientIP, username, password string) (string, *model.User, error) {
	if !s.allowLoginAttempt(clientIP) {
		return "", nil, ErrRateLimited
	}
	u, err := s.cfg.GetUserByUsername(ctx, strings.TrimSpace(username))
	if err != nil {
		s.recordLoginFailure(clientIP)
		return "", nil, ErrInvalidCredentials
	}
	if !VerifyPassword(password, u.PasswordHash) {
		s.recordLoginFailure(clientIP)
		return "", nil, ErrInvalidCredentials
	}
	rawTok, err := randomToken(32)
	if err != nil {
		return "", nil, err
	}
	if err := s.cfg.CreateSession(ctx, sha256Hex(rawTok), u.ID, time.Now().UTC().Add(s.sessionTTL)); err != nil {
		return "", nil, err
	}
	return rawTok, u, nil
}

func (s *Service) Logout(ctx context.Context, rawSession string) error {
	if rawSession == "" {
		return nil
	}
	return s.cfg.DeleteSession(ctx, sha256Hex(rawSession))
}

func (s *Service) CreateAPIToken(ctx context.Context, name, scope, createdBy string, expiresAt *time.Time) (string, *model.APIToken, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil, fmt.Errorf("token name is required")
	}
	switch scope {
	case ScopeAdmin, ScopePropose, ScopeReadOnly, ScopeMetrics:
	default:
		return "", nil, fmt.Errorf("scope must be admin, propose, readonly, or metrics")
	}
	secret, err := randomToken(32)
	if err != nil {
		return "", nil, err
	}
	raw := "shp_" + secret
	tok := model.APIToken{
		ID:        uuid.NewString(),
		Name:      name,
		Prefix:    raw[:12],
		TokenHash: sha256Hex(raw),
		Scope:     scope,
		CreatedBy: createdBy,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: expiresAt,
	}
	if err := s.cfg.CreateAPIToken(ctx, tok); err != nil {
		return "", nil, err
	}
	return raw, &tok, nil
}

func (s *Service) BuildSessionCookie(rawToken string) http.Cookie {
	return http.Cookie{
		Name:     SessionCookieName,
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secureCookies,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(s.sessionTTL.Seconds()),
	}
}

func (s *Service) BuildClearSessionCookie() http.Cookie {
	return http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secureCookies,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	}
}

func (s *Service) SetSessionCookie(w http.ResponseWriter, rawToken string) {
	c := s.BuildSessionCookie(rawToken)
	http.SetCookie(w, &c)
}

func (s *Service) ClearSessionCookie(w http.ResponseWriter) {
	c := s.BuildClearSessionCookie()
	http.SetCookie(w, &c)
}

// Authenticate inspects Authorization Bearer token, session cookie, or trusted proxy header.
func (s *Service) Authenticate(r *http.Request) (Principal, bool) {
	ctx := r.Context()

	// 1. Bearer token
	if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
		raw := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if raw != "" {
			if tok, err := s.cfg.GetAPITokenByHash(ctx, sha256Hex(raw)); err == nil {
				return Principal{Subject: "token:" + tok.Name, Role: tok.Scope, Method: "token"}, true
			}
		}
		return Principal{}, false
	}

	// 2. Session cookie
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		if u, err := s.cfg.GetSessionUser(ctx, sha256Hex(c.Value)); err == nil {
			return Principal{Subject: u.Username, Role: u.Role, Method: "session"}, true
		}
	}

	// 3. Trusted reverse proxy header
	if s.proxyHeader != "" && len(s.trustedProxies) > 0 {
		if user := strings.TrimSpace(r.Header.Get(s.proxyHeader)); user != "" && s.isTrustedProxy(r.RemoteAddr) {
			return Principal{Subject: user, Role: ScopeAdmin, Method: "proxy"}, true
		}
	}

	return Principal{}, false
}

// RequireScope returns middleware that authenticates and authorizes requests for the required scope.
func (s *Service) RequireScope(scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.Authenticate(r)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"authentication required"}`))
			return
		}
		if !p.HasScope(scope) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"insufficient permissions"}`))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	})
}

func (s *Service) isTrustedProxy(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, pfx := range s.trustedProxies {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Service) allowLoginAttempt(clientIP string) bool {
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	cutoff := time.Now().Add(-15 * time.Minute)
	recent := s.failures[clientIP][:0]
	for _, ts := range s.failures[clientIP] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) == 0 {
		delete(s.failures, clientIP)
	} else {
		s.failures[clientIP] = recent
	}
	return len(recent) < 10
}

func (s *Service) recordLoginFailure(clientIP string) {
	s.rlMu.Lock()
	defer s.rlMu.Unlock()
	s.failures[clientIP] = append(s.failures[clientIP], time.Now())
}

// HashPassword hashes a plaintext password with Argon2id.
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, 32)
	return fmt.Sprintf("argon2id$1$65536$4$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword compares a plaintext password against an Argon2id encoded hash.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "argon2id" {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

func randomToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
