package dns

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/elee1766/shepherd/pkg/model"
)

// FilterRule represents a parsed hosts-file or AdGuard/AdBlock DNS rule.
type FilterRule struct {
	Raw        string
	Domain     string // normalized lowercase domain (without trailing dot)
	Subdomains bool   // true for ||domain^ or *.domain
	Allow      bool   // true for @@...
	Important  bool   // true for $important
	Clients    []string // from $client='ip|hostname|group'
	DNSTypes   []string // from $dnstype=A|AAAA|HTTPS
	Source     string   // "user" or blocklist name
}

// ClientContext carries resolved client identity for rule evaluation.
type ClientContext struct {
	IP       string
	DeviceID string
	Hostname string
	Groups   []string
}

func (c ClientContext) matchesClientFilter(allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	hasPositive := false
	positiveMatched := false
	for _, raw := range allowed {
		neg := false
		tok := strings.TrimSpace(raw)
		if strings.HasPrefix(tok, "~") {
			neg = true
			tok = tok[1:]
		}
		tok = strings.Trim(tok, "'\"")
		if tok == "" {
			continue
		}
		matched := tok == c.IP ||
			(c.Hostname != "" && strings.EqualFold(tok, c.Hostname)) ||
			(c.DeviceID != "" && strings.EqualFold(tok, c.DeviceID))
		if !matched {
			for _, g := range c.Groups {
				if strings.EqualFold(tok, g) {
					matched = true
					break
				}
			}
		}
		if neg {
			if matched {
				return false
			}
			continue
		}
		hasPositive = true
		if matched {
			positiveMatched = true
		}
	}
	if !hasPositive {
		return true
	}
	return positiveMatched
}

func (r FilterRule) matchesType(qtype string) bool {
	if len(r.DNSTypes) == 0 {
		return true
	}
	qt := strings.ToUpper(qtype)
	for _, t := range r.DNSTypes {
		if strings.EqualFold(t, qt) {
			return true
		}
	}
	return false
}

// FilterDecision describes why a query was allowed or blocked.
type FilterDecision struct {
	Blocked bool
	Rule    string
	Source  string
}

// FilterEngine is an immutable, lock-free-readable compiled set of DNS blocking & allow rules.
type FilterEngine struct {
	// Fast path maps for unconditional domain rules (no client/dnstype modifiers)
	blockSubdomain map[string]string // domain -> source (matches domain + subdomains)
	blockExact     map[string]string // domain -> source (matches exact domain)
	allowSubdomain map[string]string
	allowExact     map[string]string
	impAllowSub    map[string]string
	impAllowExact  map[string]string
	impBlockSub    map[string]string
	impBlockExact  map[string]string

	// Conditional rules (with $client or $dnstype modifiers) indexed by domain
	condRules map[string][]FilterRule

	TotalRules int
}

func NewFilterEngine() *FilterEngine {
	return &FilterEngine{
		blockSubdomain: make(map[string]string),
		blockExact:     make(map[string]string),
		allowSubdomain: make(map[string]string),
		allowExact:     make(map[string]string),
		impAllowSub:    make(map[string]string),
		impAllowExact:  make(map[string]string),
		impBlockSub:    make(map[string]string),
		impBlockExact:  make(map[string]string),
		condRules:      make(map[string][]FilterRule),
	}
}

// AddRule inserts a parsed FilterRule into the engine (call only during construction before atomic swap).
func (fe *FilterEngine) AddRule(r FilterRule) {
	if r.Domain == "" {
		return
	}
	fe.TotalRules++
	if len(r.Clients) > 0 || len(r.DNSTypes) > 0 {
		fe.condRules[r.Domain] = append(fe.condRules[r.Domain], r)
		return
	}
	switch {
	case r.Allow && r.Important:
		if r.Subdomains {
			fe.impAllowSub[r.Domain] = r.Source
		} else {
			fe.impAllowExact[r.Domain] = r.Source
		}
	case !r.Allow && r.Important:
		if r.Subdomains {
			fe.impBlockSub[r.Domain] = r.Source
		} else {
			fe.impBlockExact[r.Domain] = r.Source
		}
	case r.Allow:
		if r.Subdomains {
			fe.allowSubdomain[r.Domain] = r.Source
		} else {
			fe.allowExact[r.Domain] = r.Source
		}
	default:
		if r.Subdomains {
			fe.blockSubdomain[r.Domain] = r.Source
		} else {
			fe.blockExact[r.Domain] = r.Source
		}
	}
}

// Evaluate checks domain against compiled rules in AdGuard precedence order:
// 1. $important allow -> 2. $important block -> 3. allow -> 4. block
func (fe *FilterEngine) Evaluate(domain, qtype string, client ClientContext) FilterDecision {
	if fe == nil {
		return FilterDecision{}
	}
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if dom == "" {
		return FilterDecision{}
	}

	// Collect candidate suffixes: exact domain, then parent suffixes (e.g. a.b.c -> a.b.c, b.c, c)
	var impAllow, impBlock, regAllow, regBlock *FilterDecision

	checkCond := func(candidate string, exact bool) {
		rules, ok := fe.condRules[candidate]
		if !ok {
			return
		}
		for _, r := range rules {
			if !exact && !r.Subdomains {
				continue
			}
			if !r.matchesType(qtype) || !client.matchesClientFilter(r.Clients) {
				continue
			}
			dec := &FilterDecision{Blocked: !r.Allow, Rule: r.Raw, Source: r.Source}
			switch {
			case r.Allow && r.Important && impAllow == nil:
				impAllow = dec
			case !r.Allow && r.Important && impBlock == nil:
				impBlock = dec
			case r.Allow && regAllow == nil:
				regAllow = dec
			case !r.Allow && regBlock == nil:
				regBlock = dec
			}
		}
	}

	cur := dom
	exact := true
	for {
		if exact {
			if src, ok := fe.impAllowExact[cur]; ok && impAllow == nil {
				impAllow = &FilterDecision{Blocked: false, Rule: "@@" + cur + "$important", Source: src}
			}
			if src, ok := fe.impBlockExact[cur]; ok && impBlock == nil {
				impBlock = &FilterDecision{Blocked: true, Rule: cur + "$important", Source: src}
			}
			if src, ok := fe.allowExact[cur]; ok && regAllow == nil {
				regAllow = &FilterDecision{Blocked: false, Rule: "@@" + cur, Source: src}
			}
			if src, ok := fe.blockExact[cur]; ok && regBlock == nil {
				regBlock = &FilterDecision{Blocked: true, Rule: cur, Source: src}
			}
		}
		if src, ok := fe.impAllowSub[cur]; ok && impAllow == nil {
			impAllow = &FilterDecision{Blocked: false, Rule: "@@||" + cur + "^$important", Source: src}
		}
		if src, ok := fe.impBlockSub[cur]; ok && impBlock == nil {
			impBlock = &FilterDecision{Blocked: true, Rule: "||" + cur + "^$important", Source: src}
		}
		if src, ok := fe.allowSubdomain[cur]; ok && regAllow == nil {
			regAllow = &FilterDecision{Blocked: false, Rule: "@@||" + cur + "^", Source: src}
		}
		if src, ok := fe.blockSubdomain[cur]; ok && regBlock == nil {
			regBlock = &FilterDecision{Blocked: true, Rule: "||" + cur + "^", Source: src}
		}
		checkCond(cur, exact)

		dot := strings.IndexByte(cur, '.')
		if dot == -1 {
			break
		}
		cur = cur[dot+1:]
		exact = false
	}

	if impAllow != nil {
		return *impAllow
	}
	if impBlock != nil {
		return *impBlock
	}
	if regAllow != nil {
		return *regAllow
	}
	if regBlock != nil {
		return *regBlock
	}
	return FilterDecision{}
}

// ParseRuleLine parses a single line from a hosts file or AdGuard/AdBlock filter list.
func ParseRuleLine(line, source string) ([]FilterRule, bool) {
	raw := strings.TrimSpace(line)
	if raw == "" || strings.HasPrefix(raw, "!") || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "[") {
		return nil, false
	}
	// Reject cosmetic/element-hiding rules BEFORE stripping inline '#' comments.
	if strings.Contains(raw, "##") || strings.Contains(raw, "#@#") ||
		strings.Contains(raw, "#?#") || strings.Contains(raw, "#$#") ||
		strings.Contains(raw, "#@$#") || strings.Contains(raw, "#@?#") {
		return nil, false
	}
	// Strip inline '#' comment only when preceded by whitespace (common in hosts files).
	for i := 1; i < len(raw); i++ {
		if raw[i] == '#' && (raw[i-1] == ' ' || raw[i-1] == '\t') {
			raw = strings.TrimSpace(raw[:i])
			break
		}
	}
	if raw == "" {
		return nil, false
	}

	// Hosts file format: "0.0.0.0 domain1 domain2" or "127.0.0.1 domain"
	fields := strings.Fields(raw)
	if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::" || fields[0] == "::1") {
		var rules []FilterRule
		for _, host := range fields[1:] {
			dom := strings.TrimSuffix(strings.ToLower(host), ".")
			if dom == "" || dom == "localhost" || dom == "localhost.localdomain" || dom == "broadcasthost" || dom == "local" {
				continue
			}
			rules = append(rules, FilterRule{
				Raw:        raw,
				Domain:     dom,
				Subdomains: false,
				Allow:      false,
				Source:     source,
			})
		}
		return rules, len(rules) > 0
	}

	// AdBlock/AdGuard syntax
	r := FilterRule{Raw: raw, Source: source}
	s := raw
	if strings.HasPrefix(s, "@@") {
		r.Allow = true
		s = s[2:]
	}

	// Split modifiers after '$'
	if idx := strings.IndexByte(s, '$'); idx != -1 {
		modStr := s[idx+1:]
		s = s[:idx]
		for _, mod := range strings.Split(modStr, ",") {
			mod = strings.TrimSpace(mod)
			if mod == "" {
				return nil, false
			}
			switch {
			case mod == "important":
				r.Important = true
			case strings.HasPrefix(mod, "client="):
				val := strings.Trim(strings.TrimPrefix(mod, "client="), "'\"")
				parts := 0
				for _, c := range strings.Split(val, "|") {
					c = strings.TrimSpace(c)
					if c != "" {
						r.Clients = append(r.Clients, c)
						parts++
					}
				}
				if parts == 0 {
					return nil, false
				}
			case strings.HasPrefix(mod, "dnstype="):
				val := strings.TrimPrefix(mod, "dnstype=")
				parts := 0
				for _, dt := range strings.Split(val, "|") {
					dt = strings.TrimSpace(dt)
					if dt == "" {
						continue
					}
					if strings.HasPrefix(dt, "~") {
						return nil, false
					}
					r.DNSTypes = append(r.DNSTypes, dt)
					parts++
				}
				if parts == 0 {
					return nil, false
				}
			default:
				// Reject unsupported or negating modifiers ($badfilter, $third-party, $3p, $denyallow, $dnsrewrite, etc.)
				return nil, false
			}
		}
	}

	// Reject URL-path-only rules not relevant to DNS
	if strings.Contains(s, "/") {
		return nil, false
	}

	if strings.HasPrefix(s, "||") {
		r.Subdomains = true
		s = s[2:]
	} else if strings.HasPrefix(s, "|") {
		s = s[1:]
	}
	if strings.HasPrefix(s, "*.") {
		r.Subdomains = true
		s = s[2:]
	}
	s = strings.TrimSuffix(s, "^")
	s = strings.TrimSuffix(s, "|")
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")

	if s == "" || strings.ContainsAny(s, " \t*?[]()#") {
		return nil, false
	}
	r.Domain = s
	return []FilterRule{r}, true
}

// ParseRuleReader reads all valid DNS filter rules from r into engine.
func ParseRuleReader(r io.Reader, source string, engine *FilterEngine) int {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	count := 0
	for sc.Scan() {
		if rules, ok := ParseRuleLine(sc.Text(), source); ok {
			for _, rule := range rules {
				engine.AddRule(rule)
				count++
			}
		}
	}
	return count
}

// BlocklistInfo reports runtime sync status of a configured blocklist.
type BlocklistInfo struct {
	model.Blocklist
	RuleCount   int       `json:"rule_count"`
	LastUpdated time.Time `json:"last_updated,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
}

// BlocklistManager fetches, caches, and compiles blocklists + user rules into FilterEngine snapshots.
type BlocklistManager struct {
	cacheDir   string
	httpClient *http.Client
	mu         sync.RWMutex
	infos      map[string]BlocklistInfo
}

func NewBlocklistManager(dataDir string) *BlocklistManager {
	dir := ""
	if dataDir != "" {
		dir = filepath.Join(dataDir, "blocklists")
		_ = os.MkdirAll(dir, 0o750)
	}
	return &BlocklistManager{
		cacheDir:   dir,
		httpClient: &http.Client{Timeout: 30 * time.Second},
		infos:      make(map[string]BlocklistInfo),
	}
}

func (bm *BlocklistManager) Status(lists []model.Blocklist) []BlocklistInfo {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	out := make([]BlocklistInfo, 0, len(lists))
	for _, bl := range lists {
		if info, ok := bm.infos[bl.ID]; ok {
			info.Blocklist = bl
			out = append(out, info)
		} else {
			out = append(out, BlocklistInfo{Blocklist: bl})
		}
	}
	return out
}

// Build compiles all enabled blocklists (fetching if forceFetch=true or uncached) plus user rules.
func (bm *BlocklistManager) Build(ctx context.Context, lists []model.Blocklist, userRules []string, forceFetch bool) (*FilterEngine, []string) {
	eng := NewFilterEngine()
	var fetchErrs []string

	// User rules
	for _, line := range userRules {
		if rules, ok := ParseRuleLine(line, "user"); ok {
			for _, r := range rules {
				eng.AddRule(r)
			}
		}
	}

	// Blocklists
	for _, bl := range lists {
		if !bl.Enabled {
			continue
		}
		raw, err := bm.loadList(ctx, bl, forceFetch)
		info := BlocklistInfo{Blocklist: bl}
		if err != nil {
			info.LastError = err.Error()
			fetchErrs = append(fetchErrs, fmt.Sprintf("%s: %v", bl.Name, err))
		}
		if len(raw) > 0 {
			info.RuleCount = ParseRuleReader(strings.NewReader(string(raw)), bl.Name, eng)
			info.LastUpdated = time.Now().UTC()
		}
		bm.mu.Lock()
		bm.infos[bl.ID] = info
		bm.mu.Unlock()
	}

	return eng, fetchErrs
}

func (bm *BlocklistManager) loadList(ctx context.Context, bl model.Blocklist, forceFetch bool) ([]byte, error) {
	rawURL := strings.TrimSpace(bl.URL)
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid blocklist url %q: %w", rawURL, err)
	}

	switch strings.ToLower(parsed.Scheme) {
	case "file":
		if parsed.Host != "" && parsed.Host != "localhost" {
			return nil, fmt.Errorf("unsupported file url host %q", parsed.Host)
		}
		if parsed.Path == "" {
			return nil, fmt.Errorf("empty file url path %q", rawURL)
		}
		return os.ReadFile(parsed.Path)
	case "http", "https":
		// Fetched below with on-disk last-known-good cache.
	default:
		return nil, fmt.Errorf("unsupported blocklist url scheme %q (expected http, https, or file)", parsed.Scheme)
	}

	cachePath := ""
	if bm.cacheDir != "" {
		safeID := strings.NewReplacer("/", "_", "..", "_", " ", "_").Replace(bl.ID)
		if safeID == "" {
			safeID = "list"
		}
		cachePath = filepath.Join(bm.cacheDir, safeID+".txt")
	}

	if !forceFetch && cachePath != "" {
		if data, err := os.ReadFile(cachePath); err == nil && len(data) > 0 {
			return data, nil
		}
	}

	data, err := bm.fetchHTTP(ctx, rawURL)
	if err != nil {
		if cachePath != "" {
			if cached, readErr := os.ReadFile(cachePath); readErr == nil && len(cached) > 0 {
				return cached, err
			}
		}
		return nil, err
	}
	if cachePath != "" {
		_ = os.WriteFile(cachePath, data, 0o640)
	}
	return data, nil
}

func (bm *BlocklistManager) fetchHTTP(ctx context.Context, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := bm.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}
